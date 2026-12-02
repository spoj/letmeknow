//! The logs this session follows: each group's log of its current epoch, of its commits, and the earlier epochs' logs
//! it still keeps. A capability names each at its membership service, which keeps it under the reference
//! `head::reference` derives from it, the log's id here. Each is read from its service, chained, held entry by entry,
//! and handed to its group once held.

use std::collections::{BTreeMap, HashMap};
use std::ops::Bound;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use lmk_core::provider::SqliteProvider;
use lmk_membership::client::{Post, ServeClient};
use lmk_membership::{Contradiction, Expired, Frontier, Refused, Unsupported, WrongDirectory};
use lmk_proto::Bytes;
use lmk_proto::clock::corrected;
use lmk_proto::group::Service;
use lmk_proto::head::{self, Head};
use lmk_proto::membership::{Expiry, STALE};
use serde::{Deserialize, Serialize};
use tokio::time::{Instant, timeout};

use crate::carrier::CarrierOp;
use crate::{Inner, SendError, State, Work, get, hex, put};

pub(crate) const NOT_FOLLOWED: &str = "this session does not follow that log";
/// Membership-service log-lapse grace period (120 s).
pub(crate) const LAPSE_WAIT: u64 = 120_000;

/// Outer safety bound for `refresh` `/heads` checks (strictly above `PROXIED_TIMEOUT = 15 s` so Tor circuits
/// honor the transport's own `p1_timeout` instead of being cut off prematurely).
const SEND_WAIT: Duration = Duration::from_secs(30);
/// How long an in-memory service verification of a group's current log stays reusable for ordinary sends.
pub(crate) const REFRESH_TTL: Duration = Duration::from_secs(5 * 60);

/// How strictly `refresh` checks a group's current log against its membership service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Check {
    /// Ordinary send: reuse a direct service observation of the current log within `REFRESH_TTL` while not stale,
    /// lapsed, or behind locally held entries; fail open within `STALE` if unreachable.
    Cached,
    /// Pinned send (`--only`): always ask `/heads` and fail closed (`SendError::Unverified`) if unreachable.
    Strict,
}

/// The log cleared by `refresh`, and whether clearance came from a direct service check in this call (vs. cache hit or
/// fail-open).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Cleared {
    pub log: Vec<u8>,
    pub direct: bool,
}

/// One membership client per service, sharing the session's post; only the home's service sets the clock.
pub(crate) struct Clients {
    post: Post,
    home: String,
    clients: Mutex<HashMap<String, ServeClient>>,
}

impl Clients {
    pub fn new(post: Post, home: String) -> Self {
        Clients { post, home, clients: Mutex::default() }
    }

    pub fn client(&self, service: &Service) -> Result<ServeClient> {
        let name = serde_json::to_string(service)?;
        let mut clients = self.clients.lock().unwrap();
        if let Some(client) = clients.get(&name) {
            return Ok(client.clone());
        }
        let own = matches!(service, Service::Serve { domain, .. } if *domain == self.home);
        let client = ServeClient::for_service(self.post.clone(), service, own)?;
        clients.insert(name, client.clone());
        Ok(client)
    }
}

/// The key a membership service signs its heads with.
pub(crate) fn authority(service: &Service) -> Result<[u8; 32]> {
    let Service::Serve { key, .. } = service else { anyhow::bail!("unsupported membership service") };
    key.0.as_slice().try_into().context("a service key is 32 bytes")
}

/// What this session holds of a log of one of its groups' epochs.
#[derive(Serialize, Deserialize)]
pub(crate) struct Log {
    /// The group's id.
    pub group: Bytes,
    pub service: Service,
    /// The newest head held, which covers every entry held; none before the first.
    pub head: Option<Head>,
    /// When it was last read from its service, in milliseconds.
    pub at: u64,
    /// When this session began to follow it, in milliseconds.
    pub since: u64,
    /// When the service first answered that it let the log go, or this session took it as let go, and the length held
    /// then.
    pub lapsed: Option<(u64, u64)>,
    /// Monotonic time captured just before the most recent direct service observation confirming this log's frontier.
    /// In-memory only: a restarted session always starts cold.
    #[serde(skip)]
    pub verified: Option<Instant>,
    /// Valid signed heads observed from `/heads` ahead of our locally stored frontier, keyed by length with the
    /// monotonic instant each was recorded. Retained until entries verify consistency through each checkpoint.
    #[serde(skip)]
    pub seen_heads: BTreeMap<u64, (Head, Instant)>,
    /// Whether a signed contradiction was observed on this log in this process; blocks cache reuse.
    #[serde(skip)]
    pub contradicted: bool,
}

impl Log {
    pub fn new(group: Bytes, service: Service) -> Self {
        Log {
            group,
            service,
            head: None,
            at: 0,
            since: corrected(),
            lapsed: None,
            verified: None,
            seen_heads: BTreeMap::new(),
            contradicted: false,
        }
    }

    /// Whether this session has observed any signed head ahead of its locally stored entries for this log.
    pub fn behind_seen(&self) -> bool {
        self.seen_heads.keys().next_back().is_some_and(|&len| self.length() < len)
    }

    /// Whether a direct service observation of this log is still within `REFRESH_TTL` at `now` and free of adverse
    /// state (lapsed, contradicted, or behind a newer signed head).
    pub fn fresh(&self, now: Instant) -> bool {
        !self.contradicted
            && !self.behind_seen()
            && self.lapsed.is_none()
            && self.verified.is_some_and(|at| now.checked_duration_since(at).is_some_and(|age| age < REFRESH_TTL))
    }

    /// The entries held, positions 1 to this.
    pub fn length(&self) -> u64 {
        self.head.as_ref().map_or(0, |head| head.length)
    }

    /// Whether this session has not seen the log alive for `STALE`: past that, the service may have forgotten that it
    /// let the log go, so only new entries show it alive, and it is never appended to.
    pub fn stale(&self) -> bool {
        corrected() > self.at.max(self.since) + STALE
    }

    /// When the log turns stale unless this session sees it alive first, in milliseconds by this session's own clock, which
    /// its timers run on: `at` and `since` are by its service's.
    pub fn stale_at(&self) -> u64 {
        crate::now() + (self.at.max(self.since) + STALE).saturating_sub(corrected())
    }

    /// How far the log is authenticated, for the membership client.
    pub(crate) fn frontier(&self, id: &[u8]) -> Result<Frontier> {
        let (service, id) = (authority(&self.service)?, id.try_into()?);
        match &self.head {
            Some(head) => Frontier::from_head(service, id, head.clone()),
            None => Ok(Frontier::empty(service, id)),
        }
    }
}

pub(crate) fn log_key(id: &[u8]) -> Vec<u8> {
    [b"node/log/".as_slice(), id].concat()
}

/// An entry, after the chain's hash through it.
pub(crate) fn entry_key(id: &[u8], position: u64) -> Vec<u8> {
    [b"node/entry/".as_slice(), id, b"/", &position.to_be_bytes()].concat()
}

/// Starts the log of a group's current epoch inside a disjoint-borrow savepoint closure.
/// Performs all SQLite writes BEFORE mutating `logs` so a late write error never leaves a phantom log ID in memory.
/// Returns `(new_log_id, previous_log_if_replaced)` so the caller can restore `logs` cleanly if an outer savepoint
/// later rolls back.
pub(crate) fn next_log_in(
    provider: &SqliteProvider,
    groups: &mut BTreeMap<Vec<u8>, crate::G>,
    logs: &mut BTreeMap<Vec<u8>, Log>,
    gid: &[u8],
    base: u64,
    fenced: bool,
) -> Result<(Vec<u8>, Option<Log>)> {
    let g = groups.get(gid).context("this session is not in that group")?;
    let service = g.mls.settings().membership;
    let id = head::reference(&authority(&service)?, &g.mls.capability(provider)?).to_vec();
    let new_log = Log::new(Bytes(gid.to_vec()), service);
    put(provider, &log_key(&id), &new_log)?;
    let mut ids: Vec<Bytes> = logs.keys().map(|lid| Bytes(lid.clone())).collect();
    if !logs.contains_key(&id) {
        ids.push(Bytes(id.clone()));
        ids.sort();
    }
    put(provider, b"node/logs", &ids)?;
    let g = groups.get_mut(gid).context("this session is not in that group")?;
    if fenced {
        g.mark_log_catchup();
        g.rec.catchup_fenced = true;
    } else {
        g.rec.catchup_fenced = false;
    }
    let rec = &mut g.rec;
    (rec.log, rec.base) = (Bytes(id.clone()), base);
    put(provider, &crate::rec_key(gid), rec)?;
    let prev = logs.insert(id.clone(), new_log);
    Ok((id, prev))
}

impl crate::G {
    /// Whether this group has completed its initial `/heads` verification and its current log is verified at head.
    pub(crate) fn head_ready(&self) -> bool {
        self.initial_head_checked && self.at_log_head
    }
}

impl State {
    /// Marks `gid` fenced in memory immediately (without touching SQLite yet) and flags `catchup_fence_dirty`
    /// unless `rec.catchup_fenced = true` is already durably persisted.
    pub(crate) fn mark_catchup_in_memory(&mut self, gid: &[u8]) -> Result<bool> {
        let g = self.group_mut(gid)?;
        let already_persisted = g.rec.catchup_fenced && !g.catchup_fence_dirty;
        g.mark_log_catchup();
        g.rec.catchup_fenced = true;
        if !already_persisted {
            g.catchup_fence_dirty = true;
        }
        Ok(already_persisted)
    }

    /// Marks `gid` as needing membership-log catch-up and durably persists `catchup_fenced = true` (skipping a
    /// redundant SQLite write when the fence is already persisted). Mutates in-memory state first so a failed
    /// SQLite write leaves `catchup_fenced = true` sticky in memory and sets `catchup_fence_dirty = true`.
    pub(crate) fn fence_log_catchup(&mut self, gid: &[u8]) -> Result<()> {
        if self.mark_catchup_in_memory(gid)? {
            return Ok(());
        }
        self.save(gid)?;
        if let Some(g) = self.groups.get_mut(gid) {
            g.catchup_fence_dirty = false;
        }
        Ok(())
    }

    /// Retries persisting an unpersisted `rec.catchup_fenced = true` without advancing `catchup_fence_at`
    /// when a repeated `/heads` answer names a previously observed ahead-of-local head.
    pub(crate) fn persist_dirty_catchup_fence(&mut self, gid: &[u8]) -> Result<()> {
        if !self.groups.get(gid).is_some_and(|g| g.catchup_fence_dirty && g.rec.catchup_fenced) {
            return Ok(());
        }
        self.save(gid)?;
        if let Some(g) = self.groups.get_mut(gid) {
            g.catchup_fence_dirty = false;
        }
        Ok(())
    }

    /// Loads the logs this session follows.
    pub(crate) fn load_logs(provider: &SqliteProvider) -> Result<BTreeMap<Vec<u8>, Log>> {
        let ids = get::<Vec<Bytes>>(provider, b"node/logs")?.unwrap_or_default();
        ids.into_iter().map(|id| Ok((id.0.clone(), get(provider, &log_key(&id.0))?.context("a log without its record")?))).collect()
    }

    pub(crate) fn log(&self, id: &[u8]) -> Result<&Log> {
        self.logs.get(id).context(NOT_FOLLOWED)
    }

    pub(crate) fn save_log(&self, id: &[u8]) -> Result<()> {
        put(&self.provider, &log_key(id), self.log(id)?)
    }

    /// Records that a log was read from its service as of `at`, if this session still follows it.
    pub(crate) fn read_as_of(&mut self, id: &[u8], at: u64) -> Result<()> {
        let Some(log) = self.logs.get_mut(id) else { return Ok(()) };
        log.at = log.at.max(at);
        self.save_log(id)
    }

    /// Marks `gid`'s current log verified at head (and initial startup `/heads` check complete if still false),
    /// wakes any waiting durable outbox workers on first check, and triggers `SyncSubscriptions`. Returns `true`
    /// iff either `initial_head_checked` or `at_log_head` transitioned `false -> true`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn mark_initial_head_checked(&mut self, gid: &[u8]) -> bool {
        self.mark_initial_head_checked_at(gid, None).unwrap_or(false)
    }

    pub(crate) fn mark_initial_head_checked_at(&mut self, gid: &[u8], asked: Option<Instant>) -> Result<bool> {
        if !self.at_head(gid) {
            return Ok(false);
        }
        let (was_initial, was_ready, was_fenced) = {
            let Some(g) = self.groups.get(gid) else {
                return Ok(false);
            };
            let was_ready = g.head_ready();
            if was_ready && !g.rec.catchup_fenced {
                return Ok(false);
            }
            if let (Some(asked), Some(fence)) = (asked, g.catchup_fence_at)
                && asked < fence
            {
                return Ok(false);
            }
            (g.initial_head_checked, was_ready, g.rec.catchup_fenced)
        };
        // Persist `catchup_fenced = false` BEFORE lifting in-memory head readiness, startup holds, or subscriptions
        // so a failed SQLite write leaves the fence and holds intact AND propagates the storage error to callers.
        if was_fenced {
            if let Some(g) = self.groups.get_mut(gid) {
                g.rec.catchup_fenced = false;
            }
            if let Err(err) = self.save(gid) {
                tracing::warn!("clearing persisted catchup_fenced for {}: {err:#}", hex(gid));
                if let Some(g) = self.groups.get_mut(gid) {
                    g.rec.catchup_fenced = true;
                }
                return Err(err);
            }
        }
        let Some(g) = self.groups.get_mut(gid) else {
            return Ok(false);
        };
        g.initial_head_checked = true;
        g.at_log_head = true;
        g.initial_heads_retry_step = 0;
        g.catchup_fence_at = None;
        g.catchup_fence_dirty = false;
        if !was_ready {
            if !was_initial {
                self.pre_startup_outbox.retain(|(g_id, _, _)| g_id.as_slice() != gid);
                self.carrier_out.push(CarrierOp::NotifyOutboxWorkers(gid.to_vec()));
            }
            self.reset_heads_timer(gid);
            self.carrier_out.push(CarrierOp::SyncSubscriptions);
            if self.intro_upload_allowed(gid) && self.groups.get(gid).is_some_and(|g| g.intro.is_dirty()) {
                let _ = self.enqueue_own_intro(gid);
            }
            return Ok(true);
        }
        Ok(false)
    }

    /// Records an in-memory monotonic timestamp of a direct service observation confirming `id`, unless `id` is lapsed,
    /// contradicted, or behind a newer signed head. Also resets the group's unbatched `/heads` safety timer and clears
    /// the startup outbox `/heads` hold when `id` is the group's current log at head. Returns `Ok(Some(gid))` iff
    /// `initial_head_checked` or `at_log_head` transitioned `false -> true`, or `Err` if clearing persisted
    /// `catchup_fenced` failed to save.
    pub(crate) fn mark_verified(&mut self, id: &[u8], asked: Instant) -> Result<Option<Vec<u8>>> {
        let fenced = self
            .logs
            .get(id)
            .and_then(|l| self.groups.get(&l.group.0))
            .is_some_and(|g| g.rec.log.0 == id && g.catchup_fence_at.is_some_and(|f| asked < f));
        if fenced {
            return Ok(None);
        }
        let eligible_gid = self.logs.get(id).and_then(|log| {
            (!log.contradicted && !log.behind_seen() && log.lapsed.is_none()).then(|| log.group.0.clone())
        });
        let Some(gid) = eligible_gid else {
            return Ok(None);
        };
        if self.groups.get(&gid).is_some_and(|g| g.rec.log.0 == id) {
            let needs_clear = self
                .groups
                .get(&gid)
                .is_some_and(|g| !g.head_ready() || g.rec.catchup_fenced);
            let newly_checked = if needs_clear {
                let checked = self.mark_initial_head_checked_at(&gid, Some(asked))?;
                if self.groups.get(&gid).is_some_and(|g| g.rec.catchup_fenced) {
                    return Ok(None);
                }
                checked
            } else {
                false
            };
            if let Some(log) = self.logs.get_mut(id) {
                log.verified = Some(log.verified.map_or(asked, |prev| prev.max(asked)));
            }
            if newly_checked {
                return Ok(Some(gid));
            }
            if self.groups.get(&gid).is_some_and(crate::G::head_ready) {
                self.reset_heads_timer(&gid);
            }
            Ok(None)
        } else {
            if let Some(log) = self.logs.get_mut(id) {
                log.verified = Some(log.verified.map_or(asked, |prev| prev.max(asked)));
            }
            Ok(None)
        }
    }

    fn save_logs(&self) -> Result<()> {
        let ids: Vec<Bytes> = self.logs.keys().map(|id| Bytes(id.clone())).collect();
        put(&self.provider, b"node/logs", &ids)
    }

    pub(crate) fn drop_log(&mut self, id: &[u8]) -> Result<()> {
        let Some(log) = self.logs.remove(id) else { return Ok(()) };
        for position in 1..=log.length() {
            self.provider.delete(&entry_key(id, position))?;
        }
        self.provider.delete(&log_key(id))?;
        self.save_logs()
    }

    /// The entry held at a position of a log.
    pub(crate) fn entry(&self, id: &[u8], position: u64) -> Result<Option<Vec<u8>>> {
        Ok(self.provider.get(&entry_key(id, position))?.map(|held| held[32..].to_vec()))
    }

    /// The log's chain hash through a position this session holds.
    pub(crate) fn hash_at(&self, id: &[u8], position: u64) -> Result<Option<[u8; 32]>> {
        if position == 0 {
            return Ok(Some(head::start(&authority(&self.log(id)?.service)?, id.try_into()?)));
        }
        Ok(self.provider.get(&entry_key(id, position))?.map(|held| held[..32].try_into().unwrap()))
    }

    /// The capability that names a log at its service, from the MLS state of the epoch the log is of, while the group is
    /// in it.
    pub(crate) fn capability(&self, id: &[u8]) -> Result<[u8; 32]> {
        let g = self.group(&self.log(id)?.group.0)?;
        ensure!(g.rec.log.0 == id, "the group has moved on from that log");
        g.mls.capability(&self.provider)
    }

    /// The last position of a group whose entry this session holds.
    pub(crate) fn held_to(&self, gid: &[u8]) -> Result<u64> {
        let rec = &self.group(gid)?.rec;
        Ok(rec.base + self.log(&rec.log.0)?.length())
    }

    /// The entry held at a position of a group's current log.
    pub(crate) fn group_entry(&self, gid: &[u8], position: u64) -> Result<Option<Vec<u8>>> {
        let rec = &self.group(gid)?.rec;
        self.entry(&rec.log.0, position - rec.base)
    }

    /// The logs of a group, its current one last.
    pub(crate) fn group_logs(&self, gid: &[u8]) -> Vec<Vec<u8>> {
        let current = self.groups.get(gid).map(|g| g.rec.log.0.clone());
        let of = |id: &Vec<u8>, log: &Log| log.group.0 == gid && Some(id) != current.as_ref();
        let mut logs: Vec<Vec<u8>> = self.logs.iter().filter(|(id, log)| of(id, log)).map(|(id, _)| id.clone()).collect();
        logs.extend(current);
        logs
    }

    /// Drops a group's earlier logs read longer than `before`.
    pub(crate) fn drop_earlier(&mut self, gid: &[u8], before: u64) -> Result<()> {
        let mut logs = self.group_logs(gid);
        logs.pop();
        for id in logs {
            if self.log(&id)?.at < before {
                self.drop_log(&id)?;
            }
        }
        Ok(())
    }
}

/// Outcome of evaluating a `/heads` answer against a log's frontier, `seen_heads`, and staleness/lapse state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeadVerdict {
    /// `head.length == held`, clean and live: `read_as_of` and `mark_verified` have been updated.
    VerifiedCurrent,
    /// Service reported a longer head (now recorded in `seen_heads`) or `seen_heads` already holds a longer head.
    CatchUp,
    /// Service reported a shorter live head (`head.length < held && !stale && !lapsed`): caller-specific policy.
    ShorterLive,
    /// Log is expired, already lapsed, or newly lapsed due to staleness.
    LapsedOrExpired,
}

impl Inner {
    /// Clears `Evict.catchup_since` for `gid`'s current carrier ONLY once its remote head is verified at head,
    /// no eviction wait is active, and the carrier is neither `Open` nor rate-limited (`429`).
    pub(crate) fn maybe_clear_verified_catchup(&self, st: &mut State, gid: &[u8]) {
        if st.at_head(gid)
            && let Some(g) = st.groups.get_mut(gid)
            && !g.evict.is_waiting()
            && g.carrier_healthy
            && st.logs.get(&g.rec.log.0).is_some_and(|l| !l.behind_seen() && l.lapsed.is_none())
        {
            let url = g.mls.carrier().to_owned();
            if !self.carrier.is_backed_off(&url) {
                g.evict.clear_catchup_for_url(&url);
            }
        }
    }

    /// Checks `head` against `log.seen_heads` for equal-length hash forks and strictly-longer monotonicity
    /// violations (`asked >= obs`). Reports any contradiction and returns `Err(Contradiction)`, or `Ok(has_longer)`.
    fn check_seen_heads(&self, st: &mut State, log_id: &[u8], asked: Instant, head: &Head) -> Result<bool> {
        if let Some((seen, _)) = st.logs.get(log_id).and_then(|log| log.seen_heads.get(&head.length))
            && seen.hash != head.hash
        {
            let contradiction = Contradiction { ours: seen.clone(), theirs: head.clone() };
            self.contradicted(st, log_id, &contradiction, "this session");
            return Err(contradiction.into());
        }
        let above = (Bound::Excluded(head.length), Bound::Unbounded);
        if let Some(seen) = st
            .logs
            .get(log_id)
            .and_then(|log| log.seen_heads.range(above).find_map(|(_, (h, obs))| (asked >= *obs).then_some(h.clone())))
        {
            let contradiction = Contradiction { ours: seen, theirs: head.clone() };
            self.contradicted(st, log_id, &contradiction, "this session");
            return Err(contradiction.into());
        }
        let has_longer = st.logs.get(log_id).is_some_and(|log| log.seen_heads.range(above).next().is_some());
        Ok(has_longer)
    }

    /// Evaluates one `/heads` answer against `log_id`'s frontier, `seen_heads`, and staleness/lapse state.
    pub(crate) fn evaluate_head_answer(
        &self,
        st: &mut State,
        log_id: &[u8],
        asked: Instant,
        answer: std::result::Result<Head, Expiry>,
        tolerate_hash_at_err: bool,
    ) -> Result<HeadVerdict> {
        let (held, stale, lapsed) = {
            let log = st.log(log_id)?;
            (log.length(), log.stale(), log.lapsed.is_some())
        };
        let head = match answer {
            Ok(head) => head,
            Err(_) => {
                self.lapse(st, log_id)?;
                return Ok(HeadVerdict::LapsedOrExpired);
            }
        };
        let hash_at = if head.length < held {
            if tolerate_hash_at_err {
                st.hash_at(log_id, head.length).ok().flatten()
            } else {
                st.hash_at(log_id, head.length)?
            }
        } else {
            None
        };
        if let Err(error) = st.log(log_id)?.frontier(log_id)?.check(&head, hash_at) {
            if let Some(contradiction) = error.downcast_ref::<Contradiction>() {
                self.contradicted(st, log_id, contradiction, "this session");
            }
            return Err(error);
        }
        let has_longer = self.check_seen_heads(st, log_id, asked, &head)?;
        if head.length > held {
            let observed = Instant::now();
            let mut is_new_longer = false;
            if let Some(log) = st.logs.get_mut(log_id) {
                log.seen_heads.entry(head.length).or_insert_with(|| {
                    is_new_longer = true;
                    (head, observed)
                });
                log.verified = None;
            }
            if let Some(gid) = st.logs.get(log_id).map(|l| l.group.0.clone())
                && let Some(g) = st.groups.get(&gid)
                && g.rec.log.0 == log_id
            {
                if g.at_log_head || is_new_longer {
                    st.fence_log_catchup(&gid)?;
                } else if g.catchup_fence_dirty {
                    st.persist_dirty_catchup_fence(&gid)?;
                }
            }
            Ok(HeadVerdict::CatchUp)
        } else if has_longer {
            if let Some(gid) = st.logs.get(log_id).map(|l| l.group.0.clone())
                && let Some(g) = st.groups.get(&gid)
                && g.rec.log.0 == log_id
            {
                if g.at_log_head {
                    st.fence_log_catchup(&gid)?;
                } else if g.catchup_fence_dirty {
                    st.persist_dirty_catchup_fence(&gid)?;
                }
            }
            Ok(HeadVerdict::CatchUp)
        } else if head.length == held {
            if lapsed {
                Ok(HeadVerdict::LapsedOrExpired)
            } else if stale {
                self.lapse(st, log_id)?;
                Ok(HeadVerdict::LapsedOrExpired)
            } else {
                st.read_as_of(log_id, head.time)?;
                let fenced = st
                    .logs
                    .get(log_id)
                    .and_then(|l| st.groups.get(&l.group.0))
                    .is_some_and(|g| g.rec.log.0 == log_id && g.catchup_fence_at.is_some_and(|f| asked < f));
                if fenced {
                    return Ok(HeadVerdict::CatchUp);
                }
                if let Some(checked_gid) = st.mark_verified(log_id, asked)? {
                    self.on_initial_head_checked(st, &checked_gid);
                }
                if let Some(gid) = st.logs.get(log_id).map(|l| l.group.0.clone()) {
                    self.maybe_clear_verified_catchup(st, &gid);
                }
                Ok(HeadVerdict::VerifiedCurrent)
            }
        } else if !stale && !lapsed {
            Ok(HeadVerdict::ShorterLive)
        } else {
            if !lapsed {
                self.lapse(st, log_id)?;
            }
            Ok(HeadVerdict::LapsedOrExpired)
        }
    }

    /// Checks the group's current log against its membership service according to `check` and returns the id of the
    /// log cleared for sending.
    pub(crate) async fn refresh(self: &Arc<Self>, gid: &[u8], check: Check) -> Result<Cleared> {
        loop {
            let (id, service, capability, cache_hit, at_head, contradicted_fenced) = {
                let st = self.read_state();
                let g = st.group(gid)?;
                let id = g.rec.log.0.clone();
                let log = st.log(&id)?;
                let fenced = g.catchup_fence_at.is_some();
                let cache_hit = !fenced && check == Check::Cached && log.fresh(Instant::now()) && !log.stale();
                (
                    id.clone(),
                    log.service.clone(),
                    st.capability(&id)?,
                    cache_hit,
                    st.at_head(gid),
                    log.contradicted && fenced,
                )
            };
            // Opus R9 L2: a contradicted log cannot clear `catchup_fence_at`, so fail closed immediately instead of
            // cycling endlessly between `/heads` and `caught_up_with`.
            if contradicted_fenced {
                return Err(SendError::Unverified("the membership service contradicted the group's log".into()).into());
            }
            if cache_hit {
                if at_head {
                    return Ok(Cleared { log: id, direct: false });
                }
                self.caught_up_with(gid, true).await.map_err(|e| if e.is::<Expired>() { SendError::LetGo.into() } else { e })?;
                continue;
            }
            let asked = Instant::now();
            let answer = match timeout(SEND_WAIT, async { self.clients.client(&service)?.heads(&[capability]).await }).await {
                Ok(Ok(mut answers)) => answers.remove(0),
                failed => {
                    let error = match failed {
                        Ok(Err(error)) => {
                            self.report(&error);
                            Some(error)
                        }
                        _ => None,
                    };
                    if check == Check::Strict {
                        let message = match error {
                            Some(error) => format!("membership service did not answer: {error:#}"),
                            None => "membership service did not answer".into(),
                        };
                        return Err(SendError::Unverified(message).into());
                    }
                    let (moved, lapsed, stale, contradicted, behind, fenced) = {
                        let st = self.read_state();
                        let g = st.group(gid)?;
                        let cur = g.rec.log.0.clone();
                        let log = st.log(&cur)?;
                        (
                            cur != id,
                            log.lapsed.is_some(),
                            log.stale(),
                            log.contradicted,
                            !st.at_head(gid) || log.behind_seen(),
                            g.catchup_fence_at.is_some(),
                        )
                    };
                    if moved {
                        continue;
                    }
                    if lapsed {
                        return Err(SendError::LetGo.into());
                    }
                    if stale || contradicted {
                        return match error {
                            Some(error) => Err(error),
                            None => Err(anyhow::anyhow!("the membership service did not answer")),
                        };
                    }
                    if behind || fenced {
                        self.caught_up_with(gid, true).await.map_err(|e| if e.is::<Expired>() { SendError::LetGo.into() } else { e })?;
                        continue;
                    }
                    return Ok(Cleared { log: id, direct: false });
                }
            };
            enum Outcome {
                Cleared(Cleared),
                CatchUp,
                Retry,
            }
            let outcome = {
                let mut st = self.lock();
                if st.group(gid)?.rec.log.0 != id {
                    Outcome::Retry
                } else {
                    match self.evaluate_head_answer(&mut st, &id, asked, answer, false)? {
                        HeadVerdict::VerifiedCurrent => {
                            if st.at_head(gid)
                                && st.group(gid)?.catchup_fence_at.is_none()
                                && !st.log(&id)?.behind_seen()
                            {
                                Outcome::Cleared(Cleared { log: id, direct: true })
                            } else {
                                Outcome::CatchUp
                            }
                        }
                        HeadVerdict::CatchUp | HeadVerdict::ShorterLive => Outcome::CatchUp,
                        HeadVerdict::LapsedOrExpired => return Err(SendError::LetGo.into()),
                    }
                }
            };
            match outcome {
                Outcome::Cleared(cleared) => return Ok(cleared),
                Outcome::Retry => continue,
                Outcome::CatchUp => {
                    self.caught_up_with(gid, true).await.map_err(|e| if e.is::<Expired>() { SendError::LetGo.into() } else { e })?;
                    let cleared = {
                        let st = self.read_state();
                        let g = st.group(gid)?;
                        let cur = g.rec.log.0.clone();
                        let log = st.log(&cur)?;
                        (st.at_head(gid)
                            && g.catchup_fence_at.is_none()
                            && !log.stale()
                            && log.lapsed.is_none()
                            && !log.behind_seen()
                            && !log.contradicted
                            && log.verified.is_some_and(|at| at >= asked))
                        .then_some(Cleared { log: cur, direct: true })
                    };
                    if let Some(cleared) = cleared {
                        return Ok(cleared);
                    }
                }
            }
        }
    }

    /// Warns once of what the service answered that it is not the group's, or runs another minor. Other failures are
    /// retried at the next send or open.
    pub(crate) fn report(&self, error: &anyhow::Error) {
        if (error.is::<WrongDirectory>() || error.is::<Unsupported>()) && self.warned.lock().unwrap().insert(error.to_string()) {
            self.warn(None, error.to_string());
        }
        tracing::debug!("asking the membership service: {error:#}");
    }

    /// Opens any deferred buffered ciphertexts, delivers held records deferred while `!initial_head_checked || !at_log_head`
    /// (Astra R4-1 / R5 High #1), and schedules `Work::Duties` for this group (and any active child subgroups, whose
    /// `desired_carrier_for_adoption` waits for parent `at_log_head == true`) immediately upon reaching verified head.
    fn on_initial_head_checked(&self, st: &mut State, gid: &[u8]) {
        if let Err(err) = self.open_unopened(st, gid) {
            tracing::warn!("opening buffered messages after initial head check failed: {err:#}");
        }
        if let Err(err) = self.deliver_ready(st, gid) {
            tracing::warn!("delivering ready messages after initial head check failed: {err:#}");
        }
        self.work.send(Work::Duties(gid.to_vec())).ok();
        for (child, other) in &st.groups {
            if other.mls.active()
                && other.mls.settings().subgroup.as_ref().is_some_and(|s| s.parent.0 == gid)
            {
                self.work.send(Work::Duties(child.clone())).ok();
            }
        }
    }

    /// Reads a log from its service, through its end, while its group is in its epoch.
    pub(crate) async fn read(&self, id: &[u8]) -> Result<()> {
        self.read_log(id, false).await
    }

    /// Reads a log from its service through its end; when `verify` is true (during `refresh` catch-up), stamps the
    /// in-memory refresh cache on a clean terminal empty page of the group's current log. Always lifts the startup
    /// outbox `/heads` hold on a clean terminal match at head.
    pub(crate) async fn read_log(&self, id: &[u8], verify: bool) -> Result<()> {
        loop {
            let (capability, service, frontier) = {
                let st = self.read_state();
                let Ok(capability) = st.capability(id) else { return Ok(()) };
                let log = st.log(id)?;
                (capability, log.service.clone(), log.frontier(id)?)
            };
            let asked = Instant::now();
            let page = match self.clients.client(&service)?.read(&capability, &frontier).await {
                Ok(page) => page,
                Err(error) => {
                    if let Some(contradiction) = error.downcast_ref::<Contradiction>() {
                        self.contradicted(&mut self.lock(), id, contradiction, "this session");
                    }
                    if matches!(error.downcast_ref::<Refused>(), Some(Refused(lmk_proto::membership::Refusal::Policy)))
                        && self.read_state().log(id).is_ok_and(Log::stale)
                    {
                        let expired = Expired(id.try_into()?);
                        return self.lapse(&mut self.lock(), id).and(Err(expired.into()));
                    }
                    if error.is::<Expired>() {
                        self.lapse(&mut self.lock(), id)?;
                    }
                    return Err(error);
                }
            };
            let more = !page.entries.is_empty();
            let mut st = self.lock();
            let was_stale = st.log(id).is_ok_and(Log::stale);
            if !more && was_stale {
                let expired = Expired(id.try_into()?);
                self.lapse(&mut st, id)?;
                return Err(expired.into());
            }
            if !more && self.check_seen_heads(&mut st, id, asked, &page.head)? {
                continue;
            }
            let (end, head_time, head_hash) = (page.head.length, page.head.time, page.head.hash);
            self.take_entries(&mut st, id, page.after, page.entries, page.head)?;
            let exact_match = !was_stale
                && st.log(id).is_ok_and(|log| log.length() == end)
                && st.hash_at(id, end)? == Some(head_hash);
            if exact_match {
                st.read_as_of(id, head_time)?;
            }
            if !more {
                let current_gid = exact_match.then(|| {
                    st.logs.get(id).and_then(|log| {
                        let gid = &log.group.0;
                        (st.groups.get(gid).is_some_and(|g| g.rec.log.0 == id)
                            && !log.stale()
                            && log.lapsed.is_none()
                            && !log.contradicted
                            && !log.behind_seen())
                        .then(|| gid.clone())
                    })
                }).flatten();
                if let Some(gid) = current_gid {
                    let newly_checked = if verify {
                        st.mark_verified(id, asked)?.is_some()
                    } else {
                        st.mark_initial_head_checked_at(&gid, Some(asked))?
                    };
                    if newly_checked {
                        self.on_initial_head_checked(&mut st, &gid);
                    }
                    self.maybe_clear_verified_catchup(&mut st, &gid);
                }
                return Ok(());
            }
        }
    }

    /// Holds entries of a log that follow position `after` and end at `head`, a head its service signed:
    /// the new ones, if they chain on to this session's copy; a head that contradicts it is reported.
    /// Hands the new ones to the group, while it is the group's current log.
    pub(crate) fn take_entries(&self, st: &mut State, id: &[u8], after: u64, entries: Vec<Bytes>, head: Head) -> Result<()> {
        let (length, group) = {
            let log = st.log(id)?;
            (log.length(), log.group.0.clone())
        };
        let is_current = st.groups.get(&group).is_some_and(|g| g.rec.log.0 == id);
        let fresh = head.length > length;
        // Astra R5 High #1 + Neon R11 M1 + Astra R2/R3: `head` was already authenticated by the membership client;
        // fence the current group in memory AND attempt durable `rec.catchup_fenced = true` BEFORE any fallible
        // `hash_at` read or entry/log write (so entry-only, frontier-only, or read failures still leave the fence
        // persisted on disk across restart). Do NOT let a rec-only save error prevent storing the validated entries
        // and log frontier (so a rec-only failure still leaves `held_to > rec.position` on disk across restart),
        // then propagate `fence_err` before `advance()`.
        let fence_err = if is_current && fresh {
            let _ = st.mark_catchup_in_memory(&group);
            st.persist_dirty_catchup_fence(&group).err()
        } else {
            None
        };
        if after > length {
            return match fence_err {
                Some(err) => Err(err),
                None => Ok(()),
            };
        }
        let mut hashes = vec![st.hash_at(id, after)?.context("a held entry is missing")?];
        for entry in &entries {
            hashes.push(head::next(hashes.last().unwrap(), &entry.0));
        }
        if after + entries.len() as u64 != head.length || *hashes.last().unwrap() != head.hash {
            tracing::debug!("entries that do not end at their head");
            return match fence_err {
                Some(err) => Err(err),
                None => Ok(()),
            };
        }
        let overlap = head.length.min(length);
        if st.hash_at(id, overlap)? != Some(hashes[(overlap - after) as usize]) {
            let ours = st.log(id)?.head.clone().context("a held entry without its head")?;
            self.contradicted(st, id, &Contradiction { ours, theirs: head }, "this session");
            return match fence_err {
                Some(err) => Err(err),
                None => Ok(()),
            };
        }
        let checkpoints: Vec<(u64, Head)> = st
            .log(id)?
            .seen_heads
            .range(..=head.length)
            .map(|(&pos, (h, _))| (pos, h.clone()))
            .collect();
        for (pos, seen) in &checkpoints {
            let hash = if *pos <= length {
                st.hash_at(id, *pos)?
            } else {
                Some(hashes[(*pos - after) as usize])
            };
            if hash != Some(seen.hash) {
                let contradiction = Contradiction { ours: seen.clone(), theirs: head };
                self.contradicted(st, id, &contradiction, "this session");
                return Err(contradiction.into());
            }
        }
        for position in length + 1..=head.length {
            let index = (position - after) as usize;
            st.provider.put(&entry_key(id, position), &[hashes[index].as_slice(), &entries[index - 1].0].concat())?;
        }
        let log = st.logs.get_mut(id).unwrap();
        log.seen_heads.retain(|&pos, _| pos > head.length);
        if head.length >= length {
            log.at = log.at.max(head.time);
        }
        if fresh {
            log.head = Some(head);
        }
        st.save_log(id)?;
        if let Some(err) = fence_err {
            return Err(err);
        }
        let unapplied_idle = is_current
            && st.groups.get(&group).is_some_and(|g| !g.evict.is_waiting())
            && st.held_to(&group).is_ok_and(|h| st.groups[&group].rec.position < h);
        if is_current && (fresh || unapplied_idle) {
            if !fresh {
                st.fence_log_catchup(&group)?;
            }
            self.advance(st, &group)?;
        }
        Ok(())
    }

    /// The service let a log go, as it answered. A group's current log that stays gone for `LAPSE_WAIT`, with no entry
    /// of it brought meanwhile, is left once it is found gone again.
    pub(crate) fn lapse(&self, st: &mut State, id: &[u8]) -> Result<()> {
        let now = crate::now();
        let log = st.logs.get_mut(id).context(NOT_FOLLOWED)?;
        log.verified = None;
        let length = log.length();
        let since = match log.lapsed {
            Some((since, held)) if held == length => since,
            _ => {
                log.lapsed = Some((now, length));
                now
            }
        };
        let group = log.group.0.clone();
        st.save_log(id)?;
        if !st.groups.get(&group).is_some_and(|g| g.rec.log.0 == id) {
            return Ok(());
        }
        if now >= since + LAPSE_WAIT {
            self.work.send(Work::Gone(group)).ok();
        } else if since == now {
            self.work.send(Work::Duties(group)).ok();
        }
        Ok(())
    }
}

impl Inner {
    /// Reports a log that its service showed differently, here and at `there`, unless it reported those two heads of it
    /// already. Also invalidates in-memory refresh verification on `log`.
    pub(crate) fn contradicted(&self, st: &mut State, log: &[u8], contradiction: &Contradiction, there: &str) {
        if let Some(entry) = st.logs.get_mut(log) {
            entry.contradicted = true;
            entry.verified = None;
        }
        let Contradiction { ours, theirs } = contradiction;
        let mut heads = [(ours.length, ours.hash.to_vec()), (theirs.length, theirs.hash.to_vec())];
        heads.sort();
        if !self.contradictions.lock().unwrap().insert((log.to_vec(), heads)) {
            return;
        }
        let text = format!(
            "the membership service showed {there} another version of the group's log: length {} with hash {} here, length {} with hash {} there",
            ours.length,
            hex(&ours.hash),
            theirs.length,
            hex(&theirs.hash)
        );
        let group = st.logs.get(log).map(|l| l.group.0.clone());
        st.warn(group.as_deref(), text);
    }

    /// Shared unbatched `/heads` check matching `logs.rs::refresh`: enforces frontier & `seen_heads` contradiction
    /// checks, lapses expired/stale logs, stamps `read_as_of` + `mark_verified` only on clean non-stale matches, and
    /// calls `read_group` when the log has new entries.
    pub(crate) async fn check_head_for_log(self: &Arc<Self>, gid: &[u8], service: &Service, cap: [u8; 32], log_id: &[u8]) {
        let asked = Instant::now();
        let Ok(client) = self.clients.client(service) else { return };
        let answer = match client.heads(&[cap]).await {
            Ok(mut answers) => answers.pop(),
            Err(err) => {
                self.report(&err);
                return;
            }
        };
        let Some(answer) = answer else { return };
        let should_read = {
            let mut st = self.lock();
            if !st.groups.get(gid).is_some_and(|g| g.mls.active() && g.rec.log.0 == log_id) {
                return;
            }
            match self.evaluate_head_answer(&mut st, log_id, asked, answer, true) {
                Ok(HeadVerdict::CatchUp) => true,
                Ok(HeadVerdict::VerifiedCurrent | HeadVerdict::ShorterLive | HeadVerdict::LapsedOrExpired) | Err(_) => {
                    false
                }
            }
        };
        if should_read {
            let _ = self.read_group(gid).await;
        }
    }

    /// Performs a single unbatched `/heads` check for `gid`, triggering `read_group` if the log has new entries.
    pub(crate) async fn check_group_head_once(self: &Arc<Self>, gid: &[u8]) {
        let info = {
            let st = self.read_state();
            let Some(g) = st.groups.get(gid) else { return };
            if !g.mls.active() {
                return;
            }
            let log_id = g.rec.log.0.clone();
            let service = g.mls.settings().membership;
            let Ok(cap) = st.capability(&log_id) else { return };
            (service, cap, log_id)
        };
        let (service, cap, log_id) = info;
        self.check_head_for_log(gid, &service, cap, &log_id).await;
    }
}
