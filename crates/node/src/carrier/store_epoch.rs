//! Store-epoch wipe protocol (`StoreEpochGen`, `GenToken`, `ResetInFlight`), per-watcher cursor tracking
//! (`WatchCursors` with L1 empty-page skips), combined post-success completion (`complete_carrier_success`), and
//! unified single-URL re-arming (`State::rearm_for_url`).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use super::breaker::{ClaimedReset, HydrationCommit, HydrationGuard, HydrationResult, StoreEpochAction};
use super::downlink::TagRole;
use super::keys::{cursor_key, store_epoch_key};
use super::uplink::CarrierOp;
use super::CarrierManager;
use crate::{Inner, State, Step, Work, get, put, rec_key, resolve_savepoint};

/// High 32 bits of `StoreEpochGen`: count of store-epoch cursor resets currently in-flight between claiming the
/// reset under `servers.lock()` and completing the cursor reset inside `inner.lock()`.
/// Low 32 bits: monotonic count of completed resets.
const STORE_EPOCH_IN_FLIGHT_MASK: u64 = 0xFFFF_FFFF_0000_0000;
const STORE_EPOCH_IN_FLIGHT_STEP: u64 = 1u64 << 32;

/// Packed atomic generation word tracking in-flight and completed store-epoch resets for one carrier URL.
#[derive(Clone, Debug, Default)]
pub(crate) struct StoreEpochGen(Arc<AtomicU64>);

/// Generation snapshot sampled before a network pull when no reset was in flight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GenToken(u64);

#[cfg(test)]
impl GenToken {
    pub(crate) fn test_dummy() -> Self {
        Self(0)
    }
}

impl StoreEpochGen {
    /// Samples a [`GenToken`] iff no reset is currently in flight; returns `None` while a reset is in flight.
    pub(crate) fn token(&self) -> Option<GenToken> {
        let v = self.0.load(Ordering::Acquire);
        if (v & STORE_EPOCH_IN_FLIGHT_MASK) != 0 {
            None
        } else {
            Some(GenToken(v))
        }
    }

    /// Returns `true` iff neither an in-flight reset nor a completed reset has occurred since `token` was sampled.
    pub(crate) fn still(&self, token: &GenToken) -> bool {
        self.0.load(Ordering::Acquire) == token.0
    }

    /// Monotonic count of completed resets (low 32 bits, ignoring in-flight count).
    pub(super) fn completed(&self) -> u32 {
        (self.0.load(Ordering::Acquire) & !STORE_EPOCH_IN_FLIGHT_MASK) as u32
    }

    /// Enters an in-flight reset window; caller must finish the returned [`ResetInFlight`] while holding a [`Step`].
    pub(super) fn begin_reset(&self) -> ResetInFlight {
        self.0.fetch_add(STORE_EPOCH_IN_FLIGHT_STEP, Ordering::AcqRel);
        ResetInFlight { epoch_gen: self.clone() }
    }
}

/// RAII guard keeping `STORE_EPOCH_IN_FLIGHT_STEP` raised across the `servers.lock()` -> `inner.lock()` boundary in
/// `on_store_epoch_changed`, atomically clearing in-flight and incrementing completed generation on drop.
/// Call [`Self::finish`] while holding `&mut Step<'_>` to prove reset completion happens under `Inner::state`.
pub(super) struct ResetInFlight {
    epoch_gen: StoreEpochGen,
}

impl ResetInFlight {
    pub(super) fn finish(self, _witness: &mut Step<'_>) {
        drop(self);
    }
}

impl Drop for ResetInFlight {
    fn drop(&mut self) {
        let mut v = self.epoch_gen.0.load(Ordering::Acquire);
        loop {
            let in_fl = (v >> 32).saturating_sub(1);
            let done = (v as u32).wrapping_add(1);
            let next = (in_fl << 32) | (done as u64);
            match self.epoch_gen.0.compare_exchange_weak(v, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => break,
                Err(cur) => v = cur,
            }
        }
    }
}

/// Per-watcher in-memory cursor state: tracks which tags completed an initial catch-up pull (`pulled_once`) and
/// in-memory ephemeral cursors (invite tags + L1 empty-page skips on group tags).
///
/// **Invariant (L1):** [`Self::reset_tag`] (`insert(tag, 0)`) and [`Self::clear_tag`] /
/// [`Self::take_empty_page_skip`] (`remove(&tag)`) are intentionally distinct because the L1 breaker-recovery probe
/// tests `ephemeral.remove(&tag).is_some()`.
#[derive(Default)]
pub(super) struct WatchCursors {
    pulled_once: HashSet<[u8; 32]>,
    ephemeral: HashMap<[u8; 32], u64>,
}

impl WatchCursors {
    /// F32: discards all initial-pull markers and ephemeral cursors after a store-epoch wipe.
    pub(super) fn on_wipe(&mut self) {
        self.pulled_once.clear();
        self.ephemeral.clear();
    }

    /// L1: on breaker recovery, discards in-memory empty-page skips and initial-pull markers for group tags so they
    /// re-verify from durable cursors while retaining non-group invite cursors.
    pub(super) fn on_breaker_recovery(&mut self, tag_map: &HashMap<[u8; 32], Vec<TagRole>>) {
        self.ephemeral.retain(|t, _| {
            tag_map.get(t).is_some_and(|rs| rs.iter().any(|r| !matches!(r, TagRole::GroupEpoch { .. })))
        });
        self.pulled_once.retain(|t| {
            tag_map.get(t).is_some_and(|rs| rs.iter().any(|r| !matches!(r, TagRole::GroupEpoch { .. })))
        });
    }

    /// Prunes entries for tags no longer in `tag_map`.
    pub(super) fn retain_subscribed(&mut self, tag_map: &HashMap<[u8; 32], Vec<TagRole>>) {
        self.pulled_once.retain(|t| tag_map.contains_key(t));
        self.ephemeral.retain(|t, _| tag_map.contains_key(t));
    }

    pub(super) fn was_pulled(&self, tag: &[u8; 32]) -> bool {
        self.pulled_once.contains(tag)
    }

    pub(super) fn mark_pulled(&mut self, tag: [u8; 32]) {
        self.pulled_once.insert(tag);
    }

    /// Resets `tag`'s ephemeral cursor to `0` (`insert(tag, 0)`), keeping the entry present.
    pub(super) fn reset_tag(&mut self, tag: [u8; 32]) {
        self.ephemeral.insert(tag, 0);
    }

    /// L1 recovery probe: removes `tag`'s ephemeral entry and returns `true` iff one was present.
    pub(super) fn take_empty_page_skip(&mut self, tag: &[u8; 32]) -> bool {
        self.ephemeral.remove(tag).is_some()
    }

    /// Removes any in-memory empty-page skip for `tag` after a non-empty group page committed its durable cursor.
    pub(super) fn clear_tag(&mut self, tag: &[u8; 32]) {
        self.ephemeral.remove(tag);
    }

    /// Monotonically advances `tag`'s ephemeral cursor up to `target` (ignoring implausible `> i64::MAX` values).
    pub(super) fn advance_ephemeral(&mut self, tag: [u8; 32], target: u64) {
        if target <= i64::MAX as u64 {
            let e = self.ephemeral.entry(tag).or_insert(0);
            *e = (*e).max(target);
        }
    }

    pub(super) fn cursor(&self, st: &State, url: &str, tag: [u8; 32], roles: &[TagRole]) -> u64 {
        let mut min_cursor: Option<u64> = None;
        for role in roles {
            let c = match role {
                TagRole::GroupEpoch { gid, epoch, .. } => {
                    let durable = get::<u64>(&st.provider, &cursor_key(gid, *epoch, url))
                        .ok()
                        .flatten()
                        .unwrap_or(0);
                    let skip = self.ephemeral.get(&tag).copied().unwrap_or(0);
                    durable.max(skip)
                }
                TagRole::InviteReq { .. } | TagRole::InviteResp { .. } => self.ephemeral.get(&tag).copied().unwrap_or(0),
            };
            min_cursor = Some(min_cursor.map_or(c, |m| m.min(c)));
        }
        min_cursor.unwrap_or(0)
    }

    #[cfg(test)]
    pub(super) fn ephemeral_for(&self, tag: &[u8; 32]) -> Option<u64> {
        self.ephemeral.get(tag).copied()
    }
}

/// Outcome of recording a successful carrier RPC and running its mandatory post-call transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CallCompletion {
    pub(super) recovered: bool,
    pub(super) wiped: bool,
    /// True iff first-contact store-epoch hydration failed (SQLite error) or was superseded by a concurrent reset;
    /// callers must treat the RPC completion as indeterminate and retry (Astra H4).
    pub(super) hydration_failed: bool,
}

/// Why a carrier URL is being re-armed across active groups.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Rearm {
    StoreEpochWipe,
    BreakerRecovered,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RearmOutcome {
    NotAffected,
    Rearmed,
    AdvanceWaiting,
}

impl State {
    pub(super) fn rearm_for_url(
        &mut self,
        gid: &[u8],
        url: &str,
        why: Rearm,
        allow_expensive_reenqueue: bool,
    ) -> RearmOutcome {
        let Some(g) = self.groups.get(gid) else {
            return RearmOutcome::NotAffected;
        };
        if !g.mls.active() {
            return RearmOutcome::NotAffected;
        }
        let current = g.mls.epoch();
        let uses_url = g.epochs.values().any(|ec| ec.carrier_url == url);
        if !uses_url {
            return RearmOutcome::NotAffected;
        }

        if why == Rearm::BreakerRecovered
            && let Ok(g) = self.group_mut(gid)
        {
            g.evict.clear_catchup_for_url(url);
            g.evict.clear_retry_backoff();
        }

        if allow_expensive_reenqueue
            && let Ok(g) = self.group_mut(gid)
            && g.rec.pending_epoch_moved.is_some()
            && !g.epoch_moved.is_in_flight()
        {
            g.epoch_moved.rearm();
            let _ = self.enqueue_pending_epoch_moved(gid);
        }

        match why {
            Rearm::StoreEpochWipe => {
                let mono_now = self.mono_ms();
                if let Ok(g) = self.group_mut(gid) {
                    // Force prompt unbatched `/heads` check in case an `EpochMoved` hint was wiped,
                    // and invalidate pre-wipe drain and sweep evidence for `url`.
                    g.next_heads_check_at = mono_now;
                    g.evict.invalidate_url(url);
                    let wipe_epochs: Vec<u64> = g
                        .epochs
                        .iter()
                        .filter(|(_, ec)| ec.carrier_url == url)
                        .map(|(&ep, _)| ep)
                        .collect();
                    for ep in wipe_epochs {
                        g.last_pull_started_mono.remove(&ep);
                    }
                }
                if allow_expensive_reenqueue && self.at_head(gid) {
                    if let Ok(g) = self.group_mut(gid) {
                        g.intro.rearm();
                    }
                    let _ = self.enqueue_own_intro(gid);
                }
                RearmOutcome::Rearmed
            }
            Rearm::BreakerRecovered => {
                let uses_current_url = self
                    .groups
                    .get(gid)
                    .and_then(|g| g.epochs.get(&current))
                    .is_some_and(|ec| ec.carrier_url == url);
                if self.groups.get(gid).is_some_and(|g| g.evict.is_waiting()) {
                    return RearmOutcome::AdvanceWaiting;
                }
                if !uses_current_url || !self.at_head(gid) {
                    return RearmOutcome::Rearmed;
                }
                if self.groups.get(gid).is_some_and(|g| g.intro.is_dirty() && !g.intro.is_in_flight()) {
                    if let Ok(g) = self.group_mut(gid) {
                        g.intro.rearm();
                    }
                    let _ = self.enqueue_own_intro(gid);
                }
                RearmOutcome::Rearmed
            }
        }
    }
}

pub(super) enum PersistFirstOutcome {
    Committed,
    ConflictReset(ClaimedReset),
    Failed,
}

impl CarrierManager {
    /// Single post-success completion entry point for PUT, WATCH, and PULL: atomically validates `token` and claims
    /// any store-epoch reset under ONE `servers.lock()` acquisition (zero gap between `Changed(B)` and
    /// `ResetInFlight`), fences first-contact `PersistFirst` hydration under `inner.lock()` + `token`, and runs
    /// store-epoch wipe & breaker-recovery transitions in order (wipe before recovery).
    pub(super) fn complete_carrier_success(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        url: &str,
        store_epoch: Option<String>,
        token: GenToken,
    ) -> CallCompletion {
        self.complete_carrier_success_with_evict(inner, url, store_epoch, token, None)
    }

    /// Variant of [`Self::complete_carrier_success`] for `EvictPull`: records the settled healthy response on
    /// the matching active eviction position strictly BEFORE `on_url_recovered` can advance that position and
    /// apply a timed-out commit (Astra R2 Med #1).
    pub(super) fn complete_carrier_success_with_evict(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        url: &str,
        store_epoch: Option<String>,
        token: GenToken,
        evict_health: Option<(&[u8], u64)>,
    ) -> CallCompletion {
        if self.is_shutdown() {
            return CallCompletion { recovered: false, wiped: false, hydration_failed: false };
        }
        // For already-settled eviction responses, publish registry success and credit `record_healthy_url` on the
        // matching gate inside ONE `Inner::state -> ServerRegistry::servers` critical section so a concurrent
        // poller cannot apply the timed-out commit in between and charge a healthy carrier (Astra R3 H1).
        // Hydration I/O, store-epoch resets, and recovery callbacks all run strictly outside these locks.
        let (outcome, mut credited_settled) = if let Some((evict_gid, evict_pos)) = evict_health {
            #[cfg(test)]
            let success_hook = self.evict_success_fence_hook.lock().unwrap().clone();
            let mut st = inner.lock_state();
            let outcome = self.registry.record_success(url, store_epoch, token);
            let credited = if outcome.settled {
                #[cfg(test)]
                if let Some(hook) = success_hook {
                    hook();
                }
                if let Some(g) = st
                    .groups
                    .get_mut(evict_gid)
                    .filter(|g| g.mls.active() && g.evict.is_waiting_at(evict_pos))
                {
                    g.evict.record_healthy_url(evict_pos, url);
                }
                true
            } else {
                false
            };
            (outcome, credited)
        } else {
            (self.registry.record_success(url, store_epoch, token), false)
        };
        let mut hydration_failed = false;
        let claimed = match outcome.epoch_action {
            StoreEpochAction::Unchanged => None,
            StoreEpochAction::HydrationPending => {
                hydration_failed = true;
                None
            }
            StoreEpochAction::ResetClaimed(c) => Some(c),
            StoreEpochAction::NeedsHydration(guard) => {
                if self.is_shutdown() {
                    drop(guard);
                    return CallCompletion { recovered: false, wiped: false, hydration_failed: false };
                }
                let persisted = {
                    let st = inner.read_state();
                    match get::<String>(&st.provider, &store_epoch_key(url)) {
                        Ok(val) => Some(val),
                        Err(err) => {
                            // Never treat a local SQLite read error as `None` (which would skip wipe detection).
                            tracing::warn!("reading persisted store_epoch for {url} failed: {err:#}");
                            None
                        }
                    }
                };
                match persisted {
                    None => {
                        drop(guard);
                        hydration_failed = true;
                        None
                    }
                    Some(persisted) => {
                        let hyd_res = if let Some((evict_gid, evict_pos)) = evict_health {
                            let mut st = inner.lock_state();
                            let res = self.registry.finish_hydration(guard, persisted, token);
                            if matches!(res, HydrationResult::Unchanged)
                                && let Some(g) = st
                                    .groups
                                    .get_mut(evict_gid)
                                    .filter(|g| g.mls.active() && g.evict.is_waiting_at(evict_pos))
                            {
                                g.evict.record_healthy_url(evict_pos, url);
                                credited_settled = true;
                            }
                            res
                        } else {
                            self.registry.finish_hydration(guard, persisted, token)
                        };
                        match hyd_res {
                            HydrationResult::Unchanged => None,
                            HydrationResult::Superseded => {
                                hydration_failed = true;
                                None
                            }
                            HydrationResult::ResetClaimed(c) => Some(c),
                            HydrationResult::PersistFirst(guard) => {
                                if self.is_shutdown() {
                                    drop(guard);
                                    return CallCompletion {
                                        recovered: false,
                                        wiped: false,
                                        hydration_failed: false,
                                    };
                                }
                                match self.persist_first_store_epoch(inner, url, guard, token, evict_health) {
                                    PersistFirstOutcome::Committed => {
                                        credited_settled = evict_health.is_some();
                                        None
                                    }
                                    PersistFirstOutcome::ConflictReset(c) => Some(c),
                                    PersistFirstOutcome::Failed => {
                                        hydration_failed = true;
                                        None
                                    }
                                }
                            }
                        }
                    }
                }
            }
        };

        let wiped = match claimed {
            Some(c) => self.execute_store_epoch_reset(inner, url, c),
            None => false,
        };
        if !credited_settled
            && !hydration_failed
            && !wiped
            && let Some((evict_gid, evict_pos)) = evict_health
        {
            let mut st = inner.lock_state();
            if self.registry.fence_still_settled(url, &token)
                && let Some(g) = st
                    .groups
                    .get_mut(evict_gid)
                    .filter(|g| g.mls.active() && g.evict.is_waiting_at(evict_pos))
            {
                g.evict.record_healthy_url(evict_pos, url);
            }
        }
        if outcome.recovered {
            self.on_url_recovered(inner, url);
        }
        CallCompletion { recovered: outcome.recovered, wiped, hydration_failed }
    }

    /// Persists the initial `store_epoch_key(url)` to SQLite under `inner.lock()` while holding `HydrationGuard`,
    /// refusing to overwrite a concurrently persisted different epoch (Neon L4) and promoting `Hydrating -> Known`
    /// only after `Step::drop` commits (Astra M2 / Opus L10). If a competing different epoch arrived while
    /// persisting, immediately returns [`PersistFirstOutcome::ConflictReset`] so the caller runs
    /// `execute_store_epoch_reset` right away (Neon M1 / Astra R5 Med #2).
    pub(super) fn persist_first_store_epoch(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        url: &str,
        guard: HydrationGuard,
        token: GenToken,
        evict_health: Option<(&[u8], u64)>,
    ) -> PersistFirstOutcome {
        let ep = guard.epoch().to_owned();
        let epoch_gen = self.store_epoch_gen(url);
        enum FirstWrite {
            Persisted,
            Superseded,
            Failed,
        }
        let write_res = {
            let mut st = inner.lock();
            st.quiet = true;
            if !epoch_gen.still(&token) {
                // A concurrent wipe intervened before we persisted initial store_epoch: do NOT
                // overwrite the newer wipe's store_epoch_key! (Astra H4 + Neon L4)
                FirstWrite::Superseded
            } else {
                match get::<String>(&st.provider, &store_epoch_key(url)) {
                    Ok(Some(existing)) if existing == ep => FirstWrite::Persisted,
                    Ok(Some(_)) => {
                        // A different store_epoch was concurrently written to SQLite: do NOT
                        // overwrite it; drop guard and re-hydrate on the next RPC! (Neon L4)
                        FirstWrite::Superseded
                    }
                    Ok(None) => match put(&st.provider, &store_epoch_key(url), &ep) {
                        Ok(()) => FirstWrite::Persisted,
                        Err(err) => {
                            tracing::warn!("persisting initial store_epoch for {url} failed: {err:#}");
                            FirstWrite::Failed
                        }
                    },
                    Err(err) => {
                        tracing::warn!("checking store_epoch_key before initial persist for {url} failed: {err:#}");
                        FirstWrite::Failed
                    }
                }
            }
        };
        // `Step` has now committed `store_epoch_key(url)` to SQLite; only NOW promote `Hydrating -> Known(ep)`
        // (or immediately claim a wipe reset if a competing epoch arrived during persistence).
        // For eviction pulls, acquire `Inner::state` before `guard.commit()` and credit `record_healthy_url`
        // on `Committed` before releasing `state` so a concurrent poller cannot apply the timed-out commit
        // between settlement and health credit (Astra R4 H1).
        match write_res {
            FirstWrite::Persisted => {
                if let Some((evict_gid, evict_pos)) = evict_health {
                    #[cfg(test)]
                    let success_hook = self.evict_success_fence_hook.lock().unwrap().clone();
                    let mut st = inner.lock_state();
                    match guard.commit() {
                        HydrationCommit::Committed => {
                            #[cfg(test)]
                            if let Some(hook) = success_hook {
                                hook();
                            }
                            if let Some(g) = st
                                .groups
                                .get_mut(evict_gid)
                                .filter(|g| g.mls.active() && g.evict.is_waiting_at(evict_pos))
                            {
                                g.evict.record_healthy_url(evict_pos, url);
                            }
                            PersistFirstOutcome::Committed
                        }
                        HydrationCommit::ConflictReset(c) => PersistFirstOutcome::ConflictReset(c),
                        HydrationCommit::Superseded => PersistFirstOutcome::Failed,
                    }
                } else {
                    match guard.commit() {
                        HydrationCommit::Committed => PersistFirstOutcome::Committed,
                        HydrationCommit::ConflictReset(c) => PersistFirstOutcome::ConflictReset(c),
                        HydrationCommit::Superseded => PersistFirstOutcome::Failed,
                    }
                }
            }
            FirstWrite::Superseded | FirstWrite::Failed => {
                drop(guard);
                PersistFirstOutcome::Failed
            }
        }
    }

    /// Test-only direct trigger for a store-epoch wipe reset (production RPC paths claim the reset atomically inside
    /// `ServerRegistry::record_success` / `finish_hydration` and invoke `execute_store_epoch_reset`).
    #[cfg(test)]
    pub(super) fn on_store_epoch_changed(self: &Arc<Self>, inner: &Arc<Inner>, url: &str, new_epoch: &str) -> bool {
        if self.is_shutdown() {
            return false;
        }
        let Some(claimed) = self.registry.try_begin_store_epoch_reset(url, new_epoch) else {
            return false;
        };
        self.execute_store_epoch_reset(inner, url, claimed)
    }

    /// Executes an already-claimed store-epoch wipe reset (`reset_guard` is already active in `StoreEpochGen`):
    /// persists `store_epoch_key(url)` and resets ALL affected durable cursors (plus own `Control::Leave` recovery
    /// records) inside ONE checked SQLite savepoint; rolls back `last_store_epoch` on SQLite error so the next RPC
    /// retries cleanly.
    pub(super) fn execute_store_epoch_reset(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        url: &str,
        claimed: ClaimedReset,
    ) -> bool {
        let ClaimedReset {
            reset_guard,
            new_epoch,
            allow_expensive_reenqueue,
            prev_epoch,
            prev_reenqueue_at,
        } = claimed;
        if self.is_shutdown() {
            self.registry
                .rollback_store_epoch_reset(url, &new_epoch, prev_epoch, prev_reenqueue_at);
            drop(reset_guard);
            return false;
        }
        tracing::info!(
            "carrier {url} rotated store epoch to {new_epoch}; resetting cursors (reenqueue={allow_expensive_reenqueue})"
        );
        let failed_guard = {
            let mut st = inner.lock();
            let me = st.me().to_vec();
            let affected: Vec<(Vec<u8>, Vec<u64>, Option<u64>)> = st
                .groups
                .iter()
                .filter_map(|(gid, g)| {
                    if !g.mls.active() {
                        return None;
                    }
                    let epochs: Vec<u64> = g
                        .epochs
                        .iter()
                        .filter(|(_, ec)| ec.carrier_url == url)
                        .map(|(&ep, _)| ep)
                        .collect();
                    if epochs.is_empty() {
                        return None;
                    }
                    let leave_joined = if allow_expensive_reenqueue && g.rec.leaving && g.mls.members().len() > 1 {
                        g.mls.joined(&me)
                    } else {
                        None
                    };
                    Some((gid.clone(), epochs, leave_joined))
                })
                .collect();
            let saved_recs: Vec<_> = affected
                .iter()
                .filter_map(|(gid, _, _)| {
                    st.groups
                        .get(gid)
                        .map(|g| (gid.clone(), g.rec.leaves.clone(), g.rec.authors.clone()))
                })
                .collect();

            let db_res = {
                let State { provider, groups, .. } = &mut *st;
                let sp = provider.begin_savepoint();
                match sp {
                    Ok(sp) => {
                        let body = (|| -> anyhow::Result<Vec<Vec<u8>>> {
                            put(provider, &store_epoch_key(url), &new_epoch)?;
                            let mut wake_duties = Vec::new();
                            for (gid, epochs, leave_joined) in &affected {
                                for &ep in epochs {
                                    put(provider, &cursor_key(gid, ep, url), &0u64)?;
                                }
                                if let Some(g) = groups.get_mut(gid) {
                                    let mut rec_dirty = false;
                                    // Unified carrier wipe reset (Astra H4 + Opus L6): clear every author's
                                    // `overflow_retry_cursor` for epochs hosted on `url` atomically with `cursor_key = 0`
                                    // so a replacement store with lower item IDs is never declared drained prematurely.
                                    for author in &mut g.rec.authors {
                                        for &ep in epochs {
                                            if author.overflow_retry_cursor.remove(&ep).is_some() {
                                                author.overflow_gen = author.overflow_gen.wrapping_add(1);
                                                rec_dirty = true;
                                            }
                                        }
                                    }
                                    if let Some(joined) = leave_joined {
                                        let before = g.rec.leaves.len();
                                        g.rec.leaves.retain(|(by, at, _, _)| !(by.0 == me && *at == *joined));
                                        if g.rec.leaves.len() != before {
                                            rec_dirty = true;
                                        }
                                        wake_duties.push(gid.clone());
                                    }
                                    if rec_dirty {
                                        put(provider, &rec_key(gid), &g.rec)?;
                                    }
                                }
                            }
                            Ok(wake_duties)
                        })();
                        resolve_savepoint(sp, "store-epoch cursor reset", body)
                    }
                    Err(err) => Err(err),
                }
            };

            match db_res {
                Ok(wake_duties) => {
                    for (gid, _, _) in &affected {
                        let _ = st.rearm_for_url(gid, url, Rearm::StoreEpochWipe, allow_expensive_reenqueue);
                    }
                    // Drop any queued pre-wipe `PendingTargetedPull` targeting `url` so stale numeric cursors
                    // from the wiped store are never dispatched against the replacement store (Astra H4).
                    {
                        let mut tp = self.targeted_pulls.lock().unwrap();
                        for slot in tp.in_flight.values_mut() {
                            if slot.as_ref().is_some_and(|p| p.carrier_url == url) {
                                *slot = None;
                            }
                        }
                        for (gid, epochs, _) in &affected {
                            for &ep in epochs {
                                tp.cooldowns.remove(&(gid.clone(), ep));
                            }
                        }
                    }
                    for gid in wake_duties {
                        inner.work.send(Work::Duties(gid)).ok();
                    }
                    if allow_expensive_reenqueue {
                        let _ = st.reenqueue_admission_outbox_for_url(url);
                    }
                    reset_guard.finish(&mut st);
                    st.carrier_out.push(CarrierOp::SyncSubscriptions);
                    None
                }
                Err(err) => {
                    for (gid, leaves, authors) in saved_recs {
                        if let Some(g) = st.groups.get_mut(&gid) {
                            g.rec.leaves = leaves;
                            g.rec.authors = authors;
                        }
                    }
                    tracing::warn!("store-epoch reset savepoint for {url} failed; will retry on next RPC: {err:#}");
                    Some(reset_guard)
                }
            }
        };
        if let Some(guard) = failed_guard {
            self.registry
                .rollback_store_epoch_reset(url, &new_epoch, prev_epoch, prev_reenqueue_at);
            drop(guard);
            return false;
        }
        self.notify_outbox_workers_for_url(url);
        self.notify_terminal_outbox();
        true
    }

    /// Handles `Open -> Closed` circuit breaker recovery for `url`: refreshes group carrier health, wakes outbox
    /// workers, re-arms failed Intros, EpochMoved hints, committed admissions, and pending joins, and resumes any
    /// paused `EvictPull`s.
    pub(super) fn on_url_recovered(self: &Arc<Self>, inner: &Arc<Inner>, url: &str) {
        if self.is_shutdown() {
            return;
        }
        self.update_group_health_from_breakers(inner);
        {
            let mut st = inner.lock();
            let gids: Vec<Vec<u8>> = st.groups.keys().cloned().collect();
            for gid in gids {
                match st.rearm_for_url(&gid, url, Rearm::BreakerRecovered, true) {
                    RearmOutcome::NotAffected => {}
                    RearmOutcome::Rearmed => {
                        self.pull_current.lock().unwrap().cooldowns.remove(&gid);
                        self.targeted_pulls.lock().unwrap().cooldowns.retain(|(g, _), _| g != &gid);
                    }
                    RearmOutcome::AdvanceWaiting => {
                        self.pull_current.lock().unwrap().cooldowns.remove(&gid);
                        self.targeted_pulls.lock().unwrap().cooldowns.retain(|(g, _), _| g != &gid);
                        let _ = inner.advance_and_follow(&mut st, &gid);
                    }
                }
            }
            let _ = st.reenqueue_admission_outbox_for_url(url);
        }
        self.notify_outbox_workers_for_url(url);
        self.notify_terminal_outbox();
    }
}
