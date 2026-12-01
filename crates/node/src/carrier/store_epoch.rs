//! Store-epoch wipe protocol (`StoreEpochGen`, `GenToken`, `ResetInFlight`), per-watcher cursor tracking
//! (`WatchCursors` with L1 empty-page skips), combined post-success completion (`complete_carrier_success`), and
//! unified single-URL re-arming (`State::rearm_for_url`).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use super::breaker::{HydrationResult, StoreEpochAction};
use super::downlink::TagRole;
use super::keys::{cursor_key, store_epoch_key};
use super::uplink::CarrierOp;
use super::CarrierManager;
use crate::{Inner, State, Step, Work, get, now, put, rec_key, resolve_savepoint};

/// High 32 bits of `StoreEpochGen`: count of store-epoch cursor resets currently in-flight between claiming the
/// reset under `servers.lock()` and completing the cursor reset inside `inner.lock()`.
/// Low 32 bits: monotonic count of completed resets.
const STORE_EPOCH_IN_FLIGHT_MASK: u64 = 0xFFFF_FFFF_0000_0000;
const STORE_EPOCH_IN_FLIGHT_STEP: u64 = 1u64 << 32;

/// Packed atomic generation word tracking in-flight and completed store-epoch resets for one carrier URL.
#[derive(Clone, Debug, Default)]
pub(super) struct StoreEpochGen(Arc<AtomicU64>);

/// Generation snapshot sampled before a network pull when no reset was in flight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct GenToken(u64);

impl StoreEpochGen {
    /// Samples a [`GenToken`] iff no reset is currently in flight; returns `None` while a reset is in flight.
    pub(super) fn token(&self) -> Option<GenToken> {
        let v = self.0.load(Ordering::Acquire);
        if (v & STORE_EPOCH_IN_FLIGHT_MASK) != 0 {
            None
        } else {
            Some(GenToken(v))
        }
    }

    /// Returns `true` iff neither an in-flight reset nor a completed reset has occurred since `token` was sampled.
    pub(super) fn still(&self, token: &GenToken) -> bool {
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
        now_ms: u64,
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
                if let Ok(g) = self.group_mut(gid) {
                    // Force prompt unbatched `/heads` check in case an `EpochMoved` hint was wiped,
                    // and invalidate pre-wipe drain and sweep evidence for `url`.
                    g.next_heads_check_at = now_ms;
                    g.evict.invalidate_url(url);
                    let wipe_epochs: Vec<u64> = g
                        .epochs
                        .iter()
                        .filter(|(_, ec)| ec.carrier_url == url)
                        .map(|(&ep, _)| ep)
                        .collect();
                    for ep in wipe_epochs {
                        g.last_pull_started_at.remove(&ep);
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

impl CarrierManager {
    /// Single post-success completion entry point for PUT, WATCH, and PULL: records success in the breaker registry
    /// (hydrating persisted store-epoch if needed, fenced against `token` so stale pre-wipe ACKs cannot revert
    /// `last_store_epoch` backwards) and unconditionally runs store-epoch wipe & breaker-recovery transitions in order
    /// (wipe before recovery).
    pub(super) fn complete_carrier_success(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        url: &str,
        store_epoch: Option<String>,
        token: Option<GenToken>,
    ) -> CallCompletion {
        let (recovered, epoch_changed) = self.record_success(inner, url, store_epoch, token);
        let wiped = self.handle_post_call_transitions(inner, url, recovered, epoch_changed);
        CallCompletion { recovered, wiped }
    }

    /// Records a successful response from `url`. Returns `(recovered_from_open, store_epoch_changed)`.
    pub(super) fn record_success(
        &self,
        inner: &Arc<Inner>,
        url: &str,
        store_epoch: Option<String>,
        token: Option<GenToken>,
    ) -> (bool, Option<String>) {
        if self.is_shutdown() {
            return (false, None);
        }
        let outcome = self.registry.record_success(url, store_epoch, token);
        let epoch_changed = match outcome.epoch_action {
            StoreEpochAction::Unchanged => None,
            StoreEpochAction::Changed(new_ep) => Some(new_ep),
            StoreEpochAction::NeedsHydration(new_ep) => {
                if self.is_shutdown() {
                    return (false, None);
                }
                let persisted = {
                    let st = inner.read_state();
                    match get::<String>(&st.provider, &store_epoch_key(url)) {
                        Ok(val) => val,
                        Err(err) => {
                            // Never treat a local SQLite read error as `None` (which would skip wipe detection).
                            tracing::warn!("reading persisted store_epoch for {url} failed: {err:#}");
                            return (outcome.recovered, None);
                        }
                    }
                };
                match self.registry.finish_hydration(url, persisted, new_ep) {
                    HydrationResult::Unchanged => None,
                    HydrationResult::Changed(ep) => Some(ep),
                    HydrationResult::PersistFirst(ep) => {
                        if self.is_shutdown() {
                            return (false, None);
                        }
                        let persisted_ok = {
                            let mut st = inner.lock();
                            st.quiet = true;
                            match put(&st.provider, &store_epoch_key(url), &ep) {
                                Ok(()) => true,
                                Err(err) => {
                                    tracing::warn!("persisting initial store_epoch for {url} failed: {err:#}");
                                    false
                                }
                            }
                        };
                        if !persisted_ok {
                            self.registry.rollback_first_hydration(url, &ep);
                        }
                        return (outcome.recovered, None);
                    }
                }
            }
        };
        (outcome.recovered, epoch_changed)
    }

    /// Runs post-success store-epoch and circuit-recovery transitions; returns `true` iff a store-epoch cursor reset
    /// actually executed.
    pub(super) fn handle_post_call_transitions(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        url: &str,
        recovered: bool,
        epoch_changed: Option<String>,
    ) -> bool {
        if self.is_shutdown() {
            return false;
        }
        let wiped = match epoch_changed {
            Some(new_ep) => self.on_store_epoch_changed(inner, url, &new_ep),
            None => false,
        };
        if recovered {
            self.on_url_recovered(inner, url);
        }
        wiped
    }

    /// Handles `X-Lmk-Store-Epoch` change (server wipe): NEVER rate-limits cursor reset itself; rate-limits ONLY
    /// expensive re-enqueue (`Intro`, `pending_epoch_moved`, `PendingAdmission`, `PendingJoin`, `Control::Leave`,
    /// <= 1 per 10 min per URL). Persists `store_epoch_key(url)` and resets ALL affected durable cursors (plus own
    /// `Control::Leave` recovery records) inside ONE checked SQLite savepoint; rolls back `last_store_epoch` on error
    /// so the next RPC retries cleanly.
    pub(super) fn on_store_epoch_changed(self: &Arc<Self>, inner: &Arc<Inner>, url: &str, new_epoch: &str) -> bool {
        if self.is_shutdown() {
            return false;
        }
        let now_check = now();
        let Some((reset_guard, allow_expensive_reenqueue, prev_epoch, prev_reenqueue_at)) =
            self.registry.try_begin_store_epoch_reset(url, new_epoch, now_check)
        else {
            return false;
        };
        tracing::info!(
            "carrier {url} rotated store epoch to {new_epoch}; resetting cursors (reenqueue={allow_expensive_reenqueue})"
        );
        let failed_guard = {
            let mut st = inner.lock();
            let now_ms = st.tick();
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
            let saved_leaves: Vec<_> = affected
                .iter()
                .filter(|(_, _, lj)| lj.is_some())
                .filter_map(|(gid, _, _)| st.groups.get(gid).map(|g| (gid.clone(), g.rec.leaves.clone())))
                .collect();

            let db_res = {
                let State { provider, groups, .. } = &mut *st;
                let sp = provider.begin_savepoint();
                match sp {
                    Ok(sp) => {
                        let body = (|| -> anyhow::Result<Vec<Vec<u8>>> {
                            put(provider, &store_epoch_key(url), &new_epoch.to_owned())?;
                            let mut wake_duties = Vec::new();
                            for (gid, epochs, leave_joined) in &affected {
                                for &ep in epochs {
                                    put(provider, &cursor_key(gid, ep, url), &0u64)?;
                                }
                                if let Some(joined) = leave_joined
                                    && let Some(g) = groups.get_mut(gid)
                                {
                                    let before = g.rec.leaves.len();
                                    g.rec.leaves.retain(|(by, at, _, _)| !(by.0 == me && *at == *joined));
                                    if g.rec.leaves.len() != before {
                                        put(provider, &rec_key(gid), &g.rec)?;
                                    }
                                    wake_duties.push(gid.clone());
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
                        let _ = st.rearm_for_url(gid, url, Rearm::StoreEpochWipe, allow_expensive_reenqueue, now_ms);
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
                    for (gid, leaves) in saved_leaves {
                        if let Some(g) = st.groups.get_mut(&gid) {
                            g.rec.leaves = leaves;
                        }
                    }
                    tracing::warn!("store-epoch reset savepoint for {url} failed; will retry on next RPC: {err:#}");
                    Some(reset_guard)
                }
            }
        };
        if let Some(guard) = failed_guard {
            self.registry
                .rollback_store_epoch_reset(url, new_epoch, prev_epoch, prev_reenqueue_at);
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
            let now_ms = st.tick();
            let gids: Vec<Vec<u8>> = st.groups.keys().cloned().collect();
            for gid in gids {
                match st.rearm_for_url(&gid, url, Rearm::BreakerRecovered, true, now_ms) {
                    RearmOutcome::NotAffected => {}
                    RearmOutcome::Rearmed => {
                        self.pull_current.lock().unwrap().cooldowns.remove(&gid);
                    }
                    RearmOutcome::AdvanceWaiting => {
                        self.pull_current.lock().unwrap().cooldowns.remove(&gid);
                        let _ = inner.advance(&mut st, &gid);
                    }
                }
            }
            let _ = st.reenqueue_admission_outbox_for_url(url);
        }
        self.notify_outbox_workers_for_url(url);
        self.notify_terminal_outbox();
    }
}
