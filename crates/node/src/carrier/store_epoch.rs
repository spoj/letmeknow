//! Store-epoch wipe protocol (`StoreEpochGen`, `GenToken`, `ResetInFlight`), per-watcher cursor tracking
//! (`WatchCursors` with L1 empty-page skips), post-success completion (`complete_carrier_success`), and
//! unified single-URL re-arming (`State::rearm_for_url`).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use super::breaker::{ClaimedReset, StoreEpochAction};
use super::downlink::TagRole;
use super::keys::{cursor_key, store_epoch_key};
use super::uplink::CarrierOp;
use super::CarrierManager;
use crate::{Inner, State, Step, Work, get, put, rec_key, resolve_savepoint};

/// High 32 bits: count of store-epoch cursor resets currently in flight. Low 32 bits: completed reset count.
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
    /// Samples a [`GenToken`] iff no reset is currently in flight.
    pub(crate) fn token(&self) -> Option<GenToken> {
        let v = self.0.load(Ordering::Acquire);
        ((v & STORE_EPOCH_IN_FLIGHT_MASK) == 0).then_some(GenToken(v))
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

/// RAII guard keeping `STORE_EPOCH_IN_FLIGHT_STEP` raised across the registry -> `inner.lock()` boundary in
/// `execute_store_epoch_reset`, atomically clearing in-flight and incrementing completed generation on drop.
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

/// Per-watcher in-memory cursor state: tracks initial catch-up pulls (`pulled_once`) and in-memory ephemeral cursors
/// (invite tags + L1 empty-page skips on group tags).
#[derive(Default)]
pub(super) struct WatchCursors {
    pulled_once: HashSet<[u8; 32]>,
    ephemeral: HashMap<[u8; 32], u64>,
}

impl WatchCursors {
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

    pub(super) fn reset_tag(&mut self, tag: [u8; 32]) {
        self.ephemeral.insert(tag, 0);
    }

    pub(super) fn take_empty_page_skip(&mut self, tag: &[u8; 32]) -> bool {
        self.ephemeral.remove(tag).is_some()
    }

    pub(super) fn clear_tag(&mut self, tag: &[u8; 32]) {
        self.ephemeral.remove(tag);
    }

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CallCompletion {
    pub(super) recovered: bool,
    pub(super) wiped: bool,
    pub(super) persist_failed: bool,
}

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
        let Some(g) = self.groups.get(gid).filter(|g| g.mls.active()) else {
            return RearmOutcome::NotAffected;
        };
        let current = g.mls.epoch();
        if !g.epochs.values().any(|ec| ec.carrier_url == url) {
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

impl CarrierManager {
    /// Post-success completion for PUT, WATCH, and PULL: updates breaker state, persists first-contact
    /// `store_epoch_key(url)` without bumping `store_epoch_gen` (unless a conflicting epoch arrives), and runs
    /// store-epoch wipe & breaker-recovery transitions (wipe before recovery).
    pub(super) fn complete_carrier_success(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        url: &str,
        store_epoch: Option<String>,
        token: GenToken,
    ) -> CallCompletion {
        if self.is_shutdown() {
            return CallCompletion { recovered: false, wiped: false, persist_failed: false };
        }
        let outcome = self.registry.record_success(url, store_epoch, token);
        let mut persist_failed = false;
        let claimed = match outcome.epoch_action {
            StoreEpochAction::Unchanged => None,
            StoreEpochAction::ResetClaimed(c) => Some(c),
            StoreEpochAction::FirstContact(ep) => {
                let mut st = inner.lock();
                st.quiet = true;
                if !self.store_epoch_gen(url).still(&token) {
                    None
                } else {
                    match get::<String>(&st.provider, &store_epoch_key(url)) {
                        Ok(None) => match put(&st.provider, &store_epoch_key(url), &ep) {
                            Ok(()) => self.registry.commit_first_store_epoch(url, ep, None, token),
                            Err(err) => {
                                tracing::warn!("persisting initial store_epoch for {url} failed: {err:#}");
                                persist_failed = true;
                                None
                            }
                        },
                        Ok(Some(existing)) => self.registry.commit_first_store_epoch(url, ep, Some(existing), token),
                        Err(err) => {
                            tracing::warn!("reading persisted store_epoch for {url} failed: {err:#}");
                            persist_failed = true;
                            None
                        }
                    }
                }
            }
        };

        let wiped = match claimed {
            Some(c) => self.execute_store_epoch_reset(inner, url, c),
            None => false,
        };
        if outcome.recovered {
            self.on_url_recovered(inner, url);
        }
        CallCompletion { recovered: outcome.recovered, wiped, persist_failed }
    }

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

    /// Persists `store_epoch_key(url)` and resets ALL affected durable cursors (plus own `Control::Leave` recovery
    /// records) inside ONE checked SQLite savepoint; rolls back `store_epoch` on SQLite error so the next RPC retries.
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
            let saved_leaves: Vec<_> = affected
                .iter()
                .filter_map(|(gid, _, _)| st.groups.get(gid).map(|g| (gid.clone(), g.rec.leaves.clone())))
                .collect();

            let db_res = {
                let State { provider, groups, .. } = &mut *st;
                match provider.begin_savepoint() {
                    Ok(sp) => {
                        let body = (|| -> anyhow::Result<Vec<Vec<u8>>> {
                            put(provider, &store_epoch_key(url), &new_epoch)?;
                            let mut wake_duties = Vec::new();
                            for (gid, epochs, leave_joined) in &affected {
                                for &ep in epochs {
                                    put(provider, &cursor_key(gid, ep, url), &0u64)?;
                                }
                                if let Some(g) = groups.get_mut(gid)
                                    && let Some(joined) = leave_joined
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
                        let _ = st.rearm_for_url(gid, url, Rearm::StoreEpochWipe, allow_expensive_reenqueue);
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
                .rollback_store_epoch_reset(url, &new_epoch, prev_epoch, prev_reenqueue_at);
            drop(guard);
            return false;
        }
        self.notify_outbox_workers_for_url(url);
        self.notify_terminal_outbox();
        true
    }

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
                    }
                    RearmOutcome::AdvanceWaiting => {
                        self.pull_current.lock().unwrap().cooldowns.remove(&gid);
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
