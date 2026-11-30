//! Store-epoch wipe protocol (`StoreEpochGen`, `GenToken`, `ResetInFlight`), per-watcher cursor tracking
//! (`WatchCursors`), combined post-success completion (`complete_carrier_success`), and unified per-URL re-arming
//! (`State::rearm_for_url`).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use super::breaker::{HydrationResult, StoreEpochAction};
use super::downlink::TagRole;
use super::keys::{cursor_key, store_epoch_key};
use super::uplink::CarrierOp;
use super::{CarrierManager, RECOVERY_REUPLOAD_COOLDOWN_MS, WIPE_REUPLOAD_COOLDOWN_MS};
use crate::{Inner, State, Step, get, now, put};

/// High 32 bits of `StoreEpochGen`: count of store-epoch cursor resets currently in-flight between claiming the
/// reset under `servers.lock()` and completing the cursor reset + `wire_dedup.clear()` inside `inner.lock()`.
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
///
/// Intentional differences preserved verbatim:
/// - Durable cursors: reset to 0 on `StoreEpochWipe`, untouched on `BreakerRecovered`.
/// - `evict_catchup_wait_since` / `pull_current` cooldown: cleared on `BreakerRecovered`, untouched on `StoreEpochWipe`.
/// - Waiting group (`g.waiting`): advances and skips rest on `BreakerRecovered`, continues normally on `StoreEpochWipe`.
/// - `uses_current_url`: required for current-epoch repairs on `BreakerRecovered`, not checked on `StoreEpochWipe`.
/// - Unheld re-upload cooldown: 30 s (`last_wipe_reupload_at`) on `StoreEpochWipe`, 5 min (`last_recovery_reupload_at`) on `BreakerRecovered`.
/// - Intro: reset + enqueue unconditionally on `StoreEpochWipe`; only if `intro_dirty && !intro_in_flight` on `BreakerRecovered`.
/// - Summary: `force_summary_reack` on `StoreEpochWipe`; `maybe_mark_summary_dirty` on `BreakerRecovered`.
/// - `/heads` safety timer: forced to `now_ms` on `StoreEpochWipe`; untouched on `BreakerRecovered`.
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
    pub(super) fn rearm_for_url(&mut self, gid: &[u8], url: &str, why: Rearm, now_ms: u64) -> RearmOutcome {
        let Some(g) = self.groups.get(gid) else {
            return RearmOutcome::NotAffected;
        };
        if !g.mls.active() {
            return RearmOutcome::NotAffected;
        }
        let current = g.mls.epoch();
        let epochs: Vec<(u64, Vec<String>)> = g.epochs.iter().map(|(&ep, ec)| (ep, ec.carrier_urls.clone())).collect();
        let mut uses_url = false;
        for (ep, urls) in epochs {
            if urls.iter().any(|u| u == url) {
                uses_url = true;
                if why == Rearm::StoreEpochWipe {
                    let _ = put(&self.provider, &cursor_key(gid, ep, url), &0u64);
                }
            }
        }
        if !uses_url {
            return RearmOutcome::NotAffected;
        }

        if why == Rearm::BreakerRecovered
            && let Ok(g) = self.group_mut(gid)
        {
            g.evict.clear_catchup();
        }

        if let Ok(g) = self.group_mut(gid)
            && g.rec.pending_epoch_moved.is_some()
            && !g.epoch_moved_in_flight
        {
            g.epoch_moved_retry_step = 0;
            g.epoch_moved_retry_at = None;
            let _ = self.enqueue_pending_epoch_moved(gid);
        }

        match why {
            Rearm::StoreEpochWipe => {
                if !self.at_head(gid) {
                    return RearmOutcome::Rearmed;
                }
                let can_reupload = self.group(gid).ok().is_some_and(|g| {
                    g.last_wipe_reupload_at
                        .get(url)
                        .is_none_or(|&t| now_ms >= t.saturating_add(WIPE_REUPLOAD_COOLDOWN_MS))
                });
                if can_reupload {
                    if let Ok(g) = self.group_mut(gid) {
                        g.last_wipe_reupload_at.insert(url.to_owned(), now_ms);
                    }
                    let _ = self.enqueue_unheld_uploads(gid);
                }
                if let Ok(g) = self.group_mut(gid) {
                    g.intro_retry_step = 0;
                    g.intro_retry_at = None;
                    g.summary_retry_step = 0;
                    g.summary_retry_at = None;
                }
                let _ = self.enqueue_own_intro(gid);
                let _ = self.force_summary_reack(gid, now_ms);
                if let Ok(g) = self.group_mut(gid) {
                    // Force prompt unbatched `/heads` check in case an `EpochMoved` hint was wiped.
                    g.next_heads_check_at = now_ms;
                }
                RearmOutcome::Rearmed
            }
            Rearm::BreakerRecovered => {
                let uses_current_url = self
                    .groups
                    .get(gid)
                    .and_then(|g| g.epochs.get(&current))
                    .is_some_and(|ec| ec.carrier_urls.iter().any(|u| u == url));
                if self.groups.get(gid).is_some_and(|g| g.evict.is_waiting()) {
                    return RearmOutcome::AdvanceWaiting;
                }
                if !uses_current_url || !self.at_head(gid) {
                    return RearmOutcome::Rearmed;
                }
                if let Ok(g) = self.group_mut(gid) {
                    g.summary_retry_step = 0;
                    g.summary_retry_at = None;
                }
                let _ = self.maybe_mark_summary_dirty(gid, now_ms);
                if self.groups.get(gid).is_some_and(|g| g.intro_dirty && !g.intro_in_flight) {
                    if let Ok(g) = self.group_mut(gid) {
                        g.intro_retry_step = 0;
                        g.intro_retry_at = None;
                    }
                    let _ = self.enqueue_own_intro(gid);
                }
                let can_reupload = self.group(gid).ok().is_some_and(|g| {
                    g.last_recovery_reupload_at
                        .get(url)
                        .is_none_or(|&t| now_ms >= t.saturating_add(RECOVERY_REUPLOAD_COOLDOWN_MS))
                });
                if can_reupload {
                    if let Ok(g) = self.group_mut(gid) {
                        g.last_recovery_reupload_at.insert(url.to_owned(), now_ms);
                    }
                    let _ = self.enqueue_unheld_uploads(gid);
                }
                RearmOutcome::Rearmed
            }
        }
    }
}

impl CarrierManager {
    /// Single post-success completion entry point for PUT, WATCH, and PULL: records success in the breaker registry
    /// (hydrating persisted store-epoch if needed) and unconditionally runs store-epoch wipe & breaker-recovery
    /// transitions in order (wipe before recovery).
    pub(super) fn complete_carrier_success(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        url: &str,
        store_epoch: Option<String>,
    ) -> CallCompletion {
        let (recovered, epoch_changed) = self.record_success(inner, url, store_epoch);
        let wiped = self.handle_post_call_transitions(inner, url, recovered, epoch_changed);
        CallCompletion { recovered, wiped }
    }

    /// Records a successful response from `url`. Returns `(recovered_from_open, store_epoch_changed)`.
    pub(super) fn record_success(
        &self,
        inner: &Arc<Inner>,
        url: &str,
        store_epoch: Option<String>,
    ) -> (bool, Option<String>) {
        if self.is_shutdown() {
            return (false, None);
        }
        let outcome = self.registry.record_success(url, store_epoch);
        let epoch_changed = match outcome.epoch_action {
            StoreEpochAction::Unchanged => None,
            StoreEpochAction::Changed(new_ep) => Some(new_ep),
            StoreEpochAction::NeedsHydration(new_ep) => {
                if self.is_shutdown() {
                    return (false, None);
                }
                let persisted = {
                    let mut st = inner.lock();
                    st.quiet = true;
                    get::<String>(&st.provider, &store_epoch_key(url)).ok().flatten()
                };
                match self.registry.finish_hydration(url, persisted, new_ep) {
                    HydrationResult::Unchanged => None,
                    HydrationResult::Changed(ep) => Some(ep),
                    HydrationResult::PersistFirst(ep) => {
                        if self.is_shutdown() {
                            return (false, None);
                        }
                        let mut st = inner.lock();
                        st.quiet = true;
                        let _ = put(&st.provider, &store_epoch_key(url), &ep);
                        return (outcome.recovered, None);
                    }
                }
            }
        };
        (outcome.recovered, epoch_changed)
    }

    /// Runs post-success store-epoch and circuit-recovery transitions; returns `true` iff a store-epoch cursor reset
    /// actually executed (respecting the 10-minute per-URL rate limit).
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

    /// Handles `X-Lmk-Store-Epoch` change (server wipe): rate-limited to at most 1 cursor reset per 10 minutes per
    /// URL to prevent flapping/malicious server amplification. Raises the in-flight bit on `store_epoch_gen` while
    /// holding `servers.lock()`, then resets all durable cursors + clears `wire_dedup` and finishes the generation
    /// transition while holding `inner.lock()` (zero lock-order coupling with `servers`). Returns `true` iff a
    /// reset executed.
    fn on_store_epoch_changed(self: &Arc<Self>, inner: &Arc<Inner>, url: &str, new_epoch: &str) -> bool {
        if self.is_shutdown() {
            return false;
        }
        let now_check = now();
        let Some(reset_guard) = self.registry.try_begin_store_epoch_reset(url, new_epoch, now_check) else {
            tracing::debug!("rate-limiting store-epoch cursor reset for {url} (<= 1 per 10 min)");
            return false;
        };
        tracing::info!("carrier {url} rotated store epoch to {new_epoch}; resetting cursors and repairing unheld items");
        let mut st = inner.lock();
        let now_ms = st.tick();
        let _ = put(&st.provider, &store_epoch_key(url), &new_epoch.to_owned());
        let gids: Vec<Vec<u8>> = st.groups.keys().cloned().collect();
        for gid in gids {
            let _ = st.rearm_for_url(&gid, url, Rearm::StoreEpochWipe, now_ms);
        }
        let _ = st.reenqueue_admission_outbox_for_url(url);
        // Clear `wire_dedup` (leaf lock) and complete the generation transition while still holding `inner.lock()`
        // so concurrent `ingest_pull_page` calls serialize strictly before or after this reset without poisoning dedup.
        self.wire_dedup.lock().unwrap().clear();
        reset_guard.finish(&mut st);
        st.carrier_out.push(CarrierOp::SyncSubscriptions);
        true
    }

    /// Handles `Open -> Closed` circuit breaker recovery: refreshes group carrier health, re-arms failed Summaries,
    /// Intros, EpochMoved hints, committed admissions, and pending joins, runs unheld re-upload sweep (`>= 5m`
    /// cooldown), and resumes any paused `EvictPull`s.
    pub(super) fn on_url_recovered(self: &Arc<Self>, inner: &Arc<Inner>, url: &str) {
        if self.is_shutdown() {
            return;
        }
        self.update_group_health_from_breakers(inner);
        let mut st = inner.lock();
        let now_ms = st.tick();
        let gids: Vec<Vec<u8>> = st.groups.keys().cloned().collect();
        for gid in gids {
            match st.rearm_for_url(&gid, url, Rearm::BreakerRecovered, now_ms) {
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
}
