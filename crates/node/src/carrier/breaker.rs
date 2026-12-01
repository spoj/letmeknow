//! Per-URL circuit breaker (`Breaker`), RAII half-open probe guard (`AttemptGuard`), and `ServerRegistry`.
//!
//! **Lock-order invariant (structural):** This module NEVER imports `Inner`, `State`, or `Step`, and NEVER
//! acquires `Inner::state`. Every method releases `ServerRegistry::servers` before returning, making a
//! `servers -> Inner::state` ABBA deadlock structurally impossible.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use lmk_carrier::CarrierError;

use super::store_epoch::{GenToken, ResetInFlight, StoreEpochGen};
use super::{CB_BACKOFF_MS, CB_FAILURE_THRESHOLD, STORE_EPOCH_REENQUEUE_COOLDOWN_MS, jitter_ms, url_seed};
use crate::now;

#[derive(Clone, Debug)]
pub(super) enum Breaker {
    Closed { failures: u32 },
    Open { trips: u32, opened_at: u64, probe_at: u64 },
    HalfOpen { trips: u32, opened_at: u64, probe_id: u64 },
}

impl Default for Breaker {
    fn default() -> Self {
        Breaker::Closed { failures: 0 }
    }
}

/// Explicit store-epoch hydration state machine for one carrier URL (Astra M2 / Opus L10 / Astra R4-5 / Neon M1).
///
/// Atomically claims hydration on the first observation from `Unhydrated` (BEFORE reading SQLite), holds the
/// state across both SQLite read and first-contact `PersistFirst` persistence behind [`HydrationGuard`], and
/// captures `conflict_ep = Some(new_ep)` whenever a concurrent observer reports a different epoch while hydration
/// is in flight so finishing hydration immediately claims `ResetInFlight` for `new_ep` (bumping `store_epoch_gen`
/// and fencing every concurrent pre-wipe PUT, `EvictPull`, and delayed `507 Tag`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
enum StoreEpochState {
    #[default]
    Unhydrated,
    /// Hydration (SQLite lookup and optional first-contact `PersistFirst` write) is currently in flight, owned
    /// by [`HydrationGuard`] with `claim_id`.
    Hydrating {
        claim_id: u64,
        observed_ep: String,
        conflict_ep: Option<String>,
    },
    /// Store epoch `ep` is durably persisted in SQLite (or a wipe reset to `ep` has been claimed under `ResetInFlight`).
    Known(String),
}

impl StoreEpochState {
    fn as_known(&self) -> Option<&str> {
        match self {
            StoreEpochState::Known(ep) => Some(ep.as_str()),
            StoreEpochState::Unhydrated | StoreEpochState::Hydrating { .. } => None,
        }
    }
}

#[derive(Debug, Default)]
struct ServerState {
    breaker: Breaker,
    rate_limited_until: u64,
    breaker_recovery_gen: u64,
    store_epoch: StoreEpochState,
    /// Rate limit ONLY for expensive post-wipe re-enqueue (Intro, EpochMoved, Admission, Join), NEVER cursor reset.
    last_store_epoch_reenqueue_at: Option<u64>,
    store_epoch_gen: StoreEpochGen,
}

/// RAII guard for a carrier RPC attempt: if the caller acquired a `HalfOpen` probe slot (`probe_id = Some(id)`) and
/// exits (cancel, panic, `get_carrier` error, or `sub_notify` break) without calling `record_success` or
/// `record_error`, `Drop` reverts that exact `HalfOpen` probe back to `Breaker::Open`. Zero locking on `Closed` paths.
pub(super) struct AttemptGuard {
    registry: Arc<ServerRegistry>,
    url: String,
    pub(super) probe_id: Option<u64>,
}

impl Drop for AttemptGuard {
    fn drop(&mut self) {
        let Some(my_id) = self.probe_id else {
            return;
        };
        if let Ok(mut servers) = self.registry.servers.lock()
            && let Some(st) = servers.get_mut(&self.url)
            && let Breaker::HalfOpen { trips, opened_at, probe_id } = st.breaker
            && probe_id == my_id
        {
            st.breaker = Breaker::Open {
                trips,
                opened_at,
                probe_at: st.rate_limited_until.max(now()),
            };
        }
    }
}

/// RAII guard owning an in-flight hydration claim (`StoreEpochState::Hydrating`, Astra M2 / Opus L10 / R4-5).
/// - Acquired atomically inside [`ServerRegistry::record_success`] on the first observation from `Unhydrated`.
/// - Passed into [`ServerRegistry::finish_hydration`] after reading SQLite; if first-contact persistence is
///   required, returned inside [`HydrationResult::PersistFirst`] until `Step::drop` commits `store_epoch_key(url)`.
/// - Calling [`Self::commit`] after first-contact SQLite persistence promotes `Hydrating -> Known(epoch)` and
///   returns `true` iff no competing different epoch was observed while hydration was in flight.
/// - Dropping an unresolved guard rolls back `Hydrating -> Unhydrated`.
pub(super) struct HydrationGuard {
    registry: Arc<ServerRegistry>,
    url: String,
    claim_id: u64,
    epoch: String,
    resolved: bool,
}

/// Outcome of [`HydrationGuard::commit`] after first-contact `store_epoch_key(url)` committed to SQLite.
pub(super) enum HydrationCommit {
    Committed,
    ConflictReset(ClaimedReset),
    Superseded,
}

impl HydrationGuard {
    pub(super) fn epoch(&self) -> &str {
        &self.epoch
    }

    /// Promotes `Hydrating -> Known(self.epoch)` after `store_epoch_key(url)` committed to SQLite.
    /// If a conflicting different epoch arrived while hydration was in flight, immediately claims a wipe reset
    /// to that epoch under `servers.lock()` (raising `ResetInFlight` and invalidating all pre-wipe tokens).
    pub(super) fn commit(mut self, now_ms: u64) -> HydrationCommit {
        self.resolved = true;
        if let Ok(mut servers) = self.registry.servers.lock()
            && let Some(st) = servers.get_mut(&self.url)
            && let StoreEpochState::Hydrating { claim_id, conflict_ep, .. } = &mut st.store_epoch
            && *claim_id == self.claim_id
        {
            let conflict = conflict_ep.take();
            st.store_epoch = StoreEpochState::Known(self.epoch.clone());
            return match conflict {
                Some(next_ep) => HydrationCommit::ConflictReset(st.claim_reset(next_ep, now_ms)),
                None => HydrationCommit::Committed,
            };
        }
        HydrationCommit::Superseded
    }
}

impl Drop for HydrationGuard {
    fn drop(&mut self) {
        if self.resolved {
            return;
        }
        if let Ok(mut servers) = self.registry.servers.lock()
            && let Some(st) = servers.get_mut(&self.url)
            && let StoreEpochState::Hydrating { claim_id, .. } = &mut st.store_epoch
            && *claim_id == self.claim_id
        {
            st.store_epoch = StoreEpochState::Unhydrated;
            // Astra R6 M1: ALWAYS bump `store_epoch_gen` when aborting a hydration claim (even before any
            // competing tagged response arrived), invalidating all pre-abort tokens (`tok = 0`) so a delayed
            // old-epoch PUT or `507 Tag` cannot slip past an aborted replacement-store observation.
            drop(st.store_epoch_gen.begin_reset());
        }
    }
}

pub(super) struct ClaimedReset {
    pub(super) reset_guard: ResetInFlight,
    pub(super) new_epoch: String,
    pub(super) allow_expensive_reenqueue: bool,
    pub(super) prev_epoch: Option<String>,
    pub(super) prev_reenqueue_at: Option<u64>,
}

impl ServerState {
    fn claim_reset(&mut self, new_epoch: String, now_ms: u64) -> ClaimedReset {
        let prev_epoch = self.store_epoch.as_known().map(str::to_owned);
        self.store_epoch = StoreEpochState::Known(new_epoch.clone());
        let prev_reenqueue_at = self.last_store_epoch_reenqueue_at;
        let allow_expensive_reenqueue = self
            .last_store_epoch_reenqueue_at
            .is_none_or(|t| now_ms >= t.saturating_add(STORE_EPOCH_REENQUEUE_COOLDOWN_MS));
        if allow_expensive_reenqueue {
            self.last_store_epoch_reenqueue_at = Some(now_ms);
        }
        // Mark reset in-flight BEFORE releasing `servers.lock()` so no concurrent PUT or pull can observe
        // `Known(new_epoch)` or pass `store_epoch_gen.still(&tok)` before `inner.lock()` runs.
        ClaimedReset {
            reset_guard: self.store_epoch_gen.begin_reset(),
            new_epoch,
            allow_expensive_reenqueue,
            prev_epoch,
            prev_reenqueue_at,
        }
    }
}

pub(super) enum StoreEpochAction {
    Unchanged,
    NeedsHydration(HydrationGuard),
    /// Another task is currently hydrating `url` (reading SQLite or persisting first-contact `store_epoch_key`):
    /// caller must NOT commit cursors or retire outbox rows yet (treat as `hydration_failed = true` and retry).
    HydrationPending,
    ResetClaimed(ClaimedReset),
}

pub(super) struct SuccessOutcome {
    pub(super) recovered: bool,
    pub(super) epoch_action: StoreEpochAction,
}

pub(super) enum HydrationResult {
    Unchanged,
    Superseded,
    ResetClaimed(ClaimedReset),
    PersistFirst(HydrationGuard),
}

#[derive(Default)]
pub(super) struct ServerRegistry {
    servers: Mutex<HashMap<String, ServerState>>,
    next_probe_id: AtomicU64,
    next_hydration_id: AtomicU64,
}

impl ServerRegistry {
    /// Acquires an RAII [`AttemptGuard`] iff `url` is currently usable (`Closed`, or the single caller transitioning
    /// `Open -> HalfOpen` once `probe_at` arrives). Concurrent callers while `HalfOpen` wait until the single probe
    /// resolves or its `AttemptGuard` drops.
    pub(super) fn try_acquire_attempt(self: &Arc<Self>, url: &str, now_ms: u64) -> Option<AttemptGuard> {
        let mut servers = self.servers.lock().unwrap();
        let st = servers.entry(url.to_owned()).or_default();
        if now_ms < st.rate_limited_until {
            return None;
        }
        let probe_id = match st.breaker {
            Breaker::Closed { .. } => None,
            Breaker::HalfOpen { .. } => return None,
            Breaker::Open { trips, opened_at, probe_at } => {
                if now_ms >= probe_at {
                    let id = self.next_probe_id.fetch_add(1, Ordering::Relaxed) + 1;
                    st.breaker = Breaker::HalfOpen { trips, opened_at, probe_id: id };
                    Some(id)
                } else {
                    return None;
                }
            }
        };
        Some(AttemptGuard { registry: self.clone(), url: url.to_owned(), probe_id })
    }

    pub(super) fn store_epoch_gen(&self, url: &str) -> StoreEpochGen {
        self.servers.lock().unwrap().entry(url.to_owned()).or_default().store_epoch_gen.clone()
    }

    /// Returns `true` iff `url`'s `store_epoch_gen` still matches `token` (no reset in flight or completed,
    /// including aborted-hydration bumps) AND `url` is not currently in `StoreEpochState::Hydrating { .. }`
    /// (atomically under `servers.lock()`).
    /// - Rejects pre-abort tokens (invalidated by `HydrationGuard::drop`) and any concurrent headerless ACK or
    ///   `507 Tag` while `Hydrating` or `ResetInFlight` (Astra R6+R7 M1).
    /// - Allows a fresh settled token on a genuinely headerless carrier (`Unhydrated`, no hydration or reset in
    ///   flight) so a full old-epoch tag can fail its `507 Tag` row instead of stranding new-epoch uploads
    ///   (Astra R7 M2 / Opus R7 L1).
    pub(super) fn fence_still_settled(&self, url: &str, token: &GenToken) -> bool {
        let servers = self.servers.lock().unwrap();
        let Some(st) = servers.get(url) else {
            return false;
        };
        st.store_epoch_gen.still(token) && !matches!(st.store_epoch, StoreEpochState::Hydrating { .. })
    }

    pub(super) fn breaker_recovery_gen(&self, url: &str) -> u64 {
        self.servers.lock().unwrap().get(url).map_or(0, |st| st.breaker_recovery_gen)
    }

    /// Read-only check whether `url` is currently backed off (rate-limited, `Open`, or `HalfOpen`) without mutating
    /// circuit-breaker state.
    pub(super) fn is_backed_off(&self, url: &str, now_ms: u64) -> bool {
        let servers = self.servers.lock().unwrap();
        let Some(st) = servers.get(url) else { return false };
        if now_ms < st.rate_limited_until {
            return true;
        }
        matches!(st.breaker, Breaker::Open { .. } | Breaker::HalfOpen { .. })
    }

    pub(super) fn is_open(&self, url: &str) -> bool {
        let servers = self.servers.lock().unwrap();
        matches!(servers.get(url).map(|s| &s.breaker), Some(Breaker::Open { .. }))
    }

    /// Timestamp (ms) when `url`'s circuit breaker entered `Open` (preserved through `HalfOpen` probes).
    pub(super) fn open_since(&self, url: &str) -> Option<u64> {
        let servers = self.servers.lock().unwrap();
        match servers.get(url).map(|s| &s.breaker) {
            Some(Breaker::Open { opened_at, .. } | Breaker::HalfOpen { opened_at, .. }) => Some(*opened_at),
            _ => None,
        }
    }

    /// Single-URL health check (`true` unless breaker is `Open`).
    pub(super) fn is_healthy(&self, url: &str) -> bool {
        !self.is_open(url)
    }

    pub(super) fn next_open_wait(&self, url: &str, now_ms: u64) -> Option<u64> {
        let servers = self.servers.lock().unwrap();
        let st = servers.get(url)?;
        let rl = if st.rate_limited_until > now_ms {
            Some(st.rate_limited_until - now_ms)
        } else {
            None
        };
        let open = match st.breaker {
            Breaker::Open { probe_at, .. } if probe_at > now_ms => Some(probe_at - now_ms),
            Breaker::HalfOpen { .. } => Some(1_000),
            _ => None,
        };
        match (rl, open) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    }

    /// Closes the breaker for `url`, validates `token`, and — atomically under ONE `servers.lock()` acquisition —
    /// detects a store-epoch change and claims `ResetInFlight` (closing any gap between recognizing `Changed(B)` and
    /// raising the generation fence). If `token` is stale, ignores `store_epoch` so a pre-wipe response cannot revert
    /// `last_store_epoch` backwards or trigger a spurious wipe.
    pub(super) fn record_success(
        self: &Arc<Self>,
        url: &str,
        store_epoch: Option<String>,
        token: GenToken,
        now_ms: u64,
    ) -> SuccessOutcome {
        let mut servers = self.servers.lock().unwrap();
        let st = servers.entry(url.to_owned()).or_default();
        let recovered = matches!(st.breaker, Breaker::Open { .. } | Breaker::HalfOpen { .. });
        if recovered {
            st.breaker_recovery_gen = st.breaker_recovery_gen.saturating_add(1);
        }
        st.breaker = Breaker::Closed { failures: 0 };

        let epoch_action = if !st.store_epoch_gen.still(&token) {
            StoreEpochAction::Unchanged
        } else {
            match store_epoch {
                None => match &st.store_epoch {
                    // Astra R6 M1: a headerless pre-wipe ACK arriving while a replacement store is hydrating
                    // MUST NOT return `Unchanged` and retire the outbox row before hydration settles.
                    StoreEpochState::Hydrating { .. } => StoreEpochAction::HydrationPending,
                    StoreEpochState::Unhydrated | StoreEpochState::Known(_) => StoreEpochAction::Unchanged,
                },
                Some(new_ep) => match &mut st.store_epoch {
                    StoreEpochState::Unhydrated => {
                        // Astra R4-5: claim `Hydrating` atomically under `servers.lock()` BEFORE reading SQLite
                        // so no delayed ACK from an older epoch can race into `Unchanged` while we look up the
                        // persisted store_epoch!
                        let claim_id = self.next_hydration_id.fetch_add(1, Ordering::Relaxed) + 1;
                        st.store_epoch = StoreEpochState::Hydrating {
                            claim_id,
                            observed_ep: new_ep.clone(),
                            conflict_ep: None,
                        };
                        StoreEpochAction::NeedsHydration(HydrationGuard {
                            registry: self.clone(),
                            url: url.to_owned(),
                            claim_id,
                            epoch: new_ep,
                            resolved: false,
                        })
                    }
                    StoreEpochState::Hydrating { observed_ep, conflict_ep, .. } => {
                        // Astra R4-5 / Neon M1: capture any competing DIFFERENT epoch while hydration is in
                        // flight so `finish_hydration` / `HydrationGuard::commit` immediately claims a wipe
                        // reset to `new_ep` and invalidates all pre-wipe tokens!
                        if observed_ep.as_str() != new_ep.as_str() {
                            *conflict_ep = Some(new_ep);
                        }
                        StoreEpochAction::HydrationPending
                    }
                    StoreEpochState::Known(cur) if cur.as_str() != new_ep.as_str() => {
                        StoreEpochAction::ResetClaimed(st.claim_reset(new_ep, now_ms))
                    }
                    StoreEpochState::Known(_) => StoreEpochAction::Unchanged,
                },
            }
        };
        SuccessOutcome { recovered, epoch_action }
    }

    /// Re-validates `guard` and `token` after hydrating `persisted` from SQLite outside `servers.lock()`,
    /// atomically claiming `ResetInFlight` under the same lock if a rotation is detected (Astra H4), rejecting
    /// `Unchanged` if a conflicting different epoch arrived during hydration (Astra R4-5), or keeping
    /// `Hydrating` alive behind `guard` until first-contact SQLite persistence commits (Astra M2 / Opus L10).
    pub(super) fn finish_hydration(
        self: &Arc<Self>,
        mut guard: HydrationGuard,
        persisted: Option<String>,
        token: GenToken,
        now_ms: u64,
    ) -> HydrationResult {
        let mut servers = self.servers.lock().unwrap();
        let st = servers.entry(guard.url.clone()).or_default();
        let (observed_ep, conflict_ep) = match &mut st.store_epoch {
            StoreEpochState::Hydrating { claim_id, observed_ep, conflict_ep }
                if *claim_id == guard.claim_id =>
            {
                (observed_ep.clone(), conflict_ep.take())
            }
            _ => {
                guard.resolved = true;
                return HydrationResult::Superseded;
            }
        };
        if !st.store_epoch_gen.still(&token) {
            st.store_epoch = StoreEpochState::Unhydrated;
            guard.resolved = true;
            return HydrationResult::Superseded;
        }
        if let Some(prev) = persisted {
            st.store_epoch = StoreEpochState::Known(prev.clone());
            guard.resolved = true;
            if prev != observed_ep {
                HydrationResult::ResetClaimed(st.claim_reset(observed_ep, now_ms))
            } else if let Some(next_ep) = conflict_ep {
                // Neon M1 / Astra R5 Med #2: a competing different epoch arrived while hydrating `prev`:
                // immediately claim a wipe reset to `next_ep` (raising `ResetInFlight` and invalidating `token`
                // for PUT 1, concurrent PUT 2, `EvictPull`, and delayed `507 Tag` with zero window!).
                HydrationResult::ResetClaimed(st.claim_reset(next_ep, now_ms))
            } else {
                HydrationResult::Unchanged
            }
        } else if let Some(next_ep) = conflict_ep {
            // First contact (`persisted = None`), but a competing epoch already arrived during SQLite read:
            // claim wipe reset to `next_ep` immediately so no second pre-wipe RPC can persist `observed_ep`.
            guard.resolved = true;
            HydrationResult::ResetClaimed(st.claim_reset(next_ep, now_ms))
        } else {
            HydrationResult::PersistFirst(guard)
        }
    }

    /// Updates circuit-breaker / rate-limit state for `url` on error. Returns `true` iff the breaker transitioned
    /// into `Breaker::Open`.
    pub(super) fn record_error(&self, url: &str, err: &CarrierError, now_ms: u64) -> bool {
        let mut transitioned_open = false;
        let trips_breaker = err.is_breaker_trip();
        let mut servers = self.servers.lock().unwrap();
        let st = servers.entry(url.to_owned()).or_default();
        if let CarrierError::RateLimited { retry_after } | CarrierError::Overloaded { retry_after } = err {
            let ms = retry_after
                .map(|d| d.as_millis().min(600_000) as u64)
                .unwrap_or(30_000);
            st.rate_limited_until = st.rate_limited_until.max(now_ms.saturating_add(ms.max(1_000)));
            if let Breaker::HalfOpen { trips, opened_at, .. } = st.breaker {
                st.breaker = Breaker::Open { trips, opened_at, probe_at: st.rate_limited_until };
                transitioned_open = true;
            }
        } else if matches!(err, CarrierError::StorageFull { .. }) {
            // Opus N2: 507 StorageFull is a quota refusal, NEVER a carrier outage or URL-wide rate limit.
            // Never set URL-wide `rate_limited_until` and never trip or escalate the circuit breaker so
            // `/sf/1/watch`, `/sf/1/pull`, and `EvictPull` keep running uninterrupted on full tags/sources.
            if let Breaker::HalfOpen { trips, opened_at, .. } = st.breaker {
                st.breaker = Breaker::Open { trips, opened_at, probe_at: st.rate_limited_until.max(now_ms) };
            }
        } else if let Some(retry_after) = err.retry_after() {
            let ms = retry_after.as_millis().min(600_000) as u64;
            st.rate_limited_until = st.rate_limited_until.max(now_ms.saturating_add(ms.max(1_000)));
            if let Breaker::HalfOpen { trips, opened_at, .. } = st.breaker {
                st.breaker = Breaker::Open { trips, opened_at, probe_at: st.rate_limited_until };
                transitioned_open = true;
            }
        } else if !trips_breaker {
            if let Breaker::HalfOpen { trips, opened_at, .. } = st.breaker {
                st.breaker = Breaker::Open { trips, opened_at, probe_at: now_ms.saturating_add(5_000) };
                transitioned_open = true;
            }
        } else {
            match st.breaker {
                Breaker::Closed { failures } => {
                    let next_f = failures + 1;
                    if next_f >= CB_FAILURE_THRESHOLD {
                        let backoff = jitter_ms(CB_BACKOFF_MS[0], now_ms ^ url_seed(url));
                        st.breaker = Breaker::Open { trips: 1, opened_at: now_ms, probe_at: now_ms.saturating_add(backoff) };
                        transitioned_open = true;
                    } else {
                        st.breaker = Breaker::Closed { failures: next_f };
                    }
                }
                Breaker::Open { probe_at, .. } if now_ms < probe_at => {
                    // Already Open and before probe_at: do not compound trips on concurrent in-flight errors.
                }
                Breaker::HalfOpen { trips, opened_at, .. } | Breaker::Open { trips, opened_at, .. } => {
                    let next_trips = trips.saturating_add(1);
                    let idx = (next_trips.saturating_sub(1) as usize).min(CB_BACKOFF_MS.len() - 1);
                    let backoff = jitter_ms(CB_BACKOFF_MS[idx], now_ms ^ url_seed(url));
                    st.breaker = Breaker::Open { trips: next_trips, opened_at, probe_at: now_ms.saturating_add(backoff) };
                    transitioned_open = true;
                }
            }
        }
        transitioned_open
    }

    /// Claims a store-epoch cursor reset under `servers.lock()`, raising the in-flight bit on `store_epoch_gen`
    /// BEFORE releasing `servers.lock()`. Used by unit tests driving resets directly; production RPC paths claim
    /// resets atomically inside `record_success` / `finish_hydration`.
    #[cfg(test)]
    pub(super) fn try_begin_store_epoch_reset(
        &self,
        url: &str,
        new_epoch: &str,
        now_ms: u64,
    ) -> Option<ClaimedReset> {
        let mut servers = self.servers.lock().unwrap();
        let st = servers.entry(url.to_owned()).or_default();
        if st.store_epoch.as_known() == Some(new_epoch) {
            return None;
        }
        Some(st.claim_reset(new_epoch.to_owned(), now_ms))
    }

    /// Reverts `store_epoch` and `last_store_epoch_reenqueue_at` if persisting the store-epoch reset savepoint
    /// failed in SQLite so the next RPC retries the reset cleanly.
    pub(super) fn rollback_store_epoch_reset(
        &self,
        url: &str,
        expected_new_epoch: &str,
        prev_epoch: Option<String>,
        prev_reenqueue_at: Option<u64>,
    ) {
        let mut servers = self.servers.lock().unwrap();
        if let Some(st) = servers.get_mut(url)
            && st.store_epoch.as_known() == Some(expected_new_epoch)
        {
            st.store_epoch = match prev_epoch {
                Some(ep) => StoreEpochState::Known(ep),
                None => StoreEpochState::Unhydrated,
            };
            st.last_store_epoch_reenqueue_at = prev_reenqueue_at;
        }
    }

    #[cfg(test)]
    pub(super) fn set_breaker_for_test(&self, url: &str, breaker: Breaker) {
        self.servers.lock().unwrap().entry(url.to_owned()).or_default().breaker = breaker;
    }

    #[cfg(test)]
    pub(super) fn is_closed_clean_for_test(&self, url: &str) -> bool {
        matches!(
            self.servers.lock().unwrap().get(url).map(|s| &s.breaker),
            Some(Breaker::Closed { failures: 0 })
        )
    }

    #[cfg(test)]
    pub(super) fn clear_rate_limit_for_test(&self, url: &str) {
        self.servers.lock().unwrap().entry(url.to_owned()).or_default().rate_limited_until = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinct_https_urls_produce_distinct_breaker_jitter_seeds() {
        let u1 = "https://carrier-one.example";
        let u2 = "https://carrier-two.example";
        assert_ne!(url_seed(u1), url_seed(u2));

        let reg = ServerRegistry::default();
        let now_ms = 1_700_000_000_000;
        let err = CarrierError::Transport("boom".into());
        for _ in 0..CB_FAILURE_THRESHOLD {
            reg.record_error(u1, &err, now_ms);
            reg.record_error(u2, &err, now_ms);
        }
        assert_ne!(
            reg.next_open_wait(u1, now_ms),
            reg.next_open_wait(u2, now_ms),
            "distinct https:// carrier URLs must receive decorrelated Open backoff jitter"
        );
    }
}
