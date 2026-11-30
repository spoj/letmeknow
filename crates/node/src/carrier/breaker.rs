//! Per-URL circuit breaker (`Breaker`), RAII half-open probe guard (`AttemptGuard`), and `ServerRegistry`.
//!
//! **Lock-order invariant (structural):** This module NEVER imports `Inner`, `State`, or `Step`, and NEVER
//! acquires `Inner::state`. Every method releases `ServerRegistry::servers` before returning, making a
//! `servers -> Inner::state` ABBA deadlock structurally impossible.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use lmk_carrier::CarrierError;

use super::store_epoch::{ResetInFlight, StoreEpochGen};
use super::{CB_BACKOFF_MS, CB_FAILURE_THRESHOLD, STORE_EPOCH_RESET_COOLDOWN_MS, jitter_ms, url_seed};
use crate::now;

#[derive(Clone, Debug)]
pub(super) enum Breaker {
    Closed { failures: u32 },
    Open { trips: u32, probe_at: u64 },
    HalfOpen { trips: u32, probe_id: u64 },
}

impl Default for Breaker {
    fn default() -> Self {
        Breaker::Closed { failures: 0 }
    }
}

#[derive(Debug, Default)]
struct ServerState {
    breaker: Breaker,
    rate_limited_until: u64,
    breaker_recovery_gen: u64,
    last_store_epoch: Option<String>,
    last_store_epoch_reset_at: Option<u64>,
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
            && let Breaker::HalfOpen { trips, probe_id } = st.breaker
            && probe_id == my_id
        {
            st.breaker = Breaker::Open {
                trips,
                probe_at: st.rate_limited_until.max(now()),
            };
        }
    }
}

pub(super) enum StoreEpochAction {
    Unchanged,
    NeedsHydration(String),
    Changed(String),
}

pub(super) struct SuccessOutcome {
    pub(super) recovered: bool,
    pub(super) epoch_action: StoreEpochAction,
}

pub(super) enum HydrationResult {
    Unchanged,
    Changed(String),
    PersistFirst(String),
}

#[derive(Default)]
pub(super) struct ServerRegistry {
    servers: Mutex<HashMap<String, ServerState>>,
    next_probe_id: AtomicU64,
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
            Breaker::Open { trips, probe_at } => {
                if now_ms >= probe_at {
                    let id = self.next_probe_id.fetch_add(1, Ordering::Relaxed) + 1;
                    st.breaker = Breaker::HalfOpen { trips, probe_id: id };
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

    /// Single-lock snapshot of `(healthy_count, any_open)` across `urls`.
    pub(super) fn health_snapshot(&self, urls: &[String]) -> (usize, bool) {
        let servers = self.servers.lock().unwrap();
        let mut healthy = 0usize;
        let mut degraded = false;
        for u in urls {
            if matches!(servers.get(u).map(|s| &s.breaker), Some(Breaker::Open { .. })) {
                degraded = true;
            } else {
                healthy += 1;
            }
        }
        (healthy, degraded)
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

    /// Closes the breaker for `url` and determines whether `store_epoch` needs first-contact hydration or signals a
    /// rotation. Does NOT advance `last_store_epoch` on mismatch so rate-limited store-epoch resets preserve detection
    /// of genuine wipes once the 10-minute cooldown elapses.
    pub(super) fn record_success(&self, url: &str, store_epoch: Option<String>) -> SuccessOutcome {
        let mut servers = self.servers.lock().unwrap();
        let st = servers.entry(url.to_owned()).or_default();
        let recovered = matches!(st.breaker, Breaker::Open { .. } | Breaker::HalfOpen { .. });
        if recovered {
            st.breaker_recovery_gen = st.breaker_recovery_gen.saturating_add(1);
        }
        st.breaker = Breaker::Closed { failures: 0 };

        let epoch_action = match store_epoch {
            None => StoreEpochAction::Unchanged,
            Some(new_ep) => {
                if st.last_store_epoch.is_none() {
                    StoreEpochAction::NeedsHydration(new_ep)
                } else if st.last_store_epoch.as_deref() != Some(new_ep.as_str()) {
                    StoreEpochAction::Changed(new_ep)
                } else {
                    StoreEpochAction::Unchanged
                }
            }
        };
        SuccessOutcome { recovered, epoch_action }
    }

    /// Re-checks `last_store_epoch` after the caller hydrated `persisted` from SQLite outside the `servers` lock.
    pub(super) fn finish_hydration(&self, url: &str, persisted: Option<String>, new_ep: String) -> HydrationResult {
        let mut servers = self.servers.lock().unwrap();
        let st = servers.entry(url.to_owned()).or_default();
        if let Some(cur) = st.last_store_epoch.as_deref() {
            if cur != new_ep {
                HydrationResult::Changed(new_ep)
            } else {
                HydrationResult::Unchanged
            }
        } else if let Some(prev) = persisted {
            st.last_store_epoch = Some(prev.clone());
            if prev != new_ep {
                HydrationResult::Changed(new_ep)
            } else {
                HydrationResult::Unchanged
            }
        } else {
            st.last_store_epoch = Some(new_ep.clone());
            HydrationResult::PersistFirst(new_ep)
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
            if let Breaker::HalfOpen { trips, .. } = st.breaker {
                st.breaker = Breaker::Open { trips, probe_at: st.rate_limited_until };
                transitioned_open = true;
            }
        } else if let Some(retry_after) = err.retry_after() {
            let ms = retry_after.as_millis().min(600_000) as u64;
            st.rate_limited_until = st.rate_limited_until.max(now_ms.saturating_add(ms.max(1_000)));
            if let Breaker::HalfOpen { trips, .. } = st.breaker {
                st.breaker = Breaker::Open { trips, probe_at: st.rate_limited_until };
                transitioned_open = true;
            }
        } else if !trips_breaker {
            if let Breaker::HalfOpen { trips, .. } = st.breaker {
                st.breaker = Breaker::Open { trips, probe_at: now_ms.saturating_add(5_000) };
                transitioned_open = true;
            }
        } else {
            match st.breaker {
                Breaker::Closed { failures } => {
                    let next_f = failures + 1;
                    if next_f >= CB_FAILURE_THRESHOLD {
                        let backoff = jitter_ms(CB_BACKOFF_MS[0], now_ms ^ url_seed(url));
                        st.breaker = Breaker::Open { trips: 1, probe_at: now_ms.saturating_add(backoff) };
                        transitioned_open = true;
                    } else {
                        st.breaker = Breaker::Closed { failures: next_f };
                    }
                }
                Breaker::Open { probe_at, .. } if now_ms < probe_at => {
                    // Already Open and before probe_at: do not compound trips on concurrent in-flight errors.
                }
                Breaker::HalfOpen { trips, .. } | Breaker::Open { trips, .. } => {
                    let next_trips = trips.saturating_add(1);
                    let idx = (next_trips.saturating_sub(1) as usize).min(CB_BACKOFF_MS.len() - 1);
                    let backoff = jitter_ms(CB_BACKOFF_MS[idx], now_ms ^ url_seed(url));
                    st.breaker = Breaker::Open { trips: next_trips, probe_at: now_ms.saturating_add(backoff) };
                    transitioned_open = true;
                }
            }
        }
        transitioned_open
    }

    /// Claims a rate-limited (`<= 1 per 10 min`) store-epoch cursor reset under `servers.lock()`, raising the
    /// in-flight bit on `store_epoch_gen` BEFORE releasing `servers.lock()`.
    pub(super) fn try_begin_store_epoch_reset(
        &self,
        url: &str,
        new_epoch: &str,
        now_ms: u64,
    ) -> Option<ResetInFlight> {
        let mut servers = self.servers.lock().unwrap();
        let st = servers.entry(url.to_owned()).or_default();
        if st.last_store_epoch.as_deref() == Some(new_epoch)
            || st
                .last_store_epoch_reset_at
                .is_some_and(|t| now_ms < t.saturating_add(STORE_EPOCH_RESET_COOLDOWN_MS))
        {
            None
        } else {
            st.last_store_epoch = Some(new_epoch.to_owned());
            st.last_store_epoch_reset_at = Some(now_ms);
            // Mark reset in-flight BEFORE releasing `servers.lock()` so no concurrent pull can observe
            // `last_store_epoch == new_epoch` and commit a pre-wipe cursor before `inner.lock()` runs.
            Some(st.store_epoch_gen.begin_reset())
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
