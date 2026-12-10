//! Unified per-URL circuit breaker & `X-Lmk-Store-Epoch` registry (`UrlState`, `AttemptGuard`, `ServerRegistry`).
//!
//! **Lock-order invariant (structural):** This module NEVER imports `Inner`, `State`, or `Step`, and NEVER
//! acquires `Inner::state`. Every method releases `ServerRegistry::inner` before returning, making a
//! `servers -> Inner::state` ABBA deadlock structurally impossible.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use lmk_carrier::CarrierError;
use sha2::{Digest, Sha256};

use super::store_epoch::{GenToken, ResetInFlight, StoreEpochGen};
use super::{CB_BACKOFF_MS, CB_FAILURE_THRESHOLD, STORE_EPOCH_REENQUEUE_COOLDOWN_MS, jitter_ms, url_seed};
use crate::MonoClock;

fn url_hash(url: &str) -> [u8; 32] {
    Sha256::digest(url.as_bytes()).into()
}

/// Unified per-URL carrier health, rate-limit, and `X-Lmk-Store-Epoch` state.
#[derive(Debug, Default)]
struct UrlState {
    failures: u32,
    trips: u32,
    open_since: Option<u64>,
    backoff_until: u64,
    rate_limited_until: u64,
    probe_id: Option<u64>,
    breaker_recovery_gen: u64,
    store_epoch: Option<String>,
    /// Rate limit ONLY for expensive post-wipe re-enqueue (Intro, EpochMoved, Admission, Join), NEVER cursor reset.
    last_store_epoch_reenqueue_at: Option<u64>,
    store_epoch_gen: StoreEpochGen,
}

impl UrlState {
    fn claim_reset(&mut self, new_epoch: String, mono_now: u64) -> ClaimedReset {
        let prev_epoch = self.store_epoch.replace(new_epoch.clone());
        let prev_reenqueue_at = self.last_store_epoch_reenqueue_at;
        let allow_expensive_reenqueue = self
            .last_store_epoch_reenqueue_at
            .is_none_or(|t| mono_now >= t.saturating_add(STORE_EPOCH_REENQUEUE_COOLDOWN_MS));
        if allow_expensive_reenqueue {
            self.last_store_epoch_reenqueue_at = Some(mono_now);
        }
        // Mark reset in-flight BEFORE releasing the registry lock so no concurrent PUT or pull can observe
        // the new epoch or pass `store_epoch_gen.still(&tok)` before `inner.lock()` runs.
        ClaimedReset {
            reset_guard: self.store_epoch_gen.begin_reset(),
            new_epoch,
            allow_expensive_reenqueue,
            prev_epoch,
            prev_reenqueue_at,
        }
    }
}

/// RAII guard for a carrier RPC attempt: if the caller acquired a half-open probe slot (`probe_id = Some(id)`) and
/// exits (cancel, panic, `get_carrier` error, or `sub_notify` break) without calling `record_success` or
/// `record_error`, `Drop` releases that exact probe slot back to open. Zero locking on closed paths.
pub(super) struct AttemptGuard {
    registry: Arc<ServerRegistry>,
    url: String,
    pub(super) probe_id: Option<u64>,
}

impl AttemptGuard {
    /// Consumes the half-open probe ownership so `record_error` can release only the matching probe slot.
    pub(super) fn take_probe_id(&mut self) -> Option<u64> {
        self.probe_id.take()
    }
}

impl Drop for AttemptGuard {
    fn drop(&mut self) {
        let Some(my_id) = self.probe_id else { return };
        if let Ok(mut reg) = self.registry.inner.lock()
            && let Some(st) = reg.servers.get_mut(&self.url)
            && st.probe_id == Some(my_id)
        {
            st.probe_id = None;
            st.backoff_until = st.rate_limited_until.max(self.registry.mono.ms());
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

pub(super) enum StoreEpochAction {
    Unchanged,
    /// First-contact URL (`store_epoch == None`): persist `store_epoch_key(url)` to SQLite before setting
    /// `UrlState.store_epoch = Some(ep)` without bumping `store_epoch_gen` (unless a conflicting epoch arrives).
    FirstContact(String),
    ResetClaimed(ClaimedReset),
}

pub(super) struct SuccessOutcome {
    pub(super) recovered: bool,
    pub(super) epoch_action: StoreEpochAction,
}

#[derive(Default)]
struct RegistryInner {
    servers: HashMap<String, UrlState>,
    /// Preloaded `node/carrier/store_epoch/<sha256(url)>` rows from `State::open()`.
    preloaded: HashMap<[u8; 32], String>,
}

impl RegistryInner {
    fn entry_mut(&mut self, url: &str) -> &mut UrlState {
        if !self.servers.contains_key(url) {
            let store_epoch = self.preloaded.remove(&url_hash(url));
            self.servers.insert(url.to_owned(), UrlState { store_epoch, ..UrlState::default() });
        }
        self.servers.get_mut(url).unwrap()
    }
}

pub(super) struct ServerRegistry {
    mono: MonoClock,
    inner: Mutex<RegistryInner>,
    next_probe_id: AtomicU64,
}

impl ServerRegistry {
    pub(super) fn new(mono: MonoClock, preloaded: HashMap<[u8; 32], String>) -> Self {
        Self {
            mono,
            inner: Mutex::new(RegistryInner { servers: HashMap::new(), preloaded }),
            next_probe_id: AtomicU64::new(0),
        }
    }

    /// Acquires an RAII [`AttemptGuard`] iff `url` is usable (closed, or the single probe allowed once `backoff_until`
    /// elapses while open).
    pub(super) fn try_acquire_attempt(self: &Arc<Self>, url: &str) -> Option<AttemptGuard> {
        let mut reg = self.inner.lock().unwrap();
        let mono_now = self.mono.ms();
        let st = reg.entry_mut(url);
        if mono_now < st.rate_limited_until {
            return None;
        }
        let probe_id = if st.open_since.is_none() {
            None
        } else if st.probe_id.is_some() || mono_now < st.backoff_until {
            return None;
        } else {
            let id = self.next_probe_id.fetch_add(1, Ordering::Relaxed) + 1;
            st.probe_id = Some(id);
            Some(id)
        };
        Some(AttemptGuard { registry: self.clone(), url: url.to_owned(), probe_id })
    }

    pub(super) fn store_epoch_gen(&self, url: &str) -> StoreEpochGen {
        self.inner.lock().unwrap().entry_mut(url).store_epoch_gen.clone()
    }

    pub(super) fn fence_still_settled(&self, url: &str, token: &GenToken) -> bool {
        let reg = self.inner.lock().unwrap();
        reg.servers.get(url).is_some_and(|st| st.store_epoch_gen.still(token))
    }

    pub(super) fn breaker_recovery_gen(&self, url: &str) -> u64 {
        self.inner.lock().unwrap().servers.get(url).map_or(0, |st| st.breaker_recovery_gen)
    }

    pub(super) fn is_backed_off(&self, url: &str) -> bool {
        let reg = self.inner.lock().unwrap();
        let Some(st) = reg.servers.get(url) else { return false };
        self.mono.ms() < st.rate_limited_until || st.open_since.is_some()
    }

    pub(super) fn is_open(&self, url: &str) -> bool {
        let reg = self.inner.lock().unwrap();
        reg.servers.get(url).is_some_and(|s| s.open_since.is_some() && s.probe_id.is_none())
    }

    pub(super) fn open_since(&self, url: &str) -> Option<u64> {
        self.inner.lock().unwrap().servers.get(url).and_then(|s| s.open_since)
    }

    pub(super) fn is_healthy(&self, url: &str) -> bool {
        !self.is_open(url)
    }

    pub(super) fn next_open_wait(&self, url: &str) -> Option<u64> {
        let reg = self.inner.lock().unwrap();
        let st = reg.servers.get(url)?;
        let mono_now = self.mono.ms();
        let rl = (st.rate_limited_until > mono_now).then(|| st.rate_limited_until - mono_now);
        let open = if st.open_since.is_some() {
            if st.probe_id.is_some() {
                Some(1_000)
            } else if st.backoff_until > mono_now {
                Some(st.backoff_until - mono_now)
            } else {
                None
            }
        } else {
            None
        };
        rl.into_iter().chain(open).max()
    }

    /// Closes the breaker for `url`, validates `token`, and atomically detects a store-epoch rotation (raising
    /// `ResetInFlight` before releasing the registry lock) or signals first-contact persistence.
    pub(super) fn record_success(&self, url: &str, store_epoch: Option<String>, token: GenToken) -> SuccessOutcome {
        let mut reg = self.inner.lock().unwrap();
        let mono_now = self.mono.ms();
        let st = reg.entry_mut(url);
        let recovered = st.open_since.is_some();
        if recovered {
            st.breaker_recovery_gen = st.breaker_recovery_gen.saturating_add(1);
        }
        st.failures = 0;
        st.trips = 0;
        st.open_since = None;
        st.probe_id = None;
        st.backoff_until = 0;

        let epoch_action = if !st.store_epoch_gen.still(&token) {
            StoreEpochAction::Unchanged
        } else {
            match (st.store_epoch.as_deref(), store_epoch) {
                (_, None) => StoreEpochAction::Unchanged,
                (None, Some(ep)) => StoreEpochAction::FirstContact(ep),
                (Some(cur), Some(new_ep)) if cur != new_ep.as_str() => {
                    StoreEpochAction::ResetClaimed(st.claim_reset(new_ep, mono_now))
                }
                (Some(_), Some(_)) => StoreEpochAction::Unchanged,
            }
        };
        SuccessOutcome { recovered, epoch_action }
    }

    /// Promotes first-contact `None -> Some(ep)` after SQLite persisted `store_epoch_key(url)`, WITHOUT bumping
    /// `store_epoch_gen` unless a conflicting `ep2 != ep` was found in SQLite or in memory (in which case a wipe
    /// reset is claimed atomically under the registry lock).
    pub(super) fn commit_first_store_epoch(
        &self,
        url: &str,
        ep: String,
        existing_in_db: Option<String>,
        token: GenToken,
    ) -> Option<ClaimedReset> {
        let mut reg = self.inner.lock().unwrap();
        let mono_now = self.mono.ms();
        let st = reg.entry_mut(url);
        if !st.store_epoch_gen.still(&token) {
            return None;
        }
        if let Some(prev) = existing_in_db
            && prev != ep
        {
            if st.store_epoch.is_none() {
                st.store_epoch = Some(prev);
            }
            return Some(st.claim_reset(ep, mono_now));
        }
        match st.store_epoch.as_deref() {
            None => {
                st.store_epoch = Some(ep);
                None
            }
            Some(cur) if cur == ep.as_str() => None,
            Some(_) => Some(st.claim_reset(ep, mono_now)),
        }
    }

    /// Updates breaker / rate-limit state for `url` on error. Returns `true` iff the breaker transitioned to open.
    ///
    /// **Guard:** `507 StorageFull` NEVER increments `failures` or sets URL-wide `backoff_until`/`rate_limited_until`.
    pub(super) fn record_error(&self, url: &str, probe_id: Option<u64>, err: &CarrierError) -> bool {
        let mut reg = self.inner.lock().unwrap();
        let mono_now = self.mono.ms();
        let st = reg.entry_mut(url);
        let was_probe = probe_id.is_some() && st.probe_id == probe_id;
        if was_probe {
            st.probe_id = None;
        }

        if matches!(err, CarrierError::StorageFull { .. }) {
            // 507 StorageFull is a quota refusal, NEVER a carrier outage or URL-wide rate limit.
            if was_probe {
                st.backoff_until = st.rate_limited_until.max(mono_now);
            }
            return false;
        }
        if let Some(retry_after) = match err {
            CarrierError::RateLimited { retry_after } | CarrierError::Overloaded { retry_after } => {
                Some(retry_after.unwrap_or(std::time::Duration::from_secs(30)))
            }
            _ => err.retry_after(),
        } {
            let ms = retry_after.as_millis().min(600_000) as u64;
            st.rate_limited_until = st.rate_limited_until.max(mono_now.saturating_add(ms.max(1_000)));
            if was_probe {
                st.backoff_until = st.rate_limited_until;
                return true;
            }
            return false;
        }
        if !err.is_breaker_trip() {
            if was_probe {
                st.backoff_until = mono_now.saturating_add(5_000);
                return true;
            }
            return false;
        }

        if st.open_since.is_none() {
            st.failures = st.failures.saturating_add(1);
            if st.failures >= CB_FAILURE_THRESHOLD {
                let backoff = jitter_ms(CB_BACKOFF_MS[0], mono_now ^ url_seed(url));
                st.trips = 1;
                st.open_since = Some(mono_now);
                st.backoff_until = mono_now.saturating_add(backoff);
                return true;
            }
            false
        } else if !was_probe && (mono_now < st.backoff_until || st.probe_id.is_some()) {
            // Already open before probe_at or while another probe owns the half-open slot: do not compound trips on stale in-flight errors.
            false
        } else {
            st.trips = st.trips.saturating_add(1);
            let idx = (st.trips.saturating_sub(1) as usize).min(CB_BACKOFF_MS.len() - 1);
            let backoff = jitter_ms(CB_BACKOFF_MS[idx], mono_now ^ url_seed(url));
            st.backoff_until = mono_now.saturating_add(backoff);
            true
        }
    }

    #[cfg(test)]
    pub(super) fn try_begin_store_epoch_reset(&self, url: &str, new_epoch: &str) -> Option<ClaimedReset> {
        let mut reg = self.inner.lock().unwrap();
        let mono_now = self.mono.ms();
        let st = reg.entry_mut(url);
        if st.store_epoch.as_deref() == Some(new_epoch) {
            return None;
        }
        Some(st.claim_reset(new_epoch.to_owned(), mono_now))
    }

    pub(super) fn rollback_store_epoch_reset(
        &self,
        url: &str,
        expected_new_epoch: &str,
        prev_epoch: Option<String>,
        prev_reenqueue_at: Option<u64>,
    ) {
        let mut reg = self.inner.lock().unwrap();
        if let Some(st) = reg.servers.get_mut(url)
            && st.store_epoch.as_deref() == Some(expected_new_epoch)
        {
            st.store_epoch = prev_epoch;
            st.last_store_epoch_reenqueue_at = prev_reenqueue_at;
        }
    }

    #[cfg(test)]
    pub(super) fn force_open_for_test(&self, url: &str, trips: u32, opened_at: u64, probe_at: u64) {
        let mut reg = self.inner.lock().unwrap();
        let st = reg.entry_mut(url);
        st.failures = CB_FAILURE_THRESHOLD;
        st.trips = trips;
        st.open_since = Some(opened_at);
        st.backoff_until = probe_at;
        st.probe_id = None;
    }

    #[cfg(test)]
    pub(super) fn force_closed_for_test(&self, url: &str, failures: u32) {
        let mut reg = self.inner.lock().unwrap();
        let st = reg.entry_mut(url);
        st.failures = failures;
        st.trips = 0;
        st.open_since = None;
        st.backoff_until = 0;
        st.probe_id = None;
    }

    #[cfg(test)]
    pub(super) fn is_closed_clean_for_test(&self, url: &str) -> bool {
        self.inner
            .lock()
            .unwrap()
            .servers
            .get(url)
            .is_some_and(|s| s.open_since.is_none() && s.failures == 0)
    }

    #[cfg(test)]
    pub(super) fn breaker_failures_for_test(&self, url: &str) -> Option<u32> {
        match self.inner.lock().unwrap().servers.get(url) {
            None => Some(0),
            Some(s) if s.open_since.is_none() => Some(s.failures),
            Some(_) => None,
        }
    }

    #[cfg(test)]
    pub(super) fn breaker_trips_for_test(&self, url: &str) -> Option<u32> {
        self.inner
            .lock()
            .unwrap()
            .servers
            .get(url)
            .and_then(|s| s.open_since.map(|_| s.trips))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn distinct_https_urls_produce_distinct_breaker_jitter_seeds() {
        let u1 = "https://carrier-one.example";
        let u2 = "https://carrier-two.example";
        assert_ne!(url_seed(u1), url_seed(u2));

        let reg = ServerRegistry::new(MonoClock::new(), HashMap::new());
        let err = CarrierError::Transport("boom".into());
        for _ in 0..CB_FAILURE_THRESHOLD {
            reg.record_error(u1, None, &err);
            reg.record_error(u2, None, &err);
        }
        assert_ne!(reg.next_open_wait(u1), reg.next_open_wait(u2));
    }

    #[test]
    fn server_registry_breaker_probe_507_and_preloaded_store_epoch() {
        let mono = MonoClock::new();
        let url = "https://mono-breaker.example";
        let mut preloaded = HashMap::new();
        preloaded.insert(url_hash(url), "ep-1".to_owned());
        let reg = Arc::new(ServerRegistry::new(mono.clone(), preloaded));

        // 507 StorageFull must NEVER increment failures or set URL-wide backoff.
        let full = CarrierError::StorageFull {
            scope: lmk_carrier::StorageFullScope::Tag,
            retry_after: Some(Duration::from_secs(30)),
        };
        assert!(!reg.record_error(url, None, &full));
        assert_eq!(reg.breaker_failures_for_test(url), Some(0));
        assert!(!reg.is_backed_off(url));
        assert!(reg.next_open_wait(url).is_none());

        // Preloaded store_epoch matches ep-1 without reset, and triggers ResetClaimed on ep-2.
        let tok0 = reg.store_epoch_gen(url).token().unwrap();
        let ok1 = reg.record_success(url, Some("ep-1".into()), tok0);
        assert!(matches!(ok1.epoch_action, StoreEpochAction::Unchanged));
        assert!(reg.store_epoch_gen(url).still(&tok0));

        let ok2 = reg.record_success(url, Some("ep-2".into()), tok0);
        assert!(matches!(ok2.epoch_action, StoreEpochAction::ResetClaimed(_)));
        assert!(!reg.store_epoch_gen(url).still(&tok0));
        drop(ok2);

        // Breaker opens after CB_FAILURE_THRESHOLD, probes after backoff_until, and recovers.
        let err = CarrierError::Transport("down".into());
        for _ in 0..CB_FAILURE_THRESHOLD {
            reg.record_error(url, None, &err);
        }
        assert!(reg.is_open(url));
        assert!(reg.try_acquire_attempt(url).is_none());
        let wait = reg.next_open_wait(url).unwrap();
        mono.advance(wait + 1);
        let mut probe = reg.try_acquire_attempt(url).expect("single probe allowed");
        let probe_id = probe.probe_id;
        assert!(probe_id.is_some());
        assert!(reg.try_acquire_attempt(url).is_none(), "concurrent probe rejected");

        // Stale non-probe error must NOT steal the active half-open probe slot or escalate trips.
        let trips_before = reg.breaker_trips_for_test(url);
        assert!(!reg.record_error(url, None, &err));
        assert_eq!(reg.breaker_trips_for_test(url), trips_before);
        assert!(reg.try_acquire_attempt(url).is_none(), "probe slot must remain held by active probe");
        // Probe's own error consumes the probe slot and escalates trips.
        assert!(reg.record_error(url, probe.take_probe_id(), &err));
        assert_eq!(reg.breaker_trips_for_test(url), Some(trips_before.unwrap() + 1));

        let wait2 = reg.next_open_wait(url).unwrap();
        mono.advance(wait2 + 1);
        let probe2 = reg.try_acquire_attempt(url).expect("second probe allowed");
        let tok1 = reg.store_epoch_gen(url).token().unwrap();
        let rec = reg.record_success(url, Some("ep-2".into()), tok1);
        assert!(rec.recovered);
        assert!(reg.is_healthy(url));
        drop(probe2);
    }
}
