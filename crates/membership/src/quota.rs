//! Reusable per-source fixed-window quotas and in-flight admission gates.
//!
//! Each server plane (Plane 1 membership and Plane 2 carrier) instantiates its own
//! independent [`Quota`] maps and [`InFlightGate`]s so traffic on one plane never
//! shares locks or budgets with the other.

use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Mutex},
};

/// Rate-limiting source key: an IPv4 address (mapped or native) or an IPv6 `/48` prefix.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Source {
    V4(Ipv4Addr),
    V6Net48(u64),
}

impl Source {
    /// Maps an IPv4 (or IPv4-mapped IPv6) address to [`Source::V4`], and native IPv6 to its `/48`.
    pub fn from_ip(from: IpAddr) -> Self {
        match from {
            IpAddr::V4(v4) => Self::V4(v4),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => Self::V4(v4),
                None => Self::V6Net48((u128::from(v6) >> 80) as u64),
            },
        }
    }
}

impl From<IpAddr> for Source {
    fn from(ip: IpAddr) -> Self {
        Self::from_ip(ip)
    }
}

impl fmt::Debug for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Source::V4(_) => f.write_str("Source::V4(<redacted>)"),
            Source::V6Net48(_) => f.write_str("Source::V6Net48(<redacted>)"),
        }
    }
}

/// Fixed-window per-source quota over `period` milliseconds, failing closed at `sources` capacity.
pub struct Quota {
    period: u64,
    limit: u64,
    sources: usize,
    window: u64,
    spent: HashMap<Source, u64>,
}

impl fmt::Debug for Quota {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Quota")
            .field("period", &self.period)
            .field("limit", &self.limit)
            .field("sources", &self.sources)
            .field("window", &self.window)
            .field("tracked_sources", &self.spent.len())
            .finish()
    }
}

impl Quota {
    /// Creates a fixed-window quota over `period` milliseconds with per-source cap `limit`
    /// and at most `sources` tracked entries per window.
    pub fn new(period: u64, limit: u64, sources: usize) -> Self {
        assert!(period > 0, "quota period must be non-zero");
        Self {
            period,
            limit,
            sources,
            window: 0,
            spent: HashMap::new(),
        }
    }

    pub fn period(&self) -> u64 {
        self.period
    }

    pub fn limit(&self) -> u64 {
        self.limit
    }

    pub fn max_sources(&self) -> usize {
        self.sources
    }

    /// Whole seconds remaining until the current window rolls over (at least `1`).
    pub fn retry_after_secs(&self, at: u64) -> u64 {
        let rem_ms = self.period - (at % self.period);
        rem_ms.div_ceil(1_000).max(1)
    }

    /// Checks whether `key` can spend `amount` at timestamp `at` (ms) without exceeding limits.
    /// Fails closed for untracked sources once `spent.len() >= sources`.
    pub fn fits(&mut self, at: u64, key: Source, amount: u64) -> bool {
        self.roll(at);
        let current = match self.spent.get(&key) {
            Some(&v) => v,
            None if self.spent.len() >= self.sources => return false,
            None => 0,
        };
        current
            .checked_add(amount)
            .is_some_and(|total| total <= self.limit)
    }

    /// Charges `amount` to `key` at timestamp `at` (ms), never growing `spent` past `sources`.
    pub fn charge(&mut self, at: u64, key: Source, amount: u64) {
        self.roll(at);
        if let Some(entry) = self.spent.get_mut(&key) {
            *entry = entry.saturating_add(amount);
        } else if self.spent.len() < self.sources {
            self.spent.insert(key, amount);
        }
    }

    /// Atomically checks [`Self::fits`] and, if so, [`Self::charge`]s `amount`.
    pub fn take(&mut self, at: u64, key: Source, amount: u64) -> bool {
        let fits = self.fits(at, key, amount);
        if fits {
            self.charge(at, key, amount);
        }
        fits
    }

    /// Refunds up to `amount` previously charged to `key` in the same window as `at` (ms).
    /// No-op if the window has already rolled past `at`.
    pub fn refund(&mut self, at: u64, key: Source, amount: u64) {
        self.roll(at);
        if at / self.period == self.window
            && let Some(entry) = self.spent.get_mut(&key)
        {
            *entry = entry.saturating_sub(amount);
        }
    }

    fn roll(&mut self, at: u64) {
        if at / self.period > self.window {
            self.window = at / self.period;
            self.spent.clear();
            self.spent.shrink_to(1024);
        }
    }

    #[cfg(test)]
    pub(crate) fn spent(&self) -> &HashMap<Source, u64> {
        &self.spent
    }
}

/// Why an [`InFlightGate`] refused admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmitError {
    GlobalLimit,
    SourceLimit,
}

#[derive(Default)]
struct InFlight {
    requests: u64,
    bytes: u64,
    sources: HashMap<Source, Held>,
}

#[derive(Default, Clone, Copy)]
struct Held {
    requests: u64,
    bytes: u64,
}

struct GateInner {
    requests_at_once: u64,
    requests_at_once_in_all: u64,
    bytes_at_once: u64,
    bytes_at_once_in_all: u64,
    in_flight: Mutex<InFlight>,
}

/// Bounds concurrent in-flight requests and bytes globally and per [`Source`].
#[derive(Clone)]
pub struct InFlightGate(Arc<GateInner>);

impl fmt::Debug for InFlightGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.0.in_flight.lock().unwrap();
        f.debug_struct("InFlightGate")
            .field("requests", &state.requests)
            .field("bytes", &state.bytes)
            .field("tracked_sources", &state.sources.len())
            .finish()
    }
}

impl InFlightGate {
    pub fn new(requests_at_once: usize, bytes_at_once: u64, bytes_at_once_in_all: u64) -> Self {
        Self(Arc::new(GateInner {
            requests_at_once: requests_at_once as u64,
            requests_at_once_in_all: u64::MAX,
            bytes_at_once,
            bytes_at_once_in_all,
            in_flight: Mutex::default(),
        }))
    }

    pub fn with_requests_in_all(
        requests_at_once: usize,
        requests_at_once_in_all: usize,
        bytes_at_once: u64,
        bytes_at_once_in_all: u64,
    ) -> Self {
        Self(Arc::new(GateInner {
            requests_at_once: requests_at_once as u64,
            requests_at_once_in_all: requests_at_once_in_all as u64,
            bytes_at_once,
            bytes_at_once_in_all,
            in_flight: Mutex::default(),
        }))
    }

    pub fn admit(&self, from: IpAddr, bytes: u64) -> Option<Admission> {
        self.try_admit(from, bytes).ok()
    }

    pub fn try_admit(&self, from: IpAddr, bytes: u64) -> Result<Admission, AdmitError> {
        let source = Source::from_ip(from);
        let mut in_flight = self.0.in_flight.lock().unwrap();
        if in_flight.requests >= self.0.requests_at_once_in_all
            || in_flight
                .bytes
                .checked_add(bytes)
                .is_none_or(|total| total > self.0.bytes_at_once_in_all)
        {
            return Err(AdmitError::GlobalLimit);
        }
        let held = in_flight.sources.get(&source).copied().unwrap_or_default();
        if held.requests >= self.0.requests_at_once
            || held
                .bytes
                .checked_add(bytes)
                .is_none_or(|total| total > self.0.bytes_at_once)
        {
            return Err(AdmitError::SourceLimit);
        }
        in_flight.requests += 1;
        in_flight.bytes += bytes;
        let entry = in_flight.sources.entry(source).or_default();
        entry.requests += 1;
        entry.bytes += bytes;
        Ok(Admission {
            source,
            bytes,
            gate: self.0.clone(),
        })
    }

    pub fn available_bytes(&self, from: IpAddr, releasing_bytes: u64) -> u64 {
        let source = Source::from_ip(from);
        let in_flight = self.0.in_flight.lock().unwrap();
        let global_used = in_flight.bytes.saturating_sub(releasing_bytes);
        let global_avail = self.0.bytes_at_once_in_all.saturating_sub(global_used);
        let held_bytes = in_flight
            .sources
            .get(&source)
            .map_or(0, |h| h.bytes)
            .saturating_sub(releasing_bytes);
        global_avail.min(self.0.bytes_at_once.saturating_sub(held_bytes))
    }

    pub fn in_flight_bytes(&self) -> u64 {
        self.0.in_flight.lock().unwrap().bytes
    }

    pub fn in_flight_requests(&self) -> u64 {
        self.0.in_flight.lock().unwrap().requests
    }

    pub fn tracked_sources(&self) -> usize {
        self.0.in_flight.lock().unwrap().sources.len()
    }
}

/// A request and its bytes, counted in flight from its [`Source`] until dropped.
pub struct Admission {
    source: Source,
    bytes: u64,
    gate: Arc<GateInner>,
}

impl fmt::Debug for Admission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Admission")
            .field("source", &self.source)
            .field("bytes", &self.bytes)
            .finish()
    }
}

impl Admission {
    pub fn source(&self) -> Source {
        self.source
    }

    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Atomically adjusts this admission's reserved bytes to `new_bytes` without releasing
    /// its in-flight request slot. Shrinking always succeeds; growing verifies global and
    /// per-source byte limits before mutating any counter.
    pub fn try_resize(&mut self, new_bytes: u64) -> Result<(), AdmitError> {
        let mut in_flight = self.gate.in_flight.lock().unwrap();
        if new_bytes <= self.bytes {
            let delta = self.bytes - new_bytes;
            if delta > 0 {
                in_flight.bytes -= delta;
                in_flight.sources.get_mut(&self.source).unwrap().bytes -= delta;
                self.bytes = new_bytes;
            }
            return Ok(());
        }
        let delta = new_bytes - self.bytes;
        if in_flight
            .bytes
            .checked_add(delta)
            .is_none_or(|total| total > self.gate.bytes_at_once_in_all)
        {
            return Err(AdmitError::GlobalLimit);
        }
        let held_bytes = in_flight.sources.get(&self.source).map_or(0, |h| h.bytes);
        if held_bytes
            .checked_add(delta)
            .is_none_or(|total| total > self.gate.bytes_at_once)
        {
            return Err(AdmitError::SourceLimit);
        }
        in_flight.bytes += delta;
        in_flight.sources.get_mut(&self.source).unwrap().bytes += delta;
        self.bytes = new_bytes;
        Ok(())
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        let mut in_flight = self.gate.in_flight.lock().unwrap();
        in_flight.requests -= 1;
        in_flight.bytes -= self.bytes;
        let held = in_flight.sources.get_mut(&self.source).unwrap();
        held.requests -= 1;
        held.bytes -= self.bytes;
        if held.requests == 0 {
            in_flight.sources.remove(&self.source);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: u64 = 60_000;

    #[test]
    fn source_maps_v4_mapped_and_v6_net48_and_redacts_debug() {
        let v4 = Source::from_ip("203.0.113.42".parse().unwrap());
        let mapped = Source::from_ip("::ffff:203.0.113.42".parse().unwrap());
        assert_eq!(v4, mapped);

        let v6_a = Source::from_ip("2001:db8:cafe:1::1".parse().unwrap());
        let v6_b = Source::from_ip("2001:db8:cafe:ffff::9".parse().unwrap());
        let v6_other = Source::from_ip("2001:db8:caf0:1::1".parse().unwrap());
        assert_eq!(v6_a, v6_b, "distinct /64s in same /48 share one Source::V6Net48");
        assert_ne!(v6_a, v6_other);

        assert_eq!(format!("{v4:?}"), "Source::V4(<redacted>)");
        assert_eq!(format!("{v6_a:?}"), "Source::V6Net48(<redacted>)");

        let mut quota = Quota::new(MINUTE, 10, 100);
        quota.charge(0, v4, 1);
        quota.charge(0, v6_a, 1);
        let dbg = format!("{quota:?}");
        for forbidden in ["203", "113", "2001", "db8", "cafe"] {
            assert!(!dbg.contains(forbidden), "leaked {forbidden:?}: {dbg}");
        }
        assert!(dbg.contains("tracked_sources: 2"), "{dbg}");
    }

    #[test]
    fn quota_fails_closed_at_max_sources_and_rolls_cleanly() {
        let mut quota = Quota::new(MINUTE, 2, 100);
        let v4 = |k: usize| Source::V4(Ipv4Addr::from(k as u32));
        for k in 0..100 {
            assert!(quota.take(0, v4(k), 1));
        }
        assert_eq!(quota.spent.len(), 100);
        // Untracked source fails closed when at capacity, while tracked sources still fit.
        assert!(!quota.fits(0, v4(100), 1));
        assert!(!quota.take(0, v4(100), 1));
        quota.charge(0, v4(100), 1);
        assert_eq!(quota.spent.len(), 100);
        assert!(quota.fits(0, v4(0), 1));

        // Window roll clears and shrinks the table.
        assert!(quota.take(MINUTE, v4(100), 1));
        assert_eq!(quota.spent.len(), 1);
        // Late charge from previous window never resets current window.
        assert!(quota.take(MINUTE + 1, v4(100), 1));
        assert!(!quota.fits(MINUTE + 2, v4(100), 1));
        quota.charge(MINUTE - 1, v4(100), 1);
        assert!(!quota.fits(MINUTE + 3, v4(100), 1));

        // Retry-After is bounded >= 1s.
        assert_eq!(quota.retry_after_secs(0), 60);
        assert_eq!(quota.retry_after_secs(59_500), 1);
        assert_eq!(quota.retry_after_secs(60_000), 60);

        // Same-window refund restores headroom; cross-window refund is a no-op.
        let mut rq = Quota::new(MINUTE, 10, 16);
        assert!(rq.take(100, v4(1), 8));
        assert!(!rq.fits(101, v4(1), 4));
        rq.refund(100, v4(1), 8);
        assert!(rq.take(102, v4(1), 8));
        assert!(rq.take(MINUTE + 10, v4(1), 8));
        rq.refund(102, v4(1), 8); // stale previous window must not refund new window
        assert!(!rq.fits(MINUTE + 11, v4(1), 4));

        // Burst map shrinks on roll.
        let mut big = Quota::new(MINUTE, 10, 1 << 20);
        for i in 0..10_000u32 {
            big.charge(0, Source::V4(Ipv4Addr::from(i)), 1);
        }
        let burst_cap = big.spent.capacity();
        assert!(big.fits(MINUTE, v4(1), 1));
        assert!(big.spent.capacity() < burst_cap);
    }

    #[test]
    fn in_flight_gate_and_try_resize_enforce_global_and_source_limits() {
        let gate = InFlightGate::with_requests_in_all(2, 3, 10_000, 15_000);
        let ip1: IpAddr = "2001:db8:1:1::1".parse().unwrap();
        let ip1_same48: IpAddr = "2001:db8:1:2::9".parse().unwrap();
        let ip2: IpAddr = "192.0.2.2".parse().unwrap();
        let ip3: IpAddr = "192.0.2.3".parse().unwrap();

        let mut a1 = gate.try_admit(ip1, 1_000).unwrap();
        let a2 = gate.try_admit(ip1_same48, 1_000).unwrap();
        assert_eq!(gate.try_admit(ip1_same48, 100).unwrap_err(), AdmitError::SourceLimit);

        // Grow beyond per-source cap (10_000) fails atomically.
        assert_eq!(a1.try_resize(9_001).unwrap_err(), AdmitError::SourceLimit);
        assert_eq!(a1.bytes(), 1_000);
        assert_eq!(a1.try_resize(u64::MAX).unwrap_err(), AdmitError::GlobalLimit);

        // Second source takes 3rd global request slot and 8_000 bytes (10_000 total).
        let b1 = gate.try_admit(ip2, 8_000).unwrap();
        assert_eq!(gate.try_admit(ip3, 0).unwrap_err(), AdmitError::GlobalLimit);
        // Growing a1 from 1_000 to 7_000 (+6_000 -> 16_000) exceeds global 15_000.
        assert_eq!(a1.try_resize(7_000).unwrap_err(), AdmitError::GlobalLimit);
        assert_eq!(a1.bytes(), 1_000);
        // Growing to exact global ceiling (+5_000 -> 6_000) succeeds, then shrinking to 0 works.
        a1.try_resize(6_000).unwrap();
        assert_eq!(gate.in_flight_bytes(), 15_000);
        a1.try_resize(0).unwrap();
        assert_eq!(a1.bytes(), 0);
        assert_eq!(gate.in_flight_requests(), 3);

        drop((a1, a2, b1));
        assert_eq!((gate.in_flight_requests(), gate.in_flight_bytes(), gate.tracked_sources()), (0, 0, 0));
    }
}
