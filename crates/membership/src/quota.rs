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

/// A /48's budget, in /64s.
pub const WIDE: u64 = 16;

/// /64s a /48 tracks in one window of a quota: past them, its /64s are charged to the /48 alone.
pub const NETS: u64 = 16;

/// What an address's budgets are drawn from: an IPv4 address, mapped or not; an IPv6 address's /64, and its /48.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Source {
    V4(Ipv4Addr),
    Net64(u64),
    Net48(u64),
}

impl fmt::Debug for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Source::V4(_) => f.write_str("Source::V4(<redacted>)"),
            Source::Net64(_) => f.write_str("Source::Net64(<redacted>)"),
            Source::Net48(_) => f.write_str("Source::Net48(<redacted>)"),
        }
    }
}

impl Source {
    /// The /48 prefix containing this /64, if `self` is [`Source::Net64`].
    pub fn net48(&self) -> Option<u64> {
        match self {
            Source::Net64(net) => Some(net >> 16),
            _ => None,
        }
    }
}

/// Resolves a client IP address into its rate-limiting [`Source`] keys and per-key budget scales.
///
/// IPv4 addresses (including IPv4-mapped IPv6 addresses) return a single `(Source::V4, 1)` entry.
/// Native IPv6 addresses return `(Source::Net64, 1)` and `(Source::Net48, WIDE)`.
pub fn sources(from: IpAddr) -> Vec<(Source, u64)> {
    match from {
        IpAddr::V4(v4) => vec![(Source::V4(v4), 1)],
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => vec![(Source::V4(v4), 1)],
            None => {
                let bits = u128::from(v6);
                vec![
                    (Source::Net64((bits >> 64) as u64), 1),
                    (Source::Net48((bits >> 80) as u64), WIDE),
                ]
            }
        },
    }
}

/// What each key spent in the current window of `period` milliseconds, against `limit` times its scale.
pub struct Quota {
    period: u64,
    limit: u64,
    sources: usize,
    window: u64,
    spent: HashMap<Source, u64>,
    /// The /64s each /48 tracks in `spent`.
    nets: HashMap<u64, u64>,
    /// Bounded shared overflow bucket for sources arriving after `spent` reaches `sources` capacity.
    overflow: u64,
}

impl fmt::Debug for Quota {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Quota")
            .field("period", &self.period)
            .field("limit", &self.limit)
            .field("sources", &self.sources)
            .field("window", &self.window)
            .field("tracked_sources", &self.spent.len())
            .field("tracked_nets", &self.nets.len())
            .field("overflow", &self.overflow)
            .finish()
    }
}

impl Quota {
    /// Creates a fixed-window quota over `period` milliseconds with base cap `limit`
    /// and at most `sources` tracked entries per window.
    ///
    /// # Panics
    /// Panics if `period == 0`.
    pub fn new(period: u64, limit: u64, sources: usize) -> Self {
        assert!(period > 0, "quota period must be non-zero");
        Self {
            period,
            limit,
            sources,
            window: 0,
            spent: HashMap::new(),
            nets: HashMap::new(),
            overflow: 0,
        }
    }

    /// Window duration in milliseconds.
    pub fn period(&self) -> u64 {
        self.period
    }

    /// Base per-source limit (multiplied by each source's scale).
    pub fn limit(&self) -> u64 {
        self.limit
    }

    /// Maximum number of source entries tracked per window.
    pub fn max_sources(&self) -> usize {
        self.sources
    }

    /// Whole seconds remaining until the current window rolls over (at least `1`).
    pub fn retry_after_secs(&self, at: u64) -> u64 {
        let rem_ms = self.period - (at % self.period);
        rem_ms.div_ceil(1_000).max(1)
    }

    fn tracks(&self, key: &Source) -> bool {
        self.spent.contains_key(key)
            || key
                .net48()
                .is_none_or(|net| self.nets.get(&net).copied().unwrap_or(0) < NETS)
    }

    /// Checks whether `keys` can spend `amount` at timestamp `at` (ms) without exceeding limits.
    pub fn fits(&mut self, at: u64, keys: &[(Source, u64)], amount: u64) -> bool {
        self.roll(at);
        let mut needed = 0usize;
        for (i, (key, scale)) in keys.iter().enumerate() {
            if !self.tracks(key) {
                continue;
            }
            let current = match self.spent.get(key) {
                Some(&v) => v,
                None => {
                    if !keys[..i].iter().any(|(prev, _)| prev == key) {
                        needed += 1;
                    }
                    0
                }
            };
            if current
                .checked_add(amount)
                .is_none_or(|total| total > self.limit.saturating_mul(*scale))
            {
                return false;
            }
        }
        if self.spent.len().saturating_add(needed) > self.sources {
            return self
                .overflow
                .checked_add(amount)
                .is_some_and(|total| total <= self.limit.saturating_mul(WIDE));
        }
        true
    }

    /// Charges `amount` to `keys` at timestamp `at` (ms), charging any source that cannot fit into
    /// `spent` to the shared overflow bucket once per call while keeping `spent.len() <= sources`.
    pub fn charge(&mut self, at: u64, keys: &[(Source, u64)], amount: u64) {
        self.roll(at);
        let mut overflowed = false;
        for (key, _) in keys {
            if !self.tracks(key) {
                continue;
            }
            let present = self.spent.contains_key(key);
            if !present && self.spent.len() >= self.sources {
                overflowed = true;
                continue;
            }
            if !present && let Some(net) = key.net48() {
                *self.nets.entry(net).or_default() += 1;
            }
            let entry = self.spent.entry(*key).or_default();
            *entry = entry.saturating_add(amount);
        }
        if overflowed {
            self.overflow = self.overflow.saturating_add(amount);
        }
    }

    /// Atomically checks [`Self::fits`] and, if so, [`Self::charge`]s `amount`.
    pub fn take(&mut self, at: u64, keys: &[(Source, u64)], amount: u64) -> bool {
        let fits = self.fits(at, keys, amount);
        if fits {
            self.charge(at, keys, amount);
        }
        fits
    }

    fn roll(&mut self, at: u64) {
        if at / self.period > self.window {
            self.window = at / self.period;
            self.spent.clear();
            self.spent.shrink_to(1024);
            self.nets.clear();
            self.nets.shrink_to(256);
            self.overflow = 0;
        }
    }

    #[cfg(test)]
    pub(crate) fn spent(&self) -> &HashMap<Source, u64> {
        &self.spent
    }

    #[cfg(test)]
    pub(crate) fn nets(&self) -> &HashMap<u64, u64> {
        &self.nets
    }

    #[cfg(test)]
    pub(crate) fn overflow(&self) -> u64 {
        self.overflow
    }
}

/// Why an [`InFlightGate`] refused admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmitError {
    /// The global in-flight request or byte cap would be exceeded.
    GlobalLimit,
    /// A per-source in-flight request or byte cap would be exceeded.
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
    requests_at_once: usize,
    requests_at_once_in_all: u64,
    bytes_at_once: u64,
    bytes_at_once_in_all: u64,
    in_flight: Mutex<InFlight>,
}

impl GateInner {
    fn byte_limit(&self, source: Source, scale: u64) -> u64 {
        match source {
            Source::Net48(_) => self
                .bytes_at_once
                .saturating_mul(scale)
                .min(self.bytes_at_once_in_all / 4)
                .max(self.bytes_at_once),
            _ => self.bytes_at_once.saturating_mul(scale),
        }
    }
}

/// Bounds concurrent in-flight requests and bytes globally and per [`Source`].
///
/// Cloneable handle backed by a single mutex; instantiate separate gates for
/// independent planes (Plane 1 membership vs. Plane 2 carrier).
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
    /// Creates a gate bounding per-source concurrent requests, per-source bytes,
    /// and global bytes (with no separate global request count cap).
    pub fn new(requests_at_once: usize, bytes_at_once: u64, bytes_at_once_in_all: u64) -> Self {
        Self(Arc::new(GateInner {
            requests_at_once,
            requests_at_once_in_all: u64::MAX,
            bytes_at_once,
            bytes_at_once_in_all,
            in_flight: Mutex::default(),
        }))
    }

    /// Creates a gate that additionally enforces a global cap on concurrent requests
    /// (e.g., `sf_watches_total` for `/sf/1/watch`).
    pub fn with_requests_in_all(
        requests_at_once: usize,
        requests_at_once_in_all: usize,
        bytes_at_once: u64,
        bytes_at_once_in_all: u64,
    ) -> Self {
        Self(Arc::new(GateInner {
            requests_at_once,
            requests_at_once_in_all: requests_at_once_in_all as u64,
            bytes_at_once,
            bytes_at_once_in_all,
            in_flight: Mutex::default(),
        }))
    }

    /// Admits one request from `from` reserving `bytes` in flight, returning `None`
    /// if any global or per-source limit would be exceeded.
    pub fn admit(&self, from: IpAddr, bytes: u64) -> Option<Admission> {
        self.try_admit(from, bytes).ok()
    }

    /// Admits one request from `from` reserving `bytes` in flight, reporting whether
    /// rejection was due to a global or per-source limit.
    pub fn try_admit(&self, from: IpAddr, bytes: u64) -> Result<Admission, AdmitError> {
        let sources = sources(from);
        let mut in_flight = self.0.in_flight.lock().unwrap();
        if in_flight.requests >= self.0.requests_at_once_in_all
            || in_flight
                .bytes
                .checked_add(bytes)
                .is_none_or(|total| total > self.0.bytes_at_once_in_all)
        {
            return Err(AdmitError::GlobalLimit);
        }
        let source_full = |(source, scale): &(Source, u64)| {
            let held = in_flight.sources.get(source).copied().unwrap_or_default();
            let base_req = self.0.requests_at_once as u64;
            let req_limit = match source {
                Source::Net48(_) => base_req
                    .saturating_mul(*scale)
                    .min(self.0.requests_at_once_in_all / 4)
                    .max(base_req),
                _ => base_req.saturating_mul(*scale),
            };
            let byte_limit = self.0.byte_limit(*source, *scale);
            held.requests >= req_limit
                || held
                    .bytes
                    .checked_add(bytes)
                    .is_none_or(|total| total > byte_limit)
        };
        if sources.iter().any(source_full) {
            return Err(AdmitError::SourceLimit);
        }
        in_flight.requests += 1;
        in_flight.bytes += bytes;
        for (source, _) in &sources {
            let held = in_flight.sources.entry(*source).or_default();
            held.requests += 1;
            held.bytes += bytes;
        }
        Ok(Admission {
            sources,
            bytes,
            gate: self.0.clone(),
        })
    }

    /// Maximum additional bytes `from` could currently reserve if `releasing_bytes` of its
    /// existing reservation are released first (e.g., resizing a small request admission to a
    /// response admission). Returns `0` when global or per-source byte budgets are exhausted.
    pub fn available_bytes(&self, from: IpAddr, releasing_bytes: u64) -> u64 {
        let sources = sources(from);
        let in_flight = self.0.in_flight.lock().unwrap();
        let global_used = in_flight.bytes.saturating_sub(releasing_bytes);
        let mut avail = self.0.bytes_at_once_in_all.saturating_sub(global_used);
        for (source, scale) in &sources {
            let held_bytes = in_flight
                .sources
                .get(source)
                .map_or(0, |h| h.bytes)
                .saturating_sub(releasing_bytes);
            let byte_limit = self.0.byte_limit(*source, *scale);
            avail = avail.min(byte_limit.saturating_sub(held_bytes));
        }
        avail
    }

    /// Current total bytes reserved in flight across all sources.
    pub fn in_flight_bytes(&self) -> u64 {
        self.0.in_flight.lock().unwrap().bytes
    }

    /// Current total requests in flight across all sources.
    pub fn in_flight_requests(&self) -> u64 {
        self.0.in_flight.lock().unwrap().requests
    }

    /// Number of currently tracked source entries.
    pub fn tracked_sources(&self) -> usize {
        self.0.in_flight.lock().unwrap().sources.len()
    }
}

/// A request and its bytes, counted in flight from its sources until it is dropped.
pub struct Admission {
    sources: Vec<(Source, u64)>,
    bytes: u64,
    gate: Arc<GateInner>,
}

impl fmt::Debug for Admission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Admission")
            .field("bytes", &self.bytes)
            .field("sources", &self.sources.len())
            .finish()
    }
}

impl Admission {
    /// The rate-limit sources (and their scales) associated with this admission.
    pub fn sources(&self) -> &[(Source, u64)] {
        &self.sources
    }

    /// The bytes currently reserved in flight by this admission.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Keeps `bytes` of those admitted, once only the answer is left.
    ///
    /// Clamps `bytes` to the currently admitted budget so an answer larger than
    /// the initial reservation can never underflow or corrupt in-flight accounting.
    pub fn keep(&mut self, bytes: usize) {
        let kept = (bytes as u64).min(self.bytes);
        let freed = self.bytes - kept;
        self.bytes = kept;
        if freed == 0 {
            return;
        }
        let mut in_flight = self.gate.in_flight.lock().unwrap();
        in_flight.bytes -= freed;
        for (source, _) in &self.sources {
            in_flight.sources.get_mut(source).unwrap().bytes -= freed;
        }
    }

    /// Atomically adjusts this admission's reserved bytes to `new_bytes` without releasing
    /// its in-flight request slot.
    ///
    /// Shrinking (`new_bytes <= self.bytes`) always succeeds. Growing (`new_bytes > self.bytes`)
    /// verifies global and per-source byte limits before mutating any counter; on failure, the
    /// existing reservation and all in-flight counters remain unchanged.
    pub fn try_resize(&mut self, new_bytes: u64) -> Result<(), AdmitError> {
        let mut in_flight = self.gate.in_flight.lock().unwrap();
        if new_bytes <= self.bytes {
            let delta = self.bytes - new_bytes;
            if delta > 0 {
                in_flight.bytes -= delta;
                for (source, _) in &self.sources {
                    in_flight.sources.get_mut(source).unwrap().bytes -= delta;
                }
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
        let source_full = |&(source, scale): &(Source, u64)| {
            let held_bytes = in_flight.sources.get(&source).map_or(0, |h| h.bytes);
            let byte_limit = self.gate.byte_limit(source, scale);
            held_bytes
                .checked_add(delta)
                .is_none_or(|total| total > byte_limit)
        };
        if self.sources.iter().any(source_full) {
            return Err(AdmitError::SourceLimit);
        }

        in_flight.bytes += delta;
        for (source, _) in &self.sources {
            in_flight.sources.get_mut(source).unwrap().bytes += delta;
        }
        self.bytes = new_bytes;
        Ok(())
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        let mut in_flight = self.gate.in_flight.lock().unwrap();
        in_flight.requests -= 1;
        in_flight.bytes -= self.bytes;
        for (source, _) in &self.sources {
            let held = in_flight.sources.get_mut(source).unwrap();
            held.requests -= 1;
            held.bytes -= self.bytes;
            if held.requests == 0 {
                in_flight.sources.remove(source);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: u64 = 60_000;

    #[test]
    fn a_quota_routes_new_keys_past_capacity_through_bounded_overflow() {
        let mut quota = Quota::new(MINUTE, 2, 100);
        let v4 = |key: usize| Source::V4(Ipv4Addr::from(key as u32));
        for key in 0..100 {
            quota.charge(0, &[(v4(key), 1)], 1);
        }
        assert_eq!(quota.spent.len(), 100);
        assert_eq!(quota.overflow(), 0);

        // New sources past `sources` succeed via the shared overflow bucket up to `limit * WIDE`
        // without ever growing `spent` past `sources`.
        let cap = 2 * WIDE;
        for step in 0..cap {
            let fresh = [(v4(100 + step as usize), 1)];
            assert!(
                quota.take(0, &fresh, 1),
                "overflow step {step}/{cap} should succeed"
            );
            assert_eq!(quota.spent.len(), 100);
        }
        assert_eq!(quota.overflow(), cap);

        // Once overflow is full, new sources are refused while already-tracked sources still fit.
        assert!(!quota.fits(0, &[(v4(10_000), 1)], 1));
        assert!(!quota.take(0, &[(v4(10_000), 1)], 1));
        assert_eq!(quota.spent.len(), 100);
        assert!(quota.fits(0, &[(v4(0), 1)], 1));

        // Rolling to the next window clears `spent` and resets `overflow` to 0.
        assert!(quota.fits(MINUTE, &[(v4(10_000), 1)], 1));
        assert_eq!(quota.overflow(), 0);
        assert!(quota.take(MINUTE, &[(v4(10_000), 1)], 1));
        assert_eq!(quota.spent.len(), 1);
    }

    /// A request whose time is from the window before (taken before it waited for the database) must not reset the
    /// window that later requests already charged.
    #[test]
    fn a_late_request_from_the_previous_window_does_not_reset_the_current_one() {
        let mut quota = Quota::new(MINUTE, 2, 100);
        let key = [(Source::V4(Ipv4Addr::new(192, 0, 2, 1)), 1)];
        assert!(quota.take(MINUTE + 1, &key, 1));
        assert!(quota.take(MINUTE + 2, &key, 1));
        assert!(
            !quota.fits(MINUTE + 3, &key, 1),
            "the budget of the current minute is spent"
        );
        quota.charge(MINUTE - 1, &key, 1);
        assert!(
            !quota.fits(MINUTE + 4, &key, 1),
            "a late charge from the minute before reset the current minute's budget"
        );
    }

    #[test]
    fn a_net48_tracks_only_some_of_its_nets() {
        let mut quota = Quota::new(MINUTE, 2, 1 << 20);
        let net64 = |i: u32| sources(format!("2001:db8:0:{i:x}::1").parse().unwrap());
        for i in 0..1_000 {
            quota.charge(0, &net64(i), 1);
        }
        assert_eq!(quota.spent.len(), 1 + NETS as usize);
        assert!(quota.fits(0, &sources("192.0.2.1".parse().unwrap()), 1));
    }

    #[test]
    fn quota_retry_after_secs_is_bounded() {
        let quota = Quota::new(MINUTE, 10, 100);
        assert_eq!(quota.retry_after_secs(0), 60);
        assert_eq!(quota.retry_after_secs(30_000), 30);
        assert_eq!(quota.retry_after_secs(59_500), 1);
        assert_eq!(quota.retry_after_secs(59_999), 1);
        assert_eq!(quota.retry_after_secs(60_000), 60);
    }

    #[test]
    fn admission_keep_clamps_oversized_answers() {
        let gate = InFlightGate::new(4, 10_000, 20_000);

        for addr in ["192.0.2.1", "2001:db8:1:2::1"] {
            let ip: IpAddr = addr.parse().unwrap();
            let mut admission = gate.admit(ip, 1_000).unwrap();
            assert_eq!(admission.bytes(), 1_000);
            assert_eq!(gate.in_flight_bytes(), 1_000);
            assert_eq!(gate.in_flight_requests(), 1);

            // Oversized answer larger than initially reserved bytes must clamp, never underflow.
            admission.keep(50_000);
            assert_eq!(admission.bytes(), 1_000);
            assert_eq!(gate.in_flight_bytes(), 1_000);

            // Shrinking works normally.
            admission.keep(400);
            assert_eq!(admission.bytes(), 400);
            assert_eq!(gate.in_flight_bytes(), 400);

            // Subsequent larger value clamps to the reduced budget (400), including usize::MAX.
            admission.keep(800);
            assert_eq!(admission.bytes(), 400);
            assert_eq!(gate.in_flight_bytes(), 400);
            admission.keep(usize::MAX);
            assert_eq!(admission.bytes(), 400);
            assert_eq!(gate.in_flight_bytes(), 400);

            // Dropping restores global and per-source counters to exact zero.
            drop(admission);
            assert_eq!(gate.in_flight_bytes(), 0);
            assert_eq!(gate.in_flight_requests(), 0);
            assert_eq!(gate.tracked_sources(), 0);
        }

        // Full capacity remains usable after clamped keep + drop.
        let a = gate.admit("192.0.2.1".parse().unwrap(), 10_000).unwrap();
        let b = gate.admit("192.0.2.2".parse().unwrap(), 10_000).unwrap();
        assert_eq!(gate.in_flight_bytes(), 20_000);
        assert_eq!(
            gate.try_admit("192.0.2.3".parse().unwrap(), 1).unwrap_err(),
            AdmitError::GlobalLimit
        );
        drop((a, b));
        assert_eq!(gate.in_flight_bytes(), 0);
        assert_eq!(gate.tracked_sources(), 0);
    }

    #[test]
    fn in_flight_gate_distinguishes_global_and_source_limits() {
        let gate = InFlightGate::with_requests_in_all(2, 3, 1_000, 5_000);
        let ip1: IpAddr = "192.0.2.1".parse().unwrap();
        let ip2: IpAddr = "192.0.2.2".parse().unwrap();
        let ip3: IpAddr = "192.0.2.3".parse().unwrap();

        let a1 = gate.try_admit(ip1, 100).unwrap();
        let a2 = gate.try_admit(ip1, 100).unwrap();
        // Per-source request cap hit before global cap (2 of 3).
        assert_eq!(gate.try_admit(ip1, 100).unwrap_err(), AdmitError::SourceLimit);

        // Another source can still take the 3rd global slot.
        let b1 = gate.try_admit(ip2, 100).unwrap();
        assert_eq!(gate.in_flight_requests(), 3);
        // Global request cap hit for a fresh source.
        assert_eq!(gate.try_admit(ip3, 100).unwrap_err(), AdmitError::GlobalLimit);

        drop((a1, a2, b1));
        assert_eq!(gate.in_flight_requests(), 0);
        assert_eq!(gate.in_flight_bytes(), 0);
        assert_eq!(gate.tracked_sources(), 0);
    }

    #[test]
    fn debug_formatting_redacts_source_and_quota_addresses() {
        let v4 = Source::V4(Ipv4Addr::new(203, 0, 113, 42));
        let v6_sources = sources("2001:db8:cafe:babe::1".parse().unwrap());
        let net64 = v6_sources[0].0;
        let net48 = v6_sources[1].0;

        assert_eq!(format!("{v4:?}"), "Source::V4(<redacted>)");
        assert_eq!(format!("{net64:?}"), "Source::Net64(<redacted>)");
        assert_eq!(format!("{net48:?}"), "Source::Net48(<redacted>)");

        let mut quota = Quota::new(MINUTE, 10, 100);
        quota.charge(0, &[(v4, 1)], 1);
        quota.charge(0, &v6_sources, 1);

        let quota_dbg = format!("{quota:?}");
        let v6_net64_val = 0x2001_0db8_cafe_babe_u64.to_string();
        let v6_net48_val = 0x2001_0db8_cafe_u64.to_string();
        for forbidden in [
            "203.0.113.42",
            "203",
            "113",
            "2001",
            "db8",
            "cafe",
            "babe",
            &v6_net64_val,
            &v6_net48_val,
        ] {
            assert!(
                !quota_dbg.contains(forbidden),
                "Quota Debug output leaked {forbidden:?}: {quota_dbg}"
            );
            for src_dbg in [format!("{v4:?}"), format!("{net64:?}"), format!("{net48:?}")] {
                assert!(
                    !src_dbg.contains(forbidden),
                    "Source Debug output leaked {forbidden:?}: {src_dbg}"
                );
            }
        }
        assert!(quota_dbg.contains("tracked_sources: 3"), "{quota_dbg}");
        assert!(quota_dbg.contains("tracked_nets: 1"), "{quota_dbg}");
    }

    #[test]
    fn net48_cannot_exhaust_global_in_flight_gate() {
        // 1 GB VPS carrier sizing: 32 MiB per-source, 128 MiB global -> /48 capped at 32 MiB (25% of global).
        let vps_gate = InFlightGate::new(64, 32 << 20, 128 << 20);
        let first = vps_gate
            .try_admit("2001:db8:1:0::1".parse().unwrap(), 32 << 20)
            .unwrap();
        assert_eq!(
            vps_gate
                .try_admit("2001:db8:1:1::1".parse().unwrap(), 32 << 20)
                .unwrap_err(),
            AdmitError::SourceLimit
        );
        // Remaining 96 MiB is still available to other sources.
        let others: Vec<_> = ["192.0.2.1", "192.0.2.2", "2001:db8:2:0::1"]
            .into_iter()
            .map(|ip| vps_gate.try_admit(ip.parse().unwrap(), 32 << 20).unwrap())
            .collect();
        assert_eq!(vps_gate.in_flight_bytes(), 128 << 20);
        drop((first, others));

        // Larger global cap: 16 MiB per-source, 256 MiB global -> /48 capped at 64 MiB (4x, not 16x).
        let byte_gate = InFlightGate::new(64, 16 << 20, 256 << 20);
        let held_48: Vec<_> = (0..4)
            .map(|i| {
                byte_gate
                    .try_admit(format!("2001:db8:a:{i:x}::1").parse().unwrap(), 16 << 20)
                    .unwrap()
            })
            .collect();
        assert_eq!(
            byte_gate
                .try_admit("2001:db8:a:4::1".parse().unwrap(), 16 << 20)
                .unwrap_err(),
            AdmitError::SourceLimit
        );
        assert_eq!(byte_gate.in_flight_bytes(), 64 << 20);
        let other = byte_gate
            .try_admit("192.0.2.9".parse().unwrap(), 16 << 20)
            .unwrap();
        drop((held_48, other));

        // Request cap: 16 per-source, 100 global -> /48 capped at 25 (25% of global, not 256).
        let req_gate = InFlightGate::with_requests_in_all(16, 100, 0, 0);
        let held_reqs: Vec<_> = (0..25)
            .map(|i| {
                req_gate
                    .try_admit(format!("2001:db8:b:{i:x}::1").parse().unwrap(), 0)
                    .unwrap()
            })
            .collect();
        assert_eq!(
            req_gate
                .try_admit("2001:db8:b:19::1".parse().unwrap(), 0)
                .unwrap_err(),
            AdmitError::SourceLimit
        );
        // Other sources can still take the remaining 75 global slots.
        let other_reqs: Vec<_> = (0..75)
            .map(|i| {
                req_gate
                    .try_admit(IpAddr::from(Ipv4Addr::from(0x0a00_0001 + i)), 0)
                    .unwrap()
            })
            .collect();
        assert_eq!(req_gate.in_flight_requests(), 100);
        drop((held_reqs, other_reqs));
    }

    #[test]
    fn quota_roll_shrinks_maps_after_burst() {
        let mut quota = Quota::new(MINUTE, 10, 1 << 20);
        for i in 0..10_000u32 {
            quota.charge(0, &[(Source::V4(Ipv4Addr::from(i)), 1)], 1);
        }
        for i in 0..1_000u32 {
            let ip: IpAddr = format!("2001:db8:{i:x}:1::1").parse().unwrap();
            quota.charge(0, &sources(ip), 1);
        }
        let burst_spent_cap = quota.spent.capacity();
        let burst_nets_cap = quota.nets.capacity();
        assert!(burst_spent_cap >= 10_000, "{burst_spent_cap}");
        assert!(burst_nets_cap >= 1_000, "{burst_nets_cap}");

        // Rolling to the next window clears and shrinks both maps.
        assert!(quota.fits(MINUTE, &[(Source::V4(Ipv4Addr::new(192, 0, 2, 1)), 1)], 1));
        assert!(quota.spent.is_empty());
        assert!(quota.nets.is_empty());
        assert!(
            quota.spent.capacity() < burst_spent_cap,
            "spent capacity did not shrink: {} -> {}",
            burst_spent_cap,
            quota.spent.capacity()
        );
        assert!(
            quota.nets.capacity() < burst_nets_cap,
            "nets capacity did not shrink: {} -> {}",
            burst_nets_cap,
            quota.nets.capacity()
        );
    }

    #[test]
    fn ipv6_at_sources_minus_one_never_exceeds_capacity() {
        // Fill spent to `sources - 1` (2 of 3) with IPv4 keys, then admit a brand-new IPv6
        // address whose [Net64, Net48] pair requires 2 new entries: it must succeed via the
        // shared overflow bucket without ever pushing `spent.len()` past `sources`.
        let mut quota = Quota::new(MINUTE, 10, 3);
        quota.charge(0, &[(Source::V4(Ipv4Addr::new(192, 0, 2, 1)), 1)], 1);
        quota.charge(0, &[(Source::V4(Ipv4Addr::new(192, 0, 2, 2)), 1)], 1);
        assert_eq!(quota.spent.len(), 2);

        let v6_a = sources("2001:db8:1:1::1".parse().unwrap());
        assert!(quota.fits(0, &v6_a, 1));
        assert!(quota.take(0, &v6_a, 1));
        assert_eq!(quota.spent.len(), 3);
        assert_eq!(quota.overflow(), 1);

        // Another IPv6 address charges overflow ONCE per call (not twice for Net64 + Net48)
        // and never exceeds `sources`.
        let v6_other = sources("2001:db8:2:1::1".parse().unwrap());
        assert!(quota.take(0, &v6_other, 5));
        assert_eq!(quota.spent.len(), 3);
        assert_eq!(quota.overflow(), 6);

        // Unconditional charge past capacity also caps `spent.len()` at `sources`.
        quota.charge(0, &v6_other, 10 * WIDE);
        assert_eq!(quota.spent.len(), 3);
        assert!(!quota.fits(0, &v6_other, 1));
        assert!(quota.fits(MINUTE, &v6_other, 1));
        assert_eq!(quota.overflow(), 0);

        // When the /48 is ALREADY tracked at `sources - 1`, a second /64 in that /48 fits
        // directly in `spent` without touching overflow, and a third /64 uses overflow while
        // still enforcing the tracked /48's own cap.
        let mut quota2 = Quota::new(MINUTE, 10, 3);
        assert!(quota2.take(0, &v6_a, 1));
        assert_eq!(quota2.spent.len(), 2);
        let v6_b = sources("2001:db8:1:2::1".parse().unwrap());
        assert!(quota2.fits(0, &v6_b, 1));
        assert!(quota2.take(0, &v6_b, 1));
        assert_eq!(quota2.spent.len(), 3);
        assert_eq!(quota2.overflow(), 0);
        let v6_c = sources("2001:db8:1:3::1".parse().unwrap());
        assert!(quota2.take(0, &v6_c, 1));
        assert_eq!(quota2.spent.len(), 3);
        assert_eq!(quota2.overflow(), 1);
    }

    #[test]
    fn admission_try_resize_grows_and_shrinks_without_releasing_request_slot() {
        // Only 1 request slot globally and per source: try_resize must grow/shrink while holding it.
        let gate = InFlightGate::with_requests_in_all(1, 1, 10_000, 20_000);

        for addr in ["192.0.2.1", "2001:db8:1:2::1"] {
            let ip: IpAddr = addr.parse().unwrap();
            let mut admission = gate.try_admit(ip, 1_000).unwrap();
            assert_eq!(gate.in_flight_requests(), 1);
            assert_eq!(gate.in_flight_bytes(), 1_000);
            assert_eq!(
                gate.try_admit(ip, 0).unwrap_err(),
                AdmitError::GlobalLimit,
                "sole request slot is held"
            );

            // Grow to per-source cap.
            admission.try_resize(10_000).unwrap();
            assert_eq!(admission.bytes(), 10_000);
            assert_eq!(gate.in_flight_requests(), 1);
            assert_eq!(gate.in_flight_bytes(), 10_000);
            {
                let state = gate.0.in_flight.lock().unwrap();
                for (src, _) in admission.sources() {
                    let held = state.sources[src];
                    assert_eq!(held.requests, 1);
                    assert_eq!(held.bytes, 10_000);
                }
            }

            // Same-size no-op.
            admission.try_resize(10_000).unwrap();
            assert_eq!(admission.bytes(), 10_000);
            assert_eq!(gate.in_flight_bytes(), 10_000);

            // Shrink to smaller non-zero and then to zero.
            admission.try_resize(250).unwrap();
            assert_eq!(admission.bytes(), 250);
            assert_eq!(gate.in_flight_requests(), 1);
            assert_eq!(gate.in_flight_bytes(), 250);
            {
                let state = gate.0.in_flight.lock().unwrap();
                for (src, _) in admission.sources() {
                    let held = state.sources[src];
                    assert_eq!(held.requests, 1);
                    assert_eq!(held.bytes, 250);
                }
            }

            admission.try_resize(0).unwrap();
            assert_eq!(admission.bytes(), 0);
            assert_eq!(gate.in_flight_requests(), 1);
            assert_eq!(gate.in_flight_bytes(), 0);

            // Drop restores exact zero across global + per-source counters.
            drop(admission);
            assert_eq!(gate.in_flight_requests(), 0);
            assert_eq!(gate.in_flight_bytes(), 0);
            assert_eq!(gate.tracked_sources(), 0);
        }
    }

    #[test]
    fn admission_try_resize_rejects_source_and_global_limits_atomically() {
        // Per-source 10_000, global 15_000.
        let gate = InFlightGate::new(4, 10_000, 15_000);
        let ip1: IpAddr = "192.0.2.1".parse().unwrap();
        let ip2: IpAddr = "192.0.2.2".parse().unwrap();

        let mut a = gate.try_admit(ip1, 1_000).unwrap();
        // Exceeds per-source cap (10_000) while still under global cap (15_000).
        assert_eq!(a.try_resize(10_001).unwrap_err(), AdmitError::SourceLimit);
        assert_eq!(a.bytes(), 1_000);
        assert_eq!(gate.in_flight_requests(), 1);
        assert_eq!(gate.in_flight_bytes(), 1_000);
        assert_eq!(
            gate.0.in_flight.lock().unwrap().sources[&Source::V4(Ipv4Addr::new(192, 0, 2, 1))].bytes,
            1_000
        );

        // Overflowing delta rejected as GlobalLimit without mutating state.
        assert_eq!(a.try_resize(u64::MAX).unwrap_err(), AdmitError::GlobalLimit);
        assert_eq!(a.bytes(), 1_000);
        assert_eq!(gate.in_flight_bytes(), 1_000);

        // Second peer occupies 8_000 bytes (global used = 9_000, 6_000 global headroom left).
        // Growing `a` from 1_000 to 8_000 (+7_000) fits `ip1`'s 10_000 cap but exceeds global 15_000.
        let b = gate.try_admit(ip2, 8_000).unwrap();
        assert_eq!(a.try_resize(8_000).unwrap_err(), AdmitError::GlobalLimit);
        assert_eq!(a.bytes(), 1_000);
        assert_eq!(gate.in_flight_requests(), 2);
        assert_eq!(gate.in_flight_bytes(), 9_000);
        assert_eq!(
            gate.0.in_flight.lock().unwrap().sources[&Source::V4(Ipv4Addr::new(192, 0, 2, 1))].bytes,
            1_000
        );

        // Growing to exact global ceiling (1_000 -> 7_000, global 15_000) succeeds.
        a.try_resize(7_000).unwrap();
        assert_eq!(a.bytes(), 7_000);
        assert_eq!(gate.in_flight_bytes(), 15_000);

        drop((a, b));
        assert_eq!(gate.in_flight_requests(), 0);
        assert_eq!(gate.in_flight_bytes(), 0);
        assert_eq!(gate.tracked_sources(), 0);

        // IPv6 /48 quarter-of-global cap atomicity: /64 fits (10_000), global fits (128_000),
        // but /48 cap (128_000 / 4 = 32_000) rejects growth -> neither /64 nor /48 mutated.
        let v6_gate = InFlightGate::new(8, 16_000, 128_000);
        let h1 = v6_gate
            .try_admit("2001:db8:cafe:1::1".parse().unwrap(), 16_000)
            .unwrap();
        let h2 = v6_gate
            .try_admit("2001:db8:cafe:2::1".parse().unwrap(), 14_000)
            .unwrap();
        let mut h3 = v6_gate
            .try_admit("2001:db8:cafe:3::1".parse().unwrap(), 1_000)
            .unwrap();
        // /48 currently holds 31_000 of 32_000; growing h3 from 1_000 to 3_000 (+2_000) fits /64
        // (3_000 <= 16_000) and global (33_000 <= 128_000) but exceeds /48 (33_000 > 32_000).
        assert_eq!(h3.try_resize(3_000).unwrap_err(), AdmitError::SourceLimit);
        assert_eq!(h3.bytes(), 1_000);
        assert_eq!(v6_gate.in_flight_bytes(), 31_000);
        {
            let state = v6_gate.0.in_flight.lock().unwrap();
            assert_eq!(state.sources[&h3.sources()[0].0].bytes, 1_000);
            assert_eq!(state.sources[&h3.sources()[1].0].bytes, 31_000);
        }

        // Exact /48 cap (+1_000 -> 2_000) succeeds.
        h3.try_resize(2_000).unwrap();
        assert_eq!(h3.bytes(), 2_000);
        assert_eq!(v6_gate.in_flight_bytes(), 32_000);

        drop((h1, h2, h3));
        assert_eq!(v6_gate.in_flight_requests(), 0);
        assert_eq!(v6_gate.in_flight_bytes(), 0);
        assert_eq!(v6_gate.tracked_sources(), 0);
    }
}
