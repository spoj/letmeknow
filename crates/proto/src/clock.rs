//! The one clock behind every timestamp: the system's, unless a test set its own for this thread; and how far the
//! session's own membership service's clock is from it, for the times other members see.

use std::cell::Cell;
use std::sync::Mutex;

use n0_future::time::SystemTime;

/// How long the reading with the shortest round trip stands before any newer one replaces it, so that a clock set
/// meanwhile shows: 10 minutes.
const KEEP: u64 = 10 * 60 * 1000;

/// How far the service's clock may stand from this one before its reading is ignored: 7 days, so a service cannot move
/// corrected times by years.
pub const MAX_OFFSET: u64 = 7 * 86_400_000;

thread_local! {
    static CLOCK: Cell<Option<fn() -> u64>> = const { Cell::new(None) };
}

/// The reading of the service's clock with the shortest round trip: the trip, the service's offset from this clock,
/// and when it came, in milliseconds.
static READING: Mutex<Option<(u64, i64, u64)>> = Mutex::new(None);

/// Milliseconds since the Unix epoch.
pub fn now() -> u64 {
    match CLOCK.get() {
        Some(clock) => clock(),
        None => SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().as_millis() as u64,
    }
}

/// Reads `clock` instead of the system's on this thread.
pub fn set(clock: fn() -> u64) {
    CLOCK.set(Some(clock));
}

/// Takes a reading of the session's own membership service's clock: `service`, its time in its answer to a request sent
/// at `sent` and answered at `received`, by this clock.
pub fn heard(sent: u64, received: u64, service: u64) {
    let trip = received.saturating_sub(sent);
    let offset = service as i64 - (sent + trip / 2) as i64;
    if offset.unsigned_abs() > MAX_OFFSET { return; }
    let mut kept = READING.lock().unwrap();
    if kept.is_none_or(|(best, _, at)| trip <= best || received.saturating_sub(at) > KEEP) {
        *kept = Some((trip, offset, received));
    }
}

/// Whether this process has taken at least one clock reading from its membership service.
pub fn is_synced() -> bool {
    READING.lock().unwrap().is_some()
}

/// Shifts `local_ms` into the session's own membership service's clock iff this process has taken at least one
/// reading, acquiring `READING` once atomically (Astra R8 M4).
pub fn correct_if_synced(local_ms: u64) -> Option<u64> {
    let offset = READING.lock().unwrap().map(|(_, offset, _)| offset)?;
    Some(local_ms.saturating_add_signed(offset))
}

/// Atomically returns `Some(corrected_ms)` iff this process has taken at least one clock reading from its membership
/// service, or `None` while unsynced (preventing races between separate `corrected()` and `is_synced()` reads,
/// Astra R8 M4).
pub fn corrected_if_synced() -> Option<u64> {
    correct_if_synced(now())
}

/// Shifts a local-clock Unix-epoch millisecond timestamp into the session's own membership service's clock, as far as heard.
pub fn correct(local_ms: u64) -> u64 {
    let offset = READING.lock().unwrap().map_or(0, |(_, offset, _)| offset);
    local_ms.saturating_add_signed(offset)
}

/// Milliseconds since the Unix epoch by the session's own membership service's clock, as far as heard: for the times
/// other members see, such as when a message was sent.
pub fn corrected() -> u64 {
    correct(now())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reading_with_the_shortest_round_trip_stands_until_it_is_old() {
        heard(1_000, 1_400, 11_000);
        heard(2_000, 2_100, 12_050);
        heard(3_000, 3_900, 3_450);
        assert_eq!(READING.lock().unwrap().map(|(_, offset, _)| offset), Some(10_000));
        heard(2_100 + KEEP + 1, 2_100 + KEEP + 901, 2_100 + KEEP + 451 + 5_000);
        heard(0, 0, MAX_OFFSET + 1);
        assert_eq!(READING.lock().unwrap().map(|(_, offset, _)| offset), Some(5_000));
        set(|| 1_000);
        assert_eq!(corrected(), 6_000);
        assert_eq!(correct_if_synced(1_000), Some(6_000));
        assert_eq!(corrected_if_synced(), Some(6_000));
    }

    #[test]
    fn corrected_if_synced_is_none_before_first_reading() {
        let _guard = READING.lock().unwrap();
        let prev = *_guard;
        drop(_guard);
        if prev.is_none() {
            assert_eq!(corrected_if_synced(), None);
            assert_eq!(correct_if_synced(123_456), None);
        }
    }
}
