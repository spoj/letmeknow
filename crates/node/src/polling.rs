//! Background polling loop, per-group poll scheduling (`next_poll`), and unbatched `/heads` safety timer.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use lmk_proto::group::Service;
use tokio::time::{sleep, timeout};

use crate::carrier::{CarrierOp, HEADS_OFFLINE_MS, HEADS_WATCHING_MS, epoch_seed, jitter_pct};
use crate::held::HOLD_OFF;
use crate::{Inner, State, now};

/// Fast startup `/heads` retry ladder while `!g.initial_head_checked` (`5s -> 10s -> 30s -> 60s`).
const INITIAL_HEADS_BACKOFF_MS: [u64; 4] = [5_000, 10_000, 30_000, 60_000];

pub(crate) struct DueHeadCheck {
    pub(crate) gid: Vec<u8>,
    pub(crate) service: Service,
    pub(crate) cap: [u8; 32],
    pub(crate) log_id: Vec<u8>,
}

impl State {
    /// Schedules the next unbatched `/heads` safety check for `gid` (`15m ± 20%` healthy vs `60s ± 20%` offline)
    /// on the monotonic `MonoClock`.
    pub(crate) fn reset_heads_timer(&mut self, gid: &[u8]) {
        let mono_now = self.mono_ms();
        let seed = mono_now ^ epoch_seed(gid);
        if let Some(g) = self.groups.get_mut(gid) {
            let base = if g.carrier_healthy { HEADS_WATCHING_MS } else { HEADS_OFFLINE_MS };
            g.next_heads_check_at = mono_now.saturating_add(jitter_pct(base, 20, seed));
        }
    }

    /// Selects active groups whose unbatched `/heads` safety timer is due at `self.mono_ms()`, advancing each
    /// group's `next_heads_check_at` on the monotonic `MonoClock` (`0` is strictly the unset/due-now sentinel).
    pub(crate) fn take_due_head_checks(&mut self) -> Vec<DueHeadCheck> {
        let mono_now = self.mono_ms();
        let mut out = Vec::new();
        let gids: Vec<Vec<u8>> = self.groups.keys().cloned().collect();
        for gid in gids {
            let Some(g) = self.groups.get_mut(&gid) else { continue };
            if !g.mls.active() {
                continue;
            }
            if !g.head_ready() {
                let due = g.next_heads_check_at == 0 || mono_now >= g.next_heads_check_at;
                if due {
                    let idx = (g.initial_heads_retry_step as usize).min(INITIAL_HEADS_BACKOFF_MS.len() - 1);
                    g.initial_heads_retry_step = g.initial_heads_retry_step.saturating_add(1);
                    g.next_heads_check_at = mono_now.saturating_add(jitter_pct(
                        INITIAL_HEADS_BACKOFF_MS[idx],
                        20,
                        mono_now ^ epoch_seed(&gid),
                    ));
                    let log_id = g.rec.log.0.clone();
                    let service = g.mls.settings().membership;
                    if let Ok(cap) = self.capability(&log_id) {
                        out.push(DueHeadCheck { gid, service, cap, log_id });
                    }
                }
                continue;
            }
            if g.next_heads_check_at == 0 {
                let base = if g.carrier_healthy { HEADS_WATCHING_MS } else { HEADS_OFFLINE_MS };
                g.next_heads_check_at = mono_now.saturating_add(jitter_pct(base, 20, mono_now ^ epoch_seed(&gid)));
                continue;
            }
            if mono_now >= g.next_heads_check_at {
                let base = if g.carrier_healthy { HEADS_WATCHING_MS } else { HEADS_OFFLINE_MS };
                g.next_heads_check_at = mono_now.saturating_add(jitter_pct(base, 20, mono_now ^ epoch_seed(&gid)));
                let log_id = g.rec.log.0.clone();
                let service = g.mls.settings().membership;
                if let Ok(cap) = self.capability(&log_id) {
                    out.push(DueHeadCheck { gid, service, cap, log_id });
                }
            }
        }
        out
    }

    /// Computes how long `polling` should wait before waking next if no step pokes it sooner.
    pub(crate) fn next_poll_delay(&self, evict_wait: impl Fn(&[u8], &crate::reading::Evict) -> Option<u64>) -> Option<Duration> {
        let wall_now = now();
        let mono_now = self.mono_ms();
        let mut next_wait: Option<u64> = None;
        let mut bump_wait = |wait_ms: u64| {
            next_wait = Some(next_wait.map_or(wait_ms, |cur| cur.min(wait_ms)));
        };
        if self.groups.values().any(|g| !g.mls.active()) {
            bump_wait(1_000);
        }
        for (gid, g) in self.groups.iter().filter(|(_, g)| g.mls.active()) {
            let pending = g.rec.authors.iter().any(|a| !a.held.difference(&a.delivered).is_empty());
            if pending || g.deliver_retry_needed || !g.unopened_meta.is_empty() {
                bump_wait(1_000);
            }
            if let Some(wait_ms) = evict_wait(gid, &g.evict) {
                bump_wait(wait_ms);
            } else if self.held_to(gid).is_ok_and(|h| g.rec.position < h) {
                bump_wait(1_000);
            }
        }
        for r in self.joining_retry.values() {
            if let Some(at) = r.wake_at_or_zero() {
                bump_wait(at.saturating_sub(mono_now));
            }
        }
        for pending in self.pending_joins.values() {
            bump_wait(pending.expiry_local_ms().saturating_sub(wall_now));
        }
        for sk in self.invite_sks.values() {
            bump_wait(sk.expiry_local_ms().saturating_sub(wall_now));
        }
        if !self.notifications_replayed {
            bump_wait(1_000);
        }
        next_wait.map(|ms| Duration::from_millis(ms.max(10)))
    }
}

impl Inner {
    /// Background polling loop: sweeps expired joins/invite secrets, retries durable admission/intro/epoch_moved
    /// outbox items, re-checks waiting `EvictPull`s on backoff/deadline (no 1 Hz polling storm), opens buffered
    /// unopened items, and runs per-epoch pull-gated `give_up()`.
    pub(crate) async fn polling(self: Arc<Self>) {
        loop {
            let poked = self.poke.notified();
            tokio::pin!(poked);
            poked.as_mut().enable();
            let next = {
                let mut st = self.lock();
                if let Err(error) = self.poll(&mut st) {
                    st.warn(None, format!("{error:#}"));
                }
                st.quiet = true;
                self.next_poll_delay(&st)
            };
            #[cfg(test)]
            {
                let mut last = self.poll_last_park.lock().unwrap();
                last.0 += 1;
                last.1 = next;
            }
            match next {
                Some(delay) => drop(timeout(delay, poked).await),
                None => poked.await,
            }
        }
    }

    fn poll(self: &Arc<Self>, st: &mut State) -> Result<()> {
        let mono_now = st.mono_ms();
        if !st.notifications_replayed
            && let Err(error) = st.replay_pending_notifications()
        {
            tracing::warn!("replaying pending notifications: {error:#}");
        }
        if let Err(error) = st.sweep_expired_joins() {
            tracing::warn!("sweeping expired joins: {error:#}");
        }
        if let Err(error) = st.sweep_expired_invite_sks() {
            tracing::warn!("sweeping expired invite secrets: {error:#}");
        }
        if let Err(error) = st.poll_pending_joins(mono_now) {
            tracing::warn!("polling pending joins: {error:#}");
        }
        let gids: Vec<Vec<u8>> = st.groups.keys().cloned().collect();
        for gid in &gids {
            if let Err(error) = self.poll_group(st, gid, mono_now) {
                tracing::warn!("polling a group: {error:#}");
            }
        }
        Ok(())
    }

    pub(crate) fn next_poll_delay(&self, st: &State) -> Option<Duration> {
        let mono_now = st.mono_ms();
        st.next_poll_delay(|_, evict| {
            evict.next_wakeup().map(|at| {
                let rem = at.saturating_sub(mono_now);
                if rem == 0 { 1_000 } else { rem }
            })
        })
    }

    pub(crate) fn poll_group(&self, st: &mut State, gid: &[u8], mono_now: u64) -> Result<()> {
        let Some(g) = st.groups.get(gid) else { return Ok(()) };
        if !g.mls.active() {
            // Retry final delivery + `forget()` for a self-removed group whose `deliver_ready_unconditional`
            // or `forget()` failed transiently (Astra R5 Med #7 / Neon R6 L1).
            let by = g.rec.removed_by.clone();
            self.gone_checked(st, gid, by)?;
            return Ok(());
        }
        let evict_due = g.evict.should_poll_advance(mono_now);
        let apply_due = !g.evict.is_waiting() && st.held_to(gid).is_ok_and(|h| g.rec.position < h);
        let has_unopened = !g.unopened_meta.is_empty();

        // 1. Re-check waiting EvictPull when backoff elapsed or deadline expired, and retry any durable unapplied
        //    log entries after a transient local apply failure.
        if evict_due || apply_due {
            self.advance_and_follow(st, gid)?;
        }
        if !st.groups.contains_key(gid) {
            return Ok(());
        }

        // 3. Open buffered unopened ciphertexts ONLY after `/heads` / catch-up confirms head so startup and
        //    reconnected multi-epoch catch-up never open or deliver ciphertext above a pending removal's `final_seq`.
        //    Only retry `deliver_ready()` on poll when a prior delivery attempt failed (`g.deliver_retry_needed`)
        //    so transient errors recover cleanly without per-second SQLite rewrites during normal gap waits
        //    (Astra R5 Med #7 / Neon L1 / Opus R6 L1).
        let ready_at_head = st.groups.get(gid).is_some_and(crate::G::head_ready);
        if ready_at_head && has_unopened {
            self.open_unopened(st, gid)?;
            self.deliver_ready(st, gid)?;
        } else if ready_at_head && st.groups.get(gid).is_some_and(|g| g.deliver_retry_needed) {
            self.deliver_ready(st, gid)?;
        }

        // 4. Per-epoch pull-gated `give_up()`: gated on `initial_head_checked && at_log_head` so startup and
        //    multi-epoch catch-up never skip gaps and open buffered ciphertext before verifying the final log head.
        if st.groups.get(gid).is_some_and(crate::G::head_ready) && st.at_head(gid) {
            let wall_now = now();
            let needs_sweep = {
                let g = st.group(gid)?;
                g.initial_head_checked
                    && g.carrier_healthy
                    && g.rec.authors.iter().any(|a| {
                        a.held.difference(&a.delivered).first().is_some_and(|seq| {
                            st.record_at(gid, &a.key.0, a.joined, seq).ok().flatten().is_some_and(|r| {
                                let opened_mono = g.record_opened_mono(&r.id);
                                g.record_waited_ms(&r, wall_now, mono_now) >= HOLD_OFF
                                    && g.epochs.keys().any(|ep| {
                                        g.last_pull_started_mono.get(ep).copied().unwrap_or(0) <= opened_mono
                                    })
                            })
                        })
                    })
            };
            if needs_sweep {
                st.carrier_out.push(CarrierOp::PullCurrent { gid: gid.to_vec() });
            }
            self.give_up(st, gid)?;
        }
        Ok(())
    }

    /// Independent unbatched `/heads` safety timer: strictly 1 capability per `ServeClient::heads(&[cap])` request
    /// (zero cross-group correlation), running every `15m ± 20%` while healthy or `60s ± 20%` when carrier is offline.
    pub(crate) async fn heads_safety_loop(self: Arc<Self>) {
        loop {
            sleep(Duration::from_secs(5)).await;
            let due_groups = {
                let mut st = self.lock();
                st.quiet = true;
                st.take_due_head_checks()
            };

            // Strictly unbatched: one `/heads` request per group!
            for DueHeadCheck { gid, service, cap, log_id } in due_groups {
                self.check_head_for_log(&gid, &service, cap, &log_id).await;
            }
        }
    }
}
