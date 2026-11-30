//! Background polling loop, per-group poll scheduling (`next_poll`), and unbatched `/heads` safety timer.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use lmk_proto::clock::corrected;
use lmk_proto::group::Service;
use tokio::time::{sleep, timeout};

use crate::carrier::{
    CarrierOp, HEADS_OFFLINE_MS, HEADS_WATCHING_MS, REUPLOAD_BACKOFF_MS, epoch_seed, jitter_pct,
};
use crate::held::HOLD_OFF;
use crate::{Inner, State, now};

impl State {
    /// Schedules the next unbatched `/heads` safety check for `gid`.
    pub(crate) fn reset_heads_timer(&mut self, gid: &[u8]) {
        let now = now();
        let seed = now ^ epoch_seed(gid);
        if let Some(g) = self.groups.get_mut(gid) {
            let base = if g.active_healthy_servers > 0 { HEADS_WATCHING_MS } else { HEADS_OFFLINE_MS };
            g.next_heads_check_at = now + jitter_pct(base, 20, seed);
        }
    }

    /// Computes when `polling` should next wake if no step pokes it sooner.
    pub(crate) fn next_poll(&self) -> Option<u64> {
        let now = now();
        let now_corrected = corrected();
        let mut next: Option<u64> = None;
        let mut bump = |at: u64| {
            next = Some(next.map_or(at, |cur| cur.min(at)));
        };
        for (gid, g) in self.groups.iter().filter(|(_, g)| g.mls.active()) {
            let at_head = self.at_head(gid);
            if at_head && let Some(at) = g.summary.wake_at(g.rec.signed, gid) {
                bump(at);
            }
            if at_head && let Some(at) = g.intro.wake_at(now) {
                bump(at);
            }
            if g.rec.pending_epoch_moved.is_some() && let Some(at) = g.epoch_moved.wake_at(now) {
                bump(at);
            }
            if at_head && g.active_healthy_servers > 0 {
                if g.refresh_active {
                    if let Some(at) = g.refresh_next_at {
                        bump(at);
                    }
                } else if let Some(at) = g.reupload.next_at() {
                    bump(at);
                }
            }
            let pending = g.rec.authors.iter().any(|a| !a.held.difference(&a.delivered).is_empty());
            if pending || !g.unopened_meta.is_empty() {
                bump(now + 1_000);
            }
            if let Some(at) = g.evict.next_wakeup(now) {
                bump(at);
            }
        }
        for r in self.admitting_retry.values() {
            if let Some(at) = r.wake_at_or_zero() {
                bump(at);
            }
        }
        for r in self.joining_retry.values() {
            if let Some(at) = r.wake_at_or_zero() {
                bump(at);
            }
        }
        for pending in self.pending_joins.values() {
            bump(now.saturating_add(pending.expires.saturating_sub(now_corrected)));
        }
        for sk in self.invite_sks.values() {
            bump(now.saturating_add(sk.expires.saturating_sub(now_corrected)));
        }
        next
    }
}

impl Inner {
    /// Background polling loop: sweeps expired joins/invite secrets, retries durable outbox items, signs debounced
    /// `Summary`s, reseals the R1-held cut tip at head when dirty, runs paced background refresh rotation, re-checks
    /// waiting `EvictPull`s, opens buffered unopened items, and runs sweep-gated `give_up()`.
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
                st.next_poll()
            };
            match next {
                Some(at) => drop(timeout(Duration::from_millis(at.saturating_sub(now()).max(10)), poked).await),
                None => poked.await,
            }
        }
    }

    fn poll(&self, st: &mut State) -> Result<()> {
        let now_ms = st.tick();
        if let Err(error) = st.sweep_expired_joins() {
            tracing::warn!("sweeping expired joins: {error:#}");
        }
        if let Err(error) = st.sweep_expired_invite_sks() {
            tracing::warn!("sweeping expired invite secrets: {error:#}");
        }
        if let Err(error) = st.poll_admission_outbox(now_ms) {
            tracing::warn!("polling admission outbox: {error:#}");
        }
        let gids: Vec<Vec<u8>> = st.groups.keys().cloned().collect();
        for gid in &gids {
            if let Err(error) = self.poll_group(st, gid, now_ms) {
                tracing::warn!("polling a group: {error:#}");
            }
        }
        Ok(())
    }

    fn poll_group(&self, st: &mut State, gid: &[u8], now_ms: u64) -> Result<()> {
        let Some(g) = st.groups.get(gid) else { return Ok(()) };
        if !g.mls.active() {
            return Ok(());
        }
        let (waiting, has_unopened, retry_intro, retry_epoch_moved) = (
            g.evict.is_waiting(),
            !g.unopened_meta.is_empty(),
            g.intro.is_due(now_ms),
            g.rec.pending_epoch_moved.is_some() && g.epoch_moved.is_due(now_ms),
        );

        // 1. Debounced Summary upload (suppressed while !at_head).
        st.maybe_publish_summary(gid, now_ms)?;

        // 1b. Failed own Intro & pending EpochMoved in-process retries.
        if retry_intro && st.at_head(gid) {
            st.enqueue_own_intro(gid)?;
        }
        if retry_epoch_moved {
            st.enqueue_pending_epoch_moved(gid)?;
        }

        // 2. Reseal only the R1-held cut tip at head when tip state changed.
        if st.group(gid)?.tip_dirty {
            st.reseal_tip(gid)?;
        }

        // 3. Re-check waiting EvictPull (handles bounded 30s/60s offline wait expiration).
        if waiting {
            self.advance(st, gid)?;
        }
        if !st.groups.contains_key(gid) {
            return Ok(());
        }

        // 4. Open buffered unopened ciphertexts whose window/bucket opened up.
        if has_unopened {
            self.open_unopened(st, gid)?;
            self.deliver_ready(st, gid)?;
        }

        // 5. Own unheld refresh ladder (`5m -> 30m -> 2h -> 12h`, `±15%` jitter) + paced rotation (`<= 1/2s`, `<= 500/epoch`).
        if st.at_head(gid) {
            let has_unheld = st.has_unheld(gid)?;
            if !has_unheld {
                let g = st.group_mut(gid)?;
                g.reupload.reset();
                g.refresh_active = false;
                g.refresh_next_at = None;
                g.refresh_stop_seq = None;
            } else {
                let (next_at, healthy, refresh_active) = {
                    let g = st.group(gid)?;
                    (g.reupload.next_at(), g.active_healthy_servers, g.refresh_active)
                };
                if !refresh_active {
                    match next_at {
                        None => {
                            st.group_mut(gid)?
                                .reupload
                                .arm_first_jittered(now_ms, &REUPLOAD_BACKOFF_MS, now_ms ^ epoch_seed(gid));
                        }
                        Some(at) if now_ms >= at && healthy > 0 => {
                            st.start_refresh_rotation(gid, now_ms)?;
                        }
                        _ => {}
                    }
                }
                if st.group(gid)?.refresh_active {
                    let epoch = st.group(gid)?.mls.epoch();
                    let fifo_empty = self.carrier.held_queue_empty(gid, epoch);
                    st.step_refresh_rotation(gid, now_ms, fifo_empty)?;
                }
            }
        }

        // 6. Sweep-gated `give_up()`: if pending messages waited >= HOLD_OFF without a post-open sweep, request PullCurrent.
        if st.groups.contains_key(gid) && st.at_head(gid) {
            let needs_sweep = {
                let g = st.group(gid)?;
                g.active_healthy_servers > 0
                    && g.rec.authors.iter().any(|a| {
                        a.held.difference(&a.delivered).first().is_some_and(|seq| {
                            st.record_at(gid, &a.key.0, a.joined, seq).ok().flatten().is_some_and(|r| {
                                now_ms.saturating_sub(r.opened) >= HOLD_OFF
                                    && !(g.sweep_gen > 0
                                        && g.sweep_gen != r.opened_sweep_gen
                                        && g.last_sweep_started_at > r.opened)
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
    /// (zero cross-group correlation), running every `15m ± 20%` while watching or `60s ± 20%` when `0` carriers are
    /// reachable.
    pub(crate) async fn heads_safety_loop(self: Arc<Self>) {
        loop {
            sleep(Duration::from_secs(5)).await;
            let now_ms = now();
            struct DueHeadCheck {
                gid: Vec<u8>,
                service: Service,
                cap: [u8; 32],
                log_id: Vec<u8>,
            }
            let due_groups: Vec<DueHeadCheck> = {
                let mut st = self.lock();
                st.quiet = true;
                let mut out = Vec::new();
                let gids: Vec<Vec<u8>> = st.groups.keys().cloned().collect();
                for gid in gids {
                    let Some(g) = st.groups.get_mut(&gid) else { continue };
                    if !g.mls.active() {
                        continue;
                    }
                    if g.next_heads_check_at == 0 {
                        let base = if g.active_healthy_servers > 0 { HEADS_WATCHING_MS } else { HEADS_OFFLINE_MS };
                        g.next_heads_check_at = now_ms + jitter_pct(base, 20, now_ms ^ epoch_seed(&gid));
                        continue;
                    }
                    if now_ms >= g.next_heads_check_at {
                        let base = if g.active_healthy_servers > 0 { HEADS_WATCHING_MS } else { HEADS_OFFLINE_MS };
                        g.next_heads_check_at = now_ms + jitter_pct(base, 20, now_ms ^ epoch_seed(&gid));
                        let log_id = g.rec.log.0.clone();
                        let service = g.mls.settings().membership;
                        if let Ok(cap) = st.capability(&log_id) {
                            out.push(DueHeadCheck { gid, service, cap, log_id });
                        }
                    }
                }
                out
            };

            // Strictly unbatched: one `/heads` request per group!
            for DueHeadCheck { gid, service, cap, log_id } in due_groups {
                self.check_head_for_log(&gid, &service, cap, &log_id).await;
            }
        }
    }
}
