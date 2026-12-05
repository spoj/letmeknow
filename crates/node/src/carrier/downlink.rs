//! Inbound single-URL carrier subscription management, per-URL `/sf/1/watch` loops, paginated `/sf/1/pull`,
//! three-phase `ingest_pull_page` (`decode_page` -> `commit_items` -> `post_commit`), `WatchCursors` L1 empty-page
//! skips, and `WakeupGate`.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use ed25519_dalek::VerifyingKey;
use lmk_carrier::{CarrierError, Cursor, EnvelopeCarrier, PullPage};
use lmk_membership::Contradiction;
use lmk_proto::clock::correct_if_synced;
use lmk_proto::peer::{INTRO, Intro, MAX_INTRO, Signed};
use lmk_proto::sf::{self, EpochMoved, SfJoinResponse};
use tokio::time::{Instant, sleep, timeout};
use zeroize::Zeroize;

use super::keys::cursor_key;
use super::store_epoch::{GenToken, StoreEpochGen, WatchCursors};
use super::uplink::advance_backoff;
use super::{
    CarrierManager, MAX_EPOCH_MOVED_JSON, MAX_INTRO_SIGNED_JSON, MAX_JOIN_REQUEST_JSON, MAX_JOIN_RESPONSE_JSON,
    PULL_PAGE_LIMIT, SIGNED_INTRO, WAKEUP_COOLDOWN_MS,
};
use crate::admission::InboundJoinRequest;
use crate::logs::authority;
use crate::{Inner, Step, get, hex, now, put};

#[derive(Default)]
pub(super) struct WakeupState {
    pub(super) in_flight: HashSet<Vec<u8>>,
    /// Groups that received another verified `EpochMoved` hint while a wakeup read was already in flight.
    pub(super) pending: HashSet<Vec<u8>>,
    /// Per-(gid, epoch) no-op poll backoff: `(consecutive_noops, next_allowed_at_ms)`.
    pub(super) cooldowns: HashMap<(Vec<u8>, u64), (u32, u64)>,
}

#[derive(Clone)]
pub(super) enum TagRole {
    GroupEpoch {
        gid: Vec<u8>,
        epoch: u64,
        outer_aead_key: [u8; 32],
    },
    InviteReq {
        gid: Vec<u8>,
        invite_hash: [u8; 32],
        invite_sk: [u8; 32],
    },
    InviteResp {
        secret_hash: [u8; 32],
        joiner_eph_sk: [u8; 32],
        invite_pk: [u8; 32],
    },
}

impl Drop for TagRole {
    fn drop(&mut self) {
        match self {
            TagRole::GroupEpoch { outer_aead_key, .. } => outer_aead_key.zeroize(),
            TagRole::InviteReq { invite_sk, .. } => invite_sk.zeroize(),
            TagRole::InviteResp { joiner_eph_sk, .. } => joiner_eph_sk.zeroize(),
        }
    }
}

pub(super) type UrlSubscriptions = HashMap<String, HashMap<[u8; 32], Vec<TagRole>>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IngestOutcome {
    Ok,
    Wiped,
    Backpressure,
    GateExpired,
}

struct DecodedJoinReq {
    seq: u64,
    gid: Vec<u8>,
    invite_hash: [u8; 32],
    invite_sk: [u8; 32],
    joiner_eph_pk: [u8; 32],
    join: lmk_proto::peer::Join,
}

enum DecodedGroupPayload {
    HeldInline(Vec<u8>),
    Intro { signed: Signed, intro: Intro },
    EpochMoved(EpochMoved),
}

struct DecodedGroupItem {
    item_cursor: u64,
    gid: Vec<u8>,
    epoch: u64,
    payload: DecodedGroupPayload,
}

struct WakeupCandidate {
    gid: Vec<u8>,
    cur_epoch: u64,
    moved_epoch: u64,
    auth: [u8; 32],
    head: lmk_proto::head::Head,
}

struct VerifiedEpochMoved {
    gid: Vec<u8>,
    cur_epoch: u64,
    moved_epoch: u64,
    head: lmk_proto::head::Head,
}

#[derive(Default)]
struct HintCheckResult {
    verified: Vec<VerifiedEpochMoved>,
    /// `(gid, cur_epoch)` for which a signature-verified `EpochMoved` hint was skipped by the per-group
    /// rate limiter; page delivery MUST still be fenced (`mark_log_catchup`) before opening messages on this page
    /// (Astra R7 H1).
    rate_limited: Vec<(Vec<u8>, u64)>,
}

struct DecodedPage {
    group_items: Vec<DecodedGroupItem>,
    join_reqs: Vec<DecodedJoinReq>,
    join_resps: Vec<([u8; 32], [u8; 32], SfJoinResponse)>,
}

pub(super) type OverflowMap = HashMap<(Vec<u8>, u64, lmk_proto::Bytes, u64), u64>;

pub(super) struct PullResult {
    pub(super) backpressure: bool,
    pub(super) gate_expired: bool,
    pub(super) sweep_started: u64,
    pub(super) token: Option<GenToken>,
    /// Minimum overflow cursor recorded per `(gid, epoch, author_key, joined)` during this pull pass.
    pub(super) overflows: OverflowMap,
}

impl PullResult {
    pub(super) fn gate_expired(sweep_started: u64, overflows: OverflowMap) -> Self {
        Self { backpressure: false, gate_expired: true, sweep_started, token: None, overflows }
    }
}

struct CommittedPage {
    backpressure_cursors: HashMap<(Vec<u8>, u64), u64>,
    overflows: OverflowMap,
    storage_error: bool,
    verified_wakeups: Vec<(Vec<u8>, u64)>,
}

impl CarrierManager {
    /// Rebuilds the active subscription map from `State` and starts/notifies per-URL watcher tasks.
    /// Suppresses ordinary group `tag_e` subscriptions while `!st.at_head(gid)` or `!g.initial_head_checked`
    /// (Astra H8: prevents a fast carrier from delivering above a pending removal's `final_seq` before the first
    /// startup `/heads` check completes).
    pub(crate) fn sync_subscriptions(self: &Arc<Self>, inner: &Arc<Inner>) {
        if self.is_shutdown() {
            return;
        }
        let mut new_subs: HashMap<String, HashMap<[u8; 32], Vec<TagRole>>> = HashMap::new();
        {
            let st = inner.read_state();
            let now_local = now();
            let now_corrected = correct_if_synced(now_local);
            for (gid, g) in &st.groups {
                if !g.mls.active() || !st.at_head(gid) || !g.initial_head_checked {
                    continue;
                }
                // Subscribe to every retained epoch in `g.epochs` (`{e - 1, e}`) on its consensus-bound single URL.
                for (&epoch, ec) in &g.epochs {
                    let role = TagRole::GroupEpoch {
                        gid: gid.clone(),
                        epoch,
                        outer_aead_key: ec.keys.outer_aead_key,
                    };
                    new_subs
                        .entry(ec.carrier_url.clone())
                        .or_default()
                        .entry(ec.keys.tag)
                        .or_default()
                        .push(role);
                }
            }
            for ((gid, hash), sk) in &st.invite_sks {
                if sk.is_expired(now_local, now_corrected) {
                    continue;
                }
                let Ok(gid_arr) = <[u8; 16]>::try_from(gid.as_slice()) else { continue };
                let req_ch = sf::join_req_keys(&gid_arr, hash);
                let role = TagRole::InviteReq {
                    gid: gid.clone(),
                    invite_hash: *hash,
                    invite_sk: sk.sk,
                };
                new_subs
                    .entry(sk.carrier_url.clone())
                    .or_default()
                    .entry(req_ch.tag)
                    .or_default()
                    .push(role);
            }
            for (secret_hash, pending) in &st.pending_joins {
                if pending.is_expired(now_local, now_corrected) {
                    continue;
                }
                let role = TagRole::InviteResp {
                    secret_hash: *secret_hash,
                    joiner_eph_sk: pending.joiner_eph_sk,
                    invite_pk: pending.invite_pk,
                };
                new_subs
                    .entry(pending.carrier_url.clone())
                    .or_default()
                    .entry(pending.join_resp_tag)
                    .or_default()
                    .push(role);
            }
        }

        let urls: Vec<String> = new_subs.keys().cloned().collect();
        *self.subscriptions.lock().unwrap() = new_subs;

        let mut watchers = self.watchers.lock().unwrap();
        if self.is_shutdown() || self.spawns_blocked() {
            return;
        }
        watchers.retain(|url, handle| {
            if urls.contains(url) && !handle.is_finished() {
                true
            } else {
                handle.abort();
                false
            }
        });
        for url in urls {
            if !watchers.contains_key(&url) {
                let mgr = self.clone();
                let inner = inner.clone();
                let u = url.clone();
                watchers.insert(url, tokio::spawn(async move { mgr.watch_url_loop(inner, u).await }));
            }
        }
        drop(watchers);
        self.sub_version.fetch_add(1, Ordering::SeqCst);
        self.sub_notify.notify_waiters();
    }

    /// Background watcher task for a single carrier URL: pulls any newly subscribed tags, then runs batched
    /// `/sf/1/watch` (chunks of `<= SF_WATCH_MAX_TAGS = 64`, `timeout = 25 s`), pulling ready tags and detecting
    /// `X-Lmk-Store-Epoch` wipes & cursor rollbacks.
    async fn watch_url_loop(self: Arc<Self>, inner: Arc<Inner>, url: String) {
        let mut cursors = WatchCursors::default();
        let epoch_gen = self.store_epoch_gen(&url);
        let mut last_gen = epoch_gen.completed();
        let mut last_recovery_gen = self.breaker_recovery_gen(&url);

        loop {
            if self.is_shutdown() {
                return;
            }
            // F32: reset `pulled_once` and `ephemeral_cursors` whenever any task processed a store-epoch wipe.
            let cur_gen = epoch_gen.completed();
            if cur_gen != last_gen {
                last_gen = cur_gen;
                cursors.on_wipe();
            }

            let ver = self.sub_version.load(Ordering::SeqCst);
            let tag_map = {
                let subs = self.subscriptions.lock().unwrap();
                subs.get(&url).cloned().unwrap_or_default()
            };
            // L1: on breaker recovery, discard in-memory empty-page group skips so group tags re-verify from durable cursors.
            let cur_recovery_gen = self.breaker_recovery_gen(&url);
            if cur_recovery_gen != last_recovery_gen {
                last_recovery_gen = cur_recovery_gen;
                cursors.on_breaker_recovery(&tag_map);
            }
            if tag_map.is_empty() {
                let notified = self.sub_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.is_shutdown() {
                    return;
                }
                if self.sub_version.load(Ordering::SeqCst) == ver {
                    notified.await;
                }
                continue;
            }

            cursors.retain_subscribed(&tag_map);

            let Some(attempt) = self.try_acquire_attempt(&url) else {
                let wait_ms = self.next_open_wait(&url).unwrap_or(5_000);
                let notified = self.sub_notify.notified();
                tokio::select! {
                    _ = sleep(Duration::from_millis(wait_ms.max(50))) => {}
                    _ = notified => {}
                }
                continue;
            };

            let carrier = match self.get_carrier(&url) {
                Ok(c) => c,
                Err(err) => {
                    tracing::debug!("carrier handle for {url} failed in watcher: {err:#}");
                    self.record_error(&inner, &url, &CarrierError::Transport(format!("{err:#}")));
                    drop(attempt);
                    if !self.is_backed_off(&url) {
                        let notified = self.sub_notify.notified();
                        tokio::select! {
                            _ = sleep(Duration::from_secs(1)) => {}
                            _ = notified => {}
                        }
                    }
                    continue;
                }
            };

            // 1. Initial catch-up pull for any newly subscribed tags.
            let mut pull_failed = false;
            let mut any_backpressure = false;
            for (&tag, roles) in &tag_map {
                if cursors.was_pulled(&tag) {
                    continue;
                }
                match self.pull_tag_to_head(&inner, &url, &carrier, tag, roles, &mut cursors, None).await {
                    Ok(res) => {
                        if res.backpressure {
                            any_backpressure = true;
                        } else {
                            cursors.mark_pulled(tag);
                            if let Some(tok) = res.token {
                                self.note_group_pull_completed(&inner, &url, roles, res.sweep_started, tok);
                            }
                        }
                    }
                    Err(err) => {
                        tracing::debug!("initial pull on {url} failed: {err}");
                        self.record_error(&inner, &url, &err);
                        pull_failed = true;
                        break;
                    }
                }
            }
            if pull_failed {
                drop(attempt);
                if !self.is_backed_off(&url) {
                    let notified = self.sub_notify.notified();
                    tokio::select! {
                        _ = sleep(Duration::from_secs(5)) => {}
                        _ = notified => {}
                    }
                }
                continue;
            }
            if any_backpressure {
                drop(attempt);
                let notified = self.sub_notify.notified();
                tokio::select! {
                    _ = sleep(Duration::from_secs(1)) => {}
                    _ = notified => {}
                }
                continue;
            }

            // 2. Build `(tag, cursor)` pairs for `/sf/1/watch` (chunks of <= 64).
            let mut watch_pairs: Vec<([u8; 32], Cursor)> = Vec::with_capacity(tag_map.len());
            {
                let st = inner.read_state();
                for (&tag, roles) in &tag_map {
                    let c = cursors.cursor(&st, &url, tag, roles);
                    watch_pairs.push((tag, Cursor::from_u64(c)));
                }
            }

            let is_probe = attempt.probe_id.is_some();
            let chunk_timeout = if is_probe {
                Duration::ZERO
            } else if watch_pairs.len() > sf::SF_WATCH_MAX_TAGS {
                Duration::from_secs(5)
            } else {
                Duration::from_millis(sf::SF_WATCH_MAX_TIMEOUT_MS)
            };

            let mut watch_failed = false;
            for chunk in watch_pairs.chunks(sf::SF_WATCH_MAX_TAGS) {
                if self.is_shutdown() {
                    return;
                }
                let notified = self.sub_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.sub_version.load(Ordering::SeqCst) != ver {
                    break;
                }
                // Require a valid GenToken for EVERY watch (Astra H4): if a store-epoch reset is currently
                // in flight, pause briefly and retry instead of running an unfenced watch.
                let Some(watch_token) = epoch_gen.token() else {
                    sleep(Duration::from_millis(25)).await;
                    break;
                };
                let res = tokio::select! {
                    r = carrier.watch(chunk, chunk_timeout) => r,
                    _ = &mut notified => break,
                };
                match res {
                    Ok(watch_res) => {
                        let completion = self.complete_carrier_success(&inner, &url, watch_res.store_epoch, watch_token);
                        if completion.hydration_failed {
                            any_backpressure = true;
                            break;
                        }
                        let cur_gen = epoch_gen.completed();
                        if completion.wiped || cur_gen != last_gen {
                            last_gen = cur_gen;
                            cursors.on_wipe();
                            break;
                        }
                        for (ready_tag, head_cursor) in watch_res.ready {
                            let Some(roles) = tag_map.get(&ready_tag) else { continue };
                            let head_seq = head_cursor.as_u64().unwrap_or(0);
                            let cur_seq = {
                                let st = inner.read_state();
                                cursors.cursor(&st, &url, ready_tag, roles)
                            };
                            if head_seq <= cur_seq {
                                continue;
                            }
                            match self
                                .pull_tag_to_head(&inner, &url, &carrier, ready_tag, roles, &mut cursors, None)
                                .await
                            {
                                Ok(res) => {
                                    if res.backpressure {
                                        any_backpressure = true;
                                    } else if let Some(tok) = res.token {
                                        self.note_group_pull_completed(
                                            &inner,
                                            &url,
                                            roles,
                                            res.sweep_started,
                                            tok,
                                        );
                                    }
                                }
                                Err(err) => {
                                    tracing::debug!("ready pull on {url} failed: {err}");
                                    self.record_error(&inner, &url, &err);
                                    watch_failed = true;
                                    break;
                                }
                            }
                        }
                        if watch_failed || is_probe || any_backpressure {
                            break;
                        }
                    }
                    Err(err) => {
                        tracing::debug!("watch on {url} failed: {err}");
                        self.record_error(&inner, &url, &err);
                        watch_failed = true;
                        break;
                    }
                }
            }
            drop(attempt);
            if watch_failed && !self.is_backed_off(&url) {
                let notified = self.sub_notify.notified();
                tokio::select! {
                    _ = sleep(Duration::from_secs(5)) => {}
                    _ = notified => {}
                }
            } else if any_backpressure {
                let notified = self.sub_notify.notified();
                tokio::select! {
                    _ = sleep(Duration::from_secs(1)) => {}
                    _ = notified => {}
                }
            }
        }
    }

    /// Paginated `/sf/1/pull` from persisted `durable_cursor` (or an explicit `start_cursor` when recovering an
    /// author's overflow-dropped suffix without regressing `durable_cursor`) until `!has_more`, committing each page
    /// and cursor atomically inside ONE `Step` transaction. Returns `Ok(true)` iff local receive-bucket backpressure
    /// or a storage error paused cursor advancement before the end of the page.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn pull_tag_to_head(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        url: &str,
        carrier: &Arc<dyn EnvelopeCarrier>,
        tag: [u8; 32],
        roles: &[TagRole],
        cursors: &mut WatchCursors,
        per_page_timeout: Option<Duration>,
    ) -> Result<PullResult, CarrierError> {
        self.pull_tag_from(inner, url, carrier, tag, roles, cursors, per_page_timeout, None).await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn pull_tag_from(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        url: &str,
        carrier: &Arc<dyn EnvelopeCarrier>,
        tag: [u8; 32],
        roles: &[TagRole],
        cursors: &mut WatchCursors,
        per_page_timeout: Option<Duration>,
        explicit_cursor: Option<(u64, Option<GenToken>)>,
    ) -> Result<PullResult, CarrierError> {
        self.pull_tag_from_with_hook(
            inner,
            url,
            carrier,
            tag,
            roles,
            cursors,
            per_page_timeout,
            explicit_cursor,
            || {},
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn pull_tag_from_with_hook<F: FnMut()>(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        url: &str,
        carrier: &Arc<dyn EnvelopeCarrier>,
        tag: [u8; 32],
        roles: &[TagRole],
        cursors: &mut WatchCursors,
        per_page_timeout: Option<Duration>,
        explicit_cursor: Option<(u64, Option<GenToken>)>,
        before_sample: F,
    ) -> Result<PullResult, CarrierError> {
        self.pull_tag_from_inner(
            inner,
            url,
            carrier,
            tag,
            roles,
            cursors,
            per_page_timeout,
            explicit_cursor,
            None,
            before_sample,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn pull_tag_from_inner<F: FnMut()>(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        url: &str,
        carrier: &Arc<dyn EnvelopeCarrier>,
        tag: [u8; 32],
        roles: &[TagRole],
        cursors: &mut WatchCursors,
        per_page_timeout: Option<Duration>,
        explicit_cursor: Option<(u64, Option<GenToken>)>,
        evict_health: Option<(&[u8], u64)>,
        mut before_sample: F,
    ) -> Result<PullResult, CarrierError> {
        let epoch_gen = self.store_epoch_gen(url);
        let mut explicit_cursor = explicit_cursor;
        let mut pass_token: Option<GenToken> = None;
        let mut sweep_started = self.mono_ms();
        let mut overflows: HashMap<(Vec<u8>, u64, lmk_proto::Bytes, u64), u64> = HashMap::new();
        loop {
            if self.is_shutdown() {
                return Ok(PullResult {
                    backpressure: false,
                    gate_expired: false,
                    sweep_started,
                    token: None,
                    overflows,
                });
            }
            if let Some((evict_gid, evict_pos)) = evict_health
                && !matches!(
                    super::sweep::check_evict_gate(inner, evict_gid, evict_pos),
                    super::sweep::EvictGateState::Remaining(_)
                )
            {
                return Ok(PullResult::gate_expired(sweep_started, overflows));
            }
            before_sample();
            let Some(token) = epoch_gen.token() else {
                sleep(Duration::from_millis(10)).await;
                continue;
            };
            match pass_token {
                None => {
                    // Astra H4 + R4-3: compare the explicit cursor's captured `GenToken` directly against the
                    // exact `token` sampled for this first request (zero gap between validation and sampling!).
                    // If a wipe intervened before or while sampling `token`, clamp the numeric cursor to `0` so
                    // an old cursor can NEVER be dispatched on a replacement store.
                    if let Some((ref mut c, ref mut cur_tok)) = explicit_cursor {
                        if *cur_tok != Some(token) {
                            *c = 0;
                        }
                        *cur_tok = Some(token);
                    }
                    pass_token = Some(token);
                    sweep_started = self.mono_ms();
                }
                Some(prev) if prev != token => {
                    cursors.reset_tag(tag);
                    if let Some((ref mut c, ref mut cur_tok)) = explicit_cursor {
                        *c = 0;
                        *cur_tok = Some(token);
                    }
                    overflows.clear();
                    pass_token = Some(token);
                    sweep_started = self.mono_ms();
                }
                Some(_) => {}
            }
            let cur_seq = match explicit_cursor {
                Some((c, _)) => c,
                None => {
                    let st = inner.read_state();
                    cursors.cursor(&st, url, tag, roles)
                }
            };
            let cursor = Cursor::from_u64(cur_seq);
            if let Some((evict_gid, evict_pos)) = evict_health {
                #[cfg(test)]
                {
                    let hook = self.evict_pre_dispatch_hook.lock().unwrap().clone();
                    if let Some(hook) = hook {
                        hook();
                    }
                }
                let mut st = inner.lock_state();
                let fast_commits = inner.fast_commits.lock().unwrap();
                let mono_now = st.mono_ms();
                let fast_cap = fast_commits
                    .get(evict_gid)
                    .is_some_and(|&n| n > 0)
                    .then_some(crate::reading::EVICT_WAIT_FAST_MS);
                let Some(g) = st.groups.get_mut(evict_gid).filter(|g| {
                    g.mls.active()
                        && g.evict.is_waiting_at(evict_pos)
                        && !g.evict.timed_out_capped(mono_now, fast_cap)
                }) else {
                    return Ok(PullResult::gate_expired(sweep_started, overflows));
                };
                // Stamp URL attempt ONLY after cursor resolution, under `state -> fast_commits`, using the
                // fresh post-lookup time sample right before releasing locks and calling `carrier.pull`
                // (Astra R2 H2 / R5 Med #1).
                g.evict.record_attempted_url(evict_pos, url, mono_now);
            }
            let page: PullPage = match per_page_timeout {
                Some(limit) => match timeout(limit, carrier.pull(&tag, &cursor, PULL_PAGE_LIMIT)).await {
                    Ok(res) => res?,
                    Err(_) => return Err(CarrierError::Timeout),
                },
                None => carrier.pull(&tag, &cursor, PULL_PAGE_LIMIT).await?,
            };
            if !epoch_gen.still(&token) {
                cursors.reset_tag(tag);
                if let Some((ref mut c, ref mut cur_tok)) = explicit_cursor {
                    *c = 0;
                    *cur_tok = None;
                }
                pass_token = None;
                overflows.clear();
                continue;
            }
            let completion = self.complete_carrier_success_with_evict(
                inner,
                url,
                page.store_epoch.clone(),
                token,
                evict_health,
            );
            if completion.hydration_failed {
                return Ok(PullResult {
                    backpressure: true,
                    gate_expired: false,
                    sweep_started,
                    token: None,
                    overflows,
                });
            }
            if completion.wiped || !epoch_gen.still(&token) {
                cursors.reset_tag(tag);
                if let Some((ref mut c, ref mut cur_tok)) = explicit_cursor {
                    *c = 0;
                    *cur_tok = None;
                }
                pass_token = None;
                overflows.clear();
                continue;
            }
            if let Some((evict_gid, evict_pos)) = evict_health {
                let st = inner.read_state();
                let live_gate = inner.with_fast_cap_read(&st, evict_gid, |st, mono_now, fast_cap| {
                    st.groups.get(evict_gid).is_some_and(|g| {
                        g.mls.active()
                            && g.evict.is_waiting_at(evict_pos)
                            && !g.evict.timed_out_capped(mono_now, fast_cap)
                    })
                });
                if !live_gate {
                    return Ok(PullResult::gate_expired(sweep_started, overflows));
                }
            }
            if explicit_cursor.is_none()
                && completion.recovered
                && roles.iter().all(|r| matches!(r, TagRole::GroupEpoch { .. }))
                && cursors.take_empty_page_skip(&tag)
            {
                // L1: on breaker recovery, drop any pre-outage in-memory empty-page skip and re-pull from durable cursor.
                continue;
            }
            let next_seq = page.next_cursor.as_u64().unwrap_or(cur_seq);
            let (outcome, page_overflows) = self.ingest_pull_page_with_evict(
                inner,
                url,
                tag,
                roles,
                &page,
                next_seq,
                cursors,
                &epoch_gen,
                token,
                evict_health,
            );
            match outcome {
                IngestOutcome::Wiped => {
                    cursors.reset_tag(tag);
                    if let Some((ref mut c, ref mut cur_tok)) = explicit_cursor {
                        *c = 0;
                        *cur_tok = None;
                    }
                    pass_token = None;
                    overflows.clear();
                    continue;
                }
                IngestOutcome::GateExpired => {
                    return Ok(PullResult::gate_expired(sweep_started, overflows));
                }
                IngestOutcome::Backpressure => {
                    for (k, c) in page_overflows {
                        overflows.entry(k).and_modify(|prev| *prev = (*prev).min(c)).or_insert(c);
                    }
                    return Ok(PullResult {
                        backpressure: true,
                        gate_expired: false,
                        sweep_started,
                        token: None,
                        overflows,
                    });
                }
                IngestOutcome::Ok => {
                    for (k, c) in page_overflows {
                        overflows.entry(k).and_modify(|prev| *prev = (*prev).min(c)).or_insert(c);
                    }
                }
            }
            if !page.has_more || next_seq <= cur_seq {
                return Ok(PullResult {
                    backpressure: false,
                    gate_expired: false,
                    sweep_started,
                    token: Some(token),
                    overflows,
                });
            }
            if let Some((ref mut c, _)) = explicit_cursor {
                *c = next_seq;
            }
        }
    }

    /// Phase 1 (outside `inner.lock()`): open outer envelopes, enforce raw size caps, deserialize JSON, and verify
    /// Intro Ed25519 signatures so malformed/forged floods never stall `Mutex<State>`.
    fn decode_page(&self, tag: [u8; 32], roles: &[TagRole], page: &PullPage) -> DecodedPage {
        let mut join_reqs: Vec<DecodedJoinReq> = Vec::new();
        let mut join_resps: Vec<([u8; 32], [u8; 32], SfJoinResponse)> = Vec::new();
        let mut group_items: Vec<DecodedGroupItem> = Vec::new();

        for item in &page.items {
            let item_cursor = item.cursor.as_u64().unwrap_or(0);
            for role in roles {
                match role {
                    TagRole::GroupEpoch { gid, epoch, outer_aead_key } => {
                        let Ok((kind, payload)) = sf::open_v1(&tag, outer_aead_key, &item.wire) else {
                            continue;
                        };
                        let parsed = match kind {
                            sf::SF_KIND_HELD_INLINE => Some(DecodedGroupPayload::HeldInline(payload)),
                            sf::SF_KIND_INTRO => {
                                if payload.len() <= MAX_INTRO_SIGNED_JSON
                                    && let Ok(signed) = serde_json::from_slice::<Signed>(&payload)
                                    && signed.body.0.len() + signed.sig.0.len() <= SIGNED_INTRO
                                    && signed.sig.0.len() == 64
                                    && let Ok(intro) = serde_json::from_slice::<Intro>(&signed.body.0)
                                    && intro.text.as_ref().is_none_or(|t| t.len() <= MAX_INTRO)
                                    && lmk_core::group::verify(&intro.member.0, INTRO, &signed.body.0, &signed.sig.0)
                                {
                                    Some(DecodedGroupPayload::Intro { signed, intro })
                                } else {
                                    None
                                }
                            }
                            sf::SF_KIND_EPOCH_MOVED => {
                                if payload.len() <= MAX_EPOCH_MOVED_JSON
                                    && let Ok(moved) = serde_json::from_slice::<EpochMoved>(&payload)
                                {
                                    Some(DecodedGroupPayload::EpochMoved(moved))
                                } else {
                                    None
                                }
                            }
                            _ => None,
                        };
                        if let Some(payload) = parsed {
                            group_items.push(DecodedGroupItem {
                                item_cursor,
                                gid: gid.clone(),
                                epoch: *epoch,
                                payload,
                            });
                        }
                    }
                    TagRole::InviteReq { gid, invite_hash, invite_sk } => {
                        if let Ok((sf::SF_KIND_JOIN_REQUEST, payload, joiner_eph_pk)) =
                            sf::open_v2(&tag, invite_sk, &item.wire)
                            && payload.len() <= MAX_JOIN_REQUEST_JSON
                            && let Ok(join) = serde_json::from_slice::<lmk_proto::peer::Join>(&payload)
                        {
                            join_reqs.push(DecodedJoinReq {
                                seq: item_cursor,
                                gid: gid.clone(),
                                invite_hash: *invite_hash,
                                invite_sk: *invite_sk,
                                joiner_eph_pk,
                                join,
                            });
                        }
                    }
                    TagRole::InviteResp { secret_hash, joiner_eph_sk, invite_pk } => {
                        if item.wire.len() >= 33
                            && item.wire[1..33] == *invite_pk
                            && let Ok((sf::SF_KIND_JOIN_RESPONSE, payload, sender_eph_pk)) =
                                sf::open_v2(&tag, joiner_eph_sk, &item.wire)
                            && sender_eph_pk == *invite_pk
                            && payload.len() <= MAX_JOIN_RESPONSE_JSON
                            && let Ok(resp) = serde_json::from_slice::<SfJoinResponse>(&payload)
                        {
                            join_resps.push((*secret_hash, sender_eph_pk, resp));
                        }
                    }
                }
            }
        }

        DecodedPage { group_items, join_reqs, join_resps }
    }

    /// Phase 1.5 (outside `inner.lock()`): rate-limit and Ed25519-verify any `EpochMoved` hints in `group_items`
    /// BEFORE Phase 2 (`commit_items`) opens/delivers messages from the same page (Astra R6 H1 / R7 H1).
    fn verify_epoch_moved_hints(
        &self,
        inner: &Arc<Inner>,
        group_items: &[DecodedGroupItem],
    ) -> HintCheckResult {
        if !group_items.iter().any(|it| matches!(it.payload, DecodedGroupPayload::EpochMoved(_))) {
            return HintCheckResult::default();
        }
        let candidates: Vec<WakeupCandidate> = {
            let st = inner.read_state();
            let mut out = Vec::new();
            for decoded in group_items {
                let DecodedGroupPayload::EpochMoved(moved) = &decoded.payload else { continue };
                let Some(g) = st.groups.get(&decoded.gid) else { continue };
                let cur_epoch = g.mls.epoch();
                let log_id = &g.rec.log.0;
                let cur_len = st.logs.get(log_id).map_or(0, |l| l.length());
                if moved.epoch > cur_epoch
                    && moved.head.log_ref.as_slice() == log_id.as_slice()
                    && moved.head.length > cur_len
                    && let Ok(auth) = authority(&g.mls.settings().membership)
                {
                    out.push(WakeupCandidate {
                        gid: decoded.gid.clone(),
                        cur_epoch,
                        moved_epoch: moved.epoch,
                        auth,
                        head: moved.head.clone(),
                    });
                }
            }
            out
        };
        type SeenHintCandidate = (Vec<u8>, u64, u64, u64, [u8; 32], Vec<u8>);
        let mut seen_candidates: HashSet<SeenHintCandidate> = HashSet::new();
        let mut verified_groups: HashSet<(Vec<u8>, u64)> = HashSet::new();
        let mut verified = Vec::new();
        let mut rate_limited: Vec<(Vec<u8>, u64)> = Vec::new();
        for WakeupCandidate { gid, cur_epoch, moved_epoch, auth, head } in candidates {
            let key = (gid.clone(), cur_epoch);
            if verified_groups.contains(&key) {
                continue;
            }
            if !seen_candidates.insert((
                gid.clone(),
                cur_epoch,
                head.length,
                head.time,
                head.hash,
                head.sig.0.clone(),
            )) {
                continue;
            }
            let Ok(vk) = VerifyingKey::from_bytes(&auth) else { continue };
            if !head.verify(&vk) {
                continue;
            }
            if !self.epoch_moved_verify_times.lock().unwrap().try_take(gid.clone(), self.mono_ms()) {
                if !rate_limited.contains(&key) {
                    rate_limited.push(key);
                }
                continue;
            }
            verified_groups.insert(key.clone());
            rate_limited.retain(|k| k != &key);
            verified.push(VerifiedEpochMoved { gid, cur_epoch, moved_epoch, head });
        }
        HintCheckResult { verified, rate_limited }
    }

    /// Phase 2 (inside `Step`): applies verified AND rate-limited `EpochMoved` hints (fencing `at_log_head = false`
    /// and recording verified `seen_heads` BEFORE any message in the page is opened/delivered, Astra R6 H1 / R7 H1),
    /// ingests all decoded group items, and advances `durable_cursor` monotonically.
    /// Distinguishes storage errors (`Err(err)` -> abort further page ingestion for `(gid, epoch)`, cap cursor before
    /// the failing item so it remains retryable) from invalid wire items (`Ok(false)` -> skip item).
    #[allow(clippy::too_many_arguments)]
    fn commit_items(
        &self,
        inner: &Arc<Inner>,
        st: &mut Step<'_>,
        url: &str,
        roles: &[TagRole],
        page: &PullPage,
        next_seq: u64,
        group_items: Vec<DecodedGroupItem>,
        hints: HintCheckResult,
    ) -> CommittedPage {
        let mut backpressure_cursors: HashMap<(Vec<u8>, u64), u64> = HashMap::new();
        let mut overflows: HashMap<(Vec<u8>, u64, lmk_proto::Bytes, u64), u64> = HashMap::new();
        let mut storage_error = false;
        let mut verified_wakeups: Vec<(Vec<u8>, u64)> = Vec::new();
        let mut ingested_any = false;

        // Astra R6 H1: fence `at_log_head = false`, clear `log.verified`, and record verified signed `Head` into
        // `log.seen_heads` BEFORE ingesting ANY `HeldInline` / `Intro` item from this page so neither a same-page
        // excluded message nor an older in-flight `/heads` response at the pre-hint length can deliver above a
        // pending removal's `final_seq`.
        for VerifiedEpochMoved { gid, cur_epoch, moved_epoch, head } in hints.verified {
            let Some(log_id) = st
                .groups
                .get(&gid)
                .filter(|g| g.mls.epoch() == cur_epoch && moved_epoch > cur_epoch)
                .map(|g| g.rec.log.0.clone())
            else {
                continue;
            };
            if head.log_ref.as_slice() != log_id.as_slice() {
                continue;
            }
            let cur_len = st.logs.get(&log_id).map_or(0, |l| l.length());
            if head.length <= cur_len {
                continue;
            }
            let conflict = st
                .logs
                .get(&log_id)
                .and_then(|l| l.seen_heads.get(&head.length))
                .and_then(|(seen, _)| (seen.hash != head.hash).then(|| seen.clone()));
            if let Some(ours) = conflict {
                let contradiction = Contradiction { ours, theirs: head };
                inner.contradicted(st, &log_id, &contradiction, "the carrier");
            } else if let Some(log) = st.logs.get_mut(&log_id) {
                log.seen_heads.entry(head.length).or_insert((head, Instant::now()));
                log.verified = None;
            }
            if let Err(err) = st.fence_log_catchup(&gid) {
                tracing::warn!("persisting catchup_fenced for {}: {err:#}", hex(&gid));
                storage_error = true;
                backpressure_cursors.entry((gid.clone(), cur_epoch)).or_insert(0);
            }
            verified_wakeups.push((gid, cur_epoch));
            ingested_any = true;
        }

        // Astra R7 H1: if a signature-verified `EpochMoved` hint on this page hit the per-group rate limiter,
        // do NOT treat the page as verified-at-head: clear `at_log_head`, `log.verified`, reset
        // `next_heads_check_at = 0` (`mark_log_catchup()`), persist `catchup_fenced`, and wake bounded catch-up
        // BEFORE opening/delivering ANY message from this page. Forged hints never enter `rate_limited`.
        for (gid, cur_epoch) in hints.rate_limited {
            let Some(log_id) = st
                .groups
                .get(&gid)
                .filter(|g| g.mls.epoch() == cur_epoch)
                .map(|g| g.rec.log.0.clone())
            else {
                continue;
            };
            if let Some(log) = st.logs.get_mut(&log_id) {
                log.verified = None;
            }
            if let Err(err) = st.fence_log_catchup(&gid) {
                tracing::warn!("persisting catchup_fenced for {}: {err:#}", hex(&gid));
                storage_error = true;
                backpressure_cursors.entry((gid.clone(), cur_epoch)).or_insert(0);
            }
            let key = (gid, cur_epoch);
            if !verified_wakeups.contains(&key) {
                verified_wakeups.push(key);
            }
            ingested_any = true;
        }

        for decoded in group_items {
            if !st.groups.contains_key(&decoded.gid) {
                continue;
            }
            if backpressure_cursors.contains_key(&(decoded.gid.clone(), decoded.epoch)) {
                continue;
            }
            match decoded.payload {
                DecodedGroupPayload::HeldInline(ciphertext) => {
                    match inner.take_from_carrier(st, &decoded.gid, ciphertext, Some(decoded.item_cursor)) {
                        Ok((true, _)) => {
                            // Backpressure: cap durable_cursor strictly before this item so it retries.
                            backpressure_cursors
                                .entry((decoded.gid, decoded.epoch))
                                .or_insert(decoded.item_cursor.saturating_sub(1));
                        }
                        Ok((false, ovf)) => {
                            if let Some((author_key, joined, from_cursor)) = ovf {
                                overflows
                                    .entry((decoded.gid.clone(), decoded.epoch, author_key, joined))
                                    .and_modify(|prev| *prev = (*prev).min(from_cursor))
                                    .or_insert(from_cursor);
                            }
                            ingested_any = true;
                        }
                        Err(err) => {
                            // Storage error: abort remaining page ingestion for this (gid, epoch) and leave cursor retryable!
                            tracing::warn!("storage error taking HeldInline for {}: {err:#}", hex(&decoded.gid));
                            storage_error = true;
                            backpressure_cursors
                                .entry((decoded.gid, decoded.epoch))
                                .or_insert(decoded.item_cursor.saturating_sub(1));
                        }
                    }
                }
                DecodedGroupPayload::Intro { signed, intro } => {
                    match st.ingest_intro_parsed(&decoded.gid, signed, intro, true) {
                        Ok(_) => {
                            ingested_any = true;
                        }
                        Err(err) => {
                            tracing::warn!("storage error ingesting Intro for {}: {err:#}", hex(&decoded.gid));
                            storage_error = true;
                            backpressure_cursors
                                .entry((decoded.gid, decoded.epoch))
                                .or_insert(decoded.item_cursor.saturating_sub(1));
                        }
                    }
                }
                DecodedGroupPayload::EpochMoved(_) => {
                    // Already verified and fenced before page ingestion above.
                    ingested_any = true;
                }
            }
        }

        // Advance durable_cursor monotonically ONLY for still-active retained epochs on non-empty pages,
        // never regressing backwards and never advancing past a backpressured or storage-failed item.
        if !page.items.is_empty() && next_seq <= i64::MAX as u64 {
            for role in roles {
                if let TagRole::GroupEpoch { gid, epoch, .. } = role
                    && st.groups.get(gid).is_some_and(|g| g.epochs.contains_key(epoch))
                {
                    let key = cursor_key(gid, *epoch, url);
                    let existing = get::<u64>(&st.provider, &key).ok().flatten().unwrap_or(0);
                    let target = match backpressure_cursors.get(&(gid.clone(), *epoch)) {
                        Some(&capped) => existing.max(capped),
                        None => existing.max(next_seq),
                    };
                    if target > existing
                        && let Err(err) = put(&st.provider, &key, &target)
                    {
                        tracing::warn!("persisting durable_cursor for {}: {err:#}", hex(gid));
                        storage_error = true;
                    }
                }
            }
        }
        if !ingested_any {
            st.quiet = true;
        }
        CommittedPage { backpressure_cursors, overflows, storage_error, verified_wakeups }
    }

    /// Phase 3 (outside `Step`): trigger verified `EpochMoved` wakeups, dispatch bounded join requests, update
    /// ephemeral cursors (L1 empty-page skips), and spawn join-response handlers.
    #[allow(clippy::too_many_arguments)]
    fn post_commit(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        tag: [u8; 32],
        roles: &[TagRole],
        page: &PullPage,
        next_seq: u64,
        cursors: &mut WatchCursors,
        committed: CommittedPage,
        join_reqs: Vec<DecodedJoinReq>,
        join_resps: Vec<([u8; 32], [u8; 32], SfJoinResponse)>,
    ) -> IngestOutcome {
        for (gid, cur_epoch) in committed.verified_wakeups {
            self.trigger_wakeup(inner, gid, cur_epoch);
        }

        let mut join_backpressure_cursor: Option<u64> = None;
        let mut to_spawn = Vec::new();
        for DecodedJoinReq { seq, gid, invite_hash, invite_sk, joiner_eph_pk, join } in join_reqs {
            let Ok(permit) = self.join_handler_sem.clone().try_acquire_owned() else {
                tracing::debug!(
                    "deferring concurrent join request at seq {seq} for {} (semaphore full)",
                    hex(&gid)
                );
                join_backpressure_cursor = Some(seq.saturating_sub(1));
                break;
            };
            let req = InboundJoinRequest { invite_sk, joiner_eph_pk, join };
            let Some(admitted) = inner.try_reserve_join_request_slot(gid.clone(), invite_hash, req, permit) else {
                tracing::debug!(
                    "deferring rate-limited join request at seq {seq} for {}",
                    hex(&gid)
                );
                join_backpressure_cursor = Some(seq.saturating_sub(1));
                break;
            };
            to_spawn.push(admitted);
        }
        for admitted in to_spawn {
            let inner = inner.clone();
            let gid_task = admitted.gid().to_vec();
            self.spawn_group_task(gid_task, async move {
                inner.handle_join_request(admitted).await;
            });
        }

        let has_invite_role =
            roles.iter().any(|r| matches!(r, TagRole::InviteReq { .. } | TagRole::InviteResp { .. }));
        if page.items.is_empty() {
            // L1: keep empty-page skips strictly in-memory so expired/evicted tags don't spin `/sf/1/watch`.
            cursors.advance_ephemeral(tag, next_seq);
        } else if has_invite_role {
            let target = match join_backpressure_cursor {
                Some(capped) => capped,
                None => next_seq,
            };
            cursors.advance_ephemeral(tag, target);
        } else if !committed.storage_error && committed.backpressure_cursors.is_empty() {
            cursors.clear_tag(&tag);
        }
        for (secret_hash, sender_eph_pk, resp) in join_resps {
            let inner = inner.clone();
            self.spawn_task(async move {
                inner.handle_join_response(secret_hash, sender_eph_pk, resp).await;
            });
        }
        if !committed.storage_error && committed.backpressure_cursors.is_empty() && join_backpressure_cursor.is_none() {
            IngestOutcome::Ok
        } else {
            IngestOutcome::Backpressure
        }
    }

    /// Ingests one `/pull` page atomically inside ONE `Step` transaction (for group boxes) and spawns async handlers
    /// for verified `EpochMoved` wakeups, `SfJoinRequest`s, and `SfJoinResponse`s.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn ingest_pull_page(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        url: &str,
        tag: [u8; 32],
        roles: &[TagRole],
        page: &PullPage,
        next_seq: u64,
        cursors: &mut WatchCursors,
        epoch_gen: &StoreEpochGen,
        token: GenToken,
    ) -> (IngestOutcome, OverflowMap) {
        self.ingest_pull_page_with_evict(inner, url, tag, roles, page, next_seq, cursors, epoch_gen, token, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn ingest_pull_page_with_evict(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        url: &str,
        tag: [u8; 32],
        roles: &[TagRole],
        page: &PullPage,
        next_seq: u64,
        cursors: &mut WatchCursors,
        _epoch_gen: &StoreEpochGen,
        token: GenToken,
        evict_health: Option<(&[u8], u64)>,
    ) -> (IngestOutcome, OverflowMap) {
        if self.is_shutdown() {
            return (IngestOutcome::Ok, HashMap::new());
        }
        let decoded = self.decode_page(tag, roles, page);
        let verified_hints = self.verify_epoch_moved_hints(inner, &decoded.group_items);

        let mut committed = {
            if self.is_shutdown() {
                return (IngestOutcome::Ok, HashMap::new());
            }
            let mut st = inner.lock();
            if !self.registry.fence_still_settled(url, &token) {
                st.quiet = true;
                return (IngestOutcome::Wiped, HashMap::new());
            }
            if let Some((evict_gid, evict_pos)) = evict_health {
                let live_gate = inner.with_fast_cap_read(&st, evict_gid, |st, mono_now, fast_cap| {
                    st.groups.get(evict_gid).is_some_and(|g| {
                        g.mls.active()
                            && g.evict.is_waiting_at(evict_pos)
                            && !g.evict.timed_out_capped(mono_now, fast_cap)
                    })
                });
                if !live_gate {
                    st.quiet = true;
                    return (IngestOutcome::GateExpired, HashMap::new());
                }
            }
            self.commit_items(
                inner,
                &mut st,
                url,
                roles,
                page,
                next_seq,
                decoded.group_items,
                verified_hints,
            )
        };
        let overflows = std::mem::take(&mut committed.overflows);

        let outcome = self.post_commit(
            inner,
            tag,
            roles,
            page,
            next_seq,
            cursors,
            committed,
            decoded.join_reqs,
            decoded.join_resps,
        );
        (outcome, overflows)
    }

    /// Single-flight `WakeupGate` with dirty-flag re-run for hints arriving mid-flight and per-`(gid, epoch)` no-op
    /// exponential cooldown (`5s -> 15s -> 45s -> 120s -> 300s`).
    pub(super) fn trigger_wakeup(self: &Arc<Self>, inner: &Arc<Inner>, gid: Vec<u8>, epoch: u64) {
        if self.is_shutdown() {
            return;
        }
        let mono_now = self.mono_ms();
        {
            let mut w = self.wakeup.lock().unwrap();
            if w.in_flight.contains(&gid) {
                w.pending.insert(gid);
                return;
            }
            if let Some(&(_, next_at)) = w.cooldowns.get(&(gid.clone(), epoch))
                && mono_now < next_at
            {
                return;
            }
            w.pending.remove(&gid);
            w.in_flight.insert(gid.clone());
        }
        let mgr = self.clone();
        let inner = inner.clone();
        let gid_task = gid.clone();
        self.spawn_group_task(gid, async move {
            let mut cur_epoch = epoch;
            let mut reran_noop = false;
            loop {
                let _ = inner.read_group(&gid_task).await;
                if mgr.is_shutdown() {
                    let mut w = mgr.wakeup.lock().unwrap();
                    w.in_flight.remove(&gid_task);
                    w.pending.remove(&gid_task);
                    return;
                }
                let state_after = {
                    let st = inner.read_state();
                    st.groups.get(&gid_task).map(|g| (g.mls.epoch(), st.at_head(&gid_task)))
                };
                let mut w = mgr.wakeup.lock().unwrap();
                let had_pending = w.pending.remove(&gid_task);
                match state_after {
                    Some((ep, true)) if ep == cur_epoch => {
                        if had_pending && !reran_noop {
                            reran_noop = true;
                            continue;
                        }
                        w.in_flight.remove(&gid_task);
                        let entry = w.cooldowns.entry((gid_task, cur_epoch)).or_insert((0, 0));
                        *entry = advance_backoff(entry.0, mgr.mono_ms(), &WAKEUP_COOLDOWN_MS);
                        return;
                    }
                    Some((ep, false)) if ep == cur_epoch => {
                        w.cooldowns.retain(|(g, _), _| *g != gid_task);
                        w.in_flight.remove(&gid_task);
                        return;
                    }
                    Some((ep, _)) => {
                        w.cooldowns.retain(|(g, _), _| *g != gid_task);
                        if had_pending {
                            cur_epoch = ep;
                            reran_noop = false;
                            continue;
                        }
                        w.in_flight.remove(&gid_task);
                        return;
                    }
                    None => {
                        w.in_flight.remove(&gid_task);
                        w.cooldowns.retain(|(g, _), _| *g != gid_task);
                        return;
                    }
                }
            }
        });
    }
}
