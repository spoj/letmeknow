//! Inbound carrier subscription management, per-URL `/sf/1/watch` loops, paginated `/sf/1/pull`,
//! three-phase `ingest_pull_page` (`decode_page` -> `commit_items` -> `post_commit`), `WireDedup`, and `WakeupGate`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use ed25519_dalek::VerifyingKey;
use lmk_carrier::{CarrierError, Cursor, EnvelopeCarrier, PullPage};
use lmk_proto::clock::corrected;
use lmk_proto::peer::{INTRO, Intro, MAX_INTRO, SUMMARY, Signed, Summary};
use lmk_proto::sf::{self, EpochMoved, SfJoinResponse};
use sha2::{Digest, Sha256};
use tokio::time::{sleep, timeout};
use zeroize::Zeroize;

use super::keys::cursor_key;
use super::store_epoch::{GenToken, StoreEpochGen, WatchCursors};
use super::uplink::advance_backoff;
use super::{
    CarrierManager, MAX_EPOCH_MOVED_JSON, MAX_INTRO_SIGNED_JSON, MAX_JOIN_REQUEST_JSON, MAX_JOIN_RESPONSE_JSON,
    MAX_SUMMARY_AUTHORS, MAX_SUMMARY_BODY, MAX_SUMMARY_RANGES, MAX_SUMMARY_SIGNED_JSON, PULL_PAGE_LIMIT,
    SIGNED_INTRO, WAKEUP_COOLDOWN_MS, WIRE_DEDUP_CAP, WIRE_DEDUP_TTL_MS,
};
use crate::admission::InboundJoinRequest;
use crate::logs::authority;
use crate::{Inner, Step, Work, get, hex, now, put};

/// Bounded TTL cache of recent outer wire SHA-256 hashes for cross-URL deduplication.
#[derive(Default)]
pub(super) struct WireDedup {
    order: VecDeque<[u8; 32]>,
    seen: HashMap<[u8; 32], u64>,
}

impl WireDedup {
    /// Read-only check: returns `true` iff `hash` was already seen within `WIRE_DEDUP_TTL_MS`.
    pub(super) fn is_seen(&self, hash: &[u8; 32], now_ms: u64) -> bool {
        self.seen.get(hash).is_some_and(|&at| now_ms.saturating_sub(at) < WIRE_DEDUP_TTL_MS)
    }

    /// Returns `true` iff `hash` was already seen within `WIRE_DEDUP_TTL_MS`; otherwise records/refreshes `now_ms`.
    pub(super) fn check_and_record(&mut self, hash: [u8; 32], now_ms: u64) -> bool {
        if self.is_seen(&hash, now_ms) {
            return true;
        }
        if !self.seen.contains_key(&hash) {
            while self.order.len() >= WIRE_DEDUP_CAP {
                if let Some(old) = self.order.pop_front() {
                    self.seen.remove(&old);
                }
            }
            self.order.push_back(hash);
        }
        self.seen.insert(hash, now_ms);
        false
    }

    pub(super) fn clear(&mut self) {
        self.order.clear();
        self.seen.clear();
    }
}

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
    Summary { signed: Signed, summary: Summary },
    Intro { signed: Signed, intro: Intro },
    EpochMoved(EpochMoved),
}

struct DecodedGroupItem {
    item_cursor: u64,
    wire_hash: [u8; 32],
    gid: Vec<u8>,
    epoch: u64,
    payload: DecodedGroupPayload,
}

struct WakeupCandidate {
    gid: Vec<u8>,
    cur_epoch: u64,
    auth: [u8; 32],
    head: lmk_proto::head::Head,
}

struct DecodedPage {
    group_items: Vec<DecodedGroupItem>,
    join_reqs: Vec<DecodedJoinReq>,
    join_resps: Vec<([u8; 32], [u8; 32], SfJoinResponse)>,
}

struct CommittedPage {
    backpressure_cursors: HashMap<(Vec<u8>, u64), u64>,
    wakeup_candidates: Vec<WakeupCandidate>,
    any_summary: bool,
}

impl CarrierManager {
    /// Rebuilds the active subscription map from `State` and starts/notifies per-URL watcher tasks.
    /// Suppresses group `tag_e` subscriptions while `!st.at_head(gid)`.
    pub(crate) fn sync_subscriptions(self: &Arc<Self>, inner: &Arc<Inner>) {
        if self.is_shutdown() {
            return;
        }
        let mut new_subs: HashMap<String, HashMap<[u8; 32], Vec<TagRole>>> = HashMap::new();
        {
            let st = inner.read_state();
            let now_corrected = corrected();
            for (gid, g) in &st.groups {
                if !g.mls.active() || !st.at_head(gid) {
                    continue;
                }
                // Subscribe to every retained epoch in `g.epochs` (`{e - 1, e}`): without bulk resealing on epoch
                // advance, messages sealed in `e - 1` (delayed 429 retries, or items missed on a transient pull
                // error / startup `/heads` race before advancing to `e`) stay live on `tag_{e-1}` until evicted.
                for (&epoch, ec) in &g.epochs {
                    let role = TagRole::GroupEpoch {
                        gid: gid.clone(),
                        epoch,
                        outer_aead_key: ec.keys.outer_aead_key,
                    };
                    for url in &ec.carrier_urls {
                        new_subs
                            .entry(url.clone())
                            .or_default()
                            .entry(ec.keys.tag)
                            .or_default()
                            .push(role.clone());
                    }
                }
            }
            for ((gid, hash), sk) in &st.invite_sks {
                if now_corrected >= sk.expires {
                    continue;
                }
                let Ok(gid_arr) = <[u8; 16]>::try_from(gid.as_slice()) else { continue };
                let req_ch = sf::join_req_keys(&gid_arr, hash);
                let role = TagRole::InviteReq {
                    gid: gid.clone(),
                    invite_hash: *hash,
                    invite_sk: sk.sk,
                };
                for url in &sk.carrier_urls {
                    new_subs
                        .entry(url.clone())
                        .or_default()
                        .entry(req_ch.tag)
                        .or_default()
                        .push(role.clone());
                }
            }
            for (secret_hash, pending) in &st.pending_joins {
                if now_corrected >= pending.expires {
                    continue;
                }
                let role = TagRole::InviteResp {
                    secret_hash: *secret_hash,
                    joiner_eph_sk: pending.joiner_eph_sk,
                    invite_pk: pending.invite_pk,
                };
                for url in &pending.carrier_urls {
                    new_subs
                        .entry(url.clone())
                        .or_default()
                        .entry(pending.join_resp_tag)
                        .or_default()
                        .push(role.clone());
                }
            }
        }

        let urls: Vec<String> = new_subs.keys().cloned().collect();
        *self.subscriptions.lock().unwrap() = new_subs;

        let mut watchers = self.watchers.lock().unwrap();
        // Remove finished or obsolete watchers.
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

            // Prune cursors for tags no longer subscribed.
            cursors.retain_subscribed(&tag_map);

            // Respect circuit breaker / Retry-After backoff (RAII AttemptGuard ensures HalfOpen never deadlocks).
            let now_ms = now();
            let Some(attempt) = self.try_acquire_attempt(&url, now_ms) else {
                let wait_ms = self.next_open_wait(&url, now_ms).unwrap_or(5_000);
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
                    if !self.is_backed_off(&url, now()) {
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
                let sweep_started = now();
                match self.pull_tag_to_head(&inner, &url, &carrier, tag, roles, &mut cursors, None).await {
                    Ok(backpressure) => {
                        cursors.mark_pulled(tag);
                        if backpressure {
                            any_backpressure = true;
                        } else {
                            self.note_group_pull_completed(&inner, &url, roles, sweep_started);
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
                if !self.is_backed_off(&url, now()) {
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

            // F10: When holding a `HalfOpen` probe lock (`attempt.probe_id.is_some()`), pass `Duration::ZERO` so a
            // healthy idle carrier responds in 1 RTT and immediately closes the breaker instead of blocking all
            // uploads/pulls for 25 s.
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
                let res = tokio::select! {
                    r = carrier.watch(chunk, chunk_timeout) => r,
                    _ = &mut notified => break,
                };
                match res {
                    Ok(watch_res) => {
                        let completion = self.complete_carrier_success(&inner, &url, watch_res.store_epoch);
                        let cur_gen = epoch_gen.completed();
                        if completion.wiped || cur_gen != last_gen {
                            // Server wiped: re-pull every subscribed tag from cursor 0!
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
                            let sweep_started = now();
                            match self
                                .pull_tag_to_head(&inner, &url, &carrier, ready_tag, roles, &mut cursors, None)
                                .await
                            {
                                Ok(backpressure) => {
                                    if backpressure {
                                        any_backpressure = true;
                                    } else {
                                        self.note_group_pull_completed(&inner, &url, roles, sweep_started);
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
            if watch_failed && !self.is_backed_off(&url, now()) {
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

    /// Paginated `/sf/1/pull` from persisted `durable_cursor` until `!has_more`, committing each page + cursor
    /// atomically inside ONE `Step` transaction. Returns `Ok(true)` iff local receive-bucket backpressure paused
    /// cursor advancement before the end of the page.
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
    ) -> Result<bool, CarrierError> {
        let epoch_gen = self.store_epoch_gen(url);
        loop {
            if self.is_shutdown() {
                return Ok(false);
            }
            // Wait out any in-flight store-epoch cursor reset before sampling `token` and reading cursors.
            let Some(token) = epoch_gen.token() else {
                tokio::task::yield_now().await;
                continue;
            };
            let cur_seq = {
                let st = inner.read_state();
                cursors.cursor(&st, url, tag, roles)
            };
            let cursor = Cursor::from_u64(cur_seq);
            let page: PullPage = match per_page_timeout {
                Some(limit) => match timeout(limit, carrier.pull(&tag, &cursor, PULL_PAGE_LIMIT)).await {
                    Ok(res) => res?,
                    Err(_) => return Err(CarrierError::Timeout),
                },
                None => carrier.pull(&tag, &cursor, PULL_PAGE_LIMIT).await?,
            };
            // Check BEFORE `complete_carrier_success` so a stale pre-wipe response cannot trigger a reverse store-epoch reset.
            if !epoch_gen.still(&token) {
                cursors.reset_tag(tag);
                continue;
            }
            let completion = self.complete_carrier_success(inner, url, page.store_epoch.clone());
            if completion.wiped || !epoch_gen.still(&token) {
                cursors.reset_tag(tag);
                // Re-loop from cursor 0 after wipe without clobbering the reset cursor with stale pre-wipe `next_seq`.
                continue;
            }
            if completion.recovered
                && roles.iter().all(|r| matches!(r, TagRole::GroupEpoch { .. }))
                && cursors.take_empty_page_skip(&tag)
            {
                // L1: on breaker recovery, drop any pre-outage in-memory empty-page skip and re-pull from durable cursor.
                continue;
            }
            let next_seq = page.next_cursor.as_u64().unwrap_or(cur_seq);
            match self.ingest_pull_page(inner, url, tag, roles, &page, next_seq, cursors, &epoch_gen, token) {
                IngestOutcome::Wiped => {
                    cursors.reset_tag(tag);
                    continue;
                }
                IngestOutcome::Backpressure => {
                    return Ok(true);
                }
                IngestOutcome::Ok => {}
            }
            if !page.has_more || next_seq <= cur_seq {
                return Ok(false);
            }
        }
    }

    /// Phase 1 (outside `inner.lock()`): open outer envelopes, enforce raw size caps, deserialize JSON, and verify
    /// Summary/Intro Ed25519 signatures so malformed/forged floods never stall `Mutex<State>`.
    fn decode_page(&self, tag: [u8; 32], roles: &[TagRole], page: &PullPage) -> DecodedPage {
        let mut join_reqs: Vec<DecodedJoinReq> = Vec::new();
        let mut join_resps: Vec<([u8; 32], [u8; 32], SfJoinResponse)> = Vec::new();
        let mut group_items: Vec<DecodedGroupItem> = Vec::new();

        let dedup_now = now();
        let mut page_seen: HashSet<[u8; 32]> = HashSet::new();
        for item in &page.items {
            let item_cursor = item.cursor.as_u64().unwrap_or(0);
            let wire_hash: [u8; 32] = Sha256::digest(&item.wire).into();
            // Read-only pre-filter outside `inner.lock()` to skip redundant AEAD decryption;
            // mutations to `wire_dedup` happen ONLY inside `inner.lock()` after `store_epoch_gen` is verified.
            let already_seen =
                !page_seen.insert(wire_hash) || self.wire_dedup.lock().unwrap().is_seen(&wire_hash, dedup_now);
            for role in roles {
                match role {
                    TagRole::GroupEpoch { gid, epoch, outer_aead_key } => {
                        if already_seen {
                            continue;
                        }
                        let Ok((kind, payload)) = sf::open_v1(&tag, outer_aead_key, &item.wire) else {
                            continue;
                        };
                        let parsed = match kind {
                            sf::SF_KIND_HELD_INLINE => Some(DecodedGroupPayload::HeldInline(payload)),
                            sf::SF_KIND_SUMMARY => {
                                if payload.len() <= MAX_SUMMARY_SIGNED_JSON
                                    && let Ok(signed) = serde_json::from_slice::<Signed>(&payload)
                                    && signed.body.0.len() <= MAX_SUMMARY_BODY
                                    && signed.sig.0.len() == 64
                                    && let Ok(summary) = serde_json::from_slice::<Summary>(&signed.body.0)
                                    && summary.held.len() <= MAX_SUMMARY_AUTHORS
                                    && summary.sealed.len() <= MAX_SUMMARY_AUTHORS
                                    && !summary
                                        .held
                                        .iter()
                                        .chain(&summary.sealed)
                                        .any(|s| s.seqs.ranges().len() > MAX_SUMMARY_RANGES)
                                    && lmk_core::group::verify(&summary.member.0, SUMMARY, &signed.body.0, &signed.sig.0)
                                {
                                    Some(DecodedGroupPayload::Summary { signed, summary })
                                } else {
                                    None
                                }
                            }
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
                                wire_hash,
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
                        // Opus #5: verify sender_eph_pk == invite_pk in wire header BEFORE attempting X25519/open_v2.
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

    /// Phase 2 (inside `Step`): record `wire_dedup` per accepted item, ingest all decoded group items, and advance
    /// `durable_cursor` monotonically.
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
    ) -> CommittedPage {
        let mut backpressure_cursors: HashMap<(Vec<u8>, u64), u64> = HashMap::new();
        let mut wakeup_candidates: Vec<WakeupCandidate> = Vec::new();
        let mut any_summary = false;

        let record_now = now();
        let mut ingested_any = false;
        for decoded in group_items {
            if !st.groups.contains_key(&decoded.gid) {
                continue;
            }
            if backpressure_cursors.contains_key(&(decoded.gid.clone(), decoded.epoch)) {
                // Stop ingesting further items for this (gid, epoch) once backpressure pauses cursor advancement.
                continue;
            }
            let is_dup = self.wire_dedup.lock().unwrap().is_seen(&decoded.wire_hash, record_now);
            if is_dup {
                continue;
            }
            match decoded.payload {
                DecodedGroupPayload::HeldInline(ciphertext) => {
                    match inner.take_from_carrier(st, &decoded.gid, ciphertext) {
                        Ok(true) => {
                            // Backpressure: do NOT record wire_dedup and cap durable_cursor before this item!
                            backpressure_cursors
                                .entry((decoded.gid, decoded.epoch))
                                .or_insert(decoded.item_cursor.saturating_sub(1));
                            continue;
                        }
                        Ok(false) => {
                            self.wire_dedup.lock().unwrap().check_and_record(decoded.wire_hash, record_now);
                            ingested_any = true;
                        }
                        Err(err) => {
                            tracing::debug!("taking HeldInline for {}: {err:#}", hex(&decoded.gid));
                            self.wire_dedup.lock().unwrap().check_and_record(decoded.wire_hash, record_now);
                        }
                    }
                }
                DecodedGroupPayload::Summary { signed, summary } => {
                    self.wire_dedup.lock().unwrap().check_and_record(decoded.wire_hash, record_now);
                    ingested_any = true;
                    match st.ingest_summary_parsed(&decoded.gid, decoded.epoch, signed, summary, true) {
                        Ok(true) => {
                            any_summary = true;
                            if st.groups.get(&decoded.gid).is_some_and(|g| !g.rec.leaves.is_empty()) {
                                inner.work.send(Work::Duties(decoded.gid.clone())).ok();
                            }
                        }
                        Ok(false) => {}
                        Err(err) => tracing::debug!("ingesting Summary for {}: {err:#}", hex(&decoded.gid)),
                    }
                }
                DecodedGroupPayload::Intro { signed, intro } => {
                    self.wire_dedup.lock().unwrap().check_and_record(decoded.wire_hash, record_now);
                    ingested_any = true;
                    if let Err(err) = st.ingest_intro_parsed(&decoded.gid, signed, intro, true) {
                        tracing::debug!("ingesting Intro for {}: {err:#}", hex(&decoded.gid));
                    }
                }
                DecodedGroupPayload::EpochMoved(moved) => {
                    self.wire_dedup.lock().unwrap().check_and_record(decoded.wire_hash, record_now);
                    ingested_any = true;
                    if let Some(g) = st.groups.get(&decoded.gid) {
                        let cur_epoch = g.mls.epoch();
                        let log_id = g.rec.log.0.clone();
                        let cur_len = st.logs.get(&log_id).map_or(0, |l| l.length());
                        if moved.epoch > cur_epoch
                            && moved.head.log_ref.as_slice() == log_id.as_slice()
                            && moved.head.length > cur_len
                            && let Ok(auth) = authority(&g.mls.settings().membership)
                        {
                            wakeup_candidates.push(WakeupCandidate {
                                gid: decoded.gid,
                                cur_epoch,
                                auth,
                                head: moved.head,
                            });
                        }
                    }
                }
            }
        }
        // F31 + F15 + L1: advance durable_cursor monotonically ONLY for still-active retained epochs
        // on non-empty pages, never regressing backwards and never advancing past a backpressured item.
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
                    if target > existing {
                        let _ = put(&st.provider, &key, &target);
                    }
                }
            }
        }
        if !ingested_any {
            st.quiet = true;
        }
        CommittedPage { backpressure_cursors, wakeup_candidates, any_summary }
    }

    /// Phase 3 (outside `Step`): notify heard summaries, verify `EpochMoved` wakeups, dispatch bounded join requests,
    /// update ephemeral cursors, and spawn join-response handlers (preserving exact spawn order).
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
        if committed.any_summary {
            inner.heard.notify_waiters();
        }
        // Verify EpochMoved signatures OUTSIDE `inner.lock()` with per-group rate limiting.
        let mut woke_groups: HashSet<(Vec<u8>, u64)> = HashSet::new();
        for WakeupCandidate { gid, cur_epoch, auth, head } in committed.wakeup_candidates {
            if woke_groups.contains(&(gid.clone(), cur_epoch)) {
                continue;
            }
            if !self.epoch_moved_verify_times.lock().unwrap().try_take(gid.clone(), now()) {
                continue;
            }
            if let Ok(vk) = VerifyingKey::from_bytes(&auth)
                && head.verify(&vk)
            {
                woke_groups.insert((gid.clone(), cur_epoch));
                self.trigger_wakeup(inner, gid, cur_epoch);
            }
        }
        // F30 + M2: bound concurrent `handle_join_request` tasks via semaphore and per-invite rate limit;
        // if a request cannot be dispatched right now, stop before it and cap `ephemeral[tag]` so it retries.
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
            // L1: keep empty-page skips strictly in-memory so expired/evicted tags don't spin `/sf/1/watch`,
            // while never persisting them to SQLite and rejecting implausible `> i64::MAX` values.
            cursors.advance_ephemeral(tag, next_seq);
        } else if has_invite_role {
            let target = match join_backpressure_cursor {
                Some(capped) => capped,
                None => next_seq,
            };
            cursors.advance_ephemeral(tag, target);
        } else {
            cursors.clear_tag(&tag);
        }
        for (secret_hash, sender_eph_pk, resp) in join_resps {
            let inner = inner.clone();
            self.spawn_task(async move {
                inner.handle_join_response(secret_hash, sender_eph_pk, resp).await;
            });
        }
        if committed.backpressure_cursors.is_empty() && join_backpressure_cursor.is_none() {
            IngestOutcome::Ok
        } else {
            IngestOutcome::Backpressure
        }
    }

    /// Ingests one `/pull` page atomically inside ONE `Step` transaction (for group boxes) and spawns async handlers
    /// for verified `EpochMoved` wakeups, `SfJoinRequest`s, and `SfJoinResponse`s.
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
    ) -> IngestOutcome {
        if self.is_shutdown() {
            return IngestOutcome::Ok;
        }
        let decoded = self.decode_page(tag, roles, page);

        let committed = {
            if self.is_shutdown() {
                return IngestOutcome::Ok;
            }
            let mut st = inner.lock();
            if !epoch_gen.still(&token) {
                st.quiet = true;
                return IngestOutcome::Wiped;
            }
            self.commit_items(inner, &mut st, url, roles, page, next_seq, decoded.group_items)
        };

        self.post_commit(
            inner,
            tag,
            roles,
            page,
            next_seq,
            cursors,
            committed,
            decoded.join_reqs,
            decoded.join_resps,
        )
    }

    /// Single-flight `WakeupGate` with dirty-flag re-run for hints arriving mid-flight and per-`(gid, epoch)` no-op
    /// exponential cooldown (`5s -> 15s -> 45s -> 120s -> 300s`).
    pub(super) fn trigger_wakeup(self: &Arc<Self>, inner: &Arc<Inner>, gid: Vec<u8>, epoch: u64) {
        if self.is_shutdown() {
            return;
        }
        let now_ms = now();
        {
            let mut w = self.wakeup.lock().unwrap();
            if w.in_flight.contains(&gid) {
                w.pending.insert(gid);
                return;
            }
            if let Some(&(_, next_at)) = w.cooldowns.get(&(gid.clone(), epoch))
                && now_ms < next_at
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
                            // A verified hint arrived while this read was in flight; re-run once immediately before
                            // applying no-op backoff so a commit landing right after our HTTP read isn't dropped.
                            reran_noop = true;
                            continue;
                        }
                        w.in_flight.remove(&gid_task);
                        let entry = w.cooldowns.entry((gid_task, cur_epoch)).or_insert((0, 0));
                        *entry = advance_backoff(entry.0, now(), &WAKEUP_COOLDOWN_MS);
                        return;
                    }
                    Some((ep, false)) if ep == cur_epoch => {
                        // `read_group` fetched new unapplied entries (e.g. a commit paused at the EvictPull gate),
                        // so this was NOT a no-op poll: clear cooldowns and exit without falsely backing off.
                        w.cooldowns.retain(|(g, _), _| *g != gid_task);
                        w.in_flight.remove(&gid_task);
                        return;
                    }
                    Some((ep, _)) => {
                        // Epoch advanced: clear cooldowns and drain any hint that arrived while we were reading.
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
                        // Group left: drop all wakeup state.
                        w.in_flight.remove(&gid_task);
                        w.cooldowns.retain(|(g, _), _| *g != gid_task);
                        return;
                    }
                }
            }
        });
    }
}
