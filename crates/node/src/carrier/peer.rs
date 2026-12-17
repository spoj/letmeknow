//! Per-epoch consensus-bound carrier keys, verified peer `Intro` handling, `SlidingWindowLimiter<K>`, and `Node`
//! helpers (`only_here`, `mark_shown`, `shown`).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::Hash;

use anyhow::{Context, Result, ensure};
use ed25519_dalek::SigningKey;
use lmk_core::provider::SqliteProvider;
use lmk_proto::Bytes;
use lmk_proto::group::Carrier;
use lmk_proto::head::Head;
use lmk_proto::hybrid;
use lmk_proto::peer::{INTRO, Intro, MAX_INTRO, MAX_ROUTES, Shown, Signed};
use lmk_proto::sf::{self, CarrierKeys, EpochMoved};
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroize;

use super::keys::{
    cursor_epoch_prefix, epoch_key, epoch_prefix, outbox_meta_prefix, parse_invite_sk_key,
    quota_epoch_prefix,
};
use super::uplink::{CarrierOp, OutboxLane, UploadCompletion, UploadScope};
use super::OUTBOX_RETRY_BACKOFF_MS;
#[cfg(test)]
use super::SIGNED_INTRO;
use crate::admission::JOIN_PENDING_TTL_MS;
use crate::sending::OutboxMeta;
use crate::{G, Node, State, now, put};

/// Per-`(member, joined)` sliding window for accepted `Intro` updates (`32 / 60 s`), permitting
/// shared-device route churn alongside `present()` bursts while bounding flood traffic.
pub(crate) const INTRO_WINDOW_MS: u64 = 60_000;
pub(crate) const MAX_INTROS_PER_WINDOW: usize = 32;

#[derive(Debug, thiserror::Error)]
#[error("encoded route directory too large")]
struct DirectoryTooLarge;

/// Per-key sliding-window rate limiter over millisecond timestamps (used for inbound join requests & refusals).
#[derive(Clone, Debug)]
pub(crate) struct SlidingWindowLimiter<K> {
    window_ms: u64,
    limit: usize,
    entries: HashMap<K, VecDeque<u64>>,
}

impl<K: Eq + Hash> SlidingWindowLimiter<K> {
    pub(crate) fn new(window_ms: u64, limit: usize) -> Self {
        Self { window_ms, limit, entries: HashMap::new() }
    }

    /// Atomically prunes expired timestamps for `key`, checks capacity, and records `now_ms` if allowed.
    pub(crate) fn try_take(&mut self, key: K, now_ms: u64) -> bool {
        let times = self.entries.entry(key).or_default();
        while times.front().is_some_and(|&t| now_ms.saturating_sub(t) >= self.window_ms) {
            times.pop_front();
        }
        if times.len() >= self.limit {
            return false;
        }
        times.push_back(now_ms);
        true
    }

    pub(crate) fn retain(&mut self, f: impl FnMut(&K, &mut VecDeque<u64>) -> bool) {
        self.entries.retain(f);
    }

    #[cfg(test)]
    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }

    #[cfg(test)]
    pub(crate) fn count(&self, key: &K) -> usize {
        self.entries.get(key).map_or(0, VecDeque::len)
    }

    #[cfg(test)]
    pub(crate) fn fill_for_test(&mut self, key: K, now_ms: u64) {
        let times = self.entries.entry(key).or_default();
        times.clear();
        for _ in 0..self.limit {
            times.push_back(now_ms);
        }
    }
}

/// Persisted per-epoch carrier keys + consensus-bound single carrier URL (`node/carrier/epoch/<gid>/<e_be>`).
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct SavedEpochCarrier {
    epoch: u64,
    carrier_url: String,
    write_sk: [u8; 32],
    write_pk: [u8; 32],
    tag: [u8; 32],
    outer_aead_key: [u8; 32],
    nonce_key: [u8; 32],
}

impl Drop for SavedEpochCarrier {
    fn drop(&mut self) {
        self.write_sk.zeroize();
        self.outer_aead_key.zeroize();
        self.nonce_key.zeroize();
    }
}

/// In-memory per-epoch carrier keys + consensus-bound single carrier URL. `CarrierKeys` zeroizes on Drop.
#[derive(Clone)]
pub(crate) struct EpochCarrier {
    pub epoch: u64,
    pub carrier_url: String,
    pub keys: CarrierKeys,
}

impl EpochCarrier {
    pub(crate) fn to_saved(&self) -> SavedEpochCarrier {
        SavedEpochCarrier {
            epoch: self.epoch,
            carrier_url: self.carrier_url.clone(),
            write_sk: self.keys.write_sk.to_bytes(),
            write_pk: self.keys.write_pk,
            tag: self.keys.tag,
            outer_aead_key: self.keys.outer_aead_key,
            nonce_key: self.keys.nonce_key,
        }
    }

    fn from_saved(s: SavedEpochCarrier) -> Self {
        EpochCarrier {
            epoch: s.epoch,
            carrier_url: s.carrier_url.clone(),
            keys: CarrierKeys {
                write_sk: SigningKey::from_bytes(&s.write_sk),
                write_pk: s.write_pk,
                tag: s.tag,
                outer_aead_key: s.outer_aead_key,
                nonce_key: s.nonce_key,
            },
        }
    }
}

/// Legacy rows keep the 0.29 `sk`/`pk` fields; hybrid rows omit both so 0.29 cannot interpret them as legacy.
#[derive(Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum InviteKeys {
    Hybrid { seed: [u8; 32], pin: [u8; 32] },
    Legacy { sk: [u8; 32], pk: [u8; 32] },
}

impl Drop for InviteKeys {
    fn drop(&mut self) {
        match self {
            Self::Hybrid { seed, .. } => seed.zeroize(),
            Self::Legacy { sk, .. } => sk.zeroize(),
        }
    }
}

/// Persisted inviter-only local invite secret key (`node/invite_sk/<gid>/<hash>`), bound to a single rendezvous URL.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct SavedInviteSk {
    #[serde(flatten)]
    pub keys: InviteKeys,
    pub carrier_url: String,
    #[serde(default)]
    pub expires: u64,
    /// Machine-local wall-clock expiry deadline (`clock::now() + valid + JOIN_PENDING_TTL_MS`).
    #[serde(default)]
    pub expires_local_ms: u64,
    /// The persisted hybrid row itself is the durable publication job; timing and single-flight are process-local.
    #[serde(skip)]
    pub publication: OutboxLane,
}

// Below the carrier's minimum supported TTL (1 hour), with time to retry on failure. A PUT renews live rows on
// current relays and reinserts expired rows even when the relay doesn't renew on deduplication.
const INVITE_KEY_REFRESH_MS: u64 = 45 * 60 * 1_000;

impl SavedInviteSk {
    pub(crate) fn expiry_local_ms(&self) -> u64 {
        if self.expires_local_ms > 0 {
            self.expires_local_ms
        } else {
            self.expires.saturating_add(lmk_proto::clock::MAX_OFFSET)
        }
    }

    pub(crate) fn is_expired(&self, now_local: u64) -> bool {
        now_local >= self.expiry_local_ms()
    }

    fn publication_deadline(&self) -> u64 {
        // Retain the seed for re-replies, but no new joiner needs the public key after link expiry.
        self.expires_local_ms.saturating_sub(JOIN_PENDING_TTL_MS)
    }

    fn key_publication_live(&self, wall_now: u64) -> bool {
        matches!(self.keys, InviteKeys::Hybrid { .. }) && wall_now < self.publication_deadline()
    }

    pub(crate) fn key_publication_wait(&self, wall_now: u64, mono_now: u64) -> Option<u64> {
        if !self.key_publication_live(wall_now) {
            return None;
        }
        let wait = self.publication.wake_at_or_zero()?.saturating_sub(mono_now);
        (wait < self.publication_deadline().saturating_sub(wall_now)).then_some(wait)
    }

    fn finish_key_publication(&mut self, mono_now: u64, ok: bool) {
        if ok {
            self.publication.finish_at(mono_now.saturating_add(INVITE_KEY_REFRESH_MS));
        } else {
            self.publication.finish_always_advance(mono_now, &OUTBOX_RETRY_BACKOFF_MS);
        }
    }
}

fn key_publication(sk: &mut SavedInviteSk, gid: &[u8], hash: [u8; 32], wall_now: u64, mono_now: u64) -> Option<CarrierOp> {
    if !sk.key_publication_live(wall_now) || !sk.publication.is_due(mono_now) {
        return None;
    }
    let InviteKeys::Hybrid { seed, pin } = &sk.keys else { return None };
    let keys = hybrid::key_keys(gid.try_into().ok()?, &hash, pin);
    sk.publication.begin();
    Some(CarrierOp::upload(
        keys.tag,
        keys.write_sk,
        hybrid::key_wire(seed),
        sk.carrier_url.clone(),
        UploadCompletion::InviteKey { gid: gid.to_vec(), hash, deadline_ms: sk.publication_deadline() },
    ))
}

#[cfg(test)]
mod invite_key_tests;

impl G {
    /// The group's intros, each with its body.
    pub(crate) fn intros(&self) -> impl Iterator<Item = (Intro, &Signed)> {
        self.rec
            .intros
            .iter()
            .map(|signed| (serde_json::from_slice(&signed.body.0).expect("an intro checked as it came"), signed))
    }

    /// Keeps a membership's intro in place of its member's earlier ones.
    fn keep_intro(&mut self, intro: &Intro, signed: Signed) {
        let member = intro.member.clone();
        let others: Vec<Signed> = self
            .intros()
            .filter(|(held, _)| held.member != member)
            .map(|(_, signed)| signed.clone())
            .collect();
        self.rec.intros = others;
        self.rec.intros.push(signed);
    }
}

/// Returns the configured `Carrier` for `gid`.
pub(crate) fn effective_carrier_in(groups: &BTreeMap<Vec<u8>, G>, gid: &[u8]) -> Option<Carrier> {
    groups.get(gid).map(|g| g.mls.settings().carrier)
}

/// Derives and persists the current epoch's `CarrierKeys` + consensus-bound `carrier_url` directly from
/// `g.mls.carrier()`, retaining ONLY `{e - 1, e}` and evicting/zeroizing older epoch keys & cursors.
/// Uses disjoint field borrows so callers holding an active `Savepoint<'_>` on `provider` can call this directly.
/// Returns `(ec, did_evict)`.
pub(crate) fn ensure_epoch_keys_in(
    provider: &SqliteProvider,
    groups: &mut BTreeMap<Vec<u8>, G>,
    gid: &[u8],
) -> Result<(EpochCarrier, bool)> {
    let g = groups.get(gid).context("this session is not in that group")?;
    ensure!(g.mls.active(), "this session was removed from the group");
    let epoch = g.mls.epoch();
    if let Some(existing) = g.epochs.get(&epoch).cloned() {
        return Ok((existing, false));
    }
    let keys = g.mls.carrier_keys(provider)?;
    let carrier_url = g.mls.carrier().to_owned();
    let ec = EpochCarrier { epoch, carrier_url, keys };
    put(provider, &epoch_key(gid, epoch), &ec.to_saved())?;

    // Retain ONLY {e - 1, e}; evict & zeroize anything older.
    let min_keep = epoch.saturating_sub(1);
    let old_epochs: Vec<u64> = groups
        .get(gid)
        .context("this session is not in that group")?
        .epochs
        .keys()
        .copied()
        .filter(|&ep| ep < min_keep)
        .collect();
    for old_ep in &old_epochs {
        groups.get_mut(gid).context("this session is not in that group")?.epochs.remove(old_ep);
        provider.delete(&epoch_key(gid, *old_ep))?;
        provider.delete_prefix(&cursor_epoch_prefix(gid, *old_ep))?;
        provider.delete_prefix(&quota_epoch_prefix(gid, *old_ep))?;
    }
    let scrubbed = !old_epochs.is_empty();
    let g = groups.get_mut(gid).context("this session is not in that group")?;
    g.epoch_quotas.retain(|&(_, _, ep), _| ep >= min_keep);
    g.last_pull_started_mono.retain(|&ep, _| ep >= min_keep);
    g.epochs.insert(epoch, ec.clone());
    Ok((ec, scrubbed))
}

impl State {
    /// Monotonic milliseconds elapsed since this node started (`>= 1` so `0` remains "unset / before startup").
    pub(crate) fn mono_ms(&self) -> u64 {
        self.mono.ms()
    }

    #[cfg(test)]
    pub(crate) fn advance_mono_ms(&self, delta_ms: u64) {
        self.mono.advance(delta_ms);
    }

    /// Whether this session has applied the group's log to its head as last read.
    pub(crate) fn at_head(&self, gid: &[u8]) -> bool {
        self.groups.get(gid).is_some_and(|g| self.held_to(gid).is_ok_and(|held| g.rec.position >= held))
    }

    /// Returns the configured `Carrier` for `gid`.
    pub(crate) fn effective_carrier(&self, gid: &[u8]) -> Option<Carrier> {
        effective_carrier_in(&self.groups, gid)
    }

    /// Loads persisted `node/carrier/epoch/<gid>/*` keys into `g.epochs` on startup.
    pub(crate) fn load_epoch_keys(&mut self, gid: &[u8]) -> Result<()> {
        let prefix = epoch_prefix(gid);
        let rows = self.provider.list_prefix(&prefix)?;
        let g = self.group_mut(gid)?;
        g.epochs.clear();
        for (_, value) in rows {
            if let Ok(saved) = serde_json::from_slice::<SavedEpochCarrier>(&value) {
                g.epochs.insert(saved.epoch, EpochCarrier::from_saved(saved));
            }
        }
        Ok(())
    }

    /// Derives and persists the current epoch's `CarrierKeys` + consensus-bound `carrier_url` inside the active `Step`
    /// transaction, retaining ONLY `{e - 1, e}` and evicting/zeroizing older epoch keys & cursors.
    pub(crate) fn ensure_epoch_keys(&mut self, gid: &[u8]) -> Result<EpochCarrier> {
        let (ec, scrubbed) = ensure_epoch_keys_in(&self.provider, &mut self.groups, gid)?;
        if scrubbed {
            self.scrub = true;
        }
        Ok(ec)
    }

    /// Loads persisted inviter-only `node/invite_sk/*` entries on startup.
    pub(crate) fn load_invite_sks(&mut self) -> Result<()> {
        self.invite_sks.clear();
        for (key, value) in self.provider.list_prefix(b"node/invite_sk/")? {
            let Some((gid, hash)) = parse_invite_sk_key(&key) else { continue };
            if let Ok(sk) = serde_json::from_slice::<SavedInviteSk>(&value) {
                self.invite_sks.insert((gid, hash), sk);
            }
        }
        Ok(())
    }

    /// Queues the hybrid public key in the same committed step that stores the invite seed.
    pub(crate) fn publish_invite_key(&mut self, gid: &[u8], hash: [u8; 32]) {
        if !self.groups.get(gid).is_some_and(|g| g.mls.active()) {
            return;
        }
        let mono_now = self.mono_ms();
        let Some(sk) = self.invite_sks.get_mut(&(gid.to_vec(), hash)) else { return };
        if let Some(op) = key_publication(sk, gid, hash, now(), mono_now) {
            self.carrier_out.push(op);
        }
    }

    /// Replays durable public-key publications as soon as the node starts.
    pub(crate) fn resume_invite_keys(&mut self) {
        self.poll_invite_keys(self.mono_ms());
    }

    /// Re-arms publications at their original rendezvous URL after a store wipe or carrier recovery.
    pub(crate) fn republish_invite_keys(&mut self, url: &str) {
        self.queue_invite_keys(self.mono_ms(), Some(url));
    }

    pub(crate) fn poll_invite_keys(&mut self, mono_now: u64) {
        self.queue_invite_keys(mono_now, None);
    }

    fn queue_invite_keys(&mut self, mono_now: u64, rearm_url: Option<&str>) {
        let wall_now = now();
        for ((gid, hash), sk) in &mut self.invite_sks {
            if !self.groups.get(gid).is_some_and(|g| g.mls.active()) {
                continue;
            }
            if let Some(url) = rearm_url {
                if sk.carrier_url != url || !sk.key_publication_live(wall_now) {
                    continue;
                }
                sk.publication.refresh_by(mono_now.saturating_add(OUTBOX_RETRY_BACKOFF_MS[0]));
            }
            if let Some(op) = key_publication(sk, gid, *hash, wall_now, mono_now) {
                self.carrier_out.push(op);
            }
        }
    }

    pub(super) fn finish_invite_key_upload(&mut self, gid: Vec<u8>, hash: [u8; 32], url: &str, ok: bool) {
        let mono_now = self.mono_ms();
        let Some(sk) = self.invite_sks.get_mut(&(gid, hash)).filter(|sk| sk.carrier_url == url) else {
            return;
        };
        sk.finish_key_publication(mono_now, ok);
    }

    /// Ingests an `SF_KIND_INTRO` payload, verifying size, membership, version, per-member rate limit, and signature.
    #[cfg(test)]
    pub(crate) fn ingest_intro(&mut self, gid: &[u8], signed: Signed) -> Result<bool> {
        if signed.body.0.len() + signed.sig.0.len() > SIGNED_INTRO || signed.sig.0.len() != 64 {
            return Ok(false);
        }
        let Ok(intro) = serde_json::from_slice::<Intro>(&signed.body.0) else {
            return Ok(false);
        };
        self.ingest_intro_parsed(gid, signed, intro, false)
    }

    pub(crate) fn ingest_intro_parsed(
        &mut self,
        gid: &[u8],
        signed: Signed,
        intro: Intro,
        pre_verified: bool,
    ) -> Result<bool> {
        let mono_now = self.mono_ms();
        let wall_now = now();
        let me = self.me().to_vec();
        let g = self.group_mut(gid)?;
        if intro.group.0 != gid
            || !intro.valid_routes()
            || intro.text.as_ref().is_some_and(|text| text.len() > MAX_INTRO)
            || g.mls.joined(&intro.member.0) != Some(intro.joined)
        {
            return Ok(false);
        }
        let membership = (intro.member.clone(), intro.joined);
        let newer = g
            .intros()
            .all(|(held, _)| held.member != intro.member || held.joined != intro.joined || held.version < intro.version);
        if !newer {
            return Ok(false);
        }
        if !pre_verified && !lmk_core::group::verify(&intro.member.0, INTRO, &signed.body.0, &signed.sig.0) {
            return Ok(false);
        }
        if !g.intro_limiter.try_take(membership, mono_now) {
            return Ok(false);
        }
        g.note_seen(&me, &intro.member.0, wall_now);
        g.keep_intro(&intro, signed);
        self.save(gid)?;
        Ok(true)
    }

    /// Bumps `Intro.shown` + `Intro.version` on epoch advance (or initial group join/create) so active silent readers
    /// stay fresh in peers' `last_seen` / `members` / `groups.recent` without sending `Control::Present`.
    pub(crate) fn present(&mut self, gid: &[u8]) -> Result<()> {
        let me = self.me().to_vec();
        let g = self.group(gid)?;
        let current = g.mls.epoch();
        let own = g.intros().find(|(intro, _)| intro.member.0 == me).map(|(intro, _)| intro);
        if own.as_ref().is_some_and(|intro| intro.shown.epoch == current) {
            return Ok(());
        }
        self.introduce(gid, own.as_ref().and_then(|intro| intro.text.clone()), own.map(|i| i.routes).unwrap_or_default())
    }

    /// Whether this group's current epoch is verified at log head and safe to seal & upload our signed `Intro`.
    pub(crate) fn intro_upload_allowed(&self, gid: &[u8]) -> bool {
        let Some(g) = self.groups.get(gid) else { return false };
        g.mls.active()
            && g.head_ready()
            && g.catchup_fence_at.is_none()
            && self.at_head(gid)
            && self.logs.get(&g.rec.log.0).is_some_and(|l| !l.stale() && !l.behind_seen() && l.lapsed.is_none())
    }

    /// Signs what this session says of itself to the group and emits a one-shot `Upload` to the current epoch's tag
    /// when verified at log head (skipping upload while fenced so removed members cannot read new text).
    pub(crate) fn introduce(&mut self, gid: &[u8], text: Option<String>, routes: lmk_proto::peer::Routes) -> Result<()> {
        ensure!(text.as_ref().is_none_or(|text| text.len() <= MAX_INTRO), "an intro is at most {MAX_INTRO} bytes");
        let (me, wall_now) = (self.me().to_vec(), now());
        let g = self.group(gid)?;
        let last = g.intros().find(|(intro, _)| intro.member.0 == me).map_or(0, |(intro, _)| intro.version);
        let joined = g.mls.joined(&me).context("a member of its group")?;
        let shown = Shown { epoch: g.mls.epoch(), capability: g.mls.capability(&self.provider)? };
        let intro = Intro { group: Bytes(gid.to_vec()), member: Bytes(me), joined, version: (last + 1).max(wall_now), shown, text, routes };
        ensure!(intro.valid_routes(), "an intro can list up to {MAX_ROUTES} valid routes, each up to {MAX_INTRO} bytes");
        let body = serde_json::to_vec(&intro)?;
        ensure!(body.len() + 64 <= super::SIGNED_INTRO, DirectoryTooLarge);
        let sig = self.session.sign(&[INTRO, &body].concat());
        let signed = Signed { body: Bytes(body), sig: Bytes(sig) };
        self.group_mut(gid)?.keep_intro(&intro, signed);
        self.save(gid)?;
        self.enqueue_own_intro(gid)
    }

    /// Emits a one-shot `Upload` of this session's own signed `Intro` to the current epoch's tag when
    /// `intro_upload_allowed(gid)` holds (called on `introduce`, entering a new epoch, head verification, and wipe).
    pub(crate) fn enqueue_own_intro(&mut self, gid: &[u8]) -> Result<()> {
        if !self.intro_upload_allowed(gid) {
            return Ok(());
        }
        let me = self.me().to_vec();
        let own_signed = self
            .group(gid)?
            .intros()
            .find(|(intro, _)| intro.member.0 == me)
            .map(|(_, s)| s.clone());
        let Some(signed) = own_signed else { return Ok(()) };
        let ec = self.ensure_epoch_keys(gid)?;
        let inner = serde_json::to_vec(&signed)?;
        let wire = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, sf::SF_KIND_INTRO, &inner)?;
        self.carrier_out.push(CarrierOp::upload(
            ec.keys.tag,
            ec.keys.write_sk.clone(),
            wire,
            ec.carrier_url,
            UploadCompletion::OneShot(UploadScope::Group(gid.to_vec())),
        ));
        Ok(())
    }

    /// Emits a one-shot `EpochMoved` wakeup hint onto `ending_epoch`'s carrier URL (node-scoped so `leave --end`
    /// does not abort the hint before delivery; Plane 1 `/heads` timer catches all moves if dropped).
    pub(crate) fn emit_epoch_moved_once(&mut self, gid: &[u8], ending_epoch: u64, head: Head) -> Result<()> {
        let Some(ec) = self.group(gid)?.epochs.get(&ending_epoch).cloned() else {
            return Ok(());
        };
        let moved = EpochMoved { epoch: ending_epoch + 1, head };
        let inner = serde_json::to_vec(&moved)?;
        let wire = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, sf::SF_KIND_EPOCH_MOVED, &inner)?;
        self.carrier_out.push(CarrierOp::upload(
            ec.keys.tag,
            ec.keys.write_sk.clone(),
            wire,
            ec.carrier_url,
            UploadCompletion::OneShot(UploadScope::Node),
        ));
        Ok(())
    }
}

/// Disjoint-borrow helper pruning a removed member's intro, rate-limiter entry, and passive `last_seen`.
pub(crate) fn unhear_in(g: &mut G, key: &[u8]) {
    let others: Vec<Signed> = g
        .intros()
        .filter(|(intro, _)| intro.member.0 != key)
        .map(|(_, signed)| signed.clone())
        .collect();
    g.rec.intros = others;
    g.rec.last_seen.remove(&Bytes(key.to_vec()));
    g.intro_limiter.retain(|(k, _), _| k.0 != key);
}

// ── Node public helpers ─────────────────────────────────────────────────────────────────────────────────────

impl Node {
    /// Advertise a return address on enrollment when the signed directory has room.
    /// An explicit `intro` still reports both capacity errors.
    pub fn advertise_route(&self, gid: &[u8], route: String) -> Result<()> {
        let result = self.edit_routes(gid, |routes| {
            if routes.len() < MAX_ROUTES { routes.entry(route).or_default(); }
        });
        match result {
            Err(err) if err.is::<DirectoryTooLarge>() => Ok(()),
            other => other,
        }
    }

    /// This session's non-control chat messages still waiting in the durable SQLite outbox (not yet confirmed on the
    /// carrier). Reads lightweight `outbox_meta` only (never loads wire blobs). Returns `(id, {"type": what})`.
    pub fn only_here(&self, gid: &[u8]) -> Result<Vec<(Bytes, serde_json::Value)>> {
        let st = self.inner.read_state();
        let _ = st.group(gid)?;
        let mut unconfirmed = Vec::new();
        for (_, val) in st.provider.list_prefix(&outbox_meta_prefix(gid))? {
            if let Ok(meta) = serde_json::from_slice::<OutboxMeta>(&val)
                && !meta.is_control
            {
                unconfirmed.push((meta.id, json!({ "type": meta.what })));
            }
        }
        Ok(unconfirmed)
    }

    /// Marks held messages of the group shown, as its client printed or displayed them: its next messages depend on them.
    pub fn mark_shown(&self, gid: &[u8], ids: &[Bytes]) -> Result<()> {
        let mut st = self.inner.lock();
        for id in ids {
            if let Some(record) = st.record(gid, &id.0)? {
                st.show(gid, &record)?;
            }
        }
        st.save(gid)
    }

    /// Whether this session's client showed a held message.
    pub fn shown(&self, gid: &[u8], id: &[u8]) -> Result<bool> {
        let st = self.inner.read_state();
        let Some(record) = st.record(gid, id)? else { return Ok(false) };
        let g = st.group(gid)?;
        Ok(g.author(&record.header.author.0, record.header.joined).is_none_or(|a| a.shown.contains(record.header.seq)))
    }
}
