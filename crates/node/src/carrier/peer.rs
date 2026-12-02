//! Per-epoch consensus-bound carrier keys, verified peer `Intro` handling, `SlidingWindowLimiter<K>`, and `Node`
//! helpers (`only_here`, `mark_shown`, `shown`).

use std::borrow::Borrow;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::Hash;

use anyhow::{Context, Result, ensure};
use ed25519_dalek::SigningKey;
use lmk_core::provider::SqliteProvider;
use lmk_proto::Bytes;
use lmk_proto::group::Carrier;
use lmk_proto::peer::{INTRO, Intro, MAX_INTRO, Shown, Signed};
use lmk_proto::sf::{self, CarrierKeys, EpochMoved};
use serde::{Deserialize, Serialize};
use serde_json::json;
use zeroize::Zeroize;

use super::keys::{
    cursor_epoch_prefix, epoch_key, epoch_prefix, outbox_meta_prefix, parse_invite_sk_key,
    quota_epoch_prefix,
};
use super::uplink::{CarrierOp, Upload, UploadCompletion};
use super::OUTBOX_RETRY_BACKOFF_MS;
#[cfg(test)]
use super::SIGNED_INTRO;
use crate::sending::OutboxMeta;
use crate::{G, Node, State, now, put};

/// Per-key sliding-window rate limiter over millisecond timestamps.
///
/// Use [`Self::has_capacity`] + [`Self::record`] on post-verify paths (F08/F30) so forged payloads
/// never consume an honest sender's bucket or allocate empty entries; use [`Self::try_take`] on
/// atomic pre-dispatch paths.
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

    /// Prunes expired timestamps for `key` (using `get_mut`, never inserting an entry for unknown keys)
    /// and returns `true` iff `key` is strictly below `self.limit`.
    pub(crate) fn has_capacity<Q>(&mut self, key: &Q, now_ms: u64) -> bool
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        let Some(times) = self.entries.get_mut(key) else {
            return self.limit > 0;
        };
        while times.front().is_some_and(|&t| now_ms.saturating_sub(t) >= self.window_ms) {
            times.pop_front();
        }
        times.len() < self.limit
    }

    /// Records a timestamp for `key` (called after signature verification succeeds on F08/F30 paths).
    pub(crate) fn record(&mut self, key: K, now_ms: u64) {
        self.entries.entry(key).or_default().push_back(now_ms);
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

    pub(crate) fn remove<Q>(&mut self, key: &Q)
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
        self.entries.remove(key);
    }

    pub(crate) fn retain(&mut self, f: impl FnMut(&K, &mut VecDeque<u64>) -> bool) {
        self.entries.retain(f);
    }

    #[cfg(test)]
    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }

    #[cfg(test)]
    pub(crate) fn count<Q>(&self, key: &Q) -> usize
    where
        K: Borrow<Q>,
        Q: Hash + Eq + ?Sized,
    {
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

/// Persisted inviter-only local invite secret key (`node/invite_sk/<gid>/<hash>`), bound to a single rendezvous URL.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct SavedInviteSk {
    pub sk: [u8; 32],
    pub pk: [u8; 32],
    pub carrier_url: String,
    pub expires: u64,
    /// Machine-local expiry deadline (`clock::now() + valid + INVITE_SK_REFUSAL_GRACE_MS`), immune to cold-start
    /// `clock::READING` offset absence before the first membership response syncs the clock (Astra R8 M5).
    #[serde(default)]
    pub expires_local_ms: u64,
    /// Set when the invite was issued before any home-service clock reading existed (`correct_if_synced == None`),
    /// so `expires` was stamped in local time rather than home-service time and must stay in the local clock domain
    /// even after a later home-service reading arrives (Astra R11 M4).
    #[serde(default)]
    pub issued_local_only: bool,
}

impl SavedInviteSk {
    pub(crate) fn is_expired(&self, now_local: u64, now_corrected: Option<u64>) -> bool {
        if self.issued_local_only && self.expires_local_ms > 0 {
            now_local >= self.expires_local_ms
        } else if let Some(corrected) = now_corrected {
            corrected >= self.expires
        } else if self.expires_local_ms > 0 {
            now_local >= self.expires_local_ms
        } else {
            now_local >= self.expires.saturating_add(lmk_proto::clock::MAX_OFFSET)
        }
    }

    pub(crate) fn next_expiry_local(&self, now_local: u64, now_corrected: Option<u64>) -> u64 {
        if self.issued_local_only && self.expires_local_ms > 0 {
            self.expires_local_ms
        } else if let Some(corrected) = now_corrected {
            now_local.saturating_add(self.expires.saturating_sub(corrected))
        } else if self.expires_local_ms > 0 {
            self.expires_local_ms
        } else {
            self.expires.saturating_add(lmk_proto::clock::MAX_OFFSET)
        }
    }
}

impl Drop for SavedInviteSk {
    fn drop(&mut self) {
        self.sk.zeroize();
    }
}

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

/// Returns the effective `Carrier` for `gid`, walking `settings.subgroup.parent` when `settings.carrier` is `None`.
pub(crate) fn effective_carrier_in(groups: &BTreeMap<Vec<u8>, G>, gid: &[u8]) -> Option<Carrier> {
    let settings = groups.get(gid)?.mls.settings();
    match settings.carrier {
        Some(c) => Some(c),
        None => settings
            .subgroup
            .and_then(|sub| groups.get(&sub.parent.0))
            .and_then(|parent| parent.mls.settings().carrier),
    }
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

    /// Returns the effective `Carrier` for `gid`, walking `settings.subgroup.parent` when `settings.carrier` is `None`.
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
            || intro.text.as_ref().is_some_and(|text| text.len() > MAX_INTRO)
            || g.mls.joined(&intro.member.0) != Some(intro.joined)
        {
            return Ok(false);
        }
        let membership = (intro.member.clone(), intro.joined);
        if !g.intro_verify_times.has_capacity(&membership, mono_now) {
            return Ok(false);
        }
        let newer = g
            .intros()
            .all(|(held, _)| held.member != intro.member || held.joined != intro.joined || held.version < intro.version);
        if !newer {
            return Ok(false);
        }
        if !pre_verified && !lmk_core::group::verify(&intro.member.0, INTRO, &signed.body.0, &signed.sig.0) {
            return Ok(false);
        }
        g.intro_verify_times.record(membership, mono_now);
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
        self.introduce(gid, own.and_then(|intro| intro.text))
    }

    /// Whether this group's current epoch is verified at membership-log head and safe to seal & upload our own
    /// signed `Intro` without leaking user text under pre-removal epoch keys (Astra R11 M6).
    pub(crate) fn intro_upload_allowed(&self, gid: &[u8]) -> bool {
        let Some(g) = self.groups.get(gid) else { return false };
        g.mls.active()
            && g.initial_head_checked
            && g.at_log_head
            && g.catchup_fence_at.is_none()
            && self.at_head(gid)
            && self.logs.get(&g.rec.log.0).is_some_and(|l| !l.stale() && !l.behind_seen() && l.lapsed.is_none())
    }

    /// Signs what this session says of itself to the group and queues an `Upload` to the current epoch's tag once
    /// the group is verified at log head (deferring upload while fenced so removed members cannot read new text).
    pub(crate) fn introduce(&mut self, gid: &[u8], text: Option<String>) -> Result<()> {
        ensure!(text.as_ref().is_none_or(|text| text.len() <= MAX_INTRO), "an intro is at most {MAX_INTRO} bytes");
        let (me, wall_now) = (self.me().to_vec(), now());
        let allowed = self.intro_upload_allowed(gid);
        let g = self.group(gid)?;
        let last = g.intros().find(|(intro, _)| intro.member.0 == me).map_or(0, |(intro, _)| intro.version);
        let joined = g.mls.joined(&me).context("a member of its group")?;
        let shown = Shown { epoch: g.mls.epoch(), capability: g.mls.capability(&self.provider)? };
        let intro = Intro { group: Bytes(gid.to_vec()), member: Bytes(me), joined, version: (last + 1).max(wall_now), shown, text };
        let body = serde_json::to_vec(&intro)?;
        let sig = self.session.sign(&[INTRO, &body].concat());
        let signed = Signed { body: Bytes(body), sig: Bytes(sig) };
        let g = self.group_mut(gid)?;
        g.keep_intro(&intro, signed);
        if !allowed {
            g.rec.intro_pending = true;
        }
        self.save(gid)?;
        self.enqueue_own_intro(gid)
    }

    /// Re-uploads this session's own active signed `Intro` to the current epoch's tag (called on `introduce`,
    /// entering a new epoch, `X-Lmk-Store-Epoch` wipe, and `on_url_recovered`), deferring whenever the group is
    /// fenced or unverified at membership-log head.
    pub(crate) fn enqueue_own_intro(&mut self, gid: &[u8]) -> Result<()> {
        let me = self.me().to_vec();
        let allowed = self.intro_upload_allowed(gid);
        let own_signed = {
            let g = self.group_mut(gid)?;
            if !g.mls.active() {
                return Ok(());
            }
            if !allowed || g.intro.is_in_flight() {
                g.intro.mark_dirty();
                return Ok(());
            }
            g.intros().find(|(intro, _)| intro.member.0 == me).map(|(_, s)| s.clone())
        };
        let Some(signed) = own_signed else { return Ok(()) };
        let ec = self.ensure_epoch_keys(gid)?;
        let inner = serde_json::to_vec(&signed)?;
        let wire = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, sf::SF_KIND_INTRO, &inner)?;
        self.group_mut(gid)?.intro.begin();
        self.carrier_out.push(CarrierOp::Upload {
            upload: Box::new(Upload {
                tag: ec.keys.tag,
                write_sk: ec.keys.write_sk.clone(),
                wire,
                carrier_url: ec.carrier_url,
            }),
            then: UploadCompletion::Intro { gid: gid.to_vec() },
        });
        Ok(())
    }

    pub(super) fn finish_intro_upload(&mut self, gid: &[u8], ok: bool, now_ms: u64) {
        let clear_pending = if let Some(g) = self.groups.get_mut(gid) {
            g.intro.finish(ok, now_ms, &OUTBOX_RETRY_BACKOFF_MS);
            if ok && !g.intro.is_dirty() && g.rec.intro_pending {
                g.rec.intro_pending = false;
                true
            } else {
                false
            }
        } else {
            false
        };
        if clear_pending && let Err(err) = self.save(gid) {
            tracing::warn!("clearing intro_pending for {}: {err:#}", crate::hex(gid));
            if let Some(g) = self.groups.get_mut(gid) {
                g.rec.intro_pending = true;
            }
        }
    }

    /// Re-seals and enqueues a persisted `g.rec.pending_epoch_moved` onto the ending epoch's carrier URL.
    pub(crate) fn enqueue_pending_epoch_moved(&mut self, gid: &[u8]) -> Result<()> {
        {
            let g = self.group(gid)?;
            if g.epoch_moved.is_in_flight() {
                return Ok(());
            }
        }
        let Some((ending_epoch, head)) = self.group(gid)?.rec.pending_epoch_moved.clone() else {
            return Ok(());
        };
        let Some(ec) = self.group(gid)?.epochs.get(&ending_epoch).cloned() else {
            // Ending epoch keys were already evicted by a later epoch; clear pending hint.
            let g = self.group_mut(gid)?;
            g.rec.pending_epoch_moved = None;
            g.epoch_moved.rearm();
            self.save(gid)?;
            return Ok(());
        };
        let moved = EpochMoved { epoch: ending_epoch + 1, head };
        let inner = serde_json::to_vec(&moved)?;
        let wire = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, sf::SF_KIND_EPOCH_MOVED, &inner)?;
        self.group_mut(gid)?.epoch_moved.begin();
        self.carrier_out.push(CarrierOp::Upload {
            upload: Box::new(Upload {
                tag: ec.keys.tag,
                write_sk: ec.keys.write_sk.clone(),
                wire,
                carrier_url: ec.carrier_url,
            }),
            then: UploadCompletion::EpochMoved { gid: gid.to_vec(), ending_epoch },
        });
        Ok(())
    }

    pub(super) fn finish_epoch_moved_upload(&mut self, gid: &[u8], ending_epoch: u64, ok: bool, now_ms: u64) {
        if let Some(g) = self.groups.get_mut(gid) {
            if ok {
                if g.rec.pending_epoch_moved.as_ref().is_some_and(|(ep, _)| *ep == ending_epoch) {
                    g.rec.pending_epoch_moved = None;
                    g.epoch_moved.finish(true, now_ms, &OUTBOX_RETRY_BACKOFF_MS);
                    let _ = self.save(gid);
                } else {
                    g.epoch_moved.clear_in_flight();
                }
            } else if g.rec.pending_epoch_moved.is_some() {
                g.epoch_moved.finish(false, now_ms, &OUTBOX_RETRY_BACKOFF_MS);
            } else {
                g.epoch_moved.clear_in_flight();
            }
        }
    }

}

/// Disjoint-borrow helper pruning a removed member's intro, rate-limit bucket, and passive `last_seen`.
pub(crate) fn unhear_in(g: &mut G, key: &[u8]) {
    let others: Vec<Signed> = g
        .intros()
        .filter(|(intro, _)| intro.member.0 != key)
        .map(|(_, signed)| signed.clone())
        .collect();
    g.rec.intros = others;
    g.rec.last_seen.remove(&Bytes(key.to_vec()));
    g.intro_verify_times.retain(|(k, _), _| k.0 != key);
}

// ── Node public helpers ─────────────────────────────────────────────────────────────────────────────────────

impl Node {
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
