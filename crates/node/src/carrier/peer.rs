//! Per-epoch carrier keys, verified peer `Summary` & `Intro` handling, anti-storm `Summary` debouncing,
//! `SlidingWindowLimiter<K>`, and `Node` peering/presence helpers.

use std::borrow::Borrow;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::Hash;

use anyhow::{Context, Result, ensure};
use ed25519_dalek::SigningKey;
use lmk_core::provider::SqliteProvider;
use lmk_proto::Bytes;
use lmk_proto::directory;
use lmk_proto::group::{Carrier, Control, Service, type_of};
use lmk_proto::peer::{INTRO, Intro, MAX_INTRO, SUMMARY, Seqs, Shown, Signed, Summary};
use lmk_proto::ranges::Ranges;
use lmk_proto::sf::{self, CarrierKeys, EpochMoved};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use super::keys::{cursor_epoch_prefix, epoch_key, epoch_prefix, parse_invite_sk_key, summary_key, summary_prefix};
use super::uplink::{CarrierOp, Upload, UploadCompletion};
use super::{Heard, OUTBOX_RETRY_BACKOFF_MS, SUMMARY_REACK_COOLDOWN_MS};
#[cfg(test)]
use super::{MAX_SUMMARY_AUTHORS, MAX_SUMMARY_BODY, MAX_SUMMARY_RANGES, SIGNED_INTRO};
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

/// Persisted per-epoch carrier keys + snapshotted carrier URLs (`node/carrier/epoch/<gid>/<e_be>`).
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct SavedEpochCarrier {
    epoch: u64,
    carrier_urls: Vec<String>,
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

/// In-memory per-epoch carrier keys + snapshotted carrier URLs. `CarrierKeys` zeroizes on Drop.
#[derive(Clone)]
pub(crate) struct EpochCarrier {
    pub epoch: u64,
    pub carrier_urls: Vec<String>,
    pub keys: CarrierKeys,
}

impl EpochCarrier {
    pub(crate) fn to_saved(&self) -> SavedEpochCarrier {
        SavedEpochCarrier {
            epoch: self.epoch,
            carrier_urls: self.carrier_urls.clone(),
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
            carrier_urls: s.carrier_urls.clone(),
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

/// Persisted verified Summary (`node/carrier/summary/<gid>/<member>/<joined_be>`).
#[derive(Clone, Serialize, Deserialize)]
struct SavedSummary {
    signed: Signed,
    received_at: u64,
}

/// In-memory verified Summary entry on `G`.
#[derive(Clone, Debug)]
pub(crate) struct CarrierSummary {
    pub summary: Summary,
    pub received_at: u64,
}

/// Persisted inviter-only local invite secret key (`node/invite_sk/<gid>/<hash>`).
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct SavedInviteSk {
    pub sk: [u8; 32],
    pub pk: [u8; 32],
    pub carrier_urls: Vec<String>,
    pub expires: u64,
}

impl Drop for SavedInviteSk {
    fn drop(&mut self) {
        self.sk.zeroize();
    }
}

struct UncutDigests {
    has_held: bool,
    held_digest: [u8; 32],
    has_sealed: bool,
    sealed_digest: [u8; 32],
}

/// Computes canonical digests for anti-storm Summary Rules 1-2:
/// - `held_digest`: epoch-independent digest of other active authors' un-cut `servable` seqs (`seq > a.cut`, R1).
/// - `sealed_digest`: current-epoch digest of other active authors' un-cut `sealed == epoch` seqs (`seq > a.cut`).
fn other_uncut_digests(g: &G, me: &[u8]) -> UncutDigests {
    let epoch = g.mls.epoch();
    let mut held_entries: Vec<Seqs> = Vec::new();
    let mut sealed_entries: Vec<Seqs> = Vec::new();
    for a in g.rec.authors.iter().filter(|a| a.key.0 != me && !a.ended) {
        let held_seqs = a.servable.difference(&Ranges::range(0, a.cut));
        if let Some(s) = a.seqs(&held_seqs) {
            held_entries.push(s);
        }
        let sealed_seqs: Ranges = a
            .sealed
            .iter()
            .filter(|&(&seq, &sealed)| sealed == epoch && seq > a.cut)
            .map(|(&seq, _)| seq)
            .collect();
        if let Some(s) = a.seqs(&sealed_seqs) {
            sealed_entries.push(s);
        }
    }
    held_entries.sort_by(|a, b| a.key.0.cmp(&b.key.0).then(a.joined.cmp(&b.joined)));
    sealed_entries.sort_by(|a, b| a.key.0.cmp(&b.key.0).then(a.joined.cmp(&b.joined)));

    let mut held_hasher = Sha256::new();
    if let Ok(encoded) = serde_json::to_vec(&held_entries) {
        held_hasher.update(&encoded);
    }
    let mut sealed_hasher = Sha256::new();
    sealed_hasher.update(epoch.to_be_bytes());
    if let Ok(encoded) = serde_json::to_vec(&sealed_entries) {
        sealed_hasher.update(&encoded);
    }
    UncutDigests {
        has_held: !held_entries.is_empty(),
        held_digest: held_hasher.finalize().into(),
        has_sealed: !sealed_entries.is_empty(),
        sealed_digest: sealed_hasher.finalize().into(),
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

/// Resolves the live carrier URLs for `gid` from disjoint `(groups, dir_carriers)` borrows.
pub(crate) fn resolve_group_carrier_urls_in(
    groups: &BTreeMap<Vec<u8>, G>,
    dir_carriers: &HashMap<String, Vec<String>>,
    gid: &[u8],
) -> Vec<String> {
    let Some(g) = groups.get(gid) else {
        return Vec::new();
    };
    match effective_carrier_in(groups, gid) {
        Some(Carrier::Mailbox { urls, .. }) => urls,
        Some(Carrier::Directory) | None => {
            let settings = g.mls.settings();
            let membership = if settings.carrier.is_none()
                && let Some(sub) = &settings.subgroup
                && let Some(parent) = groups.get(&sub.parent.0)
            {
                parent.mls.settings().membership
            } else {
                settings.membership
            };
            if let Service::Serve { domain, .. } = membership {
                if let Some(urls) = dir_carriers.get(&domain)
                    && !urls.is_empty()
                {
                    return urls.clone();
                }
                vec![directory::carrier_url(&domain)]
            } else {
                Vec::new()
            }
        }
        Some(Carrier::Newer(_)) => Vec::new(),
    }
}

/// Derives and persists the current epoch's `CarrierKeys` + snapshotted `carrier_urls` using disjoint field borrows
/// so callers holding an active `Savepoint<'_>` on `provider` can call this directly. Returns `(ec, did_evict)`.
pub(crate) fn ensure_epoch_keys_in(
    provider: &SqliteProvider,
    groups: &mut BTreeMap<Vec<u8>, G>,
    dir_carriers: &HashMap<String, Vec<String>>,
    gid: &[u8],
) -> Result<(EpochCarrier, bool)> {
    let g = groups.get(gid).context("this session is not in that group")?;
    let epoch = g.mls.epoch();
    if let Some(existing) = g.epochs.get(&epoch).cloned() {
        return Ok((existing, false));
    }
    let keys = g.mls.carrier_keys(provider)?;
    let carrier_urls = resolve_group_carrier_urls_in(groups, dir_carriers, gid);
    let ec = EpochCarrier { epoch, carrier_urls, keys };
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
    }
    let scrubbed = !old_epochs.is_empty();
    let g = groups.get_mut(gid).context("this session is not in that group")?;
    g.epoch_quotas.retain(|&(_, _, ep), _| ep >= min_keep);
    g.epochs.insert(epoch, ec.clone());
    Ok((ec, scrubbed))
}

impl State {
    /// Now, never before an earlier step's now.
    pub(crate) fn tick(&mut self) -> u64 {
        self.time = self.time.max(now());
        self.time
    }

    /// Whether this session has applied the group's log to its head as last read.
    pub(crate) fn at_head(&self, gid: &[u8]) -> bool {
        self.groups.get(gid).is_some_and(|g| self.held_to(gid).is_ok_and(|held| g.rec.position >= held))
    }

    /// Returns the effective `Carrier` for `gid`, walking `settings.subgroup.parent` when `settings.carrier` is `None`.
    pub(crate) fn effective_carrier(&self, gid: &[u8]) -> Option<Carrier> {
        effective_carrier_in(&self.groups, gid)
    }

    /// Resolves the live carrier URLs for `gid` based on `Settings.carrier` and cached `Directory.carriers`.
    pub(crate) fn resolve_group_carrier_urls(&self, gid: &[u8]) -> Vec<String> {
        resolve_group_carrier_urls_in(&self.groups, &self.dir_carriers, gid)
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

    /// Derives and persists the current epoch's `CarrierKeys` + snapshotted `carrier_urls` inside the active `Step`
    /// transaction, retaining ONLY `{e - 1, e}` and evicting/zeroizing older epoch keys & cursors.
    pub(crate) fn ensure_epoch_keys(&mut self, gid: &[u8]) -> Result<EpochCarrier> {
        let (ec, scrubbed) = ensure_epoch_keys_in(&self.provider, &mut self.groups, &self.dir_carriers, gid)?;
        if scrubbed {
            self.scrub = true;
        }
        Ok(ec)
    }

    /// Loads persisted `node/carrier/summary/<gid>/*` entries into `g.summaries` on startup.
    pub(crate) fn load_summaries(&mut self, gid: &[u8]) -> Result<()> {
        let prefix = summary_prefix(gid);
        let rows = self.provider.list_prefix(&prefix)?;
        let g = self.group_mut(gid)?;
        g.summaries.clear();
        for (_, value) in rows {
            let Ok(saved) = serde_json::from_slice::<SavedSummary>(&value) else { continue };
            let Ok(summary) = serde_json::from_slice::<Summary>(&saved.signed.body.0) else { continue };
            if g.mls.joined(&summary.member.0) == Some(summary.joined) {
                g.summaries.insert(
                    (summary.member.clone(), summary.joined),
                    CarrierSummary { summary, received_at: saved.received_at },
                );
            }
        }
        Ok(())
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

    /// Anti-storm Rule 1: sets `g.summary` dirty ONLY when either other authors' un-cut `held` set is non-empty and
    /// changed (epoch-independent, for R1 receipts) OR `other_uncut_current_sealed` is non-empty and `(epoch, digest)`
    /// changed. Empty epoch bumps with unchanged `held` and empty current-epoch `sealed` publish 0 Summaries.
    pub(crate) fn maybe_mark_summary_dirty(&mut self, gid: &[u8], now: u64) -> Result<()> {
        let me = self.me().to_vec();
        let g = self.group_mut(gid)?;
        let epoch = g.mls.epoch();
        let d = other_uncut_digests(g, &me);
        let held_changed = d.has_held && (!g.rec.summary_published || d.held_digest != g.rec.summary_pub_held_digest);
        let sealed_changed = d.has_sealed
            && (!g.rec.summary_published || (epoch, d.sealed_digest) != (g.rec.summary_pub_epoch, g.rec.summary_pub_digest));
        if held_changed || sealed_changed {
            g.summary.mark_dirty(now);
        }
        Ok(())
    }

    /// Anti-storm Rule 2: marks `g.summary` dirty for wipe/eviction re-ack if any other author has un-cut `held` or
    /// current-epoch `sealed` seqs and the `300 s` cooldown has passed.
    pub(crate) fn mark_summary_reack(&mut self, gid: &[u8], now: u64) -> Result<()> {
        let me = self.me().to_vec();
        let g = self.group_mut(gid)?;
        let d = other_uncut_digests(g, &me);
        if (d.has_held || d.has_sealed) && now >= g.rec.summary_pub_at.saturating_add(SUMMARY_REACK_COOLDOWN_MS) {
            g.summary.mark_dirty(now);
        }
        Ok(())
    }

    /// Marks `g.summary` dirty immediately on a verified `X-Lmk-Store-Epoch` rotation (which is already
    /// rate-limited to at most 1 per 10 minutes per URL) whenever any other author has un-cut `held` or current-epoch
    /// `sealed` seqs, so a freshly wiped dropbox receives our confirmation without waiting 300 s.
    pub(crate) fn force_summary_reack(&mut self, gid: &[u8], now: u64) -> Result<()> {
        let me = self.me().to_vec();
        let g = self.group_mut(gid)?;
        let d = other_uncut_digests(g, &me);
        if d.has_held || d.has_sealed {
            g.summary.mark_dirty_immediate(now);
        }
        Ok(())
    }

    /// Debounced Summary signing & upload: runs ONLY when `g.summary` is dirty & idle, `st.at_head(gid)`,
    /// and the debounce / retry backoff window has elapsed. `summary_pub_*` is committed ONLY after `put_multi` succeeds.
    pub(crate) fn maybe_publish_summary(&mut self, gid: &[u8], now: u64) -> Result<()> {
        let (me, epoch) = {
            let g = self.group(gid)?;
            if !g.mls.active() || !self.at_head(gid) {
                return Ok(());
            }
            let Some(due_at) = g.summary.wake_at(g.rec.signed, gid) else {
                return Ok(());
            };
            if now < due_at {
                return Ok(());
            }
            (self.me().to_vec(), g.mls.epoch())
        };
        let g = self.group(gid)?;
        let d = other_uncut_digests(g, &me);
        if !d.has_held && !d.has_sealed {
            self.group_mut(gid)?.summary.clear_dirty_and_reset();
            return Ok(());
        }
        let held: Vec<Seqs> = g.rec.authors.iter().filter_map(|a| a.seqs(&a.servable)).collect();
        let sealed: Vec<Seqs> = g
            .rec
            .authors
            .iter()
            .filter_map(|a| {
                a.seqs(&a.sealed.iter().filter(|(_, s)| **s == epoch).map(|(seq, _)| *seq).collect())
            })
            .collect();
        let summary = Summary {
            group: Bytes(gid.to_vec()),
            member: Bytes(me.clone()),
            joined: g.mls.joined(&me).context("a member of its group")?,
            version: (g.rec.version + 1).max(now),
            time: now,
            epoch,
            held,
            sealed,
        };
        let body = serde_json::to_vec(&summary)?;
        let sig = self.session.sign(&[SUMMARY, &body].concat());
        let signed = Signed { body: Bytes(body), sig: Bytes(sig) };
        let inner = serde_json::to_vec(&signed)?;

        let ec = self.ensure_epoch_keys(gid)?;
        let wire = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, sf::SF_KIND_SUMMARY, &inner)?;

        // Persist monotonic version & timestamp, but do NOT mark `summary_published` / `summary_pub_*`
        // until `put_multi` actually succeeds.
        let g = self.group_mut(gid)?;
        g.rec.version = summary.version;
        g.rec.signed = now;
        g.summary.begin();
        self.save(gid)?;

        self.carrier_out.push(CarrierOp::Upload {
            upload: Upload {
                tag: ec.keys.tag,
                write_sk: ec.keys.write_sk.clone(),
                wire,
                carrier_urls: ec.carrier_urls,
            },
            then: UploadCompletion::Summary {
                gid: gid.to_vec(),
                epoch,
                digest: d.sealed_digest,
                held_digest: d.held_digest,
                signed_at: now,
            },
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn finish_summary_upload(
        &mut self,
        gid: &[u8],
        epoch: u64,
        digest: [u8; 32],
        held_digest: [u8; 32],
        signed_at: u64,
        ok: bool,
        now_ms: u64,
    ) {
        if let Some(g) = self.groups.get_mut(gid) {
            g.summary.finish(ok, now_ms, &OUTBOX_RETRY_BACKOFF_MS);
            if ok {
                g.rec.summary_pub_epoch = epoch;
                g.rec.summary_pub_digest = digest;
                g.rec.summary_pub_held_digest = held_digest;
                g.rec.summary_pub_at = signed_at;
                g.rec.summary_published = true;
                let _ = self.save(gid);
                let _ = self.maybe_mark_summary_dirty(gid, now_ms);
            }
        }
    }

    /// Ingests a `SF_KIND_SUMMARY` payload with pre-deser caps, monotonic pre-verify fast-reject, Ed25519 signature
    /// check, post-verify `20/min` per-sender rate limit, and single-slot SQLite overwrite.
    /// Rule 3: NEVER sets `g.summary_dirty`.
    #[cfg(test)]
    pub(crate) fn ingest_summary(&mut self, gid: &[u8], pulled_epoch: u64, signed: Signed) -> Result<bool> {
        if signed.body.0.len() > MAX_SUMMARY_BODY || signed.sig.0.len() != 64 {
            return Ok(false);
        }
        let Ok(summary) = serde_json::from_slice::<Summary>(&signed.body.0) else {
            return Ok(false);
        };
        if summary.held.len() > MAX_SUMMARY_AUTHORS
            || summary.sealed.len() > MAX_SUMMARY_AUTHORS
            || summary.held.iter().chain(&summary.sealed).any(|s| s.seqs.ranges().len() > MAX_SUMMARY_RANGES)
        {
            return Ok(false);
        }
        self.ingest_summary_parsed(gid, pulled_epoch, signed, summary, false)
    }

    /// Ingests an already-parsed `Summary`; when `pre_verified` is true, Ed25519 verification was already performed
    /// outside `inner.lock()`. Charges `summary_verify_times` ONLY AFTER signature verification succeeds so forged
    /// signatures can never exhaust an honest peer's bucket.
    pub(crate) fn ingest_summary_parsed(
        &mut self,
        gid: &[u8],
        pulled_epoch: u64,
        signed: Signed,
        summary: Summary,
        pre_verified: bool,
    ) -> Result<bool> {
        let now = self.tick();
        let me = self.me().to_vec();
        let g = self.group_mut(gid)?;

        // 1. Group, membership & epoch validity.
        if summary.group.0 != gid
            || summary.member.0 == me
            || g.mls.joined(&summary.member.0) != Some(summary.joined)
            || summary.epoch > g.mls.epoch()
            || summary.epoch > pulled_epoch
        {
            return Ok(false);
        }

        // 2. Pre-verify monotonic version/epoch DoS shield.
        let membership = (summary.member.clone(), summary.joined);
        if let Some(old) = g.summaries.get(&membership)
            && (old.summary.version >= summary.version || old.summary.epoch > summary.epoch)
        {
            return Ok(false);
        }

        // 3. Check per-(member, joined) bucket WITHOUT charging yet (forged sigs must never consume budget).
        if !g.summary_verify_times.has_capacity(&membership, now) {
            return Ok(false);
        }

        // 4. Cryptographic signature verification (skipped if already verified outside lock).
        if !pre_verified && !lmk_core::group::verify(&summary.member.0, SUMMARY, &signed.body.0, &signed.sig.0) {
            return Ok(false);
        }

        // Charge per-(member, joined) rate-limit bucket ONLY AFTER verify succeeds.
        g.summary_verify_times.record(membership.clone(), now);

        // 5. Persist single slot & update in-memory state (never sets summary_dirty).
        put(
            &self.provider,
            &summary_key(gid, &summary.member.0, summary.joined),
            &SavedSummary { signed, received_at: now },
        )?;
        let g = self.group_mut(gid)?;
        let seen_at = summary.time.min(now);
        g.note_seen(&me, &summary.member.0, seen_at);
        for held in &summary.held {
            if let Some(&(_, last)) = held.seqs.ranges().last() {
                g.learn(&held.key.0, held.joined, last);
            }
        }
        g.summaries.insert(membership, CarrierSummary { summary, received_at: now });
        g.tip_dirty = true;
        self.save(gid)?;
        Ok(true)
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
        let now = self.tick();
        let me = self.me().to_vec();
        let g = self.group_mut(gid)?;
        if intro.group.0 != gid
            || intro.text.as_ref().is_some_and(|text| text.len() > MAX_INTRO)
            || g.mls.joined(&intro.member.0) != Some(intro.joined)
        {
            return Ok(false);
        }
        let membership = (intro.member.clone(), intro.joined);
        if !g.intro_verify_times.has_capacity(&membership, now) {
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
        g.intro_verify_times.record(membership, now);
        g.note_seen(&me, &intro.member.0, now);
        g.keep_intro(&intro, signed);
        self.save(gid)?;
        Ok(true)
    }

    /// Records that this session's own commit or message showed it in the group's current epoch, and signs its intro
    /// again if that names an earlier one.
    pub(crate) fn present(&mut self, gid: &[u8]) -> Result<()> {
        let (me, now) = (self.me().to_vec(), self.tick());
        let g = self.group_mut(gid)?;
        (g.rec.present, g.rec.presented) = (g.mls.epoch(), now);
        let own = g.intros().find(|(intro, _)| intro.member.0 == me).map(|(intro, _)| intro);
        if own.as_ref().is_some_and(|intro| intro.shown.epoch == g.rec.present) {
            return Ok(());
        }
        self.introduce(gid, own.and_then(|intro| intro.text))
    }

    /// Signs what this session says of itself to the group and queues an `UploadIntro` to the current epoch's tag.
    pub(crate) fn introduce(&mut self, gid: &[u8], text: Option<String>) -> Result<()> {
        ensure!(text.as_ref().is_none_or(|text| text.len() <= MAX_INTRO), "an intro is at most {MAX_INTRO} bytes");
        let (me, now) = (self.me().to_vec(), self.tick());
        let g = self.group(gid)?;
        let last = g.intros().find(|(intro, _)| intro.member.0 == me).map_or(0, |(intro, _)| intro.version);
        let joined = g.mls.joined(&me).context("a member of its group")?;
        let shown = Shown { epoch: g.mls.epoch(), capability: g.mls.capability(&self.provider)? };
        let intro = Intro { group: Bytes(gid.to_vec()), member: Bytes(me), joined, version: (last + 1).max(now), shown, text };
        let body = serde_json::to_vec(&intro)?;
        let sig = self.session.sign(&[INTRO, &body].concat());
        let signed = Signed { body: Bytes(body), sig: Bytes(sig) };
        self.group_mut(gid)?.keep_intro(&intro, signed);
        self.save(gid)?;
        self.enqueue_own_intro(gid)
    }

    /// Re-uploads this session's own active signed `Intro` to the current epoch's tag (called on `introduce`,
    /// entering a new epoch, `X-Lmk-Store-Epoch` wipe, and `on_url_recovered`).
    pub(crate) fn enqueue_own_intro(&mut self, gid: &[u8]) -> Result<()> {
        let me = self.me().to_vec();
        let own_signed = {
            let g = self.group_mut(gid)?;
            if !g.mls.active() {
                return Ok(());
            }
            if g.intro.is_in_flight() {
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
            upload: Upload {
                tag: ec.keys.tag,
                write_sk: ec.keys.write_sk.clone(),
                wire,
                carrier_urls: ec.carrier_urls,
            },
            then: UploadCompletion::Intro { gid: gid.to_vec() },
        });
        Ok(())
    }

    pub(super) fn finish_intro_upload(&mut self, gid: &[u8], ok: bool, now_ms: u64) {
        if let Some(g) = self.groups.get_mut(gid) {
            g.intro.finish(ok, now_ms, &OUTBOX_RETRY_BACKOFF_MS);
        }
    }

    /// Re-seals and enqueues a persisted `g.rec.pending_epoch_moved` onto the ending epoch's snapshotted carrier URLs.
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
            upload: Upload {
                tag: ec.keys.tag,
                write_sk: ec.keys.write_sk.clone(),
                wire,
                carrier_urls: ec.carrier_urls,
            },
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

    /// Prunes a removed member's summary, intro, and passive `last_seen`.
    pub(crate) fn unhear(&mut self, gid: &[u8], key: &[u8]) -> Result<()> {
        let gone: Vec<(Bytes, u64)> = {
            let g = self.group_mut(gid)?;
            let others: Vec<Signed> = g.intros().filter(|(intro, _)| intro.member.0 != key).map(|(_, signed)| signed.clone()).collect();
            g.rec.intros = others;
            g.rec.last_seen.remove(&Bytes(key.to_vec()));
            g.intro_verify_times.retain(|(k, _), _| k.0 != key);
            let gone: Vec<(Bytes, u64)> = g.summaries.keys().filter(|(k, _)| k.0 == key).cloned().collect();
            for membership in &gone {
                g.summaries.remove(membership);
                g.summary_verify_times.remove(membership);
            }
            gone
        };
        for membership in gone {
            self.provider.delete(&summary_key(gid, &membership.0.0, membership.1))?;
        }
        Ok(())
    }
}

// ── Node public helpers formerly in peering.rs ──────────────────────────────────────────────────────────────

impl Node {
    /// The other current members' latest verified summaries of the group.
    pub fn heard(&self, gid: &[u8]) -> Result<Vec<Heard>> {
        let st = self.inner.read_state();
        let g = st.group(gid)?;
        let me = st.me();
        let heard = g
            .summaries
            .values()
            .filter(|h| h.summary.member.0 != me && g.mls.joined(&h.summary.member.0) == Some(h.summary.joined))
            .map(|h| Heard {
                member: st.member_by_key(gid, &h.summary.member.0),
                joined: h.summary.joined,
                held: h.summary.held.clone(),
                at: h.summary.time.min(h.received_at),
            });
        Ok(heard.collect())
    }

    /// This session's chat messages still waiting for at least one staying active entitled member to confirm holding
    /// them (cumulative any-epoch receipts, R1): they need this session until confirmed. Their ids and payloads.
    pub fn only_here(&self, gid: &[u8]) -> Result<Vec<(Bytes, serde_json::Value)>> {
        let st = self.inner.read_state();
        let g = st.group(gid)?;
        let me = st.me();
        let Some(mine) = g.current(me) else { return Ok(Vec::new()) };
        let mut unkept = Vec::new();
        for seq in mine.cut + 1..=mine.last() {
            if let Some(record) = st.record_at(gid, me, mine.joined, seq)?
                && !Control::TYPES.contains(&type_of(&record.header.payload))
                && st.unheld(gid, &record, &[])?
            {
                unkept.push((record.id, record.header.payload));
            }
        }
        Ok(unkept)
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
