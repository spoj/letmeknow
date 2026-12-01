//! Publish-once held messages: taken by the membership, seq, and epoch_seq their sealings claim in the clear (with
//! O(1) pre-crypto drop and per-`(author, joined, epoch)` quotas charged ONLY on durable accept), buffered unopened
//! in SQLite with per-author isolated caps so `durable_cursor` never stalls, opened atomically inside a savepoint in
//! per-epoch `epoch_seq` order within a window, kept by id and by membership and seq, and delivered in causal order
//! once their requirements are resolved. Third-party `dep`s NEVER mutate target authors' `known`, `lost`, or
//! `Control::Lost`. `give_up()` is gated on per-epoch `last_pull_started_at[ep] > record.opened`.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use lmk_core::group::{self as core, MAX_MESSAGE};
use lmk_core::provider::SqliteProvider;
use lmk_proto::Bytes;
use lmk_proto::group::{Control, type_of};
use lmk_proto::held::Header;
use lmk_proto::peer::Seqs;
use lmk_proto::ranges::Ranges;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Event, G, Inner, Lost, LostOf, Member, Message, Rule, State, Work, get, put, rec_key, reload_or_abort, resolve_savepoint};

/// How far past a membership's lowest wanted `epoch_seq` ciphertexts are opened as they come: openmls opens none more
/// than 1,000 behind the newest it opened of a sender.
pub(crate) const WINDOW: u64 = 500;
/// Per-author isolated caps for SQLite-persisted unopened ciphertexts (anti-cursor-stall).
/// Sized to `2 * MAX_MESSAGE` (`32 MiB`) so large attachments arriving past the receive bucket still buffer cleanly.
pub(crate) const MAX_UNOPENED_PER_AUTHOR_ITEMS: usize = 500;
pub(crate) const MAX_UNOPENED_PER_AUTHOR_BYTES: usize = 2 * MAX_MESSAGE;
/// Maximum accepted future lifetime for a `Control::Invite` rule (`30 days`).
pub(crate) const MAX_INVITE_VALID: u64 = 30 * 24 * 3600 * 1000;
/// Maximum retained `Control::Invite` rules per `(author, joined)` to bound `Rec` JSON size.
const MAX_INVITES_PER_AUTHOR: usize = 64;
/// Per-`(author, joined, epoch)` hard caps (insider flood isolation, charged ONLY when durably accepted: opened or
/// newly persisted in `SavedUnopened`, NEVER before `Backpressure` or on invalid sigs).
pub(crate) const MAX_AUTHOR_EPOCH_MSGS: u32 = 2_000;
pub(crate) const MAX_AUTHOR_EPOCH_BYTES: usize = 64 << 20;
/// Maximum own-message ID lookups performed when processing a peer's `Control::Lost` (anti-OOM).
const MAX_LOST_ID_LOOKUPS: usize = 2_000;
/// Maximum entries / ranges accepted in an incoming `Control::Lost` payload.
const MAX_CONTROL_LOST_AUTHORS: usize = 256;
const MAX_CONTROL_LOST_RANGES: usize = 512;
/// How many hashes of ciphertexts taken are remembered.
const SEEN: usize = 8192;
/// Minimum wait after a message opened before giving up on unheld requirements after a per-epoch pull sweep.
pub(crate) const HOLD_OFF: u64 = 2_000;
pub(crate) const GIVE_UP: u64 = 30_000;

/// Per-`(author, joined, epoch)` post-accept flood accounting.
#[derive(Clone, Debug, Default)]
pub(crate) struct AuthorEpochQuota {
    pub msgs: u32,
    pub bytes: usize,
}

/// SQLite-persisted unopened ciphertext awaiting window/bucket room.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct SavedUnopened {
    pub epoch: u64,
    pub epoch_seq: u64,
    pub ciphertext: Bytes,
}

/// Outcome of attempting to buffer an unopened ciphertext in SQLite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PutUnopened {
    /// Newly written to SQLite (caller charges `epoch_quotas`).
    Stored,
    /// Identical `(author, joined, seq)` already buffered (do not double-charge or trigger backpressure).
    AlreadyBuffered,
    /// Per-author item or byte cap is full (do not charge quota; trigger backpressure if in-window).
    CapFull,
}

/// A membership of the group as this session knows it.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct Author {
    pub key: Bytes,
    pub joined: u64,
    /// Lower bound of pre-join seqs. ONLY enforced as an admission rejection floor when `baseline_exact == true`.
    pub baseline: u64,
    /// True iff `baseline` is proven exact (`author.joined >= own`, or proven by `prior_epoch < own` /
    /// `prev.epoch < own` / `base_seq == 0`, or finalized once `e_evicted >= prior_epoch`).
    #[serde(default)]
    pub baseline_exact: bool,
    pub ended: bool,
    /// When it ended here, in milliseconds.
    pub ended_at: u64,
    /// The epoch in which this membership ended (removed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_epoch: Option<u64>,
    /// Highest seq known from author-authenticated evidence ONLY (NEVER mutated by third-party `dep`s).
    pub known: u64,
    /// Per-epoch `(base_seq, prior_epoch)` established by opened messages of this author in `epoch`,
    /// where `base_seq = seq - epoch_seq`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub epoch_bases: BTreeMap<u64, (u64, u64)>,
    /// Per-epoch `epoch_seq` values opened (or sent) by this author.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub epoch_opened: BTreeMap<u64, Ranges>,
    /// Per-epoch `epoch_seq` values skipped (`given_up` or `lost` / eviction gap) so losing `epoch_seq = 1` never
    /// pins `501..2000`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub epoch_skipped: BTreeMap<u64, Ranges>,
    /// Its seqs this session held (opened, or its own), delivered, gave up on (still wanted), lost, showed, and
    /// those named in a `missing` already.
    pub held: Ranges,
    pub delivered: Ranges,
    pub given_up: Ranges,
    pub lost: Ranges,
    pub shown: Ranges,
    pub reported: Ranges,
}

impl Author {
    pub(crate) fn new(key: Bytes, joined: u64, baseline: u64, baseline_exact: bool) -> Self {
        Author {
            key,
            joined,
            baseline,
            baseline_exact,
            known: baseline,
            ..Author::default()
        }
    }

    /// Lowest `base_seq` observed across retained `epoch_bases`, if any.
    pub(crate) fn min_seen_base(&self) -> Option<u64> {
        self.epoch_bases.values().map(|&(base, _)| base).min()
    }

    /// Effective floor used for `deliver_ready` / `give_up` gating:
    /// - When `baseline_exact`: `self.baseline`.
    /// - While `!baseline_exact`: `self.baseline.max(min_seen_base)` so joiners never demand `1..min_seen_base - 1`
    ///   while still admitting late arrivals below `min_seen_base` and delivering them as `late: true`.
    pub(crate) fn gating_floor(&self) -> u64 {
        if self.baseline_exact {
            self.baseline
        } else {
            self.baseline.max(self.min_seen_base().unwrap_or(0))
        }
    }

    /// Its seqs that hold up no dependent.
    pub(crate) fn resolved(&self) -> Ranges {
        let floor = self.gating_floor();
        let mut resolved = self.delivered.union(&self.given_up).union(&self.lost);
        if floor > 0 {
            resolved = resolved.union(&Ranges::range(1, floor));
        }
        if self.ended {
            let max_held = self.last().max(floor);
            if max_held < u64::MAX {
                resolved = resolved.union(&Ranges::range(max_held + 1, u64::MAX));
            }
        }
        resolved
    }

    /// Whether every seq up to `seq` is resolved for delivery gating.
    pub(crate) fn through(&self, seq: u64) -> bool {
        if seq == 0 {
            return true;
        }
        Ranges::range(1, seq).difference(&self.resolved()).is_empty()
    }

    /// Lowest `epoch_seq >= 1` in `epoch` that is neither opened (`epoch_opened[ep]`) nor skipped (`epoch_skipped[ep]`).
    pub(crate) fn lowest_epoch_seq(&self, epoch: u64) -> u64 {
        let mut done = self.epoch_opened.get(&epoch).cloned().unwrap_or_default();
        if let Some(skipped) = self.epoch_skipped.get(&epoch) {
            done = done.union(skipped);
        }
        Ranges::range(1, u64::MAX).difference(&done).first().unwrap()
    }

    /// Its last seq this session holds (from `held`, or `baseline` if none held).
    pub(crate) fn last(&self) -> u64 {
        self.held.ranges().last().map_or(self.baseline, |&(_, last)| last)
    }

    /// Returns `true` iff any message of this author with seq strictly greater than `seq` was already delivered.
    pub(crate) fn delivered_after(&self, seq: u64) -> bool {
        self.delivered.ranges().last().is_some_and(|&(_, last)| last > seq)
    }

    /// Maps given-up or lost global `seqs` into per-epoch `epoch_skipped[ep]` using known `epoch_bases`, in O(ranges)
    /// time without ever expanding individual sequence numbers.
    pub(crate) fn mark_epoch_skipped_for_seqs(&mut self, seqs: &Ranges) {
        if seqs.is_empty() || self.epoch_bases.is_empty() {
            return;
        }
        let epochs: Vec<(u64, u64)> = self.epoch_bases.iter().map(|(&ep, &(base, _))| (ep, base)).collect();
        for i in 0..epochs.len() {
            let (ep, base_seq) = epochs[i];
            let upper = if let Some(&(_, next_base)) = epochs.get(i + 1) {
                next_base
            } else {
                self.known.max(base_seq)
            };
            if base_seq >= upper {
                continue;
            }
            let in_ep = seqs.intersection(&Ranges::range(base_seq + 1, upper));
            if in_ep.is_empty() {
                continue;
            }
            let shifted: Vec<(u64, u64)> = in_ep
                .ranges()
                .iter()
                .map(|&(lo, hi)| (lo - base_seq, hi - base_seq))
                .collect();
            let entry = self.epoch_skipped.entry(ep).or_default();
            *entry = entry.union(&Ranges::from(shifted));
        }
    }

    pub(crate) fn seqs(&self, seqs: &Ranges) -> Option<Seqs> {
        (!seqs.is_empty()).then(|| Seqs { key: self.key.clone(), joined: self.joined, seqs: seqs.clone() })
    }
}

/// A held message as this session keeps it (publish-once: no `plaintext` or `sealing` copy retained).
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Record {
    pub id: Bytes,
    pub header: Header,
    /// When it was opened here, or sent.
    pub opened: u64,
    /// Released from waiting on an unconfirmed/forged or evicted-epoch third-party dep.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub released: bool,
    /// True if this session's own outbound upload failed permanently or aged past its epoch window unconfirmed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub send_failed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivered: Option<Delivered>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Delivered {
    pub index: u64,
    pub at: u64,
    pub sender: Member,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing: Vec<Seqs>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub late: bool,
}

impl Record {
    pub(crate) fn message(&self, gid: &[u8]) -> Option<Message> {
        let delivered = self.delivered.as_ref()?;
        let h = &self.header;
        Some(Message {
            id: self.id.clone(),
            group: Bytes(gid.to_vec()),
            index: delivered.index,
            at: delivered.at,
            sender: delivered.sender.clone(),
            joined: h.joined,
            seq: h.seq,
            reply_to: h.reply_to.as_ref().map(|r| r.id.clone()),
            payload: h.payload.clone(),
            missing: delivered.missing.clone(),
            late: delivered.late,
        })
    }
}

pub(crate) fn record_key(gid: &[u8], id: &[u8]) -> Vec<u8> {
    [b"node/message/".as_slice(), gid, b"/", id].concat()
}

pub(crate) fn seq_key(gid: &[u8], key: &[u8], joined: u64, seq: u64) -> Vec<u8> {
    [b"node/seq/".as_slice(), gid, b"/", key, b"/", &joined.to_be_bytes(), &seq.to_be_bytes()].concat()
}

pub(crate) fn delivered_key(gid: &[u8], index: u64) -> Vec<u8> {
    [b"node/delivered/".as_slice(), gid, b"/", &index.to_be_bytes()].concat()
}

pub(crate) fn unopened_prefix(gid: &[u8]) -> Vec<u8> {
    [b"node/carrier/unopened/".as_slice(), gid, b"/"].concat()
}

pub(crate) fn unopened_key(gid: &[u8], author: &[u8], joined: u64, seq: u64) -> Vec<u8> {
    [unopened_prefix(gid).as_slice(), author, b"/", &joined.to_be_bytes(), b"/", &seq.to_be_bytes()].concat()
}

pub(crate) fn parse_unopened_key(gid: &[u8], key: &[u8]) -> Option<(Bytes, u64, u64)> {
    let prefix = unopened_prefix(gid);
    let rest = key.strip_prefix(prefix.as_slice())?;
    // Suffix format: `<author_key>/<joined_be(8)>/<seq_be(8)>` => trailing `/`(1) + 8 + `/`(1) + 8 = 18 bytes.
    if rest.len() < 19 {
        return None;
    }
    let sep1 = rest.len() - 18;
    let sep2 = rest.len() - 9;
    if rest[sep1] != b'/' || rest[sep2] != b'/' {
        return None;
    }
    let author = Bytes(rest[..sep1].to_vec());
    let joined = u64::from_be_bytes(rest[sep1 + 1..sep2].try_into().ok()?);
    let seq = u64::from_be_bytes(rest[sep2 + 1..].try_into().ok()?);
    Some((author, joined, seq))
}

/// A flood bucket: messages and bytes, refilled per second, `scale` times the sender's own.
#[derive(Clone, Debug)]
pub(crate) struct Bucket {
    messages: f64,
    bytes: f64,
    at: u64,
}

impl Default for Bucket {
    fn default() -> Self {
        Bucket { messages: f64::MAX, bytes: f64::MAX, at: 0 }
    }
}

impl Bucket {
    pub(crate) fn take(&mut self, bytes: usize, scale: f64, now: u64) -> bool {
        let elapsed = now.saturating_sub(self.at) as f64 / 1000.0;
        self.messages = (self.messages + elapsed * scale).min(100.0 * scale);
        self.bytes = (self.bytes + elapsed * 65536.0 * scale).min(MAX_MESSAGE as f64 * scale);
        self.at = now;
        let take = self.messages >= 1.0 && self.bytes >= bytes as f64;
        if take {
            self.messages -= 1.0;
            self.bytes -= bytes as f64;
        }
        take
    }
}

impl G {
    pub(crate) fn author(&self, key: &[u8], joined: u64) -> Option<&Author> {
        self.rec.authors.iter().find(|a| a.key.0 == key && a.joined == joined)
    }

    pub(crate) fn author_mut(&mut self, key: &[u8], joined: u64) -> Option<&mut Author> {
        self.rec.authors.iter_mut().find(|a| a.key.0 == key && a.joined == joined)
    }

    /// A message's deps on what was sent since this session joined: an earlier one is not its to have, and tells it
    /// nothing of the dep's author, whose word it is not.
    pub(crate) fn deps<'a>(&self, h: &'a Header) -> impl Iterator<Item = &'a lmk_proto::held::Ref> + use<'a> {
        let since = self.rec.since;
        h.deps.iter().filter(move |dep| dep.epoch >= since)
    }

    /// The current membership of the member with key `key`.
    pub(crate) fn current(&self, key: &[u8]) -> Option<&Author> {
        self.author(key, self.mls.joined(key)?)
    }

    /// Returns `true` iff every retained epoch `ep <= req_epoch` has completed a pull started strictly after `opened`.
    pub(crate) fn epoch_swept_after(&self, req_epoch: u64, opened: u64) -> bool {
        self.epochs
            .keys()
            .filter(|&&ep| ep <= req_epoch)
            .all(|ep| self.last_pull_started_at.get(ep).copied().unwrap_or(0) > opened)
    }
}

/// Disjoint-borrow SQLite lookup helpers for use inside savepoint closures.
pub(crate) fn record_in(provider: &SqliteProvider, gid: &[u8], id: &[u8]) -> Result<Option<Record>> {
    get(provider, &record_key(gid, id))
}

pub(crate) fn id_at_in(provider: &SqliteProvider, gid: &[u8], key: &[u8], joined: u64, seq: u64) -> Result<Option<Bytes>> {
    get(provider, &seq_key(gid, key, joined, seq))
}

pub(crate) fn record_at_in(
    provider: &SqliteProvider,
    gid: &[u8],
    key: &[u8],
    joined: u64,
    seq: u64,
) -> Result<Option<Record>> {
    let Some(id) = id_at_in(provider, gid, key, joined, seq)? else { return Ok(None) };
    record_in(provider, gid, &id.0)
}

/// Saves a record under its id, and its membership and seq, using a disjoint `SqliteProvider` borrow.
pub(crate) fn store_in(provider: &SqliteProvider, gid: &[u8], record: &Record) -> Result<()> {
    let h = &record.header;
    put(provider, &seq_key(gid, &h.author.0, h.joined, h.seq), &record.id)?;
    put(provider, &record_key(gid, &record.id.0), record)
}

pub(crate) fn member_by_key_in(g: &G, key: &[u8]) -> Member {
    let found = g.mls.members().into_iter().find(|m| m.key == key);
    found.map_or_else(|| Member { key: Bytes(key.to_vec()), device: None }, |m| Member::from(&m))
}

pub(crate) fn show_in(provider: &SqliteProvider, me: &[u8], g: &mut G, gid: &[u8], record: &Record) -> Result<()> {
    let h = &record.header;
    let own = h.author.0 == me && g.mls.joined(me) == Some(h.joined);
    let Some(author) = g.author_mut(&h.author.0, h.joined) else { return Ok(()) };
    author.shown.insert(h.seq);
    if own {
        return Ok(());
    }
    let covers = |by: &Header, r: &lmk_proto::held::Ref| {
        (by.author == r.key && by.joined == r.joined && by.seq > r.seq)
            || by.deps.iter().any(|d| d.key == r.key && d.joined == r.joined && d.seq >= r.seq)
    };
    let shown = lmk_proto::held::Ref {
        key: h.author.clone(),
        joined: h.joined,
        seq: h.seq,
        id: record.id.clone(),
        epoch: h.epoch,
    };
    let mut covered = false;
    for r in g.rec.frontier.clone() {
        let Some(by) = record_at_in(provider, gid, &r.key.0, r.joined, r.seq)? else { continue };
        covered |= r == shown || covers(&by.header, &shown);
    }
    let frontier = &mut g.rec.frontier;
    frontier.retain(|r| !covers(h, r));
    if !covered {
        frontier.push(shown);
    }
    Ok(())
}

impl State {
    pub(crate) fn record(&self, gid: &[u8], id: &[u8]) -> Result<Option<Record>> {
        record_in(&self.provider, gid, id)
    }

    #[cfg(test)]
    pub(crate) fn id_at(&self, gid: &[u8], key: &[u8], joined: u64, seq: u64) -> Result<Option<Bytes>> {
        id_at_in(&self.provider, gid, key, joined, seq)
    }

    pub(crate) fn record_at(&self, gid: &[u8], key: &[u8], joined: u64, seq: u64) -> Result<Option<Record>> {
        record_at_in(&self.provider, gid, key, joined, seq)
    }

    /// Saves a record under its id, and its membership and seq.
    pub(crate) fn store(&self, gid: &[u8], record: &Record) -> Result<()> {
        store_in(&self.provider, gid, record)
    }

    /// Deletes a record, and its membership and seq's, and its delivery index's.
    pub(crate) fn unstore(&self, gid: &[u8], record: &Record) -> Result<()> {
        let h = &record.header;
        self.provider.delete(&seq_key(gid, &h.author.0, h.joined, h.seq))?;
        if let Some(delivered) = &record.delivered {
            self.provider.delete(&delivered_key(gid, delivered.index))?;
        }
        self.provider.delete(&record_key(gid, &record.id.0))
    }

    /// Loads SQLite-persisted unopened queue metadata for `gid` into `g.unopened_meta`.
    pub(crate) fn load_unopened_meta(&mut self, gid: &[u8]) -> Result<()> {
        let prefix = unopened_prefix(gid);
        let rows = self.provider.list_prefix(&prefix)?;
        let g = self.group_mut(gid)?;
        g.unopened_meta.clear();
        for (key, value) in rows {
            let Some((author, joined, seq)) = parse_unopened_key(gid, &key) else { continue };
            if let Ok(saved) = serde_json::from_slice::<SavedUnopened>(&value) {
                g.unopened_meta.insert((author, joined, seq), (saved.epoch, saved.epoch_seq, saved.ciphertext.0.len()));
            }
        }
        Ok(())
    }

    /// Buffers an unopened ciphertext in SQLite subject to per-author isolated caps (`500` items / `32 MiB`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn put_unopened(
        &mut self,
        gid: &[u8],
        author: Bytes,
        joined: u64,
        seq: u64,
        epoch: u64,
        epoch_seq: u64,
        ciphertext: Vec<u8>,
    ) -> Result<PutUnopened> {
        let len = ciphertext.len();
        let claim = (author.clone(), joined, seq);
        let g = self.group(gid)?;
        if g.unopened_meta.contains_key(&claim) {
            return Ok(PutUnopened::AlreadyBuffered);
        }
        let mut author_items = 0usize;
        let mut author_bytes = 0usize;
        for ((k, j, _), (_, _, sz)) in &g.unopened_meta {
            if *k == author && *j == joined {
                author_items += 1;
                author_bytes = author_bytes.saturating_add(*sz);
            }
        }
        if author_items + 1 > MAX_UNOPENED_PER_AUTHOR_ITEMS
            || author_bytes.saturating_add(len) > MAX_UNOPENED_PER_AUTHOR_BYTES
        {
            return Ok(PutUnopened::CapFull);
        }
        let key = unopened_key(gid, &author.0, joined, seq);
        put(&self.provider, &key, &SavedUnopened { epoch, epoch_seq, ciphertext: Bytes(ciphertext) })?;
        self.group_mut(gid)?.unopened_meta.insert(claim, (epoch, epoch_seq, len));
        Ok(PutUnopened::Stored)
    }

    /// Reads a persisted unopened ciphertext from SQLite without deleting it (deletion happens inside `open_one`'s
    /// savepoint so storage errors never lose buffered messages).
    pub(crate) fn peek_unopened(&self, gid: &[u8], claim: &(Bytes, u64, u64)) -> Result<Option<SavedUnopened>> {
        if !self.group(gid)?.unopened_meta.contains_key(claim) {
            return Ok(None);
        }
        let key = unopened_key(gid, &claim.0.0, claim.1, claim.2);
        get::<SavedUnopened>(&self.provider, &key)
    }

    /// Drops a persisted unopened ciphertext from SQLite without returning it.
    pub(crate) fn drop_unopened(&mut self, gid: &[u8], claim: &(Bytes, u64, u64)) -> Result<()> {
        if self.group(gid)?.unopened_meta.contains_key(claim) {
            let key = unopened_key(gid, &claim.0.0, claim.1, claim.2);
            self.provider.delete(&key)?;
            self.group_mut(gid)?.unopened_meta.remove(claim);
            self.scrub = true;
        }
        Ok(())
    }

    /// The group's delivered messages this session holds, in delivery order.
    pub(crate) fn messages(&self, gid: &[u8]) -> Result<Vec<Message>> {
        let rec = &self.group(gid)?.rec;
        let mut messages = Vec::new();
        for index in rec.first.max(1)..=rec.index {
            let Some(id) = get::<Bytes>(&self.provider, &delivered_key(gid, index))? else { continue };
            messages.extend(self.message(gid, &id.0)?);
        }
        Ok(messages)
    }

    pub(crate) fn message(&self, gid: &[u8], id: &[u8]) -> Result<Option<Message>> {
        Ok(self.record(gid, id)?.and_then(|record| record.message(gid)))
    }

    /// A member by its key: the current one, or a bare one if it is gone.
    pub(crate) fn member_by_key(&self, gid: &[u8], key: &[u8]) -> Member {
        let found = self.groups.get(gid).and_then(|g| g.mls.members().into_iter().find(|m| m.key == key));
        found.map_or_else(|| Member { key: Bytes(key.to_vec()), device: None }, |m| Member::from(&m))
    }

    /// The deps of a message this session sends now: its frontier, of messages it still holds.
    pub(crate) fn deps(&self, gid: &[u8]) -> Result<Vec<lmk_proto::held::Ref>> {
        let mut deps = Vec::new();
        for r in &self.group(gid)?.rec.frontier {
            if self.record_at(gid, &r.key.0, r.joined, r.seq)?.is_some() {
                deps.push(r.clone());
            }
        }
        Ok(deps)
    }

    /// Marks a message its client showed: the frontier drops what it depends on, and takes it unless a message there
    /// depends on it, as one shown late does.
    pub(crate) fn show(&mut self, gid: &[u8], record: &Record) -> Result<()> {
        let me = self.me().to_vec();
        let State { provider, groups, .. } = self;
        let g = groups.get_mut(gid).context("this session is not in that group")?;
        show_in(provider, &me, g, gid, record)
    }
}

#[cfg(test)]
#[path = "held_tests.rs"]
mod tests;

type OpenedHeld = Option<(Vec<u8>, u64)>;

#[derive(Debug, PartialEq, Eq)]
enum TakeResult {
    Done,
    /// Valid in-window message could neither be opened (receive bucket exhausted) nor buffered (`put_unopened` full);
    /// caller must NOT advance `durable_cursor` past this item.
    Backpressure,
}

enum OpenFailure {
    /// Invalid wire/MLS/header/equivocation error: roll back savepoint, skip item (`Ok(None)`).
    Invalid { warning: Option<String> },
    /// Underlying SQLite storage failure: roll back savepoint and propagate `Err(err)` so cursor stays retryable.
    Storage(anyhow::Error),
}

impl From<anyhow::Error> for OpenFailure {
    fn from(err: anyhow::Error) -> Self {
        OpenFailure::Storage(err)
    }
}

impl Inner {
    /// Takes held ciphertexts pulled from an S&F dropbox: opens what is in order, buffers out-of-window blobs in SQLite
    /// under per-author caps, and delivers what is ready.
    #[cfg(test)]
    pub(crate) fn take(&self, st: &mut State, gid: &[u8], ciphertexts: Vec<Vec<u8>>) -> Result<()> {
        for ciphertext in ciphertexts {
            let _ = self.take_one_checked(st, gid, ciphertext)?;
        }
        self.open_unopened(st, gid)?;
        self.deliver_ready(st, gid)?;
        Ok(())
    }

    /// Takes a single held ciphertext pulled from a carrier page; returns `Ok(true)` iff local receive-bucket
    /// backpressure prevented buffering a valid in-window message (so `durable_cursor` must not advance past it),
    /// or `Err(err)` ONLY on a storage failure.
    pub(crate) fn take_from_carrier(&self, st: &mut State, gid: &[u8], ciphertext: Vec<u8>) -> Result<bool> {
        let (status, _opened) = self.take_one_checked(st, gid, ciphertext)?;
        self.open_unopened(st, gid)?;
        self.deliver_ready(st, gid)?;
        Ok(status == TakeResult::Backpressure)
    }

    #[cfg(test)]
    fn take_one(&self, st: &mut State, gid: &[u8], ciphertext: Vec<u8>) -> Result<Option<(Vec<u8>, u64)>> {
        let (status, opened) = self.take_one_checked(st, gid, ciphertext)?;
        Ok(if status == TakeResult::Done { opened } else { None })
    }

    /// Takes one publish-once ciphertext with O(1) pre-crypto filtering, joiner-safe admission, `final_seqs`
    /// enforcement, per-`(author, joined, epoch)` quotas charged ONLY when durably accepted (opened or newly stored in
    /// `SavedUnopened`, NEVER before `Backpressure`), and per-epoch `epoch_seq` windowing.
    fn take_one_checked(&self, st: &mut State, gid: &[u8], ciphertext: Vec<u8>) -> Result<(TakeResult, OpenedHeld)> {
        let now = st.tick();
        if ciphertext.len() > MAX_MESSAGE {
            return Ok((TakeResult::Done, None));
        }
        let hash: [u8; 32] = Sha256::digest(&ciphertext).into();
        if st.group(gid)?.seen.contains(&hash) {
            return Ok((TakeResult::Done, None));
        }
        // O(1) pre-crypto framing & AAD `Claim` inspection BEFORE Ed25519 signature verification.
        let Ok(unverified) = core::claim_unverified(&ciphertext) else {
            return Ok((TakeResult::Done, None));
        };
        {
            let g = st.group(gid)?;
            let current = g.mls.epoch();
            if unverified.epoch > current || unverified.epoch + 1 < current {
                return Ok((TakeResult::Done, None));
            }
            if unverified.epoch < g.rec.since {
                return Ok((TakeResult::Done, None));
            }
            let Some(author) = g.author(&unverified.key.0, unverified.joined) else {
                return Ok((TakeResult::Done, None));
            };
            if author.ended {
                return Ok((TakeResult::Done, None));
            }
            // Joiner admission rule: ONLY reject `seq <= author.baseline` when `baseline_exact == true`!
            if author.baseline_exact && unverified.seq <= author.baseline {
                return Ok((TakeResult::Done, None));
            }
            // Pre-removal drain enforcement (`final_seqs`): reject removed member msgs above `final_seq`.
            if g.evict.exceeds_final_seq(&unverified.key.0, unverified.seq) {
                return Ok((TakeResult::Done, None));
            }
            // Publish-once: ignore messages we already hold or permanently lost.
            if author.held.contains(unverified.seq) || author.lost.contains(unverified.seq) {
                return Ok((TakeResult::Done, None));
            }
            let quota = g.epoch_quotas.get(&(unverified.key.clone(), unverified.joined, unverified.epoch));
            let flood_capped = quota.is_some_and(|q| {
                q.msgs >= MAX_AUTHOR_EPOCH_MSGS || q.bytes.saturating_add(ciphertext.len()) > MAX_AUTHOR_EPOCH_BYTES
            });
            if flood_capped {
                return Ok((TakeResult::Done, None));
            }
        }

        // Verify author Ed25519 SEALING v2 signature (0 ms cooldown on invalid sig; zero quota charged).
        let Ok(claim) = core::claim(gid, &ciphertext) else {
            return Ok((TakeResult::Done, None));
        };

        let (lowest_es, waiting) = {
            let g = st.group(gid)?;
            let Some(author) = g.author(&claim.key.0, claim.joined) else {
                return Ok((TakeResult::Done, None));
            };
            (author.lowest_epoch_seq(claim.epoch), g.evict.is_waiting())
        };

        let membership = (claim.key.clone(), claim.joined);
        let in_window = claim.epoch_seq < lowest_es.saturating_add(WINDOW);
        let ct_len = ciphertext.len();
        let taken = {
            let g = st.group_mut(gid)?;
            in_window && (waiting || g.buckets.entry(membership).or_default().take(ct_len, 2.0, now))
        };
        if !taken {
            match st.put_unopened(gid, claim.key.clone(), claim.joined, claim.seq, claim.epoch, claim.epoch_seq, ciphertext)? {
                PutUnopened::Stored => {
                    let g = st.group_mut(gid)?;
                    let q = g.epoch_quotas.entry((claim.key, claim.joined, claim.epoch)).or_default();
                    q.msgs = q.msgs.saturating_add(1);
                    q.bytes = q.bytes.saturating_add(ct_len);
                    remember(&mut g.seen, hash);
                    return Ok((TakeResult::Done, None));
                }
                PutUnopened::AlreadyBuffered => {
                    remember(&mut st.group_mut(gid)?.seen, hash);
                    return Ok((TakeResult::Done, None));
                }
                PutUnopened::CapFull => {
                    // NEVER charge `epoch_quotas` on backpressure/rejection!
                    if in_window {
                        return Ok((TakeResult::Backpressure, None));
                    }
                    return Ok((TakeResult::Done, None));
                }
            }
        }

        let opened = self.open_one_internal(st, gid, ciphertext, None)?;
        let g = st.group_mut(gid)?;
        if opened.is_some() {
            let q = g.epoch_quotas.entry((claim.key, claim.joined, claim.epoch)).or_default();
            q.msgs = q.msgs.saturating_add(1);
            q.bytes = q.bytes.saturating_add(ct_len);
        }
        remember(&mut g.seen, hash);
        Ok((TakeResult::Done, opened))
    }

    /// Opens the SQLite-persisted unopened ciphertexts that are now in order within their per-epoch `epoch_seq`
    /// window, each once its membership's bucket allows.
    pub(crate) fn open_unopened(&self, st: &mut State, gid: &[u8]) -> Result<()> {
        let stale: Vec<_> = {
            let g = st.group(gid)?;
            let current = g.mls.epoch();
            g.unopened_meta
                .iter()
                .filter(|((key, joined, seq), (ep, _, _))| {
                    *ep > current
                        || *ep + 1 < current
                        || g.evict.exceeds_final_seq(&key.0, *seq)
                        || g.author(&key.0, *joined).is_none_or(|a| {
                            a.ended
                                || (a.baseline_exact && *seq <= a.baseline)
                                || a.held.contains(*seq)
                                || a.lost.contains(*seq)
                        })
                })
                .map(|(claim, _)| claim.clone())
                .collect()
        };
        for claim in stale {
            st.drop_unopened(gid, &claim)?;
        }
        loop {
            let now = st.tick();
            let next_claim = {
                let g = st.group_mut(gid)?;
                let waiting = g.evict.is_waiting();
                let ready: Vec<_> = g
                    .unopened_meta
                    .iter()
                    .filter(|((key, joined, seq), (ep, epoch_seq, _))| {
                        !g.evict.exceeds_final_seq(&key.0, *seq)
                            && g.author(&key.0, *joined).is_some_and(|a| {
                                !a.ended
                                    && (!a.baseline_exact || *seq > a.baseline)
                                    && !a.held.contains(*seq)
                                    && !a.lost.contains(*seq)
                                    && *epoch_seq < a.lowest_epoch_seq(*ep).saturating_add(WINDOW)
                            })
                    })
                    .map(|(claim, &(_, _, size))| (claim.clone(), size))
                    .collect();
                ready
                    .into_iter()
                    .find(|(claim, size)| waiting || g.buckets.entry((claim.0.clone(), claim.1)).or_default().take(*size, 2.0, now))
                    .map(|(claim, _)| claim)
            };
            let Some(claim) = next_claim else { return Ok(()) };
            let Some(saved) = st.peek_unopened(gid, &claim)? else {
                st.drop_unopened(gid, &claim)?;
                continue;
            };
            let _ = self.open_one_internal(st, gid, saved.ciphertext.0, Some(&claim))?;
        }
    }

    /// Opens the SQLite-persisted unopened ciphertexts of epoch `<= epoch` that are within their per-epoch `epoch_seq`
    /// window. Returns `Ok(opened_count)`.
    pub(crate) fn open_all(&self, st: &mut State, gid: &[u8], epoch: u64) -> Result<usize> {
        self.open_all_bounded(st, gid, epoch, None)
    }

    /// Like [`Self::open_all`], optionally filtering to authors present in `only_authors` and capping each named
    /// author at its optional `max_seq` bound (used for pre-removal quiescence on `ending` without disturbing
    /// surviving authors' windows).
    fn open_all_bounded(
        &self,
        st: &mut State,
        gid: &[u8],
        epoch: u64,
        only_authors: Option<&BTreeMap<Bytes, Option<u64>>>,
    ) -> Result<usize> {
        let mut opened_count = 0usize;
        let claims: Vec<_> = st
            .group(gid)?
            .unopened_meta
            .iter()
            .filter(|((key, _, _), (ep, _, _))| {
                *ep <= epoch && only_authors.is_none_or(|bounds| bounds.contains_key(key))
            })
            .map(|(claim, &(ep, es, _))| (claim.clone(), ep, es))
            .collect();
        for (claim, ep, es) in claims {
            let (obsolete, within) = {
                let g = st.group(gid)?;
                let exceeds_bound = g.evict.exceeds_final_seq(&claim.0.0, claim.2)
                    || only_authors
                        .and_then(|bounds| bounds.get(&claim.0))
                        .and_then(|b| *b)
                        .is_some_and(|max_seq| claim.2 > max_seq);
                if exceeds_bound {
                    (true, false)
                } else {
                    match g.author(&claim.0.0, claim.1) {
                        None => (true, false),
                        Some(a)
                            if a.ended
                                || (a.baseline_exact && claim.2 <= a.baseline)
                                || a.held.contains(claim.2)
                                || a.lost.contains(claim.2) =>
                        {
                            (true, false)
                        }
                        Some(a) => (false, es < a.lowest_epoch_seq(ep).saturating_add(WINDOW)),
                    }
                }
            };
            if obsolete {
                st.drop_unopened(gid, &claim)?;
            } else if within {
                if let Some(saved) = st.peek_unopened(gid, &claim)? {
                    if self.open_one_internal(st, gid, saved.ciphertext.0, Some(&claim))?.is_some() {
                        opened_count += 1;
                    }
                } else {
                    st.drop_unopened(gid, &claim)?;
                }
            }
        }
        Ok(opened_count)
    }

    /// Drains buffered `SavedUnopened` entries in `target_epoch` to quiescence: opens everything in window, marks
    /// window-blocking absent gaps in `author.epoch_skipped[target_epoch]`, recomputes `lowest_epoch_seq`, and repeats
    /// until no further progress is possible so losing `epoch_seq = 1` never drops `501..2000` waiting in
    /// `SavedUnopened`.
    ///
    /// When `only_authors` is `Some(bounds)`, only skips gaps and drains for authors named in `bounds` (respecting
    /// each author's optional `max_seq` cap), leaving surviving authors' windows untouched.
    pub(crate) fn drain_evicting_epoch(
        &self,
        st: &mut State,
        gid: &[u8],
        target_epoch: u64,
        only_authors: Option<&BTreeMap<Bytes, Option<u64>>>,
    ) -> Result<()> {
        for _ in 0..=MAX_UNOPENED_PER_AUTHOR_ITEMS {
            let opened = self.open_all_bounded(st, gid, target_epoch, only_authors)?;
            let mut progressed = opened > 0;
            let blocked_authors: Vec<(Bytes, u64, u64)> = {
                let g = st.group(gid)?;
                let mut min_es_by_author: BTreeMap<(Bytes, u64), u64> = BTreeMap::new();
                for ((key, joined, seq), &(ep, es, _)) in &g.unopened_meta {
                    if ep != target_epoch || g.evict.exceeds_final_seq(&key.0, *seq) {
                        continue;
                    }
                    if let Some(bounds) = only_authors {
                        let Some(bound) = bounds.get(key) else { continue };
                        if bound.is_some_and(|max_seq| *seq > max_seq) {
                            continue;
                        }
                    }
                    let Some(author) = g.author(&key.0, *joined) else { continue };
                    if author.ended || (author.baseline_exact && *seq <= author.baseline) {
                        continue;
                    }
                    let entry = min_es_by_author.entry((key.clone(), *joined)).or_insert(es);
                    *entry = (*entry).min(es);
                }
                min_es_by_author
                    .into_iter()
                    .filter_map(|((k, j), min_es)| {
                        let a = g.author(&k.0, j)?;
                        let lowest = a.lowest_epoch_seq(target_epoch);
                        (min_es > lowest).then_some((k, j, min_es))
                    })
                    .collect()
            };
            if !blocked_authors.is_empty() {
                let g = st.group_mut(gid)?;
                for (key, joined, min_es) in blocked_authors {
                    if let Some(author) = g.author_mut(&key.0, joined) {
                        let lowest = author.lowest_epoch_seq(target_epoch);
                        if min_es > lowest {
                            let opened_in_ep = author.epoch_opened.get(&target_epoch).cloned().unwrap_or_default();
                            let gap = Ranges::range(lowest, min_es - 1).difference(&opened_in_ep);
                            if !gap.is_empty() {
                                let skipped = author.epoch_skipped.entry(target_epoch).or_default();
                                *skipped = skipped.union(&gap);
                                progressed = true;
                            }
                        }
                    }
                }
            }
            if !progressed {
                break;
            }
        }
        Ok(())
    }

    /// Opens a ciphertext atomically inside a savepoint (`g.mls.open` + validation + `store_in` + `Author`/`Rec`
    /// update + optional `drop_unopened`), reloading `g.mls` and restoring `g.rec` on rollback.
    /// Returns `Ok(Some(...))` on durable open, `Ok(None)` on invalid/duplicate wire item, or `Err(err)` on storage
    /// failure.
    #[cfg(test)]
    pub(crate) fn open_one(&self, st: &mut State, gid: &[u8], ciphertext: Vec<u8>) -> Result<Option<(Vec<u8>, u64)>> {
        self.open_one_internal(st, gid, ciphertext, None)
    }

    fn open_one_internal(
        &self,
        st: &mut State,
        gid: &[u8],
        ciphertext: Vec<u8>,
        unopened_claim: Option<&(Bytes, u64, u64)>,
    ) -> Result<Option<(Vec<u8>, u64)>> {
        let now = st.tick();
        let me = st.me().to_vec();
        let saved_rec = st.group(gid)?.rec.clone();
        let saved_events_len = st.events.len();

        let body_res: std::result::Result<(Vec<u8>, u64, bool), OpenFailure>;
        let savepoint_res = {
            let State { provider, groups, events, .. } = st;
            let sp = provider.begin_savepoint()?;
            body_res = (|| {
                let g = groups.get_mut(gid).context("this session is not in that group")?;
                let opened = match g.mls.open(provider, &ciphertext) {
                    Ok(opened) => opened,
                    Err(error) if core::is_storage_error(&error) => return Err(OpenFailure::Storage(error)),
                    Err(error) => {
                        tracing::debug!("a held message did not open: {error:#}");
                        return Err(OpenFailure::Invalid { warning: None });
                    }
                };
                let h = opened.header;
                let id = opened.id;
                let base_seq = h.seq - h.epoch_seq;

                // Validate active author, admission floor, `final_seqs`, intra-epoch `(base_seq, prior_epoch)`,
                // and cross-epoch monotonicity (`base_seq(e2) >= max_held_in(e1)` for `e1 < e2`).
                if h.epoch < g.rec.since {
                    return Err(OpenFailure::Invalid { warning: None });
                }
                if g.evict.exceeds_final_seq(&h.author.0, h.seq) {
                    return Err(OpenFailure::Invalid { warning: None });
                }
                let Some(author) = g.author(&h.author.0, h.joined) else {
                    return Err(OpenFailure::Invalid { warning: None });
                };
                if author.ended || (author.baseline_exact && h.seq <= author.baseline) {
                    return Err(OpenFailure::Invalid { warning: None });
                }
                if author.baseline_exact && base_seq < author.baseline {
                    return Err(OpenFailure::Invalid {
                        warning: Some(format!(
                            "{} sent a held message whose base_seq {} precedes baseline {}",
                            crate::fp(&h.author.0),
                            base_seq,
                            author.baseline
                        )),
                    });
                }
                if let Some(&(prev_base, prev_prior)) = author.epoch_bases.get(&h.epoch)
                    && (prev_base != base_seq || prev_prior != h.prior_epoch)
                {
                    return Err(OpenFailure::Invalid {
                        warning: Some(format!(
                            "{} sent inconsistent epoch {} base ({base_seq}, {}) vs ({prev_base}, {prev_prior})",
                            crate::fp(&h.author.0),
                            h.epoch,
                            h.prior_epoch
                        )),
                    });
                }
                for (&e_other, &(other_base, other_prior)) in &author.epoch_bases {
                    if e_other == h.epoch {
                        continue;
                    }
                    let max_in_other = author
                        .epoch_opened
                        .get(&e_other)
                        .and_then(|r| r.ranges().last())
                        .map_or(other_base, |&(_, last_es)| other_base.saturating_add(last_es));
                    if e_other < h.epoch {
                        if base_seq < max_in_other {
                            return Err(OpenFailure::Invalid {
                                warning: Some(format!(
                                    "{} sent non-monotonic epoch {} base_seq {} < epoch {} max {}",
                                    crate::fp(&h.author.0),
                                    h.epoch,
                                    base_seq,
                                    e_other,
                                    max_in_other
                                )),
                            });
                        }
                        if max_in_other > other_base && h.prior_epoch < e_other {
                            return Err(OpenFailure::Invalid {
                                warning: Some(format!(
                                    "{} sent epoch {} prior_epoch {} < prior active epoch {}",
                                    crate::fp(&h.author.0),
                                    h.epoch,
                                    h.prior_epoch,
                                    e_other
                                )),
                            });
                        }
                    } else {
                        // e_other > h.epoch
                        if h.seq > other_base || (other_base > 0 && other_prior < h.epoch) {
                            return Err(OpenFailure::Invalid {
                                warning: Some(format!(
                                    "{} sent non-monotonic epoch {} seq {} vs later epoch {} base {}",
                                    crate::fp(&h.author.0),
                                    h.epoch,
                                    h.seq,
                                    e_other,
                                    other_base
                                )),
                            });
                        }
                    }
                }

                // Duplicate / equivocation check on `seq`.
                match id_at_in(provider, gid, &h.author.0, h.joined, h.seq)? {
                    Some(held) if held.0 == id => return Err(OpenFailure::Invalid { warning: None }),
                    Some(_) => {
                        return Err(OpenFailure::Invalid {
                            warning: Some(format!(
                                "{} sent two held messages as its seq {}: this session keeps the first",
                                crate::fp(&h.author.0),
                                h.seq
                            )),
                        });
                    }
                    None => {}
                }

                // Left neighbor (`seq - 1`) prev-ID & epoch check.
                if h.seq > 1
                    && let Some(prev_id) = id_at_in(provider, gid, &h.author.0, h.joined, h.seq - 1)?
                {
                    let prev_rec = record_in(provider, gid, &prev_id.0)?;
                    let id_ok = Some(&prev_id) == h.prev.as_ref().map(|(pid, _)| pid);
                    let ep_ok = prev_rec
                        .as_ref()
                        .is_none_or(|r| h.prev.as_ref().map(|(_, ep)| *ep) == Some(r.header.epoch));
                    if !id_ok || !ep_ok {
                        return Err(OpenFailure::Invalid {
                            warning: Some(format!(
                                "{} sent a held message whose prev is not its seq {}: this session keeps the first",
                                crate::fp(&h.author.0),
                                h.seq - 1
                            )),
                        });
                    }
                }

                // Right neighbor (`seq + 1`) prev-ID & epoch check on out-of-order insertion.
                if h.seq < i64::MAX as u64
                    && let Some(next_rec) = record_at_in(provider, gid, &h.author.0, h.joined, h.seq + 1)?
                {
                    let id_ok = next_rec.header.prev.as_ref().map(|(pid, _)| pid.0.as_slice()) == Some(id.as_slice());
                    let ep_ok = next_rec.header.prev.as_ref().map(|(_, ep)| *ep) == Some(h.epoch);
                    if !id_ok || !ep_ok {
                        return Err(OpenFailure::Invalid {
                            warning: Some(format!(
                                "{} sent a held message inconsistent with its seq {} prev pointer",
                                crate::fp(&h.author.0),
                                h.seq + 1
                            )),
                        });
                    }
                }

                let own = g.rec.since;
                g.note_seen(&me, &h.author.0, now);
                let already_delivered = {
                    let author = g.author_mut(&h.author.0, h.joined).context("an author")?;
                    // Joiner exact baseline proofs (NEVER speculatively raise admission baseline while `!baseline_exact`!):
                    if base_seq == 0 {
                        author.baseline_exact = true;
                    } else if h.prior_epoch < own {
                        author.baseline = author.baseline.max(base_seq);
                        author.baseline_exact = true;
                    }
                    if let Some((_, prev_ep)) = &h.prev
                        && *prev_ep < own
                    {
                        author.baseline = author.baseline.max(h.seq - 1);
                        author.baseline_exact = true;
                    }
                    author.epoch_bases.entry(h.epoch).or_insert((base_seq, h.prior_epoch));
                    author.epoch_opened.entry(h.epoch).or_default().insert(h.epoch_seq);
                    let already_delivered = author.delivered.contains(h.seq);
                    author.held.insert(h.seq);
                    // ONLY author-authenticated evidence updates `author.known` (NEVER third-party `dep`s!).
                    author.known = author.known.max(h.seq);
                    already_delivered
                };

                let delivered = already_delivered.then(|| Delivered {
                    index: 0,
                    at: 0,
                    sender: member_by_key_in(g, &h.author.0),
                    missing: Vec::new(),
                    late: false,
                });
                let record = Record {
                    id: Bytes(id.to_vec()),
                    header: h,
                    opened: now,
                    released: false,
                    send_failed: false,
                    delivered,
                };
                store_in(provider, gid, &record)?;
                let wake_duties = if !already_delivered {
                    control_in_parts(provider, &me, g, events, gid, &record.header)?
                } else {
                    false
                };
                if let Some(claim) = unopened_claim {
                    provider.delete(&unopened_key(gid, &claim.0.0, claim.1, claim.2))?;
                }
                put(provider, &rec_key(gid), &g.rec)?;
                Ok((ciphertext, record.header.epoch, wake_duties))
            })();
            match body_res {
                Ok(tuple) => resolve_savepoint(sp, "opening a held message", Ok(tuple)).map_err(OpenFailure::Storage),
                Err(failure) => {
                    if let Err(rb_err) = sp.rollback() {
                        crate::fail_stop("rolling back open_one savepoint", &rb_err);
                    }
                    Err(failure)
                }
            }
        };

        match savepoint_res {
            Ok((ct, epoch, wake_duties)) => {
                if let Some(claim) = unopened_claim {
                    if let Ok(g) = st.group_mut(gid) {
                        g.unopened_meta.remove(claim);
                    }
                    st.scrub = true;
                }
                if wake_duties {
                    self.work.send(Work::Duties(gid.to_vec())).ok();
                }
                Ok(Some((ct, epoch)))
            }
            Err(OpenFailure::Invalid { warning }) => {
                st.events.truncate(saved_events_len);
                reload_or_abort(
                    "reloading group state after invalid open_one rollback",
                    (|| -> Result<()> {
                        let reloaded = core::Group::load(&st.provider, gid)?;
                        let g = st.group_mut(gid)?;
                        g.mls = reloaded;
                        g.rec = saved_rec;
                        Ok(())
                    })(),
                );
                if let Some(text) = warning {
                    st.warn(Some(gid), text);
                }
                if let Some(claim) = unopened_claim {
                    st.drop_unopened(gid, claim)?;
                }
                Ok(None)
            }
            Err(OpenFailure::Storage(err)) => {
                st.events.truncate(saved_events_len);
                reload_or_abort(
                    "reloading group state after open_one storage rollback",
                    (|| -> Result<()> {
                        let reloaded = core::Group::load(&st.provider, gid)?;
                        let g = st.group_mut(gid)?;
                        g.mls = reloaded;
                        g.rec = saved_rec;
                        Ok(())
                    })(),
                );
                Err(err)
            }
        }
    }

    /// Delivers every held message whose requirements are resolved, each membership's in seq order.
    pub(crate) fn deliver_ready(&self, st: &mut State, gid: &[u8]) -> Result<()> {
        let mut wake_duties = false;
        loop {
            let g = st.group(gid)?;
            let evicted_epoch = g.rec.evicted_epoch;
            let mut ready = None;
            for author in &g.rec.authors {
                let Some(seq) = author.held.difference(&author.delivered).first() else { continue };
                if !author.through(seq - 1) {
                    continue;
                }
                let record = st.record_at(gid, &author.key.0, author.joined, seq)?.context("a held message without its record")?;
                let reach = |dep: &lmk_proto::held::Ref, a: &Author| {
                    if record.released || evicted_epoch.is_some_and(|ev| dep.epoch <= ev) {
                        dep.seq.min(a.known)
                    } else {
                        dep.seq
                    }
                };
                let met = |dep: &lmk_proto::held::Ref| g.author(&dep.key.0, dep.joined).is_none_or(|a| a.through(reach(dep, a)));
                if g.deps(&record.header).all(met) {
                    ready = Some(record);
                    break;
                }
            }
            let Some(record) = ready else { break };
            if self.deliver_in(st, gid, record)? {
                wake_duties = true;
            }
        }
        st.save(gid)?;
        if wake_duties {
            self.work.send(Work::Duties(gid.to_vec())).ok();
        }
        Ok(())
    }

    /// Delivers a held message inside the current transaction/savepoint: assigns its index, computes `missing`
    /// (`given_up ∪ lost`), sets `late` (including late arrivals below a joiner's unexact floor), and queues
    /// `Event::Message` for non-control messages of peers. Returns `Ok(true)` iff `Work::Duties` should be signaled
    /// (e.g. `stirred` flipped or a peer's `Control::Leave` was just delivered!).
    pub(crate) fn deliver_in(&self, st: &mut State, gid: &[u8], record: Record) -> Result<bool> {
        let now = st.tick();
        let me = st.me().to_vec();
        let State { provider, groups, events, .. } = st;
        let g = groups.get_mut(gid).context("this session is not in that group")?;
        deliver_in_parts(provider, &me, g, events, now, gid, record)
    }

    /// Per-epoch pull-gated `give_up()`:
    /// - Never gives up while `!g.carrier_healthy`.
    /// - Never gives up on a requirement in `req_epoch` before `g.last_pull_started_at[ep] > record.opened` for every
    ///   retained epoch `ep <= req_epoch`.
    /// - Third-party `dep`s past `required.known` ONLY release the dependent `record` (`record.released = true`) and
    ///   NEVER mutate `required.known` or `required.given_up` past `required.known`.
    /// - Updates `author.epoch_skipped` on `given_up` and calls `open_unopened` so losing `epoch_seq = 1` never pins
    ///   `501..2000`.
    pub(crate) fn give_up(&self, st: &mut State, gid: &[u8]) -> Result<()> {
        if !st.at_head(gid) {
            return Ok(());
        }
        let now = st.tick();
        let g = st.group(gid)?;
        if !g.carrier_healthy {
            return Ok(());
        }
        let evicted_epoch = g.rec.evicted_epoch;
        let (mut giving, mut cycles, mut releasing, mut settled) = (Vec::new(), Vec::new(), Vec::new(), true);
        for author in &g.rec.authors {
            let Some(seq) = author.held.difference(&author.delivered).first() else { continue };
            let Some(record) = st.record_at(gid, &author.key.0, author.joined, seq)? else { continue };
            let waited = now.saturating_sub(record.opened);
            let mut requirements: Vec<(Bytes, u64, u64, u64, bool)> = g
                .deps(&record.header)
                .map(|dep| (dep.key.clone(), dep.joined, dep.seq, dep.epoch, true))
                .collect();
            if seq > 1 {
                let prev_epoch = if record.header.epoch_seq == 1 {
                    record.header.prior_epoch
                } else {
                    record.header.epoch
                };
                requirements.push((author.key.clone(), author.joined, seq - 1, prev_epoch, false));
            }
            for (key, joined, req_seq, req_epoch, is_dep) in requirements {
                let Some(required) = g.author(&key.0, joined) else { continue };
                let swept = g.epoch_swept_after(req_epoch, record.opened);
                settled &= swept && waited >= GIVE_UP;
                if waited < HOLD_OFF && !(is_dep && evicted_epoch.is_some_and(|ev| req_epoch <= ev)) {
                    continue;
                }
                if is_dep && req_seq > required.known {
                    let can_release = (swept && waited >= GIVE_UP) || evicted_epoch.is_some_and(|ev| req_epoch <= ev);
                    if can_release && !record.released && !releasing.contains(&record.id) {
                        releasing.push(record.id.clone());
                    }
                }
                let bounded_seq = if is_dep { req_seq.min(required.known) } else { req_seq };
                let floor = required.gating_floor();
                if bounded_seq <= floor {
                    continue;
                }
                let unopened: Ranges = g
                    .unopened_meta
                    .iter()
                    .filter(|((k, j, _), (ep, es, _))| {
                        *k == key
                            && *j == joined
                            && (waited < GIVE_UP || *es < required.lowest_epoch_seq(*ep).saturating_add(WINDOW))
                    })
                    .map(|((_, _, s), _)| *s)
                    .collect();
                let lacking = Ranges::range(floor + 1, bounded_seq)
                    .difference(&required.resolved())
                    .difference(&unopened);
                let (pending, unheld) = (lacking.intersection(&required.held), lacking.difference(&required.held));
                if !unheld.is_empty() && swept && waited >= HOLD_OFF {
                    giving.push((key.clone(), joined, unheld));
                }
                if !pending.is_empty() && swept && waited >= GIVE_UP {
                    cycles.push((key, joined, pending));
                }
            }
        }
        if giving.is_empty() && releasing.is_empty() && settled {
            giving = cycles;
        }
        if giving.is_empty() && releasing.is_empty() {
            return Ok(());
        }
        for id in releasing {
            let mut record = st.record(gid, &id.0)?.context("a held message without its record")?;
            record.released = true;
            st.store(gid, &record)?;
        }
        let g = st.group_mut(gid)?;
        for (key, joined, lacking) in giving {
            if let Some(author) = g.author_mut(&key.0, joined) {
                author.given_up = author.given_up.union(&lacking);
                author.mark_epoch_skipped_for_seqs(&lacking);
            }
        }
        // Unblock any `SavedUnopened` entries whose `epoch_seq` is now within `lowest_epoch_seq + WINDOW`.
        self.open_unopened(st, gid)?;
        self.deliver_ready(st, gid)
    }
}

pub(crate) fn control_in_parts(
    provider: &SqliteProvider,
    me: &[u8],
    g: &mut G,
    events: &mut Vec<Event>,
    gid: &[u8],
    h: &Header,
) -> Result<bool> {
    if !Control::TYPES.contains(&type_of(&h.payload)) {
        return Ok(false);
    }
    let Ok(control) = serde_json::from_value(h.payload.clone()) else { return Ok(false) };
    match control {
        Control::Leave { sig } => {
            if sig.0.len() == 64 && g.mls.left(&h.author.0, &sig.0) {
                g.rec.leaves.retain(|(by, joined, _, _)| *by != h.author || *joined != h.joined);
                g.rec.leaves.push((h.author.clone(), h.joined, h.seq, sig));
                return Ok(true);
            }
        }
        Control::Invite { hash, expires } => {
            let max_expires = lmk_proto::clock::corrected().saturating_add(MAX_INVITE_VALID);
            if hash.0.len() != 32 || expires > max_expires {
                return Ok(false);
            }
            let rec = &mut g.rec;
            if rec.invites.iter().any(|rule| rule.hash == hash && rule.by == h.author && rule.joined == h.joined) {
                return Ok(false);
            }
            let author_rules = rec
                .invites
                .iter()
                .filter(|rule| rule.by == h.author && rule.joined == h.joined)
                .count();
            if author_rules >= MAX_INVITES_PER_AUTHOR {
                return Ok(false);
            }
            rec.invites.push(Rule { hash, expires, by: h.author.clone(), joined: h.joined, to: None });
        }
        Control::Lost { lost } if h.author.0 != me => {
            if lost.len() > MAX_CONTROL_LOST_AUTHORS
                || lost.iter().any(|l| l.seqs.ranges().len() > MAX_CONTROL_LOST_RANGES)
            {
                return Ok(false);
            }
            let mut messages = Vec::new();
            for entry in lost.iter().filter(|l| l.key.0 == me) {
                let Some(last) = g.author(me, entry.joined).map(|a| a.last()) else { continue };
                let bounded = entry.seqs.intersection(&Ranges::range(1, last));
                if bounded.is_empty() {
                    continue;
                }
                let mut ids = Vec::new();
                for seq in bounded.iter().take(MAX_LOST_ID_LOOKUPS) {
                    let Some(id) = id_at_in(provider, gid, me, entry.joined, seq)? else { continue };
                    if !record_in(provider, gid, &id.0)?
                        .is_some_and(|record| Control::TYPES.contains(&type_of(&record.header.payload)))
                    {
                        ids.push(id);
                    }
                }
                messages.push(LostOf {
                    from: member_by_key_in(g, me),
                    joined: entry.joined,
                    seqs: bounded,
                    ids,
                });
            }
            if !messages.is_empty() {
                let member = member_by_key_in(g, &h.author.0);
                events.push(Event::Lost(Lost { group: Bytes(gid.to_vec()), member, messages }));
            }
        }
        Control::Lost { .. } => {}
    }
    Ok(false)
}

pub(crate) fn deliver_in_parts(
    provider: &SqliteProvider,
    me: &[u8],
    g: &mut G,
    events: &mut Vec<Event>,
    now: u64,
    gid: &[u8],
    mut record: Record,
) -> Result<bool> {
    let h = record.header.clone();
    let mut requirements: Vec<(Bytes, u64, u64)> =
        g.deps(&h).map(|dep| (dep.key.clone(), dep.joined, dep.seq)).collect();
    if h.seq > 1 {
        requirements.push((h.author.clone(), h.joined, h.seq - 1));
    }
    let sender = member_by_key_in(g, &h.author.0);
    let shown = !Control::TYPES.contains(&type_of(&h.payload)) && h.author.0 != me;
    let is_peer_leave = type_of(&h.payload) == "leave" && h.author.0 != me;
    let mut missing = Vec::new();
    for (key, joined, seq) in requirements.iter().filter(|_| shown) {
        if let Some(author) = g.author_mut(&key.0, *joined) {
            // `Message.missing` unions `author.given_up ∪ author.lost` (each seq reported once).
            let absent = author.given_up.union(&author.lost).through(*seq).difference(&author.reported);
            author.reported = author.reported.union(&absent);
            missing.extend(author.seqs(&absent));
        }
    }
    let author = g.author_mut(&h.author.0, h.joined).context("an author")?;
    let late = author.given_up.contains(h.seq) || author.delivered_after(h.seq);
    author.delivered.insert(h.seq);
    let stirred_flipped = !std::mem::replace(&mut g.rec.stirred, true);
    g.rec.index += 1;
    let index = g.rec.index;
    record.delivered = Some(Delivered { index, at: now, sender, missing, late });
    put(provider, &delivered_key(gid, index), &record.id)?;
    store_in(provider, gid, &record)?;
    if shown && let Some(message) = record.message(gid) {
        events.push(Event::Message(message));
    }
    Ok(stirred_flipped || is_peer_leave)
}

fn remember(seen: &mut std::collections::VecDeque<[u8; 32]>, hash: [u8; 32]) {
    if seen.len() >= SEEN {
        seen.pop_front();
    }
    seen.push_back(hash);
}
