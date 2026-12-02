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

use crate::carrier::{CarrierOp, parse_quota_key, quota_key, quota_prefix};
use crate::{Event, G, Inner, Lost, LostOf, Member, Message, Rule, State, Work, get, put, rec_key, reload_or_abort, resolve_savepoint};

/// How far past a membership's lowest wanted `epoch_seq` ciphertexts are opened as they come: openmls opens none more
/// than 1,000 behind the newest it opened of a sender.
pub(crate) const WINDOW: u64 = 500;
/// Per-author isolated caps for SQLite-persisted unopened ciphertexts (anti-cursor-stall).
/// Item count matches `MAX_AUTHOR_EPOCH_MSGS` (`2_000`) while bytes stay bounded to `2 * MAX_MESSAGE` (`32 MiB`).
pub(crate) const MAX_UNOPENED_PER_AUTHOR_ITEMS: usize = MAX_AUTHOR_EPOCH_MSGS as usize;
pub(crate) const MAX_UNOPENED_PER_AUTHOR_BYTES: usize = 2 * MAX_MESSAGE;
/// Maximum accepted future lifetime for a `Control::Invite` rule (`30 days`).
pub(crate) const MAX_INVITE_VALID: u64 = 30 * 24 * 3600 * 1000;
/// Maximum retained `Control::Invite` rules per `(author, joined)` to bound `Rec` JSON size.
const MAX_INVITES_PER_AUTHOR: usize = 64;
/// Per-`(author, joined, epoch)` chat caps (insider flood isolation, charged ONLY when durably accepted: opened or
/// newly persisted in `SavedUnopened`, never before `Backpressure` or on invalid sigs).
pub(crate) const MAX_AUTHOR_EPOCH_MSGS: u32 = 2_000;
pub(crate) const MAX_AUTHOR_EPOCH_BYTES: usize = 64 << 20;
/// Explicit control headroom above chat caps so `Control::Leave` and `Control::Lost` are never dropped by chat limits.
pub(crate) const CONTROL_EPOCH_HEADROOM_SEQS: u32 = 32;
pub(crate) const CONTROL_EPOCH_HEADROOM_BYTES: usize = 256 << 10;
/// Maximum own-message ID lookups performed across an entire incoming `Control::Lost` message.
const MAX_LOST_ID_LOOKUPS: usize = 2_000;
/// Maximum entries / ranges accepted in an incoming `Control::Lost` payload (shared with outgoing chunker in `duties`).
pub(crate) const MAX_CONTROL_LOST_AUTHORS: usize = 256;
pub(crate) const MAX_CONTROL_LOST_RANGES: usize = 512;
/// How many hashes of ciphertexts taken are remembered.
const SEEN: usize = 8192;
/// Minimum wait after a message opened before giving up on unheld requirements after a per-epoch pull sweep.
pub(crate) const HOLD_OFF: u64 = 2_000;
pub(crate) const GIVE_UP: u64 = 30_000;

/// Persisted per-`(author, joined, epoch)` post-accept flood accounting (`node/carrier/quota/<gid>/<ep>/<author>/<j>`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct AuthorEpochQuota {
    pub msgs: u32,
    pub bytes: usize,
    #[serde(default)]
    pub chat_msgs: u32,
    #[serde(default)]
    pub chat_bytes: usize,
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
    /// Earliest cursor per retained epoch where an authenticated out-of-window message of this author was dropped due
    /// to the per-author `SavedUnopened` cap; triggers a targeted pull once the author's buffer frees space.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub overflow_retry_cursor: BTreeMap<u64, u64>,
    /// Monotonic in-memory generation bumped on every `CapFull` overflow hit (or wipe reset) so a clean targeted/evict
    /// pull cannot erase an overflow marker that a concurrent watcher recorded at the same cursor (Opus L7).
    #[serde(skip)]
    pub overflow_gen: u64,
    /// Highest seq known from author-authenticated evidence ONLY (never mutated by third-party `dep`s).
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

    /// Effective floor used for `deliver_ready` / `give_up` gating:
    /// - When `baseline_exact`: `self.baseline`.
    /// - While `!baseline_exact`: inspects the entry `(base_seq, prior_ep)` with the lowest `base_seq`; if
    ///   `prior_ep >= own && base_seq > 0`, returns `self.baseline.max(base_seq - 1)` so the provably post-join
    ///   sentinel `base_seq` waits for `tag_{prior_ep}` / `HOLD_OFF`, otherwise `self.baseline.max(base_seq)`.
    pub(crate) fn gating_floor(&self, own: u64) -> u64 {
        if self.baseline_exact {
            return self.baseline;
        }
        let min_entry = self
            .epoch_bases
            .values()
            .copied()
            .min_by_key(|&(base, prior)| (base, prior));
        match min_entry {
            Some((base, prior)) if prior >= own && base > 0 => self.baseline.max(base - 1),
            Some((base, _)) => self.baseline.max(base),
            None => self.baseline,
        }
    }

    /// Its seqs that hold up no dependent.
    pub(crate) fn resolved(&self, own: u64) -> Ranges {
        let floor = self.gating_floor(own);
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
    pub(crate) fn through(&self, seq: u64, own: u64) -> bool {
        if seq == 0 {
            return true;
        }
        Ranges::range(1, seq).difference(&self.resolved(own)).is_empty()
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
    /// Per-dependency `(key, joined)` timeout releases so releasing one dep never releases another live-epoch dep.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub released_deps: Vec<(Bytes, u64)>,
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

pub(crate) fn seq_author_prefix(gid: &[u8], key: &[u8], joined: u64) -> Vec<u8> {
    [b"node/seq/".as_slice(), gid, b"/", key, b"/", &joined.to_be_bytes()].concat()
}

pub(crate) fn seq_key(gid: &[u8], key: &[u8], joined: u64, seq: u64) -> Vec<u8> {
    [seq_author_prefix(gid, key, joined).as_slice(), &seq.to_be_bytes()].concat()
}

/// Compact `node/seq/` index entry so `Control::Lost` resolves non-control IDs via bounded `list_range` without
/// reading full `node/message/` record blobs (Astra M5 / Opus L-N4).
#[derive(Clone, Serialize, Deserialize)]
struct SeqEntry {
    id: Bytes,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    is_control: bool,
}

fn decode_seq_entry(raw: &[u8]) -> Result<SeqEntry> {
    if let Ok(entry) = serde_json::from_slice::<SeqEntry>(raw) {
        return Ok(entry);
    }
    let id: Bytes = serde_json::from_slice(raw)?;
    Ok(SeqEntry { id, is_control: false })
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

    /// Returns `true` iff every retained epoch `ep <= req_epoch` has completed a pull started strictly after
    /// `opened_mono` (in the monotonic `MonoClock` domain; `0` means opened before this process started).
    pub(crate) fn epoch_swept_after(&self, req_epoch: u64, opened_mono: u64) -> bool {
        self.epochs
            .keys()
            .filter(|&&ep| ep <= req_epoch)
            .all(|ep| self.last_pull_started_mono.get(ep).copied().unwrap_or(0) > opened_mono)
    }

    /// Monotonic open timestamp (ms) if this record was opened in the current process, or `0` if loaded from disk.
    pub(crate) fn record_opened_mono(&self, id: &Bytes) -> u64 {
        self.opened_mono.get(id).copied().unwrap_or(0)
    }

    /// Elapsed wait time (ms) since `record` was opened: strictly monotonic for records opened in this process,
    /// and `wall_now.saturating_sub(record.opened).max(mono_now)` for pre-restart records so a pre-restart forward
    /// clock excursion can never permanently wedge `give_up()` after restart.
    pub(crate) fn record_waited_ms(&self, record: &Record, wall_now: u64, mono_now: u64) -> u64 {
        let opened_mono = self.record_opened_mono(&record.id);
        if opened_mono > 0 {
            mono_now.saturating_sub(opened_mono)
        } else {
            wall_now.saturating_sub(record.opened).max(mono_now)
        }
    }
}

/// Disjoint-borrow SQLite lookup helpers for use inside savepoint closures.
pub(crate) fn record_in(provider: &SqliteProvider, gid: &[u8], id: &[u8]) -> Result<Option<Record>> {
    get(provider, &record_key(gid, id))
}

pub(crate) fn id_at_in(provider: &SqliteProvider, gid: &[u8], key: &[u8], joined: u64, seq: u64) -> Result<Option<Bytes>> {
    let Some(raw) = provider.get(&seq_key(gid, key, joined, seq))? else { return Ok(None) };
    Ok(Some(decode_seq_entry(&raw)?.id))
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

/// Saves a record under its id, and its membership and seq (with `is_control` flag), using a disjoint `SqliteProvider` borrow.
pub(crate) fn store_in(provider: &SqliteProvider, gid: &[u8], record: &Record) -> Result<()> {
    let h = &record.header;
    let is_control = Control::TYPES.contains(&type_of(&h.payload));
    put(provider, &seq_key(gid, &h.author.0, h.joined, h.seq), &SeqEntry { id: record.id.clone(), is_control })?;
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

    /// Loads SQLite-persisted per-`(author, joined, epoch)` quota counts for `gid` into `g.epoch_quotas`.
    pub(crate) fn load_epoch_quotas(&mut self, gid: &[u8]) -> Result<()> {
        let prefix = quota_prefix(gid);
        let rows = self.provider.list_prefix(&prefix)?;
        let g = self.group_mut(gid)?;
        g.epoch_quotas.clear();
        for (key, value) in rows {
            let Some((author, joined, epoch)) = parse_quota_key(gid, &key) else { continue };
            if let Ok(q) = serde_json::from_slice::<AuthorEpochQuota>(&value) {
                g.epoch_quotas.insert((Bytes(author), joined, epoch), q);
            }
        }
        Ok(())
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

    /// Buffers an unopened ciphertext in SQLite subject to per-author isolated caps (`2_000` items / `32 MiB`) and
    /// atomically persists the incremented `AuthorEpochQuota` in the same savepoint.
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
        let quota_k = (author.clone(), joined, epoch);
        let mut next_quota = g.epoch_quotas.get(&quota_k).cloned().unwrap_or_default();
        next_quota.msgs = next_quota.msgs.saturating_add(1);
        next_quota.bytes = next_quota.bytes.saturating_add(len);

        let key = unopened_key(gid, &author.0, joined, seq);
        let qk = quota_key(gid, epoch, &author.0, joined);
        let sp = self.provider.begin_savepoint()?;
        let write_res = (|| -> Result<()> {
            put(&self.provider, &key, &SavedUnopened { epoch, epoch_seq, ciphertext: Bytes(ciphertext) })?;
            put(&self.provider, &qk, &next_quota)
        })();
        resolve_savepoint(sp, "buffering unopened ciphertext", write_res)?;

        let g = self.group_mut(gid)?;
        g.unopened_meta.insert(claim, (epoch, epoch_seq, len));
        g.epoch_quotas.insert(quota_k, next_quota);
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
/// `(author_key, joined, from_cursor)` recorded when an out-of-window item hits per-author `SavedUnopened` cap.
pub(crate) type OverflowAuthor = (Bytes, u64, u64);

/// Dispatch-time snapshot of an author's overflow recovery obligation for a retained epoch, carrying both the cursor
/// and the author's `overflow_gen` so `reconcile_overflow_cursors` never erases a newer concurrent overflow (Opus L7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OverflowTarget {
    pub key: Bytes,
    pub joined: u64,
    pub from_cursor: u64,
    pub overflow_gen: u64,
}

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

impl State {
    /// Purges any already-opened UNDELIVERED held records (and buffered `SavedUnopened` rows) whose sequence exceeds
    /// the installed removal `bounds` (`author_key -> max_seq`), preventing a message opened ahead of a gap from
    /// ever becoming visible after a winning removal excludes its sequence (Astra H2).
    pub(crate) fn purge_held_above_final_seqs(&mut self, gid: &[u8], bounds: &[(Bytes, u64)]) -> Result<bool> {
        if bounds.is_empty() {
            return Ok(false);
        }
        let changed = {
            let State { provider, groups, .. } = self;
            let g = groups.get_mut(gid).context("this session is not in that group")?;
            purge_held_above_final_seqs_in(provider, g, gid, bounds)?
        };
        if changed {
            self.save(gid)?;
        }
        Ok(changed)
    }
}

/// Disjoint-borrow implementation of [`State::purge_held_above_final_seqs`] usable inside `apply()`'s savepoint.
pub(crate) fn purge_held_above_final_seqs_in(
    provider: &SqliteProvider,
    g: &mut G,
    gid: &[u8],
    bounds: &[(Bytes, u64)],
) -> Result<bool> {
    if bounds.is_empty() {
        return Ok(false);
    }
    let mut changed = false;
    for (author_key, max_seq) in bounds {
        let max_seq = *max_seq;
        // Purge buffered unopened rows above `max_seq` for active incarnations of `author_key`.
        let excess_unopened: Vec<(Bytes, u64, u64)> = g
            .unopened_meta
            .keys()
            .filter(|(k, j, seq)| {
                *k == *author_key
                    && *seq > max_seq
                    && g.author(&k.0, *j).is_some_and(|a| !a.ended)
            })
            .cloned()
            .collect();
        for claim in excess_unopened {
            provider.delete(&unopened_key(gid, &claim.0.0, claim.1, claim.2))?;
            g.unopened_meta.remove(&claim);
            changed = true;
        }
        // Purge already-opened UNDELIVERED held records above `max_seq` so they can never release on gap fill or
        // after `apply()` clears `evict.active_final_seqs`.
        let above = Ranges::range(max_seq.saturating_add(1), u64::MAX);
        for author in g.rec.authors.iter_mut().filter(|a| !a.ended && a.key == *author_key) {
            let undelivered_excess = author.held.difference(&author.delivered).intersection(&above);
            if undelivered_excess.is_empty() {
                continue;
            }
            let joined = author.joined;
            for &(lo, hi) in undelivered_excess.ranges() {
                for seq in lo..=hi {
                    let sk = seq_key(gid, &author_key.0, joined, seq);
                    if let Some(raw) = provider.get(&sk)? {
                        if let Ok(entry) = decode_seq_entry(&raw) {
                            provider.delete(&record_key(gid, &entry.id.0))?;
                            g.opened_mono.remove(&entry.id);
                        }
                        provider.delete(&sk)?;
                    }
                }
            }
            author.held = author.held.difference(&undelivered_excess);
            changed = true;
        }
    }
    Ok(changed)
}

impl Inner {
    /// Takes held ciphertexts pulled from an S&F dropbox: opens what is in order, buffers out-of-window blobs in SQLite
    /// under per-author caps, and delivers what is ready.
    #[cfg(test)]
    pub(crate) fn take(&self, st: &mut State, gid: &[u8], ciphertexts: Vec<Vec<u8>>) -> Result<()> {
        for ciphertext in ciphertexts {
            let _ = self.take_one_checked(st, gid, ciphertext, None)?;
        }
        self.open_unopened(st, gid)?;
        self.deliver_ready(st, gid)?;
        Ok(())
    }

    /// Takes a single held ciphertext pulled from a carrier page; returns `Ok((backpressure, overflow))` where
    /// `backpressure` is `true` iff local receive-bucket backpressure prevented buffering a valid in-window message
    /// (so `durable_cursor` must not advance past it) and `overflow` is `Some((author, joined, from_cursor))` if an
    /// out-of-window item hit `PutUnopened::CapFull`, or `Err(err)` ONLY on a storage failure.
    pub(crate) fn take_from_carrier(
        &self,
        st: &mut State,
        gid: &[u8],
        ciphertext: Vec<u8>,
        item_cursor: Option<u64>,
    ) -> Result<(bool, Option<OverflowAuthor>)> {
        let (status, _opened, overflow) = self.take_one_checked(st, gid, ciphertext, item_cursor)?;
        self.open_unopened(st, gid)?;
        self.deliver_ready(st, gid)?;
        Ok((status == TakeResult::Backpressure, overflow))
    }

    #[cfg(test)]
    fn take_one(&self, st: &mut State, gid: &[u8], ciphertext: Vec<u8>) -> Result<Option<(Vec<u8>, u64)>> {
        let (status, opened, _) = self.take_one_checked(st, gid, ciphertext, None)?;
        Ok(if status == TakeResult::Done { opened } else { None })
    }

    /// Takes one publish-once ciphertext with O(1) pre-crypto filtering, joiner-safe admission, `final_seqs`
    /// enforcement, persisted per-`(author, joined, epoch)` quotas (with explicit control headroom above chat caps,
    /// charged ONLY when durably accepted), per-epoch `epoch_seq` windowing, and overflow recovery tracking.
    fn take_one_checked(
        &self,
        st: &mut State,
        gid: &[u8],
        ciphertext: Vec<u8>,
        item_cursor: Option<u64>,
    ) -> Result<(TakeResult, OpenedHeld, Option<OverflowAuthor>)> {
        let mono_now = st.mono_ms();
        if ciphertext.len() > MAX_MESSAGE {
            return Ok((TakeResult::Done, None, None));
        }
        let hash: [u8; 32] = Sha256::digest(&ciphertext).into();
        if st.group(gid)?.seen.contains(&hash) {
            return Ok((TakeResult::Done, None, None));
        }
        // O(1) pre-crypto framing & AAD `Claim` inspection before Ed25519 signature verification.
        let Ok(unverified) = core::claim_unverified(&ciphertext) else {
            return Ok((TakeResult::Done, None, None));
        };
        let total_max_msgs = MAX_AUTHOR_EPOCH_MSGS.saturating_add(CONTROL_EPOCH_HEADROOM_SEQS);
        let total_max_bytes = MAX_AUTHOR_EPOCH_BYTES.saturating_add(CONTROL_EPOCH_HEADROOM_BYTES);
        {
            let g = st.group(gid)?;
            let current = g.mls.epoch();
            if unverified.epoch > current || unverified.epoch + 1 < current {
                return Ok((TakeResult::Done, None, None));
            }
            if unverified.epoch < g.rec.since {
                return Ok((TakeResult::Done, None, None));
            }
            let Some(author) = g.author(&unverified.key.0, unverified.joined) else {
                return Ok((TakeResult::Done, None, None));
            };
            if author.ended {
                return Ok((TakeResult::Done, None, None));
            }
            // Joiner admission rule: only reject `seq <= author.baseline` when `baseline_exact == true`.
            if author.baseline_exact && unverified.seq <= author.baseline {
                return Ok((TakeResult::Done, None, None));
            }
            // Pre-removal drain enforcement (`final_seqs`): reject removed member msgs above `final_seq`.
            if g.evict.exceeds_final_seq(&unverified.key.0, unverified.seq) {
                return Ok((TakeResult::Done, None, None));
            }
            // Publish-once: ignore messages we already hold or permanently lost.
            if author.held.contains(unverified.seq) || author.lost.contains(unverified.seq) {
                return Ok((TakeResult::Done, None, None));
            }
            let already_buffered = g
                .unopened_meta
                .contains_key(&(unverified.key.clone(), unverified.joined, unverified.seq));
            let quota = g.epoch_quotas.get(&(unverified.key.clone(), unverified.joined, unverified.epoch));
            let flood_capped = !already_buffered
                && quota.is_some_and(|q| {
                    q.msgs >= total_max_msgs || q.bytes.saturating_add(ciphertext.len()) > total_max_bytes
                });
            if flood_capped {
                return Ok((TakeResult::Done, None, None));
            }
        }

        // Verify author Ed25519 SEALING v2 signature (0 ms cooldown on invalid sig; zero quota charged).
        let Ok(claim) = core::claim(gid, &ciphertext) else {
            return Ok((TakeResult::Done, None, None));
        };

        let (lowest_es, waiting) = {
            let g = st.group(gid)?;
            let Some(author) = g.author(&claim.key.0, claim.joined) else {
                return Ok((TakeResult::Done, None, None));
            };
            (author.lowest_epoch_seq(claim.epoch), g.evict.is_waiting())
        };

        let membership = (claim.key.clone(), claim.joined);
        let in_window = claim.epoch_seq < lowest_es.saturating_add(WINDOW);
        let ct_len = ciphertext.len();
        let taken = {
            let g = st.group_mut(gid)?;
            in_window && (waiting || g.buckets.entry(membership).or_default().take(ct_len, 2.0, mono_now))
        };
        if !taken {
            let mut put_res = st.put_unopened(
                gid,
                claim.key.clone(),
                claim.joined,
                claim.seq,
                claim.epoch,
                claim.epoch_seq,
                ciphertext.clone(),
            )?;
            if put_res == PutUnopened::CapFull {
                // Drain any newly openable buffered items before declaring the per-author buffer full.
                self.open_unopened(st, gid)?;
                put_res = st.put_unopened(
                    gid,
                    claim.key.clone(),
                    claim.joined,
                    claim.seq,
                    claim.epoch,
                    claim.epoch_seq,
                    ciphertext,
                )?;
            }
            match put_res {
                PutUnopened::Stored | PutUnopened::AlreadyBuffered => {
                    remember(&mut st.group_mut(gid)?.seen, hash);
                    return Ok((TakeResult::Done, None, None));
                }
                PutUnopened::CapFull => {
                    if in_window {
                        return Ok((TakeResult::Backpressure, None, None));
                    }
                    // Out-of-window item hit the per-author cap: record per-(author, epoch) `overflow_retry_cursor`
                    // durably so a targeted pull recovers the dropped suffix once space frees up without stalling
                    // other authors or competing across retained epochs (Astra H6).
                    let mut recorded_overflow = None;
                    if let Some(cursor) = item_cursor {
                        let from_cursor = cursor.saturating_sub(1);
                        recorded_overflow = Some((claim.key.clone(), claim.joined, from_cursor));
                        let g = st.group_mut(gid)?;
                        if let Some(author) = g.rec.authors.iter_mut().find(|a| a.key == claim.key && a.joined == claim.joined) {
                            author.overflow_gen = author.overflow_gen.wrapping_add(1);
                            let prev = author.overflow_retry_cursor.get(&claim.epoch).copied();
                            let next = prev.map_or(from_cursor, |c| c.min(from_cursor));
                            if prev != Some(next) {
                                author.overflow_retry_cursor.insert(claim.epoch, next);
                                // Clear any earlier `overflow_pulled` mark for `claim.epoch` so a brand-new or
                                // strictly earlier overflow recorded while waiting on another target reopens drain.
                                g.evict.clear_overflow_pulled(claim.epoch);
                                st.save(gid)?;
                            }
                        }
                    }
                    return Ok((TakeResult::Done, None, recorded_overflow));
                }
            }
        }

        // If this `(author, joined, seq)` was already buffered in `SavedUnopened` (and charged to `epoch_quotas` on
        // buffer insertion), consume the buffered row through the `Some(&claim_key)` path so total `msgs`/`bytes`
        // quotas are never double-charged across restart or `seen` eviction (Astra M4).
        let claim_key = (claim.key.clone(), claim.joined, claim.seq);
        let (open_ct, buffered_claim) = if st.group(gid)?.unopened_meta.contains_key(&claim_key) {
            let ct = match st.peek_unopened(gid, &claim_key)? {
                Some(saved) => saved.ciphertext.0,
                None => ciphertext,
            };
            (ct, Some(claim_key))
        } else {
            (ciphertext, None)
        };
        let opened = self.open_one_internal(st, gid, open_ct, buffered_claim.as_ref())?;
        remember(&mut st.group_mut(gid)?.seen, hash);
        Ok((TakeResult::Done, opened, None))
    }

    /// Emits `CarrierOp::TargetedPull` for any retained epoch where an active author recorded an
    /// `overflow_retry_cursor` and its `SavedUnopened` buffer has since freed room.
    /// NEVER clears `overflow_retry_cursor` before a generation-valid pull completes cleanly (Astra H6).
    pub(crate) fn maybe_trigger_overflow_recovery(&self, st: &mut State, gid: &[u8]) -> Result<()> {
        let mut by_epoch: BTreeMap<u64, (u64, Vec<OverflowTarget>)> = BTreeMap::new();
        {
            let g = st.group(gid)?;
            if !g.mls.active() || !g.initial_head_checked {
                return Ok(());
            }
            for author in &g.rec.authors {
                if author.ended || author.overflow_retry_cursor.is_empty() {
                    continue;
                }
                let mut items = 0usize;
                let mut bytes = 0usize;
                for ((k, j, _), (_, _, sz)) in &g.unopened_meta {
                    if *k == author.key && *j == author.joined {
                        items += 1;
                        bytes = bytes.saturating_add(*sz);
                    }
                }
                if items > MAX_UNOPENED_PER_AUTHOR_ITEMS / 2 || bytes > MAX_UNOPENED_PER_AUTHOR_BYTES / 2 {
                    continue;
                }
                for (&ep, &from_cursor) in &author.overflow_retry_cursor {
                    if !g.epochs.contains_key(&ep) {
                        continue;
                    }
                    let entry = by_epoch.entry(ep).or_insert((from_cursor, Vec::new()));
                    entry.0 = entry.0.min(from_cursor);
                    entry.1.push(OverflowTarget {
                        key: author.key.clone(),
                        joined: author.joined,
                        from_cursor,
                        overflow_gen: author.overflow_gen,
                    });
                }
            }
        }
        if by_epoch.is_empty() {
            return Ok(());
        }
        for (ep, (from_cursor, authors)) in by_epoch {
            if let Some(ec) = st.group(gid)?.epochs.get(&ep).cloned() {
                let gen_token = self.carrier.store_epoch_gen(&ec.carrier_url).token();
                st.carrier_out.push(CarrierOp::TargetedPull {
                    gid: gid.to_vec(),
                    epoch: ep,
                    tag: ec.keys.tag,
                    outer_aead_key: ec.keys.outer_aead_key,
                    carrier_url: ec.carrier_url,
                    from_cursor,
                    gen_token,
                    authors,
                });
            }
        }
        Ok(())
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
        let mut opened_any = false;
        loop {
            let mono_now = st.mono_ms();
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
                    .find(|(claim, size)| waiting || g.buckets.entry((claim.0.clone(), claim.1)).or_default().take(*size, 2.0, mono_now))
                    .map(|(claim, _)| claim)
            };
            let Some(claim) = next_claim else { break };
            let Some(saved) = st.peek_unopened(gid, &claim)? else {
                st.drop_unopened(gid, &claim)?;
                continue;
            };
            if self.open_one_internal(st, gid, saved.ciphertext.0, Some(&claim))?.is_some() {
                opened_any = true;
            }
        }
        if opened_any {
            self.maybe_trigger_overflow_recovery(st, gid)?;
        }
        Ok(())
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
        let wall_now = crate::now();
        let mono_now = st.mono_ms();
        let me = st.me().to_vec();
        let ct_len = ciphertext.len();
        let saved_rec = st.group(gid)?.rec.clone();
        let saved_quotas = st.group(gid)?.epoch_quotas.clone();

        let body_res: std::result::Result<(Vec<u8>, u64, bool, Bytes, bool), OpenFailure>;
        let savepoint_res = {
            let State { provider, groups, .. } = st;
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
                let own = g.rec.since;
                let is_control = Control::TYPES.contains(&type_of(&h.payload));

                // Validate active author, admission floor, `final_seqs`, exact baseline consistency,
                // per-epoch chat caps, intra-epoch `(base_seq, prior_epoch)`, and cross-epoch monotonicity.
                if h.epoch < own {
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
                if author.baseline_exact {
                    if base_seq < author.baseline {
                        return Err(OpenFailure::Invalid {
                            warning: Some(format!(
                                "{} sent a held message whose base_seq {} precedes baseline {}",
                                crate::fp(&h.author.0),
                                base_seq,
                                author.baseline
                            )),
                        });
                    }
                    let bad_prior = base_seq > 0 && h.prior_epoch < own && base_seq != author.baseline;
                    let bad_prev = h.prev.as_ref().is_some_and(|(_, pep)| *pep < own && h.seq - 1 != author.baseline);
                    if bad_prior || bad_prev {
                        return Err(OpenFailure::Invalid {
                            warning: Some(format!(
                                "{} sent equivocating pre-join boundary (base_seq={base_seq}, prior_epoch={}) vs exact baseline {}",
                                crate::fp(&h.author.0),
                                h.prior_epoch,
                                author.baseline
                            )),
                        });
                    }
                }
                if !is_control {
                    let quota = g.epoch_quotas.get(&(h.author.clone(), h.joined, h.epoch));
                    if quota.is_some_and(|q| {
                        q.chat_msgs >= MAX_AUTHOR_EPOCH_MSGS
                            || q.chat_bytes.saturating_add(ct_len) > MAX_AUTHOR_EPOCH_BYTES
                    }) {
                        return Err(OpenFailure::Invalid { warning: None });
                    }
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
                        if max_in_other > other_base
                            && (h.prior_epoch < e_other || (base_seq == max_in_other && h.prior_epoch != e_other))
                        {
                            return Err(OpenFailure::Invalid {
                                warning: Some(format!(
                                    "{} sent epoch {} prior_epoch {} inconsistent with prior active epoch {}",
                                    crate::fp(&h.author.0),
                                    h.epoch,
                                    h.prior_epoch,
                                    e_other
                                )),
                            });
                        }
                    } else {
                        // e_other > h.epoch
                        if h.seq > other_base
                            || (other_base > 0 && other_prior < h.epoch)
                            || (h.seq == other_base && other_prior != h.epoch)
                        {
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

                g.note_seen(&me, &h.author.0, wall_now);
                let already_delivered = {
                    let author = g.author_mut(&h.author.0, h.joined).context("an author")?;
                    // Joiner exact baseline proofs (never mutate once `baseline_exact == true`).
                    if !author.baseline_exact {
                        if base_seq == 0 {
                            author.baseline_exact = true;
                        } else if h.prior_epoch < own {
                            author.baseline = author.baseline.max(base_seq);
                            author.baseline_exact = true;
                        } else if let Some((_, prev_ep)) = &h.prev
                            && *prev_ep < own
                        {
                            author.baseline = author.baseline.max(h.seq - 1);
                            author.baseline_exact = true;
                        }
                    }
                    let is_new_base = !author.epoch_bases.contains_key(&h.epoch);
                    author.epoch_bases.entry(h.epoch).or_insert((base_seq, h.prior_epoch));
                    author.epoch_opened.entry(h.epoch).or_default().insert(h.epoch_seq);
                    let already_delivered = author.delivered.contains(h.seq);
                    author.held.insert(h.seq);
                    // Only author-authenticated evidence updates `author.known`.
                    author.known = author.known.max(h.seq);
                    if is_new_base {
                        let skipped_seqs = author.given_up.union(&author.lost);
                        author.mark_epoch_skipped_for_seqs(&skipped_seqs);
                    }
                    already_delivered
                };

                // Persist per-`(author, joined, epoch)` quota atomically inside the savepoint.
                {
                    let quota_k = (h.author.clone(), h.joined, h.epoch);
                    let q = g.epoch_quotas.entry(quota_k).or_default();
                    if unopened_claim.is_none() {
                        q.msgs = q.msgs.saturating_add(1);
                        q.bytes = q.bytes.saturating_add(ct_len);
                    }
                    if !is_control {
                        q.chat_msgs = q.chat_msgs.saturating_add(1);
                        q.chat_bytes = q.chat_bytes.saturating_add(ct_len);
                    }
                    put(provider, &quota_key(gid, h.epoch, &h.author.0, h.joined), q)?;
                }

                let delivered = already_delivered.then(|| Delivered {
                    index: 0,
                    at: 0,
                    sender: member_by_key_in(g, &h.author.0),
                    missing: Vec::new(),
                    late: false,
                });
                let rec_id = Bytes(id.to_vec());
                let record = Record {
                    id: rec_id.clone(),
                    header: h,
                    opened: wall_now,
                    released_deps: Vec::new(),
                    send_failed: false,
                    delivered,
                };
                store_in(provider, gid, &record)?;
                // Process `Control::Leave` and `Control::Invite` on open so Leave bounds aren't deferred;
                // `Control::Lost` is processed strictly at delivery time (`deliver_in_parts`) after head-check
                // and `purge_held_above_final_seqs` so an excluded `Control::Lost` never emits `Event::Lost`
                // (Astra R5 Med #1).
                let wake_duties = if !already_delivered {
                    control_on_open_in_parts(g, &record.header)
                } else {
                    false
                };
                if let Some(claim) = unopened_claim {
                    provider.delete(&unopened_key(gid, &claim.0.0, claim.1, claim.2))?;
                }
                put(provider, &rec_key(gid), &g.rec)?;
                Ok((ciphertext, record.header.epoch, wake_duties, rec_id, already_delivered))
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
            Ok((ct, epoch, wake_duties, rec_id, already_delivered)) => {
                if let Ok(g) = st.group_mut(gid) {
                    if !already_delivered {
                        g.opened_mono.insert(rec_id, mono_now);
                    }
                    if let Some(claim) = unopened_claim {
                        g.unopened_meta.remove(claim);
                    }
                }
                if unopened_claim.is_some() {
                    st.scrub = true;
                }
                if wake_duties {
                    self.work.send(Work::Duties(gid.to_vec())).ok();
                }
                Ok(Some((ct, epoch)))
            }
            Err(failure) => {
                reload_or_abort(
                    "reloading group state after open_one rollback",
                    (|| -> Result<()> {
                        let reloaded = core::Group::load(&st.provider, gid)?;
                        let g = st.group_mut(gid)?;
                        g.mls = reloaded;
                        g.rec = saved_rec;
                        g.epoch_quotas = saved_quotas;
                        Ok(())
                    })(),
                );
                match failure {
                    OpenFailure::Invalid { warning } => {
                        if let Some(text) = warning {
                            st.warn(Some(gid), text);
                        }
                        if let Some(claim) = unopened_claim {
                            st.drop_unopened(gid, claim)?;
                        }
                        Ok(None)
                    }
                    OpenFailure::Storage(err) => Err(err),
                }
            }
        }
    }

    /// Delivers every held message whose requirements are resolved, each membership's in seq order.
    /// Deferred while `!g.initial_head_checked || !g.at_log_head` so an intermediate non-removal commit during
    /// startup, delayed-Welcome, or suspended/reconnected multi-epoch catch-up can never publish a sequence
    /// (message or `Control::Lost`) that a subsequent removal commit excludes via `final_seq` (Astra R4-1 / R5 High #1).
    pub(crate) fn deliver_ready(&self, st: &mut State, gid: &[u8]) -> Result<()> {
        let g = st.group(gid)?;
        if !g.initial_head_checked || !g.at_log_head {
            return Ok(());
        }
        self.deliver_ready_unconditional(st, gid)
    }

    /// Unconditional delivery helper used by [`Self::deliver_ready`] once `initial_head_checked == true` and by
    /// `apply()` when `gone == true` (this session itself was removed at the winning commit, after
    /// `purge_held_above_final_seqs_in` already enforced this commit's bounds).
    pub(crate) fn deliver_ready_unconditional(&self, st: &mut State, gid: &[u8]) -> Result<()> {
        let mut wake_duties = false;
        let res = (|| -> Result<()> {
            loop {
                let g = st.group(gid)?;
                let own = g.rec.since;
                let evicted_epoch = g.rec.evicted_epoch;
                let mut ready = None;
                for author in &g.rec.authors {
                    let Some(seq) = author.held.difference(&author.delivered).first() else { continue };
                    if g.evict.exceeds_final_seq(&author.key.0, seq) {
                        continue;
                    }
                    if !author.through(seq - 1, own) {
                        continue;
                    }
                    let record = st.record_at(gid, &author.key.0, author.joined, seq)?.context("a held message without its record")?;
                    let reach = |dep: &lmk_proto::held::Ref, a: &Author| {
                        let dep_released = record.released_deps.iter().any(|(k, j)| *k == dep.key && *j == dep.joined);
                        if dep_released || evicted_epoch.is_some_and(|ev| dep.epoch <= ev) {
                            dep.seq.min(a.known)
                        } else {
                            dep.seq
                        }
                    };
                    let met = |dep: &lmk_proto::held::Ref| {
                        g.author(&dep.key.0, dep.joined).is_none_or(|a| a.through(reach(dep, a), own))
                    };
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
            Ok(())
        })();
        if let Some(g) = st.groups.get_mut(gid) {
            g.deliver_retry_needed = res.is_err();
        }
        // Neon R7 L1: signal `Work::Duties` unconditionally whenever an earlier `deliver_in` committed
        // `wake_duties = true`, even if a later record or `st.save(gid)` failed transiently.
        if wake_duties {
            self.work.send(Work::Duties(gid.to_vec())).ok();
        }
        res
    }

    /// Delivers a held message atomically inside its own nested savepoint: assigns its index, computes `missing`
    /// (`given_up ∪ lost`), sets `late`, persists index + record + `Rec`, and queues `Event::Message` only after the
    /// savepoint releases. Returns `Ok(true)` iff `Work::Duties` should be signaled.
    pub(crate) fn deliver_in(&self, st: &mut State, gid: &[u8], record: Record) -> Result<bool> {
        let wall_now = crate::now();
        let me = st.me().to_vec();
        let State { provider, groups, events, .. } = st;
        let g = groups.get_mut(gid).context("this session is not in that group")?;
        deliver_in_parts(provider, &me, g, events, wall_now, gid, record)
    }

    /// Per-epoch pull-gated `give_up()`:
    /// - Never gives up while `!g.carrier_healthy`.
    /// - Never gives up on a requirement in `req_epoch` before `g.last_pull_started_mono[ep] > opened_mono` for every
    ///   retained epoch `ep <= req_epoch`.
    /// - Third-party `dep`s past `required.known` release ONLY that specific `(key, joined)` dep in
    ///   `record.released_deps` (never releasing unrelated live-epoch deps and never mutating target `known`).
    /// - Updates `author.epoch_skipped` on `given_up`, opens newly unblocked `SavedUnopened` entries, and triggers
    ///   overflow recovery pulls if any author's buffer freed room.
    pub(crate) fn give_up(&self, st: &mut State, gid: &[u8]) -> Result<()> {
        if !st.at_head(gid) {
            return Ok(());
        }
        let wall_now = crate::now();
        let mono_now = st.mono_ms();
        let g = st.group(gid)?;
        if !g.carrier_healthy {
            return Ok(());
        }
        let own = g.rec.since;
        let evicted_epoch = g.rec.evicted_epoch;
        let (mut giving, mut cycles, mut releasing, mut settled) = (Vec::new(), Vec::new(), Vec::new(), true);
        for author in &g.rec.authors {
            let Some(seq) = author.held.difference(&author.delivered).first() else { continue };
            let Some(record) = st.record_at(gid, &author.key.0, author.joined, seq)? else { continue };
            let waited = g.record_waited_ms(&record, wall_now, mono_now);
            let opened_mono = g.record_opened_mono(&record.id);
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
                let dep_evicted = is_dep && evicted_epoch.is_some_and(|ev| req_epoch <= ev);
                let swept = dep_evicted || g.epoch_swept_after(req_epoch, opened_mono);
                settled &= swept && waited >= GIVE_UP;
                if waited < HOLD_OFF && !dep_evicted {
                    continue;
                }
                if is_dep && !dep_evicted && req_seq > required.known && swept && waited >= GIVE_UP {
                    let already_rel = record.released_deps.iter().any(|(k, j)| *k == key && *j == joined);
                    let target = (record.id.clone(), key.clone(), joined);
                    if !already_rel && !releasing.contains(&target) {
                        releasing.push(target);
                    }
                }
                let bounded_seq = if is_dep { req_seq.min(required.known) } else { req_seq };
                let floor = required.gating_floor(own);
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
                    .difference(&required.resolved(own))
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
        for (id, dep_key, dep_joined) in releasing {
            let mut record = st.record(gid, &id.0)?.context("a held message without its record")?;
            if !record.released_deps.iter().any(|(k, j)| *k == dep_key && *j == dep_joined) {
                record.released_deps.push((dep_key, dep_joined));
                st.store(gid, &record)?;
            }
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
        self.maybe_trigger_overflow_recovery(st, gid)?;
        self.deliver_ready(st, gid)
    }
}

/// Processes internal protocol control effects that must take effect on open (`Control::Leave` bounds and
/// `Control::Invite` rules). Application-visible `Control::Lost` is processed strictly at delivery time in
/// [`control_lost_in_parts`] / [`deliver_in_parts`] (Astra R5 Med #1).
pub(crate) fn control_on_open_in_parts(g: &mut G, h: &Header) -> bool {
    if !Control::TYPES.contains(&type_of(&h.payload)) {
        return false;
    }
    let Ok(control) = serde_json::from_value(h.payload.clone()) else { return false };
    match control {
        Control::Leave { sig } => {
            if sig.0.len() == 64 && g.mls.left(&h.author.0, &sig.0) {
                // Keep the minimum `seq` for `(author, joined)` so a retried Leave never overwrites `seq == 0`
                // or an already-delivered leave seq with a higher seq.
                if let Some(existing) = g
                    .rec
                    .leaves
                    .iter_mut()
                    .find(|(by, joined, _, _)| *by == h.author && *joined == h.joined)
                {
                    if h.seq < existing.2 {
                        existing.2 = h.seq;
                        existing.3 = sig;
                        return true;
                    }
                    return false;
                }
                g.rec.leaves.push((h.author.clone(), h.joined, h.seq, sig));
                return true;
            }
        }
        Control::Invite { hash, expires } => {
            let max_expires = lmk_proto::clock::corrected().saturating_add(MAX_INVITE_VALID);
            if hash.0.len() != 32 || expires > max_expires {
                return false;
            }
            let rec = &mut g.rec;
            if rec.invites.iter().any(|rule| rule.hash == hash && rule.by == h.author && rule.joined == h.joined) {
                return false;
            }
            let author_rules = rec
                .invites
                .iter()
                .filter(|rule| rule.by == h.author && rule.joined == h.joined)
                .count();
            if author_rules >= MAX_INVITES_PER_AUTHOR {
                return false;
            }
            rec.invites.push(Rule { hash, expires, by: h.author.clone(), joined: h.joined, to: None });
        }
        Control::Lost { .. } => {}
    }
    false
}

/// Evaluates an incoming `Control::Lost` payload at delivery time (after head-check and `purge_held_above_final_seqs`),
/// resolving non-control own-message IDs via bounded `list_range` over `node/seq/` (Astra R5 Med #1).
fn control_lost_in_parts(
    provider: &SqliteProvider,
    me: &[u8],
    g: &G,
    gid: &[u8],
    h: &Header,
) -> Result<Option<Lost>> {
    if type_of(&h.payload) != "lost" || h.author.0 == me {
        return Ok(None);
    }
    let Ok(Control::Lost { lost }) = serde_json::from_value::<Control>(h.payload.clone()) else {
        return Ok(None);
    };
    if lost.len() > MAX_CONTROL_LOST_AUTHORS
        || lost.iter().any(|l| l.seqs.ranges().len() > MAX_CONTROL_LOST_RANGES)
    {
        return Ok(None);
    }
    // Coalesce duplicate `(me, joined)` entries and enforce ONE global `MAX_LOST_ID_LOOKUPS` budget across
    // the entire `Control::Lost` message, scanning only existing `node/seq/` rows in SQLite.
    let mut by_joined: BTreeMap<u64, Ranges> = BTreeMap::new();
    for entry in lost.iter().filter(|l| l.key.0 == me) {
        let merged = by_joined.entry(entry.joined).or_default();
        *merged = merged.union(&entry.seqs);
    }
    let mut remaining = MAX_LOST_ID_LOOKUPS;
    let mut messages = Vec::new();
    for (joined, seqs) in by_joined {
        let Some(last) = g.author(me, joined).map(|a| a.last()) else { continue };
        let bounded = seqs.intersection(&Ranges::range(1, last));
        if bounded.is_empty() {
            continue;
        }
        let mut ids = Vec::new();
        for &(lo, hi) in bounded.ranges() {
            if remaining == 0 {
                break;
            }
            let start = seq_key(gid, me, joined, lo);
            let end = seq_key(gid, me, joined, hi);
            for (_, raw_val) in provider.list_range(&start, &end, remaining)? {
                if remaining == 0 {
                    break;
                }
                remaining -= 1;
                let Ok(entry) = decode_seq_entry(&raw_val) else { continue };
                if !entry.is_control {
                    ids.push(entry.id);
                }
            }
        }
        messages.push(LostOf {
            from: member_by_key_in(g, me),
            joined,
            seqs: bounded,
            ids,
        });
    }
    if messages.is_empty() {
        return Ok(None);
    }
    let member = member_by_key_in(g, &h.author.0);
    Ok(Some(Lost { group: Bytes(gid.to_vec()), member, messages }))
}

#[cfg(test)]
pub(crate) fn control_in_parts(
    provider: &SqliteProvider,
    me: &[u8],
    g: &mut G,
    events: &mut Vec<Event>,
    gid: &[u8],
    h: &Header,
) -> Result<bool> {
    let wake = control_on_open_in_parts(g, h);
    if let Some(lost) = control_lost_in_parts(provider, me, g, gid, h)? {
        events.push(Event::Lost(lost));
    }
    Ok(wake)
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

    let saved_rec = g.rec.clone();
    let sp = provider.begin_savepoint()?;
    let body_res = (|| -> Result<(bool, Option<Message>, Option<Lost>)> {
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
        put(provider, &rec_key(gid), &g.rec)?;
        let maybe_lost = control_lost_in_parts(provider, me, g, gid, &h)?;
        Ok((stirred_flipped || is_peer_leave, shown.then(|| record.message(gid)).flatten(), maybe_lost))
    })();

    match resolve_savepoint(sp, "delivering a held message", body_res) {
        Ok((wake_duties, maybe_msg, maybe_lost)) => {
            g.opened_mono.remove(&record.id);
            if let Some(message) = maybe_msg {
                events.push(Event::Message(message));
            }
            if let Some(lost) = maybe_lost {
                events.push(Event::Lost(lost));
            }
            Ok(wake_duties)
        }
        Err(err) => {
            g.rec = saved_rec;
            Err(err)
        }
    }
}

fn remember(seen: &mut std::collections::VecDeque<[u8; 32]>, hash: [u8; 32]) {
    if seen.len() >= SEEN {
        seen.pop_front();
    }
    seen.push_back(hash);
}
