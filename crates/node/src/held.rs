//! Held messages: taken by the membership and seq their sealings claim in the clear (with O(1) pre-crypto drop and
//! per-`(author, joined, epoch)` quotas), buffered unopened in SQLite with per-author isolated caps so `durable_cursor`
//! never stalls, opened in each membership's seq order within a window, kept by id and by membership and seq, and
//! delivered in causal order once their requirements are resolved. `give_up()` is gated on a full pull sweep across all
//! non-`Open` servers started after `record.opened`.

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

use crate::carrier::SUMMARY_REACK_COOLDOWN_MS;
use crate::{Event, G, Inner, Lost, LostOf, Member, Message, Rule, State, Work, get, put};

/// How far past a membership's lowest wanted seq ciphertexts are opened as they come: openmls opens none more than
/// 1,000 behind the newest it opened of a sender.
const WINDOW: u64 = 500;
/// Per-author isolated caps for SQLite-persisted unopened ciphertexts (anti-cursor-stall).
/// Sized to `2 * MAX_MESSAGE` (`32 MiB`) so large attachments arriving past the receive bucket still buffer cleanly.
pub(crate) const MAX_UNOPENED_PER_AUTHOR_ITEMS: usize = 500;
pub(crate) const MAX_UNOPENED_PER_AUTHOR_BYTES: usize = 2 * MAX_MESSAGE;
/// Maximum accepted future lifetime for a `Control::Invite` rule (`30 days`).
pub(crate) const MAX_INVITE_VALID: u64 = 30 * 24 * 3600 * 1000;
/// Maximum retained `Control::Invite` rules per `(author, joined)` to bound `Rec` JSON size.
const MAX_INVITES_PER_AUTHOR: usize = 64;
/// Per-`(author, joined, epoch)` hard caps for non-`keep` messages (insider flood isolation, charged ONLY after
/// signature verification so forged AADs can never burn an honest member's quota).
pub(crate) const MAX_AUTHOR_EPOCH_MSGS: u32 = 2_000;
pub(crate) const MAX_AUTHOR_EPOCH_BYTES: usize = 64 << 20;
/// How many hashes of ciphertexts taken are remembered.
const SEEN: usize = 8192;
/// Minimum wait after a message opened before giving up on unheld requirements after a full pull sweep.
pub(crate) const HOLD_OFF: u64 = 2_000;
pub(crate) const GIVE_UP: u64 = 30_000;

/// Per-`(author, joined, epoch)` post-verify flood accounting.
#[derive(Clone, Debug, Default)]
pub(crate) struct AuthorEpochQuota {
    pub msgs: u32,
    pub bytes: usize,
}

/// SQLite-persisted unopened ciphertext awaiting window/bucket room.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct SavedUnopened {
    pub epoch: u64,
    pub ciphertext: Bytes,
}

/// A membership of the group as this session knows it.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct Author {
    pub key: Bytes,
    pub joined: u64,
    /// Its seqs up to here were kept before this session joined: they are not this session's to have.
    pub baseline: u64,
    /// Its seqs up to here are kept: its final cut once it ended.
    pub cut: u64,
    pub ended: bool,
    /// When it ended here, in milliseconds.
    pub ended_at: u64,
    /// The highest seq this session knows it has.
    pub known: u64,
    /// Its seqs this session held (opened, or its own), delivered, gave up on (still wanted), lost, and showed (its
    /// client marked them), and those named in a `missing` already.
    pub held: Ranges,
    pub delivered: Ranges,
    pub given_up: Ranges,
    pub lost: Ranges,
    pub shown: Ranges,
    pub reported: Ranges,
    /// The seqs whose sealing this session holds.
    pub servable: Ranges,
    /// The epochs of the sealings held of its seqs past its cut.
    pub sealed: BTreeMap<u64, u64>,
}

impl Author {
    pub(crate) fn new(key: Bytes, joined: u64, baseline: u64) -> Self {
        Author { key, joined, baseline, cut: baseline, known: baseline, ..Author::default() }
    }

    /// Its seqs that hold up no dependent.
    fn resolved(&self) -> Ranges {
        let resolved = Ranges::range(1, self.baseline).union(&self.delivered).union(&self.given_up).union(&self.lost);
        if self.ended { resolved.union(&Ranges::range(self.cut + 1, u64::MAX)) } else { resolved }
    }

    /// Whether every seq up to `seq` is resolved.
    fn through(&self, seq: u64) -> bool {
        Ranges::range(1, seq).difference(&self.resolved()).is_empty()
    }

    /// Its lowest seq this session neither holds nor lost.
    pub(crate) fn lowest(&self) -> u64 {
        Ranges::range(self.baseline + 1, u64::MAX).difference(&self.held).difference(&self.lost).first().unwrap()
    }

    /// Its last seq this session holds: of this session's own membership, its last sent, as others' claims do not
    /// move it.
    pub(crate) fn last(&self) -> u64 {
        self.held.ranges().last().map_or(self.baseline, |&(_, last)| last)
    }

    /// Its last seq this session knows was sent from its own messages or a cut: what another's dep alone cannot
    /// raise.
    fn evidence(&self) -> u64 {
        self.last().max(self.cut)
    }

    pub(crate) fn seqs(&self, seqs: &Ranges) -> Option<Seqs> {
        (!seqs.is_empty()).then(|| Seqs { key: self.key.clone(), joined: self.joined, seqs: seqs.clone() })
    }
}

/// A held message as this session keeps it.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Record {
    pub id: Bytes,
    pub header: Header,
    /// Its author's exact plaintext, which its author keeps until a cut keeps it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plaintext: Option<Bytes>,
    /// The latest sealing of it this session holds, and its epoch: frozen once a cut keeps it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealing: Option<(u64, Bytes)>,
    /// When it was opened here, or sent.
    pub opened: u64,
    /// Sweep generation active when this record was opened (for sweep-gated `give_up`).
    #[serde(default)]
    pub opened_sweep_gen: u64,
    /// Waited `GIVE_UP` on a dep past what this session knows was sent: that dep is met once all known sent is.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub released: bool,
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

    /// Puts a membership's seqs through `seq`, sent before this session joined, behind its baseline: not its to have.
    pub(crate) fn before(&mut self, key: &[u8], joined: u64, seq: u64) {
        let Some(author) = self.author_mut(key, joined) else { return };
        author.baseline = author.baseline.max(seq);
        author.known = author.known.max(seq);
    }

    /// Records a higher known sequence for an author.
    pub(crate) fn learn(&mut self, key: &[u8], joined: u64, seq: u64) {
        let Some(author) = self.author_mut(key, joined) else { return };
        author.known = author.known.max(seq);
    }

    /// What the last commit kept above this session's baselines that it neither holds nor lost.
    pub(crate) fn lacking(&self) -> Vec<Seqs> {
        let lacking = self.rec.keep.iter().filter_map(|kept| {
            let author = self.author(&kept.key.0, kept.joined)?;
            author.seqs(&kept.seqs.difference(&Ranges::range(1, author.baseline)).difference(&author.held).difference(&author.lost))
        });
        lacking.collect()
    }
}

/// Saves a record under its id, and its membership and seq, using a disjoint `SqliteProvider` borrow.
pub(crate) fn store_in(provider: &SqliteProvider, gid: &[u8], record: &Record) -> Result<()> {
    let h = &record.header;
    put(provider, &seq_key(gid, &h.author.0, h.joined, h.seq), &record.id)?;
    put(provider, &record_key(gid, &record.id.0), record)
}

impl State {
    pub(crate) fn record(&self, gid: &[u8], id: &[u8]) -> Result<Option<Record>> {
        get(&self.provider, &record_key(gid, id))
    }

    pub(crate) fn id_at(&self, gid: &[u8], key: &[u8], joined: u64, seq: u64) -> Result<Option<Bytes>> {
        get(&self.provider, &seq_key(gid, key, joined, seq))
    }

    pub(crate) fn record_at(&self, gid: &[u8], key: &[u8], joined: u64, seq: u64) -> Result<Option<Record>> {
        let Some(id) = self.id_at(gid, key, joined, seq)? else { return Ok(None) };
        self.record(gid, &id.0)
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
                g.unopened_meta.insert((author, joined, seq), (saved.epoch, saved.ciphertext.0.len()));
            }
        }
        Ok(())
    }

    /// Buffers an unopened ciphertext in SQLite subject to per-author isolated caps (`500` items / `32 MiB`).
    /// Returns `Ok(false)` when per-author caps are full (so in-window callers apply backpressure).
    pub(crate) fn put_unopened(
        &mut self,
        gid: &[u8],
        author: Bytes,
        joined: u64,
        seq: u64,
        epoch: u64,
        ciphertext: Vec<u8>,
    ) -> Result<bool> {
        let len = ciphertext.len();
        let claim = (author.clone(), joined, seq);
        let g = self.group(gid)?;
        let replaced = g.unopened_meta.get(&claim).copied();
        if let Some((prev_epoch, _)) = replaced
            && prev_epoch >= epoch
        {
            return Ok(false);
        }
        let mut author_items = 0usize;
        let mut author_bytes = 0usize;
        for ((k, j, _), (_, sz)) in &g.unopened_meta {
            if *k == author && *j == joined {
                author_items += 1;
                author_bytes = author_bytes.saturating_add(*sz);
            }
        }
        let (new_items, new_bytes) = match replaced {
            Some((_, prev_len)) => (author_items, author_bytes.saturating_sub(prev_len).saturating_add(len)),
            None => (author_items + 1, author_bytes.saturating_add(len)),
        };
        if new_items > MAX_UNOPENED_PER_AUTHOR_ITEMS || new_bytes > MAX_UNOPENED_PER_AUTHOR_BYTES {
            return Ok(false);
        }
        let key = unopened_key(gid, &author.0, joined, seq);
        put(&self.provider, &key, &SavedUnopened { epoch, ciphertext: Bytes(ciphertext) })?;
        self.group_mut(gid)?.unopened_meta.insert(claim, (epoch, len));
        Ok(true)
    }

    /// Removes and returns a persisted unopened ciphertext from SQLite.
    pub(crate) fn take_unopened(&mut self, gid: &[u8], claim: &(Bytes, u64, u64)) -> Result<Option<(u64, Vec<u8>)>> {
        let Some(_) = self.group_mut(gid)?.unopened_meta.remove(claim) else {
            return Ok(None);
        };
        let key = unopened_key(gid, &claim.0.0, claim.1, claim.2);
        let saved = get::<SavedUnopened>(&self.provider, &key)?;
        self.provider.delete(&key)?;
        self.scrub = true;
        Ok(saved.map(|s| (s.epoch, s.ciphertext.0)))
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
        let h = &record.header;
        let me = self.me().to_vec();
        let g = self.group_mut(gid)?;
        let own = h.author.0 == me && g.mls.joined(&me) == Some(h.joined);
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
        for r in self.group(gid)?.rec.frontier.clone() {
            let Some(by) = self.record_at(gid, &r.key.0, r.joined, r.seq)? else { continue };
            covered |= r == shown || covers(&by.header, &shown);
        }
        let frontier = &mut self.group_mut(gid)?.rec.frontier;
        frontier.retain(|r| !covers(h, r));
        if !covered {
            frontier.push(shown);
        }
        Ok(())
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
    /// backpressure prevented buffering a valid in-window message (so `durable_cursor` must not advance past it).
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

    /// Takes one ciphertext with O(1) pre-crypto filtering, per-`(author, joined, epoch)` quotas, post-send joiner
    /// entitlement guard, and Rule 2 wipe re-ack detection. Invalid payloads drop immediately with 0 ms cooldown.
    fn take_one_checked(&self, st: &mut State, gid: &[u8], ciphertext: Vec<u8>) -> Result<(TakeResult, OpenedHeld)> {
        let now = st.tick();
        let me = st.me().to_vec();
        if ciphertext.len() > MAX_MESSAGE {
            return Ok((TakeResult::Done, None));
        }
        let hash: [u8; 32] = Sha256::digest(&ciphertext).into();
        let already_seen = st.group(gid)?.seen.contains(&hash);
        // O(1) pre-crypto framing & AAD inspection BEFORE SHA-256 / Ed25519 signature verification.
        let Ok((unverified_ref, sealed_epoch)) = core::claim_unverified(&ciphertext) else {
            return Ok((TakeResult::Done, None));
        };
        let (current, is_kept, reack_candidate, flood_capped) = {
            let g = st.group(gid)?;
            let current = g.mls.epoch();
            if sealed_epoch > current || sealed_epoch + 1 < current {
                return Ok((TakeResult::Done, None));
            }
            let Some(author) = g.author(&unverified_ref.key.0, unverified_ref.joined) else {
                return Ok((TakeResult::Done, None));
            };
            if unverified_ref.seq <= author.baseline || (author.ended && unverified_ref.seq > author.cut) {
                return Ok((TakeResult::Done, None));
            }
            let newer = author.sealed.get(&unverified_ref.seq).is_some_and(|s| sealed_epoch > *s)
                || (!author.ended
                    && author.held.contains(unverified_ref.seq)
                    && unverified_ref.seq > author.cut
                    && !author.sealed.contains_key(&unverified_ref.seq));
            let wanted = !author.held.contains(unverified_ref.seq) && !author.lost.contains(unverified_ref.seq);
            // Rule 2 wipe/eviction re-ack: author re-uploaded an unheld message we already hold at current_epoch.
            let reack = unverified_ref.key.0 != me
                && sealed_epoch == current
                && unverified_ref.seq > author.cut
                && author.sealed.get(&unverified_ref.seq) == Some(&current);
            if already_seen {
                if reack && now >= g.rec.summary_pub_at.saturating_add(SUMMARY_REACK_COOLDOWN_MS) {
                    (current, false, true, false)
                } else {
                    return Ok((TakeResult::Done, None));
                }
            } else if !(newer || wanted) {
                if !reack {
                    return Ok((TakeResult::Done, None));
                }
                (current, false, true, false)
            } else {
                let is_kept = g.rec.keep.iter().any(|k| {
                    k.key == unverified_ref.key && k.joined == unverified_ref.joined && k.seqs.contains(unverified_ref.seq)
                });
                let quota = g.epoch_quotas.get(&(unverified_ref.key.clone(), unverified_ref.joined, sealed_epoch));
                let flood_capped = !is_kept
                    && quota.is_some_and(|q| {
                        q.msgs >= MAX_AUTHOR_EPOCH_MSGS
                            || q.bytes.saturating_add(ciphertext.len()) > MAX_AUTHOR_EPOCH_BYTES
                    });
                (current, is_kept, false, flood_capped)
            }
        };
        if flood_capped {
            return Ok((TakeResult::Done, None));
        }

        // Verify author Ed25519 SEALING signature (0 ms cooldown on invalid sig; NEVER charges per-author quota on
        // unverified AAD so forged blobs cannot burn an honest member's quota).
        let Ok(claim) = core::claim(gid, &ciphertext) else {
            return Ok((TakeResult::Done, None));
        };

        if reack_candidate {
            // Valid re-upload of a message we already hold at current_epoch (> cut): apply Rule 2 re-ack!
            let g = st.group_mut(gid)?;
            if now >= g.rec.summary_pub_at.saturating_add(SUMMARY_REACK_COOLDOWN_MS) {
                st.mark_summary_reack(gid, now)?;
            }
            return Ok((TakeResult::Done, None));
        }

        // Post-send joiner entitlement guard (verified signature): never display pre-join resealings.
        if claim.epoch < st.group(gid)?.rec.since {
            st.group_mut(gid)?.before(&claim.key.0, claim.joined, claim.seq);
            return Ok((TakeResult::Done, None));
        }

        let (lowest, waiting, newer) = {
            let g = st.group_mut(gid)?;
            if !is_kept {
                let q = g
                    .epoch_quotas
                    .entry((claim.key.clone(), claim.joined, claim.sealed))
                    .or_default();
                q.msgs = q.msgs.saturating_add(1);
                q.bytes = q.bytes.saturating_add(ciphertext.len());
            }
            let author = g.author(&claim.key.0, claim.joined).context("an author")?;
            let newer = author.sealed.get(&claim.seq).is_some_and(|s| claim.sealed > *s)
                || (!author.ended
                    && author.held.contains(claim.seq)
                    && claim.seq > author.cut
                    && !author.sealed.contains_key(&claim.seq));
            (author.lowest(), g.evict.is_waiting(), newer)
        };

        let _ = current;
        let membership = (claim.key.clone(), claim.joined);
        let in_window = claim.seq < lowest + WINDOW;
        let taken = {
            let g = st.group_mut(gid)?;
            in_window
                && (waiting || newer || g.buckets.entry(membership).or_default().take(ciphertext.len(), 2.0, now))
        };
        if !taken {
            if st.put_unopened(gid, claim.key, claim.joined, claim.seq, claim.sealed, ciphertext)? {
                remember(&mut st.group_mut(gid)?.seen, hash);
                return Ok((TakeResult::Done, None));
            }
            if in_window {
                return Ok((TakeResult::Backpressure, None));
            }
            return Ok((TakeResult::Done, None));
        }
        remember(&mut st.group_mut(gid)?.seen, hash);
        Ok((TakeResult::Done, self.open_one(st, gid, ciphertext)?))
    }

    /// Opens the SQLite-persisted unopened ciphertexts that are now in order within the window, each once its
    /// membership's bucket allows.
    pub(crate) fn open_unopened(&self, st: &mut State, gid: &[u8]) -> Result<()> {
        let stale: Vec<_> = {
            let g = st.group(gid)?;
            g.unopened_meta
                .keys()
                .filter(|(key, joined, seq)| {
                    g.author(&key.0, *joined).is_none_or(|a| *seq <= a.baseline || (a.ended && *seq > a.cut))
                })
                .cloned()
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
                    .filter(|((key, joined, seq), _)| {
                        g.author(&key.0, *joined)
                            .is_some_and(|a| *seq > a.baseline && (!a.ended || *seq <= a.cut) && *seq < a.lowest() + WINDOW)
                    })
                    .map(|(claim, &(_, size))| (claim.clone(), size))
                    .collect();
                ready
                    .into_iter()
                    .find(|(claim, size)| waiting || g.buckets.entry((claim.0.clone(), claim.1)).or_default().take(*size, 2.0, now))
                    .map(|(claim, _)| claim)
            };
            let Some(claim) = next_claim else { return Ok(()) };
            if let Some((_, ciphertext)) = st.take_unopened(gid, &claim)? {
                self.open_one(st, gid, ciphertext)?;
            }
        }
    }

    /// Opens the SQLite-persisted unopened ciphertexts of epoch `<= epoch` that are within the window, and drops the
    /// rest if `going` is true (as its keys are about to be evicted).
    pub(crate) fn open_all(&self, st: &mut State, gid: &[u8], epoch: u64, going: bool) -> Result<()> {
        let claims: Vec<_> = st
            .group(gid)?
            .unopened_meta
            .iter()
            .filter(|&(_, &(sealed, _))| sealed <= epoch)
            .map(|(claim, _)| claim.clone())
            .collect();
        for claim in claims {
            let (obsolete, within) = match st.group(gid)?.author(&claim.0.0, claim.1) {
                None => (true, false),
                Some(a) if claim.2 <= a.baseline || (a.ended && claim.2 > a.cut) => (true, false),
                Some(a) => (false, claim.2 < a.lowest() + WINDOW),
            };
            if obsolete {
                st.drop_unopened(gid, &claim)?;
            } else if within {
                if let Some((_, ciphertext)) = st.take_unopened(gid, &claim)? {
                    self.open_one(st, gid, ciphertext)?;
                }
            } else if going {
                st.drop_unopened(gid, &claim)?;
            }
        }
        Ok(())
    }

    /// Opens a ciphertext and keeps its message, or its newer sealing of a message not kept yet.
    pub(crate) fn open_one(&self, st: &mut State, gid: &[u8], ciphertext: Vec<u8>) -> Result<Option<(Vec<u8>, u64)>> {
        let now = st.tick();
        let me = st.me().to_vec();
        let g = st.groups.get_mut(gid).context("this session is not in that group")?;
        let opened = match g.mls.open(&st.provider, &ciphertext) {
            Ok(opened) => opened,
            Err(error) => {
                tracing::debug!("a held message did not open: {error:#}");
                return Ok(None);
            }
        };
        let h = opened.header;
        let id = opened.id;
        let current_epoch = {
            let g = st.group(gid)?;
            let Some(author) = g.author(&h.author.0, h.joined) else {
                return Ok(None);
            };
            if h.seq <= author.baseline || (author.ended && h.seq > author.cut) {
                return Ok(None);
            }
            g.mls.epoch()
        };
        st.group_mut(gid)?.note_seen(&me, &h.author.0, now);

        match st.id_at(gid, &h.author.0, h.joined, h.seq)? {
            Some(held) if held.0 == id => {
                let mut record = st.record(gid, &id)?.context("a held message without its record")?;
                let author = st.group_mut(gid)?.author_mut(&h.author.0, h.joined).context("an author")?;
                if h.seq <= author.cut || record.sealing.as_ref().is_some_and(|(sealed, _)| *sealed >= opened.epoch) {
                    return Ok(None);
                }
                author.sealed.insert(h.seq, opened.epoch);
                author.servable.insert(h.seq);
                record.sealing = Some((opened.epoch, Bytes(ciphertext.clone())));
                st.store(gid, &record)?;
                // Anti-storm Rule 1: mark summary_dirty ONLY for author != me sealed in current_epoch above cut.
                if h.author.0 != me && opened.epoch == current_epoch {
                    st.maybe_mark_summary_dirty(gid, now)?;
                }
                if st.group(gid)?.rec.leaves.iter().any(|(key, joined, _, _)| *key == h.author && *joined == h.joined) {
                    self.work.send(Work::Duties(gid.to_vec())).ok();
                }
                return Ok(Some((ciphertext, h.epoch)));
            }
            Some(_) => {
                st.warn(Some(gid), format!("{} sent two held messages as its seq {}: this session keeps the first", crate::fp(&h.author.0), h.seq));
                return Ok(None);
            }
            None => {}
        }
        if h.seq > 1
            && let Some(prev) = st.id_at(gid, &h.author.0, h.joined, h.seq - 1)?
            && Some(&prev) != h.prev.as_ref().map(|(id, _)| id)
        {
            st.warn(Some(gid), format!("{} sent a held message whose prev is not its seq {}: this session keeps the first", crate::fp(&h.author.0), h.seq - 1));
            return Ok(None);
        }
        let (sweep_gen, mark_dirty, already_delivered) = {
            let g = st.group_mut(gid)?;
            let own = g.mls.joined(&me).context("a member of its group")?;
            if let Some((_, sent)) = &h.prev
                && *sent < own
            {
                g.before(&h.author.0, h.joined, h.seq - 1);
            }
            g.learn(&h.author.0, h.joined, h.seq.saturating_sub(1));
            for dep in g.deps(&h) {
                g.learn(&dep.key.0, dep.joined, dep.seq);
            }
            let author = g.author_mut(&h.author.0, h.joined).context("an author")?;
            let already_delivered = author.delivered.contains(h.seq);
            author.held.insert(h.seq);
            author.known = author.known.max(h.seq);
            author.servable.insert(h.seq);
            let above_cut = h.seq > author.cut;
            if above_cut {
                author.sealed.insert(h.seq, opened.epoch);
            }
            (g.sweep_gen, h.author.0 != me && above_cut, already_delivered)
        };
        let delivered = already_delivered.then(|| Delivered {
            index: 0,
            at: 0,
            sender: st.member_by_key(gid, &h.author.0),
            missing: Vec::new(),
            late: false,
        });
        let record = Record {
            id: Bytes(id.to_vec()),
            header: h,
            plaintext: None,
            sealing: Some((opened.epoch, Bytes(ciphertext.clone()))),
            opened: now,
            opened_sweep_gen: sweep_gen,
            released: false,
            delivered,
        };
        st.store(gid, &record)?;
        if mark_dirty {
            st.maybe_mark_summary_dirty(gid, now)?;
        }
        if !already_delivered {
            self.control(st, gid, &record.header)?;
        }
        Ok(Some((ciphertext, record.header.epoch)))
    }

    /// Acts on one of the core's payloads as it opens, or as this session sends it.
    pub(crate) fn control(&self, st: &mut State, gid: &[u8], h: &Header) -> Result<()> {
        if !Control::TYPES.contains(&type_of(&h.payload)) {
            return Ok(());
        }
        let Ok(control) = serde_json::from_value(h.payload.clone()) else { return Ok(()) };
        let me = st.me().to_vec();
        match control {
            Control::Leave { sig } => {
                let g = st.group_mut(gid)?;
                if sig.0.len() == 64 && g.mls.left(&h.author.0, &sig.0) {
                    g.rec.leaves.retain(|(by, joined, _, _)| *by != h.author || *joined != h.joined);
                    g.rec.leaves.push((h.author.clone(), h.joined, h.seq, sig));
                    self.work.send(Work::Duties(gid.to_vec())).ok();
                }
            }
            Control::Invite { hash, expires } => {
                let max_expires = lmk_proto::clock::corrected().saturating_add(MAX_INVITE_VALID);
                if hash.0.len() != 32 || expires > max_expires {
                    return Ok(());
                }
                let rec = &mut st.group_mut(gid)?.rec;
                if rec.invites.iter().any(|rule| rule.hash == hash && rule.by == h.author && rule.joined == h.joined) {
                    return Ok(());
                }
                let author_rules = rec
                    .invites
                    .iter()
                    .filter(|rule| rule.by == h.author && rule.joined == h.joined)
                    .count();
                if author_rules >= MAX_INVITES_PER_AUTHOR {
                    return Ok(());
                }
                rec.invites.push(Rule { hash, expires, by: h.author.clone(), joined: h.joined, to: None });
            }
            Control::Lost { lost } if h.author.0 != me => {
                let mut messages = Vec::new();
                for lost in lost.iter().filter(|lost| lost.key.0 == me) {
                    let Some(last) = st.group(gid)?.author(&me, lost.joined).map(|a| a.last().max(a.cut)) else { continue };
                    let seqs: Vec<u64> = lost.seqs.intersection(&Ranges::range(1, last)).iter().collect();
                    let mut ids = Vec::new();
                    for &seq in &seqs {
                        let Some(id) = st.id_at(gid, &me, lost.joined, seq)? else { continue };
                        if !st.record(gid, &id.0)?.is_some_and(|record| Control::TYPES.contains(&type_of(&record.header.payload))) {
                            ids.push(id);
                        }
                    }
                    if !seqs.is_empty() {
                        messages.push(LostOf { from: st.member_by_key(gid, &me), joined: lost.joined, seqs, ids });
                    }
                }
                if !messages.is_empty() {
                    let member = st.member_by_key(gid, &h.author.0);
                    st.events.push(Event::Lost(Lost { group: Bytes(gid.to_vec()), member, messages }));
                }
            }
            Control::Lost { .. } | Control::Present => {}
        }
        Ok(())
    }

    /// Delivers every held message whose requirements are resolved, each membership's in seq order.
    pub(crate) fn deliver_ready(&self, st: &mut State, gid: &[u8]) -> Result<()> {
        loop {
            let g = st.group(gid)?;
            let mut ready = None;
            for author in &g.rec.authors {
                let Some(seq) = author.held.difference(&author.delivered).first() else { continue };
                if !author.through(seq - 1) {
                    continue;
                }
                let record = st.record_at(gid, &author.key.0, author.joined, seq)?.context("a held message without its record")?;
                let reach = |dep: &lmk_proto::held::Ref, a: &Author| if record.released { dep.seq.min(a.evidence()) } else { dep.seq };
                let met = |dep: &lmk_proto::held::Ref| g.author(&dep.key.0, dep.joined).is_none_or(|a| a.through(reach(dep, a)));
                if g.deps(&record.header).all(met) {
                    ready = Some(record);
                    break;
                }
            }
            let Some(record) = ready else { break };
            self.deliver(st, gid, record)?;
        }
        st.save(gid)
    }

    /// Delivers a held message: its index, what its requirements reached that was given up, and an event for the client
    /// unless it is the core's or this session's own.
    pub(crate) fn deliver(&self, st: &mut State, gid: &[u8], mut record: Record) -> Result<()> {
        let now = st.tick();
        let h = record.header.clone();
        let me = st.me().to_vec();
        let mut requirements: Vec<(Bytes, u64, u64)> = st.group(gid)?.deps(&h).map(|dep| (dep.key.clone(), dep.joined, dep.seq)).collect();
        if h.seq > 1 {
            requirements.push((h.author.clone(), h.joined, h.seq - 1));
        }
        let sender = st.member_by_key(gid, &h.author.0);
        let shown = !Control::TYPES.contains(&type_of(&h.payload)) && h.author.0 != me;
        let g = st.group_mut(gid)?;
        let mut missing = Vec::new();
        for (key, joined, seq) in requirements.iter().filter(|_| shown) {
            if let Some(author) = g.author_mut(&key.0, *joined) {
                let given_up = author.given_up.through(*seq).difference(&author.reported);
                author.reported = author.reported.union(&given_up);
                missing.extend(author.seqs(&given_up));
            }
        }
        let author = g.author_mut(&h.author.0, h.joined).context("an author")?;
        let late = author.given_up.contains(h.seq);
        author.delivered.insert(h.seq);
        if type_of(&h.payload) != "present" && !std::mem::replace(&mut g.rec.stirred, true) {
            self.work.send(Work::Duties(gid.to_vec())).ok();
        }
        g.rec.index += 1;
        let index = g.rec.index;
        record.delivered = Some(Delivered { index, at: now, sender, missing, late });
        put(&st.provider, &delivered_key(gid, index), &record.id)?;
        st.store(gid, &record)?;
        if shown && let Some(message) = record.message(gid) {
            st.events.push(Event::Message(message));
        }
        Ok(())
    }

    /// Sweep-gated `give_up()`: never gives up while `0` healthy carrier servers; requires a full pull sweep across all
    /// non-`Open` servers (`>= 1` healthy) that started strictly AFTER `record.opened` (`g.sweep_gen > 0
    /// && g.sweep_gen != record.opened_sweep_gen && g.last_sweep_started_at > record.opened`) plus `waited >= HOLD_OFF`
    /// (`2 s`, or `GIVE_UP` `30 s` when degraded).
    pub(crate) fn give_up(&self, st: &mut State, gid: &[u8]) -> Result<()> {
        if !st.at_head(gid) {
            return Ok(());
        }
        let now = st.tick();
        let g = st.group(gid)?;
        if g.active_healthy_servers == 0 {
            return Ok(());
        }
        let (mut giving, mut cycles, mut releasing, mut settled) = (Vec::new(), Vec::new(), Vec::new(), true);
        for author in &g.rec.authors {
            let Some(seq) = author.held.difference(&author.delivered).first() else { continue };
            let Some(record) = st.record_at(gid, &author.key.0, author.joined, seq)? else { continue };
            let waited = now.saturating_sub(record.opened);
            let swept = g.sweep_gen > 0 && g.sweep_gen != record.opened_sweep_gen && g.last_sweep_started_at > record.opened;
            settled &= swept && waited >= GIVE_UP;
            if waited < HOLD_OFF {
                continue;
            }
            let ready_to_give_up = if g.carrier_degraded {
                swept && waited >= GIVE_UP
            } else {
                swept && waited >= HOLD_OFF
            };
            let mut requirements: Vec<(Bytes, u64, u64)> = g.deps(&record.header).map(|dep| (dep.key.clone(), dep.joined, dep.seq)).collect();
            requirements.push((author.key.clone(), author.joined, seq - 1));
            for (key, joined, seq) in requirements {
                let Some(required) = g.author(&key.0, joined) else { continue };
                if seq > required.evidence() && swept && waited >= GIVE_UP && !record.released && !releasing.contains(&record.id) {
                    releasing.push(record.id.clone());
                }
                let unopened: Ranges = g
                    .unopened_meta
                    .keys()
                    .filter(|(k, j, s)| *k == key && *j == joined && (waited < GIVE_UP || *s < required.lowest() + WINDOW))
                    .map(|(_, _, s)| *s)
                    .collect();
                let lacking = Ranges::range(1, seq.min(required.evidence())).difference(&required.resolved()).difference(&unopened);
                let (pending, unheld) = (lacking.intersection(&required.held), lacking.difference(&required.held));
                if !unheld.is_empty() && ready_to_give_up {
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
            let author = g.author_mut(&key.0, joined).unwrap();
            author.given_up = author.given_up.union(&lacking);
        }
        self.deliver_ready(st, gid)
    }
}

fn remember(seen: &mut std::collections::VecDeque<[u8; 32]>, hash: [u8; 32]) {
    if seen.len() >= SEEN {
        seen.pop_front();
    }
    seen.push_back(hash);
}
