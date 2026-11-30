//! One member's session over lmk-core, lmk-carrier and lmk-membership: its groups and their logs of commits, its held
//! messages, and the invites it shares and the joiners it admits. Held messages travel through blind HTTPS
//! Store-and-Forward carriers and are delivered in causal order; commits keep them, by their cuts, advancing only on
//! cryptographically verified peer summaries. A chat sees a group's content as its held messages are delivered, and
//! nothing of the rest; the core reads only its own payloads (`Control`). It stores everything in one SQLite database
//! (the core's `SqliteProvider`), one transaction per step (`Step`): nothing a step produces leaves the node before its
//! transaction commits.

mod admission;
mod api;
pub mod carrier;
mod directory;
mod duties;
mod groups;
mod held;
mod logs;
mod polling;
mod reading;
mod sending;
mod tasks;

#[cfg(test)]
pub(crate) mod test_support;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex, MutexGuard};

use anyhow::{Context, Result};
use lmk_core::group::{self as core, Group, Session};
use lmk_core::provider::{ReleaseError, Savepoint, SqliteProvider};
use lmk_membership::client::{Post, Resolve};
use lmk_proto::Bytes;
use lmk_proto::group::Device;
use lmk_proto::head::Head;
use lmk_proto::peer::{Seqs, Signed};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use carrier::{
    CarrierManager, CarrierOp, CarrierSummary, EpochCarrier, INTRO_VERIFY_PER_MIN, SUMMARY_VERIFY_PER_MIN,
    SavedInviteSk, SlidingWindowLimiter,
};
use held::{Author, AuthorEpochQuota};

pub use carrier::{CarrierFactory, Heard, http_carriers};
pub use lmk_carrier;
pub use lmk_core;
pub use lmk_proto::clock::now;
pub use tasks::{create, groups, leaves};

/// How long after a member was last seen it counts as recent (2 hours, in milliseconds).
pub const RECENT: u64 = 7_200_000;
/// How long an invite is valid, in milliseconds.
pub const INVITE_VALID: u64 = 10 * 60 * 1000;

#[derive(Clone)]
pub struct Config {
    /// The domain of this session's own membership service, which sets its clock.
    pub home: String,
    /// Posts to a membership service's routes, as the shell does over https.
    pub post: Post,
    /// Resolves a membership service's domain to its directory (for `Carrier::Directory` URLs).
    pub resolve: Resolve,
    /// Builds an `EnvelopeCarrier` handle for a canonical carrier base URL.
    pub carriers: CarrierFactory,
    /// The key of the device it runs on: its leaf carries the device's certificate of it.
    pub device: ed25519_dalek::SigningKey,
}

/// When a member was last passively seen, in milliseconds since the epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen {
    pub at: u64,
    pub connected: bool,
}

/// A group member, from its leaf.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    /// The session key: the MLS signature key.
    pub key: Bytes,
    /// The device that certified it, as its leaf names it.
    pub device: Option<Device>,
}

impl From<&core::Member> for Member {
    fn from(member: &core::Member) -> Self {
        Member {
            key: Bytes(member.key.clone()),
            device: member.leaf.device.clone(),
        }
    }
}

/// A held message of the group as this session delivered it: a chat message, or one of the core's.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Message {
    pub id: Bytes,
    pub group: Bytes,
    /// Its place in this session's delivery order of the group.
    pub index: u64,
    /// When it was delivered here, in milliseconds since the Unix epoch.
    pub at: u64,
    pub sender: Member,
    /// Its author's membership began in epoch `joined`; it is that membership's `seq`th held message.
    pub joined: u64,
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to: Option<Bytes>,
    pub payload: Value,
    /// The seqs its requirements reached that this session gave up on, each named once.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing: Vec<Seqs>,
    /// Messages that needed it were delivered without it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub late: bool,
}

/// A member's signed leave of its membership (`Group::leave`), by which any member removes it: kept on its machine for
/// the machine's sessions in the group to hand their nodes (`Node::take_leaves`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Leave {
    pub group: Bytes,
    /// The member's session key, and the epoch its membership began in.
    pub key: Bytes,
    pub joined: u64,
    pub sig: Bytes,
}

/// Held messages a member can no longer have, as this session found its own or a member's summary told them.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Lost {
    pub group: Bytes,
    pub member: Member,
    pub messages: Vec<LostOf>,
}

/// Seqs of one author's membership lost, with the ids this session knows: only of its own chat messages, told by others.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LostOf {
    pub from: Member,
    pub joined: u64,
    pub seqs: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ids: Vec<Bytes>,
}

/// Why `send` refused a held message: nothing of it was kept.
#[derive(Debug, thiserror::Error)]
pub enum SendError {
    #[error("rate: more held messages than members take for now; wait a little")]
    Rate,
    #[error("size: {0}")]
    Size(String),
    #[error("let go: the membership service let the group's log go; this session leaves the group")]
    LetGo,
    #[error("pinned: {0}")]
    Pinned(String),
    #[error("unverified: {0}")]
    Unverified(String),
}

#[derive(Debug)]
pub enum Event {
    Joined {
        group: Bytes,
        member: Member,
        by: Member,
    },
    Left {
        group: Bytes,
        member: Member,
        by: Member,
    },
    /// This session was removed, by `by` as it applied the commit, or else with no `by`: by a commit it applied but could
    /// not forget the group at, as it starts again; left the only member of a group it asked to leave; or away past its
    /// log's retention. The group is gone from it, with its chat messages no cut kept: `not_kept`, by id. Away past its
    /// log's retention, it signed its `leave`, by which its machine's other sessions in the group remove it.
    Removed {
        group: Bytes,
        by: Option<Member>,
        not_kept: Vec<Bytes>,
        leave: Option<Leave>,
        parent: Option<Bytes>,
    },
    /// A held payload, delivered, in causal order; never one of this session's own.
    Message(Message),
    /// Losses: this session's own, and those members' summaries tell, each seq once.
    Lost(Lost),
    Warning {
        group: Option<Bytes>,
        text: String,
    },
}

impl Event {
    /// The group an event concerns, if one.
    pub fn group(&self) -> Option<&Bytes> {
        match self {
            Event::Joined { group, .. } | Event::Left { group, .. } | Event::Removed { group, .. } => Some(group),
            Event::Message(message) => Some(&message.group),
            Event::Lost(lost) => Some(&lost.group),
            Event::Warning { group, .. } => group.as_ref(),
        }
    }
}

/// A group's own record, beside its MLS state and its log.
#[derive(Default, Serialize, Deserialize)]
struct Rec {
    /// The last position of its logs read and judged, counted from where this session started.
    position: u64,
    /// Its current log, by reference: its epoch's, which every commit moves on from; and the position the log starts
    /// after.
    log: Bytes,
    base: u64,
    /// The epoch this session's own last commit moved the group to.
    committed: u64,
    /// The invites shared with the group, one per inviter's membership and hash, kept for H after they expire.
    invites: Vec<Rule>,
    /// The `leave`s opened, and the leaves taken from outside (`Node::take_leaves`) at seq 0, which every cut keeps: each
    /// one's membership, its seq, and the member's leave (`Group::leave`).
    leaves: Vec<(Bytes, u64, u64, Bytes)>,
    /// This session asked to leave: it is in the group until a member removes it.
    leaving: bool,
    /// When this session's leaf was last updated, in milliseconds.
    updated: u64,
    /// The signed intros of the current memberships, this session's own included.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    intros: Vec<Signed>,
    /// The group delivered a message or changed its members since this session's leaf was last updated: an update is
    /// due once T passed.
    stirred: bool,
    /// The latest epoch this session's own commit or message showed it in, and when it last did: while it is behind, a
    /// `present` is due `PRESENT` after that.
    present: u64,
    presented: u64,
    /// The seqs this session lost and has not told the group of yet.
    lost: Vec<Seqs>,
    /// The memberships this session knows of in the group: the current ones, and those ended within H.
    authors: Vec<Author>,
    /// The messages of others its client showed that no other it showed since depends on, directly: the deps of its
    /// next message.
    frontier: Vec<lmk_proto::held::Ref>,
    /// The last delivery index given, and the first one whose message is still kept.
    index: u64,
    first: u64,
    /// What the last commit applied kept above this session's baselines, held before the next one applies.
    keep: Vec<Seqs>,
    /// This session's summary: its last version, and when it was signed.
    version: u64,
    signed: u64,
    /// Anti-storm Summary publication tracking: epoch, digests of `other_uncut_sealed` and `other_uncut_held`, timestamp, and flag.
    #[serde(default)]
    summary_pub_epoch: u64,
    #[serde(default)]
    summary_pub_digest: [u8; 32],
    #[serde(default)]
    summary_pub_held_digest: [u8; 32],
    #[serde(default)]
    summary_pub_at: u64,
    #[serde(default)]
    summary_published: bool,
    /// Passive `last_seen` timestamps per member session key (updated from verified Summary, opened HeldInline, Intro, and Commit `by`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    last_seen: BTreeMap<Bytes, u64>,
    /// The epochs whose ending commits are saved, with when they applied.
    commits: Vec<(u64, u64)>,
    /// Legacy v0.27.7 field kept for backwards-compatible `Rec` serialization.
    #[serde(default)]
    resealed: u64,
    /// Persisted cursor `seq` for paced background refresh rotation of own unheld messages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    refresh: Option<u64>,
    /// Durable per-epoch own sealing and refresh budget counters (reset on epoch advance).
    #[serde(default)]
    refresh_epoch: u64,
    #[serde(default)]
    refresh_count: u32,
    #[serde(default)]
    refresh_bytes: u64,
    #[serde(default)]
    epoch_seal_count: u32,
    /// The epoch this session joined in.
    since: u64,
    /// When this session created or joined the group, in milliseconds.
    #[serde(default)]
    created: u64,
    /// Timestamp (ms) when the previous epoch ended (recorded from its ending log head time), for TTL skip on `EvictPull`.
    #[serde(default)]
    prev_epoch_ended_at: u64,
    /// Pending `EpochMoved` hint persisted in `reading.rs::apply()` when `applied.own`, cleared once uploaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending_epoch_moved: Option<(u64, Head)>,
}

impl Rec {
    /// Resets durable per-epoch own sealing and refresh counters whenever the group moves to a new epoch.
    /// On a mid-epoch upgrade from `0.27.7` (`refresh_epoch == 0` while `epoch > 0`), seeds `epoch_seal_count`
    /// with `own_epoch_seals` so the 900-seal budget accounts for seals already produced in `epoch`.
    pub(crate) fn sync_epoch_budgets(&mut self, epoch: u64, own_epoch_seals: u32) {
        if self.refresh_epoch != epoch {
            let upgrade_init = self.refresh_epoch == 0 && epoch > 0;
            self.refresh_epoch = epoch;
            self.refresh_count = 0;
            self.refresh_bytes = 0;
            self.epoch_seal_count = if upgrade_init { own_epoch_seals } else { 0 };
        }
    }
}

/// An invite, as its inviter shared it with the group, or kept for one member.
#[derive(Clone, Serialize, Deserialize)]
struct Rule {
    /// Its hash (`Invited::hash`).
    hash: Bytes,
    expires: u64,
    /// The inviter's session key.
    by: Bytes,
    /// The epoch the inviter's membership began in, which the invite dies with.
    joined: u64,
    /// The only session key it admits, when made for one member.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    to: Option<Bytes>,
}

/// H, in milliseconds.
fn days(days: u32) -> u64 {
    days as u64 * 24 * 3600 * 1000
}

pub(crate) struct G {
    pub(crate) mls: Group,
    pub(crate) rec: Rec,
    /// Persisted S&F carrier keys retained ONLY for `{e-1, e}`.
    pub(crate) epochs: BTreeMap<u64, EpochCarrier>,
    /// Persisted verified summaries from other current members: `(member_key, joined) -> CarrierSummary`.
    pub(crate) summaries: BTreeMap<(Bytes, u64), CarrierSummary>,
    /// Per-(member, joined) recent Summary verification timestamps (60 s sliding window, capped at 20/min).
    pub(crate) summary_verify_times: SlidingWindowLimiter<(Bytes, u64)>,
    /// Per-(member, joined) recent Intro verification timestamps (60 s sliding window, capped at 20/min).
    pub(crate) intro_verify_times: SlidingWindowLimiter<(Bytes, u64)>,
    /// Metadata for SQLite-persisted unopened ciphertexts: `(author, joined, seq) -> (sealed_epoch, len)`.
    pub(crate) unopened_meta: BTreeMap<(Bytes, u64, u64), (u64, usize)>,
    /// Per-(author, joined, epoch) non-`keep` flood & bad-sig quotas.
    pub(crate) epoch_quotas: HashMap<(Bytes, u64, u64), AuthorEpochQuota>,
    /// The flood buckets of the group's memberships, and this session's own.
    pub(crate) buckets: BTreeMap<(Bytes, u64), held::Bucket>,
    pub(crate) sending: held::Bucket,
    /// The hashes of ciphertexts taken lately.
    pub(crate) seen: VecDeque<[u8; 32]>,
    /// `EvictPull` gate, drained epochs/URLs, and shared offline catch-up wait bound.
    pub(crate) evict: reading::Evict,
    /// Full-pull sweep generation across all non-Open servers (`>= 1` healthy).
    pub(crate) sweep_gen: u64,
    /// Timestamp when the most recent completed full pull sweep started.
    pub(crate) last_sweep_started_at: u64,
    /// Number of healthy carrier URLs observed on the most recent pull/sweep.
    pub(crate) active_healthy_servers: usize,
    /// Whether any carrier URL for this group is currently in `Open` circuit state.
    pub(crate) carrier_degraded: bool,
    /// Debounced `Summary` outbox lane (anti-storm Rules 1-3).
    pub(crate) summary: carrier::SummaryLane,
    /// Coalesced own `Intro` outbox lane.
    pub(crate) intro: carrier::IntroLane,
    /// Pending `EpochMoved` hint outbox lane.
    pub(crate) epoch_moved: carrier::OutboxLane,
    /// Own unheld refresh ladder backoff state (`5m -> 30m -> 2h -> 12h`, `±15%` jitter).
    pub(crate) reupload: carrier::Backoff,
    /// Paced background refresh rotation runtime state (`<= 1 / 2 s`; durable budgets live on `Rec`).
    pub(crate) refresh_active: bool,
    pub(crate) refresh_next_at: Option<u64>,
    pub(crate) refresh_next_seq: u64,
    pub(crate) refresh_stop_seq: Option<u64>,
    pub(crate) refresh_end_seq: u64,
    /// `(epoch, tip_seq)` last uploaded in this process by `reseal_tip_for` (cleared on restart/wipe/recovery).
    pub(crate) tip_uploaded: Option<(u64, u64)>,
    /// Whether `reseal_tip` should re-check for a new or un-uploaded R1-held cut tip.
    pub(crate) tip_dirty: bool,
    /// Per-URL cooldown timestamps for `Open -> Closed` recovery refreshes (`>= 5m`) and wipe refreshes (`>= 30s`).
    pub(crate) last_recovery_reupload_at: HashMap<String, u64>,
    pub(crate) last_wipe_reupload_at: HashMap<String, u64>,
    /// Next scheduled unbatched `/heads` safety check timestamp (ms).
    pub(crate) next_heads_check_at: u64,
}

impl G {
    fn new(mls: Group, rec: Rec) -> Self {
        G {
            mls,
            rec,
            epochs: BTreeMap::new(),
            summaries: BTreeMap::new(),
            summary_verify_times: SlidingWindowLimiter::new(60_000, SUMMARY_VERIFY_PER_MIN),
            intro_verify_times: SlidingWindowLimiter::new(60_000, INTRO_VERIFY_PER_MIN),
            unopened_meta: BTreeMap::new(),
            epoch_quotas: HashMap::new(),
            buckets: BTreeMap::new(),
            sending: held::Bucket::default(),
            seen: VecDeque::new(),
            evict: reading::Evict::default(),
            sweep_gen: 0,
            last_sweep_started_at: 0,
            active_healthy_servers: 1,
            carrier_degraded: false,
            // Rule 3: State::open() and G::new() NEVER set summary dirty.
            summary: carrier::SummaryLane::default(),
            intro: carrier::IntroLane::default(),
            epoch_moved: carrier::OutboxLane::default(),
            reupload: carrier::Backoff::default(),
            refresh_active: false,
            refresh_next_at: None,
            refresh_next_seq: 0,
            refresh_stop_seq: None,
            refresh_end_seq: 0,
            tip_uploaded: None,
            tip_dirty: true,
            last_recovery_reupload_at: HashMap::new(),
            last_wipe_reupload_at: HashMap::new(),
            next_heads_check_at: 0,
        }
    }

    /// The seq of the `leave` of the current membership of the member with key `key`, if it asked to leave, and the leave
    /// it carries.
    fn left(&self, key: &[u8]) -> Option<(u64, &Bytes)> {
        let joined = self.mls.joined(key)?;
        self.rec.leaves.iter().find(|(by, at, _, _)| by.0 == key && *at == joined).map(|(_, _, seq, sig)| (*seq, sig))
    }

    /// Updates passive `last_seen` for `member_key` (ignoring our own session key).
    pub(crate) fn note_seen(&mut self, me: &[u8], member_key: &[u8], at: u64) {
        if member_key == me {
            return;
        }
        let key = Bytes(member_key.to_vec());
        let entry = self.rec.last_seen.entry(key).or_insert(0);
        *entry = (*entry).max(at);
    }

    /// Detaches `mls` while preserving every other runtime field (`rec`, `epochs`, `summaries`, `buckets`, `evict`,
    /// outbox lanes, etc.) so a savepoint rollback can reattach a reloaded `Group` without losing any in-memory state.
    pub(crate) fn take_mls(self) -> (Group, impl FnOnce(Group) -> G) {
        let G {
            mls,
            rec,
            epochs,
            summaries,
            summary_verify_times,
            intro_verify_times,
            unopened_meta,
            epoch_quotas,
            buckets,
            sending,
            seen,
            evict,
            sweep_gen,
            last_sweep_started_at,
            active_healthy_servers,
            carrier_degraded,
            summary,
            intro,
            epoch_moved,
            reupload,
            refresh_active,
            refresh_next_at,
            refresh_next_seq,
            refresh_stop_seq,
            refresh_end_seq,
            tip_uploaded,
            tip_dirty,
            last_recovery_reupload_at,
            last_wipe_reupload_at,
            next_heads_check_at,
        } = self;
        (mls, move |mls| G {
            mls,
            rec,
            epochs,
            summaries,
            summary_verify_times,
            intro_verify_times,
            unopened_meta,
            epoch_quotas,
            buckets,
            sending,
            seen,
            evict,
            sweep_gen,
            last_sweep_started_at,
            active_healthy_servers,
            carrier_degraded,
            summary,
            intro,
            epoch_moved,
            reupload,
            refresh_active,
            refresh_next_at,
            refresh_next_seq,
            refresh_stop_seq,
            refresh_end_seq,
            tip_uploaded,
            tip_dirty,
            last_recovery_reupload_at,
            last_wipe_reupload_at,
            next_heads_check_at,
        })
    }
    /// Syncs durable per-epoch own sealing and refresh budgets with `self.mls.epoch()`, initializing
    /// `epoch_seal_count` from own un-cut records already sealed in `epoch` on a mid-epoch `0.27.7 -> 0.27.8` upgrade.
    pub(crate) fn sync_epoch_budgets(&mut self, me: &[u8]) {
        let epoch = self.mls.epoch();
        if self.rec.refresh_epoch != epoch {
            let own_epoch_seals = if self.rec.refresh_epoch == 0 && epoch > 0 {
                self.current(me)
                    .map(|a| a.sealed.iter().filter(|&(&s, &e)| s > a.cut && e == epoch).count() as u32)
                    .unwrap_or(0)
            } else {
                0
            };
            self.rec.sync_epoch_budgets(epoch, own_epoch_seals);
        }
    }
}

pub(crate) struct State {
    pub(crate) provider: SqliteProvider,
    /// Carrier operations produced by the current step, dispatched once SQLite commits.
    pub(crate) carrier_out: Vec<CarrierOp>,
    /// The current step deleted what should leave no copy: scrub once it commits.
    pub(crate) scrub: bool,
    /// What the current step tells the session, sent once it commits.
    pub(crate) events: Vec<Event>,
    pub(crate) session: Session,
    pub(crate) groups: BTreeMap<Vec<u8>, G>,
    /// The logs this session follows, by id.
    pub(crate) logs: BTreeMap<Vec<u8>, logs::Log>,
    /// Cached `Directory.carriers` per membership domain (for `Carrier::Directory`).
    pub(crate) dir_carriers: HashMap<String, Vec<String>>,
    /// Inviter-only local invite secret keys: `(gid, invite_hash) -> SavedInviteSk`.
    pub(crate) invite_sks: BTreeMap<(Vec<u8>, [u8; 32]), SavedInviteSk>,
    /// Active durable join attempts persisted at `node/joining/<sha256(secret)>`.
    pub(crate) pending_joins: BTreeMap<[u8; 32], admission::PendingJoin>,
    /// In-process retry tracking for committed `node/admitting/<gid>/<epoch>` responses.
    pub(crate) admitting_retry: HashMap<(Vec<u8>, u64), carrier::OutboxLane>,
    /// In-process retry tracking for unexpired `node/joining/<secret_hash>` requests.
    pub(crate) joining_retry: HashMap<[u8; 32], carrier::OutboxLane>,
    /// The current step is the poll's own: its end wakes no poll.
    pub(crate) quiet: bool,
    /// The latest time a step saw, in milliseconds.
    pub(crate) time: u64,
}

/// Read-only view of state: holds the state mutex without opening a SQLite write transaction, flushing outbox,
/// or waking `polling()`.
pub(crate) struct ReadStep<'a> {
    guard: MutexGuard<'a, State>,
}

impl Deref for ReadStep<'_> {
    type Target = State;

    fn deref(&self) -> &State {
        &self.guard
    }
}

/// One step: the state, locked, with a transaction open on its storage; committed when the step ends, and only then
/// what it produced goes out.
pub(crate) struct Step<'a> {
    guard: MutexGuard<'a, State>,
    inner: &'a Inner,
}

impl Deref for Step<'_> {
    type Target = State;

    fn deref(&self) -> &State {
        &self.guard
    }
}

impl DerefMut for Step<'_> {
    fn deref_mut(&mut self) -> &mut State {
        &mut self.guard
    }
}

impl Drop for Step<'_> {
    fn drop(&mut self) {
        // Nothing a step produced may leave unless it committed, and its state in memory no longer matches storage.
        if let Err(error) = self.guard.provider.commit() {
            tracing::error!("committing a step: {error:#}; stopping");
            std::process::abort();
        }
        if std::mem::take(&mut self.guard.scrub)
            && let Err(error) = self.guard.provider.scrub()
        {
            self.guard.warn(None, format!("{error:#}"));
        }
        let events = std::mem::take(&mut self.guard.events);
        let ops = std::mem::take(&mut self.guard.carrier_out);
        if !ops.is_empty() || !events.is_empty() {
            self.inner.outbox.send((ops, events)).ok();
        }
        if !std::mem::take(&mut self.guard.quiet) {
            self.inner.poke.notify_one();
        }
    }
}

pub(crate) enum Work {
    /// A group's duties to run.
    Duties(Vec<u8>),
    /// A group this session is out of, by no one's commit.
    Gone(Vec<u8>),
}

/// A log, and the lengths and hashes of two heads of it that contradict each other.
type Contradicted = (Vec<u8>, [(u64, Vec<u8>); 2]);

/// In-flight join request dedup key: `(gid, invite_hash, joiner_eph_pk)`.
pub(crate) type AdmittingInflightKey = (Vec<u8>, [u8; 32], [u8; 32]);
/// Per-`(gid, invite_hash)` sliding-window rate limiter.
pub(crate) type InviteRateLimiter = SlidingWindowLimiter<(Vec<u8>, [u8; 32])>;

pub(crate) struct Inner {
    pub(crate) state: Mutex<State>,
    pub(crate) carrier: Arc<CarrierManager>,
    pub(crate) clients: logs::Clients,
    pub(crate) resolve: Resolve,
    pub(crate) events: mpsc::UnboundedSender<Event>,
    pub(crate) work: mpsc::UnboundedSender<Work>,
    /// Carrier ops and client events from steps, in order.
    pub(crate) outbox: mpsc::UnboundedSender<(Vec<CarrierOp>, Vec<Event>)>,
    /// Each group's commit lock, held while one of its commits is built, posted and read back.
    pub(crate) committing: Mutex<HashMap<Vec<u8>, Arc<tokio::sync::Mutex<()>>>>,
    /// Woken whenever a group's log is read further, for commits waiting to reach its head.
    pub(crate) advanced: tokio::sync::Notify,
    /// Woken whenever a peer's summary is heard.
    pub(crate) heard: tokio::sync::Notify,
    /// Woken whenever a pending join completes or receives an authenticated refusal.
    pub(crate) join_notify: tokio::sync::Notify,
    /// Authenticated join refusal reasons keyed by `sha256(secret)`.
    pub(crate) join_refusals: Mutex<HashMap<[u8; 32], String>>,
    /// In-flight join request dedup set `(gid, invite_hash, joiner_eph_pk)` on admitter side.
    pub(crate) admitting_inflight: Mutex<HashSet<AdmittingInflightKey>>,
    /// Per-`(gid, invite_hash)` sliding-window timestamps for inbound join request throttling.
    pub(crate) join_req_times: Mutex<InviteRateLimiter>,
    /// Per-`(gid, invite_hash)` sliding-window timestamps for outbound `Answer::Refused` PUT throttling.
    pub(crate) join_refusal_times: Mutex<InviteRateLimiter>,
    /// Woken at the end of each step but the poll's own, for the poll.
    pub(crate) poke: tokio::sync::Notify,
    /// The groups whose duties run, each with whether another pass is due once it ends.
    pub(crate) passing: Mutex<HashMap<Vec<u8>, bool>>,
    /// When each group's next timed pass of its duties is due.
    pub(crate) timers: Mutex<HashMap<Vec<u8>, u64>>,
    pub(crate) tasks: Mutex<Vec<JoinHandle<()>>>,
    /// The contradictions reported, each once.
    pub(crate) contradictions: Mutex<HashSet<Contradicted>>,
    /// The warnings given, each once: a service that signs with another key, or that runs another minor.
    pub(crate) warned: Mutex<HashSet<String>>,
}

/// One member's session. Clones share it.
pub struct Node {
    inner: Arc<Inner>,
}

impl Clone for Node {
    fn clone(&self) -> Self {
        Node { inner: self.inner.clone() }
    }
}

pub(crate) fn get<T: DeserializeOwned>(provider: &SqliteProvider, key: &[u8]) -> Result<Option<T>> {
    Ok(provider.get(key)?.map(|bytes| serde_json::from_slice(&bytes)).transpose()?)
}

pub(crate) fn put<T: Serialize>(provider: &SqliteProvider, key: &[u8], value: &T) -> Result<()> {
    provider.put(key, &serde_json::to_vec(value)?)
}

pub(crate) fn rec_key(gid: &[u8]) -> Vec<u8> {
    [b"node/group/".as_slice(), gid].concat()
}

impl State {
    /// This session's key.
    pub(crate) fn me(&self) -> &[u8] {
        self.session.key()
    }

    pub(crate) fn group(&self, gid: &[u8]) -> Result<&G> {
        self.groups.get(gid).context("this session is not in that group")
    }

    pub(crate) fn group_mut(&mut self, gid: &[u8]) -> Result<&mut G> {
        self.groups.get_mut(gid).context("this session is not in that group")
    }

    pub(crate) fn save(&self, gid: &[u8]) -> Result<()> {
        put(&self.provider, &rec_key(gid), &self.group(gid)?.rec)
    }

    pub(crate) fn save_groups(&self) -> Result<()> {
        let gids: Vec<Bytes> = self.groups.keys().map(|gid| Bytes(gid.clone())).collect();
        put(&self.provider, b"node/groups", &gids)
    }

    pub(crate) fn members(&self, gid: &[u8]) -> Result<Vec<Member>> {
        Ok(self.group(gid)?.mls.members().iter().map(Member::from).collect())
    }

    /// A new group's records, its MLS state, its persisted epoch carrier keys, and the log of its epoch.
    /// Its memberships start at their cuts: this session holds nothing of what came before.
    pub(crate) fn add_group(&mut self, mls: Group, mut rec: Rec) -> Result<Vec<u8>> {
        let gid = mls.id().to_vec();
        let base = rec.position;
        (rec.resealed, rec.since) = (mls.epoch(), mls.epoch());
        rec.authors = mls.cut().iter().map(|r| Author::new(r.key.clone(), r.joined, r.seq)).collect();
        self.groups.insert(gid.clone(), G::new(mls, rec));
        self.ensure_epoch_keys(&gid)?;
        self.next_log(&gid, base)?;
        self.present(&gid)?;
        self.save_groups()?;
        self.carrier_out.push(CarrierOp::SyncSubscriptions);
        Ok(gid)
    }

    /// Queues a warning event scoped to the current `Step`, published only after SQLite `COMMIT` in exact order with
    /// the step's other events.
    pub(crate) fn warn(&mut self, gid: Option<&[u8]>, message: String) {
        self.events.push(Event::Warning { group: gid.map(|gid| Bytes(gid.to_vec())), text: message });
    }
}

/// Fail-stop exit when SQLite and in-memory state diverge irreconcilably (matching `Step::drop`).
pub(crate) fn fail_stop(context: &str, error: &dyn std::fmt::Display) -> ! {
    tracing::error!("{context}: {error:#}; stopping");
    std::process::abort();
}

/// Resolves a savepoint (`release` on `Ok`, `rollback` on `Err`), aborting fail-stop if SQLite rollback fails.
///
/// Returns `Ok(val)` when released cleanly, or `Err(err)` ONLY when SQLite has rolled back cleanly — the caller must
/// then reload any mutated in-memory state from SQLite via [`reload_or_abort`].
pub(crate) fn resolve_savepoint<T>(sp: Savepoint<'_>, context: &str, body_res: Result<T>) -> Result<T> {
    match body_res {
        Ok(val) => match sp.release() {
            Ok(()) => Ok(val),
            Err(ReleaseError::RolledBack { release }) => Err(release),
            Err(err @ ReleaseError::RollbackFailed { .. }) => fail_stop(context, &err),
        },
        Err(err) => {
            if let Err(rb_err) = sp.rollback() {
                fail_stop(context, &format!("{err:#}; rollback failed ({rb_err:#})"));
            }
            Err(err)
        }
    }
}

/// Aborts fail-stop if post-rollback reload of in-memory MLS/group state fails so memory and SQLite can never diverge.
pub(crate) fn reload_or_abort(context: &str, res: Result<()>) {
    if let Err(err) = res {
        fail_stop(context, &err);
    }
}

impl Inner {
    pub(crate) fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        let mut tasks = self.tasks.lock().unwrap();
        tasks.retain(|task| !task.is_finished());
        tasks.push(tokio::spawn(task));
    }

    pub(crate) fn warn(&self, group: Option<&[u8]>, text: String) {
        self.events.send(Event::Warning { group: group.map(|gid| Bytes(gid.to_vec())), text }).ok();
    }

    /// Acquires read-only access to state without opening a SQLite write transaction or waking `polling()`.
    pub(crate) fn read_state(&self) -> ReadStep<'_> {
        ReadStep { guard: self.state.lock().unwrap() }
    }

    /// Starts a step.
    pub(crate) fn lock(&self) -> Step<'_> {
        let guard = self.state.lock().unwrap();
        // A step outside a transaction could commit half of what it does.
        if let Err(error) = guard.provider.begin() {
            tracing::error!("starting a step: {error:#}; stopping");
            std::process::abort();
        }
        Step { guard, inner: self }
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A member's fingerprint: the first 8 bytes of SHA-256 of its session key, hex.
pub fn fp(key: &[u8]) -> String {
    hex(&Sha256::digest(key)[..8])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestNet;
    use lmk_proto::group::{Carrier, PROTOCOL, Service, Settings, UPDATE};

    #[tokio::test(flavor = "multi_thread")]
    async fn a_signed_log_fork_is_reported_once_from_the_service() {
        use ed25519_dalek::SigningKey;
        use lmk_membership::Contradiction;
        use lmk_proto::{head::{self, Head}, membership::{Answer, Page, Read}};

        let net = TestNet::new();
        let key = SigningKey::from_bytes(&[7; 32]);
        let service = Service::Serve {
            key: Bytes(key.verifying_key().to_bytes().to_vec()),
            domain: net.domain.clone(),
            rest: Default::default(),
        };
        let signing = key.clone();
        let post: Post = Arc::new(move |_, route, body| {
            assert!(route.ends_with("/read"));
            let read: Read = serde_json::from_slice(&body).unwrap();
            let id = head::reference(signing.verifying_key().as_bytes(), &read.capability);
            let hash = head::next(&head::start(signing.verifying_key().as_bytes(), &id), b"theirs");
            let head = Head::sign(&signing, &id, 1, hash, now());
            Box::pin(async move {
                Ok(serde_json::to_vec(&Answer::Ok(Page { after: read.after, entries: vec![], head })).unwrap())
            })
        });
        let config = Config { post, ..net.config(9) };
        let (alice, mut events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), config).await.unwrap();
        let settings = Settings {
            protocol: PROTOCOL,
            carry: 7,
            update: UPDATE,
            membership: service,
            carrier: Some(Carrier::Directory),
            admins: vec![],
            admitted: vec![],
            subgroup: None,
        };
        let gid = alice.create(settings).unwrap();
        let id: [u8; 32] = alice.log(&gid.0).unwrap().0.try_into().unwrap();
        let start = head::start(key.verifying_key().as_bytes(), &id);
        let ours = Head::sign(&key, &id, 1, head::next(&start, b"ours"), now());
        let theirs = Head::sign(&key, &id, 1, head::next(&start, b"theirs"), now());
        {
            let mut st = alice.inner.lock();
            st.provider.put(&logs::entry_key(&id, 1), &[ours.hash.as_slice(), b"ours"].concat()).unwrap();
            st.logs.get_mut(id.as_slice()).unwrap().head = Some(ours.clone());
            st.save_log(&id).unwrap();
        }
        for _ in 0..2 {
            let error = alice.inner.read(&id).await.unwrap_err();
            let contradiction = error.downcast_ref::<Contradiction>().unwrap();
            assert_eq!((&contradiction.ours, contradiction.theirs.hash), (&ours, theirs.hash));
        }
        {
            let mut st = alice.inner.lock();
            alice.inner.contradicted(&mut st, &id, &Contradiction { ours: theirs.clone(), theirs: ours.clone() }, "a peer");
        }
        let Event::Warning { group, text } =
            tokio::time::timeout(std::time::Duration::from_secs(5), events.recv()).await.unwrap().unwrap()
        else {
            panic!("a fork must warn");
        };
        assert_eq!(group, Some(gid));
        assert_eq!(text, format!(
            "the membership service showed this session another version of the group's log: length 1 with hash {} here, length 1 with hash {} there",
            hex(&ours.hash), hex(&theirs.hash)
        ));
        assert!(events.try_recv().is_err(), "the same heads, even reversed, warn only once");
        {
            let st = alice.inner.lock();
            assert_eq!(st.log(&id).unwrap().head.as_ref(), Some(&ours));
            assert_eq!(st.entry(&id, 1).unwrap().unwrap(), b"ours");
        }
        alice.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_commit_refused_for_good_is_no_longer_pending() {
        use ed25519_dalek::{Signer, SigningKey};
        use lmk_membership::Refused;
        use lmk_proto::{head::{self, Head}, membership::{Answer, Append, Page, Read, Refusal, refusal_message}};

        let net = TestNet::new();
        let key = SigningKey::from_bytes(&[7; 32]);
        let service = Service::Serve {
            key: Bytes(key.verifying_key().to_bytes().to_vec()),
            domain: net.domain.clone(),
            rest: Default::default(),
        };
        for refusal in [Refusal::Policy, Refusal::Size] {
            let signing = key.clone();
            let post: Post = Arc::new(move |_, route, body| {
                let answer = if route.ends_with("/append") {
                    let append: Append = serde_json::from_slice(&body).unwrap();
                    assert_eq!(append.entries.len(), 1);
                    Answer::Refused { refusal, sig: Bytes(signing.sign(&refusal_message(refusal, &body)).to_bytes().to_vec()) }
                } else {
                    assert!(route.ends_with("/read"));
                    let read: Read = serde_json::from_slice(&body).unwrap();
                    assert_eq!(read.after, 0);
                    let id = head::reference(signing.verifying_key().as_bytes(), &read.capability);
                    let head = Head::sign(&signing, &id, 0, head::start(signing.verifying_key().as_bytes(), &id), now());
                    Answer::Ok(Page { after: 0, entries: vec![], head })
                };
                Box::pin(async move { Ok(serde_json::to_vec(&answer).unwrap()) })
            });
            let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), Config { post, ..net.config(9) }).await.unwrap().0;
            let settings = Settings {
                protocol: PROTOCOL,
                carry: 7,
                update: UPDATE,
                membership: service.clone(),
                carrier: Some(Carrier::Directory),
                admins: vec![],
                admitted: vec![],
                subgroup: None,
            };
            let gid = alice.create(settings).unwrap();
            let before = alice.settings(&gid.0).unwrap();
            let epoch = alice.epoch(&gid.0).unwrap();
            for device in [8, 9] {
                let admitted = Bytes(SigningKey::from_bytes(&[device; 32]).verifying_key().to_bytes().to_vec());
                let error = alice.change_settings(&gid.0, |settings| settings.admitted.push(admitted.clone())).await.unwrap_err();
                assert!(matches!(error.downcast_ref::<Refused>(), Some(Refused(code)) if *code == refusal), "{error:#}");
                let st = alice.inner.lock();
                let group = &st.group(&gid.0).unwrap().mls;
                assert!(group.posted().is_none(), "a permanent refusal cancels the pending commit");
                assert_eq!(group.epoch(), epoch);
                assert_eq!(group.settings(), before);
                assert!(Group::load(&st.provider, &gid.0).unwrap().posted().is_none(), "cancellation is stored");
            }
            alice.shutdown().await.unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_commit_refused_for_now_stays_pending_only_if_posted_before() {
        use std::collections::VecDeque;
        use ed25519_dalek::Signer;
        use lmk_membership::Refused;
        use lmk_proto::membership::{Answer, Refusal, refusal_message};

        enum Fault {
            Refuse(Refusal),
            Lost,
        }

        let net = TestNet::new();
        let store_dir = tempfile::tempdir().unwrap();
        let store = lmk_membership::store::Store::initialize(&store_dir.path().join("s")).unwrap();
        let service_key = store.key().clone();
        let service = Service::Serve {
            key: Bytes(service_key.verifying_key().to_bytes().to_vec()),
            domain: net.domain.clone(),
            rest: Default::default(),
        };
        let mem_svc = lmk_membership::service::Service::new(store, lmk_membership::service::Policy::default());
        let faults: Arc<Mutex<VecDeque<Fault>>> = Arc::default();
        let queued = faults.clone();
        let post: Post = Arc::new(move |_, route, body| {
            let mem_svc = mem_svc.clone();
            let service_key = service_key.clone();
            let fault = if route.ends_with("/append") { queued.lock().unwrap().pop_front() } else { None };
            Box::pin(async move {
                match fault {
                    Some(Fault::Refuse(refusal)) => {
                        let sig = Bytes(service_key.sign(&refusal_message(refusal, &body)).to_bytes().to_vec());
                        Ok(serde_json::to_vec(&Answer::<()>::Refused { refusal, sig }).unwrap())
                    }
                    Some(Fault::Lost) => anyhow::bail!("lost append reply"),
                    None => {
                        let parsed = lmk_membership::service::Route::parse(route).unwrap();
                        let admission = mem_svc.admit(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), parsed, body.len()).unwrap();
                        mem_svc.post(parsed, &admission, &body).await
                    }
                }
            })
        });
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), Config { post, ..net.config(9) }).await.unwrap().0;
        let settings = Settings {
            protocol: PROTOCOL,
            carry: 7,
            update: UPDATE,
            membership: service,
            carrier: Some(Carrier::Directory),
            admins: vec![],
            admitted: vec![],
            subgroup: None,
        };
        let gid = alice.create(settings).unwrap();
        let device = Bytes(ed25519_dalek::SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes().to_vec());
        // First post refused transiently: never landed before, so cancelled.
        faults.lock().unwrap().push_back(Fault::Refuse(Refusal::Busy));
        let err = alice.change_settings(&gid.0, |s| s.admitted.push(device.clone())).await.unwrap_err();
        assert!(matches!(err.downcast_ref::<Refused>(), Some(Refused(Refusal::Busy))), "{err:#}");
        assert!(alice.inner.lock().group(&gid.0).unwrap().mls.posted().is_none());

        // Lost reply followed by transient refusal: stays pending because earlier attempt may have landed.
        faults.lock().unwrap().push_back(Fault::Lost);
        faults.lock().unwrap().push_back(Fault::Refuse(Refusal::Busy));
        // Second call sees posted commit from first attempt, retries append, hits Busy -> keeps pending!
        let err = alice.change_settings(&gid.0, |s| s.admitted.push(device.clone())).await.unwrap_err();
        assert!(matches!(err.downcast_ref::<Refused>(), Some(Refused(Refusal::Busy))), "{err:#}");
        assert!(alice.inner.lock().group(&gid.0).unwrap().mls.posted().is_some());
        // Next retry succeeds cleanly.
        assert!(alice.change_settings(&gid.0, |s| s.admitted.push(device.clone())).await.unwrap());
        alice.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn in_step_warnings_wait_for_step_drop_commit() {
        let net = TestNet::new();
        let (node, mut events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap();
        let gid = node.create(net.settings()).unwrap();
        {
            let mut st = node.inner.lock();
            st.warn(Some(&gid.0), "first warning".into());
            st.warn(None, "second warning".into());
            // While `Step` is still held (before SQLite COMMIT), nothing may be published on `events`.
            assert!(events.try_recv().is_err(), "warning must not publish before Step::drop");
        }
        let first = tokio::time::timeout(std::time::Duration::from_secs(5), events.recv()).await.unwrap().unwrap();
        let second = tokio::time::timeout(std::time::Duration::from_secs(5), events.recv()).await.unwrap().unwrap();
        assert!(matches!(first, Event::Warning { group: Some(ref g), ref text } if *g == gid && text == "first warning"));
        assert!(matches!(second, Event::Warning { group: None, ref text } if text == "second warning"));
        node.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn read_only_getters_do_not_wake_polling_or_open_write_transaction() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("node.db");
        let net = TestNet::new();
        let (node, _events) = Node::start(SqliteProvider::open(&db_path).unwrap(), net.config(1)).await.unwrap();
        let gid = node.create(net.settings()).unwrap();
        let msg_id = node
            .send(&gid.0, &serde_json::json!({ "type": "message", "content": "hello" }), None)
            .await
            .unwrap();

        // Stop and join all background tasks (carrier + node) so only direct calls below can trigger `poke`.
        node.inner.carrier.shutdown_and_wait().await;
        let tasks: Vec<_> = node.inner.tasks.lock().unwrap().drain(..).collect();
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }

        // Drain any stored `poke` permit left by `create()` / `send()` before `polling()` was aborted.
        let _ = tokio::time::timeout(std::time::Duration::from_millis(1), node.inner.poke.notified()).await;

        // Hold SQLite's write lock on a second connection via `BEGIN IMMEDIATE`: any read-only getter that
        // erroneously opened a transactional `Step` (`BEGIN IMMEDIATE`) would block here for `BUSY` (60 s).
        let writer = rusqlite::Connection::open(&db_path).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();

        let notified = node.inner.poke.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let me = node.key();
        assert!(node.groups().contains(&gid));
        assert_eq!(node.epoch(&gid.0).unwrap(), 0);
        let _ = node.settings(&gid.0).unwrap();
        assert_eq!(node.members(&gid.0).unwrap().len(), 1);
        assert_eq!(node.presence(&gid.0).unwrap().len(), 1);
        assert!(node.admin(&gid.0, &me.0).unwrap());
        assert!(!node.leaving(&gid.0));
        assert!(!node.left(&gid.0, &me.0).unwrap());
        assert!(node.message(&gid.0, &msg_id.0).unwrap().is_some());
        assert!(!node.messages(&gid.0).unwrap().is_empty());
        let _ = node.only_here(&gid.0).unwrap();
        let _ = node.shown(&gid.0, &msg_id.0).unwrap();
        let _ = node.log(&gid.0).unwrap();
        assert!(node.heard(&gid.0).unwrap().is_empty());
        let _ = node.intros(&gid.0).unwrap();

        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut notified).await.is_err(),
            "read-only Node getters must not wake polling() / poke"
        );

        writer.execute_batch("ROLLBACK").unwrap();
        drop(writer);

        // Sanity control: a transactional `lock()` Step DOES wake `poke`.
        drop(node.inner.lock());
        tokio::time::timeout(std::time::Duration::from_secs(1), &mut notified).await.unwrap();

        node.shutdown().await.unwrap();
    }
}
