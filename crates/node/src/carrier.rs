//! Blind HTTPS Store-and-Forward carrier runtime (`CarrierManager`), per-URL circuit breaker, epoch key persistence,
//! verified persisted `Summary` & `Intro` handling, anti-storm `Summary` debouncing, `WakeupGate`, unbatched `/heads`
//! safety timer, and `polling` loop.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::Bound;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use ed25519_dalek::{SigningKey, VerifyingKey};
use lmk_carrier::{CarrierError, Cursor, EgressPolicy, EnvelopeCarrier, HttpMailboxCarrier, PullPage};
use lmk_membership::Contradiction;
use lmk_proto::Bytes;
use lmk_proto::clock::corrected;
use lmk_proto::directory::{self, Directory};
use lmk_proto::group::{Carrier, Control, Service, type_of};
use lmk_proto::peer::{INTRO, Intro, MAX_INTRO, SUMMARY, Seqs, Shown, Signed, Summary};
use lmk_proto::sf::{self, CarrierKeys, EpochMoved, SfJoinResponse};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Notify, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, sleep, timeout};
use zeroize::Zeroize;

use crate::admission::admitting_key;
use crate::held::HOLD_OFF;
use crate::logs::authority;
use crate::{G, Inner, Member, Node, State, Work, get, hex, now, put};

// ── Constants ───────────────────────────────────────────────────────────────────────────────────────────────

/// Maximum serialized Summary body accepted before deserialization (`64 KiB`).
const MAX_SUMMARY_BODY: usize = 64 << 10;
/// Maximum raw `Signed` JSON envelope for `SF_KIND_SUMMARY` (base64 overhead + wrapper).
const MAX_SUMMARY_SIGNED_JSON: usize = (MAX_SUMMARY_BODY * 4 / 3) + 4096;
/// Maximum author entries in a Summary's `held` or `sealed` list.
const MAX_SUMMARY_AUTHORS: usize = 256;
/// Maximum ranges per author in a Summary.
const MAX_SUMMARY_RANGES: usize = 512;
/// Maximum Ed25519 Summary verifications per minute per `(member, joined)` (charged only after verify succeeds).
const SUMMARY_VERIFY_PER_MIN: usize = 20;
/// Largest signed Intro accepted (`4 KiB`).
const SIGNED_INTRO: usize = 4096;
/// Maximum raw `Signed` JSON envelope for `SF_KIND_INTRO`.
const MAX_INTRO_SIGNED_JSON: usize = (SIGNED_INTRO * 4 / 3) + 1024;
/// Maximum verified Intros accepted per minute per `(member, joined)`.
const INTRO_VERIFY_PER_MIN: usize = 20;
/// Maximum raw JSON envelope for `SF_KIND_EPOCH_MOVED`.
const MAX_EPOCH_MOVED_JSON: usize = 4096;
/// Maximum `EpochMoved` signature verifications per minute per group.
const EPOCH_MOVED_VERIFY_PER_MIN: usize = 30;
/// Maximum raw JSON envelope for `SF_KIND_JOIN_REQUEST`.
const MAX_JOIN_REQUEST_JSON: usize = 64 << 10;
/// Maximum raw JSON envelope for `SF_KIND_JOIN_RESPONSE`.
const MAX_JOIN_RESPONSE_JSON: usize = 8 << 20;
/// Maximum concurrent `handle_join_request` tasks across the node.
const MAX_CONCURRENT_JOIN_HANDLERS: usize = 8;

/// Base debounce window for publishing a batched `Summary` (`1_000..=2_000 ms`).
const SUMMARY_DEBOUNCE_MIN_MS: u64 = 1_000;
const SUMMARY_DEBOUNCE_JITTER_MS: u64 = 1_000;
/// Cooldown before Rule 2 wipe/eviction re-ack Summary re-publication (`5 min`).
pub(crate) const SUMMARY_REACK_COOLDOWN_MS: u64 = 300_000;

/// Bounded in-process retry backoff ladder for failed carrier outbox PUTs (Summary, Intro, EpochMoved, Admission, Join).
const OUTBOX_RETRY_BACKOFF_MS: [u64; 5] = [2_000, 5_000, 15_000, 30_000, 60_000];
/// Slower periodic re-upload backoff for unexpired `PendingJoin` after an initial PUT succeeded.
const JOIN_REUPLOAD_BACKOFF_MS: [u64; 4] = [15_000, 30_000, 60_000, 120_000];
/// Per-`gid` retry cooldown ladder for non-advancing `PullCurrent` requests.
const PULL_CURRENT_COOLDOWN_MS: [u64; 4] = [2_000, 5_000, 15_000, 30_000];
/// Outer safety timeout for directory resolution (strictly above `PROXIED_TIMEOUT = 15 s`).
const DIRECTORY_RESOLVE_TIMEOUT: Duration = Duration::from_secs(30);

/// Exponential backoff schedule for own unheld message re-uploads: `5m -> 30m -> 2h -> 12h` (`±15%` jitter).
pub(crate) const REUPLOAD_BACKOFF_MS: [u64; 4] = [
    5 * 60 * 1000,
    30 * 60 * 1000,
    2 * 3600 * 1000,
    12 * 3600 * 1000,
];
/// Cooldown per `(gid, url)` for unheld re-upload sweep on `Open -> Closed` circuit recovery (`5 min`).
const RECOVERY_REUPLOAD_COOLDOWN_MS: u64 = 5 * 60 * 1000;
/// Cooldown per `(gid, url)` for unheld re-upload sweep on `X-Lmk-Store-Epoch` change / cursor rollback (`30 s`).
const WIPE_REUPLOAD_COOLDOWN_MS: u64 = 30_000;
/// Rate limit on `X-Lmk-Store-Epoch`-triggered cursor resets per URL (`10 min`).
const STORE_EPOCH_RESET_COOLDOWN_MS: u64 = 10 * 60 * 1000;

/// Circuit breaker trip threshold (consecutive breaker-tripping errors).
const CB_FAILURE_THRESHOLD: u32 = 3;
/// Circuit breaker Open backoff ladder: `30s -> 60s -> 120s -> 240s -> 480s` (`±15%` jitter).
const CB_BACKOFF_MS: [u64; 5] = [30_000, 60_000, 120_000, 240_000, 480_000];

/// `WakeupGate` cooldown ladder on no-op polls: `5s -> 15s -> 45s -> 120s -> 300s`.
const WAKEUP_COOLDOWN_MS: [u64; 5] = [5_000, 15_000, 45_000, 120_000, 300_000];

/// Unbatched `/heads` safety timer intervals (`15m ± 20%` watching; `60s ± 20%` when 0 carriers reachable).
const HEADS_WATCHING_MS: u64 = 15 * 60 * 1000;
const HEADS_OFFLINE_MS: u64 = 60_000;

/// Per-request timeout for `EvictPull` `/pull` calls (`10 s`).
const EVICT_PULL_TIMEOUT: Duration = Duration::from_secs(10);
/// Default page size for `/sf/1/pull`.
const PULL_PAGE_LIMIT: usize = 256;
/// Maximum recent outer wire hashes remembered for cross-URL deduplication.
const WIRE_DEDUP_CAP: usize = 8192;
/// TTL for cross-URL outer wire deduplication (`60 s`, strictly `< SUMMARY_REACK_COOLDOWN_MS = 300 s` so Rule 2
/// SIV re-uploads after cooldown are never suppressed by dedup).
const WIRE_DEDUP_TTL_MS: u64 = 60_000;

// ── Public factory & Heard API ──────────────────────────────────────────────────────────────────────────────

/// Factory that resolves a canonical carrier base URL (`https://<domain>`) to an `EnvelopeCarrier`.
pub type CarrierFactory = Arc<dyn Fn(&str) -> Result<Arc<dyn EnvelopeCarrier>> + Send + Sync>;

/// Production factory building `HttpMailboxCarrier` instances sharing `http` and `egress`.
pub fn http_carriers(http: reqwest::Client, egress: EgressPolicy) -> CarrierFactory {
    Arc::new(move |url: &str| Ok(Arc::new(HttpMailboxCarrier::new(http.clone(), url, egress)?)))
}

/// A member's latest verified summary of a group: what it holds, and when it was signed (at most when received).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Heard {
    pub member: Member,
    pub joined: u64,
    pub held: Vec<Seqs>,
    pub at: u64,
}

// ── SQLite key builders & persisted structs ─────────────────────────────────────────────────────────────────

pub(crate) fn epoch_prefix(gid: &[u8]) -> Vec<u8> {
    [b"node/carrier/epoch/".as_slice(), gid, b"/"].concat()
}

pub(crate) fn epoch_key(gid: &[u8], epoch: u64) -> Vec<u8> {
    [epoch_prefix(gid).as_slice(), &epoch.to_be_bytes()].concat()
}

pub(crate) fn cursor_prefix(gid: &[u8]) -> Vec<u8> {
    [b"node/carrier/cursor/".as_slice(), gid, b"/"].concat()
}

pub(crate) fn cursor_epoch_prefix(gid: &[u8], epoch: u64) -> Vec<u8> {
    [cursor_prefix(gid).as_slice(), &epoch.to_be_bytes(), b"/"].concat()
}

pub(crate) fn cursor_key(gid: &[u8], epoch: u64, url: &str) -> Vec<u8> {
    let url_hash = Sha256::digest(url.as_bytes());
    [cursor_epoch_prefix(gid, epoch).as_slice(), url_hash.as_slice()].concat()
}

pub(crate) fn store_epoch_key(url: &str) -> Vec<u8> {
    let url_hash = Sha256::digest(url.as_bytes());
    [b"node/carrier/store_epoch/".as_slice(), url_hash.as_slice()].concat()
}

pub(crate) fn summary_prefix(gid: &[u8]) -> Vec<u8> {
    [b"node/carrier/summary/".as_slice(), gid, b"/"].concat()
}

pub(crate) fn summary_key(gid: &[u8], member: &[u8], joined: u64) -> Vec<u8> {
    [summary_prefix(gid).as_slice(), member, b"/", &joined.to_be_bytes()].concat()
}

pub(crate) fn unopened_prefix(gid: &[u8]) -> Vec<u8> {
    [b"node/carrier/unopened/".as_slice(), gid, b"/"].concat()
}

pub(crate) fn unopened_key(gid: &[u8], author: &[u8], joined: u64, seq: u64) -> Vec<u8> {
    [unopened_prefix(gid).as_slice(), author, b"/", &joined.to_be_bytes(), b"/", &seq.to_be_bytes()].concat()
}

pub(crate) fn invite_sk_prefix(gid: &[u8]) -> Vec<u8> {
    [b"node/invite_sk/".as_slice(), gid, b"/"].concat()
}

pub(crate) fn invite_sk_key(gid: &[u8], hash: &[u8; 32]) -> Vec<u8> {
    [invite_sk_prefix(gid).as_slice(), hash.as_slice()].concat()
}

/// Persisted per-epoch carrier keys + snapshotted carrier URLs (`node/carrier/epoch/<gid>/<e_be>`).
#[derive(Clone, Serialize, Deserialize)]
struct SavedEpochCarrier {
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
    fn to_saved(&self) -> SavedEpochCarrier {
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

/// In-memory retry tracking for durable outbox entries (`node/admitting/*` and `node/joining/*`).
#[derive(Clone, Debug, Default)]
pub(crate) struct OutboxRetry {
    pub in_flight: bool,
    pub step: u32,
    pub next_at: u64,
}

// ── CarrierOp & EvictTarget ─────────────────────────────────────────────────────────────────────────────────

#[derive(Clone)]
pub(crate) struct EvictTarget {
    pub epoch: u64,
    pub tag: [u8; 32],
    pub outer_aead_key: [u8; 32],
    pub carrier_urls: Vec<String>,
}

impl Drop for EvictTarget {
    fn drop(&mut self) {
        self.outer_aead_key.zeroize();
    }
}

pub(crate) enum CarrierOp {
    UploadHeld {
        gid: Vec<u8>,
        epoch: u64,
        seq: u64,
        tag: [u8; 32],
        write_sk: SigningKey,
        wire: Vec<u8>,
        carrier_urls: Vec<String>,
    },
    /// Standalone fire-and-forget upload outside `held_queues` and `group_tasks` (used for terminal `Control::Leave`
    /// emitted in the same step as `ForgetGroup`).
    UploadTerminal {
        tag: [u8; 32],
        write_sk: SigningKey,
        wire: Vec<u8>,
        carrier_urls: Vec<String>,
    },
    UploadSummary {
        gid: Vec<u8>,
        epoch: u64,
        digest: [u8; 32],
        signed_at: u64,
        tag: [u8; 32],
        write_sk: SigningKey,
        wire: Vec<u8>,
        carrier_urls: Vec<String>,
    },
    UploadIntro {
        gid: Vec<u8>,
        tag: [u8; 32],
        write_sk: SigningKey,
        wire: Vec<u8>,
        carrier_urls: Vec<String>,
    },
    UploadEpochMoved {
        gid: Vec<u8>,
        ending_epoch: u64,
        tag: [u8; 32],
        write_sk: SigningKey,
        wire: Vec<u8>,
        carrier_urls: Vec<String>,
    },
    UploadJoinRequest {
        secret_hash: [u8; 32],
        tag: [u8; 32],
        write_sk: SigningKey,
        wire: Vec<u8>,
        carrier_urls: Vec<String>,
    },
    UploadJoinResponse {
        gid: Vec<u8>,
        admitting_epoch: Option<u64>,
        tag: [u8; 32],
        write_sk: SigningKey,
        wire: Vec<u8>,
        carrier_urls: Vec<String>,
    },
    EvictPull {
        gid: Vec<u8>,
        position: u64,
        targets: Vec<EvictTarget>,
    },
    PullCurrent {
        gid: Vec<u8>,
    },
    SyncSubscriptions,
    ForgetGroup(Vec<u8>),
}

// ── Helpers ─────────────────────────────────────────────────────────────────────────────────────────────────

/// Deterministic-seeded `±15%` jitter around `base_ms`.
pub(crate) fn jitter_ms(base_ms: u64, seed: u64) -> u64 {
    jitter_pct(base_ms, 15, seed)
}

/// Deterministic-seeded `±pct%` jitter around `base_ms`.
pub(crate) fn jitter_pct(base_ms: u64, pct: u64, seed: u64) -> u64 {
    let mix = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (seed >> 30);
    let span = base_ms.saturating_mul(pct) / 100;
    if span == 0 {
        return base_ms;
    }
    let offset = mix % (2 * span + 1);
    base_ms.saturating_sub(span).saturating_add(offset)
}

/// Computes `other_uncut_sealed(g, me)` and its canonical SHA-256 digest (anti-storm Summary Rule 1).
fn other_uncut_sealed_digest(g: &G, me: &[u8]) -> (Vec<Seqs>, [u8; 32]) {
    let epoch = g.mls.epoch();
    let mut entries: Vec<Seqs> = g
        .rec
        .authors
        .iter()
        .filter(|a| a.key.0 != me)
        .filter_map(|a| {
            let seqs = a
                .sealed
                .iter()
                .filter(|&(&seq, &sealed)| sealed == epoch && seq > a.cut)
                .map(|(&seq, _)| seq)
                .collect();
            a.seqs(&seqs)
        })
        .collect();
    entries.sort_by(|a, b| a.key.0.cmp(&b.key.0).then(a.joined.cmp(&b.joined)));
    let mut hasher = Sha256::new();
    hasher.update(epoch.to_be_bytes());
    if let Ok(encoded) = serde_json::to_vec(&entries) {
        hasher.update(&encoded);
    }
    (entries, hasher.finalize().into())
}

// ── G / State helpers for Epoch Keys, Summaries, Intros, EpochMoved ─────────────────────────────────────────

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

    /// Resolves the live carrier URLs for `gid` based on `Settings.carrier` and cached `Directory.carriers`.
    pub(crate) fn resolve_group_carrier_urls(&self, gid: &[u8]) -> Vec<String> {
        let Some(g) = self.groups.get(gid) else {
            return Vec::new();
        };
        let settings = g.mls.settings();
        match &settings.carrier {
            Some(Carrier::Mailbox { urls, .. }) => urls.clone(),
            Some(Carrier::Directory) => {
                if let Service::Serve { domain, .. } = &settings.membership {
                    if let Some(urls) = self.dir_carriers.get(domain)
                        && !urls.is_empty()
                    {
                        return urls.clone();
                    }
                    vec![directory::carrier_url(domain)]
                } else {
                    Vec::new()
                }
            }
            None => {
                // Subgroup inherits parent's live carrier if present, else membership domain default.
                if let Some(sub) = &settings.subgroup
                    && self.groups.contains_key(&sub.parent.0)
                {
                    return self.resolve_group_carrier_urls(&sub.parent.0);
                }
                if let Service::Serve { domain, .. } = &settings.membership {
                    if let Some(urls) = self.dir_carriers.get(domain)
                        && !urls.is_empty()
                    {
                        return urls.clone();
                    }
                    vec![directory::carrier_url(domain)]
                } else {
                    Vec::new()
                }
            }
            Some(Carrier::Newer(_)) => Vec::new(),
        }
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
        let epoch = self.group(gid)?.mls.epoch();
        if let Some(existing) = self.group(gid)?.epochs.get(&epoch).cloned() {
            return Ok(existing);
        }
        let keys = self.group(gid)?.mls.carrier_keys(&self.provider)?;
        let carrier_urls = self.resolve_group_carrier_urls(gid);
        let ec = EpochCarrier { epoch, carrier_urls, keys };
        put(&self.provider, &epoch_key(gid, epoch), &ec.to_saved())?;

        // Retain ONLY {e - 1, e}; evict & zeroize anything older.
        let min_keep = epoch.saturating_sub(1);
        let old_epochs: Vec<u64> = self
            .group(gid)?
            .epochs
            .keys()
            .copied()
            .filter(|&ep| ep < min_keep)
            .collect();
        for old_ep in &old_epochs {
            self.group_mut(gid)?.epochs.remove(old_ep);
            self.provider.delete(&epoch_key(gid, *old_ep))?;
            self.provider.delete_prefix(&cursor_epoch_prefix(gid, *old_ep))?;
        }
        if !old_epochs.is_empty() {
            self.scrub = true;
        }
        let g = self.group_mut(gid)?;
        g.epoch_quotas.retain(|&(_, _, ep), _| ep >= min_keep);
        g.epochs.insert(epoch, ec.clone());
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
        let prefix = b"node/invite_sk/";
        for (key, value) in self.provider.list_prefix(prefix)? {
            let Some(rest) = key.strip_prefix(prefix) else { continue };
            if rest.len() < 34 {
                continue;
            }
            let sep = rest.len() - 33;
            if rest[sep] != b'/' {
                continue;
            }
            let gid = rest[..sep].to_vec();
            let Ok(hash) = <[u8; 32]>::try_from(&rest[sep + 1..]) else { continue };
            if let Ok(sk) = serde_json::from_slice::<SavedInviteSk>(&value) {
                self.invite_sks.insert((gid, hash), sk);
            }
        }
        Ok(())
    }

    /// Anti-storm Rule 1: sets `g.summary_dirty = true` ONLY when `other_uncut_sealed` is non-empty and
    /// `(epoch, digest)` differs from the last published `(summary_pub_epoch, summary_pub_digest)`.
    pub(crate) fn maybe_mark_summary_dirty(&mut self, gid: &[u8], now: u64) -> Result<()> {
        let me = self.me().to_vec();
        let g = self.group_mut(gid)?;
        let epoch = g.mls.epoch();
        let (other, digest) = other_uncut_sealed_digest(g, &me);
        if other.is_empty() {
            return Ok(());
        }
        if !g.rec.summary_published || (epoch, digest) != (g.rec.summary_pub_epoch, g.rec.summary_pub_digest) {
            g.summary_dirty = true;
            g.summary_dirty_at.get_or_insert(now);
        }
        Ok(())
    }

    /// Anti-storm Rule 2: marks `g.summary_dirty = true` for wipe/eviction re-ack if `other_uncut_sealed` is
    /// non-empty and the `300 s` cooldown has passed.
    pub(crate) fn mark_summary_reack(&mut self, gid: &[u8], now: u64) -> Result<()> {
        let me = self.me().to_vec();
        let g = self.group_mut(gid)?;
        let (other, _) = other_uncut_sealed_digest(g, &me);
        if !other.is_empty() && now >= g.rec.summary_pub_at.saturating_add(SUMMARY_REACK_COOLDOWN_MS) {
            g.summary_dirty = true;
            g.summary_dirty_at.get_or_insert(now);
        }
        Ok(())
    }

    /// Marks `g.summary_dirty = true` immediately on a verified `X-Lmk-Store-Epoch` rotation (which is already
    /// rate-limited to at most 1 per 10 minutes per URL) whenever `other_uncut_sealed` is non-empty, so a freshly
    /// wiped dropbox receives our current-epoch confirmation without waiting 300 s.
    pub(crate) fn force_summary_reack(&mut self, gid: &[u8], now: u64) -> Result<()> {
        let me = self.me().to_vec();
        let g = self.group_mut(gid)?;
        let (other, _) = other_uncut_sealed_digest(g, &me);
        if !other.is_empty() {
            g.summary_dirty = true;
            g.summary_dirty_at.get_or_insert(now);
        }
        Ok(())
    }

    /// Debounced Summary signing & upload: runs ONLY when `g.summary_dirty && !g.summary_in_flight && st.at_head(gid)`
    /// and the debounce / retry backoff window has elapsed. `summary_pub_*` is committed ONLY after `put_multi` succeeds.
    pub(crate) fn maybe_publish_summary(&mut self, gid: &[u8], now: u64) -> Result<()> {
        let (me, epoch, dirty_at, retry_at, jitter_seed) = {
            let g = self.group(gid)?;
            if !g.mls.active() || !g.summary_dirty || g.summary_in_flight || !self.at_head(gid) {
                return Ok(());
            }
            (
                self.me().to_vec(),
                g.mls.epoch(),
                g.summary_dirty_at.unwrap_or(now),
                g.summary_retry_at,
                g.rec.signed ^ epoch_seed(gid),
            )
        };
        if let Some(at) = retry_at {
            if now < at {
                return Ok(());
            }
        } else {
            let debounce = SUMMARY_DEBOUNCE_MIN_MS + (jitter_seed % (SUMMARY_DEBOUNCE_JITTER_MS + 1));
            if now < dirty_at.saturating_add(debounce) {
                return Ok(());
            }
        }
        let g = self.group(gid)?;
        let (other, digest) = other_uncut_sealed_digest(g, &me);
        if other.is_empty() {
            let g = self.group_mut(gid)?;
            g.summary_dirty = false;
            g.summary_dirty_at = None;
            g.summary_retry_at = None;
            g.summary_retry_step = 0;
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
        g.summary_in_flight = true;
        g.summary_dirty = false;
        g.summary_dirty_at = None;
        g.summary_retry_at = None;
        self.save(gid)?;

        self.carrier_out.push(CarrierOp::UploadSummary {
            gid: gid.to_vec(),
            epoch,
            digest,
            signed_at: now,
            tag: ec.keys.tag,
            write_sk: ec.keys.write_sk.clone(),
            wire,
            carrier_urls: ec.carrier_urls,
        });
        Ok(())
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
        let times = g.summary_verify_times.entry(membership.clone()).or_default();
        while times.front().is_some_and(|&t| now.saturating_sub(t) >= 60_000) {
            times.pop_front();
        }
        if times.len() >= SUMMARY_VERIFY_PER_MIN {
            return Ok(false);
        }

        // 4. Cryptographic signature verification (skipped if already verified outside lock).
        if !pre_verified && !lmk_core::group::verify(&summary.member.0, SUMMARY, &signed.body.0, &signed.sig.0) {
            return Ok(false);
        }

        // Charge per-(member, joined) rate-limit bucket ONLY AFTER verify succeeds.
        g.summary_verify_times.entry(membership.clone()).or_default().push_back(now);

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
        let times = g.intro_verify_times.entry(membership.clone()).or_default();
        while times.front().is_some_and(|&t| now.saturating_sub(t) >= 60_000) {
            times.pop_front();
        }
        if times.len() >= INTRO_VERIFY_PER_MIN {
            return Ok(false);
        }
        let newer = g.intros().all(|(held, _)| held.member != intro.member || held.joined != intro.joined || held.version < intro.version);
        if !newer {
            return Ok(false);
        }
        if !pre_verified && !lmk_core::group::verify(&intro.member.0, INTRO, &signed.body.0, &signed.sig.0) {
            return Ok(false);
        }
        g.intro_verify_times.entry(membership).or_default().push_back(now);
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
            if g.intro_in_flight {
                g.intro_dirty = true;
                return Ok(());
            }
            g.intros().find(|(intro, _)| intro.member.0 == me).map(|(_, s)| s.clone())
        };
        let Some(signed) = own_signed else { return Ok(()) };
        let ec = self.ensure_epoch_keys(gid)?;
        let inner = serde_json::to_vec(&signed)?;
        let wire = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, sf::SF_KIND_INTRO, &inner)?;
        let g = self.group_mut(gid)?;
        g.intro_in_flight = true;
        g.intro_dirty = false;
        g.intro_retry_at = None;
        self.carrier_out.push(CarrierOp::UploadIntro {
            gid: gid.to_vec(),
            tag: ec.keys.tag,
            write_sk: ec.keys.write_sk.clone(),
            wire,
            carrier_urls: ec.carrier_urls,
        });
        Ok(())
    }

    /// Re-seals and enqueues a persisted `g.rec.pending_epoch_moved` onto the ending epoch's snapshotted carrier URLs.
    pub(crate) fn enqueue_pending_epoch_moved(&mut self, gid: &[u8]) -> Result<()> {
        {
            let g = self.group(gid)?;
            if g.epoch_moved_in_flight {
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
            g.epoch_moved_retry_at = None;
            g.epoch_moved_retry_step = 0;
            self.save(gid)?;
            return Ok(());
        };
        let moved = EpochMoved { epoch: ending_epoch + 1, head };
        let inner = serde_json::to_vec(&moved)?;
        let wire = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, sf::SF_KIND_EPOCH_MOVED, &inner)?;
        let g = self.group_mut(gid)?;
        g.epoch_moved_in_flight = true;
        g.epoch_moved_retry_at = None;
        self.carrier_out.push(CarrierOp::UploadEpochMoved {
            gid: gid.to_vec(),
            ending_epoch,
            tag: ec.keys.tag,
            write_sk: ec.keys.write_sk.clone(),
            wire,
            carrier_urls: ec.carrier_urls,
        });
        Ok(())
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
            if g.summary_dirty && !g.summary_in_flight && at_head {
                if let Some(at) = g.summary_retry_at {
                    bump(at);
                } else {
                    let dirty_at = g.summary_dirty_at.unwrap_or(now);
                    let debounce = SUMMARY_DEBOUNCE_MIN_MS + ((g.rec.signed ^ epoch_seed(gid)) % (SUMMARY_DEBOUNCE_JITTER_MS + 1));
                    bump(dirty_at.saturating_add(debounce));
                }
            }
            if g.intro_dirty && !g.intro_in_flight && at_head {
                bump(g.intro_retry_at.unwrap_or(now));
            }
            if g.rec.pending_epoch_moved.is_some() && !g.epoch_moved_in_flight {
                bump(g.epoch_moved_retry_at.unwrap_or(now));
            }
            if at_head && g.active_healthy_servers > 0 && let Some(at) = g.next_reupload_at {
                bump(at);
            }
            let pending = g.rec.authors.iter().any(|a| !a.held.difference(&a.delivered).is_empty());
            if pending || !g.unopened_meta.is_empty() || (g.rec.resealed < g.mls.epoch() && at_head) {
                bump(now + 1_000);
            }
            if g.waiting {
                if let Some(since) = g.evict_wait_since
                    && g.evict_wait_limit > 0
                {
                    bump(since.saturating_add(g.evict_wait_limit));
                }
                bump(now + 1_000);
            }
        }
        for r in self.admitting_retry.values() {
            if !r.in_flight {
                bump(r.next_at);
            }
        }
        for r in self.joining_retry.values() {
            if !r.in_flight {
                bump(r.next_at);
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

fn epoch_seed(gid: &[u8]) -> u64 {
    let mut bytes = [0u8; 8];
    let n = gid.len().min(8);
    bytes[..n].copy_from_slice(&gid[..n]);
    u64::from_be_bytes(bytes)
}

// ── Node public helpers formerly in peering.rs ──────────────────────────────────────────────────────────────

impl Node {
    /// The other current members' latest verified summaries of the group.
    pub fn heard(&self, gid: &[u8]) -> Result<Vec<Heard>> {
        let st = self.inner.lock();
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

    /// This session's chat messages no other staying entitled member holds yet (sealed in the current epoch): they
    /// need this session until one does. Their ids and payloads.
    pub fn only_here(&self, gid: &[u8]) -> Result<Vec<(Bytes, serde_json::Value)>> {
        let st = self.inner.lock();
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
        let st = self.inner.lock();
        let Some(record) = st.record(gid, id)? else { return Ok(false) };
        let g = st.group(gid)?;
        Ok(g.author(&record.header.author.0, record.header.joined).is_none_or(|a| a.shown.contains(record.header.seq)))
    }
}

// ── Circuit Breaker, WakeupGate, and CarrierManager ─────────────────────────────────────────────────────────

#[derive(Clone, Debug)]
enum Breaker {
    Closed { failures: u32 },
    Open { trips: u32, probe_at: u64 },
    HalfOpen { trips: u32, probe_id: u64 },
}

impl Default for Breaker {
    fn default() -> Self {
        Breaker::Closed { failures: 0 }
    }
}

#[derive(Debug, Default)]
struct ServerState {
    breaker: Breaker,
    rate_limited_until: u64,
    breaker_recovery_gen: u64,
    last_store_epoch: Option<String>,
    last_store_epoch_reset_at: Option<u64>,
    store_epoch_gen: Arc<AtomicU64>,
}

/// RAII guard for a carrier RPC attempt: if the caller acquired a `HalfOpen` probe slot (`probe_id = Some(id)`) and
/// exits (cancel, panic, `get_carrier` error, or `sub_notify` break) without calling `record_success` or
/// `record_error`, `Drop` reverts that exact `HalfOpen` probe back to `Breaker::Open`. Zero locking on `Closed` paths.
struct AttemptGuard {
    mgr: Arc<CarrierManager>,
    url: String,
    probe_id: Option<u64>,
}

impl Drop for AttemptGuard {
    fn drop(&mut self) {
        let Some(my_id) = self.probe_id else {
            return;
        };
        if let Ok(mut servers) = self.mgr.servers.lock()
            && let Some(st) = servers.get_mut(&self.url)
            && let Breaker::HalfOpen { trips, probe_id } = st.breaker
            && probe_id == my_id
        {
            st.breaker = Breaker::Open {
                trips,
                probe_at: st.rate_limited_until.max(now()),
            };
        }
    }
}

/// High 32 bits of `ServerState::store_epoch_gen`: count of store-epoch cursor resets currently in-flight
/// between claiming the reset under `servers.lock()` and completing the cursor reset + `wire_dedup.clear()`
/// inside `inner.lock()`. Low 32 bits: monotonic count of completed resets.
const STORE_EPOCH_IN_FLIGHT_MASK: u64 = 0xFFFF_FFFF_0000_0000;
const STORE_EPOCH_IN_FLIGHT_STEP: u64 = 1u64 << 32;

/// RAII guard keeping `STORE_EPOCH_IN_FLIGHT_STEP` raised across the `servers.lock()` -> `inner.lock()`
/// boundary in `on_store_epoch_changed`, atomically clearing in-flight and incrementing completed generation
/// on drop (invoked explicitly while still holding `inner.lock()`).
struct StoreEpochResetGuard {
    gen_arc: Arc<AtomicU64>,
}

impl StoreEpochResetGuard {
    fn enter(gen_arc: Arc<AtomicU64>) -> Self {
        gen_arc.fetch_add(STORE_EPOCH_IN_FLIGHT_STEP, Ordering::AcqRel);
        Self { gen_arc }
    }

    fn finish(self) {
        drop(self);
    }
}

impl Drop for StoreEpochResetGuard {
    fn drop(&mut self) {
        let mut v = self.gen_arc.load(Ordering::Acquire);
        loop {
            let in_fl = (v >> 32).saturating_sub(1);
            let done = (v as u32).wrapping_add(1);
            let next = (in_fl << 32) | (done as u64);
            match self.gen_arc.compare_exchange_weak(v, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => break,
                Err(cur) => v = cur,
            }
        }
    }
}

/// Bounded TTL cache of recent outer wire SHA-256 hashes for cross-URL deduplication.
#[derive(Default)]
struct WireDedup {
    order: VecDeque<[u8; 32]>,
    seen: HashMap<[u8; 32], u64>,
}

impl WireDedup {
    /// Read-only check: returns `true` iff `hash` was already seen within `WIRE_DEDUP_TTL_MS`.
    fn is_seen(&self, hash: &[u8; 32], now_ms: u64) -> bool {
        self.seen.get(hash).is_some_and(|&at| now_ms.saturating_sub(at) < WIRE_DEDUP_TTL_MS)
    }

    /// Returns `true` iff `hash` was already seen within `WIRE_DEDUP_TTL_MS`; otherwise records/refreshes `now_ms`.
    fn check_and_record(&mut self, hash: [u8; 32], now_ms: u64) -> bool {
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

    fn clear(&mut self) {
        self.order.clear();
        self.seen.clear();
    }
}

#[derive(Default)]
struct WakeupState {
    in_flight: HashSet<Vec<u8>>,
    /// Per-(gid, epoch) no-op poll backoff: `(consecutive_noops, next_allowed_at_ms)`.
    cooldowns: HashMap<(Vec<u8>, u64), (u32, u64)>,
}

#[derive(Default)]
struct PullCurrentState {
    in_flight: HashSet<Vec<u8>>,
    /// Per-gid retry backoff after a non-advancing `PullCurrent`: `(consecutive_fails, next_allowed_at_ms)`.
    cooldowns: HashMap<Vec<u8>, (u32, u64)>,
}

#[derive(Clone)]
enum TagRole {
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

struct HeldUpload {
    seq: u64,
    tag: [u8; 32],
    write_sk: SigningKey,
    wire: Vec<u8>,
    carrier_urls: Vec<String>,
}

#[derive(Default)]
struct HeldQueueState {
    queue: VecDeque<HeldUpload>,
    running: bool,
}

type UrlSubscriptions = HashMap<String, HashMap<[u8; 32], Vec<TagRole>>>;

pub(crate) struct CarrierManager {
    factory: CarrierFactory,
    shutdown: AtomicBool,
    sub_version: AtomicU64,
    next_probe_id: AtomicU64,
    sub_notify: Notify,
    /// Per-URL cached `EnvelopeCarrier` instances.
    handles: Mutex<HashMap<String, Arc<dyn EnvelopeCarrier>>>,
    /// Per-URL circuit breaker & `X-Lmk-Store-Epoch` state.
    servers: Mutex<HashMap<String, ServerState>>,
    /// Active tag subscriptions per URL: `url -> tag -> Vec<TagRole>`.
    subscriptions: Mutex<UrlSubscriptions>,
    /// Active per-URL watcher tasks.
    watchers: Mutex<HashMap<String, JoinHandle<()>>>,
    /// Per-`(gid, epoch)` serialized `HeldInline` upload queues (strict ascending `seq` order).
    held_queues: Mutex<HashMap<(Vec<u8>, u64), HeldQueueState>>,
    /// Recent outer wire SHA-256 hashes with timestamps for bounded TTL cross-URL deduplication.
    wire_dedup: Mutex<WireDedup>,
    /// Single-flight + no-op backoff gate for `EpochMoved` wakeups.
    wakeup: Mutex<WakeupState>,
    /// Single-flight + retry cooldown gate for `CarrierOp::PullCurrent`.
    pull_current: Mutex<PullCurrentState>,
    /// Concurrency bound on inbound `handle_join_request` tasks.
    join_handler_sem: Arc<Semaphore>,
    /// Per-group sliding-window timestamps for `EpochMoved` signature verification rate limiting.
    epoch_moved_verify_times: Mutex<HashMap<Vec<u8>, VecDeque<u64>>>,
    /// Per-group non-terminal tasks (aborted on `ForgetGroup` and on `shutdown`).
    group_tasks: Mutex<HashMap<Vec<u8>, Vec<JoinHandle<()>>>>,
    /// Group-independent background tasks spawned by `CarrierManager` (aborted on shutdown).
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl CarrierManager {
    pub(crate) fn new(factory: CarrierFactory) -> Self {
        CarrierManager {
            factory,
            shutdown: AtomicBool::new(false),
            sub_version: AtomicU64::new(0),
            next_probe_id: AtomicU64::new(0),
            sub_notify: Notify::new(),
            handles: Mutex::default(),
            servers: Mutex::default(),
            subscriptions: Mutex::default(),
            watchers: Mutex::default(),
            held_queues: Mutex::default(),
            wire_dedup: Mutex::default(),
            wakeup: Mutex::default(),
            pull_current: Mutex::default(),
            join_handler_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_JOIN_HANDLERS)),
            epoch_moved_verify_times: Mutex::default(),
            group_tasks: Mutex::default(),
            tasks: Mutex::default(),
        }
    }

    pub(crate) fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }

    pub(crate) fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.sub_notify.notify_waiters();
        for (_, h) in self.watchers.lock().unwrap().drain() {
            h.abort();
        }
        for (_, handles) in self.group_tasks.lock().unwrap().drain() {
            for h in handles {
                h.abort();
            }
        }
        for h in self.tasks.lock().unwrap().drain(..) {
            h.abort();
        }
        self.subscriptions.lock().unwrap().clear();
        self.held_queues.lock().unwrap().clear();
    }

    fn spawn_task(&self, fut: impl std::future::Future<Output = ()> + Send + 'static) {
        let mut tasks = self.tasks.lock().unwrap();
        tasks.retain(|h| !h.is_finished());
        tasks.push(tokio::spawn(fut));
    }

    fn spawn_group_task(&self, gid: Vec<u8>, fut: impl std::future::Future<Output = ()> + Send + 'static) {
        let mut map = self.group_tasks.lock().unwrap();
        let tasks = map.entry(gid).or_default();
        tasks.retain(|h| !h.is_finished());
        tasks.push(tokio::spawn(fut));
    }

    fn get_carrier(&self, url: &str) -> Result<Arc<dyn EnvelopeCarrier>> {
        let mut handles = self.handles.lock().unwrap();
        if let Some(h) = handles.get(url) {
            return Ok(h.clone());
        }
        let h = (self.factory)(url)?;
        handles.insert(url.to_owned(), h.clone());
        Ok(h)
    }

    /// Acquires an RAII [`AttemptGuard`] iff `url` is currently usable (`Closed`, or the single caller transitioning
    /// `Open -> HalfOpen` once `probe_at` arrives). Concurrent callers while `HalfOpen` wait until the single probe
    /// resolves or its `AttemptGuard` drops.
    fn try_acquire_attempt(self: &Arc<Self>, url: &str, now_ms: u64) -> Option<AttemptGuard> {
        let mut servers = self.servers.lock().unwrap();
        let st = servers.entry(url.to_owned()).or_default();
        if now_ms < st.rate_limited_until {
            return None;
        }
        let probe_id = match st.breaker {
            Breaker::Closed { .. } => None,
            Breaker::HalfOpen { .. } => return None,
            Breaker::Open { trips, probe_at } => {
                if now_ms >= probe_at {
                    let id = self.next_probe_id.fetch_add(1, Ordering::Relaxed) + 1;
                    st.breaker = Breaker::HalfOpen { trips, probe_id: id };
                    Some(id)
                } else {
                    return None;
                }
            }
        };
        Some(AttemptGuard { mgr: self.clone(), url: url.to_owned(), probe_id })
    }

    fn store_epoch_gen_arc(&self, url: &str) -> Arc<AtomicU64> {
        self.servers.lock().unwrap().entry(url.to_owned()).or_default().store_epoch_gen.clone()
    }

    fn breaker_recovery_gen(&self, url: &str) -> u64 {
        self.servers.lock().unwrap().get(url).map_or(0, |st| st.breaker_recovery_gen)
    }

    /// Read-only check whether `url` is currently backed off (rate-limited, `Open`, or `HalfOpen`) without mutating
    /// circuit-breaker state.
    fn is_backed_off(&self, url: &str, now_ms: u64) -> bool {
        let servers = self.servers.lock().unwrap();
        let Some(st) = servers.get(url) else { return false };
        if now_ms < st.rate_limited_until {
            return true;
        }
        matches!(st.breaker, Breaker::Open { .. } | Breaker::HalfOpen { .. })
    }

    pub(crate) fn is_open(&self, url: &str) -> bool {
        let servers = self.servers.lock().unwrap();
        matches!(servers.get(url).map(|s| &s.breaker), Some(Breaker::Open { .. }))
    }

    #[cfg(test)]
    pub(crate) fn set_breaker_open_for_test(&self, url: &str) {
        let mut servers = self.servers.lock().unwrap();
        servers.entry(url.to_owned()).or_default().breaker = Breaker::Open {
            trips: 1,
            probe_at: now() + 600_000,
        };
    }

    fn next_open_wait(&self, url: &str, now_ms: u64) -> Option<u64> {
        let servers = self.servers.lock().unwrap();
        let st = servers.get(url)?;
        let rl = if st.rate_limited_until > now_ms {
            Some(st.rate_limited_until - now_ms)
        } else {
            None
        };
        let open = match st.breaker {
            Breaker::Open { probe_at, .. } if probe_at > now_ms => Some(probe_at - now_ms),
            Breaker::HalfOpen { .. } => Some(1_000),
            _ => None,
        };
        match (rl, open) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        }
    }

    /// Records a successful response from `url`. Returns `(recovered_from_open, store_epoch_changed)`.
    /// Does NOT advance `st.last_store_epoch` on mismatch so rate-limited store-epoch resets preserve detection of
    /// genuine wipes once the 10-minute cooldown elapses.
    fn record_success(
        &self,
        inner: &Arc<Inner>,
        url: &str,
        store_epoch: Option<String>,
    ) -> (bool, Option<String>) {
        if self.shutdown.load(Ordering::SeqCst) {
            return (false, None);
        }
        let mut servers = self.servers.lock().unwrap();
        let st = servers.entry(url.to_owned()).or_default();
        let recovered = matches!(st.breaker, Breaker::Open { .. } | Breaker::HalfOpen { .. });
        if recovered {
            st.breaker_recovery_gen = st.breaker_recovery_gen.saturating_add(1);
        }
        st.breaker = Breaker::Closed { failures: 0 };

        let mut epoch_changed = None;
        if let Some(new_ep) = store_epoch {
            if st.last_store_epoch.is_none() {
                // Hydrate persisted store_epoch on first contact if available.
                drop(servers);
                if self.shutdown.load(Ordering::SeqCst) {
                    return (false, None);
                }
                let persisted = {
                    let mut st = inner.lock();
                    st.quiet = true;
                    get::<String>(&st.provider, &store_epoch_key(url)).ok().flatten()
                };
                servers = self.servers.lock().unwrap();
                let st = servers.entry(url.to_owned()).or_default();
                if let Some(cur) = st.last_store_epoch.as_deref() {
                    if cur != new_ep {
                        epoch_changed = Some(new_ep);
                    }
                } else if let Some(prev) = persisted {
                    st.last_store_epoch = Some(prev.clone());
                    if prev != new_ep {
                        epoch_changed = Some(new_ep);
                    }
                } else {
                    st.last_store_epoch = Some(new_ep.clone());
                    drop(servers);
                    if self.shutdown.load(Ordering::SeqCst) {
                        return (false, None);
                    }
                    let mut st = inner.lock();
                    st.quiet = true;
                    let _ = put(&st.provider, &store_epoch_key(url), &new_ep);
                    return (recovered, None);
                }
            } else if st.last_store_epoch.as_deref() != Some(new_ep.as_str()) {
                epoch_changed = Some(new_ep);
            }
        }
        (recovered, epoch_changed)
    }

    fn record_error(&self, inner: &Arc<Inner>, url: &str, err: &CarrierError) {
        if self.shutdown.load(Ordering::SeqCst) {
            return;
        }
        let now_ms = now();
        let mut transitioned_open = false;
        let trips_breaker = err.is_breaker_trip();
        {
            let mut servers = self.servers.lock().unwrap();
            let st = servers.entry(url.to_owned()).or_default();
            if let CarrierError::RateLimited { retry_after } | CarrierError::Overloaded { retry_after } = err {
                let ms = retry_after
                    .map(|d| d.as_millis().min(600_000) as u64)
                    .unwrap_or(30_000);
                st.rate_limited_until = st.rate_limited_until.max(now_ms.saturating_add(ms.max(1_000)));
                if let Breaker::HalfOpen { trips, .. } = st.breaker {
                    st.breaker = Breaker::Open { trips, probe_at: st.rate_limited_until };
                    transitioned_open = true;
                }
            } else if let Some(retry_after) = err.retry_after() {
                let ms = retry_after.as_millis().min(600_000) as u64;
                st.rate_limited_until = st.rate_limited_until.max(now_ms.saturating_add(ms.max(1_000)));
                if let Breaker::HalfOpen { trips, .. } = st.breaker {
                    st.breaker = Breaker::Open { trips, probe_at: st.rate_limited_until };
                    transitioned_open = true;
                }
            } else if !trips_breaker {
                if let Breaker::HalfOpen { trips, .. } = st.breaker {
                    st.breaker = Breaker::Open { trips, probe_at: now_ms.saturating_add(5_000) };
                    transitioned_open = true;
                }
            } else {
                match st.breaker {
                    Breaker::Closed { failures } => {
                        let next_f = failures + 1;
                        if next_f >= CB_FAILURE_THRESHOLD {
                            let backoff = jitter_ms(CB_BACKOFF_MS[0], now_ms ^ epoch_seed(url.as_bytes()));
                            st.breaker = Breaker::Open { trips: 1, probe_at: now_ms.saturating_add(backoff) };
                            transitioned_open = true;
                        } else {
                            st.breaker = Breaker::Closed { failures: next_f };
                        }
                    }
                    Breaker::Open { probe_at, .. } if now_ms < probe_at => {
                        // Already Open and before probe_at: do not compound trips on concurrent in-flight errors.
                    }
                    Breaker::HalfOpen { trips, .. } | Breaker::Open { trips, .. } => {
                        let next_trips = trips.saturating_add(1);
                        let idx = (next_trips.saturating_sub(1) as usize).min(CB_BACKOFF_MS.len() - 1);
                        let backoff = jitter_ms(CB_BACKOFF_MS[idx], now_ms ^ epoch_seed(url.as_bytes()));
                        st.breaker = Breaker::Open { trips: next_trips, probe_at: now_ms.saturating_add(backoff) };
                        transitioned_open = true;
                    }
                }
            }
        }
        if transitioned_open {
            self.update_group_health_from_breakers(inner);
        }
    }

    /// Runs post-success store-epoch and circuit-recovery transitions; returns `true` iff a store-epoch cursor reset
    /// actually executed (respecting the 10-minute per-URL rate limit).
    fn handle_post_call_transitions(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        url: &str,
        recovered: bool,
        epoch_changed: Option<String>,
    ) -> bool {
        if self.shutdown.load(Ordering::SeqCst) {
            return false;
        }
        let wiped = match epoch_changed {
            Some(new_ep) => self.on_store_epoch_changed(inner, url, &new_ep),
            None => false,
        };
        if recovered {
            self.on_url_recovered(inner, url);
        }
        wiped
    }

    /// Handles `X-Lmk-Store-Epoch` change (server wipe): rate-limited to at most 1 cursor reset per 10 minutes per
    /// URL to prevent flapping/malicious server amplification. Raises the in-flight bit on `store_epoch_gen` while
    /// holding `servers.lock()`, then resets all durable cursors + clears `wire_dedup` and finishes the generation
    /// transition while holding `inner.lock()` (zero lock-order coupling with `servers`). Returns `true` iff a
    /// reset executed.
    fn on_store_epoch_changed(self: &Arc<Self>, inner: &Arc<Inner>, url: &str, new_epoch: &str) -> bool {
        if self.shutdown.load(Ordering::SeqCst) {
            return false;
        }
        let now_check = now();
        let reset_guard = {
            let mut servers = self.servers.lock().unwrap();
            let st = servers.entry(url.to_owned()).or_default();
            if st.last_store_epoch.as_deref() == Some(new_epoch)
                || st
                    .last_store_epoch_reset_at
                    .is_some_and(|t| now_check < t.saturating_add(STORE_EPOCH_RESET_COOLDOWN_MS))
            {
                None
            } else {
                st.last_store_epoch = Some(new_epoch.to_owned());
                st.last_store_epoch_reset_at = Some(now_check);
                // Mark reset in-flight BEFORE releasing `servers.lock()` so no concurrent pull can observe
                // `last_store_epoch == new_epoch` and commit a pre-wipe cursor before `inner.lock()` runs.
                Some(StoreEpochResetGuard::enter(st.store_epoch_gen.clone()))
            }
        };
        let Some(reset_guard) = reset_guard else {
            tracing::debug!("rate-limiting store-epoch cursor reset for {url} (<= 1 per 10 min)");
            return false;
        };
        tracing::info!("carrier {url} rotated store epoch to {new_epoch}; resetting cursors and repairing unheld items");
        let mut st = inner.lock();
        let now_ms = st.tick();
        let _ = put(&st.provider, &store_epoch_key(url), &new_epoch.to_owned());
        let gids: Vec<Vec<u8>> = st.groups.keys().cloned().collect();
        for gid in gids {
            let Some(g) = st.groups.get(&gid) else { continue };
            if !g.mls.active() {
                continue;
            }
            let epochs: Vec<(u64, Vec<String>)> = g.epochs.iter().map(|(&ep, ec)| (ep, ec.carrier_urls.clone())).collect();
            let mut uses_url = false;
            for (ep, urls) in epochs {
                if urls.iter().any(|u| u == url) {
                    uses_url = true;
                    let _ = put(&st.provider, &cursor_key(&gid, ep, url), &0u64);
                }
            }
            if !uses_url {
                continue;
            }
            if let Ok(g) = st.group_mut(&gid)
                && g.rec.pending_epoch_moved.is_some()
                && !g.epoch_moved_in_flight
            {
                g.epoch_moved_retry_step = 0;
                g.epoch_moved_retry_at = None;
                let _ = st.enqueue_pending_epoch_moved(&gid);
            }
            if !st.at_head(&gid) {
                continue;
            }
            let can_reupload = st
                .group(&gid)
                .ok()
                .is_some_and(|g| {
                    g.last_wipe_reupload_at
                        .get(url)
                        .is_none_or(|&t| now_ms >= t.saturating_add(WIPE_REUPLOAD_COOLDOWN_MS))
                });
            if can_reupload {
                if let Ok(g) = st.group_mut(&gid) {
                    g.last_wipe_reupload_at.insert(url.to_owned(), now_ms);
                }
                let _ = st.enqueue_unheld_uploads(&gid);
            }
            if let Ok(g) = st.group_mut(&gid) {
                g.intro_retry_step = 0;
                g.intro_retry_at = None;
                g.summary_retry_step = 0;
                g.summary_retry_at = None;
            }
            let _ = st.enqueue_own_intro(&gid);
            let _ = st.force_summary_reack(&gid, now_ms);
            if let Ok(g) = st.group_mut(&gid) {
                // Force prompt unbatched `/heads` check in case an `EpochMoved` hint was wiped.
                g.next_heads_check_at = now_ms;
            }
        }
        let _ = st.reenqueue_admission_outbox_for_url(url);
        // Clear `wire_dedup` (leaf lock) and complete the generation transition while still holding `inner.lock()`
        // so concurrent `ingest_pull_page` calls serialize strictly before or after this reset without poisoning dedup.
        self.wire_dedup.lock().unwrap().clear();
        reset_guard.finish();
        st.carrier_out.push(CarrierOp::SyncSubscriptions);
        true
    }

    /// Handles `Open -> Closed` circuit breaker recovery: refreshes group carrier health, re-arms failed Summaries,
    /// Intros, EpochMoved hints, committed admissions, and pending joins, runs unheld re-upload sweep (`>= 5m`
    /// cooldown), and resumes any paused `EvictPull`s.
    fn on_url_recovered(self: &Arc<Self>, inner: &Arc<Inner>, url: &str) {
        if self.shutdown.load(Ordering::SeqCst) {
            return;
        }
        self.update_group_health_from_breakers(inner);
        let mut st = inner.lock();
        let now_ms = st.tick();
        let gids: Vec<Vec<u8>> = st.groups.keys().cloned().collect();
        for gid in gids {
            let Some(g) = st.groups.get(&gid) else { continue };
            if !g.mls.active() {
                continue;
            }
            let current = g.mls.epoch();
            let uses_url = g
                .epochs
                .values()
                .any(|ec| ec.carrier_urls.iter().any(|u| u == url));
            if !uses_url {
                continue;
            }
            self.pull_current.lock().unwrap().cooldowns.remove(&gid);
            if let Ok(g) = st.group_mut(&gid) {
                g.evict_catchup_wait_since = None;
                if g.rec.pending_epoch_moved.is_some() && !g.epoch_moved_in_flight {
                    g.epoch_moved_retry_step = 0;
                    g.epoch_moved_retry_at = None;
                    let _ = st.enqueue_pending_epoch_moved(&gid);
                }
            }
            let uses_current_url = st
                .groups
                .get(&gid)
                .and_then(|g| g.epochs.get(&current))
                .is_some_and(|ec| ec.carrier_urls.iter().any(|u| u == url));
            if st.groups.get(&gid).is_some_and(|g| g.waiting) {
                let _ = inner.advance(&mut st, &gid);
                continue;
            }
            if !uses_current_url || !st.at_head(&gid) {
                continue;
            }
            if let Ok(g) = st.group_mut(&gid) {
                g.summary_retry_step = 0;
                g.summary_retry_at = None;
            }
            let _ = st.maybe_mark_summary_dirty(&gid, now_ms);
            if st.groups.get(&gid).is_some_and(|g| g.intro_dirty && !g.intro_in_flight) {
                if let Ok(g) = st.group_mut(&gid) {
                    g.intro_retry_step = 0;
                    g.intro_retry_at = None;
                }
                let _ = st.enqueue_own_intro(&gid);
            }
            let can_reupload = st.group(&gid).ok().is_some_and(|g| {
                g.last_recovery_reupload_at
                    .get(url)
                    .is_none_or(|&t| now_ms >= t.saturating_add(RECOVERY_REUPLOAD_COOLDOWN_MS))
            });
            if can_reupload {
                if let Ok(g) = st.group_mut(&gid) {
                    g.last_recovery_reupload_at.insert(url.to_owned(), now_ms);
                }
                let _ = st.enqueue_unheld_uploads(&gid);
            }
        }
        let _ = st.reenqueue_admission_outbox_for_url(url);
    }

    /// Dispatches one `CarrierOp` produced by a committed `Step`.
    pub(crate) fn dispatch(self: &Arc<Self>, inner: &Arc<Inner>, op: CarrierOp) {
        if self.shutdown.load(Ordering::SeqCst) {
            return;
        }
        match op {
            CarrierOp::UploadHeld { gid, epoch, seq, tag, write_sk, wire, carrier_urls } => {
                self.enqueue_held(inner, gid, epoch, HeldUpload { seq, tag, write_sk, wire, carrier_urls });
            }
            CarrierOp::UploadTerminal { tag, write_sk, wire, carrier_urls } => {
                let mgr = self.clone();
                let inner = inner.clone();
                self.spawn_task(async move {
                    let _ = mgr.put_multi(&inner, &carrier_urls, &tag, &write_sk, wire).await;
                });
            }
            CarrierOp::UploadSummary { gid, epoch, digest, signed_at, tag, write_sk, wire, carrier_urls } => {
                let mgr = self.clone();
                let inner = inner.clone();
                let gid_task = gid.clone();
                self.spawn_group_task(gid, async move {
                    let ok = mgr.put_multi(&inner, &carrier_urls, &tag, &write_sk, wire).await;
                    if mgr.shutdown.load(Ordering::SeqCst) {
                        return;
                    }
                    let mut st = inner.lock();
                    let now_ms = st.tick();
                    if let Some(g) = st.groups.get_mut(&gid_task) {
                        g.summary_in_flight = false;
                        if ok {
                            g.rec.summary_pub_epoch = epoch;
                            g.rec.summary_pub_digest = digest;
                            g.rec.summary_pub_at = signed_at;
                            g.rec.summary_published = true;
                            g.summary_retry_step = 0;
                            g.summary_retry_at = None;
                            let _ = st.save(&gid_task);
                            let _ = st.maybe_mark_summary_dirty(&gid_task, now_ms);
                        } else {
                            let step = g.summary_retry_step;
                            let idx = (step as usize).min(OUTBOX_RETRY_BACKOFF_MS.len() - 1);
                            g.summary_retry_step = step.saturating_add(1);
                            g.summary_retry_at = Some(now_ms.saturating_add(OUTBOX_RETRY_BACKOFF_MS[idx]));
                            g.summary_dirty = true;
                            g.summary_dirty_at.get_or_insert(now_ms);
                        }
                    }
                });
            }
            CarrierOp::UploadIntro { gid, tag, write_sk, wire, carrier_urls } => {
                let mgr = self.clone();
                let inner = inner.clone();
                let gid_task = gid.clone();
                self.spawn_group_task(gid, async move {
                    let ok = mgr.put_multi(&inner, &carrier_urls, &tag, &write_sk, wire).await;
                    if mgr.shutdown.load(Ordering::SeqCst) {
                        return;
                    }
                    let mut st = inner.lock();
                    let now_ms = st.tick();
                    if let Some(g) = st.groups.get_mut(&gid_task) {
                        g.intro_in_flight = false;
                        if ok {
                            g.intro_retry_step = 0;
                            g.intro_retry_at = None;
                        } else {
                            let step = g.intro_retry_step;
                            let idx = (step as usize).min(OUTBOX_RETRY_BACKOFF_MS.len() - 1);
                            g.intro_retry_step = step.saturating_add(1);
                            g.intro_retry_at = Some(now_ms.saturating_add(OUTBOX_RETRY_BACKOFF_MS[idx]));
                            g.intro_dirty = true;
                        }
                    }
                });
            }
            CarrierOp::UploadJoinRequest { secret_hash, tag, write_sk, wire, carrier_urls } => {
                let mgr = self.clone();
                let inner = inner.clone();
                self.spawn_task(async move {
                    let ok = mgr.put_multi(&inner, &carrier_urls, &tag, &write_sk, wire).await;
                    if mgr.shutdown.load(Ordering::SeqCst) {
                        return;
                    }
                    let mut st = inner.lock();
                    let now_ms = st.tick();
                    if !st.pending_joins.contains_key(&secret_hash) {
                        st.joining_retry.remove(&secret_hash);
                        st.quiet = true;
                        return;
                    }
                    let entry = st.joining_retry.entry(secret_hash).or_default();
                    entry.in_flight = false;
                    let step = entry.step;
                    entry.step = step.saturating_add(1);
                    let delay = if ok {
                        let idx = (step as usize).min(JOIN_REUPLOAD_BACKOFF_MS.len() - 1);
                        JOIN_REUPLOAD_BACKOFF_MS[idx]
                    } else {
                        let idx = (step as usize).min(OUTBOX_RETRY_BACKOFF_MS.len() - 1);
                        OUTBOX_RETRY_BACKOFF_MS[idx]
                    };
                    entry.next_at = now_ms.saturating_add(delay);
                });
            }
            CarrierOp::UploadEpochMoved { gid, ending_epoch, tag, write_sk, wire, carrier_urls } => {
                let mgr = self.clone();
                let inner = inner.clone();
                let gid_task = gid.clone();
                self.spawn_group_task(gid, async move {
                    let ok = mgr.put_multi(&inner, &carrier_urls, &tag, &write_sk, wire).await;
                    if mgr.shutdown.load(Ordering::SeqCst) {
                        return;
                    }
                    let mut st = inner.lock();
                    let now_ms = st.tick();
                    if let Some(g) = st.groups.get_mut(&gid_task) {
                        g.epoch_moved_in_flight = false;
                        if ok {
                            if g.rec.pending_epoch_moved.as_ref().is_some_and(|(ep, _)| *ep == ending_epoch) {
                                g.rec.pending_epoch_moved = None;
                                g.epoch_moved_retry_step = 0;
                                g.epoch_moved_retry_at = None;
                                let _ = st.save(&gid_task);
                            }
                        } else if g.rec.pending_epoch_moved.is_some() {
                            let step = g.epoch_moved_retry_step;
                            let idx = (step as usize).min(OUTBOX_RETRY_BACKOFF_MS.len() - 1);
                            g.epoch_moved_retry_step = step.saturating_add(1);
                            g.epoch_moved_retry_at = Some(now_ms.saturating_add(OUTBOX_RETRY_BACKOFF_MS[idx]));
                        }
                    }
                });
            }
            CarrierOp::UploadJoinResponse { gid, admitting_epoch, tag, write_sk, wire, carrier_urls } => {
                let mgr = self.clone();
                let inner = inner.clone();
                let gid_task = gid.clone();
                self.spawn_group_task(gid, async move {
                    let ok = mgr.put_multi(&inner, &carrier_urls, &tag, &write_sk, wire).await;
                    if mgr.shutdown.load(Ordering::SeqCst) {
                        return;
                    }
                    let Some(epoch) = admitting_epoch else {
                        return;
                    };
                    let mut st = inner.lock();
                    let now_ms = st.tick();
                    if !st.groups.contains_key(&gid_task) {
                        st.admitting_retry.remove(&(gid_task, epoch));
                        return;
                    }
                    let key = admitting_key(&gid_task, epoch);
                    if ok {
                        st.admitting_retry.remove(&(gid_task, epoch));
                        if st.provider.get(&key).ok().flatten().is_some() {
                            let _ = st.provider.delete(&key);
                            st.scrub = true;
                        }
                    } else if st.provider.get(&key).ok().flatten().is_some() {
                        let entry = st.admitting_retry.entry((gid_task, epoch)).or_default();
                        entry.in_flight = false;
                        let step = entry.step;
                        let idx = (step as usize).min(OUTBOX_RETRY_BACKOFF_MS.len() - 1);
                        entry.step = step.saturating_add(1);
                        entry.next_at = now_ms.saturating_add(OUTBOX_RETRY_BACKOFF_MS[idx]);
                    } else {
                        st.admitting_retry.remove(&(gid_task, epoch));
                    }
                });
            }
            CarrierOp::EvictPull { gid, position, targets } => {
                let mgr = self.clone();
                let inner = inner.clone();
                let gid_task = gid.clone();
                self.spawn_group_task(gid, async move {
                    mgr.run_evict_pull(&inner, gid_task, position, targets).await;
                });
            }
            CarrierOp::PullCurrent { gid } => {
                let now_ms = now();
                {
                    let mut pc = self.pull_current.lock().unwrap();
                    if pc.in_flight.contains(&gid) {
                        return;
                    }
                    if let Some(&(_, next_at)) = pc.cooldowns.get(&gid)
                        && now_ms < next_at
                    {
                        return;
                    }
                    pc.in_flight.insert(gid.clone());
                }
                let mgr = self.clone();
                let inner = inner.clone();
                let gid_task = gid.clone();
                self.spawn_group_task(gid, async move {
                    struct PullCurrentGuard {
                        mgr: Arc<CarrierManager>,
                        gid: Vec<u8>,
                    }
                    impl Drop for PullCurrentGuard {
                        fn drop(&mut self) {
                            if let Ok(mut pc) = self.mgr.pull_current.lock() {
                                pc.in_flight.remove(&self.gid);
                            }
                        }
                    }
                    let _guard = PullCurrentGuard { mgr: mgr.clone(), gid: gid_task.clone() };
                    let swept = mgr.pull_current(&inner, &gid_task, Duration::from_secs(10)).await;
                    if mgr.shutdown.load(Ordering::SeqCst) {
                        return;
                    }
                    let mut pc = mgr.pull_current.lock().unwrap();
                    if swept {
                        pc.cooldowns.remove(&gid_task);
                    } else {
                        let entry = pc.cooldowns.entry(gid_task).or_insert((0, 0));
                        let idx = (entry.0 as usize).min(PULL_CURRENT_COOLDOWN_MS.len() - 1);
                        entry.0 = entry.0.saturating_add(1);
                        entry.1 = now().saturating_add(PULL_CURRENT_COOLDOWN_MS[idx]);
                    }
                });
            }
            CarrierOp::SyncSubscriptions => {
                self.sync_subscriptions(inner);
            }
            CarrierOp::ForgetGroup(gid) => {
                self.held_queues.lock().unwrap().retain(|(g, _), _| *g != gid);
                if let Some(handles) = self.group_tasks.lock().unwrap().remove(&gid) {
                    for h in handles {
                        h.abort();
                    }
                }
                {
                    let mut w = self.wakeup.lock().unwrap();
                    w.in_flight.remove(&gid);
                    w.cooldowns.retain(|(g, _), _| *g != gid);
                }
                {
                    let mut pc = self.pull_current.lock().unwrap();
                    pc.in_flight.remove(&gid);
                    pc.cooldowns.remove(&gid);
                }
                self.epoch_moved_verify_times.lock().unwrap().remove(&gid);
                self.sync_subscriptions(inner);
            }
        }
    }

    /// Serializes own `HeldInline` uploads strictly in ascending `seq` order per `(gid, epoch)`.
    fn enqueue_held(self: &Arc<Self>, inner: &Arc<Inner>, gid: Vec<u8>, epoch: u64, upload: HeldUpload) {
        let should_spawn = {
            let mut queues = self.held_queues.lock().unwrap();
            let entry = queues.entry((gid.clone(), epoch)).or_default();
            // Insert maintaining ascending seq order (and replacing duplicate seqs with identical wire).
            if let Some(pos) = entry.queue.iter().position(|u| u.seq >= upload.seq) {
                if entry.queue[pos].seq == upload.seq {
                    entry.queue[pos] = upload;
                } else {
                    entry.queue.insert(pos, upload);
                }
            } else {
                entry.queue.push_back(upload);
            }
            if entry.running {
                false
            } else {
                entry.running = true;
                true
            }
        };
        if !should_spawn {
            return;
        }
        let mgr = self.clone();
        let inner = inner.clone();
        let gid_task = gid.clone();
        self.spawn_group_task(gid, async move {
            loop {
                if mgr.shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let next = {
                    let mut queues = mgr.held_queues.lock().unwrap();
                    let Some(entry) = queues.get_mut(&(gid_task.clone(), epoch)) else {
                        break;
                    };
                    match entry.queue.pop_front() {
                        Some(item) => item,
                        None => {
                            entry.running = false;
                            queues.remove(&(gid_task.clone(), epoch));
                            break;
                        }
                    }
                };
                let _ = mgr
                    .put_multi(&inner, &next.carrier_urls, &next.tag, &next.write_sk, next.wire)
                    .await;
            }
        });
    }

    /// Writes `wire` concurrently to ALL non-`Open` URLs in `urls` (succeeding if `>= 1` returns `Ok`).
    /// Uses `JoinSet` so aborting the parent task on `Node::shutdown()` aborts all child PUTs cleanly.
    async fn put_multi(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        urls: &[String],
        tag: &[u8; 32],
        write_sk: &SigningKey,
        wire: Vec<u8>,
    ) -> bool {
        if urls.is_empty() || self.shutdown.load(Ordering::SeqCst) {
            return false;
        }
        let now_ms = now();
        let targets: Vec<(String, AttemptGuard)> = urls
            .iter()
            .filter_map(|u| self.try_acquire_attempt(u, now_ms).map(|guard| (u.clone(), guard)))
            .collect();
        if targets.is_empty() {
            return false;
        }
        let mut set = JoinSet::new();
        for (url, attempt) in targets {
            let mgr = self.clone();
            let inner = inner.clone();
            let tag = *tag;
            let write_sk = write_sk.clone();
            let wire = wire.clone();
            set.spawn(async move {
                let _attempt = attempt;
                let carrier = match mgr.get_carrier(&url) {
                    Ok(c) => c,
                    Err(err) => {
                        tracing::debug!("carrier handle for {url} failed: {err:#}");
                        mgr.record_error(&inner, &url, &CarrierError::Transport(format!("{err:#}")));
                        return false;
                    }
                };
                match carrier.put(&tag, &write_sk, wire).await {
                    Ok(store_epoch) => {
                        let (recovered, changed) = mgr.record_success(&inner, &url, store_epoch);
                        mgr.handle_post_call_transitions(&inner, &url, recovered, changed);
                        true
                    }
                    Err(err) => {
                        tracing::debug!("carrier put to {url} failed: {err}");
                        mgr.record_error(&inner, &url, &err);
                        false
                    }
                }
            });
        }
        let mut any_ok = false;
        while let Some(res) = set.join_next().await {
            if let Ok(true) = res {
                any_ok = true;
            }
        }
        any_ok
    }

    /// Rebuilds the active subscription map from `State` and starts/notifies per-URL watcher tasks.
    /// Suppresses group `tag_e` subscriptions while `!st.at_head(gid)`.
    pub(crate) fn sync_subscriptions(self: &Arc<Self>, inner: &Arc<Inner>) {
        if self.shutdown.load(Ordering::SeqCst) {
            return;
        }
        let mut new_subs: HashMap<String, HashMap<[u8; 32], Vec<TagRole>>> = HashMap::new();
        {
            let mut st = inner.lock();
            st.quiet = true;
            let now_corrected = corrected();
            for (gid, g) in &st.groups {
                if !g.mls.active() || !st.at_head(gid) {
                    continue;
                }
                let epoch = g.mls.epoch();
                if let Some(ec) = g.epochs.get(&epoch) {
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
        let mut pulled_once: HashSet<[u8; 32]> = HashSet::new();
        let mut ephemeral_cursors: HashMap<[u8; 32], u64> = HashMap::new();
        let gen_arc = self.store_epoch_gen_arc(&url);
        let mut last_gen = gen_arc.load(Ordering::Acquire) & !STORE_EPOCH_IN_FLIGHT_MASK;
        let mut last_recovery_gen = self.breaker_recovery_gen(&url);

        loop {
            if self.shutdown.load(Ordering::SeqCst) {
                return;
            }
            // F32: reset `pulled_once` and `ephemeral_cursors` whenever any task processed a store-epoch wipe.
            let cur_gen = gen_arc.load(Ordering::Acquire) & !STORE_EPOCH_IN_FLIGHT_MASK;
            if cur_gen != last_gen {
                last_gen = cur_gen;
                pulled_once.clear();
                ephemeral_cursors.clear();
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
                ephemeral_cursors.retain(|t, _| {
                    tag_map.get(t).is_some_and(|rs| rs.iter().any(|r| !matches!(r, TagRole::GroupEpoch { .. })))
                });
                pulled_once.retain(|t| {
                    tag_map.get(t).is_some_and(|rs| rs.iter().any(|r| !matches!(r, TagRole::GroupEpoch { .. })))
                });
            }
            if tag_map.is_empty() {
                let notified = self.sub_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.shutdown.load(Ordering::SeqCst) {
                    return;
                }
                if self.sub_version.load(Ordering::SeqCst) == ver {
                    notified.await;
                }
                continue;
            }

            // Prune pulled_once for tags no longer subscribed.
            pulled_once.retain(|t| tag_map.contains_key(t));
            ephemeral_cursors.retain(|t, _| tag_map.contains_key(t));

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
                if pulled_once.contains(&tag) {
                    continue;
                }
                let sweep_started = now();
                match self.pull_tag_to_head(&inner, &url, &carrier, tag, roles, &mut ephemeral_cursors, None).await {
                    Ok(backpressure) => {
                        pulled_once.insert(tag);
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
                let mut st = inner.lock();
                st.quiet = true;
                for (&tag, roles) in &tag_map {
                    let c = self.read_cursor_for_roles(&st, &url, tag, roles, &ephemeral_cursors);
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
                if self.shutdown.load(Ordering::SeqCst) {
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
                        let (recovered, epoch_changed) = self.record_success(&inner, &url, watch_res.store_epoch);
                        let wiped = self.handle_post_call_transitions(&inner, &url, recovered, epoch_changed);
                        let cur_gen = gen_arc.load(Ordering::Acquire) & !STORE_EPOCH_IN_FLIGHT_MASK;
                        if wiped || cur_gen != last_gen {
                            // Server wiped: re-pull every subscribed tag from cursor 0!
                            last_gen = cur_gen;
                            pulled_once.clear();
                            ephemeral_cursors.clear();
                            break;
                        }
                        for (ready_tag, head_cursor) in watch_res.ready {
                            let Some(roles) = tag_map.get(&ready_tag) else { continue };
                            let head_seq = head_cursor.as_u64().unwrap_or(0);
                            let cur_seq = {
                                let mut st = inner.lock();
                                st.quiet = true;
                                self.read_cursor_for_roles(&st, &url, ready_tag, roles, &ephemeral_cursors)
                            };
                            if head_seq <= cur_seq {
                                continue;
                            }
                            let sweep_started = now();
                            match self
                                .pull_tag_to_head(&inner, &url, &carrier, ready_tag, roles, &mut ephemeral_cursors, None)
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

    fn read_cursor_for_roles(
        &self,
        st: &State,
        url: &str,
        tag: [u8; 32],
        roles: &[TagRole],
        ephemeral: &HashMap<[u8; 32], u64>,
    ) -> u64 {
        let mut min_cursor: Option<u64> = None;
        for role in roles {
            let c = match role {
                TagRole::GroupEpoch { gid, epoch, .. } => {
                    let durable = get::<u64>(&st.provider, &cursor_key(gid, *epoch, url))
                        .ok()
                        .flatten()
                        .unwrap_or(0);
                    let skip = ephemeral.get(&tag).copied().unwrap_or(0);
                    durable.max(skip)
                }
                TagRole::InviteReq { .. } | TagRole::InviteResp { .. } => ephemeral.get(&tag).copied().unwrap_or(0),
            };
            min_cursor = Some(min_cursor.map_or(c, |m| m.min(c)));
        }
        min_cursor.unwrap_or(0)
    }

    /// Paginated `/sf/1/pull` from persisted `durable_cursor` until `!has_more`, committing each page + cursor
    /// atomically inside ONE `Step` transaction. Returns `Ok(true)` iff local receive-bucket backpressure paused
    /// cursor advancement before the end of the page.
    #[allow(clippy::too_many_arguments)]
    async fn pull_tag_to_head(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        url: &str,
        carrier: &Arc<dyn EnvelopeCarrier>,
        tag: [u8; 32],
        roles: &[TagRole],
        ephemeral: &mut HashMap<[u8; 32], u64>,
        per_page_timeout: Option<Duration>,
    ) -> Result<bool, CarrierError> {
        let gen_arc = self.store_epoch_gen_arc(url);
        loop {
            if self.shutdown.load(Ordering::SeqCst) {
                return Ok(false);
            }
            // Wait out any in-flight store-epoch cursor reset before sampling `gen_before` and reading cursors.
            let gen_before = gen_arc.load(Ordering::Acquire);
            if (gen_before & STORE_EPOCH_IN_FLIGHT_MASK) != 0 {
                tokio::task::yield_now().await;
                continue;
            }
            let cur_seq = {
                let mut st = inner.lock();
                st.quiet = true;
                self.read_cursor_for_roles(&st, url, tag, roles, ephemeral)
            };
            let cursor = Cursor::from_u64(cur_seq);
            let page: PullPage = match per_page_timeout {
                Some(limit) => match timeout(limit, carrier.pull(&tag, &cursor, PULL_PAGE_LIMIT)).await {
                    Ok(res) => res?,
                    Err(_) => return Err(CarrierError::Timeout),
                },
                None => carrier.pull(&tag, &cursor, PULL_PAGE_LIMIT).await?,
            };
            // Check BEFORE `record_success` so a stale pre-wipe response cannot trigger a reverse store-epoch reset.
            if gen_arc.load(Ordering::Acquire) != gen_before {
                ephemeral.insert(tag, 0);
                continue;
            }
            let (recovered, epoch_changed) = self.record_success(inner, url, page.store_epoch.clone());
            let wiped = self.handle_post_call_transitions(inner, url, recovered, epoch_changed);
            if wiped || gen_arc.load(Ordering::Acquire) != gen_before {
                ephemeral.insert(tag, 0);
                // Re-loop from cursor 0 after wipe without clobbering the reset cursor with stale pre-wipe `next_seq`.
                continue;
            }
            if recovered
                && roles.iter().all(|r| matches!(r, TagRole::GroupEpoch { .. }))
                && ephemeral.remove(&tag).is_some()
            {
                // L1: on breaker recovery, drop any pre-outage in-memory empty-page skip and re-pull from durable cursor.
                continue;
            }
            let next_seq = page.next_cursor.as_u64().unwrap_or(cur_seq);
            match self.ingest_pull_page(inner, url, tag, roles, &page, next_seq, ephemeral, &gen_arc, gen_before) {
                IngestOutcome::Wiped => {
                    ephemeral.insert(tag, 0);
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

    /// Ingests one `/pull` page atomically inside ONE `Step` transaction (for group boxes) and spawns async handlers
    /// for verified `EpochMoved` wakeups, `SfJoinRequest`s, and `SfJoinResponse`s.
    #[allow(clippy::too_many_arguments)]
    fn ingest_pull_page(
        self: &Arc<Self>,
        inner: &Arc<Inner>,
        url: &str,
        tag: [u8; 32],
        roles: &[TagRole],
        page: &PullPage,
        next_seq: u64,
        ephemeral: &mut HashMap<[u8; 32], u64>,
        gen_arc: &AtomicU64,
        gen_before: u64,
    ) -> IngestOutcome {
        if self.shutdown.load(Ordering::SeqCst) {
            return IngestOutcome::Ok;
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

        let mut wakeup_candidates: Vec<WakeupCandidate> = Vec::new();
        let mut join_reqs: Vec<DecodedJoinReq> = Vec::new();
        let mut join_resps: Vec<([u8; 32], [u8; 32], SfJoinResponse)> = Vec::new();
        let mut any_summary = false;
        let mut group_items: Vec<DecodedGroupItem> = Vec::new();

        // Open outer envelopes, enforce raw size caps, deserialize JSON, and verify Summary/Intro Ed25519 signatures
        // OUTSIDE `inner.lock()` so malformed/forged floods never stall `Mutex<State>`.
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

        // Atomic Step transaction: verify `store_epoch_gen` has not advanced while holding `inner.lock()`, then record
        // `wire_dedup` per accepted item, ingest all decoded group items, and advance `durable_cursor` monotonically.
        let mut backpressure_cursors: HashMap<(Vec<u8>, u64), u64> = HashMap::new();
        {
            if self.shutdown.load(Ordering::SeqCst) {
                return IngestOutcome::Ok;
            }
            let mut st = inner.lock();
            if gen_arc.load(Ordering::Acquire) != gen_before {
                st.quiet = true;
                return IngestOutcome::Wiped;
            }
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
                        match inner.take_from_carrier(&mut st, &decoded.gid, ciphertext) {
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
        }

        if any_summary {
            inner.heard.notify_waiters();
        }
        // Verify EpochMoved signatures OUTSIDE `inner.lock()` with per-group rate limiting.
        let mut woke_groups: HashSet<(Vec<u8>, u64)> = HashSet::new();
        for WakeupCandidate { gid, cur_epoch, auth, head } in wakeup_candidates {
            if woke_groups.contains(&(gid.clone(), cur_epoch)) {
                continue;
            }
            {
                let now_ms = now();
                let mut map = self.epoch_moved_verify_times.lock().unwrap();
                let times = map.entry(gid.clone()).or_default();
                while times.front().is_some_and(|&t| now_ms.saturating_sub(t) >= 60_000) {
                    times.pop_front();
                }
                if times.len() >= EPOCH_MOVED_VERIFY_PER_MIN {
                    continue;
                }
                times.push_back(now_ms);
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
        for DecodedJoinReq { seq, gid, invite_hash, invite_sk, joiner_eph_pk, join } in join_reqs {
            let Ok(permit) = self.join_handler_sem.clone().try_acquire_owned() else {
                tracing::debug!(
                    "deferring concurrent join request at seq {seq} for {} (semaphore full)",
                    hex(&gid)
                );
                join_backpressure_cursor = Some(seq.saturating_sub(1));
                break;
            };
            let Some(slot) = inner.try_reserve_join_request_slot(&gid, invite_hash) else {
                drop(permit);
                tracing::debug!(
                    "deferring rate-limited join request at seq {seq} for {}",
                    hex(&gid)
                );
                join_backpressure_cursor = Some(seq.saturating_sub(1));
                break;
            };
            let inner = inner.clone();
            let gid_task = gid.clone();
            self.spawn_group_task(gid, async move {
                let _permit = permit;
                inner.handle_join_request(gid_task, invite_hash, invite_sk, joiner_eph_pk, join, slot).await;
            });
        }
        let has_invite_role =
            roles.iter().any(|r| matches!(r, TagRole::InviteReq { .. } | TagRole::InviteResp { .. }));
        if page.items.is_empty() {
            // L1: keep empty-page skips strictly in-memory so expired/evicted tags don't spin `/sf/1/watch`,
            // while never persisting them to SQLite and rejecting implausible `> i64::MAX` values.
            if next_seq <= i64::MAX as u64 {
                let e = ephemeral.entry(tag).or_insert(0);
                *e = (*e).max(next_seq);
            }
        } else if has_invite_role {
            let target = match join_backpressure_cursor {
                Some(capped) => capped,
                None => next_seq,
            };
            if target <= i64::MAX as u64 {
                let e = ephemeral.entry(tag).or_insert(0);
                *e = (*e).max(target);
            }
        } else {
            ephemeral.remove(&tag);
        }
        for (secret_hash, sender_eph_pk, resp) in join_resps {
            let inner = inner.clone();
            self.spawn_task(async move {
                inner.handle_join_response(secret_hash, sender_eph_pk, resp).await;
            });
        }
        if backpressure_cursors.is_empty() && join_backpressure_cursor.is_none() {
            IngestOutcome::Ok
        } else {
            IngestOutcome::Backpressure
        }
    }

    /// Single-flight `WakeupGate` with per-`(gid, epoch)` no-op exponential cooldown (`5s -> 15s -> 45s -> 120s -> 300s`).
    fn trigger_wakeup(self: &Arc<Self>, inner: &Arc<Inner>, gid: Vec<u8>, epoch: u64) {
        if self.shutdown.load(Ordering::SeqCst) {
            return;
        }
        let now_ms = now();
        {
            let mut w = self.wakeup.lock().unwrap();
            if w.in_flight.contains(&gid) {
                return;
            }
            if let Some(&(_, next_at)) = w.cooldowns.get(&(gid.clone(), epoch))
                && now_ms < next_at
            {
                return;
            }
            w.in_flight.insert(gid.clone());
        }
        let mgr = self.clone();
        let inner = inner.clone();
        let gid_task = gid.clone();
        self.spawn_group_task(gid, async move {
            let _ = inner.read_group(&gid_task).await;
            if mgr.shutdown.load(Ordering::SeqCst) {
                return;
            }
            let new_epoch = {
                let mut st = inner.lock();
                st.quiet = true;
                st.groups.get(&gid_task).map(|g| g.mls.epoch())
            };
            let mut w = mgr.wakeup.lock().unwrap();
            w.in_flight.remove(&gid_task);
            if new_epoch == Some(epoch) {
                // No-op poll: apply exponential backoff for (gid, epoch).
                let entry = w.cooldowns.entry((gid_task, epoch)).or_insert((0, 0));
                let idx = (entry.0 as usize).min(WAKEUP_COOLDOWN_MS.len() - 1);
                entry.0 = entry.0.saturating_add(1);
                entry.1 = now().saturating_add(WAKEUP_COOLDOWN_MS[idx]);
            } else {
                // Epoch advanced (or group left): clear cooldowns for `gid`.
                w.cooldowns.retain(|(g, _), _| *g != gid_task);
            }
        });
    }

    /// Updates `sweep_gen`, `last_sweep_started_at`, `active_healthy_servers`, and `carrier_degraded` after a pull
    /// completes on a single-URL group (multi-URL groups update full sweep gen via `pull_current`).
    fn note_group_pull_completed(&self, inner: &Arc<Inner>, url: &str, roles: &[TagRole], sweep_started: u64) {
        if self.shutdown.load(Ordering::SeqCst) {
            return;
        }
        let mut st = inner.lock();
        for role in roles {
            let TagRole::GroupEpoch { gid, epoch, .. } = role else { continue };
            let Some(g) = st.groups.get_mut(gid) else { continue };
            if g.mls.epoch() != *epoch {
                continue;
            }
            let Some(ec) = g.epochs.get(epoch) else { continue };
            let total_urls = ec.carrier_urls.len();
            let degraded = ec.carrier_urls.iter().any(|u| self.is_open(u));
            let healthy = ec.carrier_urls.iter().filter(|u| !self.is_open(u)).count();
            g.active_healthy_servers = healthy;
            g.carrier_degraded = degraded;
            // For single-URL groups (or when only 1 non-Open URL exists), this pull is a complete sweep across all non-Open URLs!
            if (total_urls <= 1 || healthy == 1) && ec.carrier_urls.iter().any(|u| u == url) {
                g.sweep_gen = g.sweep_gen.saturating_add(1);
                g.last_sweep_started_at = g.last_sweep_started_at.max(sweep_started);
            }
        }
    }

    fn update_group_health_from_breakers(&self, inner: &Arc<Inner>) {
        if self.shutdown.load(Ordering::SeqCst) {
            return;
        }
        let now_ms = now();
        let mut st = inner.lock();
        for (gid, g) in st.groups.iter_mut() {
            let epoch = g.mls.epoch();
            if let Some(ec) = g.epochs.get(&epoch) {
                g.carrier_degraded = ec.carrier_urls.iter().any(|u| self.is_open(u));
                g.active_healthy_servers = ec.carrier_urls.iter().filter(|u| !self.is_open(u)).count();
                if g.active_healthy_servers == 0 && g.next_heads_check_at > 0 {
                    let clamp = now_ms + jitter_pct(HEADS_OFFLINE_MS, 20, now_ms ^ epoch_seed(gid));
                    g.next_heads_check_at = g.next_heads_check_at.min(clamp);
                }
            }
        }
    }

    /// Runs a bounded full pull sweep of `gid`'s current epoch across ALL non-`Open` carrier URLs.
    /// Increments `g.sweep_gen` and stamps `g.last_sweep_started_at` ONLY when `>= 1` server succeeded across all
    /// non-`Open` URLs. Returns whether a complete sweep succeeded.
    pub(crate) async fn pull_current(self: &Arc<Self>, inner: &Arc<Inner>, gid: &[u8], limit: Duration) -> bool {
        if self.shutdown.load(Ordering::SeqCst) {
            return false;
        }
        let Some((epoch, ec)) = ({
            let mut st = inner.lock();
            st.quiet = true;
            st.groups
                .get(gid)
                .filter(|g| g.mls.active())
                .and_then(|g| {
                    let ep = g.mls.epoch();
                    g.epochs.get(&ep).cloned().map(|ec| (ep, ec))
                })
        }) else {
            return false;
        };
        let sweep_started = now();
        let roles = vec![TagRole::GroupEpoch {
            gid: gid.to_vec(),
            epoch,
            outer_aead_key: ec.keys.outer_aead_key,
        }];
        let mut ephemeral = HashMap::new();
        let mut healthy_ok = 0usize;
        let mut all_non_open_ok = true;
        let now_ms = now();
        for url in &ec.carrier_urls {
            let Some(_attempt) = self.try_acquire_attempt(url, now_ms) else {
                if !self.is_open(url) {
                    all_non_open_ok = false;
                }
                continue;
            };
            let carrier = match self.get_carrier(url) {
                Ok(c) => c,
                Err(err) => {
                    tracing::debug!("pull_current handle for {url} failed: {err:#}");
                    self.record_error(inner, url, &CarrierError::Transport(format!("{err:#}")));
                    all_non_open_ok = false;
                    continue;
                }
            };
            match self
                .pull_tag_to_head(inner, url, &carrier, ec.keys.tag, &roles, &mut ephemeral, Some(limit))
                .await
            {
                Ok(backpressure) => {
                    if backpressure {
                        all_non_open_ok = false;
                    } else {
                        healthy_ok += 1;
                    }
                }
                Err(err) => {
                    tracing::debug!("pull_current on {url} failed: {err}");
                    self.record_error(inner, url, &err);
                    all_non_open_ok = false;
                }
            }
        }
        if self.shutdown.load(Ordering::SeqCst) {
            return false;
        }
        let (healthy, degraded) = {
            let servers = self.servers.lock().unwrap();
            let mut healthy = 0usize;
            let mut degraded = false;
            for u in &ec.carrier_urls {
                if matches!(servers.get(u).map(|s| &s.breaker), Some(Breaker::Open { .. })) {
                    degraded = true;
                } else {
                    healthy += 1;
                }
            }
            (healthy, degraded)
        };
        let swept_all = healthy_ok >= 1 && all_non_open_ok;
        let mut st = inner.lock();
        if let Some(g) = st.groups.get_mut(gid)
            && g.mls.epoch() == epoch
        {
            g.active_healthy_servers = healthy;
            g.carrier_degraded = degraded;
            if swept_all {
                g.sweep_gen = g.sweep_gen.saturating_add(1);
                g.last_sweep_started_at = g.last_sweep_started_at.max(sweep_started);
            }
            st.quiet = !swept_all;
        } else {
            st.quiet = true;
        }
        swept_all
    }

    /// Executes async `EvictPull` outside `Step`: pulls each target `(epoch, tag, remaining_carrier_urls)` with
    /// `10 s` timeout, ingests atomically in `Step`s, records each drained URL in `g.evict_pulled_urls`, and marks
    /// `g.evict_pulled` ONLY once ALL non-`Open` URLs for that epoch complete (retrying failed URLs until
    /// `EVICT_WAIT_*` elapses).
    async fn run_evict_pull(self: &Arc<Self>, inner: &Arc<Inner>, gid: Vec<u8>, position: u64, targets: Vec<EvictTarget>) {
        struct EvictGuard {
            inner: Arc<Inner>,
            gid: Vec<u8>,
            position: u64,
            armed: bool,
        }
        impl Drop for EvictGuard {
            fn drop(&mut self) {
                if self.armed {
                    if let Ok(mut st) = self.inner.state.lock()
                        && let Some(g) = st.groups.get_mut(&self.gid)
                        && g.evict_in_flight == Some(self.position)
                    {
                        g.evict_in_flight = None;
                    }
                    self.inner.poke.notify_one();
                }
            }
        }
        let mut guard = EvictGuard { inner: inner.clone(), gid: gid.clone(), position, armed: true };

        struct TargetOutcome {
            epoch: u64,
            ok_urls: Vec<String>,
            all_non_open_ok: bool,
        }
        let mut outcomes: Vec<TargetOutcome> = Vec::with_capacity(targets.len());
        let mut any_server_ok = false;
        let mut ephemeral = HashMap::new();
        let now_ms = now();

        for target in &targets {
            let roles = vec![TagRole::GroupEpoch {
                gid: gid.clone(),
                epoch: target.epoch,
                outer_aead_key: target.outer_aead_key,
            }];
            let mut ok_urls = Vec::new();
            let mut all_non_open_ok = true;
            for url in &target.carrier_urls {
                let Some(_attempt) = self.try_acquire_attempt(url, now_ms) else {
                    if !self.is_open(url) {
                        all_non_open_ok = false;
                    }
                    continue;
                };
                let carrier = match self.get_carrier(url) {
                    Ok(c) => c,
                    Err(err) => {
                        tracing::debug!("EvictPull handle for {url} failed: {err:#}");
                        self.record_error(inner, url, &CarrierError::Transport(format!("{err:#}")));
                        all_non_open_ok = false;
                        continue;
                    }
                };
                match self
                    .pull_tag_to_head(inner, url, &carrier, target.tag, &roles, &mut ephemeral, Some(EVICT_PULL_TIMEOUT))
                    .await
                {
                    Ok(backpressure) => {
                        if backpressure {
                            all_non_open_ok = false;
                        } else {
                            ok_urls.push(url.clone());
                            any_server_ok = true;
                        }
                    }
                    Err(err) => {
                        tracing::debug!("EvictPull on {url} for epoch {} failed: {err}", target.epoch);
                        self.record_error(inner, url, &err);
                        all_non_open_ok = false;
                    }
                }
            }
            outcomes.push(TargetOutcome { epoch: target.epoch, ok_urls, all_non_open_ok });
        }

        if self.shutdown.load(Ordering::SeqCst) {
            guard.armed = false;
            return;
        }

        {
            let mut st = inner.lock();
            guard.armed = false;
            let now_ms = st.tick();
            let mut any_epoch_drained = false;
            let timed_out;
            if let Some(g) = st.groups.get_mut(&gid) {
                if g.evict_in_flight == Some(position) {
                    g.evict_in_flight = None;
                }
                if any_server_ok {
                    g.evict_catchup_wait_since = None;
                }
                for outcome in outcomes {
                    let set = g.evict_pulled_urls.entry(outcome.epoch).or_default();
                    let had_some = !set.is_empty();
                    let any_new = !outcome.ok_urls.is_empty();
                    set.extend(outcome.ok_urls);
                    if outcome.all_non_open_ok && (any_new || had_some) {
                        g.evict_pulled.insert(outcome.epoch);
                        any_epoch_drained = true;
                    }
                }
                timed_out = g
                    .evict_wait_since
                    .is_some_and(|s| g.evict_wait_limit > 0 && now_ms.saturating_sub(s) >= g.evict_wait_limit);
            } else {
                st.quiet = true;
                return;
            }
            if any_epoch_drained || timed_out {
                if let Err(err) = inner.advance(&mut st, &gid) {
                    tracing::debug!("advance after EvictPull for {}: {err:#}", hex(&gid));
                }
            } else {
                st.quiet = true;
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IngestOutcome {
    Ok,
    Wiped,
    Backpressure,
}

// ── Directory resolution, polling loop, and unbatched `/heads` safety timer on `Inner` ──────────────────────

impl Inner {
    /// Attempts to resolve `Directory.carriers` for `domain` (verifying `dir.key == expected_key`). Returns `None` on
    /// timeout, fetch error, or key mismatch so callers never overwrite cached `dir_carriers` on transient outages.
    async fn try_resolve_directory_urls(&self, domain: &str, expected_key: &[u8; 32]) -> Option<Vec<String>> {
        let fallback = vec![directory::carrier_url(domain)];
        let Ok(dir) = timeout(DIRECTORY_RESOLVE_TIMEOUT, (self.resolve)(domain.to_owned())).await else {
            return None;
        };
        match dir {
            Ok(Directory { key, carriers }) if key == *expected_key => {
                Some(if carriers.is_empty() { fallback } else { carriers })
            }
            Ok(_) => {
                tracing::warn!("directory for {domain} returned mismatched service key; ignoring response");
                None
            }
            Err(err) => {
                tracing::debug!("resolving directory for {domain}: {err:#}");
                None
            }
        }
    }

    /// Merges newly verified `Directory.carriers` into `old_urls`, dropping an unadvertised fallback membership-domain
    /// URL (`https://<domain>`) once verified `Directory.carriers` resolves without it, while preserving unioned
    /// external URLs (up to `MAX_CARRIER_URLS`) for smooth carrier cutover.
    fn merge_directory_carrier_urls(domain: &str, new_urls: &[String], old_urls: &[String]) -> Vec<String> {
        let fallback = directory::carrier_url(domain);
        let mut merged = new_urls.to_vec();
        for old_url in old_urls {
            if merged.len() >= lmk_proto::carrier::MAX_CARRIER_URLS {
                break;
            }
            if *old_url == fallback && !new_urls.iter().any(|u| u == &fallback) {
                continue;
            }
            if !merged.contains(old_url) {
                merged.push(old_url.clone());
            }
        }
        merged
    }

    /// Applies verified `Directory.carriers` updates to `st.dir_carriers`, active `Carrier::Directory` groups'
    /// current-epoch snapshots, and active `st.invite_sks`.
    fn apply_resolved_directories(&self, resolved: Vec<(String, Vec<String>)>) {
        if resolved.is_empty() {
            return;
        }
        let mut st = self.lock();
        let mut changed = false;
        let mut updated_domains: HashSet<String> = HashSet::new();
        for (domain, urls) in resolved {
            if st.dir_carriers.get(&domain) != Some(&urls) {
                st.dir_carriers.insert(domain.clone(), urls);
                changed = true;
            }
            updated_domains.insert(domain);
        }
        let mut subs_changed = false;
        let gids: Vec<Vec<u8>> = st.groups.keys().cloned().collect();
        for gid in gids {
            let Some(g) = st.groups.get(&gid) else { continue };
            if !g.mls.active() {
                continue;
            }
            let settings = g.mls.settings();
            let effective_carrier = match settings.carrier {
                Some(c) => Some(c),
                None => settings
                    .subgroup
                    .and_then(|sub| st.groups.get(&sub.parent.0))
                    .and_then(|parent| parent.mls.settings().carrier),
            };
            if !matches!(effective_carrier, Some(Carrier::Directory) | None) {
                continue;
            }
            let Service::Serve { domain, .. } = settings.membership else { continue };
            if !updated_domains.contains(&domain) {
                continue;
            }
            let new_urls = st.resolve_group_carrier_urls(&gid);
            let cur_ep = g.mls.epoch();
            if let Some(ec) = st.groups.get_mut(&gid).and_then(|g| g.epochs.get_mut(&cur_ep)) {
                let merged = Self::merge_directory_carrier_urls(&domain, &new_urls, &ec.carrier_urls);
                if ec.carrier_urls != merged {
                    ec.carrier_urls = merged;
                    let saved = ec.to_saved();
                    let _ = put(&st.provider, &epoch_key(&gid, cur_ep), &saved);
                    subs_changed = true;
                }
            }
            // Update active `st.invite_sks` for this group too so fresh split-host invites watch real carriers.
            let sk_keys: Vec<[u8; 32]> = st
                .invite_sks
                .keys()
                .filter(|(g_id, _)| g_id.as_slice() == gid.as_slice())
                .map(|(_, h)| *h)
                .collect();
            for hash in sk_keys {
                if let Some(sk) = st.invite_sks.get_mut(&(gid.clone(), hash)) {
                    let merged = Self::merge_directory_carrier_urls(&domain, &new_urls, &sk.carrier_urls);
                    if sk.carrier_urls != merged {
                        sk.carrier_urls = merged;
                        let sk_copy = sk.clone();
                        let _ = put(&st.provider, &invite_sk_key(&gid, &hash), &sk_copy);
                        subs_changed = true;
                    }
                }
            }
        }
        if subs_changed {
            st.carrier_out.push(CarrierOp::SyncSubscriptions);
        } else if !changed {
            st.quiet = true;
        }
    }

    /// Resolves `Directory.carriers` for `domain` (verifying `dir.key == expected_key`), caching verified URLs into
    /// `st.dir_carriers` (and updating active `Carrier::Directory` groups/invites), falling back to `https://<domain>`
    /// if resolution fails or `dir.carriers` is empty.
    pub(crate) async fn resolve_directory_urls(&self, domain: &str, expected_key: &[u8; 32]) -> Vec<String> {
        if let Some(urls) = self.try_resolve_directory_urls(domain, expected_key).await {
            self.apply_resolved_directories(vec![(domain.to_owned(), urls.clone())]);
            urls
        } else {
            vec![directory::carrier_url(domain)]
        }
    }

    /// Refreshes `Directory.carriers` for all domains used by `Carrier::Directory` groups, updating active current-epoch
    /// carrier URLs, active `invite_sks`, and syncing subscriptions only on verified successful fetches.
    pub(crate) async fn refresh_directories(self: &Arc<Self>) {
        let domains: Vec<(String, [u8; 32])> = {
            let mut st = self.lock();
            st.quiet = true;
            let mut seen = HashSet::new();
            let mut out = Vec::new();
            for g in st.groups.values() {
                if !g.mls.active() {
                    continue;
                }
                let settings = g.mls.settings();
                if matches!(settings.carrier, Some(Carrier::Directory) | None)
                    && let Service::Serve { domain, key, .. } = settings.membership
                    && let Ok(key_arr) = <[u8; 32]>::try_from(key.0.as_slice())
                    && seen.insert(domain.clone())
                {
                    out.push((domain, key_arr));
                }
            }
            out
        };
        if domains.is_empty() {
            return;
        }
        let mut resolved = Vec::with_capacity(domains.len());
        for (domain, key) in domains {
            if let Some(urls) = self.try_resolve_directory_urls(&domain, &key).await {
                resolved.push((domain, urls));
            }
        }
        self.apply_resolved_directories(resolved);
    }

    /// Background polling loop: sweeps expired joins/invite secrets, retries durable outbox items, signs debounced
    /// `Summary`s, reseals un-cut own messages at head, runs unheld backoff re-uploads, re-checks waiting
    /// `EvictPull`s, opens buffered unopened items, and runs sweep-gated `give_up()`.
    pub(crate) async fn polling(self: Arc<Self>) {
        loop {
            let poked = self.poke.notified();
            tokio::pin!(poked);
            poked.as_mut().enable();
            let next = {
                let mut st = self.lock();
                if let Err(error) = self.poll(&mut st) {
                    self.warn(None, format!("{error:#}"));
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
            g.waiting,
            !g.unopened_meta.is_empty(),
            g.intro_dirty && !g.intro_in_flight && g.intro_retry_at.is_none_or(|at| now_ms >= at),
            g.rec.pending_epoch_moved.is_some()
                && !g.epoch_moved_in_flight
                && g.epoch_moved_retry_at.is_none_or(|at| now_ms >= at),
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

        // 2. Reseal own un-cut messages at head.
        self.reseal(st, gid)?;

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

        // 5. Own unheld re-upload exponential backoff (`5m -> 30m -> 2h -> 12h`, `±15%` jitter).
        if st.at_head(gid) {
            let has_unheld = st.has_unheld(gid)?;
            if !has_unheld {
                let g = st.group_mut(gid)?;
                g.next_reupload_at = None;
                g.reupload_step = 0;
            } else {
                let (next_at, step, healthy) = {
                    let g = st.group(gid)?;
                    (g.next_reupload_at, g.reupload_step, g.active_healthy_servers)
                };
                match next_at {
                    None => {
                        let g = st.group_mut(gid)?;
                        g.reupload_step = 0;
                        g.next_reupload_at = Some(now_ms + jitter_ms(REUPLOAD_BACKOFF_MS[0], now_ms ^ epoch_seed(gid)));
                    }
                    Some(at) if now_ms >= at && healthy > 0 => {
                        st.enqueue_unheld_uploads(gid)?;
                        let next_step = (step + 1).min((REUPLOAD_BACKOFF_MS.len() - 1) as u32);
                        let g = st.group_mut(gid)?;
                        g.reupload_step = next_step;
                        g.next_reupload_at =
                            Some(now_ms + jitter_ms(REUPLOAD_BACKOFF_MS[next_step as usize], now_ms ^ epoch_seed(gid)));
                    }
                    _ => {}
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

    /// Shared unbatched `/heads` check matching `logs.rs::refresh`: enforces frontier & `seen_heads` contradiction
    /// checks, lapses expired/stale logs, stamps `read_as_of` + `mark_verified` only on clean non-stale matches, and
    /// calls `read_group` when the log has new entries.
    async fn check_head_for_log(self: &Arc<Self>, gid: &[u8], service: &Service, cap: [u8; 32], log_id: &[u8]) {
        let asked = Instant::now();
        let Ok(client) = self.clients.client(service) else { return };
        let answer = match client.heads(&[cap]).await {
            Ok(mut answers) => answers.pop(),
            Err(err) => {
                self.report(&err);
                return;
            }
        };
        let Some(answer) = answer else { return };
        let should_read = {
            let mut st = self.lock();
            if !st.groups.get(gid).is_some_and(|g| g.mls.active() && g.rec.log.0 == log_id) {
                return;
            }
            let Ok(log) = st.log(log_id) else { return };
            let (held, stale, lapsed) = (log.length(), log.stale(), log.lapsed.is_some());
            match answer {
                Err(_) => {
                    let _ = self.lapse(&mut st, log_id);
                    false
                }
                Ok(head) => {
                    let hash_at = if head.length < held {
                        st.hash_at(log_id, head.length).ok().flatten()
                    } else {
                        None
                    };
                    if let Err(error) = st.log(log_id).and_then(|l| l.frontier(log_id)?.check(&head, hash_at)) {
                        if let Some(contradiction) = error.downcast_ref::<Contradiction>() {
                            self.contradicted(&mut st, log_id, contradiction, "this session");
                        }
                        return;
                    }
                    if let Some((seen, _)) = st.log(log_id).ok().and_then(|l| l.seen_heads.get(&head.length))
                        && seen.hash != head.hash
                    {
                        let contradiction = Contradiction { ours: seen.clone(), theirs: head };
                        self.contradicted(&mut st, log_id, &contradiction, "this session");
                        return;
                    }
                    if let Some(seen) = st
                        .log(log_id)
                        .ok()
                        .and_then(|l| {
                            l.seen_heads
                                .range((Bound::Excluded(head.length), Bound::Unbounded))
                                .find_map(|(_, (h, obs))| (asked >= *obs).then_some(h.clone()))
                        })
                    {
                        let contradiction = Contradiction { ours: seen, theirs: head };
                        self.contradicted(&mut st, log_id, &contradiction, "this session");
                        return;
                    }
                    let has_longer = st
                        .log(log_id)
                        .ok()
                        .is_some_and(|l| {
                            l.seen_heads
                                .range((Bound::Excluded(head.length), Bound::Unbounded))
                                .next()
                                .is_some()
                        });
                    if head.length > held {
                        let observed = Instant::now();
                        if let Some(log) = st.logs.get_mut(log_id) {
                            log.seen_heads.entry(head.length).or_insert((head, observed));
                            log.verified = None;
                        }
                        true
                    } else if has_longer {
                        true
                    } else if head.length == held {
                        if lapsed {
                            false
                        } else if stale {
                            let _ = self.lapse(&mut st, log_id);
                            false
                        } else {
                            let _ = st.read_as_of(log_id, head.time);
                            st.mark_verified(log_id, asked);
                            false
                        }
                    } else {
                        if stale && !lapsed {
                            let _ = self.lapse(&mut st, log_id);
                        }
                        false
                    }
                }
            }
        };
        if should_read {
            let _ = self.read_group(gid).await;
        }
    }

    /// Performs a single unbatched `/heads` check for `gid`, triggering `read_group` if the log has new entries.
    pub(crate) async fn check_group_head_once(self: &Arc<Self>, gid: &[u8]) {
        let info = {
            let mut st = self.lock();
            st.quiet = true;
            let Some(g) = st.groups.get(gid) else { return };
            if !g.mls.active() {
                return;
            }
            let log_id = g.rec.log.0.clone();
            let service = g.mls.settings().membership;
            let Ok(cap) = st.capability(&log_id) else { return };
            (service, cap, log_id)
        };
        let (service, cap, log_id) = info;
        self.check_head_for_log(gid, &service, cap, &log_id).await;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    use crate::admission::{PendingAdmission, PendingJoin, admitting_key, joining_key};
    use crate::held::{AuthorEpochQuota, Bucket, MAX_UNOPENED_PER_AUTHOR_BYTES};
    use crate::reading::commit_key;
    use crate::test_support::TestNet;
    use crate::{Config, INVITE_VALID, Node};
    use lmk_carrier::{BoxFuture, MemoryCarrier, PulledItem, WatchResult};
    use lmk_core::provider::SqliteProvider;
    use lmk_proto::group::Carrier;
    use lmk_proto::head::Head;
    use lmk_proto::held::Header;
    use lmk_proto::peer::Admitted;

    /// Fault-injecting wrapper around `MemoryCarrier` for deterministic `CarrierManager` unit tests.
    #[derive(Clone)]
    struct FaultCarrier {
        inner: MemoryCarrier,
        fail_puts: Arc<AtomicUsize>,
        fail_pulls: Arc<AtomicUsize>,
        fail_watches: Arc<AtomicUsize>,
        error_kind: Arc<Mutex<CarrierError>>,
        put_delay: Arc<Mutex<Duration>>,
        pull_delay: Arc<Mutex<Duration>>,
        put_count: Arc<AtomicUsize>,
        pull_count: Arc<AtomicUsize>,
        watch_timeouts: Arc<Mutex<Vec<Duration>>>,
    }

    impl FaultCarrier {
        fn new() -> Self {
            Self {
                inner: MemoryCarrier::new(),
                fail_puts: Arc::new(AtomicUsize::new(0)),
                fail_pulls: Arc::new(AtomicUsize::new(0)),
                fail_watches: Arc::new(AtomicUsize::new(0)),
                error_kind: Arc::new(Mutex::new(CarrierError::Transport("injected fault".into()))),
                put_delay: Arc::new(Mutex::new(Duration::ZERO)),
                pull_delay: Arc::new(Mutex::new(Duration::ZERO)),
                put_count: Arc::new(AtomicUsize::new(0)),
                pull_count: Arc::new(AtomicUsize::new(0)),
                watch_timeouts: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn set_error(&self, err: CarrierError) {
            *self.error_kind.lock().unwrap() = err;
        }

        fn consume_fault(counter: &AtomicUsize) -> bool {
            let mut cur = counter.load(Ordering::SeqCst);
            while cur > 0 {
                match counter.compare_exchange(cur, cur - 1, Ordering::SeqCst, Ordering::SeqCst) {
                    Ok(_) => return true,
                    Err(next) => cur = next,
                }
            }
            false
        }
    }

    impl EnvelopeCarrier for FaultCarrier {
        fn put<'a>(
            &'a self,
            tag: &'a [u8; 32],
            auth: &'a SigningKey,
            wire: Vec<u8>,
        ) -> BoxFuture<'a, Result<Option<String>, CarrierError>> {
            Box::pin(async move {
                self.put_count.fetch_add(1, Ordering::SeqCst);
                let delay = *self.put_delay.lock().unwrap();
                if !delay.is_zero() {
                    sleep(delay).await;
                }
                if Self::consume_fault(&self.fail_puts) {
                    return Err(self.error_kind.lock().unwrap().clone());
                }
                self.inner.put(tag, auth, wire).await
            })
        }

        fn pull<'a>(
            &'a self,
            tag: &'a [u8; 32],
            cursor: &'a Cursor,
            limit: usize,
        ) -> BoxFuture<'a, Result<PullPage, CarrierError>> {
            Box::pin(async move {
                self.pull_count.fetch_add(1, Ordering::SeqCst);
                let delay = *self.pull_delay.lock().unwrap();
                if !delay.is_zero() {
                    sleep(delay).await;
                }
                if Self::consume_fault(&self.fail_pulls) {
                    return Err(self.error_kind.lock().unwrap().clone());
                }
                self.inner.pull(tag, cursor, limit).await
            })
        }

        fn watch<'a>(
            &'a self,
            tags: &'a [([u8; 32], Cursor)],
            timeout_dur: Duration,
        ) -> BoxFuture<'a, Result<WatchResult, CarrierError>> {
            Box::pin(async move {
                self.watch_timeouts.lock().unwrap().push(timeout_dur);
                if Self::consume_fault(&self.fail_watches) {
                    return Err(self.error_kind.lock().unwrap().clone());
                }
                self.inner.watch(tags, timeout_dur).await
            })
        }
    }

    async fn stop_node_tasks(node: &Node) {
        node.inner.carrier.shutdown();
        let tasks: Vec<_> = node.inner.tasks.lock().unwrap().drain(..).collect();
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }
    }

    fn fault_factory(map: Arc<Mutex<HashMap<String, FaultCarrier>>>) -> CarrierFactory {
        Arc::new(move |url: &str| {
            let found = map.lock().unwrap().get(url).cloned();
            match found {
                Some(c) => Ok(Arc::new(c) as Arc<dyn EnvelopeCarrier>),
                None => anyhow::bail!("egress blocked for {url}"),
            }
        })
    }

    /// F08: Forged-signature `Summary` flood claiming honest Bob's `(member, joined)` must NOT consume Bob's
    /// `summary_verify_times` bucket; Bob's genuine Summary still ingests, while >20 valid summaries rate-limit.
    #[tokio::test(flavor = "multi_thread")]
    async fn f08_forged_summary_flood_does_not_blind_honest_peer() {
        let net = TestNet::new();
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.caught_up(&gid.0).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();
        stop_node_tasks(&alice).await;
        stop_node_tasks(&bob).await;

        let bob_key = bob.key();
        let (epoch, bob_joined) = {
            let st = alice.inner.lock();
            let g = st.group(&gid.0).unwrap();
            (g.mls.epoch(), g.mls.joined(&bob_key.0).unwrap())
        };

        // Flood 25 distinct forged-sig summaries claiming Bob's identity with version = u64::MAX - i.
        {
            let mut st = alice.inner.lock();
            for i in 0..25u64 {
                let fake = Summary {
                    group: gid.clone(),
                    member: bob_key.clone(),
                    joined: bob_joined,
                    version: u64::MAX - i,
                    time: now(),
                    epoch,
                    held: Vec::new(),
                    sealed: Vec::new(),
                };
                let body = serde_json::to_vec(&fake).unwrap();
                let signed = Signed { body: Bytes(body), sig: Bytes(vec![0xAA; 64]) };
                assert!(!st.ingest_summary(&gid.0, epoch, signed).unwrap());
            }
            let g = st.group(&gid.0).unwrap();
            assert!(
                g.summary_verify_times.get(&(bob_key.clone(), bob_joined)).is_none_or(VecDeque::is_empty),
                "forged signatures must never charge summary_verify_times"
            );
        }

        // Bob's real signed Summary MUST be accepted!
        let make_valid = |ver: u64| {
            let st = bob.inner.lock();
            let s = Summary {
                group: gid.clone(),
                member: bob_key.clone(),
                joined: bob_joined,
                version: ver,
                time: now(),
                epoch,
                held: Vec::new(),
                sealed: Vec::new(),
            };
            let body = serde_json::to_vec(&s).unwrap();
            let sig = st.session.sign(&[SUMMARY, &body].concat());
            Signed { body: Bytes(body), sig: Bytes(sig) }
        };

        {
            let mut st = alice.inner.lock();
            for ver in 1..=(SUMMARY_VERIFY_PER_MIN as u64) {
                assert!(
                    st.ingest_summary(&gid.0, epoch, make_valid(ver)).unwrap(),
                    "valid summary #{ver} must succeed"
                );
            }
            assert!(
                !st.ingest_summary(&gid.0, epoch, make_valid((SUMMARY_VERIFY_PER_MIN + 1) as u64)).unwrap(),
                "21st valid summary within 60 s must be rate-limited"
            );
        }

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }

    /// F09: `maybe_publish_summary` must NOT commit `summary_published` before `put_multi` succeeds; failed
    /// `UploadSummary` and `UploadIntro` re-arm with backoff and recover immediately on `on_url_recovered()`.
    #[tokio::test(flavor = "multi_thread")]
    async fn f09_summary_and_intro_commit_only_after_put_and_recover_on_url_recovery() {
        let net = TestNet::new();
        let url = format!("https://{}", net.domain);
        let fault = FaultCarrier::new();
        let mut map = HashMap::new();
        map.insert(url.clone(), fault.clone());
        let carriers = Arc::new(Mutex::new(map));
        let cfg = |seed| Config { carriers: fault_factory(carriers.clone()), ..net.config(seed) };

        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(1)).await.unwrap().0;
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(2)).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.caught_up(&gid.0).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();

        // Bob sends a message and Alice receives it cleanly.
        let msg_id = bob.send(&gid.0, &serde_json::json!({ "type": "message", "content": "hi" }), None).await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            while alice.message(&gid.0, &msg_id.0).unwrap().is_none() {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();

        // Now fail ALL PUTs on the carrier, reset Alice's summary state, and trigger both Summary + Intro uploads.
        fault.fail_puts.store(100, Ordering::SeqCst);
        let ops = {
            let mut st = alice.inner.lock();
            let g = st.group_mut(&gid.0).unwrap();
            g.rec.summary_published = false;
            g.summary_in_flight = false;
            g.summary_dirty = true;
            g.summary_dirty_at = Some(0);
            g.summary_retry_at = None;
            g.intro_in_flight = false;
            g.intro_dirty = false;
            let t = st.tick();
            st.maybe_publish_summary(&gid.0, t + 10_000).unwrap();
            st.enqueue_own_intro(&gid.0).unwrap();
            let g = st.group(&gid.0).unwrap();
            assert!(!g.rec.summary_published, "summary_published must remain false before PUT succeeds");
            assert!(g.summary_in_flight, "summary_in_flight must be true while PUT is pending");
            std::mem::take(&mut st.carrier_out)
        };
        for op in ops {
            alice.inner.carrier.dispatch(&alice.inner, op);
        }

        // Wait for failed PUTs to complete and re-arm dirty + backoff state.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let done = {
                    let st = alice.inner.lock();
                    let g = st.group(&gid.0).unwrap();
                    !g.summary_in_flight && !g.intro_in_flight && g.summary_retry_at.is_some() && g.intro_dirty
                };
                if done {
                    break;
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        assert!(!alice.inner.lock().group(&gid.0).unwrap().rec.summary_published);

        // Clear PUT faults and invoke `on_url_recovered()` -> BOTH Summary and Intro re-arm and succeed!
        fault.fail_puts.store(0, Ordering::SeqCst);
        alice.inner.carrier.on_url_recovered(&alice.inner, &url);

        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let ok = {
                    let st = alice.inner.lock();
                    let g = st.group(&gid.0).unwrap();
                    g.rec.summary_published && !g.intro_dirty && !g.intro_in_flight
                };
                if ok {
                    break;
                }
                sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }

    /// F10: `watch_url_loop` probing from `HalfOpen` passes `Duration::ZERO` to `carrier.watch` and closes
    /// `HalfOpen -> Closed` in 1 RTT without blocking concurrent `put_multi` for 25 s.
    #[tokio::test(flavor = "multi_thread")]
    async fn f10_half_open_probe_uses_zero_watch_timeout_and_closes_in_one_rtt() {
        let net = TestNet::new();
        let url = format!("https://{}", net.domain);
        let fault = FaultCarrier::new();
        let mut map = HashMap::new();
        map.insert(url.clone(), fault.clone());
        let carriers = Arc::new(Mutex::new(map));
        let cfg = Config { carriers: fault_factory(carriers), ..net.config(1) };

        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap().0;
        let _gid = alice.create(net.settings()).unwrap();

        // Wait until watcher has performed initial pull and entered watch at least once.
        tokio::time::timeout(Duration::from_secs(5), async {
            while fault.watch_timeouts.lock().unwrap().is_empty() {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();

        // Force breaker into Open with probe_at ready NOW, clear recorded timeouts, and wake watcher via sub_notify.
        fault.watch_timeouts.lock().unwrap().clear();
        {
            let mut servers = alice.inner.carrier.servers.lock().unwrap();
            servers.entry(url.clone()).or_default().breaker = Breaker::Open { trips: 1, probe_at: now() };
        }
        alice.inner.carrier.sub_notify.notify_waiters();

        // Breaker MUST close in << 25 s (1 RTT) and record `Duration::ZERO` on the probe watch call!
        let started = Instant::now();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let closed = {
                    let servers = alice.inner.carrier.servers.lock().unwrap();
                    matches!(servers.get(&url).map(|s| &s.breaker), Some(Breaker::Closed { failures: 0 }))
                };
                if closed {
                    break;
                }
                sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();
        assert!(started.elapsed() < Duration::from_secs(3), "HalfOpen probe took too long: {:?}", started.elapsed());
        assert!(
            fault.watch_timeouts.lock().unwrap().contains(&Duration::ZERO),
            "HalfOpen probe must pass Duration::ZERO to carrier.watch: {:?}",
            *fault.watch_timeouts.lock().unwrap()
        );

        alice.shutdown().await.unwrap();
    }

    /// F11: `pending_epoch_moved`, committed `node/admitting/*`, and unexpired `pending_joins` schedule bounded
    /// in-process retries after `put_multi` failure and re-enqueue immediately on `on_url_recovered()` /
    /// `on_store_epoch_changed()`.
    #[tokio::test(flavor = "multi_thread")]
    async fn f11_outbox_items_retry_in_process_and_on_recovery() {
        let net = TestNet::new();
        let url = format!("https://{}", net.domain);
        let fault = FaultCarrier::new();
        let mut map = HashMap::new();
        map.insert(url.clone(), fault.clone());
        let carriers = Arc::new(Mutex::new(map));
        let cfg = Config { carriers: fault_factory(carriers), ..net.config(1) };

        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        let ep = alice.epoch(&gid.0).unwrap();

        // Fail PUTs while staging all three durable outbox records.
        fault.fail_puts.store(100, Ordering::SeqCst);
        let secret = [0x55u8; 16];
        let secret_hash: [u8; 32] = Sha256::digest(secret).into();
        let (inv_sk, inv_pk) = sf::x25519_keypair();
        let (eph_sk, eph_pk) = sf::x25519_keypair();
        let fake_head = Head::sign(
            &SigningKey::from_bytes(&[9; 32]),
            &[1; 32],
            1,
            [2; 32],
            now(),
        );
        {
            let mut st = alice.inner.lock();
            // 1. pending_epoch_moved
            st.group_mut(&gid.0).unwrap().rec.pending_epoch_moved = Some((ep, fake_head));
            st.save(&gid.0).unwrap();
            st.enqueue_pending_epoch_moved(&gid.0).unwrap();

            // 2. committed PendingAdmission
            let admitted = Admitted {
                commit: Bytes(vec![1, 2, 3]),
                welcome: Bytes(vec![4, 5, 6]),
                cut: Vec::new(),
                sig: Bytes(vec![0; 64]),
            };
            put(&st.provider, &commit_key(&gid.0, ep), &admitted).unwrap();
            let resp_ch = sf::join_resp_keys(&gid.0.as_slice().try_into().unwrap(), &[7; 32], &eph_pk);
            let pa = PendingAdmission {
                epoch: ep,
                key_package_ref: [3; 32],
                joiner_eph_pk: eph_pk,
                invite_sk: *inv_sk,
                join_resp_tag: resp_ch.tag,
                join_resp_write_sk: resp_ch.write_sk.to_bytes(),
                carrier_urls: vec![url.clone()],
                committed: true,
                created_at: now(),
                expires: corrected() + 60_000,
            };
            put(&st.provider, &admitting_key(&gid.0, ep), &pa).unwrap();
            st.resume_committed_admissions().unwrap();

            // 3. unexpired PendingJoin (for another group id)
            let other_gid = [0x99u8; 16];
            let req_ch = sf::join_req_keys(&other_gid, &[8; 32]);
            let pj = PendingJoin {
                secret,
                domain: net.domain.clone(),
                service_key: [1; 32],
                group: other_gid,
                by: [2; 32],
                joined: 0,
                invite_pk: inv_pk,
                carrier_urls: vec![url.clone()],
                key_package: Bytes(vec![7, 8, 9]),
                key_package_ref: [4; 32],
                joiner_eph_sk: *eph_sk,
                joiner_eph_pk: eph_pk,
                join_req_tag: req_ch.tag,
                join_resp_tag: resp_ch.tag,
                leave: None,
                expires: corrected() + 60_000,
            };
            put(&st.provider, &joining_key(&secret_hash), &pj).unwrap();
            st.pending_joins.insert(secret_hash, pj.clone());
            st.enqueue_join_request(secret_hash, &pj).unwrap();
        }

        // Wait until all 3 initial PUTs fail and record retry backoff.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let all_armed = {
                    let st = alice.inner.lock();
                    let g = st.group(&gid.0).unwrap();
                    !g.epoch_moved_in_flight
                        && g.epoch_moved_retry_at.is_some()
                        && st.admitting_retry.get(&(gid.0.clone(), ep)).is_some_and(|r| !r.in_flight && r.next_at > 0)
                        && st.joining_retry.get(&secret_hash).is_some_and(|r| !r.in_flight && r.next_at > 0)
                };
                if all_armed {
                    break;
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();

        // Clear faults, close breaker (simulating HalfOpen -> Closed recovery), and invoke `on_url_recovered()`!
        let before_items = fault.inner.item_count();
        fault.fail_puts.store(0, Ordering::SeqCst);
        let (recovered, _) = alice.inner.carrier.record_success(&alice.inner, &url, None);
        assert!(recovered || !alice.inner.carrier.is_open(&url));
        alice.inner.carrier.on_url_recovered(&alice.inner, &url);

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let done = {
                    let st = alice.inner.lock();
                    let g = st.group(&gid.0).unwrap();
                    g.rec.pending_epoch_moved.is_none()
                        && get::<PendingAdmission>(&st.provider, &admitting_key(&gid.0, ep)).unwrap().is_none()
                        && fault.inner.item_count() >= before_items + 3
                };
                if done {
                    break;
                }
                sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();

        alice.shutdown().await.unwrap();
    }

    /// F12: `CarrierOp::PullCurrent` single-flight + retry cooldown prevents 1/sec `/pull` storms.
    #[tokio::test(flavor = "multi_thread")]
    async fn f12_pull_current_single_flight_and_cooldown_prevents_storm() {
        let net = TestNet::new();
        let url = format!("https://{}", net.domain);
        let fault = FaultCarrier::new();
        *fault.pull_delay.lock().unwrap() = Duration::from_millis(120);
        fault.fail_pulls.store(100, Ordering::SeqCst);
        let mut map = HashMap::new();
        map.insert(url.clone(), fault.clone());
        let carriers = Arc::new(Mutex::new(map));
        let cfg = Config { carriers: fault_factory(carriers), ..net.config(1) };

        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        // Stop background tasks and watchers so only our explicit `PullCurrent` dispatches hit `pull_count`.
        for task in alice.inner.tasks.lock().unwrap().drain(..) {
            task.abort();
        }
        for (_, h) in alice.inner.carrier.watchers.lock().unwrap().drain() {
            h.abort();
        }
        sleep(Duration::from_millis(20)).await;
        fault.pull_count.store(0, Ordering::SeqCst);

        // Fire 10 PullCurrent dispatches concurrently -> single-flight allows ONLY 1!
        for _ in 0..10 {
            alice.inner.carrier.dispatch(&alice.inner, CarrierOp::PullCurrent { gid: gid.0.clone() });
        }
        sleep(Duration::from_millis(220)).await;
        assert_eq!(fault.pull_count.load(Ordering::SeqCst), 1, "single-flight must cap concurrent pulls to 1");

        // Immediately dispatch again within the 2 s failure cooldown -> still suppressed!
        alice.inner.carrier.dispatch(&alice.inner, CarrierOp::PullCurrent { gid: gid.0.clone() });
        sleep(Duration::from_millis(50)).await;
        assert_eq!(fault.pull_count.load(Ordering::SeqCst), 1, "cooldown must suppress immediate retry");

        alice.shutdown().await.unwrap();
    }

    /// F13: HTTP `404` and persistent `get_carrier()` egress rejections trip the circuit breaker to `Open`,
    /// allowing healthy peer URLs in a multi-URL group to advance `sweep_gen`.
    #[tokio::test(flavor = "multi_thread")]
    async fn f13_404_and_get_carrier_errors_trip_breaker_and_advance_sweep_gen() {
        let net = TestNet::new();
        let bad_404_url = "https://retired-404.example".to_owned();
        let egress_blocked_url = "https://egress-blocked.example".to_owned();
        let good_url = "https://healthy.example".to_owned();

        let bad_404 = FaultCarrier::new();
        bad_404.set_error(CarrierError::Rejected(404, "not found".into()));
        bad_404.fail_puts.store(100, Ordering::SeqCst);
        bad_404.fail_pulls.store(100, Ordering::SeqCst);
        bad_404.fail_watches.store(100, Ordering::SeqCst);
        let good = FaultCarrier::new();

        let mut map = HashMap::new();
        map.insert(bad_404_url.clone(), bad_404.clone());
        map.insert(good_url.clone(), good.clone());
        // `egress_blocked_url` intentionally absent so `get_carrier` returns `Err("egress blocked")`!
        let carriers = Arc::new(Mutex::new(map));
        let cfg = Config { carriers: fault_factory(carriers), ..net.config(1) };

        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap().0;
        let mut settings = net.settings();
        settings.carrier = Some(Carrier::Mailbox {
            urls: vec![bad_404_url.clone(), egress_blocked_url.clone(), good_url.clone()],
            rest: Default::default(),
        });
        let gid = alice.create(settings).unwrap();
        for (_, h) in alice.inner.carrier.watchers.lock().unwrap().drain() {
            h.abort();
        }
        alice.inner.lock().group_mut(&gid.0).unwrap().sweep_gen = 0;

        // 3 `pull_current` calls trip BOTH `bad_404_url` and `egress_blocked_url` to `Open`!
        for _ in 0..CB_FAILURE_THRESHOLD {
            let _ = alice.inner.carrier.pull_current(&alice.inner, &gid.0, Duration::from_secs(2)).await;
        }
        assert!(alice.inner.carrier.is_open(&bad_404_url), "404 must trip breaker to Open");
        assert!(alice.inner.carrier.is_open(&egress_blocked_url), "get_carrier() errors must trip breaker to Open");
        assert!(!alice.inner.carrier.is_open(&good_url));

        // 4th `pull_current` skips both Open URLs, pulls `good_url`, and advances `sweep_gen`!
        assert!(alice.inner.carrier.pull_current(&alice.inner, &gid.0, Duration::from_secs(2)).await);
        let st = alice.inner.lock();
        let g = st.group(&gid.0).unwrap();
        assert!(g.sweep_gen >= 1, "healthy peer must advance sweep_gen once dead URLs are Open");
        assert_eq!(g.active_healthy_servers, 1);
        assert!(g.carrier_degraded);
        drop(st);

        alice.shutdown().await.unwrap();
    }

    /// F15 (backpressure cursor): When local receive bucket is exhausted AND `unopened` is full (`32 MiB`),
    /// `ingest_pull_page` must NOT advance `durable_cursor` past the in-window valid message!
    #[tokio::test(flavor = "multi_thread")]
    async fn f15_backpressure_does_not_advance_durable_cursor() {
        let net = TestNet::new();
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.caught_up(&gid.0).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();
        stop_node_tasks(&alice).await;
        stop_node_tasks(&bob).await;
        bob.inner.carrier.shutdown.store(false, Ordering::SeqCst);

        let url = format!("https://{}", net.domain);
        let (epoch, ec, alice_key, alice_joined, next_seq, prev_ref) = {
            let st_a = alice.inner.lock();
            let g_a = st_a.group(&gid.0).unwrap();
            let alice_key = Bytes(st_a.me().to_vec());
            let alice_joined = g_a.mls.joined(&alice_key.0).unwrap();
            let author_a = g_a.author(&alice_key.0, alice_joined).unwrap();
            let next_seq = author_a.last() + 1;
            let prev_ref = if next_seq > 1 {
                st_a.record_at(&gid.0, &alice_key.0, alice_joined, next_seq - 1)
                    .unwrap()
                    .map(|r| (r.id, r.header.epoch))
            } else {
                None
            };
            drop(st_a);
            let st = bob.inner.lock();
            let g = st.group(&gid.0).unwrap();
            let ep = g.mls.epoch();
            (ep, g.epochs[&ep].clone(), alice_key, alice_joined, next_seq, prev_ref)
        };

        // Seal a valid next-seq message from Alice.
        let header = Header {
            group: gid.clone(),
            author: alice_key.clone(),
            joined: alice_joined,
            seq: next_seq,
            epoch,
            prev: prev_ref,
            deps: vec![],
            reply_to: None,
            payload: serde_json::json!({ "type": "message", "content": "must-not-skip" }),
        };
        let pt = header.encode();
        let ct = {
            let mut st = alice.inner.lock();
            let State { provider, session, groups, .. } = &mut *st;
            groups.get_mut(&gid.0).unwrap().mls.seal(provider, session, &pt).unwrap()
        };
        let wire = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, sf::SF_KIND_HELD_INLINE, &ct).unwrap();

        // Exhaust Bob's receive bucket for Alice AND fill Alice's unopened quota to `MAX_UNOPENED_PER_AUTHOR_BYTES`!
        {
            let mut st = bob.inner.lock();
            st.time = now() + 60_000;
            let t = st.time;
            let b = st.group_mut(&gid.0).unwrap().buckets.entry((alice_key.clone(), alice_joined)).or_default();
            while b.take(1 << 20, 2.0, t) {}
            while b.take(0, 2.0, t) {}
            assert!(st.put_unopened(&gid.0, alice_key.clone(), alice_joined, 999, epoch, vec![0u8; MAX_UNOPENED_PER_AUTHOR_BYTES]).unwrap());
            put(&st.provider, &cursor_key(&gid.0, epoch, &url), &0u64).unwrap();
        }

        let page = PullPage {
            items: vec![PulledItem { cursor: Cursor::from_u64(5), wire }],
            next_cursor: Cursor::from_u64(5),
            has_more: false,
            store_epoch: None,
        };
        let roles = vec![TagRole::GroupEpoch { gid: gid.0.clone(), epoch, outer_aead_key: ec.keys.outer_aead_key }];
        let mut eph = HashMap::new();
        let gen_arc = AtomicU64::new(0);
        let outcome = bob.inner.carrier.ingest_pull_page(&bob.inner, &url, ec.keys.tag, &roles, &page, 5, &mut eph, &gen_arc, 0);
        assert_eq!(outcome, IngestOutcome::Backpressure);
        let saved_cursor = get::<u64>(&bob.inner.lock().provider, &cursor_key(&gid.0, epoch, &url)).unwrap().unwrap_or(0);
        assert!(saved_cursor < 5, "durable_cursor must NOT advance to 5 past backpressured item (got {saved_cursor})");

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }

    /// F15 (3× 10 MiB offline catch-up): Alice sends three 10 MiB attachments while Bob is offline; Bob wakes,
    /// opens the first two (draining his 32 MiB receive bucket), buffers the third (`~10 MiB > old 4 MiB cap`) in
    /// SQLite `unopened` (`MAX_UNOPENED_PER_AUTHOR_BYTES = 32 MiB`), and delivers all three cleanly once refilled!
    #[tokio::test(flavor = "multi_thread")]
    async fn f15_three_times_10mib_offline_catchup_buffers_and_delivers_all_three() {
        let net = TestNet::new();
        let dir = tempfile::tempdir().unwrap();
        let bob_db = dir.path().join("bob.db");

        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
        let bob = Node::start(SqliteProvider::open(&bob_db).unwrap(), net.config(2)).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.caught_up(&gid.0).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();
        bob.shutdown().await.unwrap();

        // Send 3 × ~11.5 MiB payloads (each > 11 MiB so 2× = 23 MiB drains Bob's 32 MiB bucket leaving < 9 MiB,
        // forcing the 3rd attachment through `put_unopened()`!).
        let big = "a".repeat(11_500_000);
        let mut ids = Vec::new();
        for idx in 0..3 {
            // Reset Alice's local sending bucket so the test doesn't sleep 3 minutes for 64 KiB/s refill.
            alice.inner.lock().group_mut(&gid.0).unwrap().sending = Bucket::default();
            let before = net.carrier.item_count();
            let id = alice
                .send(&gid.0, &serde_json::json!({ "type": "message", "idx": idx, "blob": big }), None)
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(30), async {
                while net.carrier.item_count() <= before {
                    sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap();
            ids.push(id);
        }

        // Bob wakes offline-to-offline -> opens first 2 immediately, buffers 3rd (> 4 MiB) in `unopened_meta`!
        let bob = Node::start(SqliteProvider::open(&bob_db).unwrap(), net.config(2)).await.unwrap().0;
        tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                let ready = {
                    let st = bob.inner.lock();
                    let delivered_2 = st.message(&gid.0, &ids[0].0).unwrap().is_some()
                        && st.message(&gid.0, &ids[1].0).unwrap().is_some();
                    let third_buffered_or_delivered = st.message(&gid.0, &ids[2].0).unwrap().is_some()
                        || !st.group(&gid.0).unwrap().unopened_meta.is_empty();
                    delivered_2 && third_buffered_or_delivered
                };
                if ready {
                    break;
                }
                sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap();

        // Advance Bob's receive bucket (simulating bucket refill) and open buffered 3rd 11.5 MiB attachment!
        {
            let mut st = bob.inner.lock();
            st.group_mut(&gid.0).unwrap().buckets.clear();
            bob.inner.open_unopened(&mut st, &gid.0).unwrap();
            bob.inner.deliver_ready(&mut st, &gid.0).unwrap();
        }
        for (i, id) in ids.iter().enumerate() {
            assert!(bob.message(&gid.0, &id.0).unwrap().is_some(), "11.5 MiB attachment #{i} must be delivered");
        }

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }

    /// F16: Multi-carrier `run_evict_pull` must NOT mark an epoch drained when `url1` succeeds and `url2` fails
    /// transiently; retry skips already-drained `url1`, drains `url2`, and recovers the message with zero loss.
    #[tokio::test(flavor = "multi_thread")]
    async fn f16_evict_pull_requires_all_non_open_urls_and_skips_drained_urls_on_retry() {
        let net = TestNet::new();
        let url1 = "https://carrier-one.example".to_owned();
        let url2 = "https://carrier-two.example".to_owned();
        let c1 = FaultCarrier::new();
        let c2 = FaultCarrier::new();
        let mut map = HashMap::new();
        map.insert(url1.clone(), c1.clone());
        map.insert(url2.clone(), c2.clone());
        let carriers = Arc::new(Mutex::new(map));
        let cfg = |seed| Config { carriers: fault_factory(carriers.clone()), ..net.config(seed) };

        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(1)).await.unwrap().0;
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg(2)).await.unwrap().0;
        let mut settings = net.settings();
        settings.carrier = Some(Carrier::Mailbox { urls: vec![url1.clone(), url2.clone()], rest: Default::default() });
        let gid = alice.create(settings).unwrap();
        bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.caught_up(&gid.0).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();

        // Stop both nodes' background tasks so neither can commit another epoch or pull Alice's
        // message before EvictPull, then sync both directly against the membership log so they
        // share the exact same epoch.
        stop_node_tasks(&alice).await;
        stop_node_tasks(&bob).await;
        for node in [&alice, &bob] {
            loop {
                node.read_group(&gid.0).await.unwrap();
                let mut st = node.inner.lock();
                let before = st.group(&gid.0).unwrap().mls.epoch();
                node.inner.advance(&mut st, &gid.0).unwrap();
                let after = st.group(&gid.0).unwrap().mls.epoch();
                if after == before {
                    if !st.at_head(&gid.0) {
                        // Unblock an EvictPull gate on an earlier epoch (e-1 / e) now that background tasks are stopped.
                        let g = st.group_mut(&gid.0).unwrap();
                        g.evict_pulled.insert(before.saturating_sub(1));
                        g.evict_pulled.insert(before);
                        node.inner.advance(&mut st, &gid.0).unwrap();
                        if st.group(&gid.0).unwrap().mls.epoch() > before {
                            continue;
                        }
                    }
                    break;
                }
            }
        }
        bob.inner.carrier.shutdown.store(false, Ordering::SeqCst);

        let (ep, ec, pos) = {
            let st = bob.inner.lock();
            let g = st.group(&gid.0).unwrap();
            let ep = g.mls.epoch();
            (ep, g.epochs[&ep].clone(), g.rec.position + 1)
        };

        // Alice seals a message at the shared epoch and publishes it ONLY to `url2` (never `url1`).
        let (msg_id, ct) = {
            let mut st = alice.inner.lock();
            let msg_id = alice
                .inner
                .send(&mut st, &gid.0, &serde_json::json!({ "type": "message", "content": "only-on-url2" }), None, None)
                .unwrap();
            let (sealed_ep, ct) = st.record(&gid.0, &msg_id.0).unwrap().unwrap().sealing.unwrap();
            assert_eq!(sealed_ep, ep, "alice and bob must share the same epoch");
            (msg_id, ct.0)
        };
        let wire = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, sf::SF_KIND_HELD_INLINE, &ct).unwrap();
        c2.put(&ec.keys.tag, &ec.keys.write_sk, wire).await.unwrap();

        // Reset counters and make `url2` fail 1 pull transiently during EvictPull!
        c1.pull_count.store(0, Ordering::SeqCst);
        c2.pull_count.store(0, Ordering::SeqCst);
        c2.fail_pulls.store(1, Ordering::SeqCst);

        let target = EvictTarget {
            epoch: ep,
            tag: ec.keys.tag,
            outer_aead_key: ec.keys.outer_aead_key,
            carrier_urls: vec![url1.clone(), url2.clone()],
        };

        // Attempt 1: `url1` succeeds (empty), `url2` fails transiently -> epoch MUST NOT be marked `evict_pulled`!
        bob.inner.carrier.run_evict_pull(&bob.inner, gid.0.clone(), pos, vec![target]).await;
        {
            let st = bob.inner.lock();
            let g = st.group(&gid.0).unwrap();
            assert!(!g.evict_pulled.contains(&ep), "epoch must NOT be marked drained while url2 failed");
            assert!(g.evict_pulled_urls.get(&ep).is_some_and(|s| s.contains(&url1) && !s.contains(&url2)));
        }
        assert_eq!(c1.pull_count.load(Ordering::SeqCst), 1);
        assert_eq!(c2.pull_count.load(Ordering::SeqCst), 1);

        // Attempt 2: only remaining `url2` is passed (skipping already-drained `url1`) -> succeeds and delivers msg!
        let target2 = EvictTarget {
            epoch: ep,
            tag: ec.keys.tag,
            outer_aead_key: ec.keys.outer_aead_key,
            carrier_urls: vec![url2.clone()],
        };
        bob.inner.carrier.run_evict_pull(&bob.inner, gid.0.clone(), pos, vec![target2]).await;
        {
            let st = bob.inner.lock();
            let g = st.group(&gid.0).unwrap();
            assert!(g.evict_pulled.contains(&ep), "epoch marked drained once all non-Open URLs succeeded");
            assert!(st.message(&gid.0, &msg_id.0).unwrap().is_some(), "message from url2 must be delivered");
        }
        assert_eq!(c1.pull_count.load(Ordering::SeqCst), 1, "url1 must not be re-pulled");

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }

    /// F30: Oversized raw payloads are rejected pre-deserialization outside lock, and `Intro` enforces per-member
    /// rate limits (`20/min`) charged only after verify.
    #[tokio::test(flavor = "multi_thread")]
    async fn f30_oversized_raw_payloads_rejected_and_intro_rate_limited() {
        let net = TestNet::new();
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        bob.join(&alice.invite(&gid.0, INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.caught_up(&gid.0).await.unwrap();
        bob.caught_up(&gid.0).await.unwrap();
        stop_node_tasks(&alice).await;
        stop_node_tasks(&bob).await;

        let bob_key = bob.key();
        let (bob_joined, epoch, cap) = {
            let st = bob.inner.lock();
            let g = st.group(&gid.0).unwrap();
            (g.mls.joined(&bob_key.0).unwrap(), g.mls.epoch(), g.mls.capability(&st.provider).unwrap())
        };
        let make_intro = |ver: u64, valid_sig: bool| {
            let st = bob.inner.lock();
            let intro = Intro {
                group: gid.clone(),
                member: bob_key.clone(),
                joined: bob_joined,
                version: ver,
                shown: Shown { epoch, capability: cap },
                text: Some(format!("v{ver}")),
            };
            let body = serde_json::to_vec(&intro).unwrap();
            let sig = if valid_sig { st.session.sign(&[INTRO, &body].concat()) } else { vec![0xBB; 64] };
            Signed { body: Bytes(body), sig: Bytes(sig) }
        };

        let mut st = alice.inner.lock();
        st.group_mut(&gid.0).unwrap().intro_verify_times.clear();
        // 25 forged intros must NOT charge Bob's intro rate limit.
        for i in 0..25u64 {
            assert!(!st.ingest_intro(&gid.0, make_intro(u64::MAX - i, false)).unwrap());
        }
        // 20 valid intros succeed, 21st is rate-limited.
        let base_ver = now() + 1_000_000;
        for i in 0..(INTRO_VERIFY_PER_MIN as u64) {
            assert!(st.ingest_intro(&gid.0, make_intro(base_ver + i, true)).unwrap());
        }
        assert!(!st.ingest_intro(&gid.0, make_intro(base_ver + 100, true)).unwrap());
        drop(st);

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }

    /// F31: `ingest_pull_page` must never regress durable SQLite cursors backwards and must never resurrect cursor
    /// rows for already-evicted epochs.
    #[tokio::test(flavor = "multi_thread")]
    async fn f31_cursor_monotonic_and_never_resurrects_evicted_epoch() {
        let net = TestNet::new();
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        stop_node_tasks(&alice).await;
        alice.inner.carrier.shutdown.store(false, Ordering::SeqCst);

        let url = format!("https://{}", net.domain);
        let (ep, ec) = {
            let st = alice.inner.lock();
            let ep = st.group(&gid.0).unwrap().mls.epoch();
            let ec = st.group(&gid.0).unwrap().epochs[&ep].clone();
            put(&st.provider, &cursor_key(&gid.0, ep, &url), &10u64).unwrap();
            (ep, ec)
        };

        let empty_page = PullPage {
            items: Vec::new(),
            next_cursor: Cursor::from_u64(3),
            has_more: false,
            store_epoch: None,
        };
        let roles = vec![TagRole::GroupEpoch { gid: gid.0.clone(), epoch: ep, outer_aead_key: ec.keys.outer_aead_key }];
        let mut eph = HashMap::new();
        let gen_arc = AtomicU64::new(0);
        alice.inner.carrier.ingest_pull_page(&alice.inner, &url, ec.keys.tag, &roles, &empty_page, 3, &mut eph, &gen_arc, 0);

        assert_eq!(
            get::<u64>(&alice.inner.lock().provider, &cursor_key(&gid.0, ep, &url)).unwrap(),
            Some(10),
            "stale concurrent pull must not regress durable cursor"
        );

        // Evict an older epoch (999 not in `g.epochs`) and verify cursor row is NOT resurrected.
        let evicted_ep = ep + 99;
        let evicted_roles = vec![TagRole::GroupEpoch {
            gid: gid.0.clone(),
            epoch: evicted_ep,
            outer_aead_key: ec.keys.outer_aead_key,
        }];
        alice.inner.carrier.ingest_pull_page(&alice.inner, &url, ec.keys.tag, &evicted_roles, &empty_page, 7, &mut eph, &gen_arc, 0);
        assert_eq!(
            get::<u64>(&alice.inner.lock().provider, &cursor_key(&gid.0, evicted_ep, &url)).unwrap(),
            None,
            "evicted epoch cursor row must never be resurrected"
        );

        alice.shutdown().await.unwrap();
    }

    /// F32: When `put_multi` handles a store-epoch wipe before `watch_url_loop`, `gen_arc` advances and
    /// `watch_url_loop` clears `ephemeral_cursors` + `pulled_once` so post-wipe items at seq 1 are delivered.
    #[tokio::test(flavor = "multi_thread")]
    async fn f32_watch_url_loop_resets_ephemeral_cursors_when_put_handles_wipe() {
        let net = TestNet::new();
        let url = format!("https://{}", net.domain);
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        let invite = alice.invite(&gid.0, INVITE_VALID, None).await.unwrap();

        let invite_hash: [u8; 32] = lmk_core::group::Invited::new(Bytes(invite.by.to_vec()), invite.joined, &invite.secret)
            .hash(&invite.group)
            .0
            .try_into()
            .unwrap();
        let req_ch = sf::join_req_keys(&invite.group, &invite_hash);

        // Put a valid-bucket-size undecryptable v2 frame on `join_req_tag` so Alice's watcher advances
        // `ephemeral_cursors[tag] = 1`.
        let (dummy, _) = sf::seal_v2(&req_ch.tag, &invite.invite_pk, 99, b"dummy").unwrap();
        net.carrier.put(&req_ch.tag, &req_ch.write_sk, dummy).await.unwrap();
        sleep(Duration::from_millis(150)).await;

        // Now wipe the carrier AND trigger `put_multi` on Alice FIRST so `put_multi` (NOT `watch_url_loop`) processes
        // `on_store_epoch_changed()` and increments `gen_arc`!
        let _new_epoch = net.carrier.wipe();
        let ep = alice.epoch(&gid.0).unwrap();
        let ec = alice.inner.lock().group(&gid.0).unwrap().epochs[&ep].clone();
        let dummy_wire = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, 99, b"probe").unwrap();
        assert!(alice.inner.carrier.put_multi(&alice.inner, std::slice::from_ref(&url), &ec.keys.tag, &ec.keys.write_sk, dummy_wire).await);

        // Now Bob joins -> his `SfJoinRequest` lands at post-wipe seq 1 (same numeric seq as pre-wipe cursor 1!).
        // Alice's `watch_url_loop` MUST have cleared `ephemeral_cursors` on `gen_arc` advance and admit Bob cleanly!
        assert_eq!(bob.join(&invite, None).await.unwrap(), gid);

        alice.shutdown().await.unwrap();
        bob.shutdown().await.unwrap();
    }

    /// F33: Terminal `UploadTerminal` (`Control::Leave`) survives same-step `ForgetGroup`, while non-terminal tasks
    /// tracked in `group_tasks[gid]` are aborted immediately on `ForgetGroup`.
    #[tokio::test(flavor = "multi_thread")]
    async fn f33_terminal_leave_survives_same_step_forget_and_group_tasks_abort() {
        let net = TestNet::new();
        let url = format!("https://{}", net.domain);
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        let ep = alice.epoch(&gid.0).unwrap();
        let ec = alice.inner.lock().group(&gid.0).unwrap().epochs[&ep].clone();

        // Spawn a long-running group task and verify ForgetGroup aborts it.
        let aborted = Arc::new(AtomicBool::new(false));
        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let flag = DropFlag(aborted.clone());
        alice.inner.carrier.spawn_group_task(gid.0.clone(), async move {
            let _flag = flag;
            sleep(Duration::from_secs(60)).await;
        });

        let leave_wire = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, sf::SF_KIND_HELD_INLINE, b"leave").unwrap();
        let before = net.carrier.tag_item_count(&ec.keys.tag);
        alice.inner.carrier.dispatch(
            &alice.inner,
            CarrierOp::UploadTerminal {
                tag: ec.keys.tag,
                write_sk: ec.keys.write_sk.clone(),
                wire: leave_wire,
                carrier_urls: vec![url],
            },
        );
        alice.inner.carrier.dispatch(&alice.inner, CarrierOp::ForgetGroup(gid.0.clone()));

        tokio::time::timeout(Duration::from_secs(5), async {
            while net.carrier.tag_item_count(&ec.keys.tag) <= before || !aborted.load(Ordering::SeqCst) {
                sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();

        alice.shutdown().await.unwrap();
    }

    /// F34: `CarrierManager::shutdown()` aborts in-flight `put_multi` child tasks (`JoinSet`) immediately, and
    /// `record_success`/`record_error`/`handle_post_call_transitions` are no-ops after shutdown.
    #[tokio::test(flavor = "multi_thread")]
    async fn f34_shutdown_aborts_put_multi_children_and_guards_callbacks() {
        let net = TestNet::new();
        let url = format!("https://{}", net.domain);
        let fault = FaultCarrier::new();
        *fault.put_delay.lock().unwrap() = Duration::from_secs(10);
        let mut map = HashMap::new();
        map.insert(url.clone(), fault.clone());
        let carriers = Arc::new(Mutex::new(map));
        let cfg = Config { carriers: fault_factory(carriers), ..net.config(1) };

        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        let ep = alice.epoch(&gid.0).unwrap();
        let ec = alice.inner.lock().group(&gid.0).unwrap().epochs[&ep].clone();
        let wire = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, sf::SF_KIND_HELD_INLINE, b"slow").unwrap();

        let mgr = alice.inner.carrier.clone();
        let inner = alice.inner.clone();
        let put_url = url.clone();
        let parent = tokio::spawn(async move {
            mgr.put_multi(&inner, std::slice::from_ref(&put_url), &ec.keys.tag, &ec.keys.write_sk, wire).await
        });
        // Wait for child task to enter `put()`.
        tokio::time::timeout(Duration::from_secs(2), async {
            while fault.put_count.load(Ordering::SeqCst) == 0 {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        let before_items = fault.inner.item_count();
        parent.abort();
        let _ = parent.await;
        alice.shutdown().await.unwrap();

        // Callbacks after shutdown MUST no-op without touching the closed provider!
        assert_eq!(alice.inner.carrier.record_success(&alice.inner, &url, Some("abcdef0123456789".into())), (false, None));
        alice.inner.carrier.record_error(&alice.inner, &url, &CarrierError::Timeout);
        assert!(!alice.inner.carrier.handle_post_call_transitions(&alice.inner, &url, true, Some("abcdef0123456789".into())));
        assert_eq!(fault.inner.item_count(), before_items, "aborted put_multi child must not finish writing");
    }

    /// F49: `ensure_epoch_keys()` prunes stale `epoch_quotas` entries older than `epoch - 1`, and read-only
    /// maintenance steps (`check_group_head_once`, `refresh_directories`) set `st.quiet = true`.
    #[tokio::test(flavor = "multi_thread")]
    async fn f49_epoch_quotas_pruned_and_quiet_steps_do_not_wake_poll() {
        let net = TestNet::new();
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        // Advance to epoch >= 2 so epoch 0 is evicted.
        let d1 = Bytes(SigningKey::from_bytes(&[11; 32]).verifying_key().to_bytes().to_vec());
        let d2 = Bytes(SigningKey::from_bytes(&[12; 32]).verifying_key().to_bytes().to_vec());
        alice.change_settings(&gid.0, |s| s.admitted.push(d1.clone())).await.unwrap();
        alice.change_settings(&gid.0, |s| s.admitted.push(d2.clone())).await.unwrap();

        {
            let mut st = alice.inner.lock();
            let cur = st.group(&gid.0).unwrap().mls.epoch();
            assert!(cur >= 2);
            let g = st.group_mut(&gid.0).unwrap();
            g.epoch_quotas.insert((Bytes(vec![1; 32]), 0, 0), AuthorEpochQuota { msgs: 5, bytes: 100 });
            g.epoch_quotas.insert((Bytes(vec![1; 32]), 0, cur), AuthorEpochQuota { msgs: 2, bytes: 50 });
            // Remove `cur` from `g.epochs` to force `ensure_epoch_keys` to re-run pruning.
            g.epochs.remove(&cur);
            st.ensure_epoch_keys(&gid.0).unwrap();
            let g = st.group(&gid.0).unwrap();
            assert!(!g.epoch_quotas.contains_key(&(Bytes(vec![1; 32]), 0, 0)), "old epoch_quotas must be pruned");
            assert!(g.epoch_quotas.contains_key(&(Bytes(vec![1; 32]), 0, cur)), "current epoch_quotas must be kept");
        }

        // Prime dir_carriers once, stop tasks, drain any stored `poke` permit, then verify a no-op
        // `refresh_directories` does NOT poke `polling()`.
        alice.inner.refresh_directories().await;
        stop_node_tasks(&alice).await;
        let _ = timeout(Duration::from_millis(1), alice.inner.poke.notified()).await;
        let poked = alice.inner.poke.notified();
        tokio::pin!(poked);
        poked.as_mut().enable();
        alice.inner.refresh_directories().await;
        assert!(
            timeout(Duration::from_millis(50), poked).await.is_err(),
            "no-op refresh_directories must set st.quiet = true and not wake poke"
        );

        alice.shutdown().await.unwrap();
    }

    /// M1: HTTP 503 (`CarrierError::Overloaded`) must NOT open the per-URL circuit breaker (even after
    /// `>= CB_FAILURE_THRESHOLD` failures) and must honor `Retry-After` backoff on `record_error`,
    /// `put_multi`, and `pull_current`.
    #[tokio::test(flavor = "multi_thread")]
    async fn m1_overloaded_503_does_not_open_breaker_and_honors_retry_after() {
        let net = TestNet::new();
        let url = format!("https://{}", net.domain);
        let fault = FaultCarrier::new();
        fault.set_error(CarrierError::Overloaded { retry_after: Some(Duration::from_secs(7)) });
        fault.fail_pulls.store(10, Ordering::SeqCst);
        fault.fail_puts.store(10, Ordering::SeqCst);

        let mut map = HashMap::new();
        map.insert(url.clone(), fault.clone());
        let carriers = Arc::new(Mutex::new(map));
        let cfg = Config { carriers: fault_factory(carriers), ..net.config(1) };

        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        stop_node_tasks(&alice).await;
        alice.inner.carrier.shutdown.store(false, Ordering::SeqCst);

        let ep = alice.epoch(&gid.0).unwrap();
        let ec = alice.inner.lock().group(&gid.0).unwrap().epochs[&ep].clone();
        let wire = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, sf::SF_KIND_HELD_INLINE, b"hi").unwrap();

        // Repeated 503 Overloaded failures (well past CB_FAILURE_THRESHOLD = 3) must NOT open the breaker.
        for _ in 0..(CB_FAILURE_THRESHOLD + 2) {
            alice.inner.carrier.record_error(
                &alice.inner,
                &url,
                &CarrierError::Overloaded { retry_after: Some(Duration::from_secs(7)) },
            );
        }
        assert!(!alice.inner.carrier.is_open(&url), "503 Overloaded must not open the circuit breaker");
        let now_ms = now();
        assert!(alice.inner.carrier.is_backed_off(&url, now_ms), "503 Overloaded must set Retry-After backoff");
        assert!(alice.inner.carrier.try_acquire_attempt(&url, now_ms).is_none());
        let wait_ms = alice.inner.carrier.next_open_wait(&url, now_ms).expect("expected Retry-After wait");
        assert!((5_000..=7_500).contains(&wait_ms), "expected ~7s Retry-After wait, got {wait_ms} ms");
        assert!(
            alice.inner.carrier.try_acquire_attempt(&url, now_ms + 8_000).is_some(),
            "URL must become usable again once Retry-After elapses without HalfOpen probe"
        );

        // Clear backoff and verify `pull_current` + `put_multi` hitting 503 do not open the breaker.
        alice.inner.carrier.servers.lock().unwrap().entry(url.clone()).or_default().rate_limited_until = 0;
        assert!(!alice.inner.carrier.pull_current(&alice.inner, &gid.0, Duration::from_secs(2)).await);
        assert!(!alice.inner.carrier.is_open(&url), "pull_current 503 must not open breaker");
        assert!(alice.inner.carrier.is_backed_off(&url, now()));

        alice.inner.carrier.servers.lock().unwrap().entry(url.clone()).or_default().rate_limited_until = 0;
        assert!(!alice.inner.carrier.put_multi(&alice.inner, std::slice::from_ref(&url), &ec.keys.tag, &ec.keys.write_sk, wire).await);
        assert!(!alice.inner.carrier.is_open(&url), "put_multi 503 must not open breaker");
        assert!(alice.inner.carrier.is_backed_off(&url, now()));

        // `Overloaded { retry_after: None }` also backs off with default without opening the breaker.
        alice.inner.carrier.servers.lock().unwrap().entry(url.clone()).or_default().rate_limited_until = 0;
        alice.inner.carrier.record_error(&alice.inner, &url, &CarrierError::Overloaded { retry_after: None });
        assert!(!alice.inner.carrier.is_open(&url));
        assert!(alice.inner.carrier.is_backed_off(&url, now()));

        alice.shutdown().await.unwrap();
    }

    /// M2: When inbound join requests saturate `join_handler_sem` (>8 concurrent) OR hit `MAX_JOIN_REQUESTS_PER_MIN`,
    /// `ingest_pull_page` must cap `ephemeral_cursors[tag]` BEFORE the first undelivered request, return
    /// `IngestOutcome::Backpressure`, and process the deferred requests on retry without losing them.
    #[tokio::test(flavor = "multi_thread")]
    async fn m2_join_request_backpressure_caps_ephemeral_cursor_and_retries() {
        let net = TestNet::new();
        let url = format!("https://{}", net.domain);
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(1)).await.unwrap().0;
        let bob = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(2)).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        let invite = alice.invite(&gid.0, INVITE_VALID, None).await.unwrap();

        let invite_hash: [u8; 32] = lmk_core::group::Invited::new(Bytes(invite.by.to_vec()), invite.joined, &invite.secret)
            .hash(&invite.group)
            .0
            .try_into()
            .unwrap();
        let req_ch = sf::join_req_keys(&invite.group, &invite_hash);
        let invite_sk = alice.inner.lock().invite_sks[&(gid.0.clone(), invite_hash)].sk;

        // Part A: Direct `ingest_pull_page` test for both semaphore saturation (>8) and per-invite rate limit.
        stop_node_tasks(&alice).await;
        alice.inner.carrier.shutdown.store(false, Ordering::SeqCst);

        let make_join_item = |seq: u64| {
            let join = lmk_proto::peer::Join {
                group: gid.clone(),
                by: Bytes(invite.by.to_vec()),
                joined: invite.joined,
                secret: Bytes(invite.secret.to_vec()),
                key_package: Bytes(vec![seq as u8; 32]),
                leave: None,
            };
            let payload = serde_json::to_vec(&join).unwrap();
            let (wire, _) = sf::seal_v2(&req_ch.tag, &invite.invite_pk, sf::SF_KIND_JOIN_REQUEST, &payload).unwrap();
            PulledItem { cursor: Cursor::from_u64(seq), wire }
        };

        // Hold 6 of 8 permits -> only 2 slots free; page has 10 requests at seqs 1..=10.
        let held_permits: Vec<_> = (0..(MAX_CONCURRENT_JOIN_HANDLERS - 2))
            .map(|_| alice.inner.carrier.join_handler_sem.clone().try_acquire_owned().unwrap())
            .collect();
        let page = PullPage {
            items: (1..=10).map(make_join_item).collect(),
            next_cursor: Cursor::from_u64(10),
            has_more: false,
            store_epoch: None,
        };
        let roles = vec![TagRole::InviteReq { gid: gid.0.clone(), invite_hash, invite_sk }];
        let mut eph = HashMap::new();
        let gen_arc = AtomicU64::new(0);
        let outcome = alice.inner.carrier.ingest_pull_page(
            &alice.inner,
            &url,
            req_ch.tag,
            &roles,
            &page,
            10,
            &mut eph,
            &gen_arc,
            0,
        );
        assert_eq!(outcome, IngestOutcome::Backpressure, "semaphore saturation must report Backpressure");
        assert_eq!(
            eph.get(&req_ch.tag).copied(),
            Some(2),
            "ephemeral cursor must stop BEFORE seq 3 (the first deferred join request)"
        );
        let reserved_after_first = alice
            .inner
            .join_req_times
            .lock()
            .unwrap()
            .get(&(gid.0.clone(), invite_hash))
            .map_or(0, |q| q.len());
        assert_eq!(reserved_after_first, 2, "deferred join requests must not consume rate-limit slots");
        drop(held_permits);
        // Wait for the 2 spawned invalid-KP handlers to finish and release their permits.
        tokio::time::timeout(Duration::from_secs(5), async {
            while alice.inner.carrier.join_handler_sem.available_permits() < MAX_CONCURRENT_JOIN_HANDLERS {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        // Retry with remaining seqs 3..=10 -> all 8 fit now!
        let retry_page = PullPage {
            items: (3..=10).map(make_join_item).collect(),
            next_cursor: Cursor::from_u64(10),
            has_more: false,
            store_epoch: None,
        };
        let outcome2 = alice.inner.carrier.ingest_pull_page(
            &alice.inner,
            &url,
            req_ch.tag,
            &roles,
            &retry_page,
            10,
            &mut eph,
            &gen_arc,
            0,
        );
        assert_eq!(outcome2, IngestOutcome::Ok);
        assert_eq!(eph.get(&req_ch.tag).copied(), Some(10));
        tokio::time::timeout(Duration::from_secs(5), async {
            while alice.inner.carrier.join_handler_sem.available_permits() < MAX_CONCURRENT_JOIN_HANDLERS {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        // Now saturate per-invite rate limit (`MAX_JOIN_REQUESTS_PER_MIN`) and verify cursor caps before seq 11
        // without leaking semaphore permits!
        {
            let now_ms = now();
            let mut map = alice.inner.join_req_times.lock().unwrap();
            let times = map.entry((gid.0.clone(), invite_hash)).or_default();
            times.clear();
            for _ in 0..crate::admission::MAX_JOIN_REQUESTS_PER_MIN {
                times.push_back(now_ms);
            }
        }
        let rl_page = PullPage {
            items: vec![make_join_item(11), make_join_item(12)],
            next_cursor: Cursor::from_u64(12),
            has_more: false,
            store_epoch: None,
        };
        let outcome3 = alice.inner.carrier.ingest_pull_page(
            &alice.inner,
            &url,
            req_ch.tag,
            &roles,
            &rl_page,
            12,
            &mut eph,
            &gen_arc,
            0,
        );
        assert_eq!(outcome3, IngestOutcome::Backpressure, "rate-limited join request must report Backpressure");
        assert_eq!(eph.get(&req_ch.tag).copied(), Some(10), "ephemeral cursor must stay at 10 before rate-limited seq 11");
        assert_eq!(
            alice.inner.carrier.join_handler_sem.available_permits(),
            MAX_CONCURRENT_JOIN_HANDLERS,
            "rate-limited join request must release its semaphore permit"
        );

        // Part B: End-to-end live watcher test — saturate ALL 8 permits on a fresh inviter while Bob joins,
        // wait until the watcher pulls and hits backpressure, then release permits and verify Bob's join succeeds!
        alice.shutdown().await.unwrap();
        let alice2 = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), net.config(3)).await.unwrap().0;
        let gid2 = alice2.create(net.settings()).unwrap();
        let invite2 = alice2.invite(&gid2.0, INVITE_VALID, None).await.unwrap();
        let all_permits: Vec<_> = (0..MAX_CONCURRENT_JOIN_HANDLERS)
            .map(|_| alice2.inner.carrier.join_handler_sem.clone().try_acquire_owned().unwrap())
            .collect();
        let bob_join = tokio::spawn({
            let invite2 = invite2.clone();
            async move {
                let res = bob.join(&invite2, None).await;
                let _ = bob.shutdown().await;
                res
            }
        });
        // Give Bob time to upload SfJoinRequest and Alice2's watcher time to pull it while semaphore is full.
        sleep(Duration::from_millis(300)).await;
        assert!(!bob_join.is_finished(), "Bob must still be waiting while all join permits are held");
        // Releasing the permits lets Alice2's watcher retry from the capped ephemeral cursor and admit Bob!
        drop(all_permits);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(10), bob_join).await.unwrap().unwrap().unwrap(),
            gid2,
            "deferred join request must succeed on retry once permits free up"
        );

        alice2.shutdown().await.unwrap();
    }

    /// L1: An empty pull page (`items = []`) must NEVER persist a durable SQLite cursor advance (even with
    /// `next_seq = u64::MAX` or a large valid jump), while an expired/evicted tag's in-memory skip prevents
    /// `/sf/1/watch` from spinning and still delivers subsequent real items.
    #[tokio::test(flavor = "multi_thread")]
    async fn l1_empty_page_never_persists_durable_cursor_and_expired_tag_does_not_spin() {
        let net = TestNet::new();
        let url = format!("https://{}", net.domain);
        let fault = FaultCarrier::new();
        let mut map = HashMap::new();
        map.insert(url.clone(), fault.clone());
        let carriers = Arc::new(Mutex::new(map));
        let cfg = Config { carriers: fault_factory(carriers), ..net.config(1) };

        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        stop_node_tasks(&alice).await;
        alice.inner.carrier.shutdown.store(false, Ordering::SeqCst);

        let (ep, ec) = {
            let st = alice.inner.lock();
            let ep = st.group(&gid.0).unwrap().mls.epoch();
            let ec = st.group(&gid.0).unwrap().epochs[&ep].clone();
            put(&st.provider, &cursor_key(&gid.0, ep, &url), &10u64).unwrap();
            (ep, ec)
        };
        let roles = vec![TagRole::GroupEpoch { gid: gid.0.clone(), epoch: ep, outer_aead_key: ec.keys.outer_aead_key }];
        let mut eph = HashMap::new();
        let gen_arc = AtomicU64::new(0);

        // 1. Empty page with `next_seq = u64::MAX` must NOT advance durable SQLite cursor OR in-memory skip.
        let poison_page = PullPage {
            items: Vec::new(),
            next_cursor: Cursor::from_u64(u64::MAX),
            has_more: false,
            store_epoch: None,
        };
        alice.inner.carrier.ingest_pull_page(
            &alice.inner,
            &url,
            ec.keys.tag,
            &roles,
            &poison_page,
            u64::MAX,
            &mut eph,
            &gen_arc,
            0,
        );
        assert_eq!(
            get::<u64>(&alice.inner.lock().provider, &cursor_key(&gid.0, ep, &url)).unwrap(),
            Some(10),
            "empty page with u64::MAX must never pin durable SQLite cursor"
        );
        assert_eq!(eph.get(&ec.keys.tag).copied(), None, "u64::MAX must not enter in-memory skip map");

        // 2. Empty page with valid `next_seq = 500_000` (e.g. TTL-expired tag) must NOT persist to SQLite,
        //    but updates in-memory skip so `/sf/1/watch` won't spin.
        let expired_page = PullPage {
            items: Vec::new(),
            next_cursor: Cursor::from_u64(500_000),
            has_more: false,
            store_epoch: None,
        };
        alice.inner.carrier.ingest_pull_page(
            &alice.inner,
            &url,
            ec.keys.tag,
            &roles,
            &expired_page,
            500_000,
            &mut eph,
            &gen_arc,
            0,
        );
        assert_eq!(
            get::<u64>(&alice.inner.lock().provider, &cursor_key(&gid.0, ep, &url)).unwrap(),
            Some(10),
            "empty page must never persist durable SQLite cursor advance"
        );
        assert_eq!(eph.get(&ec.keys.tag).copied(), Some(500_000));

        // 3. Live watcher with an evicted/expired tag (`head_seq = 2`, `items = []`) must NOT spin pulls
        //    and must keep durable SQLite cursor at 0 until a real item arrives at seq 3.
        put(&alice.inner.lock().provider, &cursor_key(&gid.0, ep, &url), &0u64).unwrap();
        let dummy1 = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, 99, b"old1").unwrap();
        let dummy2 = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, 99, b"old2").unwrap();
        fault.inner.put(&ec.keys.tag, &ec.keys.write_sk, dummy1).await.unwrap();
        fault.inner.put(&ec.keys.tag, &ec.keys.write_sk, dummy2).await.unwrap();
        assert_eq!(fault.inner.evict_tag(&ec.keys.tag), 2);

        fault.pull_count.store(0, Ordering::SeqCst);
        alice.inner.carrier.sync_subscriptions(&alice.inner);
        sleep(Duration::from_millis(350)).await;
        let pulls_after_evict = fault.pull_count.load(Ordering::SeqCst);
        assert!(
            (1..=3).contains(&pulls_after_evict),
            "watcher must not spin on expired/evicted tag (saw {pulls_after_evict} pulls in 350 ms)"
        );
        assert_eq!(
            get::<u64>(&alice.inner.lock().provider, &cursor_key(&gid.0, ep, &url)).unwrap(),
            Some(0),
            "durable SQLite cursor must stay 0 across empty evicted-tag pull"
        );

        // Now upload a real item at seq 3 -> watcher wakes, pulls it, and persists durable cursor >= 3!
        let real3 = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, 99, b"new3").unwrap();
        fault.inner.put(&ec.keys.tag, &ec.keys.write_sk, real3).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let c = get::<u64>(&alice.inner.lock().provider, &cursor_key(&gid.0, ep, &url)).unwrap().unwrap_or(0);
                if c >= 3 {
                    break;
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("real post-eviction item at seq 3 must advance durable SQLite cursor");

        alice.shutdown().await.unwrap();
    }
}
