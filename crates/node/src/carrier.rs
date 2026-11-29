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
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};
use zeroize::Zeroize;

use crate::admission::admitting_key;
use crate::held::HOLD_OFF;
use crate::logs::authority;
use crate::{G, Inner, Member, Node, State, Work, get, hex, now, put};

// ── Constants ───────────────────────────────────────────────────────────────────────────────────────────────

/// Maximum serialized Summary body accepted before deserialization (`64 KiB`).
const MAX_SUMMARY_BODY: usize = 64 << 10;
/// Maximum author entries in a Summary's `held` or `sealed` list.
const MAX_SUMMARY_AUTHORS: usize = 256;
/// Maximum ranges per author in a Summary.
const MAX_SUMMARY_RANGES: usize = 512;
/// Maximum Ed25519 Summary verifications per minute per `(member, joined)`.
const SUMMARY_VERIFY_PER_MIN: usize = 20;
/// Largest signed Intro accepted (`4 KiB`).
const SIGNED_INTRO: usize = 4096;

/// Base debounce window for publishing a batched `Summary` (`1_000..=2_000 ms`).
const SUMMARY_DEBOUNCE_MIN_MS: u64 = 1_000;
const SUMMARY_DEBOUNCE_JITTER_MS: u64 = 1_000;
/// Cooldown before Rule 2 wipe/eviction re-ack Summary re-publication (`5 min`).
pub(crate) const SUMMARY_REACK_COOLDOWN_MS: u64 = 300_000;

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
    UploadSummary {
        tag: [u8; 32],
        write_sk: SigningKey,
        wire: Vec<u8>,
        carrier_urls: Vec<String>,
    },
    UploadIntro {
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
        self.group_mut(gid)?.epochs.insert(epoch, ec.clone());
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

    /// Debounced Summary signing & upload: runs ONLY when `g.summary_dirty && st.at_head(gid)` and the `1..=2 s`
    /// debounce window has elapsed.
    pub(crate) fn maybe_publish_summary(&mut self, gid: &[u8], now: u64) -> Result<()> {
        let (me, epoch, dirty_at, jitter_seed) = {
            let g = self.group(gid)?;
            if !g.mls.active() || !g.summary_dirty || !self.at_head(gid) {
                return Ok(());
            }
            (self.me().to_vec(), g.mls.epoch(), g.summary_dirty_at.unwrap_or(now), g.rec.signed ^ epoch_seed(gid))
        };
        let debounce = SUMMARY_DEBOUNCE_MIN_MS + (jitter_seed % (SUMMARY_DEBOUNCE_JITTER_MS + 1));
        if now < dirty_at.saturating_add(debounce) {
            return Ok(());
        }
        let g = self.group(gid)?;
        let (other, digest) = other_uncut_sealed_digest(g, &me);
        if other.is_empty() {
            let g = self.group_mut(gid)?;
            g.summary_dirty = false;
            g.summary_dirty_at = None;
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

        let g = self.group_mut(gid)?;
        g.rec.version = summary.version;
        g.rec.signed = now;
        g.rec.summary_pub_epoch = epoch;
        g.rec.summary_pub_digest = digest;
        g.rec.summary_pub_at = now;
        g.rec.summary_published = true;
        g.summary_dirty = false;
        g.summary_dirty_at = None;
        self.save(gid)?;

        self.carrier_out.push(CarrierOp::UploadSummary {
            tag: ec.keys.tag,
            write_sk: ec.keys.write_sk.clone(),
            wire,
            carrier_urls: ec.carrier_urls,
        });
        Ok(())
    }

    /// Ingests a `SF_KIND_SUMMARY` payload with pre-deser caps, monotonic pre-verify fast-reject, `20/min` per-sender
    /// verify rate limit, Ed25519 signature check, and single-slot SQLite overwrite.
    /// Rule 3: NEVER sets `g.summary_dirty`.
    pub(crate) fn ingest_summary(&mut self, gid: &[u8], pulled_epoch: u64, signed: Signed) -> Result<bool> {
        // 1. Pre-deserialization caps.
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

        let now = self.tick();
        let me = self.me().to_vec();
        let g = self.group_mut(gid)?;

        // 2. Group, membership & epoch validity.
        if summary.group.0 != gid
            || summary.member.0 == me
            || g.mls.joined(&summary.member.0) != Some(summary.joined)
            || summary.epoch > g.mls.epoch()
            || summary.epoch > pulled_epoch
        {
            return Ok(false);
        }

        // 3. Pre-verify monotonic version/epoch DoS shield.
        let membership = (summary.member.clone(), summary.joined);
        if let Some(old) = g.summaries.get(&membership)
            && (old.summary.version >= summary.version || old.summary.epoch > summary.epoch)
        {
            return Ok(false);
        }

        // 4. Per-(member, joined) token bucket (`20` verifies/min) before Ed25519 verify.
        let times = g.summary_verify_times.entry(membership.clone()).or_default();
        while times.front().is_some_and(|&t| now.saturating_sub(t) >= 60_000) {
            times.pop_front();
        }
        if times.len() >= SUMMARY_VERIFY_PER_MIN {
            return Ok(false);
        }
        times.push_back(now);

        // 5. Cryptographic signature verification.
        if !lmk_core::group::verify(&summary.member.0, SUMMARY, &signed.body.0, &signed.sig.0) {
            return Ok(false);
        }

        // 6. Persist single slot & update in-memory state (never sets summary_dirty).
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

    /// Ingests an `SF_KIND_INTRO` payload, verifying size, membership, version, and signature, and updating `last_seen`.
    pub(crate) fn ingest_intro(&mut self, gid: &[u8], signed: Signed) -> Result<bool> {
        if signed.body.0.len() + signed.sig.0.len() > SIGNED_INTRO {
            return Ok(false);
        }
        let Ok(intro) = serde_json::from_slice::<Intro>(&signed.body.0) else {
            return Ok(false);
        };
        let now = self.tick();
        let me = self.me().to_vec();
        let g = self.group_mut(gid)?;
        if intro.group.0 != gid
            || intro.text.as_ref().is_some_and(|text| text.len() > MAX_INTRO)
            || g.mls.joined(&intro.member.0) != Some(intro.joined)
        {
            return Ok(false);
        }
        let newer = g.intros().all(|(held, _)| held.member != intro.member || held.joined != intro.joined || held.version < intro.version);
        if !newer || !lmk_core::group::verify(&intro.member.0, INTRO, &signed.body.0, &signed.sig.0) {
            return Ok(false);
        }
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
    /// entering a new epoch with `!added.is_empty()`, and on `X-Lmk-Store-Epoch` wipe).
    pub(crate) fn enqueue_own_intro(&mut self, gid: &[u8]) -> Result<()> {
        let me = self.me().to_vec();
        let own_signed = {
            let g = self.group(gid)?;
            if !g.mls.active() {
                return Ok(());
            }
            g.intros().find(|(intro, _)| intro.member.0 == me).map(|(_, s)| s.clone())
        };
        let Some(signed) = own_signed else { return Ok(()) };
        let ec = self.ensure_epoch_keys(gid)?;
        let inner = serde_json::to_vec(&signed)?;
        let wire = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, sf::SF_KIND_INTRO, &inner)?;
        self.carrier_out.push(CarrierOp::UploadIntro {
            tag: ec.keys.tag,
            write_sk: ec.keys.write_sk.clone(),
            wire,
            carrier_urls: ec.carrier_urls,
        });
        Ok(())
    }

    /// Re-seals and enqueues a persisted `g.rec.pending_epoch_moved` onto the ending epoch's snapshotted carrier URLs.
    pub(crate) fn enqueue_pending_epoch_moved(&mut self, gid: &[u8]) -> Result<()> {
        let Some((ending_epoch, head)) = self.group(gid)?.rec.pending_epoch_moved.clone() else {
            return Ok(());
        };
        let Some(ec) = self.group(gid)?.epochs.get(&ending_epoch).cloned() else {
            // Ending epoch keys were already evicted by a later epoch; clear pending hint.
            self.group_mut(gid)?.rec.pending_epoch_moved = None;
            self.save(gid)?;
            return Ok(());
        };
        let moved = EpochMoved { epoch: ending_epoch + 1, head };
        let inner = serde_json::to_vec(&moved)?;
        let wire = sf::seal_v1(&ec.keys.tag, &ec.keys.outer_aead_key, &ec.keys.nonce_key, sf::SF_KIND_EPOCH_MOVED, &inner)?;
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
        let mut next: Option<u64> = None;
        let mut bump = |at: u64| {
            next = Some(next.map_or(at, |cur| cur.min(at)));
        };
        for (gid, g) in self.groups.iter().filter(|(_, g)| g.mls.active()) {
            let at_head = self.at_head(gid);
            if g.summary_dirty && at_head {
                let dirty_at = g.summary_dirty_at.unwrap_or(now);
                let debounce = SUMMARY_DEBOUNCE_MIN_MS + ((g.rec.signed ^ epoch_seed(gid)) % (SUMMARY_DEBOUNCE_JITTER_MS + 1));
                bump(dirty_at.saturating_add(debounce));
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
    /// Background tasks spawned by `CarrierManager` (aborted on shutdown).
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
            tasks: Mutex::default(),
        }
    }

    pub(crate) fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        self.sub_notify.notify_waiters();
        for (_, h) in self.watchers.lock().unwrap().drain() {
            h.abort();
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

    fn is_open(&self, url: &str) -> bool {
        let servers = self.servers.lock().unwrap();
        matches!(servers.get(url).map(|s| &s.breaker), Some(Breaker::Open { .. }))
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
        let mut servers = self.servers.lock().unwrap();
        let st = servers.entry(url.to_owned()).or_default();
        let recovered = matches!(st.breaker, Breaker::Open { .. } | Breaker::HalfOpen { .. });
        st.breaker = Breaker::Closed { failures: 0 };

        let mut epoch_changed = None;
        if let Some(new_ep) = store_epoch {
            if st.last_store_epoch.is_none() {
                // Hydrate persisted store_epoch on first contact if available.
                drop(servers);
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
        let now_ms = now();
        let mut transitioned_open = false;
        {
            let mut servers = self.servers.lock().unwrap();
            let st = servers.entry(url.to_owned()).or_default();
            if let CarrierError::RateLimited { retry_after } = err {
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
            } else if !err.is_breaker_trip() {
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
            if !uses_url || !st.at_head(&gid) {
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
            let _ = st.enqueue_own_intro(&gid);
            let _ = st.force_summary_reack(&gid, now_ms);
            if let Ok(g) = st.group_mut(&gid) {
                // Force prompt unbatched `/heads` check in case an `EpochMoved` hint was wiped.
                g.next_heads_check_at = now_ms;
            }
        }
        // Clear `wire_dedup` (leaf lock) and complete the generation transition while still holding `inner.lock()`
        // so concurrent `ingest_pull_page` calls serialize strictly before or after this reset without poisoning dedup.
        self.wire_dedup.lock().unwrap().clear();
        reset_guard.finish();
        st.carrier_out.push(CarrierOp::SyncSubscriptions);
        true
    }

    /// Handles `Open -> Closed` circuit breaker recovery: refreshes group carrier health, runs unheld re-upload sweep
    /// (`>= 5m` cooldown), and resumes any paused `EvictPull`s.
    fn on_url_recovered(self: &Arc<Self>, inner: &Arc<Inner>, url: &str) {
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
                .get(&current)
                .is_some_and(|ec| ec.carrier_urls.iter().any(|u| u == url));
            if !uses_url {
                continue;
            }
            if g.waiting {
                let _ = inner.advance(&mut st, &gid);
                continue;
            }
            if !st.at_head(&gid) {
                continue;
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
            CarrierOp::UploadSummary { tag, write_sk, wire, carrier_urls, .. }
            | CarrierOp::UploadIntro { tag, write_sk, wire, carrier_urls, .. }
            | CarrierOp::UploadJoinRequest { tag, write_sk, wire, carrier_urls } => {
                let mgr = self.clone();
                let inner = inner.clone();
                self.spawn_task(async move {
                    let _ = mgr.put_multi(&inner, &carrier_urls, &tag, &write_sk, wire).await;
                });
            }
            CarrierOp::UploadEpochMoved { gid, ending_epoch, tag, write_sk, wire, carrier_urls } => {
                let mgr = self.clone();
                let inner = inner.clone();
                self.spawn_task(async move {
                    if mgr.put_multi(&inner, &carrier_urls, &tag, &write_sk, wire).await {
                        let mut st = inner.lock();
                        if let Some(g) = st.groups.get_mut(&gid)
                            && g.rec.pending_epoch_moved.as_ref().is_some_and(|(ep, _)| *ep == ending_epoch)
                        {
                            g.rec.pending_epoch_moved = None;
                            let _ = st.save(&gid);
                        }
                    }
                });
            }
            CarrierOp::UploadJoinResponse { gid, admitting_epoch, tag, write_sk, wire, carrier_urls } => {
                let mgr = self.clone();
                let inner = inner.clone();
                self.spawn_task(async move {
                    if mgr.put_multi(&inner, &carrier_urls, &tag, &write_sk, wire).await
                        && let Some(epoch) = admitting_epoch
                    {
                        let mut st = inner.lock();
                        if !st.groups.contains_key(&gid) {
                            return;
                        }
                        let key = admitting_key(&gid, epoch);
                        if st.provider.get(&key).ok().flatten().is_some() {
                            let _ = st.provider.delete(&key);
                            st.scrub = true;
                        }
                    }
                });
            }
            CarrierOp::EvictPull { gid, position, targets } => {
                let mgr = self.clone();
                let inner = inner.clone();
                self.spawn_task(async move {
                    mgr.run_evict_pull(&inner, gid, position, targets).await;
                });
            }
            CarrierOp::PullCurrent { gid } => {
                let mgr = self.clone();
                let inner = inner.clone();
                self.spawn_task(async move {
                    mgr.pull_current(&inner, &gid, Duration::from_secs(10)).await;
                });
            }
            CarrierOp::SyncSubscriptions => {
                self.sync_subscriptions(inner);
            }
            CarrierOp::ForgetGroup(gid) => {
                self.held_queues.lock().unwrap().retain(|(g, _), _| *g != gid);
                {
                    let mut w = self.wakeup.lock().unwrap();
                    w.in_flight.remove(&gid);
                    w.cooldowns.retain(|(g, _), _| *g != gid);
                }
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
        self.spawn_task(async move {
            loop {
                if mgr.shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let next = {
                    let mut queues = mgr.held_queues.lock().unwrap();
                    let Some(entry) = queues.get_mut(&(gid.clone(), epoch)) else {
                        break;
                    };
                    match entry.queue.pop_front() {
                        Some(item) => item,
                        None => {
                            entry.running = false;
                            queues.remove(&(gid.clone(), epoch));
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
        let mut futs = Vec::with_capacity(targets.len());
        for (url, attempt) in targets {
            let mgr = self.clone();
            let inner = inner.clone();
            let tag = *tag;
            let write_sk = write_sk.clone();
            let wire = wire.clone();
            futs.push(tokio::spawn(async move {
                let _attempt = attempt;
                let Ok(carrier) = mgr.get_carrier(&url) else {
                    return false;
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
            }));
        }
        let mut any_ok = false;
        for f in futs {
            if let Ok(true) = f.await {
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

        loop {
            if self.shutdown.load(Ordering::SeqCst) {
                return;
            }
            let ver = self.sub_version.load(Ordering::SeqCst);
            let tag_map = {
                let subs = self.subscriptions.lock().unwrap();
                subs.get(&url).cloned().unwrap_or_default()
            };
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
            let Some(_attempt) = self.try_acquire_attempt(&url, now_ms) else {
                let wait_ms = self.next_open_wait(&url, now_ms).unwrap_or(5_000);
                let notified = self.sub_notify.notified();
                tokio::select! {
                    _ = sleep(Duration::from_millis(wait_ms.max(50))) => {}
                    _ = notified => {}
                }
                continue;
            };

            let Ok(carrier) = self.get_carrier(&url) else {
                sleep(Duration::from_secs(5)).await;
                continue;
            };

            // 1. Initial catch-up pull for any newly subscribed tags.
            let mut pull_failed = false;
            for (&tag, roles) in &tag_map {
                if pulled_once.contains(&tag) {
                    continue;
                }
                let sweep_started = now();
                match self.pull_tag_to_head(&inner, &url, &carrier, tag, roles, &mut ephemeral_cursors, None).await {
                    Ok(()) => {
                        pulled_once.insert(tag);
                        self.note_group_pull_completed(&inner, &url, roles, sweep_started);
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
                if !self.is_backed_off(&url, now()) {
                    let notified = self.sub_notify.notified();
                    tokio::select! {
                        _ = sleep(Duration::from_secs(5)) => {}
                        _ = notified => {}
                    }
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

            // Watch chunk 0 (if > 64 tags, use shorter timeout per chunk so all chunks cycle promptly).
            let chunk_timeout = if watch_pairs.len() > sf::SF_WATCH_MAX_TAGS {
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
                        if wiped {
                            // Server wiped: re-pull every subscribed tag from cursor 0!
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
                                Ok(()) => {
                                    self.note_group_pull_completed(&inner, &url, roles, sweep_started);
                                }
                                Err(err) => {
                                    tracing::debug!("ready pull on {url} failed: {err}");
                                    self.record_error(&inner, &url, &err);
                                    watch_failed = true;
                                    break;
                                }
                            }
                        }
                        if watch_failed {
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
            if watch_failed && !self.is_backed_off(&url, now()) {
                let notified = self.sub_notify.notified();
                tokio::select! {
                    _ = sleep(Duration::from_secs(5)) => {}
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
                    get::<u64>(&st.provider, &cursor_key(gid, *epoch, url)).ok().flatten().unwrap_or(0)
                }
                TagRole::InviteReq { .. } | TagRole::InviteResp { .. } => ephemeral.get(&tag).copied().unwrap_or(0),
            };
            min_cursor = Some(min_cursor.map_or(c, |m| m.min(c)));
        }
        min_cursor.unwrap_or(0)
    }

    /// Paginated `/sf/1/pull` from persisted `durable_cursor` until `!has_more`, committing each page + cursor
    /// atomically inside ONE `Step` transaction.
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
    ) -> Result<(), CarrierError> {
        let gen_arc = self.store_epoch_gen_arc(url);
        loop {
            if self.shutdown.load(Ordering::SeqCst) {
                return Ok(());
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
            let next_seq = page.next_cursor.as_u64().unwrap_or(cur_seq);
            if self.ingest_pull_page(inner, url, tag, roles, &page, next_seq, ephemeral, &gen_arc, gen_before) {
                ephemeral.insert(tag, 0);
                continue;
            }
            if !page.has_more || next_seq <= cur_seq {
                return Ok(());
            }
        }
    }

    /// Ingests one `/pull` page atomically inside ONE `Step` transaction (for group boxes) and spawns async handlers
    /// for verified `EpochMoved` wakeups, `SfJoinRequest`s, and `SfJoinResponse`s. Returns `true` iff a concurrent
    /// store-epoch wipe invalidated `gen_before` before persisting `next_seq` (signaling caller to re-loop from `0`).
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
    ) -> bool {
        struct DecodedJoinReq {
            gid: Vec<u8>,
            invite_hash: [u8; 32],
            invite_sk: [u8; 32],
            joiner_eph_pk: [u8; 32],
            join: lmk_proto::peer::Join,
        }
        let mut wakeups: Vec<(Vec<u8>, u64)> = Vec::new();
        let mut join_reqs: Vec<DecodedJoinReq> = Vec::new();
        let mut join_resps: Vec<([u8; 32], [u8; 32], SfJoinResponse)> = Vec::new();
        let mut any_summary = false;

        // Open outer envelopes before taking the State lock for CPU efficiency.
        struct DecodedGroupItem {
            wire_hash: [u8; 32],
            gid: Vec<u8>,
            epoch: u64,
            kind: u8,
            inner: Vec<u8>,
        }
        let mut group_items: Vec<DecodedGroupItem> = Vec::new();

        let dedup_now = now();
        let mut page_seen: HashSet<[u8; 32]> = HashSet::new();
        for item in &page.items {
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
                        if let Ok((kind, payload)) = sf::open_v1(&tag, outer_aead_key, &item.wire) {
                            group_items.push(DecodedGroupItem {
                                wire_hash,
                                gid: gid.clone(),
                                epoch: *epoch,
                                kind,
                                inner: payload,
                            });
                        }
                    }
                    TagRole::InviteReq { gid, invite_hash, invite_sk } => {
                        if let Ok((sf::SF_KIND_JOIN_REQUEST, payload, joiner_eph_pk)) =
                            sf::open_v2(&tag, invite_sk, &item.wire)
                            && let Ok(join) = serde_json::from_slice::<lmk_proto::peer::Join>(&payload)
                        {
                            join_reqs.push(DecodedJoinReq {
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
                            && let Ok(resp) = serde_json::from_slice::<SfJoinResponse>(&payload)
                        {
                            join_resps.push((*secret_hash, sender_eph_pk, resp));
                        }
                    }
                }
            }
        }

        // Atomic Step transaction: verify `store_epoch_gen` has not advanced while holding `inner.lock()`, then record
        // `wire_dedup` (leaf lock), ingest all decoded group items, and advance `durable_cursor`.
        {
            let mut st = inner.lock();
            if gen_arc.load(Ordering::Acquire) != gen_before {
                st.quiet = true;
                return true;
            }
            {
                let mut dedup = self.wire_dedup.lock().unwrap();
                let record_now = now();
                group_items.retain(|d| {
                    st.groups.contains_key(&d.gid) && !dedup.check_and_record(d.wire_hash, record_now)
                });
            }
            let ingested_any = !group_items.is_empty();
            for decoded in group_items {
                if !st.groups.contains_key(&decoded.gid) {
                    continue;
                }
                match decoded.kind {
                    sf::SF_KIND_HELD_INLINE => {
                        if let Err(err) = inner.take(&mut st, &decoded.gid, vec![decoded.inner]) {
                            tracing::debug!("taking HeldInline for {}: {err:#}", hex(&decoded.gid));
                        }
                    }
                    sf::SF_KIND_SUMMARY => {
                        if let Ok(signed) = serde_json::from_slice::<Signed>(&decoded.inner) {
                            match st.ingest_summary(&decoded.gid, decoded.epoch, signed) {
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
                    }
                    sf::SF_KIND_INTRO => {
                        if let Ok(signed) = serde_json::from_slice::<Signed>(&decoded.inner)
                            && let Err(err) = st.ingest_intro(&decoded.gid, signed)
                        {
                            tracing::debug!("ingesting Intro for {}: {err:#}", hex(&decoded.gid));
                        }
                    }
                    sf::SF_KIND_EPOCH_MOVED => {
                        if let Ok(moved) = serde_json::from_slice::<EpochMoved>(&decoded.inner)
                            && let Some(g) = st.groups.get(&decoded.gid)
                        {
                            let cur_epoch = g.mls.epoch();
                            let log_id = g.rec.log.0.clone();
                            let cur_len = st.logs.get(&log_id).map_or(0, |l| l.length());
                            if moved.epoch > cur_epoch
                                && moved.head.log_ref.as_slice() == log_id.as_slice()
                                && moved.head.length > cur_len
                                && let Ok(auth) = authority(&g.mls.settings().membership)
                                && let Ok(vk) = VerifyingKey::from_bytes(&auth)
                                && moved.head.verify(&vk)
                            {
                                wakeups.push((decoded.gid, cur_epoch));
                            }
                        }
                    }
                    _ => {
                        // Unknown kinds ignored non-fatally (channel isolation).
                    }
                }
            }
            // Always advance durable_cursor atomically in the same Step transaction.
            for role in roles {
                match role {
                    TagRole::GroupEpoch { gid, epoch, .. } => {
                        if st.groups.contains_key(gid) {
                            let _ = put(&st.provider, &cursor_key(gid, *epoch, url), &next_seq);
                        }
                    }
                    TagRole::InviteReq { .. } | TagRole::InviteResp { .. } => {
                        let e = ephemeral.entry(tag).or_insert(0);
                        *e = (*e).max(next_seq);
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
        for (gid, epoch) in wakeups {
            self.trigger_wakeup(inner, gid, epoch);
        }
        for DecodedJoinReq { gid, invite_hash, invite_sk, joiner_eph_pk, join } in join_reqs {
            let inner = inner.clone();
            self.spawn_task(async move {
                inner.handle_join_request(gid, invite_hash, invite_sk, joiner_eph_pk, join).await;
            });
        }
        for (secret_hash, sender_eph_pk, resp) in join_resps {
            let inner = inner.clone();
            self.spawn_task(async move {
                inner.handle_join_response(secret_hash, sender_eph_pk, resp).await;
            });
        }
        false
    }

    /// Single-flight `WakeupGate` with per-`(gid, epoch)` no-op exponential cooldown (`5s -> 15s -> 45s -> 120s -> 300s`).
    fn trigger_wakeup(self: &Arc<Self>, inner: &Arc<Inner>, gid: Vec<u8>, epoch: u64) {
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
        self.spawn_task(async move {
            let _ = inner.read_group(&gid).await;
            let new_epoch = {
                let mut st = inner.lock();
                st.quiet = true;
                st.groups.get(&gid).map(|g| g.mls.epoch())
            };
            let mut w = mgr.wakeup.lock().unwrap();
            w.in_flight.remove(&gid);
            if new_epoch == Some(epoch) {
                // No-op poll: apply exponential backoff for (gid, epoch).
                let entry = w.cooldowns.entry((gid, epoch)).or_insert((0, 0));
                let idx = (entry.0 as usize).min(WAKEUP_COOLDOWN_MS.len() - 1);
                entry.0 = entry.0.saturating_add(1);
                entry.1 = now().saturating_add(WAKEUP_COOLDOWN_MS[idx]);
            } else {
                // Epoch advanced (or group left): clear cooldowns for `gid`.
                w.cooldowns.retain(|(g, _), _| *g != gid);
            }
        });
    }

    /// Updates `sweep_gen`, `last_sweep_started_at`, `active_healthy_servers`, and `carrier_degraded` after a pull
    /// completes on a single-URL group (multi-URL groups update full sweep gen via `pull_current`).
    fn note_group_pull_completed(&self, inner: &Arc<Inner>, url: &str, roles: &[TagRole], sweep_started: u64) {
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
    /// non-`Open` URLs.
    pub(crate) async fn pull_current(self: &Arc<Self>, inner: &Arc<Inner>, gid: &[u8], limit: Duration) {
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
            return;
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
            let Ok(carrier) = self.get_carrier(url) else {
                all_non_open_ok = false;
                continue;
            };
            match self
                .pull_tag_to_head(inner, url, &carrier, ec.keys.tag, &roles, &mut ephemeral, Some(limit))
                .await
            {
                Ok(()) => healthy_ok += 1,
                Err(err) => {
                    tracing::debug!("pull_current on {url} failed: {err}");
                    self.record_error(inner, url, &err);
                    all_non_open_ok = false;
                }
            }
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
    }

    /// Executes async `EvictPull` outside `Step`: pulls each target `(epoch, tag, snapshotted_carrier_urls)` with
    /// `10 s` timeout, ingests atomically in `Step`s, marks `evict_pulled` for epochs where `>= 1` server succeeded,
    /// clears `evict_in_flight` via a position-checked RAII Drop guard (without opening a SQLite transaction in Drop),
    /// and re-invokes `advance()` only on progress or timeout expiration (never busy-looping).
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

        let mut succeeded_epochs = Vec::new();
        let mut ephemeral = HashMap::new();
        let now_ms = now();

        for target in &targets {
            let roles = vec![TagRole::GroupEpoch {
                gid: gid.clone(),
                epoch: target.epoch,
                outer_aead_key: target.outer_aead_key,
            }];
            let mut ep_ok = false;
            for url in &target.carrier_urls {
                let Some(_attempt) = self.try_acquire_attempt(url, now_ms) else {
                    continue;
                };
                let Ok(carrier) = self.get_carrier(url) else { continue };
                match self
                    .pull_tag_to_head(inner, url, &carrier, target.tag, &roles, &mut ephemeral, Some(EVICT_PULL_TIMEOUT))
                    .await
                {
                    Ok(()) => ep_ok = true,
                    Err(err) => {
                        tracing::debug!("EvictPull on {url} for epoch {} failed: {err}", target.epoch);
                        self.record_error(inner, url, &err);
                    }
                }
            }
            if ep_ok {
                succeeded_epochs.push(target.epoch);
            }
        }

        {
            let mut st = inner.lock();
            guard.armed = false;
            let now_ms = st.tick();
            let timed_out;
            if let Some(g) = st.groups.get_mut(&gid) {
                if g.evict_in_flight == Some(position) {
                    g.evict_in_flight = None;
                }
                for ep in &succeeded_epochs {
                    g.evict_pulled.insert(*ep);
                }
                timed_out = g
                    .evict_wait_since
                    .is_some_and(|s| g.evict_wait_limit > 0 && now_ms.saturating_sub(s) >= g.evict_wait_limit);
            } else {
                st.quiet = true;
                return;
            }
            if !succeeded_epochs.is_empty() || timed_out {
                if let Err(err) = inner.advance(&mut st, &gid) {
                    tracing::debug!("advance after EvictPull for {}: {err:#}", hex(&gid));
                }
            } else {
                st.quiet = true;
            }
        }
    }
}

// ── Directory resolution, polling loop, and unbatched `/heads` safety timer on `Inner` ──────────────────────

impl Inner {
    /// Attempts to resolve `Directory.carriers` for `domain` (verifying `dir.key == expected_key`). Returns `None` on
    /// timeout, fetch error, or key mismatch so callers never overwrite cached `dir_carriers` on transient outages.
    async fn try_resolve_directory_urls(&self, domain: &str, expected_key: &[u8; 32]) -> Option<Vec<String>> {
        let fallback = vec![directory::carrier_url(domain)];
        let Ok(dir) = timeout(Duration::from_secs(10), (self.resolve)(domain.to_owned())).await else {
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

    /// Resolves `Directory.carriers` for `domain` (verifying `dir.key == expected_key`), falling back to
    /// `https://<domain>` if resolution fails or `dir.carriers` is empty.
    pub(crate) async fn resolve_directory_urls(&self, domain: &str, expected_key: &[u8; 32]) -> Vec<String> {
        self.try_resolve_directory_urls(domain, expected_key)
            .await
            .unwrap_or_else(|| vec![directory::carrier_url(domain)])
    }

    /// Refreshes `Directory.carriers` for all domains used by `Carrier::Directory` groups, updating active current-epoch
    /// carrier URLs and syncing subscriptions only on verified successful fetches.
    pub(crate) async fn refresh_directories(self: &Arc<Self>) {
        let domains: Vec<(String, [u8; 32])> = {
            let st = self.lock();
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
        if resolved.is_empty() {
            return;
        }
        let mut changed = false;
        {
            let mut st = self.lock();
            for (domain, urls) in resolved {
                if st.dir_carriers.get(&domain) != Some(&urls) {
                    st.dir_carriers.insert(domain, urls);
                    changed = true;
                }
            }
            if changed {
                let gids: Vec<Vec<u8>> = st.groups.keys().cloned().collect();
                for gid in gids {
                    let Some(g) = st.groups.get(&gid) else { continue };
                    if !g.mls.active() {
                        continue;
                    }
                    let settings = g.mls.settings();
                    if !matches!(settings.carrier, Some(Carrier::Directory) | None) {
                        continue;
                    }
                    let new_urls = st.resolve_group_carrier_urls(&gid);
                    let cur_ep = g.mls.epoch();
                    if let Some(ec) = st.groups.get_mut(&gid).and_then(|g| g.epochs.get_mut(&cur_ep)) {
                        // Union freshly resolved Directory URLs with the epoch snapshot (capped at MAX_CARRIER_URLS)
                        // so idle groups never partition during split-host cutover.
                        let mut unioned = new_urls;
                        for old_url in &ec.carrier_urls {
                            if unioned.len() >= lmk_proto::carrier::MAX_CARRIER_URLS {
                                break;
                            }
                            if !unioned.contains(old_url) {
                                unioned.push(old_url.clone());
                            }
                        }
                        if ec.carrier_urls != unioned {
                            ec.carrier_urls = unioned;
                            let saved = ec.to_saved();
                            let _ = put(&st.provider, &epoch_key(&gid, cur_ep), &saved);
                        }
                    }
                }
                st.carrier_out.push(CarrierOp::SyncSubscriptions);
            }
        }
    }

    /// Background polling loop: signs debounced `Summary`s, reseals un-cut own messages at head, runs unheld backoff
    /// re-uploads, re-checks waiting `EvictPull`s, opens buffered unopened items, and runs sweep-gated `give_up()`.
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
        let gids: Vec<Vec<u8>> = st.groups.keys().cloned().collect();
        let now_ms = st.tick();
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
        let (waiting, has_unopened) = (g.waiting, !g.unopened_meta.is_empty());

        // 1. Debounced Summary upload (suppressed while !at_head).
        st.maybe_publish_summary(gid, now_ms)?;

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
            let st = self.lock();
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
