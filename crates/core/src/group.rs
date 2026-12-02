//! Sessions and groups on OpenMLS: epoch-sealed commit entries judged strictly in order, each binding the resolved
//! single carrier URL for the new epoch; publish-once held messages as application messages whose plaintext is their
//! header, naming in the clear which message they are (`Claim`), each sealing signed by its author (`SEALING` v2).

use std::collections::BTreeSet;

use anyhow::{Context, Result, bail, ensure};
use chacha20poly1305::{XChaCha20Poly1305, aead::{Aead, KeyInit, Payload}};
use lmk_proto::Bytes;
use lmk_proto::carrier::check_carrier_url;
use lmk_proto::clock::now;
use lmk_proto::entry::{Entry, signed, welcome_signed};
use lmk_proto::group::{Carrier, LEAF_EXTENSION, LEAVE, Leaf, MAX_CARRY, MIN_CARRY, PROTOCOL, SETTINGS_EXTENSION, Service, Settings, Subgroup, is_key};
use lmk_proto::held::{self, Claim, Header, Membership, SEALING};
pub use lmk_proto::sf::CarrierKeys;
use lmk_proto::sf::CARRIER_LABEL;
use openmls::prelude::*;
use openmls::schedule::{ExternalPsk, PreSharedKeyId, Psk};
use openmls_basic_credential::SignatureKeyPair;
use openmls_sqlite_storage::Codec as _;
use openmls_traits::signatures::Signer;
use openmls_traits::storage::StorageProvider as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::provider::{Cbor, ReleaseError, SqliteProvider};

pub const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;
/// The largest message ciphertext taken, and sent.
pub const MAX_MESSAGE: usize = 16 << 20;
/// More than a held message's sealing adds to its plaintext.
pub const FRAMING: usize = 1024;
const ADDRESS_LABEL: &str = "letmeknow epoch log address v1";
const SEALING_LABEL: &str = "letmeknow epoch log sealing v1";
const ENVELOPE_DOMAIN: &[u8] = b"letmeknow epoch envelope v1\0";
const INVITE_DOMAIN: &[u8] = b"letmeknow invite v1\0";
const INVITE_USE_DOMAIN: &[u8] = b"letmeknow invite use v1\0";
/// The id of the external PSK by which an Add binds `(ending_memberships, aad.added, aad.carrier)` (`bind`).
const MEMBERS_PSK: &[u8] = b"letmeknow members v1";
const MAX_INNER: usize = (1 << 20) - 45;
/// Number of prior epochs for which OpenMLS retains application-message keys.
const PAST_EPOCHS: usize = 1;

fn service_key(settings: &Settings) -> Result<[u8; 32]> {
    let Service::Serve { key, .. } = &settings.membership else { bail!("unsupported membership service authority") };
    let key = key.0.as_slice().try_into().context("membership service authority is not 32 bytes")?;
    let authority = ed25519_dalek::VerifyingKey::from_bytes(&key).context("invalid membership service authority")?;
    ensure!(!authority.is_weak(), "weak membership service authority");
    Ok(key)
}

fn capabilities() -> Capabilities {
    let ours = [ExtensionType::Unknown(SETTINGS_EXTENSION), ExtensionType::Unknown(LEAF_EXTENSION)];
    Capabilities::new(None, Some(&[CIPHERSUITE]), Some(&ours), None, None)
}

fn context_extensions(settings: &Settings) -> Result<Extensions<GroupContext>> {
    let required = RequiredCapabilitiesExtension::new(
        &[ExtensionType::Unknown(SETTINGS_EXTENSION), ExtensionType::Unknown(LEAF_EXTENSION)],
        &[],
        &[],
    );
    Ok(Extensions::from_vec(vec![
        Extension::RequiredCapabilities(required),
        Extension::Unknown(SETTINGS_EXTENSION, UnknownExtension(serde_json::to_vec(settings)?)),
    ])?)
}

fn leaf_extensions(leaf: &Leaf) -> Result<Extensions<LeafNode>> {
    Ok(Extensions::single(Extension::Unknown(LEAF_EXTENSION, UnknownExtension(serde_json::to_vec(leaf)?)))?)
}

fn settings_of(extensions: &Extensions<GroupContext>) -> Result<Settings> {
    Ok(serde_json::from_slice(&extensions.unknown(SETTINGS_EXTENSION).context("no settings")?.0)?)
}

/// Application-message keys of the current and the prior epoch (`PAST_EPOCHS`) only; exporters are current-epoch only.
fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(PAST_EPOCHS)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(1000, 100_000))
        .build()
}

fn validate_claim(claimed: &Claim, message_epoch: u64) -> Result<()> {
    ensure!(
        claimed.epoch == message_epoch,
        "a sealing whose claimed epoch does not match its MLS epoch"
    );
    ensure!(claimed.id.0.len() == 32, "a sealing claim id is not 32 bytes");
    ensure!(claimed.key.0.len() == 32, "a sealing claim key is not 32 bytes");
    ensure!(
        (1..=i64::MAX as u64).contains(&claimed.seq),
        "a sealing claim seq is out of range"
    );
    ensure!(
        claimed.epoch_seq >= 1 && claimed.epoch_seq <= claimed.seq,
        "a sealing claim epoch_seq is out of range"
    );
    ensure!(
        claimed.epoch >= claimed.joined,
        "a sealing claim epoch precedes its membership"
    );
    Ok(())
}

/// Parses the clear framing and AAD [`Claim`] of a sealing WITHOUT checking its Ed25519 signature.
/// Enforces `claim.epoch == message.epoch()`, 32-byte `id`/`key`, `1 <= seq <= i64::MAX`, and `1 <= epoch_seq <= seq`.
/// Used for O(1) pre-crypto filtering and bad-signature quota attribution before calling [`claim`].
pub fn claim_unverified(sealing: &[u8]) -> Result<Claim> {
    let (bytes, _) = sealing.split_at(sealing.len().checked_sub(64).context("a sealing without its signature")?);
    let MlsMessageBodyIn::PrivateMessage(message) = parse::<MlsMessageIn>(bytes)?.extract() else { bail!("not a private message") };
    ensure!(message.content_type() == ContentType::Application, "not an application message");
    let claimed: Claim = serde_json::from_slice(message.aad()).context("a held message's claim")?;
    validate_claim(&claimed, message.epoch().as_u64())?;
    Ok(claimed)
}

/// Which message a sealing of the group `group` claims to be, as the clear framing of its MLS ciphertext shows it,
/// once its trailing Ed25519 signature verifies strictly by `claim.key` over `SEALING` v2. `open` checks the claim
/// against the decrypted plaintext and MLS sender.
pub fn claim(group: &[u8], sealing: &[u8]) -> Result<Claim> {
    let (bytes, sig) = sealing.split_at(sealing.len().checked_sub(64).context("a sealing without its signature")?);
    let MlsMessageBodyIn::PrivateMessage(message) = parse::<MlsMessageIn>(bytes)?.extract() else { bail!("not a private message") };
    ensure!(message.content_type() == ContentType::Application, "not an application message");
    ensure!(message.group_id().as_slice() == group, "a sealing of another group");
    let claimed: Claim = serde_json::from_slice(message.aad()).context("a held message's claim")?;
    validate_claim(&claimed, message.epoch().as_u64())?;
    let digest = Sha256::digest(bytes);
    ensure!(
        verify(&claimed.key.0, SEALING, &held::sealing(group, &claimed, &digest), sig),
        "a sealing its claimed author did not sign"
    );
    Ok(claimed)
}

fn parse<T: tls_codec::DeserializeBytes>(bytes: &[u8]) -> Result<T> {
    Ok(T::tls_deserialize_exact_bytes(bytes)?)
}

/// One MLS member: its signature key, which is all its credential says, and its leaf data.
pub struct Session {
    signer: SignatureKeyPair,
    pub leaf: Leaf,
}

#[derive(Serialize, Deserialize)]
struct SessionRecord {
    public: Bytes,
    leaf: Leaf,
}

impl Session {
    /// A new session with a fresh MLS key, and the leaf `leaf` makes for that key; a provider holds one session.
    pub fn create(provider: &SqliteProvider, leaf: impl FnOnce(&[u8]) -> Leaf) -> Result<Self> {
        let signer = SignatureKeyPair::new(SignatureScheme::ED25519)?;
        signer.store(provider.storage())?;
        let session = Session { leaf: leaf(signer.public()), signer };
        session.save(provider)?;
        Ok(session)
    }

    pub fn load(provider: &SqliteProvider) -> Result<Self> {
        let record: SessionRecord = serde_json::from_slice(&provider.get(b"session")?.context("no session here")?)?;
        let signer = SignatureKeyPair::read(provider.storage(), &record.public.0, SignatureScheme::ED25519)
            .context("the session's key is missing")?;
        Ok(Session { signer, leaf: record.leaf })
    }

    fn save(&self, provider: &SqliteProvider) -> Result<()> {
        let record = SessionRecord { public: self.signer.public().into(), leaf: self.leaf.clone() };
        provider.put(b"session", &serde_json::to_vec(&record)?)
    }

    /// The session's MLS signature key.
    pub fn key(&self) -> &[u8] {
        self.signer.public()
    }

    /// Its signature over `bytes`, which begin with what they are for, as `peer::INTRO` does.
    pub fn sign(&self, bytes: &[u8]) -> Vec<u8> {
        self.signer.sign(bytes).expect("an Ed25519 key signs")
    }

    /// Changes the leaf that new KeyPackages carry; each group needs a commit with `Change::leaf` too.
    pub fn set_leaf(&mut self, provider: &SqliteProvider, leaf: Leaf) -> Result<()> {
        self.leaf = leaf;
        self.save(provider)
    }

    fn with_key(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(self.signer.public().to_vec()).into(),
            signature_key: self.signer.public().into(),
        }
    }

    /// A KeyPackage, as it travels to a member that admits it. It never expires: that member judges freshness.
    pub fn key_package(&self, provider: &SqliteProvider) -> Result<Vec<u8>> {
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(capabilities())
            .leaf_node_extensions(leaf_extensions(&self.leaf)?)
            .key_package_lifetime(Lifetime::init(0, u64::MAX))
            .build(CIPHERSUITE, provider, &self.signer, self.with_key())?;
        Ok(MlsMessageOut::from(bundle.key_package().clone()).to_bytes()?)
    }
}

/// Validates a KeyPackage as it arrives at a member that admits it, and returns its session key and leaf data, proven.
pub fn key_package_leaf(provider: &SqliteProvider, key_package: &[u8]) -> Result<(Vec<u8>, Leaf)> {
    let key_package = key_package_in(provider, key_package)?;
    let leaf = key_package.leaf_node();
    Ok((leaf.signature_key().as_slice().to_vec(), proven(leaf)?))
}

pub fn key_package_reference(provider: &SqliteProvider, key_package: &[u8]) -> Result<[u8; 32]> {
    Ok(key_package_in(provider, key_package)?.hash_ref(provider.crypto())?.as_slice().try_into()?)
}

pub fn delete_key_package(provider: &SqliteProvider, key_package: &[u8]) -> Result<()> {
    let key_package = key_package_in(provider, key_package)?;
    Ok(provider.storage().delete_key_package(&key_package.hash_ref(provider.crypto())?)?)
}

fn key_package_in(provider: &SqliteProvider, bytes: &[u8]) -> Result<KeyPackage> {
    let MlsMessageBodyIn::KeyPackage(key_package) = parse::<MlsMessageIn>(bytes)?.extract() else {
        bail!("not a KeyPackage")
    };
    let key_package = key_package.validate(provider.crypto(), ProtocolVersion::Mls10)?;
    ensure!(*key_package.life_time() == Lifetime::init(0, u64::MAX), "a KeyPackage with a bounded lifetime");
    Ok(key_package)
}

/// Everything one commit changes, all inline. The default is an empty key update (callers must still set `carrier`).
/// Only a commit that adds and changes nothing else goes without an update path.
#[derive(Clone, Debug, Default)]
pub struct Change {
    pub add: Vec<Vec<u8>>,
    /// The invite the added member came in by, carried in the commit's authenticated data.
    pub invite: Option<Invited>,
    /// Leaf indices.
    pub remove: Vec<u32>,
    /// The leaves of members it removes (`Group::leave`), carried in its authenticated data: with them a member that is
    /// no admin may remove them.
    pub left: Vec<Bytes>,
    pub leaf: Option<Leaf>,
    /// New settings, which only an admin commits: its admins, admitted devices, and (on top-level groups) carrier changed.
    pub settings: Option<Settings>,
    /// Resolved consensus-bound single carrier base URL for the new epoch.
    pub carrier: String,
    /// Upper-bound `seq` per removed member key (required for admin removals: strictly sorted unique keys matching the
    /// exact set of removed keys, `0` if none seen; must be empty on non-admin commits or commits without removals).
    pub final_seqs: Vec<(Bytes, u64)>,
}

/// The invite an Add's member came in by: the session key of the member that made it, the epoch that member's membership
/// began in, and `used`, which its secret gives (`Invited::new`), from which every member derives its hash. Naming the
/// hash alone uses nothing, and an Add, which every member of its epoch reads whether it wins the epoch or not, shows no
/// secret that joins.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Invited {
    pub by: Bytes,
    pub joined: u64,
    pub used: Bytes,
}

impl Invited {
    /// The invite whose secret is `secret`: `used` is SHA-256 of `INVITE_USE_DOMAIN` and `secret`.
    pub fn new(by: Bytes, joined: u64, secret: &[u8]) -> Self {
        Invited { by, joined, used: Bytes(Sha256::digest([INVITE_USE_DOMAIN, secret].concat()).to_vec()) }
    }

    /// The invite's hash, as its maker shares it: SHA-256 of `INVITE_DOMAIN`, the group's id, `by`, `joined` (8 bytes)
    /// and `used`.
    pub fn hash(&self, group: &[u8]) -> Bytes {
        Bytes(Sha256::digest([INVITE_DOMAIN, group, &self.by.0, &self.joined.to_be_bytes(), &self.used.0].concat()).to_vec())
    }
}

/// A commit's authenticated data, inside its sealed entry: the invite the member it adds came in by, the leaves of
/// members it removes, the resolved single carrier URL for the new epoch, per-removed-key final sequence bounds (for
/// admin removals), and the sorted unique 32-byte session keys added by this commit.
#[derive(Clone, Default, Serialize, Deserialize)]
struct Aad {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    invite: Option<Invited>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    left: Vec<Bytes>,
    #[serde(default)]
    carrier: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    final_seqs: Vec<(Bytes, u64)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    added: Vec<Bytes>,
}

/// A commit's sealed wire entry, and for an Add the Welcome that admits its joiner.
pub struct Commit {
    pub entry: Vec<u8>,
    pub admission: Option<Admission>,
}

/// An Add's Welcome, the memberships of the epoch its commit ended, the sorted unique 32-byte session keys added by
/// this commit, the resolved single carrier URL for the new epoch, and the committer's signature over
/// `(commit_entry, memberships, added, carrier, welcome)` (`welcome_signed`). Only the committer keeps it, to answer
/// the joiner.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Admission {
    pub welcome: Vec<u8>,
    pub memberships: Vec<Membership>,
    pub added: Vec<Bytes>,
    pub carrier: String,
    pub sig: Vec<u8>,
}

/// A member as its leaf shows it.
#[derive(Clone, Debug)]
pub struct Member {
    pub index: u32,
    pub key: Vec<u8>,
    pub leaf: Leaf,
}

impl Member {
    fn of(group: &MlsGroup, index: LeafNodeIndex) -> Option<Self> {
        let member = group.member_at(index)?;
        let leaf = group.public_group().leaf(index)?;
        Some(Member { index: index.u32(), key: member.signature_key, leaf: leaf_of(leaf.extensions()).expect("a member's leaf carries its data") })
    }
}

fn leaf_of(extensions: &Extensions<LeafNode>) -> Option<Leaf> {
    serde_json::from_slice(&extensions.unknown(LEAF_EXTENSION)?.0).ok()
}

/// A leaf node's data, which must hold of its session: the certificate of the device it names, if any.
fn proven(leaf: &LeafNode) -> Result<Leaf> {
    let key = leaf.signature_key().as_slice();
    let data = leaf_of(leaf.extensions()).context("a leaf without its data")?;
    ensure!(data.device.as_ref().is_none_or(|device| device.verify(key)), "a leaf its device did not certify");
    Ok(data)
}

/// Whether a session, by its key and its leaf data, is one of the settings' admins: by its key, or by the device that
/// certified it.
fn admin(settings: &Settings, key: &[u8], leaf: Option<&Leaf>) -> bool {
    let device = leaf.and_then(|leaf| leaf.device.as_ref());
    settings.admins.iter().any(|admin| admin.0 == key) || device.is_some_and(|device| settings.admins.contains(&device.key))
}

/// Whether the settings let any member add a session, by its leaf data: the device that certified it is admitted, or an
/// admin.
fn admits(settings: &Settings, leaf: &Leaf) -> bool {
    leaf.device.as_ref().is_some_and(|device| settings.admitted.contains(&device.key) || settings.admins.contains(&device.key))
}

/// Whether `sig` is the leave of the member with key `key` of the group `group`, whose memberships `memberships` name it.
fn left(group: &[u8], memberships: &[Membership], key: &[u8], sig: &[u8]) -> bool {
    memberships.iter().find(|r| r.key.0 == key).is_some_and(|r| verify(key, LEAVE, &[group, &r.joined.to_be_bytes()].concat(), sig))
}

/// A log entry as judged in the current epoch, before anything of it is applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The first valid commit for this epoch: apply it next.
    Commit {
        /// It removes at least one member.
        has_removals: bool,
        /// It removes this session.
        self_removed: bool,
        /// It changes `Settings.carrier` or the resolved single epoch carrier URL (`aad.carrier != self.state.carrier`).
        carrier_changed: bool,
        /// Sorted unique session keys removed by this commit.
        removed_keys: Vec<Bytes>,
        /// Optional per-removed-key final sequence numbers from the commit's AAD.
        final_seqs: Vec<(Bytes, u64)>,
    },
    /// A commit from this session's own leaf, signed with its key, that this session did not make: its state was copied.
    Copied,
    Skipped { reason: String },
}

/// What a commit did.
#[derive(Clone, Debug)]
pub struct Applied {
    /// The committer's leaf index, in the epoch it committed in.
    pub by: u32,
    /// This session's own commit.
    pub own: bool,
    /// As their KeyPackages show them; `index` is their new leaf.
    pub added: Vec<Member>,
    pub removed: Vec<Member>,
    /// This session was removed.
    pub gone: bool,
    /// It carried an update path: its committer's leaf is new.
    pub updated: bool,
    /// The consensus-bound single carrier URL for the new epoch.
    pub carrier: String,
    /// Active memberships of the new epoch, sorted by `(key, joined)`.
    pub memberships: Vec<Membership>,
    /// Optional per-removed-key final sequence numbers from the commit's AAD.
    pub final_seqs: Vec<(Bytes, u64)>,
    /// For a commit this session made that adds a member: its Welcome.
    pub admission: Option<Admission>,
}

/// A member's held message, decrypted and verified.
#[derive(Clone, Debug)]
pub struct Opened {
    /// `held::id` of the plaintext.
    pub id: [u8; 32],
    /// The epoch it was sealed in (equal to `header.epoch`).
    pub epoch: u64,
    pub header: Header,
    pub plaintext: Vec<u8>,
}

/// An Add, as the log showed it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Added {
    /// The session key of the member it added.
    pub member: Bytes,
    /// The hash of the invite it came in by (`Invited::hash`).
    pub invite: Bytes,
    /// The epoch the Add moves into.
    pub epoch: u64,
    pub key_package_ref: [u8; 32],
    /// When this session applied the Add, in milliseconds.
    pub at: u64,
}

/// Maximum number of cancelled commits retained per epoch so an untrusted membership service cannot return `Refused`
/// and then append the refused commit to trigger `Verdict::Copied`.
const MAX_CANCELLED: usize = 64;

#[derive(Clone, Serialize, Deserialize)]
struct Posted {
    inner: Bytes,
    wire: Bytes,
    // OpenMLS drops the original KeyPackage serialization when saving a pending commit.
    add_refs: Vec<[u8; 32]>,
    admission: Option<Admission>,
}

/// An own commit in the current epoch together with its authenticated data.
#[derive(Clone)]
struct PendingOwn {
    posted: Posted,
    aad: Aad,
}

#[derive(Clone)]
struct Cancelled {
    own: PendingOwn,
    /// CBOR-serialized OpenMLS `StagedCommit` retaining update-path secrets for merging if later appended.
    staged: Bytes,
}

/// Identifies which of this session's own commits in the current epoch matches an opened log entry.
enum Own {
    Posted,
    Cancelled(usize),
}

/// Per-epoch in-memory scratch state, cleared whenever the epoch advances.
#[derive(Clone, Default)]
struct EpochScratch {
    pending: Option<PendingOwn>,
    /// Commits cancelled in the current epoch, cleared once the epoch advances.
    cancelled: Vec<Cancelled>,
}

impl EpochScratch {
    fn find_own(&self, inner: &[u8]) -> Option<Own> {
        if self.pending.as_ref().is_some_and(|own| own.posted.inner.0 == inner) {
            return Some(Own::Posted);
        }
        self.cancelled.iter().position(|c| c.own.posted.inner.0 == inner).map(Own::Cancelled)
    }

    fn push_cancelled(&mut self, cancelled: Cancelled) {
        if self.cancelled.len() >= MAX_CANCELLED {
            self.cancelled.remove(0);
        }
        self.cancelled.push(cancelled);
    }

    fn end_epoch(&mut self) {
        self.pending = None;
        self.cancelled.clear();
    }
}

#[derive(Clone, Default)]
struct State {
    scratch: EpochScratch,
    added: Vec<Added>,
    /// Active memberships of the current epoch, sorted by `(key, joined)`.
    memberships: Vec<Membership>,
    /// Consensus-bound single carrier base URL for the current epoch.
    carrier: String,
}

#[derive(Serialize, Deserialize)]
struct CancelledRecord {
    posted: Posted,
    aad: Aad,
    staged: Bytes,
}

/// Persisted JSON representation of [`State`] (protocol v17).
#[derive(Serialize, Deserialize)]
struct StateRecord {
    posted: Option<Posted>,
    aad: Aad,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    cancelled: Vec<CancelledRecord>,
    added: Vec<Added>,
    memberships: Vec<Membership>,
    carrier: String,
}

impl From<&State> for StateRecord {
    fn from(state: &State) -> Self {
        let (posted, aad) = match &state.scratch.pending {
            Some(own) => (Some(own.posted.clone()), own.aad.clone()),
            None => (None, Aad::default()),
        };
        let cancelled = state
            .scratch
            .cancelled
            .iter()
            .map(|c| CancelledRecord {
                posted: c.own.posted.clone(),
                aad: c.own.aad.clone(),
                staged: c.staged.clone(),
            })
            .collect();
        StateRecord {
            posted,
            aad,
            cancelled,
            added: state.added.clone(),
            memberships: state.memberships.clone(),
            carrier: state.carrier.clone(),
        }
    }
}

impl From<StateRecord> for State {
    fn from(record: StateRecord) -> Self {
        let pending = record.posted.map(|posted| PendingOwn { posted, aad: record.aad });
        let cancelled = record
            .cancelled
            .into_iter()
            .map(|c| Cancelled { own: PendingOwn { posted: c.posted, aad: c.aad }, staged: c.staged })
            .collect();
        State {
            scratch: EpochScratch { pending, cancelled },
            added: record.added,
            memberships: record.memberships,
            carrier: record.carrier,
        }
    }
}

pub struct Group {
    mls: MlsGroup,
    state: State,
}

/// openmls's default lifetime for a creator's leaf, an hour before now to 12 weeks after, by our clock, not the system's.
fn creator_lifetime() -> Lifetime {
    let now = now() / 1000;
    Lifetime::init(now - 3600, now + 12 * 7 * 86400)
}

fn check_carry(carry: u32) -> Result<()> {
    ensure!(
        (MIN_CARRY..=MAX_CARRY).contains(&carry),
        "settings carry {carry} must be between {MIN_CARRY} and {MAX_CARRY} days"
    );
    Ok(())
}

fn check_group_carrier(settings: &Settings) -> Result<()> {
    if settings.subgroup.is_some() {
        ensure!(settings.carrier.is_none(), "a subgroup must not set carrier");
        return Ok(());
    }
    match &settings.carrier {
        Some(Carrier::Directory) => Ok(()),
        Some(Carrier::Mailbox { url, .. }) => check_carrier_url(url).map(|_| ()),
        Some(Carrier::Newer(_)) => bail!("unsupported carrier kind"),
        None => bail!("a top-level group must set a carrier"),
    }
}

fn check_subgroup(sub: &Subgroup) -> Result<()> {
    ensure!(sub.parent.0.len() == 16, "a subgroup whose parent id is not 16 bytes");
    ensure!(sub.members.len() >= 2, "a subgroup needs at least two members");
    ensure!(sub.members.windows(2).all(|w| w[0] < w[1]), "a subgroup's members must be sorted and unique");
    ensure!(sub.members.iter().all(|key| is_key(&key.0)), "a subgroup member key is neither Ed25519 nor compressed P-256");
    Ok(())
}

impl Group {
    /// A new group, of this session alone, whose admins are this session and the device that certified it, whatever
    /// `settings` name, starting on the validated `initial_carrier` URL.
    pub fn create(
        provider: &SqliteProvider,
        session: &Session,
        settings: &Settings,
        initial_carrier: &str,
    ) -> Result<Self> {
        ensure!(settings.protocol == PROTOCOL, "settings name protocol {}", settings.protocol);
        check_carry(settings.carry)?;
        service_key(settings)?;
        check_group_carrier(settings)?;
        check_carrier_url(initial_carrier)?;
        if let Some(Carrier::Mailbox { url, .. }) = &settings.carrier {
            ensure!(
                initial_carrier == url,
                "initial carrier URL does not match Mailbox settings"
            );
        }
        ensure!(
            settings.admitted.iter().all(|key| is_key(&key.0)),
            "settings hold an admitted key that is neither Ed25519 nor compressed P-256"
        );
        ensure!(
            session.leaf.device.as_ref().is_none_or(|device| device.verify(session.key())),
            "a creator leaf whose device did not certify its session"
        );
        let admins = if let Some(sub) = &settings.subgroup {
            check_subgroup(sub)?;
            ensure!(sub.members.iter().any(|key| key.0 == session.key()), "a subgroup whose creator is not among its members");
            sub.members.clone()
        } else {
            let device = session.leaf.device.as_ref().map(|device| device.key.clone());
            [Bytes(session.key().to_vec())].into_iter().chain(device).collect()
        };
        let settings = Settings { admins, ..settings.clone() };
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .capabilities(capabilities())
            .with_group_context_extensions(context_extensions(&settings)?)
            .with_leaf_node_extensions(leaf_extensions(&session.leaf)?)?
            .use_ratchet_tree_extension(true)
            .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .max_past_epochs(PAST_EPOCHS)
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(1000, 100_000))
            .lifetime(creator_lifetime())
            .build();
        let id = GroupId::from_slice(&crate::random::<16>());
        let mls = MlsGroup::new_with_group_id(provider, &session.signer, &config, id, session.with_key())?;
        let memberships = vec![Membership { key: Bytes(session.key().to_vec()), joined: 0 }];
        let group = Group {
            state: State {
                memberships,
                carrier: initial_carrier.to_owned(),
                ..State::default()
            },
            mls,
        };
        group.save(provider)?;
        Ok(group)
    }

    /// Joins the group `gid` of the service at `domain` whose key is `key`, as an invite link names them, by the
    /// admission that admitted this session to the commit entry it came with, whose signatures it checks against the
    /// Welcome's sender (its committer), binding `(admission.memberships, admission.added, admission.carrier)` via
    /// `MEMBERS_PSK` and `WELCOME_SIGNED` v3. Every leaf of the group is proven (`proven`), every member has a unique
    /// session signature key, and its settings hold valid carrier, carry bounds, and keys each in its one form
    /// (`is_key`). OpenMLS consumes a package during `build_from_welcome`, before `into_group`, so an error here rolls
    /// back this call's writes, the package's consumption included.
    pub fn join(
        provider: &SqliteProvider,
        entry: &[u8],
        admission: &Admission,
        expected_package: &[u8; 32],
        gid: &[u8; 16],
        domain: &str,
        key: &[u8; 32],
    ) -> Result<Self> {
        let Entry { commit, sig } = Entry::parse(entry)?;
        let Admission { welcome: welcome_bytes, memberships: ended, added, carrier, sig: welcome_sig } = admission;
        check_carrier_url(carrier)?;
        let MlsMessageBodyIn::Welcome(welcome) = parse::<MlsMessageIn>(welcome_bytes)?.extract() else {
            bail!("not a Welcome")
        };
        let MlsMessageBodyIn::PrivateMessage(message) = parse::<MlsMessageIn>(&commit)?.extract() else { bail!("not a commit") };
        ensure!(message.content_type() == ContentType::Commit, "not a commit");
        let sp = provider.begin_savepoint()?;
        let result = (|| {
            bind(provider, ended, added, carrier)?;
            let builder = StagedWelcome::build_from_welcome(provider, &join_config(), welcome)?;
            let package = builder.processed_welcome().own_key_package().context("Welcome did not use a saved KeyPackage")?;
            ensure!(package.hash_ref(provider.crypto())?.as_slice() == expected_package, "Welcome used another KeyPackage");
            let psks = builder.processed_welcome().psks();
            ensure!(
                psks.len() == 1 && matches!(psks[0].psk(), Psk::External(ext) if ext.psk_id() == MEMBERS_PSK),
                "Welcome does not bind the members PSK"
            );
            let staged = builder.skip_lifetime_validation().build()?;
            let committer = staged.welcome_sender()?.signature_key().as_slice().to_vec();
            let settings = settings_of(staged.group_context().extensions())?;
            ensure!(
                settings.protocol == PROTOCOL,
                "this group runs protocol {}; this client runs {PROTOCOL}",
                settings.protocol
            );
            check_carry(settings.carry)?;
            service_key(&settings)?;
            check_group_carrier(&settings)?;
            if let Some(Carrier::Mailbox { url, .. }) = &settings.carrier {
                ensure!(carrier == url, "admitted carrier URL does not match Mailbox settings");
            }
            ensure!(!settings.admins.is_empty(), "a group whose settings name no admin");
            ensure!(
                settings.admins.iter().chain(&settings.admitted).all(|key| is_key(&key.0)),
                "a group whose settings hold a key that is neither Ed25519 nor compressed P-256"
            );
            if let Some(sub) = &settings.subgroup {
                check_subgroup(sub)?;
            }
            ensure!(staged.group_context().group_id().as_slice() == gid, "a Welcome into another group than the link names");
            ensure!(
                matches!(&settings.membership, Service::Serve { domain: theirs, key: their_key, .. } if theirs == domain && their_key.0 == key),
                "a Welcome into a group of another service than the link names"
            );
            let mls = staged.into_group(provider)?;
            let members: Vec<_> = mls.members().collect();
            ensure!(members.iter().all(|m| names_its_key(&m.credential, &m.signature_key)), "a member whose credential names another key");
            let mut session_keys: BTreeSet<&[u8]> = BTreeSet::new();
            ensure!(members.iter().all(|m| session_keys.insert(m.signature_key.as_slice())), "a group with duplicate session keys");
            if let Some(sub) = &settings.subgroup {
                ensure!(members.iter().all(|m| sub.members.iter().any(|key| key.0 == m.signature_key)), "a subgroup with a member outside its declared members");
            }
            for m in &members {
                proven(mls.public_group().leaf(m.index).context("a member without a leaf")?)?;
            }
            let epoch = mls.epoch().as_u64();
            let own_key = mls
                .member_at(mls.own_leaf_index())
                .context("own leaf missing after join")?
                .signature_key;
            ensure!(
                ended.windows(2).all(|pair| pair[0].key < pair[1].key),
                "memberships do not name each member once, in order"
            );
            for m in ended {
                ensure!(m.key.0.len() == 32, "a membership key is not 32 bytes");
                ensure!(m.joined < epoch, "a membership join epoch is not before the group's");
            }
            ensure!(
                ended.iter().any(|m| m.key.0 == committer),
                "committer is not in admitted memberships"
            );
            ensure!(
                !ended.iter().any(|m| m.key.0 == own_key),
                "joiner's own key appears in pre-Add memberships"
            );
            ensure!(!added.is_empty(), "admitted added keys are empty");
            ensure!(
                added.windows(2).all(|pair| pair[0] < pair[1]),
                "admitted added keys do not name each added member once, in order"
            );
            for k in added {
                ensure!(k.0.len() == 32, "an admitted added key is not 32 bytes");
            }
            ensure!(
                added.iter().any(|k| k.0 == own_key),
                "joiner's own key is missing from admitted added keys"
            );
            let ended_keys: BTreeSet<&[u8]> = ended.iter().map(|m| m.key.0.as_slice()).collect();
            let added_keys: BTreeSet<&[u8]> = added.iter().map(|k| k.0.as_slice()).collect();
            ensure!(
                ended_keys.is_disjoint(&added_keys),
                "admitted added keys overlap pre-Add memberships"
            );
            ensure!(
                added_keys.is_subset(&session_keys),
                "admitted added keys name a member absent from the joined group"
            );
            for &member_key in &session_keys {
                if !added_keys.contains(member_key) {
                    ensure!(
                        ended_keys.contains(member_key),
                        "a surviving member is missing from admitted memberships"
                    );
                }
            }
            ensure!(
                message.group_id() == mls.group_id() && message.epoch().as_u64().checked_add(1) == Some(epoch),
                "a commit entry of another group or epoch"
            );
            ensure!(
                provider.crypto().verify_signature(SignatureScheme::ED25519, &signed(&commit), &committer, &sig).is_ok(),
                "a commit entry its Welcome's sender did not sign"
            );
            ensure!(
                provider
                    .crypto()
                    .verify_signature(
                        SignatureScheme::ED25519,
                        &welcome_signed(entry, &serde_json::to_vec(ended)?, &serde_json::to_vec(added)?, carrier, welcome_bytes),
                        &committer,
                        welcome_sig,
                    )
                    .is_ok(),
                "a Welcome its sender did not sign"
            );
            let commit_aad: Aad = serde_json::from_slice(message.aad()).context("a commit's authenticated data")?;
            ensure!(
                commit_aad.carrier == *carrier,
                "commit AAD carrier does not match admitted carrier"
            );
            ensure!(
                commit_aad.added == *added,
                "commit AAD added keys do not match admitted added keys"
            );
            for &missing_key in ended_keys.difference(&session_keys) {
                let removed_by_admin = commit_aad.final_seqs.iter().any(|(k, _)| k.0.as_slice() == missing_key);
                let removed_by_leave = commit_aad.left.iter().any(|sig| left(gid, ended, missing_key, &sig.0));
                ensure!(
                    removed_by_admin || removed_by_leave,
                    "admitted memberships name a key absent from the joined group"
                );
            }
            let mut memberships: Vec<Membership> = members
                .into_iter()
                .map(|m| {
                    if added_keys.contains(m.signature_key.as_slice()) {
                        Membership { key: Bytes(m.signature_key), joined: epoch }
                    } else {
                        ended
                            .iter()
                            .find(|r| r.key.0 == m.signature_key)
                            .expect("every non-added tree member was verified in ended")
                            .clone()
                    }
                })
                .collect();
            memberships.sort();
            let group = Group {
                state: State {
                    memberships,
                    carrier: carrier.clone(),
                    ..State::default()
                },
                mls,
            };
            group.save(provider)?;
            Ok(group)
        })();
        match result {
            Ok(group) => match sp.release() {
                Ok(()) => Ok(group),
                Err(ReleaseError::RolledBack { release }) => Err(release),
                Err(ReleaseError::RollbackFailed { release, rollback }) => {
                    eprintln!("letmeknow: fatal: joining group savepoint release failed ({release:#}) and rollback failed ({rollback:#})");
                    std::process::abort();
                }
            },
            Err(err) => {
                if let Err(rollback) = sp.rollback() {
                    eprintln!("letmeknow: fatal: joining group savepoint rollback failed ({rollback:#}) after {err:#}");
                    std::process::abort();
                }
                Err(err)
            }
        }
    }

    pub fn load(provider: &SqliteProvider, id: &[u8]) -> Result<Self> {
        let mls = MlsGroup::load(provider.storage(), &GroupId::from_slice(id))?.context("no such group")?;
        let settings = settings_of(mls.extensions())?;
        ensure!(
            settings.protocol == PROTOCOL,
            "this group runs protocol {}; this client runs {PROTOCOL}",
            settings.protocol
        );
        let record: StateRecord = serde_json::from_slice(&provider.get(&state_key(id))?.context("no state for the group")?)?;
        let state: State = record.into();
        check_carrier_url(&state.carrier)?;
        Ok(Group { mls, state })
    }

    fn save(&self, provider: &SqliteProvider) -> Result<()> {
        provider.put(&state_key(self.id()), &serde_json::to_vec(&StateRecord::from(&self.state))?)
    }

    /// Deletes the group's persisted state in place, once this session has left it. openmls keeps the key pairs of
    /// the epoch a removing commit ends, so the previous epoch's go too.
    pub fn delete_stored(&mut self, provider: &SqliteProvider) -> Result<()> {
        let storage = provider.storage();
        self.mls.delete(storage)?;
        let previous = GroupEpoch::from(self.epoch().saturating_sub(1));
        storage.delete_encryption_epoch_key_pairs(self.mls.group_id(), &previous, self.own_index())?;
        provider.delete(&state_key(self.id()))
    }

    /// Deletes the group's state, once this session has left it. openmls keeps the key pairs of the epoch a removing
    /// commit ends, so the previous epoch's go too.
    pub fn delete(mut self, provider: &SqliteProvider) -> Result<()> {
        self.delete_stored(provider)
    }

    pub fn id(&self) -> &[u8] {
        self.mls.group_id().as_slice()
    }

    pub fn epoch(&self) -> u64 {
        self.mls.epoch().as_u64()
    }

    pub fn settings(&self) -> Settings {
        settings_of(self.mls.extensions()).expect("every epoch's settings were checked")
    }

    /// Whether the member with key `key` is an admin: by its key, or by the device its leaf names.
    pub fn admin(&self, key: &[u8]) -> bool {
        let leaf = self.members().into_iter().find(|m| m.key == key).map(|m| m.leaf);
        admin(&self.settings(), key, leaf.as_ref())
    }

    /// Whether any member may add the session with leaf data `leaf`: its device is admitted, or an admin.
    pub fn admits(&self, leaf: &Leaf) -> bool {
        admits(&self.settings(), leaf)
    }

    /// This session's leave of its membership, for its `leave` to carry: a commit that removes it may carry the leave in
    /// its authenticated data, so that any member may commit it.
    pub fn leave(&self, session: &Session) -> Result<Bytes> {
        let joined = self.joined(session.key()).context("a member of its group")?;
        Ok(Bytes(session.sign(&[LEAVE, self.id(), &joined.to_be_bytes()].concat())))
    }

    /// Whether `sig` is the leave of the current membership of the member with key `key`.
    pub fn left(&self, key: &[u8], sig: &[u8]) -> bool {
        left(self.id(), &self.state.memberships, key, sig)
    }

    pub fn active(&self) -> bool {
        self.mls.is_active()
    }

    pub fn own_index(&self) -> u32 {
        self.mls.own_leaf_index().u32()
    }

    /// The entry of the pending commit, to post again until the log shows it or another commit wins.
    pub fn posted(&self) -> Option<&[u8]> {
        self.state.scratch.pending.as_ref().map(|own| own.posted.wire.0.as_slice())
    }

    pub fn epoch_authenticator(&self) -> &[u8] {
        self.mls.epoch_authenticator().as_slice()
    }

    pub fn members(&self) -> Vec<Member> {
        self.mls.members().filter_map(|member| Member::of(&self.mls, member.index)).collect()
    }

    /// Leaf liveness after exact package-reference matching, not a package-identity test.
    pub fn unchanged(&self, provider: &SqliteProvider, key_package: &[u8]) -> Result<bool> {
        let key_package = key_package_in(provider, key_package)?;
        let leaf = key_package.leaf_node();
        let Some(member) = self.mls.members().find(|m| m.signature_key == leaf.signature_key().as_slice()) else { return Ok(false) };
        Ok(self.mls.public_group().leaf(member.index).is_some_and(|ours| ours.encryption_key() == leaf.encryption_key()))
    }

    /// Who added whom, as the log showed it since this session joined, but the records forgotten.
    pub fn added(&self) -> &[Added] {
        &self.state.added
    }

    /// Forgets the records of Adds that `keep` does not keep.
    pub fn forget_added(&mut self, provider: &SqliteProvider, keep: impl Fn(&Added) -> bool) -> Result<()> {
        self.state.added.retain(keep);
        self.save(provider)
    }

    /// Whether a commit this session applied added a member by the invite whose hash is `hash` (`Invited::hash`).
    pub fn used(&self, hash: &[u8]) -> bool {
        self.state.added.iter().any(|added| added.invite.0 == hash)
    }

    /// Active memberships of the current epoch, sorted by `(key, joined)`.
    pub fn memberships(&self) -> &[Membership] {
        &self.state.memberships
    }

    /// The consensus-bound single carrier base URL for the current epoch.
    pub fn carrier(&self) -> &str {
        &self.state.carrier
    }

    /// The epoch the current membership of the member with key `key` began in.
    pub fn joined(&self, key: &[u8]) -> Option<u64> {
        self.state.memberships.iter().find(|r| r.key.0 == key).map(|r| r.joined)
    }

    fn epoch_context(&self) -> Result<([u8; 32], Vec<u8>)> {
        let service = service_key(&self.settings())?;
        Ok((service, [self.id(), &self.epoch().to_be_bytes(), &service].concat()))
    }

    pub fn capability(&self, provider: &SqliteProvider) -> Result<[u8; 32]> {
        let (_, context) = self.epoch_context()?;
        Ok(self.mls.export_secret(provider.crypto(), ADDRESS_LABEL, &context, 32)?.try_into().unwrap())
    }

    /// Derives this epoch's Plane 2 Store-and-Forward carrier keys via one MLS exporter call (`CARRIER_LABEL`) and
    /// HKDF-SHA256. Callers must persist these keys upon entering an epoch because OpenMLS exporters are current-epoch only.
    pub fn carrier_keys(&self, provider: &SqliteProvider) -> Result<CarrierKeys> {
        let (_, context) = self.epoch_context()?;
        let exported = Zeroizing::new(self.mls.export_secret(provider.crypto(), CARRIER_LABEL, &context, 32)?);
        let ikm: &[u8; 32] = exported.as_slice().try_into().expect("32-byte MLS exporter");
        Ok(CarrierKeys::from_ikm(ikm))
    }

    fn seal_entry(&self, provider: &SqliteProvider, inner: &[u8]) -> Result<Vec<u8>> {
        ensure!(inner.len() <= MAX_INNER, "entry exceeds the 1 MiB envelope limit");
        Entry::parse(inner)?;
        let bucket = (inner.len() + 45).next_power_of_two().max(1024);
        let mut plaintext = vec![0; bucket - 41];
        plaintext[..4].copy_from_slice(&(inner.len() as u32).to_be_bytes());
        plaintext[4..4 + inner.len()].copy_from_slice(inner);
        let nonce = crate::random::<24>();
        let (service, context) = self.epoch_context()?;
        let key = self.mls.export_secret(provider.crypto(), SEALING_LABEL, &context, 32)?;
        let reference = lmk_proto::head::reference(&service, &self.capability(provider)?);
        let aad = [ENVELOPE_DOMAIN, &context, &reference, &(bucket as u32).to_be_bytes()].concat();
        let ciphertext = XChaCha20Poly1305::new_from_slice(&key).unwrap().encrypt((&nonce).into(), Payload { msg: &plaintext, aad: &aad })?;
        Ok([&[1], nonce.as_slice(), &ciphertext].concat())
    }

    /// Opens only the current epoch's outer envelope, returning the encoded Entry. `judge` checks its inner signature.
    pub fn open_entry(&self, provider: &SqliteProvider, wire: &[u8]) -> Result<Vec<u8>> {
        let bucket = wire.len();
        ensure!((1024..=1 << 20).contains(&bucket) && bucket.is_power_of_two(), "invalid envelope bucket");
        ensure!(wire[0] == 1, "unsupported envelope version");
        let (service, context) = self.epoch_context()?;
        let key = self.mls.export_secret(provider.crypto(), SEALING_LABEL, &context, 32)?;
        let reference = lmk_proto::head::reference(&service, &self.capability(provider)?);
        let aad = [ENVELOPE_DOMAIN, &context, &reference, &(bucket as u32).to_be_bytes()].concat();
        let nonce: &[u8; 24] = wire[1..25].try_into()?;
        let plaintext = XChaCha20Poly1305::new_from_slice(&key).unwrap().decrypt(nonce.into(), Payload { msg: &wire[25..], aad: &aad })
            .map_err(|_| anyhow::anyhow!("invalid epoch envelope authentication"))?;
        let length = u32::from_be_bytes(plaintext[..4].try_into()?) as usize;
        ensure!(length <= plaintext.len() - 4, "invalid envelope inner length");
        ensure!((length + 45).next_power_of_two().max(1024) == bucket, "noncanonical envelope bucket");
        ensure!(plaintext[4 + length..].iter().all(|byte| *byte == 0), "nonzero envelope padding");
        let inner = &plaintext[4..4 + length];
        Entry::parse(inner)?;
        Ok(inner.to_vec())
    }

    /// Runs `f` under a savepoint, kept if `keep` says so of its result; else rolled back, and the group reloaded from
    /// storage, so that nothing of it is left.
    fn guarded<T>(&mut self, provider: &SqliteProvider, keep: impl FnOnce(&Result<T>) -> bool, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let state = self.state.clone();
        let aad = self.mls.aad().to_vec();
        let sp = provider.begin_savepoint()?;
        let result = f(self);
        let reload_or_abort = |this: &mut Self, why: &str| {
            let id = this.mls.group_id().clone();
            match MlsGroup::load(provider.storage(), &id)
                .map_err(anyhow::Error::from)
                .and_then(|opt| opt.context("the group is gone from storage"))
            {
                Ok(mls) => {
                    this.mls = mls;
                    this.mls.set_aad(aad);
                    this.state = state;
                }
                Err(err) => {
                    eprintln!("letmeknow: fatal: {why}: reloading MLS group failed: {err:#}");
                    std::process::abort();
                }
            }
        };
        if keep(&result) {
            return match sp.release() {
                Ok(()) => result,
                Err(ReleaseError::RolledBack { release }) => {
                    reload_or_abort(self, "after savepoint release rollback");
                    Err(release)
                }
                Err(ReleaseError::RollbackFailed { release, rollback }) => {
                    eprintln!("letmeknow: fatal: savepoint release failed ({release:#}) and rollback failed ({rollback:#})");
                    std::process::abort();
                }
            };
        }
        if let Err(rollback) = sp.rollback() {
            eprintln!("letmeknow: fatal: rolling back guarded MLS operation failed: {rollback:#}");
            std::process::abort();
        }
        reload_or_abort(self, "after guarded MLS rollback");
        result
    }

    /// Builds a commit and keeps it pending, with its whole entry saved: post that next, then read the log.
    pub fn commit(&mut self, provider: &SqliteProvider, session: &Session, change: Change) -> Result<Commit> {
        ensure!(self.state.scratch.pending.is_none(), "a commit is already pending");
        self.guarded(provider, Result::is_ok, |g| {
            // One staged but never saved, so never posted.
            g.mls.clear_pending_commit(provider.storage())?;
            let adds = change.add.iter().map(|bytes| key_package_in(provider, bytes)).collect::<Result<Vec<_>>>()?;
            let mut added: Vec<Bytes> = adds
                .iter()
                .map(|kp| Bytes(kp.leaf_node().signature_key().as_slice().to_vec()))
                .collect();
            added.sort();
            let ended = g.state.memberships.clone();
            let aad = Aad {
                invite: change.invite,
                left: change.left,
                carrier: change.carrier,
                final_seqs: change.final_seqs,
                added,
            };
            g.mls.set_aad(serde_json::to_vec(&aad)?);
            let mut parameters = LeafNodeParameters::builder();
            if let Some(leaf) = &change.leaf {
                parameters = parameters.with_extensions(leaf_extensions(leaf)?);
            }
            let mut builder = g
                .mls
                .commit_builder()
                .consume_proposal_store(false)
                .force_self_update(change.add.is_empty() || change.leaf.is_some())
                .propose_adds(adds)
                .propose_removals(change.remove.into_iter().map(LeafNodeIndex::new));
            if !change.add.is_empty() {
                builder = builder.add_proposal(Proposal::PreSharedKey(Box::new(PreSharedKeyProposal::new(
                    bind(provider, &ended, &aad.added, &aad.carrier)?,
                ))));
            }
            if let Some(settings) = &change.settings {
                builder = builder.propose_group_context_extensions(context_extensions(settings)?)?;
            }
            let builder = builder.leaf_node_parameters(parameters.build());
            let bundle = builder
                .load_psks(provider.storage())?
                .build(provider.rand(), provider.crypto(), &session.signer, |_| true)?
                .stage_commit(provider)?;
            rules(&g.mls, g.mls.pending_commit().unwrap(), g.mls.own_leaf_index(), &aad, &g.state.memberships, &g.state.carrier)?;
            let (commit, welcome, _) = bundle.into_messages();
            let commit = commit.to_bytes()?;
            let sig = session.sign(&signed(&commit));
            let entry = Entry { commit, sig }.encode();
            let admission = welcome
                .map(|welcome| -> Result<Admission> {
                    let welcome = welcome.to_bytes()?;
                    let sig = session.sign(&welcome_signed(
                        &entry,
                        &serde_json::to_vec(&ended)?,
                        &serde_json::to_vec(&aad.added)?,
                        &aad.carrier,
                        &welcome,
                    ));
                    Ok(Admission {
                        welcome,
                        memberships: ended.clone(),
                        added: aad.added.clone(),
                        carrier: aad.carrier.clone(),
                        sig,
                    })
                })
                .transpose()?;
            let wire = g.seal_entry(provider, &entry)?;
            let add_refs = g.mls.pending_commit().unwrap().add_proposals()
                .map(|add| Ok(add.add_proposal().key_package().hash_ref(provider.crypto())?.as_slice().try_into()?))
                .collect::<Result<_>>()?;
            g.state.scratch.pending = Some(PendingOwn {
                posted: Posted { inner: Bytes(entry), wire: Bytes(wire.clone()), add_refs, admission: admission.clone() },
                aad,
            });
            g.save(provider)?;
            Ok(Commit { entry: wire, admission })
        })
    }

    /// Explicitly abandons a pending commit while retaining its staged state for the rest of the current epoch so an
    /// untrusted membership service that returns `Refused` and then appends it anyway cannot frame this session as
    /// `Verdict::Copied`.
    pub fn cancel(&mut self, provider: &SqliteProvider) -> Result<()> {
        self.guarded(provider, Result::is_ok, |g| {
            if let (Some(own), Some(staged)) = (g.state.scratch.pending.take(), g.mls.pending_commit()) {
                let staged = Bytes(Cbor::to_vec(staged)?);
                g.state.scratch.push_cancelled(Cancelled { own, staged });
            }
            g.mls.clear_pending_commit(provider.storage())?;
            g.save(provider)
        })
    }

    fn verdict_for(&self, staged: &StagedCommit, aad: &Aad) -> Verdict {
        let settings_carrier_changed = settings_of(staged.group_context().extensions())
            .ok()
            .is_some_and(|next| next.carrier != self.settings().carrier);
        let mut removed_keys: Vec<Bytes> = staged
            .remove_proposals()
            .filter_map(|r| self.mls.member_at(r.remove_proposal().removed()))
            .map(|m| Bytes(m.signature_key))
            .collect();
        removed_keys.sort();
        removed_keys.dedup();
        Verdict::Commit {
            has_removals: !removed_keys.is_empty(),
            self_removed: staged.self_removed(),
            carrier_changed: settings_carrier_changed || aad.carrier != self.state.carrier,
            removed_keys,
            final_seqs: aad.final_seqs.clone(),
        }
    }

    /// Judges the next log entry in the current epoch: the first valid commit for it, whose signature verifies under its
    /// committer's leaf key, is to be applied (`apply`). What openmls does as it stages a commit leaves no trace.
    pub fn judge(&mut self, provider: &SqliteProvider, entry: &[u8]) -> Result<Verdict> {
        if !self.mls.is_active() {
            return Ok(Verdict::Skipped { reason: "removed from the group".into() });
        }
        let skipped = |error: anyhow::Error| Verdict::Skipped { reason: format!("{error:#}") };
        let entry = match self.open_entry(provider, entry) {
            Ok(entry) => entry,
            Err(error) => return Ok(skipped(error)),
        };
        match self.state.scratch.find_own(&entry) {
            Some(Own::Posted) => {
                let staged = self.mls.pending_commit().expect("a posted commit is pending");
                let aad = &self.state.scratch.pending.as_ref().expect("a posted commit is pending").aad;
                if let Err(error) = rules(&self.mls, staged, self.mls.own_leaf_index(), aad, &self.state.memberships, &self.state.carrier) {
                    self.guarded(provider, Result::is_ok, |g| {
                        g.state.scratch.pending = None;
                        g.mls.clear_pending_commit(provider.storage())?;
                        g.save(provider)
                    })?;
                    return Ok(Verdict::Skipped { reason: error.to_string() });
                }
                return Ok(self.verdict_for(staged, aad));
            }
            Some(Own::Cancelled(index)) => {
                let staged: StagedCommit = Cbor::from_slice(&self.state.scratch.cancelled[index].staged.0)?;
                let aad = &self.state.scratch.cancelled[index].own.aad;
                if let Err(error) = rules(&self.mls, &staged, self.mls.own_leaf_index(), aad, &self.state.memberships, &self.state.carrier) {
                    self.guarded(provider, Result::is_ok, |g| {
                        g.state.scratch.cancelled.remove(index);
                        g.save(provider)
                    })?;
                    return Ok(Verdict::Skipped { reason: error.to_string() });
                }
                return Ok(self.verdict_for(&staged, aad));
            }
            None => {}
        }
        match Entry::parse(&entry) {
            Err(error) => Ok(skipped(error)),
            Ok(Entry { commit, sig }) => {
                let staged = self.guarded(provider, |_| false, |g| g.stage(provider, &commit, &sig))?;
                Ok(match staged {
                    Ok(Staged::Copied) => Verdict::Copied,
                    Ok(Staged::Commit(staged, _, aad)) => self.verdict_for(&staged, &aad),
                    Err(error) => skipped(error),
                })
            }
        }
    }

    /// Applies a commit `judge` found valid.
    pub fn apply(&mut self, provider: &SqliteProvider, entry: &[u8]) -> Result<Applied> {
        let entry = self.open_entry(provider, entry)?;
        self.guarded(provider, Result::is_ok, |g| match g.state.scratch.find_own(&entry) {
            Some(Own::Posted) => {
                let by = g.mls.own_leaf_index();
                let staged = g.mls.pending_commit().expect("a posted commit is pending");
                let PendingOwn { posted, aad } = g.state.scratch.pending.take().expect("a posted commit is pending");
                let mut applied = observe(provider, &g.mls, &mut g.state, staged, by, aad, Some(&posted.add_refs))?;
                applied.admission = posted.admission;
                g.state.scratch.end_epoch();
                g.mls.merge_pending_commit(provider)?;
                g.merged(provider, applied)
            }
            Some(Own::Cancelled(index)) => {
                let cancelled = g.state.scratch.cancelled.remove(index);
                let staged: StagedCommit = Cbor::from_slice(&cancelled.staged.0)?;
                let by = g.mls.own_leaf_index();
                let mut applied = observe(provider, &g.mls, &mut g.state, &staged, by, cancelled.own.aad, Some(&cancelled.own.posted.add_refs))?;
                applied.admission = cancelled.own.posted.admission;
                g.state.scratch.end_epoch();
                g.mls.clear_pending_commit(provider.storage())?;
                g.mls.merge_staged_commit(provider, staged)?;
                g.merged(provider, applied)
            }
            None => {
                let Entry { commit, sig } = Entry::parse(&entry)?;
                let Staged::Commit(staged, by, aad) = g.stage(provider, &commit, &sig)?? else { bail!("not a commit to apply") };
                let applied = observe(provider, &g.mls, &mut g.state, &staged, by, aad, None)?;
                g.state.scratch.end_epoch();
                g.mls.clear_pending_commit(provider.storage())?;
                g.mls.merge_staged_commit(provider, *staged)?;
                g.merged(provider, applied)
            }
        })
    }

    /// Stages a commit entry: the inner error is the entry's, which skips it; the outer is this session's own, as its
    /// storage failing, which judges nothing.
    fn stage(&mut self, provider: &SqliteProvider, commit: &[u8], sig: &[u8]) -> Result<Result<Staged>> {
        let parsed = (|| {
            let MlsMessageBodyIn::PrivateMessage(message) = parse::<MlsMessageIn>(commit)?.extract() else { bail!("not a commit") };
            ensure!(message.content_type() == ContentType::Commit, "not a commit");
            let aad: Aad = serde_json::from_slice(message.aad()).context("a commit's authenticated data")?;
            Ok((message, aad))
        })();
        let (message, aad) = match parsed {
            Ok(parsed) => parsed,
            Err(error) => return Ok(Err(error)),
        };
        bind(provider, &self.state.memberships, &aad.added, &aad.carrier)?;
        let processed = match self.mls.process_message(provider, message) {
            Err(ProcessMessageError::StorageError(error)) => return Err(error.into()),
            Err(error) => return Ok(Err(error.into())),
            Ok(processed) => processed,
        };
        Ok((|| {
            let Sender::Member(by) = *processed.sender() else { bail!("not from a member") };
            let key = self.mls.member_at(by).context("from no member")?.signature_key;
            let signed = provider.crypto().verify_signature(SignatureScheme::ED25519, &signed(commit), &key, sig).is_ok();
            let staged = match processed.into_content() {
                ProcessedMessageContent::OwnPrivateMessage if signed => return Ok(Staged::Copied),
                ProcessedMessageContent::OwnPrivateMessage => bail!("from this session's leaf, not signed by its key"),
                ProcessedMessageContent::StagedCommitMessage(staged) => staged,
                _ => bail!("not a commit"),
            };
            ensure!(signed, "a commit entry its committer did not sign");
            rules(&self.mls, &staged, by, &aad, &self.state.memberships, &self.state.carrier)?;
            Ok(Staged::Commit(staged, by, aad))
        })())
    }

    /// Records what a merged commit did: the added members' leaves, the new epoch's active memberships (surviving
    /// members plus added members at `joined = epoch`), and the new epoch's consensus-bound carrier URL.
    fn merged(&mut self, provider: &SqliteProvider, mut applied: Applied) -> Result<Applied> {
        let members = self.members();
        for member in &mut applied.added {
            member.index = members.iter().find(|m| m.key == member.key).expect("an added member is in the tree").index;
        }
        let epoch = self.epoch();
        let mut memberships: Vec<Membership> = self
            .state
            .memberships
            .iter()
            .filter(|r| members.iter().any(|m| m.key == r.key.0))
            .cloned()
            .collect();
        memberships.extend(applied.added.iter().map(|m| Membership { key: Bytes(m.key.clone()), joined: epoch }));
        memberships.sort();
        self.state.memberships = memberships.clone();
        self.state.carrier = applied.carrier.clone();
        applied.memberships = memberships;
        self.save(provider)?;
        Ok(applied)
    }

    /// Seals a held message's plaintext, its header's JSON, as an application message of the current epoch, claiming
    /// in the clear which message it is (`Claim`), and signs the sealing: its MLS ciphertext, then that signature
    /// (`SEALING` v2). Enforces publish-once (`h.epoch == self.epoch()`) and fails before consuming sender keys if
    /// over `MAX_MESSAGE` or invalid.
    pub fn seal(&mut self, provider: &SqliteProvider, session: &Session, plaintext: &[u8]) -> Result<Vec<u8>> {
        let size = plaintext.len() + FRAMING;
        ensure!(size <= MAX_MESSAGE, "the message is {size} bytes, over the 16 MiB members take");
        let h = Header::open(plaintext)?;
        ensure!(h.group.0 == self.id(), "a held message of another group");
        ensure!(h.author.0 == session.key(), "a held message authored by another session");
        ensure!(self.joined(session.key()) == Some(h.joined), "a held message of another membership");
        ensure!(h.epoch == self.epoch(), "a held message of another epoch than the current one");
        let claimed = Claim {
            key: h.author,
            joined: h.joined,
            seq: h.seq,
            epoch_seq: h.epoch_seq,
            id: Bytes(held::id(plaintext).to_vec()),
            epoch: h.epoch,
        };
        self.mls.set_aad(serde_json::to_vec(&claimed)?);
        let bytes = self.mls.create_message(provider, &session.signer, plaintext)?.to_bytes()?;
        let sig = session.sign(&[SEALING, &held::sealing(self.id(), &claimed, &Sha256::digest(&bytes))].concat());
        Ok([bytes, sig].concat())
    }

    /// Decrypts a member's sealing of a held message once its signature verifies (`claim`), enforcing active membership
    /// before and after MLS decryption (`(author, joined) ∈ self.state.memberships`, immediately silencing removed
    /// members without touching MLS state), publish-once (`header.epoch == opened_epoch`), MLS sender authenticity,
    /// and AAD `Claim` equality.
    pub fn open(&mut self, provider: &SqliteProvider, sealing: &[u8]) -> Result<Opened> {
        let claimed = claim(self.id(), sealing)?;
        ensure!(
            self.state.memberships.iter().any(|m| m.key == claimed.key && m.joined == claimed.joined),
            "a held message of no current membership"
        );
        let message = parse::<MlsMessageIn>(&sealing[..sealing.len() - 64])?.try_into_protocol_message()?;
        let processed = self.mls.process_message(provider, message)?;
        let epoch = processed.epoch().as_u64();
        let sender = processed.credential().serialized_content().to_vec();
        let ProcessedMessageContent::ApplicationMessage(message) = processed.into_content() else {
            bail!("not an application message")
        };
        let plaintext = message.into_bytes();
        let header = Header::open(&plaintext)?;
        let id = held::id(&plaintext);
        ensure!(header.group.0 == self.id(), "a held message of another group");
        ensure!(header.epoch == epoch, "a held message sealed in another epoch than it declares");
        let opened = Claim {
            key: header.author.clone(),
            joined: header.joined,
            seq: header.seq,
            epoch_seq: header.epoch_seq,
            id: Bytes(id.to_vec()),
            epoch: header.epoch,
        };
        ensure!(
            header.author.0 == sender && opened == claimed,
            "a held message its sender did not author, or claimed otherwise"
        );
        ensure!(
            self.state.memberships.iter().any(|m| m.key == header.author && m.joined == header.joined),
            "a held message of no current membership"
        );
        Ok(Opened { id, epoch, header, plaintext })
    }
}

/// A commit entry staged, or found to be from a copy of this session's state.
enum Staged {
    Commit(Box<StagedCommit>, LeafNodeIndex, Aad),
    Copied,
}

/// Records what a commit does, before it is merged.
fn observe(
    provider: &SqliteProvider,
    group: &MlsGroup,
    state: &mut State,
    staged: &StagedCommit,
    by: LeafNodeIndex,
    aad: Aad,
    own_add_refs: Option<&[[u8; 32]]>,
) -> Result<Applied> {
    let own = own_add_refs.is_some();
    let removed: Vec<Member> =
        staged.remove_proposals().filter_map(|remove| Member::of(group, remove.remove_proposal().removed())).collect();
    let added: Vec<Member> = staged
        .add_proposals()
        .map(|add| {
            let leaf = add.add_proposal().key_package().leaf_node();
            // `index` is set once merged.
            Member { index: 0, key: leaf.signature_key().as_slice().to_vec(), leaf: leaf_of(leaf.extensions()).expect("`rules` proved an Add's leaf") }
        })
        .collect();
    let epoch = staged.epoch().as_u64();
    if let Some(invite) = &aad.invite {
        let invite = invite.hash(group.group_id().as_slice());
        let records = staged.add_proposals().enumerate().map(|(index, add)| {
            let key_package_ref = if let Some(add_refs) = own_add_refs {
                add_refs[index]
            } else {
                add.add_proposal().key_package().hash_ref(provider.crypto())?.as_slice().try_into()?
            };
            let member = Bytes(add.add_proposal().key_package().leaf_node().signature_key().as_slice().to_vec());
            Ok(Added { member, invite: invite.clone(), epoch, key_package_ref, at: now() })
        }).collect::<Result<Vec<_>>>()?;
        state.added.extend(records);
    }
    Ok(Applied {
        by: by.u32(),
        own,
        added,
        removed,
        gone: staged.self_removed(),
        updated: staged.update_path_leaf_node().is_some(),
        carrier: aad.carrier,
        memberships: Vec::new(), // populated in `merged`
        final_seqs: aad.final_seqs,
        admission: None,
    })
}

fn state_key(id: &[u8]) -> Vec<u8> {
    [b"group/".as_slice(), id].concat()
}

/// Makes SHA-256 of the JSON of `(memberships, added, carrier)`, the ending memberships, sorted added keys, and
/// resolved carrier URL of an Add commit, the secret of the PSK `MEMBERS_PSK`, and returns that PSK for the Add to
/// propose. A member binds `(self.state.memberships, &aad.added, &aad.carrier)` before it stages the commit, and a
/// joiner binds `(admission.memberships, &admission.added, &admission.carrier)` before it opens its Welcome: a commit
/// bound to different memberships, added keys, or carrier fails its confirmation tag, and a Welcome bound to different
/// ones does not decrypt.
fn bind(provider: &SqliteProvider, memberships: &[Membership], added: &[Bytes], carrier: &str) -> Result<PreSharedKeyId> {
    let psk = PreSharedKeyId::new(CIPHERSUITE, provider.rand(), Psk::External(ExternalPsk::new(MEMBERS_PSK.to_vec())))?;
    psk.store(provider, &Sha256::digest(serde_json::to_vec(&(memberships, added, carrier))?))?;
    Ok(psk)
}

/// The app's rules on a commit, from MLS state alone and the commit, binding the committer too: changes inline only, of
/// the kinds we make: Adds, of KeyPackages that never expire, which name the invite they came in by and exact sorted
/// `aad.added` keys, and none of a key it removes, of sessions whose device is admitted or an admin unless the
/// committer is an admin, with one PSK (`MEMBERS_PSK`) binding `(ending_memberships, aad.added, aad.carrier)`; Removes,
/// of members that signed their leave unless the committer is an admin; settings, by an admin, that change only the
/// admins, admitted devices, and (on top-level groups) carrier, to valid keys each in its one form (`is_key`) and valid
/// carrier, and leave an admin; the committer's key unchanged; every leaf it brings proven (`proven`), and every active
/// member having a unique session signature key once it applies; a valid canonical `aad.carrier` (matching `Mailbox.url`
/// if `Mailbox`, unchanged unless the committer is an admin); and `aad.final_seqs` empty for non-admins or commits
/// without removals, and strictly sorted unique keys matching the exact set of removed keys for admin removals.
fn rules(
    group: &MlsGroup,
    staged: &StagedCommit,
    by: LeafNodeIndex,
    aad: &Aad,
    memberships: &[Membership],
    current_carrier: &str,
) -> Result<()> {
    let settings = settings_of(group.extensions())?;
    let committer = Member::of(group, by).context("not a member")?;
    let admin = admin(&settings, &committer.key, Some(&committer.leaf));
    let removed: Vec<Vec<u8>> = staged
        .remove_proposals()
        .filter_map(|r| group.member_at(r.remove_proposal().removed()))
        .map(|m| m.signature_key)
        .collect();
    let removed_set: BTreeSet<&[u8]> = removed.iter().map(Vec::as_slice).collect();
    // The session signature keys once it applies: kept members, the committer, and Adds.
    let mut session_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
    for m in group.members().filter(|m| m.index != by && !removed.contains(&m.signature_key)) {
        ensure!(session_keys.insert(m.signature_key), "a commit after which two members share one session key");
    }
    ensure!(session_keys.insert(committer.key.clone()), "a commit after which two members share one session key");
    for proposal in staged.queued_proposals() {
        ensure!(proposal.proposal_or_ref_type() == ProposalOrRefType::Proposal, "a proposal by reference");
        match proposal.proposal() {
            Proposal::Add(add) => {
                ensure!(*add.key_package().life_time() == Lifetime::init(0, u64::MAX), "a KeyPackage with a bounded lifetime");
                let leaf = add.key_package().leaf_node();
                let key = leaf.signature_key().as_slice();
                ensure!(names_its_key(leaf.credential(), key), "a credential that names another key");
                ensure!(!removed.iter().any(|removed| removed == key), "a commit that adds a key it removes");
                if let Some(sub) = &settings.subgroup {
                    ensure!(sub.members.iter().any(|m| m.0 == key), "an Add of a session outside the subgroup's declared members");
                }
                let leaf = proven(leaf)?;
                ensure!(admin || admits(&settings, &leaf), "an Add by a member that is no admin, of a session whose device is neither admitted nor an admin");
                ensure!(session_keys.insert(key.to_vec()), "a commit after which two members share one session key");
            }
            Proposal::Remove(remove) => {
                let key = group.member_at(remove.removed()).context("a Remove of no member")?.signature_key;
                let signed = aad.left.iter().any(|sig| left(group.group_id().as_slice(), memberships, &key, &sig.0));
                ensure!(admin || signed, "a Remove by a member that is no admin, of a member that did not sign its leave");
            }
            Proposal::GroupContextExtensions(_) => {
                ensure!(admin, "a settings change by a member that is no admin");
                let new = settings_of(staged.group_context().extensions())?;
                ensure!(*staged.group_context().extensions() == context_extensions(&new)?, "a settings change with other context extensions");
                let fixed = |s: &Settings| (s.protocol, s.carry, s.update, s.membership.clone(), s.subgroup.clone());
                ensure!(fixed(&new) == fixed(&settings), "a settings change of more than the admins, admitted devices, and carrier");
                check_group_carrier(&new)?;
                ensure!(!new.admins.is_empty(), "a settings change that leaves the group no admin");
                ensure!(new.admins.iter().chain(&new.admitted).all(|key| is_key(&key.0)), "a settings change with a key that is neither Ed25519 nor compressed P-256");
            }
            Proposal::PreSharedKey(psk) => {
                let psk_id: PreSharedKeyId = parse(&tls_codec::Serialize::tls_serialize_detached(psk.as_ref())?)?;
                ensure!(
                    matches!(psk_id.psk(), Psk::External(ext) if ext.psk_id() == MEMBERS_PSK),
                    "unexpected PSK proposal"
                );
            }
            other => bail!("a {:?} proposal", other.proposal_type()),
        }
    }
    ensure!(aad.invite.is_some() == staged.add_proposals().next().is_some(), "an Add that names no invite, or an invite with no Add");
    let mut added_keys: Vec<Bytes> = staged
        .add_proposals()
        .map(|add| Bytes(add.add_proposal().key_package().leaf_node().signature_key().as_slice().to_vec()))
        .collect();
    added_keys.sort();
    ensure!(
        aad.added.windows(2).all(|pair| pair[0] < pair[1]),
        "commit AAD added keys are not sorted and unique"
    );
    ensure!(
        aad.added.iter().all(|k| k.0.len() == 32),
        "commit AAD added key is not 32 bytes"
    );
    ensure!(
        aad.added == added_keys,
        "commit AAD added keys do not match Add proposals"
    );
    check_carrier_url(&aad.carrier)?;
    ensure!(admin || aad.carrier == current_carrier, "only an admin moves the carrier");
    let next_settings = settings_of(staged.group_context().extensions())?;
    if let Some(Carrier::Mailbox { url, .. }) = &next_settings.carrier {
        ensure!(aad.carrier == *url, "commit carrier URL does not match Mailbox settings");
    }
    ensure!(admin || aad.final_seqs.is_empty(), "only an admin sets final_seqs");
    ensure!(
        aad.final_seqs.windows(2).all(|pair| pair[0].0 < pair[1].0),
        "final_seqs does not name each removed member once, in order"
    );
    for (key, seq) in &aad.final_seqs {
        ensure!(
            removed_set.contains(key.0.as_slice()),
            "final_seqs names a key that this commit does not remove"
        );
        ensure!(
            *seq <= i64::MAX as u64,
            "final_seqs contains an out-of-range sequence number"
        );
    }
    if admin {
        ensure!(
            aad.final_seqs.len() == removed_set.len(),
            "admin removal must include final_seqs for every removed member"
        );
    }
    if let Some(leaf) = staged.update_path_leaf_node() {
        let member = group.member_at(by).context("not a member")?;
        ensure!(leaf.signature_key().as_slice() == member.signature_key, "an update changed the member's key");
        ensure!(names_its_key(leaf.credential(), &member.signature_key), "a credential that names another key");
        proven(leaf)?;
    }
    // Every PSK proposal above was checked to be `External(MEMBERS_PSK)`; an Add carries exactly one and other commits none.
    ensure!(
        staged.psk_proposals().count() == usize::from(staged.add_proposals().next().is_some()),
        "an Add that does not bind its memberships, or a PSK with no Add"
    );
    Ok(())
}

/// Whether a member's credential names its leaf's signature key, as each must: a held message's sender is known by its
/// credential, which openmls keeps of past epochs' members too.
fn names_its_key(credential: &Credential, key: &[u8]) -> bool {
    credential.serialized_content() == key
}

/// Checks an Ed25519 signature by `key` over `context` ‖ `bytes`.
pub fn verify(key: &[u8], context: &[u8], bytes: &[u8], sig: &[u8]) -> bool {
    let (Ok(key), Ok(sig)) = (<[u8; 32]>::try_from(key), ed25519_dalek::Signature::from_slice(sig)) else {
        return false;
    };
    ed25519_dalek::VerifyingKey::from_bytes(&key).is_ok_and(|key| key.verify_strict(&[context, bytes].concat(), &sig).is_ok())
}

/// Returns `true` if `err` (or any source in its error chain) represents an underlying SQLite / OpenMLS storage
/// failure rather than an invalid wire message or cryptographic verification failure.
pub fn is_storage_error(err: &anyhow::Error) -> bool {
    type StorageErr = <<SqliteProvider as openmls_traits::OpenMlsProvider>::StorageProvider as openmls_traits::storage::StorageProvider<1>>::Error;
    err.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<ProcessMessageError<StorageErr>>(),
            Some(ProcessMessageError::StorageError(_))
        ) || cause.downcast_ref::<StorageErr>().is_some()
            || cause.downcast_ref::<rusqlite::Error>().is_some()
    })
}

#[cfg(test)]
#[path = "group_tests.rs"]
pub(crate) mod tests;
