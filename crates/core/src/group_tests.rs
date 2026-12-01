//! Groups on our API, and the openmls behaviour the group log relies on: storage that commits and rolls back with our
//! records, forged messages that leave no trace, commits from one's own leaf, two epochs of keys, publish-once
//! enforcement, immediate post-removal silence, and consensus-bound single carrier URLs.

use super::*;
use crate::provider::SqliteProvider;
use lmk_proto::group::{ChatMessage, Device, Service};
use sha2::{Digest, Sha256};
use std::path::Path;

/// A membership service at `domain`, for logs no test reaches.
pub(crate) fn service(domain: &str) -> Service {
    Service::Serve { key: key().into(), domain: domain.into(), rest: Default::default() }
}

/// The domain of the service tests' groups are on.
const DOMAIN: &str = "lmk.example";
/// Default resolved carrier URL used across core unit tests.
const DEFAULT_CARRIER: &str = "https://lmk.example";

/// The key of the service tests' groups are on.
fn key() -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes()
}

pub(crate) fn settings() -> Settings {
    Settings {
        protocol: PROTOCOL,
        carry: 7,
        update: lmk_proto::group::UPDATE,
        membership: service(DOMAIN),
        carrier: Some(Carrier::Directory),
        admins: vec![],
        admitted: vec![],
        subgroup: None,
    }
}

/// An empty keyless leaf naming no device.
pub(crate) fn leaf() -> Leaf {
    Leaf { device: None }
}

/// A device key, by a byte of its seed: the 0th is every test member's, unless it moves (`Member::on`).
pub(crate) fn device(seed: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
}

fn key_of(device: &ed25519_dalek::SigningKey) -> Bytes {
    Bytes(device.verifying_key().to_bytes().to_vec())
}

/// The invite tests' Adds carry, which only a node checks against its rules.
fn invite() -> Invited {
    Invited::new(Bytes(vec![7; 32]), 0, &[7; 16])
}

/// The group a commit entry is of, as a link names it.
fn group_of(entry: &[u8]) -> [u8; 16] {
    let MlsMessageBodyIn::PrivateMessage(message) = parse::<MlsMessageIn>(&Entry::parse(entry).unwrap().commit).unwrap().extract() else { panic!() };
    message.group_id().as_slice().try_into().unwrap()
}

/// An entry as a member read it: its verdict, and for a commit what applying it did.
type Read = (Verdict, Option<Applied>);

pub(crate) struct Member {
    pub provider: SqliteProvider,
    pub session: Session,
    pub group: Option<Group>,
    /// Next log position to read (0-based here).
    pub pos: usize,
    /// Its held messages' ids, with the epochs it sent them in.
    sent: Vec<([u8; 32], u64)>,
}

impl Member {
    /// A member on device 0, as all are by default: the founder's device makes them all admins.
    pub fn new(provider: SqliteProvider, _name: &str) -> Self {
        let session = Session::create(&provider, |_| leaf()).unwrap();
        let mut member = Member { provider, session, group: None, pos: 0, sent: Vec::new() };
        member.on(Some(&device(0)));
        member
    }

    /// Puts this member's session on `device`, or on none, before it is in a group: its leaf names the device's
    /// certificate of it.
    pub fn on(&mut self, device: Option<&ed25519_dalek::SigningKey>) {
        let certified = device.map(|device| Device::sign(device, self.session.key()));
        let leaf = Leaf { device: certified };
        self.session.set_leaf(&self.provider, leaf).unwrap();
    }

    pub fn g(&mut self) -> &mut Group {
        self.group.as_mut().unwrap()
    }

    pub fn memberships(&self) -> Vec<Membership> {
        self.group.as_ref().unwrap().memberships().to_vec()
    }

    pub fn carrier(&self) -> String {
        self.group.as_ref().unwrap().carrier().to_owned()
    }

    pub fn commit(&mut self, change: Change) -> Commit {
        let group = self.group.as_mut().unwrap();
        group.commit(&self.provider, &self.session, change).unwrap()
    }

    pub fn cancel(&mut self) {
        self.group.as_mut().unwrap().cancel(&self.provider).unwrap();
    }

    /// Judges each entry not read yet, and applies the commits.
    pub fn read(&mut self, log: &[Vec<u8>]) -> Vec<Read> {
        let mut read = Vec::new();
        while self.pos < log.len() {
            let group = self.group.as_mut().unwrap();
            let verdict = group.judge(&self.provider, &log[self.pos]).unwrap();
            let applied = matches!(verdict, Verdict::Commit { .. }).then(|| group.apply(&self.provider, &log[self.pos]).unwrap());
            read.push((verdict, applied));
            self.pos += 1;
        }
        read
    }

    /// The next held message this member sends, sealed in the current epoch.
    pub fn send(&mut self, text: &str) -> Vec<u8> {
        let group = self.group.as_ref().unwrap();
        let epoch = group.epoch();
        let in_epoch = self.sent.iter().rev().take_while(|(_, e)| *e == epoch).count() as u64;
        let prior_epoch = self.sent.iter().rev().find(|(_, e)| *e != epoch).map_or(0, |(_, e)| *e);
        let header = Header {
            group: Bytes(group.id().to_vec()),
            author: Bytes(self.session.key().to_vec()),
            joined: group.joined(self.session.key()).unwrap(),
            seq: self.sent.len() as u64 + 1,
            epoch_seq: in_epoch + 1,
            prior_epoch,
            epoch,
            prev: self.sent.last().map(|(id, epoch)| (Bytes(id.to_vec()), *epoch)),
            deps: vec![],
            reply_to: None,
            payload: message(text),
        };
        let plaintext = header.encode();
        self.sent.push((held::id(&plaintext), epoch));
        self.seal(&plaintext)
    }

    /// A held plaintext, sealed in the current epoch.
    pub fn seal(&mut self, plaintext: &[u8]) -> Vec<u8> {
        self.group.as_mut().unwrap().seal(&self.provider, &self.session, plaintext).unwrap()
    }

    pub fn open(&mut self, bytes: &[u8]) -> Result<Opened> {
        let group = self.group.as_mut().unwrap();
        group.open(&self.provider, bytes)
    }

    /// The inner entry of a commit this member can open in its current epoch.
    pub fn open_inner(&self, wire: &[u8]) -> Vec<u8> {
        self.group.as_ref().unwrap().open_entry(&self.provider, wire).unwrap()
    }

    pub fn seal_inner(&self, inner: &[u8]) -> Vec<u8> {
        self.group.as_ref().unwrap().seal_entry(&self.provider, inner).unwrap()
    }

    pub fn index_of_key(&self, key: &[u8]) -> u32 {
        let group = self.group.as_ref().unwrap();
        group.members().iter().find(|m| m.key == key).unwrap().index
    }

    /// Joins by the inner entry of the commit that added this member, and the Welcome of its Add, which its committer
    /// posted at `pos`.
    pub fn join(&mut self, entry: &[u8], admission: &Admission, pos: usize, package: &[u8]) {
        let reference = key_package_reference(&self.provider, package).unwrap();
        self.group = Some(Group::join(&self.provider, entry, admission, &reference, &group_of(entry), DOMAIN, &key()).unwrap());
        self.pos = pos;
    }
}

impl Member {
    /// A copy of this member, its storage and all, as a stolen or restored device holds it.
    fn copy(&self) -> Self {
        let provider = self.provider.copy();
        let session = Session::load(&provider).unwrap();
        let group = self.group.as_ref().map(|group| Group::load(&provider, group.id()).unwrap());
        Member { provider, session, group, pos: self.pos, sent: self.sent.clone() }
    }
}

/// A database in memory.
pub(crate) fn memory() -> SqliteProvider {
    SqliteProvider::open(Path::new(":memory:")).unwrap()
}

pub(crate) fn message(text: &str) -> serde_json::Value {
    let message = ChatMessage { content: text.into(), to: vec![], urgent: false, attachment: None, sent_at: None };
    serde_json::to_value(message).unwrap()
}

fn text(opened: &Opened) -> &str {
    opened.header.payload["content"].as_str().expect("a message")
}

/// A commit's entry, signed by `signer`.
fn entry_of(signer: &SignatureKeyPair, commit: Vec<u8>) -> Vec<u8> {
    let sig = signer.sign(&signed(&commit)).unwrap();
    Entry { commit, sig }.encode()
}

/// A signature key no member holds.
fn stranger() -> SignatureKeyPair {
    let key = ed25519_dalek::SigningKey::from_bytes(&crate::random());
    SignatureKeyPair::from_raw(SignatureScheme::ED25519, key.to_bytes().to_vec(), key.verifying_key().to_bytes().to_vec())
}

/// Authenticated data with the given `carrier`, for commits built past `Group::commit`.
fn carrier_aad(carrier: &str) -> Vec<u8> {
    serde_json::to_vec(&Aad { carrier: carrier.to_owned(), ..Aad::default() }).unwrap()
}

/// A commit built past `Group::commit`'s rules, with the authenticated data `aad`: a key update, with what `propose`
/// proposes. It is kept as `m`'s pending commit, as `Group::commit` keeps one.
fn unruled(m: &mut Member, aad: Aad, propose: impl for<'a> FnOnce(CommitBuilder<'a, Initial>) -> CommitBuilder<'a, Initial>) -> Vec<u8> {
    let group = m.group.as_mut().unwrap();
    group.mls.set_aad(serde_json::to_vec(&aad).unwrap());
    let builder = propose(group.mls.commit_builder().consume_proposal_store(false).force_self_update(true));
    let bundle = builder
        .load_psks(m.provider.storage())
        .unwrap()
        .build(m.provider.rand(), m.provider.crypto(), &m.session.signer, |_| true)
        .unwrap()
        .stage_commit(&m.provider)
        .unwrap();
    let entry = entry_of(&m.session.signer, bundle.into_messages().0.to_bytes().unwrap());
    let wire = group.seal_entry(&m.provider, &entry).unwrap();
    group.state.scratch.pending = Some(PendingOwn {
        posted: Posted { inner: Bytes(entry), wire: Bytes(wire.clone()), add_refs: vec![], admission: None },
        aad,
    });
    wire
}

/// The refusal `Group::commit` gives a commit built with `change`, which must be refused.
fn refused(m: &mut Member, change: Change) -> String {
    let group = m.group.as_mut().unwrap();
    group.commit(&m.provider, &m.session, change).err().expect("refused").to_string()
}

/// The refusal `Group::join` gives an entry and its Welcome for `package`, which must be refused.
fn join_error(m: &Member, entry: &[u8], admission: &Admission, package: &[u8]) -> String {
    let reference = key_package_reference(&m.provider, package).unwrap();
    Group::join(&m.provider, entry, admission, &reference, &group_of(entry), DOMAIN, &key()).err().expect("refused").to_string()
}

/// A header from `m` in `group`, as its first message in `epoch` would be, claiming membership `joined`.
fn header_at(m: &Member, group: &[u8], joined: u64, epoch: u64) -> Header {
    Header {
        group: Bytes(group.to_vec()),
        author: Bytes(m.session.key().to_vec()),
        joined,
        seq: 1,
        epoch_seq: 1,
        prior_epoch: 0,
        epoch,
        prev: None,
        deps: vec![],
        reply_to: None,
        payload: message("forged"),
    }
}

struct World {
    m: Vec<Member>,
    log: Vec<Vec<u8>>,
}

impl World {
    fn new(names: &[&str]) -> Self {
        World { m: names.iter().map(|name| Member::new(memory(), name)).collect(), log: Vec::new() }
    }

    fn post(&mut self, entry: Vec<u8>) -> usize {
        self.log.push(entry);
        self.log.len()
    }

    fn post_inner(&mut self, inner: Vec<u8>) -> usize {
        let sealed = self.m[0].seal_inner(&inner);
        self.post(sealed)
    }

    fn read(&mut self, who: &[usize]) -> Vec<Vec<Read>> {
        who.iter().map(|&i| self.m[i].read(&self.log)).collect()
    }

    /// `creator` makes the group and adds `others` in one commit.
    fn found(&mut self, creator: usize, others: &[usize]) {
        let c = &mut self.m[creator];
        c.group = Some(Group::create(&c.provider, &c.session, &settings(), DEFAULT_CARRIER).unwrap());
        let adds: Vec<_> = others.iter().map(|&i| self.m[i].session.key_package(&self.m[i].provider).unwrap()).collect();
        let carrier = self.m[creator].carrier();
        let commit = self.m[creator].commit(Change { carrier, add: adds.clone(), invite: Some(invite()), ..Change::default() });
        let inner = self.m[creator].open_inner(&commit.entry);
        let admission = commit.admission.clone().unwrap();
        let pos = self.post(commit.entry);
        self.read(&[creator]);
        for (&i, package) in others.iter().zip(adds) {
            self.m[i].join(&inner, &admission, pos, &package);
        }
    }

    fn agree(&mut self, who: &[usize]) {
        let first = (
            self.m[who[0]].g().epoch(),
            self.m[who[0]].g().epoch_authenticator().to_vec(),
            self.m[who[0]].g().carrier().to_owned(),
            self.m[who[0]].g().memberships().to_vec(),
        );
        for &i in who {
            let g = self.m[i].g();
            assert_eq!(
                (g.epoch(), g.epoch_authenticator().to_vec(), g.carrier().to_owned(), g.memberships().to_vec()),
                first,
                "member {i} diverged"
            );
        }
    }

    fn key_package(&self, i: usize) -> Vec<u8> {
        self.m[i].session.key_package(&self.m[i].provider).unwrap()
    }
}

fn is_commit(read: &Read) -> bool {
    read.1.is_some()
}

fn applied(read: &Read) -> &Applied {
    read.1.as_ref().expect("a commit")
}

#[test]
fn commit_race() {
    let mut w = World::new(&["A", "B", "C", "D"]);
    w.found(0, &[1, 2]);
    let e = w.m[0].g().epoch();
    let carrier = w.m[0].carrier();
    let a = w.m[0].commit(Change { carrier: carrier.clone(), ..Change::default() });
    let kp_d = w.key_package(3);
    let b = w.m[1].commit(Change { carrier, add: vec![kp_d.clone()], invite: Some(invite()), ..Change::default() });
    assert!(w.m[0].g().posted().is_some() && w.m[1].g().posted().is_some());
    w.post(a.entry);
    w.post(b.entry);
    let read = w.read(&[0, 1, 2]);
    assert!(matches!(applied(&read[0][0]), Applied { own: true, .. }));
    assert!(matches!(applied(&read[1][0]), Applied { own: false, .. }));
    assert!(matches!(read[1][1].0, Verdict::Skipped { .. }));
    assert!(matches!(read[2][1].0, Verdict::Skipped { .. }));
    assert!(w.m[1].g().posted().is_none() && w.m[1].g().epoch() == e + 1);
    w.agree(&[0, 1, 2]);

    let carrier = w.m[1].carrier();
    let b2 = w.m[1].commit(Change { carrier, add: vec![kp_d.clone()], invite: Some(invite()), ..Change::default() });
    let inner = w.m[1].open_inner(&b2.entry);
    let admission = b2.admission.clone().unwrap();
    let pos = w.post(b2.entry);
    let read = w.read(&[0, 1, 2]);
    let Applied { added, by, .. } = applied(&read[0][0]);
    assert_eq!(added[0].key, w.m[3].session.key());
    assert_eq!(*by, w.m[1].g().own_index());
    w.m[3].join(&inner, &admission, pos, &kp_d);
    w.agree(&[0, 1, 2, 3]);
    let added = w.m[0].g().added().last().unwrap().clone();
    assert_eq!((added.member.0, added.epoch), (w.m[3].session.key().to_vec(), e + 2));

    // A commit the log never took is cancelled, and the group carries on.
    let carrier = w.m[2].carrier();
    let _unposted = w.m[2].commit(Change { carrier, ..Change::default() });
    w.m[2].cancel();
    let hi = w.m[2].send("still here");
    assert_eq!(text(&w.m[0].open(&hi).unwrap()), "still here");
    w.agree(&[0, 1, 2, 3]);
}

#[test]
fn junk_is_skipped() {
    let mut w = World::new(&["A", "B", "C", "D", "X"]);
    w.found(0, &[1, 2, 3]);
    let carrier = w.m[1].carrier();
    let old = w.m[1].commit(Change { carrier, ..Change::default() });
    let p_old = w.post(old.entry);
    w.read(&[0, 1, 2, 3]);
    w.post(b"\xde\xad\xbe\xef".to_vec());
    w.post(w.log[p_old - 1].clone());
    let app = w.m[3].send("hello");
    w.post_inner(Entry { commit: app, sig: vec![0; 64] }.encode());
    let x = &mut w.m[4];
    x.group = Some(Group::create(&x.provider, &x.session, &settings(), DEFAULT_CARRIER).unwrap());
    let carrier = w.m[4].carrier();
    let foreign = w.m[4].commit(Change { carrier, ..Change::default() });
    w.post(foreign.entry);
    // A removes C; C, not having read it, commits a key update and then a removal of A.
    let c = w.m[0].index_of_key(w.m[2].session.key());
    let c_key = Bytes(w.m[2].session.key().to_vec());
    let carrier = w.m[0].carrier();
    let remove_c = w.m[0].commit(Change { carrier: carrier.clone(), remove: vec![c], final_seqs: vec![(c_key, 0)], ..Change::default() });
    w.post(remove_c.entry);
    let c_update = w.m[2].commit(Change { carrier: carrier.clone(), ..Change::default() });
    w.post(c_update.entry);
    w.m[2].cancel();
    let a = w.m[2].index_of_key(w.m[0].session.key());
    let a_key = Bytes(w.m[0].session.key().to_vec());
    let c_remove_a = w.m[2].commit(Change { carrier: carrier.clone(), remove: vec![a], final_seqs: vec![(a_key, 0)], ..Change::default() });
    w.post(c_remove_a.entry);
    let read = w.read(&[0, 1, 3, 2]);
    for reader in &read[..3] {
        let commits: Vec<bool> = reader.iter().map(is_commit).collect();
        assert_eq!(commits, [false, false, false, false, true, false, false]);
    }
    assert!(matches!(applied(&read[3][4]), Applied { gone: true, .. }));
    assert!(!w.m[2].g().active());
    w.agree(&[0, 1, 3]);
    let hi = w.m[1].send("after the junk");
    assert_eq!(text(&w.m[0].open(&hi).unwrap()), "after the junk");
    assert_eq!(text(&w.m[3].open(&hi).unwrap()), "after the junk");
    let next = w.m[3].commit(Change { carrier, ..Change::default() });
    w.post(next.entry);
    w.read(&[0, 1, 3]);
    w.agree(&[0, 1, 3]);
}

/// A commit entry counts only with its committer's signature over the commit, and a log entry holds no Welcome.
#[test]
fn a_commit_entry_needs_its_committers_signature() {
    let mut w = World::new(&["A", "B", "C", "D"]);
    w.found(0, &[1, 2]);
    let kp = w.key_package(3);
    let carrier = w.m[1].carrier();
    let commit = w.m[1].commit(Change { carrier, add: vec![kp], invite: Some(invite()), ..Change::default() });
    let inner = w.m[0].open_inner(&commit.entry);
    let Entry { commit: bytes, .. } = Entry::parse(&inner).unwrap();
    assert_eq!(inner.len(), 1 + 4 + bytes.len() + 64, "an entry is its commit and signature");
    w.post_inner(entry_of(&stranger(), bytes));
    let read = w.read(&[0, 2]);
    assert!(read.iter().flatten().all(|read| matches!(&read.0, Verdict::Skipped { reason, .. } if reason.contains("did not sign"))));
    w.post(commit.entry);
    let read = w.read(&[0, 1, 2]);
    assert!(read.iter().all(|reader| is_commit(reader.last().unwrap())));
    w.agree(&[0, 1, 2]);
}

#[test]
fn a_commit_never_applies_through_open() {
    let mut w = World::new(&["A", "B"]);
    w.found(0, &[1]);
    let carrier = w.m[0].carrier();
    let commit = w.m[0].commit(Change { carrier, ..Change::default() });
    let inner = w.m[0].open_inner(&commit.entry);
    let Entry { commit: bytes, .. } = Entry::parse(&inner).unwrap();
    assert!(w.m[1].open(&bytes).is_err());
    w.post(commit.entry);
    w.read(&[0, 1]);
    w.agree(&[0, 1]);
}

/// Proof: with `max_past_epochs(1)`, an epoch's messages open after the commit that ends it, not after the next; and
/// opened in order, a sender's messages stay within openmls's window of 1,000 out of order.
#[test]
fn two_epochs_of_keys() {
    let mut w = World::new(&["A", "B", "C"]);
    w.found(0, &[1, 2]);
    let e0 = w.m[0].g().epoch();
    let m1 = w.m[0].send("m1");
    let m2 = w.m[0].send("m2");
    let carrier = w.m[1].carrier();
    let commit = w.m[1].commit(Change { carrier: carrier.clone(), ..Change::default() });
    w.post(commit.entry);
    w.read(&[0, 1, 2]);
    let opened = w.m[1].open(&m1).unwrap();
    assert_eq!((text(&opened), opened.epoch), ("m1", e0));
    assert_eq!(opened.id, held::id(&opened.plaintext));
    assert!(w.m[1].open(&m1).is_err(), "a used key is gone");
    let commit = w.m[1].commit(Change { carrier, ..Change::default() });
    w.post(commit.entry);
    w.read(&[0, 1, 2]);
    assert!(w.m[1].open(&m2).is_err(), "two commits on, the epoch's keys are gone");
    assert!(w.m[2].open(&m1).is_err());

    let batch: Vec<_> = (1..=1_100).map(|i| w.m[0].send(&format!("n{i}"))).collect();
    let mut late = w.m[1].copy();
    assert_eq!(text(&late.open(&batch[1_099]).unwrap()), "n1100");
    assert!(late.open(&batch[50]).is_err(), "more than 1,000 behind its sender's newest opened");
    assert_eq!(text(&late.open(&batch[150]).unwrap()), "n151");
    for (i, bytes) in batch.iter().enumerate() {
        assert_eq!(text(&w.m[1].open(bytes).unwrap()), format!("n{}", i + 1));
    }
}

/// Proof: a message that openmls rejects leaves no trace, so the sender's real messages still open. The forger, a copy
/// of B's state, seals as B but signs with another key: valid AEAD, bad signature, B's leaf index and generation.
#[test]
fn a_forged_message_leaves_no_trace() {
    let mut a = Member::new(memory(), "A");
    let mut b = Member::new(memory(), "B");
    a.group = Some(Group::create(&a.provider, &a.session, &settings(), DEFAULT_CARRIER).unwrap());
    let kp = b.session.key_package(&b.provider).unwrap();
    let carrier = a.carrier();
    let commit = a.commit(Change { carrier, add: vec![kp.clone()], invite: Some(invite()), ..Change::default() });
    let inner = a.open_inner(&commit.entry);
    let admission = commit.admission.clone().unwrap();
    let log = vec![commit.entry];
    a.read(&log);
    b.join(&inner, &admission, 1, &kp);
    let first = b.send("first");
    let mut forger = b.copy();
    let forged = forger
        .group
        .as_mut()
        .unwrap()
        .mls
        .create_message(&forger.provider, &stranger(), &serde_json::to_vec(&message("forged")).unwrap())
        .unwrap()
        .to_bytes()
        .unwrap();
    let second = b.send("second");
    let message = parse::<MlsMessageIn>(&forged).unwrap().try_into_protocol_message().unwrap();
    assert!(a.group.as_mut().unwrap().mls.process_message(&a.provider, message).is_err());
    assert_eq!(text(&a.open(&second).unwrap()), "second", "the forgery used the generation of B's second message");
    assert_eq!(text(&a.open(&first).unwrap()), "first");
}

/// Proof: one SQLite connection, openmls's storage borrowing it. A step's openmls writes and our own records commit
/// together, or are lost together; after a rollback to a savepoint, `MlsGroup::load` gives the group as it was before.
#[test]
fn a_step_commits_or_rolls_back_with_openmls() {
    let dir = std::env::temp_dir().join(format!("lmk-core-step-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut a = Member::new(SqliteProvider::open(&dir.join("a.db")).unwrap(), "A");
    let mut b = Member::new(memory(), "B");
    a.group = Some(Group::create(&a.provider, &a.session, &settings(), DEFAULT_CARRIER).unwrap());
    let kp = b.session.key_package(&b.provider).unwrap();
    let carrier = a.carrier();
    let commit = a.commit(Change { carrier, add: vec![kp.clone()], invite: Some(invite()), ..Change::default() });
    let inner = a.open_inner(&commit.entry);
    let admission = commit.admission.clone().unwrap();
    let log = vec![commit.entry];
    a.read(&log);
    b.join(&inner, &admission, 1, &kp);
    let id = a.g().id().to_vec();
    let one = b.send("one");
    let two = b.send("two");

    // A step that opens a message and records it, rolled back to its savepoint: openmls's state is as before.
    a.provider.begin().unwrap();
    let sp = a.provider.begin_savepoint().unwrap();
    assert_eq!(text(&a.group.as_mut().unwrap().open(&a.provider, &one).unwrap()), "one");
    a.provider.put(b"opened", b"one").unwrap();
    sp.rollback().unwrap();
    let reloaded = MlsGroup::load(a.provider.storage(), &GroupId::from_slice(&id)).unwrap().unwrap();
    a.g().mls = reloaded;
    assert_eq!(a.provider.get(b"opened").unwrap(), None);
    assert_eq!(text(&a.open(&one).unwrap()), "one", "the message opens again");
    a.provider.put(b"opened", b"one").unwrap();
    a.provider.commit().unwrap();

    // A step cut short, as by a crash, leaves nothing of it: neither openmls's writes nor ours.
    a.provider.begin().unwrap();
    assert_eq!(text(&a.open(&two).unwrap()), "two");
    a.provider.put(b"opened", b"two").unwrap();
    drop(a);
    let provider = SqliteProvider::open(&dir.join("a.db")).unwrap();
    let session = Session::load(&provider).unwrap();
    let group = Group::load(&provider, &id).unwrap();
    let mut a = Member { provider, session, group: Some(group), pos: 1, sent: Vec::new() };
    assert_eq!(a.provider.get(b"opened").unwrap().unwrap(), b"one");
    assert_eq!(text(&a.open(&two).unwrap()), "two", "the crashed step's opening is undone");
    assert!(a.open(&one).is_err(), "the committed step's opening stays");
    drop(a);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Proof: openmls cannot open a commit from one's own leaf, and says so from unsigned sender data; with the entry's
/// signature, one's own commit, a copied state's, and junk under one's own leaf index are told apart.
#[test]
fn commits_from_ones_own_leaf_are_told_apart() {
    let mut w = World::new(&["A", "B"]);
    w.found(0, &[1]);
    let mut copy = w.m[0].copy();
    let carrier = copy.carrier();
    // Junk: the copy's commit, signed by another key. Then the copy's commit as it signs it.
    let junk = copy.commit(Change { carrier: carrier.clone(), ..Change::default() });
    let inner = copy.open_inner(&junk.entry);
    let Entry { commit, .. } = Entry::parse(&inner).unwrap();
    w.post_inner(entry_of(&stranger(), commit));
    copy.cancel();
    let copied = copy.commit(Change { carrier: carrier.clone(), ..Change::default() });
    w.post(copied.entry);
    let read = w.read(&[0, 1]);
    assert!(matches!(&read[0][0].0, Verdict::Skipped { reason, .. } if reason.contains("this session's leaf")));
    assert_eq!(read[0][1].0, Verdict::Copied);
    assert!(matches!(&read[1][0].0, Verdict::Skipped { reason, .. } if reason.contains("did not sign")));
    assert!(is_commit(&read[1][1]), "to the others, the copy's commit is A's");
    // One's own commit, by its saved bytes, while the original has one pending.
    let mut w = World::new(&["A", "B"]);
    w.found(0, &[1]);
    let mut copy = w.m[0].copy();
    let own = w.m[0].commit(Change { carrier: carrier.clone(), ..Change::default() });
    let copied = copy.commit(Change { carrier, ..Change::default() });
    w.post(own.entry);
    w.post(copied.entry);
    let read = w.read(&[0]);
    assert!(matches!(applied(&read[0][0]), Applied { own: true, .. }));
    assert!(matches!(read[0][1].0, Verdict::Skipped { .. }), "the copy's commit is for an epoch past");
}

#[test]
fn settings_in_the_welcome() {
    let mut w = World::new(&["A", "B", "C", "D"]);
    w.found(0, &[1, 2]);
    assert!(w.m[2].g().mls.extensions().required_capabilities().is_some());

    let kp = w.key_package(3);
    let carrier = w.m[2].carrier();
    let commit = w.m[2].commit(Change { carrier, add: vec![kp.clone()], invite: Some(invite()), ..Change::default() });
    let inner = w.m[2].open_inner(&commit.entry);
    let admission = commit.admission.clone().unwrap();
    let pos = w.post(commit.entry);
    w.read(&[0, 1, 2]);
    w.m[3].join(&inner, &admission, pos, &kp);
    let admins = vec![Bytes(w.m[0].session.key().to_vec()), key_of(&device(0))];
    assert_eq!(w.m[3].g().settings(), Settings { admins, ..settings() });
    w.agree(&[0, 1, 2, 3]);
}

#[test]
fn leaf_data() {
    let mut w = World::new(&["A", "B", "C"]);
    w.found(0, &[1, 2]);
    let leaves: Vec<_> = w.m[0].g().members().into_iter().map(|m| m.leaf).collect();
    assert_eq!(leaves, [0, 1, 2].map(|i| w.m[i].session.leaf.clone()));
    let b = w.m[2].index_of_key(w.m[1].session.key());
    let moved = Leaf { device: Some(Device::sign(&device(2), w.m[1].session.key())) };
    let carrier = w.m[1].carrier();
    let commit = w.m[1].commit(Change { carrier: carrier.clone(), leaf: Some(moved.clone()), ..Change::default() });
    w.post(commit.entry);
    w.read(&[0, 1, 2]);
    for m in &mut w.m {
        assert_eq!(m.g().members()[b as usize].leaf, moved);
    }
    let commit = w.m[1].commit(Change { carrier, ..Change::default() });
    w.post(commit.entry);
    w.read(&[0, 1, 2]);
    assert_eq!(w.m[0].g().members()[b as usize].leaf, moved, "a key update keeps the leaf data");
    w.agree(&[0, 1, 2]);
}

#[test]
fn key_packages_never_expire() {
    let w = World::new(&["A"]);
    let key_package = key_package_in(&w.m[0].provider, &w.key_package(0)).unwrap();
    let lifetime = key_package.life_time();
    assert_eq!((lifetime.not_before(), lifetime.not_after()), (0, u64::MAX));
}

#[test]
fn deleting_a_key_package_leaves_only_what_was_there_before_it() {
    let w = World::new(&["A"]);
    w.key_package(0);
    let provider = &w.m[0].provider;
    let before = provider.rows();
    let package = w.key_package(0);
    assert_ne!(provider.rows(), before);
    delete_key_package(provider, &package).unwrap();
    assert_eq!(provider.rows(), before);
}

/// Commits that break the app's rules are skipped by every member, the committer too.
#[test]
fn rules_bind_everyone() {
    let mut w = World::new(&["A", "B", "C", "E"]);
    w.found(0, &[1, 2]);

    // A group's protocol is fixed when it is made: an admin's commit that changes it is refused by every member.
    let mut changed = w.m[1].g().settings();
    changed.protocol = PROTOCOL + 1;
    let wire = unruled(
        &mut w.m[1],
        Aad { carrier: DEFAULT_CARRIER.into(), ..Aad::default() },
        |b| b.propose_group_context_extensions(context_extensions(&changed).unwrap()).unwrap(),
    );
    w.post(wire);
    let read = w.read(&[0, 1, 2]);
    assert!(matches!(&read[1][0].0, Verdict::Skipped { reason } if reason.contains("more than the admins, admitted devices, and carrier")));
    assert!(read.iter().all(|reader| !is_commit(&reader[0])));
    w.agree(&[0, 1, 2]);

    // A proposal by reference: B proposes adding E to C alone, and C commits it by reference.
    let kp = key_package_in(&w.m[3].provider, &w.key_package(3)).unwrap();
    let b = &mut w.m[1];
    let (proposal, _) = b.group.as_mut().unwrap().mls.propose_add_member(&b.provider, &b.session.signer, &kp).unwrap();
    let proposal = proposal.to_bytes().unwrap();
    let c = &mut w.m[2];
    let carrier = c.carrier();
    let group = c.group.as_mut().unwrap();
    let message = parse::<MlsMessageIn>(&proposal).unwrap().try_into_protocol_message().unwrap();
    let ProcessedMessageContent::ProposalMessage(queued) = group.mls.process_message(&c.provider, message).unwrap().into_content() else {
        panic!()
    };
    group.mls.store_pending_proposal(c.provider.storage(), *queued).unwrap();
    group.mls.set_aad(carrier_aad(&carrier));
    let (commit, _, _) = group.mls.commit_to_pending_proposals(&c.provider, &c.session.signer).unwrap();
    let entry = entry_of(&c.session.signer, commit.to_bytes().unwrap());
    let wire = group.seal_entry(&c.provider, &entry).unwrap();
    group.state.scratch.pending = Some(PendingOwn {
        posted: Posted { inner: Bytes(entry), wire: Bytes(wire.clone()), add_refs: vec![], admission: None },
        aad: Aad { carrier, ..Aad::default() },
    });
    w.post_inner(entry_of(&w.m[1].session.signer, proposal));
    w.post(wire);
    let read = w.read(&[0, 1, 2]);
    assert!(read.iter().all(|reader| reader.iter().all(|a| !is_commit(a))));
    assert!(matches!(&read[2][1].0, Verdict::Skipped { reason } if reason.contains("reference")));
    w.agree(&[0, 1, 2]);
}

/// Immediate post-removal silence: once a removal commit applies, `Group::open` immediately rejects messages sealed in
/// the prior epoch by the removed member (even though `PAST_EPOCHS = 1` keeps prior-epoch keys), while remaining active
/// members' prior-epoch messages still open cleanly.
#[test]
fn removed_member_is_silenced_immediately_while_active_members_past_epoch_still_opens() {
    let mut w = World::new(&["A", "B", "C"]);
    w.found(0, &[1, 2]);
    let from_c = w.m[2].send("before removal");
    let from_b = w.m[1].send("in flight from active B");
    let (c_idx, c_key) = (w.m[0].index_of_key(w.m[2].session.key()), w.m[2].session.key().to_vec());
    let carrier = w.m[0].carrier();
    let final_seqs = vec![(Bytes(c_key.clone()), 1)];
    let commit = w.m[0].commit(Change {
        carrier,
        remove: vec![c_idx],
        final_seqs: final_seqs.clone(),
        ..Change::default()
    });
    w.post(commit.entry);
    let read = w.read(&[0, 1, 2]);
    assert_eq!(
        read[0][0].0,
        Verdict::Commit {
            has_removals: true,
            self_removed: false,
            carrier_changed: false,
            removed_keys: vec![Bytes(c_key.clone())],
            final_seqs: final_seqs.clone(),
        }
    );
    assert_eq!(
        read[2][0].0,
        Verdict::Commit {
            has_removals: true,
            self_removed: true,
            carrier_changed: false,
            removed_keys: vec![Bytes(c_key.clone())],
            final_seqs: final_seqs.clone(),
        }
    );
    assert_eq!(applied(&read[0][0]).removed[0].key, c_key);
    assert_eq!(applied(&read[0][0]).final_seqs, final_seqs);
    assert!(!w.m[2].g().active());
    w.agree(&[0, 1]);

    // Removed member C is immediately rejected once e -> e+1 applied.
    let err = w.m[0].open(&from_c).unwrap_err().to_string();
    assert!(err.contains("no current membership"), "{err}");
    // Remaining active member B's in-flight epoch-e message still opens cleanly.
    let opened = w.m[0].open(&from_b).unwrap();
    assert_eq!(text(&opened), "in flight from active B");
}

#[test]
fn another_protocol_is_refused_at_join_and_load() {
    let mut w = World::new(&["A", "B"]);
    let a = &mut w.m[0];
    a.group = Some(Group::create(&a.provider, &a.session, &settings(), DEFAULT_CARRIER).unwrap());
    let mut future = w.m[0].g().settings();
    future.protocol = PROTOCOL + 1;
    let package = w.key_package(1);
    let reference = key_package_reference(&w.m[1].provider, &package).unwrap();
    let kp = key_package_in(&w.m[1].provider, &package).unwrap();
    let added = vec![Bytes(w.m[1].session.key().to_vec())];
    let a = &mut w.m[0];
    let group = a.group.as_mut().unwrap();
    let ended = group.memberships().to_vec();
    let carrier = group.carrier().to_owned();
    group.mls.set_aad(serde_json::to_vec(&Aad { invite: Some(invite()), carrier: carrier.clone(), added: added.clone(), ..Aad::default() }).unwrap());
    let bundle = group
        .mls
        .commit_builder()
        .propose_group_context_extensions(context_extensions(&future).unwrap())
        .unwrap()
        .propose_adds([kp])
        .add_proposal(Proposal::PreSharedKey(Box::new(PreSharedKeyProposal::new(bind(&a.provider, &ended, &added, &carrier).unwrap()))))
        .load_psks(a.provider.storage())
        .unwrap()
        .build(a.provider.rand(), a.provider.crypto(), &a.session.signer, |_| true)
        .unwrap()
        .stage_commit(&a.provider)
        .unwrap();
    let (commit, welcome, _) = bundle.into_messages();
    let entry = entry_of(&a.session.signer, commit.to_bytes().unwrap());
    let welcome = welcome.unwrap().to_bytes().unwrap();
    let sig = a.session.signer.sign(&welcome_signed(&entry, &serde_json::to_vec(&ended).unwrap(), &serde_json::to_vec(&added).unwrap(), &carrier, &welcome)).unwrap();
    let admission = Admission { welcome, memberships: ended, added, carrier, sig };
    group.mls.merge_pending_commit(&a.provider).unwrap();
    let id = group.id().to_vec();
    // Group::join rejects protocol != PROTOCOL.
    let error = Group::join(&w.m[1].provider, &entry, &admission, &reference, &group_of(&entry), DOMAIN, &key()).err().unwrap();
    assert!(error.to_string().contains(&format!("protocol {}", PROTOCOL + 1)), "{error}");
    // Group::load ALSO rejects persisted MLS groups whose protocol != PROTOCOL (e.g. v16 DBs).
    let load_err = Group::load(&w.m[0].provider, &id).err().expect("load must fail closed on wrong protocol");
    assert!(load_err.to_string().contains(&format!("protocol {}", PROTOCOL + 1)), "{load_err}");

    // Also test loading a persisted protocol-16 group fails closed explicitly.
    let v16 = Member::new(memory(), "V16");
    let v16_settings = Settings { protocol: 16, admins: vec![Bytes(v16.session.key().to_vec())], ..settings() };
    let cfg = MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .capabilities(capabilities())
        .with_group_context_extensions(context_extensions(&v16_settings).unwrap())
        .with_leaf_node_extensions(leaf_extensions(&v16.session.leaf).unwrap())
        .unwrap()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(PAST_EPOCHS)
        .lifetime(creator_lifetime())
        .build();
    let v16_id = crate::random::<16>();
    MlsGroup::new_with_group_id(&v16.provider, &v16.session.signer, &cfg, GroupId::from_slice(&v16_id), v16.session.with_key()).unwrap();
    let err = Group::load(&v16.provider, &v16_id).err().expect("v16 DB must fail closed").to_string();
    assert!(err.contains("protocol 16"), "{err}");
}

#[test]
fn state_survives_a_restart() {
    let dir = std::env::temp_dir().join(format!("lmk-core-restart-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut log = Vec::new();
    let mut a = Member::new(SqliteProvider::open(&dir.join("a.db")).unwrap(), "A");
    let b = Member::new(SqliteProvider::open(&dir.join("b.db")).unwrap(), "B");
    a.group = Some(Group::create(&a.provider, &a.session, &settings(), DEFAULT_CARRIER).unwrap());
    let kp = b.session.key_package(&b.provider).unwrap();
    let carrier = a.carrier();
    let commit = a.commit(Change { carrier, add: vec![kp.clone()], invite: Some(invite()), ..Change::default() });
    let inner = a.open_inner(&commit.entry);
    let admission = commit.admission.clone().unwrap();
    log.push(commit.entry);
    a.read(&log);
    let id = a.g().id().to_vec();
    let mut b = Member { pos: 1, ..b };
    b.join(&inner, &admission, 1, &kp);
    // B adds C, then restarts before reading a separately re-enveloped copy of its pending inner Entry.
    let mut c = Member::new(memory(), "C");
    let c_package = c.session.key_package(&c.provider).unwrap();
    let c_ref = key_package_reference(&c.provider, &c_package).unwrap();
    let carrier = b.carrier();
    let pending = b.commit(Change { carrier, add: vec![c_package.clone()], invite: Some(invite()), ..Change::default() });
    let pending_admission = pending.admission.clone().unwrap();
    let inner = a.open_inner(&pending.entry);
    let rewrapped = a.seal_inner(&inner);
    assert_ne!(rewrapped, pending.entry);
    log.push(rewrapped);
    drop(b);
    let provider = SqliteProvider::open(&dir.join("b.db")).unwrap();
    let session = Session::load(&provider).unwrap();
    let group = Group::load(&provider, &id).unwrap();
    assert_eq!(group.posted().unwrap(), pending.entry);
    assert_eq!(group.state.scratch.pending.as_ref().unwrap().posted.add_refs, vec![c_ref]);
    let mut b = Member { provider, session, group: Some(group), pos: 1, sent: Vec::new() };
    assert!(applied(&b.read(&log)[0]).own);
    a.read(&log);
    assert_eq!(a.g().epoch_authenticator(), b.g().epoch_authenticator());
    assert_eq!(a.g().added().last().unwrap().key_package_ref, c_ref);
    assert_eq!(b.g().added().last().unwrap().key_package_ref, c_ref);
    c.join(&inner, &pending_admission, log.len(), &c_package);
    assert_eq!(a.g().epoch_authenticator(), c.g().epoch_authenticator());
    let hi = b.send("after a restart");
    assert_eq!(text(&a.open(&hi).unwrap()), "after a restart");
    // Windows cannot delete a database that is still open.
    drop((a, b));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_payload_that_could_seal_over_the_limit_is_refused() {
    let mut w = World::new(&["A", "B"]);
    w.found(0, &[1]);
    let key = w.m[0].session.key().to_vec();
    let (id, joined, epoch) = (w.m[0].g().id().to_vec(), w.m[0].g().joined(&key).unwrap(), w.m[0].g().epoch());
    let sized = |len: usize| {
        let base = Header { payload: message(""), ..header_at(&w.m[0], &id, joined, epoch) }.encode().len();
        Header { payload: message(&"x".repeat(len - base)), ..header_at(&w.m[0], &id, joined, epoch) }.encode()
    };
    let (over, most) = (sized(MAX_MESSAGE - FRAMING + 1), sized(MAX_MESSAGE - FRAMING));
    let a = &mut w.m[0];
    let group = a.group.as_mut().unwrap();
    let error = group.seal(&a.provider, &a.session, &over).unwrap_err();
    assert_eq!(error.to_string(), format!("the message is {} bytes, over the 16 MiB members take", MAX_MESSAGE + 1));
    let sealed = group.seal(&a.provider, &a.session, &most).unwrap();
    assert!(sealed.len() <= MAX_MESSAGE);
}

/// Publish-once enforcement: `Group::seal` refuses sealing a plaintext whose `header.epoch != self.epoch()`, and
/// `Group::open` cryptographically rejects a ciphertext built past `Group::seal` whose `header.epoch != opened_epoch`.
#[test]
fn publish_once_rejects_resealing_and_mismatched_epoch_at_seal_and_open() {
    let mut w = World::new(&["A", "B"]);
    w.found(0, &[1]);
    let e = w.m[0].g().epoch();
    let hi = w.m[0].send("hi");
    let first = w.m[1].open(&hi).unwrap();
    assert_eq!(first.id, held::id(&first.plaintext));
    assert_eq!((text(&first), first.epoch, first.header.seq, first.header.epoch_seq, first.header.prior_epoch), ("hi", e, 1, 1, 0));

    // Advance epoch e -> e+1.
    let carrier = w.m[0].carrier();
    let commit = w.m[0].commit(Change { carrier, ..Change::default() });
    w.post(commit.entry);
    w.read(&[0, 1]);
    let next_epoch = w.m[0].g().epoch();
    assert_eq!(next_epoch, e + 1);

    // 1. Group::seal refuses resealing epoch-e plaintext into epoch e+1.
    let a = &mut w.m[0];
    let err = a.group.as_mut().unwrap().seal(&a.provider, &a.session, &first.plaintext).unwrap_err().to_string();
    assert!(err.contains("another epoch"), "{err}");

    // 2. Even if a malicious sender constructs an MLS ciphertext at epoch e+1 containing epoch-e plaintext
    //    (matching Claim.epoch = e+1 so `claim()` passes!), Group::open rejects `header.epoch != opened_epoch`.
    let gid = w.m[0].g().id().to_vec();
    let fake_claim = Claim {
        key: first.header.author.clone(),
        joined: first.header.joined,
        seq: first.header.seq,
        epoch_seq: first.header.epoch_seq,
        id: Bytes(first.id.to_vec()),
        epoch: next_epoch,
    };
    let a = &mut w.m[0];
    let g = a.group.as_mut().unwrap();
    g.mls.set_aad(serde_json::to_vec(&fake_claim).unwrap());
    let bytes = g.mls.create_message(&a.provider, &a.session.signer, &first.plaintext).unwrap().to_bytes().unwrap();
    let sig = a.session.sign(&[SEALING, &held::sealing(&gid, &fake_claim, &Sha256::digest(&bytes))].concat());
    let resealed = [bytes, sig].concat();
    let err = w.m[1].open(&resealed).unwrap_err().to_string();
    assert!(err.contains("sealed in another epoch"), "{err}");

    // 3. And if the sender puts `claim.epoch = e` into an MLS ciphertext framed at epoch e+1, BOTH
    //    `claim_unverified()` and `claim()` reject it BEFORE decryption or quota charging!
    let mismatch_claim = Claim { epoch: e, ..fake_claim };
    let a = &mut w.m[0];
    let g = a.group.as_mut().unwrap();
    g.mls.set_aad(serde_json::to_vec(&mismatch_claim).unwrap());
    let bytes = g.mls.create_message(&a.provider, &a.session.signer, &first.plaintext).unwrap().to_bytes().unwrap();
    let sig = a.session.sign(&[SEALING, &held::sealing(&gid, &mismatch_claim, &Sha256::digest(&bytes))].concat());
    let spoofed = [bytes, sig].concat();
    assert!(claim_unverified(&spoofed).unwrap_err().to_string().contains("claimed epoch"));
    assert!(claim(&gid, &spoofed).unwrap_err().to_string().contains("claimed epoch"));
    assert!(w.m[1].open(&spoofed).unwrap_err().to_string().contains("claimed epoch"));
}

/// What a sealing of a held message is checked against: `Group::seal` invariants, `claim_unverified`/`claim` bounds and
/// Ed25519 signature over `SEALING` v2, and once MLS opens it: sender key, claim equality, group id, and membership.
#[test]
fn held_headers_and_claims_are_checked() {
    let mut w = World::new(&["A", "B", "C"]);
    w.found(0, &[1, 2]);
    let id = w.m[0].group.as_ref().unwrap().id().to_vec();
    let joined = w.m[0].group.as_ref().unwrap().joined(w.m[0].session.key()).unwrap();
    let epoch = w.m[0].g().epoch();
    let plaintext = header_at(&w.m[0], &id, joined, epoch).encode();
    let base_claim = Claim {
        key: Bytes(w.m[0].session.key().to_vec()),
        joined,
        seq: 1,
        epoch_seq: 1,
        id: Bytes(held::id(&plaintext).to_vec()),
        epoch,
    };

    // Group::seal refuses wrong group, wrong author, wrong membership, and wrong epoch.
    {
        let b = &mut w.m[1];
        assert!(b.group.as_mut().unwrap().seal(&b.provider, &b.session, &plaintext).unwrap_err().to_string().contains("authored by another session"));
    }
    let wrong_group = header_at(&w.m[0], &[9; 16], joined, epoch).encode();
    let wrong_joined = header_at(&w.m[0], &id, joined + 1, epoch + 1).encode();
    {
        let a = &mut w.m[0];
        assert!(a.group.as_mut().unwrap().seal(&a.provider, &a.session, &wrong_group).unwrap_err().to_string().contains("of another group"));
        assert!(a.group.as_mut().unwrap().seal(&a.provider, &a.session, &wrong_joined).unwrap_err().to_string().contains("another membership"));
    }

    // Helper: member `by` creates MLS ciphertext over `pt` with AAD `c`, signed by A under `SEALING` v2.
    let signed_by_a = |w: &mut World, by: usize, c: &Claim, pt: &[u8]| {
        let m = &mut w.m[by];
        let g = m.group.as_mut().unwrap();
        g.mls.set_aad(serde_json::to_vec(c).unwrap());
        let bytes = g.mls.create_message(&m.provider, &m.session.signer, pt).unwrap().to_bytes().unwrap();
        let sig = w.m[0].session.sign(&[SEALING, &held::sealing(&id, c, &Sha256::digest(&bytes))].concat());
        [bytes, sig].concat()
    };

    // B seals A's plaintext with A's signature: MLS sender != author.
    let sealed = signed_by_a(&mut w, 1, &base_claim, &plaintext);
    assert!(w.m[2].open(&sealed).unwrap_err().to_string().contains("did not author"));

    // Claiming another seq than header's: claim() succeeds in the clear, open() catches mismatch.
    let wrong_seq_claim = Claim { seq: 2, ..base_claim.clone() };
    let sealed = signed_by_a(&mut w, 0, &wrong_seq_claim, &plaintext);
    let claimed = claim(&id, &sealed).unwrap();
    assert_eq!((claimed.seq, claimed.epoch_seq, claimed.epoch), (2, 1, epoch));
    assert!(claim(&[9; 16], &sealed).unwrap_err().to_string().contains("another group"));
    assert!(w.m[1].open(&sealed).unwrap_err().to_string().contains("claimed otherwise"));

    // Claiming another epoch_seq than header's is also caught by open().
    let wrong_ep_seq_claim = Claim { seq: 2, epoch_seq: 2, ..base_claim.clone() };
    let sealed = signed_by_a(&mut w, 0, &wrong_ep_seq_claim, &plaintext);
    assert!(w.m[1].open(&sealed).unwrap_err().to_string().contains("claimed otherwise"));

    // Malformed claims rejected by both claim_unverified() and claim().
    let bad_claims = [
        Claim { id: Bytes(vec![1; 31]), ..base_claim.clone() },
        Claim { key: Bytes(vec![1; 31]), ..base_claim.clone() },
        Claim { seq: 0, epoch_seq: 0, ..base_claim.clone() },
        Claim { seq: (i64::MAX as u64) + 1, ..base_claim.clone() },
        Claim { seq: 1, epoch_seq: 0, ..base_claim.clone() },
        Claim { seq: 1, epoch_seq: 2, ..base_claim.clone() },
        Claim { joined: epoch + 1, ..base_claim.clone() },
    ];
    for bad in bad_claims {
        let m = &mut w.m[0];
        let g = m.group.as_mut().unwrap();
        g.mls.set_aad(serde_json::to_vec(&bad).unwrap());
        let bytes = g.mls.create_message(&m.provider, &m.session.signer, &plaintext).unwrap().to_bytes().unwrap();
        let sig = m.session.sign(&[SEALING, &held::sealing(&id, &bad, &Sha256::digest(&bytes))].concat());
        let forged = [bytes, sig].concat();
        assert!(claim_unverified(&forged).is_err(), "{bad:?}");
        assert!(claim(&id, &forged).is_err(), "{bad:?}");
    }

    // Wrong signature rejected by claim().
    let hi = w.m[0].send("hi");
    let mut bad_sig = hi.clone();
    *bad_sig.last_mut().unwrap() ^= 1;
    assert!(claim_unverified(&bad_sig).is_ok());
    assert!(claim(&id, &bad_sig).unwrap_err().to_string().contains("did not sign"));

    // Valid send opens once and cannot be replayed.
    assert_eq!(text(&w.m[1].open(&hi).unwrap()), "hi");
    assert!(w.m[1].open(&hi).is_err(), "opened before");
}

/// `Aad.carrier` and `Aad.final_seqs` rules bind every commit; `carrier_changed` fires on both `Settings.carrier`
/// changes and resolved URL changes under `Directory`.
#[test]
fn aad_carrier_and_final_seqs_validation() {
    let mut w = World::new(&["A", "B", "C", "D"]);
    w.found(0, &[1, 2]);
    let b_key = Bytes(w.m[1].session.key().to_vec());
    let c_key = Bytes(w.m[2].session.key().to_vec());
    let b_idx = w.m[0].index_of_key(&b_key.0);
    let c_idx = w.m[0].index_of_key(&c_key.0);

    // 1. Empty or invalid `Aad.carrier` is refused by commit() and skipped past rules.
    assert!(refused(&mut w.m[0], Change::default()).contains("empty"));
    assert!(refused(&mut w.m[0], Change { carrier: "https://127.0.0.1".into(), ..Change::default() }).contains("canonical"));
    w.refused_past_rules(0, Aad { carrier: "https://box.local".into(), ..Aad::default() }, |b| b, &[1, 2], "reserved suffix");
    w.read(&[0]);

    // 2. Under Directory, changing `Aad.carrier` to a new valid URL sets `carrier_changed = true` and updates `group.carrier()`.
    let new_url = "https://sf-next.example".to_owned();
    let commit = w.m[0].commit(Change { carrier: new_url.clone(), ..Change::default() });
    w.post(commit.entry);
    let read = w.read(&[0, 1, 2]);
    for r in &read {
        assert_eq!(
            r[0].0,
            Verdict::Commit {
                has_removals: false,
                self_removed: false,
                carrier_changed: true,
                removed_keys: vec![],
                final_seqs: vec![],
            }
        );
        assert_eq!(applied(&r[0]).carrier, new_url);
    }
    assert_eq!(w.m[0].carrier(), new_url);
    w.agree(&[0, 1, 2]);

    // 3. `final_seqs` validation: non-empty without removals, non-removed key, unsorted, duplicate, and > i64::MAX rejected.
    let err = refused(&mut w.m[0], Change { carrier: new_url.clone(), final_seqs: vec![(b_key.clone(), 5)], ..Change::default() });
    assert!(err.contains("does not remove"), "{err}");
    let err = refused(&mut w.m[0], Change { carrier: new_url.clone(), remove: vec![b_idx], final_seqs: vec![(c_key.clone(), 1)], ..Change::default() });
    assert!(err.contains("does not remove"), "{err}");
    let err = refused(&mut w.m[0], Change { carrier: new_url.clone(), remove: vec![b_idx], final_seqs: vec![(b_key.clone(), (i64::MAX as u64) + 1)], ..Change::default() });
    assert!(err.contains("out-of-range"), "{err}");
    let mut pair = vec![(b_key.clone(), 1), (c_key.clone(), 2)];
    pair.sort_by(|x, y| x.0.cmp(&y.0));
    let reversed = vec![pair[1].clone(), pair[0].clone()];
    let err = refused(&mut w.m[0], Change { carrier: new_url.clone(), remove: vec![b_idx, c_idx], final_seqs: reversed.clone(), ..Change::default() });
    assert!(err.contains("once, in order"), "{err}");
    let dup = vec![(b_key.clone(), 1), (b_key.clone(), 2)];
    let err = refused(&mut w.m[0], Change { carrier: new_url.clone(), remove: vec![b_idx], final_seqs: dup, ..Change::default() });
    assert!(err.contains("once, in order"), "{err}");

    // Same invalid `final_seqs` built past rules are skipped by peers.
    w.refused_past_rules(
        0,
        Aad { carrier: new_url.clone(), final_seqs: vec![(b_key.clone(), 1)], ..Aad::default() },
        |b| b,
        &[1, 2],
        "does not remove",
    );
    w.read(&[0]);

    // Valid sorted `final_seqs` on multi-removal succeeds and propagates through Verdict and Applied.
    let commit = w.m[0].commit(Change {
        carrier: new_url.clone(),
        remove: vec![b_idx, c_idx],
        final_seqs: pair.clone(),
        ..Change::default()
    });
    w.post(commit.entry);
    let read = w.read(&[0, 1, 2]);
    let expected_removed: Vec<Bytes> = pair.iter().map(|(k, _)| k.clone()).collect();
    assert_eq!(
        read[0][0].0,
        Verdict::Commit {
            has_removals: true,
            self_removed: false,
            carrier_changed: false,
            removed_keys: expected_removed,
            final_seqs: pair.clone(),
        }
    );
    assert_eq!(applied(&read[0][0]).final_seqs, pair);
    assert!(!w.m[1].g().active() && !w.m[2].g().active());
    assert_eq!(w.m[0].memberships().len(), 1);
}

/// An Add binds `(ending_memberships, aad.added, aad.carrier)` via `MEMBERS_PSK`: every member skips an Add that binds
/// none, or binds different memberships, added keys, or a different carrier URL.
#[test]
fn members_skip_an_add_that_binds_wrong_memberships_or_carrier() {
    let mut w = World::new(&["A", "B", "C"]);
    w.found(0, &[1]);
    let package = key_package_in(&w.m[2].provider, &w.key_package(2)).unwrap();
    let added = vec![Bytes(w.m[2].session.key().to_vec())];
    let invited = Aad { invite: Some(invite()), carrier: DEFAULT_CARRIER.into(), added: added.clone(), ..Aad::default() };

    // Missing MEMBERS_PSK.
    w.refused_past_rules(0, invited.clone(), |b| b.propose_adds([package.clone()]), &[1], "does not bind");

    // Wrong memberships bound in MEMBERS_PSK.
    let mut other_m = w.m[0].memberships();
    other_m[0].joined += 1;
    let psk = Proposal::PreSharedKey(Box::new(PreSharedKeyProposal::new(bind(&w.m[0].provider, &other_m, &added, DEFAULT_CARRIER).unwrap())));
    w.refused_past_rules(0, invited.clone(), |b| b.propose_adds([package.clone()]).add_proposal(psk), &[1], "confirmation tag");

    // Wrong added keys bound in MEMBERS_PSK (different from aad.added).
    let good_m = w.m[0].memberships();
    let wrong_added = vec![Bytes(vec![0xaa; 32])];
    let psk = Proposal::PreSharedKey(Box::new(PreSharedKeyProposal::new(bind(&w.m[0].provider, &good_m, &wrong_added, DEFAULT_CARRIER).unwrap())));
    w.refused_past_rules(0, invited.clone(), |b| b.propose_adds([package.clone()]).add_proposal(psk), &[1], "confirmation tag");

    // Wrong carrier bound in MEMBERS_PSK (different from aad.carrier).
    let psk = Proposal::PreSharedKey(Box::new(PreSharedKeyProposal::new(bind(&w.m[0].provider, &good_m, &added, "https://other.example").unwrap())));
    w.refused_past_rules(0, invited, |b| b.propose_adds([package]).add_proposal(psk), &[1], "confirmation tag");

    w.read(&[0]);
    w.agree(&[0, 1]);
}

/// A joiner starts at the commit's memberships & carrier, and validates signatures, `MEMBERS_PSK` binding,
/// strictly unique sorted keys, key lengths, `joined < epoch`, `committer ∈ ended`, `own_key ∉ ended`, surviving tree
/// members, and carrier consistency.
#[test]
fn a_joiner_starts_at_the_commits_memberships_and_carrier() {
    let mut w = World::new(&["A", "B", "C", "D"]);
    w.found(0, &[1]);
    let c_key = w.m[2].session.key().to_vec();
    let next = w.m[0].g().epoch() + 1;
    let kp_c = w.key_package(2);
    let new_carrier = "https://sf-join.example".to_owned();
    let commit = w.m[0].commit(Change {
        carrier: new_carrier.clone(),
        add: vec![kp_c.clone()],
        invite: Some(invite()),
        ..Change::default()
    });
    let inner = w.m[0].open_inner(&commit.entry);
    let admission = commit.admission.clone().unwrap();
    let pos = w.post(commit.entry);
    w.read(&[0, 1]);
    let mut expected = admission.memberships.clone();
    expected.push(Membership { key: Bytes(c_key), joined: next });
    expected.sort();

    let Entry { commit: bytes, .. } = Entry::parse(&inner).unwrap();
    let before = w.m[2].provider.rows();
    let forged = entry_of(&stranger(), bytes.clone());
    assert!(join_error(&w.m[2], &forged, &admission, &kp_c).contains("did not sign"));
    assert_eq!(w.m[2].provider.rows(), before);
    let by_another_member = entry_of(&w.m[1].session.signer, bytes);
    assert!(join_error(&w.m[2], &by_another_member, &admission, &kp_c).contains("did not sign"));
    assert_eq!(w.m[2].provider.rows(), before);

    // Wrong welcome signature.
    let bad_sig_adm = Admission {
        sig: stranger().sign(&welcome_signed(&inner, &serde_json::to_vec(&admission.memberships).unwrap(), &serde_json::to_vec(&admission.added).unwrap(), &admission.carrier, &admission.welcome)).unwrap(),
        ..admission.clone()
    };
    assert!(join_error(&w.m[2], &inner, &bad_sig_adm, &kp_c).contains("a Welcome its sender did not sign"));
    assert_eq!(w.m[2].provider.rows(), before);

    // Tampered carrier, added, or memberships fail MEMBERS_PSK decryption.
    let mut bad_carrier = admission.clone();
    bad_carrier.carrier = "https://other.example".into();
    bad_carrier.sig = w.m[0].session.signer.sign(&welcome_signed(&inner, &serde_json::to_vec(&bad_carrier.memberships).unwrap(), &serde_json::to_vec(&bad_carrier.added).unwrap(), &bad_carrier.carrier, &bad_carrier.welcome)).unwrap();
    assert!(join_error(&w.m[2], &inner, &bad_carrier, &kp_c).contains("Decryption failed"));
    assert_eq!(w.m[2].provider.rows(), before);

    let mut bad_added = admission.clone();
    bad_added.added.push(Bytes(vec![0xbb; 32]));
    bad_added.added.sort();
    bad_added.sig = w.m[0].session.signer.sign(&welcome_signed(&inner, &serde_json::to_vec(&bad_added.memberships).unwrap(), &serde_json::to_vec(&bad_added.added).unwrap(), &bad_added.carrier, &bad_added.welcome)).unwrap();
    assert!(join_error(&w.m[2], &inner, &bad_added, &kp_c).contains("Decryption failed"));
    assert_eq!(w.m[2].provider.rows(), before);

    // Invalid carrier syntax fails immediately before touching storage.
    let invalid_carrier = Admission { carrier: "https://box.local".into(), ..admission.clone() };
    assert!(join_error(&w.m[2], &inner, &invalid_carrier, &kp_c).contains("reserved suffix"));
    assert_eq!(w.m[2].provider.rows(), before);

    // Tampered memberships fail MEMBERS_PSK decryption.
    let mut tampered = admission.memberships.clone();
    tampered[0].joined += 1;
    let tampered_sig = w.m[0].session.signer.sign(&welcome_signed(&inner, &serde_json::to_vec(&tampered).unwrap(), &serde_json::to_vec(&admission.added).unwrap(), &admission.carrier, &admission.welcome)).unwrap();
    assert!(join_error(&w.m[2], &inner, &Admission { memberships: tampered, sig: tampered_sig, ..admission.clone() }, &kp_c).contains("Decryption failed"));
    assert_eq!(w.m[2].provider.rows(), before);

    // Valid join succeeds and agrees on epoch, authenticator, carrier, and memberships.
    w.m[2].join(&inner, &admission, pos, &kp_c);
    assert_eq!(w.m[2].memberships(), expected);
    assert_eq!(w.m[2].carrier(), new_carrier);
    w.agree(&[0, 1, 2]);
}

/// A commit that removes a member and adds a KeyPackage with its key is refused by its builder's rules.
#[test]
fn a_removed_key_cannot_be_added_back_in_the_same_commit() {
    let mut w = World::new(&["A", "B", "C"]);
    w.found(0, &[1, 2]);
    let package = w.m[1].session.key_package(&w.m[1].provider).unwrap();
    let b = w.m[0].index_of_key(w.m[1].session.key());
    let carrier = w.m[0].carrier();
    let error = refused(&mut w.m[0], Change { carrier, add: vec![package], invite: Some(invite()), remove: vec![b], ..Change::default() });
    assert!(error.contains("adds a key it removes"), "{error}");
    assert!(w.m[0].g().posted().is_none());
}

/// An Add must name the invite it came in by, and an invite must come with an Add: `rules` refuses either alone.
#[test]
fn an_add_and_its_invite_come_together() {
    let mut w = World::new(&["A", "B", "C"]);
    w.found(0, &[1]);
    let package = w.m[2].session.key_package(&w.m[2].provider).unwrap();
    let carrier = w.m[0].carrier();
    let error = refused(&mut w.m[0], Change { carrier: carrier.clone(), add: vec![package], ..Change::default() });
    assert!(error.contains("an Add that names no invite"), "{error}");
    let error = refused(&mut w.m[0], Change { carrier, invite: Some(invite()), ..Change::default() });
    assert!(error.contains("an invite with no Add"), "{error}");
    assert!(w.m[0].g().posted().is_none());
    w.agree(&[0, 1]);
}

/// An Add uses an invite only by what its secret gives: B's Add naming A's invite by another secret leaves it unused, and
/// an Add by its secret uses it, for every member.
#[test]
fn an_add_uses_an_invite_only_by_its_secret() {
    let mut w = World::new(&["A", "B", "C", "D"]);
    w.found(0, &[1]);
    let by = Bytes(w.m[0].session.key().to_vec());
    let hash = Invited::new(by.clone(), 0, &[3; 16]).hash(w.m[0].g().id());
    for (joiner, secret, used) in [(2, [4; 16], false), (3, [3; 16], true)] {
        let package = w.key_package(joiner);
        let carrier = w.m[1].carrier();
        let commit = w.m[1].commit(Change { carrier, add: vec![package], invite: Some(Invited::new(by.clone(), 0, &secret)), ..Change::default() });
        w.post(commit.entry);
        w.read(&[0, 1]);
        w.agree(&[0, 1]);
        assert_eq!([w.m[0].g().used(&hash.0), w.m[1].g().used(&hash.0)], [used; 2]);
    }
}

/// An Add shows the members of its epoch, whether it wins the epoch or loses, only what its invite's secret gives, from
/// which they derive the invite's hash: never the secret, with which a joiner asks.
#[test]
fn an_add_shows_no_secret_of_its_invite() {
    let mut w = World::new(&["A", "B", "C"]);
    w.found(0, &[1]);
    let secret = Bytes(vec![3; 16]);
    let invite = Invited::new(Bytes(w.m[0].session.key().to_vec()), 0, &secret.0);
    let package = w.key_package(2);
    let carrier = w.m[1].carrier();
    let commit = w.m[1].commit(Change { carrier, add: vec![package], invite: Some(invite), ..Change::default() });
    let entry = w.m[0].open_inner(&commit.entry);
    let MlsMessageBodyIn::PrivateMessage(message) = parse::<MlsMessageIn>(&Entry::parse(&entry).unwrap().commit).unwrap().extract() else { panic!() };
    let shown = String::from_utf8(message.aad().to_vec()).unwrap();
    assert!(!shown.contains(&serde_json::to_string(&secret).unwrap()), "{shown}");
}

/// A member's credential names its leaf's key, as a held message's sender is known by it: a KeyPackage whose credential
/// names another key is not added, and a commit whose update path does is refused by its members and by a joiner it adds.
#[test]
fn a_credential_that_names_another_key_is_refused() {
    let mut w = World::new(&["M", "B", "C"]);
    w.found(0, &[1]);
    let forger = stranger();
    let b = &w.m[1];
    let naming_b = |key: &[u8]| CredentialWithKey { credential: BasicCredential::new(b.session.key().to_vec()).into(), signature_key: key.into() };
    let package = KeyPackage::builder()
        .leaf_node_capabilities(capabilities())
        .leaf_node_extensions(leaf_extensions(&leaf()).unwrap())
        .key_package_lifetime(Lifetime::init(0, u64::MAX))
        .build(CIPHERSUITE, &b.provider, &forger, naming_b(forger.public()))
        .unwrap();
    let package = MlsMessageOut::from(package.key_package().clone()).to_bytes().unwrap();
    let forged = naming_b(w.m[0].session.key());
    let carrier = w.m[0].carrier();
    let error = refused(&mut w.m[0], Change { carrier: carrier.clone(), add: vec![package], invite: Some(invite()), ..Change::default() });
    assert!(error.contains("a credential that names another key"), "{error}");

    // Built as `Group::commit` builds it but past `rules`, as a forger's client would.
    let package = w.key_package(2);
    let ended = w.m[0].memberships();
    let added = vec![Bytes(w.m[2].session.key().to_vec())];
    let m = &mut w.m[0];
    let g = m.group.as_mut().unwrap();
    g.mls.set_aad(serde_json::to_vec(&Aad { invite: Some(invite()), carrier: carrier.clone(), added: added.clone(), ..Aad::default() }).unwrap());
    let bundle = g
        .mls
        .commit_builder()
        .force_self_update(true)
        .leaf_node_parameters(LeafNodeParameters::builder().with_credential_with_key(forged).build())
        .propose_adds(vec![key_package_in(&m.provider, &package).unwrap()])
        .add_proposal(Proposal::PreSharedKey(Box::new(PreSharedKeyProposal::new(bind(&m.provider, &ended, &added, &carrier).unwrap()))));
    let bundle = bundle.load_psks(m.provider.storage()).unwrap().build(m.provider.rand(), m.provider.crypto(), &m.session.signer, |_| true).unwrap();
    let (commit, welcome, _) = bundle.stage_commit(&m.provider).unwrap().into_messages();
    let entry = entry_of(&m.session.signer, commit.to_bytes().unwrap());
    let welcome = welcome.unwrap().to_bytes().unwrap();
    let admission = Admission {
        sig: m.session.signer.sign(&welcome_signed(&entry, &serde_json::to_vec(&ended).unwrap(), &serde_json::to_vec(&added).unwrap(), &carrier, &welcome)).unwrap(),
        welcome,
        memberships: ended,
        added,
        carrier,
    };
    assert!(join_error(&w.m[2], &entry, &admission, &package).contains("a member whose credential names another key"));
    let m = &w.m[0];
    let wire = m.group.as_ref().unwrap().seal_entry(&m.provider, &entry).unwrap();
    w.post(wire);
    let read = w.read(&[1]);
    assert!(matches!(&read[0][0].0, Verdict::Skipped { reason, .. } if reason.contains("a credential that names another key")), "{:?}", read[0][0].0);
}

/// Every leaf a commit brings, by an Add or an update, has a valid device certificate of its session if it names one,
/// and no two active members share a session signature key once the commit applies: any other is refused by the
/// commit's builder, an Add's as its joiner asks too, and skipped by every member.
#[test]
fn a_commit_bringing_an_unproven_leaf_or_duplicate_session_key_is_refused() {
    let mut w = World::new(&["A", "B", "C", "D"]);
    w.found(0, &[1, 2]);
    let c_key = w.m[2].session.key().to_vec();
    let bad_device = Leaf { device: Some(Device::sign(&device(0), &c_key)) };
    let carrier = w.m[1].carrier();

    // Update path bringing a device cert for another session is refused.
    let error = refused(&mut w.m[1], Change { carrier: carrier.clone(), leaf: Some(bad_device.clone()), ..Change::default() });
    assert!(error.contains("device did not certify"), "{error}");
    let update = LeafNodeParameters::builder().with_extensions(leaf_extensions(&bad_device).unwrap()).build();
    w.refused_past_rules(1, Aad { carrier: carrier.clone(), ..Aad::default() }, |b| b.leaf_node_parameters(update), &[0, 2], "device did not certify");
    w.read(&[1]);

    // Add bringing a device cert for another session is refused.
    let d = &mut w.m[3];
    d.session.set_leaf(&d.provider, bad_device).unwrap();
    let package = w.key_package(3);
    assert!(key_package_leaf(&w.m[0].provider, &package).unwrap_err().to_string().contains("device did not certify"));
    let error = refused(&mut w.m[0], Change { carrier: carrier.clone(), add: vec![package.clone()], invite: Some(invite()), ..Change::default() });
    assert!(error.contains("device did not certify"), "{error}");
    let add = key_package_in(&w.m[0].provider, &package).unwrap();
    w.refused_past_rules(0, Aad { invite: Some(invite()), carrier: carrier.clone(), ..Aad::default() }, |b| b.propose_adds([add]), &[1, 2], "device did not certify");
    w.read(&[0]);

    // Adding an already-present member (duplicate MLS session signature key) is refused (enforced by both OpenMLS and rules).
    let dup_kp = w.key_package(2);
    let error = refused(&mut w.m[0], Change { carrier: carrier.clone(), add: vec![dup_kp], invite: Some(invite()), ..Change::default() });
    assert!(error.to_lowercase().contains("duplicate") || error.contains("share one session key"), "{error}");

    // Adding two KeyPackages for the same new session in one commit is also refused.
    w.m[3].on(Some(&device(0)));
    let d_kp1 = w.key_package(3);
    let d_kp2 = w.key_package(3);
    let error = refused(&mut w.m[0], Change { carrier, add: vec![d_kp1, d_kp2], invite: Some(invite()), ..Change::default() });
    assert!(error.to_lowercase().contains("duplicate") || error.contains("share one session key"), "{error}");
    w.agree(&[0, 1, 2]);
}

/// A joiner refuses a group with a leaf that is not proven, or with invalid `Settings.carrier` / `Settings.carry`
/// built past `rules()`.
#[test]
fn a_joiner_refuses_a_group_with_an_unproven_leaf_or_invalid_settings() {
    let mut w = World::new(&["A", "B"]);
    let b_key = w.m[1].session.key().to_vec();
    let a = &mut w.m[0];
    let bad = Leaf { device: Some(Device::sign(&device(0), &b_key)) };
    a.session.set_leaf(&a.provider, bad.clone()).unwrap();
    // Group::create itself refuses an uncertified creator leaf (F46).
    assert!(Group::create(&a.provider, &a.session, &settings(), DEFAULT_CARRIER).is_err());
    // Even if a malicious creator builds the group past Group::create, the joiner still refuses it.
    let s = Settings { admins: vec![Bytes(a.session.key().to_vec())], ..settings() };
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .capabilities(capabilities())
        .with_group_context_extensions(context_extensions(&s).unwrap())
        .with_leaf_node_extensions(leaf_extensions(&bad).unwrap())
        .unwrap()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(PAST_EPOCHS)
        .lifetime(creator_lifetime())
        .build();
    let id = GroupId::from_slice(&crate::random::<16>());
    let mls = MlsGroup::new_with_group_id(&a.provider, &a.session.signer, &config, id, a.session.with_key()).unwrap();
    let memberships = vec![Membership { key: Bytes(a.session.key().to_vec()), joined: 0 }];
    a.group = Some(Group { state: State { memberships, carrier: DEFAULT_CARRIER.into(), ..State::default() }, mls });
    a.group.as_ref().unwrap().save(&a.provider).unwrap();
    let package = w.key_package(1);
    let commit = w.m[0].commit(Change { carrier: DEFAULT_CARRIER.into(), add: vec![package.clone()], invite: Some(invite()), ..Change::default() });
    let (inner, admission) = (w.m[0].open_inner(&commit.entry), commit.admission.unwrap());
    assert!(join_error(&w.m[1], &inner, &admission, &package).contains("device did not certify"));

    // A Welcome built past `rules()` with an invalid carrier, Mailbox URL mismatch, or invalid carry is refused by the joiner.
    for (bad_settings, expected) in [
        (Settings { carrier: None, ..settings() }, "must set a carrier"),
        (Settings { carry: 0, ..settings() }, "settings carry 0"),
        (
            Settings { carrier: Some(Carrier::Mailbox { url: "https://other-mb.example".into(), rest: Default::default() }), ..settings() },
            "does not match Mailbox settings",
        ),
    ] {
        let mut w = World::new(&["A", "B"]);
        let a = &mut w.m[0];
        a.group = Some(Group::create(&a.provider, &a.session, &settings(), DEFAULT_CARRIER).unwrap());
        let pkg_b = w.key_package(1);
        let ended = w.m[0].memberships();
        let added = vec![Bytes(w.m[1].session.key().to_vec())];
        let carrier = w.m[0].carrier();
        let m = &mut w.m[0];
        let g = m.group.as_mut().unwrap();
        let mut mutated = g.settings();
        mutated.carrier = bad_settings.carrier;
        mutated.carry = bad_settings.carry;
        g.mls.set_aad(serde_json::to_vec(&Aad { invite: Some(invite()), carrier: carrier.clone(), added: added.clone(), ..Aad::default() }).unwrap());
        let psk = bind(&m.provider, &ended, &added, &carrier).unwrap();
        let bundle = g.mls.commit_builder()
            .propose_adds(vec![key_package_in(&m.provider, &pkg_b).unwrap()])
            .propose_group_context_extensions(context_extensions(&mutated).unwrap()).unwrap()
            .add_proposal(Proposal::PreSharedKey(Box::new(PreSharedKeyProposal::new(psk))))
            .load_psks(m.provider.storage()).unwrap()
            .build(m.provider.rand(), m.provider.crypto(), &m.session.signer, |_| true).unwrap();
        let (commit, welcome, _) = bundle.stage_commit(&m.provider).unwrap().into_messages();
        let entry = entry_of(&m.session.signer, commit.to_bytes().unwrap());
        let welcome = welcome.unwrap().to_bytes().unwrap();
        let admission = Admission {
            sig: m.session.signer.sign(&welcome_signed(&entry, &serde_json::to_vec(&ended).unwrap(), &serde_json::to_vec(&added).unwrap(), &carrier, &welcome)).unwrap(),
            welcome,
            memberships: ended,
            added,
            carrier,
        };
        let err = join_error(&w.m[1], &entry, &admission, &pkg_b);
        assert!(err.contains(expected), "{err}");
    }
}

/// A KeyPackage must carry the unbounded lifetime `Session::key_package` gives: none with a bounded lifetime is taken in,
/// and an Add of one built past `Group::commit` is skipped by every member while it is valid, as it would be once expired.
#[test]
fn a_key_package_with_a_bounded_lifetime_is_refused() {
    let mut w = World::new(&["A", "B", "C", "D"]);
    w.found(0, &[1]);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    for (joiner, lifetime) in [(2, Lifetime::init(0, now + 300)), (3, Lifetime::init(1, u64::MAX))] {
        let m = &w.m[joiner];
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(capabilities())
            .leaf_node_extensions(leaf_extensions(&m.session.leaf).unwrap())
            .key_package_lifetime(lifetime)
            .build(CIPHERSUITE, &m.provider, &m.session.signer, m.session.with_key())
            .unwrap();
        let bytes = MlsMessageOut::from(bundle.key_package().clone()).to_bytes().unwrap();
        let error = key_package_leaf(&w.m[0].provider, &bytes).unwrap_err().to_string();
        assert!(error.contains("bounded lifetime"), "{error}");
        let carrier = w.m[0].carrier();
        let error = refused(&mut w.m[0], Change { carrier: carrier.clone(), add: vec![bytes], invite: Some(invite()), ..Change::default() });
        assert!(error.contains("bounded lifetime"), "{error}");
        w.refused_past_rules(0, Aad { invite: Some(invite()), carrier, ..Aad::default() }, |b| b.propose_adds([bundle.key_package().clone()]), &[1], "bounded lifetime");
        w.read(&[0]);
        w.agree(&[0, 1]);
    }
}

/// An Add's committer keeps its Welcome, with which the joiner joins; another member keeps none.
#[test]
fn the_committer_keeps_the_welcome_of_its_add() {
    let mut w = World::new(&["A", "B", "C"]);
    w.found(0, &[1]);
    let package = w.key_package(2);
    let carrier = w.m[0].carrier();
    let commit = w.m[0].commit(Change { carrier, add: vec![package.clone()], invite: Some(invite()), ..Change::default() });
    let inner = w.m[0].open_inner(&commit.entry);
    let pos = w.post(commit.entry);
    let read = w.read(&[0, 1]);
    let admission = applied(&read[0][0]).admission.clone().expect("the committer keeps the Welcome");
    assert!(applied(&read[1][0]).admission.is_none(), "another member keeps none");
    w.m[2].join(&inner, &admission, pos, &package);
    w.agree(&[0, 1, 2]);
}

/// Opens one receiver's messages from one sender in one epoch: `n` held messages, the first `n` of the sender's.
fn sealed_batch(n: usize) -> (World, Vec<Vec<u8>>) {
    let mut w = World::new(&["A", "B"]);
    w.found(0, &[1]);
    let batch = (1..=n).map(|i| w.m[0].send(&format!("n{i}"))).collect();
    (w, batch)
}

/// openmls keeps a sender's keys for the last 1,000 generations: a message 1,000 behind the newest opened is lost to the
/// receiver, one 999 behind is not.
#[test]
fn a_held_message_1000_generations_behind_is_lost() {
    let (mut w, batch) = sealed_batch(1_001);
    for (i, bytes) in batch.iter().enumerate().skip(1) {
        assert_eq!(text(&w.m[1].open(bytes).unwrap()), format!("n{}", i + 1));
    }
    assert!(w.m[1].open(&batch[0]).is_err());
}

#[test]
fn a_held_message_999_generations_behind_still_opens() {
    let (mut w, batch) = sealed_batch(1_000);
    for bytes in &batch[1..] {
        w.m[1].open(bytes).unwrap();
    }
    assert_eq!(text(&w.m[1].open(&batch[0]).unwrap()), "n1");
}

#[test]
fn held_messages_open_in_ascending_order_past_the_window() {
    let (mut w, batch) = sealed_batch(5_000);
    for (i, bytes) in batch.iter().enumerate() {
        assert_eq!(text(&w.m[1].open(bytes).unwrap()), format!("n{}", i + 1));
    }
}

/// A forgotten group leaves no key of its epochs in the database: openmls drops each epoch's key pairs as the next merges,
/// except those of the epoch a removing commit ends.
#[test]
fn a_forgotten_group_leaves_no_epoch_keys() {
    let dir = std::env::temp_dir().join(format!("lmk-core-forget-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (path, other) = (dir.join("a.db"), dir.join("b.db"));
    let mut a = Member::new(SqliteProvider::open(&path).unwrap(), "A");
    let b = Member::new(SqliteProvider::open(&other).unwrap(), "B");
    a.group = Some(Group::create(&a.provider, &a.session, &settings(), DEFAULT_CARRIER).unwrap());
    let kp = b.session.key_package(&b.provider).unwrap();
    let carrier = a.carrier();
    let commit = a.commit(Change { carrier: carrier.clone(), add: vec![kp.clone()], invite: Some(invite()), ..Change::default() });
    let inner = a.open_inner(&commit.entry);
    let admission = commit.admission.clone().unwrap();
    let mut log = vec![commit.entry];
    a.read(&log);
    let mut b = Member { pos: 1, ..b };
    b.join(&inner, &admission, 1, &kp);
    for _ in 0..3 {
        log.push(a.commit(Change { carrier: carrier.clone(), ..Change::default() }).entry);
        a.read(&log);
        b.read(&log);
    }
    let keys = |path: &Path| -> i64 {
        rusqlite::Connection::open(path).unwrap().query_row("SELECT COUNT(*) FROM openmls_epoch_keys_pairs", [], |r| r.get(0)).unwrap()
    };
    assert_eq!(a.g().epoch(), 4);
    assert!(keys(&path) > 0, "the current epoch's keys are stored");
    assert!(keys(&other) > 0, "the joiner's current epoch's keys are stored");
    let remove = a.index_of_key(b.session.key());
    let b_key = Bytes(b.session.key().to_vec());
    log.push(a.commit(Change { carrier, remove: vec![remove], final_seqs: vec![(b_key, 0)], ..Change::default() }).entry);
    a.read(&log);
    b.read(&log);
    assert!(!b.g().active(), "B is removed");
    assert!(keys(&other) > 0, "openmls keeps the key pairs of the epoch the removing commit ends");
    a.group.take().unwrap().delete(&a.provider).unwrap();
    b.group.take().unwrap().delete(&b.provider).unwrap();
    assert_eq!((keys(&path), keys(&other)), (0, 0), "no epoch's keys stay, of the committer's or the removed joiner's");
    drop((a, b));
    std::fs::remove_dir_all(dir).unwrap();
}

#[path = "group_epoch_tests.rs"]
mod epoch;

/// An Add alone carries no update path, so the joiner's own update merges it into the tree; an update carries one.
#[test]
fn only_an_add_alone_goes_without_an_update_path() {
    let mut w = World::new(&["A", "B", "C"]);
    w.found(0, &[1]);
    let package = w.key_package(2);
    let carrier = w.m[0].carrier();
    let add = w.m[0].commit(Change { carrier: carrier.clone(), add: vec![package.clone()], invite: Some(invite()), ..Change::default() });
    let (admission, inner) = (add.admission.clone().unwrap(), w.m[0].open_inner(&add.entry));
    let pos = w.post(add.entry);
    let read = w.read(&[0, 1]);
    assert!(!applied(&read[0][0]).updated && !applied(&read[1][0]).updated);
    w.m[2].join(&inner, &admission, pos, &package);
    let update = w.m[2].commit(Change { carrier, ..Change::default() });
    w.post(update.entry);
    let read = w.read(&[0, 1, 2]);
    assert!(read.iter().all(|reader| applied(&reader[0]).updated));
    w.agree(&[0, 1, 2]);
}

impl World {
    /// `by` adds `joiner`, which joins; `readers` read the commit.
    fn add(&mut self, by: usize, joiner: usize, readers: &[usize]) {
        let package = self.key_package(joiner);
        let carrier = self.m[by].carrier();
        let commit = self.m[by].commit(Change { carrier, add: vec![package.clone()], invite: Some(invite()), ..Change::default() });
        let (inner, admission) = (self.m[by].open_inner(&commit.entry), commit.admission.clone().unwrap());
        let pos = self.post(commit.entry);
        self.read(readers);
        self.m[joiner].join(&inner, &admission, pos, &package);
    }

    /// `by` commits the group's settings as `edit` changes them; `readers` read the commit.
    fn settle(&mut self, by: usize, edit: impl FnOnce(&mut Settings), readers: &[usize]) {
        let mut settings = self.m[by].g().settings();
        edit(&mut settings);
        let carrier = match &settings.carrier {
            Some(Carrier::Mailbox { url, .. }) => url.clone(),
            _ => self.m[by].carrier(),
        };
        let commit = self.m[by].commit(Change { carrier, settings: Some(settings), ..Change::default() });
        self.post(commit.entry);
        self.read(readers);
    }

    /// Posts what a copy of member `i` commits past the rules, and checks that every member of `readers`, but `i`, which
    /// finds its state copied, skips it for a reason with `why`.
    fn refused_past_rules(&mut self, i: usize, aad: Aad, propose: impl for<'a> FnOnce(CommitBuilder<'a, Initial>) -> CommitBuilder<'a, Initial>, readers: &[usize], why: &str) {
        let mut liar = self.m[i].copy();
        let wire = unruled(&mut liar, aad, propose);
        self.post(wire);
        for reader in self.read(readers) {
            assert!(matches!(&reader[0].0, Verdict::Skipped { reason } if reason.contains(why)), "{:?}", reader[0].0);
        }
    }
}

/// A group's first admins are its founder and the device that certified it, whatever the settings it is made with name.
#[test]
fn a_group_starts_with_its_founder_and_its_device_as_admins() {
    let mut w = World::new(&["A", "B", "C"]);
    w.m[2].on(None);
    w.found(0, &[1, 2]);
    let [a, b, c] = [0, 1, 2].map(|i| w.m[i].session.key().to_vec());
    assert_eq!(w.m[2].g().settings().admins, [Bytes(a), key_of(&device(0))]);
    assert!(w.m[2].g().admin(&b), "a session on the founder's device is an admin");
    assert!(!w.m[0].g().admin(&c), "one on no device is not");
    let mut x = Member::new(memory(), "X");
    x.on(None);
    x.group = Some(Group::create(&x.provider, &x.session, &Settings { admins: vec![Bytes(vec![9; 32])], ..settings() }, DEFAULT_CARRIER).unwrap());
    assert_eq!(x.g().settings().admins, [Bytes(x.session.key().to_vec())]);
}

/// A member that is no admin adds only sessions that a device admitted or an admin certified: not one on another device,
/// or on none. An admin adds any, and admits devices.
#[test]
fn a_member_that_is_no_admin_adds_only_sessions_on_admitted_devices() {
    let (admins, admitted) = (device(1), device(4));
    let mut w = World::new(&["A", "B", "C", "D", "E", "F"]);
    for (i, device) in [(0, &admins), (1, &device(2)), (2, &device(3)), (3, &admitted), (4, &admins)] {
        w.m[i].on(Some(device));
    }
    w.m[5].on(None);
    w.found(0, &[1]);
    w.add(1, 4, &[0, 1]);
    w.agree(&[0, 1, 4]);
    let carrier = w.m[1].carrier();
    for joiner in [2, 3, 5] {
        let package = w.key_package(joiner);
        let error = refused(&mut w.m[1], Change { carrier: carrier.clone(), add: vec![package], invite: Some(invite()), ..Change::default() });
        assert!(error.contains("neither admitted nor an admin"), "{error}");
    }
    let package = key_package_in(&w.m[2].provider, &w.key_package(2)).unwrap();
    w.refused_past_rules(1, Aad { invite: Some(invite()), carrier, ..Aad::default() }, |b| b.propose_adds([package]), &[0, 4], "neither admitted nor an admin");

    w.settle(0, |s| s.admitted.push(key_of(&admitted)), &[0, 1, 4]);
    assert_eq!(w.m[1].g().settings().admitted, [key_of(&admitted)]);
    w.add(1, 3, &[0, 1, 4]);
    w.add(0, 5, &[0, 1, 3, 4]);
    w.agree(&[0, 1, 3, 4, 5]);
    let leaf = w.m[2].session.leaf.clone();
    assert!(!w.m[3].g().admits(&leaf));
}

/// A member that is no admin removes only members whose leave of their current membership its commit carries; an admin
/// removes any.
#[test]
fn a_member_that_is_no_admin_removes_only_members_that_signed_their_leave() {
    let mut w = World::new(&["A", "B", "C", "D"]);
    for m in &mut w.m[1..] {
        m.on(None);
    }
    w.found(0, &[1, 2, 3]);
    let (c, d) = (w.m[0].index_of_key(w.m[2].session.key()), w.m[0].index_of_key(w.m[3].session.key()));
    let [leave, other] = [2, 3].map(|i| w.m[i].group.as_ref().unwrap().leave(&w.m[i].session).unwrap());
    let key = w.m[2].session.key().to_vec();
    let carrier = w.m[1].carrier();
    assert!(w.m[1].g().left(&key, &leave.0) && !w.m[1].g().left(&key, &other.0));
    for left in [vec![], vec![other.clone()]] {
        let error = refused(&mut w.m[1], Change { carrier: carrier.clone(), remove: vec![c], left, ..Change::default() });
        assert!(error.contains("did not sign its leave"), "{error}");
    }
    w.refused_past_rules(1, Aad { left: vec![other], carrier: carrier.clone(), ..Aad::default() }, |b| b.propose_removals([LeafNodeIndex::new(c)]), &[0, 2, 3], "did not sign its leave");
    let commit = w.m[1].commit(Change { carrier: carrier.clone(), remove: vec![c], left: vec![leave.clone()], ..Change::default() });
    w.post(commit.entry);
    let read = w.read(&[0, 1, 2, 3]);
    assert!(applied(&read[2][0]).gone);
    w.agree(&[0, 1, 3]);

    // C, added again with its key, is not removed by its earlier membership's leave; D is, by the admin, with none.
    let gone = w.m[2].group.take().unwrap();
    gone.delete(&w.m[2].provider).unwrap();
    w.add(0, 2, &[0, 1, 3]);
    let c = w.m[0].index_of_key(w.m[2].session.key());
    let error = refused(&mut w.m[1], Change { carrier: carrier.clone(), remove: vec![c], left: vec![leave], ..Change::default() });
    assert!(error.contains("did not sign its leave"), "{error}");
    let d_key = Bytes(w.m[3].session.key().to_vec());
    let commit = w.m[0].commit(Change { carrier, remove: vec![d], final_seqs: vec![(d_key, 0)], ..Change::default() });
    w.post(commit.entry);
    assert!(applied(&w.read(&[0, 1, 2, 3])[3][0]).gone);
    w.agree(&[0, 1, 2]);
}

/// Only an admin changes a group's settings, and only its admins and admitted devices, leaving it an admin: every member
/// skips any other change.
#[test]
fn only_an_admin_changes_the_admins_and_admitted_devices() {
    let mut w = World::new(&["A", "B", "C"]);
    for (i, m) in w.m.iter_mut().enumerate().skip(1) {
        m.on(Some(&device(i as u8)));
    }
    w.found(0, &[1, 2]);
    let (b, c) = (Bytes(w.m[1].session.key().to_vec()), Bytes(w.m[2].session.key().to_vec()));
    let carrier = w.m[1].carrier();
    let mut changed = w.m[1].g().settings();
    changed.admitted.push(key_of(&device(2)));
    let error = refused(&mut w.m[1], Change { carrier: carrier.clone(), settings: Some(changed.clone()), ..Change::default() });
    assert!(error.contains("no admin"), "{error}");
    w.refused_past_rules(1, Aad { carrier: carrier.clone(), ..Aad::default() }, |b| b.propose_group_context_extensions(context_extensions(&changed).unwrap()).unwrap(), &[0, 2], "by a member that is no admin");

    w.settle(0, |s| s.admins = vec![b.clone()], &[0, 1, 2]);
    let a = w.m[0].session.key().to_vec();
    assert!(w.m[2].g().admin(&b.0) && !w.m[2].g().admin(&a), "the admins are B alone");
    w.settle(1, |s| s.admins.push(key_of(&device(2))), &[0, 1, 2]);
    assert!(w.m[0].g().admin(&c.0), "C is an admin by its device");
    let fixed: [fn(&mut Settings); 4] = [|s| s.carry += 1, |s| s.update += 1, |s| s.protocol += 1, |s| s.membership = service("other.example")];
    for change in fixed {
        let mut changed = w.m[1].g().settings();
        change(&mut changed);
        let error = refused(&mut w.m[1], Change { carrier: carrier.clone(), settings: Some(changed.clone()), ..Change::default() });
        assert!(error.contains("more than the admins, admitted devices, and carrier"), "{error}");
        w.refused_past_rules(1, Aad { carrier: carrier.clone(), ..Aad::default() }, |b| b.propose_group_context_extensions(context_extensions(&changed).unwrap()).unwrap(), &[0, 2], "more than the admins, admitted devices, and carrier");
    }
    let mut empty = w.m[1].g().settings();
    empty.admins.clear();
    let error = refused(&mut w.m[1], Change { carrier: carrier.clone(), settings: Some(empty.clone()), ..Change::default() });
    assert!(error.contains("no admin"), "{error}");
    w.refused_past_rules(1, Aad { carrier: carrier.clone(), ..Aad::default() }, |b| b.propose_group_context_extensions(context_extensions(&empty).unwrap()).unwrap(), &[0, 2], "leaves the group no admin");
    w.read(&[1]);
    w.agree(&[0, 1, 2]);

    // Any member updates.
    let update = w.m[0].commit(Change { carrier, ..Change::default() });
    w.post(update.entry);
    assert!(w.read(&[0, 1, 2]).iter().all(|reader| applied(reader.last().unwrap()).updated));
    w.agree(&[0, 1, 2]);
}

/// Admins and admitted devices are keys in the one form each has: Ed25519's 32 bytes, or P-256's 33, compressed. A
/// settings change naming another, as a P-256 key uncompressed, is refused by its builder and skipped by every member,
/// and a joiner refuses a group whose settings name one.
#[test]
fn admins_and_admitted_devices_are_keys_in_one_form() {
    let uncompressed = Bytes(vec![4; 65]);
    let mut w = World::new(&["A", "B"]);
    w.found(0, &[1]);
    let carrier = w.m[0].carrier();
    let edits: [fn(&mut Settings, Bytes); 2] = [|s, key| s.admins.push(key), |s, key| s.admitted.push(key)];
    for edit in edits {
        let mut changed = w.m[0].g().settings();
        edit(&mut changed, uncompressed.clone());
        let error = refused(&mut w.m[0], Change { carrier: carrier.clone(), settings: Some(changed.clone()), ..Change::default() });
        assert!(error.contains("neither Ed25519 nor compressed P-256"), "{error}");
        w.refused_past_rules(0, Aad { carrier: carrier.clone(), ..Aad::default() }, |b| b.propose_group_context_extensions(context_extensions(&changed).unwrap()).unwrap(), &[1], "neither Ed25519 nor compressed P-256");
    }
    w.read(&[0]);
    w.agree(&[0, 1]);

    let mut w = World::new(&["A", "B"]);
    let a = &mut w.m[0];
    // Group::create itself refuses an invalid key in `settings.admitted` (F46).
    assert!(Group::create(&a.provider, &a.session, &Settings { admitted: vec![uncompressed.clone()], ..settings() }, DEFAULT_CARRIER).is_err());
    // Even if a malicious creator bypasses Group::create, the joiner still refuses invalid keys in settings.
    let s = Settings { admins: vec![Bytes(a.session.key().to_vec())], admitted: vec![uncompressed], ..settings() };
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .capabilities(capabilities())
        .with_group_context_extensions(context_extensions(&s).unwrap())
        .with_leaf_node_extensions(leaf_extensions(&a.session.leaf).unwrap())
        .unwrap()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(PAST_EPOCHS)
        .lifetime(creator_lifetime())
        .build();
    let id = GroupId::from_slice(&crate::random::<16>());
    let mls = MlsGroup::new_with_group_id(&a.provider, &a.session.signer, &config, id, a.session.with_key()).unwrap();
    let memberships = vec![Membership { key: Bytes(a.session.key().to_vec()), joined: 0 }];
    a.group = Some(Group { state: State { memberships, carrier: DEFAULT_CARRIER.into(), ..State::default() }, mls });
    a.group.as_ref().unwrap().save(&a.provider).unwrap();
    let package = w.key_package(1);
    let commit = w.m[0].commit(Change { carrier: DEFAULT_CARRIER.into(), add: vec![package.clone()], invite: Some(invite()), ..Change::default() });
    let (inner, admission) = (w.m[0].open_inner(&commit.entry), commit.admission.unwrap());
    assert!(join_error(&w.m[1], &inner, &admission, &package).contains("neither Ed25519 nor compressed P-256"));
}

/// A storage failure while judging is an error, which stops the reader: as a verdict it would skip the epoch's winning
/// commit, and the next commit of that log, a loser, would apply once storage worked again.
#[test]
fn a_storage_failure_while_judging_is_no_verdict() {
    let dir = std::env::temp_dir().join(format!("lmk-judge-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("c.db");
    let _ = std::fs::remove_file(&path);
    let mut w = World::new(&["A", "B", "C"]);
    w.m[2] = Member::new(SqliteProvider::open(&path).unwrap(), "C");
    w.found(0, &[1, 2]);
    let carrier = w.m[0].carrier();
    let winner = w.m[0].commit(Change { carrier: carrier.clone(), ..Change::default() });
    let loser = w.m[1].commit(Change { carrier, ..Change::default() });
    w.post(winner.entry);
    w.post(loser.entry);
    w.read(&[0, 1]);
    w.agree(&[0, 1]);

    // C's disk fails for one write, as when it is full for a moment.
    let other = rusqlite::Connection::open(&path).unwrap();
    other.execute_batch("CREATE TRIGGER fail BEFORE INSERT ON openmls_psks BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END;").unwrap();
    let c = &mut w.m[2];
    let pos = c.pos;
    let verdict = c.group.as_mut().unwrap().judge(&c.provider, &w.log[pos]);
    other.execute_batch("DROP TRIGGER fail").unwrap();
    assert!(verdict.is_err(), "the epoch's winning commit judged as {verdict:?}");
    c.read(&w.log);
    std::fs::remove_dir_all(dir).ok();
    w.agree(&[0, 1, 2]);
}

#[test]
fn subgroup_settings_lock_roster_and_are_immutable() {
    let mut w = World::new(&["A", "B", "C"]);
    let a = Bytes(w.m[0].session.key().to_vec());
    let b = Bytes(w.m[1].session.key().to_vec());
    let mut members = vec![a.clone(), b.clone()];
    members.sort();
    let parent = Bytes(vec![7; 16]);

    // Invalid subgroup configs are rejected at creation.
    let bad_unsorted = Settings { carrier: None, subgroup: Some(Subgroup { parent: parent.clone(), members: vec![members[1].clone(), members[0].clone()] }), ..settings() };
    assert!(Group::create(&w.m[0].provider, &w.m[0].session, &bad_unsorted, DEFAULT_CARRIER).is_err());
    let bad_solo = Settings { carrier: None, subgroup: Some(Subgroup { parent: parent.clone(), members: vec![a.clone()] }), ..settings() };
    assert!(Group::create(&w.m[0].provider, &w.m[0].session, &bad_solo, DEFAULT_CARRIER).is_err());
    // Subgroups must set carrier: None.
    let bad_carrier = Settings { carrier: Some(Carrier::Directory), subgroup: Some(Subgroup { parent: parent.clone(), members: members.clone() }), ..settings() };
    assert!(Group::create(&w.m[0].provider, &w.m[0].session, &bad_carrier, DEFAULT_CARRIER).is_err());

    let sub_settings = Settings { carrier: None, subgroup: Some(Subgroup { parent: parent.clone(), members: members.clone() }), ..settings() };
    let group = Group::create(&w.m[0].provider, &w.m[0].session, &sub_settings, DEFAULT_CARRIER).unwrap();
    w.m[0].group = Some(group);
    w.m[0].pos = 0;

    // Adding an allowed member (B) succeeds.
    let kp_b = w.key_package(1);
    let carrier = w.m[0].carrier();
    let commit = w.m[0].commit(Change { carrier: carrier.clone(), add: vec![kp_b.clone()], invite: Some(invite()), ..Change::default() });
    let inner = w.m[0].open_inner(&commit.entry);
    let admission = commit.admission.clone().unwrap();
    let pos = w.post(commit.entry);
    w.read(&[0]);
    w.m[1].join(&inner, &admission, pos, &kp_b);
    w.agree(&[0, 1]);

    // Adding C (outside subgroup.members) is refused by rules() inside commit().
    let kp_c = w.key_package(2);
    let m0 = &mut w.m[0];
    let bad_add = m0.group.as_mut().unwrap().commit(&m0.provider, &m0.session, Change { carrier: carrier.clone(), add: vec![kp_c], invite: Some(invite()), ..Change::default() });
    let err = bad_add.err().expect("must fail").to_string();
    assert!(err.contains("subgroup"), "{err}");

    // Changing subgroup settings (or adding a carrier to a subgroup) is refused.
    let mut widened = sub_settings.clone();
    widened.subgroup = None;
    let m0 = &mut w.m[0];
    assert!(m0.group.as_mut().unwrap().commit(&m0.provider, &m0.session, Change { carrier: carrier.clone(), settings: Some(widened), ..Change::default() }).is_err());
    let mut with_carrier = m0.group.as_ref().unwrap().settings();
    with_carrier.carrier = Some(Carrier::Directory);
    assert!(m0.group.as_mut().unwrap().commit(&m0.provider, &m0.session, Change { carrier, settings: Some(with_carrier), ..Change::default() }).is_err());
    w.agree(&[0, 1]);
}

#[test]
fn settings_carrier_and_carry_bounds_are_enforced() {
    let mut w = World::new(&["A", "B"]);
    // Invalid carry bounds (0 or > MAX_CARRY = 7) are refused.
    assert!(Group::create(&w.m[0].provider, &w.m[0].session, &Settings { carry: 0, ..settings() }, DEFAULT_CARRIER).is_err());
    assert!(Group::create(&w.m[0].provider, &w.m[0].session, &Settings { carry: 8, ..settings() }, DEFAULT_CARRIER).is_err());
    assert!(Group::create(&w.m[0].provider, &w.m[0].session, &Settings { carry: MIN_CARRY, ..settings() }, DEFAULT_CARRIER).is_ok());
    assert!(Group::create(&w.m[0].provider, &w.m[0].session, &Settings { carry: MAX_CARRY, ..settings() }, DEFAULT_CARRIER).is_ok());

    // Invalid top-level carriers and mismatched initial_carrier for Mailbox are refused.
    for bad_carrier in [
        None,
        Some(Carrier::Newer(serde_json::json!({"future": true}))),
        Some(Carrier::Mailbox { url: "".into(), rest: Default::default() }),
        Some(Carrier::Mailbox { url: "https://box.local".into(), rest: Default::default() }),
        Some(Carrier::Mailbox { url: "https://127.0.0.1".into(), rest: Default::default() }),
    ] {
        assert!(Group::create(&w.m[0].provider, &w.m[0].session, &Settings { carrier: bad_carrier, ..settings() }, DEFAULT_CARRIER).is_err());
    }
    let mailbox_cfg = Settings {
        carrier: Some(Carrier::Mailbox { url: "https://sf1.example:8443".into(), rest: Default::default() }),
        ..settings()
    };
    assert!(Group::create(&w.m[0].provider, &w.m[0].session, &mailbox_cfg, DEFAULT_CARRIER).is_err());
    assert!(Group::create(&w.m[0].provider, &w.m[0].session, &mailbox_cfg, "https://sf1.example:8443").is_ok());
    assert!(Group::create(&w.m[0].provider, &w.m[0].session, &settings(), "https://box.local").is_err());

    // Valid top-level group starts on Directory; admin can migrate to Mailbox and back.
    w.m[1].on(Some(&device(1)));
    w.found(0, &[1]);
    let mb_url = "https://sf1.example:8443".to_owned();
    let mailbox = Carrier::Mailbox { url: mb_url.clone(), rest: Default::default() };
    let mut next = w.m[0].g().settings();
    next.carrier = Some(mailbox.clone());
    // Non-admin B cannot mutate carrier.
    assert!(refused(&mut w.m[1], Change { carrier: mb_url.clone(), settings: Some(next.clone()), ..Change::default() }).contains("no admin"));
    // Admin A cannot set invalid carrier.
    let mut invalid = next.clone();
    invalid.carrier = Some(Carrier::Mailbox { url: "https://meta.internal".into(), rest: Default::default() });
    assert!(refused(&mut w.m[0], Change { carrier: "https://meta.internal".into(), settings: Some(invalid), ..Change::default() }).contains("reserved suffix"));
    // Admin A cannot migrate to Mailbox while committing a mismatched `Change.carrier`.
    assert!(refused(&mut w.m[0], Change { carrier: DEFAULT_CARRIER.into(), settings: Some(next.clone()), ..Change::default() }).contains("does not match Mailbox"));
    // Admin A migrates carrier to Mailbox with matching `Change.carrier`; both see carrier_changed == true.
    let commit = w.m[0].commit(Change { carrier: mb_url.clone(), settings: Some(next), ..Change::default() });
    w.post(commit.entry);
    let read = w.read(&[0, 1]);
    assert_eq!(read[0][0].0, Verdict::Commit { has_removals: false, self_removed: false, carrier_changed: true, removed_keys: vec![], final_seqs: vec![] });
    assert_eq!(read[1][0].0, Verdict::Commit { has_removals: false, self_removed: false, carrier_changed: true, removed_keys: vec![], final_seqs: vec![] });
    assert_eq!(w.m[0].g().settings().carrier, Some(mailbox.clone()));
    assert_eq!(w.m[1].g().settings().carrier, Some(mailbox));
    assert_eq!(w.m[0].carrier(), mb_url);
    assert_eq!(w.m[1].carrier(), mb_url);
    // While on Mailbox, a commit with a different `Change.carrier` is refused.
    assert!(refused(&mut w.m[0], Change { carrier: DEFAULT_CARRIER.into(), ..Change::default() }).contains("does not match Mailbox"));
    // A normal update commit reports carrier_changed == false on both sides.
    let update = w.m[0].commit(Change { carrier: mb_url, ..Change::default() });
    w.post(update.entry);
    let read = w.read(&[0, 1]);
    assert_eq!(read[0][0].0, Verdict::Commit { has_removals: false, self_removed: false, carrier_changed: false, removed_keys: vec![], final_seqs: vec![] });
    assert_eq!(read[1][0].0, Verdict::Commit { has_removals: false, self_removed: false, carrier_changed: false, removed_keys: vec![], final_seqs: vec![] });
    w.agree(&[0, 1]);
}

/// F19: `rules()` rejects `Add + ResumptionPsk(Application)` and foreign external PSKs for both creator and joiners.
#[test]
fn f19_resumption_psk_and_foreign_psk_rejected_for_creator_and_joiner() {
    use openmls::schedule::psk::{ResumptionPsk, ResumptionPskUsage};

    let mut w = World::new(&["A", "B", "C"]);
    w.found(0, &[1]);
    assert_eq!(w.m[0].g().epoch(), 1);
    assert_eq!(w.m[1].g().epoch(), 1);

    // 1. Creator A builds `Add(C) + ResumptionPsk(Application, epoch 0)` past `Group::commit`.
    let kp_c = w.key_package(2);
    let aad = Aad { invite: Some(invite()), carrier: DEFAULT_CARRIER.into(), added: vec![Bytes(w.m[2].session.key().to_vec())], ..Aad::default() };
    let gid = GroupId::from_slice(w.m[0].g().id());
    let res_psk = PreSharedKeyId::new(
        CIPHERSUITE,
        w.m[0].provider.rand(),
        Psk::Resumption(ResumptionPsk::new(
            ResumptionPskUsage::Application,
            gid,
            GroupEpoch::from(0),
        )),
    )
    .unwrap();
    let kp_in = key_package_in(&w.m[0].provider, &kp_c).unwrap();
    let wire = unruled(&mut w.m[0], aad.clone(), |b| {
        b.propose_adds([kp_in])
            .add_proposal(Proposal::PreSharedKey(Box::new(PreSharedKeyProposal::new(res_psk))))
    });
    let a = w.m[0].g();
    let err = rules(&a.mls, a.mls.pending_commit().unwrap(), a.mls.own_leaf_index(), &aad, &a.state.memberships, &a.state.carrier)
        .unwrap_err()
        .to_string();
    assert!(err.contains("unexpected PSK proposal"), "{err}");

    w.post(wire);
    let read = w.read(&[0, 1]);
    assert!(matches!(&read[0][0].0, Verdict::Skipped { reason } if reason.contains("unexpected PSK proposal")), "{:?}", read[0][0].0);
    assert!(matches!(&read[1][0].0, Verdict::Skipped { .. }), "{:?}", read[1][0].0);
    w.agree(&[0, 1]);

    // 2. Foreign External PSK rejected on both creator and joiner.
    let foreign_psk = PreSharedKeyId::new(
        CIPHERSUITE,
        w.m[0].provider.rand(),
        Psk::External(ExternalPsk::new(b"not members psk".to_vec())),
    )
    .unwrap();
    foreign_psk.store(&w.m[0].provider, &[0x42; 32]).unwrap();
    foreign_psk.store(&w.m[1].provider, &[0x42; 32]).unwrap();
    let kp_c2 = w.key_package(2);
    let kp_in2 = key_package_in(&w.m[0].provider, &kp_c2).unwrap();
    let wire2 = unruled(&mut w.m[0], aad, |b| {
        b.propose_adds([kp_in2])
            .add_proposal(Proposal::PreSharedKey(Box::new(PreSharedKeyProposal::new(foreign_psk))))
    });
    w.post(wire2);
    let read2 = w.read(&[0, 1]);
    assert!(matches!(&read2[0][0].0, Verdict::Skipped { reason } if reason.contains("unexpected PSK proposal")), "{:?}", read2[0][0].0);
    assert!(matches!(&read2[1][0].0, Verdict::Skipped { reason } if reason.contains("unexpected PSK proposal")), "{:?}", read2[1][0].0);
    w.agree(&[0, 1]);
}

/// F20 + 0.28 `Group::join()` membership & carrier validation: rejects 0-PSK Welcomes, unsorted/duplicate keys,
/// wrong key lengths, `joined >= epoch`, missing committer, joiner's own key in `ended`, missing surviving pre-Add
/// member from `ended`, and commit AAD carrier mismatch — always rolling back KeyPackage consumption.
#[test]
fn f20_join_validates_psk_memberships_and_carrier() {
    // 1. 0-PSK Welcome is rejected and rolls back KeyPackage consumption.
    let mut w = World::new(&["A", "B"]);
    w.m[0].group = Some(Group::create(&w.m[0].provider, &w.m[0].session, &settings(), DEFAULT_CARRIER).unwrap());
    let package = w.key_package(1);
    let kp = key_package_in(&w.m[0].provider, &package).unwrap();
    let a_key = Bytes(w.m[0].session.key().to_vec());
    let ended_ok = vec![Membership { key: a_key.clone(), joined: 0 }];
    let added_ok = vec![Bytes(w.m[1].session.key().to_vec())];
    let a = &mut w.m[0];
    let g = a.group.as_mut().unwrap();
    g.mls.set_aad(serde_json::to_vec(&Aad { invite: Some(invite()), carrier: DEFAULT_CARRIER.into(), added: added_ok.clone(), ..Aad::default() }).unwrap());
    let bundle = g
        .mls
        .commit_builder()
        .consume_proposal_store(false)
        .propose_adds([kp])
        .load_psks(a.provider.storage())
        .unwrap()
        .build(a.provider.rand(), a.provider.crypto(), &a.session.signer, |_| true)
        .unwrap()
        .stage_commit(&a.provider)
        .unwrap();
    let (commit, welcome, _) = bundle.into_messages();
    let entry = entry_of(&a.session.signer, commit.to_bytes().unwrap());
    let welcome = welcome.unwrap().to_bytes().unwrap();
    let sig = a.session.signer.sign(&welcome_signed(&entry, &serde_json::to_vec(&ended_ok).unwrap(), &serde_json::to_vec(&added_ok).unwrap(), DEFAULT_CARRIER, &welcome)).unwrap();
    let admission = Admission { welcome, memberships: ended_ok, added: added_ok, carrier: DEFAULT_CARRIER.into(), sig };
    let before = w.m[1].provider.rows();
    let err = join_error(&w.m[1], &entry, &admission, &package);
    assert!(err.contains("Welcome does not bind the members PSK"), "{err}");
    assert_eq!(w.m[1].provider.rows(), before, "failed join must roll back KeyPackage consumption");

    // Helper: build a 1-PSK (`MEMBERS_PSK`) Welcome from creator A adding joiner B with arbitrary `ended` & `aad_carrier`/`adm_carrier`.
    let build_forged = |ended_fn: fn(&[u8], &[u8]) -> Vec<Membership>, aad_carrier: &str, adm_carrier: &str| -> (Member, Vec<u8>, Admission, Vec<u8>) {
        let mut w = World::new(&["A", "B"]);
        w.m[0].group = Some(Group::create(&w.m[0].provider, &w.m[0].session, &settings(), DEFAULT_CARRIER).unwrap());
        let package = w.key_package(1);
        let kp = key_package_in(&w.m[0].provider, &package).unwrap();
        let ended = ended_fn(w.m[0].session.key(), w.m[1].session.key());
        let added = vec![Bytes(w.m[1].session.key().to_vec())];
        let a = &mut w.m[0];
        let g = a.group.as_mut().unwrap();
        g.mls.set_aad(serde_json::to_vec(&Aad { invite: Some(invite()), carrier: aad_carrier.into(), added: added.clone(), ..Aad::default() }).unwrap());
        let psk = bind(&a.provider, &ended, &added, adm_carrier).unwrap();
        let bundle = g
            .mls
            .commit_builder()
            .consume_proposal_store(false)
            .propose_adds([kp])
            .add_proposal(Proposal::PreSharedKey(Box::new(PreSharedKeyProposal::new(psk))))
            .load_psks(a.provider.storage())
            .unwrap()
            .build(a.provider.rand(), a.provider.crypto(), &a.session.signer, |_| true)
            .unwrap()
            .stage_commit(&a.provider)
            .unwrap();
        let (commit, welcome, _) = bundle.into_messages();
        let entry = entry_of(&a.session.signer, commit.to_bytes().unwrap());
        let welcome = welcome.unwrap().to_bytes().unwrap();
        let sig = a.session.signer.sign(&welcome_signed(&entry, &serde_json::to_vec(&ended).unwrap(), &serde_json::to_vec(&added).unwrap(), adm_carrier, &welcome)).unwrap();
        let admission = Admission { welcome, memberships: ended, added, carrier: adm_carrier.into(), sig };
        (w.m.pop().unwrap(), entry, admission, package)
    };

    // 2. Unsorted or duplicate keys in `ended` (even with different `joined` values!).
    let (b, entry, adm, pkg) = build_forged(
        |_, _| vec![Membership { key: Bytes(vec![2; 32]), joined: 0 }, Membership { key: Bytes(vec![1; 32]), joined: 0 }],
        DEFAULT_CARRIER,
        DEFAULT_CARRIER,
    );
    assert!(join_error(&b, &entry, &adm, &pkg).contains("once, in order"));

    let (b, entry, adm, pkg) = build_forged(
        |a, _| vec![Membership { key: Bytes(a.to_vec()), joined: 0 }, Membership { key: Bytes(a.to_vec()), joined: 1 }],
        DEFAULT_CARRIER,
        DEFAULT_CARRIER,
    );
    assert!(join_error(&b, &entry, &adm, &pkg).contains("once, in order"));

    // 3. Non-32-byte key in `ended`.
    let (b, entry, adm, pkg) = build_forged(
        |_, _| vec![Membership { key: Bytes(vec![1; 31]), joined: 0 }],
        DEFAULT_CARRIER,
        DEFAULT_CARRIER,
    );
    assert!(join_error(&b, &entry, &adm, &pkg).contains("not 32 bytes"));

    // 4. `joined >= epoch` (post-Add epoch is 1, so joined == 1 or joined == 2 must fail).
    let (b, entry, adm, pkg) = build_forged(
        |a, _| vec![Membership { key: Bytes(a.to_vec()), joined: 1 }],
        DEFAULT_CARRIER,
        DEFAULT_CARRIER,
    );
    assert!(join_error(&b, &entry, &adm, &pkg).contains("not before the group's"));

    // 5. Committer missing from `ended`.
    let (b, entry, adm, pkg) = build_forged(
        |_, _| vec![Membership { key: Bytes(vec![9; 32]), joined: 0 }],
        DEFAULT_CARRIER,
        DEFAULT_CARRIER,
    );
    assert!(join_error(&b, &entry, &adm, &pkg).contains("committer is not in admitted memberships"));

    // 6. Joiner's own key included in `ended`!
    let (b, entry, adm, pkg) = build_forged(
        |a, b| {
            let mut v = vec![Membership { key: Bytes(a.to_vec()), joined: 0 }, Membership { key: Bytes(b.to_vec()), joined: 0 }];
            v.sort();
            v
        },
        DEFAULT_CARRIER,
        DEFAULT_CARRIER,
    );
    assert!(join_error(&b, &entry, &adm, &pkg).contains("joiner's own key"));

    // 7. Commit AAD carrier mismatching admission.carrier.
    let (b, entry, adm, pkg) = build_forged(
        |a, _| vec![Membership { key: Bytes(a.to_vec()), joined: 0 }],
        "https://aad-only.example",
        DEFAULT_CARRIER,
    );
    assert!(join_error(&b, &entry, &adm, &pkg).contains("commit AAD carrier"));

    // 8. Surviving pre-Add member missing from `ended` (group has A & B, A adds C while omitting B from `ended`).
    let mut w = World::new(&["A", "B", "C"]);
    w.found(0, &[1]);
    let pkg_c = w.key_package(2);
    let kp_c = key_package_in(&w.m[0].provider, &pkg_c).unwrap();
    let only_a = vec![Membership { key: Bytes(w.m[0].session.key().to_vec()), joined: 0 }];
    let added_c = vec![Bytes(w.m[2].session.key().to_vec())];
    let a = &mut w.m[0];
    let g = a.group.as_mut().unwrap();
    g.mls.set_aad(serde_json::to_vec(&Aad { invite: Some(invite()), carrier: DEFAULT_CARRIER.into(), added: added_c.clone(), ..Aad::default() }).unwrap());
    let psk = bind(&a.provider, &only_a, &added_c, DEFAULT_CARRIER).unwrap();
    let bundle = g
        .mls
        .commit_builder()
        .consume_proposal_store(false)
        .propose_adds([kp_c])
        .add_proposal(Proposal::PreSharedKey(Box::new(PreSharedKeyProposal::new(psk))))
        .load_psks(a.provider.storage())
        .unwrap()
        .build(a.provider.rand(), a.provider.crypto(), &a.session.signer, |_| true)
        .unwrap()
        .stage_commit(&a.provider)
        .unwrap();
    let (commit, welcome, _) = bundle.into_messages();
    let entry = entry_of(&a.session.signer, commit.to_bytes().unwrap());
    let welcome = welcome.unwrap().to_bytes().unwrap();
    let sig = a.session.signer.sign(&welcome_signed(&entry, &serde_json::to_vec(&only_a).unwrap(), &serde_json::to_vec(&added_c).unwrap(), DEFAULT_CARRIER, &welcome)).unwrap();
    let admission = Admission { welcome, memberships: only_a, added: added_c, carrier: DEFAULT_CARRIER.into(), sig };
    let before = w.m[2].provider.rows();
    let err = join_error(&w.m[2], &entry, &admission, &pkg_c);
    assert!(err.contains("surviving member is missing"), "{err}");
    assert_eq!(w.m[2].provider.rows(), before);
}

/// F21: `Group::join()` rejects a commit with `epoch = u64::MAX` cleanly without integer overflow/panic.
#[test]
fn f21_join_rejects_u64_max_commit_epoch_without_overflow() {
    let mut w = World::new(&["A", "B"]);
    w.m[0].group = Some(Group::create(&w.m[0].provider, &w.m[0].session, &settings(), DEFAULT_CARRIER).unwrap());
    let package = w.key_package(1);
    let carrier = w.m[0].carrier();
    let commit = w.m[0].commit(Change { carrier, add: vec![package.clone()], invite: Some(invite()), ..Change::default() });
    let inner = w.m[0].open_inner(&commit.entry);
    let admission = commit.admission.unwrap();

    // Patch the TLS PrivateMessage epoch field (after 2B version + 2B wire_format + 1B gid_len + 16B gid = offset 21..29).
    let Entry { mut commit, sig } = Entry::parse(&inner).unwrap();
    assert_eq!(&commit[21..29], &0u64.to_be_bytes());
    commit[21..29].copy_from_slice(&u64::MAX.to_be_bytes());
    let MlsMessageBodyIn::PrivateMessage(parsed) = parse::<MlsMessageIn>(&commit).unwrap().extract() else { panic!() };
    assert_eq!(parsed.epoch().as_u64(), u64::MAX);
    let patched_entry = Entry { commit, sig }.encode();

    let before = w.m[1].provider.rows();
    let err = join_error(&w.m[1], &patched_entry, &admission, &package);
    assert!(err.contains("another group or epoch"), "{err}");
    assert_eq!(w.m[1].provider.rows(), before, "failed join must roll back KeyPackage consumption");
}

/// F22: `Group::cancel()` and invalid-posted cleanup in `Group::judge()` roll back atomically on `lmk` save failure.
#[test]
fn f22_cancel_and_judge_invalid_posted_are_atomic_on_save_failure() {
    let dir = std::env::temp_dir().join(format!("lmk-f22-atomic-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("a.db");

    let mut a = Member::new(SqliteProvider::open(&path).unwrap(), "A");
    a.group = Some(Group::create(&a.provider, &a.session, &settings(), DEFAULT_CARRIER).unwrap());
    let id = a.g().id().to_vec();
    let carrier = a.carrier();
    let pending = a.commit(Change { carrier: carrier.clone(), ..Change::default() });
    assert!(a.g().posted().is_some() && a.g().mls.pending_commit().is_some());

    // Fail writes to our `lmk` table AFTER OpenMLS writes `clear_pending_commit()` to `openmls_group_data`.
    let other = rusqlite::Connection::open(&path).unwrap();
    other.execute_batch("CREATE TRIGGER fail_lmk BEFORE INSERT ON lmk BEGIN SELECT RAISE(ABORT, 'simulated lmk failure'); END;").unwrap();

    // 1. Group::cancel() fails atomically: neither memory nor SQLite loses `pending_commit`.
    assert!(a.group.as_mut().unwrap().cancel(&a.provider).is_err());
    other.execute_batch("DROP TRIGGER fail_lmk;").unwrap();
    assert!(a.g().posted().is_some());
    assert!(a.g().mls.pending_commit().is_some());
    let reloaded = Group::load(&a.provider, &id).unwrap();
    assert!(reloaded.posted().is_some());
    assert!(reloaded.mls.pending_commit().is_some());

    // 2. Group::judge() invalid-posted cleanup fails atomically on `lmk` save error.
    a.g().state.scratch.pending.as_mut().unwrap().aad = Aad { invite: Some(invite()), carrier, ..Aad::default() };
    a.group.as_ref().unwrap().save(&a.provider).unwrap();
    other.execute_batch("CREATE TRIGGER fail_lmk BEFORE INSERT ON lmk BEGIN SELECT RAISE(ABORT, 'simulated lmk failure'); END;").unwrap();
    assert!(a.group.as_mut().unwrap().judge(&a.provider, &pending.entry).is_err());
    other.execute_batch("DROP TRIGGER fail_lmk;").unwrap();
    assert!(a.g().posted().is_some());
    assert!(a.g().mls.pending_commit().is_some());
    let reloaded = Group::load(&a.provider, &id).unwrap();
    assert!(reloaded.posted().is_some());
    assert!(reloaded.mls.pending_commit().is_some());

    drop((other, a));
    let _ = std::fs::remove_dir_all(&dir);
}

/// F23: A commit cancelled after a membership service returns `Refused` and then appended anyway merges cleanly
/// (retaining update-path secrets and Add admission) instead of triggering `Verdict::Copied`, while genuine copied
/// state still returns `Verdict::Copied`.
#[test]
fn f23_cancelled_commit_appended_later_merges_without_copied_verdict() {
    let mut w = World::new(&["A", "B", "C"]);
    w.found(0, &[1]);
    let epoch0 = w.m[0].g().epoch();

    let carrier = w.m[0].carrier();
    let c1 = w.m[0].commit(Change { carrier: carrier.clone(), ..Change::default() });
    w.m[0].cancel();
    assert!(w.m[0].g().posted().is_none());
    assert!(w.m[0].g().mls.pending_commit().is_none());

    // A stages a second commit C2 in the same epoch and reloads from SQLite.
    let _c2 = w.m[0].commit(Change { carrier: carrier.clone(), ..Change::default() });
    let id = w.m[0].g().id().to_vec();
    w.m[0].group = Some(Group::load(&w.m[0].provider, &id).unwrap());

    // Untrusted membership service appends the supposedly refused C1 anyway.
    w.post(c1.entry);
    let read = w.read(&[0, 1]);
    assert_eq!(read[0][0].0, Verdict::Commit { has_removals: false, self_removed: false, carrier_changed: false, removed_keys: vec![], final_seqs: vec![] });
    assert!(matches!(applied(&read[0][0]), Applied { own: true, updated: true, .. }));
    assert!(matches!(applied(&read[1][0]), Applied { own: false, updated: true, .. }));
    assert_eq!(w.m[0].g().epoch(), epoch0 + 1);
    assert!(w.m[0].g().posted().is_none());
    assert!(w.m[0].g().state.scratch.cancelled.is_empty(), "cancelled commits are cleared once epoch advances");
    w.agree(&[0, 1]);

    // Both A and B can seal and open messages in the new epoch (proving A kept C1's update-path secrets).
    let from_a = w.m[0].send("after refused update");
    let from_b = w.m[1].send("reply from b");
    assert_eq!(text(&w.m[1].open(&from_a).unwrap()), "after refused update");
    assert_eq!(text(&w.m[0].open(&from_b).unwrap()), "reply from b");

    // 2. Cancelled Add commit appended later merges cleanly AND returns its Admission so the joiner can join.
    let kp_c = w.key_package(2);
    let add_c = w.m[0].commit(Change { carrier: carrier.clone(), add: vec![kp_c.clone()], invite: Some(invite()), ..Change::default() });
    let inner = w.m[0].open_inner(&add_c.entry);
    w.m[0].cancel();
    let pos = w.post(add_c.entry);
    let read = w.read(&[0, 1]);
    assert_eq!(read[0][0].0, Verdict::Commit { has_removals: false, self_removed: false, carrier_changed: false, removed_keys: vec![], final_seqs: vec![] });
    let app = applied(&read[0][0]);
    assert!(app.own);
    let admission = app.admission.clone().expect("cancelled Add retains Admission");
    w.m[2].join(&inner, &admission, pos, &kp_c);
    w.agree(&[0, 1, 2]);

    // 3. Genuine copied/stolen state STILL returns `Verdict::Copied`, even if A has its own cancelled commit.
    let mut stolen = w.m[0].copy();
    let _own_cancelled = w.m[0].commit(Change { carrier: carrier.clone(), ..Change::default() });
    w.m[0].cancel();
    let from_stolen = stolen.commit(Change { carrier, ..Change::default() });
    w.post(from_stolen.entry);
    let a = &mut w.m[0];
    let verdict = a.group.as_mut().unwrap().judge(&a.provider, w.log.last().unwrap()).unwrap();
    assert_eq!(verdict, Verdict::Copied);
}

/// F46: `Group::create()` validates `settings.admitted` and `session.leaf.device`, and `Group::join()` requires non-empty `settings.admins`.
#[test]
fn f46_create_validates_admitted_and_device_and_join_requires_admins() {
    let mut w = World::new(&["A", "B"]);

    // 1. Group::create rejects invalid keys in `settings.admitted`.
    for bad_key in [Bytes(vec![1; 10]), Bytes(vec![4; 65]), Bytes(vec![0; 33])] {
        let err = Group::create(
            &w.m[0].provider,
            &w.m[0].session,
            &Settings { admitted: vec![bad_key], ..settings() },
            DEFAULT_CARRIER,
        )
        .err()
        .expect("invalid admitted key rejected")
        .to_string();
        assert!(err.contains("neither Ed25519 nor compressed P-256"), "{err}");
    }

    // 2. Group::create rejects invalid or uncertified `session.leaf.device`.
    let other_key = w.m[1].session.key().to_vec();
    for bad_device in [
        Device::sign(&device(0), &other_key),
        Device { algorithm: "ed25519".into(), key: key_of(&device(0)), sig: Bytes(vec![0; 64]) },
        Device { algorithm: "rsa".into(), key: Bytes(vec![1; 32]), sig: Bytes(vec![2; 64]) },
    ] {
        let a = &mut w.m[0];
        a.session.set_leaf(&a.provider, Leaf { device: Some(bad_device) }).unwrap();
        let err = Group::create(&a.provider, &a.session, &settings(), DEFAULT_CARRIER)
            .err()
            .expect("invalid creator device rejected")
            .to_string();
        assert!(err.contains("device did not certify"), "{err}");
    }

    // 3. Group::join rejects a Welcome whose `settings.admins` is empty.
    w.m[0].on(Some(&device(0)));
    let a = &mut w.m[0];
    let adminless = Settings { admins: vec![], ..settings() };
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .capabilities(capabilities())
        .with_group_context_extensions(context_extensions(&adminless).unwrap())
        .with_leaf_node_extensions(leaf_extensions(&a.session.leaf).unwrap())
        .unwrap()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(PAST_EPOCHS)
        .lifetime(creator_lifetime())
        .build();
    let id = GroupId::from_slice(&crate::random::<16>());
    let mls = MlsGroup::new_with_group_id(&a.provider, &a.session.signer, &config, id, a.session.with_key()).unwrap();
    let ended = vec![Membership { key: Bytes(a.session.key().to_vec()), joined: 0 }];
    a.group = Some(Group { state: State { memberships: ended.clone(), carrier: DEFAULT_CARRIER.into(), ..State::default() }, mls });
    a.group.as_ref().unwrap().save(&a.provider).unwrap();
    let package = w.key_package(1);
    let kp = key_package_in(&w.m[0].provider, &package).unwrap();
    let added = vec![Bytes(w.m[1].session.key().to_vec())];
    let a = &mut w.m[0];
    let g = a.group.as_mut().unwrap();
    g.mls.set_aad(serde_json::to_vec(&Aad { invite: Some(invite()), carrier: DEFAULT_CARRIER.into(), added: added.clone(), ..Aad::default() }).unwrap());
    let psk = bind(&a.provider, &ended, &added, DEFAULT_CARRIER).unwrap();
    let bundle = g
        .mls
        .commit_builder()
        .consume_proposal_store(false)
        .propose_adds([kp])
        .add_proposal(Proposal::PreSharedKey(Box::new(PreSharedKeyProposal::new(psk))))
        .load_psks(a.provider.storage())
        .unwrap()
        .build(a.provider.rand(), a.provider.crypto(), &a.session.signer, |_| true)
        .unwrap()
        .stage_commit(&a.provider)
        .unwrap();
    let (commit, welcome, _) = bundle.into_messages();
    let entry = entry_of(&a.session.signer, commit.to_bytes().unwrap());
    let welcome = welcome.unwrap().to_bytes().unwrap();
    let sig = a.session.signer.sign(&welcome_signed(&entry, &serde_json::to_vec(&ended).unwrap(), &serde_json::to_vec(&added).unwrap(), DEFAULT_CARRIER, &welcome)).unwrap();
    let admission = Admission { welcome, memberships: ended, added, carrier: DEFAULT_CARRIER.into(), sig };
    let err = join_error(&w.m[1], &entry, &admission, &package);
    assert!(err.contains("no admin"), "{err}");
}

/// Opus C1 / Astra H11: Non-admin members cannot move `aad.carrier` on `Carrier::Directory` OR subgroup commits,
/// while keeping `aad.carrier == current_carrier` succeeds and admins can move the carrier freely.
#[test]
fn non_admin_cannot_move_carrier_on_directory_or_subgroup() {
    // 1. Top-level Directory group: A is admin, B is non-admin.
    let mut w = World::new(&["A", "B"]);
    w.m[1].on(Some(&device(1)));
    w.found(0, &[1]);
    assert!(w.m[0].group.as_ref().unwrap().admin(w.m[0].session.key()));
    assert!(!w.m[0].group.as_ref().unwrap().admin(w.m[1].session.key()));

    let current = w.m[1].carrier();
    let evil = "https://evil.example".to_owned();
    let err = refused(&mut w.m[1], Change { carrier: evil.clone(), ..Change::default() });
    assert!(err.contains("only an admin moves the carrier"), "{err}");
    w.refused_past_rules(1, Aad { carrier: evil.clone(), ..Aad::default() }, |b| b, &[0], "only an admin moves the carrier");
    w.read(&[1]);

    // Non-admin keeping `aad.carrier == current_carrier` succeeds.
    let keep = w.m[1].commit(Change { carrier: current.clone(), ..Change::default() });
    w.post(keep.entry);
    let read = w.read(&[0, 1]);
    assert_eq!(read[0][0].0, Verdict::Commit { has_removals: false, self_removed: false, carrier_changed: false, removed_keys: vec![], final_seqs: vec![] });
    w.agree(&[0, 1]);

    // Admin A CAN move the Directory carrier.
    let next_url = "https://sf2.example".to_owned();
    let moved = w.m[0].commit(Change { carrier: next_url.clone(), ..Change::default() });
    w.post(moved.entry);
    let read = w.read(&[0, 1]);
    assert_eq!(read[0][0].0, Verdict::Commit { has_removals: false, self_removed: false, carrier_changed: true, removed_keys: vec![], final_seqs: vec![] });
    assert_eq!(read[1][0].0, Verdict::Commit { has_removals: false, self_removed: false, carrier_changed: true, removed_keys: vec![], final_seqs: vec![] });
    assert_eq!(w.m[0].carrier(), next_url);
    assert_eq!(w.m[1].carrier(), next_url);
    w.agree(&[0, 1]);

    // 2. Subgroup: A and B are declared members; A demotes B out of `settings.admins`.
    let mut sub_w = World::new(&["A", "B"]);
    sub_w.m[0].on(None);
    sub_w.m[1].on(None);
    let a_key = Bytes(sub_w.m[0].session.key().to_vec());
    let b_key = Bytes(sub_w.m[1].session.key().to_vec());
    let mut declared = vec![a_key.clone(), b_key];
    declared.sort();
    let sub_settings = Settings {
        carrier: None,
        subgroup: Some(Subgroup { parent: Bytes(vec![9; 16]), members: declared }),
        ..settings()
    };
    sub_w.m[0].group = Some(Group::create(&sub_w.m[0].provider, &sub_w.m[0].session, &sub_settings, DEFAULT_CARRIER).unwrap());
    let kp_b = sub_w.key_package(1);
    let add_b = sub_w.m[0].commit(Change { carrier: DEFAULT_CARRIER.into(), add: vec![kp_b.clone()], invite: Some(invite()), ..Change::default() });
    let inner = sub_w.m[0].open_inner(&add_b.entry);
    let admission = add_b.admission.clone().unwrap();
    let pos = sub_w.post(add_b.entry);
    sub_w.read(&[0]);
    sub_w.m[1].join(&inner, &admission, pos, &kp_b);
    sub_w.settle(0, |s| s.admins = vec![a_key], &[0, 1]);
    assert!(sub_w.m[0].group.as_ref().unwrap().admin(sub_w.m[0].session.key()));
    assert!(!sub_w.m[0].group.as_ref().unwrap().admin(sub_w.m[1].session.key()));

    // Non-admin subgroup member B cannot move `aad.carrier`.
    let err = refused(&mut sub_w.m[1], Change { carrier: evil.clone(), ..Change::default() });
    assert!(err.contains("only an admin moves the carrier"), "{err}");
    sub_w.refused_past_rules(1, Aad { carrier: evil, ..Aad::default() }, |b| b, &[0], "only an admin moves the carrier");
    sub_w.read(&[1]);

    // Non-admin subgroup member B keeping current carrier succeeds.
    let sub_cur = sub_w.m[1].carrier();
    let keep = sub_w.m[1].commit(Change { carrier: sub_cur, ..Change::default() });
    sub_w.post(keep.entry);
    sub_w.read(&[0, 1]);
    sub_w.agree(&[0, 1]);

    // Admin subgroup member A CAN move the subgroup carrier.
    let moved = sub_w.m[0].commit(Change { carrier: next_url.clone(), ..Change::default() });
    sub_w.post(moved.entry);
    let read = sub_w.read(&[0, 1]);
    assert_eq!(read[0][0].0, Verdict::Commit { has_removals: false, self_removed: false, carrier_changed: true, removed_keys: vec![], final_seqs: vec![] });
    assert_eq!(sub_w.m[0].carrier(), next_url);
    assert_eq!(sub_w.m[1].carrier(), next_url);
    sub_w.agree(&[0, 1]);
}

/// Astra H3 / Opus L1: Non-admin committers cannot set `final_seqs`, and admin removals must supply an explicit
/// `final_seqs` entry (including explicit `0`) for every removed member key.
#[test]
fn final_seqs_is_admin_only_and_complete_for_all_removed_keys() {
    let mut w = World::new(&["A", "B", "C", "D"]);
    for m in &mut w.m[1..] {
        m.on(None);
    }
    w.found(0, &[1, 2, 3]);
    let carrier = w.m[0].carrier();
    let c_idx = w.m[0].index_of_key(w.m[2].session.key());
    let d_idx = w.m[0].index_of_key(w.m[3].session.key());
    let c_key = Bytes(w.m[2].session.key().to_vec());
    let d_key = Bytes(w.m[3].session.key().to_vec());
    let c_leave = w.m[2].group.as_ref().unwrap().leave(&w.m[2].session).unwrap();

    // 1. Non-admin B cannot set `final_seqs` on a non-removal commit or a leave-based removal.
    let err = refused(&mut w.m[1], Change { carrier: carrier.clone(), final_seqs: vec![(c_key.clone(), 0)], ..Change::default() });
    assert!(err.contains("only an admin sets final_seqs"), "{err}");
    let err = refused(
        &mut w.m[1],
        Change {
            carrier: carrier.clone(),
            remove: vec![c_idx],
            left: vec![c_leave.clone()],
            final_seqs: vec![(c_key.clone(), 0)],
            ..Change::default()
        },
    );
    assert!(err.contains("only an admin sets final_seqs"), "{err}");
    w.refused_past_rules(
        1,
        Aad { carrier: carrier.clone(), left: vec![c_leave.clone()], final_seqs: vec![(c_key.clone(), 0)], ..Aad::default() },
        |b| b.propose_removals([LeafNodeIndex::new(c_idx)]),
        &[0, 2, 3],
        "only an admin sets final_seqs",
    );
    w.read(&[1]);

    // 2. Admin A cannot omit `final_seqs` (empty or partial) on a removal commit.
    let err = refused(&mut w.m[0], Change { carrier: carrier.clone(), remove: vec![c_idx], ..Change::default() });
    assert!(err.contains("every removed member"), "{err}");
    let err = refused(
        &mut w.m[0],
        Change {
            carrier: carrier.clone(),
            remove: vec![c_idx, d_idx],
            final_seqs: vec![(c_key.clone(), 1)],
            ..Change::default()
        },
    );
    assert!(err.contains("every removed member"), "{err}");
    w.refused_past_rules(
        0,
        Aad { carrier: carrier.clone(), final_seqs: vec![(c_key.clone(), 1)], ..Aad::default() },
        |b| b.propose_removals([LeafNodeIndex::new(c_idx), LeafNodeIndex::new(d_idx)]),
        &[1, 2, 3],
        "every removed member",
    );
    w.read(&[0]);

    // 3. Non-admin B CAN commit leave-based removal of C with empty `final_seqs`, and Verdict::Commit populates
    //    exact `removed_keys = [c_key]` for every observer (committer, surviving peer, and removed peer).
    let non_admin_rm = w.m[1].commit(Change { carrier: carrier.clone(), remove: vec![c_idx], left: vec![c_leave], ..Change::default() });
    w.post(non_admin_rm.entry);
    let read = w.read(&[0, 1, 2, 3]);
    for (pos, self_removed) in [(0, false), (1, false), (2, true), (3, false)] {
        assert_eq!(
            read[pos][0].0,
            Verdict::Commit {
                has_removals: true,
                self_removed,
                carrier_changed: false,
                removed_keys: vec![c_key.clone()],
                final_seqs: vec![],
            }
        );
    }
    assert!(!w.m[2].g().active());
    w.agree(&[0, 1, 3]);

    // 4. Admin A removing D with explicit `final_seqs = [(d_key, 0)]` succeeds and populates exact `removed_keys`.
    let d_idx = w.m[0].index_of_key(w.m[3].session.key());
    let admin_rm = w.m[0].commit(Change { carrier, remove: vec![d_idx], final_seqs: vec![(d_key.clone(), 0)], ..Change::default() });
    w.post(admin_rm.entry);
    let read = w.read(&[0, 1, 3]);
    for (pos, self_removed) in [(0, false), (1, false), (2, true)] {
        assert_eq!(
            read[pos][0].0,
            Verdict::Commit {
                has_removals: true,
                self_removed,
                carrier_changed: false,
                removed_keys: vec![d_key.clone()],
                final_seqs: vec![(d_key.clone(), 0)],
            }
        );
    }
    assert_eq!(applied(&read[0][0]).final_seqs, vec![(d_key, 0)]);
    assert!(!w.m[3].g().active());
    w.agree(&[0, 1]);
}

/// Astra H7 / Opus L-N8 / Neon M3: Multi-member non-admin leave-based removal populates sorted unique `removed_keys`
/// matching ONLY the commit's Remove proposals (never unrelated surviving members), with empty `final_seqs`.
#[test]
fn verdict_removed_keys_sorted_unique_for_non_admin_multi_leave_removal() {
    let mut w = World::new(&["A", "B", "C", "D", "E"]);
    for m in &mut w.m[1..] {
        m.on(None);
    }
    w.found(0, &[1, 2, 3, 4]);
    let carrier = w.m[0].carrier();
    let c_idx = w.m[1].index_of_key(w.m[2].session.key());
    let d_idx = w.m[1].index_of_key(w.m[3].session.key());
    let c_key = Bytes(w.m[2].session.key().to_vec());
    let d_key = Bytes(w.m[3].session.key().to_vec());
    let c_leave = w.m[2].group.as_ref().unwrap().leave(&w.m[2].session).unwrap();
    let d_leave = w.m[3].group.as_ref().unwrap().leave(&w.m[3].session).unwrap();
    // E also signs a Leave, but B only removes C and D in this commit.
    let _e_leave = w.m[4].group.as_ref().unwrap().leave(&w.m[4].session).unwrap();

    // Pass indices in descending key order to prove `removed_keys` is sorted unique.
    let remove = if c_key > d_key { vec![c_idx, d_idx] } else { vec![d_idx, c_idx] };
    let mut expected = vec![c_key, d_key];
    expected.sort();

    let commit = w.m[1].commit(Change {
        carrier,
        remove,
        left: vec![c_leave, d_leave],
        ..Change::default()
    });
    w.post(commit.entry);
    let read = w.read(&[0, 1, 2, 3, 4]);
    for (pos, self_removed) in [(0, false), (1, false), (2, true), (3, true), (4, false)] {
        assert_eq!(
            read[pos][0].0,
            Verdict::Commit {
                has_removals: true,
                self_removed,
                carrier_changed: false,
                removed_keys: expected.clone(),
                final_seqs: vec![],
            }
        );
    }
    assert!(w.m[4].g().active());
    w.agree(&[0, 1, 4]);
}

/// Astra H12: Explicit `added` key identities bind every Add commit (`Aad`, `MEMBERS_PSK`, `WELCOME_SIGNED`,
/// `Admission`): in a multi-Add commit while a surviving existing member still holds an un-updated
/// `LeafNodeSource::KeyPackage` leaf, joiners classify every member's `joined` epoch accurately and reject any
/// mismatched or forged `added` set.
#[test]
fn multi_add_with_surviving_keypackage_leaf_classifies_joined_epochs_and_rejects_mismatched_added() {
    use openmls::treesync::LeafNodeSource;

    let mut w = World::new(&["A", "B", "C", "D"]);
    // Epoch 0 -> 1: A adds B; B joins and NEVER updates its leaf (still `LeafNodeSource::KeyPackage`).
    w.found(0, &[1]);
    let b_idx = LeafNodeIndex::new(w.m[0].index_of_key(w.m[1].session.key()));
    assert!(
        matches!(w.m[0].g().mls.public_group().leaf(b_idx).unwrap().leaf_node_source(), LeafNodeSource::KeyPackage(_)),
        "B must remain a surviving KeyPackage leaf"
    );

    // Epoch 1 -> 2: A multi-Adds C and D in a single commit while B is still a KeyPackage leaf.
    let kp_c = w.key_package(2);
    let kp_d = w.key_package(3);
    let carrier = w.m[0].carrier();
    let multi = w.m[0].commit(Change {
        carrier: carrier.clone(),
        add: vec![kp_c.clone(), kp_d.clone()],
        invite: Some(invite()),
        ..Change::default()
    });
    let inner = w.m[0].open_inner(&multi.entry);
    let admission = multi.admission.clone().unwrap();
    let mut expected_added = vec![
        Bytes(w.m[2].session.key().to_vec()),
        Bytes(w.m[3].session.key().to_vec()),
    ];
    expected_added.sort();
    assert_eq!(admission.added, expected_added);

    let pos = w.post(multi.entry);
    w.read(&[0, 1]);
    w.m[2].join(&inner, &admission, pos, &kp_c);
    w.m[3].join(&inner, &admission, pos, &kp_d);
    w.agree(&[0, 1, 2, 3]);

    // Verify exact `joined` epochs across all four members: A=0, B=1, C=2, D=2!
    let mut expected_memberships = vec![
        Membership { key: Bytes(w.m[0].session.key().to_vec()), joined: 0 },
        Membership { key: Bytes(w.m[1].session.key().to_vec()), joined: 1 },
        Membership { key: Bytes(w.m[2].session.key().to_vec()), joined: 2 },
        Membership { key: Bytes(w.m[3].session.key().to_vec()), joined: 2 },
    ];
    expected_memberships.sort();
    for (i, m) in w.m.iter().enumerate() {
        assert_eq!(m.memberships(), expected_memberships, "member {i} memberships mismatch");
    }
    // Surviving KeyPackage leaf B seals a message in epoch 2; both C and D open it cleanly.
    let from_b = w.m[1].send("hello from un-updated B");
    assert_eq!(text(&w.m[2].open(&from_b).unwrap()), "hello from un-updated B");
    assert_eq!(text(&w.m[3].open(&from_b).unwrap()), "hello from un-updated B");

    // Adversarial checks: forged `aad.added` swapping surviving KeyPackage leaf B with co-joiner C is skipped by
    // existing member B (rules check) AND forged Welcomes with mismatched/missing/overlapping `added` or phantom
    // `ended` keys are rejected by `Group::join()`.
    let mut w2 = World::new(&["A", "B", "C", "D"]);
    w2.found(0, &[1]);
    let kp_c2 = w2.key_package(2);
    let kp_d2 = w2.key_package(3);
    let b_key = Bytes(w2.m[1].session.key().to_vec());
    let d_key = Bytes(w2.m[3].session.key().to_vec());

    // 1. Existing member B skips a commit whose `aad.added` swaps B with C.
    let mut swapped_added = vec![b_key, d_key];
    swapped_added.sort();
    let ended_ab = w2.m[0].memberships();
    let psk = Proposal::PreSharedKey(Box::new(PreSharedKeyProposal::new(
        bind(&w2.m[0].provider, &ended_ab, &swapped_added, DEFAULT_CARRIER).unwrap(),
    )));
    let kp_c_in = key_package_in(&w2.m[0].provider, &kp_c2).unwrap();
    let kp_d_in = key_package_in(&w2.m[0].provider, &kp_d2).unwrap();
    w2.refused_past_rules(
        0,
        Aad { invite: Some(invite()), carrier: DEFAULT_CARRIER.into(), added: swapped_added, ..Aad::default() },
        |b| b.propose_adds([kp_c_in, kp_d_in]).add_proposal(psk),
        &[1],
        "do not match Add proposals",
    );
    w2.read(&[0]);

    // 2. Joiner rejects forged Welcomes with missing `own_key` in `added`, overlapping `ended`/`added`, extra
    //    non-tree key in `added`, `commit_aad.added != admission.added`, or phantom non-removed key in `ended`.
    type ForgedMultiFn = fn(&[Membership], &[u8], &[u8]) -> (Vec<Membership>, Vec<Bytes>, Vec<Bytes>);
    type ForgedMultiOut = (Member, Member, Vec<u8>, Admission, Vec<u8>, Vec<u8>);
    let build_multi = |make: ForgedMultiFn| -> ForgedMultiOut {
        let mut w3 = World::new(&["A", "B", "C", "D"]);
        w3.found(0, &[1]);
        let pkg_c = w3.key_package(2);
        let pkg_d = w3.key_package(3);
        let kp_c = key_package_in(&w3.m[0].provider, &pkg_c).unwrap();
        let kp_d = key_package_in(&w3.m[0].provider, &pkg_d).unwrap();
        let base_ended = w3.m[0].memberships();
        let (ended, adm_added, aad_added) = make(&base_ended, w3.m[2].session.key(), w3.m[3].session.key());
        let a = &mut w3.m[0];
        let g = a.group.as_mut().unwrap();
        g.mls.set_aad(serde_json::to_vec(&Aad { invite: Some(invite()), carrier: DEFAULT_CARRIER.into(), added: aad_added, ..Aad::default() }).unwrap());
        let psk = bind(&a.provider, &ended, &adm_added, DEFAULT_CARRIER).unwrap();
        let bundle = g
            .mls
            .commit_builder()
            .consume_proposal_store(false)
            .propose_adds([kp_c, kp_d])
            .add_proposal(Proposal::PreSharedKey(Box::new(PreSharedKeyProposal::new(psk))))
            .load_psks(a.provider.storage())
            .unwrap()
            .build(a.provider.rand(), a.provider.crypto(), &a.session.signer, |_| true)
            .unwrap()
            .stage_commit(&a.provider)
            .unwrap();
        let (commit, welcome, _) = bundle.into_messages();
        let entry = entry_of(&a.session.signer, commit.to_bytes().unwrap());
        let welcome = welcome.unwrap().to_bytes().unwrap();
        let sig = a.session.signer.sign(&welcome_signed(&entry, &serde_json::to_vec(&ended).unwrap(), &serde_json::to_vec(&adm_added).unwrap(), DEFAULT_CARRIER, &welcome)).unwrap();
        let admission = Admission { welcome, memberships: ended, added: adm_added, carrier: DEFAULT_CARRIER.into(), sig };
        let d = w3.m.pop().unwrap();
        let c = w3.m.pop().unwrap();
        (c, d, entry, admission, pkg_c, pkg_d)
    };

    // 2a. `admission.added` missing joiner D's `own_key`.
    let (_, d_mem, entry, adm, _, pkg_d) = build_multi(|ended, c, _| {
        let only_c = vec![Bytes(c.to_vec())];
        (ended.to_vec(), only_c.clone(), only_c)
    });
    assert!(join_error(&d_mem, &entry, &adm, &pkg_d).contains("own key is missing from admitted added keys"));

    // 2b. `admission.added` overlaps `admission.memberships`.
    let (c_mem, _, entry, adm, pkg_c, _) = build_multi(|ended, c, d| {
        let mut overlap = vec![ended[0].key.clone(), Bytes(c.to_vec()), Bytes(d.to_vec())];
        overlap.sort();
        (ended.to_vec(), overlap.clone(), overlap)
    });
    assert!(join_error(&c_mem, &entry, &adm, &pkg_c).contains("overlap pre-Add memberships"));

    // 2c. `admission.added` includes a key not in the joined MLS tree.
    let (c_mem, _, entry, adm, pkg_c, _) = build_multi(|ended, c, d| {
        let mut extra = vec![Bytes(vec![0xdd; 32]), Bytes(c.to_vec()), Bytes(d.to_vec())];
        extra.sort();
        (ended.to_vec(), extra.clone(), extra)
    });
    assert!(join_error(&c_mem, &entry, &adm, &pkg_c).contains("absent from the joined group"));

    // 2d. `commit_aad.added != admission.added`.
    let (c_mem, _, entry, adm, pkg_c, _) = build_multi(|ended, c, d| {
        let mut real_added = vec![Bytes(c.to_vec()), Bytes(d.to_vec())];
        real_added.sort();
        (ended.to_vec(), real_added, vec![])
    });
    assert!(join_error(&c_mem, &entry, &adm, &pkg_c).contains("commit AAD added keys do not match"));

    // 2e. Phantom key in `ended` absent from joined tree (with no removal).
    let (c_mem, _, entry, adm, pkg_c, _) = build_multi(|ended, c, d| {
        let mut with_phantom = ended.to_vec();
        with_phantom.push(Membership { key: Bytes(vec![0xee; 32]), joined: 0 });
        with_phantom.sort();
        let mut real_added = vec![Bytes(c.to_vec()), Bytes(d.to_vec())];
        real_added.sort();
        (with_phantom, real_added.clone(), real_added)
    });
    assert!(join_error(&c_mem, &entry, &adm, &pkg_c).contains("absent from the joined group"));
}

/// Neon L1 / L4: `Group::open` rejects messages from removed members before MLS decryption (zero storage writes),
/// and `is_storage_error` walks the full `anyhow::Error` chain.
#[test]
fn open_rejects_removed_member_before_mls_decrypt_and_is_storage_error_walks_chain() {
    let mut w = World::new(&["A", "B"]);
    w.found(0, &[1]);
    let from_b = w.m[1].send("in flight before removal");
    let b_idx = w.m[0].index_of_key(w.m[1].session.key());
    let b_key = Bytes(w.m[1].session.key().to_vec());
    let carrier = w.m[0].carrier();
    let rm = w.m[0].commit(Change { carrier, remove: vec![b_idx], final_seqs: vec![(b_key, 1)], ..Change::default() });
    w.post(rm.entry);
    w.read(&[0, 1]);

    // Pre-decrypt membership check rejects without touching OpenMLS storage rows.
    let before = w.m[0].provider.rows();
    let err = w.m[0].open(&from_b).unwrap_err().to_string();
    assert!(err.contains("no current membership"), "{err}");
    assert_eq!(w.m[0].provider.rows(), before, "pre-decrypt rejection must not mutate OpenMLS storage");

    // `is_storage_error` walks wrapped error chains.
    let direct_sql: anyhow::Error = rusqlite::Error::InvalidQuery.into();
    let wrapped_sql = direct_sql.context("outer wrapper").context("second wrapper");
    assert!(is_storage_error(&wrapped_sql));
    assert!(!is_storage_error(&anyhow::anyhow!("invalid wire").context("outer")));
}
