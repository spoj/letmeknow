//! Groups on our API, and the openmls behaviour the group log relies on: storage that commits and rolls back with our
//! records, forged messages that leave no trace, commits from one's own leaf, two epochs of keys, publish-once
//! enforcement, immediate post-removal silence, and consensus-bound single carrier URLs.

use super::*;
use crate::provider::SqliteProvider;
use lmk_proto::group::{ChatMessage, Device, Service};
use sha2::{Digest, Sha256};
use std::path::Path;

pub(crate) fn service(domain: &str) -> Service {
    Service::Serve { key: key().into(), domain: domain.into(), rest: Default::default() }
}

const DOMAIN: &str = "lmk.example";
const DEFAULT_CARRIER: &str = "https://lmk.example";

fn key() -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key().to_bytes()
}

pub(crate) fn settings() -> Settings {
    Settings {
        protocol: PROTOCOL,
        carry: 7,
        update: lmk_proto::group::UPDATE,
        membership: service(DOMAIN),
        carrier: Carrier::Directory,
        admins: vec![],
        admitted: vec![],
    }
}

pub(crate) fn leaf() -> Leaf { Leaf { device: None } }

pub(crate) fn device(seed: u8) -> ed25519_dalek::SigningKey { ed25519_dalek::SigningKey::from_bytes(&[seed; 32]) }

fn key_of(device: &ed25519_dalek::SigningKey) -> Bytes { Bytes(device.verifying_key().to_bytes().to_vec()) }

fn invite() -> Invited { Invited::new(Bytes(vec![7; 32]), 0, &[7; 16]) }

fn group_of(entry: &[u8]) -> [u8; 16] {
    let MlsMessageBodyIn::PrivateMessage(message) = parse::<MlsMessageIn>(&Entry::parse(entry).unwrap().commit).unwrap().extract() else { panic!() };
    message.group_id().as_slice().try_into().unwrap()
}

type Read = (Verdict, Option<Applied>);

pub(crate) struct Member {
    pub provider: SqliteProvider,
    pub session: Session,
    pub group: Option<Group>,
    pub pos: usize,
    sent: Vec<([u8; 32], u64)>,
}

impl Member {
    pub fn new(provider: SqliteProvider, _name: &str) -> Self {
        let session = Session::create(&provider, |_| leaf()).unwrap();
        let mut member = Member { provider, session, group: None, pos: 0, sent: Vec::new() };
        member.on(Some(&device(0)));
        member
    }

    pub fn on(&mut self, device: Option<&ed25519_dalek::SigningKey>) {
        let leaf = Leaf { device: device.map(|d| Device::sign(d, self.session.key())) };
        self.session.set_leaf(&self.provider, leaf).unwrap();
    }

    pub fn g(&mut self) -> &mut Group { self.group.as_mut().unwrap() }
    pub fn gr(&self) -> &Group { self.group.as_ref().unwrap() }
    pub fn memberships(&self) -> Vec<Membership> { self.gr().memberships().to_vec() }
    pub fn carrier(&self) -> String { self.gr().carrier().to_owned() }

    pub fn commit(&mut self, change: Change) -> Commit {
        self.group.as_mut().unwrap().commit(&self.provider, &self.session, change).unwrap()
    }

    pub fn commit_update(&mut self) -> Commit {
        let carrier = self.carrier();
        self.commit(Change { carrier, ..Change::default() })
    }

    pub fn commit_add(&mut self, add: Vec<Vec<u8>>) -> Commit {
        let carrier = self.carrier();
        self.commit(Change { carrier, add, invite: Some(invite()), ..Change::default() })
    }

    pub fn cancel(&mut self) { self.group.as_mut().unwrap().cancel(&self.provider).unwrap(); }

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

    pub fn seal(&mut self, plaintext: &[u8]) -> Vec<u8> {
        self.group.as_mut().unwrap().seal(&self.provider, &self.session, plaintext).unwrap()
    }

    pub fn open(&mut self, bytes: &[u8]) -> Result<Opened> {
        self.group.as_mut().unwrap().open(&self.provider, bytes)
    }

    pub fn open_inner(&self, wire: &[u8]) -> Vec<u8> {
        self.group.as_ref().unwrap().open_entry(&self.provider, wire).unwrap()
    }

    pub fn seal_inner(&self, inner: &[u8]) -> Vec<u8> {
        self.group.as_ref().unwrap().seal_entry(&self.provider, inner).unwrap()
    }

    pub fn index_of_key(&self, key: &[u8]) -> u32 {
        self.group.as_ref().unwrap().members().iter().find(|m| m.key == key).unwrap().index
    }

    pub fn join(&mut self, entry: &[u8], admission: &Admission, pos: usize, package: &[u8]) {
        let reference = key_package_reference(&self.provider, package).unwrap();
        self.group = Some(Group::join(&self.provider, entry, admission, &reference, &group_of(entry), DOMAIN, &key()).unwrap());
        self.pos = pos;
    }

    fn copy(&self) -> Self {
        let provider = self.provider.copy();
        let session = Session::load(&provider).unwrap();
        let group = self.group.as_ref().map(|group| Group::load(&provider, group.id()).unwrap());
        Member { provider, session, group, pos: self.pos, sent: self.sent.clone() }
    }
}

pub(crate) fn memory() -> SqliteProvider { SqliteProvider::open(Path::new(":memory:")).unwrap() }

pub(crate) fn message(text: &str) -> serde_json::Value {
    serde_json::to_value(ChatMessage { content: text.into(), to: vec![], urgent: false, attachment: None, sent_at: None }).unwrap()
}

fn text(opened: &Opened) -> &str { opened.header.payload["content"].as_str().expect("a message") }

fn entry_of(signer: &SignatureKeyPair, commit: Vec<u8>) -> Vec<u8> {
    Entry { sig: signer.sign(&signed(&commit)).unwrap(), commit }.encode()
}

fn stranger() -> SignatureKeyPair {
    let key = ed25519_dalek::SigningKey::from_bytes(&crate::random());
    SignatureKeyPair::from_raw(SignatureScheme::ED25519, key.to_bytes().to_vec(), key.verifying_key().to_bytes().to_vec())
}

fn carrier_aad(carrier: &str) -> Vec<u8> {
    serde_json::to_vec(&Aad { carrier: carrier.to_owned(), ..Aad::default() }).unwrap()
}

/// Creates a raw `MlsGroup` bypassing `Group::create` validation, for adversarial join/load tests.
fn raw_group(m: &mut Member, s: &Settings, leaf_data: &Leaf) -> [u8; 16] {
    let cfg = MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .capabilities(capabilities())
        .with_group_context_extensions(context_extensions(s).unwrap())
        .with_leaf_node_extensions(leaf_extensions(leaf_data).unwrap())
        .unwrap()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(PAST_EPOCHS)
        .lifetime(creator_lifetime())
        .build();
    let id = crate::random::<16>();
    let mls = MlsGroup::new_with_group_id(&m.provider, &m.session.signer, &cfg, GroupId::from_slice(&id), m.session.with_key()).unwrap();
    let memberships = vec![Membership { key: Bytes(m.session.key().to_vec()), joined: 0 }];
    m.group = Some(Group { state: State { memberships, carrier: DEFAULT_CARRIER.into(), ..State::default() }, mls });
    m.group.as_ref().unwrap().save(&m.provider).unwrap();
    id
}

/// Stages a raw Add commit + signed `Admission` bypassing `Group::commit`/`rules`, for adversarial `Group::join` tests.
#[allow(clippy::too_many_arguments)]
pub(crate) fn stage_raw_add(
    a: &mut Member,
    pkgs: &[&[u8]],
    ended: Vec<Membership>,
    adm_added: Vec<Bytes>,
    aad_added: Vec<Bytes>,
    aad_carrier: &str,
    adm_carrier: &str,
    bind_psk: bool,
    extra: impl for<'a> FnOnce(CommitBuilder<'a, Initial>) -> CommitBuilder<'a, Initial>,
) -> (Vec<u8>, Admission) {
    let kps: Vec<_> = pkgs.iter().map(|p| key_package_in(&a.provider, p).unwrap()).collect();
    let psk = bind_psk.then(|| bind(&a.provider, &ended, &adm_added, adm_carrier).unwrap());
    let g = a.group.as_mut().unwrap();
    g.mls.set_aad(serde_json::to_vec(&Aad { invite: Some(invite()), carrier: aad_carrier.into(), added: aad_added, ..Aad::default() }).unwrap());
    let mut builder = extra(g.mls.commit_builder().consume_proposal_store(false).propose_adds(kps));
    if let Some(psk) = psk {
        builder = builder.add_proposal(Proposal::PreSharedKey(Box::new(PreSharedKeyProposal::new(psk))));
    }
    let bundle = builder
        .load_psks(a.provider.storage()).unwrap()
        .build(a.provider.rand(), a.provider.crypto(), &a.session.signer, |_| true).unwrap()
        .stage_commit(&a.provider).unwrap();
    let (commit, welcome, _) = bundle.into_messages();
    let entry = entry_of(&a.session.signer, commit.to_bytes().unwrap());
    let welcome = welcome.unwrap().to_bytes().unwrap();
    let sig = a.session.signer.sign(&welcome_signed(&entry, &serde_json::to_vec(&ended).unwrap(), &serde_json::to_vec(&adm_added).unwrap(), adm_carrier, &welcome)).unwrap();
    (entry, Admission { welcome, memberships: ended, added: adm_added, carrier: adm_carrier.into(), sig })
}

fn unruled(m: &mut Member, aad: Aad, propose: impl for<'a> FnOnce(CommitBuilder<'a, Initial>) -> CommitBuilder<'a, Initial>) -> Vec<u8> {
    let group = m.group.as_mut().unwrap();
    group.mls.set_aad(serde_json::to_vec(&aad).unwrap());
    let builder = propose(group.mls.commit_builder().consume_proposal_store(false).force_self_update(true));
    let bundle = builder
        .load_psks(m.provider.storage()).unwrap()
        .build(m.provider.rand(), m.provider.crypto(), &m.session.signer, |_| true).unwrap()
        .stage_commit(&m.provider).unwrap();
    let entry = entry_of(&m.session.signer, bundle.into_messages().0.to_bytes().unwrap());
    let wire = group.seal_entry(&m.provider, &entry).unwrap();
    group.state.scratch.pending = Some(PendingOwn {
        posted: Posted { inner: Bytes(entry), wire: Bytes(wire.clone()), add_refs: vec![], admission: None },
        aad,
    });
    wire
}

fn refused(m: &mut Member, change: Change) -> String {
    m.group.as_mut().unwrap().commit(&m.provider, &m.session, change).err().expect("refused").to_string()
}

fn join_error(m: &Member, entry: &[u8], admission: &Admission, package: &[u8]) -> String {
    let reference = key_package_reference(&m.provider, package).unwrap();
    Group::join(&m.provider, entry, admission, &reference, &group_of(entry), DOMAIN, &key()).err().expect("refused").to_string()
}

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

    fn found(&mut self, creator: usize, others: &[usize]) {
        let c = &mut self.m[creator];
        c.group = Some(Group::create(&c.provider, &c.session, &settings(), DEFAULT_CARRIER).unwrap());
        let adds: Vec<_> = others.iter().map(|&i| self.m[i].session.key_package(&self.m[i].provider).unwrap()).collect();
        let carrier = self.m[creator].carrier();
        let commit = self.m[creator].commit(Change { carrier, add: adds.clone(), invite: Some(invite()), ..Change::default() });
        let (inner, admission) = (self.m[creator].open_inner(&commit.entry), commit.admission.clone().unwrap());
        let pos = self.post(commit.entry);
        self.read(&[creator]);
        for (&i, package) in others.iter().zip(adds) {
            self.m[i].join(&inner, &admission, pos, &package);
        }
    }

    fn add(&mut self, by: usize, joiner: usize, readers: &[usize]) {
        let package = self.key_package(joiner);
        let carrier = self.m[by].carrier();
        let commit = self.m[by].commit(Change { carrier, add: vec![package.clone()], invite: Some(invite()), ..Change::default() });
        let (inner, admission) = (self.m[by].open_inner(&commit.entry), commit.admission.clone().unwrap());
        let pos = self.post(commit.entry);
        self.read(readers);
        self.m[joiner].join(&inner, &admission, pos, &package);
    }

    fn settle(&mut self, by: usize, edit: impl FnOnce(&mut Settings), readers: &[usize]) {
        let mut settings = self.m[by].g().settings();
        edit(&mut settings);
        let carrier = match &settings.carrier {
            Carrier::Mailbox { url, .. } => url.clone(),
            _ => self.m[by].carrier(),
        };
        let commit = self.m[by].commit(Change { carrier, settings: Some(settings), ..Change::default() });
        self.post(commit.entry);
        self.read(readers);
    }

    fn refused_past_rules(&mut self, i: usize, aad: Aad, propose: impl for<'a> FnOnce(CommitBuilder<'a, Initial>) -> CommitBuilder<'a, Initial>, readers: &[usize], why: &str) {
        let mut liar = self.m[i].copy();
        let wire = unruled(&mut liar, aad, propose);
        self.post(wire);
        for reader in self.read(readers) {
            assert!(matches!(&reader[0].0, Verdict::Skipped { reason } if reason.contains(why)), "{:?}", reader[0].0);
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
            assert_eq!((g.epoch(), g.epoch_authenticator().to_vec(), g.carrier().to_owned(), g.memberships().to_vec()), first, "member {i} diverged");
        }
    }

    fn key_package(&self, i: usize) -> Vec<u8> { self.m[i].session.key_package(&self.m[i].provider).unwrap() }
}

fn is_commit(read: &Read) -> bool { read.1.is_some() }
fn applied(read: &Read) -> &Applied { read.1.as_ref().expect("a commit") }

#[test]
fn commit_race() {
    let mut w = World::new(&["A", "B", "C", "D"]);
    w.found(0, &[1, 2]);
    let e = w.m[0].g().epoch();
    let carrier = w.m[0].carrier();
    let a = w.m[0].commit_update();
    let kp_d = w.key_package(3);
    let b = w.m[1].commit(Change { carrier, add: vec![kp_d.clone()], invite: Some(invite()), ..Change::default() });
    assert!(w.m[0].g().posted().is_some() && w.m[1].g().posted().is_some());
    w.post(a.entry);
    w.post(b.entry);
    let read = w.read(&[0, 1, 2]);
    assert!(matches!(applied(&read[0][0]), Applied { own: true, .. }));
    assert!(matches!(applied(&read[1][0]), Applied { own: false, .. }));
    assert!(matches!(read[1][1].0, Verdict::Skipped { .. }) && matches!(read[2][1].0, Verdict::Skipped { .. }));
    assert!(w.m[1].g().posted().is_none() && w.m[1].g().epoch() == e + 1);
    w.agree(&[0, 1, 2]);

    let carrier = w.m[1].carrier();
    let b2 = w.m[1].commit(Change { carrier, add: vec![kp_d.clone()], invite: Some(invite()), ..Change::default() });
    let (inner, admission) = (w.m[1].open_inner(&b2.entry), b2.admission.clone().unwrap());
    let pos = w.post(b2.entry);
    let read = w.read(&[0, 1, 2]);
    let Applied { added, by, .. } = applied(&read[0][0]);
    assert_eq!((added[0].key.as_slice(), *by), (w.m[3].session.key(), w.m[1].gr().own_index()));
    w.m[3].join(&inner, &admission, pos, &kp_d);
    w.agree(&[0, 1, 2, 3]);
    let added = w.m[0].g().added().last().unwrap().clone();
    assert_eq!((added.member.0, added.epoch), (w.m[3].session.key().to_vec(), e + 2));

    let _unposted = w.m[2].commit_update();
    w.m[2].cancel();
    let hi = w.m[2].send("still here");
    assert_eq!(text(&w.m[0].open(&hi).unwrap()), "still here");
    w.agree(&[0, 1, 2, 3]);
}

#[test]
fn junk_is_skipped() {
    let mut w = World::new(&["A", "B", "C", "D", "X"]);
    w.found(0, &[1, 2, 3]);
    let old = w.m[1].commit_update();
    let p_old = w.post(old.entry);
    w.read(&[0, 1, 2, 3]);
    w.post(b"\xde\xad\xbe\xef".to_vec());
    w.post(w.log[p_old - 1].clone());
    let app = w.m[3].send("hello");
    w.post_inner(Entry { commit: app, sig: vec![0; 64] }.encode());
    let x = &mut w.m[4];
    x.group = Some(Group::create(&x.provider, &x.session, &settings(), DEFAULT_CARRIER).unwrap());
    let foreign = w.m[4].commit_update();
    w.post(foreign.entry);
    // A removes C; C, not having read it, commits an update and then a removal of A.
    let (c, c_key, carrier) = (w.m[0].index_of_key(w.m[2].session.key()), Bytes(w.m[2].session.key().to_vec()), w.m[0].carrier());
    let remove_c = w.m[0].commit(Change { carrier: carrier.clone(), remove: vec![c], final_seqs: vec![(c_key, 0)], ..Change::default() });
    w.post(remove_c.entry);
    let c_update = w.m[2].commit_update();
    w.post(c_update.entry);
    w.m[2].cancel();
    let (a, a_key) = (w.m[2].index_of_key(w.m[0].session.key()), Bytes(w.m[0].session.key().to_vec()));
    let c_remove_a = w.m[2].commit(Change { carrier, remove: vec![a], final_seqs: vec![(a_key, 0)], ..Change::default() });
    w.post(c_remove_a.entry);
    let read = w.read(&[0, 1, 3, 2]);
    for reader in &read[..3] {
        assert_eq!(reader.iter().map(is_commit).collect::<Vec<_>>(), [false, false, false, false, true, false, false]);
    }
    assert!(matches!(applied(&read[3][4]), Applied { gone: true, .. }) && !w.m[2].g().active());
    w.agree(&[0, 1, 3]);
    let hi = w.m[1].send("after the junk");
    assert_eq!(text(&w.m[0].open(&hi).unwrap()), "after the junk");
    assert_eq!(text(&w.m[3].open(&hi).unwrap()), "after the junk");
    let next = w.m[3].commit_update();
    w.post(next.entry);
    w.read(&[0, 1, 3]);
    w.agree(&[0, 1, 3]);
}

/// A commit entry requires its committer's signature, holds no Welcome, and never applies through `Group::open`.
#[test]
fn commit_entry_requires_signature_and_never_opens_as_message() {
    let mut w = World::new(&["A", "B", "C", "D"]);
    w.found(0, &[1, 2]);
    let kp = w.key_package(3);
    let carrier = w.m[1].carrier();
    let commit = w.m[1].commit(Change { carrier, add: vec![kp], invite: Some(invite()), ..Change::default() });
    let inner = w.m[0].open_inner(&commit.entry);
    let Entry { commit: bytes, .. } = Entry::parse(&inner).unwrap();
    assert_eq!(inner.len(), 1 + 4 + bytes.len() + 64, "an entry is its commit and signature");
    assert!(w.m[0].open(&bytes).is_err(), "a commit never applies through open()");
    w.post_inner(entry_of(&stranger(), bytes));
    let read = w.read(&[0, 2]);
    assert!(read.iter().flatten().all(|read| matches!(&read.0, Verdict::Skipped { reason, .. } if reason.contains("did not sign"))));
    w.post(commit.entry);
    let read = w.read(&[0, 1, 2]);
    assert!(read.iter().all(|reader| is_commit(reader.last().unwrap())));
    w.agree(&[0, 1, 2]);
}

/// Proof: `max_past_epochs(1)` retains 1 past epoch, and OpenMLS's out-of-order window is 1,000 generations
/// (999 behind opens, 1,000 behind is lost, ascending past 1,000 opens cleanly).
#[test]
fn two_epochs_of_keys_and_out_of_order_window() {
    let mut w = World::new(&["A", "B", "C"]);
    w.found(0, &[1, 2]);
    let e0 = w.m[0].g().epoch();
    let (m1, m2) = (w.m[0].send("m1"), w.m[0].send("m2"));
    let c1 = w.m[1].commit_update();
    w.post(c1.entry);
    w.read(&[0, 1, 2]);
    let opened = w.m[1].open(&m1).unwrap();
    assert_eq!((text(&opened), opened.epoch, opened.id), ("m1", e0, held::id(&opened.plaintext)));
    assert!(w.m[1].open(&m1).is_err(), "a used key is gone");
    let c2 = w.m[1].commit_update();
    w.post(c2.entry);
    w.read(&[0, 1, 2]);
    assert!(w.m[1].open(&m2).is_err() && w.m[2].open(&m1).is_err(), "two commits on, epoch keys are gone");

    let batch: Vec<_> = (1..=1_100).map(|i| w.m[0].send(&format!("n{i}"))).collect();
    // 1000 behind fails; 999 behind opens; in-order past 1000 opens cleanly.
    let mut boundary_999 = w.m[1].copy();
    for bytes in &batch[1..1_000] {
        boundary_999.open(bytes).unwrap();
    }
    assert_eq!(text(&boundary_999.open(&batch[0]).unwrap()), "n1");
    let mut boundary_1000 = w.m[1].copy();
    for bytes in &batch[1..1_001] {
        boundary_1000.open(bytes).unwrap();
    }
    assert!(boundary_1000.open(&batch[0]).is_err());
    let mut jump = w.m[1].copy();
    assert_eq!(text(&jump.open(&batch[1_099]).unwrap()), "n1100");
    assert!(jump.open(&batch[50]).is_err());
    assert_eq!(text(&jump.open(&batch[150]).unwrap()), "n151");
    for (i, bytes) in batch.iter().enumerate() {
        assert_eq!(text(&w.m[1].open(bytes).unwrap()), format!("n{}", i + 1));
    }
}

/// Proof: a message that openmls rejects leaves no trace, so the sender's real messages still open.
#[test]
fn a_forged_message_leaves_no_trace() {
    let mut w = World::new(&["A", "B"]);
    w.found(0, &[1]);
    let first = w.m[1].send("first");
    let mut forger = w.m[1].copy();
    let forged = forger.group.as_mut().unwrap().mls.create_message(&forger.provider, &stranger(), &serde_json::to_vec(&message("forged")).unwrap()).unwrap().to_bytes().unwrap();
    let second = w.m[1].send("second");
    let message = parse::<MlsMessageIn>(&forged).unwrap().try_into_protocol_message().unwrap();
    let a = &mut w.m[0];
    assert!(a.group.as_mut().unwrap().mls.process_message(&a.provider, message).is_err());
    assert_eq!(text(&a.open(&second).unwrap()), "second");
    assert_eq!(text(&a.open(&first).unwrap()), "first");
}

/// Proof: one SQLite connection, openmls storage borrowing it; savepoint rollback & crash undo both openmls and lmk writes.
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
    let (inner, admission) = (a.open_inner(&commit.entry), commit.admission.clone().unwrap());
    a.read(&[commit.entry]);
    b.join(&inner, &admission, 1, &kp);
    let id = a.g().id().to_vec();
    let (one, two) = (b.send("one"), b.send("two"));

    a.provider.begin().unwrap();
    let sp = a.provider.begin_savepoint().unwrap();
    assert_eq!(text(&a.group.as_mut().unwrap().open(&a.provider, &one).unwrap()), "one");
    a.provider.put(b"opened", b"one").unwrap();
    sp.rollback().unwrap();
    a.g().mls = MlsGroup::load(a.provider.storage(), &GroupId::from_slice(&id)).unwrap().unwrap();
    assert_eq!(a.provider.get(b"opened").unwrap(), None);
    assert_eq!(text(&a.group.as_mut().unwrap().open(&a.provider, &one).unwrap()), "one");
    a.provider.put(b"opened", b"one").unwrap();
    a.provider.commit().unwrap();

    a.provider.begin().unwrap();
    assert_eq!(text(&a.open(&two).unwrap()), "two");
    a.provider.put(b"opened", b"two").unwrap();
    drop(a);
    let provider = SqliteProvider::open(&dir.join("a.db")).unwrap();
    let (session, group) = (Session::load(&provider).unwrap(), Group::load(&provider, &id).unwrap());
    let mut a = Member { provider, session, group: Some(group), pos: 1, sent: Vec::new() };
    assert_eq!(a.provider.get(b"opened").unwrap().unwrap(), b"one");
    assert_eq!(text(&a.open(&two).unwrap()), "two");
    assert!(a.open(&one).is_err());
    drop(a);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Proof: own commit, copied state's commit, and stranger-signed junk under own leaf index are told apart.
#[test]
fn commits_from_ones_own_leaf_are_told_apart() {
    let mut w = World::new(&["A", "B"]);
    w.found(0, &[1]);
    let mut copy = w.m[0].copy();
    let junk = copy.commit_update();
    let Entry { commit, .. } = Entry::parse(&copy.open_inner(&junk.entry)).unwrap();
    w.post_inner(entry_of(&stranger(), commit));
    copy.cancel();
    let copied = copy.commit_update();
    w.post(copied.entry);
    let read = w.read(&[0, 1]);
    assert!(matches!(&read[0][0].0, Verdict::Skipped { reason, .. } if reason.contains("this session's leaf")));
    assert_eq!(read[0][1].0, Verdict::Copied);
    assert!(matches!(&read[1][0].0, Verdict::Skipped { reason, .. } if reason.contains("did not sign")));
    assert!(is_commit(&read[1][1]));

    let mut w = World::new(&["A", "B"]);
    w.found(0, &[1]);
    let mut copy = w.m[0].copy();
    let own = w.m[0].commit_update();
    let copied = copy.commit_update();
    w.post(own.entry);
    w.post(copied.entry);
    let read = w.read(&[0]);
    assert!(matches!(applied(&read[0][0]), Applied { own: true, .. }));
    assert!(matches!(read[0][1].0, Verdict::Skipped { .. }));
}

#[test]
fn settings_leaf_data_and_key_packages() {
    let mut w = World::new(&["A", "B", "C", "D"]);
    w.found(0, &[1, 2]);
    assert!(w.m[2].g().mls.extensions().required_capabilities().is_some());
    // KeyPackage lifetime is unbounded and deletion restores exact rows.
    let kp_peek = key_package_in(&w.m[0].provider, &w.key_package(0)).unwrap();
    assert_eq!((kp_peek.life_time().not_before(), kp_peek.life_time().not_after()), (0, u64::MAX));
    let before = w.m[0].provider.rows();
    let temp_kp = w.key_package(0);
    assert_ne!(w.m[0].provider.rows(), before);
    delete_key_package(&w.m[0].provider, &temp_kp).unwrap();
    assert_eq!(w.m[0].provider.rows(), before);

    // Settings survive Welcome.
    w.add(2, 3, &[0, 1, 2]);
    let admins = vec![Bytes(w.m[0].session.key().to_vec()), key_of(&device(0))];
    assert_eq!(w.m[3].g().settings(), Settings { admins, ..settings() });
    w.agree(&[0, 1, 2, 3]);

    // Leaf data updates propagate and survive a subsequent key update.
    let leaves: Vec<_> = w.m[0].g().members().into_iter().map(|m| m.leaf).collect();
    assert_eq!(leaves, [0, 1, 2, 3].map(|i| w.m[i].session.leaf.clone()));
    let b = w.m[2].index_of_key(w.m[1].session.key());
    let moved = Leaf { device: Some(Device::sign(&device(2), w.m[1].session.key())) };
    let carrier = w.m[1].carrier();
    let c1 = w.m[1].commit(Change { carrier, leaf: Some(moved.clone()), ..Change::default() });
    w.post(c1.entry);
    w.read(&[0, 1, 2, 3]);
    for m in &mut w.m {
        assert_eq!(m.g().members()[b as usize].leaf, moved);
    }
    let c2 = w.m[1].commit_update();
    w.post(c2.entry);
    w.read(&[0, 1, 2, 3]);
    assert_eq!(w.m[0].g().members()[b as usize].leaf, moved);
    w.agree(&[0, 1, 2, 3]);
}

/// Commits that break the app's rules (settings mutation, proposal by reference) are skipped by everyone.
#[test]
fn rules_bind_everyone() {
    let mut w = World::new(&["A", "B", "C", "E"]);
    w.found(0, &[1, 2]);
    let mut changed = w.m[1].g().settings();
    changed.protocol = PROTOCOL + 1;
    let wire = unruled(&mut w.m[1], Aad { carrier: DEFAULT_CARRIER.into(), ..Aad::default() }, |b| {
        b.propose_group_context_extensions(context_extensions(&changed).unwrap()).unwrap()
    });
    w.post(wire);
    let read = w.read(&[0, 1, 2]);
    assert!(matches!(&read[1][0].0, Verdict::Skipped { reason } if reason.contains("more than the admins, admitted devices, and carrier")));
    assert!(read.iter().all(|r| !is_commit(&r[0])));
    w.agree(&[0, 1, 2]);

    // Proposal by reference is skipped by every member.
    let kp = key_package_in(&w.m[3].provider, &w.key_package(3)).unwrap();
    let b = &mut w.m[1];
    let proposal = b.group.as_mut().unwrap().mls.propose_add_member(&b.provider, &b.session.signer, &kp).unwrap().0.to_bytes().unwrap();
    let c = &mut w.m[2];
    let carrier = c.carrier();
    let group = c.group.as_mut().unwrap();
    let msg = parse::<MlsMessageIn>(&proposal).unwrap().try_into_protocol_message().unwrap();
    let ProcessedMessageContent::ProposalMessage(queued) = group.mls.process_message(&c.provider, msg).unwrap().into_content() else { panic!() };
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
    assert!(read.iter().all(|r| r.iter().all(|a| !is_commit(a))));
    assert!(matches!(&read[2][1].0, Verdict::Skipped { reason } if reason.contains("reference")));
    w.agree(&[0, 1, 2]);
}

/// Immediate post-removal silence before MLS decrypt (zero storage writes), while active members' prior-epoch messages
/// still open; also verifies `is_storage_error` chain walk.
#[test]
fn removed_member_silenced_before_mls_decrypt_while_active_past_epoch_opens() {
    let mut w = World::new(&["A", "B", "C"]);
    w.found(0, &[1, 2]);
    let (from_c, from_b) = (w.m[2].send("before removal"), w.m[1].send("in flight from active B"));
    let (c_idx, c_key) = (w.m[0].index_of_key(w.m[2].session.key()), w.m[2].session.key().to_vec());
    let final_seqs = vec![(Bytes(c_key.clone()), 1)];
    let carrier = w.m[0].carrier();
    let commit = w.m[0].commit(Change { carrier, remove: vec![c_idx], final_seqs: final_seqs.clone(), ..Change::default() });
    w.post(commit.entry);
    let read = w.read(&[0, 1, 2]);
    for (idx, self_removed) in [(0, false), (2, true)] {
        assert_eq!(read[idx][0].0, Verdict::Commit { has_removals: true, self_removed, carrier_changed: false, removed_keys: vec![Bytes(c_key.clone())], final_seqs: final_seqs.clone() });
    }
    assert_eq!((applied(&read[0][0]).removed[0].key.as_slice(), &applied(&read[0][0]).final_seqs), (c_key.as_slice(), &final_seqs));
    assert!(!w.m[2].g().active());
    w.agree(&[0, 1]);

    // Pre-decrypt membership check rejects without mutating OpenMLS storage.
    let before = w.m[0].provider.rows();
    assert!(w.m[0].open(&from_c).unwrap_err().to_string().contains("no current membership"));
    assert_eq!(w.m[0].provider.rows(), before, "pre-decrypt rejection must not mutate OpenMLS storage");
    assert_eq!(text(&w.m[0].open(&from_b).unwrap()), "in flight from active B");

    // `is_storage_error` walks wrapped error chains.
    let wrapped: anyhow::Error = anyhow::Error::from(rusqlite::Error::InvalidQuery).context("outer").context("second");
    assert!(is_storage_error(&wrapped));
    assert!(!is_storage_error(&anyhow::anyhow!("invalid wire").context("outer")));
}

#[test]
fn another_protocol_is_refused_at_join_and_load() {
    let mut w = World::new(&["A", "B"]);
    w.m[0].group = Some(Group::create(&w.m[0].provider, &w.m[0].session, &settings(), DEFAULT_CARRIER).unwrap());
    let mut future = w.m[0].g().settings();
    future.protocol = PROTOCOL + 1;
    let package = w.key_package(1);
    let (ended, added, carrier) = (w.m[0].memberships(), vec![Bytes(w.m[1].session.key().to_vec())], w.m[0].carrier());
    let (entry, admission) = stage_raw_add(&mut w.m[0], &[&package], ended, added.clone(), added, &carrier, &carrier, true, |b| {
        b.propose_group_context_extensions(context_extensions(&future).unwrap()).unwrap()
    });
    let a = &mut w.m[0];
    a.group.as_mut().unwrap().mls.merge_pending_commit(&a.provider).unwrap();
    let id = a.g().id().to_vec();
    assert!(join_error(&w.m[1], &entry, &admission, &package).contains(&format!("protocol {}", PROTOCOL + 1)));
    assert!(Group::load(&w.m[0].provider, &id).err().unwrap().to_string().contains(&format!("protocol {}", PROTOCOL + 1)));

    let mut v16 = Member::new(memory(), "V16");
    let v16_s = Settings { protocol: 16, admins: vec![Bytes(v16.session.key().to_vec())], ..settings() };
    let v16_leaf = v16.session.leaf.clone();
    let v16_id = raw_group(&mut v16, &v16_s, &v16_leaf);
    assert!(Group::load(&v16.provider, &v16_id).err().unwrap().to_string().contains("protocol 16"));
}

#[test]
fn state_survives_a_restart() {
    let dir = std::env::temp_dir().join(format!("lmk-core-restart-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut log = Vec::new();
    let mut a = Member::new(SqliteProvider::open(&dir.join("a.db")).unwrap(), "A");
    let mut b = Member::new(SqliteProvider::open(&dir.join("b.db")).unwrap(), "B");
    a.group = Some(Group::create(&a.provider, &a.session, &settings(), DEFAULT_CARRIER).unwrap());
    let kp = b.session.key_package(&b.provider).unwrap();
    let carrier = a.carrier();
    let commit = a.commit(Change { carrier, add: vec![kp.clone()], invite: Some(invite()), ..Change::default() });
    let (inner, admission) = (a.open_inner(&commit.entry), commit.admission.clone().unwrap());
    log.push(commit.entry);
    a.read(&log);
    let id = a.g().id().to_vec();
    b.join(&inner, &admission, 1, &kp);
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
    let (session, group) = (Session::load(&provider).unwrap(), Group::load(&provider, &id).unwrap());
    assert_eq!(group.posted().unwrap(), pending.entry);
    assert_eq!(group.state.scratch.pending.as_ref().unwrap().posted.add_refs, vec![c_ref]);
    let mut b = Member { provider, session, group: Some(group), pos: 1, sent: Vec::new() };
    assert!(applied(&b.read(&log)[0]).own);
    a.read(&log);
    assert_eq!(a.g().epoch_authenticator(), b.g().epoch_authenticator());
    assert_eq!((a.g().added().last().unwrap().key_package_ref, b.g().added().last().unwrap().key_package_ref), (c_ref, c_ref));
    c.join(&inner, &pending_admission, log.len(), &c_package);
    assert_eq!(a.g().epoch_authenticator(), c.g().epoch_authenticator());
    let hi = b.send("after a restart");
    assert_eq!(text(&a.open(&hi).unwrap()), "after a restart");
    drop((a, b));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_payload_that_could_seal_over_the_limit_is_refused() {
    let mut w = World::new(&["A", "B"]);
    w.found(0, &[1]);
    let (id, joined, epoch) = (w.m[0].gr().id().to_vec(), w.m[0].gr().joined(w.m[0].session.key()).unwrap(), w.m[0].gr().epoch());
    let sized = |len: usize| {
        let base = Header { payload: message(""), ..header_at(&w.m[0], &id, joined, epoch) }.encode().len();
        Header { payload: message(&"x".repeat(len - base)), ..header_at(&w.m[0], &id, joined, epoch) }.encode()
    };
    let (over, most) = (sized(MAX_MESSAGE - FRAMING + 1), sized(MAX_MESSAGE - FRAMING));
    let a = &mut w.m[0];
    let err = a.group.as_mut().unwrap().seal(&a.provider, &a.session, &over).unwrap_err();
    assert_eq!(err.to_string(), format!("the message is {} bytes, over the 16 MiB members take", MAX_MESSAGE + 1));
    assert!(a.group.as_mut().unwrap().seal(&a.provider, &a.session, &most).unwrap().len() <= MAX_MESSAGE);
}

#[test]
fn publish_once_rejects_resealing_and_mismatched_epoch_at_seal_and_open() {
    let mut w = World::new(&["A", "B"]);
    w.found(0, &[1]);
    let e = w.m[0].g().epoch();
    let hi = w.m[0].send("hi");
    let first = w.m[1].open(&hi).unwrap();
    assert_eq!((text(&first), first.epoch, first.header.seq, first.header.epoch_seq, first.header.prior_epoch, first.id), ("hi", e, 1, 1, 0, held::id(&first.plaintext)));
    let c = w.m[0].commit_update();
    w.post(c.entry);
    w.read(&[0, 1]);
    let next_epoch = w.m[0].g().epoch();
    assert_eq!(next_epoch, e + 1);

    let a = &mut w.m[0];
    assert!(a.group.as_mut().unwrap().seal(&a.provider, &a.session, &first.plaintext).unwrap_err().to_string().contains("another epoch"));

    let gid = w.m[0].g().id().to_vec();
    let seal_raw = |m: &mut Member, c: &Claim| {
        let g = m.group.as_mut().unwrap();
        g.mls.set_aad(serde_json::to_vec(c).unwrap());
        let bytes = g.mls.create_message(&m.provider, &m.session.signer, &first.plaintext).unwrap().to_bytes().unwrap();
        let sig = m.session.sign(&[SEALING, &held::sealing(&gid, c, &Sha256::digest(&bytes))].concat());
        [bytes, sig].concat()
    };
    let fake_claim = Claim { key: first.header.author.clone(), joined: first.header.joined, seq: first.header.seq, epoch_seq: first.header.epoch_seq, id: Bytes(first.id.to_vec()), epoch: next_epoch };
    let resealed = seal_raw(&mut w.m[0], &fake_claim);
    assert!(w.m[1].open(&resealed).unwrap_err().to_string().contains("sealed in another epoch"));

    let spoofed = seal_raw(&mut w.m[0], &Claim { epoch: e, ..fake_claim });
    assert!(claim_unverified(&spoofed).unwrap_err().to_string().contains("claimed epoch"));
    assert!(claim(&gid, &spoofed).unwrap_err().to_string().contains("claimed epoch"));
    assert!(w.m[1].open(&spoofed).unwrap_err().to_string().contains("claimed epoch"));
}

#[test]
fn held_headers_and_claims_are_checked() {
    let mut w = World::new(&["A", "B", "C"]);
    w.found(0, &[1, 2]);
    let (id, joined, epoch) = (w.m[0].gr().id().to_vec(), w.m[0].gr().joined(w.m[0].session.key()).unwrap(), w.m[0].gr().epoch());
    let plaintext = header_at(&w.m[0], &id, joined, epoch).encode();
    let base_claim = Claim { key: Bytes(w.m[0].session.key().to_vec()), joined, seq: 1, epoch_seq: 1, id: Bytes(held::id(&plaintext).to_vec()), epoch };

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

    let signed_by_a = |w: &mut World, by: usize, c: &Claim, pt: &[u8]| {
        let m = &mut w.m[by];
        let g = m.group.as_mut().unwrap();
        g.mls.set_aad(serde_json::to_vec(c).unwrap());
        let bytes = g.mls.create_message(&m.provider, &m.session.signer, pt).unwrap().to_bytes().unwrap();
        let sig = w.m[0].session.sign(&[SEALING, &held::sealing(&id, c, &Sha256::digest(&bytes))].concat());
        [bytes, sig].concat()
    };

    let sealed = signed_by_a(&mut w, 1, &base_claim, &plaintext);
    assert!(w.m[2].open(&sealed).unwrap_err().to_string().contains("did not author"));

    let sealed = signed_by_a(&mut w, 0, &Claim { seq: 2, ..base_claim.clone() }, &plaintext);
    let claimed = claim(&id, &sealed).unwrap();
    assert_eq!((claimed.seq, claimed.epoch_seq, claimed.epoch), (2, 1, epoch));
    assert!(claim(&[9; 16], &sealed).unwrap_err().to_string().contains("another group"));
    assert!(w.m[1].open(&sealed).unwrap_err().to_string().contains("claimed otherwise"));

    let sealed = signed_by_a(&mut w, 0, &Claim { seq: 2, epoch_seq: 2, ..base_claim.clone() }, &plaintext);
    assert!(w.m[1].open(&sealed).unwrap_err().to_string().contains("claimed otherwise"));

    for bad in [
        Claim { id: Bytes(vec![1; 31]), ..base_claim.clone() },
        Claim { key: Bytes(vec![1; 31]), ..base_claim.clone() },
        Claim { seq: 0, epoch_seq: 0, ..base_claim.clone() },
        Claim { seq: (i64::MAX as u64) + 1, ..base_claim.clone() },
        Claim { seq: 1, epoch_seq: 0, ..base_claim.clone() },
        Claim { seq: 1, epoch_seq: 2, ..base_claim.clone() },
        Claim { joined: epoch + 1, ..base_claim.clone() },
    ] {
        let forged = signed_by_a(&mut w, 0, &bad, &plaintext);
        assert!(claim_unverified(&forged).is_err() && claim(&id, &forged).is_err(), "{bad:?}");
    }

    let hi = w.m[0].send("hi");
    let mut bad_sig = hi.clone();
    *bad_sig.last_mut().unwrap() ^= 1;
    assert!(claim_unverified(&bad_sig).is_ok());
    assert!(claim(&id, &bad_sig).unwrap_err().to_string().contains("did not sign"));
    assert_eq!(text(&w.m[1].open(&hi).unwrap()), "hi");
    assert!(w.m[1].open(&hi).is_err());
}

#[test]
fn aad_carrier_and_final_seqs_validation() {
    let mut w = World::new(&["A", "B", "C", "D"]);
    w.found(0, &[1, 2]);
    let (b_key, c_key) = (Bytes(w.m[1].session.key().to_vec()), Bytes(w.m[2].session.key().to_vec()));
    let (b_idx, c_idx) = (w.m[0].index_of_key(&b_key.0), w.m[0].index_of_key(&c_key.0));

    assert!(refused(&mut w.m[0], Change::default()).contains("empty"));
    assert!(refused(&mut w.m[0], Change { carrier: "https://127.0.0.1".into(), ..Change::default() }).contains("canonical"));
    w.refused_past_rules(0, Aad { carrier: "https://box.local".into(), ..Aad::default() }, |b| b, &[1, 2], "reserved suffix");
    w.read(&[0]);

    let new_url = "https://sf-next.example".to_owned();
    let commit = w.m[0].commit(Change { carrier: new_url.clone(), ..Change::default() });
    w.post(commit.entry);
    for r in w.read(&[0, 1, 2]) {
        assert_eq!(r[0].0, Verdict::Commit { has_removals: false, self_removed: false, carrier_changed: true, removed_keys: vec![], final_seqs: vec![] });
        assert_eq!(applied(&r[0]).carrier, new_url);
    }
    w.agree(&[0, 1, 2]);

    let mut pair = vec![(b_key.clone(), 1), (c_key.clone(), 2)];
    pair.sort_by(|x, y| x.0.cmp(&y.0));
    for (change, why) in [
        (Change { carrier: new_url.clone(), final_seqs: vec![(b_key.clone(), 5)], ..Change::default() }, "does not remove"),
        (Change { carrier: new_url.clone(), remove: vec![b_idx], final_seqs: vec![(c_key.clone(), 1)], ..Change::default() }, "does not remove"),
        (Change { carrier: new_url.clone(), remove: vec![b_idx], final_seqs: vec![(b_key.clone(), (i64::MAX as u64) + 1)], ..Change::default() }, "out-of-range"),
        (Change { carrier: new_url.clone(), remove: vec![b_idx, c_idx], final_seqs: vec![pair[1].clone(), pair[0].clone()], ..Change::default() }, "once, in order"),
        (Change { carrier: new_url.clone(), remove: vec![b_idx], final_seqs: vec![(b_key.clone(), 1), (b_key.clone(), 2)], ..Change::default() }, "once, in order"),
    ] {
        let err = refused(&mut w.m[0], change);
        assert!(err.contains(why), "{err}");
    }
    w.refused_past_rules(0, Aad { carrier: new_url.clone(), final_seqs: vec![(b_key, 1)], ..Aad::default() }, |b| b, &[1, 2], "does not remove");
    w.read(&[0]);

    let commit = w.m[0].commit(Change { carrier: new_url, remove: vec![b_idx, c_idx], final_seqs: pair.clone(), ..Change::default() });
    w.post(commit.entry);
    let read = w.read(&[0, 1, 2]);
    let expected_removed: Vec<Bytes> = pair.iter().map(|(k, _)| k.clone()).collect();
    assert_eq!(read[0][0].0, Verdict::Commit { has_removals: true, self_removed: false, carrier_changed: false, removed_keys: expected_removed, final_seqs: pair.clone() });
    assert_eq!(applied(&read[0][0]).final_seqs, pair);
    assert!(!w.m[1].g().active() && !w.m[2].g().active() && w.m[0].memberships().len() == 1);
}

#[test]
fn members_skip_an_add_that_binds_wrong_memberships_or_carrier() {
    let mut w = World::new(&["A", "B", "C"]);
    w.found(0, &[1]);
    let package = key_package_in(&w.m[2].provider, &w.key_package(2)).unwrap();
    let added = vec![Bytes(w.m[2].session.key().to_vec())];
    let invited = Aad { invite: Some(invite()), carrier: DEFAULT_CARRIER.into(), added: added.clone(), ..Aad::default() };

    w.refused_past_rules(0, invited.clone(), |b| b.propose_adds([package.clone()]), &[1], "does not bind");
    let mut other_m = w.m[0].memberships();
    other_m[0].joined += 1;
    let good_m = w.m[0].memberships();
    for (m, a, c) in [
        (other_m, added.clone(), DEFAULT_CARRIER),
        (good_m.clone(), vec![Bytes(vec![0xaa; 32])], DEFAULT_CARRIER),
        (good_m, added, "https://other.example"),
    ] {
        let psk = Proposal::PreSharedKey(Box::new(PreSharedKeyProposal::new(bind(&w.m[0].provider, &m, &a, c).unwrap())));
        w.refused_past_rules(0, invited.clone(), |b| b.propose_adds([package.clone()]).add_proposal(psk), &[1], "confirmation tag");
    }
    w.read(&[0]);
    w.agree(&[0, 1]);
}

#[test]
fn a_joiner_starts_at_the_commits_memberships_and_carrier() {
    let mut w = World::new(&["A", "B", "C"]);
    w.found(0, &[1]);
    let (c_key, next, kp_c) = (w.m[2].session.key().to_vec(), w.m[0].g().epoch() + 1, w.key_package(2));
    let new_carrier = "https://sf-join.example".to_owned();
    let commit = w.m[0].commit(Change { carrier: new_carrier.clone(), add: vec![kp_c.clone()], invite: Some(invite()), ..Change::default() });
    let (inner, admission) = (w.m[0].open_inner(&commit.entry), commit.admission.clone().unwrap());
    let pos = w.post(commit.entry);
    w.read(&[0, 1]);
    let mut expected = admission.memberships.clone();
    expected.push(Membership { key: Bytes(c_key), joined: next });
    expected.sort();

    let Entry { commit: bytes, .. } = Entry::parse(&inner).unwrap();
    let before = w.m[2].provider.rows();
    for bad_entry in [entry_of(&stranger(), bytes.clone()), entry_of(&w.m[1].session.signer, bytes)] {
        assert!(join_error(&w.m[2], &bad_entry, &admission, &kp_c).contains("did not sign"));
        assert_eq!(w.m[2].provider.rows(), before);
    }
    let resign = |signer: &SignatureKeyPair, adm: &Admission| Admission {
        sig: signer.sign(&welcome_signed(&inner, &serde_json::to_vec(&adm.memberships).unwrap(), &serde_json::to_vec(&adm.added).unwrap(), &adm.carrier, &adm.welcome)).unwrap(),
        ..adm.clone()
    };
    let mut bad_added = admission.clone();
    bad_added.added.push(Bytes(vec![0xbb; 32]));
    bad_added.added.sort();
    let mut bad_memberships = admission.clone();
    bad_memberships.memberships[0].joined += 1;
    for (bad_adm, why) in [
        (resign(&stranger(), &admission), "a Welcome its sender did not sign"),
        (resign(&w.m[0].session.signer, &Admission { carrier: "https://other.example".into(), ..admission.clone() }), "Decryption failed"),
        (resign(&w.m[0].session.signer, &bad_added), "Decryption failed"),
        (Admission { carrier: "https://box.local".into(), ..admission.clone() }, "reserved suffix"),
        (resign(&w.m[0].session.signer, &bad_memberships), "Decryption failed"),
    ] {
        assert!(join_error(&w.m[2], &inner, &bad_adm, &kp_c).contains(why));
        assert_eq!(w.m[2].provider.rows(), before);
    }
    w.m[2].join(&inner, &admission, pos, &kp_c);
    assert_eq!((w.m[2].memberships(), w.m[2].carrier()), (expected, new_carrier));
    w.agree(&[0, 1, 2]);
}

/// Add/invite coupling, secret hiding in AAD, invite hash consumption, removed-key re-add refusal, and committer Welcome retention.
#[test]
fn invite_and_add_rules() {
    let mut w = World::new(&["A", "B", "C", "D"]);
    w.found(0, &[1]);
    let carrier = w.m[0].carrier();
    // Removed key cannot be re-added in the same commit; Add and invite must be paired.
    let kp_b = w.key_package(1);
    let b_idx = w.m[0].index_of_key(w.m[1].session.key());
    assert!(refused(&mut w.m[0], Change { carrier: carrier.clone(), add: vec![kp_b], invite: Some(invite()), remove: vec![b_idx], ..Change::default() }).contains("adds a key it removes"));
    let kp_c = w.key_package(2);
    assert!(refused(&mut w.m[0], Change { carrier: carrier.clone(), add: vec![kp_c], ..Change::default() }).contains("an Add that names no invite"));
    assert!(refused(&mut w.m[0], Change { carrier: carrier.clone(), invite: Some(invite()), ..Change::default() }).contains("an invite with no Add"));
    assert!(w.m[0].g().posted().is_none());

    // Invite secret is hidden from AAD, hash only consumed by matching secret, and only committer keeps Welcome.
    let by = Bytes(w.m[0].session.key().to_vec());
    let secret = [3u8; 16];
    let hash = Invited::new(by.clone(), 0, &secret).hash(w.m[0].g().id());
    for (joiner, sec, used) in [(2, [4u8; 16], false), (3, secret, true)] {
        let package = w.key_package(joiner);
        let commit = w.m[1].commit(Change { carrier: carrier.clone(), add: vec![package.clone()], invite: Some(Invited::new(by.clone(), 0, &sec)), ..Change::default() });
        let inner = w.m[0].open_inner(&commit.entry);
        let MlsMessageBodyIn::PrivateMessage(msg) = parse::<MlsMessageIn>(&Entry::parse(&inner).unwrap().commit).unwrap().extract() else { panic!() };
        let shown = String::from_utf8(msg.aad().to_vec()).unwrap();
        assert!(!shown.contains(&serde_json::to_string(&Bytes(sec.to_vec())).unwrap()), "{shown}");
        let pos = w.post(commit.entry);
        let read = w.read(&[0, 1]);
        assert!(applied(&read[0][0]).admission.is_none());
        let adm = applied(&read[1][0]).admission.clone().expect("committer keeps Welcome");
        w.m[joiner].join(&inner, &adm, pos, &package);
        w.agree(&[0, 1, joiner]);
        assert_eq!([w.m[0].g().used(&hash.0), w.m[1].g().used(&hash.0)], [used; 2]);
    }
}

#[test]
fn a_credential_that_names_another_key_is_refused() {
    let mut w = World::new(&["M", "B", "C"]);
    w.found(0, &[1]);
    let forger = stranger();
    let b = &w.m[1];
    let naming_b = |key: &[u8]| CredentialWithKey { credential: BasicCredential::new(b.session.key().to_vec()).into(), signature_key: key.into() };
    let bad_kp = KeyPackage::builder()
        .leaf_node_capabilities(capabilities())
        .leaf_node_extensions(leaf_extensions(&leaf()).unwrap())
        .key_package_lifetime(Lifetime::init(0, u64::MAX))
        .build(CIPHERSUITE, &b.provider, &forger, naming_b(forger.public())).unwrap();
    let bad_kp = MlsMessageOut::from(bad_kp.key_package().clone()).to_bytes().unwrap();
    let forged = naming_b(w.m[0].session.key());
    let carrier = w.m[0].carrier();
    assert!(refused(&mut w.m[0], Change { carrier: carrier.clone(), add: vec![bad_kp], invite: Some(invite()), ..Change::default() }).contains("a credential that names another key"));

    let package = w.key_package(2);
    let (ended, added) = (w.m[0].memberships(), vec![Bytes(w.m[2].session.key().to_vec())]);
    let (entry, admission) = stage_raw_add(&mut w.m[0], &[&package], ended, added.clone(), added, &carrier, &carrier, true, |b| {
        b.force_self_update(true).leaf_node_parameters(LeafNodeParameters::builder().with_credential_with_key(forged).build())
    });
    assert!(join_error(&w.m[2], &entry, &admission, &package).contains("a member whose credential names another key"));
    let wire = w.m[0].seal_inner(&entry);
    w.post(wire);
    let read = w.read(&[1]);
    assert!(matches!(&read[0][0].0, Verdict::Skipped { reason, .. } if reason.contains("a credential that names another key")));
}

#[test]
fn a_commit_bringing_an_unproven_leaf_or_duplicate_session_key_is_refused() {
    let mut w = World::new(&["A", "B", "C", "D"]);
    w.found(0, &[1, 2]);
    let bad_device = Leaf { device: Some(Device::sign(&device(0), w.m[2].session.key())) };
    let carrier = w.m[1].carrier();

    assert!(refused(&mut w.m[1], Change { carrier: carrier.clone(), leaf: Some(bad_device.clone()), ..Change::default() }).contains("device did not certify"));
    let update = LeafNodeParameters::builder().with_extensions(leaf_extensions(&bad_device).unwrap()).build();
    w.refused_past_rules(1, Aad { carrier: carrier.clone(), ..Aad::default() }, |b| b.leaf_node_parameters(update), &[0, 2], "device did not certify");
    w.read(&[1]);

    {
        let d = &mut w.m[3];
        d.session.set_leaf(&d.provider, bad_device).unwrap();
    }
    let package = w.key_package(3);
    assert!(key_package_leaf(&w.m[0].provider, &package).unwrap_err().to_string().contains("device did not certify"));
    assert!(refused(&mut w.m[0], Change { carrier: carrier.clone(), add: vec![package.clone()], invite: Some(invite()), ..Change::default() }).contains("device did not certify"));
    let add = key_package_in(&w.m[0].provider, &package).unwrap();
    w.refused_past_rules(0, Aad { invite: Some(invite()), carrier: carrier.clone(), ..Aad::default() }, |b| b.propose_adds([add]), &[1, 2], "device did not certify");
    w.read(&[0]);

    let dup_kp = w.key_package(2);
    let err = refused(&mut w.m[0], Change { carrier: carrier.clone(), add: vec![dup_kp], invite: Some(invite()), ..Change::default() });
    assert!(err.to_lowercase().contains("duplicate") || err.contains("share one session key"), "{err}");
    w.m[3].on(Some(&device(0)));
    let (d1, d2) = (w.key_package(3), w.key_package(3));
    let err = refused(&mut w.m[0], Change { carrier, add: vec![d1, d2], invite: Some(invite()), ..Change::default() });
    assert!(err.to_lowercase().contains("duplicate") || err.contains("share one session key"), "{err}");
    w.agree(&[0, 1, 2]);
}

/// F46 + joiner validation: `Group::create` validates `admitted` and `leaf.device`, and `Group::join` refuses unproven
/// leaves, empty `admins`, and invalid `Settings.carrier`/`carry` built past `rules()`.
#[test]
fn create_and_join_validate_leaves_admins_and_settings() {
    let mut w = World::new(&["A", "B"]);
    // 1. Group::create rejects invalid keys in `settings.admitted` and uncertified/invalid `leaf.device`.
    for bad_key in [Bytes(vec![1; 10]), Bytes(vec![4; 65]), Bytes(vec![0; 33])] {
        assert!(Group::create(&w.m[0].provider, &w.m[0].session, &Settings { admitted: vec![bad_key], ..settings() }, DEFAULT_CARRIER).err().unwrap().to_string().contains("neither Ed25519 nor compressed P-256"));
    }
    let b_key = w.m[1].session.key().to_vec();
    for bad_dev in [
        Device::sign(&device(0), &b_key),
        Device { algorithm: "ed25519".into(), key: key_of(&device(0)), sig: Bytes(vec![0; 64]) },
        Device { algorithm: "rsa".into(), key: Bytes(vec![1; 32]), sig: Bytes(vec![2; 64]) },
    ] {
        let a = &mut w.m[0];
        a.session.set_leaf(&a.provider, Leaf { device: Some(bad_dev) }).unwrap();
        assert!(Group::create(&a.provider, &a.session, &settings(), DEFAULT_CARRIER).err().unwrap().to_string().contains("device did not certify"));
    }

    // 2. Malicious creator bypassing Group::create with bad leaf or empty admins is refused by joiner.
    let bad_leaf = Leaf { device: Some(Device::sign(&device(0), &b_key)) };
    let s = Settings { admins: vec![Bytes(w.m[0].session.key().to_vec())], ..settings() };
    raw_group(&mut w.m[0], &s, &bad_leaf);
    let package = w.key_package(1);
    let commit = w.m[0].commit(Change { carrier: DEFAULT_CARRIER.into(), add: vec![package.clone()], invite: Some(invite()), ..Change::default() });
    assert!(join_error(&w.m[1], &w.m[0].open_inner(&commit.entry), &commit.admission.unwrap(), &package).contains("device did not certify"));

    w.m[0].on(Some(&device(0)));
    let a_leaf = w.m[0].session.leaf.clone();
    raw_group(&mut w.m[0], &Settings { admins: vec![], ..settings() }, &a_leaf);
    let (pkg, ended, added) = (w.key_package(1), w.m[0].memberships(), vec![Bytes(w.m[1].session.key().to_vec())]);
    let (entry, adm) = stage_raw_add(&mut w.m[0], &[&pkg], ended, added.clone(), added, DEFAULT_CARRIER, DEFAULT_CARRIER, true, |b| b);
    assert!(join_error(&w.m[1], &entry, &adm, &pkg).contains("no admin"));

    // 3. Invalid carrier, carry, or Mailbox URL mismatch built past `rules()` is refused by joiner.
    for (bad_s, expected) in [
        (Settings { carrier: Carrier::Newer(serde_json::json!({"future": true})), ..settings() }, "unsupported carrier kind"),
        (Settings { carry: 0, ..settings() }, "settings carry 0"),
        (Settings { carrier: Carrier::Mailbox { url: "https://other-mb.example".into(), rest: Default::default() }, ..settings() }, "does not match Mailbox settings"),
    ] {
        let mut w = World::new(&["A", "B"]);
        w.m[0].group = Some(Group::create(&w.m[0].provider, &w.m[0].session, &settings(), DEFAULT_CARRIER).unwrap());
        let mut mutated = w.m[0].g().settings();
        mutated.carrier = bad_s.carrier;
        mutated.carry = bad_s.carry;
        let (pkg, ended, added, carrier) = (w.key_package(1), w.m[0].memberships(), vec![Bytes(w.m[1].session.key().to_vec())], w.m[0].carrier());
        let (entry, adm) = stage_raw_add(&mut w.m[0], &[&pkg], ended, added.clone(), added, &carrier, &carrier, true, |b| {
            b.propose_group_context_extensions(context_extensions(&mutated).unwrap()).unwrap()
        });
        assert!(join_error(&w.m[1], &entry, &adm, &pkg).contains(expected));
    }
}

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
            .build(CIPHERSUITE, &m.provider, &m.session.signer, m.session.with_key()).unwrap();
        let bytes = MlsMessageOut::from(bundle.key_package().clone()).to_bytes().unwrap();
        assert!(key_package_leaf(&w.m[0].provider, &bytes).unwrap_err().to_string().contains("bounded lifetime"));
        let carrier = w.m[0].carrier();
        assert!(refused(&mut w.m[0], Change { carrier: carrier.clone(), add: vec![bytes], invite: Some(invite()), ..Change::default() }).contains("bounded lifetime"));
        w.refused_past_rules(0, Aad { invite: Some(invite()), carrier, ..Aad::default() }, |b| b.propose_adds([bundle.key_package().clone()]), &[1], "bounded lifetime");
        w.read(&[0]);
        w.agree(&[0, 1]);
    }
}

#[test]
fn a_forgotten_group_leaves_no_epoch_keys() {
    let dir = std::env::temp_dir().join(format!("lmk-core-forget-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (path, other) = (dir.join("a.db"), dir.join("b.db"));
    let mut a = Member::new(SqliteProvider::open(&path).unwrap(), "A");
    let mut b = Member::new(SqliteProvider::open(&other).unwrap(), "B");
    a.group = Some(Group::create(&a.provider, &a.session, &settings(), DEFAULT_CARRIER).unwrap());
    let kp = b.session.key_package(&b.provider).unwrap();
    let carrier = a.carrier();
    let commit = a.commit(Change { carrier: carrier.clone(), add: vec![kp.clone()], invite: Some(invite()), ..Change::default() });
    let (inner, admission) = (a.open_inner(&commit.entry), commit.admission.clone().unwrap());
    let mut log = vec![commit.entry];
    a.read(&log);
    b.join(&inner, &admission, 1, &kp);
    for _ in 0..3 {
        log.push(a.commit_update().entry);
        a.read(&log);
        b.read(&log);
    }
    let keys = |p: &Path| -> i64 { rusqlite::Connection::open(p).unwrap().query_row("SELECT COUNT(*) FROM openmls_epoch_keys_pairs", [], |r| r.get(0)).unwrap() };
    assert_eq!(a.g().epoch(), 4);
    assert!(keys(&path) > 0 && keys(&other) > 0);
    let (remove, b_key) = (a.index_of_key(b.session.key()), Bytes(b.session.key().to_vec()));
    log.push(a.commit(Change { carrier, remove: vec![remove], final_seqs: vec![(b_key, 0)], ..Change::default() }).entry);
    a.read(&log);
    b.read(&log);
    assert!(!b.g().active() && keys(&other) > 0);
    a.group.take().unwrap().delete(&a.provider).unwrap();
    b.group.take().unwrap().delete(&b.provider).unwrap();
    assert_eq!((keys(&path), keys(&other)), (0, 0));
    drop((a, b));
    std::fs::remove_dir_all(dir).unwrap();
}

#[path = "group_epoch_tests.rs"]
mod epoch;

#[test]
fn only_an_add_alone_goes_without_an_update_path() {
    let mut w = World::new(&["A", "B", "C"]);
    w.found(0, &[1]);
    let package = w.key_package(2);
    let carrier = w.m[0].carrier();
    let add = w.m[0].commit(Change { carrier, add: vec![package.clone()], invite: Some(invite()), ..Change::default() });
    let (admission, inner) = (add.admission.clone().unwrap(), w.m[0].open_inner(&add.entry));
    let pos = w.post(add.entry);
    let read = w.read(&[0, 1]);
    assert!(!applied(&read[0][0]).updated && !applied(&read[1][0]).updated);
    w.m[2].join(&inner, &admission, pos, &package);
    let update = w.m[2].commit_update();
    w.post(update.entry);
    assert!(w.read(&[0, 1, 2]).iter().all(|r| applied(&r[0]).updated));
    w.agree(&[0, 1, 2]);
}

#[test]
fn admin_device_admission_leave_and_settings_governance() {
    // 1. Founder + device start as admins.
    let mut w = World::new(&["A", "B", "C"]);
    w.m[2].on(None);
    w.found(0, &[1, 2]);
    let [a, b, c] = [0, 1, 2].map(|i| w.m[i].session.key().to_vec());
    assert_eq!(w.m[2].g().settings().admins, [Bytes(a), key_of(&device(0))]);
    assert!(w.m[2].g().admin(&b) && !w.m[0].g().admin(&c));
    let mut x = Member::new(memory(), "X");
    x.on(None);
    x.group = Some(Group::create(&x.provider, &x.session, &Settings { admins: vec![Bytes(vec![9; 32])], ..settings() }, DEFAULT_CARRIER).unwrap());
    assert_eq!(x.g().settings().admins, [Bytes(x.session.key().to_vec())]);

    // 2. Non-admin adds only admitted devices or admin-certified sessions; admin adds any and admits devices.
    let (admins, admitted) = (device(1), device(4));
    let mut w = World::new(&["A", "B", "C", "D", "E", "F"]);
    for (i, d) in [(0, &admins), (1, &device(2)), (2, &device(3)), (3, &admitted), (4, &admins)] {
        w.m[i].on(Some(d));
    }
    w.m[5].on(None);
    w.found(0, &[1]);
    w.add(1, 4, &[0, 1]);
    let carrier = w.m[1].carrier();
    for joiner in [2, 3, 5] {
        let pkg = w.key_package(joiner);
        assert!(refused(&mut w.m[1], Change { carrier: carrier.clone(), add: vec![pkg], invite: Some(invite()), ..Change::default() }).contains("neither admitted nor an admin"));
    }
    let kp2 = key_package_in(&w.m[2].provider, &w.key_package(2)).unwrap();
    w.refused_past_rules(1, Aad { invite: Some(invite()), carrier, ..Aad::default() }, |b| b.propose_adds([kp2]), &[0, 4], "neither admitted nor an admin");
    w.settle(0, |s| s.admitted.push(key_of(&admitted)), &[0, 1, 4]);
    assert_eq!(w.m[1].g().settings().admitted, [key_of(&admitted)]);
    w.add(1, 3, &[0, 1, 4]);
    w.add(0, 5, &[0, 1, 3, 4]);
    w.agree(&[0, 1, 3, 4, 5]);
    assert!(!w.m[3].gr().admits(&w.m[2].session.leaf));

    // 3. Non-admin removes only members who signed Leave for current membership; admin removes any.
    let mut w = World::new(&["A", "B", "C", "D"]);
    for m in &mut w.m[1..] { m.on(None); }
    w.found(0, &[1, 2, 3]);
    let (c, d) = (w.m[0].index_of_key(w.m[2].session.key()), w.m[0].index_of_key(w.m[3].session.key()));
    let [leave, other] = [2, 3].map(|i| w.m[i].group.as_ref().unwrap().leave(&w.m[i].session).unwrap());
    let (c_key, carrier) = (w.m[2].session.key().to_vec(), w.m[1].carrier());
    assert!(w.m[1].g().left(&c_key, &leave.0) && !w.m[1].g().left(&c_key, &other.0));
    for left in [vec![], vec![other.clone()]] {
        assert!(refused(&mut w.m[1], Change { carrier: carrier.clone(), remove: vec![c], left, ..Change::default() }).contains("did not sign its leave"));
    }
    w.refused_past_rules(1, Aad { left: vec![other], carrier: carrier.clone(), ..Aad::default() }, |b| b.propose_removals([LeafNodeIndex::new(c)]), &[0, 2, 3], "did not sign its leave");
    let rm = w.m[1].commit(Change { carrier: carrier.clone(), remove: vec![c], left: vec![leave.clone()], ..Change::default() });
    w.post(rm.entry);
    assert!(applied(&w.read(&[0, 1, 2, 3])[2][0]).gone);
    w.m[2].group.take().unwrap().delete(&w.m[2].provider).unwrap();
    w.add(0, 2, &[0, 1, 3]);
    let c = w.m[0].index_of_key(w.m[2].session.key());
    assert!(refused(&mut w.m[1], Change { carrier: carrier.clone(), remove: vec![c], left: vec![leave], ..Change::default() }).contains("did not sign its leave"));
    let d_key = Bytes(w.m[3].session.key().to_vec());
    let rm_d = w.m[0].commit(Change { carrier, remove: vec![d], final_seqs: vec![(d_key, 0)], ..Change::default() });
    w.post(rm_d.entry);
    assert!(applied(&w.read(&[0, 1, 2, 3])[3][0]).gone);
    w.agree(&[0, 1, 2]);
}

#[test]
fn only_an_admin_changes_settings_and_keys_must_be_canonical() {
    let mut w = World::new(&["A", "B", "C"]);
    for (i, m) in w.m.iter_mut().enumerate().skip(1) { m.on(Some(&device(i as u8))); }
    w.found(0, &[1, 2]);
    let (b, c, carrier) = (Bytes(w.m[1].session.key().to_vec()), Bytes(w.m[2].session.key().to_vec()), w.m[1].carrier());
    let mut changed = w.m[1].g().settings();
    changed.admitted.push(key_of(&device(2)));
    assert!(refused(&mut w.m[1], Change { carrier: carrier.clone(), settings: Some(changed.clone()), ..Change::default() }).contains("no admin"));
    w.refused_past_rules(1, Aad { carrier: carrier.clone(), ..Aad::default() }, |b| b.propose_group_context_extensions(context_extensions(&changed).unwrap()).unwrap(), &[0, 2], "by a member that is no admin");

    w.settle(0, |s| s.admins = vec![b.clone()], &[0, 1, 2]);
    let a_key = w.m[0].session.key().to_vec();
    assert!(w.m[2].g().admin(&b.0) && !w.m[2].g().admin(&a_key));
    w.settle(1, |s| s.admins.push(key_of(&device(2))), &[0, 1, 2]);
    assert!(w.m[0].g().admin(&c.0));
    let fixed: [fn(&mut Settings); 4] = [|s| s.carry += 1, |s| s.update += 1, |s| s.protocol += 1, |s| s.membership = service("other.example")];
    for change in fixed {
        let mut s = w.m[1].g().settings();
        change(&mut s);
        assert!(refused(&mut w.m[1], Change { carrier: carrier.clone(), settings: Some(s.clone()), ..Change::default() }).contains("more than the admins, admitted devices, and carrier"));
        w.refused_past_rules(1, Aad { carrier: carrier.clone(), ..Aad::default() }, |b| b.propose_group_context_extensions(context_extensions(&s).unwrap()).unwrap(), &[0, 2], "more than the admins, admitted devices, and carrier");
    }
    let mut empty = w.m[1].g().settings();
    empty.admins.clear();
    assert!(refused(&mut w.m[1], Change { carrier: carrier.clone(), settings: Some(empty.clone()), ..Change::default() }).contains("no admin"));
    w.refused_past_rules(1, Aad { carrier: carrier.clone(), ..Aad::default() }, |b| b.propose_group_context_extensions(context_extensions(&empty).unwrap()).unwrap(), &[0, 2], "leaves the group no admin");
    w.read(&[1]);
    w.agree(&[0, 1, 2]);

    // Uncompressed P-256 keys refused in admins & admitted (commit, rules, and join).
    let uncompressed = Bytes(vec![4; 65]);
    let edits: [fn(&mut Settings, Bytes); 2] = [|s, k| s.admins.push(k), |s, k| s.admitted.push(k)];
    for edit in edits {
        let mut s = w.m[1].g().settings();
        edit(&mut s, uncompressed.clone());
        assert!(refused(&mut w.m[1], Change { carrier: carrier.clone(), settings: Some(s.clone()), ..Change::default() }).contains("neither Ed25519 nor compressed P-256"));
        w.refused_past_rules(1, Aad { carrier: carrier.clone(), ..Aad::default() }, |b| b.propose_group_context_extensions(context_extensions(&s).unwrap()).unwrap(), &[0, 2], "neither Ed25519 nor compressed P-256");
    }
    w.read(&[1]);
    let upd = w.m[0].commit_update();
    w.post(upd.entry);
    assert!(w.read(&[0, 1, 2]).iter().all(|r| applied(r.last().unwrap()).updated));
    w.agree(&[0, 1, 2]);

    let mut w2 = World::new(&["A", "B"]);
    let bad_s = Settings { admins: vec![Bytes(w2.m[0].session.key().to_vec())], admitted: vec![uncompressed], ..settings() };
    let a_leaf = w2.m[0].session.leaf.clone();
    raw_group(&mut w2.m[0], &bad_s, &a_leaf);
    let pkg = w2.key_package(1);
    let commit = w2.m[0].commit(Change { carrier: DEFAULT_CARRIER.into(), add: vec![pkg.clone()], invite: Some(invite()), ..Change::default() });
    assert!(join_error(&w2.m[1], &w2.m[0].open_inner(&commit.entry), &commit.admission.unwrap(), &pkg).contains("neither Ed25519 nor compressed P-256"));
}

#[test]
fn a_storage_failure_while_judging_is_no_verdict() {
    let dir = std::env::temp_dir().join(format!("lmk-judge-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("c.db");
    let _ = std::fs::remove_file(&path);
    let mut w = World::new(&["A", "B", "C"]);
    w.m[2] = Member::new(SqliteProvider::open(&path).unwrap(), "C");
    w.found(0, &[1, 2]);
    let (winner, loser) = (w.m[0].commit_update(), w.m[1].commit_update());
    w.post(winner.entry);
    w.post(loser.entry);
    w.read(&[0, 1]);
    let other = rusqlite::Connection::open(&path).unwrap();
    other.execute_batch("CREATE TRIGGER fail BEFORE INSERT ON openmls_psks BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END;").unwrap();
    let c = &mut w.m[2];
    let verdict = c.group.as_mut().unwrap().judge(&c.provider, &w.log[c.pos]);
    other.execute_batch("DROP TRIGGER fail").unwrap();
    assert!(verdict.is_err(), "judged as {verdict:?}");
    c.read(&w.log);
    std::fs::remove_dir_all(dir).ok();
    w.agree(&[0, 1, 2]);
}

#[test]
fn settings_carrier_and_carry_bounds_are_enforced() {
    let mut w = World::new(&["A", "B"]);
    assert!(Group::create(&w.m[0].provider, &w.m[0].session, &Settings { carry: 0, ..settings() }, DEFAULT_CARRIER).is_err());
    assert!(Group::create(&w.m[0].provider, &w.m[0].session, &Settings { carry: 8, ..settings() }, DEFAULT_CARRIER).is_err());
    assert!(Group::create(&w.m[0].provider, &w.m[0].session, &Settings { carry: MIN_CARRY, ..settings() }, DEFAULT_CARRIER).is_ok());
    assert!(Group::create(&w.m[0].provider, &w.m[0].session, &Settings { carry: MAX_CARRY, ..settings() }, DEFAULT_CARRIER).is_ok());

    for bad_carrier in [
        Carrier::Newer(serde_json::json!({"future": true})),
        Carrier::Mailbox { url: "".into(), rest: Default::default() },
        Carrier::Mailbox { url: "https://box.local".into(), rest: Default::default() },
        Carrier::Mailbox { url: "https://127.0.0.1".into(), rest: Default::default() },
    ] {
        assert!(Group::create(&w.m[0].provider, &w.m[0].session, &Settings { carrier: bad_carrier, ..settings() }, DEFAULT_CARRIER).is_err());
    }
    let mailbox_cfg = Settings { carrier: Carrier::Mailbox { url: "https://sf1.example:8443".into(), rest: Default::default() }, ..settings() };
    assert!(Group::create(&w.m[0].provider, &w.m[0].session, &mailbox_cfg, DEFAULT_CARRIER).is_err());
    assert!(Group::create(&w.m[0].provider, &w.m[0].session, &mailbox_cfg, "https://sf1.example:8443").is_ok());
    assert!(Group::create(&w.m[0].provider, &w.m[0].session, &settings(), "https://box.local").is_err());

    w.m[1].on(Some(&device(1)));
    w.found(0, &[1]);
    let mb_url = "https://sf1.example:8443".to_owned();
    let mailbox = Carrier::Mailbox { url: mb_url.clone(), rest: Default::default() };
    let mut next = w.m[0].g().settings();
    next.carrier = mailbox.clone();
    assert!(refused(&mut w.m[1], Change { carrier: mb_url.clone(), settings: Some(next.clone()), ..Change::default() }).contains("no admin"));
    let invalid = Settings { carrier: Carrier::Mailbox { url: "https://meta.internal".into(), rest: Default::default() }, ..next.clone() };
    assert!(refused(&mut w.m[0], Change { carrier: "https://meta.internal".into(), settings: Some(invalid), ..Change::default() }).contains("reserved suffix"));
    assert!(refused(&mut w.m[0], Change { carrier: DEFAULT_CARRIER.into(), settings: Some(next.clone()), ..Change::default() }).contains("does not match Mailbox"));
    let commit = w.m[0].commit(Change { carrier: mb_url.clone(), settings: Some(next), ..Change::default() });
    w.post(commit.entry);
    for r in w.read(&[0, 1]) {
        assert_eq!(r[0].0, Verdict::Commit { has_removals: false, self_removed: false, carrier_changed: true, removed_keys: vec![], final_seqs: vec![] });
    }
    assert_eq!((w.m[0].g().settings().carrier, w.m[1].g().settings().carrier), (mailbox.clone(), mailbox));
    assert_eq!((w.m[0].carrier(), w.m[1].carrier()), (mb_url.clone(), mb_url.clone()));
    assert!(refused(&mut w.m[0], Change { carrier: DEFAULT_CARRIER.into(), ..Change::default() }).contains("does not match Mailbox"));
    let upd = w.m[0].commit(Change { carrier: mb_url, ..Change::default() });
    w.post(upd.entry);
    for r in w.read(&[0, 1]) {
        assert_eq!(r[0].0, Verdict::Commit { has_removals: false, self_removed: false, carrier_changed: false, removed_keys: vec![], final_seqs: vec![] });
    }
    w.agree(&[0, 1]);
}

#[test]
fn f19_resumption_psk_and_foreign_psk_rejected_for_creator_and_joiner() {
    use openmls::schedule::psk::{ResumptionPsk, ResumptionPskUsage};
    let mut w = World::new(&["A", "B", "C"]);
    w.found(0, &[1]);
    let aad = Aad { invite: Some(invite()), carrier: DEFAULT_CARRIER.into(), added: vec![Bytes(w.m[2].session.key().to_vec())], ..Aad::default() };

    let res_psk = PreSharedKeyId::new(CIPHERSUITE, w.m[0].provider.rand(), Psk::Resumption(ResumptionPsk::new(ResumptionPskUsage::Application, GroupId::from_slice(w.m[0].gr().id()), GroupEpoch::from(0)))).unwrap();
    let kp_in = key_package_in(&w.m[0].provider, &w.key_package(2)).unwrap();
    let wire = unruled(&mut w.m[0], aad.clone(), |b| b.propose_adds([kp_in]).add_proposal(Proposal::PreSharedKey(Box::new(PreSharedKeyProposal::new(res_psk)))));
    let a = w.m[0].g();
    assert!(rules(&a.mls, a.mls.pending_commit().unwrap(), a.mls.own_leaf_index(), &aad, &a.state.memberships, &a.state.carrier).unwrap_err().to_string().contains("unexpected PSK proposal"));
    w.post(wire);
    let read = w.read(&[0, 1]);
    assert!(matches!(&read[0][0].0, Verdict::Skipped { reason } if reason.contains("unexpected PSK proposal")) && matches!(&read[1][0].0, Verdict::Skipped { .. }));

    let foreign_psk = PreSharedKeyId::new(CIPHERSUITE, w.m[0].provider.rand(), Psk::External(ExternalPsk::new(b"not members psk".to_vec()))).unwrap();
    foreign_psk.store(&w.m[0].provider, &[0x42; 32]).unwrap();
    foreign_psk.store(&w.m[1].provider, &[0x42; 32]).unwrap();
    let kp_in2 = key_package_in(&w.m[0].provider, &w.key_package(2)).unwrap();
    let wire2 = unruled(&mut w.m[0], aad, |b| b.propose_adds([kp_in2]).add_proposal(Proposal::PreSharedKey(Box::new(PreSharedKeyProposal::new(foreign_psk)))));
    w.post(wire2);
    for r in w.read(&[0, 1]) {
        assert!(matches!(&r[0].0, Verdict::Skipped { reason } if reason.contains("unexpected PSK proposal")));
    }
    w.agree(&[0, 1]);
}

/// F20 + F21: `Group::join()` validates PSK, memberships, surviving members, carrier, and rejects `u64::MAX` epoch cleanly.
#[test]
fn f20_f21_join_validates_psk_memberships_carrier_and_u64_max_epoch() {
    // 1. 0-PSK Welcome rejected with KeyPackage rollback.
    let mut w = World::new(&["A", "B"]);
    w.m[0].group = Some(Group::create(&w.m[0].provider, &w.m[0].session, &settings(), DEFAULT_CARRIER).unwrap());
    let (pkg, ended_ok, added_ok) = (w.key_package(1), w.m[0].memberships(), vec![Bytes(w.m[1].session.key().to_vec())]);
    let (entry, adm) = stage_raw_add(&mut w.m[0], &[&pkg], ended_ok, added_ok.clone(), added_ok, DEFAULT_CARRIER, DEFAULT_CARRIER, false, |b| b);
    let before = w.m[1].provider.rows();
    assert!(join_error(&w.m[1], &entry, &adm, &pkg).contains("Welcome does not bind the members PSK"));
    assert_eq!(w.m[1].provider.rows(), before);

    // 2. Table of forged 1-PSK Welcomes.
    type ForgedEnded = fn(&[u8], &[u8]) -> Vec<Membership>;
    let cases: &[(ForgedEnded, &str, &str, &str)] = &[
        (|_, _| vec![Membership { key: Bytes(vec![2; 32]), joined: 0 }, Membership { key: Bytes(vec![1; 32]), joined: 0 }], DEFAULT_CARRIER, DEFAULT_CARRIER, "once, in order"),
        (|a, _| vec![Membership { key: Bytes(a.to_vec()), joined: 0 }, Membership { key: Bytes(a.to_vec()), joined: 1 }], DEFAULT_CARRIER, DEFAULT_CARRIER, "once, in order"),
        (|_, _| vec![Membership { key: Bytes(vec![1; 31]), joined: 0 }], DEFAULT_CARRIER, DEFAULT_CARRIER, "not 32 bytes"),
        (|a, _| vec![Membership { key: Bytes(a.to_vec()), joined: 1 }], DEFAULT_CARRIER, DEFAULT_CARRIER, "not before the group's"),
        (|_, _| vec![Membership { key: Bytes(vec![9; 32]), joined: 0 }], DEFAULT_CARRIER, DEFAULT_CARRIER, "committer is not in admitted memberships"),
        (|a, b| { let mut v = vec![Membership { key: Bytes(a.to_vec()), joined: 0 }, Membership { key: Bytes(b.to_vec()), joined: 0 }]; v.sort(); v }, DEFAULT_CARRIER, DEFAULT_CARRIER, "joiner's own key"),
        (|a, _| vec![Membership { key: Bytes(a.to_vec()), joined: 0 }], "https://aad-only.example", DEFAULT_CARRIER, "commit AAD carrier"),
    ];
    for &(ended_fn, aad_c, adm_c, expected) in cases {
        let mut w = World::new(&["A", "B"]);
        w.m[0].group = Some(Group::create(&w.m[0].provider, &w.m[0].session, &settings(), DEFAULT_CARRIER).unwrap());
        let pkg = w.key_package(1);
        let ended = ended_fn(w.m[0].session.key(), w.m[1].session.key());
        let added = vec![Bytes(w.m[1].session.key().to_vec())];
        let (entry, adm) = stage_raw_add(&mut w.m[0], &[&pkg], ended, added.clone(), added, aad_c, adm_c, true, |b| b);
        assert!(join_error(&w.m[1], &entry, &adm, &pkg).contains(expected), "{expected}");
    }

    // 3. Surviving pre-Add member omitted from `ended`.
    let mut w = World::new(&["A", "B", "C"]);
    w.found(0, &[1]);
    let (pkg_c, only_a, added_c) = (w.key_package(2), vec![Membership { key: Bytes(w.m[0].session.key().to_vec()), joined: 0 }], vec![Bytes(w.m[2].session.key().to_vec())]);
    let (entry, adm) = stage_raw_add(&mut w.m[0], &[&pkg_c], only_a, added_c.clone(), added_c, DEFAULT_CARRIER, DEFAULT_CARRIER, true, |b| b);
    let before = w.m[2].provider.rows();
    assert!(join_error(&w.m[2], &entry, &adm, &pkg_c).contains("surviving member is missing"));
    assert_eq!(w.m[2].provider.rows(), before);

    // 4. F21: `u64::MAX` commit epoch rejected without overflow.
    let mut w = World::new(&["A", "B"]);
    w.m[0].group = Some(Group::create(&w.m[0].provider, &w.m[0].session, &settings(), DEFAULT_CARRIER).unwrap());
    let (pkg, carrier) = (w.key_package(1), w.m[0].carrier());
    let commit = w.m[0].commit(Change { carrier, add: vec![pkg.clone()], invite: Some(invite()), ..Change::default() });
    let (inner, adm) = (w.m[0].open_inner(&commit.entry), commit.admission.unwrap());
    let Entry { mut commit, sig } = Entry::parse(&inner).unwrap();
    assert_eq!(&commit[21..29], &0u64.to_be_bytes());
    commit[21..29].copy_from_slice(&u64::MAX.to_be_bytes());
    let MlsMessageBodyIn::PrivateMessage(parsed) = parse::<MlsMessageIn>(&commit).unwrap().extract() else { panic!() };
    assert_eq!(parsed.epoch().as_u64(), u64::MAX);
    let before = w.m[1].provider.rows();
    assert!(join_error(&w.m[1], &Entry { commit, sig }.encode(), &adm, &pkg).contains("another group or epoch"));
    assert_eq!(w.m[1].provider.rows(), before);
}

#[test]
fn f22_cancel_and_judge_invalid_posted_are_atomic_on_save_failure() {
    let dir = std::env::temp_dir().join(format!("lmk-f22-atomic-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("a.db");
    let mut a = Member::new(SqliteProvider::open(&path).unwrap(), "A");
    a.group = Some(Group::create(&a.provider, &a.session, &settings(), DEFAULT_CARRIER).unwrap());
    let (id, carrier) = (a.g().id().to_vec(), a.carrier());
    let pending = a.commit_update();
    let other = rusqlite::Connection::open(&path).unwrap();
    let arm = || other.execute_batch("CREATE TRIGGER fail_lmk BEFORE INSERT ON lmk BEGIN SELECT RAISE(ABORT, 'simulated lmk failure'); END;").unwrap();
    let disarm = || other.execute_batch("DROP TRIGGER fail_lmk;").unwrap();

    arm();
    assert!(a.group.as_mut().unwrap().cancel(&a.provider).is_err());
    disarm();
    assert!(a.g().posted().is_some() && a.g().mls.pending_commit().is_some());
    let reloaded = Group::load(&a.provider, &id).unwrap();
    assert!(reloaded.posted().is_some() && reloaded.mls.pending_commit().is_some());

    a.g().state.scratch.pending.as_mut().unwrap().aad = Aad { invite: Some(invite()), carrier, ..Aad::default() };
    a.group.as_ref().unwrap().save(&a.provider).unwrap();
    arm();
    assert!(a.group.as_mut().unwrap().judge(&a.provider, &pending.entry).is_err());
    disarm();
    assert!(a.g().posted().is_some() && a.g().mls.pending_commit().is_some());
    let reloaded = Group::load(&a.provider, &id).unwrap();
    assert!(reloaded.posted().is_some() && reloaded.mls.pending_commit().is_some());
    drop((other, a));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn f23_cancelled_commit_appended_later_merges_without_copied_verdict() {
    let mut w = World::new(&["A", "B", "C"]);
    w.found(0, &[1]);
    let epoch0 = w.m[0].g().epoch();
    let c1 = w.m[0].commit_update();
    w.m[0].cancel();
    assert!(w.m[0].g().posted().is_none() && w.m[0].g().mls.pending_commit().is_none());
    let _c2 = w.m[0].commit_update();
    let id = w.m[0].g().id().to_vec();
    w.m[0].group = Some(Group::load(&w.m[0].provider, &id).unwrap());

    w.post(c1.entry);
    let read = w.read(&[0, 1]);
    assert!(matches!(applied(&read[0][0]), Applied { own: true, updated: true, .. }));
    assert!(matches!(applied(&read[1][0]), Applied { own: false, updated: true, .. }));
    assert_eq!(w.m[0].g().epoch(), epoch0 + 1);
    assert!(w.m[0].g().posted().is_none() && w.m[0].g().state.scratch.cancelled.is_empty());
    w.agree(&[0, 1]);
    let (from_a, from_b) = (w.m[0].send("after refused update"), w.m[1].send("reply from b"));
    assert_eq!((text(&w.m[1].open(&from_a).unwrap()), text(&w.m[0].open(&from_b).unwrap())), ("after refused update", "reply from b"));

    // Cancelled Add appended later retains Admission.
    let (kp_c, carrier) = (w.key_package(2), w.m[0].carrier());
    let add_c = w.m[0].commit(Change { carrier, add: vec![kp_c.clone()], invite: Some(invite()), ..Change::default() });
    let inner = w.m[0].open_inner(&add_c.entry);
    w.m[0].cancel();
    let pos = w.post(add_c.entry);
    let read = w.read(&[0, 1]);
    let app = applied(&read[0][0]);
    assert!(app.own);
    w.m[2].join(&inner, app.admission.as_ref().unwrap(), pos, &kp_c);
    w.agree(&[0, 1, 2]);

    // Genuine copied state still triggers Verdict::Copied.
    let mut stolen = w.m[0].copy();
    let _own_cancelled = w.m[0].commit_update();
    w.m[0].cancel();
    let from_stolen = stolen.commit_update();
    w.post(from_stolen.entry);
    let a = &mut w.m[0];
    assert_eq!(a.group.as_mut().unwrap().judge(&a.provider, w.log.last().unwrap()).unwrap(), Verdict::Copied);
}

#[test]
fn non_admin_cannot_move_carrier_on_directory() {
    let mut w = World::new(&["A", "B"]);
    w.m[1].on(Some(&device(1)));
    w.found(0, &[1]);
    let (current, evil, next_url) = (w.m[1].carrier(), "https://evil.example".to_owned(), "https://sf2.example".to_owned());
    assert!(refused(&mut w.m[1], Change { carrier: evil.clone(), ..Change::default() }).contains("only an admin moves the carrier"));
    w.refused_past_rules(1, Aad { carrier: evil, ..Aad::default() }, |b| b, &[0], "only an admin moves the carrier");
    w.read(&[1]);
    let keep = w.m[1].commit(Change { carrier: current, ..Change::default() });
    w.post(keep.entry);
    assert_eq!(w.read(&[0, 1])[0][0].0, Verdict::Commit { has_removals: false, self_removed: false, carrier_changed: false, removed_keys: vec![], final_seqs: vec![] });
    let moved = w.m[0].commit(Change { carrier: next_url.clone(), ..Change::default() });
    w.post(moved.entry);
    for r in w.read(&[0, 1]) {
        assert_eq!(r[0].0, Verdict::Commit { has_removals: false, self_removed: false, carrier_changed: true, removed_keys: vec![], final_seqs: vec![] });
    }
    assert_eq!((w.m[0].carrier(), w.m[1].carrier()), (next_url.clone(), next_url));
    w.agree(&[0, 1]);
}

#[test]
fn final_seqs_admin_only_complete_and_verdict_removed_keys_sorted_unique() {
    let mut w = World::new(&["A", "B", "C", "D", "E"]);
    for m in &mut w.m[1..] { m.on(None); }
    w.found(0, &[1, 2, 3, 4]);
    let carrier = w.m[0].carrier();
    let (c_idx, d_idx, e_idx) = (w.m[0].index_of_key(w.m[2].session.key()), w.m[0].index_of_key(w.m[3].session.key()), w.m[0].index_of_key(w.m[4].session.key()));
    let (c_key, d_key, e_key) = (Bytes(w.m[2].session.key().to_vec()), Bytes(w.m[3].session.key().to_vec()), Bytes(w.m[4].session.key().to_vec()));
    let (c_leave, d_leave) = (w.m[2].group.as_ref().unwrap().leave(&w.m[2].session).unwrap(), w.m[3].group.as_ref().unwrap().leave(&w.m[3].session).unwrap());
    let _e_leave = w.m[4].group.as_ref().unwrap().leave(&w.m[4].session).unwrap();

    // Non-admin cannot set final_seqs; admin cannot omit or partially supply final_seqs.
    assert!(refused(&mut w.m[1], Change { carrier: carrier.clone(), final_seqs: vec![(c_key.clone(), 0)], ..Change::default() }).contains("only an admin sets final_seqs"));
    assert!(refused(&mut w.m[1], Change { carrier: carrier.clone(), remove: vec![c_idx], left: vec![c_leave.clone()], final_seqs: vec![(c_key.clone(), 0)], ..Change::default() }).contains("only an admin sets final_seqs"));
    w.refused_past_rules(1, Aad { carrier: carrier.clone(), left: vec![c_leave.clone()], final_seqs: vec![(c_key.clone(), 0)], ..Aad::default() }, |b| b.propose_removals([LeafNodeIndex::new(c_idx)]), &[0, 2, 3, 4], "only an admin sets final_seqs");
    w.read(&[1]);
    assert!(refused(&mut w.m[0], Change { carrier: carrier.clone(), remove: vec![c_idx], ..Change::default() }).contains("every removed member"));
    assert!(refused(&mut w.m[0], Change { carrier: carrier.clone(), remove: vec![c_idx, d_idx], final_seqs: vec![(c_key.clone(), 1)], ..Change::default() }).contains("every removed member"));
    w.refused_past_rules(0, Aad { carrier: carrier.clone(), final_seqs: vec![(c_key.clone(), 1)], ..Aad::default() }, |b| b.propose_removals([LeafNodeIndex::new(c_idx), LeafNodeIndex::new(d_idx)]), &[1, 2, 3, 4], "every removed member");
    w.read(&[0]);

    // Multi-member non-admin leave removal (passed in descending key order) produces sorted unique `removed_keys`, empty `final_seqs`, leaving E active.
    let remove = if c_key > d_key { vec![c_idx, d_idx] } else { vec![d_idx, c_idx] };
    let mut expected = vec![c_key, d_key];
    expected.sort();
    let non_admin_rm = w.m[1].commit(Change { carrier: carrier.clone(), remove, left: vec![c_leave, d_leave], ..Change::default() });
    w.post(non_admin_rm.entry);
    let read = w.read(&[0, 1, 2, 3, 4]);
    for (pos, self_removed) in [(0, false), (1, false), (2, true), (3, true), (4, false)] {
        assert_eq!(read[pos][0].0, Verdict::Commit { has_removals: true, self_removed, carrier_changed: false, removed_keys: expected.clone(), final_seqs: vec![] });
    }
    assert!(!w.m[2].g().active() && !w.m[3].g().active() && w.m[4].g().active());
    w.agree(&[0, 1, 4]);

    // Admin removal of E with explicit `final_seqs = [(e_key, 0)]`.
    let admin_rm = w.m[0].commit(Change { carrier, remove: vec![e_idx], final_seqs: vec![(e_key.clone(), 0)], ..Change::default() });
    w.post(admin_rm.entry);
    let read = w.read(&[0, 1, 4]);
    for (pos, self_removed) in [(0, false), (1, false), (2, true)] {
        assert_eq!(read[pos][0].0, Verdict::Commit { has_removals: true, self_removed, carrier_changed: false, removed_keys: vec![e_key.clone()], final_seqs: vec![(e_key.clone(), 0)] });
    }
    assert_eq!(applied(&read[0][0]).final_seqs, vec![(e_key, 0)]);
    assert!(!w.m[4].g().active());
    w.agree(&[0, 1]);
}

#[test]
fn multi_add_with_surviving_keypackage_leaf_classifies_joined_epochs_and_rejects_mismatched_added() {
    use openmls::treesync::LeafNodeSource;
    let mut w = World::new(&["A", "B", "C", "D"]);
    w.found(0, &[1]);
    let b_idx = LeafNodeIndex::new(w.m[0].index_of_key(w.m[1].session.key()));
    assert!(matches!(w.m[0].g().mls.public_group().leaf(b_idx).unwrap().leaf_node_source(), LeafNodeSource::KeyPackage(_)));

    let (kp_c, kp_d, carrier) = (w.key_package(2), w.key_package(3), w.m[0].carrier());
    let multi = w.m[0].commit(Change { carrier, add: vec![kp_c.clone(), kp_d.clone()], invite: Some(invite()), ..Change::default() });
    let (inner, admission) = (w.m[0].open_inner(&multi.entry), multi.admission.clone().unwrap());
    let mut expected_added = vec![Bytes(w.m[2].session.key().to_vec()), Bytes(w.m[3].session.key().to_vec())];
    expected_added.sort();
    assert_eq!(admission.added, expected_added);
    let pos = w.post(multi.entry);
    w.read(&[0, 1]);
    w.m[2].join(&inner, &admission, pos, &kp_c);
    w.m[3].join(&inner, &admission, pos, &kp_d);
    w.agree(&[0, 1, 2, 3]);

    let mut expected_m = [0u64, 1, 2, 2].into_iter().enumerate().map(|(i, joined)| Membership { key: Bytes(w.m[i].session.key().to_vec()), joined }).collect::<Vec<_>>();
    expected_m.sort();
    for m in &w.m { assert_eq!(m.memberships(), expected_m); }
    let from_b = w.m[1].send("hello from un-updated B");
    assert_eq!((text(&w.m[2].open(&from_b).unwrap()), text(&w.m[3].open(&from_b).unwrap())), ("hello from un-updated B", "hello from un-updated B"));

    // Existing member skips commit swapping surviving KeyPackage leaf B with co-joiner C in `aad.added`.
    let mut w2 = World::new(&["A", "B", "C", "D"]);
    w2.found(0, &[1]);
    let mut swapped = vec![Bytes(w2.m[1].session.key().to_vec()), Bytes(w2.m[3].session.key().to_vec())];
    swapped.sort();
    let psk = Proposal::PreSharedKey(Box::new(PreSharedKeyProposal::new(bind(&w2.m[0].provider, &w2.m[0].memberships(), &swapped, DEFAULT_CARRIER).unwrap())));
    let (kc, kd) = (key_package_in(&w2.m[0].provider, &w2.key_package(2)).unwrap(), key_package_in(&w2.m[0].provider, &w2.key_package(3)).unwrap());
    w2.refused_past_rules(0, Aad { invite: Some(invite()), carrier: DEFAULT_CARRIER.into(), added: swapped, ..Aad::default() }, |b| b.propose_adds([kc, kd]).add_proposal(psk), &[1], "do not match Add proposals");
    w2.read(&[0]);

    // Joiner rejects forged Welcomes: missing own_key, overlap ended/added, extra non-tree added, aad!=adm added, phantom ended.
    type MultiCase = fn(&[Membership], &[u8], &[u8]) -> (Vec<Membership>, Vec<Bytes>, Vec<Bytes>);
    let cases: &[(MultiCase, usize, &str)] = &[
        (|e, c, _| { let v = vec![Bytes(c.to_vec())]; (e.to_vec(), v.clone(), v) }, 3, "own key is missing from admitted added keys"),
        (|e, c, d| { let mut v = vec![e[0].key.clone(), Bytes(c.to_vec()), Bytes(d.to_vec())]; v.sort(); (e.to_vec(), v.clone(), v) }, 2, "overlap pre-Add memberships"),
        (|e, c, d| { let mut v = vec![Bytes(vec![0xdd; 32]), Bytes(c.to_vec()), Bytes(d.to_vec())]; v.sort(); (e.to_vec(), v.clone(), v) }, 2, "absent from the joined group"),
        (|e, c, d| { let mut v = vec![Bytes(c.to_vec()), Bytes(d.to_vec())]; v.sort(); (e.to_vec(), v, vec![]) }, 2, "commit AAD added keys do not match"),
        (|e, c, d| { let mut ep = e.to_vec(); ep.push(Membership { key: Bytes(vec![0xee; 32]), joined: 0 }); ep.sort(); let mut v = vec![Bytes(c.to_vec()), Bytes(d.to_vec())]; v.sort(); (ep, v.clone(), v) }, 2, "absent from the joined group"),
    ];
    for &(make, who, expected) in cases {
        let mut w3 = World::new(&["A", "B", "C", "D"]);
        w3.found(0, &[1]);
        let (pkg_c, pkg_d) = (w3.key_package(2), w3.key_package(3));
        let (ended, adm_added, aad_added) = make(&w3.m[0].memberships(), w3.m[2].session.key(), w3.m[3].session.key());
        let (entry, adm) = stage_raw_add(&mut w3.m[0], &[&pkg_c, &pkg_d], ended, adm_added, aad_added, DEFAULT_CARRIER, DEFAULT_CARRIER, true, |b| b);
        let pkg = if who == 2 { &pkg_c } else { &pkg_d };
        assert!(join_error(&w3.m[who], &entry, &adm, pkg).contains(expected), "{expected}");
    }
}

/// Mandatory `0.28.5` (`PROTOCOL = 17`) wire-compatibility test: `Settings` JSON (`SETTINGS_EXTENSION`) and CBOR
/// (`ciborium`) bytes are byte-for-byte identical to `0.28.5` for both `Carrier::Directory` and `Carrier::Mailbox`.
#[test]
fn settings_v0285_json_and_cbor_wire_compat_golden() {
    const GOLDEN_DIR_JSON: &str = r#"{"protocol":17,"carry":7,"update":86400,"membership":{"serve":{"key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","domain":"relay.example.com"}},"carrier":"directory","admins":["AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"],"admitted":["AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM"]}"#;
    const GOLDEN_DIR_CBOR_HEX: &str = "a76870726f746f636f6c1165636172727907667570646174651a000151806a6d656d62657273686970a1657365727665bf636b6579782b4151454241514542415145424151454241514542415145424151454241514542415145424151454241514566646f6d61696e7172656c61792e6578616d706c652e636f6dff6763617272696572696469726563746f72796661646d696e7381782b416749434167494341674943416749434167494341674943416749434167494341674943416749434167496861646d697474656481782b41774d4441774d4441774d4441774d4441774d4441774d4441774d4441774d4441774d4441774d4441774d";
    const GOLDEN_MB_JSON: &str = r#"{"protocol":17,"carry":7,"update":86400,"membership":{"serve":{"key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","domain":"relay.example.com"}},"carrier":{"mailbox":{"url":"https://sf.example"}},"admins":["AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI"],"admitted":["AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM"]}"#;
    const GOLDEN_MB_CBOR_HEX: &str = "a76870726f746f636f6c1165636172727907667570646174651a000151806a6d656d62657273686970a1657365727665bf636b6579782b4151454241514542415145424151454241514542415145424151454241514542415145424151454241514566646f6d61696e7172656c61792e6578616d706c652e636f6dff6763617272696572a1676d61696c626f78bf6375726c7268747470733a2f2f73662e6578616d706c65ff6661646d696e7381782b416749434167494341674943416749434167494341674943416749434167494341674943416749434167496861646d697474656481782b41774d4441774d4441774d4441774d4441774d4441774d4441774d4441774d4441774d4441774d4441774d";

    let dir = Settings {
        protocol: PROTOCOL,
        carry: 7,
        update: lmk_proto::group::UPDATE,
        membership: Service::Serve {
            key: Bytes(vec![1; 32]),
            domain: "relay.example.com".into(),
            rest: Default::default(),
        },
        carrier: Carrier::Directory,
        admins: vec![Bytes(vec![2; 32])],
        admitted: vec![Bytes(vec![3; 32])],
    };
    let mb = Settings {
        carrier: Carrier::Mailbox { url: "https://sf.example".into(), rest: Default::default() },
        ..dir.clone()
    };
    for (s, exp_json, exp_cbor_hex) in [
        (&dir, GOLDEN_DIR_JSON, GOLDEN_DIR_CBOR_HEX),
        (&mb, GOLDEN_MB_JSON, GOLDEN_MB_CBOR_HEX),
    ] {
        // Exact MLS `SETTINGS_EXTENSION` JSON bytes match 0.28.5.
        let ext = context_extensions(s).unwrap();
        assert_eq!(ext.unknown(SETTINGS_EXTENSION).unwrap().0, exp_json.as_bytes());
        assert_eq!(settings_of(&ext).unwrap(), *s);
        // Exact CBOR bytes match 0.28.5 and round-trip cleanly.
        let mut cbor = Vec::new();
        ciborium::into_writer(s, &mut cbor).unwrap();
        let hex: String = cbor.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, exp_cbor_hex);
        assert_eq!(ciborium::from_reader::<Settings, _>(cbor.as_slice()).unwrap(), *s);
    }
}
