use super::*;
use tls_codec::Serialize as _;

fn exports(member: &Member) -> ([u8; 32], [u8; 32], Vec<u8>) {
    let group = member.group.as_ref().unwrap();
    let Service::Serve { key, .. } = group.settings().membership else { panic!() };
    assert_eq!(group.id().len(), 16);
    let context = [group.id(), &group.epoch().to_be_bytes(), key.0.as_slice()].concat();
    let c: [u8; 32] = group.mls.export_secret(member.provider.crypto(), "letmeknow epoch log address v1", &context, 32).unwrap().try_into().unwrap();
    let k: [u8; 32] = group.mls.export_secret(member.provider.crypto(), "letmeknow epoch log sealing v1", &context, 32).unwrap().try_into().unwrap();
    assert_eq!(group.capability(&member.provider).unwrap(), c);
    assert_ne!(c, k);
    (c, k, context)
}

fn aad(member: &Member, bucket: usize) -> Vec<u8> {
    let (c, _, context) = exports(member);
    let reference = Sha256::digest([b"letmeknow log reference v1\0".as_slice(), &context[24..], &c].concat());
    [b"letmeknow epoch envelope v1\0".as_slice(), &context, reference.as_slice(), &(bucket as u32).to_be_bytes()].concat()
}

fn wire(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let nonce = crate::random::<24>();
    let ciphertext = XChaCha20Poly1305::new(key.into()).encrypt((&nonce).into(), Payload { msg: plaintext, aad }).unwrap();
    [&[1], nonce.as_slice(), &ciphertext].concat()
}

fn decrypt(key: &[u8; 32], aad: &[u8], wire: &[u8]) -> Result<Vec<u8>> {
    let nonce: &[u8; 24] = wire[1..25].try_into().unwrap();
    Ok(XChaCha20Poly1305::new(key.into()).decrypt(nonce.into(), Payload { msg: &wire[25..], aad })?)
}

fn filler() -> Vec<u8> { Entry { commit: vec![1; 32], sig: vec![2; 64] }.encode() }

#[test]
fn epoch_zero_and_every_accepted_commit_rotate_once() {
    let mut w = World::new(&["A", "B", "C"]);
    let a = &mut w.m[0];
    a.group = Some(Group::create(&a.provider, &a.session, &settings(), DEFAULT_CARRIER).unwrap());
    let zero = exports(a);
    assert_eq!(a.g().epoch(), 0);
    for i in [1, 2] {
        let (package, before, epoch, carrier) = (w.key_package(i), exports(&w.m[0]), w.m[0].g().epoch(), w.m[0].carrier());
        let reference = key_package_reference(&w.m[i].provider, &package).unwrap();
        let commit = w.m[0].commit(Change { carrier, add: vec![package.clone()], invite: Some(invite()), ..Change::default() });
        assert_eq!(exports(&w.m[0]), before, "staging must not select successor exporters");
        let (inner, admission) = (w.m[0].open_inner(&commit.entry), commit.admission.clone().unwrap());
        let position = w.post(commit.entry.clone());
        w.read(&(0..i).collect::<Vec<_>>());
        w.m[i].join(&inner, &admission, position, &package);
        let after = exports(&w.m[0]);
        assert_ne!(before.0, after.0);
        assert_ne!(before.1, after.1);
        let sealed = w.m[0].seal_inner(&inner);
        for m in &mut w.m[..=i] {
            assert_eq!((m.open_inner(&sealed), exports(m), m.g().epoch()), (inner.clone(), after.clone(), epoch + 1));
            assert!(matches!(m.group.as_mut().unwrap().judge(&m.provider, &commit.entry).unwrap(), Verdict::Skipped { .. }));
        }
        for m in &mut w.m[..i] { assert_eq!(m.g().added().last().unwrap().key_package_ref, reference); }
    }
    assert_ne!(exports(&w.m[0]).0, zero.0);
    for change in [
        Change::default(),
        Change { leaf: Some(Leaf { device: Some(Device::sign(&device(2), w.m[0].session.key())) }), ..Change::default() },
    ] {
        let (before, epoch, carrier) = (exports(&w.m[0]), w.m[0].g().epoch(), w.m[0].carrier());
        let commit = w.m[0].commit(Change { carrier, ..change });
        assert_eq!(exports(&w.m[0]), before);
        w.post(commit.entry.clone());
        w.read(&[0, 1, 2]);
        let after = exports(&w.m[0]);
        assert_ne!((before.0, before.1), (after.0, after.1));
        for m in &mut w.m {
            assert_eq!((exports(m), m.g().epoch()), (after.clone(), epoch + 1));
            assert!(m.group.as_ref().unwrap().open_entry(&m.provider, &commit.entry).is_err());
        }
    }
    let (before, mut retained) = (exports(&w.m[2]), w.m[2].copy());
    let (removed, removed_key, carrier) = (w.m[0].index_of_key(w.m[2].session.key()), Bytes(w.m[2].session.key().to_vec()), w.m[0].carrier());
    let commit = w.m[0].commit(Change { carrier, remove: vec![removed], final_seqs: vec![(removed_key, 0)], ..Change::default() });
    w.post(commit.entry);
    w.read(&[0, 1, 2]);
    let after = exports(&w.m[0]);
    assert_eq!(after, exports(&w.m[1]));
    assert_ne!((before.0, before.1), (after.0, after.1));
    let successor = w.m[0].seal_inner(&filler());
    let associated = aad(&w.m[0], successor.len());
    assert!(decrypt(&after.1, &associated, &successor).is_ok());
    assert!(decrypt(&before.1, &associated, &successor).is_err());
    assert!(decrypt(&after.0, &associated, &successor).is_err());
    assert_eq!(exports(&retained), before);
    assert!(retained.group.as_ref().unwrap().open_entry(&retained.provider, &successor).is_err());
    retained.read(&w.log);
    assert!(!retained.g().active());
    assert!(retained.group.as_ref().unwrap().capability(&retained.provider).is_err());
    assert!(retained.group.as_ref().unwrap().carrier_keys(&retained.provider).is_err());
}

#[test]
fn carrier_keys_agree_across_members_and_rotate_each_epoch() {
    let mut w = World::new(&["A", "B", "C"]);
    w.found(0, &[1, 2]);
    let [k0_a, k0_b, k0_c] = [0, 1, 2].map(|i| w.m[i].group.as_ref().unwrap().carrier_keys(&w.m[i].provider).unwrap());
    assert_eq!((k0_a.tag, k0_a.write_pk, k0_a.outer_aead_key, k0_a.nonce_key), (k0_b.tag, k0_b.write_pk, k0_b.outer_aead_key, k0_b.nonce_key));
    assert_eq!((k0_a.tag, k0_a.tag), (k0_c.tag, lmk_proto::sf::tag_from_pk(&k0_a.write_pk)));
    let sealed = lmk_proto::sf::seal_v1(&k0_a.tag, &k0_a.outer_aead_key, &k0_a.nonce_key, lmk_proto::sf::SF_KIND_INTRO, b"sync").unwrap();
    assert_eq!(lmk_proto::sf::open_v1(&k0_b.tag, &k0_b.outer_aead_key, &sealed).unwrap(), (lmk_proto::sf::SF_KIND_INTRO, b"sync".to_vec()));

    let (c, c_key, carrier) = (w.m[0].index_of_key(w.m[2].session.key()), Bytes(w.m[2].session.key().to_vec()), w.m[0].carrier());
    let commit = w.m[0].commit(Change { carrier, remove: vec![c], final_seqs: vec![(c_key, 0)], ..Change::default() });
    w.post(commit.entry);
    w.read(&[0, 1, 2]);
    let [k1_a, k1_b] = [0, 1].map(|i| w.m[i].group.as_ref().unwrap().carrier_keys(&w.m[i].provider).unwrap());
    assert_eq!(k1_a.tag, k1_b.tag);
    assert_ne!((k0_a.tag, k0_a.outer_aead_key, k0_a.nonce_key), (k1_a.tag, k1_a.outer_aead_key, k1_a.nonce_key));
    assert!(w.m[2].group.as_ref().unwrap().carrier_keys(&w.m[2].provider).is_err());
}

#[test]
fn envelopes_context_framing_padding_and_bucket_boundaries() {
    let mut w = World::new(&["A", "B"]);
    w.found(0, &[1]);
    let commit = w.m[0].commit_update();
    let a = &w.m[0];
    let group = a.group.as_ref().unwrap();
    let inner = group.open_entry(&a.provider, &commit.entry).unwrap();
    let (first, second) = (commit.entry.clone(), group.seal_entry(&a.provider, &inner).unwrap());
    assert_ne!((&first, &first[1..25]), (&second, &second[1..25]));
    assert_eq!(group.open_entry(&a.provider, &second).unwrap(), inner);
    assert_eq!(w.m[1].open_inner(&first), inner);
    let (c, k, context) = exports(a);
    let bucket = first.len();
    let associated = aad(a, bucket);
    assert!(decrypt(&c, &associated, &first).is_err());
    let plain = decrypt(&k, &associated, &first).unwrap();
    assert_eq!((plain.len(), &plain[..4], &plain[4..4 + inner.len()]), (bucket - 41, &(inner.len() as u32).to_be_bytes()[..], inner.as_slice()));
    assert!(plain[4 + inner.len()..].iter().all(|b| *b == 0));

    let original = a.provider.rows();
    let mut malformed = vec![vec![], inner.clone(), first[..bucket - 1].to_vec(), [first.clone(), vec![0; bucket]].concat()];
    for off in [0, 1, 24, 25, bucket - 1] {
        let mut x = first.clone(); x[off] ^= 1; malformed.push(x);
    }
    for off in [0, ENVELOPE_DOMAIN.len(), ENVELOPE_DOMAIN.len() + 16, ENVELOPE_DOMAIN.len() + 24, ENVELOPE_DOMAIN.len() + 56, associated.len() - 1] {
        let mut x = associated.clone(); x[off] ^= 1; malformed.push(wire(&k, &x, &plain));
    }
    for off in [0, 16, 24] {
        let mut ctx = context.clone(); ctx[off] ^= 1;
        let wk: [u8; 32] = group.mls.export_secret(a.provider.crypto(), SEALING_LABEL, &ctx, 32).unwrap().try_into().unwrap();
        malformed.push(wire(&wk, &associated, &plain));
    }
    let mut nonzero_pad = plain.clone(); *nonzero_pad.last_mut().unwrap() = 1; malformed.push(wire(&k, &associated, &nonzero_pad));
    let mut bad_len = plain.clone(); bad_len[..4].copy_from_slice(&u32::MAX.to_be_bytes()); malformed.push(wire(&k, &associated, &bad_len));
    let mut bad_ver = plain.clone(); bad_ver[4] = 3; malformed.push(wire(&k, &associated, &bad_ver));
    let mut trailing = plain.clone(); trailing[..4].copy_from_slice(&(inner.len() as u32 + 1).to_be_bytes()); malformed.push(wire(&k, &associated, &trailing));
    let mut noncanon = plain.clone(); noncanon.resize(2 * bucket - 41, 0); malformed.push(wire(&k, &aad(a, 2 * bucket), &noncanon));
    for m in malformed { assert!(group.open_entry(&a.provider, &m).is_err()); }
    for (length, expected_bucket) in [(979, 1024), (980, 2048), (1_048_531, 1_048_576)] {
        let e = Entry { commit: vec![7; length - 69], sig: vec![8; 64] }.encode();
        let w_bytes = group.seal_entry(&a.provider, &e).unwrap();
        assert_eq!((w_bytes.len(), group.open_entry(&a.provider, &w_bytes).unwrap(), w.m[1].open_inner(&w_bytes)), (expected_bucket, e.clone(), e));
    }
    let too_large = Entry { commit: vec![7; 1_048_532 - 69], sig: vec![8; 64] }.encode();
    assert!(group.seal_entry(&a.provider, &too_large).unwrap_err().to_string().contains("1 MiB"));
    assert!(group.seal_entry(&a.provider, b"not an Entry").is_err());
    assert_eq!(a.provider.rows(), original);

    let b = &mut w.m[1];
    let pending = b.commit_update();
    let b_orig = b.provider.rows();
    let wrong = wire(&k, &associated, &nonzero_pad);
    assert!(matches!(b.group.as_mut().unwrap().judge(&b.provider, &wrong).unwrap(), Verdict::Skipped { .. }));
    assert!(b.group.as_mut().unwrap().apply(&b.provider, &wrong).is_err());
    assert_eq!((b.gr().posted().unwrap(), b.provider.rows()), (pending.entry.as_slice(), b_orig));
}

#[test]
fn staged_oversize_and_malformed_builds_restore_everything() {
    let mut w = World::new(&["A", "B"]);
    w.found(0, &[1]);
    let a = &mut w.m[0];
    let (padded, carrier) = (|n: usize| vec![Bytes(vec![b'x'; n])], a.carrier());
    assert_eq!(a.commit(Change { carrier: carrier.clone(), left: padded(700_000), ..Change::default() }).entry.len(), 1 << 20);
    a.cancel();
    let group = a.group.as_mut().unwrap();
    group.mls.set_aad(b"transient AAD before a failed build".to_vec());
    group.save(&a.provider).unwrap();
    let before = a.provider.rows();
    let before_state = serde_json::to_vec(&StateRecord::from(&group.state)).unwrap();
    let before_aad = group.mls.aad().to_vec();
    let before_epoch = (group.epoch(), group.epoch_authenticator().to_vec(), group.capability(&a.provider).unwrap());
    for (i, change) in [
        Change { carrier: carrier.clone(), left: padded(800_000), ..Change::default() },
        Change { carrier: carrier.clone(), add: vec![b"malformed package".to_vec()], invite: Some(invite()), ..Change::default() },
        Change { carrier, invite: Some(invite()), ..Change::default() },
    ].into_iter().enumerate() {
        let err = group.commit(&a.provider, &a.session, change).err().unwrap();
        if i == 0 { assert!(err.to_string().contains("1 MiB envelope limit"), "{err}"); }
        assert_eq!((a.provider.rows(), serde_json::to_vec(&StateRecord::from(&group.state)).unwrap(), group.mls.aad()), (before.clone(), before_state.clone(), before_aad.as_slice()));
        assert!(group.mls.pending_commit().is_none());
        assert_eq!((group.epoch(), group.epoch_authenticator().to_vec(), group.capability(&a.provider).unwrap()), before_epoch);
        assert_eq!(serde_json::to_vec(&StateRecord::from(&Group::load(&a.provider, group.id()).unwrap().state)).unwrap(), before_state);
    }
    let failure: Result<()> = group.guarded(&a.provider, Result::is_ok, |g| {
        let carrier = g.carrier().to_owned();
        g.commit(&a.provider, &a.session, Change { carrier, ..Change::default() })?;
        g.mls.set_aad(b"changed late".to_vec());
        bail!("late failure after posted and MLS writes")
    });
    assert!(failure.is_err() && group.posted().is_none() && group.mls.pending_commit().is_none());
    assert_eq!((a.provider.rows(), serde_json::to_vec(&StateRecord::from(&group.state)).unwrap(), group.mls.aad()), (before, before_state, before_aad.as_slice()));
    group.mls.set_aad(vec![]);
    let small = a.commit_update();
    w.post(small.entry);
    w.read(&[0, 1]);
    w.agree(&[0, 1]);
}

#[test]
fn accepted_package_refs_survive_pending_serde_and_reenveloping() {
    let mut w = World::new(&["A", "B", "C", "D"]);
    w.found(0, &[1]);
    let packages = [w.key_package(2), w.key_package(3)];
    let refs: Vec<_> = packages.iter().map(|package| {
        let p = &w.m[0].provider;
        let kp = key_package_in(p, package).unwrap();
        let r = key_package_reference(p, package).unwrap();
        assert_ne!(r, <[u8; 32]>::from(Sha256::digest(package)));
        assert_ne!(r, <[u8; 32]>::from(Sha256::digest(kp.tls_serialize_detached().unwrap())));
        let rt: KeyPackage = serde_json::from_slice(&serde_json::to_vec(&kp).unwrap()).unwrap();
        assert_eq!(kp.hash_ref(p.crypto()).unwrap(), rt.hash_ref(p.crypto()).unwrap());
        r
    }).collect();
    let carrier = w.m[0].carrier();
    let commit = w.m[0].commit(Change { carrier, add: packages.to_vec(), invite: Some(invite()), ..Change::default() });
    let admission = commit.admission.clone().unwrap();
    assert_eq!(w.m[0].g().state.scratch.pending.as_ref().unwrap().posted.add_refs, refs);
    let inner = w.m[1].open_inner(&commit.entry);
    let rewrapped = w.m[1].seal_inner(&inner);
    assert_ne!(rewrapped, commit.entry);
    w.m[0] = w.m[0].copy();
    assert_eq!((w.m[0].gr().posted().unwrap(), &w.m[0].gr().state.scratch.pending.as_ref().unwrap().posted.add_refs), (commit.entry.as_slice(), &refs));
    let (epoch, records) = (w.m[0].g().epoch(), w.m[0].provider.rows());
    let a = &mut w.m[0];
    assert!(matches!(a.group.as_mut().unwrap().judge(&a.provider, &rewrapped).unwrap(), Verdict::Commit { self_removed: false, .. }));
    assert_eq!(a.provider.rows(), records);
    let pos = w.post(rewrapped);
    let read = w.read(&[0, 1]);
    assert!(applied(&read[0][0]).own && !applied(&read[1][0]).own);
    for m in &mut w.m[..2] {
        assert_eq!(m.g().epoch(), epoch + 1);
        let added: Vec<_> = m.g().added().iter().filter(|add| add.epoch == epoch + 1).cloned().collect();
        assert_eq!(added.iter().map(|add| add.key_package_ref).collect::<Vec<_>>(), refs);
        assert!(added.iter().all(|add| add.invite == invite().hash(m.g().id())));
        *m = m.copy();
        assert!(m.g().posted().is_none());
        assert_eq!(m.g().added().iter().filter(|add| add.epoch == epoch + 1).cloned().collect::<Vec<_>>(), added);
    }
    for (i, package) in packages.iter().enumerate() {
        w.m[i + 2].join(&inner, &admission, pos, package);
        assert_eq!(exports(&w.m[i + 2]), exports(&w.m[0]));
    }
}

/// Welcome exact KeyPackageRef matching across multi-package Welcomes, identical-leaf packages, last-resort packages,
/// and savepoint rollback on failure.
#[test]
fn welcome_exact_package_matching_and_rollback() {
    // 1. Intended vs other package + savepoint rollback.
    let mut w = World::new(&["A", "B"]);
    w.m[0].group = Some(Group::create(&w.m[0].provider, &w.m[0].session, &settings(), DEFAULT_CARRIER).unwrap());
    let (intended, other) = (w.key_package(1), w.key_package(1));
    let (intended_ref, other_ref) = (key_package_reference(&w.m[1].provider, &intended).unwrap(), key_package_reference(&w.m[1].provider, &other).unwrap());
    let commit = w.m[0].commit_add(vec![other]);
    let (entry, admission) = (w.m[0].open_inner(&commit.entry), commit.admission.unwrap());
    let b = &w.m[1];
    let before = b.provider.rows();
    let sp = b.provider.begin_savepoint().unwrap();
    assert!(Group::join(&b.provider, &entry, &admission, &intended_ref, &group_of(&entry), DOMAIN, &key()).err().unwrap().to_string().contains("another KeyPackage"));
    sp.rollback().unwrap();
    assert_eq!(b.provider.rows(), before);
    let sp = b.provider.begin_savepoint().unwrap();
    let joined = Group::join(&b.provider, &entry, &admission, &other_ref, &group_of(&entry), DOMAIN, &key()).unwrap();
    assert_eq!(joined.members().len(), 2);
    drop(joined);
    sp.rollback().unwrap();
    assert_eq!(b.provider.rows(), before);
    assert!(Group::join(&b.provider, &entry, &admission, &other_ref, &group_of(&entry), DOMAIN, &key()).is_ok());

    // 2. Multi-package Welcome cannot select another saved package.
    let mut w = World::new(&["A", "B"]);
    w.m[0].group = Some(Group::create(&w.m[0].provider, &w.m[0].session, &settings(), DEFAULT_CARRIER).unwrap());
    let b = &w.m[1];
    let other_signer = stranger();
    let other_kp = KeyPackage::builder().leaf_node_capabilities(capabilities()).leaf_node_extensions(leaf_extensions(&leaf()).unwrap()).key_package_lifetime(Lifetime::init(0, u64::MAX))
        .build(CIPHERSUITE, &b.provider, &other_signer, CredentialWithKey { credential: BasicCredential::new(other_signer.public().to_vec()).into(), signature_key: other_signer.public().into() }).unwrap();
    let packages = [b.session.key_package(&b.provider).unwrap(), MlsMessageOut::from(other_kp.key_package().clone()).to_bytes().unwrap()];
    let refs: Vec<_> = packages.iter().map(|kp| key_package_reference(&b.provider, kp).unwrap()).collect();
    let commit = w.m[0].commit_add(packages.to_vec());
    let (entry, admission) = (w.m[0].open_inner(&commit.entry), commit.admission.unwrap());
    let MlsMessageBodyIn::Welcome(parsed) = parse::<MlsMessageIn>(&admission.welcome).unwrap().extract() else { panic!() };
    let first: [u8; 32] = parsed.secrets()[0].new_member().as_slice().try_into().unwrap();
    let intended = refs.iter().find(|r| **r != first).unwrap();
    let b = &w.m[1];
    let before = b.provider.rows();
    assert!(Group::join(&b.provider, &entry, &admission, intended, &group_of(&entry), DOMAIN, &key()).err().unwrap().to_string().contains("another KeyPackage"));
    assert_eq!(b.provider.rows(), before);
    assert!(Group::join(&b.provider, &entry, &admission, &first, &group_of(&entry), DOMAIN, &key()).is_ok());

    // 3. Identical leaf + signature keys are NOT package identity.
    let mut w = World::new(&["A", "B"]);
    w.m[0].group = Some(Group::create(&w.m[0].provider, &w.m[0].session, &settings(), DEFAULT_CARRIER).unwrap());
    let (p1, p2) = (w.key_package(1), w.key_package(1));
    let b = &w.m[1];
    let (kp1, kp2) = (key_package_in(&b.provider, &p1).unwrap(), key_package_in(&b.provider, &p2).unwrap());
    let bundle1: KeyPackageBundle = b.provider.storage().key_package(&kp1.hash_ref(b.provider.crypto()).unwrap()).unwrap().unwrap();
    let bundle2: KeyPackageBundle = b.provider.storage().key_package(&kp2.hash_ref(b.provider.crypto()).unwrap()).unwrap().unwrap();
    let first = serde_json::to_value(bundle1).unwrap();
    let mut second = serde_json::to_value(bundle2).unwrap();
    second["key_package"]["payload"]["leaf_node"] = first["key_package"]["payload"]["leaf_node"].clone();
    second["private_encryption_key"] = first["private_encryption_key"].clone();
    let unsigned: KeyPackage = serde_json::from_value(second["key_package"].clone()).unwrap();
    let sig: Signature = serde_json::from_value(second["key_package"]["signature"].clone()).unwrap();
    let mut payload = unsigned.tls_serialize_detached().unwrap();
    payload.truncate(payload.len() - sig.tls_serialized_len());
    let signed = SignContent::new("KeyPackageTBS", payload.into()).tls_serialize_detached().unwrap();
    second["key_package"]["signature"] = serde_json::to_value(Signature::from(b.session.signer.sign(&signed).unwrap())).unwrap();
    let bundle: KeyPackageBundle = serde_json::from_value(second).unwrap();
    b.provider.storage().write_key_package(&bundle.key_package().hash_ref(b.provider.crypto()).unwrap(), &bundle).unwrap();
    let p2 = MlsMessageOut::from(bundle.key_package().clone()).to_bytes().unwrap();
    let (r1, r2) = (key_package_reference(&b.provider, &p1).unwrap(), key_package_reference(&b.provider, &p2).unwrap());
    assert_ne!(r1, r2);
    let commit = w.m[0].commit_add(vec![p2.clone()]);
    let (inner, admission) = (w.m[0].open_inner(&commit.entry), commit.admission.unwrap());
    w.post(commit.entry);
    w.read(&[0]);
    assert!(w.m[0].group.as_ref().unwrap().unchanged(&w.m[0].provider, &p1).unwrap());
    assert_eq!(w.m[0].g().added().last().unwrap().key_package_ref, r2);
    let b = &w.m[1];
    let before = b.provider.rows();
    assert!(Group::join(&b.provider, &inner, &admission, &r1, &group_of(&inner), DOMAIN, &key()).err().unwrap().to_string().contains("another KeyPackage"));
    assert_eq!(b.provider.rows(), before);
    assert_eq!(Group::join(&b.provider, &inner, &admission, &r2, &group_of(&inner), DOMAIN, &key()).unwrap().capability(&b.provider).unwrap(), w.m[0].group.as_ref().unwrap().capability(&w.m[0].provider).unwrap());

    // 4. Last-resort packages do not bypass exact Welcome matching.
    let mut w = World::new(&["A", "B"]);
    w.m[0].group = Some(Group::create(&w.m[0].provider, &w.m[0].session, &settings(), DEFAULT_CARRIER).unwrap());
    let intended = w.key_package(1);
    let b = &w.m[1];
    let intended_ref = key_package_reference(&b.provider, &intended).unwrap();
    let caps = Capabilities::new(None, Some(&[CIPHERSUITE]), Some(&[ExtensionType::Unknown(SETTINGS_EXTENSION), ExtensionType::Unknown(LEAF_EXTENSION), ExtensionType::LastResort]), None, None);
    let lr_bundle = KeyPackage::builder().mark_as_last_resort().leaf_node_capabilities(caps).leaf_node_extensions(leaf_extensions(&b.session.leaf).unwrap())
        .key_package_lifetime(Lifetime::init(0, u64::MAX)).build(CIPHERSUITE, &b.provider, &b.session.signer, b.session.with_key()).unwrap();
    let lr_pkg = MlsMessageOut::from(lr_bundle.key_package().clone()).to_bytes().unwrap();
    let lr_ref = key_package_reference(&b.provider, &lr_pkg).unwrap();
    let commit = w.m[0].commit_add(vec![lr_pkg]);
    let (entry, admission) = (w.m[0].open_inner(&commit.entry), commit.admission.unwrap());
    let b = &w.m[1];
    let before = b.provider.rows();
    assert!(Group::join(&b.provider, &entry, &admission, &intended_ref, &group_of(&entry), DOMAIN, &key()).err().unwrap().to_string().contains("another KeyPackage"));
    assert_eq!(b.provider.rows(), before);
    assert!(Group::join(&b.provider, &entry, &admission, &lr_ref, &group_of(&entry), DOMAIN, &key()).is_ok());
}

#[test]
fn unsupported_authorities_and_wrong_link_target_roll_back_cleanly() {
    let a = Member::new(memory(), "A");
    let invalid = (0..=255).map(|b| [b; 32]).find(|bytes| ed25519_dalek::VerifyingKey::from_bytes(bytes).is_err()).unwrap();
    let before = a.provider.rows();
    for membership in [
        Service::Newer(serde_json::json!({"future": {"key": "unknown"}})),
        Service::Serve { key: Bytes(vec![1; 31]), domain: "r.example".into(), rest: Default::default() },
        Service::Serve { key: invalid.into(), domain: "r.example".into(), rest: Default::default() },
        Service::Serve { key: [0; 32].into(), domain: "r.example".into(), rest: Default::default() },
    ] {
        assert!(Group::create(&a.provider, &a.session, &Settings { membership, ..settings() }, DEFAULT_CARRIER).is_err());
        assert_eq!(a.provider.rows(), before);
    }

    // Unsupported authority in Welcome rolls back package consumption.
    let mut w = World::new(&["A", "B"]);
    w.m[0].group = Some(Group::create(&w.m[0].provider, &w.m[0].session, &settings(), DEFAULT_CARRIER).unwrap());
    let (pkg, ended, added, carrier) = (w.key_package(1), w.m[0].memberships(), vec![Bytes(w.m[1].session.key().to_vec())], w.m[0].carrier());
    let changed = Settings { membership: Service::Newer(serde_json::json!({"future": {}})), ..w.m[0].g().settings() };
    let (entry, adm) = stage_raw_add(&mut w.m[0], &[&pkg], ended, added.clone(), added, &carrier, &carrier, true, |b| {
        b.propose_group_context_extensions(context_extensions(&changed).unwrap()).unwrap()
    });
    let before = w.m[1].provider.rows();
    assert!(join_error(&w.m[1], &entry, &adm, &pkg).contains("unsupported membership service authority"));
    assert_eq!(w.m[1].provider.rows(), before);

    // Wrong group, domain, or service key in joiner's link rolls back consumption; exact match succeeds.
    let mut w = World::new(&["A", "B"]);
    w.m[0].group = Some(Group::create(&w.m[0].provider, &w.m[0].session, &settings(), DEFAULT_CARRIER).unwrap());
    let pkg = w.key_package(1);
    let reference = key_package_reference(&w.m[1].provider, &pkg).unwrap();
    let commit = w.m[0].commit_add(vec![pkg]);
    let (entry, adm) = (w.m[0].open_inner(&commit.entry), commit.admission.unwrap());
    let gid: [u8; 16] = w.m[0].g().id().try_into().unwrap();
    let b = &w.m[1];
    let before = b.provider.rows();
    let other = ed25519_dalek::SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes();
    for (group, domain, svc, refusal) in [([0; 16], DOMAIN, key(), "another group"), (gid, "other.example", key(), "another service"), (gid, DOMAIN, other, "another service")] {
        assert!(Group::join(&b.provider, &entry, &adm, &reference, &group, domain, &svc).err().unwrap().to_string().contains(refusal));
        assert_eq!(b.provider.rows(), before);
    }
    assert!(Group::join(&b.provider, &entry, &adm, &reference, &gid, DOMAIN, &key()).is_ok());
}

#[test]
fn sqlite_welcome_rollback_keeps_both_packages_across_restart() {
    let dir = std::env::temp_dir().join(format!("lmk-core-epoch-join-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("joiner.db");
    let mut a = Member::new(memory(), "A");
    a.group = Some(Group::create(&a.provider, &a.session, &settings(), DEFAULT_CARRIER).unwrap());
    let b = Member::new(SqliteProvider::open(&path).unwrap(), "B");
    let packages = [b.session.key_package(&b.provider).unwrap(), b.session.key_package(&b.provider).unwrap()];
    let refs: Vec<_> = packages.iter().map(|kp| key_package_in(&b.provider, kp).unwrap().hash_ref(b.provider.crypto()).unwrap()).collect();
    let commit = a.commit(Change { carrier: a.carrier(), add: vec![packages[1].clone()], invite: Some(invite()), ..Change::default() });
    let (entry, admission, id) = (a.open_inner(&commit.entry), commit.admission.unwrap(), a.g().id().to_vec());

    b.provider.begin().unwrap();
    let sp = b.provider.begin_savepoint().unwrap();
    assert!(Group::join(&b.provider, &entry, &admission, &refs[0].as_slice().try_into().unwrap(), &group_of(&entry), DOMAIN, &key()).err().unwrap().to_string().contains("another KeyPackage"));
    sp.rollback().unwrap();
    b.provider.commit().unwrap();
    drop(b);

    let check_untouched = |p: &SqliteProvider| {
        for r in &refs { assert!(p.storage().key_package::<_, KeyPackageBundle>(r).unwrap().is_some()); }
        assert!(MlsGroup::load(p.storage(), &GroupId::from_slice(&id)).unwrap().is_none());
        assert!(p.get(&state_key(&id)).unwrap().is_none());
    };
    let provider = SqliteProvider::open(&path).unwrap();
    check_untouched(&provider);
    provider.begin().unwrap();
    let sp = provider.begin_savepoint().unwrap();
    let joined = Group::join(&provider, &entry, &admission, &refs[1].as_slice().try_into().unwrap(), &group_of(&entry), DOMAIN, &key()).unwrap();
    drop(joined);
    sp.rollback().unwrap();
    provider.commit().unwrap();
    drop(provider);

    let provider = SqliteProvider::open(&path).unwrap();
    check_untouched(&provider);
    let joined = Group::join(&provider, &entry, &admission, &refs[1].as_slice().try_into().unwrap(), &group_of(&entry), DOMAIN, &key()).unwrap();
    assert_eq!(joined.members().len(), 2);
    drop((provider, joined));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn state_record_json_round_trips_v17_schema() {
    let pending = PendingOwn {
        posted: Posted { inner: Bytes(vec![1, 2]), wire: Bytes(vec![3, 4]), add_refs: vec![[7; 32]], admission: None },
        aad: Aad { invite: Some(invite()), left: vec![Bytes(vec![9])], carrier: DEFAULT_CARRIER.into(), final_seqs: vec![(Bytes(vec![2; 32]), 42)], added: vec![Bytes(vec![3; 32])] },
    };
    let cancelled = Cancelled {
        own: PendingOwn { posted: Posted { inner: Bytes(vec![5]), wire: Bytes(vec![6]), add_refs: vec![], admission: None }, aad: Aad { carrier: DEFAULT_CARRIER.into(), ..Aad::default() } },
        staged: Bytes(vec![8, 8]),
    };
    let full = State { scratch: EpochScratch { pending: Some(pending), cancelled: vec![cancelled] }, added: vec![], memberships: vec![Membership { key: Bytes(vec![1; 32]), joined: 0 }], carrier: DEFAULT_CARRIER.into() };
    let json = serde_json::to_vec(&StateRecord::from(&full)).unwrap();
    let value: serde_json::Value = serde_json::from_slice(&json).unwrap();
    assert_eq!(value.as_object().unwrap().keys().map(String::as_str).collect::<Vec<_>>(), vec!["aad", "added", "cancelled", "carrier", "memberships", "posted"]);
    let roundtrip: State = serde_json::from_slice::<StateRecord>(&json).unwrap().into();
    assert_eq!(serde_json::to_vec(&StateRecord::from(&roundtrip)).unwrap(), json);
}
