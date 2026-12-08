//! SQLite key builders and co-located decoders for S&F carrier, directory, and durable outbox state.

use sha2::{Digest, Sha256};

/// Compact base64url serde codec for 64-byte Ed25519 signatures (matching `lmk_proto::Bytes`).
pub(crate) mod sig64 {
    use lmk_proto::Bytes;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(crate) fn serialize<S: Serializer>(bytes: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        Bytes(bytes.to_vec()).serialize(s)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        let b = Bytes::deserialize(d)?;
        b.0.try_into().map_err(|_| serde::de::Error::custom("expected 64-byte signature"))
    }
}

pub(crate) fn dir_carrier_prefix() -> &'static [u8] {
    b"node/dir_carrier/"
}

pub(crate) fn dir_carrier_key(domain: &str, service_key: &[u8; 32]) -> Vec<u8> {
    [dir_carrier_prefix(), domain.as_bytes(), b"/", hex::encode(service_key).as_bytes()].concat()
}

pub(crate) fn parse_dir_carrier_key(raw_key: &[u8]) -> Option<(String, [u8; 32])> {
    let rest = raw_key.strip_prefix(dir_carrier_prefix())?;
    let rest_str = std::str::from_utf8(rest).ok()?;
    let (domain, key_hex) = rest_str.split_once('/')?;
    if key_hex.len() != 64 {
        return None;
    }
    let decoded = hex::decode(key_hex).ok()?;
    let service_key: [u8; 32] = decoded.try_into().ok()?;
    Some((domain.to_owned(), service_key))
}

pub(crate) fn epoch_prefix(gid: &[u8]) -> Vec<u8> {
    [b"node/carrier/epoch/".as_slice(), gid, b"/"].concat()
}

pub(crate) fn epoch_key(gid: &[u8], epoch: u64) -> Vec<u8> {
    [epoch_prefix(gid).as_slice(), &epoch.to_be_bytes()].concat()
}

#[cfg(test)]
pub(crate) fn parse_epoch_key(gid: &[u8], key: &[u8]) -> Option<u64> {
    let prefix = epoch_prefix(gid);
    let rest = key.strip_prefix(prefix.as_slice())?;
    let bytes: [u8; 8] = rest.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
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

pub(crate) fn quota_prefix(gid: &[u8]) -> Vec<u8> {
    [b"node/carrier/quota/".as_slice(), gid, b"/"].concat()
}

pub(crate) fn quota_epoch_prefix(gid: &[u8], epoch: u64) -> Vec<u8> {
    [quota_prefix(gid).as_slice(), &epoch.to_be_bytes(), b"/"].concat()
}

pub(crate) fn quota_key(gid: &[u8], epoch: u64, author: &[u8], joined: u64) -> Vec<u8> {
    [quota_epoch_prefix(gid, epoch).as_slice(), author, b"/", &joined.to_be_bytes()].concat()
}

pub(crate) fn parse_quota_key(gid: &[u8], key: &[u8]) -> Option<(Vec<u8>, u64, u64)> {
    // Suffix format: `<epoch_be(8)>/<author_key>/<joined_be(8)>`
    let prefix = quota_prefix(gid);
    let rest = key.strip_prefix(prefix.as_slice())?;
    if rest.len() < 19 || rest[8] != b'/' {
        return None;
    }
    let epoch = u64::from_be_bytes(rest[..8].try_into().ok()?);
    let tail = &rest[9..];
    if tail.len() < 10 {
        return None;
    }
    let sep = tail.len() - 9;
    if tail[sep] != b'/' {
        return None;
    }
    let author = tail[..sep].to_vec();
    let joined = u64::from_be_bytes(tail[sep + 1..].try_into().ok()?);
    Some((author, joined, epoch))
}

pub(crate) fn store_epoch_prefix() -> &'static [u8] {
    b"node/carrier/store_epoch/"
}

pub(crate) fn store_epoch_key(url: &str) -> Vec<u8> {
    let url_hash = Sha256::digest(url.as_bytes());
    [store_epoch_prefix(), url_hash.as_slice()].concat()
}

pub(crate) fn parse_store_epoch_key(key: &[u8]) -> Option<[u8; 32]> {
    let rest = key.strip_prefix(store_epoch_prefix())?;
    rest.try_into().ok()
}

pub(crate) fn invite_sk_prefix(gid: &[u8]) -> Vec<u8> {
    [b"node/invite_sk/".as_slice(), gid, b"/"].concat()
}

pub(crate) fn invite_sk_key(gid: &[u8], hash: &[u8; 32]) -> Vec<u8> {
    [invite_sk_prefix(gid).as_slice(), hash.as_slice()].concat()
}

pub(crate) fn parse_invite_sk_key(key: &[u8]) -> Option<(Vec<u8>, [u8; 32])> {
    let rest = key.strip_prefix(b"node/invite_sk/")?;
    if rest.len() < 34 {
        return None;
    }
    let sep = rest.len() - 33;
    if rest[sep] != b'/' {
        return None;
    }
    let gid = rest[..sep].to_vec();
    let hash = <[u8; 32]>::try_from(&rest[sep + 1..]).ok()?;
    Some((gid, hash))
}

pub(crate) fn outbox_meta_all_prefix() -> &'static [u8] {
    b"node/outbox_meta/"
}

pub(crate) fn outbox_meta_prefix(gid: &[u8]) -> Vec<u8> {
    [outbox_meta_all_prefix(), gid, b"/"].concat()
}

pub(crate) fn outbox_meta_epoch_prefix(gid: &[u8], epoch: u64) -> Vec<u8> {
    [outbox_meta_prefix(gid).as_slice(), &epoch.to_be_bytes(), b"/"].concat()
}

pub(crate) fn outbox_meta_key(gid: &[u8], epoch: u64, seq: u64) -> Vec<u8> {
    [outbox_meta_epoch_prefix(gid, epoch).as_slice(), &seq.to_be_bytes()].concat()
}

pub(crate) fn parse_outbox_meta_key(key: &[u8]) -> Option<(Vec<u8>, u64, u64)> {
    // Key format: `node/outbox_meta/<gid>/<epoch_be(8)>/<seq_be(8)>`
    let rest = key.strip_prefix(outbox_meta_all_prefix())?;
    if rest.len() < 19 {
        return None;
    }
    let sep1 = rest.len() - 18;
    let sep2 = rest.len() - 9;
    if rest[sep1] != b'/' || rest[sep2] != b'/' {
        return None;
    }
    let gid = rest[..sep1].to_vec();
    let epoch = u64::from_be_bytes(rest[sep1 + 1..sep2].try_into().ok()?);
    let seq = u64::from_be_bytes(rest[sep2 + 1..].try_into().ok()?);
    Some((gid, epoch, seq))
}

pub(crate) fn outbox_wire_prefix(gid: &[u8]) -> Vec<u8> {
    [b"node/outbox_wire/".as_slice(), gid, b"/"].concat()
}

pub(crate) fn outbox_wire_key(gid: &[u8], epoch: u64, seq: u64) -> Vec<u8> {
    [outbox_wire_prefix(gid).as_slice(), &epoch.to_be_bytes(), b"/", &seq.to_be_bytes()].concat()
}

pub(crate) fn terminal_outbox_prefix() -> &'static [u8] {
    b"node/terminal_outbox/"
}

pub(crate) fn terminal_outbox_key(id: &[u8]) -> Vec<u8> {
    [terminal_outbox_prefix(), id].concat()
}

pub(crate) fn terminal_outbox_wire_key(id: &[u8]) -> Vec<u8> {
    [b"node/terminal_outbox_wire/".as_slice(), id].concat()
}

pub(crate) fn send_failed_prefix(gid: &[u8]) -> Vec<u8> {
    [b"node/send_failed/".as_slice(), gid, b"/"].concat()
}

pub(crate) fn send_failed_key(gid: &[u8], id: &[u8]) -> Vec<u8> {
    [send_failed_prefix(gid).as_slice(), id].concat()
}

pub(crate) fn notify_seq_key() -> &'static [u8] {
    b"node/notify_seq"
}

pub(crate) fn notify_prefix() -> &'static [u8] {
    b"node/notify/"
}

pub(crate) fn notify_key(event_id: u64) -> Vec<u8> {
    [notify_prefix(), &event_id.to_be_bytes()].concat()
}

pub(crate) fn notify_msg_prefix(event_id: u64) -> Vec<u8> {
    [b"node/notify_msg/".as_slice(), &event_id.to_be_bytes(), b"/"].concat()
}

pub(crate) fn notify_msg_key(event_id: u64, idx: u64) -> Vec<u8> {
    [notify_msg_prefix(event_id).as_slice(), &idx.to_be_bytes()].concat()
}

pub(crate) fn terminal_outbox_id(batch: u64, index: u32) -> [u8; 12] {
    let mut id = [0u8; 12];
    id[..8].copy_from_slice(&batch.to_be_bytes());
    id[8..].copy_from_slice(&index.to_be_bytes());
    id
}

pub(crate) fn parse_terminal_outbox_key(key: &[u8]) -> Option<Vec<u8>> {
    let rest = key.strip_prefix(terminal_outbox_prefix())?;
    (!rest.is_empty()).then(|| rest.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carrier_key_codecs_round_trip() {
        let gid = b"grp/with/slash\x00\xff";
        let ek = epoch_key(gid, 42);
        assert_eq!(parse_epoch_key(gid, &ek), Some(42));
        assert_eq!(parse_epoch_key(gid, b"node/carrier/epoch/wrong"), None);

        let hash = [0xABu8; 32];
        let ik = invite_sk_key(gid, &hash);
        assert_eq!(parse_invite_sk_key(&ik), Some((gid.to_vec(), hash)));
        assert_eq!(parse_invite_sk_key(b"node/invite_sk/short"), None);
        // Empty gid is rejected (`rest.len() == 33 < 34`).
        let empty_gid_key = invite_sk_key(b"", &hash);
        assert_eq!(parse_invite_sk_key(&empty_gid_key), None);

        let omk = outbox_meta_key(gid, 7, 19);
        assert_eq!(parse_outbox_meta_key(&omk), Some((gid.to_vec(), 7, 19)));
        assert_eq!(parse_outbox_meta_key(b"node/outbox_meta/short"), None);
        assert_eq!(parse_outbox_meta_key(&outbox_meta_key(b"", 1, 1)), None);

        let tid = terminal_outbox_id(1234, 5);
        let tk = terminal_outbox_key(&tid);
        assert_eq!(parse_terminal_outbox_key(&tk), Some(tid.to_vec()));
        assert_eq!(parse_terminal_outbox_key(b"node/terminal_outbox/"), None);

        let svc_key = [0x42u8; 32];
        let dk = dir_carrier_key("relay.example.com:8443", &svc_key);
        assert_eq!(parse_dir_carrier_key(&dk), Some(("relay.example.com:8443".to_owned(), svc_key)));
        // Legacy domain-only keys without a 64-hex service key must be rejected.
        assert_eq!(parse_dir_carrier_key(b"node/dir_carrier/relay.example.com"), None);
        assert_eq!(parse_dir_carrier_key(b"node/dir_carrier/relay.example.com/short"), None);

        // Per-message notify keys stay disjoint from `notify_prefix()` and sort in index order.
        let nk = notify_key(7);
        let m0 = notify_msg_key(7, 0);
        let m1 = notify_msg_key(7, 1);
        let m256 = notify_msg_key(7, 256);
        assert!(nk.starts_with(notify_prefix()));
        assert!(!m0.starts_with(notify_prefix()));
        assert!(m0.starts_with(&notify_msg_prefix(7)));
        assert!(m0 < m1 && m1 < m256);
    }
}
