//! SQLite key builders and co-located decoders for S&F carrier state.

use sha2::{Digest, Sha256};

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

#[cfg(test)]
pub(crate) fn parse_summary_key(gid: &[u8], key: &[u8]) -> Option<(Vec<u8>, u64)> {
    let prefix = summary_prefix(gid);
    let rest = key.strip_prefix(prefix.as_slice())?;
    // Suffix format: `<member>/<joined_be(8)>`
    if rest.len() < 10 {
        return None;
    }
    let sep = rest.len() - 9;
    if rest[sep] != b'/' {
        return None;
    }
    let member = rest[..sep].to_vec();
    let joined = u64::from_be_bytes(rest[sep + 1..].try_into().ok()?);
    Some((member, joined))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carrier_key_codecs_round_trip() {
        let gid = b"grp/with/slash\x00\xff";
        let ek = epoch_key(gid, 42);
        assert_eq!(parse_epoch_key(gid, &ek), Some(42));
        assert_eq!(parse_epoch_key(gid, b"node/carrier/epoch/wrong"), None);

        let member = b"mem/key/bytes";
        let sk = summary_key(gid, member, 7);
        assert_eq!(parse_summary_key(gid, &sk), Some((member.to_vec(), 7)));
        assert_eq!(parse_summary_key(gid, b"node/carrier/summary/short"), None);

        let hash = [0xABu8; 32];
        let ik = invite_sk_key(gid, &hash);
        assert_eq!(parse_invite_sk_key(&ik), Some((gid.to_vec(), hash)));
        assert_eq!(parse_invite_sk_key(b"node/invite_sk/short"), None);
        // Empty gid is rejected (`rest.len() == 33 < 34`).
        let empty_gid_key = invite_sk_key(b"", &hash);
        assert_eq!(parse_invite_sk_key(&empty_gid_key), None);
    }
}
