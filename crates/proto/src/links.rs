//! Invite links.

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::VerifyingKey;

use crate::{carrier, directory, sf};

/// The digits of a run's length in a link that URL Defense v3 rewrote.
const RUNS: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub const INVITE_PREFIX: &str = "https://letmeknow.dev/i#";
/// letmeknow.dev's domain: where its service publishes its directory and runs its carrier.
pub const DOMAIN: &str = "relay.letmeknow.dev";
/// letmeknow.dev's membership service key, hex. Its routes are at `DOMAIN`.
pub const MEMBERSHIP_KEY: &str = "4b0be3befd0c240033aa446df4d24b69ff758fa93593123e525c98f7c46ae046";

/// `https://letmeknow.dev/i#17.<secret>.<domain>.<key>.<group>.<by>.<joined>.<invite_pk>[.<carrier_url>]`, every
/// field after the version in unpadded base64url: the domain and key are the group's membership service's; the group is
/// the one it admits to; `by` is the session key of the member that made it and `joined` the epoch that member's
/// membership began in (8 bytes big-endian); `invite_pk` is the 32-byte ephemeral X25519 public key for encrypting
/// `SfJoinRequest`; and 0 trailing carrier fields default to `https://<domain>`, while 1 trailing field carries the
/// explicit single canonical carrier URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    pub secret: [u8; 16],
    pub domain: String,
    pub key: [u8; 32],
    pub group: [u8; 16],
    pub by: [u8; 32],
    pub joined: u64,
    /// Ephemeral X25519 public key for encrypting `SfJoinRequest` on `join_req_tag`.
    pub invite_pk: [u8; 32],
    /// Explicit single carrier base URL, or `None` for the default `https://<domain>`.
    pub carrier: Option<String>,
}

impl Invite {
    /// Returns the rendezvous carrier URL for this invite (`carrier` if present, else `https://<domain>`).
    pub fn carrier_url(&self) -> String {
        self.carrier.clone().unwrap_or_else(|| directory::carrier_url(&self.domain))
    }

    pub fn link(&self) -> String {
        let joined = self.joined.to_be_bytes();
        let fields = [
            self.secret.as_slice(),
            self.domain.as_bytes(),
            &self.key,
            &self.group,
            &self.by,
            &joined,
            &self.invite_pk,
        ];
        let mut link = format!("{INVITE_PREFIX}17.{}", fields.map(|field| URL_SAFE_NO_PAD.encode(field)).join("."));
        if let Some(url) = &self.carrier {
            link.push('.');
            link.push_str(&URL_SAFE_NO_PAD.encode(url.as_bytes()));
        }
        link
    }

    pub fn parse(link: &str) -> Result<Self> {
        // A mail gateway's URL Defense v3 wraps a link as `.../v3/__<link>__;<replaced>!...`: each `*` of the link stands
        // for the next of the characters `replaced` lists, in base64url, and `**` with a base64url digit for a run of them,
        // two at `A`.
        let mut unwrapped = String::new();
        let link = match link.split_once("/v3/__").and_then(|(_, wrapped)| wrapped.split_once("__;")) {
            Some((wrapped, rest)) => {
                let replaced = String::from_utf8(URL_SAFE_NO_PAD.decode(rest.split('!').next().unwrap())?)?;
                let (mut replaced, mut chars) = (replaced.chars(), wrapped.chars().peekable());
                while let Some(c) = chars.next() {
                    if c != '*' {
                        unwrapped.push(c);
                    } else if chars.next_if_eq(&'*').is_some() {
                        let run = chars.next().and_then(|digit| RUNS.find(digit)).context("a rewritten invite link names its runs' lengths")?;
                        unwrapped.extend(replaced.by_ref().take(run + 2));
                    } else {
                        unwrapped.extend(replaced.next());
                    }
                }
                unwrapped.as_str()
            }
            None => link,
        };
        let fragment = link.split_once('#').context("an invite link has a part after #")?.1;
        let mut fields = fragment.split('.');
        ensure!(fields.next() == Some("17"), "this invite link is from another version of letmeknow");
        let secret = URL_SAFE_NO_PAD.decode(fields.next().context("no secret")?)?.try_into().ok().context("a secret is 16 bytes")?;
        let domain = String::from_utf8(URL_SAFE_NO_PAD.decode(fields.next().context("no domain")?)?)?;
        directory::check_domain(&domain)?;
        let key: [u8; 32] = URL_SAFE_NO_PAD.decode(fields.next().context("no service key")?)?.try_into().ok().context("a service key is 32 bytes")?;
        let key_vk = VerifyingKey::from_bytes(&key).context("invalid service key")?;
        ensure!(!key_vk.is_weak(), "weak service key");
        let group = URL_SAFE_NO_PAD.decode(fields.next().context("no group")?)?.try_into().ok().context("a group is 16 bytes")?;
        let by: [u8; 32] = URL_SAFE_NO_PAD.decode(fields.next().context("no inviter")?)?.try_into().ok().context("an inviter's key is 32 bytes")?;
        let by_vk = VerifyingKey::from_bytes(&by).context("invalid inviter key")?;
        ensure!(!by_vk.is_weak(), "weak inviter key");
        let joined = URL_SAFE_NO_PAD.decode(fields.next().context("no inviter's epoch")?)?.try_into().ok().context("an inviter's epoch is 8 bytes")?;
        let invite_pk: [u8; 32] = URL_SAFE_NO_PAD.decode(fields.next().context("no invite public key")?)?.try_into().ok().context("an invite public key is 32 bytes")?;
        ensure!(sf::is_valid_x25519_public(&invite_pk), "low-order X25519 invite public key");

        let carrier = match fields.next() {
            None => None,
            Some(field) => {
                ensure!(fields.next().is_none(), "an invite link names more than one carrier");
                let url = String::from_utf8(URL_SAFE_NO_PAD.decode(field)?)?;
                carrier::check_carrier_url(&url)?;
                Some(url)
            }
        };
        Ok(Invite { secret, domain, key, group, by, joined: u64::from_be_bytes(joined), invite_pk, carrier })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What deploy/deploy.sh checks the service it installs against is the service built in here.
    #[test]
    fn the_deployed_service_is_the_built_in_one() {
        let backend: serde_json::Value = serde_json::from_str(include_str!("../../../deploy/backend.json")).unwrap();
        let builtin = directory::Directory::builtin();
        assert_eq!(backend["domain"], DOMAIN);
        let deployed: directory::Directory = serde_json::from_value(backend["directory"].clone()).unwrap();
        assert_eq!(deployed.key, builtin.key);
        if !deployed.carriers.is_empty() {
            assert_eq!(deployed.carriers, builtin.carriers);
        }
    }

    fn sample_invite(domain: &str) -> Invite {
        let key = ed25519_dalek::SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
        let by = ed25519_dalek::SigningKey::from_bytes(&[5; 32]).verifying_key().to_bytes();
        let invite_pk = sf::x25519_public(&[9; 32]);
        Invite {
            secret: [2; 16],
            domain: domain.into(),
            key,
            group: [4; 16],
            by,
            joined: 6,
            invite_pk,
            carrier: None,
        }
    }

    #[test]
    fn invite_round_trip() {
        let default_invite = sample_invite("relay.example:8443");
        let link = default_invite.link();
        assert_eq!(link.split('#').nth(1).unwrap().split('.').count(), 8, "default invite has 0 trailing carrier fields");
        assert_eq!(default_invite.carrier_url(), "https://relay.example:8443");
        assert_eq!(Invite::parse(&link).unwrap(), default_invite);

        let explicit_invite = Invite {
            carrier: Some("https://sf1.example:8443".into()),
            ..default_invite.clone()
        };
        let explicit_link = explicit_invite.link();
        assert_eq!(explicit_link.split('#').nth(1).unwrap().split('.').count(), 9, "explicit carrier invite has 1 trailing field");
        assert_eq!(explicit_invite.carrier_url(), "https://sf1.example:8443");
        assert_eq!(Invite::parse(&explicit_link).unwrap(), explicit_invite);

        // Invalid carrier URL and >1 trailing carrier fields are rejected.
        let bad_carrier = Invite { carrier: Some("https://127.0.0.1".into()), ..default_invite.clone() }.link();
        assert!(Invite::parse(&bad_carrier).is_err());
        let two_carriers = format!("{explicit_link}.{}", URL_SAFE_NO_PAD.encode(b"https://sf2.example"));
        assert!(Invite::parse(&two_carriers).unwrap_err().to_string().contains("more than one carrier"));

        // Missing invite_pk or wrong version is rejected.
        assert!(Invite::parse("https://letmeknow.dev/i#17.AA.AA").is_err());
        let truncated = link.rsplit_once('.').unwrap().0;
        assert!(Invite::parse(truncated).unwrap_err().to_string().contains("no invite public key"));
        assert!(Invite::parse(&link.replacen("#17.", "#16.", 1)).unwrap_err().to_string().contains("another version"));
        assert!(Invite::parse(&link.replacen("#17.", "#18.", 1)).unwrap_err().to_string().contains("another version"));
    }

    /// A link that a mail gateway's URL Defense v3 rewrote parses as the invite it wraps.
    #[test]
    fn invite_unwraps_url_defense_v3() {
        let invite = Invite {
            carrier: Some("https://sf.example".into()),
            ..sample_invite("relay.example")
        };
        let link = invite.link();
        for (rewritten, replaced) in [(link.replace('#', "*"), "#"), (link.replace("#17", "**B"), "#17"), (link.replace("i#", "**A"), "i#")] {
            let wrapped = format!("https://urldefense.com/v3/__{rewritten}__;{}!!recipient!signature$", URL_SAFE_NO_PAD.encode(replaced));
            assert_eq!(Invite::parse(&wrapped).unwrap(), invite, "{wrapped}");
        }
        // A published sample: https://github.com/cardi/proofpoint-url-decoder/issues/4
        let sample = "https://urldefense.com/v3/__https://contact.framasoft.org/*newsletter__;Iw!!LIr3w8kk_Xxm!6BNqFLJ13q7N5_lf3XQFlmTtgY5CkKjhfcIn4ybAhA1_gx_y07jmQ4uvR2QZ$";
        assert!(Invite::parse(sample).unwrap_err().to_string().contains("another version"), "its * stands for #");
    }

    #[test]
    fn invite_refuses_a_domain_that_is_not_canonical() {
        let link = |domain: &str| sample_invite(domain).link();
        assert!(Invite::parse(&link("relay.example")).is_ok());
        for domain in ["Relay.example", "relay.example:443", "relay.example.", "u@relay.example", "127.0.0.1:8443", "relay.example/x"] {
            assert!(Invite::parse(&link(domain)).is_err(), "{domain}");
        }
    }

    #[test]
    fn invite_rejects_low_order_x25519_and_weak_or_invalid_ed25519_keys() {
        let base = sample_invite("relay.example");
        assert!(Invite::parse(&base.link()).is_ok());

        // Low-order X25519 invite_pk points (RFC 7748: 0, 1, order-8 point).
        let mut low_order_1 = [0u8; 32];
        low_order_1[0] = 1;
        let low_order_8: [u8; 32] = hex::decode("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
            .unwrap()
            .try_into()
            .unwrap();
        for bad_pk in [[0u8; 32], low_order_1, low_order_8] {
            let link = Invite { invite_pk: bad_pk, ..base.clone() }.link();
            let err = Invite::parse(&link).unwrap_err().to_string();
            assert!(err.contains("low-order"), "expected low-order error, got: {err}");
        }

        // Weak (small-order) and non-decompressing Ed25519 keys for both `key` and `by`.
        let identity = low_order_1; // compressed identity point (order 1)
        let order_4 = [0u8; 32]; // small-order Ed25519 point (order 4)
        let non_point = (0u8..=255)
            .map(|b| [b; 32])
            .find(|cand| VerifyingKey::from_bytes(cand).is_err())
            .expect("find non-decompressing 32-byte value");
        for bad_ed in [identity, order_4, non_point] {
            let bad_service = Invite { key: bad_ed, ..base.clone() }.link();
            assert!(Invite::parse(&bad_service).is_err(), "expected invalid/weak service key rejection");
            let bad_inviter = Invite { by: bad_ed, ..base.clone() }.link();
            assert!(Invite::parse(&bad_inviter).is_err(), "expected invalid/weak inviter key rejection");
        }
    }
}
