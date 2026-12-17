//! Invite links.

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::VerifyingKey;

use crate::{carrier, directory, sf};

/// The digits of a run's length in a link that URL Defense v3 rewrote.
const RUNS: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const URL_DEFENSE_PREFIX: &str = "https://urldefense.com/v3/__";

pub const INVITE_PREFIX: &str = "https://letmeknow.dev/i#";
/// letmeknow.dev's domain: where its service publishes its directory and runs its carrier.
pub const DOMAIN: &str = "relay.letmeknow.dev";
/// letmeknow.dev's membership service key, hex. Its routes are at `DOMAIN`.
pub const MEMBERSHIP_KEY: &str = "4b0be3befd0c240033aa446df4d24b69ff758fa93593123e525c98f7c46ae046";

/// `https://letmeknow.dev/i#18h.<secret>.<domain>.<key>.<group>.<by>.<joined||pin>[.<carrier_url>]`.
/// The 40-byte hybrid field cannot be parsed as a legacy epoch if the 'h' is stripped.
/// `18h` is hybrid; `18` is classical. All following fields are unpadded base64url. The domain and key identify the
/// group's membership service, `by` identifies the inviter, and `joined` is its membership epoch (8 bytes big-endian).
/// Without a carrier field the rendezvous is `https://<domain>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    pub secret: [u8; 16],
    pub domain: String,
    pub key: [u8; 32],
    pub group: [u8; 16],
    pub by: [u8; 32],
    pub joined: u64,
    /// Whether admission uses the hybrid rather than the classical profile.
    pub hybrid: bool,
    /// Full SHA-256 commitment to the hybrid invite public key, or the classical X25519 public key itself.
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
        ];
        let (version, tail) = if self.hybrid {
            ("18h", URL_SAFE_NO_PAD.encode([&joined[..], &self.invite_pk].concat()))
        } else {
            ("18", format!("{}.{}", URL_SAFE_NO_PAD.encode(joined), URL_SAFE_NO_PAD.encode(self.invite_pk)))
        };
        let mut link = format!("{INVITE_PREFIX}{version}.{}.{tail}", fields.map(|field| URL_SAFE_NO_PAD.encode(field)).join("."));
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
        let link = if let Some(wrapped) = link.strip_prefix(URL_DEFENSE_PREFIX) {
            let (wrapped, rest) = wrapped.split_once("__;").context("malformed URL Defense invite link")?;
            let (encoded, _) = rest.split_once('!').context("malformed URL Defense invite link")?;
            let replaced = String::from_utf8(URL_SAFE_NO_PAD.decode(encoded)?)?;
            let (mut replaced, mut chars) = (replaced.chars(), wrapped.chars().peekable());
            while let Some(c) = chars.next() {
                if c != '*' {
                    unwrapped.push(c);
                    continue;
                }
                let count = if chars.next_if_eq(&'*').is_some() {
                    let run = chars.next().and_then(|digit| RUNS.find(digit)).context("a rewritten invite link names its runs' lengths")?;
                    run + 2
                } else {
                    1
                };
                for _ in 0..count {
                    unwrapped.push(replaced.next().context("missing URL Defense replacement characters")?);
                }
            }
            ensure!(replaced.next().is_none(), "extra URL Defense replacement characters");
            unwrapped.as_str()
        } else {
            link
        };
        let fragment = link.strip_prefix(INVITE_PREFIX)
            // A browser can redirect /i to the landing page without changing the fragment.
            .or_else(|| link.strip_prefix("https://letmeknow.dev/#"))
            .or_else(|| link.strip_prefix("https://letmeknow.dev/i/#"))
            .context("not a letmeknow invite link")?;
        let mut fields = fragment.split('.');
        let hybrid = match fields.next() {
            Some("18h") => true,
            Some("18") => false,
            _ => bail!("this invite link is from another version of letmeknow"),
        };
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
        let epoch = URL_SAFE_NO_PAD.decode(fields.next().context("no inviter's epoch")?)?;
        let (joined, invite_pk) = if hybrid {
            ensure!(epoch.len() == 40, "a hybrid invite carries an 8-byte epoch and a 32-byte pin");
            (epoch[..8].try_into()?, epoch[8..].try_into()?)
        } else {
            let joined = epoch.try_into().ok().context("an inviter's epoch is 8 bytes")?;
            let pk = URL_SAFE_NO_PAD.decode(fields.next().context("no invite public key")?)?.try_into().ok().context("an invite public key is 32 bytes")?;
            ensure!(sf::is_valid_x25519_public(&pk), "low-order X25519 invite public key");
            (joined, pk)
        };

        let carrier = match fields.next() {
            None => None,
            Some(field) => {
                ensure!(fields.next().is_none(), "an invite link names more than one carrier");
                let url = String::from_utf8(URL_SAFE_NO_PAD.decode(field)?)?;
                carrier::check_carrier_url(&url)?;
                Some(url)
            }
        };
        Ok(Invite { secret, domain, key, group, by, joined: u64::from_be_bytes(joined), hybrid, invite_pk, carrier })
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
        Invite {
            secret: [2; 16], domain: domain.into(),
            key: ed25519_dalek::SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes(),
            group: [4; 16],
            by: ed25519_dalek::SigningKey::from_bytes(&[5; 32]).verifying_key().to_bytes(),
            joined: 6, hybrid: false, invite_pk: sf::x25519_public(&[9; 32]), carrier: None,
        }
    }

    #[test]
    fn invite_round_trip_canonical_domain_url_defense_and_key_guards() {
        let default_invite = sample_invite("relay.example:8443");
        let link = default_invite.link();
        assert_eq!((link.split('#').nth(1).unwrap().split('.').count(), default_invite.carrier_url()), (8, "https://relay.example:8443".into()));
        assert_eq!(Invite::parse(&link).unwrap(), default_invite);

        let explicit_invite = Invite { carrier: Some("https://sf1.example:8443".into()), ..default_invite.clone() };
        let explicit_link = explicit_invite.link();
        assert_eq!((explicit_link.split('#').nth(1).unwrap().split('.').count(), explicit_invite.carrier_url()), (9, "https://sf1.example:8443".into()));
        assert_eq!(Invite::parse(&explicit_link).unwrap(), explicit_invite);

        let bad_carrier = Invite { carrier: Some("https://127.0.0.1".into()), ..default_invite.clone() }.link();
        assert!(Invite::parse(&bad_carrier).is_err());
        let two_carriers = format!("{explicit_link}.{}", URL_SAFE_NO_PAD.encode(b"https://sf2.example"));
        assert!(Invite::parse(&two_carriers).unwrap_err().to_string().contains("more than one carrier"));
        assert!(Invite::parse("https://letmeknow.dev/i#18.AA.AA").is_err());
        assert!(Invite::parse(link.rsplit_once('.').unwrap().0).unwrap_err().to_string().contains("no invite public key"));
        assert!(Invite::parse(&link.replacen("#18.", "#16.", 1)).unwrap_err().to_string().contains("another version"));
        assert!(Invite::parse(&link.replacen("#18.", "#17.", 1)).unwrap_err().to_string().contains("another version"));

        // Mail gateway URL Defense v3 unwrapping.
        let wrapped_inv = Invite { carrier: Some("https://sf.example".into()), ..sample_invite("relay.example") };
        let wlink = wrapped_inv.link();
        for (rewritten, replaced) in [(wlink.replace('#', "*"), "#"), (wlink.replace("#18", "**B"), "#18"), (wlink.replace("i#", "**A"), "i#")] {
            let wrapped = format!("https://urldefense.com/v3/__{rewritten}__;{}!!recipient!signature$", URL_SAFE_NO_PAD.encode(replaced));
            assert_eq!(Invite::parse(&wrapped).unwrap(), wrapped_inv, "{wrapped}");
        }
        let sample = "https://urldefense.com/v3/__https://contact.framasoft.org/*newsletter__;Iw!!LIr3w8kk_Xxm!6BNqFLJ13q7N5_lf3XQFlmTtgY5CkKjhfcIn4ybAhA1_gx_y07jmQ4uvR2QZ$";
        assert!(Invite::parse(sample).unwrap_err().to_string().contains("not a letmeknow invite link"));

        // Canonical domain check.
        assert!(Invite::parse(&sample_invite("relay.example").link()).is_ok());
        for domain in ["Relay.example", "relay.example:443", "relay.example.", "u@relay.example", "127.0.0.1:8443", "relay.example/x"] {
            assert!(Invite::parse(&sample_invite(domain).link()).is_err(), "{domain}");
        }

        // Low-order X25519 invite_pk and weak / non-decompressing Ed25519 keys.
        let base = sample_invite("relay.example");
        let mut low_order_1 = [0u8; 32];
        low_order_1[0] = 1;
        let low_order_8: [u8; 32] = hex::decode("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800").unwrap().try_into().unwrap();
        for bad_pk in [[0u8; 32], low_order_1, low_order_8] {
            let err = Invite::parse(&Invite { invite_pk: bad_pk, ..base.clone() }.link()).unwrap_err().to_string();
            assert!(err.contains("low-order"), "{err}");
        }
        let non_point = (0u8..=255).map(|b| [b; 32]).find(|cand| VerifyingKey::from_bytes(cand).is_err()).unwrap();
        for bad_ed in [low_order_1, [0u8; 32], non_point] {
            assert!(Invite::parse(&Invite { key: bad_ed, ..base.clone() }.link()).is_err());
            assert!(Invite::parse(&Invite { by: bad_ed, ..base.clone() }.link()).is_err());
        }
    }

    #[test]
    fn hybrid_link_pins_a_full_digest_and_stays_short() {
        let invite = Invite { hybrid: true, ..sample_invite(DOMAIN) };
        let link = invite.link();
        assert!(link.starts_with("https://letmeknow.dev/i#18h."));
        assert_eq!(link.len(), 243);
        assert_eq!(Invite::parse(&link).unwrap(), invite);
        // Fail on a profile-only substitution, even with a digest that's also a valid X25519 key.
        assert!(Invite::parse(&link.replacen("#18h.", "#18.", 1)).is_err());
        let old = sample_invite(DOMAIN).link();
        assert!(Invite::parse(&old.replacen("#18.", "#18h.", 1)).is_err());
        let zero_pin = Invite { invite_pk: [0; 32], ..invite.clone() };
        assert_eq!(Invite::parse(&zero_pin.link()).unwrap(), zero_pin);

        let domain = format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(56));
        let url = format!("https://{domain}");
        assert_eq!(url.len(), carrier::MAX_CARRIER_URL_LEN);
        let explicit = Invite { domain, carrier: Some(url), ..invite.clone() };
        assert_eq!(explicit.link().len(), 891);
        assert_eq!(Invite::parse(&explicit.link()).unwrap(), explicit);

        let (prefix, digest) = link.rsplit_once('.').unwrap();
        for bad_digest in [
            String::new(),
            URL_SAFE_NO_PAD.encode([0; 39]),
            URL_SAFE_NO_PAD.encode([0; 41]),
            format!("{digest}="),
            format!("{}B", &digest[..digest.len() - 1]),
        ] {
            assert!(Invite::parse(&format!("{prefix}.{bad_digest}")).is_err(), "{bad_digest}");
        }
        for bad_link in [
            link.replacen("#18h.", "#18H.", 1),
            link.replacen("#18h.", "#18hh.", 1),
            link.replacen("https://letmeknow.dev/i", "https://example.org/i", 1),
            format!("{link}."),
            format!("{link}\n"),
        ] {
            assert!(Invite::parse(&bad_link).is_err(), "{bad_link}");
        }
        assert_eq!(Invite::parse(&link.replacen("/i#", "/#", 1)).unwrap(), invite);
    }

    #[test]
    fn hybrid_link_through_url_defense() {
        let invite = Invite { hybrid: true, carrier: Some("https://sf.example".into()), ..sample_invite(DOMAIN) };
        let link = invite.link();
        let rewritten = link.replace("#18h", "**C");
        let wrap = |rewritten: &str, replaced: &str| {
            format!("{URL_DEFENSE_PREFIX}{rewritten}__;{}!!recipient!signature$", URL_SAFE_NO_PAD.encode(replaced))
        };
        assert_eq!(Invite::parse(&wrap(&rewritten, "#18h")).unwrap(), invite);
        assert_eq!(Invite::parse(&wrap(&link.replace('#', "*"), "#")).unwrap(), invite);
        for bad in [
            wrap(&rewritten, "#18"),
            wrap(&rewritten, "#18h."),
            wrap(&rewritten.replace("**C", "**!"), "#18h"),
        ] {
            assert!(Invite::parse(&bad).is_err());
        }
    }
}
