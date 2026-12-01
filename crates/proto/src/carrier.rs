//! Store-and-Forward carrier URL syntax validation (Layer 1 deterministic consensus check).
//!
//! Layer 2 egress enforcement (`EgressPolicy`, `SafeDnsResolver`, loopback/private-IP blocking) lives in `lmk-carrier`.

use std::collections::BTreeSet;

use anyhow::{Context, Result, ensure};
use url::Url;

use crate::directory;

/// Maximum carrier base URLs a group or directory may list.
pub const MAX_CARRIER_URLS: usize = 4;

/// Maximum byte length of a single carrier base URL.
pub const MAX_CARRIER_URL_LEN: usize = 256;

/// Reserved / internal suffixes rejected unconditionally at Layer 1 consensus syntax validation.
pub(crate) const BLOCKED_SUFFIXES: &[&str] = &[
    "local",
    "internal",
    "arpa",
    "localdomain",
    "lan",
    "corp",
    "intranet",
    "onion",
    "test",
    "invalid",
    "home",
    "alt",
];

/// Layer 1 deterministic syntax validator for a carrier base URL (`https://<domain>`).
///
/// Enforces:
/// - `<= MAX_CARRIER_URL_LEN` (256) bytes
/// - Canonical `https://<domain>` (no path, no trailing `/`, no userinfo, no query, no fragment)
/// - `<domain>` passes [`directory::check_domain`] (lowercase LDH labels, optional canonical non-443 non-0 port, no IP literals)
/// - Host suffix is not one of `.local`, `.internal`, `.arpa`, `.localdomain`, `.lan`, `.corp`, `.intranet`, `.onion`,
///   `.test`, `.invalid`, `.home`, `.alt`
///
/// Note: `localhost` / `localhost:<port>` is permitted at Layer 1 for deterministic consensus & local tests;
/// Layer 2 (`lmk-carrier` `EgressPolicy`) blocks loopback egress unless explicitly opted in.
pub fn check_carrier_url_syntax(raw: &str) -> Result<String> {
    ensure!(!raw.is_empty(), "carrier URL is empty");
    ensure!(raw.len() <= MAX_CARRIER_URL_LEN, "carrier URL exceeds {MAX_CARRIER_URL_LEN} bytes");
    let authority = raw.strip_prefix("https://").context("carrier URL must begin with https://")?;
    directory::check_domain(authority)?;

    // Defense-in-depth parse through WHATWG URL parser.
    let parsed = Url::parse(raw).context("invalid carrier URL")?;
    ensure!(parsed.scheme() == "https", "carrier URL must use https");
    ensure!(parsed.username().is_empty() && parsed.password().is_none(), "carrier URL must not contain userinfo");
    ensure!(parsed.query().is_none() && parsed.fragment().is_none(), "carrier URL must not contain query or fragment");
    ensure!(parsed.path() == "/", "carrier URL must not contain a path");

    let host = authority.split_once(':').map_or(authority, |(h, _)| h);
    ensure!(
        host == "localhost" || host.contains('.'),
        "carrier URL host must be a fully-qualified domain or localhost"
    );
    ensure!(parsed.host_str() == Some(host), "carrier URL host is not canonical");
    let last_label = host.rsplit('.').next().unwrap_or_default();
    ensure!(
        !BLOCKED_SUFFIXES.contains(&last_label),
        "carrier URL host uses reserved suffix '.{last_label}'"
    );

    Ok(raw.to_owned())
}

/// Layer 1 deterministic syntax validator for a single carrier base URL (`https://<domain>`).
///
/// Alias for [`check_carrier_url_syntax`].
pub fn check_carrier_url(raw: &str) -> Result<String> {
    check_carrier_url_syntax(raw)
}

/// Validates a non-empty list of 1..=`MAX_CARRIER_URLS` unique canonical carrier URLs.
///
/// Retained solely for backward-compatible deserialization of `Directory.carriers` from `0.27` servers.
pub fn check_carrier_urls(urls: &[String]) -> Result<()> {
    ensure!(
        (1..=MAX_CARRIER_URLS).contains(&urls.len()),
        "carrier must specify 1..={MAX_CARRIER_URLS} URLs, got {}",
        urls.len()
    );
    let mut seen = BTreeSet::new();
    for url in urls {
        check_carrier_url_syntax(url)?;
        ensure!(seen.insert(url.as_str()), "duplicate carrier URL {url}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_carrier_urls_pass() {
        for url in [
            "https://relay.letmeknow.dev",
            "https://sf1.example.com",
            "https://sf-2.example.org:8443",
            "https://localhost",
            "https://localhost:8443",
        ] {
            assert_eq!(check_carrier_url_syntax(url).unwrap(), url);
        }
    }

    #[test]
    fn invalid_carrier_urls_are_rejected() {
        let too_long = format!("https://{}.example.com", "a".repeat(250));
        let cases = [
            "",
            "http://relay.letmeknow.dev",
            "HTTPS://relay.letmeknow.dev",
            "https://Relay.letmeknow.dev",
            "https://relay.letmeknow.dev/",
            "https://relay.letmeknow.dev/sf",
            "https://relay.letmeknow.dev:443",
            "https://relay.letmeknow.dev:0",
            "https://relay.letmeknow.dev?a=1",
            "https://relay.letmeknow.dev#frag",
            "https://user:pass@relay.letmeknow.dev",
            "https://user@relay.letmeknow.dev",
            "https://127.0.0.1",
            "https://127.0.0.1:8443",
            "https://169.254.169.254",
            "https://[::1]:8443",
            "https://0x7f000001",
            "https://2130706433",
            "https://0177.0.0.1",
            "https://017700000001",
            "https://127.1",
            "https://0x7f.0.0.1",
            "https://metadata",
            "https://vault:8443",
            "https://relay.letmeknow.dev.",
            "https://box.local",
            "https://local",
            "https://meta.internal",
            "https://1.0.0.127.in-addr.arpa",
            "https://host.home.arpa",
            "https://host.localdomain",
            "https://nas.lan",
            "https://git.corp",
            "https://wiki.intranet",
            "https://abc123.onion",
            "https://relay.test",
            "https://relay.invalid",
            "https://box.home",
            "https://relay.alt",
            &too_long,
        ];
        for url in cases {
            assert!(check_carrier_url_syntax(url).is_err(), "expected rejection for {url}");
        }
    }

    #[test]
    fn carrier_url_list_checks_count_and_uniqueness() {
        assert!(check_carrier_urls(&[]).is_err());
        assert!(check_carrier_urls(&["https://a.example".into()]).is_ok());
        assert!(check_carrier_urls(&[
            "https://a.example".into(),
            "https://b.example".into(),
            "https://c.example".into(),
            "https://d.example".into(),
        ]).is_ok());
        assert!(check_carrier_urls(&[
            "https://a.example".into(),
            "https://b.example".into(),
            "https://c.example".into(),
            "https://d.example".into(),
            "https://e.example".into(),
        ]).is_err());
        assert!(check_carrier_urls(&["https://a.example".into(), "https://a.example".into()]).is_err());
    }
}
