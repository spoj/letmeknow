//! Fail-closed TLS, proxy/Tor, and SSRF-safe HTTP client construction shared by Plane 1 and Plane 2.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use lmk_proto::carrier::check_carrier_url_syntax;
use rustls_pki_types::{CertificateDer, pem::PemObject};
use url::Url;

/// Environment variable that opts into `EgressPolicy::AllowLoopback` (for local tests / `test/e2e.py`).
pub const ALLOW_LOCAL_CARRIER_ENV: &str = "LETMEKNOW_ALLOW_LOCAL_CARRIER";

/// Connection pool idle timeout (within the server's 150 s idle wait).
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(140);

/// Env-var precedence list checked after an explicit CLI `--proxy` flag.
const PROXY_ENV_VARS: &[&str] = &[
    "LETMEKNOW_PROXY",
    "HTTPS_PROXY",
    "https_proxy",
    "ALL_PROXY",
    "all_proxy",
    "HTTP_PROXY",
    "http_proxy",
];

/// Controls which IP address classes and hostnames are permitted on direct connections.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EgressPolicy {
    /// Production default: blocks loopback (`localhost`, `127/8`, `::1`), private/LAN/CGNAT/ULA,
    /// and all special/reserved IP ranges.
    #[default]
    PublicOnly,
    /// Self-hosted LAN / Tailscale opt-in: permits RFC 1918 (`10/8`, `172.16/12`, `192.168/16`),
    /// CGNAT/Tailscale (`100.64/10`), and IPv6 ULA (`fc00::/7`) in addition to public IPs.
    /// Still blocks loopback, link-local / cloud metadata (`169.254/16`, `fe80::/10`),
    /// unspecified, multicast, documentation, and reserved ranges.
    AllowPrivate,
    /// Test / local-server opt-in: permits `localhost` and loopback IPs while still blocking
    /// RFC 1918, CGNAT, ULA, link-local/metadata, and all other reserved ranges.
    AllowLoopback,
}

impl EgressPolicy {
    /// Reads [`ALLOW_LOCAL_CARRIER_ENV`]: returns [`Self::AllowLoopback`] iff set to `"1"`, else [`Self::PublicOnly`].
    pub fn from_env() -> Self {
        match std::env::var(ALLOW_LOCAL_CARRIER_ENV) {
            Ok(v) if v == "1" => Self::AllowLoopback,
            _ => Self::PublicOnly,
        }
    }
}

/// Validated, DNS-leak-safe proxy configuration (`socks5h://`, `http://`, or `https://`).
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    url: String,
    scheme: String,
    redacted: String,
}

impl ProxyConfig {
    /// The full proxy URL string (passed to `reqwest::Proxy::all`).
    pub fn as_str(&self) -> &str {
        &self.url
    }

    /// The lowercase proxy URL scheme (`socks5h`, `http`, or `https`).
    pub fn scheme(&self) -> &str {
        &self.scheme
    }
}

impl fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("url", &self.redacted)
            .finish()
    }
}

fn redact_proxy_url(parsed: &Url) -> String {
    let mut copy = parsed.clone();
    if !copy.username().is_empty() || copy.password().is_some() {
        let _ = copy.set_username("redacted");
        let _ = copy.set_password(None);
    }
    copy.into()
}

/// Validates an optional proxy URL string, failing closed on unparseable values or DNS-leaking schemes.
///
/// - `None` or an empty/whitespace-only string returns `Ok(None)`.
/// - Rejects `socks4://` and `socks5://` because they perform local DNS resolution before contacting the proxy.
/// - Rejects `socks4a://` because `reqwest`/`hyper-util` omits the SOCKS4a `USERID` field, breaking Tor `IsolateSOCKSAuth`.
/// - Accepts ONLY `socks5h://`, `http://`, and `https://`.
pub fn parse_proxy_url(cli_or_env: Option<&str>) -> Result<Option<ProxyConfig>> {
    let Some(raw) = cli_or_env else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let parsed = Url::parse(trimmed).map_err(|e| anyhow::anyhow!("invalid proxy URL: {e}"))?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    match scheme.as_str() {
        "socks5" => bail!("proxy scheme 'socks5://' leaks DNS locally; use 'socks5h://' instead"),
        "socks4" => bail!("proxy scheme 'socks4://' leaks DNS locally; use 'socks5h://' instead"),
        "socks4a" => bail!(
            "proxy scheme 'socks4a://' does not transmit SOCKS4a USERID authentication (breaking Tor IsolateSOCKSAuth); use 'socks5h://' instead"
        ),
        "socks5h" | "http" | "https" => {}
        other => bail!(
            "unsupported proxy scheme '{other}://'; expected socks5h://, http://, or https://"
        ),
    }
    ensure!(
        parsed.host_str().is_some_and(|h| !h.is_empty()),
        "proxy URL is missing a host"
    );

    // Defense-in-depth: hyper-util parses proxy URLs via `http::Uri` and silently ignores
    // inputs that `url::Url` accepts but `http::Uri` rejects (falling back to direct egress).
    // Validate both the raw and normalized forms with `http::Uri` so we always fail closed.
    let uri: http::Uri = trimmed
        .parse()
        .map_err(|_| anyhow::anyhow!("proxy URL is not a valid HTTP URI"))?;
    ensure!(
        uri.scheme_str().is_some_and(|s| s.eq_ignore_ascii_case(&scheme))
            && uri.authority().is_some(),
        "proxy URI must include scheme and authority"
    );
    let norm_uri: http::Uri = parsed
        .as_str()
        .parse()
        .map_err(|_| anyhow::anyhow!("normalized proxy URL is not a valid HTTP URI"))?;
    ensure!(
        norm_uri.scheme_str().is_some_and(|s| s.eq_ignore_ascii_case(&scheme))
            && norm_uri.authority().is_some(),
        "normalized proxy URI must include scheme and authority"
    );

    // Verify reqwest accepts the proxy URL as well so build_http_client cannot disagree.
    reqwest::Proxy::all(trimmed).context("proxy URL rejected by HTTP client")?;

    let redacted = redact_proxy_url(&parsed);
    Ok(Some(ProxyConfig { url: trimmed.to_owned(), scheme, redacted }))
}

/// Resolves proxy configuration using strict precedence and fail-closed parsing:
///
/// `cli_proxy` -> `LETMEKNOW_PROXY` -> `HTTPS_PROXY` -> `https_proxy` -> `ALL_PROXY` -> `all_proxy` -> `HTTP_PROXY` -> `http_proxy`.
///
/// If the first non-empty value is invalid or uses a DNS-leaking scheme (`socks4://` / `socks5://`),
/// this returns an error rather than falling through to later variables or direct egress.
pub fn resolve_proxy_from_env(cli_proxy: Option<&str>) -> Result<Option<ProxyConfig>> {
    resolve_proxy_with(cli_proxy, |name| std::env::var(name).ok())
}

/// Pure, testable helper for [`resolve_proxy_from_env`].
pub fn resolve_proxy_with<F>(cli_proxy: Option<&str>, get_env: F) -> Result<Option<ProxyConfig>>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(raw) = cli_proxy.filter(|s| !s.trim().is_empty()) {
        return parse_proxy_url(Some(raw)).context("invalid --proxy value");
    }
    for &var in PROXY_ENV_VARS {
        if let Some(val) = get_env(var).filter(|s| !s.trim().is_empty()) {
            return parse_proxy_url(Some(&val)).with_context(|| format!("invalid proxy in {var}"));
        }
    }
    Ok(None)
}

/// Layer 1 + Layer 2 egress check for a carrier base URL.
///
/// Runs [`check_carrier_url_syntax`] (which already rejects `*.localhost` and other reserved
/// suffixes) and additionally blocks exact `localhost` unless `egress == EgressPolicy::AllowLoopback`.
pub fn check_carrier_url_egress(raw: &str, egress: EgressPolicy) -> Result<String> {
    let canonical = check_carrier_url_syntax(raw)?;
    let authority = canonical
        .strip_prefix("https://")
        .context("carrier URL must begin with https://")?;
    let host = authority.split_once(':').map_or(authority, |(h, _)| h);
    let is_localhost = host == "localhost" || host.ends_with(".localhost");
    if is_localhost && egress != EgressPolicy::AllowLoopback {
        bail!("carrier URL host '{host}' is blocked by {egress:?} egress policy");
    }
    Ok(canonical)
}

/// Returns whether `ip` is permitted for direct egress under `egress`.
///
/// Unwraps IPv4-mapped IPv6 (`::ffff:0:0/96`) and well-known NAT64 (`64:ff9b::/96`) before
/// checking IPv4 ranges. Blocks unspecified, loopback (unless [`EgressPolicy::AllowLoopback`]),
/// RFC 1918 / CGNAT (`100.64/10`) / ULA (`fc00::/7`) (unless [`EgressPolicy::AllowPrivate`]),
/// link-local (`169.254/16`, `fe80::/10`), local-use NAT64 (`64:ff9b:1::/48`), Teredo,
/// documentation, benchmarking, multicast, reserved/broadcast, and non-global IPv6 ranges.
pub fn is_allowed_ip(ip: IpAddr, egress: EgressPolicy) -> bool {
    match ip {
        IpAddr::V4(v4) => is_allowed_ipv4(v4, egress),
        IpAddr::V6(v6) => is_allowed_ipv6(v6, egress),
    }
}

fn is_allowed_ipv4(ip: Ipv4Addr, egress: EgressPolicy) -> bool {
    let [a, b, c, _d] = ip.octets();
    // 127.0.0.0/8 (loopback)
    if a == 127 {
        return egress == EgressPolicy::AllowLoopback;
    }
    // 0.0.0.0/8 (unspecified / this-network)
    if a == 0 {
        return false;
    }
    // 10.0.0.0/8 (RFC 1918)
    if a == 10 {
        return egress == EgressPolicy::AllowPrivate;
    }
    // 100.64.0.0/10 (RFC 6598 CGNAT / Tailscale)
    if a == 100 && (64..=127).contains(&b) {
        return egress == EgressPolicy::AllowPrivate;
    }
    // 169.254.0.0/16 (RFC 3927 link-local / cloud metadata)
    if a == 169 && b == 254 {
        return false;
    }
    // 172.16.0.0/12 (RFC 1918)
    if a == 172 && (16..=31).contains(&b) {
        return egress == EgressPolicy::AllowPrivate;
    }
    // 192.0.0.0/24 (IETF protocol assignments)
    if a == 192 && b == 0 && c == 0 {
        return false;
    }
    // 192.0.2.0/24 (TEST-NET-1 documentation)
    if a == 192 && b == 0 && c == 2 {
        return false;
    }
    // 192.88.99.0/24 (deprecated 6to4 relay anycast)
    if a == 192 && b == 88 && c == 99 {
        return false;
    }
    // 192.168.0.0/16 (RFC 1918)
    if a == 192 && b == 168 {
        return egress == EgressPolicy::AllowPrivate;
    }
    // 198.18.0.0/15 (RFC 2544 benchmarking)
    if a == 198 && (b == 18 || b == 19) {
        return false;
    }
    // 198.51.100.0/24 (TEST-NET-2 documentation)
    if a == 198 && b == 51 && c == 100 {
        return false;
    }
    // 203.0.113.0/24 (TEST-NET-3 documentation)
    if a == 203 && b == 0 && c == 113 {
        return false;
    }
    // 224.0.0.0/4 (multicast) and 240.0.0.0/4 (reserved + 255.255.255.255 broadcast)
    if a >= 224 {
        return false;
    }
    true
}

fn is_allowed_ipv6(ip: Ipv6Addr, egress: EgressPolicy) -> bool {
    // Unwrap IPv4-mapped IPv6 (::ffff:0:0/96) first to prevent ::ffff:169.254.169.254 / ::ffff:127.0.0.1 bypasses.
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_allowed_ipv4(v4, egress);
    }
    // ::1/128 (loopback)
    if ip.is_loopback() {
        return egress == EgressPolicy::AllowLoopback;
    }
    let s = ip.segments();
    // Unwrap RFC 6052 well-known NAT64 (64:ff9b::/96) and delegate to IPv4 rules so IPv6-only/DNS64
    // clients can reach public IPv4 carriers while still blocking private/loopback targets.
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0] {
        let embedded = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
        return is_allowed_ipv4(embedded, egress);
    }
    // fc00::/7 (RFC 4193 ULA — allowed only under AllowPrivate)
    if (s[0] & 0xfe00) == 0xfc00 {
        return egress == EgressPolicy::AllowPrivate;
    }
    // Fail-closed allowlist: require global unicast 2000::/3 (blocks ::, ::/96, ::ffff:0:0:0/96,
    // local-use NAT64 64:ff9b:1::/48, discard 100::/64, link-local fe80::/10,
    // site-local fec0::/10, multicast ff00::/8, and all unassigned non-global ranges).
    if (s[0] & 0xe000) != 0x2000 {
        return false;
    }
    // 2001:0000::/32 (RFC 4380 Teredo tunneling)
    if s[0] == 0x2001 && s[1] == 0x0000 {
        return false;
    }
    // 2001:db8::/32 (RFC 3849 documentation)
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return false;
    }
    // 2001:2::/48 (RFC 5180 benchmarking)
    if s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0x0000 {
        return false;
    }
    // 2001:10::/28 (ORCHID) and 2001:20::/28 (ORCHIDv2)
    if s[0] == 0x2001 && ((s[1] & 0xfff0) == 0x0010 || (s[1] & 0xfff0) == 0x0020) {
        return false;
    }
    // 2002::/16 (6to4): block if the embedded IPv4 address is not publicly routable.
    if s[0] == 0x2002 {
        let embedded = Ipv4Addr::new((s[1] >> 8) as u8, s[1] as u8, (s[2] >> 8) as u8, s[2] as u8);
        return is_allowed_ipv4(embedded, EgressPolicy::PublicOnly);
    }
    // 3fff::/20 (RFC 9637 documentation)
    !(s[0] == 0x3fff && (s[1] & 0xf000) == 0x0000)
}

/// Fail-closed `reqwest::dns::Resolve` implementation that rejects DNS resolution if ANY returned
/// IP address violates [`EgressPolicy`].
#[derive(Clone, Debug)]
pub struct SafeDnsResolver {
    egress: EgressPolicy,
}

impl SafeDnsResolver {
    pub fn new(egress: EgressPolicy) -> Self {
        Self { egress }
    }

    pub fn egress(&self) -> EgressPolicy {
        self.egress
    }

    /// Validates a resolved `SocketAddr` list fail-closed: fails if empty or if ANY IP is disallowed.
    pub fn validate_addrs(&self, addrs: Vec<SocketAddr>) -> std::io::Result<Vec<SocketAddr>> {
        if addrs.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrNotAvailable,
                "DNS lookup returned no addresses",
            ));
        }
        for addr in &addrs {
            if !is_allowed_ip(addr.ip(), self.egress) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("egress policy {:?} blocked resolved IP {}", self.egress, addr.ip()),
                ));
            }
        }
        Ok(addrs)
    }
}

impl reqwest::dns::Resolve for SafeDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let resolver = self.clone();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((name.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            let allowed = resolver
                .validate_addrs(addrs)
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;
            let iter: reqwest::dns::Addrs = Box::new(allowed.into_iter());
            Ok(iter)
        })
    }
}

/// Builds a `rustls::RootCertStore` populated with `webpki-roots` plus optional extra PEM CA certificates.
pub fn root_store_from_pem(extra_ca_pem: Option<&[u8]>) -> Result<Arc<rustls::RootCertStore>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = extra_ca_pem {
        let mut added = 0usize;
        for item in CertificateDer::pem_slice_iter(pem) {
            let cert = item.context("invalid PEM certificate in extra CA bundle")?;
            roots.add(cert).context("invalid X.509 certificate in extra CA bundle")?;
            added += 1;
        }
        ensure!(added > 0, "extra CA PEM contained no certificates");
    }
    Ok(Arc::new(roots))
}

/// Builds a `rustls::RootCertStore` populated with `webpki-roots` plus optional extra PEM CA file (e.g. `LETMEKNOW_CA`).
pub fn root_store_from_pem_path(extra_ca_path: Option<&Path>) -> Result<Arc<rustls::RootCertStore>> {
    match extra_ca_path {
        Some(path) => {
            let pem = std::fs::read(path)
                .with_context(|| format!("reading CA bundle {}", path.display()))?;
            root_store_from_pem(Some(&pem))
                .with_context(|| format!("parsing CA bundle {}", path.display()))
        }
        None => root_store_from_pem(None),
    }
}

/// Builds a `rustls::ClientConfig` from a caller-provided [`rustls::RootCertStore`] using the `aws-lc-rs`
/// crypto provider (preferring hybrid post-quantum `X25519MLKEM768` with classical fallback) and
/// `["h2", "http/1.1"]` ALPN.
pub fn build_tls_config_from_roots(roots: Arc<rustls::RootCertStore>) -> Result<rustls::ClientConfig> {
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .context("configuring TLS protocol versions")?
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(tls)
}

/// Builds a `rustls::ClientConfig` using `webpki-roots`, optional extra PEM CA certificates,
/// `rustls::crypto::aws_lc_rs::default_provider()` (preferring `X25519MLKEM768`), and `["h2", "http/1.1"]` ALPN.
pub fn build_tls_config(extra_ca_pem: Option<&[u8]>) -> Result<rustls::ClientConfig> {
    let roots = root_store_from_pem(extra_ca_pem)?;
    build_tls_config_from_roots(roots)
}

/// Bundled HTTP/2 HTTPS transport carrying a preconfigured `reqwest::Client` together with its
/// [`EgressPolicy`] and proxy state so Plane 1 and Plane 2 callers cannot mismatch client and policy.
#[derive(Clone)]
pub struct HttpTransport {
    client: reqwest::Client,
    egress: EgressPolicy,
    proxied: bool,
}

impl fmt::Debug for HttpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpTransport")
            .field("egress", &self.egress)
            .field("proxied", &self.proxied)
            .finish_non_exhaustive()
    }
}

impl HttpTransport {
    /// Builds a transport from a prebuilt `rustls::ClientConfig`, explicit [`EgressPolicy`],
    /// and optional validated [`ProxyConfig`].
    pub fn new(
        tls: rustls::ClientConfig,
        egress: EgressPolicy,
        proxy: Option<&ProxyConfig>,
    ) -> Result<Self> {
        let mut builder = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .pool_idle_timeout(POOL_IDLE_TIMEOUT);

        if let Some(cfg) = proxy {
            builder = builder
                .proxy(reqwest::Proxy::all(cfg.as_str()).context("configuring HTTP proxy")?);
        } else {
            builder = builder.dns_resolver(Arc::new(SafeDnsResolver::new(egress)));
        }

        let client = builder.build().context("building HTTP client")?;
        Ok(Self { client, egress, proxied: proxy.is_some() })
    }

    /// Production/CLI convenience constructor: loads `webpki-roots` (+ optional `extra_ca_path`
    /// PEM bundle), resolves proxy fail-closed via [`resolve_proxy_from_env`], and constructs
    /// the shared [`HttpTransport`].
    pub fn from_env(
        extra_ca_path: Option<&Path>,
        cli_proxy: Option<&str>,
        egress: EgressPolicy,
    ) -> Result<Self> {
        let roots = root_store_from_pem_path(extra_ca_path)?;
        let tls = build_tls_config_from_roots(roots)?;
        let proxy = resolve_proxy_from_env(cli_proxy)?;
        Self::new(tls, egress, proxy.as_ref())
    }

    /// Borrows the underlying preconfigured `reqwest::Client`.
    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }

    /// Returns the [`EgressPolicy`] enforced by this transport.
    pub fn egress(&self) -> EgressPolicy {
        self.egress
    }

    /// Returns whether this transport routes through a configured proxy.
    pub fn is_proxied(&self) -> bool {
        self.proxied
    }
}

/// Builds the shared `reqwest::Client` used by both Plane 1 (`lmk-membership`) and Plane 2 (`HttpMailboxCarrier`).
///
/// Security invariants enforced unconditionally:
/// - `.https_only(true)` (destination URLs must be `https://`; `http://` proxies remain supported).
/// - `redirect::Policy::none()` (no redirect-based SSRF).
/// - No global `.timeout(...)` (callers set explicit per-request timeouts).
/// - `.no_proxy()` (ignores ambient `NO_PROXY` / env proxies unless passed via `proxy`).
/// - When `proxy` is `Some(non_empty)`: validates fail-closed via [`parse_proxy_url`], sets `.proxy(Proxy::all(..))`,
///   and omits [`SafeDnsResolver`] so local proxies (`socks5h://127.0.0.1:9050`) work cleanly.
/// - When `proxy` is `None` (direct egress): installs [`SafeDnsResolver`] enforcing `egress`.
pub fn build_http_client(
    tls: rustls::ClientConfig,
    egress: EgressPolicy,
    proxy: Option<&str>,
) -> Result<reqwest::Client> {
    let proxy_cfg = parse_proxy_url(proxy)?;
    Ok(HttpTransport::new(tls, egress, proxy_cfg.as_ref())?.client)
}

/// Reads an HTTP response body bounded by `limit`, rejecting oversized `Content-Length` upfront
/// and checking `reply.len() + chunk.len() <= limit` before extending.
pub async fn read_bounded_reply(
    response: &mut reqwest::Response,
    limit: usize,
    oversize_msg: impl FnOnce() -> String,
) -> Result<Vec<u8>> {
    if let Some(cl) = response.content_length()
        && cl > limit as u64
    {
        bail!("{}", oversize_msg());
    }
    let mut reply = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if reply.len().saturating_add(chunk.len()) > limit {
            bail!("{}", oversize_msg());
        }
        reply.extend_from_slice(&chunk);
    }
    Ok(reply)
}

/// Sends an HTTPS POST with an explicit per-request `timeout` and reads a bounded `200 OK` body
/// (returning `(status, Vec::new())` for non-200 responses).
pub async fn https_post_bounded(
    client: &reqwest::Client,
    url: &str,
    body: Vec<u8>,
    timeout: Duration,
    limit: usize,
    oversize_msg: impl FnOnce() -> String,
) -> Result<(u16, Vec<u8>)> {
    let mut response = client.post(url).body(body).timeout(timeout).send().await?;
    let status = response.status().as_u16();
    if status != 200 {
        return Ok((status, Vec::new()));
    }
    let reply = read_bounded_reply(&mut response, limit, oversize_msg).await?;
    Ok((status, reply))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::str::FromStr;

    use super::*;

    #[test]
    fn proxy_url_parsing_and_dns_leak_rejection() {
        assert_eq!(parse_proxy_url(None).unwrap(), None);
        assert_eq!(parse_proxy_url(Some("")).unwrap(), None);
        assert_eq!(parse_proxy_url(Some("   ")).unwrap(), None);

        for ok in [
            "socks5h://127.0.0.1:9050",
            "http://127.0.0.1:8118",
            "https://proxy.example.com:8443",
            "http://user:s3cr3t@10.0.0.2:3128",
        ] {
            let cfg = parse_proxy_url(Some(ok)).unwrap().unwrap();
            assert_eq!(cfg.as_str(), ok);
            let dbg = format!("{cfg:?}");
            assert!(!dbg.contains("s3cr3t"), "Debug must redact proxy password: {dbg}");
        }

        // Local-DNS-leaking and non-isolating SOCKS schemes MUST fail closed pointing to socks5h://.
        let err5 = parse_proxy_url(Some("socks5://127.0.0.1:9050")).unwrap_err().to_string();
        assert!(err5.contains("socks5h://"), "unexpected error: {err5}");
        let err4 = parse_proxy_url(Some("socks4://127.0.0.1:9050")).unwrap_err().to_string();
        assert!(err4.contains("socks5h://"), "unexpected error: {err4}");
        let err4a = parse_proxy_url(Some("socks4a://127.0.0.1:9050")).unwrap_err().to_string();
        assert!(err4a.contains("socks5h://"), "unexpected error: {err4a}");
        assert!(err4a.contains("IsolateSOCKSAuth"), "unexpected error: {err4a}");

        // Invalid / unsupported schemes, empty-host URLs, and url::Url-vs-http::Uri mismatches MUST fail closed.
        for bad in [
            "not a url",
            "ftp://127.0.0.1:21",
            "ws://127.0.0.1:8080",
            "http://",
            "socks5h://",
            "socks5h:///path",
            "socks4a:///path",
            "socks5h://proxy%20host:9050",
            "http://127.0.0.1:8118/`bad`",
            "http:8080",
            "https:443",
        ] {
            assert!(parse_proxy_url(Some(bad)).is_err(), "expected rejection for {bad}");
        }
    }

    #[test]
    fn proxy_env_precedence_and_fail_closed() {
        let env: HashMap<&str, String> = [
            ("HTTP_PROXY", "http://http-fallback:3128".into()),
            ("ALL_PROXY", "socks5h://127.0.0.1:9050".into()),
            ("HTTPS_PROXY", "https://https-proxy.example:8443".into()),
        ]
        .into_iter()
        .collect();
        let lookup = |k: &str| env.get(k).cloned();

        // CLI wins over everything.
        let cfg = resolve_proxy_with(Some("socks5h://127.0.0.1:1080"), lookup).unwrap().unwrap();
        assert_eq!(cfg.as_str(), "socks5h://127.0.0.1:1080");
        assert!(resolve_proxy_with(Some("socks4a://127.0.0.1:1080"), lookup).is_err());

        // HTTPS_PROXY beats ALL_PROXY and HTTP_PROXY.
        let cfg = resolve_proxy_with(None, lookup).unwrap().unwrap();
        assert_eq!(cfg.as_str(), "https://https-proxy.example:8443");

        // LETMEKNOW_PROXY beats HTTPS_PROXY.
        let mut env2 = env.clone();
        env2.insert("LETMEKNOW_PROXY", "socks5h://127.0.0.1:9150".into());
        let cfg = resolve_proxy_with(None, |k| env2.get(k).cloned()).unwrap().unwrap();
        assert_eq!(cfg.as_str(), "socks5h://127.0.0.1:9150");

        // Fail-closed: if the first non-empty var is invalid, do NOT fall back to a valid later var!
        let mut env3 = env.clone();
        env3.insert("HTTPS_PROXY", "socks5://127.0.0.1:9050".into());
        assert!(resolve_proxy_with(None, |k| env3.get(k).cloned()).is_err());

        let mut env4 = env;
        env4.insert("LETMEKNOW_PROXY", ":::bad:::".into());
        assert!(resolve_proxy_with(None, |k| env4.get(k).cloned()).is_err());

        // Empty higher-precedence var is ignored in favor of next non-empty var.
        let env5: HashMap<&str, String> = [
            ("LETMEKNOW_PROXY", "   ".into()),
            ("HTTPS_PROXY", "".into()),
            ("ALL_PROXY", "socks5h://127.0.0.1:9050".into()),
        ]
        .into_iter()
        .collect();
        let cfg = resolve_proxy_with(None, |k| env5.get(k).cloned()).unwrap().unwrap();
        assert_eq!(cfg.as_str(), "socks5h://127.0.0.1:9050");
    }

    #[test]
    fn carrier_url_egress_blocks_localhost_unless_allow_loopback() {
        assert_eq!(
            check_carrier_url_egress("https://relay.letmeknow.dev", EgressPolicy::PublicOnly).unwrap(),
            "https://relay.letmeknow.dev"
        );
        assert!(check_carrier_url_egress("https://localhost", EgressPolicy::PublicOnly).is_err());
        assert!(check_carrier_url_egress("https://localhost:8443", EgressPolicy::PublicOnly).is_err());
        assert!(check_carrier_url_egress("https://sub.localhost", EgressPolicy::PublicOnly).is_err());
        assert!(check_carrier_url_egress("https://localhost", EgressPolicy::AllowPrivate).is_err());

        assert_eq!(
            check_carrier_url_egress("https://localhost:8443", EgressPolicy::AllowLoopback).unwrap(),
            "https://localhost:8443"
        );
        // Layer 1 rejections still apply even under AllowLoopback (including `*.localhost` per F26).
        assert!(check_carrier_url_egress("https://sub.localhost", EgressPolicy::AllowLoopback).is_err());
        assert!(check_carrier_url_egress("https://127.0.0.1:8443", EgressPolicy::AllowLoopback).is_err());
        assert!(check_carrier_url_egress("https://box.local", EgressPolicy::AllowLoopback).is_err());
    }

    #[test]
    fn ip_egress_policy_blocks_all_private_and_special_ranges() {
        let public = [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "192.0.1.1",
            "192.167.1.1",
            "198.17.255.255",
            "198.20.0.1",
            "223.255.255.254",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "3fff:1000::1",
            "::ffff:8.8.8.8",
            "64:ff9b::93.184.216.34",
            "2002:0808:0808::1",
        ];
        for s in public {
            let ip = IpAddr::from_str(s).unwrap();
            assert!(is_allowed_ip(ip, EgressPolicy::PublicOnly), "expected public IP allowed: {s}");
            assert!(is_allowed_ip(ip, EgressPolicy::AllowPrivate), "expected public IP allowed: {s}");
            assert!(is_allowed_ip(ip, EgressPolicy::AllowLoopback), "expected public IP allowed: {s}");
        }

        let loopback = [
            "127.0.0.1",
            "127.255.255.254",
            "::1",
            "::ffff:127.0.0.1",
            "64:ff9b::127.0.0.1",
        ];
        for s in loopback {
            let ip = IpAddr::from_str(s).unwrap();
            assert!(!is_allowed_ip(ip, EgressPolicy::PublicOnly), "loopback must be blocked in PublicOnly: {s}");
            assert!(!is_allowed_ip(ip, EgressPolicy::AllowPrivate), "loopback must be blocked in AllowPrivate: {s}");
            assert!(is_allowed_ip(ip, EgressPolicy::AllowLoopback), "loopback must be allowed in AllowLoopback: {s}");
        }

        let private_lan_tailscale = [
            "10.0.0.1",
            "10.255.255.255",
            "100.64.0.1",
            "100.127.255.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.0.1",
            "::ffff:10.0.0.1",
            "::ffff:100.64.0.1",
            "::ffff:172.16.0.1",
            "::ffff:192.168.1.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b::100.64.0.1",
            "fc00::1",
            "fd12:3456:789a::1",
        ];
        for s in private_lan_tailscale {
            let ip = IpAddr::from_str(s).unwrap();
            assert!(!is_allowed_ip(ip, EgressPolicy::PublicOnly), "private must be blocked in PublicOnly: {s}");
            assert!(!is_allowed_ip(ip, EgressPolicy::AllowLoopback), "private must be blocked in AllowLoopback: {s}");
            assert!(is_allowed_ip(ip, EgressPolicy::AllowPrivate), "private must be allowed in AllowPrivate: {s}");
        }

        let always_blocked = [
            // IPv4 unspecified, link-local/metadata, doc, bench, multicast, reserved, broadcast
            "0.0.0.0",
            "0.1.2.3",
            "169.254.169.254",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
            // IPv4-mapped IPv6 bypasses
            "::ffff:0.0.0.0",
            "::ffff:169.254.169.254",
            // IPv6 unspecified, IPv4-compatible, IPv4-translated, NAT64 metadata / local-use,
            // discard, Teredo, doc (RFC 3849 + RFC 9637), bench, ORCHID, 6to4 private,
            // non-2000::/3 unassigned, link-local, site-local, multicast
            "::",
            "::127.0.0.1",
            "::169.254.169.254",
            "::8.8.8.8",
            "::ffff:0:169.254.169.254",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::10.0.0.1",
            "100::1",
            "2001:0000::1",
            "2001:db8::1",
            "2001:2::1",
            "2001:10::1",
            "2001:20::1",
            "2002:7f00:0001::1",
            "2002:a9fe:a9fe::1",
            "3fff::1",
            "3fff:0fff:ffff::1",
            "4000::1",
            "8000::1",
            "e000::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ];
        for s in always_blocked {
            let ip = IpAddr::from_str(s).unwrap();
            assert!(!is_allowed_ip(ip, EgressPolicy::PublicOnly), "must block in PublicOnly: {s}");
            assert!(!is_allowed_ip(ip, EgressPolicy::AllowPrivate), "must block in AllowPrivate: {s}");
            assert!(!is_allowed_ip(ip, EgressPolicy::AllowLoopback), "must block in AllowLoopback: {s}");
        }
    }

    #[test]
    fn safe_dns_resolver_fails_closed_on_mixed_records() {
        let resolver = SafeDnsResolver::new(EgressPolicy::PublicOnly);
        let pub_addr: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let meta_addr: SocketAddr = "169.254.169.254:443".parse().unwrap();
        let lo_addr: SocketAddr = "127.0.0.1:443".parse().unwrap();

        assert!(resolver.validate_addrs(vec![]).is_err());
        assert_eq!(resolver.validate_addrs(vec![pub_addr]).unwrap(), vec![pub_addr]);
        // Mixed public + private MUST fail the whole resolution!
        assert!(resolver.validate_addrs(vec![pub_addr, meta_addr]).is_err());
        assert!(resolver.validate_addrs(vec![pub_addr, lo_addr]).is_err());

        let local_resolver = SafeDnsResolver::new(EgressPolicy::AllowLoopback);
        assert_eq!(local_resolver.validate_addrs(vec![lo_addr]).unwrap(), vec![lo_addr]);
        assert!(local_resolver.validate_addrs(vec![lo_addr, meta_addr]).is_err());
    }

    #[test]
    fn tls_config_and_http_client_build_cleanly() {
        let tls = build_tls_config(None).unwrap();
        assert_eq!(tls.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
        let _direct = build_http_client(tls.clone(), EgressPolicy::PublicOnly, None).unwrap();
        let _proxied = build_http_client(tls.clone(), EgressPolicy::PublicOnly, Some("socks5h://127.0.0.1:9050")).unwrap();
        assert!(build_http_client(tls.clone(), EgressPolicy::PublicOnly, Some("socks5://127.0.0.1:9050")).is_err());

        // HttpTransport bundles client + egress + proxy state cleanly.
        let t_direct = HttpTransport::new(tls.clone(), EgressPolicy::AllowPrivate, None).unwrap();
        assert_eq!(t_direct.egress(), EgressPolicy::AllowPrivate);
        assert!(!t_direct.is_proxied());
        let p_cfg = parse_proxy_url(Some("socks5h://127.0.0.1:9050")).unwrap().unwrap();
        let t_proxy = HttpTransport::new(tls, EgressPolicy::PublicOnly, Some(&p_cfg)).unwrap();
        assert_eq!(t_proxy.egress(), EgressPolicy::PublicOnly);
        assert!(t_proxy.is_proxied());
        assert!(format!("{t_proxy:?}").contains("HttpTransport"));

        // HttpTransport::from_env rejects invalid cli_proxy fail-closed.
        assert!(HttpTransport::from_env(None, Some("socks5://127.0.0.1:9050"), EgressPolicy::PublicOnly).is_err());
        let t_env = HttpTransport::from_env(None, Some("socks5h://127.0.0.1:9050"), EgressPolicy::PublicOnly).unwrap();
        assert!(t_env.is_proxied());

        // Custom PEM CA works and empty/garbage PEM fails closed.
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let pem = cert.cert.pem();
        let _custom_tls = build_tls_config(Some(pem.as_bytes())).unwrap();
        assert!(build_tls_config(Some(b"not a pem")).is_err());
        assert!(build_tls_config(Some(b"")).is_err());
    }

    #[tokio::test]
    async fn http_client_enforces_https_only() {
        let tls = build_tls_config(None).unwrap();
        let client = build_http_client(tls, EgressPolicy::AllowLoopback, None).unwrap();
        let err = client.get("http://localhost:12345/").send().await.unwrap_err();
        assert!(err.is_builder(), "expected https_only scheme rejection, got: {err}");
    }

    #[tokio::test]
    async fn socks5h_transport_transmits_distinct_rfc1929_credentials_and_domain_on_wire() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let observed = Arc::new(std::sync::Mutex::new(Vec::<(String, String, String)>::new()));
        let obs_srv = observed.clone();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                // RFC 1928 method negotiation: [VER=5, NMETHODS, METHODS...]
                let mut hdr = [0u8; 2];
                stream.read_exact(&mut hdr).await.unwrap();
                assert_eq!(hdr[0], 0x05, "expected SOCKS5 version");
                let mut methods = vec![0u8; hdr[1] as usize];
                stream.read_exact(&mut methods).await.unwrap();
                assert!(
                    methods.contains(&0x02),
                    "expected RFC 1929 username/password method 0x02, got {methods:?}"
                );
                // Select RFC 1929 username/password auth.
                stream.write_all(&[0x05, 0x02]).await.unwrap();

                // RFC 1929 subnegotiation: [VER=1, ULEN, UNAME, PLEN, PASSWD]
                let mut auth_hdr = [0u8; 2];
                stream.read_exact(&mut auth_hdr).await.unwrap();
                assert_eq!(auth_hdr[0], 0x01, "expected RFC 1929 subnegotiation v1");
                let mut uname = vec![0u8; auth_hdr[1] as usize];
                stream.read_exact(&mut uname).await.unwrap();
                let plen = stream.read_u8().await.unwrap() as usize;
                let mut passwd = vec![0u8; plen];
                stream.read_exact(&mut passwd).await.unwrap();
                // Auth succeeded.
                stream.write_all(&[0x01, 0x00]).await.unwrap();

                // RFC 1928 CONNECT request: [VER=5, CMD=1, RSV=0, ATYP=3, LEN, DOMAIN, PORT(2)]
                let mut req_hdr = [0u8; 4];
                stream.read_exact(&mut req_hdr).await.unwrap();
                assert_eq!(req_hdr[0], 0x05);
                assert_eq!(req_hdr[1], 0x01, "expected CONNECT");
                assert_eq!(req_hdr[3], 0x03, "socks5h must send ATYP=0x03 (domain name)");
                let dlen = stream.read_u8().await.unwrap() as usize;
                let mut domain = vec![0u8; dlen];
                stream.read_exact(&mut domain).await.unwrap();
                let mut port_bytes = [0u8; 2];
                stream.read_exact(&mut port_bytes).await.unwrap();

                obs_srv.lock().unwrap().push((
                    String::from_utf8(uname).unwrap(),
                    String::from_utf8(passwd).unwrap(),
                    String::from_utf8(domain).unwrap(),
                ));
                // Reply connection refused so client finishes immediately without TLS.
                let _ = stream.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            }
        });

        let tls = build_tls_config(None).unwrap();
        let p1_cfg = parse_proxy_url(Some(&format!("socks5h://lmk-p1-0123456789abcdef:x@127.0.0.1:{port}")))
            .unwrap()
            .unwrap();
        let p2_cfg = parse_proxy_url(Some(&format!("socks5h://lmk-p2-fedcba9876543210:x@127.0.0.1:{port}")))
            .unwrap()
            .unwrap();
        let t1 = HttpTransport::new(tls.clone(), EgressPolicy::PublicOnly, Some(&p1_cfg)).unwrap();
        let t2 = HttpTransport::new(tls, EgressPolicy::PublicOnly, Some(&p2_cfg)).unwrap();

        let _ = t1.client().get("https://p1.example.com/").timeout(Duration::from_secs(3)).send().await;
        let _ = t2.client().get("https://p2.example.com/").timeout(Duration::from_secs(3)).send().await;

        tokio::time::timeout(Duration::from_secs(3), server).await.unwrap().unwrap();
        let seen = observed.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0], ("lmk-p1-0123456789abcdef".into(), "x".into(), "p1.example.com".into()));
        assert_eq!(seen[1], ("lmk-p2-fedcba9876543210".into(), "x".into(), "p2.example.com".into()));
        assert_ne!(seen[0].0, seen[1].0);
    }
}
