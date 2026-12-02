pub mod cli;
mod gc;
pub mod lock;
pub mod policy;
pub mod session;
pub mod short;
mod store;
#[cfg(test)]
mod tests;

pub(crate) use gc::{delete_stopped, last_ran};

use anyhow::{Context, Result, anyhow, bail, ensure};
use ed25519_dalek::SigningKey;
use lmk_carrier::{
    EgressPolicy, HttpTransport, ProxyConfig, build_tls_config_from_roots, check_carrier_url_egress,
    parse_proxy_url, resolve_proxy_from_env, root_store_from_pem_path,
};
use lmk_core::provider::SqliteProvider;
use lmk_membership::client::{DIRECT_TIMEOUT, PROXIED_TIMEOUT, Post, Resolve, ResolvedDirectory, answered};
use lmk_node::Node;
use lmk_proto::Bytes;
use lmk_proto::directory::{Directory, MAX_BYTES, carrier_url, check_domain};
use lmk_proto::group::Service;
use lmk_proto::links::{DOMAIN, MEMBERSHIP_KEY};
use n0_future::boxed::BoxFuture;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

/// How long a fetched directory answers without another fetch.
const FRESH: Duration = Duration::from_secs(10 * 60);
/// How long a domain whose last fetch failed, or is still under way, is not fetched again.
const RETRY: Duration = Duration::from_secs(60);

/// The skill text for agents.
pub const SKILL: &str = include_str!("../../../SKILL.md");

pub fn message_id(hex_id: &str) -> Result<[u8; 32]> {
    hex::decode(hex_id).ok().and_then(|id| id.try_into().ok()).with_context(|| format!("{hex_id} is not a message id"))
}

/// letmeknow.dev's membership service.
pub fn letmeknow_dev() -> Service {
    let key = hex::decode(MEMBERSHIP_KEY).unwrap();
    Service::Serve { key: Bytes(key), domain: DOMAIN.into(), rest: Default::default() }
}

/// How a member shows: this session as "you", another by its fingerprint.
pub fn shown(member: &Value) -> String {
    if member["you"] == true {
        return "you".into();
    }
    member["fp"].as_str().unwrap_or_default().into()
}

pub(crate) fn build_serve_config(serve: cli::Serve) -> Result<(lmk_serve::ServeConfig, bool)> {
    ensure!(serve.membership || serve.carrier, "at least one of --membership or --carrier must be enabled");
    let membership = serve.membership.then(|| serve.policy());
    let carrier = serve.carrier.then(|| serve.carrier_policy());
    let mut config = lmk_serve::ServeConfig::new(serve.domain, serve.state);
    config.https_port = serve.https_port;
    config.http_port = Some(serve.http_port);
    config.membership = membership;
    config.carrier = carrier;
    config.advertise_carrier = serve.advertise_carrier;
    config.max_connections = serve.max_connections;
    config.max_connections_per_ip = serve.max_connections_per_ip;
    if let (Some(chain), Some(key)) = (serve.cert, serve.key) {
        config.certificate = lmk_serve::Certificate::Files { chain, key };
    }
    // Validate advertised carrier URLs before initializing or printing membership info.
    config.advertised_carriers()?;
    Ok((config, serve.initialize))
}

pub async fn serve(serve: cli::Serve) -> Result<()> {
    let (config, initialize) = build_serve_config(serve)?;
    if initialize {
        let service = config.initialize()?;
        if let Service::Serve { key, domain, .. } = service {
            println!("membership: {domain}\nkey: {}", hex::encode(&key.0));
        }
        return Ok(());
    }
    if config.membership.is_some() {
        let service = config.service()?;
        if let Service::Serve { key, domain, .. } = service {
            println!("membership: {domain}\nkey: {}", hex::encode(&key.0));
        }
    }
    lmk_serve::serve(config).await
}

/// The network handles a session process uses: Plane 1 directory resolution and membership posting,
/// and Plane 2 blind Store-and-Forward carrier factory.
///
/// Built from two independent [`HttpTransport`] instances so Plane 1 and Plane 2 never share
/// connection pools and, when routed through a credential-less `socks5h://` proxy, present
/// distinct random RFC 1929 SOCKS5 usernames so Tor's `IsolateSOCKSAuth` routes them over separate
/// circuits.
#[derive(Clone)]
pub struct Network {
    pub resolve: Resolve,
    pub post: Post,
    pub carriers: lmk_node::CarrierFactory,
}

impl Network {
    /// Builds the session's Plane 1 and Plane 2 transports from environment (`LETMEKNOW_CA`,
    /// `--proxy` / `LETMEKNOW_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `HTTP_PROXY`) and `egress`.
    /// Fails closed on any invalid or DNS-leaking proxy URL.
    pub fn from_env(home: &Path, cli_proxy: Option<&str>, egress: EgressPolicy) -> Result<Self> {
        let roots = roots()?;
        let proxy = resolve_proxy_from_env(cli_proxy)?;
        Self::with_roots(home, roots, egress, proxy.as_ref())
    }

    /// Builds the session's Plane 1 and Plane 2 transports from explicit trust anchors,
    /// [`EgressPolicy`], and optional validated [`ProxyConfig`].
    pub fn with_roots(
        home: &Path,
        roots: Arc<rustls::RootCertStore>,
        egress: EgressPolicy,
        proxy: Option<&ProxyConfig>,
    ) -> Result<Self> {
        let (p1_proxy, p2_proxy) = plane_proxies(proxy)?;
        let p1_tls = build_tls_config_from_roots(roots.clone())?;
        let p2_tls = build_tls_config_from_roots(roots)?;
        let p1 = HttpTransport::new(p1_tls, egress, p1_proxy.as_ref())?;
        let p2 = HttpTransport::new(p2_tls, egress, p2_proxy.as_ref())?;
        let p1_timeout = if p1.is_proxied() { PROXIED_TIMEOUT } else { DIRECT_TIMEOUT };
        Ok(Network {
            resolve: cached(home.join("directories"), fetch(p1.clone(), p1_timeout)),
            post: https_post(p1, p1_timeout),
            carriers: lmk_node::http_carriers(p2),
        })
    }
}

/// The certificate authorities a session process trusts: `webpki-roots`, plus the PEM file
/// `LETMEKNOW_CA` names if set (e.g. for a self-signed service certificate).
pub fn roots() -> Result<Arc<rustls::RootCertStore>> {
    let path = std::env::var_os("LETMEKNOW_CA").map(PathBuf::from);
    root_store_from_pem_path(path.as_deref())
}

/// Derives separate Plane 1 and Plane 2 proxy configs from `proxy`.
///
/// When `proxy` is a credential-less `socks5h://` URL, injects two distinct random usernames
/// (`lmk-p1-<hex>` and `lmk-p2-<hex>`) — plus a non-empty dummy password per RFC 1929 §2 — so
/// Tor's default `IsolateSOCKSAuth` isolates Plane 1 (membership) and Plane 2 (carrier) onto
/// independent circuits.
pub(crate) fn plane_proxies(proxy: Option<&ProxyConfig>) -> Result<(Option<ProxyConfig>, Option<ProxyConfig>)> {
    let Some(proxy) = proxy else {
        return Ok((None, None));
    };
    let parsed = url::Url::parse(proxy.as_str()).context("parsing validated proxy URL")?;
    if proxy.scheme() != "socks5h" || !parsed.username().is_empty() || parsed.password().is_some() {
        return Ok((Some(proxy.clone()), Some(proxy.clone())));
    }
    let with_user = |plane: &str| -> Result<ProxyConfig> {
        let mut copy = parsed.clone();
        let nonce: [u8; 8] = rand::random();
        let user = format!("lmk-{plane}-{}", hex::encode(nonce));
        copy.set_username(&user)
            .map_err(|_| anyhow!("failed to set SOCKS isolation username on proxy URL"))?;
        copy.set_password(Some("x"))
            .map_err(|_| anyhow!("failed to set SOCKS5 isolation password on proxy URL"))?;
        parse_proxy_url(Some(copy.as_str()))?.context("isolated proxy URL is empty")
    };
    Ok((Some(with_user("p1")?), Some(with_user("p2")?)))
}

/// Reads an HTTP response body bounded by `limit`, rejecting oversized `Content-Length` upfront
/// and checking `reply.len() + chunk.len() <= limit` before extending.
async fn read_bounded_reply(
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

/// Posts a Plane 1 membership request over HTTPS with an explicit per-request `timeout` and egress guard.
fn https_post(transport: HttpTransport, timeout: Duration) -> Post {
    Arc::new(move |domain: String, route: &'static str, body: Vec<u8>| -> BoxFuture<Result<Vec<u8>>> {
        let transport = transport.clone();
        Box::pin(async move {
            check_carrier_url_egress(&carrier_url(&domain), transport.egress())?;
            let mut response = transport
                .client()
                .post(format!("https://{domain}{route}"))
                .body(body)
                .timeout(timeout)
                .send()
                .await?;
            let status = response.status().as_u16();
            if status != 200 {
                return answered(&domain, status, Vec::new());
            }
            let reply = read_bounded_reply(&mut response, lmk_proto::membership::MAX_BODY, || {
                format!("the membership service at {domain} sent more than a reply may be")
            })
            .await?;
            answered(&domain, status, reply)
        })
    })
}

/// Fetches a domain's directory over https with an explicit per-request timeout and egress guard,
/// reading no more than a directory may be. Captures `started_at` BEFORE sending the GET so a delayed HTTP response
/// generated while an old carrier was current can never postdate its retirement (Astra R8 M6).
fn fetch(transport: HttpTransport, timeout: Duration) -> Resolve {
    Arc::new(move |domain: String| -> BoxFuture<Result<ResolvedDirectory>> {
        let transport = transport.clone();
        Box::pin(async move {
            check_carrier_url_egress(&carrier_url(&domain), transport.egress())?;
            let started_at = lmk_proto::clock::now();
            let mut response = transport
                .client()
                .get(Directory::url(&domain))
                .timeout(timeout)
                .send()
                .await?
                .error_for_status()?;
            let body = read_bounded_reply(&mut response, MAX_BYTES, || {
                "a directory is at most 64 KB".to_owned()
            })
            .await?;
            Directory::parse(&body).map(|dir| ResolvedDirectory::live_at(dir, started_at))
        })
    })
}

/// Answers a domain's directory from its copy in `dir` while that is younger than `FRESH` (`FreshCache`, raw local
/// file mtime matching machine-local wall clock). Otherwise fetches it with `fetch`, stores it and answers it (`Live`,
/// local observation time); where the fetch fails, answers the stale copy (`OfflineFallback`, `verified_at = 0`), else
/// letmeknow.dev's built-in directory (`OfflineFallback`, `verified_at = 0`), else the failure. A fetch is not
/// repeated for `RETRY` after one that failed or started, so lookups during a fetch do not start another.
fn cached(dir: PathBuf, fetch: Resolve) -> Resolve {
    let failed: Arc<Mutex<BTreeMap<String, Instant>>> = Default::default();
    Arc::new(move |domain: String| -> BoxFuture<Result<ResolvedDirectory>> {
        let (dir, fetch, failed) = (dir.clone(), fetch.clone(), failed.clone());
        Box::pin(async move {
            check_domain(&domain)?;
            let file = dir.join(format!("{}.json", domain.replace(':', "_")));
            if let Some((directory, modified)) = stored_with_modified(&file)
                && modified.and_then(|t| t.elapsed().ok()).is_some_and(|age| age < FRESH)
            {
                let mtime = modified
                    .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0);
                return Ok(if mtime > 0 {
                    ResolvedDirectory::fresh_cache(directory, mtime)
                } else {
                    ResolvedDirectory::offline_fallback(directory)
                });
            }
            let recent = {
                let mut failed = failed.lock().unwrap();
                let recent = failed.get(&domain).is_some_and(|at| at.elapsed() < RETRY);
                if !recent {
                    failed.insert(domain.clone(), Instant::now());
                }
                recent
            };
            let fetched = if recent {
                Err(anyhow!("a fetch of {domain} started less than a minute ago and has not succeeded"))
            } else {
                let fetched = fetch(domain.clone()).await;
                if fetched.is_ok() {
                    failed.lock().unwrap().remove(&domain);
                }
                fetched
            };
            match fetched {
                Ok(resolved) => {
                    cli::private_dir(&dir)?;
                    let entry = CachedDirectory {
                        directory: resolved.dir.clone(),
                        fetched_at_ms: resolved.verified_at,
                    };
                    let bytes = serde_json::to_vec(&entry)?;
                    cli::private_file(&file, &bytes)?;
                    Ok(resolved)
                }
                Err(error) => match stored(&file) {
                    Some(directory) => Ok(ResolvedDirectory::offline_fallback(directory)),
                    None if domain == DOMAIN => Ok(ResolvedDirectory::offline_fallback(Directory::builtin())),
                    None => Err(error),
                },
            }
        })
    })
}

/// On-disk directory cache payload: embeds the exact live observation timestamp (`fetched_at_ms`, machine-local ms
/// captured before any writer pause) alongside `Directory` so a delayed cache writer cannot forge a post-retirement
/// `mtime` (Astra R7 M4). Backward-compatible with legacy plain `Directory` files (`fetched_at_ms == 0` falls back
/// to the same-FD `fstat` `mtime`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct CachedDirectory {
    #[serde(flatten)]
    directory: Directory,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    fetched_at_ms: u64,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn stored(file: &Path) -> Option<Directory> {
    stored_with_modified(file).map(|(dir, _)| dir)
}

/// Reads a cached directory JSON and its observation time from the SAME open `std::fs::File` descriptor (`fstat` +
/// `read`) so a concurrent atomic sibling rename cannot pair old directory contents with a newer replacement file's
/// `mtime` (Astra R6 M5). Clamps embedded `fetched_at_ms` to `min(fetched_at_ms, fstat mtime)` when `> 0` (Astra R7
/// M4), and returns `None` for legacy plain-`Directory` files (`fetched_at_ms == 0`) so `cached()` treats legacy
/// cache files as `OfflineFallback` (seed-only bootstrap, no automatic rollback authority — Astra R8 M6).
pub(crate) fn stored_with_modified(path: &Path) -> Option<(Directory, Option<SystemTime>)> {
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let file_modified = file.metadata().ok().and_then(|meta| meta.modified().ok());
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).ok()?;
    if bytes.len() > lmk_proto::directory::MAX_BYTES + 64 {
        return None;
    }
    let cached: CachedDirectory = serde_json::from_slice(&bytes).ok()?;
    let observed = if cached.fetched_at_ms > 0 {
        let embedded = SystemTime::UNIX_EPOCH + Duration::from_millis(cached.fetched_at_ms);
        Some(file_modified.map_or(embedded, |mtime| embedded.min(mtime)))
    } else {
        None
    };
    Some((cached.directory, observed))
}

/// The directory of the own membership service at `domain`. Its key is pinned in `home` at the first directory that names
/// one; a later directory naming another key is refused, and letmeknow.dev's must name the built-in key.
async fn own_directory(home: &Path, network: &Network, domain: &str) -> Result<ResolvedDirectory> {
    check_domain(domain)?;
    let resolved = (network.resolve)(domain.to_owned()).await.with_context(|| format!("the membership service {domain} has no directory"))?;
    let key = hex::encode(resolved.dir.key);
    ensure!(domain != DOMAIN || key == MEMBERSHIP_KEY, "{DOMAIN}'s directory names key {key}, not letmeknow's {MEMBERSHIP_KEY}");
    let pins = home.join("membership.json");
    // Sessions that start at once each add their pin.
    let held = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(home.join("membership.lock"))?;
    held.lock()?;
    let mut pinned: BTreeMap<String, String> = if pins.exists() { serde_json::from_slice(&std::fs::read(&pins)?)? } else { BTreeMap::new() };
    match pinned.get(domain) {
        Some(pin) => ensure!(*pin == key, "the directory of {domain} names key {key}, but this home pinned {pin} at its first start"),
        None => {
            pinned.insert(domain.to_owned(), key);
            cli::private_file(&pins, &serde_json::to_vec(&pinned)?)?;
        }
    }
    Ok(resolved)
}

/// Runs a session process until `shutdown`: opens its command channel and its node. A session that stops in no group is
/// deleted.
pub async fn listen(
    config: session::Config,
    home: &Path,
    network: Network,
    print: impl FnMut(String) -> std::io::Result<()>,
    shutdown: impl std::future::Future<Output = ()>,
) -> Result<()> {
    own_format(home)?;
    cli::private_dir(&config.dir)?;
    let device = device(&config.device)?;
    let resolved_dir = own_directory(home, &network, &config.membership).await?;
    let membership = Service::Serve { key: Bytes(resolved_dir.dir.key.to_vec()), domain: config.membership.clone(), rest: Default::default() };
    // One process runs a session, even when two start at once.
    let held = Arc::new(lock::SessionLock::try_acquire(&config.dir)?);
    let (inbound, queue) = tokio::sync::mpsc::unbounded_channel();
    let channel = cli::open_channel(&config.dir.join("endpoint"), inbound).await?;
    let db = store::open(&config.dir.join("session.db"))?;
    let provider = SqliteProvider::open(&config.dir.join("session.db"))?;
    let node_config = lmk_node::Config {
        home: config.membership.clone(),
        post: network.post.clone(),
        resolve: network.resolve.clone(),
        carriers: network.carriers.clone(),
        device,
    };
    let (node, events) = Node::start(provider, node_config).await?;
    node.note_directory(&config.membership, &resolved_dir);
    let dir = config.dir.clone();
    let mut session = session::Session::open(config, db, node, Arc::clone(&held), membership).await?;
    session.set_channel(channel);
    session.start(delete_stopped(home.to_owned(), dir.clone()));
    session::run(session, queue, events, print, shutdown).await?;
    // A session that stops in no group leaves nothing behind; keep `session.lock` held across the
    // empty-group check and directory removal.
    remove_empty_session(&dir, held)
}

pub(crate) fn remove_empty_session(dir: &Path, held: Arc<lock::SessionLock>) -> Result<()> {
    let lock = Arc::try_unwrap(held).expect("Session dropped before teardown");
    let db_path = dir.join("session.db");
    let empty = match SqliteProvider::open(&db_path) {
        Ok(provider) => {
            lmk_node::groups(&provider)?.is_empty()
                && !lmk_node::has_pending_outbox(&provider)?
                && !lmk_node::has_pending_notifications(&provider)?
                && !lmk_node::has_pending_joins(&provider)?
                // Query `held` before `provider` drops so the RW connection's final close cleans up `-wal`/`-shm`.
                && !store::has_held_lines(&db_path)?
        }
        Err(_) if !dir.exists() => return Ok(()),
        Err(error) => return Err(error),
    };
    if empty {
        lock.remove_dir(dir)?;
    }
    Ok(())
}

/// This machine's device key, kept in `dir` (`cli::device_dir`), made on first use.
pub fn device(dir: &Path) -> Result<SigningKey> {
    #[derive(Serialize, Deserialize)]
    struct Kept {
        /// An Ed25519 key's seed.
        secret: Bytes,
    }
    cli::private_dir(dir)?;
    let lock_path = dir.join("device.lock");
    let mut lock_opts = std::fs::OpenOptions::new();
    lock_opts.create(true).truncate(false).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut lock_opts, 0o600);
    let held = lock_opts.open(&lock_path)?;
    // Sessions that start at once make one key between them.
    held.lock()?;

    let path = dir.join("device.json");
    let kept = match std::fs::read(&path) {
        Ok(bytes) if !bytes.is_empty() => bytes,
        Ok(_) => {
            // Existing 0-byte file (e.g. left by an interrupted older version): generate and replace atomically.
            #[cfg(windows)]
            let _ = std::fs::remove_file(&path);
            let made = Kept { secret: Bytes(lmk_core::random::<32>().to_vec()) };
            let bytes = serde_json::to_vec(&made)?;
            cli::private_file(&path, &bytes)?;
            bytes
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let made = Kept { secret: Bytes(lmk_core::random::<32>().to_vec()) };
            let bytes = serde_json::to_vec(&made)?;
            cli::private_file(&path, &bytes)?;
            bytes
        }
        Err(error) => return Err(error).with_context(|| format!("reading the device key {}", path.display())),
    };
    drop(held);
    let Kept { secret } = serde_json::from_slice(&kept).with_context(|| format!("reading the device key {}", path.display()))?;
    Ok(SigningKey::from_bytes(secret.0.as_slice().try_into().context("a device key is 32 bytes")?))
}

/// Refuses a home that another format of letmeknow's state is in, and marks it as this one's.
fn own_format(home: &Path) -> Result<()> {
    let current = lmk_proto::group::PROTOCOL;
    let current_str = current.to_string();
    let format = home.join("format");
    let found = std::fs::read_to_string(&format).ok().map(|found| found.trim().to_owned());
    match found.as_deref() {
        Some(found) if found == current_str => return Ok(()),
        None => {}
        Some(newer) if newer.parse::<u32>().is_ok_and(|format| format > current) => bail!(
            "{home} holds state that a newer letmeknow wrote (format {newer}), which this one cannot read: run the newest release, `npx -y @letmeknow/cli@latest --home {home} listen`, or use another --home for this one",
            home = home.display()
        ),
        _ => bail!("{} holds the state of an earlier letmeknow, which this one cannot read: move it away, or use another --home", home.display()),
    }
    cli::private_dir(home)?;
    cli::private_file(&format, format!("{current}\n").as_bytes())
}

/// Makes a new session in `home`, in a directory named by its fingerprint.
pub fn new_session(home: &Path) -> Result<PathBuf> {
    own_format(home)?;
    let sessions = home.join("sessions");
    cli::private_dir(&sessions)?;
    let new = sessions.join(format!(".new-{:08x}", rand::random::<u32>()));
    cli::private_dir(&new)?;
    let key = lmk_node::create(&SqliteProvider::open(&new.join("session.db"))?)?;
    let dir = sessions.join(lmk_node::fp(&key.0));
    std::fs::rename(&new, &dir)?;
    Ok(dir)
}

/// Keeps a leave in the machine's leaves `dir`, in a file named by its signature.
pub(crate) fn keep_leave(dir: &Path, leave: &lmk_node::Leave) -> Result<()> {
    cli::private_dir(dir)?;
    cli::private_file(&dir.join(lmk_node::fp(&leave.sig.0)), &serde_json::to_vec(leave)?)?;
    // Astra R7 M5: unconditionally fsync `<home>` (`dir.parent()`) even when `dir` already existed so a concurrent
    // session observing `leaves` right after another session's `mkdir` never ACKs `Event::Removed` before `<home>`
    // itself durably references `leaves`.
    cli::sync_parent_dir(dir)?;
    Ok(())
}

/// This machine's sessions: each one's fingerprint, whether its session lock is held, when it last ran, and its groups
/// as its `groups.json` says.
pub async fn sessions(home: &Path) -> Result<Value> {
    let running = cli::running(home).await;
    let mut sessions = Vec::new();
    for entry in std::fs::read_dir(home.join("sessions")).into_iter().flatten().flatten() {
        let (dir, fp) = (entry.path(), entry.file_name().to_string_lossy().into_owned());
        // One being made.
        if fp.starts_with('.') {
            continue;
        }
        let groups: Vec<String> = std::fs::read(dir.join("groups.json")).ok().and_then(|groups| serde_json::from_slice(&groups).ok()).unwrap_or_default();
        let mut session = json!({ "fp": fp });
        if let Some(at) = last_ran(&dir) {
            session["last_ran"] = json!(short::iso(at.duration_since(SystemTime::UNIX_EPOCH)?.as_millis() as u64));
        }
        if !groups.is_empty() {
            session["groups"] = json!(groups);
        }
        if running.contains(&fp) {
            session["running"] = json!(true);
        }
        sessions.push(session);
    }
    sessions.sort_by(|a, b| a["fp"].as_str().cmp(&b["fp"].as_str()));
    Ok(json!({ "sessions": sessions }))
}

/// Resolves on Ctrl-C or, on Unix, SIGTERM.
pub async fn shutdown() {
    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => drop(terminate.recv().await),
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate => {}
    }
}
