pub mod cli;
pub mod policy;
pub mod session;
pub mod short;
mod store;
#[cfg(test)]
mod tests;

use anyhow::{Context, Result, anyhow, bail, ensure};
use ed25519_dalek::SigningKey;
use lmk_carrier::{
    EgressPolicy, HttpTransport, ProxyConfig, build_tls_config_from_roots, check_carrier_url_egress,
    parse_proxy_url, resolve_proxy_from_env, root_store_from_pem_path,
};
use lmk_core::provider::SqliteProvider;
use lmk_membership::client::{DIRECT_TIMEOUT, PROXIED_TIMEOUT, Post, Resolve, https_with_timeout};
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
    config.advertise_carriers = serve.advertise_carrier;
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
        let p1_egress = p1.egress();
        Ok(Network {
            resolve: cached(home.join("directories"), fetch(p1.client().clone(), p1_timeout, p1_egress)),
            post: guarded_post(https_with_timeout(p1.client().clone(), p1_timeout), p1_egress),
            carriers: lmk_node::http_carriers(p2.client().clone(), p2.egress()),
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

/// Enforces Layer 1 + Layer 2 egress checks on Plane 1 `Post` domains before any HTTP/proxy egress.
fn guarded_post(post: Post, egress: EgressPolicy) -> Post {
    Arc::new(move |domain: String, route: &'static str, body: Vec<u8>| -> BoxFuture<Result<Vec<u8>>> {
        let post = post.clone();
        Box::pin(async move {
            check_carrier_url_egress(&carrier_url(&domain), egress)?;
            post(domain, route, body).await
        })
    })
}

/// Fetches a domain's directory over https with an explicit per-request timeout and egress guard,
/// reading no more than a directory may be.
fn fetch(http: reqwest::Client, timeout: Duration, egress: EgressPolicy) -> Resolve {
    Arc::new(move |domain: String| -> BoxFuture<Result<Directory>> {
        let http = http.clone();
        Box::pin(async move {
            check_carrier_url_egress(&carrier_url(&domain), egress)?;
            let mut response = http.get(Directory::url(&domain)).timeout(timeout).send().await?.error_for_status()?;
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                body.extend_from_slice(&chunk);
                if body.len() > MAX_BYTES {
                    break;
                }
            }
            Directory::parse(&body)
        })
    })
}

/// Answers a domain's directory from its copy in `dir` while that is younger than `FRESH`. Otherwise fetches it with
/// `fetch`, stores it and answers it; where the fetch fails, answers the copy, else letmeknow.dev's built-in directory,
/// else the failure. A fetch is not repeated for `RETRY` after one that failed or started, so lookups during a fetch
/// do not start another.
fn cached(dir: PathBuf, fetch: Resolve) -> Resolve {
    let failed: Arc<Mutex<BTreeMap<String, Instant>>> = Default::default();
    Arc::new(move |domain: String| -> BoxFuture<Result<Directory>> {
        let (dir, fetch, failed) = (dir.clone(), fetch.clone(), failed.clone());
        Box::pin(async move {
            check_domain(&domain)?;
            let file = dir.join(format!("{}.json", domain.replace(':', "_")));
            if age(&file).is_some_and(|age| age < FRESH) && let Some(directory) = stored(&file) {
                return Ok(directory);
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
                Ok(directory) => {
                    cli::private_dir(&dir)?;
                    let bytes = serde_json::to_vec(&directory)?;
                    cli::private_file(&file, &bytes)?;
                    Ok(directory)
                }
                Err(error) => match stored(&file) {
                    Some(directory) => Ok(directory),
                    None if domain == DOMAIN => Ok(Directory::builtin()),
                    None => Err(error),
                },
            }
        })
    })
}

fn stored(file: &Path) -> Option<Directory> {
    Directory::parse(&std::fs::read(file).ok()?).ok()
}

fn age(file: &Path) -> Option<Duration> {
    std::fs::metadata(file).ok()?.modified().ok()?.elapsed().ok()
}

/// The directory of the own membership service at `domain`. Its key is pinned in `home` at the first directory that names
/// one; a later directory naming another key is refused, and letmeknow.dev's must name the built-in key.
async fn own_directory(home: &Path, network: &Network, domain: &str) -> Result<Directory> {
    check_domain(domain)?;
    let directory = (network.resolve)(domain.to_owned()).await.with_context(|| format!("the membership service {domain} has no directory"))?;
    let key = hex::encode(directory.key);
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
    Ok(directory)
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
    let directory = own_directory(home, &network, &config.membership).await?;
    let membership = Service::Serve { key: Bytes(directory.key.to_vec()), domain: config.membership.clone(), rest: Default::default() };
    // One process runs a session, even when two start at once.
    let held = Arc::new(
        std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(config.dir.join("session.lock"))?,
    );
    match held.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => bail!("this session is already running"),
        Err(std::fs::TryLockError::Error(error)) => return Err(error.into()),
    }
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
    let dir = config.dir.clone();
    let mut session = session::Session::open(config, db, node, Arc::clone(&held), membership).await?;
    session.set_channel(channel);
    session.start(delete_stopped(home.to_owned(), dir.clone()));
    session::run(session, queue, events, print, shutdown).await?;
    // A session that stops in no group leaves nothing behind; keep `session.lock` held across the
    // empty-group check and directory removal.
    remove_empty_session(&dir, held)
}

pub(crate) fn remove_empty_session(dir: &Path, held: Arc<std::fs::File>) -> Result<()> {
    let db_path = dir.join("session.db");
    let empty = match SqliteProvider::open(&db_path) {
        Ok(provider) => lmk_node::groups(&provider)?.is_empty(),
        Err(_) if !dir.exists() => return Ok(()),
        Err(error) => return Err(error),
    };
    if empty {
        #[cfg(windows)]
        drop(held);
        match std::fs::remove_dir_all(dir) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    #[cfg(not(windows))]
    drop(held);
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
    let format = home.join("format");
    let found = std::fs::read_to_string(&format).ok().map(|found| found.trim().to_owned());
    match found.as_deref() {
        Some("16") => return Ok(()),
        None => {}
        Some(newer) if newer.parse::<u32>().is_ok_and(|format| format > 16) => bail!(
            "{home} holds state that a newer letmeknow wrote (format {newer}), which this one cannot read: run the newest release, `npx -y @letmeknow/cli@latest --home {home} listen`, or use another --home for this one",
            home = home.display()
        ),
        _ => bail!("{} holds the state of an earlier letmeknow, which this one cannot read: move it away, or use another --home", home.display()),
    }
    cli::private_dir(home)?;
    cli::private_file(&format, b"16\n")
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
fn keep_leave(dir: &Path, leave: &lmk_node::Leave) -> Result<()> {
    cli::private_dir(dir)?;
    cli::private_file(&dir.join(lmk_node::fp(&leave.sig.0)), &serde_json::to_vec(leave)?)
}

/// When a session last ran: when the last of its files changed, or its directory if it has none. One that runs moves its
/// lock's time each hour.
fn last_ran(dir: &Path) -> Option<SystemTime> {
    last_ran_excluding(dir, None)
}

fn last_ran_excluding(dir: &Path, skip: Option<&str>) -> Option<SystemTime> {
    std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter(|entry| skip.is_none_or(|name| entry.file_name().to_string_lossy() != name))
        .filter_map(|entry| entry.metadata().ok()?.modified().ok())
        .max()
        .or_else(|| dir.metadata().ok()?.modified().ok())
}

enum MetadataRead<T> {
    Present(T),
    Missing,
    Invalid,
}

fn read_json_list(path: &Path) -> MetadataRead<Vec<String>> {
    match std::fs::read(path) {
        Ok(bytes) => match serde_json::from_slice::<Vec<String>>(&bytes) {
            Ok(list) => MetadataRead::Present(list),
            Err(_) => MetadataRead::Invalid,
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => MetadataRead::Missing,
        Err(_) => MetadataRead::Invalid,
    }
}

struct OtherSession {
    name: String,
    ran: SystemTime,
    groups: Vec<String>,
}

/// Scans existing local sessions (excluding `own`, `.gone-*`, and `exclude_name`) on disk, returning the newest
/// `last_ran` among them and the list of sessions with readable membership metadata that can cover groups.
fn scan_other_sessions(sessions: &Path, own: &Path, exclude_name: Option<&str>) -> Result<(Option<SystemTime>, Vec<OtherSession>)> {
    let mut newest: Option<SystemTime> = None;
    let mut covering = Vec::new();
    for entry in std::fs::read_dir(sessions)?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.path() == own || name.starts_with(".gone-") || exclude_name == Some(name.as_str()) {
            continue;
        }
        let dir = entry.path();
        let Some(ran) = last_ran(&dir) else {
            continue;
        };
        newest = Some(newest.map_or(ran, |prev| prev.max(ran)));
        let MetadataRead::Present(mut groups) = read_json_list(&dir.join("groups.json")) else {
            continue;
        };
        match read_json_list(&dir.join("subgroups.json")) {
            MetadataRead::Present(subgroups) => groups.retain(|g| !subgroups.contains(g)),
            MetadataRead::Missing => {}
            MetadataRead::Invalid => continue,
        }
        covering.push(OtherSession { name, ran, groups });
    }
    Ok((newest, covering))
}

/// How long before the newest other session of its machine a stopped session last ran, at which it is deleted.
const BEHIND: Duration = Duration::from_secs(7 * 24 * 3600);

/// Deletes the home's stopped sessions, each under its lock. Those in no group, as each would have as it stopped, by its
/// database: those that found, started again to invite a new session, that they were removed while stopped. And those
/// that last ran `BEHIND` or more before the newest other session last ran, `own`, the one starting, aside: but the one
/// that ran last of a group its database names, through which the machine's new sessions join that group. Each is
/// renamed aside, so that it cannot run again; then its leave of each group it is in goes to the machine's leaves, by
/// which the machine's sessions in the group remove it, and its directory goes. One a crash left aside is finished so.
/// Answers what it warns of: one not deleted, as when Windows finds a file of it open, is tried again as the next session
/// starts.
async fn delete_stopped(home: PathBuf, own: PathBuf) -> Result<Vec<String>> {
    let (sessions, mut warnings) = (home.join("sessions"), Vec::new());
    let aside = |entry: &std::fs::DirEntry| entry.file_name().to_string_lossy().starts_with(".gone-");
    let candidates: Vec<String> = std::fs::read_dir(&sessions)?
        .flatten()
        .filter(|entry| entry.path() != own && !aside(entry))
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    for name in &candidates {
        let dir = sessions.join(name);
        let deleted = || -> Result<()> {
            let pre_groups = read_json_list(&dir.join("groups.json"));
            let pre_subgroups = read_json_list(&dir.join("subgroups.json"));
            if matches!(pre_groups, MetadataRead::Invalid) || matches!(pre_subgroups, MetadataRead::Invalid) {
                return Ok(());
            }
            if matches!(pre_groups, MetadataRead::Missing) {
                // One without `groups.json` may still be starting; leave it untouched until it is behind.
                let Some(pre_ran) = last_ran(&dir) else {
                    return Ok(());
                };
                let (newest_other, _) = scan_other_sessions(&sessions, &own, Some(name))?;
                if newest_other.is_none_or(|other| pre_ran + BEHIND > other) {
                    return Ok(());
                }
            }
            let lock_path = dir.join("session.lock");
            let (held, created_lock) = match std::fs::OpenOptions::new().write(true).open(&lock_path) {
                Ok(file) => (file, false),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    let file = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&lock_path)?;
                    (file, true)
                }
                Err(error) => return Err(error.into()),
            };
            if held.try_lock().is_err() {
                return Ok(());
            }
            let Some(actual_ran) = last_ran_excluding(&dir, created_lock.then_some("session.lock")) else {
                return Ok(());
            };
            let restore_lock = |held: &std::fs::File| {
                if created_lock {
                    let _ = held.set_modified(actual_ran);
                }
            };
            let groups_meta = read_json_list(&dir.join("groups.json"));
            let subgroups_meta = read_json_list(&dir.join("subgroups.json"));
            if matches!(groups_meta, MetadataRead::Invalid) || matches!(subgroups_meta, MetadataRead::Invalid) {
                restore_lock(&held);
                return Ok(());
            }
            let db_path = dir.join("session.db");
            let actual_groups: Vec<String> = if db_path.exists() {
                let db_mtime = std::fs::metadata(&db_path).ok().and_then(|m| m.modified().ok());
                // Reading recovers a WAL that a killed session left into its database: it did not run for that.
                let groups = {
                    let provider = SqliteProvider::open(&db_path)?;
                    lmk_node::groups(&provider)?
                        .into_iter()
                        .map(|gid| serde_json::to_value(gid).expect("JSON").as_str().expect("a string").to_owned())
                        .collect()
                };
                std::fs::File::options().write(true).open(&db_path)?.set_modified(db_mtime.unwrap_or(actual_ran))?;
                groups
            } else if name.starts_with(".new-") || matches!(&groups_meta, MetadataRead::Present(groups) if groups.is_empty()) {
                Vec::new()
            } else {
                restore_lock(&held);
                return Ok(());
            };
            let (newest_other_ran, covering_others) = scan_other_sessions(&sessions, &own, Some(name))?;
            let is_behind = newest_other_ran.is_some_and(|other| actual_ran + BEHIND <= other);
            let eligible = if actual_groups.is_empty() {
                match groups_meta {
                    MetadataRead::Present(_) => true,
                    MetadataRead::Missing => is_behind,
                    MetadataRead::Invalid => false,
                }
            } else if !matches!(groups_meta, MetadataRead::Present(_)) || !is_behind {
                false
            } else {
                let subgroups = match subgroups_meta {
                    MetadataRead::Present(sub) => sub,
                    MetadataRead::Missing => Vec::new(),
                    MetadataRead::Invalid => unreachable!("invalid subgroups rejected above"),
                };
                actual_groups.iter().filter(|group| !subgroups.contains(group)).all(|group| {
                    covering_others.iter().any(|other| {
                        other.groups.contains(group)
                            && (other.ran > actual_ran || (other.ran == actual_ran && other.name.as_str() > name.as_str()))
                    })
                })
            };
            if !eligible {
                restore_lock(&held);
                return Ok(());
            }
            // Windows renames no directory with a file in it open: a session that started meanwhile keeps its own in place.
            #[cfg(windows)]
            drop(held);
            std::fs::rename(&dir, sessions.join(format!(".gone-{name}")))?;
            Ok(())
        };
        if let Err(error) = deleted() {
            warnings.push(format!("deleting the stopped session {name}: {error:#}"));
        }
    }
    for entry in std::fs::read_dir(&sessions)?.flatten().filter(aside) {
        let dir = entry.path();
        let finished = || -> Result<()> {
            let held = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("session.lock"))?;
            // Another session that starts finishes it.
            if held.try_lock().is_err() {
                return Ok(());
            }
            for leave in lmk_node::leaves(&SqliteProvider::open(&dir.join("session.db"))?)? {
                keep_leave(&home.join("leaves"), &leave)?;
            }
            drop(held);
            std::fs::remove_dir_all(&dir)?;
            Ok(())
        };
        if let Err(error) = finished() {
            warnings.push(format!("deleting the stopped session {}: {error:#}", entry.file_name().to_string_lossy()));
        }
    }
    Ok(warnings)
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
