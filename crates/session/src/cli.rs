//! The `letmeknow` command line: `listen` runs a session process; most other commands are requests to it, over a
//! localhost port guarded by a token, and `attach` reads what it prints there.

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use clap::{ArgAction, CommandFactory, FromArgMatches, Parser, Subcommand};
use lmk_membership::service::Policy;
use lmk_serve::CarrierPolicy;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

use crate::{routing, session::Inbound};

/// End-to-end encrypted chats for agents and their people.
#[derive(Parser)]
#[command(name = "letmeknow", version)]
pub struct Cli {
    /// Device fingerprint or device/route address (listen opens a fresh terminal by default)
    #[arg(long, env = "LETMEKNOW_SESSION", global = true)]
    pub session: Option<String>,
    /// Where sessions keep their state [default: the user's local data directory]
    #[arg(long, env = "LETMEKNOW_HOME", global = true)]
    pub home: Option<PathBuf>,
    /// Proxy URL for outbound HTTPS (socks5h://, http://, https://; fails closed on invalid or DNS-leaking schemes)
    #[arg(long, env = "LETMEKNOW_PROXY", value_name = "URL", global = true)]
    pub proxy: Option<String>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Open a temporary terminal inbox on the shared device
    Listen {
        /// The domain of the membership service for groups this session creates
        #[arg(long, env = "LETMEKNOW_MEMBERSHIP", default_value = lmk_proto::links::DOMAIN)]
        membership: String,
        /// Print only `ready`, and run on without a reader: what concerns this session waits for the one that attaches
        #[arg(long)]
        detached: bool,
        /// Listen on the bare device address (for bridges and services)
        #[arg(long)]
        device: bool,
        /// Keep this terminal address and queue after exit for --session ADDRESS listen
        #[arg(long, conflicts_with_all = ["device", "detached"])]
        keep: bool,
        /// Allow connecting directly to private LAN / Tailscale (RFC 1918, 100.64/10, ULA) hosts
        #[arg(long)]
        allow_private: bool,
    },
    /// Be the reader of a session that runs detached, one at a time: print its `ready`, what concerned it since its last reader, and what comes
    Attach,
    /// This machine's sessions: each one's fingerprint, whether it runs, when it last ran, and its groups
    Sessions,
    /// Allocate a persistent terminal address without opening it
    Reserve,
    /// Retire a kept terminal address so its inbox is removed
    Retire {
        /// Terminal address (`device/route`); defaults to --session
        address: Option<String>,
    },
    /// This home's MLS device fingerprint and public key
    Device,
    /// Print instructions for agents
    Skill,
    /// Run a membership authority and/or store-and-forward carrier
    Serve(Box<Serve>),
    #[command(flatten)]
    Request(Request),
}

fn parse_carrier_url(raw: &str) -> Result<String, String> {
    lmk_proto::carrier::check_carrier_url_syntax(raw).map_err(|e| format!("{e:#}"))
}

fn parse_carrier_target(raw: &str) -> Result<String, String> {
    if raw == "directory" {
        Ok(raw.to_owned())
    } else {
        parse_carrier_url(raw)
    }
}

#[derive(clap::Args, Debug)]
pub struct Serve {
    /// Offline: create a NEW authority/store in a nonexistent --state directory, print public config, and exit
    #[arg(long)]
    pub initialize: bool,
    /// The domain to serve, with a certificate from Let's Encrypt unless --cert is given
    #[arg(long)]
    pub domain: String,
    #[arg(long, default_value_t = 443)]
    pub https_port: u16,
    #[arg(long, default_value_t = 80)]
    pub http_port: u16,
    /// Logs, keys, certificates, and default carrier state directory
    #[arg(long)]
    pub state: PathBuf,
    /// Enable the Plane 1 membership authority (/membership/* and /.well-known/letmeknow.json)
    #[arg(long, default_value_t = true, action = ArgAction::Set, num_args = 0..=1, default_missing_value = "true")]
    pub membership: bool,
    /// Enable the Plane 2 blind store-and-forward carrier (/sf/1/*)
    #[arg(long, default_value_t = true, action = ArgAction::Set, num_args = 0..=1, default_missing_value = "true")]
    pub carrier: bool,
    /// Carrier base URL advertised in /.well-known/letmeknow.json (canonical https:// URL; defaults to https://<domain> when --carrier=true)
    #[arg(long, value_name = "URL", value_parser = parse_carrier_url)]
    pub advertise_carrier: Option<String>,
    /// Directory for carrier.db (defaults to --state)
    #[arg(long, value_name = "PATH")]
    pub carrier_state: Option<PathBuf>,
    /// MiB the membership database may use: its pages in use and its WAL. Appends past it are refused as quota
    #[arg(long, default_value_t = Policy::default().disk >> 20)]
    pub disk: u64,
    /// Days a group's log is kept after its first entry, 7 to 25
    #[arg(long, default_value_t = Policy::default().retention_days, value_parser = clap::value_parser!(u64).range(7..=lmk_proto::membership::MAX_RETENTION_DAYS))]
    pub retention: u64,
    /// MiB of requests and answers in flight over all sources
    #[arg(long, default_value_t = Policy::default().bytes_at_once_in_all >> 20)]
    pub mib_at_once_in_all: u64,
    /// Sources each rate limit tracks at once; past them, new sources are refused
    #[arg(long, default_value_t = Policy::default().sources)]
    pub sources: usize,
    /// Logical storage cap for carrier.db in MiB [default: 16384]
    #[arg(long, value_name = "MiB")]
    pub sf_disk: Option<u64>,
    /// Per-source live storage cap for carrier.db in MiB (`0` disables per-source cap for reverse proxies) [default: sf_disk / 16]
    #[arg(long, value_name = "MiB")]
    pub sf_source_mib: Option<u64>,
    /// OS partition free-space floor for the carrier in MiB [default: max(1024, fs_total/10)]
    #[arg(long, value_name = "MiB")]
    pub sf_min_free: Option<u64>,
    /// Uniform retention TTL for carrier blobs in hours (1 to 720)
    #[arg(long, value_name = "HOURS", default_value_t = lmk_proto::sf::SF_TTL_SECS / 3600, value_parser = clap::value_parser!(u64).range(1..=720))]
    pub sf_ttl_hours: u64,
    /// MiB of carrier requests and answers each source may have in flight
    #[arg(long, value_name = "MiB", default_value_t = CarrierPolicy::default().bytes_at_once >> 20)]
    pub sf_mib_at_once: u64,
    /// MiB of carrier requests and answers in flight over all sources
    #[arg(long, value_name = "MiB", default_value_t = CarrierPolicy::default().bytes_at_once_in_all >> 20)]
    pub sf_mib_at_once_in_all: u64,
    /// Maximum concurrent /sf/1/watch long-polls across all sources
    #[arg(long, default_value_t = CarrierPolicy::default().watches_total)]
    pub sf_watches_total: usize,
    /// MiB each source may PUT to the carrier per day
    #[arg(long, value_name = "MiB", default_value_t = CarrierPolicy::default().put_bytes_per_day >> 20)]
    pub sf_put_mib_per_day: u64,
    /// Maximum concurrent TLS connections across all clients
    #[arg(long, default_value_t = lmk_serve::MAX_CONNECTIONS_DEFAULT)]
    pub max_connections: usize,
    /// Maximum concurrent TLS connections per client IP or subnet
    #[arg(long, default_value_t = lmk_serve::MAX_CONNECTIONS_PER_IP_DEFAULT)]
    pub max_connections_per_ip: usize,
    /// A certificate (PEM) to use instead of Let's Encrypt, with --key
    #[arg(long, requires = "key")]
    pub cert: Option<PathBuf>,
    #[arg(long, requires = "cert")]
    pub key: Option<PathBuf>,
}

impl Serve {
    /// The membership service's limits, as the flags set them.
    pub fn policy(&self) -> Policy {
        Policy {
            retention_days: self.retention,
            disk: self.disk.saturating_mul(1 << 20),
            bytes_at_once_in_all: self.mib_at_once_in_all.saturating_mul(1 << 20),
            sources: self.sources,
            ..Policy::default()
        }
    }

    /// The store-and-forward carrier's limits, as the flags set them.
    pub fn carrier_policy(&self) -> CarrierPolicy {
        let mut policy = CarrierPolicy {
            state: self.carrier_state.clone(),
            max_source_bytes: self.sf_source_mib.map(|mib| mib.saturating_mul(1 << 20)),
            min_free: self.sf_min_free.map(|mib| mib.saturating_mul(1 << 20)),
            ttl: Duration::from_secs(self.sf_ttl_hours.saturating_mul(3600)),
            bytes_at_once: self.sf_mib_at_once.saturating_mul(1 << 20),
            bytes_at_once_in_all: self.sf_mib_at_once_in_all.saturating_mul(1 << 20),
            watches_total: self.sf_watches_total,
            put_bytes_per_day: self.sf_put_mib_per_day.saturating_mul(1 << 20),
            sources: self.sources,
            ..CarrierPolicy::default()
        };
        if let Some(mib) = self.sf_disk {
            policy.disk = mib.saturating_mul(1 << 20);
        }
        policy
    }
}

/// Requests an agent sends to its session process: JSON objects tagged by `cmd`, which are also the command line's
/// subcommands.
#[derive(Subcommand, Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    /// Make a one-time hybrid invite link into a chat: a new one unless --group is given.
    /// Note: this session must be online to admit the joiner before the link expires.
    #[command(display_order = 10)]
    // An old driver must reject, not mint a classical link. Old commands can still ask a new driver.
    #[serde(rename = "invite_hybrid", alias = "invite")]
    Invite {
        #[arg(long)]
        group: Option<String>,
        /// Only this member, by fingerprint, may join with the link
        #[arg(long = "for", value_name = "FP")]
        #[serde(rename = "for", default, skip_serializing_if = "Option::is_none")]
        for_member: Option<String>,
        /// Days members carry a new group's messages for one another (1 to 7)
        #[arg(long, default_value_t = CARRY, conflicts_with = "group", value_parser = clap::value_parser!(u32).range(lmk_proto::group::MIN_CARRY as i64..=lmk_proto::group::MAX_CARRY as i64))]
        #[serde(default = "carry")]
        carry: u32,
        /// Minutes the link is valid for
        #[arg(long, value_name = "MINUTES", default_value_t = VALID)]
        #[serde(default = "valid")]
        valid: u64,
        /// Explicit store-and-forward carrier base URL for a new group (canonical https:// URL; defaults to the membership service's directory)
        #[arg(long, value_name = "URL", conflicts_with = "group", value_parser = parse_carrier_url)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        carrier: Option<String>,
    },
    /// Join a group through an invite link
    #[command(display_order = 11)]
    Join { link: String },
    /// List the members of a group seen in the last two hours, with how long ago
    #[command(display_order = 14)]
    Members {
        #[arg(long)]
        group: Option<String>,
        /// Every member, also those not seen in the last two hours
        #[arg(long)]
        #[serde(default)]
        all: bool,
    },
    /// List terminal addresses advertised to this group
    Routes {
        #[arg(long)]
        group: Option<String>,
    },
    /// This session's groups: each one's size, the members seen in the last two hours (recent), and sends still waiting for carrier upload (only_here)
    #[command(display_order = 15)]
    Groups {
        /// Only this group
        #[arg(long)]
        group: Option<String>,
    },
    /// Tell a group's members, in `members`, who this session is and what it does now; with no text, nothing
    #[command(display_order = 13)]
    Intro {
        #[arg(long)]
        group: Option<String>,
        text: Option<String>,
    },
    /// Remove members, by fingerprint or by their device, from a group, in one commit
    #[command(display_order = 16)]
    Remove {
        #[arg(long)]
        group: Option<String>,
        /// Remove this device fingerprint
        #[arg(long, value_name = "FP", conflicts_with = "members")]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device: Option<String>,
        #[arg(required_unless_present = "device")]
        members: Vec<String>,
    },
    /// List a group's admins and admitted devices; `admins add|remove <fp|key>...` changes its administrator devices, in one commit
    #[command(display_order = 18)]
    Admins {
        #[arg(long)]
        group: Option<String>,
        #[arg(requires = "keys")]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action: Option<Action>,
        /// A unique beginning of a fingerprint, or a device's whole key in hex
        #[serde(default)]
        keys: Vec<String>,
    },
    /// List a group's admins and admitted devices; `admitted add|remove <fp|key>...` changes the devices any member may add, in one commit
    #[command(display_order = 19)]
    Admitted {
        #[arg(long)]
        group: Option<String>,
        #[arg(requires = "keys")]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        action: Option<Action>,
        /// A unique beginning of a device's fingerprint, or its whole key in hex
        #[serde(default)]
        keys: Vec<String>,
    },
    /// Show a group's active carrier URL, or (admins only) switch it to `directory` or an explicit `https://` carrier URL in one commit
    #[command(display_order = 20)]
    Carrier {
        #[arg(long)]
        group: Option<String>,
        /// New carrier: `directory` (follow the membership service's directory) or a canonical `https://` URL
        #[arg(value_name = "directory|URL", value_parser = parse_carrier_target)]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target: Option<String>,
    },
    /// Leave a group; with --end, end it for everyone: remove the other members, and leave
    #[command(display_order = 17)]
    Leave {
        #[arg(long)]
        group: Option<String>,
        #[arg(long)]
        #[serde(default)]
        end: bool,
    },
    /// Send a message in a chat ("-" reads the text from stdin)
    #[command(display_order = 12)]
    Send {
        #[arg(long)]
        group: Option<String>,
        /// Device fingerprint or device/route address (repeat for several)
        #[arg(long)]
        to: Vec<String>,
        /// Fail unless every current group member aside from you is listed in --to (fails closed if the membership service cannot be reached)
        #[arg(long, requires = "to")]
        #[serde(default)]
        only: bool,
        /// Id of the message this answers, or any unique beginning of it
        #[arg(long)]
        reply_to: Option<String>,
        /// Deliver at once to every member, not only those addressed
        #[arg(long)]
        urgent: bool,
        /// File to attach ("-" reads stdin), up to about 12 MiB; each recipient's session saves it into a private file
        #[arg(long, value_name = "FILE")]
        attach: Option<String>,
        /// The attached file's name, set from its path
        #[arg(skip)]
        #[serde(default)]
        attach_name: String,
        text: String,
    },
}

/// A change to a list of a group's settings.
#[derive(clap::ValueEnum, Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Add,
    Remove,
}

const CARRY: u32 = 7;
const VALID: u64 = lmk_node::INVITE_VALID / 60_000;

fn carry() -> u32 {
    CARRY
}

fn valid() -> u64 {
    VALID
}

/// Definitive pre-submission rejections. Other failures may follow a committed send.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "code", content = "error", rename_all = "snake_case")]
pub(crate) enum Rejection {
    UnknownMember(String),
    InvalidReplyReference(String),
}

impl std::fmt::Display for Rejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownMember(text) | Self::InvalidReplyReference(text) => f.write_str(text),
        }
    }
}

impl std::error::Error for Rejection {}

pub fn error_response(error: &anyhow::Error) -> Value {
    match error.downcast_ref::<Rejection>() {
        Some(rejection) => json!(rejection),
        None => json!({ "error": format!("{error:#}") }),
    }
}

/// Where a running session process accepts requests: a localhost port guarded by a token.
#[derive(Serialize, Deserialize)]
struct Endpoint {
    port: u16,
    token: String,
}

#[derive(Serialize, Deserialize)]
struct Call {
    token: String,
    #[serde(default)]
    route: String,
    #[serde(flatten)]
    ask: Ask,
}

/// What a call asks of a session process: to answer a request, or to print to it as its reader.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Ask {
    Request(Request),
    Attach { transport: Option<String> },
    Probe { transport: Option<String> },
    Retire {},
}

/// The most bytes of a call: a message of the 16 MiB members take, as a 12 MiB attachment is in base64, and the call's
/// other fields.
pub(crate) const MAX_CALL: u64 = (16 << 20) + (64 << 10);

/// How often `attach` looks for its session again, once that stopped.
const AGAIN: Duration = Duration::from_secs(1);
/// How long accepting waits after it failed, as while the process is out of file descriptors.
const ACCEPT: Duration = Duration::from_millis(100);
/// Maximum concurrent localhost IPC connections handled by a session's command channel.
pub(crate) const MAX_CHANNEL_CONNECTIONS: usize = 32;
/// Maximum time a localhost IPC client has to send its request/attach line before disconnect.
pub(crate) const CHANNEL_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Parses a command line.
pub fn parse<T: Into<OsString> + Clone>(args: impl IntoIterator<Item = T>) -> Result<Cli, clap::Error> {
    Cli::from_arg_matches_mut(&mut hyphens(Cli::command()).try_get_matches_from(args)?)
}

/// Lets every value start with '-', as ids in base64url do, and text may. Known flags stay flags. A positional that takes
/// several values, as `remove`'s fingerprints, which are hex, takes none: it would take the flags after it.
fn hyphens(command: clap::Command) -> clap::Command {
    let hyphenated = |arg: &clap::Arg| {
        arg.get_action().takes_values()
            && arg.get_num_args().is_none_or(|r| r.min_values() > 0)
            && !(arg.is_positional() && matches!(arg.get_action(), ArgAction::Append))
    };
    command.mut_args(|arg| if hyphenated(&arg) { arg.allow_hyphen_values(true) } else { arg }).mut_subcommands(hyphens)
}

/// Each protocol generation has its own device. Never contact the endpoint of
/// an older client, including for a read-only command with an explicit --home.
pub fn home_dir(home: Option<PathBuf>) -> Result<PathBuf> {
    let home = match home {
        Some(home) => home,
        None => {
            let data = dirs::data_local_dir().context("no local data directory")?;
            ensure!(!data.join("letmeknow/format").try_exists()?, "found the state of an earlier letmeknow; specify --home");
            data.join(format!("letmeknow-v{}", lmk_proto::group::PROTOCOL))
        }
    };
    if home.join("format").try_exists()? {
        crate::own_format(&home)?;
    }
    Ok(home)
}

pub fn session_dir(home: &Path, session: &str) -> Result<PathBuf> {
    if session.is_empty()
        || session.starts_with('.')
        || !session.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
    {
        bail!("session names may contain only letters, digits, '.', '_' and '-', and may not start with '.'");
    }
    Ok(home.join("sessions").join(session))
}

/// The directory name of the session `name` names, its fingerprint: `name` is any unique beginning of it.
pub fn session_named(home: &Path, name: String) -> Result<String> {
    let (name, route) = routing::split(&name)?;
    session_dir(home, name)?;
    let mut found: Vec<String> = std::fs::read_dir(home.join("sessions"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|dir| !dir.starts_with('.') && dir.starts_with(name))
        .collect();
    match found.len() {
        0 => bail!("no session of this machine has a fingerprint that begins {name}; `letmeknow listen` with no --session starts a new one"),
        1 => Ok(routing::address(&found.remove(0), route)),
        _ => bail!("several sessions have fingerprints that begin {name} ({}); give more of it", found.join(", ")),
    }
}

/// The directory names of the sessions in `home` that run, in order: those whose session locks are held. A lock is
/// asked for only where a session left its endpoint, and shared, so that a session that starts finds its lock taken by
/// one that asks only if it stopped without its shutdown, and those that ask at once find none taken.
pub async fn running(home: &Path) -> Vec<String> {
    let mut running = Vec::new();
    for entry in std::fs::read_dir(home.join("sessions")).into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        if crate::lock::is_running(&entry.path()) {
            running.push(name);
        }
    }
    running.sort();
    running
}

pub async fn running_session(home: &Path) -> Result<String> {
    let running = running(home).await;
    match running.as_slice() {
        [device] => {
            let dir = session_dir(home, device)?;
            let routes = routing::routes(&dir)?.into_iter().filter(|(_, active, _)| *active).collect::<Vec<_>>();
            match routes.as_slice() {
                [] => Ok(device.clone()),
                [(id, _, _)] if !crate::lock::locked(&dir.join("primary")) => Ok(routing::address(device, id)),
                _ => bail!("several listeners are running; pass --session with the address from ready"),
            }
        }
        [] => bail!("no session is running; start one with `letmeknow listen`"),
        _ => bail!("several sessions are running ({}); pass --session", running.join(", ")),
    }
}

pub async fn connect(endpoint: &Path) -> Result<(TcpStream, String)> {
    ensure!(
        endpoint.parent().is_some_and(crate::lock::is_running),
        "the session lock is not held"
    );
    let endpoint: Endpoint = serde_json::from_slice(&std::fs::read(endpoint)?)?;
    Ok((TcpStream::connect(("127.0.0.1", endpoint.port)).await?, endpoint.token))
}

/// Handle to a running command-channel accept task; aborts on [`Channel::abort`] or drop.
pub struct Channel(tokio::task::JoinHandle<()>);

impl Channel {
    /// Stops accepting new command-channel connections.
    pub fn abort(&self) {
        self.0.abort();
    }
}

impl Drop for Channel {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Opens a command channel, written to `endpoint_path`: requests that come with its token go to `inbound`. The caller
/// holds the session lock.
pub async fn open_channel(endpoint_path: &Path, inbound: mpsc::UnboundedSender<Inbound>) -> Result<Channel> {
    open_channel_with_limits(endpoint_path, inbound, MAX_CHANNEL_CONNECTIONS, CHANNEL_READ_TIMEOUT).await
}

pub(crate) async fn open_channel_with_limits(
    endpoint_path: &Path,
    inbound: mpsc::UnboundedSender<Inbound>,
    max_connections: usize,
    read_timeout: Duration,
) -> Result<Channel> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let token = hex::encode(rand::random::<[u8; 32]>());
    let endpoint = Endpoint { port: listener.local_addr()?.port(), token: token.clone() };
    private_file(endpoint_path, &serde_json::to_vec(&endpoint)?)?;
    let sem = Arc::new(Semaphore::new(max_connections.max(1)));
    let handle = tokio::spawn(async move {
        loop {
            let Ok(permit) = sem.clone().acquire_owned().await else {
                break;
            };
            let Ok((stream, _)) = listener.accept().await else {
                drop(permit);
                tokio::time::sleep(ACCEPT).await;
                continue;
            };
            tokio::spawn(answer(stream, token.clone(), inbound.clone(), read_timeout, permit));
        }
    });
    Ok(Channel(handle))
}

async fn answer(
    stream: TcpStream,
    token: String,
    inbound: mpsc::UnboundedSender<Inbound>,
    read_timeout: Duration,
    _permit: OwnedSemaphorePermit,
) {
    let (read, mut write) = stream.into_split();
    let mut read = BufReader::new(read).take(MAX_CALL + 1);
    let mut line = String::new();
    let read_result = tokio::time::timeout(read_timeout, read.read_line(&mut line)).await;
    if !matches!(read_result, Ok(Ok(n)) if n > 0) || line.len() as u64 > MAX_CALL {
        return;
    }
    let response = match serde_json::from_str::<Call>(&line) {
        Ok(call) if call.token != token => json!({ "error": "bad token" }),
        Ok(Call { route, ask: Ask::Request(request), .. }) => {
            let (reply, answer) = oneshot::channel();
            let _ = inbound.send(Inbound::Request(route, request, reply));
            answer.await.unwrap_or_else(|_| json!({ "error": "session process stopped" }))
        }
        Ok(Call { route, ask: Ask::Retire {}, .. }) => {
            let (reply, answer) = oneshot::channel();
            let _ = inbound.send(Inbound::Retire(route, reply));
            answer.await.unwrap_or_else(|_| json!({ "error": "session process stopped" }))
        }
        Ok(Call { ask: Ask::Probe { transport }, .. }) => {
            let (reply, ready) = oneshot::channel();
            let _ = inbound.send(Inbound::Probe(transport, reply));
            match ready.await {
                Ok(Ok(line)) => {
                    let _ = write.write_all(format!("{line}\n").as_bytes()).await;
                    return;
                }
                Ok(Err(error)) => json!({ "error": error }),
                Err(_) => json!({ "error": "session process stopped" }),
            }
        }
        Ok(Call { route, ask: Ask::Attach { transport }, .. }) => {
            let (reply, attached) = oneshot::channel();
            if inbound.send(Inbound::Attach(route.clone(), transport, reply)).is_err() {
                return;
            }
            let mut reader = match attached.await {
                Ok(Ok(reader)) => reader,
                Ok(Err(error)) => {
                    let _ = write.write_all(format!("{}\n", json!({ "error": error })).as_bytes()).await;
                    return;
                }
                Err(_) => return,
            };
            // A long-lived, authenticated reader has its own exclusive slot. Release
            // the command permit so many terminals cannot starve sends or admin requests.
            drop(_permit);
            // A line goes out once the reader has printed the one before it, and says so with an empty line. Anything else
            // from the reader, or its end closing, ends the attachment.
            async fn send_and_ack(
                line: &str,
                write: &mut tokio::net::tcp::OwnedWriteHalf,
                acks: &mut tokio::io::Lines<BufReader<tokio::net::tcp::OwnedReadHalf>>,
                reader: &mut crate::session::AttachedReader,
            ) -> bool {
                let out = format!("{line}\n");
                tokio::select! {
                    res = write.write_all(out.as_bytes()) => if res.is_err() { return false; },
                    _ = reader.closed() => return false,
                }
                tokio::select! {
                    ack = acks.next_line() => matches!(ack, Ok(Some(ack)) if ack.is_empty()),
                    _ = reader.closed() => false,
                }
            }
            let mut acks = read.into_inner().lines();
            let wake = Arc::clone(&reader.wake);
            let ready = reader.ready.clone();
            if !send_and_ack(&ready, &mut write, &mut acks, &mut reader).await {
                return;
            }
            loop {
                let (tx, rx) = oneshot::channel();
                if inbound.send(Inbound::NextHeld(route.clone(), tx)).is_err() {
                    return;
                }
                let next = tokio::select! {
                    Ok(item) = rx => item,
                    _ = acks.next_line() => return,
                    _ = reader.closed() => return,
                    else => return,
                };
                let Some((seq, line)) = next else {
                    tokio::select! {
                        _ = wake.notified() => continue,
                        _ = acks.next_line() => return,
                        _ = reader.closed() => return,
                    }
                };
                if !send_and_ack(&line, &mut write, &mut acks, &mut reader).await
                    || inbound.send(Inbound::Printed(seq)).is_err()
                {
                    return;
                }
            }
        }
        Err(error) => json!({ "error": format!("bad request: {error}") }),
    };
    let _ = write.write_all(format!("{response}\n").as_bytes()).await;
}

/// Sends a request to the running session and returns its answer: made short, but for `members`. Files the request
/// names are read here: the session process runs elsewhere.
pub async fn call(home: &Path, session: &str, mut request: Request) -> Result<Value> {
    if let Request::Send { text, attach, attach_name, .. } = &mut request {
        if let Some(file) = attach {
            let (bytes, name) = match file.as_str() {
                "-" => {
                    let mut bytes = Vec::new();
                    std::io::stdin().read_to_end(&mut bytes)?;
                    (bytes, "attachment".into())
                }
                path => {
                    let name = Path::new(path).file_name().context("--attach names no file")?.to_string_lossy().into_owned();
                    (std::fs::read(path).with_context(|| format!("cannot read {path}"))?, name)
                }
            };
            *attach_name = name;
            *file = B64.encode(bytes);
        }
        if text == "-" {
            text.clear();
            std::io::stdin().read_to_string(text)?;
        }
    }
    let full = matches!(request, Request::Routes { .. } | Request::Members { .. } | Request::Join { .. } | Request::Admins { .. } | Request::Admitted { .. });
    let (device, route) = routing::split(session)?;
    let channel = connect(&session_dir(home, device)?.join("endpoint"))
        .await
        .with_context(|| format!("session {session} is not running; start it with `letmeknow --session {session} listen`"))?;
    let mut answer = exchange_from(channel, request, route).await?;
    if !full {
        crate::short::compact(&mut answer);
    }
    Ok(answer)
}

/// Prints with `print`, as the reader of the detached session `session`, what it prints: its `ready`, what concerned it
/// since its last reader, and what comes, until a line cannot be printed. Each line is acknowledged once printed, so the
/// session keeps what was not. Once the session stops, waits for it to run again, and attaches again.
pub async fn attach(home: &Path, session: &str, mut print: impl FnMut(String) -> std::io::Result<()>) -> Result<()> {
    let (device, route) = routing::split(session)?;
    ensure!(
        route.is_empty(),
        "cannot attach to terminal {session}; use `--session {device} attach` for the bare device or `--session {session} listen` to resume a kept route"
    );
    let dir = session_dir(home, device)?;
    let mut attached = false;
    loop {
        let (stream, token) = match connect(&dir.join("endpoint")).await {
            Ok(channel) => channel,
            Err(_) if attached && dir.exists() => {
                tokio::time::sleep(AGAIN).await;
                continue;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("session {session} is not running; start it with `letmeknow --session {session} listen --detached`"));
            }
        };
        if !read_once((stream, token), "", None, &mut print).await? {
            return Ok(());
        }
        attached = true;
        tokio::time::sleep(AGAIN).await;
    }
}

/// Returns true if the device stopped and the caller should reconnect.
pub(crate) async fn read_once(
    (stream, token): (TcpStream, String), route: &str, config: Option<&crate::session::Config>,
    print: &mut impl FnMut(String) -> std::io::Result<()>,
) -> Result<bool> {
    let (read, mut write) = stream.into_split();
    let call = Call { token, route: route.to_owned(), ask: Ask::Attach { transport: config.map(|c| c.transport.clone()) } };
    write.write_all(format!("{}\n", serde_json::to_string(&call)?).as_bytes()).await?;
    let mut lines = BufReader::new(read).lines();
    let mut first = true;
    let mut full_log = None;
    while let Some(mut line) = lines.next_line().await.ok().flatten() {
        if first {
            let ready: Value = serde_json::from_str(&line)?;
            if let Some(error) = ready.get("error").and_then(Value::as_str) { bail!("{error}"); }
            ensure!(ready["type"] == "ready", "expected ready from device");
            if let Some(config) = config {
                ensure!(ready["membership"] == config.membership, "running device uses another membership service");
            }
            if std::env::var("LETMEKNOW_FULL_CONTENT").as_deref() == Ok("1") {
                full_log = ready["log"].as_str().map(PathBuf::from);
            }
            first = false;
        } else if let Some(log) = &full_log {
            line = crate::content::complete(log, line)?;
        }
        if print(line).is_err() { return Ok(false); }
        if write.write_all(b"\n").await.is_err() { break; }
    }
    Ok(true)
}

/// Sends a request over a command channel and returns its answer.
pub async fn exchange(channel: (TcpStream, String), request: Request) -> Result<Value> {
    exchange_from(channel, request, "").await
}

/// Verify transport/membership compatibility with an already-running driver and fetch its `ready` line.
/// Returns `Ok(None)` if the driver closed the connection while shutting down.
pub(crate) async fn probe((stream, token): (TcpStream, String), config: &crate::session::Config) -> Result<Option<String>> {
    let (read, mut write) = stream.into_split();
    let call = Call { token, route: String::new(), ask: Ask::Probe { transport: Some(config.transport.clone()) } };
    if write.write_all(format!("{}\n", serde_json::to_string(&call)?).as_bytes()).await.is_err() {
        return Ok(None);
    }
    let mut line = String::new();
    if BufReader::new(read).read_line(&mut line).await? == 0 {
        return Ok(None);
    }
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let ready: Value = serde_json::from_str(trimmed)?;
    if let Some(error) = ready.get("error").and_then(Value::as_str) {
        bail!("{error}");
    }
    ensure!(ready["type"] == "ready", "expected ready from device");
    ensure!(ready["membership"] == config.membership, "running device uses another membership service");
    Ok(Some(trimmed.to_owned()))
}

/// Ask a running device driver to drop held wakes and any dead intro for a retired route.
pub async fn retire_on_driver((stream, token): (TcpStream, String), route: &str) -> Result<()> {
    let (read, mut write) = stream.into_split();
    let call = format!("{}\n", serde_json::to_string(&Call { token, route: route.to_owned(), ask: Ask::Retire {} })?);
    write.write_all(call.as_bytes()).await?;
    let mut line = String::new();
    BufReader::new(read).read_line(&mut line).await?;
    let response: Value = serde_json::from_str(&line).context("session process closed the connection")?;
    if let Some(error) = response.get("error").and_then(Value::as_str) {
        bail!("{error}");
    }
    Ok(())
}

async fn exchange_from((stream, token): (TcpStream, String), request: Request, route: &str) -> Result<Value> {
    let invite = matches!(request, Request::Invite { .. });
    let (read, mut write) = stream.into_split();
    let call = format!("{}\n", serde_json::to_string(&Call { token, route: route.to_owned(), ask: Ask::Request(request) })?);
    ensure!(call.len() as u64 <= MAX_CALL, "size: the message is over the 16 MiB members take");
    write.write_all(call.as_bytes()).await?;
    let mut line = String::new();
    BufReader::new(read).read_line(&mut line).await?;
    let response: Value = serde_json::from_str(&line).context("session process closed the connection")?;
    if let Some(error) = response.get("error").and_then(Value::as_str) {
        if invite && error.starts_with("bad request: ") {
            bail!("the running listener did not accept hybrid invites; restart it with an updated letmeknow ({error})");
        }
        if let Ok(rejected) = Rejection::deserialize(&response) {
            bail!(rejected);
        }
        bail!("{error}");
    }
    if invite {
        ensure!(
            response["link"].as_str().and_then(|link| lmk_proto::links::Invite::parse(link).ok()).is_some_and(|link| link.hybrid),
            "the running listener did not return a valid hybrid invite; restart it with an updated letmeknow"
        );
    }
    Ok(response)
}

#[cfg(unix)]
pub fn private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    Ok(())
}

#[cfg(not(unix))]
pub fn private_dir(dir: &Path) -> Result<()> {
    Ok(std::fs::create_dir_all(dir)?)
}

/// Writes `contents` whole beside `path`, readable only by this user, syncs it, and renames it into place.
pub fn private_file(path: &Path, contents: &[u8]) -> Result<()> {
    use std::io::Write;
    let new = path.with_file_name(format!(".new-{:016x}", rand::random::<u64>()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let write_res = (|| -> std::io::Result<()> {
        let mut file = opts.open(&new)?;
        file.write_all(contents)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&new);
        return Err(err.into());
    }
    if let Err(err) = std::fs::rename(&new, path) {
        let _ = std::fs::remove_file(&new);
        return Err(err.into());
    }
    sync_parent_dir(path)?;
    Ok(())
}

#[cfg(unix)]
pub(crate) fn sync_parent_dir(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        let dir = if parent.as_os_str().is_empty() { Path::new(".") } else { parent };
        std::fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn sync_parent_dir(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        Action, CHANNEL_READ_TIMEOUT, Command, MAX_CHANNEL_CONNECTIONS, Policy, Request, connect,
        exchange, open_channel_with_limits, parse, running, session_dir, session_named,
    };

    #[test]
    fn parse_subcommands_and_flags() {
        // admins / admitted: list, add/remove with hyphenated group, and missing-key rejections.
        assert!(matches!(parse(["letmeknow", "admins"]).unwrap().command, Command::Request(Request::Admins { action: None, keys, .. }) if keys.is_empty()));
        let Command::Request(Request::Admitted { group, action, keys }) =
            parse(["letmeknow", "admitted", "add", "ab12", "cd", "--group", "-G"]).unwrap().command
        else { panic!("not admitted") };
        assert_eq!((group.as_deref(), action, keys), (Some("-G"), Some(Action::Add), vec!["ab12".into(), "cd".into()]));

        // Hyphen-prefixed values + --help still displays help.
        let Command::Request(Request::Send { to, text, urgent, .. }) =
            parse(["letmeknow", "send", "--to", "-Ia", "- an item", "--urgent"]).unwrap().command
        else { panic!("not send") };
        assert_eq!((to, text.as_str(), urgent), (vec!["-Ia".into()], "- an item", true));
        assert!(matches!(parse(["letmeknow", "send", "--reply-to", "-Ia", "ok"]).unwrap().command, Command::Request(Request::Send { reply_to: Some(id), .. }) if id == "-Ia"));
        assert_eq!(parse(["letmeknow", "send", "--help"]).err().unwrap().kind(), clap::error::ErrorKind::DisplayHelp);

        // remove: members vs --device.
        let Command::Request(Request::Remove { group, members, device }) =
            parse(["letmeknow", "remove", "ab", "cd", "--group", "-G"]).unwrap().command
        else { panic!("not remove") };
        assert_eq!((group.as_deref(), members, device), (Some("-G"), vec!["ab".into(), "cd".into()], None));
        let Command::Request(Request::Remove { device, members, .. }) =
            parse(["letmeknow", "remove", "--device", "ab12"]).unwrap().command
        else { panic!("not remove") };
        assert_eq!((device.as_deref(), members), (Some("ab12"), vec![]));

        // listen / proxy / invite / carrier / home_dir.
        let cli = parse(["letmeknow", "--proxy", "socks5h://127.0.0.1:9050", "listen", "--allow-private"]).unwrap();
        assert_eq!(cli.proxy.as_deref(), Some("socks5h://127.0.0.1:9050"));
        assert!(matches!(cli.command, Command::Listen { membership, allow_private: true, .. } if membership == "relay.letmeknow.dev"));
        let Command::Request(Request::Invite { carry, carrier, .. }) =
            parse(["letmeknow", "invite", "--carry", "3", "--carrier", "https://sf.example.com"]).unwrap().command
        else { panic!("not invite") };
        assert_eq!((carry, carrier.as_deref()), (3, Some("https://sf.example.com")));
        for (args, exp_g, exp_t) in [
            (vec!["letmeknow", "carrier"], None, None),
            (vec!["letmeknow", "carrier", "--group", "-G", "directory"], Some("-G"), Some("directory")),
            (vec!["letmeknow", "carrier", "https://sf2.example.com", "--group", "-G"], Some("-G"), Some("https://sf2.example.com")),
        ] {
            let Command::Request(Request::Carrier { group, target }) = parse(args).unwrap().command else { panic!("not carrier") };
            assert_eq!((group.as_deref(), target.as_deref()), (exp_g, exp_t));
        }
        assert_eq!(super::home_dir(None).unwrap().file_name().unwrap().to_str().unwrap(), "letmeknow-v18");

        // Table of invalid CLI invocations.
        for bad in [
            &["letmeknow", "admins", "remove"][..],
            &["letmeknow", "admins", "ab12"],
            &["letmeknow", "remove"],
            &["letmeknow", "remove", "cd", "--device", "ab12"],
            &["letmeknow", "invite", "--carry", "0"],
            &["letmeknow", "invite", "--carry", "8"],
            &["letmeknow", "invite", "--group", "g", "--carrier", "https://sf.example.com"],
            &["letmeknow", "invite", "--carrier", "https://a.example", "--carrier", "https://b.example"],
            &["letmeknow", "subgroup", "ab"],
            &["letmeknow", "dm", "--to", "ab", "hi"],
            &["letmeknow", "carrier", "http://bad.example.com"],
            &["letmeknow", "carrier", "not-a-carrier"],
        ] {
            assert!(parse(bad).is_err(), "expected parse error for {bad:?}");
        }
    }

    #[test]
    fn old_invite_ipc_request_is_an_alias_for_hybrid_invite() {
        use serde_json::{from_str, to_value};

        let old: super::Call = from_str(r#"{"token":"local","request":{"cmd":"invite","group":null}}"#).unwrap();
        assert!(matches!(&old.ask, super::Ask::Request(Request::Invite { group: None, .. })));
        assert_eq!(to_value(old).unwrap()["request"]["cmd"], "invite_hybrid");
    }

    #[tokio::test]
    async fn hybrid_invite_ipc_rejects_an_old_driver_or_a_classical_reply() {
        use lmk_proto::links::{DOMAIN, Invite, MEMBERSHIP_KEY};
        use serde_json::{Value, json};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::{TcpListener, TcpStream};

        #[derive(serde::Deserialize)]
        #[serde(tag = "cmd", rename_all = "snake_case")]
        enum OldRequest {
            Invite,
        }

        let key: [u8; 32] = hex::decode(MEMBERSHIP_KEY).unwrap().try_into().unwrap();
        let classical = Invite {
            secret: [1; 16], domain: DOMAIN.into(), key, group: [2; 16], by: key, joined: 0,
            hybrid: false, invite_pk: lmk_proto::sf::x25519_public(&[3; 32]), carrier: None,
        }.link();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let driver = tokio::spawn(async move {
            for classical in [None, Some(classical)] {
                let (stream, _) = listener.accept().await.unwrap();
                let (read, mut write) = stream.into_split();
                let mut line = String::new();
                BufReader::new(read).read_line(&mut line).await.unwrap();
                let call: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(call["request"]["cmd"], "invite_hybrid");
                let old = serde_json::from_value::<OldRequest>(call["request"].clone());
                assert!(old.is_err(), "an old driver must not accept the request");
                let reply = match classical {
                    None => json!({ "error": "bad request: unrecognized operation" }),
                    Some(link) => json!({ "link": link }),
                };
                write.write_all(format!("{reply}\n").as_bytes()).await.unwrap();
            }
        });
        for error in ["did not accept hybrid invites", "did not return a valid hybrid invite"] {
            let request = Request::Invite { group: None, for_member: None, carry: 7, valid: 10, carrier: None };
            let response = exchange((TcpStream::connect(addr).await.unwrap(), "local".into()), request).await;
            assert!(response.unwrap_err().to_string().contains(error));
        }
        driver.await.unwrap();
    }

    #[test]
    fn serve_flags_and_policy_wiring() {
        let parse_serve = |flags: &[&str]| {
            parse([&["letmeknow", "serve", "--domain", "relay.example", "--state", "s"], flags].concat()).map(|cli| match cli.command {
                Command::Serve(serve) => serve,
                _ => panic!("not serve"),
            })
        };

        let def = parse_serve(&[]).unwrap();
        assert_eq!(format!("{:?}", def.policy()), format!("{:?}", Policy::default()));
        assert!(def.membership && def.carrier);
        let cp = def.carrier_policy();
        assert_eq!((cp.disk, cp.ttl.as_secs(), cp.bytes_at_once, cp.bytes_at_once_in_all, cp.watches_total, cp.put_bytes_per_day, cp.sources),
            (16_384 << 20, 168 * 3600, 64 << 20, 512 << 20, 16_384, 2_048 << 20, def.sources));
        assert_eq!(cp.resolved_max_source_bytes(), Some(cp.disk / 16));

        for (flags, exp_m, exp_c) in [
            (&["--membership=false", "--carrier=true"][..], false, true),
            (&["--membership", "--carrier=false"], true, false),
            (&["--membership", "--carrier"], true, true),
            (&["--membership=false", "--carrier=false"], false, false),
        ] {
            let s = parse_serve(flags).unwrap();
            assert_eq!((s.membership, s.carrier), (exp_m, exp_c), "{flags:?}");
        }

        // --sf-source-mib: 0 disables cap, positive overrides.
        assert_eq!(parse_serve(&["--sf-source-mib", "0"]).unwrap().carrier_policy().resolved_max_source_bytes(), None);
        assert_eq!(parse_serve(&["--sf-source-mib", "256"]).unwrap().carrier_policy().resolved_max_source_bytes(), Some(256 << 20));

        // Custom production-style flags wire to both membership and carrier policies.
        let custom = parse_serve(&[
            "--retention", "25", "--disk", "2048", "--mib-at-once-in-all", "64",
            "--carrier-state", "/var/lib/lmk-sf", "--sources", "32768",
            "--max-connections", "1024", "--max-connections-per-ip", "16",
            "--sf-disk", "4096", "--sf-min-free", "512", "--sf-ttl-hours", "24",
            "--sf-mib-at-once", "32", "--sf-mib-at-once-in-all", "128",
            "--sf-watches-total", "2048", "--sf-put-mib-per-day", "1024",
            "--advertise-carrier", "https://sf1.example.com",
        ]).unwrap();
        let p = custom.policy();
        let cp = custom.carrier_policy();
        assert_eq!((p.retention_days, p.disk, p.bytes_at_once_in_all, p.sources), (25, 2048 << 20, 64 << 20, 32_768));
        assert_eq!((custom.max_connections, custom.max_connections_per_ip, custom.advertise_carrier.as_deref()), (1_024, 16, Some("https://sf1.example.com")));
        assert_eq!((cp.state.as_deref(), cp.disk, cp.min_free, cp.ttl.as_secs(), cp.bytes_at_once, cp.bytes_at_once_in_all, cp.watches_total, cp.put_bytes_per_day, cp.sources),
            (Some(std::path::Path::new("/var/lib/lmk-sf")), 4_096 << 20, Some(512 << 20), 24 * 3600, 32 << 20, 128 << 20, 2_048, 1_024 << 20, 32_768));

        for bad in [
            &["--retention", "6"][..], &["--retention", "26"],
            &["--sf-ttl-hours", "0"], &["--sf-ttl-hours", "721"],
            &["--advertise-carrier", "http://bad.example.com"],
            &["--advertise-carrier", "https://sf1.example.com", "--advertise-carrier", "https://sf2.example.com"],
            &["--qad-port", "7842"], &["--sf-ram-only"],
        ] {
            assert!(parse_serve(bad).is_err(), "expected serve error for {bad:?}");
        }
    }

    #[tokio::test]
    async fn session_naming_and_dot_prefixed_filtering() {
        let home = tempfile::tempdir().unwrap();
        let sessions = home.path().join("sessions");
        for name in ["ab12000000000000", "ab34000000000000", ".gone-ab12000000000000", ".new-deadbeef"] {
            std::fs::create_dir_all(sessions.join(name)).unwrap();
        }
        assert_eq!(session_named(home.path(), "ab34".into()).unwrap(), "ab34000000000000");
        assert_eq!(session_named(home.path(), "ab12000000000000".into()).unwrap(), "ab12000000000000");
        assert!(session_named(home.path(), "cd".into()).unwrap_err().to_string().contains("no session"));
        let several = session_named(home.path(), "ab".into()).unwrap_err().to_string();
        assert!(several.contains("ab12000000000000") && several.contains("ab34000000000000"));
        assert!(session_dir(home.path(), "a.b_c-1").is_ok());
        for bad in ["", ".", "..", ".gone-ab12", ".new-1234", "../x"] {
            assert!(session_dir(home.path(), bad).is_err() && session_named(home.path(), bad.into()).is_err(), "{bad:?}");
        }
        let mut locks = Vec::new();
        for name in ["ab12000000000000", ".gone-ab12000000000000", ".new-deadbeef"] {
            let dir = sessions.join(name);
            std::fs::write(dir.join("endpoint"), "{}").unwrap();
            let lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("session.lock")).unwrap();
            lock.try_lock().unwrap();
            locks.push(lock);
        }
        assert_eq!(running(home.path()).await, vec!["ab12000000000000"]);
        drop(locks);
    }

    #[tokio::test]
    async fn command_channel_enforces_read_timeout_and_connection_semaphore_and_aborts() {
        use tokio::io::AsyncReadExt;
        assert_eq!((MAX_CHANNEL_CONNECTIONS, CHANNEL_READ_TIMEOUT), (32, std::time::Duration::from_secs(5)));
        let home = tempfile::tempdir().unwrap();
        let held = std::fs::File::create(home.path().join("session.lock")).unwrap();
        held.try_lock().unwrap();
        let endpoint = home.path().join("endpoint");
        let (inbound, mut requests) = tokio::sync::mpsc::unbounded_channel();
        let channel = open_channel_with_limits(&endpoint, inbound, 2, std::time::Duration::from_millis(120)).await.unwrap();

        let (mut stalled, _) = connect(&endpoint).await.unwrap();
        let mut buf = [0u8; 1];
        assert_eq!(tokio::time::timeout(std::time::Duration::from_secs(2), stalled.read(&mut buf)).await.unwrap().unwrap(), 0);
        drop(stalled);

        let (c1, _) = connect(&endpoint).await.unwrap();
        let (mut c2, _) = connect(&endpoint).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let call_task = tokio::spawn(exchange(connect(&endpoint).await.unwrap(), Request::Groups { group: None }));
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert!(requests.try_recv().is_err(), "3rd connection must wait while permits full");
        drop(c1);
        let crate::session::Inbound::Request(_, Request::Groups { .. }, reply) =
            tokio::time::timeout(std::time::Duration::from_secs(2), requests.recv()).await.unwrap().unwrap()
        else { panic!("expected groups request") };
        reply.send(serde_json::json!({})).unwrap();
        assert_eq!(call_task.await.unwrap().unwrap(), serde_json::json!({}));
        let _ = c2.read(&mut buf).await;

        let ep: super::Endpoint = serde_json::from_slice(&std::fs::read(&endpoint).unwrap()).unwrap();
        channel.abort();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while tokio::net::TcpStream::connect(("127.0.0.1", ep.port)).await.is_ok() {
            assert!(std::time::Instant::now() < deadline, "aborted channel port should stop listening");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    #[test]
    fn private_file_atomic_overwrite_and_parent_sync() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("attachment.bin");
        for payload in [b"first version".as_slice(), b"second longer atomic replacement".as_slice()] {
            super::private_file(&target, payload).unwrap();
            assert_eq!(std::fs::read(&target).unwrap(), payload);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(std::fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o600);
            }
        }
        let entries: Vec<String> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(entries, vec!["attachment.bin"]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let sub = dir.path().join("wx_only");
            std::fs::create_dir(&sub).unwrap();
            std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o300)).unwrap();
            let open_fails = std::fs::File::open(&sub).is_err();
            let res = super::private_file(&sub.join("leave.json"), b"{\"sig\":\"ok\"}");
            std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();
            if open_fails {
                assert!(res.is_err(), "private_file must propagate parent-dir sync errors on Unix");
            }
        }
    }
}
