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

use crate::session::Inbound;

/// End-to-end encrypted chats for agents and their people.
#[derive(Parser)]
#[command(name = "letmeknow", version)]
pub struct Cli {
    /// Agent session, by any unique beginning of its fingerprint; each session is its own group member [default: listen starts a new session; other commands use the one running session]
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
    /// Run the session process: log what arrives as NDJSON, and print what concerns this session
    Listen {
        /// The domain of the membership service for groups this session creates
        #[arg(long, env = "LETMEKNOW_MEMBERSHIP", default_value = lmk_proto::links::DOMAIN)]
        membership: String,
        /// Print only `ready`, and run on without a reader: what concerns this session waits for the one that attaches
        #[arg(long)]
        detached: bool,
        /// Allow connecting directly to private LAN / Tailscale (RFC 1918, 100.64/10, ULA) hosts
        #[arg(long)]
        allow_private: bool,
    },
    /// Be the reader of a session that runs detached, one at a time: print its `ready`, what concerned it since its last reader, and what comes
    Attach,
    /// This machine's sessions: each one's fingerprint, whether it runs, when it last ran, and its groups
    Sessions,
    /// This machine's device, which certifies its sessions to their groups' members: its fingerprint and key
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
    /// Appends each address may make a minute
    #[arg(long, default_value_t = Policy::default().appends_per_minute)]
    pub appends_per_minute: u32,
    /// MiB each address may append a day
    #[arg(long, default_value_t = Policy::default().append_bytes_per_day >> 20)]
    pub append_mib_per_day: u64,
    /// Reads each address may make a minute
    #[arg(long, default_value_t = Policy::default().reads_per_minute)]
    pub reads_per_minute: u32,
    /// MiB each address may read a minute
    #[arg(long, default_value_t = Policy::default().read_bytes_per_minute >> 20)]
    pub read_mib_per_minute: u64,
    /// Logs each address may start a day, by their first entries
    #[arg(long, default_value_t = Policy::default().new_logs_per_day)]
    pub new_logs_per_day: u64,
    /// Requests each source may have in flight
    #[arg(long, default_value_t = Policy::default().requests_at_once)]
    pub requests_at_once: usize,
    /// MiB of requests and answers each source may have in flight
    #[arg(long, default_value_t = Policy::default().bytes_at_once >> 20)]
    pub mib_at_once: u64,
    /// MiB of requests and answers in flight over all sources
    #[arg(long, default_value_t = Policy::default().bytes_at_once_in_all >> 20)]
    pub mib_at_once_in_all: u64,
    /// Requests that work on the database at once
    #[arg(long, default_value_t = Policy::default().db_work)]
    pub db_work: usize,
    /// Sources each rate limit tracks at once; past them, new sources are refused
    #[arg(long, default_value_t = Policy::default().sources)]
    pub sources: usize,
    /// Logical storage cap for carrier.db in MiB [default: 16384, or 512 with --sf-ram-only]
    #[arg(long, value_name = "MiB")]
    pub sf_disk: Option<u64>,
    /// Per-source live storage cap for carrier.db in MiB (`0` disables per-source cap for reverse proxies) [default: sf_disk / 16]
    #[arg(long, value_name = "MiB")]
    pub sf_source_mib: Option<u64>,
    /// Soft OS partition free-space floor for the carrier in MiB [default: max(1024, fs_total/10)]
    #[arg(long, value_name = "MiB")]
    pub sf_min_free: Option<u64>,
    /// Uniform retention TTL for carrier blobs in hours (1 to 720)
    #[arg(long, value_name = "HOURS", default_value_t = lmk_proto::sf::SF_TTL_SECS / 3600, value_parser = clap::value_parser!(u64).range(1..=720))]
    pub sf_ttl_hours: u64,
    /// Run the carrier mailbox store in SQLite :memory: (ephemeral/best-effort; reboot loses RAM store; default 512 MiB cap unless --sf-disk is set)
    #[arg(long)]
    pub sf_ram_only: bool,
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
            appends_per_minute: self.appends_per_minute,
            append_bytes_per_day: self.append_mib_per_day.saturating_mul(1 << 20),
            reads_per_minute: self.reads_per_minute,
            read_bytes_per_minute: self.read_mib_per_minute.saturating_mul(1 << 20),
            new_logs_per_day: self.new_logs_per_day,
            requests_at_once: self.requests_at_once,
            bytes_at_once: self.mib_at_once.saturating_mul(1 << 20),
            bytes_at_once_in_all: self.mib_at_once_in_all.saturating_mul(1 << 20),
            db_work: self.db_work,
            sources: self.sources,
        }
    }

    /// The store-and-forward carrier's limits, as the flags set them.
    pub fn carrier_policy(&self) -> CarrierPolicy {
        let mut policy = if self.sf_ram_only {
            CarrierPolicy::ram_only_default()
        } else {
            CarrierPolicy::default()
        };
        policy.state = self.carrier_state.clone();
        if let Some(mib) = self.sf_disk {
            policy.disk = mib.saturating_mul(1 << 20);
        }
        policy.max_source_bytes = self.sf_source_mib.map(|mib| mib.saturating_mul(1 << 20));
        policy.min_free = self.sf_min_free.map(|mib| mib.saturating_mul(1 << 20));
        policy.ttl = Duration::from_secs(self.sf_ttl_hours.saturating_mul(3600));
        policy.ram_only = self.sf_ram_only;
        policy.bytes_at_once = self.sf_mib_at_once.saturating_mul(1 << 20);
        policy.bytes_at_once_in_all = self.sf_mib_at_once_in_all.saturating_mul(1 << 20);
        policy.watches_total = self.sf_watches_total;
        policy.put_bytes_per_day = self.sf_put_mib_per_day.saturating_mul(1 << 20);
        policy.sources = self.sources;
        policy
    }
}

/// Requests an agent sends to its session process: JSON objects tagged by `cmd`, which are also the command line's
/// subcommands.
#[derive(Subcommand, Serialize, Deserialize, Debug, Clone)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    /// Make a one-time invite link into a chat: a new one unless --group is given.
    /// Note: this session must be online to admit the joiner before the link expires.
    #[command(display_order = 10)]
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
        /// Every other member that runs on this device, by its fingerprint
        #[arg(long, value_name = "FP", conflicts_with = "members")]
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device: Option<String>,
        #[arg(required_unless_present = "device")]
        members: Vec<String>,
    },
    /// List a group's admins and admitted devices; `admins add|remove <fp|key>...` changes its admins, sessions or devices, in one commit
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
    /// List a group's admins and admitted devices; `admitted add|remove <fp|key>...` changes the devices whose sessions any member may add, in one commit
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
        /// A member to address, by fingerprint; repeat for several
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
    /// Wire-only variant for `send --only`, so running <=0.26.3 sessions reject it instead of ignoring `only`.
    #[command(skip)]
    SendOnly {
        group: Option<String>,
        to: Vec<String>,
        reply_to: Option<String>,
        urgent: bool,
        attach: Option<String>,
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

/// Where a running session process accepts requests: a localhost port guarded by a token.
#[derive(Serialize, Deserialize)]
struct Endpoint {
    port: u16,
    token: String,
}

#[derive(Serialize, Deserialize)]
struct Call {
    token: String,
    #[serde(flatten)]
    ask: Ask,
}

/// What a call asks of a session process: to answer a request, or to print to it as its reader.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Ask {
    Request(Request),
    Attach {},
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

/// Where this machine's device key is kept: outside the versioned home, so that the sessions of a new minor run on the same
/// device; in a home given, in that home, so that each such home is a device of its own.
pub fn device_dir(home: Option<&Path>) -> Result<PathBuf> {
    match home {
        Some(home) => Ok(home.to_owned()),
        None => {
            let dir = dirs::data_local_dir().context("no local data directory")?.join("letmeknow");
            ensure!(!dir.join("format").exists(), "{} holds the state of an earlier letmeknow, which this one cannot read: move it away, or use another --home", dir.display());
            Ok(dir)
        }
    }
}

pub fn home_dir(home: Option<PathBuf>) -> Result<PathBuf> {
    match home {
        Some(home) => Ok(home),
        None => Ok(dirs::data_local_dir().context("no local data directory")?.join(format!("letmeknow-v{}", lmk_proto::group::PROTOCOL))),
    }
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
    session_dir(home, &name)?;
    let mut found: Vec<String> = std::fs::read_dir(home.join("sessions"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|dir| !dir.starts_with('.') && dir.starts_with(&name))
        .collect();
    match found.len() {
        0 => bail!("no session of this machine has a fingerprint that begins {name}; `letmeknow listen` with no --session starts a new one"),
        1 => Ok(found.remove(0)),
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
        [session] => Ok(session.clone()),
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
        Ok(Call { ask: Ask::Request(request), .. }) => {
            let (reply, answer) = oneshot::channel();
            let _ = inbound.send(Inbound::Request(request, reply));
            answer.await.unwrap_or_else(|_| json!({ "error": "session process stopped" }))
        }
        Ok(Call { ask: Ask::Attach {}, .. }) => {
            let (reply, attached) = oneshot::channel();
            if inbound.send(Inbound::Attach(reply)).is_err() {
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
            // A line goes out once the reader has printed the one before it, and says so with an empty line. Anything else
            // from the reader, or its end closing, ends the attachment.
            let mut acks = read.into_inner().lines();
            let wake = Arc::clone(&reader.wake);
            let ready_line = format!("{}\n", reader.ready);
            tokio::select! {
                res = write.write_all(ready_line.as_bytes()) => {
                    if res.is_err() {
                        return;
                    }
                }
                _ = reader.closed() => return,
            }
            tokio::select! {
                ack = acks.next_line() => match ack {
                    Ok(Some(ack)) if ack.is_empty() => {}
                    _ => return,
                },
                _ = reader.closed() => return,
            }
            loop {
                let (tx, rx) = oneshot::channel();
                if inbound.send(Inbound::NextHeld(tx)).is_err() {
                    return;
                }
                let next = tokio::select! {
                    res = rx => match res {
                        Ok(item) => item,
                        Err(_) => return,
                    },
                    _ = acks.next_line() => return,
                    _ = reader.closed() => return,
                };
                let Some((seq, line)) = next else {
                    tokio::select! {
                        _ = wake.notified() => continue,
                        _ = acks.next_line() => return,
                        _ = reader.closed() => return,
                    }
                };
                let out_line = format!("{line}\n");
                tokio::select! {
                    res = write.write_all(out_line.as_bytes()) => {
                        if res.is_err() {
                            return;
                        }
                    }
                    _ = reader.closed() => return,
                }
                tokio::select! {
                    ack = acks.next_line() => match ack {
                        Ok(Some(ack)) if ack.is_empty() => {
                            if inbound.send(Inbound::Printed(seq)).is_err() {
                                return;
                            }
                        }
                        _ => return,
                    },
                    _ = reader.closed() => return,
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
    let read_inputs = |text: &mut String, attach: &mut Option<String>, attach_name: &mut String| -> Result<()> {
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
        Ok(())
    };
    match &mut request {
        Request::Send { text, attach, attach_name, .. }
        | Request::SendOnly { text, attach, attach_name, .. } => {
            read_inputs(text, attach, attach_name)?;
        }
        _ => {}
    }
    if let Request::Send { group, to, only: true, reply_to, urgent, attach, attach_name, text } = request {
        request = Request::SendOnly { group, to, reply_to, urgent, attach, attach_name, text };
    }
    let full = matches!(request, Request::Members { .. } | Request::Join { .. } | Request::Admins { .. } | Request::Admitted { .. });
    let channel = connect(&session_dir(home, session)?.join("endpoint"))
        .await
        .with_context(|| format!("session {session} is not running; start it with `letmeknow --session {session} listen`"))?;
    let mut answer = exchange(channel, request).await?;
    if !full {
        crate::short::compact(&mut answer);
    }
    Ok(answer)
}

/// Prints with `print`, as the reader of the detached session `session`, what it prints: its `ready`, what concerned it
/// since its last reader, and what comes, until a line cannot be printed. Each line is acknowledged once printed, so the
/// session keeps what was not. Once the session stops, waits for it to run again, and attaches again.
pub async fn attach(home: &Path, session: &str, mut print: impl FnMut(String) -> std::io::Result<()>) -> Result<()> {
    let dir = session_dir(home, session)?;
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
        // Its write half stays open while it reads: the session takes it closing for the reader gone.
        let (read, mut write) = stream.into_split();
        write.write_all(format!("{}\n", serde_json::to_string(&Call { token, ask: Ask::Attach {} })?).as_bytes()).await?;
        let mut lines = BufReader::new(read).lines();
        let mut first = true;
        while let Some(line) = lines.next_line().await.ok().flatten() {
            if first && let Some(error) = serde_json::from_str::<Value>(&line)?.get("error").and_then(Value::as_str) {
                bail!("{error}");
            }
            (first, attached) = (false, true);
            if print(line).is_err() {
                return Ok(());
            }
            if write.write_all(b"\n").await.is_err() {
                break;
            }
        }
        ensure!(attached, "session {session} stopped");
        drop(write);
        tokio::time::sleep(AGAIN).await;
    }
}

/// Sends a request over a command channel and returns its answer.
pub async fn exchange((stream, token): (TcpStream, String), request: Request) -> Result<Value> {
    let (read, mut write) = stream.into_split();
    let call = format!("{}\n", serde_json::to_string(&Call { token, ask: Ask::Request(request) })?);
    ensure!(call.len() as u64 <= MAX_CALL, "size: the message is over the 16 MiB members take");
    write.write_all(call.as_bytes()).await?;
    let mut line = String::new();
    BufReader::new(read).read_line(&mut line).await?;
    let response: Value = serde_json::from_str(&line).context("session process closed the connection")?;
    if let Some(error) = response.get("error").and_then(Value::as_str) {
        bail!("{error}");
    }
    Ok(response)
}

#[cfg(unix)]
pub fn private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    // Collect missing ancestor components BEFORE creating them so every newly created directory entry has its
    // parent directory fsynced on Unix (Astra R6 M6: ensures `<home>/leaves` itself is durable before returning).
    let mut created = Vec::new();
    let mut cur = dir;
    while !cur.exists() {
        created.push(cur.to_path_buf());
        match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => cur = p,
            _ => break,
        }
    }
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    for path in &created {
        if let Err(err) = sync_parent_dir(path) {
            for undo in &created {
                let _ = std::fs::remove_dir(undo);
            }
            return Err(err.into());
        }
    }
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
    use super::{Command, Policy, Request, parse, session_named};

    #[test]
    fn a_session_is_named_by_a_unique_beginning_of_its_fingerprint() {
        let home = tempfile::tempdir().unwrap();
        for fp in ["ab12000000000000", "ab34000000000000"] {
            std::fs::create_dir_all(home.path().join("sessions").join(fp)).unwrap();
        }
        let named = |name: &str| session_named(home.path(), name.into());
        assert_eq!(named("ab34").unwrap(), "ab34000000000000");
        assert_eq!(named("ab12000000000000").unwrap(), "ab12000000000000");
        assert!(named("cd").unwrap_err().to_string().contains("no session"));
        let several = named("ab").unwrap_err().to_string();
        assert!(several.contains("ab12000000000000") && several.contains("ab34000000000000"), "{several}");
        assert!(named("../x").is_err());
    }

    #[test]
    fn admins_and_admitted_list_or_add_or_remove_keys() {
        use super::Action;
        let Command::Request(Request::Admins { action: None, keys, .. }) = parse(["letmeknow", "admins"]).unwrap().command else { panic!("not admins") };
        assert!(keys.is_empty());
        let Command::Request(Request::Admitted { group, action, keys }) = parse(["letmeknow", "admitted", "add", "ab12", "cd", "--group", "-G"]).unwrap().command else { panic!("not admitted") };
        assert_eq!((group.as_deref(), action, keys), (Some("-G"), Some(Action::Add), vec!["ab12".to_owned(), "cd".to_owned()]));
        assert!(parse(["letmeknow", "admins", "remove"]).is_err(), "a change names keys");
        assert!(parse(["letmeknow", "admins", "ab12"]).is_err(), "keys come with a change");
    }

    #[test]
    fn a_value_may_start_with_a_hyphen() {
        let cli = parse(["letmeknow", "send", "--to", "-Ia", "- an item", "--urgent"]).unwrap();
        let Command::Request(Request::Send { to, text, urgent, .. }) = cli.command else { panic!("not a send") };
        assert_eq!((to, text.as_str(), urgent), (vec!["-Ia".to_owned()], "- an item", true));
        assert!(matches!(parse(["letmeknow", "send", "--reply-to", "-Ia", "ok"]).unwrap().command, Command::Request(Request::Send { reply_to: Some(id), .. }) if id == "-Ia"));
        assert_eq!(parse(["letmeknow", "send", "--help"]).err().unwrap().kind(), clap::error::ErrorKind::DisplayHelp);
    }

    #[test]
    fn remove_takes_several_members_and_flags_after_them() {
        let Command::Request(Request::Remove { group, members, device: None }) = parse(["letmeknow", "remove", "ab", "cd", "--group", "-G"]).unwrap().command else { panic!("not a remove") };
        assert_eq!((group.as_deref(), members), (Some("-G"), vec!["ab".to_owned(), "cd".to_owned()]));
        assert!(parse(["letmeknow", "remove"]).is_err());
    }

    #[test]
    fn remove_takes_a_device_or_members() {
        let Command::Request(Request::Remove { device, members, .. }) = parse(["letmeknow", "remove", "--device", "ab12"]).unwrap().command else { panic!("not a remove") };
        assert_eq!((device.as_deref(), members), (Some("ab12"), vec![]));
        assert!(parse(["letmeknow", "remove", "cd", "--device", "ab12"]).is_err(), "not both");
    }

    #[test]
    fn the_membership_is_a_domain() {
        let Command::Listen { membership, .. } = parse(["letmeknow", "listen"]).unwrap().command else { panic!("not listen") };
        assert_eq!(membership, "relay.letmeknow.dev");
    }

    #[test]
    fn a_service_keeps_logs_for_a_week_to_25_days() {
        let retention = |days: &[&str]| parse([&["letmeknow", "serve", "--domain", "relay.example", "--state", "s"], days].concat()).map(|cli| match cli.command {
            Command::Serve(serve) => serve.retention,
            _ => panic!("not serve"),
        });
        assert_eq!(retention(&[]).unwrap(), 7);
        assert_eq!(retention(&["--retention", "25"]).unwrap(), 25);
        assert!(retention(&["--retention", "6"]).is_err() && retention(&["--retention", "26"]).is_err());
    }

    #[test]
    fn a_service_has_the_default_limits_unless_flags_set_them() {
        let policy = |flags: &[&str]| match parse([&["letmeknow", "serve", "--domain", "relay.example", "--state", "s"], flags].concat()).unwrap().command {
            Command::Serve(serve) => serve.policy(),
            _ => panic!("not serve"),
        };
        assert_eq!(format!("{:?}", policy(&[])), format!("{:?}", Policy::default()));
        let set = policy(&["--append-mib-per-day", "1", "--new-logs-per-day", "50000", "--sources", "10"]);
        assert_eq!((set.append_bytes_per_day, set.new_logs_per_day, set.sources), (1 << 20, 50_000, 10));
    }

    #[test]
    fn serve_dual_plane_and_carrier_flags_parse_correctly() {
        let parse_serve = |flags: &[&str]| {
            parse([&["letmeknow", "serve", "--domain", "relay.example", "--state", "s"], flags].concat()).map(|cli| match cli.command {
                Command::Serve(serve) => serve,
                _ => panic!("not serve"),
            })
        };

        let def = parse_serve(&[]).unwrap();
        assert!(def.membership && def.carrier);
        assert_eq!(def.max_connections, lmk_serve::MAX_CONNECTIONS_DEFAULT);
        assert_eq!(def.max_connections_per_ip, lmk_serve::MAX_CONNECTIONS_PER_IP_DEFAULT);
        let cp = def.carrier_policy();
        assert_eq!(cp.disk, 16_384 << 20);
        assert_eq!(cp.ttl, std::time::Duration::from_secs(168 * 3600));
        assert!(!cp.ram_only);
        assert_eq!(cp.bytes_at_once, 64 << 20);
        assert_eq!(cp.bytes_at_once_in_all, 512 << 20);
        assert_eq!(cp.watches_total, 16_384);
        assert_eq!(cp.put_bytes_per_day, 2_048 << 20);
        assert_eq!(cp.sources, def.sources);

        let carrier_only = parse_serve(&["--membership=false", "--carrier=true"]).unwrap();
        assert!(!carrier_only.membership && carrier_only.carrier);

        let membership_only = parse_serve(&["--membership", "--carrier=false"]).unwrap();
        assert!(membership_only.membership && !membership_only.carrier);

        let bare_both = parse_serve(&["--membership", "--carrier"]).unwrap();
        assert!(bare_both.membership && bare_both.carrier);

        let neither = parse_serve(&["--membership=false", "--carrier=false"]).unwrap();
        assert!(!neither.membership && !neither.carrier);

        let ram = parse_serve(&["--sf-ram-only"]).unwrap();
        assert_eq!(ram.carrier_policy().disk, 512 << 20);
        assert!(ram.carrier_policy().ram_only);

        let custom = parse_serve(&[
            "--carrier-state", "/var/lib/lmk-sf",
            "--sources", "32768",
            "--max-connections", "1024",
            "--max-connections-per-ip", "16",
            "--sf-disk", "4096",
            "--sf-min-free", "512",
            "--sf-ttl-hours", "24",
            "--sf-mib-at-once", "32",
            "--sf-mib-at-once-in-all", "128",
            "--sf-watches-total", "2048",
            "--sf-put-mib-per-day", "1024",
            "--advertise-carrier", "https://sf1.example.com",
        ])
        .unwrap();
        let cp = custom.carrier_policy();
        assert_eq!(cp.state.as_deref(), Some(std::path::Path::new("/var/lib/lmk-sf")));
        assert_eq!(cp.sources, 32_768);
        assert_eq!(custom.policy().sources, 32_768);
        assert_eq!(custom.max_connections, 1_024);
        assert_eq!(custom.max_connections_per_ip, 16);
        assert_eq!(cp.disk, 4_096 << 20);
        assert_eq!(cp.min_free, Some(512 << 20));
        assert_eq!(cp.ttl, std::time::Duration::from_secs(24 * 3600));
        assert_eq!(cp.bytes_at_once, 32 << 20);
        assert_eq!(cp.bytes_at_once_in_all, 128 << 20);
        assert_eq!(cp.watches_total, 2_048);
        assert_eq!(cp.put_bytes_per_day, 1_024 << 20);
        assert_eq!(custom.advertise_carrier.as_deref(), Some("https://sf1.example.com"));

        assert!(parse_serve(&["--sf-ttl-hours", "0"]).is_err());
        assert!(parse_serve(&["--sf-ttl-hours", "721"]).is_err());
        assert!(parse_serve(&["--advertise-carrier", "http://bad.example.com"]).is_err());
        assert!(parse_serve(&[
            "--advertise-carrier", "https://sf1.example.com",
            "--advertise-carrier", "https://sf2.example.com",
        ]).is_err());
        assert!(parse_serve(&["--qad-port", "7842"]).is_err());
    }

    #[test]
    fn listen_proxy_and_invite_carrier_flags_parse() {
        let cli = parse(["letmeknow", "--proxy", "socks5h://127.0.0.1:9050", "listen", "--allow-private"]).unwrap();
        assert_eq!(cli.proxy.as_deref(), Some("socks5h://127.0.0.1:9050"));
        assert!(matches!(cli.command, Command::Listen { allow_private: true, .. }));

        let inv = parse(["letmeknow", "invite", "--carry", "3", "--carrier", "https://sf.example.com"]).unwrap();
        let Command::Request(Request::Invite { carry, carrier, .. }) = inv.command else { panic!("not invite") };
        assert_eq!(carry, 3);
        assert_eq!(carrier.as_deref(), Some("https://sf.example.com"));

        assert!(parse(["letmeknow", "invite", "--carry", "0"]).is_err());
        assert!(parse(["letmeknow", "invite", "--carry", "8"]).is_err());
        assert!(parse(["letmeknow", "invite", "--group", "g", "--carrier", "https://sf.example.com"]).is_err());
        assert!(parse([
            "letmeknow", "invite",
            "--carrier", "https://sf1.example.com",
            "--carrier", "https://sf2.example.com",
        ]).is_err());
        assert!(parse(["letmeknow", "subgroup", "ab"]).is_err());
        assert!(parse(["letmeknow", "dm", "--to", "ab", "hi"]).is_err());
    }

    #[test]
    fn carrier_subcommand_parses_inspect_directory_and_url() {
        let Command::Request(Request::Carrier { group: None, target: None }) = parse(["letmeknow", "carrier"]).unwrap().command else {
            panic!("not carrier");
        };
        let Command::Request(Request::Carrier { group, target }) =
            parse(["letmeknow", "carrier", "--group", "-G", "directory"]).unwrap().command
        else {
            panic!("not carrier");
        };
        assert_eq!((group.as_deref(), target.as_deref()), (Some("-G"), Some("directory")));
        let Command::Request(Request::Carrier { group, target }) =
            parse(["letmeknow", "carrier", "https://sf2.example.com", "--group", "-G"]).unwrap().command
        else {
            panic!("not carrier");
        };
        assert_eq!((group.as_deref(), target.as_deref()), (Some("-G"), Some("https://sf2.example.com")));
        assert!(parse(["letmeknow", "carrier", "http://bad.example.com"]).is_err());
        assert!(parse(["letmeknow", "carrier", "not-a-carrier"]).is_err());
        assert_eq!(
            super::home_dir(None).unwrap().file_name().unwrap().to_str().unwrap(),
            "letmeknow-v17"
        );
    }

    #[tokio::test]
    async fn dot_prefixed_session_names_are_rejected_and_internal_dirs_skipped() {
        use super::{running, session_dir};

        let home = tempfile::tempdir().unwrap();
        let sessions = home.path().join("sessions");
        for name in ["ab12000000000000", ".gone-ab12000000000000", ".new-deadbeef"] {
            std::fs::create_dir_all(sessions.join(name)).unwrap();
        }

        // session_dir rejects empty and dot-prefixed names (including "." and "..").
        for bad in ["", ".", "..", ".gone-ab12", ".new-1234", ".hidden", "../x"] {
            assert!(session_dir(home.path(), bad).is_err(), "expected rejection for {bad:?}");
            assert!(session_named(home.path(), bad.into()).is_err(), "expected session_named rejection for {bad:?}");
        }
        // Valid names (including internal dots) still work.
        assert!(session_dir(home.path(), "a.b_c-1").is_ok());
        assert_eq!(session_named(home.path(), "ab12".into()).unwrap(), "ab12000000000000");

        // running() skips dot-prefixed internal directories even if they hold an endpoint + locked session.lock.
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
        use super::{
            CHANNEL_READ_TIMEOUT, MAX_CHANNEL_CONNECTIONS, connect, exchange,
            open_channel_with_limits,
        };
        use tokio::io::AsyncReadExt;

        assert_eq!(MAX_CHANNEL_CONNECTIONS, 32);
        assert_eq!(CHANNEL_READ_TIMEOUT, std::time::Duration::from_secs(5));

        let home = tempfile::tempdir().unwrap();
        let held = std::fs::File::create(home.path().join("session.lock")).unwrap();
        held.try_lock().unwrap();
        let endpoint = home.path().join("endpoint");
        let (inbound, mut requests) = tokio::sync::mpsc::unbounded_channel();

        // 1. Stalled unauthenticated client is dropped after read_timeout.
        let channel = open_channel_with_limits(
            &endpoint,
            inbound.clone(),
            2,
            std::time::Duration::from_millis(120),
        )
        .await
        .unwrap();
        let (mut stalled, _token) = connect(&endpoint).await.unwrap();
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), stalled.read(&mut buf))
            .await
            .expect("stalled connection should time out promptly")
            .unwrap();
        assert_eq!(n, 0, "stalled client should receive EOF on read timeout");
        drop(stalled);

        // 2. Semaphore caps concurrent handlers; 3rd request waits until a slot frees up.
        let (c1, _) = connect(&endpoint).await.unwrap();
        let (mut c2, _) = connect(&endpoint).await.unwrap();
        // Give the accept loop a moment to accept both stalled clients and exhaust the 2 permits.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let c3 = connect(&endpoint).await.unwrap();
        let call_task = tokio::spawn(exchange(c3, Request::Groups { group: None }));
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert!(requests.try_recv().is_err(), "3rd connection must wait while semaphore permits are full");
        // Releasing c1 frees a permit so c3 is accepted and dispatched immediately.
        drop(c1);
        let req = tokio::time::timeout(std::time::Duration::from_secs(2), requests.recv())
            .await
            .expect("3rd request should be dispatched after permit release")
            .unwrap();
        let crate::session::Inbound::Request(Request::Groups { .. }, reply) = req else {
            panic!("expected groups request");
        };
        reply.send(serde_json::json!({})).unwrap();
        assert_eq!(call_task.await.unwrap().unwrap(), serde_json::json!({}));
        let _ = c2.read(&mut buf).await;

        // 3. Aborting the channel closes the listener so new connections are refused.
        let ep: super::Endpoint = serde_json::from_slice(&std::fs::read(&endpoint).unwrap()).unwrap();
        channel.abort();
        tokio::task::yield_now().await;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while tokio::net::TcpStream::connect(("127.0.0.1", ep.port)).await.is_ok() {
            assert!(std::time::Instant::now() < deadline, "aborted channel port should stop listening");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    #[test]
    fn private_file_writes_atomically_and_overwrites_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("attachment.bin");

        super::private_file(&target, b"first version").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"first version");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o600);
        }

        // Overwrite existing target cleanly and verify no temp `.new-*` files remain.
        super::private_file(&target, b"second longer atomic replacement").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"second longer atomic replacement");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let entries: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["attachment.bin"]);
    }

    #[test]
    fn serve_sf_source_mib_flag_wires_to_carrier_policy() {
        use clap::Parser;

        // 1. Omitted -> None -> default `disk / 16` (`16 GiB / 16 = 1 GiB`).
        let cli = super::Cli::try_parse_from(["letmeknow", "serve", "--domain", "example.com", "--state", "/tmp/st"]).unwrap();
        let super::Command::Serve(serve) = cli.command else { panic!("expected serve") };
        assert_eq!(serve.sf_source_mib, None);
        let pol = serve.carrier_policy();
        assert_eq!(pol.max_source_bytes, None);
        assert_eq!(pol.resolved_max_source_bytes(), Some(pol.disk / 16));

        // 2. Explicit `0` -> `Some(0)` -> disabled (`resolved_max_source_bytes() == None`).
        let cli = super::Cli::try_parse_from([
            "letmeknow", "serve", "--domain", "example.com", "--state", "/tmp/st", "--sf-source-mib", "0",
        ])
        .unwrap();
        let super::Command::Serve(serve) = cli.command else { panic!("expected serve") };
        assert_eq!(serve.sf_source_mib, Some(0));
        let pol = serve.carrier_policy();
        assert_eq!(pol.max_source_bytes, Some(0));
        assert_eq!(pol.resolved_max_source_bytes(), None);

        // 3. Explicit positive MiB (`256`) -> `Some(256 MiB)`.
        let cli = super::Cli::try_parse_from([
            "letmeknow", "serve", "--domain", "example.com", "--state", "/tmp/st", "--sf-source-mib", "256",
        ])
        .unwrap();
        let super::Command::Serve(serve) = cli.command else { panic!("expected serve") };
        assert_eq!(serve.sf_source_mib, Some(256));
        let pol = serve.carrier_policy();
        assert_eq!(pol.max_source_bytes, Some(256 << 20));
        assert_eq!(pol.resolved_max_source_bytes(), Some(256 << 20));
    }

    /// Round 5 Astra Med #8: On Unix, `private_file` must propagate `sync_parent_dir` open/fsync errors rather than
    /// discarding them, so `keep_leave` only succeeds (allowing `ack_notification`) when the rename is durably synced.
    #[cfg(unix)]
    #[test]
    fn r5_astra_m8_private_file_propagates_parent_dir_sync_error() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("wx_only");
        std::fs::create_dir(&sub).unwrap();
        // Write+execute without read (`0o300`): `create_new` + `rename` succeed, while `File::open(parent)` fails
        // with `PermissionDenied` for non-root users.
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o300)).unwrap();
        let parent_open_fails = std::fs::File::open(&sub).is_err();
        let target = sub.join("leave.json");
        let res = super::private_file(&target, b"{\"sig\":\"ok\"}");
        // Restore `0o700` before asserting so tempdir cleanup always succeeds.
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();
        if parent_open_fails {
            assert!(
                res.is_err(),
                "Astra R5 Med #8: private_file must propagate parent-dir open/sync_all errors on Unix"
            );
        }
    }

    /// Round 6 Astra M6: On Unix, creating a new directory (such as `<home>/leaves` for the first signed Leave) via
    /// `private_dir` MUST also fsync the newly created directory's parent (`<home>`) and propagate sync errors so the
    /// directory entry itself is durable before `keep_leave` / `ack_notification` succeeds.
    #[cfg(unix)]
    #[test]
    fn r6_astra_m6_private_dir_syncs_parent_of_created_dir() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("wx_home");
        std::fs::create_dir(&home).unwrap();
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o300)).unwrap();
        let parent_open_fails = std::fs::File::open(&home).is_err();
        let leaves = home.join("leaves");
        let res = super::private_dir(&leaves);
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
        if parent_open_fails {
            assert!(
                res.is_err(),
                "Astra R6 M6: private_dir must fsync newly created directory's parent and propagate sync errors on Unix"
            );
            assert!(
                !leaves.exists(),
                "empty newly created directory should be rolled back on parent sync failure so retry re-syncs it"
            );
        }
        // With normal `0o700` permissions, `private_dir` succeeds cleanly.
        super::private_dir(&leaves).unwrap();
        assert!(leaves.is_dir());
    }
}
