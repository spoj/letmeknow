//! One device process per home. The first listener drives the node, and any surviving
//! listener can take over the device lock. Listener leases outlive a change of driver.
use crate::{Network, cli, lock::SessionLock, session::Config};
use anyhow::{Result, ensure, Context};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::oneshot;

pub use lmk_proto::peer::route_id as valid;

pub fn split(address: &str) -> Result<(&str, &str)> {
    match address.split_once('/') {
        None => Ok((address, "")),
        Some((member, route)) => {
            ensure!(!member.is_empty() && valid(route), "invalid terminal address {address}");
            Ok((member, route))
        }
    }
}

pub fn address(member: &str, route: &str) -> String {
    if route.is_empty() { member.to_owned() } else { format!("{member}/{route}") }
}

/// The lock belongs to the terminal, independently of the device process. An ephemeral
/// address can never be requested again, including after an unclean exit.
struct Lease {
    id: String,
    path: PathBuf,
    lock: Option<SessionLock>,
    keep: bool,
}

impl Lease {
    fn open(dir: &Path, resume: Option<&str>, keep: bool) -> Result<Self> {
        let root = dir.join("routes");
        cli::private_dir(&root)?;
        let id = resume.map(str::to_owned).unwrap_or_else(|| hex::encode(lmk_core::random::<8>()));
        ensure!(valid(&id), "invalid route");
        let path = root.join(&id);
        if resume.is_some() {
            ensure!(path.join("keep").is_file(), "unknown or expired route {id}");
        } else {
            std::fs::create_dir(&path)?;
        }
        let lock = SessionLock::try_acquire(&path)?;
        if keep && resume.is_none() {
            cli::private_file(&path.join("keep"), b"")?;
        }
        Ok(Self { id, path, lock: Some(lock), keep: keep || resume.is_some() })
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if !self.keep && let Some(lock) = self.lock.take() {
            let _ = lock.remove_dir(&self.path);
        }
    }
}

/// Allocate a parked, resumable inbox without starting another node.
pub fn reserve(dir: &Path) -> Result<String> {
    Ok(Lease::open(dir, None, true)?.id.clone())
}

pub(crate) fn live(dir: &Path, route: &str) -> bool {
    valid(route) && crate::lock::locked(&dir.join("routes").join(route))
}

/// A parked inbox still accepts direct deliveries. An abandoned ephemeral directory does not.
pub(crate) fn addressable(dir: &Path, route: &str) -> Result<bool> {
    Ok(valid(route) && (live(dir, route) || dir.join("routes").join(route).join("keep").try_exists()?))
}

pub(crate) fn routes(dir: &Path) -> Result<Vec<(String, bool, bool)>> {
    let mut result = Vec::new();
    let root = dir.join("routes");
    if root.try_exists()? {
        for entry in std::fs::read_dir(root)? {
            let entry = entry?;
            let id = entry.file_name().to_string_lossy().into_owned();
            if !valid(&id) { continue; }
            let active = live(dir, &id);
            let keep = entry.path().join("keep").try_exists()?;
            if active || keep { result.push((id, active, keep)); }
        }
    }
    Ok(result)
}

pub async fn listen(
    home: &Path, config: Config, network: Network, resume: Option<&str>, keep: bool,
    mut print: impl FnMut(String) -> std::io::Result<()>,
) -> Result<()> {
    let dir = &config.dir;
    let fp = dir.file_name().and_then(|s| s.to_str()).context("missing device directory")?;
    let lease = match resume {
        Some("") => None,
        name => Some(Lease::open(dir, name, keep)?),
    };
    let id = lease.as_ref().map_or("", |r| &r.id);
    let shutdown = crate::shutdown();
    tokio::pin!(shutdown);
    let mut ready = false;
    // The driver sends only one unacknowledged line at a time. If it dies after
    // stdout succeeds but before Printed commits, acknowledge the replay silently.
    let mut last_message: Option<[u8; 32]> = None;
    loop {
        // Election happens before publishing the endpoint. Never send to a stale endpoint
        // while the new driver is opening its database.
        let lock = SessionLock::try_acquire_if_unlocked(dir)?;
        let read = async {
            let mut retries = 0;
            loop {
                match cli::connect(&dir.join("endpoint")).await {
                    Ok(channel) => {
                        let mut reconnecting = ready;
                        let mut output = |line: String| {
                            let item: serde_json::Value = serde_json::from_str(&line)?;
                            if item["type"] == "ready" {
                                if ready { return Ok(()); }
                                ready = true;
                                return print(line);
                            }
                            let digest = (item["type"] == "message").then(|| Sha256::digest(line.as_bytes()).into());
                            let replay = reconnecting && digest.is_some() && digest == last_message;
                            reconnecting = false;
                            if !replay { print(line)?; }
                            last_message = digest;
                            Ok(())
                        };
                        return cli::read_once(channel, id, Some(&config), &mut output).await;
                    }
                    Err(_) if !crate::lock::locked(dir) => return Ok(true),
                    Err(e) if retries > 600 => return Err(e).context("device listener did not become ready"),
                    Err(_) => { retries += 1; tokio::time::sleep(Duration::from_millis(50)).await; }
                }
            }
        };
        if let Some(held) = lock {
            let (stop, stopped) = oneshot::channel();
            let (started, wait) = oneshot::channel();
            let mut started = Some(started);
            let driver = crate::listen_locked(config.clone(), home, network.clone(), move |_| {
                if let Some(started) = started.take() { let _ = started.send(()); }
                Ok(())
            }, async { let _ = stopped.await; }, held);
            tokio::pin!(driver);
            let outcome = tokio::select! {
                result = &mut driver => return result,
                _ = &mut shutdown => Ok(false),
                result = async { wait.await?; read.await } => result,
            };
            let _ = stop.send(());
            driver.await?;
            ensure!(!outcome?, "lost connection to own device {fp}");
            return Ok(());
        }
        tokio::select! {
            _ = &mut shutdown => return Ok(()),
            result = read => if !result? { return Ok(()); },
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Inside the encrypted application payload. The sender's member key always comes
/// from MLS. A route is a return address, never an authorization credential.
#[derive(serde::Serialize, serde::Deserialize, Default)]
pub(crate) struct Header {
    pub v: u8,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub src: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dst: Vec<(lmk_proto::Bytes, String)>,
}

impl Header {
    pub fn read(message: &lmk_node::Message) -> Self {
        let Some(value) = message.payload.get("route") else { return Self::default() };
        let Ok(mut header) = <Self as serde::Deserialize>::deserialize(value) else { return Self::default() };
        if header.v != 1 || (!header.src.is_empty() && !valid(&header.src)) { return Self::default(); }
        header.dst.retain(|(key, route)| key.0.len() == 32 && valid(route));
        header
    }
}

#[cfg(test)]
#[test]
fn direct_lookup_matches_enumeration_across_lease_changes() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let parked = reserve(dir).unwrap();
    let mut ephemeral = Lease::open(dir, None, false).unwrap();
    let check = |route: &str| {
        let listed = routes(dir).unwrap().iter().any(|(id, _, _)| id == route);
        assert_eq!(addressable(dir, route).unwrap(), listed);
    };
    check(&parked);
    check(&ephemeral.id);
    drop(ephemeral.lock.take()); // The directory outlives a killed process.
    check(&ephemeral.id);
    check("0000000000000000");
    std::fs::write(dir.join("keep"), b"").unwrap();
    check("..");
}
