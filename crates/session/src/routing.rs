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
        Ok(Self { id, path, lock: Some(lock) })
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        // Re-check the `keep` marker at exit so retiring a live kept route removes it on close.
        if !self.path.join("keep").exists() && let Some(lock) = self.lock.take() {
            let _ = lock.remove_dir(&self.path);
        }
    }
}

/// Allocate a parked, resumable inbox without starting another node.
pub fn reserve(dir: &Path) -> Result<String> {
    Ok(Lease::open(dir, None, true)?.id.clone())
}

#[derive(Debug, PartialEq, Eq)]
pub struct RetireOutcome {
    pub retired: bool,
    pub active: bool,
}

/// Retire a kept terminal address. Removes its `keep` marker immediately and deletes its
/// directory once unlocked (or immediately if already parked). Idempotent if already gone.
pub fn retire(dir: &Path, route: &str) -> Result<RetireOutcome> {
    ensure!(valid(route), "invalid route {route}");
    let path = dir.join("routes").join(route);
    if !path.try_exists()? {
        return Ok(RetireOutcome { retired: false, active: false });
    }
    match std::fs::remove_file(path.join("keep")) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    match SessionLock::try_acquire_if_unlocked(&path)? {
        Some(lock) => {
            lock.remove_dir(&path)?;
            Ok(RetireOutcome { retired: true, active: false })
        }
        None => Ok(RetireOutcome { retired: true, active: true }),
    }
}

/// Remove unlocked non-`keep` route directories left behind by killed or crashed terminals.
pub(crate) fn prune_abandoned(dir: &Path) -> Result<()> {
    let root = dir.join("routes");
    if !root.try_exists()? {
        return Ok(());
    }
    let now = std::time::SystemTime::now();
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        let id = entry.file_name().to_string_lossy().into_owned();
        if !valid(&id) { continue; }
        let path = entry.path();
        if path.join("keep").try_exists()? { continue; }
        // Only reap dirs that either already initialized `session.lock` or are older than 60s,
        // avoiding any race with a concurrent `Lease::open` between `create_dir` and `try_acquire`.
        let stale = path.join("session.lock").try_exists()?
            || entry.metadata().ok().and_then(|m| m.modified().ok()).and_then(|m| now.duration_since(m).ok()).is_some_and(|age| age >= Duration::from_secs(60));
        if !stale { continue; }
        if let Some(lock) = SessionLock::try_acquire_if_unlocked(&path)? {
            if !path.join("keep").try_exists()? {
                let _ = lock.remove_dir(&path);
            }
        }
    }
    Ok(())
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

/// Run a detached bare-device service without attaching a reader. If another terminal
/// currently drives the device, verify compatibility, emit `ready` once, and take over
/// the driver lock as soon as that terminal exits.
pub async fn listen_detached(
    home: &Path, config: Config, network: Network,
    mut print: impl FnMut(String) -> std::io::Result<()>,
) -> Result<()> {
    let dir = &config.dir;
    let shutdown = crate::shutdown();
    tokio::pin!(shutdown);
    let mut printed = false;
    loop {
        if let Some(held) = SessionLock::try_acquire_if_unlocked(dir)? {
            let driver_print = |line: String| {
                if printed { return Ok(()); }
                printed = true;
                print(line)
            };
            return crate::listen_locked(config, home, network, driver_print, shutdown, held).await;
        }
        let mut retries = 0;
        let ready_line = loop {
            match cli::connect(&dir.join("endpoint")).await {
                Ok(channel) => match cli::probe(channel, &config).await? {
                    Some(line) => break Some(line),
                    None => break None,
                },
                Err(_) if !crate::lock::locked(dir) => break None,
                Err(e) if retries > 600 => return Err(e).context("device listener did not become ready"),
                Err(_) => {
                    retries += 1;
                    tokio::select! {
                        _ = &mut shutdown => return Ok(()),
                        _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                    }
                }
            }
        };
        let Some(ready_line) = ready_line else {
            tokio::select! {
                _ = &mut shutdown => return Ok(()),
                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
            continue;
        };
        if !printed {
            printed = true;
            if print(ready_line).is_err() {
                return Ok(());
            }
        }
        while crate::lock::locked(dir) {
            tokio::select! {
                _ = &mut shutdown => return Ok(()),
                _ = tokio::time::sleep(Duration::from_millis(200)) => {}
            }
        }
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

#[cfg(test)]
#[test]
fn retire_and_prune_abandoned_clean_up_route_directories() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();

    // 1. Parked kept route is deleted immediately on retire and idempotent on repeat.
    let parked = reserve(dir).unwrap();
    assert!(addressable(dir, &parked).unwrap());
    assert_eq!(retire(dir, &parked).unwrap(), RetireOutcome { retired: true, active: false });
    assert!(!dir.join("routes").join(&parked).exists());
    assert!(!addressable(dir, &parked).unwrap());
    assert_eq!(retire(dir, &parked).unwrap(), RetireOutcome { retired: false, active: false });

    // 2. Retiring a live kept route drops `keep` and deletes the directory when the lease exits.
    let live_kept = Lease::open(dir, None, true).unwrap();
    let live_id = live_kept.id.clone();
    assert_eq!(retire(dir, &live_id).unwrap(), RetireOutcome { retired: true, active: true });
    assert!(!dir.join("routes").join(&live_id).join("keep").exists());
    assert!(live(dir, &live_id));
    drop(live_kept);
    assert!(!dir.join("routes").join(&live_id).exists());

    // 3. `prune_abandoned` reaps crash-abandoned ephemeral dirs while keeping live and kept routes.
    let kept2 = reserve(dir).unwrap();
    let live_eph = Lease::open(dir, None, false).unwrap();
    let mut crashed = Lease::open(dir, None, false).unwrap();
    let crashed_id = crashed.id.clone();
    drop(crashed.lock.take()); // Simulate SIGKILL leaving directory + lock file behind.
    assert!(dir.join("routes").join(&crashed_id).exists());
    prune_abandoned(dir).unwrap();
    assert!(!dir.join("routes").join(&crashed_id).exists(), "abandoned ephemeral dir pruned");
    assert!(dir.join("routes").join(&kept2).exists(), "kept dir preserved");
    assert!(dir.join("routes").join(&live_eph.id).exists(), "live ephemeral dir preserved");
}
