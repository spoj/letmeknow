//! Membership-service `Directory` single-carrier URL resolution, SQLite persistence (`node/dir_carrier/<domain>`),
//! and periodic refresh for `Carrier::Directory` groups.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};
use lmk_proto::carrier::check_carrier_url;
use lmk_proto::clock::corrected;
use lmk_proto::directory;
use lmk_proto::group::{Carrier, Service};
use serde::{Deserialize, Serialize};
use tokio::time::timeout;

use crate::carrier::{dir_carrier_key, dir_carrier_prefix};
use crate::{Inner, State, Work, put};

/// Outer safety timeout for directory resolution (strictly above `PROXIED_TIMEOUT = 15 s`).
const DIRECTORY_RESOLVE_TIMEOUT: Duration = Duration::from_secs(30);

/// Persisted verified carrier URL and freshness timestamp for one membership domain (`node/dir_carrier/<domain>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DirCarrier {
    pub url: String,
    pub verified_at: u64,
    /// True iff this entry was freshly resolved over the network in the current process (false for pre-restart cache).
    #[serde(skip)]
    pub verified_in_process: bool,
}

impl State {
    /// Synchronously loads persisted verified `node/dir_carrier/<domain>` entries during `State::open()`.
    /// Accepts both `{ url, verified_at }` JSON and legacy plain-string URL entries (treated as `verified_at = 0`).
    pub(crate) fn load_dir_carriers(&mut self) -> Result<()> {
        self.dir_carriers.clear();
        let prefix = dir_carrier_prefix();
        for (raw_key, value) in self.provider.list_prefix(prefix)? {
            let Some(rest) = raw_key.strip_prefix(prefix) else { continue };
            let Ok(domain) = std::str::from_utf8(rest) else { continue };
            if directory::check_domain(domain).is_err() {
                continue;
            }
            let parsed = if let Ok(mut dc) = serde_json::from_slice::<DirCarrier>(&value) {
                dc.verified_in_process = false;
                Some(dc)
            } else if let Ok(url) = serde_json::from_slice::<String>(&value) {
                Some(DirCarrier { url, verified_at: 0, verified_in_process: false })
            } else {
                None
            };
            if let Some(dc) = parsed
                && check_carrier_url(&dc.url).is_ok()
            {
                self.dir_carriers.insert(domain.to_owned(), dc);
            }
        }
        Ok(())
    }
}

impl Inner {
    /// Attempts to resolve the single active carrier URL from `Directory` for `domain` (verifying
    /// `dir.key == expected_key`). Returns `None` on timeout, fetch error, invalid URL, or key mismatch so callers
    /// never overwrite persisted `dir_carriers` on transient outages.
    async fn try_resolve_directory_url(&self, domain: &str, expected_key: &[u8; 32]) -> Option<String> {
        let Ok(dir) = timeout(DIRECTORY_RESOLVE_TIMEOUT, (self.resolve)(domain.to_owned())).await else {
            return None;
        };
        match dir {
            Ok(dir) if dir.key == *expected_key => {
                let url = dir.carrier(domain);
                match check_carrier_url(&url) {
                    Ok(canonical) => Some(canonical),
                    Err(err) => {
                        tracing::warn!("directory for {domain} advertised invalid carrier URL {url:?}: {err:#}");
                        None
                    }
                }
            }
            Ok(_) => {
                tracing::warn!("directory for {domain} returned mismatched service key; ignoring response");
                None
            }
            Err(err) => {
                tracing::debug!("resolving directory for {domain}: {err:#}");
                None
            }
        }
    }

    /// Persists verified `dir_carrier` updates with fresh `verified_at` to `node/dir_carrier/<domain>` and wakes
    /// admin-owned active `Carrier::Directory` groups eligible to adopt the new URL.
    fn apply_resolved_directories(&self, resolved: Vec<(String, String)>) {
        if resolved.is_empty() {
            return;
        }
        let mut st = self.lock();
        let now_corr = corrected().max(1);
        let mut changed = false;
        let mut updated_domains: HashSet<String> = HashSet::new();
        for (domain, url) in resolved {
            let max_ended = st
                .groups
                .values()
                .filter(|g| {
                    g.mls.active()
                        && matches!(g.mls.settings().carrier, Some(Carrier::Directory))
                        && matches!(&g.mls.settings().membership, Service::Serve { domain: d, .. } if *d == domain)
                })
                .map(|g| {
                    g.rec
                        .prev_epoch_ended_at
                        .max(g.rec.retired_carriers.values().copied().max().unwrap_or(0))
                })
                .max()
                .unwrap_or(0);
            let prev = st.dir_carriers.get(&domain);
            let prev_verified = prev.map_or(0, |d| d.verified_at);
            let url_changed = prev.is_none_or(|d| d.url != url || !d.verified_in_process);
            let verified_at = now_corr.max(max_ended.saturating_add(1)).max(prev_verified);
            let entry = DirCarrier { url, verified_at, verified_in_process: true };
            if url_changed || verified_at != prev_verified {
                let _ = put(&st.provider, &dir_carrier_key(&domain), &entry);
            }
            if url_changed {
                changed = true;
            }
            st.dir_carriers.insert(domain.clone(), entry);
            updated_domains.insert(domain);
        }
        let me = st.me().to_vec();
        let gids: Vec<Vec<u8>> = st.groups.keys().cloned().collect();
        for gid in gids {
            let Some(g) = st.groups.get(&gid) else { continue };
            if !g.mls.active() || !g.mls.admin(&me) {
                continue;
            }
            // Only top-level `Carrier::Directory` groups adopt directory changes directly; child subgroups adopt
            // their parent's carrier once the parent applies `carrier_changed`.
            if !matches!(g.mls.settings().carrier, Some(Carrier::Directory)) {
                continue;
            }
            let Service::Serve { domain, .. } = g.mls.settings().membership else { continue };
            if !updated_domains.contains(&domain) {
                continue;
            }
            if st.desired_carrier_for_adoption(&gid).is_ok_and(|u| u != g.mls.carrier()) {
                self.work.send(Work::Duties(gid)).ok();
                changed = true;
            }
        }
        if !changed {
            st.quiet = true;
        }
    }

    /// Resolves and persists the single active carrier URL for `domain` (verifying `dir.key == expected_key`),
    /// falling back to any persisted `dir_carriers` entry or `https://<domain>` if unreachable.
    pub(crate) async fn resolve_directory_url(&self, domain: &str, expected_key: &[u8; 32]) -> String {
        if let Some(url) = self.try_resolve_directory_url(domain, expected_key).await {
            self.apply_resolved_directories(vec![(domain.to_owned(), url.clone())]);
            url
        } else {
            self.read_state()
                .dir_carriers
                .get(domain)
                .map(|d| d.url.clone())
                .unwrap_or_else(|| directory::carrier_url(domain))
        }
    }

    /// Resolves and persists the single active carrier URL for `domain` for explicit `Node::set_carrier(..., Directory)`.
    /// Falls back to an already-persisted `dir_carriers` entry if unreachable, failing clearly if neither is available.
    pub(crate) async fn resolve_directory_url_strict(&self, domain: &str, expected_key: &[u8; 32]) -> Result<String> {
        if let Some(url) = self.try_resolve_directory_url(domain, expected_key).await {
            self.apply_resolved_directories(vec![(domain.to_owned(), url.clone())]);
            return Ok(url);
        }
        if let Some(dc) = self.read_state().dir_carriers.get(domain) {
            return Ok(dc.url.clone());
        }
        bail!("could not resolve directory carrier for {domain}")
    }

    /// Refreshes `Directory` single-carrier URLs for all domains used by active `Carrier::Directory` groups.
    pub(crate) async fn refresh_directories(self: &Arc<Self>) {
        let domains: Vec<(String, [u8; 32])> = {
            let st = self.read_state();
            let mut seen = HashSet::new();
            let mut out = Vec::new();
            for (gid, g) in &st.groups {
                if !g.mls.active() {
                    continue;
                }
                if matches!(st.effective_carrier(gid), Some(Carrier::Directory) | None)
                    && let Service::Serve { domain, key, .. } = g.mls.settings().membership
                    && let Ok(key_arr) = <[u8; 32]>::try_from(key.0.as_slice())
                    && seen.insert(domain.clone())
                {
                    out.push((domain, key_arr));
                }
            }
            out
        };
        if domains.is_empty() {
            return;
        }
        let mut resolved = Vec::with_capacity(domains.len());
        for (domain, key) in domains {
            if let Some(url) = self.try_resolve_directory_url(&domain, &key).await {
                resolved.push((domain, url));
            }
        }
        self.apply_resolved_directories(resolved);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use lmk_core::provider::SqliteProvider;
    use lmk_membership::client::Resolve;
    use lmk_proto::Bytes;
    use lmk_proto::directory::Directory;
    use lmk_proto::group::{Carrier, Settings, Subgroup};

    use crate::test_support::TestNet;
    use crate::{Config, Node};

    #[tokio::test(flavor = "multi_thread")]
    async fn refresh_directories_skips_subgroups_of_mailbox_parent() {
        let net = TestNet::new();
        let resolve_calls = Arc::new(AtomicUsize::new(0));
        let calls = resolve_calls.clone();
        let base_cfg = net.config(1);
        let base_resolve = base_cfg.resolve.clone();
        let resolve: Resolve = Arc::new(move |domain: String| {
            calls.fetch_add(1, Ordering::SeqCst);
            let inner = base_resolve.clone();
            Box::pin(async move {
                let dir: Directory = inner(domain).await?;
                Ok(dir)
            })
        });
        let config = Config { resolve, ..base_cfg };
        let (alice, _events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), config).await.unwrap();

        // Stop background tasks so only explicit calls invoke `resolve`.
        alice.inner.carrier.shutdown();
        let tasks: Vec<_> = alice.inner.tasks.lock().unwrap().drain(..).collect();
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }
        resolve_calls.store(0, Ordering::SeqCst);

        let mailbox_url = format!("https://{}", net.domain);
        let parent_settings = Settings {
            carrier: Some(Carrier::Mailbox { url: mailbox_url.clone(), rest: Default::default() }),
            ..net.settings()
        };
        let parent_gid = alice.create(parent_settings).unwrap();

        let peer_key = Bytes(ed25519_dalek::SigningKey::from_bytes(&[42; 32]).verifying_key().to_bytes().to_vec());
        let mut members = vec![alice.key(), peer_key];
        members.sort();
        let sub_settings = Settings {
            carrier: None,
            subgroup: Some(Subgroup { parent: parent_gid.clone(), members }),
            ..net.settings()
        };
        let sub_gid = alice.create(sub_settings).unwrap();

        assert!(matches!(
            alice.inner.read_state().effective_carrier(&sub_gid.0),
            Some(Carrier::Mailbox { ref url, .. }) if url == &mailbox_url
        ));
        assert_eq!(alice.carrier(&sub_gid.0).unwrap(), mailbox_url);

        alice.inner.refresh_directories().await;
        assert_eq!(
            resolve_calls.load(Ordering::SeqCst),
            0,
            "refresh_directories must not poll /.well-known/letmeknow.json for subgroups of a Carrier::Mailbox parent"
        );

        // Sanity control: a Carrier::Directory group DOES trigger directory resolution.
        let _dir_gid = alice.create(net.settings()).unwrap();
        alice.inner.refresh_directories().await;
        assert!(
            resolve_calls.load(Ordering::SeqCst) >= 1,
            "refresh_directories must still resolve Carrier::Directory groups"
        );

        alice.shutdown().await.unwrap();
    }
}
