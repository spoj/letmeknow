//! Membership-service `Directory.carriers` resolution and periodic refresh for `Carrier::Directory` groups.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use lmk_proto::directory::{self, Directory};
use lmk_proto::group::{Carrier, Service};
use tokio::time::timeout;

use crate::carrier::{CarrierOp, epoch_key, invite_sk_key};
use crate::{Inner, put};

/// Outer safety timeout for directory resolution (strictly above `PROXIED_TIMEOUT = 15 s`).
const DIRECTORY_RESOLVE_TIMEOUT: Duration = Duration::from_secs(30);

impl Inner {
    /// Attempts to resolve `Directory.carriers` for `domain` (verifying `dir.key == expected_key`). Returns `None` on
    /// timeout, fetch error, or key mismatch so callers never overwrite cached `dir_carriers` on transient outages.
    async fn try_resolve_directory_urls(&self, domain: &str, expected_key: &[u8; 32]) -> Option<Vec<String>> {
        let fallback = vec![directory::carrier_url(domain)];
        let Ok(dir) = timeout(DIRECTORY_RESOLVE_TIMEOUT, (self.resolve)(domain.to_owned())).await else {
            return None;
        };
        match dir {
            Ok(Directory { key, carriers }) if key == *expected_key => {
                Some(if carriers.is_empty() { fallback } else { carriers })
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

    /// Merges newly verified `Directory.carriers` into `old_urls`, dropping an unadvertised fallback membership-domain
    /// URL (`https://<domain>`) once verified `Directory.carriers` resolves without it, while preserving unioned
    /// external URLs (up to `MAX_CARRIER_URLS`) for smooth carrier cutover.
    fn merge_directory_carrier_urls(domain: &str, new_urls: &[String], old_urls: &[String]) -> Vec<String> {
        let fallback = directory::carrier_url(domain);
        let mut merged = new_urls.to_vec();
        for old_url in old_urls {
            if merged.len() >= lmk_proto::carrier::MAX_CARRIER_URLS {
                break;
            }
            if *old_url == fallback && !new_urls.iter().any(|u| u == &fallback) {
                continue;
            }
            if !merged.contains(old_url) {
                merged.push(old_url.clone());
            }
        }
        merged
    }

    /// Applies verified `Directory.carriers` updates to `st.dir_carriers`, active `Carrier::Directory` groups'
    /// current-epoch snapshots, and active `st.invite_sks`.
    fn apply_resolved_directories(&self, resolved: Vec<(String, Vec<String>)>) {
        if resolved.is_empty() {
            return;
        }
        let mut st = self.lock();
        let mut changed = false;
        let mut updated_domains: HashSet<String> = HashSet::new();
        for (domain, urls) in resolved {
            if st.dir_carriers.get(&domain) != Some(&urls) {
                st.dir_carriers.insert(domain.clone(), urls);
                changed = true;
            }
            updated_domains.insert(domain);
        }
        let mut subs_changed = false;
        let gids: Vec<Vec<u8>> = st.groups.keys().cloned().collect();
        for gid in gids {
            let Some(g) = st.groups.get(&gid) else { continue };
            if !g.mls.active() {
                continue;
            }
            if !matches!(st.effective_carrier(&gid), Some(Carrier::Directory) | None) {
                continue;
            }
            let Service::Serve { domain, .. } = g.mls.settings().membership else { continue };
            if !updated_domains.contains(&domain) {
                continue;
            }
            let new_urls = st.resolve_group_carrier_urls(&gid);
            let cur_ep = g.mls.epoch();
            if let Some(ec) = st.groups.get_mut(&gid).and_then(|g| g.epochs.get_mut(&cur_ep)) {
                let merged = Self::merge_directory_carrier_urls(&domain, &new_urls, &ec.carrier_urls);
                if ec.carrier_urls != merged {
                    ec.carrier_urls = merged;
                    let saved = ec.to_saved();
                    let _ = put(&st.provider, &epoch_key(&gid, cur_ep), &saved);
                    subs_changed = true;
                }
            }
            // Update active `st.invite_sks` for this group too so fresh split-host invites watch real carriers.
            let sk_keys: Vec<[u8; 32]> = st
                .invite_sks
                .keys()
                .filter(|(g_id, _)| g_id.as_slice() == gid.as_slice())
                .map(|(_, h)| *h)
                .collect();
            for hash in sk_keys {
                if let Some(sk) = st.invite_sks.get_mut(&(gid.clone(), hash)) {
                    let merged = Self::merge_directory_carrier_urls(&domain, &new_urls, &sk.carrier_urls);
                    if sk.carrier_urls != merged {
                        sk.carrier_urls = merged;
                        let sk_copy = sk.clone();
                        let _ = put(&st.provider, &invite_sk_key(&gid, &hash), &sk_copy);
                        subs_changed = true;
                    }
                }
            }
        }
        if subs_changed {
            st.carrier_out.push(CarrierOp::SyncSubscriptions);
        } else if !changed {
            st.quiet = true;
        }
    }

    /// Resolves `Directory.carriers` for `domain` (verifying `dir.key == expected_key`), caching verified URLs into
    /// `st.dir_carriers` (and updating active `Carrier::Directory` groups/invites), falling back to `https://<domain>`
    /// if resolution fails or `dir.carriers` is empty.
    pub(crate) async fn resolve_directory_urls(&self, domain: &str, expected_key: &[u8; 32]) -> Vec<String> {
        if let Some(urls) = self.try_resolve_directory_urls(domain, expected_key).await {
            self.apply_resolved_directories(vec![(domain.to_owned(), urls.clone())]);
            urls
        } else {
            vec![directory::carrier_url(domain)]
        }
    }

    /// Refreshes `Directory.carriers` for all domains used by `Carrier::Directory` groups, updating active current-epoch
    /// carrier URLs, active `invite_sks`, and syncing subscriptions only on verified successful fetches.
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
            if let Some(urls) = self.try_resolve_directory_urls(&domain, &key).await {
                resolved.push((domain, urls));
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
            carrier: Some(Carrier::Mailbox { urls: vec![mailbox_url.clone()], rest: Default::default() }),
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
            Some(Carrier::Mailbox { ref urls, .. }) if urls == std::slice::from_ref(&mailbox_url)
        ));
        assert_eq!(alice.inner.read_state().resolve_group_carrier_urls(&sub_gid.0), vec![mailbox_url]);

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
