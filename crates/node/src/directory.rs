//! Membership-service `Directory` single-carrier URL resolution, SQLite persistence
//! (`node/dir_carrier/<domain>/<service_key_hex>`), and periodic refresh for `Carrier::Directory` groups.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};
use lmk_membership::client::ResolvedDirectory;
use lmk_proto::carrier::check_carrier_url;
use lmk_proto::directory;
use lmk_proto::group::{Carrier, Service};
use serde::{Deserialize, Serialize};
use tokio::time::timeout;

use crate::carrier::{dir_carrier_key, dir_carrier_prefix, parse_dir_carrier_key};
use crate::{Inner, Node, State, Work, put};

/// Outer safety timeout for directory resolution (strictly above `PROXIED_TIMEOUT = 15 s`).
const DIRECTORY_RESOLVE_TIMEOUT: Duration = Duration::from_secs(30);

/// Persisted verified carrier URL and freshness timestamp for one `(domain, service_key)` pair
/// (`node/dir_carrier/<domain>/<service_key_hex>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DirCarrier {
    pub url: String,
    pub verified_at: u64,
    /// Pinned 32-byte membership service key this entry was verified against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_key: Option<[u8; 32]>,
    /// True iff this entry was freshly resolved over the live network in the current process (false for pre-restart
    /// or disk-cached entries).
    #[serde(skip)]
    pub verified_in_process: bool,
}

/// Canonical carrier URL extracted from a [`ResolvedDirectory`] together with its provenance.
struct ResolvedCarrier {
    url: String,
    verified_at: u64,
    live: bool,
}

impl State {
    /// Synchronously loads persisted verified `node/dir_carrier/<domain>/<service_key_hex>` entries during
    /// `State::open()`. Unkeyed legacy entries without a service key are ignored so one group's domain cache can
    /// never leak to another group pinned to a different service key.
    pub(crate) fn load_dir_carriers(&mut self) -> Result<()> {
        self.dir_carriers.clear();
        let prefix = dir_carrier_prefix();
        for (raw_key, value) in self.provider.list_prefix(prefix)? {
            let Some((domain, service_key)) = parse_dir_carrier_key(&raw_key) else { continue };
            if directory::check_domain(&domain).is_err() {
                continue;
            }
            let Ok(mut dc) = serde_json::from_slice::<DirCarrier>(&value) else { continue };
            if dc.service_key.is_some_and(|k| k != service_key) {
                continue;
            }
            dc.service_key = Some(service_key);
            dc.verified_in_process = false;
            if check_carrier_url(&dc.url).is_ok() {
                self.dir_carriers.insert((domain, service_key), dc);
            }
        }
        Ok(())
    }
}

impl Node {
    /// Records an already-completed live network directory resolution (e.g., from session startup `own_directory`)
    /// for `(domain, resolved.dir.key)`. Non-live cache/fallback results are strictly ignored.
    pub fn note_live_directory(&self, domain: &str, resolved: &ResolvedDirectory) {
        if !resolved.live || directory::check_domain(domain).is_err() {
            return;
        }
        let url = resolved.dir.carrier(domain);
        if let Ok(canonical) = check_carrier_url(&url) {
            self.inner.apply_resolved_directories(vec![(
                domain.to_owned(),
                resolved.dir.key,
                canonical,
                resolved.verified_at,
            )]);
        }
    }
}

impl Inner {
    /// Attempts to resolve the single active carrier URL from `Directory` for `domain` (verifying
    /// `resolved.dir.key == expected_key`). Returns `None` on timeout, fetch error, invalid URL, or key mismatch
    /// so callers never overwrite persisted `dir_carriers` on transient outages.
    async fn try_resolve_directory_url(&self, domain: &str, expected_key: &[u8; 32]) -> Option<ResolvedCarrier> {
        let Ok(res) = timeout(DIRECTORY_RESOLVE_TIMEOUT, (self.resolve)(domain.to_owned())).await else {
            return None;
        };
        match res {
            Ok(resolved) if resolved.dir.key == *expected_key => {
                let url = resolved.dir.carrier(domain);
                match check_carrier_url(&url) {
                    Ok(canonical) => Some(ResolvedCarrier {
                        url: canonical,
                        verified_at: resolved.verified_at,
                        live: resolved.live,
                    }),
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

    /// Persists live-network-verified `dir_carrier` updates with their real observation timestamp to
    /// `node/dir_carrier/<domain>/<service_key_hex>` and wakes admin-owned active `Carrier::Directory` groups
    /// pinned to that exact `(domain, service_key)` eligible to adopt the new URL.
    fn apply_resolved_directories(&self, resolved: Vec<(String, [u8; 32], String, u64)>) {
        if resolved.is_empty() {
            return;
        }
        let mut st = self.lock();
        let mut changed = false;
        let mut updated_keys: HashSet<(String, [u8; 32])> = HashSet::new();
        for (domain, service_key, url, verified_at) in resolved {
            let key = (domain.clone(), service_key);
            let prev = st.dir_carriers.get(&key);
            let prev_verified = prev.map_or(0, |d| d.verified_at);
            let url_changed = prev.is_none_or(|d| d.url != url || !d.verified_in_process);
            let entry = DirCarrier {
                url,
                verified_at,
                service_key: Some(service_key),
                verified_in_process: true,
            };
            if url_changed || verified_at != prev_verified {
                let _ = put(&st.provider, &dir_carrier_key(&domain, &service_key), &entry);
            }
            if url_changed {
                changed = true;
            }
            st.dir_carriers.insert(key.clone(), entry);
            updated_keys.insert(key);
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
            let Service::Serve { domain, key, .. } = g.mls.settings().membership else { continue };
            let Ok(key_arr) = <[u8; 32]>::try_from(key.0.as_slice()) else { continue };
            if !updated_keys.contains(&(domain, key_arr)) {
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

    /// Resolves the single active carrier URL for `domain` (verifying `dir.key == expected_key`), persisting into
    /// `dir_carriers` only when freshly fetched over the live network (`live == true`), and falling back to cached
    /// results, persisted `dir_carriers`, or `https://<domain>` for bootstrap/invite use if unreachable.
    pub(crate) async fn resolve_directory_url(&self, domain: &str, expected_key: &[u8; 32]) -> String {
        if let Some(rc) = self.try_resolve_directory_url(domain, expected_key).await {
            if rc.live {
                self.apply_resolved_directories(vec![(
                    domain.to_owned(),
                    *expected_key,
                    rc.url.clone(),
                    rc.verified_at,
                )]);
            }
            rc.url
        } else {
            self.read_state()
                .dir_carriers
                .get(&(domain.to_owned(), *expected_key))
                .map(|d| d.url.clone())
                .unwrap_or_else(|| directory::carrier_url(domain))
        }
    }

    /// Resolves the single active carrier URL for `domain` for explicit admin `Node::set_carrier(..., Directory)`.
    /// Persists into `dir_carriers` when `live == true`; falls back to cached/persisted entries if unreachable,
    /// failing clearly if neither is available.
    pub(crate) async fn resolve_directory_url_strict(&self, domain: &str, expected_key: &[u8; 32]) -> Result<String> {
        if let Some(rc) = self.try_resolve_directory_url(domain, expected_key).await {
            if rc.live {
                self.apply_resolved_directories(vec![(
                    domain.to_owned(),
                    *expected_key,
                    rc.url.clone(),
                    rc.verified_at,
                )]);
            }
            return Ok(rc.url);
        }
        if let Some(dc) = self.read_state().dir_carriers.get(&(domain.to_owned(), *expected_key)) {
            return Ok(dc.url.clone());
        }
        bail!("could not resolve directory carrier for {domain}")
    }

    /// Refreshes `Directory` single-carrier URLs for all `(domain, service_key)` pairs used by active
    /// `Carrier::Directory` groups. Only genuine live network fetches (`live == true`) update `dir_carriers` for
    /// automatic carrier adoption; disk cache hits and offline fallbacks (`live == false`) are ignored.
    pub(crate) async fn refresh_directories(self: &Arc<Self>) {
        let targets: Vec<(String, [u8; 32])> = {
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
                    && seen.insert((domain.clone(), key_arr))
                {
                    out.push((domain, key_arr));
                }
            }
            out
        };
        if targets.is_empty() {
            return;
        }
        let mut resolved = Vec::with_capacity(targets.len());
        for (domain, key) in targets {
            if let Some(rc) = self.try_resolve_directory_url(&domain, &key).await
                && rc.live
            {
                resolved.push((domain, key, rc.url, rc.verified_at));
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
    use lmk_membership::client::{Resolve, ResolvedDirectory};
    use lmk_proto::Bytes;
    use lmk_proto::directory::Directory;
    use lmk_proto::group::{Carrier, Service, Settings, Subgroup};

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
                let res: ResolvedDirectory = inner(domain).await?;
                Ok(res)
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

    /// Round 3 Astra M3 + Neon H1:
    /// - `dir_carriers` and `refresh_directories` key by `(domain, service_key)` so a directory verified for one
    ///   service key NEVER publishes to or moves another group on the same domain pinned to a different service key.
    /// - Non-live (`live = false`) directory results from cache/offline fallbacks NEVER update `dir_carriers` or
    ///   trigger automatic carrier adoption.
    #[tokio::test(flavor = "multi_thread")]
    async fn r3_astra_m3_service_key_isolation_and_non_live_ignored() {
        let net1 = TestNet::with_domain("shared.test.example");
        let net2 = TestNet::with_domain("shared.test.example");
        let url_a = "https://shared.test.example".to_owned();
        let url_b = "https://carrier-b.test.example".to_owned();
        let url_c = "https://carrier-c.test.example".to_owned();
        net1.add_carrier(&url_b);
        net1.add_carrier(&url_c);

        let svc1_key = {
            let Service::Serve { key, .. } = &net1.service else { panic!() };
            <[u8; 32]>::try_from(key.0.as_slice()).unwrap()
        };
        let svc2_key = {
            let Service::Serve { key, .. } = &net2.service else { panic!() };
            <[u8; 32]>::try_from(key.0.as_slice()).unwrap()
        };
        assert_ne!(svc1_key, svc2_key);

        let reply: Arc<std::sync::Mutex<ResolvedDirectory>> = Arc::new(std::sync::Mutex::new(
            ResolvedDirectory::live(Directory { key: svc1_key, carriers: vec![url_b.clone()] }),
        ));
        let reply_cl = reply.clone();
        let mut cfg = net1.config(1);
        cfg.resolve = Arc::new(move |_domain: String| {
            let r = reply_cl.lock().unwrap().clone();
            Box::pin(async move { Ok(r) })
        });
        let (alice, _events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap();
        // Pause background tasks so we drive `refresh_directories()` deterministically.
        alice.inner.carrier.shutdown();
        let tasks: Vec<_> = alice.inner.tasks.lock().unwrap().drain(..).collect();
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }

        let gid1 = alice.create(net1.settings()).unwrap();
        let gid2 = alice.create(net2.settings()).unwrap();
        assert_eq!(alice.carrier(&gid1.0).unwrap(), url_a);
        assert_eq!(alice.carrier(&gid2.0).unwrap(), url_a);

        // Live refresh returns directory matching `svc1_key` advertising `url_b`.
        alice.inner.refresh_directories().await;
        {
            let st = alice.inner.read_state();
            assert_eq!(
                st.desired_carrier_for_adoption(&gid1.0).unwrap(),
                url_b,
                "group pinned to svc1_key must adopt url_b from live directory matching svc1_key"
            );
            assert_eq!(
                st.desired_carrier_for_adoption(&gid2.0).unwrap(),
                url_a,
                "Astra M3: group pinned to svc2_key on the same domain must NOT inherit svc1_key's directory URL"
            );
            assert!(st.dir_carriers.contains_key(&("shared.test.example".to_owned(), svc1_key)));
            assert!(!st.dir_carriers.contains_key(&("shared.test.example".to_owned(), svc2_key)));
        }

        // Non-live (`live = false`) cached/offline reply advertising `url_c` MUST be ignored for auto-adoption.
        *reply.lock().unwrap() = ResolvedDirectory::cached(
            Directory { key: svc1_key, carriers: vec![url_c.clone()] },
            lmk_proto::clock::corrected().saturating_add(60_000),
        );
        alice.inner.refresh_directories().await;
        {
            let st = alice.inner.read_state();
            assert_eq!(
                st.desired_carrier_for_adoption(&gid1.0).unwrap(),
                url_b,
                "Neon H1: non-live (cached/fallback) directory must NEVER overwrite dir_carriers or trigger adoption"
            );
        }

        alice.shutdown().await.unwrap();
    }
}
