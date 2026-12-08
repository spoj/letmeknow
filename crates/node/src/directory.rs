//! Membership-service `Directory` single-carrier URL resolution, SQLite persistence
//! (`node/dir_carrier/<domain>/<service_key_hex>`), and periodic refresh for `Carrier::Directory` groups.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};
use lmk_membership::client::{DirectorySource, ResolvedDirectory};
use lmk_proto::carrier::check_carrier_url;
use lmk_proto::directory::{self, Directory};
use lmk_proto::group::{Carrier, Service, Settings};
use serde::{Deserialize, Serialize};
use tokio::time::timeout;

use crate::carrier::{dir_carrier_key, dir_carrier_prefix, parse_dir_carrier_key};
use crate::{Inner, Node, State, Work, put};

/// Outer safety timeout for directory resolution (strictly above `PROXIED_TIMEOUT = 15 s`).
const DIRECTORY_RESOLVE_TIMEOUT: Duration = Duration::from_secs(30);

/// Persisted verified carrier URL for one `(domain, service_key)` pair
/// (`node/dir_carrier/<domain>/<service_key_hex>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DirCarrier {
    pub url: String,
    #[serde(default)]
    pub verified_at: u64,
    /// Pinned 32-byte membership service key this entry was verified against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_key: Option<[u8; 32]>,
    /// Monotonic order (`MonoClock::order`) captured when a `DirectorySource::Live` fetch started in this process;
    /// `0` for pre-restart SQLite rows and non-live/cached fallbacks (never auto-adopted).
    #[serde(skip)]
    pub verified_mono: u64,
}

/// Canonical carrier URL extracted from a [`ResolvedDirectory`] together with its provenance and monotonic start order.
struct ResolvedCarrier {
    url: String,
    verified_at: u64,
    source: DirectorySource,
    fetch_mono: u64,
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
            dc.verified_mono = 0;
            if check_carrier_url(&dc.url).is_ok() {
                self.dir_carriers.insert((domain, service_key), dc);
            }
        }
        Ok(())
    }

    /// Resolves the initial consensus-bound carrier URL for `settings` (used by `Node::create` and `commit_carrier`),
    /// optionally falling back to `current_dir_url` when already in `Carrier::Directory`.
    pub(crate) fn resolve_initial_carrier(
        &self,
        settings: &Settings,
        current_dir_url: Option<&str>,
    ) -> Result<String> {
        match &settings.carrier {
            Carrier::Mailbox { url, .. } => Ok(url.clone()),
            Carrier::Directory => {
                let Service::Serve { domain, key, .. } = &settings.membership else {
                    bail!("unsupported membership service authority");
                };
                if let Ok(key_arr) = <[u8; 32]>::try_from(key.0.as_slice())
                    && let Some(dc) = self.dir_carriers.get(&(domain.clone(), key_arr))
                {
                    Ok(dc.url.clone())
                } else if let Some(cur) = current_dir_url {
                    Ok(cur.to_owned())
                } else if domain == lmk_proto::links::DOMAIN {
                    Ok(Directory::builtin().carrier(domain))
                } else {
                    Ok(directory::carrier_url(domain))
                }
            }
            Carrier::Newer(_) => bail!("unsupported carrier kind"),
        }
    }
}

impl Node {
    /// Records a directory resolution (e.g., from session startup `own_directory`) for `(domain, resolved.dir.key)`,
    /// auto-adopting strictly from `DirectorySource::Live` and treating non-live fallbacks as offline bootstrap seeds.
    pub fn note_directory(&self, domain: &str, resolved: &ResolvedDirectory) {
        if directory::check_domain(domain).is_err() {
            return;
        }
        let url = resolved.dir.carrier(domain);
        if let Ok(canonical) = check_carrier_url(&url) {
            let fetch_mono = self.inner.mono.order();
            self.inner.apply_resolved_directories(
                vec![(
                    domain.to_owned(),
                    resolved.dir.key,
                    ResolvedCarrier {
                        url: canonical,
                        verified_at: resolved.verified_at,
                        source: resolved.source,
                        fetch_mono,
                    },
                )],
                None,
            );
        }
    }
}

impl Inner {
    /// Attempts to resolve the single active carrier URL from `Directory` for `domain` (verifying
    /// `resolved.dir.key == expected_key`), capturing `MonoClock::order()` before the network call so an older
    /// in-flight response cannot outrank a newer carrier change.
    async fn try_resolve_directory_url(&self, domain: &str, expected_key: &[u8; 32]) -> Option<ResolvedCarrier> {
        let fetch_mono = self.mono.order();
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
                        source: resolved.source,
                        fetch_mono,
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

    /// Applies resolved `dir_carrier` updates by provenance:
    /// - `DirectorySource::Live`: updates `dir_carriers` (`verified_mono = fetch_mono`, ignoring older out-of-order
    ///   resolves), persists to SQLite, and wakes eligible admin-owned `Carrier::Directory` groups.
    /// - Non-live fallback: never overwrites an existing entry; may only seed an empty slot with `verified_mono = 0`.
    fn apply_resolved_directories(
        &self,
        resolved: Vec<(String, [u8; 32], ResolvedCarrier)>,
        skip_duties_for: Option<&[u8]>,
    ) {
        if resolved.is_empty() {
            return;
        }
        let mut st = self.lock();
        let mut changed = false;
        let mut updated_keys: HashSet<(String, [u8; 32])> = HashSet::new();
        for (domain, service_key, rc) in resolved {
            let key = (domain.clone(), service_key);
            if rc.source == DirectorySource::Live {
                let prev = st.dir_carriers.get(&key);
                if prev.is_some_and(|p| p.verified_mono > rc.fetch_mono) {
                    continue;
                }
                let prev_verified = prev.map_or(0, |d| d.verified_at);
                let url_changed = prev.is_none_or(|d| d.url != rc.url || d.verified_mono == 0);
                let persist_needed = prev.is_none_or(|d| d.url != rc.url) || rc.verified_at != prev_verified;
                let entry = DirCarrier {
                    url: rc.url,
                    verified_at: rc.verified_at,
                    service_key: Some(service_key),
                    verified_mono: rc.fetch_mono,
                };
                if persist_needed {
                    let _ = put(&st.provider, &dir_carrier_key(&domain, &service_key), &entry);
                }
                if url_changed {
                    changed = true;
                }
                st.dir_carriers.insert(key.clone(), entry);
                updated_keys.insert(key);
            } else {
                st.dir_carriers.entry(key).or_insert_with(|| DirCarrier {
                    url: rc.url,
                    verified_at: 0,
                    service_key: Some(service_key),
                    verified_mono: 0,
                });
            }
        }
        if updated_keys.is_empty() {
            if !changed {
                st.quiet = true;
            }
            return;
        }
        let me = st.me().to_vec();
        let gids: Vec<Vec<u8>> = st.groups.keys().cloned().collect();
        for gid in gids {
            if skip_duties_for.is_some_and(|s| s == gid.as_slice()) {
                continue;
            }
            let Some(g) = st.groups.get(&gid) else { continue };
            if !g.mls.active() || !g.mls.admin(&me) {
                continue;
            }
            if !matches!(g.mls.settings().carrier, Carrier::Directory) {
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

    async fn resolve_directory_cached(
        &self,
        domain: &str,
        expected_key: &[u8; 32],
        skip_duties_for: Option<&[u8]>,
    ) -> Option<String> {
        let fetched = self.try_resolve_directory_url(domain, expected_key).await;
        let fallback_url = fetched.as_ref().map(|rc| rc.url.clone());
        if let Some(rc) = fetched {
            self.apply_resolved_directories(vec![(domain.to_owned(), *expected_key, rc)], skip_duties_for);
        }
        self.read_state()
            .dir_carriers
            .get(&(domain.to_owned(), *expected_key))
            .map(|d| d.url.clone())
            .or(fallback_url)
    }

    /// Resolves the single active carrier URL for `domain` (verifying `dir.key == expected_key`), falling back to
    /// persisted `dir_carriers` or `https://<domain>` for bootstrap/invite use if unreachable.
    pub(crate) async fn resolve_directory_url(&self, domain: &str, expected_key: &[u8; 32]) -> String {
        self.resolve_directory_cached(domain, expected_key, None)
            .await
            .unwrap_or_else(|| directory::carrier_url(domain))
    }

    /// Resolves the single active carrier URL for `domain` for explicit admin `Node::set_carrier(..., Directory)`.
    pub(crate) async fn resolve_directory_url_strict(
        &self,
        domain: &str,
        expected_key: &[u8; 32],
        caller_gid: &[u8],
    ) -> Result<String> {
        self.resolve_directory_cached(domain, expected_key, Some(caller_gid))
            .await
            .ok_or_else(|| anyhow::anyhow!("could not resolve directory carrier for {domain}"))
    }

    /// Refreshes `Directory` single-carrier URLs for all `(domain, service_key)` pairs used by active
    /// `Carrier::Directory` groups.
    pub(crate) async fn refresh_directories(self: &Arc<Self>) {
        let targets: Vec<(String, [u8; 32])> = {
            let st = self.read_state();
            let mut seen = HashSet::new();
            let mut out = Vec::new();
            for (gid, g) in &st.groups {
                if !g.mls.active() {
                    continue;
                }
                if matches!(st.effective_carrier(gid), Some(Carrier::Directory))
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
            if let Some(rc) = self.try_resolve_directory_url(&domain, &key).await {
                resolved.push((domain, key, rc));
            }
        }
        self.apply_resolved_directories(resolved, None);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use lmk_membership::client::{DirectorySource, ResolvedDirectory};
    use lmk_proto::directory::Directory;
    use lmk_proto::group::Service;

    use crate::Config;
    use crate::test_support::{TestNet, dev_key, eventually, shutdown_all};

    fn svc_key(net: &TestNet) -> [u8; 32] {
        let Service::Serve { key, .. } = &net.service else { panic!() };
        key.0.as_slice().try_into().unwrap()
    }

    fn resolving_cfg(net: &TestNet, seed: u8, reply: &Arc<Mutex<ResolvedDirectory>>) -> Config {
        let r_cl = reply.clone();
        Config {
            resolve: Arc::new(move |_| {
                let r = r_cl.lock().unwrap().clone();
                Box::pin(async move { Ok(r) })
            }),
            ..net.config(seed)
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn service_key_isolation_live_only_adoption_and_mono_causality() {
        let (net1, net2) = (TestNet::with_domain("shared.test.example"), TestNet::with_domain("shared.test.example"));
        let (url_a, url_b, url_c) = ("https://shared.test.example".to_owned(), "https://carrier-b.test.example".to_owned(), "https://carrier-c.test.example".to_owned());
        net1.add_carrier(&url_b);
        net1.add_carrier(&url_c);
        let (svc1_key, svc2_key) = (svc_key(&net1), svc_key(&net2));

        let reply = Arc::new(Mutex::new(ResolvedDirectory::offline_fallback(Directory { key: svc1_key, carriers: vec![url_b.clone()] })));
        let alice = net1.start_cfg(resolving_cfg(&net1, 1, &reply)).await.0;
        let (gid1, gid2) = (alice.create(net1.settings()).unwrap(), alice.create(net2.settings()).unwrap());
        assert_eq!(alice.carrier(&gid1.0).unwrap(), url_a);

        // 1. OfflineFallback seeds empty slot (`verified_mono == 0`), bootstraps fresh `create()`,
        //    never triggers auto-adoption on existing groups, and never overwrites existing `dir_carriers`.
        alice.note_directory(&net1.domain, &reply.lock().unwrap().clone());
        {
            let st = alice.inner.read_state();
            let dc = &st.dir_carriers[&(net1.domain.clone(), svc1_key)];
            assert_eq!((dc.url.as_str(), dc.verified_mono, st.desired_carrier_for_adoption(&gid1.0).unwrap()), (url_b.as_str(), 0, url_a.clone()));
        }
        assert_eq!(alice.carrier(&alice.create(net1.settings()).unwrap().0).unwrap(), url_b);

        *reply.lock().unwrap() = ResolvedDirectory::offline_fallback(Directory { key: svc1_key, carriers: vec![url_c.clone()] });
        alice.inner.refresh_directories().await;
        assert_eq!(alice.inner.read_state().desired_carrier_for_adoption(&gid1.0).unwrap(), url_a);
        assert_eq!(alice.inner.read_state().dir_carriers[&(net1.domain.clone(), svc1_key)].url, url_b);

        // 2. Live refresh for `svc1_key` adopts `url_b` on `gid1` without touching `gid2` (`svc2_key`).
        *reply.lock().unwrap() = ResolvedDirectory::live(Directory { key: svc1_key, carriers: vec![url_b.clone()] });
        alice.inner.refresh_directories().await;
        eventually("gid1 adopts url_b", Duration::from_secs(5), || alice.carrier(&gid1.0).unwrap() == url_b).await;
        {
            let st = alice.inner.read_state();
            assert_eq!(st.desired_carrier_for_adoption(&gid2.0).unwrap(), url_a);
            assert!(st.dir_carriers[&(net1.domain.clone(), svc1_key)].verified_mono > 0 && !st.dir_carriers.contains_key(&(net1.domain.clone(), svc2_key)));
        }

        // 3. Pre-transition `Live(url_a)` cannot revert `B -> A`, whereas fresh post-transition `Live(url_a)` DOES.
        let stale_mono = alice.inner.read_state().group(&gid1.0).unwrap().last_carrier_change_mono - 1;
        alice.inner.apply_resolved_directories(vec![(
            net1.domain.clone(), svc1_key,
            super::ResolvedCarrier { url: url_a.clone(), verified_at: crate::now(), source: DirectorySource::Live, fetch_mono: stale_mono },
        )], None);
        assert_eq!(alice.inner.read_state().desired_carrier_for_adoption(&gid1.0).unwrap(), url_b);

        *reply.lock().unwrap() = ResolvedDirectory::live(Directory { key: svc1_key, carriers: vec![url_a.clone()] });
        alice.inner.refresh_directories().await;
        assert_eq!(alice.inner.read_state().desired_carrier_for_adoption(&gid1.0).unwrap(), url_a);
        let dev = dev_key(77);
        let _ = alice.change_settings(&gid1.0, |s| s.admitted.push(dev.clone())).await.unwrap();
        eventually("rollback B -> A", Duration::from_secs(5), || alice.carrier(&gid1.0).unwrap() == url_a).await;
        alice.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn welcomed_admin_with_prejoin_live_observation_never_reverts_carrier() {
        let net = TestNet::with_domain("welcomed.test.example");
        let (url_a, url_b, url_c) = ("https://welcomed.test.example".to_owned(), "https://carrier-b.welcomed.test.example".to_owned(), "https://carrier-c.welcomed.test.example".to_owned());
        net.add_carrier(&url_b);
        net.add_carrier(&url_c);
        let key = svc_key(&net);

        let alice_reply = Arc::new(Mutex::new(ResolvedDirectory::live(Directory { key, carriers: vec![url_b.clone()] })));
        let alice = net.start_cfg(resolving_cfg(&net, 1, &alice_reply)).await.0;
        alice.note_directory(&net.domain, &alice_reply.lock().unwrap().clone());
        let gid = alice.create(net.settings()).unwrap();
        assert_eq!(alice.carrier(&gid.0).unwrap(), url_b);

        // S2 shares Alice's admin device key AND already holds a pre-join Live(A) observation.
        let s2_reply = Arc::new(Mutex::new(ResolvedDirectory::offline_fallback(Directory { key, carriers: vec![url_a.clone()] })));
        let s2 = net.start_cfg(resolving_cfg(&net, 1, &s2_reply)).await.0;
        s2.note_directory(&net.domain, &ResolvedDirectory::live(Directory { key, carriers: vec![url_a.clone()] }));

        s2.join(&alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap(), None).await.unwrap();
        alice.caught_up(&gid.0).await.unwrap();
        s2.caught_up(&gid.0).await.unwrap();
        assert!(s2.admin(&gid.0, &s2.key().0).unwrap());
        assert_eq!(s2.inner.read_state().desired_carrier_for_adoption(&gid.0).unwrap(), url_b);
        assert_eq!(alice.carrier(&gid.0).unwrap(), url_b);
        assert_eq!(s2.carrier(&gid.0).unwrap(), url_b);

        // Genuine post-join Live(C) observation IS adopted cleanly.
        *s2_reply.lock().unwrap() = ResolvedDirectory::live(Directory { key, carriers: vec![url_c.clone()] });
        s2.inner.refresh_directories().await;
        assert_eq!(s2.inner.read_state().desired_carrier_for_adoption(&gid.0).unwrap(), url_c);
        tokio::time::timeout(Duration::from_secs(5), async {
            while alice.carrier(&gid.0).unwrap() != url_c {
                let _ = alice.caught_up(&gid.0).await;
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }).await.expect("welcomed admin must adopt genuine post-join Live(C)");
        shutdown_all([alice, s2]).await;
    }
}
