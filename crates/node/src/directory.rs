//! Membership-service `Directory` single-carrier URL resolution, SQLite persistence
//! (`node/dir_carrier/<domain>/<service_key_hex>`), and periodic refresh for `Carrier::Directory` groups.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail};
use lmk_membership::client::{DirectorySource, ResolvedDirectory};
use lmk_proto::carrier::check_carrier_url;
use lmk_proto::directory;
use lmk_proto::group::{Carrier, Service};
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
}

impl Node {
    /// Records a directory resolution (e.g., from session startup `own_directory`) for `(domain, resolved.dir.key)`,
    /// auto-adopting strictly from `DirectorySource::Live` and treating `FreshCache`/`OfflineFallback` identically
    /// as offline bootstrap seeds only.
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

    /// Applies resolved `dir_carrier` updates according to their [`DirectorySource`] provenance:
    /// - `Live`: updates `dir_carriers` with `verified_mono = fetch_mono` (ignoring older out-of-order resolves),
    ///   persists to SQLite, and wakes eligible admin-owned `Carrier::Directory` groups.
    /// - `OfflineFallback` | `FreshCache`: never overwrites an existing entry; may only seed an empty
    ///   `(domain, service_key)` slot in memory with `verified_mono = 0` for offline `create()`/`invite()` bootstrap.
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
            match rc.source {
                DirectorySource::Live => {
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
                }
                DirectorySource::OfflineFallback | DirectorySource::FreshCache => {
                    st.dir_carriers.entry(key).or_insert_with(|| DirCarrier {
                        url: rc.url,
                        verified_at: 0,
                        service_key: Some(service_key),
                        verified_mono: 0,
                    });
                }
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

    /// Resolves the single active carrier URL for `domain` (verifying `dir.key == expected_key`), falling back to
    /// persisted `dir_carriers` or `https://<domain>` for bootstrap/invite use if unreachable.
    pub(crate) async fn resolve_directory_url(&self, domain: &str, expected_key: &[u8; 32]) -> String {
        if let Some(rc) = self.try_resolve_directory_url(domain, expected_key).await {
            let fallback_url = rc.url.clone();
            self.apply_resolved_directories(vec![(domain.to_owned(), *expected_key, rc)], None);
            return self
                .read_state()
                .dir_carriers
                .get(&(domain.to_owned(), *expected_key))
                .map(|d| d.url.clone())
                .unwrap_or(fallback_url);
        }
        self.read_state()
            .dir_carriers
            .get(&(domain.to_owned(), *expected_key))
            .map(|d| d.url.clone())
            .unwrap_or_else(|| directory::carrier_url(domain))
    }

    /// Resolves the single active carrier URL for `domain` for explicit admin `Node::set_carrier(..., Directory)`.
    pub(crate) async fn resolve_directory_url_strict(
        &self,
        domain: &str,
        expected_key: &[u8; 32],
        caller_gid: &[u8],
    ) -> Result<String> {
        if let Some(rc) = self.try_resolve_directory_url(domain, expected_key).await {
            let fallback_url = rc.url.clone();
            self.apply_resolved_directories(vec![(domain.to_owned(), *expected_key, rc)], Some(caller_gid));
            return Ok(self
                .read_state()
                .dir_carriers
                .get(&(domain.to_owned(), *expected_key))
                .map(|d| d.url.clone())
                .unwrap_or(fallback_url));
        }
        if let Some(dc) = self.read_state().dir_carriers.get(&(domain.to_owned(), *expected_key)) {
            return Ok(dc.url.clone());
        }
        bail!("could not resolve directory carrier for {domain}")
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
            if let Some(rc) = self.try_resolve_directory_url(&domain, &key).await {
                resolved.push((domain, key, rc));
            }
        }
        self.apply_resolved_directories(resolved, None);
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
        assert_eq!(resolve_calls.load(Ordering::SeqCst), 0);

        let _dir_gid = alice.create(net.settings()).unwrap();
        alice.inner.refresh_directories().await;
        assert!(resolve_calls.load(Ordering::SeqCst) >= 1);

        alice.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn service_key_isolation_live_only_adoption_and_mono_causality() {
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

        let reply: Arc<std::sync::Mutex<ResolvedDirectory>> = Arc::new(std::sync::Mutex::new(
            ResolvedDirectory::offline_fallback(Directory { key: svc1_key, carriers: vec![url_b.clone()] }),
        ));
        let reply_cl = reply.clone();
        let mut cfg = net1.config(1);
        cfg.resolve = Arc::new(move |_domain: String| {
            let r = reply_cl.lock().unwrap().clone();
            Box::pin(async move { Ok(r) })
        });
        let (alice, _events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap();
        let gid1 = alice.create(net1.settings()).unwrap();
        let gid2 = alice.create(net2.settings()).unwrap();
        assert_eq!(alice.carrier(&gid1.0).unwrap(), url_a);

        // 1. OfflineFallback & FreshCache both seed empty slot (`verified_mono == 0`), bootstrap fresh `create()`,
        //    never trigger auto-adoption on existing groups, and never overwrite existing `dir_carriers`.
        alice.note_directory(&net1.domain, &reply.lock().unwrap().clone());
        {
            let st = alice.inner.read_state();
            let dc = st.dir_carriers.get(&(net1.domain.clone(), svc1_key)).unwrap();
            assert_eq!(dc.url, url_b);
            assert_eq!(dc.verified_mono, 0);
            assert_eq!(st.desired_carrier_for_adoption(&gid1.0).unwrap(), url_a);
        }
        let gid_boot = alice.create(net1.settings()).unwrap();
        assert_eq!(alice.carrier(&gid_boot.0).unwrap(), url_b);

        *reply.lock().unwrap() = ResolvedDirectory::fresh_cache(
            Directory { key: svc1_key, carriers: vec![url_c.clone()] },
            crate::now().max(1),
        );
        alice.inner.refresh_directories().await;
        assert_eq!(alice.inner.read_state().desired_carrier_for_adoption(&gid1.0).unwrap(), url_a);
        assert_eq!(
            alice.inner.read_state().dir_carriers.get(&(net1.domain.clone(), svc1_key)).unwrap().url,
            url_b,
            "FreshCache must behave identically to OfflineFallback and never overwrite existing dir_carriers"
        );

        // 2. Live refresh for `svc1_key` adopts `url_b` on `gid1` without touching `gid2` (`svc2_key`).
        *reply.lock().unwrap() = ResolvedDirectory::live(Directory { key: svc1_key, carriers: vec![url_b.clone()] });
        alice.inner.refresh_directories().await;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while alice.carrier(&gid1.0).unwrap() != url_b {
                tokio::time::sleep(std::time::Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("gid1 must auto-adopt url_b from live directory matching svc1_key");
        {
            let st = alice.inner.read_state();
            assert_eq!(st.desired_carrier_for_adoption(&gid2.0).unwrap(), url_a);
            assert!(st.dir_carriers.get(&(net1.domain.clone(), svc1_key)).unwrap().verified_mono > 0);
            assert!(!st.dir_carriers.contains_key(&(net1.domain.clone(), svc2_key)));
        }

        // 3. Ordinary non-carrier commit on `gid1` does not invalidate a newer Live(url_c) observation,
        //    while an actual carrier transition (`A -> B`) advances `last_carrier_change_mono` so pre-transition
        //    `Live(url_a)` cannot revert `B -> A`, whereas a fresh post-transition `Live(url_a)` DOES roll back `B -> A`.
        let stale_mono = alice.inner.read_state().group(&gid1.0).unwrap().last_carrier_change_mono - 1;
        alice.inner.apply_resolved_directories(
            vec![(
                net1.domain.clone(),
                svc1_key,
                super::ResolvedCarrier {
                    url: url_a.clone(),
                    verified_at: crate::now(),
                    source: lmk_membership::client::DirectorySource::Live,
                    fetch_mono: stale_mono,
                },
            )],
            None,
        );
        assert_eq!(alice.inner.read_state().desired_carrier_for_adoption(&gid1.0).unwrap(), url_b);

        // Fresh post-transition Live(url_a) is newer on MonoClock -> authorizes rollback `B -> A`.
        *reply.lock().unwrap() = ResolvedDirectory::live(Directory { key: svc1_key, carriers: vec![url_a.clone()] });
        alice.inner.refresh_directories().await;
        assert_eq!(alice.inner.read_state().desired_carrier_for_adoption(&gid1.0).unwrap(), url_a);
        // Ordinary non-carrier commit preserves `last_carrier_change_mono`, so `desired_carrier_for_adoption` stays `url_a`
        // until adoption commits `B -> A`.
        let dev = Bytes(ed25519_dalek::SigningKey::from_bytes(&[77; 32]).verifying_key().to_bytes().to_vec());
        let _ = alice.change_settings(&gid1.0, |s| s.admitted.push(dev.clone())).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while alice.carrier(&gid1.0).unwrap() != url_a {
                tokio::time::sleep(std::time::Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("fresh post-transition Live(url_a) must roll back B -> A");

        alice.shutdown().await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn welcomed_admin_with_prejoin_live_observation_never_reverts_carrier() {
        let net = TestNet::with_domain("welcomed.test.example");
        let url_a = "https://welcomed.test.example".to_owned();
        let url_b = "https://carrier-b.welcomed.test.example".to_owned();
        let url_c = "https://carrier-c.welcomed.test.example".to_owned();
        net.add_carrier(&url_b);
        net.add_carrier(&url_c);
        let svc_key = {
            let Service::Serve { key, .. } = &net.service else { panic!() };
            <[u8; 32]>::try_from(key.0.as_slice()).unwrap()
        };

        let alice_reply = Arc::new(std::sync::Mutex::new(ResolvedDirectory::live(Directory {
            key: svc_key,
            carriers: vec![url_b.clone()],
        })));
        let alice_reply_cl = alice_reply.clone();
        let mut alice_cfg = net.config(1);
        alice_cfg.resolve = Arc::new(move |_| {
            let r = alice_reply_cl.lock().unwrap().clone();
            Box::pin(async move { Ok(r) })
        });
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), alice_cfg).await.unwrap().0;
        alice.note_directory(
            &net.domain,
            &ResolvedDirectory::live(Directory { key: svc_key, carriers: vec![url_b.clone()] }),
        );
        let gid = alice.create(net.settings()).unwrap();
        assert_eq!(alice.carrier(&gid.0).unwrap(), url_b);

        // S2 shares Alice's admin device key AND already holds a pre-join Live(A) observation.
        let s2_reply = Arc::new(std::sync::Mutex::new(ResolvedDirectory::offline_fallback(Directory {
            key: svc_key,
            carriers: vec![url_a.clone()],
        })));
        let s2_reply_cl = s2_reply.clone();
        let mut s2_cfg = net.config(1);
        s2_cfg.resolve = Arc::new(move |_| {
            let r = s2_reply_cl.lock().unwrap().clone();
            Box::pin(async move { Ok(r) })
        });
        let s2 = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), s2_cfg).await.unwrap().0;
        s2.note_directory(
            &net.domain,
            &ResolvedDirectory::live(Directory { key: svc_key, carriers: vec![url_a.clone()] }),
        );

        let invite_s2 = alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap();
        s2.join(&invite_s2, None).await.unwrap();
        alice.caught_up(&gid.0).await.unwrap();
        s2.caught_up(&gid.0).await.unwrap();
        assert!(s2.admin(&gid.0, &s2.key().0).unwrap());
        assert_eq!(s2.inner.read_state().desired_carrier_for_adoption(&gid.0).unwrap(), url_b);
        assert_eq!(alice.carrier(&gid.0).unwrap(), url_b);
        assert_eq!(s2.carrier(&gid.0).unwrap(), url_b);

        // Genuine post-join Live(C) observation IS adopted cleanly.
        *s2_reply.lock().unwrap() = ResolvedDirectory::live(Directory {
            key: svc_key,
            carriers: vec![url_c.clone()],
        });
        s2.inner.refresh_directories().await;
        assert_eq!(s2.inner.read_state().desired_carrier_for_adoption(&gid.0).unwrap(), url_c);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while alice.carrier(&gid.0).unwrap() != url_c {
                let _ = alice.caught_up(&gid.0).await;
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("welcomed admin must adopt genuine post-join Live(C)");

        alice.shutdown().await.unwrap();
        s2.shutdown().await.unwrap();
    }
}
