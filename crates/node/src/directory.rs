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

/// Persisted verified carrier URL and freshness timestamp for one `(domain, service_key)` pair
/// (`node/dir_carrier/<domain>/<service_key_hex>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DirCarrier {
    pub url: String,
    pub verified_at: u64,
    /// Pinned 32-byte membership service key this entry was verified against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_key: Option<[u8; 32]>,
    /// True iff this entry was verified in the current process (either a live HTTPS fetch or a `< FRESH` sibling
    /// disk cache hit whose mtime is newer than any prior entry). False for pre-restart SQLite rows and offline
    /// fallbacks.
    #[serde(skip)]
    pub verified_in_process: bool,
    /// True iff this entry came from a sibling `< FRESH` disk cache hit (or offline fallback) rather than a direct
    /// live HTTPS fetch in this process. When `true`, `desired_carrier_for_adoption` enforces a safety margin over
    /// `retired_carriers` timestamps.
    #[serde(skip)]
    pub from_cache: bool,
}

/// Canonical carrier URL extracted from a [`ResolvedDirectory`] together with its provenance.
struct ResolvedCarrier {
    url: String,
    verified_at: u64,
    source: DirectorySource,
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
            dc.from_cache = false;
            if check_carrier_url(&dc.url).is_ok() {
                self.dir_carriers.insert((domain, service_key), dc);
            }
        }
        Ok(())
    }
}

impl Node {
    /// Records a directory resolution (e.g., from session startup `own_directory`) for `(domain, resolved.dir.key)`,
    /// honoring its [`DirectorySource`] provenance:
    /// - `Live`: updates `dir_carriers` with `verified_in_process = true, from_cache = false`.
    /// - `FreshCache`: updates `dir_carriers` iff newer than any existing entry (`verified_in_process = true,
    ///   from_cache = true`).
    /// - `OfflineFallback`: never overwrites an existing entry; only seeds an empty slot with
    ///   `verified_in_process = false` for offline `create()`/`invite()` bootstrap.
    pub fn note_directory(&self, domain: &str, resolved: &ResolvedDirectory) {
        if directory::check_domain(domain).is_err() {
            return;
        }
        let url = resolved.dir.carrier(domain);
        if let Ok(canonical) = check_carrier_url(&url) {
            self.inner.apply_resolved_directories(
                vec![(
                    domain.to_owned(),
                    resolved.dir.key,
                    ResolvedCarrier {
                        url: canonical,
                        verified_at: resolved.verified_at,
                        source: resolved.source,
                    },
                )],
                None,
            );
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
                        source: resolved.source,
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
    /// - `Live`: always updates `dir_carriers` (`verified_in_process = true, from_cache = false`), persists to
    ///   SQLite, and wakes eligible admin-owned `Carrier::Directory` groups.
    /// - `FreshCache` (`verified_at > 0`): updates `dir_carriers` (`verified_in_process = true, from_cache = true`)
    ///   only when no newer entry exists, persists to SQLite, and wakes eligible admin-owned `Carrier::Directory`
    ///   groups (whose `desired_carrier_for_adoption` enforces a safety margin above `retired_carriers`).
    /// - `OfflineFallback`: never overwrites an existing entry; may only seed an empty `(domain, service_key)` slot
    ///   in memory with `verified_at = 0, verified_in_process = false` (never wakes `Duties` or triggers adoption).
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
                    let prev_verified = prev.map_or(0, |d| d.verified_at);
                    let url_changed =
                        prev.is_none_or(|d| d.url != rc.url || !d.verified_in_process || d.from_cache);
                    let persist_needed = prev.is_none_or(|d| d.url != rc.url) || rc.verified_at != prev_verified;
                    let entry = DirCarrier {
                        url: rc.url,
                        verified_at: rc.verified_at,
                        service_key: Some(service_key),
                        verified_in_process: true,
                        from_cache: false,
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
                DirectorySource::FreshCache if rc.verified_at > 0 => {
                    let prev = st.dir_carriers.get(&key);
                    let accept = match prev {
                        None => true,
                        Some(p) => {
                            rc.verified_at > p.verified_at
                                || (!p.verified_in_process && rc.verified_at == p.verified_at && p.url == rc.url)
                        }
                    };
                    if !accept {
                        continue;
                    }
                    let prev_verified = prev.map_or(0, |d| d.verified_at);
                    let url_changed = prev.is_none_or(|d| d.url != rc.url || !d.verified_in_process);
                    let persist_needed = prev.is_none_or(|d| d.url != rc.url) || rc.verified_at != prev_verified;
                    let entry = DirCarrier {
                        url: rc.url,
                        verified_at: rc.verified_at,
                        service_key: Some(service_key),
                        verified_in_process: true,
                        from_cache: true,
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
                    // Never overwrite an existing entry; only seed an empty slot in memory with
                    // `verified_in_process = false` so offline `create()`/`invite()` can bootstrap while
                    // `desired_carrier_for_adoption` strictly rejects auto-adoption / rollback.
                    st.dir_carriers.entry(key).or_insert_with(|| DirCarrier {
                        url: rc.url,
                        verified_at: 0,
                        service_key: Some(service_key),
                        verified_in_process: false,
                        from_cache: true,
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

    /// Resolves the single active carrier URL for `domain` (verifying `dir.key == expected_key`), updating
    /// `dir_carriers` per its [`DirectorySource`] provenance, and falling back to persisted `dir_carriers` or
    /// `https://<domain>` for bootstrap/invite use if unreachable.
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
    /// Updates `dir_carriers` per its [`DirectorySource`] provenance (skipping background `Work::Duties` for
    /// `caller_gid` so `set_carrier` commits deterministically without racing auto-adoption); falls back to
    /// persisted entries if unreachable, failing clearly if neither is available.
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
    /// `Carrier::Directory` groups, applying provenance rules for `Live`, `FreshCache`, and `OfflineFallback`.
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

        // OfflineFallback reply advertising `url_c` MUST NOT overwrite existing `dir_carriers` or trigger adoption.
        *reply.lock().unwrap() = ResolvedDirectory::offline_fallback(Directory {
            key: svc1_key,
            carriers: vec![url_c.clone()],
        });
        alice.inner.refresh_directories().await;
        {
            let st = alice.inner.read_state();
            assert_eq!(
                st.desired_carrier_for_adoption(&gid1.0).unwrap(),
                url_b,
                "Neon H1: offline fallback directory must NEVER overwrite dir_carriers or trigger adoption"
            );
        }

        alice.shutdown().await.unwrap();
    }

    /// Round 4 (Opus N1 + Neon M1 + Astra R4-6):
    /// - `OfflineFallback` on an empty slot seeds `dir_carriers` with `verified_in_process = false` so offline
    ///   `create()` boots on the cached carrier while `desired_carrier_for_adoption` rejects it for existing groups.
    /// - `FreshCache` with `verified_at > existing.verified_at` updates `dir_carriers` with
    ///   `verified_in_process = true, from_cache = true` and adopts `A -> B` on existing groups (Opus N1).
    /// - `FreshCache` for a retired carrier `A` whose mtime is before (or within the 10 s safety margin of)
    ///   `retired_carriers["A"]` NEVER reverts `B -> A`.
    #[tokio::test(flavor = "multi_thread")]
    async fn r4_directory_source_provenance_fresh_cache_and_retired_margin() {
        let net = TestNet::with_domain("prov.test.example");
        let url_a = "https://prov.test.example".to_owned();
        let url_b = "https://carrier-b.test.example".to_owned();
        let url_c = "https://carrier-c.test.example".to_owned();
        net.add_carrier(&url_b);
        net.add_carrier(&url_c);
        let svc_key = {
            let Service::Serve { key, .. } = &net.service else { panic!() };
            <[u8; 32]>::try_from(key.0.as_slice()).unwrap()
        };

        let reply: Arc<std::sync::Mutex<ResolvedDirectory>> = Arc::new(std::sync::Mutex::new(
            ResolvedDirectory::offline_fallback(Directory { key: svc_key, carriers: vec![url_b.clone()] }),
        ));
        let reply_cl = reply.clone();
        let mut cfg = net.config(1);
        cfg.resolve = Arc::new(move |_domain: String| {
            let r = reply_cl.lock().unwrap().clone();
            Box::pin(async move { Ok(r) })
        });
        let (alice, _events) = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap();
        alice.inner.carrier.shutdown();
        let tasks: Vec<_> = alice.inner.tasks.lock().unwrap().drain(..).collect();
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }

        // 1. Existing group created on `url_a` before `dir_carriers` is populated.
        let gid_existing = alice.create(net.settings()).unwrap();
        assert_eq!(alice.carrier(&gid_existing.0).unwrap(), url_a);

        // OfflineFallback for `url_b` seeds empty slot (`verified_in_process = false`):
        // - Does NOT trigger adoption on existing group `gid_existing`.
        // - DOES bootstrap a brand-new `create()` onto `url_b`.
        alice.note_directory(&net.domain, &reply.lock().unwrap().clone());
        {
            let st = alice.inner.read_state();
            let dc = st.dir_carriers.get(&(net.domain.clone(), svc_key)).unwrap();
            assert_eq!(dc.url, url_b);
            assert!(!dc.verified_in_process);
            assert_eq!(dc.verified_at, 0);
            assert_eq!(
                st.desired_carrier_for_adoption(&gid_existing.0).unwrap(),
                url_a,
                "OfflineFallback must never trigger auto-adoption on existing groups"
            );
        }
        let gid_offline_new = alice.create(net.settings()).unwrap();
        assert_eq!(
            alice.carrier(&gid_offline_new.0).unwrap(),
            url_b,
            "OfflineFallback seed must bootstrap fresh create() onto cached carrier"
        );

        // 2. FreshCache from a sibling fetch (`verified_at = now`) updates `dir_carriers` with
        //    `verified_in_process = true, from_cache = true` -> existing group `gid_existing` adopts `url_b`!
        let t_b = crate::now().max(1);
        *reply.lock().unwrap() = ResolvedDirectory::fresh_cache(
            Directory { key: svc_key, carriers: vec![url_b.clone()] },
            t_b,
        );
        alice.inner.refresh_directories().await;
        {
            let st = alice.inner.read_state();
            let dc = st.dir_carriers.get(&(net.domain.clone(), svc_key)).unwrap();
            assert!(dc.verified_in_process);
            assert!(dc.from_cache);
            assert_eq!(
                st.desired_carrier_for_adoption(&gid_existing.0).unwrap(),
                url_b,
                "Opus N1: sibling FreshCache must trigger adoption A -> B"
            );
        }

        // 3. Simulate `gid_offline_new` having migrated `url_a -> url_b` at `t_mig` (`retired_carriers[url_a] = t_mig`).
        //    A stale FreshCache advertising `url_a` with mtime at `t_mig + 5_000` (within the 10 s safety margin
        //    covering coarse mtime granularity / jitter) MUST NOT revert `url_b -> url_a`.
        let t_mig = t_b.saturating_add(500);
        {
            let mut st = alice.inner.lock();
            let g = st.group_mut(&gid_offline_new.0).unwrap();
            g.rec.prev_epoch_ended_at = t_mig;
            g.rec.retired_carriers.insert(url_a.clone(), t_mig);
        }
        *reply.lock().unwrap() = ResolvedDirectory::fresh_cache(
            Directory { key: svc_key, carriers: vec![url_a.clone()] },
            t_mig.saturating_add(5_000),
        );
        alice.inner.refresh_directories().await;
        {
            let st = alice.inner.read_state();
            assert_eq!(
                st.desired_carrier_for_adoption(&gid_offline_new.0).unwrap(),
                url_b,
                "FreshCache within 10s safety margin of retired_carriers[A] must NEVER revert B -> A"
            );
        }

        // 4. OfflineFallback advertising `url_c` MUST NOT overwrite the existing `dir_carriers` entry.
        let prev_url = alice.inner.read_state().dir_carriers.get(&(net.domain.clone(), svc_key)).unwrap().url.clone();
        *reply.lock().unwrap() = ResolvedDirectory::offline_fallback(Directory {
            key: svc_key,
            carriers: vec![url_c.clone()],
        });
        alice.inner.refresh_directories().await;
        assert_eq!(
            alice.inner.read_state().dir_carriers.get(&(net.domain.clone(), svc_key)).unwrap().url,
            prev_url,
            "OfflineFallback must never overwrite an existing dir_carriers entry"
        );

        alice.shutdown().await.unwrap();
    }

    /// Round 5 Neon M2 + Astra Med #5 + Opus L1:
    /// `dir_carriers.verified_at`, `prev_epoch_ended_at`, and `retired_carriers` all live in the machine-local
    /// wall-clock domain (`clock::now()`), so a fast-clock host (`+30 s` ahead of membership service) whose
    /// `clock::heard` offset flips `0 -> -30_000 ms` after startup `note_directory()` NEVER reverts `B -> A`
    /// via either startup `FreshCache(A)` or startup `Live(A)`.
    #[tokio::test(flavor = "multi_thread")]
    async fn r5_fast_clock_startup_never_reverts_carrier_via_fresh_cache_or_live() {
        struct ResetClockOffset;
        impl Drop for ResetClockOffset {
            fn drop(&mut self) {
                let t = crate::now();
                lmk_proto::clock::heard(t, t, t);
            }
        }
        let _reset = ResetClockOffset;
        let t0 = crate::now();
        lmk_proto::clock::heard(t0, t0, t0);

        let net = TestNet::with_domain("skew.test.example");
        let url_a = "https://skew.test.example".to_owned();
        let url_b = "https://carrier-b.skew.test.example".to_owned();
        net.add_carrier(&url_b);
        let svc_key = {
            let Service::Serve { key, .. } = &net.service else { panic!() };
            <[u8; 32]>::try_from(key.0.as_slice()).unwrap()
        };

        let alice_db = tempfile::NamedTempFile::new().unwrap();
        let alice = Node::start(SqliteProvider::open(alice_db.path()).unwrap(), net.config(1)).await.unwrap().0;
        alice.inner.wait_resumed().await;
        let gid = alice.create(net.settings()).unwrap();
        assert_eq!(alice.carrier(&gid.0).unwrap(), url_a);

        // 1. Subcase `Live(A)` captured at startup (`offset == 0`) BEFORE `clock::heard(-30 s)` arrives and
        //    BEFORE `A -> B` is applied under `-30 s` offset:
        let startup_live_a = ResolvedDirectory::live(Directory { key: svc_key, carriers: vec![url_a.clone()] });
        let t_cache_a = crate::now().saturating_sub(5_000);
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;

        // Membership service answers with clock 30 s behind local host (`offset = -30_000 ms`).
        let t_heard = crate::now();
        lmk_proto::clock::heard(t_heard, t_heard, t_heard.saturating_sub(30_000));

        // Migrate `A -> B` while `clock::READING` has `-30_000 ms` offset: `apply()` MUST stamp local `now()`.
        net.directories
            .lock()
            .unwrap()
            .insert(net.domain.clone(), Directory { key: svc_key, carriers: vec![url_b.clone()] });
        assert!(alice.set_carrier(&gid.0, Carrier::Directory).await.unwrap());
        assert_eq!(alice.carrier(&gid.0).unwrap(), url_b);

        // Now pass startup `Live(A)` (captured BEFORE `A -> B` and BEFORE `-30 s` offset) into `note_directory()`:
        // because both `verified_at` and `prev_epoch_ended_at`/`retired_carriers[A]` use machine-local `now()`,
        // `startup_live_a.verified_at < retired_carriers[A]` holds and `B -> A` rollback is strictly blocked!
        alice.note_directory(&net.domain, &startup_live_a);
        assert_eq!(
            alice.inner.read_state().desired_carrier_for_adoption(&gid.0).unwrap(),
            url_b,
            "Neon M2: startup Live(A) captured before A->B on fast-clock host must NEVER revert B -> A"
        );
        alice.shutdown().await.unwrap();

        // 2. Subcase `FreshCache(A)` after restart (`offset == 0` during startup `own_directory()` -> `note_directory()`):
        let t_restart = crate::now();
        lmk_proto::clock::heard(t_restart, t_restart, t_restart);
        let alice2 = Node::start(SqliteProvider::open(alice_db.path()).unwrap(), net.config(1)).await.unwrap().0;
        let fresh_cache_a = ResolvedDirectory::fresh_cache(
            Directory { key: svc_key, carriers: vec![url_a.clone()] },
            t_cache_a,
        );
        alice2.note_directory(&net.domain, &fresh_cache_a);
        // Server clock `-30_000 ms` arrives after startup `note_directory()`.
        let t_after = crate::now();
        lmk_proto::clock::heard(t_after, t_after, t_after.saturating_sub(30_000));
        assert_eq!(
            alice2.inner.read_state().desired_carrier_for_adoption(&gid.0).unwrap(),
            url_b,
            "Neon M2 / Astra Med #5: startup FreshCache(A) on fast-clock host must NEVER revert B -> A"
        );
        alice2.shutdown().await.unwrap();
    }

    /// Round 5 Astra Med #4 + Opus L2:
    /// Ordinary commits that do NOT change the carrier (`new_carrier == prev_carrier`) must NOT advance
    /// `prev_epoch_ended_at`, so a busy group committing on `A` between sibling S1's fetch of `B` and S2's
    /// refresh still adopts `B` from `FreshCache`, while an actual switch `A -> B` still blocks `B -> A` rollback.
    #[tokio::test(flavor = "multi_thread")]
    async fn r5_busy_group_ordinary_commits_do_not_block_fresh_cache_adoption() {
        let net = TestNet::with_domain("busy.test.example");
        let url_a = "https://busy.test.example".to_owned();
        let url_b = "https://carrier-b.busy.test.example".to_owned();
        net.add_carrier(&url_b);
        let svc_key = {
            let Service::Serve { key, .. } = &net.service else { panic!() };
            <[u8; 32]>::try_from(key.0.as_slice()).unwrap()
        };

        let reply: Arc<std::sync::Mutex<ResolvedDirectory>> = Arc::new(std::sync::Mutex::new(
            ResolvedDirectory::offline_fallback(Directory { key: svc_key, carriers: vec![url_a.clone()] }),
        ));
        let reply_cl = reply.clone();
        let mut cfg = net.config(1);
        cfg.resolve = Arc::new(move |_domain: String| {
            let r = reply_cl.lock().unwrap().clone();
            Box::pin(async move { Ok(r) })
        });
        let alice = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), cfg).await.unwrap().0;
        let gid = alice.create(net.settings()).unwrap();
        assert_eq!(alice.carrier(&gid.0).unwrap(), url_a);

        // Sibling S1 fetches `B` at `t_b` BEFORE Alice applies ordinary commits on `A`.
        let t_b = crate::now().max(1);
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;

        // Alice applies ordinary non-carrier-changing commits on `A` AFTER `t_b`.
        let dev = lmk_proto::Bytes(ed25519_dalek::SigningKey::from_bytes(&[77; 32]).verifying_key().to_bytes().to_vec());
        assert!(alice.change_settings(&gid.0, |s| s.admitted.push(dev.clone())).await.unwrap());
        assert_eq!(alice.carrier(&gid.0).unwrap(), url_a);

        // Now Alice refreshes directories and hits sibling's `< FRESH` cache of `B` stamped at `t_b` (< commit time).
        *reply.lock().unwrap() = ResolvedDirectory::fresh_cache(
            Directory { key: svc_key, carriers: vec![url_b.clone()] },
            t_b,
        );
        alice.inner.refresh_directories().await;
        assert_eq!(
            alice.inner.read_state().desired_carrier_for_adoption(&gid.0).unwrap(),
            url_b,
            "Astra Med #4: ordinary commits on A must NOT disqualify sibling FreshCache(B) stamped before the commit"
        );
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while alice.carrier(&gid.0).unwrap() != url_b {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("busy group must adopt B from sibling FreshCache");

        // After actually switching `A -> B`, `prev_epoch_ended_at` and `retired_carriers[A]` ARE recorded,
        // so a stale `FreshCache(A)` stamped at `t_b` MUST NOT revert `B -> A`.
        *reply.lock().unwrap() = ResolvedDirectory::fresh_cache(
            Directory { key: svc_key, carriers: vec![url_a.clone()] },
            t_b.saturating_add(1),
        );
        alice.inner.refresh_directories().await;
        assert_eq!(
            alice.inner.read_state().desired_carrier_for_adoption(&gid.0).unwrap(),
            url_b,
            "actual switch A -> B must still block B -> A rollback from stale FreshCache(A)"
        );

        alice.shutdown().await.unwrap();
    }

    /// Round 6 Neon M2 + Astra M4:
    /// A newly welcomed session MUST initialize `Rec::prev_epoch_ended_at = now()` so neither:
    /// (a) a newly welcomed admin (same admin device key) holding a pre-join `Live(A)` / `FreshCache(A)` observation,
    /// nor (b) a newly welcomed non-admin holding pre-join `FreshCache(A)` who is later promoted to admin
    /// can revert a `Carrier::Directory` group already migrated to `B` back to `A`, while a post-join observation
    /// of `C` (`verified_at > join_time`) IS adopted cleanly!
    #[tokio::test(flavor = "multi_thread")]
    async fn r6_neon_m2_astra_m4_welcomed_admin_with_prejoin_cache_never_reverts_carrier() {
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

        // 1. Alice (device 1) resolves `B` and creates/migrates group `G` onto `B`.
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

        // 2. S2 shares Alice's admin device key (device 1) AND already holds a pre-join `Live(A)` observation at `t0`.
        //    S3 is a non-admin (device 3) holding a pre-join `FreshCache(A)` observation at `t0`.
        let t_pre_join = crate::now().max(1);
        let s2_reply = Arc::new(std::sync::Mutex::new(ResolvedDirectory::fresh_cache(
            Directory { key: svc_key, carriers: vec![url_a.clone()] },
            t_pre_join,
        )));
        let s2_reply_cl = s2_reply.clone();
        let mut s2_cfg = net.config(1); // Same admin device key as Alice!
        s2_cfg.resolve = Arc::new(move |_| {
            let r = s2_reply_cl.lock().unwrap().clone();
            Box::pin(async move { Ok(r) })
        });
        let s2 = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), s2_cfg).await.unwrap().0;
        s2.note_directory(
            &net.domain,
            &ResolvedDirectory::fresh_cache(Directory { key: svc_key, carriers: vec![url_a.clone()] }, t_pre_join),
        );

        let s3_reply = Arc::new(std::sync::Mutex::new(ResolvedDirectory::fresh_cache(
            Directory { key: svc_key, carriers: vec![url_a.clone()] },
            t_pre_join,
        )));
        let s3_reply_cl = s3_reply.clone();
        let mut s3_cfg = net.config(3);
        s3_cfg.resolve = Arc::new(move |_| {
            let r = s3_reply_cl.lock().unwrap().clone();
            Box::pin(async move { Ok(r) })
        });
        let s3 = Node::start(SqliteProvider::open(":memory:".as_ref()).unwrap(), s3_cfg).await.unwrap().0;
        s3.note_directory(
            &net.domain,
            &ResolvedDirectory::fresh_cache(Directory { key: svc_key, carriers: vec![url_a.clone()] }, t_pre_join),
        );

        tokio::time::sleep(std::time::Duration::from_millis(10)).await;

        // 3. Admit S2 (already an admin via shared device key) onto `G` (carrier `B`).
        //    `welcomed()` runs `self.merge(&gid)` immediately; S2 MUST stay on `B` and NOT revert `B -> A`!
        let invite_s2 = alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap();
        s2.join(&invite_s2, None).await.unwrap();
        alice.caught_up(&gid.0).await.unwrap();
        s2.caught_up(&gid.0).await.unwrap();
        assert!(s2.admin(&gid.0, &s2.key().0).unwrap(), "S2 must be admin via shared device key");
        assert!(
            s2.inner.read_state().group(&gid.0).unwrap().rec.prev_epoch_ended_at >= t_pre_join,
            "Neon R6 M2 / Astra R6 M4: welcomed group must stamp prev_epoch_ended_at = join time"
        );
        assert_eq!(
            s2.inner.read_state().desired_carrier_for_adoption(&gid.0).unwrap(),
            url_b,
            "Neon R6 M2 / Astra R6 M4: pre-join FreshCache(A) must NOT authorize B -> A rollback on newly welcomed admin"
        );
        assert_eq!(alice.carrier(&gid.0).unwrap(), url_b, "group must stay on B after S2's merge");
        assert_eq!(s2.carrier(&gid.0).unwrap(), url_b);

        // 4. Admit non-admin S3 on `B`, then promote S3's device key to admin -> S3's pre-join `FreshCache(A)`
        //    MUST STILL NOT revert `B -> A`!
        let invite_s3 = alice.invite(&gid.0, crate::INVITE_VALID, None).await.unwrap();
        s3.join(&invite_s3, None).await.unwrap();
        let s3_dev = lmk_proto::Bytes(net.config(3).device.verifying_key().to_bytes().to_vec());
        assert!(alice.change_settings(&gid.0, |s| s.admins.push(s3_dev.clone())).await.unwrap());
        s3.caught_up(&gid.0).await.unwrap();
        assert!(s3.admin(&gid.0, &s3.key().0).unwrap());
        assert_eq!(
            s3.inner.read_state().desired_carrier_for_adoption(&gid.0).unwrap(),
            url_b,
            "Neon R6 M2: promoted joiner's pre-join FreshCache(A) must NOT revert B -> A"
        );

        // 5. A genuine post-join Live(C) observation (`verified_at > join_time`) IS adopted cleanly!
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        *s2_reply.lock().unwrap() = ResolvedDirectory::live(Directory {
            key: svc_key,
            carriers: vec![url_c.clone()],
        });
        s2.inner.refresh_directories().await;
        assert_eq!(
            s2.inner.read_state().desired_carrier_for_adoption(&gid.0).unwrap(),
            url_c,
            "post-join Live(C) observation must still be adopted"
        );
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while alice.carrier(&gid.0).unwrap() != url_c {
                let _ = alice.caught_up(&gid.0).await;
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("welcomed admin must still adopt genuine post-join carrier C");

        alice.shutdown().await.unwrap();
        s2.shutdown().await.unwrap();
        s3.shutdown().await.unwrap();
    }
}
