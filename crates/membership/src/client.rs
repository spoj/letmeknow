//! A client of the membership service's HTTPS routes, with caller-owned trust anchors, never a shared history cache. What
//! a route answers is checked here against the service's key: pages, heads, refusals and expiries count only when it
//! signed them, and a reply it did not sign is `WrongDirectory`.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use ed25519_dalek::{Signature, VerifyingKey};
use lmk_proto::{
    Bytes, clock, directory::Directory, group::Service, head::{self, Head},
    membership::{self, Answer, Append, Appended, Expiry, Heads, Known, Moved, Page, Read, refusal_message},
};
use n0_future::boxed::BoxFuture;
use serde::{Serialize, de::DeserializeOwned};
use tokio::sync::Semaphore;

use crate::{Expired, Frontier, Refused, Unsupported, WrongDirectory, WrongLog};

/// Provenance of a [`ResolvedDirectory`] lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectorySource {
    /// Freshly fetched live over HTTPS on this call.
    Live,
    /// Served from a sibling's `< FRESH` disk cache copy; `verified_at` is the cache file's mtime.
    FreshCache,
    /// Offline fallback returned after a fetch failure (stale disk copy or built-in directory).
    OfflineFallback,
}

/// A resolved directory along with its observation provenance and freshness timestamp.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedDirectory {
    pub dir: Directory,
    /// When `dir` was observed on this machine (local wall-clock ms since Unix epoch, matching filesystem mtime),
    /// or `0` for offline/built-in fallback.
    pub verified_at: u64,
    /// Provenance of this directory observation.
    pub source: DirectorySource,
}

impl ResolvedDirectory {
    /// Marks a directory freshly fetched from the live network.
    pub fn live(dir: Directory) -> Self {
        Self::live_at(dir, clock::now())
    }

    /// Marks a directory fetched from the live network whose HTTP request started at `started_at_ms`
    /// (machine-local wall clock captured BEFORE sending the GET, so a delayed response generated while an old
    /// carrier was current can never postdate its retirement, Astra R8 M6).
    pub fn live_at(dir: Directory, started_at_ms: u64) -> Self {
        Self { dir, verified_at: started_at_ms.max(1), source: DirectorySource::Live }
    }

    /// Marks a directory served from a sibling's `< FRESH` disk cache file at its modification time.
    pub fn fresh_cache(dir: Directory, verified_at: u64) -> Self {
        Self { dir, verified_at, source: DirectorySource::FreshCache }
    }

    /// Marks an offline fallback directory (stale disk copy or built-in directory after a fetch error).
    pub fn offline_fallback(dir: Directory) -> Self {
        Self { dir, verified_at: 0, source: DirectorySource::OfflineFallback }
    }
}

/// Resolves a domain to the directory its service publishes, with explicit freshness/provenance metadata.
pub type Resolve = Arc<dyn Fn(String) -> BoxFuture<Result<ResolvedDirectory>> + Send + Sync>;

/// Posts a body to a route of the membership service at a domain, and answers the reply, as `answered` reads it.
pub type Post = Arc<dyn Fn(String, &'static str, Vec<u8>) -> BoxFuture<Result<Vec<u8>>> + Send + Sync>;

/// The reply of a route from its status and body, which a shell reads no further than `MAX_BODY` plus one byte.
pub fn answered(domain: &str, status: u16, body: Vec<u8>) -> Result<Vec<u8>> {
    match status {
        200 => {
            ensure!(body.len() <= membership::MAX_BODY, "the membership service at {domain} sent more than a reply may be");
            Ok(body)
        }
        404 => Err(Unsupported(domain.into()).into()),
        _ => bail!("the membership service at {domain} answered {status}"),
    }
}

/// Default per-request timeout for direct Plane 1 HTTPS membership requests.
pub const DIRECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default per-request timeout for proxied Plane 1 HTTPS membership requests.
pub const PROXIED_TIMEOUT: Duration = Duration::from_secs(15);

/// Posts over https, for at most 30 s a request, on a client that trusts what its roots say.
pub fn https(http: reqwest::Client) -> Post {
    https_with_timeout(http, Duration::from_secs(30))
}

/// Posts over https with an explicit per-request `timeout`, on a client that trusts what its roots say.
pub fn https_with_timeout(http: reqwest::Client, timeout: Duration) -> Post {
    Arc::new(move |domain: String, route: &'static str, body: Vec<u8>| -> BoxFuture<Result<Vec<u8>>> {
        let http = http.clone();
        Box::pin(async move {
            let mut response = http.post(format!("https://{domain}{route}")).body(body)
                .timeout(timeout).send().await?;
            let status = response.status().as_u16();
            let mut reply = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                reply.extend_from_slice(&chunk);
                if reply.len() > membership::MAX_BODY {
                    break;
                }
            }
            answered(&domain, status, reply)
        })
    })
}

/// The directory of a service: what its domain publishes, which must name the service's key.
pub async fn directory(resolve: &Resolve, service: &Service) -> Result<Directory> {
    let Service::Serve { key, domain, .. } = service else { bail!("unsupported membership service") };
    let resolved = resolve(domain.clone()).await?;
    if resolved.dir.key.as_slice() != key.0.as_slice() {
        return Err(WrongDirectory(domain.clone()).into());
    }
    Ok(resolved.dir)
}

/// Requests in flight to one service: three pages and their requests fit the 16 MiB a service takes in flight from one
/// source by default, past which it answers at once with a 503.
const IN_FLIGHT: usize = 3;

/// How long an HTTP 404 (`Unsupported`) suppresses requests before re-probing, so a transient proxy
/// or CDN 404 does not permanently disable Plane 1 until restart.
pub const UNSUPPORTED_BACKOFF: Duration = Duration::from_secs(10 * 60);

#[derive(Clone)]
pub struct ServeClient {
    inner: Arc<Inner>,
    timeout: Option<Duration>,
}

struct Inner {
    post: Post,
    domain: String,
    key: VerifyingKey,
    sets_clock: bool,
    slots: Semaphore,
    /// When a route answered 404, suppress further requests until this deadline before re-probing.
    stopped: Mutex<Option<(tokio::time::Instant, Unsupported)>>,
}

impl Inner {
    fn check_stopped(&self) -> Result<()> {
        let mut guard = self.stopped.lock().unwrap();
        if let Some((until, unsupported)) = guard.as_ref() {
            if tokio::time::Instant::now() < *until {
                return Err(unsupported.clone().into());
            }
            *guard = None;
        }
        Ok(())
    }
}

impl ServeClient {
    pub fn for_service(post: Post, service: &Service, sets_clock: bool) -> Result<Self> {
        let Service::Serve { key, domain, .. } = service else { bail!("unsupported membership service") };
        let key = VerifyingKey::from_bytes(key.0.as_slice().try_into().context("a service key is 32 bytes")?).context("a service key")?;
        Ok(Self {
            inner: Arc::new(Inner { post, domain: domain.clone(), key, sets_clock, slots: Semaphore::new(IN_FLIGHT), stopped: Mutex::new(None) }),
            timeout: None,
        })
    }

    /// Returns a handle sharing the same underlying client state with an explicit per-request `timeout`.
    pub fn with_timeout(&self, timeout: Duration) -> Self {
        Self { inner: self.inner.clone(), timeout: Some(timeout) }
    }

    /// Posts a body to a route and answers its reply. A refusal or an expiry must be signed, and an expiry is of the one
    /// log the request is for: `heads` names many logs, and its expiries come in its answer.
    async fn request<T: DeserializeOwned>(&self, route: &'static str, body: Vec<u8>, log_ref: Option<[u8; 32]>) -> Result<T> {
        self.inner.check_stopped()?;
        let exec = async {
            let _slot = self.inner.slots.acquire().await?;
            self.inner.check_stopped()?;
            let res = (self.inner.post)(self.inner.domain.clone(), route, body.clone()).await;
            if let Err(ref error) = res
                && let Some(unsupported) = error.downcast_ref::<Unsupported>()
            {
                *self.inner.stopped.lock().unwrap() = Some((
                    tokio::time::Instant::now() + UNSUPPORTED_BACKOFF,
                    unsupported.clone(),
                ));
            }
            res
        };
        let reply = match self.timeout {
            Some(limit) => match tokio::time::timeout(limit, exec).await {
                Ok(res) => res?,
                Err(_) => bail!("the membership service at {} timed out", self.inner.domain),
            },
            None => exec.await?,
        };
        match serde_json::from_slice::<Answer<T>>(&reply).map_err(|_| anyhow!("an invalid membership reply"))? {
            Answer::Ok(value) => Ok(value),
            Answer::Refused { refusal, sig } => {
                let signed = Signature::from_slice(&sig.0).is_ok_and(|sig| self.inner.key.verify_strict(&refusal_message(refusal, &body), &sig).is_ok());
                ensure!(signed, WrongDirectory(self.inner.domain.clone()));
                Err(Refused(refusal).into())
            }
            Answer::Expired { sig } => {
                let Some(log_ref) = log_ref else { bail!("an invalid membership reply") };
                ensure!(Expiry { log_ref, sig }.verify(&self.inner.key), WrongDirectory(self.inner.domain.clone()));
                Err(Expired(log_ref).into())
            }
        }
    }

    /// Appends entries to a log, at least one.
    pub async fn append(&self, capability: &[u8; 32], entries: &[Vec<u8>]) -> Result<Appended> {
        ensure!((1..=membership::APPEND_ROWS).contains(&entries.len())
            && entries.iter().all(|e| !e.is_empty() && e.len() <= membership::MAX_ENTRY)
            && entries.iter().map(Vec::len).sum::<usize>() <= membership::APPEND_BYTES, Refused(lmk_proto::membership::Refusal::Size));
        let sent = clock::now();
        let body = json(&Append { capability: *capability, entries: entries.iter().cloned().map(Bytes).collect() })?;
        let appended: Appended = self.request("/membership/6/append", body, Some(head::reference(self.inner.key.as_bytes(), capability))).await?;
        ensure!(appended.head.verify(&self.inner.key), WrongDirectory(self.inner.domain.clone()));
        Frontier::empty(*self.inner.key.as_bytes(), head::reference(self.inner.key.as_bytes(), capability)).check(&appended.head, None)?;
        self.heard(sent, &appended.head);
        Ok(appended)
    }

    pub async fn read(&self, capability: &[u8; 32], anchor: &Frontier) -> Result<Page> {
        ensure!(anchor.service() == self.inner.key.as_bytes() && anchor.log_ref() == &head::reference(self.inner.key.as_bytes(), capability), WrongLog);
        let sent = clock::now();
        let body = json(&Read { capability: *capability, after: anchor.length() })?;
        let page: Page = self.request("/membership/6/read", body, Some(*anchor.log_ref())).await?;
        ensure!(page.head.verify(&self.inner.key), WrongDirectory(self.inner.domain.clone()));
        let page = anchor.verify_page(page)?;
        self.heard(sent, &page.head);
        Ok(page)
    }

    /// The head of each log, or its expiry once the service let it go, in the order asked, from one request per
    /// `HEAD_LOGS` logs. Each is asked at a length no log has, so that the service answers every one, signed: one with no
    /// answer the service's key signed is `WrongDirectory`.
    pub async fn heads(&self, capabilities: &[[u8; 32]]) -> Result<Vec<Result<Head, Expiry>>> {
        let mut answers = Vec::new();
        for chunk in capabilities.chunks(membership::HEAD_LOGS) {
            let sent = clock::now();
            let logs = chunk.iter().map(|capability| Known(*capability, u64::MAX)).collect();
            let Moved { heads, expired } = self.request("/membership/6/heads", json(&Heads { logs })?, None).await?;
            for capability in chunk {
                let log_ref = head::reference(self.inner.key.as_bytes(), capability);
                if let Some(head) = heads.iter().find(|head| head.log_ref == log_ref && head.verify(&self.inner.key)) {
                    self.heard(sent, head);
                    answers.push(Ok(head.clone()));
                    continue;
                }
                let expiry = expired.iter().find(|expiry| expiry.log_ref == log_ref && expiry.verify(&self.inner.key));
                answers.push(Err(expiry.cloned().ok_or_else(|| WrongDirectory(self.inner.domain.clone()))?));
            }
        }
        Ok(answers)
    }

    fn heard(&self, sent: u64, head: &Head) {
        if self.inner.sets_clock {
            clock::heard(sent, clock::now(), head.time);
        }
    }
}

fn json<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(value)?)
}
