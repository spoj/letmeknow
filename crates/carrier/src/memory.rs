//! In-memory [`EnvelopeCarrier`] implementation for unit and integration tests (including wipe/eviction/failover).

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
    time::Duration,
};

use lmk_proto::sf;
use sha2::{Digest, Sha256};
use tokio::{sync::Notify, time::Instant};

use crate::{
    BoxFuture, CarrierError, Cursor, EnvelopeCarrier, PullPage, PulledItem, StorageFullScope,
    WatchResult,
};

#[derive(Default)]
struct TagBucket {
    head_seq: u64,
    items: Vec<StoredItem>,
    dedup: HashMap<[u8; 32], u64>,
}

struct StoredItem {
    seq: u64,
    sha256: [u8; 32],
    wire: Vec<u8>,
}

struct State {
    epoch_counter: u64,
    next_seq: u64,
    offline: bool,
    full_tags: HashSet<[u8; 32]>,
    storage_full: Option<(StorageFullScope, Option<Duration>)>,
    tags: HashMap<[u8; 32], TagBucket>,
}

impl State {
    fn new() -> Self {
        Self {
            epoch_counter: 1,
            next_seq: 1,
            offline: false,
            full_tags: HashSet::new(),
            storage_full: None,
            tags: HashMap::new(),
        }
    }

    fn store_epoch(&self) -> String {
        format!("{:016x}", self.epoch_counter)
    }

    fn insert_item(&mut self, tag: &[u8; 32], sha256: [u8; 32], wire: Vec<u8>) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        let bucket = self.tags.entry(*tag).or_default();
        bucket.head_seq = seq;
        bucket.dedup.insert(sha256, seq);
        bucket.items.push(StoredItem { seq, sha256, wire });
        seq
    }

    fn ready_tags(&self, parsed: &[([u8; 32], u64)]) -> Vec<([u8; 32], Cursor)> {
        parsed
            .iter()
            .filter_map(|&(tag, after)| {
                let head = self.tags.get(&tag).map_or(0, |b| b.head_seq);
                (head > after).then_some((tag, Cursor::from_u64(head)))
            })
            .collect()
    }
}

struct Inner {
    state: Mutex<State>,
    notify: Notify,
}

/// Full in-memory [`EnvelopeCarrier`] with global monotonic `seq`, `(tag, sha256)` idempotent dedup,
/// race-free `watch()` wakeups, and test fault-injection helpers (`wipe`, `set_offline`, `evict_tag`).
#[derive(Clone)]
pub struct MemoryCarrier {
    inner: Arc<Inner>,
}

impl Default for MemoryCarrier {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for MemoryCarrier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let st = self.inner.state.lock().unwrap();
        let total: usize = st.tags.values().map(|b| b.items.len()).sum();
        f.debug_struct("MemoryCarrier")
            .field("store_epoch", &st.store_epoch())
            .field("offline", &st.offline)
            .field("item_count", &total)
            .finish()
    }
}

impl MemoryCarrier {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                state: Mutex::new(State::new()),
                notify: Notify::new(),
            }),
        }
    }

    /// Returns the current 16-hex `X-Lmk-Store-Epoch` string.
    pub fn store_epoch(&self) -> String {
        self.inner.state.lock().unwrap().store_epoch()
    }

    /// Simulates a full server storage wipe: clears all stored items and tag metadata, resets `seq`,
    /// rotates `store_epoch`, wakes waiting watchers, and returns the new `store_epoch`.
    pub fn wipe(&self) -> String {
        let epoch = {
            let mut st = self.inner.state.lock().unwrap();
            st.tags.clear();
            st.full_tags.clear();
            st.next_seq = 1;
            st.epoch_counter = st.epoch_counter.wrapping_add(1).max(1);
            st.store_epoch()
        };
        self.inner.notify.notify_waiters();
        epoch
    }

    /// Toggles simulated per-tag `507 Insufficient Storage` (`StorageFullScope::Tag`) for `tag`.
    /// Non-duplicate PUTs to `tag` return `StorageFull { scope: Tag, retry_after: Some(60s) }`,
    /// while idempotent dedup, other tags, `pull`, and `watch` continue working normally.
    pub fn set_tag_full(&self, tag: &[u8; 32], full: bool) {
        let mut st = self.inner.state.lock().unwrap();
        if full {
            st.full_tags.insert(*tag);
        } else {
            st.full_tags.remove(tag);
        }
    }

    /// Toggles simulated carrier-wide `507 Insufficient Storage` on non-duplicate PUTs with the
    /// given `scope` (`Tag` or `Other`) and optional `retry_after`, while `pull` and `watch`
    /// continue working normally. Pass `None` to clear.
    pub fn set_storage_full(
        &self,
        scope: Option<StorageFullScope>,
        retry_after: Option<Duration>,
    ) {
        let mut st = self.inner.state.lock().unwrap();
        st.storage_full = scope.map(|s| (s, retry_after));
    }

    /// Toggles simulated transport outage (`CarrierError::Transport` on all operations) and wakes watchers.
    pub fn set_offline(&self, offline: bool) {
        {
            let mut st = self.inner.state.lock().unwrap();
            st.offline = offline;
        }
        self.inner.notify.notify_waiters();
    }

    /// Returns whether this carrier is currently simulated offline.
    pub fn is_offline(&self) -> bool {
        self.inner.state.lock().unwrap().offline
    }

    /// Evicts all stored items for `tag` while preserving `head_seq` and `store_epoch` (simulating LRU/fair-share eviction).
    /// Returns the number of evicted items.
    pub fn evict_tag(&self, tag: &[u8; 32]) -> usize {
        let mut st = self.inner.state.lock().unwrap();
        let Some(bucket) = st.tags.get_mut(tag) else {
            return 0;
        };
        let removed = bucket.items.len();
        bucket.items.clear();
        bucket.dedup.clear();
        removed
    }

    /// Evicts up to `count` oldest items for `tag` while preserving `head_seq` and `store_epoch`.
    /// Returns the number of evicted items.
    pub fn evict_oldest(&self, tag: &[u8; 32], count: usize) -> usize {
        let mut st = self.inner.state.lock().unwrap();
        let Some(bucket) = st.tags.get_mut(tag) else {
            return 0;
        };
        let n = count.min(bucket.items.len());
        for item in bucket.items.drain(..n) {
            bucket.dedup.remove(&item.sha256);
        }
        n
    }

    /// Returns the total number of envelopes currently stored across all tags.
    pub fn item_count(&self) -> usize {
        self.inner
            .state
            .lock()
            .unwrap()
            .tags
            .values()
            .map(|b| b.items.len())
            .sum()
    }

    /// Returns the number of envelopes currently stored for `tag`.
    pub fn tag_item_count(&self, tag: &[u8; 32]) -> usize {
        self.inner
            .state
            .lock()
            .unwrap()
            .tags
            .get(tag)
            .map_or(0, |b| b.items.len())
    }

    /// Inserts a pre-verified envelope directly (used by internal HTTP mock server tests).
    #[cfg(test)]
    pub(crate) fn insert_raw_for_test(&self, tag: &[u8; 32], wire: Vec<u8>) -> (u64, String) {
        let sha256: [u8; 32] = Sha256::digest(&wire).into();
        let (seq, epoch, inserted) = {
            let mut st = self.inner.state.lock().unwrap();
            let epoch = st.store_epoch();
            match st.tags.get(tag).and_then(|b| b.dedup.get(&sha256).copied()) {
                Some(seq) => (seq, epoch, false),
                None => (st.insert_item(tag, sha256, wire), epoch, true),
            }
        };
        if inserted {
            self.inner.notify.notify_waiters();
        }
        (seq, epoch)
    }

    fn put_signed_sync(
        &self,
        tag: &[u8; 32],
        write_pk: &[u8; 32],
        put_sig: &[u8; 64],
        wire: Vec<u8>,
    ) -> Result<Option<String>, CarrierError> {
        if !sf::is_valid_bucket(wire.len()) {
            return Err(CarrierError::Protocol(format!("envelope length {} is not a valid S&F bucket", wire.len())));
        }
        let sha256: [u8; 32] = Sha256::digest(&wire).into();
        if !sf::verify_put(write_pk, tag, &sha256, put_sig) {
            return Err(CarrierError::Rejected(403, "write auth failed".into()));
        }

        let (epoch, inserted) = {
            let mut st = self.inner.state.lock().unwrap();
            if st.offline {
                return Err(CarrierError::Transport("memory carrier offline".into()));
            }
            let epoch = st.store_epoch();
            if st.tags.get(tag).and_then(|b| b.dedup.get(&sha256)).is_some() {
                (epoch, false)
            } else if let Some((scope, retry_after)) = st.storage_full {
                return Err(CarrierError::StorageFull { scope, retry_after });
            } else if st.full_tags.contains(tag) {
                return Err(CarrierError::StorageFull {
                    scope: StorageFullScope::Tag,
                    retry_after: Some(Duration::from_secs(60)),
                });
            } else {
                st.insert_item(tag, sha256, wire);
                (epoch, true)
            }
        };

        if inserted {
            self.inner.notify.notify_waiters();
        }
        Ok(Some(epoch))
    }

    fn pull_sync(
        &self,
        tag: &[u8; 32],
        cursor: &Cursor,
        limit: usize,
    ) -> Result<PullPage, CarrierError> {
        if limit == 0 {
            return Err(CarrierError::Protocol("pull limit must be at least 1".into()));
        }
        let after = cursor.as_u64()?;
        let effective_limit = limit.min(sf::SF_PULL_MAX_LIMIT as usize);

        let st = self.inner.state.lock().unwrap();
        if st.offline {
            return Err(CarrierError::Transport("memory carrier offline".into()));
        }
        let store_epoch = Some(st.store_epoch());
        let Some(bucket) = st.tags.get(tag) else {
            return Ok(PullPage {
                items: Vec::new(),
                next_cursor: Cursor::from_u64(after),
                has_more: false,
                store_epoch,
            });
        };

        let mut items = Vec::new();
        let mut total_bytes = 9usize; // binary pull response header size
        let mut has_more = false;
        let mut last_seq = after;

        for entry in bucket.items.iter().filter(|it| it.seq > after) {
            if items.len() >= effective_limit {
                has_more = true;
                break;
            }
            let item_bytes = 12usize + entry.wire.len();
            if !items.is_empty() && total_bytes + item_bytes > sf::SF_PULL_MAX_BYTES {
                has_more = true;
                break;
            }
            total_bytes += item_bytes;
            last_seq = entry.seq;
            items.push(PulledItem {
                cursor: Cursor::from_u64(entry.seq),
                wire: entry.wire.clone(),
            });
        }

        let next_seq = if items.is_empty() {
            after.max(bucket.head_seq)
        } else {
            last_seq
        };

        Ok(PullPage {
            items,
            next_cursor: Cursor::from_u64(next_seq),
            has_more,
            store_epoch,
        })
    }

    async fn watch_inner(
        &self,
        tags: &[([u8; 32], Cursor)],
        timeout: Duration,
    ) -> Result<WatchResult, CarrierError> {
        if tags.is_empty() {
            return Err(CarrierError::Protocol("watch requires at least 1 tag".into()));
        }
        if tags.len() > sf::SF_WATCH_MAX_TAGS {
            return Err(CarrierError::Protocol(format!(
                "watch tag count {} exceeds maximum {}",
                tags.len(),
                sf::SF_WATCH_MAX_TAGS
            )));
        }

        let mut parsed = Vec::with_capacity(tags.len());
        let mut seen = HashSet::with_capacity(tags.len());
        for (tag, cursor) in tags {
            if !seen.insert(*tag) {
                return Err(CarrierError::Protocol("duplicate tag in watch request".into()));
            }
            parsed.push((*tag, cursor.as_u64()?));
        }

        let capped_timeout = timeout.min(Duration::from_millis(sf::SF_WATCH_MAX_TIMEOUT_MS));
        let deadline = Instant::now() + capped_timeout;
        let initial_epoch = self.inner.state.lock().unwrap().epoch_counter;

        loop {
            // Register notification BEFORE locking state to eliminate lost wakeups.
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            {
                let st = self.inner.state.lock().unwrap();
                if st.offline {
                    return Err(CarrierError::Transport("memory carrier offline".into()));
                }
                let ready = st.ready_tags(&parsed);
                if !ready.is_empty()
                    || st.epoch_counter != initial_epoch
                    || capped_timeout.is_zero()
                    || Instant::now() >= deadline
                {
                    return Ok(WatchResult { ready, store_epoch: Some(st.store_epoch()) });
                }
            }

            tokio::select! {
                () = &mut notified => {}
                () = tokio::time::sleep_until(deadline) => {
                    let st = self.inner.state.lock().unwrap();
                    if st.offline {
                        return Err(CarrierError::Transport("memory carrier offline".into()));
                    }
                    return Ok(WatchResult { ready: st.ready_tags(&parsed), store_epoch: Some(st.store_epoch()) });
                }
            }
        }
    }
}

impl EnvelopeCarrier for MemoryCarrier {
    fn put_signed<'a>(
        &'a self,
        tag: &'a [u8; 32],
        write_pk: &'a [u8; 32],
        put_sig: &'a [u8; 64],
        wire: Vec<u8>,
    ) -> BoxFuture<'a, Result<Option<String>, CarrierError>> {
        Box::pin(async move { self.put_signed_sync(tag, write_pk, put_sig, wire) })
    }

    fn pull<'a>(
        &'a self,
        tag: &'a [u8; 32],
        cursor: &'a Cursor,
        limit: usize,
    ) -> BoxFuture<'a, Result<PullPage, CarrierError>> {
        Box::pin(async move { self.pull_sync(tag, cursor, limit) })
    }

    fn watch<'a>(
        &'a self,
        tags: &'a [([u8; 32], Cursor)],
        timeout: Duration,
    ) -> BoxFuture<'a, Result<WatchResult, CarrierError>> {
        Box::pin(async move { self.watch_inner(tags, timeout).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seal(k: &sf::CarrierKeys, kind: u8, msg: &[u8]) -> Vec<u8> {
        sf::seal_v1(&k.tag, &k.outer_aead_key, &k.nonce_key, kind, msg).unwrap()
    }

    #[tokio::test]
    async fn put_dedup_paged_pull_max_bucket_and_watch_wakeup() {
        let mem = MemoryCarrier::new();
        let (k1, k2) = (sf::CarrierKeys::from_ikm(&[0x01; 32]), sf::CarrierKeys::from_ikm(&[0x02; 32]));
        let (w1, w2, w3) = (seal(&k1, 1, b"m1"), seal(&k2, 1, b"m2"), seal(&k1, 1, b"m3"));

        let e0 = mem.store_epoch();
        let (pk1, sig1) = sf::put_signature_bytes(&k1.write_sk, &k1.tag, &w1);
        assert_eq!(mem.put_signed(&k1.tag, &pk1, &sig1, w1.clone()).await.unwrap(), Some(e0.clone()));
        assert_eq!(mem.put(&k1.tag, &k1.write_sk, w1.clone()).await.unwrap(), Some(e0));
        assert_eq!(mem.item_count(), 1);
        let mut bad_sig = sig1;
        bad_sig[0] ^= 1;
        assert!(matches!(mem.put_signed(&k1.tag, &pk1, &bad_sig, w1.clone()).await, Err(CarrierError::Rejected(403, _))));
        assert!(matches!(mem.put(&k1.tag, &k2.write_sk, w1.clone()).await, Err(CarrierError::Rejected(403, _))));

        mem.put(&k2.tag, &k2.write_sk, w2).await.unwrap();
        mem.put(&k1.tag, &k1.write_sk, w3.clone()).await.unwrap();
        assert_eq!((mem.item_count(), mem.tag_item_count(&k1.tag)), (3, 2));

        let p1 = mem.pull(&k1.tag, &Cursor::empty(), 1).await.unwrap();
        assert!(p1.has_more && p1.items.len() == 1 && p1.items[0].cursor == Cursor::from_u64(1) && p1.items[0].wire == w1 && p1.next_cursor == Cursor::from_u64(1));
        let p2 = mem.pull(&k1.tag, &p1.next_cursor, 10).await.unwrap();
        assert!(!p2.has_more && p2.items.len() == 1 && p2.items[0].cursor == Cursor::from_u64(3) && p2.items[0].wire == w3 && p2.next_cursor == Cursor::from_u64(3));

        // Watch timeout & live wake.
        let k3 = sf::CarrierKeys::from_ikm(&[0x11; 32]);
        assert!(mem.watch(&[(k3.tag, Cursor::empty())], Duration::from_millis(30)).await.unwrap().ready.is_empty());
        let (mw, t1, t3) = (mem.clone(), k1.tag, k3.tag);
        let h = tokio::spawn(async move { mw.watch(&[(t1, Cursor::from_u64(3)), (t3, Cursor::empty())], Duration::from_secs(5)).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        mem.put(&k3.tag, &k3.write_sk, seal(&k3, 2, b"wake")).await.unwrap();
        assert_eq!(h.await.unwrap().unwrap().ready, vec![(k3.tag, Cursor::from_u64(4))]);

        // Max-bucket pull pagination respects SF_PULL_MAX_BYTES.
        let km = sf::CarrierKeys::from_ikm(&[0x77; 32]);
        let max_b = *sf::SF_BUCKETS.last().unwrap();
        assert_eq!(max_b, (16 << 20) + (64 << 10));
        mem.put(&km.tag, &km.write_sk, vec![0xaa; max_b]).await.unwrap();
        mem.put(&km.tag, &km.write_sk, vec![0xbb; max_b]).await.unwrap();
        let mp1 = mem.pull(&km.tag, &Cursor::empty(), 10).await.unwrap();
        let mp2 = mem.pull(&km.tag, &mp1.next_cursor, 10).await.unwrap();
        assert!(mp1.has_more && mp1.items.len() == 1 && !mp2.has_more && mp2.items.len() == 1);
    }

    #[tokio::test]
    async fn wipe_eviction_offline_and_storage_full_fault_injection() {
        let mem = MemoryCarrier::new();
        let (k, k2) = (sf::CarrierKeys::from_ikm(&[0x55; 32]), sf::CarrierKeys::from_ikm(&[0x82; 32]));
        let (w1, w2, w3) = (seal(&k, 1, b"a"), seal(&k, 1, b"b"), seal(&k2, 1, b"c"));

        let epoch1 = mem.put(&k.tag, &k.write_sk, w1.clone()).await.unwrap().unwrap();
        mem.put(&k.tag, &k.write_sk, w2.clone()).await.unwrap();
        assert_eq!((mem.evict_tag(&k.tag), mem.item_count()), (2, 0));
        let ae = mem.pull(&k.tag, &Cursor::empty(), 10).await.unwrap();
        assert!(ae.items.is_empty() && ae.next_cursor == Cursor::from_u64(2) && ae.store_epoch.as_deref() == Some(epoch1.as_str()));

        mem.put(&k.tag, &k.write_sk, w1.clone()).await.unwrap();
        assert_eq!(mem.pull(&k.tag, &Cursor::from_u64(2), 10).await.unwrap().items[0].cursor, Cursor::from_u64(3));

        // Wipe wakes active watcher immediately on store_epoch rotation and resets seq to 1.
        let (mw, tw) = (mem.clone(), k.tag);
        let wipe_watch = tokio::spawn(async move { mw.watch(&[(tw, Cursor::from_u64(3))], Duration::from_secs(25)).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let epoch2 = mem.wipe();
        let woke = tokio::time::timeout(Duration::from_secs(2), wipe_watch).await.expect("wipe wake").unwrap().unwrap();
        assert!(woke.ready.is_empty() && woke.store_epoch.as_deref() == Some(epoch2.as_str()) && epoch1 != epoch2 && mem.item_count() == 0);
        assert_eq!(mem.put(&k.tag, &k.write_sk, w1.clone()).await.unwrap(), Some(epoch2));
        assert_eq!(mem.pull(&k.tag, &Cursor::empty(), 10).await.unwrap().items[0].cursor, Cursor::from_u64(1));

        // Offline wakes watcher with Transport error.
        let (mw, tw) = (mem.clone(), k.tag);
        let off_watch = tokio::spawn(async move { mw.watch(&[(tw, Cursor::from_u64(1))], Duration::from_secs(5)).await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        mem.set_offline(true);
        assert!(mem.is_offline() && matches!(off_watch.await.unwrap(), Err(CarrierError::Transport(_))) && matches!(mem.pull(&k.tag, &Cursor::empty(), 10).await, Err(CarrierError::Transport(_))));
        mem.set_offline(false);

        // Tag-scoped vs Other-scoped 507 StorageFull keep dedup/other tags/reads alive.
        mem.set_tag_full(&k.tag, true);
        let err = mem.put(&k.tag, &k.write_sk, w2.clone()).await.unwrap_err();
        assert_eq!(err, CarrierError::StorageFull { scope: StorageFullScope::Tag, retry_after: Some(Duration::from_secs(60)) });
        assert!(!err.is_breaker_trip() && err.is_tag_full());
        assert!(mem.put(&k.tag, &k.write_sk, w1).await.is_ok() && mem.put(&k2.tag, &k2.write_sk, w3).await.is_ok());
        assert_eq!(mem.pull(&k.tag, &Cursor::empty(), 10).await.unwrap().items.len(), 1);
        assert_eq!(mem.watch(&[(k2.tag, Cursor::empty())], Duration::from_millis(50)).await.unwrap().ready.len(), 1);

        mem.set_tag_full(&k.tag, false);
        mem.set_storage_full(Some(StorageFullScope::Other), Some(Duration::from_secs(30)));
        let err = mem.put(&k.tag, &k.write_sk, w2.clone()).await.unwrap_err();
        assert_eq!(err, CarrierError::StorageFull { scope: StorageFullScope::Other, retry_after: Some(Duration::from_secs(30)) });
        assert!(!err.is_breaker_trip() && !err.is_tag_full() && mem.pull(&k2.tag, &Cursor::empty(), 10).await.unwrap().items.len() == 1);
        mem.set_storage_full(None, None);
        assert!(mem.put(&k.tag, &k.write_sk, w2).await.is_ok());
    }
}
