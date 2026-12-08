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
            let existing = st.tags.get(tag).and_then(|b| b.dedup.get(&sha256).copied());
            if let Some(seq) = existing {
                (seq, epoch, false)
            } else {
                let seq = st.next_seq;
                st.next_seq += 1;
                let bucket = st.tags.entry(*tag).or_default();
                bucket.head_seq = seq;
                bucket.dedup.insert(sha256, seq);
                bucket.items.push(StoredItem { seq, sha256, wire });
                (seq, epoch, true)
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
            return Err(CarrierError::Protocol(format!(
                "envelope length {} is not a valid S&F bucket",
                wire.len()
            )));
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
                let seq = st.next_seq;
                st.next_seq += 1;
                let bucket = st.tags.entry(*tag).or_default();
                bucket.head_seq = seq;
                bucket.dedup.insert(sha256, seq);
                bucket.items.push(StoredItem { seq, sha256, wire });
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
                let ready: Vec<([u8; 32], Cursor)> = parsed
                    .iter()
                    .filter_map(|&(tag, after)| {
                        let head = st.tags.get(&tag).map_or(0, |b| b.head_seq);
                        (head > after).then_some((tag, Cursor::from_u64(head)))
                    })
                    .collect();
                if !ready.is_empty()
                    || st.epoch_counter != initial_epoch
                    || capped_timeout.is_zero()
                    || Instant::now() >= deadline
                {
                    return Ok(WatchResult {
                        ready,
                        store_epoch: Some(st.store_epoch()),
                    });
                }
            }

            tokio::select! {
                () = &mut notified => {}
                () = tokio::time::sleep_until(deadline) => {
                    let st = self.inner.state.lock().unwrap();
                    if st.offline {
                        return Err(CarrierError::Transport("memory carrier offline".into()));
                    }
                    let ready = parsed
                        .iter()
                        .filter_map(|&(tag, after)| {
                            let head = st.tags.get(&tag).map_or(0, |b| b.head_seq);
                            (head > after).then_some((tag, Cursor::from_u64(head)))
                        })
                        .collect();
                    return Ok(WatchResult {
                        ready,
                        store_epoch: Some(st.store_epoch()),
                    });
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

    #[tokio::test]
    async fn put_dedup_global_seq_and_paged_pull() {
        let mem = MemoryCarrier::new();
        let k1 = sf::CarrierKeys::from_ikm(&[0x01; 32]);
        let k2 = sf::CarrierKeys::from_ikm(&[0x02; 32]);

        let w1 = sf::seal_v1(&k1.tag, &k1.outer_aead_key, &k1.nonce_key, 1, b"m1").unwrap();
        let w2 = sf::seal_v1(&k2.tag, &k2.outer_aead_key, &k2.nonce_key, 1, b"m2").unwrap();
        let w3 = sf::seal_v1(&k1.tag, &k1.outer_aead_key, &k1.nonce_key, 1, b"m3").unwrap();

        let e0 = mem.store_epoch();
        let (pk1, sig1) = sf::put_signature_bytes(&k1.write_sk, &k1.tag, &w1);
        assert_eq!(mem.put_signed(&k1.tag, &pk1, &sig1, w1.clone()).await.unwrap(), Some(e0.clone()));
        // Idempotent duplicate on same tag (via `put` wrapper) does not increment seq or item_count.
        assert_eq!(mem.put(&k1.tag, &k1.write_sk, w1.clone()).await.unwrap(), Some(e0.clone()));
        assert_eq!(mem.item_count(), 1);
        // Tampered precomputed signature is rejected 403.
        let mut bad_sig = sig1;
        bad_sig[0] ^= 1;
        assert!(matches!(
            mem.put_signed(&k1.tag, &pk1, &bad_sig, w1.clone()).await,
            Err(CarrierError::Rejected(403, _))
        ));

        // Interleaved tag bumps global monotonic seq: k2 gets seq 2, k1's second message gets seq 3.
        mem.put(&k2.tag, &k2.write_sk, w2.clone()).await.unwrap();
        mem.put(&k1.tag, &k1.write_sk, w3.clone()).await.unwrap();
        assert_eq!(mem.item_count(), 3);
        assert_eq!(mem.tag_item_count(&k1.tag), 2);

        let p1 = mem.pull(&k1.tag, &Cursor::empty(), 1).await.unwrap();
        assert!(p1.has_more);
        assert_eq!(p1.items.len(), 1);
        assert_eq!(p1.items[0].cursor, Cursor::from_u64(1));
        assert_eq!(p1.items[0].wire, w1);
        assert_eq!(p1.next_cursor, Cursor::from_u64(1));

        let p2 = mem.pull(&k1.tag, &p1.next_cursor, 10).await.unwrap();
        assert!(!p2.has_more);
        assert_eq!(p2.items.len(), 1);
        assert_eq!(p2.items[0].cursor, Cursor::from_u64(3));
        assert_eq!(p2.items[0].wire, w3);
        assert_eq!(p2.next_cursor, Cursor::from_u64(3));

        // Wrong signing key is rejected 403.
        assert!(matches!(
            mem.put(&k1.tag, &k2.write_sk, w1).await,
            Err(CarrierError::Rejected(403, _))
        ));
    }

    #[tokio::test]
    async fn watch_wakes_on_put_and_respects_timeout() {
        let mem = MemoryCarrier::new();
        let k1 = sf::CarrierKeys::from_ikm(&[0x11; 32]);
        let k2 = sf::CarrierKeys::from_ikm(&[0x22; 32]);

        // Timeout with no arrivals returns empty ready list.
        let res = mem
            .watch(&[(k1.tag, Cursor::empty())], Duration::from_millis(30))
            .await
            .unwrap();
        assert!(res.ready.is_empty());

        // Spawn watcher across 2 tags, then put on tag 2.
        let mem_w = mem.clone();
        let t1 = k1.tag;
        let t2 = k2.tag;
        let handle = tokio::spawn(async move {
            mem_w
                .watch(&[(t1, Cursor::empty()), (t2, Cursor::empty())], Duration::from_secs(5))
                .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        let w = sf::seal_v1(&k2.tag, &k2.outer_aead_key, &k2.nonce_key, 2, b"wake").unwrap();
        mem.put(&k2.tag, &k2.write_sk, w).await.unwrap();

        let woke = handle.await.unwrap().unwrap();
        assert_eq!(woke.ready, vec![(k2.tag, Cursor::from_u64(1))]);
    }

    #[tokio::test]
    async fn wipe_eviction_and_offline_fault_injection() {
        let mem = MemoryCarrier::new();
        let k = sf::CarrierKeys::from_ikm(&[0x55; 32]);
        let w1 = sf::seal_v1(&k.tag, &k.outer_aead_key, &k.nonce_key, 1, b"a").unwrap();
        let w2 = sf::seal_v1(&k.tag, &k.outer_aead_key, &k.nonce_key, 1, b"b").unwrap();

        let epoch1 = mem.put(&k.tag, &k.write_sk, w1.clone()).await.unwrap().unwrap();
        mem.put(&k.tag, &k.write_sk, w2.clone()).await.unwrap();
        assert_eq!(mem.item_count(), 2);

        // Evict tag keeps head_seq and store_epoch intact.
        assert_eq!(mem.evict_tag(&k.tag), 2);
        assert_eq!(mem.item_count(), 0);
        let after_evict = mem.pull(&k.tag, &Cursor::empty(), 10).await.unwrap();
        assert!(after_evict.items.is_empty());
        assert_eq!(after_evict.next_cursor, Cursor::from_u64(2));
        assert_eq!(after_evict.store_epoch.as_deref(), Some(epoch1.as_str()));

        // Re-upload succeeds after eviction (dedup cleared with evicted items) with seq 3.
        mem.put(&k.tag, &k.write_sk, w1.clone()).await.unwrap();
        let p = mem.pull(&k.tag, &Cursor::from_u64(2), 10).await.unwrap();
        assert_eq!(p.items.len(), 1);
        assert_eq!(p.items[0].cursor, Cursor::from_u64(3));

        // Wipe wakes an active watcher immediately even when `ready` is empty (store_epoch rotated).
        let mem_wipe = mem.clone();
        let tag_wipe = k.tag;
        let wipe_watch = tokio::spawn(async move {
            mem_wipe
                .watch(&[(tag_wipe, Cursor::from_u64(3))], Duration::from_secs(25))
                .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        // Wipe clears everything, resets seq to 1, rotates store_epoch.
        let epoch2 = mem.wipe();
        let woke_on_wipe = tokio::time::timeout(Duration::from_secs(2), wipe_watch)
            .await
            .expect("watch must wake immediately on store_epoch rotation")
            .unwrap()
            .unwrap();
        assert!(woke_on_wipe.ready.is_empty());
        assert_eq!(woke_on_wipe.store_epoch.as_deref(), Some(epoch2.as_str()));
        assert_ne!(epoch1, epoch2);
        assert_eq!(mem.item_count(), 0);
        assert_eq!(mem.put(&k.tag, &k.write_sk, w1).await.unwrap(), Some(epoch2));
        let p = mem.pull(&k.tag, &Cursor::empty(), 10).await.unwrap();
        assert_eq!(p.items.len(), 1);
        assert_eq!(p.items[0].cursor, Cursor::from_u64(1));

        // Offline wakes active watchers with Transport error.
        let mem_w = mem.clone();
        let tag = k.tag;
        let handle = tokio::spawn(async move {
            mem_w
                .watch(&[(tag, Cursor::from_u64(1))], Duration::from_secs(5))
                .await
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        mem.set_offline(true);
        assert!(mem.is_offline());
        assert!(matches!(handle.await.unwrap(), Err(CarrierError::Transport(_))));
        assert!(matches!(
            mem.pull(&k.tag, &Cursor::empty(), 10).await,
            Err(CarrierError::Transport(_))
        ));

        mem.set_offline(false);
        assert!(mem.pull(&k.tag, &Cursor::empty(), 10).await.is_ok());
    }

    #[tokio::test]
    async fn pull_respects_sf_pull_max_bytes_with_max_bucket_items() {
        let mem = MemoryCarrier::new();
        let k = sf::CarrierKeys::from_ikm(&[0x77; 32]);
        let big_payload_1 = vec![0xaa; 16 << 20];
        let big_payload_2 = vec![0xbb; 16 << 20];
        let w1 = sf::seal_v1(&k.tag, &k.outer_aead_key, &k.nonce_key, 1, &big_payload_1).unwrap();
        let w2 = sf::seal_v1(&k.tag, &k.outer_aead_key, &k.nonce_key, 1, &big_payload_2).unwrap();
        assert_eq!(w1.len(), (16 << 20) + (64 << 10));

        mem.put(&k.tag, &k.write_sk, w1).await.unwrap();
        mem.put(&k.tag, &k.write_sk, w2).await.unwrap();

        // Both items together exceed SF_PULL_MAX_BYTES (16 MiB + 128 KiB), so pull returns 1 with has_more=true.
        let p1 = mem.pull(&k.tag, &Cursor::empty(), 10).await.unwrap();
        assert_eq!(p1.items.len(), 1);
        assert!(p1.has_more);
        assert_eq!(p1.next_cursor, Cursor::from_u64(1));

        let p2 = mem.pull(&k.tag, &p1.next_cursor, 10).await.unwrap();
        assert_eq!(p2.items.len(), 1);
        assert!(!p2.has_more);
        assert_eq!(p2.next_cursor, Cursor::from_u64(2));
    }

    #[tokio::test]
    async fn storage_full_fault_injection_distinguishes_tag_and_other_and_keeps_reads_alive() {
        let mem = MemoryCarrier::new();
        let k1 = sf::CarrierKeys::from_ikm(&[0x81; 32]);
        let k2 = sf::CarrierKeys::from_ikm(&[0x82; 32]);
        let w1 = sf::seal_v1(&k1.tag, &k1.outer_aead_key, &k1.nonce_key, 1, b"m1").unwrap();
        let w2 = sf::seal_v1(&k1.tag, &k1.outer_aead_key, &k1.nonce_key, 1, b"m2").unwrap();
        let w3 = sf::seal_v1(&k2.tag, &k2.outer_aead_key, &k2.nonce_key, 1, b"m3").unwrap();

        mem.put(&k1.tag, &k1.write_sk, w1.clone()).await.unwrap();

        // Mark only k1's tag full: new PUT to k1 fails with Tag scope; dedup, k2 PUT, pull, and watch succeed.
        mem.set_tag_full(&k1.tag, true);
        let err = mem.put(&k1.tag, &k1.write_sk, w2.clone()).await.unwrap_err();
        assert_eq!(
            err,
            CarrierError::StorageFull {
                scope: StorageFullScope::Tag,
                retry_after: Some(Duration::from_secs(60)),
            }
        );
        assert!(!err.is_breaker_trip());
        assert!(err.is_tag_full());
        assert!(mem.put(&k1.tag, &k1.write_sk, w1).await.is_ok());
        assert!(mem.put(&k2.tag, &k2.write_sk, w3.clone()).await.is_ok());
        assert_eq!(mem.pull(&k1.tag, &Cursor::empty(), 10).await.unwrap().items.len(), 1);
        assert_eq!(
            mem.watch(&[(k2.tag, Cursor::empty())], Duration::from_millis(50))
                .await
                .unwrap()
                .ready
                .len(),
            1
        );

        // Global Other-scoped storage full rejects new PUTs on all tags, keeps reads alive.
        mem.set_tag_full(&k1.tag, false);
        mem.set_storage_full(Some(StorageFullScope::Other), Some(Duration::from_secs(30)));
        let err = mem.put(&k1.tag, &k1.write_sk, w2.clone()).await.unwrap_err();
        assert_eq!(
            err,
            CarrierError::StorageFull {
                scope: StorageFullScope::Other,
                retry_after: Some(Duration::from_secs(30)),
            }
        );
        assert!(!err.is_breaker_trip());
        assert!(!err.is_tag_full());
        assert_eq!(mem.pull(&k2.tag, &Cursor::empty(), 10).await.unwrap().items.len(), 1);

        mem.set_storage_full(None, None);
        assert!(mem.put(&k1.tag, &k1.write_sk, w2).await.is_ok());
    }
}
