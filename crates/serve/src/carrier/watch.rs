//! 64-shard zero-DB-polling [`WatchHub`] for `/sf/1/watch`.
//!
//! Protocol (race-free subscribe-before-check):
//! 1. Caller subscribes [`WatchGuard`]s for all watched tags BEFORE querying the DB.
//! 2. Caller executes one batched RO query for current `head_seq` values and immediately drops
//!    the RO connection.
//! 3. If any tag already has `head_seq > after` or `timeout_ms == 0`, caller returns immediately.
//! 4. Otherwise caller awaits [`WatchHub::wait_any`], holding zero DB connections.
//!    `MailboxStore::put` calls [`WatchHub::notify`] post-commit.
//! 5. Dropping [`WatchGuard`] decrements the tag's waiter refcount and prunes empty entries.

use std::{
    collections::HashMap,
    fmt,
    future::{Future, poll_fn},
    sync::{Arc, Mutex},
    task::Poll,
};

use tokio::{
    sync::watch,
    time::{Instant, timeout_at},
};

const SHARDS: usize = 64;

struct WatchEntry {
    tx: watch::Sender<u64>,
    waiters: usize,
}

struct Inner {
    shards: [Mutex<HashMap<[u8; 32], WatchEntry>>; SHARDS],
}

/// Sharded in-memory wakeup hub mapping mailbox tags to monotonic `head_seq` watch channels.
#[derive(Clone)]
pub struct WatchHub(Arc<Inner>);

impl Default for WatchHub {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for WatchHub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WatchHub")
            .field("active_tags", &self.active_tags())
            .finish()
    }
}

impl WatchHub {
    pub fn new() -> Self {
        Self(Arc::new(Inner {
            shards: std::array::from_fn(|_| Mutex::new(HashMap::new())),
        }))
    }

    #[inline]
    fn shard_index(tag: &[u8; 32]) -> usize {
        (tag[0] as usize) & (SHARDS - 1)
    }

    /// Subscribes to head updates for `tag`. Must be called BEFORE checking the DB so no commit
    /// between the DB read and awaiting can be missed.
    pub fn subscribe(&self, tag: [u8; 32]) -> WatchGuard {
        let idx = Self::shard_index(&tag);
        let rx = {
            let mut map = self.0.shards[idx].lock().unwrap();
            let entry = map.entry(tag).or_insert_with(|| WatchEntry {
                tx: watch::channel(0u64).0,
                waiters: 0,
            });
            entry.waiters += 1;
            entry.tx.subscribe()
        };
        WatchGuard {
            hub: self.0.clone(),
            tag,
            rx,
        }
    }

    /// Notifies active waiters for `tag` after a committed `put` produces `new_seq`.
    /// Does not allocate or insert entries when no waiters exist.
    pub fn notify(&self, tag: &[u8; 32], new_seq: u64) {
        let idx = Self::shard_index(tag);
        let map = self.0.shards[idx].lock().unwrap();
        if let Some(entry) = map.get(tag) {
            entry.tx.send_if_modified(|current| {
                if new_seq > *current {
                    *current = new_seq;
                    true
                } else {
                    false
                }
            });
        }
    }

    /// Waits until at least one guard observes `head > after` or `deadline` expires.
    ///
    /// Returns all `(tag, head)` pairs currently above their corresponding `after` threshold
    /// (empty on timeout).
    pub async fn wait_any(
        guards: &mut [WatchGuard],
        afters: &[u64],
        deadline: Instant,
    ) -> Vec<([u8; 32], u64)> {
        debug_assert_eq!(guards.len(), afters.len());
        if guards.is_empty() {
            return Vec::new();
        }
        loop {
            let mut ready = Vec::new();
            for (guard, &after) in guards.iter_mut().zip(afters.iter()) {
                let head = *guard.rx.borrow_and_update();
                if head > after {
                    ready.push((guard.tag, head));
                }
            }
            if !ready.is_empty() {
                return ready;
            }
            if Instant::now() >= deadline {
                return Vec::new();
            }

            let wait = async {
                let mut futs: Vec<_> = guards.iter_mut().map(|g| Box::pin(g.rx.changed())).collect();
                poll_fn(|cx| {
                    for fut in &mut futs {
                        if let Poll::Ready(res) = fut.as_mut().poll(cx) {
                            return Poll::Ready(res.is_ok());
                        }
                    }
                    Poll::Pending
                })
                .await
            };

            match timeout_at(deadline, wait).await {
                Ok(true) => continue,
                Ok(false) | Err(_) => return Vec::new(),
            }
        }
    }

    /// Number of tags currently tracked across all shards (for diagnostics and leak tests).
    pub fn active_tags(&self) -> usize {
        self.0
            .shards
            .iter()
            .map(|shard| shard.lock().unwrap().len())
            .sum()
    }
}

/// Subscription guard for a single watched tag; prunes the tag entry when the last waiter drops.
pub struct WatchGuard {
    hub: Arc<Inner>,
    tag: [u8; 32],
    rx: watch::Receiver<u64>,
}

impl fmt::Debug for WatchGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WatchGuard(<redacted>)")
    }
}

impl WatchGuard {
    pub fn tag(&self) -> [u8; 32] {
        self.tag
    }
}

impl Drop for WatchGuard {
    fn drop(&mut self) {
        let idx = WatchHub::shard_index(&self.tag);
        let mut map = self.hub.shards[idx].lock().unwrap();
        if let Some(entry) = map.get_mut(&self.tag) {
            entry.waiters = entry.waiters.saturating_sub(1);
            if entry.waiters == 0 {
                map.remove(&self.tag);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn watch_guard_prunes_on_drop_and_notifies_without_losing_wakeups() {
        let hub = WatchHub::new();
        let tag_a = [0x11; 32];
        let tag_b = [0x22; 32];

        // Notify with no waiters does not retain entries.
        hub.notify(&tag_a, 10);
        assert_eq!(hub.active_tags(), 0);

        // Subscribe BEFORE notify (simulating commit between subscribe and wait_any).
        let mut guards = vec![hub.subscribe(tag_a), hub.subscribe(tag_b)];
        assert_eq!(hub.active_tags(), 2);
        hub.notify(&tag_b, 5);

        let ready = WatchHub::wait_any(
            &mut guards,
            &[0, 4],
            Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert_eq!(ready, vec![(tag_b, 5)]);

        // Live wake while awaiting.
        let hub2 = hub.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            hub2.notify(&tag_a, 7);
        });
        let ready = WatchHub::wait_any(
            &mut guards,
            &[0, 5],
            Instant::now() + Duration::from_secs(5),
        )
        .await;
        assert_eq!(ready, vec![(tag_a, 7)]);

        // Timeout returns empty.
        let ready = WatchHub::wait_any(
            &mut guards,
            &[7, 5],
            Instant::now() + Duration::from_millis(30),
        )
        .await;
        assert!(ready.is_empty());

        drop(guards);
        assert_eq!(hub.active_tags(), 0);
    }

    #[test]
    fn debug_redacts_tags() {
        let hub = WatchHub::new();
        let tag = [0xab; 32];
        let guard = hub.subscribe(tag);
        let h_dbg = format!("{hub:?}");
        let g_dbg = format!("{guard:?}");
        let tag_hex = hex::encode(tag);
        assert!(!h_dbg.contains(&tag_hex), "{h_dbg}");
        assert!(!g_dbg.contains(&tag_hex), "{g_dbg}");
        assert!(!g_dbg.contains("171"), "{g_dbg}");
    }
}
