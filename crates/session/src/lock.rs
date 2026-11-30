//! Owned lock handle for a session directory (`session.lock`).
//!
//! One process runs a session at a time. The lock handle also carries the session's liveness
//! heartbeat (`set_modified`) and encapsulates the platform-specific ordering between dropping
//! the lock and mutating or removing the session directory:
//! - On Windows, open file handles inside a directory prevent renaming or deleting it, so the
//!   lock handle is dropped immediately before the filesystem operation.
//! - On Unix, the lock stays held across the directory operation so no other process can take
//!   over the session while it is being torn down or moved aside.
//!
//! Never clone the underlying file handle (`File::try_clone`): on Windows, lock ownership is
//! bound to the handle.

use anyhow::{Result, bail};
use std::path::Path;
use std::time::SystemTime;

const LOCK_FILE: &str = "session.lock";

/// Exclusive lock on a session directory's `session.lock` file.
#[derive(Debug)]
pub struct SessionLock {
    file: std::fs::File,
}

fn open_create(lock_path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).truncate(false).write(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    opts.open(lock_path)
}

impl SessionLock {
    /// Creates (if needed) and acquires the exclusive lock on `dir/session.lock`.
    /// Fails with `"this session is already running"` if another process holds it.
    pub fn try_acquire(dir: &Path) -> Result<Self> {
        let file = open_create(&dir.join(LOCK_FILE))?;
        match file.try_lock() {
            Ok(()) => Ok(Self { file }),
            Err(std::fs::TryLockError::WouldBlock) => bail!("this session is already running"),
            Err(std::fs::TryLockError::Error(error)) => Err(error.into()),
        }
    }

    /// Creates (if needed) and tries to acquire the exclusive lock on `dir/session.lock`,
    /// returning `Ok(None)` if the lock cannot be acquired right now.
    pub(crate) fn try_acquire_if_unlocked(dir: &Path) -> Result<Option<Self>> {
        let file = open_create(&dir.join(LOCK_FILE))?;
        if file.try_lock().is_err() {
            return Ok(None);
        }
        Ok(Some(Self { file }))
    }

    /// Probes `dir/session.lock` without creating it first so callers can tell whether this call
    /// created the lock file (`created_lock = true`), then tries to acquire an exclusive lock.
    /// Returns `Ok(None)` if the lock cannot be acquired.
    pub(crate) fn try_acquire_existing_or_create(dir: &Path) -> Result<Option<(Self, bool)>> {
        let lock_path = dir.join(LOCK_FILE);
        let (file, created_lock) = match std::fs::OpenOptions::new().write(true).open(&lock_path) {
            Ok(file) => (file, false),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (open_create(&lock_path)?, true),
            Err(error) => return Err(error.into()),
        };
        if file.try_lock().is_err() {
            return Ok(None);
        }
        Ok(Some((Self { file }, created_lock)))
    }

    /// Updates `session.lock`'s modification time to `now` to mark that the session is running.
    pub fn heartbeat(&self) -> std::io::Result<()> {
        self.file.set_modified(SystemTime::now())
    }

    /// Sets `session.lock`'s modification time to `time`.
    #[cfg(test)]
    pub(crate) fn set_modified(&self, time: SystemTime) -> std::io::Result<()> {
        self.file.set_modified(time)
    }

    /// Removes `dir`, dropping the lock before removal on Windows and after removal on Unix.
    /// Ignores `ErrorKind::NotFound` if `dir` is already gone.
    pub(crate) fn remove_dir(self, dir: &Path) -> Result<()> {
        #[cfg(windows)]
        drop(self);
        let result = match std::fs::remove_dir_all(dir) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        };
        #[cfg(not(windows))]
        drop(self);
        result
    }

    /// Renames `from` to `to`, dropping the lock before the rename on Windows and after the
    /// rename on Unix.
    pub(crate) fn rename_dir(self, from: &Path, to: &Path) -> Result<()> {
        #[cfg(windows)]
        drop(self);
        let result = std::fs::rename(from, to).map_err(Into::into);
        #[cfg(not(windows))]
        drop(self);
        result
    }
}

/// Whether `session_dir` appears to have a live running session: its `endpoint` file exists and
/// another handle holds an exclusive lock on `session.lock` (checked via `try_lock_shared`).
pub(crate) fn is_running(session_dir: &Path) -> bool {
    session_dir.join("endpoint").exists()
        && std::fs::File::open(session_dir.join(LOCK_FILE))
            .is_ok_and(|held| matches!(held.try_lock_shared(), Err(std::fs::TryLockError::WouldBlock)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn try_acquire_is_exclusive_and_reports_already_running() {
        let dir = tempfile::tempdir().unwrap();
        let lock = SessionLock::try_acquire(dir.path()).unwrap();
        let err = SessionLock::try_acquire(dir.path()).unwrap_err();
        assert_eq!(err.to_string(), "this session is already running");
        drop(lock);
        let _reacquired = SessionLock::try_acquire(dir.path()).unwrap();
    }

    #[test]
    fn try_acquire_existing_or_create_tracks_creation() {
        let dir = tempfile::tempdir().unwrap();
        let (lock, created) = SessionLock::try_acquire_existing_or_create(dir.path()).unwrap().unwrap();
        assert!(created, "first acquire creates session.lock");
        assert!(SessionLock::try_acquire_existing_or_create(dir.path()).unwrap().is_none());
        drop(lock);

        let (_lock, created) = SessionLock::try_acquire_existing_or_create(dir.path()).unwrap().unwrap();
        assert!(!created, "second acquire opens existing session.lock");
    }

    #[test]
    fn is_running_requires_endpoint_and_held_lock() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!is_running(dir.path()));

        std::fs::write(dir.path().join("endpoint"), "{}").unwrap();
        assert!(!is_running(dir.path()), "no lock file yet");

        let lock = SessionLock::try_acquire(dir.path()).unwrap();
        assert!(is_running(dir.path()), "endpoint + held lock => running");

        drop(lock);
        assert!(!is_running(dir.path()), "endpoint + unlocked file => not running");
    }

    #[test]
    fn heartbeat_updates_mtime() {
        let dir = tempfile::tempdir().unwrap();
        let lock = SessionLock::try_acquire(dir.path()).unwrap();
        let past = SystemTime::now() - Duration::from_secs(3600);
        lock.set_modified(past).unwrap();
        let before = std::fs::metadata(dir.path().join(LOCK_FILE)).unwrap().modified().unwrap();
        assert!(before < SystemTime::now() - Duration::from_secs(1800));

        lock.heartbeat().unwrap();
        let after = std::fs::metadata(dir.path().join(LOCK_FILE)).unwrap().modified().unwrap();
        assert!(after > before);
    }

    #[test]
    fn remove_dir_and_rename_dir_consume_lock() {
        let root = tempfile::tempdir().unwrap();
        let a = root.path().join("a");
        let b = root.path().join("b");
        std::fs::create_dir(&a).unwrap();

        let lock = SessionLock::try_acquire(&a).unwrap();
        lock.rename_dir(&a, &b).unwrap();
        assert!(!a.exists() && b.exists());

        let lock = SessionLock::try_acquire(&b).unwrap();
        lock.remove_dir(&b).unwrap();
        assert!(!b.exists());

        // Removing a missing directory succeeds.
        let lock = SessionLock::try_acquire(root.path()).unwrap();
        lock.remove_dir(&root.path().join("already-gone")).unwrap();
    }
}
