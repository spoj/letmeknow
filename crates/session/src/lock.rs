//! Owned lock handle for a session directory (`session.lock`).
//!
//! One process runs a session at a time. Encapsulates the platform-specific ordering between
//! dropping the lock and mutating or removing the session directory:
//! - On Windows, open file handles inside a directory prevent renaming or deleting it, so the
//!   lock handle is dropped immediately before the filesystem operation.
//! - On Unix, the lock stays held across the directory operation so no other process can take
//!   over the session while it is being torn down or moved aside.
//!
//! Never clone the underlying file handle (`File::try_clone`): on Windows, lock ownership is
//! bound to the handle.

use anyhow::{Result, bail};
use std::path::Path;

const LOCK_FILE: &str = "session.lock";

/// Exclusive lock on a session directory's `session.lock` file.
#[derive(Debug)]
pub struct SessionLock {
    _file: std::fs::File,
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
            Ok(()) => Ok(Self { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => bail!("this session is already running"),
            Err(std::fs::TryLockError::Error(error)) => Err(error.into()),
        }
    }

    /// Creates (if needed) and tries to acquire the exclusive lock on `dir/session.lock`,
    /// returning `Ok(None)` if the lock cannot be acquired right now.
    pub(crate) fn try_acquire_if_unlocked(dir: &Path) -> Result<Option<Self>> {
        let file = open_create(&dir.join(LOCK_FILE))?;
        match file.try_lock() {
            Ok(()) => Ok(Some(Self { _file: file })),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
        }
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
    #[cfg(test)]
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
        && locked(session_dir)
}

pub(crate) fn locked(session_dir: &Path) -> bool {
    std::fs::File::open(session_dir.join(LOCK_FILE))
            .is_ok_and(|held| matches!(held.try_lock_shared(), Err(std::fs::TryLockError::WouldBlock)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn try_acquire_is_exclusive_and_reports_already_running() {
        let dir = tempfile::tempdir().unwrap();
        let lock = SessionLock::try_acquire(dir.path()).unwrap();
        let err = SessionLock::try_acquire(dir.path()).unwrap_err();
        assert_eq!(err.to_string(), "this session is already running");
        assert!(SessionLock::try_acquire_if_unlocked(dir.path()).unwrap().is_none());
        drop(lock);
        let _reacquired = SessionLock::try_acquire_if_unlocked(dir.path()).unwrap().unwrap();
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
