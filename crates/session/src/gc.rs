//! Garbage collection of stopped local sessions (`delete_stopped`).
//!
//! Stopped-session deletion runs in two named phases:
//! 1. `mark_aside`: prechecks each candidate, acquires its lock and authoritative post-lock
//!    evidence via [`LockedCandidate`], rescans other sessions on disk per candidate (so a
//!    session renamed aside earlier in the pass immediately stops counting as cover), evaluates
//!    the pure [`is_eligible`] predicate, and renames eligible directories to `.gone-<name>`.
//! 2. `finish_aside`: for each `.gone-*` directory (including any left by a prior crash),
//!    acquires its lock, persists its leaves to `<home>/leaves`, and removes the directory.

use anyhow::Result;
use lmk_core::provider::SqliteProvider;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::lock::SessionLock;

/// How long before the newest other session of its machine a stopped session last ran, at which
/// it is deleted.
const BEHIND: Duration = Duration::from_secs(7 * 24 * 3600);

/// When a session last ran: when the last of its files changed, or its directory if it has none.
/// One that runs moves its lock's time each hour.
pub(crate) fn last_ran(dir: &Path) -> Option<SystemTime> {
    last_ran_excluding(dir, None)
}

fn last_ran_excluding(dir: &Path, skip: Option<&str>) -> Option<SystemTime> {
    std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter(|entry| skip.is_none_or(|name| entry.file_name().to_string_lossy() != name))
        .filter_map(|entry| entry.metadata().ok()?.modified().ok())
        .max()
        .or_else(|| dir.metadata().ok()?.modified().ok())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MetadataRead<T> {
    Present(T),
    Missing,
    Invalid,
}

fn read_json_list(path: &Path) -> MetadataRead<Vec<String>> {
    match std::fs::read(path) {
        Ok(bytes) => match serde_json::from_slice::<Vec<String>>(&bytes) {
            Ok(list) => MetadataRead::Present(list),
            Err(_) => MetadataRead::Invalid,
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => MetadataRead::Missing,
        Err(_) => MetadataRead::Invalid,
    }
}

struct OtherSession {
    name: String,
    ran: SystemTime,
    groups: Vec<String>,
}

/// Scans existing local sessions (excluding `own`, `.gone-*`, and `exclude_name`) on disk,
/// returning the newest `last_ran` among them and the list of sessions with readable membership
/// metadata that can cover groups.
fn scan_other_sessions(sessions: &Path, own: &Path, exclude_name: Option<&str>) -> Result<(Option<SystemTime>, Vec<OtherSession>)> {
    let mut newest: Option<SystemTime> = None;
    let mut covering = Vec::new();
    for entry in std::fs::read_dir(sessions)?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.path() == own || name.starts_with(".gone-") || exclude_name == Some(name.as_str()) {
            continue;
        }
        let dir = entry.path();
        let Some(ran) = last_ran(&dir) else {
            continue;
        };
        newest = Some(newest.map_or(ran, |prev| prev.max(ran)));
        let MetadataRead::Present(mut groups) = read_json_list(&dir.join("groups.json")) else {
            continue;
        };
        match read_json_list(&dir.join("subgroups.json")) {
            MetadataRead::Present(subgroups) => groups.retain(|g| !subgroups.contains(g)),
            MetadataRead::Missing => {}
            MetadataRead::Invalid => continue,
        }
        covering.push(OtherSession { name, ran, groups });
    }
    Ok((newest, covering))
}

/// Authoritative post-lock observations about a stopped-session candidate.
struct CandidateEvidence {
    name: String,
    actual_ran: SystemTime,
    groups_meta: MetadataRead<Vec<String>>,
    subgroups_meta: MetadataRead<Vec<String>>,
    actual_groups: Vec<String>,
    has_pending_outbox: bool,
    has_pending_notifications: bool,
    has_pending_joins: bool,
    has_held_lines: bool,
}

/// Restores a file's modification time on drop unless disarmed.
struct MtimeGuard {
    path: PathBuf,
    mtime: SystemTime,
    armed: bool,
}

impl MtimeGuard {
    fn new(path: PathBuf, mtime: SystemTime) -> Self {
        Self { path, mtime, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }

    fn restore(&mut self) -> std::io::Result<()> {
        self.armed = false;
        std::fs::File::options().write(true).open(&self.path)?.set_modified(self.mtime)
    }
}

impl Drop for MtimeGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::File::options().write(true).open(&self.path).and_then(|file| file.set_modified(self.mtime));
        }
    }
}

/// Owns the exclusive lock on a stopped-session candidate together with its post-lock evidence.
struct LockedCandidate {
    // Declared before `lock` so non-rename drops restore `session.lock` mtime before releasing the lock.
    lock_mtime: Option<MtimeGuard>,
    lock: SessionLock,
    dir: PathBuf,
    evidence: CandidateEvidence,
}

impl LockedCandidate {
    /// Acquires `dir/session.lock` (tracking whether this call created it) and collects
    /// authoritative post-lock observations (`actual_ran`, metadata files, and `session.db`
    /// groups). Returns `Ok(None)` when the candidate is running, lacks readable metadata, or
    /// cannot be proved empty without a database.
    fn acquire(name: &str, dir: PathBuf) -> Result<Option<Self>> {
        let Some((lock, created_lock)) = SessionLock::try_acquire_existing_or_create(&dir)? else {
            return Ok(None);
        };
        let Some(actual_ran) = last_ran_excluding(&dir, created_lock.then_some("session.lock")) else {
            return Ok(None);
        };
        let lock_mtime = created_lock.then(|| MtimeGuard::new(dir.join("session.lock"), actual_ran));
        let groups_meta = read_json_list(&dir.join("groups.json"));
        let subgroups_meta = read_json_list(&dir.join("subgroups.json"));
        if matches!(groups_meta, MetadataRead::Invalid) || matches!(subgroups_meta, MetadataRead::Invalid) {
            return Ok(None);
        }
        let db_path = dir.join("session.db");
        let (actual_groups, has_pending_outbox, has_pending_notifications, has_pending_joins, has_held_lines): (
            Vec<String>,
            bool,
            bool,
            bool,
            bool,
        ) = if db_path.exists() {
            let db_mtime = std::fs::metadata(&db_path).ok().and_then(|m| m.modified().ok()).unwrap_or(actual_ran);
            let mut db_guard = MtimeGuard::new(db_path.clone(), db_mtime);
            // Reading recovers a WAL that a killed session left into its database: it did not run for that.
            let res = {
                let provider = SqliteProvider::open(&db_path)?;
                let pending_outbox = lmk_node::has_pending_outbox(&provider)?;
                let pending_notifications = lmk_node::has_pending_notifications(&provider)?;
                let pending_joins = lmk_node::has_pending_joins(&provider)?;
                // Query `held` before `provider` drops so the RW connection's final close cleans up `-wal`/`-shm`.
                let held_lines = crate::store::has_held_lines(&db_path)?;
                let groups = lmk_node::groups(&provider)?
                    .into_iter()
                    .map(|gid| serde_json::to_value(gid).expect("JSON").as_str().expect("a string").to_owned())
                    .collect();
                (groups, pending_outbox, pending_notifications, pending_joins, held_lines)
            };
            db_guard.restore()?;
            res
        } else if name.starts_with(".new-") || matches!(&groups_meta, MetadataRead::Present(groups) if groups.is_empty()) {
            (Vec::new(), false, false, false, false)
        } else {
            return Ok(None);
        };
        Ok(Some(Self {
            lock_mtime,
            lock,
            dir,
            evidence: CandidateEvidence {
                name: name.to_owned(),
                actual_ran,
                groups_meta,
                subgroups_meta,
                actual_groups,
                has_pending_outbox,
                has_pending_notifications,
                has_pending_joins,
                has_held_lines,
            },
        }))
    }

    fn evidence(&self) -> &CandidateEvidence {
        &self.evidence
    }

    /// Consumes the locked candidate and renames its directory aside using platform-correct lock
    /// ordering. Restores any GC-created lock's mtime through the held handle *before* releasing
    /// the lock so a failed rename can never overwrite a newly started session's heartbeat.
    fn rename_aside(mut self, dest: &Path) -> Result<()> {
        if let Some(mut guard) = self.lock_mtime.take() {
            let _ = self.lock.set_modified(guard.mtime);
            guard.disarm();
        }
        self.lock.rename_dir(&self.dir, dest)
    }
}

/// Pure eligibility predicate for whether a locked stopped-session candidate may be renamed aside.
fn is_eligible(candidate: &CandidateEvidence, newest_other: Option<SystemTime>, covering_others: &[OtherSession]) -> bool {
    let is_behind = newest_other.is_some_and(|other| candidate.actual_ran + BEHIND <= other);
    if candidate.has_pending_outbox
        || candidate.has_pending_notifications
        || candidate.has_pending_joins
        // Unprinted `held` lines protect a stopped session within the 7-day `BEHIND`/`KEEP` window;
        // once a stopped session is past `BEHIND`, its held rows have already aged past `KEEP`.
        || (candidate.has_held_lines && !is_behind)
        || matches!(candidate.groups_meta, MetadataRead::Invalid)
        || matches!(candidate.subgroups_meta, MetadataRead::Invalid)
    {
        return false;
    }
    if candidate.actual_groups.is_empty() {
        match candidate.groups_meta {
            MetadataRead::Present(_) => true,
            MetadataRead::Missing => is_behind,
            MetadataRead::Invalid => false,
        }
    } else if !matches!(candidate.groups_meta, MetadataRead::Present(_)) || !is_behind {
        false
    } else {
        let subgroups: &[String] = match &candidate.subgroups_meta {
            MetadataRead::Present(sub) => sub,
            MetadataRead::Missing => &[],
            MetadataRead::Invalid => return false,
        };
        candidate.actual_groups.iter().filter(|group| !subgroups.contains(group)).all(|group| {
            covering_others.iter().any(|other| {
                other.groups.contains(group)
                    && (other.ran > candidate.actual_ran || (other.ran == candidate.actual_ran && other.name.as_str() > candidate.name.as_str()))
            })
        })
    }
}

fn is_aside(entry: &std::fs::DirEntry) -> bool {
    entry.file_name().to_string_lossy().starts_with(".gone-")
}

/// Inexpensive unlocked precheck filter: rejects candidates with unreadable metadata or missing
/// `groups.json` that are not yet `BEHIND` the newest other session (so a starting session is
/// left untouched without creating `session.lock`).
fn precheck_candidate(sessions: &Path, own: &Path, name: &str, dir: &Path) -> Result<bool> {
    let pre_groups = read_json_list(&dir.join("groups.json"));
    let pre_subgroups = read_json_list(&dir.join("subgroups.json"));
    if matches!(pre_groups, MetadataRead::Invalid) || matches!(pre_subgroups, MetadataRead::Invalid) {
        return Ok(false);
    }
    if matches!(pre_groups, MetadataRead::Missing) {
        // One without `groups.json` may still be starting; leave it untouched until it is behind.
        let Some(pre_ran) = last_ran(dir) else {
            return Ok(false);
        };
        let (newest_other, _) = scan_other_sessions(sessions, own, Some(name))?;
        if newest_other.is_none_or(|other| pre_ran + BEHIND > other) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Phase 1: prechecks each candidate, locks it to gather authoritative post-lock evidence,
/// rescans other sessions on disk per candidate, and renames eligible sessions to `.gone-<name>`.
fn mark_aside(sessions: &Path, own: &Path, warnings: &mut Vec<String>) -> Result<()> {
    let candidates: Vec<String> = std::fs::read_dir(sessions)?
        .flatten()
        .filter(|entry| entry.path() != own && !is_aside(entry))
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    for name in &candidates {
        let dir = sessions.join(name);
        let marked = || -> Result<()> {
            if !precheck_candidate(sessions, own, name, &dir)? {
                return Ok(());
            }
            let Some(candidate) = LockedCandidate::acquire(name, dir)? else {
                return Ok(());
            };
            // Rescan per candidate so a session renamed aside earlier stops counting as cover.
            let (newest_other_ran, covering_others) = scan_other_sessions(sessions, own, Some(name))?;
            if !is_eligible(candidate.evidence(), newest_other_ran, &covering_others) {
                return Ok(());
            }
            candidate.rename_aside(&sessions.join(format!(".gone-{name}")))
        };
        if let Err(error) = marked() {
            warnings.push(format!("deleting the stopped session {name}: {error:#}"));
        }
    }
    Ok(())
}

/// Phase 2: finishes every `.gone-*` directory (whether just renamed or left by a prior crash)
/// by saving its leaves to `<home>/leaves` and removing the directory.
fn finish_aside(home: &Path, sessions: &Path, warnings: &mut Vec<String>) -> Result<()> {
    for entry in std::fs::read_dir(sessions)?.flatten().filter(is_aside) {
        let dir = entry.path();
        let finished = || -> Result<()> {
            // Another session that starts finishes it.
            let Some(lock) = SessionLock::try_acquire_if_unlocked(&dir)? else {
                return Ok(());
            };
            let provider = SqliteProvider::open(&dir.join("session.db"))?;
            for leave in lmk_node::leaves(&provider)? {
                crate::keep_leave(&home.join("leaves"), &leave)?;
            }
            for leave in lmk_node::pending_notify_leaves(&provider)? {
                crate::keep_leave(&home.join("leaves"), &leave)?;
            }
            drop(provider);
            lock.remove_dir(&dir)?;
            Ok(())
        };
        if let Err(error) = finished() {
            warnings.push(format!("deleting the stopped session {}: {error:#}", entry.file_name().to_string_lossy()));
        }
    }
    Ok(())
}

/// Deletes the home's stopped sessions, each under its lock. Those in no group, as each would have as it stopped, by its
/// database: those that found, started again to invite a new session, that they were removed while stopped. And those
/// that last ran `BEHIND` or more before the newest other session last ran, `own`, the one starting, aside: but the one
/// that ran last of a group its database names, through which the machine's new sessions join that group. Each is
/// renamed aside, so that it cannot run again; then its leave of each group it is in goes to the machine's leaves, by
/// which the machine's sessions in the group remove it, and its directory goes. One a crash left aside is finished so.
/// Answers what it warns of: one not deleted, as when Windows finds a file of it open, is tried again as the next session
/// starts.
pub(crate) async fn delete_stopped(home: PathBuf, own: PathBuf) -> Result<Vec<String>> {
    let sessions = home.join("sessions");
    let mut warnings = Vec::new();
    mark_aside(&sessions, &own, &mut warnings)?;
    finish_aside(&home, &sessions, &mut warnings)?;
    Ok(warnings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn other(name: &str, ran_secs: u64, groups: &[&str]) -> OtherSession {
        OtherSession {
            name: name.to_owned(),
            ran: ts(ran_secs),
            groups: groups.iter().map(|g| (*g).to_owned()).collect(),
        }
    }

    fn candidate(
        name: &str,
        ran_secs: u64,
        groups_meta: MetadataRead<Vec<String>>,
        subgroups_meta: MetadataRead<Vec<String>>,
        actual_groups: &[&str],
    ) -> CandidateEvidence {
        CandidateEvidence {
            name: name.to_owned(),
            actual_ran: ts(ran_secs),
            groups_meta,
            subgroups_meta,
            actual_groups: actual_groups.iter().map(|g| (*g).to_owned()).collect(),
            has_pending_outbox: false,
            has_pending_notifications: false,
            has_pending_joins: false,
            has_held_lines: false,
        }
    }

    fn present(items: &[&str]) -> MetadataRead<Vec<String>> {
        MetadataRead::Present(items.iter().map(|s| (*s).to_owned()).collect())
    }

    const DAY: u64 = 24 * 3600;
    const BASE: u64 = 100 * DAY;

    #[test]
    fn empty_actual_groups_eligibility() {
        // Present groups.json => eligible even when not behind and no other session exists.
        let c = candidate("a", BASE, present(&[]), MetadataRead::Missing, &[]);
        assert!(is_eligible(&c, None, &[]));
        assert!(is_eligible(&c, Some(ts(BASE)), &[]));

        // Held lines waiting for a detached reader => protected within BEHIND (7d), eligible once aged past BEHIND.
        let with_held = CandidateEvidence { has_held_lines: true, ..candidate("a", BASE, present(&[]), MetadataRead::Missing, &[]) };
        assert!(!is_eligible(&with_held, None, &[]));
        assert!(!is_eligible(&with_held, Some(ts(BASE + 7 * DAY - 1)), &[]));
        assert!(is_eligible(&with_held, Some(ts(BASE + 7 * DAY)), &[]));

        // Missing groups.json => eligible iff at least BEHIND behind newest_other.
        let missing = candidate("a", BASE, MetadataRead::Missing, MetadataRead::Missing, &[]);
        assert!(!is_eligible(&missing, None, &[]));
        assert!(!is_eligible(&missing, Some(ts(BASE + 7 * DAY - 1)), &[]));
        assert!(is_eligible(&missing, Some(ts(BASE + 7 * DAY)), &[]));

        // Invalid groups.json or subgroups.json => never eligible, even if empty and behind.
        let invalid_g = candidate("a", BASE, MetadataRead::Invalid, MetadataRead::Missing, &[]);
        assert!(!is_eligible(&invalid_g, Some(ts(BASE + 10 * DAY)), &[]));
        let invalid_sub = candidate("a", BASE, present(&[]), MetadataRead::Invalid, &[]);
        assert!(!is_eligible(&invalid_sub, Some(ts(BASE + 10 * DAY)), &[]));
    }

    #[test]
    fn non_empty_requires_present_metadata_and_behind() {
        let cover = [other("b", BASE + 10 * DAY, &["g1"])];

        // Missing groups.json => ineligible even when behind and covered.
        let missing = candidate("a", BASE, MetadataRead::Missing, MetadataRead::Missing, &["g1"]);
        assert!(!is_eligible(&missing, Some(ts(BASE + 10 * DAY)), &cover));

        // Not yet BEHIND (1 second short) => ineligible even when covered.
        let c = candidate("a", BASE, present(&["g1"]), MetadataRead::Missing, &["g1"]);
        assert!(!is_eligible(&c, Some(ts(BASE + 7 * DAY - 1)), &cover));

        // Exactly BEHIND and covered => eligible.
        assert!(is_eligible(&c, Some(ts(BASE + 7 * DAY)), &cover));
    }

    #[test]
    fn non_empty_requires_every_top_level_group_covered() {
        let c = candidate("a", BASE, present(&["g1", "g2"]), MetadataRead::Missing, &["g1", "g2"]);
        let newest = Some(ts(BASE + 10 * DAY));

        // Only g1 covered => ineligible.
        assert!(!is_eligible(&c, newest, &[other("b", BASE + 10 * DAY, &["g1"])]));

        // g1 and g2 covered across two different sessions => eligible.
        let covering = [other("b", BASE + 1, &["g1"]), other("c", BASE + 2, &["g2"])];
        assert!(is_eligible(&c, newest, &covering));

        // Older other session cannot cover.
        let older = [other("b", BASE - 1, &["g1", "g2"])];
        assert!(!is_eligible(&c, newest, &older));
    }

    #[test]
    fn equal_timestamp_tie_breaker_uses_lexicographically_greater_name() {
        let c = candidate("bbb", BASE, present(&["g1"]), MetadataRead::Missing, &["g1"]);
        let newest = Some(ts(BASE + 10 * DAY));

        // Equal timestamp, smaller name => candidate wins tie, not eligible.
        assert!(!is_eligible(&c, newest, &[other("aaa", BASE, &["g1"])]));

        // Equal timestamp, identical name => not strictly greater, not eligible.
        assert!(!is_eligible(&c, newest, &[other("bbb", BASE, &["g1"])]));

        // Equal timestamp, greater name => other covers candidate, eligible.
        assert!(is_eligible(&c, newest, &[other("ccc", BASE, &["g1"])]));
    }

    #[test]
    fn subgroups_are_exempt_from_cover_check() {
        let newest = Some(ts(BASE + 10 * DAY));

        // Top-level g1 covered, subgroup sub1 uncovered => eligible.
        let mixed = candidate("a", BASE, present(&["g1", "sub1"]), present(&["sub1"]), &["g1", "sub1"]);
        assert!(is_eligible(&mixed, newest, &[other("b", BASE + 1, &["g1"])]));

        // Without subgroups.json marking sub1, sub1 requires cover => ineligible.
        let unlabelled = candidate("a", BASE, present(&["g1", "sub1"]), MetadataRead::Missing, &["g1", "sub1"]);
        assert!(!is_eligible(&unlabelled, newest, &[other("b", BASE + 1, &["g1"])]));

        // Only subgroups => eligible when behind with no covering sessions.
        let only_sub = candidate("a", BASE, present(&["sub1"]), present(&["sub1"]), &["sub1"]);
        assert!(is_eligible(&only_sub, newest, &[]));

        // Invalid subgroups.json => ineligible even when top-level group is covered.
        let invalid_sub = candidate("a", BASE, present(&["g1"]), MetadataRead::Invalid, &["g1"]);
        assert!(!is_eligible(&invalid_sub, newest, &[other("b", BASE + 1, &["g1"])]));
    }

    #[test]
    fn mtime_guard_restores_on_drop_and_skips_when_disarmed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        std::fs::write(&path, "data").unwrap();
        let past = SystemTime::now() - Duration::from_secs(10 * DAY);
        std::fs::File::options().write(true).open(&path).unwrap().set_modified(past).unwrap();

        // Armed guard restores mtime on drop.
        {
            let _guard = MtimeGuard::new(path.clone(), past);
            std::fs::File::options().write(true).open(&path).unwrap().set_modified(SystemTime::now()).unwrap();
        }
        let restored = std::fs::metadata(&path).unwrap().modified().unwrap();
        let delta = restored.duration_since(past).or_else(|_| past.duration_since(restored)).unwrap();
        assert!(delta < Duration::from_secs(2), "armed guard must restore mtime on drop (delta={delta:?})");

        // Disarmed guard leaves the updated mtime intact.
        let recent = SystemTime::now();
        {
            let mut guard = MtimeGuard::new(path.clone(), past);
            std::fs::File::options().write(true).open(&path).unwrap().set_modified(recent).unwrap();
            guard.disarm();
        }
        let kept = std::fs::metadata(&path).unwrap().modified().unwrap();
        assert!(kept > past + Duration::from_secs(9 * DAY), "disarmed guard must not rewind mtime");
    }

    #[tokio::test]
    async fn delete_stopped_preserves_mtime_when_probe_fails() {
        let home = tempfile::tempdir().unwrap();
        let sessions = home.path().join("sessions");
        let own = sessions.join("own");
        std::fs::create_dir_all(&own).unwrap();

        let ten_days_ago = SystemTime::now() - Duration::from_secs(10 * DAY);
        let set_all_mtimes = |dir: &Path, time: SystemTime| {
            for entry in std::fs::read_dir(dir).unwrap().flatten() {
                std::fs::File::options().write(true).open(entry.path()).unwrap().set_modified(time).unwrap();
            }
        };

        // Case 1: no pre-existing session.lock and corrupt (non-SQLite) session.db; SqliteProvider::open fails.
        let corrupt_db = sessions.join("corrupt-db");
        std::fs::create_dir_all(&corrupt_db).unwrap();
        std::fs::write(corrupt_db.join("groups.json"), "[]").unwrap();
        std::fs::write(corrupt_db.join("session.db"), b"not a sqlite database").unwrap();
        set_all_mtimes(&corrupt_db, ten_days_ago);

        // Case 2: no pre-existing session.lock and valid SQLite session.db with corrupt node/groups;
        // SqliteProvider::open succeeds (recovering/touching session.db), then lmk_node::groups fails.
        let corrupt_groups_db = sessions.join("corrupt-groups-db");
        std::fs::create_dir_all(&corrupt_groups_db).unwrap();
        {
            let provider = SqliteProvider::open(&corrupt_groups_db.join("session.db")).unwrap();
            lmk_node::create(&provider).unwrap();
            provider.put(b"node/groups", b"{corrupt-json").unwrap();
        }
        std::fs::write(corrupt_groups_db.join("groups.json"), "[]").unwrap();
        set_all_mtimes(&corrupt_groups_db, ten_days_ago);

        // Case 3 (Unix): unreadable session.db with no pre-existing session.lock.
        #[cfg(unix)]
        let unreadable_db = {
            use std::os::unix::fs::PermissionsExt;
            let dir = sessions.join("unreadable-db");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("groups.json"), "[]").unwrap();
            std::fs::write(dir.join("session.db"), b"placeholder").unwrap();
            set_all_mtimes(&dir, ten_days_ago);
            std::fs::set_permissions(dir.join("session.db"), std::fs::Permissions::from_mode(0o000)).unwrap();
            dir
        };

        let warnings = delete_stopped(home.path().to_owned(), own).await.unwrap();
        assert!(warnings.iter().any(|w| w.contains("corrupt-db")), "expected warning for corrupt-db: {warnings:?}");
        assert!(
            warnings.iter().any(|w| w.contains("corrupt-groups-db")),
            "expected warning for corrupt-groups-db: {warnings:?}"
        );

        let assert_still_old = |label: &str, dir: &Path| {
            assert!(dir.exists(), "{label} must remain on disk");
            let ran = last_ran(dir).expect("last_ran should be readable");
            let delta = ran.duration_since(ten_days_ago).or_else(|_| ten_days_ago.duration_since(ran)).unwrap();
            assert!(delta < Duration::from_secs(2), "{label} last_ran must stay ~10 days old (delta={delta:?})");
        };

        assert!(corrupt_db.join("session.lock").exists());
        assert_still_old("corrupt-db", &corrupt_db);
        assert!(corrupt_groups_db.join("session.lock").exists());
        assert_still_old("corrupt-groups-db", &corrupt_groups_db);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let db_path = unreadable_db.join("session.db");
            let _ = std::fs::set_permissions(&db_path, std::fs::Permissions::from_mode(0o600));
            let is_root = std::env::var("USER").as_deref() == Ok("root");
            if !is_root {
                assert_still_old("unreadable-db", &unreadable_db);
            }
        }
    }

    #[tokio::test]
    async fn delete_stopped_preserves_sessions_with_pending_terminal_outbox() {
        let mut c = candidate("a", BASE, present(&[]), MetadataRead::Missing, &[]);
        c.has_pending_outbox = true;
        assert!(!is_eligible(&c, Some(ts(BASE + 10 * DAY)), &[]));

        let home = tempfile::tempdir().unwrap();
        let sessions = home.path().join("sessions");
        let own = sessions.join("own");
        std::fs::create_dir_all(&own).unwrap();

        let make_terminal_session = |name: &str, expires_at: u64| {
            let dir = sessions.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            let provider = SqliteProvider::open(&dir.join("session.db")).unwrap();
            lmk_node::create(&provider).unwrap();
            provider.put(b"node/groups", b"[]").unwrap();
            let meta = serde_json::json!({
                "tag": vec![1u8; 32],
                "write_pk": vec![2u8; 32],
                "put_sig": lmk_proto::Bytes(vec![3u8; 64]),
                "carrier_url": "https://relay.example.com",
                "expires_at": expires_at,
                "is_leave": true,
            });
            provider
                .put(b"node/terminal_outbox/000000000001", &serde_json::to_vec(&meta).unwrap())
                .unwrap();
            drop(provider);
            std::fs::write(dir.join("groups.json"), "[]").unwrap();
            dir
        };

        let now_ms = lmk_node::now();
        let live_dir = make_terminal_session("pending-live", now_ms + 600_000);
        let expired_dir = make_terminal_session("pending-expired", now_ms.saturating_sub(60_000));

        let warnings = delete_stopped(home.path().to_owned(), own).await.unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(live_dir.exists(), "unexpired terminal_outbox must prevent GC deletion");
        assert!(!expired_dir.exists(), "expired terminal_outbox may be deleted by GC");

        // Also check remove_empty_session preserves live_dir while unexpired terminal_outbox exists.
        let lock = std::sync::Arc::new(SessionLock::try_acquire(&live_dir).unwrap());
        crate::remove_empty_session(&live_dir, lock).unwrap();
        assert!(live_dir.exists(), "remove_empty_session must preserve unexpired terminal_outbox");
    }

    #[tokio::test]
    async fn delete_stopped_preserves_sessions_with_pending_ordinary_outbox() {
        let home = tempfile::tempdir().unwrap();
        let sessions = home.path().join("sessions");
        let own = sessions.join("own");
        std::fs::create_dir_all(&own).unwrap();

        let now_ms = lmk_node::now();
        let gid = b"active-group-id!";
        let gid_b64 = serde_json::to_value(lmk_proto::Bytes(gid.to_vec()))
            .unwrap()
            .as_str()
            .unwrap()
            .to_owned();
        let ten_days_ago = SystemTime::now() - Duration::from_secs(10 * DAY);

        // Create a covering sibling session so `active-old-outbox` IS behind (>= 7d) and fully covered —
        // the ONLY thing protecting it from GC is its 10-day-old unsent `outbox_meta` row!
        let cover_dir = sessions.join("cover-session");
        std::fs::create_dir_all(&cover_dir).unwrap();
        std::fs::write(cover_dir.join("groups.json"), serde_json::to_vec(&vec![&gid_b64]).unwrap()).unwrap();

        // Astra H6: An active group's unsent ordinary `outbox_meta` row MUST be preserved regardless of age
        // (carrier TTL starts at PUT, not local creation!).
        let active_dir = sessions.join("active-old-outbox");
        std::fs::create_dir_all(&active_dir).unwrap();
        let provider = SqliteProvider::open(&active_dir.join("session.db")).unwrap();
        lmk_node::create(&provider).unwrap();
        provider
            .put(b"node/groups", &serde_json::to_vec(&vec![lmk_proto::Bytes(gid.to_vec())]).unwrap())
            .unwrap();
        let old_ts = now_ms.saturating_sub(10 * 24 * 3600 * 1000);
        let old_meta = serde_json::json!({ "created_at": old_ts }).to_string();
        let mut outbox_key = b"node/outbox_meta/".to_vec();
        outbox_key.extend_from_slice(gid);
        outbox_key.extend_from_slice(b"/\x00\x00\x00\x00\x00\x00\x00\x00/\x00\x00\x00\x00\x00\x00\x00\x01");
        provider.put(&outbox_key, old_meta.as_bytes()).unwrap();
        assert!(
            lmk_node::has_pending_outbox(&provider).unwrap(),
            "Astra H6: has_pending_outbox must preserve unsent outbox_meta for active groups even past 8 days"
        );
        drop(provider);
        std::fs::write(active_dir.join("groups.json"), serde_json::to_vec(&vec![&gid_b64]).unwrap()).unwrap();
        for entry in std::fs::read_dir(&active_dir).unwrap().flatten() {
            std::fs::File::options().write(true).open(entry.path()).unwrap().set_modified(ten_days_ago).unwrap();
        }

        // Orphaned `outbox_meta` belonging to an already-forgotten group (`node/groups = []`) must NOT block GC.
        let orphan_dir = sessions.join("orphan-outbox");
        std::fs::create_dir_all(&orphan_dir).unwrap();
        let orphan_provider = SqliteProvider::open(&orphan_dir.join("session.db")).unwrap();
        lmk_node::create(&orphan_provider).unwrap();
        orphan_provider.put(b"node/groups", b"[]").unwrap();
        orphan_provider.put(&outbox_key, old_meta.as_bytes()).unwrap();
        assert!(
            !lmk_node::has_pending_outbox(&orphan_provider).unwrap(),
            "orphan outbox_meta for non-active group must not block GC"
        );
        drop(orphan_provider);
        std::fs::write(orphan_dir.join("groups.json"), "[]").unwrap();

        let warnings = delete_stopped(home.path().to_owned(), own).await.unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(
            active_dir.exists(),
            "Astra H6: stopped session with unsent outbox_meta for an active group must NOT be GC'd even past 8 days"
        );
        assert!(!orphan_dir.exists(), "orphan outbox_meta for forgotten group may be deleted by GC");
    }

    /// Round 3 Astra H6 + Neon M1 + Opus L12:
    /// - Un-acked `node/notify/*` rows (`Removed` or `SendFailed`) prevent BOTH `delete_stopped` GC AND
    ///   `remove_empty_session` teardown from deleting an empty-group session before replay & ACK!
    /// - `finish_aside` rescues any `leave: Some(leave)` inside remaining `node/notify/*` `Removed` rows into
    ///   `<home>/leaves` even when `node/groups` is already empty!
    #[tokio::test]
    async fn r3_astra_h6_neon_m1_opus_l12_gc_and_teardown_preserve_notifications_and_rescue_leaves() {
        let mut c = candidate("a", BASE, present(&[]), MetadataRead::Missing, &[]);
        c.has_pending_notifications = true;
        assert!(!is_eligible(&c, Some(ts(BASE + 10 * DAY)), &[]));

        let home = tempfile::tempdir().unwrap();
        let sessions = home.path().join("sessions");
        let own = sessions.join("own");
        std::fs::create_dir_all(&own).unwrap();

        let leave = lmk_node::Leave {
            group: lmk_proto::Bytes(vec![0xAA; 16]),
            key: lmk_proto::Bytes(vec![0xBB; 32]),
            joined: 3,
            sig: lmk_proto::Bytes(vec![0xCC; 64]),
        };
        let removed_notify = serde_json::json!({
            "kind": "removed",
            "event_id": 1u64,
            "group": lmk_proto::Bytes(vec![0xAA; 16]),
            "by": serde_json::Value::Null,
            "not_kept": [lmk_proto::Bytes(vec![0xDD; 32])],
            "leave": leave,
            "parent": serde_json::Value::Null,
        });
        let failed_notify = serde_json::json!({
            "kind": "send_failed",
            "event_id": 2u64,
            "group": lmk_proto::Bytes(vec![0xAA; 16]),
            "id": lmk_proto::Bytes(vec![0xEE; 32]),
            "reason": "epoch closed",
        });

        // 1. Stopped empty-group session with un-acked `Removed` notification.
        let removed_dir = sessions.join("notify-removed");
        std::fs::create_dir_all(&removed_dir).unwrap();
        {
            let provider = SqliteProvider::open(&removed_dir.join("session.db")).unwrap();
            lmk_node::create(&provider).unwrap();
            provider.put(b"node/groups", b"[]").unwrap();
            let mut k = b"node/notify/".to_vec();
            k.extend_from_slice(&1u64.to_be_bytes());
            provider.put(&k, &serde_json::to_vec(&removed_notify).unwrap()).unwrap();
            assert!(lmk_node::has_pending_notifications(&provider).unwrap());
            assert_eq!(lmk_node::pending_notify_leaves(&provider).unwrap(), vec![leave.clone()]);
        }
        std::fs::write(removed_dir.join("groups.json"), "[]").unwrap();

        // 2. Stopped empty-group session with un-acked `SendFailed` notification.
        let failed_dir = sessions.join("notify-failed");
        std::fs::create_dir_all(&failed_dir).unwrap();
        {
            let provider = SqliteProvider::open(&failed_dir.join("session.db")).unwrap();
            lmk_node::create(&provider).unwrap();
            provider.put(b"node/groups", b"[]").unwrap();
            let mut k = b"node/notify/".to_vec();
            k.extend_from_slice(&2u64.to_be_bytes());
            provider.put(&k, &serde_json::to_vec(&failed_notify).unwrap()).unwrap();
        }
        std::fs::write(failed_dir.join("groups.json"), "[]").unwrap();

        // 3. A `.gone-*` directory left aside with empty `node/groups` and a `Removed { leave }` in `node/notify/*`:
        //    `finish_aside` MUST rescue the leave to `<home>/leaves/<sig_fp>` before deleting the directory!
        let aside_dir = sessions.join(".gone-rescued");
        std::fs::create_dir_all(&aside_dir).unwrap();
        {
            let provider = SqliteProvider::open(&aside_dir.join("session.db")).unwrap();
            lmk_node::create(&provider).unwrap();
            provider.put(b"node/groups", b"[]").unwrap();
            let mut k = b"node/notify/".to_vec();
            k.extend_from_slice(&1u64.to_be_bytes());
            provider.put(&k, &serde_json::to_vec(&removed_notify).unwrap()).unwrap();
        }

        let warnings = delete_stopped(home.path().to_owned(), own).await.unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(removed_dir.exists(), "Neon M1 / Astra H6: GC must preserve un-acked Removed notification");
        assert!(failed_dir.exists(), "Neon M1 / Astra H6: GC must preserve un-acked SendFailed notification");
        assert!(!aside_dir.exists(), "finish_aside must remove .gone-* directory after rescuing leaves");

        let saved_leave_path = home.path().join("leaves").join(lmk_node::fp(&leave.sig.0));
        assert!(
            saved_leave_path.exists(),
            "Neon M1 / Opus L12: finish_aside must rescue leave from node/notify/* into <home>/leaves"
        );
        let rescued: lmk_node::Leave = serde_json::from_slice(&std::fs::read(&saved_leave_path).unwrap()).unwrap();
        assert_eq!(rescued, leave);

        // `remove_empty_session` teardown must ALSO preserve sessions with un-acked `node/notify/*` rows!
        let lock = std::sync::Arc::new(SessionLock::try_acquire(&removed_dir).unwrap());
        crate::remove_empty_session(&removed_dir, lock).unwrap();
        assert!(
            removed_dir.exists(),
            "Neon M1 / Astra H6: remove_empty_session must NOT delete session with un-acked node/notify/*"
        );
    }

    #[tokio::test]
    async fn c_m1_gc_and_teardown_preserve_unprinted_held_lines_until_drained() {
        let home = tempfile::tempdir().unwrap();
        let sessions = home.path().join("sessions");
        let own = sessions.join("own");
        std::fs::create_dir_all(&own).unwrap();

        let held_dir = sessions.join("detached-held");
        std::fs::create_dir_all(&held_dir).unwrap();
        {
            let provider = SqliteProvider::open(&held_dir.join("session.db")).unwrap();
            lmk_node::create(&provider).unwrap();
            provider.put(b"node/groups", b"[]").unwrap();
            drop(provider);
            let db = crate::store::open(&held_dir.join("session.db")).unwrap();
            db.execute("INSERT INTO held (seq, line) VALUES (1, '{\"type\":\"removed\"}')", []).unwrap();
        }
        std::fs::write(held_dir.join("groups.json"), "[]").unwrap();

        let warnings = delete_stopped(home.path().to_owned(), own.clone()).await.unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(held_dir.exists(), "C-M1: GC must preserve stopped 0-group session with unprinted held lines");

        let lock = std::sync::Arc::new(SessionLock::try_acquire(&held_dir).unwrap());
        crate::remove_empty_session(&held_dir, lock).unwrap();
        assert!(held_dir.exists(), "C-M1: remove_empty_session must preserve 0-group session with unprinted held lines");

        // Once held is drained, GC deletes the stopped 0-group session.
        {
            let db = crate::store::open(&held_dir.join("session.db")).unwrap();
            db.execute("DELETE FROM held", []).unwrap();
        }
        let warnings = delete_stopped(home.path().to_owned(), own).await.unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(!held_dir.exists(), "C-M1: GC must delete stopped 0-group session once held is drained");
    }

    /// Round 4 Astra R4-8: An unexpired `node/joining/*` `PendingJoin` (e.g. a first join waiting for Welcome
    /// delivery or local retry with zero locally registered groups) MUST protect the session from BOTH
    /// `delete_stopped` GC AND `remove_empty_session` teardown, while an expired abandoned `PendingJoin` MUST still
    /// GC cleanly.
    #[tokio::test]
    async fn r4_astra_r4_8_gc_and_teardown_preserve_unexpired_pending_joins() {
        let mut c = candidate("a", BASE, present(&[]), MetadataRead::Missing, &[]);
        c.has_pending_joins = true;
        assert!(!is_eligible(&c, Some(ts(BASE + 10 * DAY)), &[]));

        let home = tempfile::tempdir().unwrap();
        let sessions = home.path().join("sessions");
        let own = sessions.join("own");
        std::fs::create_dir_all(&own).unwrap();

        let now_local = lmk_proto::clock::now();
        let now_ms = lmk_proto::clock::corrected();
        let make_pending_join = |expires: u64, created_local_ms: u64| {
            serde_json::json!({
                "secret": vec![1u8; 16],
                "domain": "relay.example.com",
                "service_key": vec![2u8; 32],
                "group": vec![3u8; 16],
                "by": vec![4u8; 32],
                "joined": 1u64,
                "invite_pk": vec![5u8; 32],
                "carrier_url": "https://relay.example.com",
                "key_package": lmk_proto::Bytes(vec![6u8; 32]),
                "key_package_ref": vec![7u8; 32],
                "joiner_eph_sk": vec![8u8; 32],
                "joiner_eph_pk": vec![9u8; 32],
                "join_req_tag": vec![10u8; 32],
                "join_resp_tag": vec![11u8; 32],
                "expires": expires,
                "created_local_ms": created_local_ms,
            })
        };

        // 1. Empty-group session with an UNEXPIRED `PendingJoin` -> MUST be preserved!
        let active_join_dir = sessions.join("joining-active");
        std::fs::create_dir_all(&active_join_dir).unwrap();
        {
            let provider = SqliteProvider::open(&active_join_dir.join("session.db")).unwrap();
            lmk_node::create(&provider).unwrap();
            provider.put(b"node/groups", b"[]").unwrap();
            let mut k = b"node/joining/".to_vec();
            k.extend_from_slice(&[0x11u8; 32]);
            provider
                .put(
                    &k,
                    &serde_json::to_vec(&make_pending_join(now_ms.saturating_add(600_000), now_local)).unwrap(),
                )
                .unwrap();
            assert!(lmk_node::has_pending_joins(&provider).unwrap());
        }
        std::fs::write(active_join_dir.join("groups.json"), "[]").unwrap();

        // 2. Empty-group session with an EXPIRED abandoned `PendingJoin` -> MUST be deleted by GC!
        let expired_join_dir = sessions.join("joining-expired");
        std::fs::create_dir_all(&expired_join_dir).unwrap();
        {
            let provider = SqliteProvider::open(&expired_join_dir.join("session.db")).unwrap();
            lmk_node::create(&provider).unwrap();
            provider.put(b"node/groups", b"[]").unwrap();
            let mut k = b"node/joining/".to_vec();
            k.extend_from_slice(&[0x22u8; 32]);
            provider
                .put(
                    &k,
                    &serde_json::to_vec(&make_pending_join(
                        now_ms.saturating_sub(60_000),
                        now_local.saturating_sub(25 * 3600 * 1000),
                    ))
                    .unwrap(),
                )
                .unwrap();
            assert!(!lmk_node::has_pending_joins(&provider).unwrap());
        }
        std::fs::write(expired_join_dir.join("groups.json"), "[]").unwrap();

        let warnings = delete_stopped(home.path().to_owned(), own).await.unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(
            active_join_dir.exists(),
            "Astra R4-8: delete_stopped GC must preserve a session with an unexpired PendingJoin"
        );
        assert!(
            !expired_join_dir.exists(),
            "Astra R4-8: delete_stopped GC must still clean up sessions whose PendingJoin expired"
        );

        // 3. `remove_empty_session` teardown must ALSO preserve the session with an unexpired `PendingJoin`!
        let lock = std::sync::Arc::new(SessionLock::try_acquire(&active_join_dir).unwrap());
        crate::remove_empty_session(&active_join_dir, lock).unwrap();
        assert!(
            active_join_dir.exists(),
            "Astra R4-8: remove_empty_session must NOT delete a session with an unexpired PendingJoin"
        );
    }

    /// Round 5 Astra Med #6: A 5-minute `clock::heard()` offset difference between the creator of a `PendingJoin`
    /// and the GC collector process MUST NOT prematurely classify an unexpired `PendingJoin` as expired (neither
    /// for rows carrying machine-local `created_local_ms` nor for legacy rows lacking `created_local_ms`).
    #[tokio::test]
    async fn r5_astra_m6_pending_join_gc_immune_to_clock_offset_mismatch() {
        struct ResetClockOffset;
        impl Drop for ResetClockOffset {
            fn drop(&mut self) {
                let t = lmk_proto::clock::now();
                lmk_proto::clock::heard(t, t, t);
            }
        }
        let _reset = ResetClockOffset;

        let home = tempfile::tempdir().unwrap();
        let sessions = home.path().join("sessions");
        let own = sessions.join("own");
        std::fs::create_dir_all(&own).unwrap();

        let t_local = lmk_proto::clock::now();
        // Creator process observed server clock at `-5 min` relative to local clock (`offset = -300_000 ms`)
        // and created a join nearly 24 hours ago with 3 minutes still remaining in creator's time basis:
        // `expires = (t_local - 300_000) + 180_000 = t_local - 120_000`, `created_local_ms = t_local - 24h + 180_000`.
        let creator_expires = t_local.saturating_sub(120_000);
        let creator_local_ms = t_local.saturating_sub(24 * 3600 * 1000 - 180_000);

        let write_session = |name: &str, row: serde_json::Value| {
            let dir = sessions.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            let provider = SqliteProvider::open(&dir.join("session.db")).unwrap();
            lmk_node::create(&provider).unwrap();
            provider.put(b"node/groups", b"[]").unwrap();
            let mut k = b"node/joining/".to_vec();
            k.extend_from_slice(&[0x33u8; 32]);
            provider.put(&k, &serde_json::to_vec(&row).unwrap()).unwrap();
            std::fs::write(dir.join("groups.json"), "[]").unwrap();
            dir
        };

        let base_row = |expires: u64, created_local_ms: Option<u64>| {
            let mut v = serde_json::json!({
                "secret": vec![1u8; 16],
                "domain": "relay.example.com",
                "service_key": vec![2u8; 32],
                "group": vec![3u8; 16],
                "by": vec![4u8; 32],
                "joined": 1u64,
                "invite_pk": vec![5u8; 32],
                "carrier_url": "https://relay.example.com",
                "key_package": lmk_proto::Bytes(vec![6u8; 32]),
                "key_package_ref": vec![7u8; 32],
                "joiner_eph_sk": vec![8u8; 32],
                "joiner_eph_pk": vec![9u8; 32],
                "join_req_tag": vec![10u8; 32],
                "join_resp_tag": vec![11u8; 32],
                "expires": expires,
            });
            if let Some(ts) = created_local_ms {
                v["created_local_ms"] = serde_json::json!(ts);
            }
            v
        };

        let local_ts_dir = write_session("joining-skewed", base_row(creator_expires, Some(creator_local_ms)));
        let legacy_dir = write_session("joining-legacy", base_row(creator_expires, None));

        // Collector process runs with `+5 min` offset (`clock::corrected() = t_local + 300_000`, which is 7 minutes
        // PAST `creator_expires`!). Both sessions MUST be preserved by `has_pending_joins` and `delete_stopped`!
        let t_gc = lmk_proto::clock::now();
        lmk_proto::clock::heard(t_gc, t_gc, t_gc.saturating_add(300_000));
        assert!(lmk_proto::clock::corrected() > creator_expires);

        {
            let p1 = SqliteProvider::open(&local_ts_dir.join("session.db")).unwrap();
            assert!(
                lmk_node::has_pending_joins(&p1).unwrap(),
                "Astra R5 Med #6: machine-local created_local_ms must protect unexpired PendingJoin despite 5m offset mismatch"
            );
            let p2 = SqliteProvider::open(&legacy_dir.join("session.db")).unwrap();
            assert!(
                lmk_node::has_pending_joins(&p2).unwrap(),
                "Astra R5 Med #6: legacy grace must protect PendingJoin despite 5m offset mismatch"
            );
        }

        let warnings = delete_stopped(home.path().to_owned(), own).await.unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(local_ts_dir.exists(), "GC must preserve PendingJoin with valid created_local_ms");
        assert!(legacy_dir.exists(), "GC must preserve legacy PendingJoin within grace");

        // Astra R6 M3: A legacy PendingJoin (`created_local_ms == 0`) created under a large negative offset
        // (e.g., `-2 hours`, or up to `-MAX_OFFSET`) while collector runs with `+2 hours` offset MUST STILL be
        // preserved by `LEGACY_JOIN_GC_GRACE_MS = MAX_OFFSET + 1h`!
        let legacy_2h_dir = write_session("joining-legacy-2h", base_row(t_local.saturating_sub(2 * 3600 * 1000), None));
        let t_gc2 = lmk_proto::clock::now();
        lmk_proto::clock::heard(t_gc2, t_gc2, t_gc2.saturating_add(2 * 3600 * 1000));
        {
            let p3 = SqliteProvider::open(&legacy_2h_dir.join("session.db")).unwrap();
            assert!(
                lmk_node::has_pending_joins(&p3).unwrap(),
                "Astra R6 M3: legacy PendingJoin must survive supported multi-hour clock offset mismatch"
            );
        }
        // Once past `MAX_OFFSET + 1h`, an abandoned legacy row DOES expire cleanly!
        let legacy_ancient_dir = write_session(
            "joining-legacy-ancient",
            base_row(t_local.saturating_sub(lmk_proto::clock::MAX_OFFSET + 2 * 3600 * 1000), None),
        );
        {
            let p4 = SqliteProvider::open(&legacy_ancient_dir.join("session.db")).unwrap();
            assert!(
                !lmk_node::has_pending_joins(&p4).unwrap(),
                "abandoned legacy PendingJoin older than MAX_OFFSET + 1h must expire cleanly"
            );
        }
    }

    #[tokio::test]
    async fn finish_aside_keeps_lock_ordered_during_dir_removal() {
        let home = tempfile::tempdir().unwrap();
        let sessions = home.path().join("sessions");
        let own = sessions.join("own");
        std::fs::create_dir_all(&own).unwrap();

        let aside_dir = sessions.join(".gone-lock-order");
        std::fs::create_dir_all(&aside_dir).unwrap();
        {
            let provider = SqliteProvider::open(&aside_dir.join("session.db")).unwrap();
            lmk_node::create(&provider).unwrap();
        }

        // While another process holds `session.lock`, `finish_aside` must skip `.gone-*`.
        let held = SessionLock::try_acquire(&aside_dir).unwrap();
        let warnings = delete_stopped(home.path().to_owned(), own.clone()).await.unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(aside_dir.exists(), "finish_aside must skip locked .gone-* dir");
        drop(held);

        #[cfg(unix)]
        let (stop_monitor, monitor) = {
            let probe = std::fs::OpenOptions::new()
                .write(true)
                .open(aside_dir.join("session.lock"))
                .unwrap();
            let stop_monitor = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let stop_flag = stop_monitor.clone();
            let dir_clone = aside_dir.clone();
            let monitor = std::thread::spawn(move || {
                let mut seen_locked = false;
                let mut saw_unlocked_while_existing = false;
                while !stop_flag.load(std::sync::atomic::Ordering::Relaxed) {
                    match probe.try_lock() {
                        Ok(()) => {
                            let exists = dir_clone.exists();
                            let _ = probe.unlock();
                            if seen_locked && exists {
                                saw_unlocked_while_existing = true;
                                break;
                            }
                        }
                        Err(std::fs::TryLockError::WouldBlock) => {
                            seen_locked = true;
                        }
                        Err(_) => break,
                    }
                    std::thread::yield_now();
                }
                saw_unlocked_while_existing
            });
            (stop_monitor, monitor)
        };

        let warnings = delete_stopped(home.path().to_owned(), own).await.unwrap();
        #[cfg(unix)]
        {
            stop_monitor.store(true, std::sync::atomic::Ordering::Relaxed);
            let raced = monitor.join().unwrap();
            assert!(!raced, "finish_aside released session.lock before remove_dir_all completed");
        }
        assert!(warnings.is_empty(), "{warnings:?}");
        assert!(!aside_dir.exists(), "finish_aside must remove .gone-* dir");
    }
}
