//! Garbage collection of stopped local sessions (`delete_stopped`).
//!
//! Stopped-session deletion runs in two named phases:
//! 1. `mark_aside`: scans `sessions/` once into an in-memory summary map, locks each eligible
//!    candidate, gathers authoritative post-lock evidence via [`LockedCandidate`], evaluates
//!    the pure [`is_eligible`] predicate, renames eligible directories to `.gone-<name>`, and
//!    removes them from the summary map so they immediately stop counting as cover.
//! 2. `finish_aside`: for each `.gone-*` directory (including any left by a prior crash),
//!    acquires its lock, persists its leaves to `<home>/leaves`, and removes the directory.

use anyhow::Result;
use lmk_core::provider::SqliteProvider;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::lock::SessionLock;

/// How long before the newest other session of its machine a stopped session last ran, at which
/// it is deleted.
const BEHIND: Duration = Duration::from_secs(7 * 24 * 3600);

/// When a session last ran: its `groups.json` mtime (touched hourly while running),
/// or its directory's mtime for half-started dirs that have not written `groups.json` yet.
pub(crate) fn last_ran(dir: &Path) -> Option<SystemTime> {
    std::fs::metadata(dir.join("groups.json"))
        .or_else(|_| std::fs::metadata(dir))
        .ok()?
        .modified()
        .ok()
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

struct SessionSummary {
    ran: SystemTime,
    groups: MetadataRead<Vec<String>>,
    subgroups: MetadataRead<Vec<String>>,
}

#[cfg_attr(test, derive(Clone))]
struct OtherSession {
    name: String,
    ran: SystemTime,
    groups: Vec<String>,
}

/// Scans `sessions/` once into an in-memory map (sampling `dir` mtime before any lock creation).
fn scan_sessions(sessions: &Path, own: &Path) -> Result<BTreeMap<String, SessionSummary>> {
    let mut map = BTreeMap::new();
    for entry in std::fs::read_dir(sessions)?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.path() == own || name.starts_with(".gone-") {
            continue;
        }
        let dir = entry.path();
        let Some(ran) = last_ran(&dir) else {
            continue;
        };
        map.insert(
            name,
            SessionSummary {
                ran,
                groups: read_json_list(&dir.join("groups.json")),
                subgroups: read_json_list(&dir.join("subgroups.json")),
            },
        );
    }
    Ok(map)
}

fn others_view(map: &BTreeMap<String, SessionSummary>, exclude: &str) -> (Option<SystemTime>, Vec<OtherSession>) {
    let mut newest: Option<SystemTime> = None;
    let mut covering = Vec::new();
    for (name, summary) in map {
        if name == exclude {
            continue;
        }
        newest = Some(newest.map_or(summary.ran, |prev| prev.max(summary.ran)));
        let MetadataRead::Present(mut groups) = summary.groups.clone() else {
            continue;
        };
        match &summary.subgroups {
            MetadataRead::Present(subgroups) => groups.retain(|g| !subgroups.contains(g)),
            MetadataRead::Missing => {}
            MetadataRead::Invalid => continue,
        }
        covering.push(OtherSession { name: name.clone(), ran: summary.ran, groups });
    }
    (newest, covering)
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

/// Owns the exclusive lock on a stopped-session candidate together with its post-lock evidence.
struct LockedCandidate {
    lock: SessionLock,
    dir: PathBuf,
    evidence: CandidateEvidence,
}

impl LockedCandidate {
    /// Acquires `dir/session.lock` and collects authoritative post-lock observations.
    /// Uses post-lock `groups.json` mtime when present, falling back to `pre_lock_ran` sampled
    /// before `session.lock` creation for half-started directories.
    fn acquire(name: &str, dir: PathBuf, pre_lock_ran: SystemTime) -> Result<Option<Self>> {
        let Some(lock) = SessionLock::try_acquire_if_unlocked(&dir)? else {
            return Ok(None);
        };
        let actual_ran = std::fs::metadata(dir.join("groups.json"))
            .ok()
            .and_then(|m| m.modified().ok())
            .unwrap_or(pre_lock_ran);
        let groups_meta = read_json_list(&dir.join("groups.json"));
        let subgroups_meta = read_json_list(&dir.join("subgroups.json"));
        if matches!(groups_meta, MetadataRead::Invalid) || matches!(subgroups_meta, MetadataRead::Invalid) {
            return Ok(None);
        }
        let db_path = dir.join("session.db");
        let (actual_groups, has_pending_outbox, has_pending_notifications, has_pending_joins, has_held_lines) = if db_path.exists() {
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
        } else if name.starts_with(".new-") || matches!(&groups_meta, MetadataRead::Present(groups) if groups.is_empty()) {
            (Vec::new(), false, false, false, false)
        } else {
            return Ok(None);
        };
        Ok(Some(Self {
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

/// Phase 1: scans `sessions/` once, prechecks each candidate from memory, locks it for authoritative
/// post-lock evidence, and renames eligible sessions to `.gone-<name>`.
fn mark_aside(sessions: &Path, own: &Path, warnings: &mut Vec<String>) -> Result<()> {
    let mut summaries = scan_sessions(sessions, own)?;
    let candidates: Vec<String> = summaries.keys().cloned().collect();
    for name in &candidates {
        let Some(info) = summaries.get(name) else {
            continue;
        };
        if matches!(info.groups, MetadataRead::Invalid) || matches!(info.subgroups, MetadataRead::Invalid) {
            continue;
        }
        let (newest_other, covering_others) = others_view(&summaries, name);
        if matches!(info.groups, MetadataRead::Missing)
            && newest_other.is_none_or(|other| info.ran + BEHIND > other)
        {
            // One without `groups.json` may still be starting; leave it untouched without creating `session.lock`.
            continue;
        }
        let pre_lock_ran = info.ran;
        let dir = sessions.join(name);
        let mut renamed = false;
        let marked = || -> Result<()> {
            let Some(candidate) = LockedCandidate::acquire(name, dir, pre_lock_ran)? else {
                return Ok(());
            };
            if !is_eligible(&candidate.evidence, newest_other, &covering_others) {
                return Ok(());
            }
            candidate.lock.rename_dir(&candidate.dir, &sessions.join(format!(".gone-{name}")))?;
            renamed = true;
            Ok(())
        };
        if let Err(error) = marked() {
            warnings.push(format!("deleting the stopped session {name}: {error:#}"));
        }
        if renamed {
            summaries.remove(name);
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

    const DAY: u64 = 24 * 3600;
    const BASE: u64 = 100 * DAY;

    fn ts(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn other(name: &str, ran_secs: u64, groups: &[&str]) -> OtherSession {
        OtherSession { name: name.into(), ran: ts(ran_secs), groups: groups.iter().map(|&g| g.into()).collect() }
    }

    fn present(items: &[&str]) -> MetadataRead<Vec<String>> {
        MetadataRead::Present(items.iter().map(|&s| s.into()).collect())
    }

    fn cand(name: &str, g_meta: MetadataRead<Vec<String>>, sub_meta: MetadataRead<Vec<String>>, actual: &[&str]) -> CandidateEvidence {
        CandidateEvidence {
            name: name.into(), actual_ran: ts(BASE), groups_meta: g_meta, subgroups_meta: sub_meta,
            actual_groups: actual.iter().map(|&g| g.into()).collect(),
            has_pending_outbox: false, has_pending_notifications: false, has_pending_joins: false, has_held_lines: false,
        }
    }

    fn mk_db_session(sessions: &Path, name: &str, db_groups: &[u8], groups_json: &str, init: impl FnOnce(&SqliteProvider)) -> PathBuf {
        let dir = sessions.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let p = SqliteProvider::open(&dir.join("session.db")).unwrap();
        lmk_node::create(&p).unwrap();
        p.put(b"node/groups", db_groups).unwrap();
        init(&p);
        drop(p);
        std::fs::write(dir.join("groups.json"), groups_json).unwrap();
        dir
    }

    #[test]
    fn is_eligible_matrix() {
        let cover_g1 = vec![other("b", BASE + 10 * DAY, &["g1"])];
        type Case = (&'static str, CandidateEvidence, Option<SystemTime>, Vec<OtherSession>, bool);
        let cases: &[Case] = &[
            ("empty present", cand("a", present(&[]), MetadataRead::Missing, &[]), None, vec![], true),
            ("empty held within BEHIND", CandidateEvidence { has_held_lines: true, ..cand("a", present(&[]), MetadataRead::Missing, &[]) }, Some(ts(BASE + 7 * DAY - 1)), vec![], false),
            ("empty held past BEHIND", CandidateEvidence { has_held_lines: true, ..cand("a", present(&[]), MetadataRead::Missing, &[]) }, Some(ts(BASE + 7 * DAY)), vec![], true),
            ("empty missing <BEHIND", cand("a", MetadataRead::Missing, MetadataRead::Missing, &[]), Some(ts(BASE + 7 * DAY - 1)), vec![], false),
            ("empty missing ==BEHIND", cand("a", MetadataRead::Missing, MetadataRead::Missing, &[]), Some(ts(BASE + 7 * DAY)), vec![], true),
            ("invalid groups", cand("a", MetadataRead::Invalid, MetadataRead::Missing, &[]), Some(ts(BASE + 10 * DAY)), vec![], false),
            ("invalid subgroups", cand("a", present(&[]), MetadataRead::Invalid, &[]), Some(ts(BASE + 10 * DAY)), vec![], false),
            ("pending outbox", CandidateEvidence { has_pending_outbox: true, ..cand("a", present(&[]), MetadataRead::Missing, &[]) }, Some(ts(BASE + 10 * DAY)), vec![], false),
            ("pending notify", CandidateEvidence { has_pending_notifications: true, ..cand("a", present(&[]), MetadataRead::Missing, &[]) }, Some(ts(BASE + 10 * DAY)), vec![], false),
            ("pending joins", CandidateEvidence { has_pending_joins: true, ..cand("a", present(&[]), MetadataRead::Missing, &[]) }, Some(ts(BASE + 10 * DAY)), vec![], false),
            ("nonempty missing meta", cand("a", MetadataRead::Missing, MetadataRead::Missing, &["g1"]), Some(ts(BASE + 10 * DAY)), cover_g1.clone(), false),
            ("nonempty <BEHIND", cand("a", present(&["g1"]), MetadataRead::Missing, &["g1"]), Some(ts(BASE + 7 * DAY - 1)), cover_g1.clone(), false),
            ("nonempty ==BEHIND covered", cand("a", present(&["g1"]), MetadataRead::Missing, &["g1"]), Some(ts(BASE + 7 * DAY)), cover_g1.clone(), true),
            ("partial cover", cand("a", present(&["g1", "g2"]), MetadataRead::Missing, &["g1", "g2"]), Some(ts(BASE + 10 * DAY)), cover_g1, false),
            ("split cover", cand("a", present(&["g1", "g2"]), MetadataRead::Missing, &["g1", "g2"]), Some(ts(BASE + 10 * DAY)), vec![other("b", BASE + 1, &["g1"]), other("c", BASE + 2, &["g2"])], true),
            ("older cannot cover", cand("a", present(&["g1"]), MetadataRead::Missing, &["g1"]), Some(ts(BASE + 10 * DAY)), vec![other("b", BASE - 1, &["g1"])], false),
            ("tie smaller wins", cand("bbb", present(&["g1"]), MetadataRead::Missing, &["g1"]), Some(ts(BASE + 10 * DAY)), vec![other("aaa", BASE, &["g1"])], false),
            ("tie same name", cand("bbb", present(&["g1"]), MetadataRead::Missing, &["g1"]), Some(ts(BASE + 10 * DAY)), vec![other("bbb", BASE, &["g1"])], false),
            ("tie greater covers", cand("bbb", present(&["g1"]), MetadataRead::Missing, &["g1"]), Some(ts(BASE + 10 * DAY)), vec![other("ccc", BASE, &["g1"])], true),
            ("subgroup exempt", cand("a", present(&["g1", "sub1"]), present(&["sub1"]), &["g1", "sub1"]), Some(ts(BASE + 10 * DAY)), vec![other("b", BASE + 1, &["g1"])], true),
            ("unlabelled subgroup blocked", cand("a", present(&["g1", "sub1"]), MetadataRead::Missing, &["g1", "sub1"]), Some(ts(BASE + 10 * DAY)), vec![other("b", BASE + 1, &["g1"])], false),
            ("only subgroup", cand("a", present(&["sub1"]), present(&["sub1"]), &["sub1"]), Some(ts(BASE + 10 * DAY)), vec![], true),
            ("invalid subgroup blocks", cand("a", present(&["g1"]), MetadataRead::Invalid, &["g1"]), Some(ts(BASE + 10 * DAY)), vec![other("b", BASE + 1, &["g1"])], false),
        ];
        for (label, c, newest, others, expected) in cases {
            assert_eq!(is_eligible(c, *newest, others), *expected, "case: {label}");
        }
    }

    #[tokio::test]
    async fn delete_stopped_preserves_mtime_when_probe_fails() {
        let home = tempfile::tempdir().unwrap();
        let sessions = home.path().join("sessions");
        let own = sessions.join("own");
        std::fs::create_dir_all(&own).unwrap();
        let ten_days_ago = SystemTime::now() - Duration::from_secs(10 * DAY);
        let backdate = |dir: &Path| {
            for e in std::fs::read_dir(dir).unwrap().flatten() {
                std::fs::File::options().write(true).open(e.path()).unwrap().set_modified(ten_days_ago).unwrap();
            }
        };

        let corrupt_db = sessions.join("corrupt-db");
        std::fs::create_dir_all(&corrupt_db).unwrap();
        std::fs::write(corrupt_db.join("groups.json"), "[]").unwrap();
        std::fs::write(corrupt_db.join("session.db"), b"not sqlite").unwrap();
        backdate(&corrupt_db);

        let corrupt_groups = mk_db_session(&sessions, "corrupt-groups-db", b"{corrupt", "[]", |_| {});
        backdate(&corrupt_groups);

        #[cfg(unix)]
        let unreadable = {
            use std::os::unix::fs::PermissionsExt;
            let dir = sessions.join("unreadable-db");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("groups.json"), "[]").unwrap();
            std::fs::write(dir.join("session.db"), b"x").unwrap();
            backdate(&dir);
            std::fs::set_permissions(dir.join("session.db"), std::fs::Permissions::from_mode(0o000)).unwrap();
            dir
        };

        let warnings = delete_stopped(home.path().to_owned(), own).await.unwrap();
        assert!(warnings.iter().any(|w| w.contains("corrupt-db")) && warnings.iter().any(|w| w.contains("corrupt-groups-db")), "{warnings:?}");
        for dir in [&corrupt_db, &corrupt_groups] {
            let ran = last_ran(dir).unwrap();
            assert!(ran.duration_since(ten_days_ago).or_else(|_| ten_days_ago.duration_since(ran)).unwrap() < Duration::from_secs(2));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(unreadable.join("session.db"), std::fs::Permissions::from_mode(0o600));
            if std::env::var("USER").as_deref() != Ok("root") {
                let ran = last_ran(&unreadable).unwrap();
                assert!(ran.duration_since(ten_days_ago).or_else(|_| ten_days_ago.duration_since(ran)).unwrap() < Duration::from_secs(2));
            }
        }
    }

    #[tokio::test]
    async fn delete_stopped_preserves_pending_outbox_rows() {
        let home = tempfile::tempdir().unwrap();
        let sessions = home.path().join("sessions");
        let own = sessions.join("own");
        std::fs::create_dir_all(&own).unwrap();
        let now_ms = lmk_node::now();

        // 1. Terminal outbox: unexpired preserved (both GC & teardown), expired deleted.
        let put_term = |p: &SqliteProvider, exp: u64| {
            let meta = serde_json::json!({"tag":([1u8;32]),"write_pk":([2u8;32]),"put_sig":lmk_proto::Bytes(vec![3u8;64]),"carrier_url":"https://relay.example.com","expires_at":exp,"is_leave":true});
            p.put(b"node/terminal_outbox/000000000001", &serde_json::to_vec(&meta).unwrap()).unwrap();
        };
        let live_term = mk_db_session(&sessions, "term-live", b"[]", "[]", |p| put_term(p, now_ms + 600_000));
        let exp_term = mk_db_session(&sessions, "term-exp", b"[]", "[]", |p| put_term(p, now_ms.saturating_sub(60_000)));

        // 2. Ordinary active-group outbox_meta preserved regardless of age; orphan outbox_meta deleted.
        let gid = b"active-group-id!";
        let gid_b64 = serde_json::to_value(lmk_proto::Bytes(gid.to_vec())).unwrap().as_str().unwrap().to_owned();
        let groups_json = serde_json::to_string(&vec![&gid_b64]).unwrap();
        let cover = sessions.join("cover");
        std::fs::create_dir_all(&cover).unwrap();
        std::fs::write(cover.join("groups.json"), &groups_json).unwrap();

        let mut outbox_key = b"node/outbox_meta/".to_vec();
        outbox_key.extend_from_slice(gid);
        outbox_key.extend_from_slice(b"/\x00\x00\x00\x00\x00\x00\x00\x00/\x00\x00\x00\x00\x00\x00\x00\x01");
        let old_meta = serde_json::json!({ "created_at": now_ms.saturating_sub(10 * DAY * 1000) }).to_string();
        let active_ob = mk_db_session(&sessions, "active-ob", &serde_json::to_vec(&vec![lmk_proto::Bytes(gid.to_vec())]).unwrap(), &groups_json, |p| {
            p.put(&outbox_key, old_meta.as_bytes()).unwrap();
        });
        std::fs::File::options().write(true).open(active_ob.join("groups.json")).unwrap().set_modified(SystemTime::now() - Duration::from_secs(10 * DAY)).unwrap();
        let orphan_ob = mk_db_session(&sessions, "orphan-ob", b"[]", "[]", |p| {
            p.put(&outbox_key, old_meta.as_bytes()).unwrap();
        });

        assert!(delete_stopped(home.path().to_owned(), own).await.unwrap().is_empty());
        assert!(live_term.exists() && !exp_term.exists() && active_ob.exists() && !orphan_ob.exists());
        crate::remove_empty_session(&live_term, std::sync::Arc::new(SessionLock::try_acquire(&live_term).unwrap())).unwrap();
        assert!(live_term.exists(), "remove_empty_session must preserve unexpired terminal_outbox");
    }

    #[tokio::test]
    async fn gc_and_teardown_preserve_notifications_held_and_rescue_leaves() {
        let home = tempfile::tempdir().unwrap();
        let sessions = home.path().join("sessions");
        let own = sessions.join("own");
        std::fs::create_dir_all(&own).unwrap();

        let leave = lmk_node::Leave { group: lmk_proto::Bytes(vec![0xAA; 16]), key: lmk_proto::Bytes(vec![0xBB; 32]), joined: 3, sig: lmk_proto::Bytes(vec![0xCC; 64]) };
        let put_notify = |p: &SqliteProvider, eid: u64, val: serde_json::Value| {
            let mut k = b"node/notify/".to_vec();
            k.extend_from_slice(&eid.to_be_bytes());
            p.put(&k, &serde_json::to_vec(&val).unwrap()).unwrap();
        };
        let rem_val = serde_json::json!({"kind":"removed","event_id":1u64,"group":lmk_proto::Bytes(vec![0xAA;16]),"by":serde_json::Value::Null,"not_kept":[lmk_proto::Bytes(vec![0xDD;32])],"leave":leave,"parent":serde_json::Value::Null});
        let fail_val = serde_json::json!({"kind":"send_failed","event_id":2u64,"group":lmk_proto::Bytes(vec![0xAA;16]),"id":lmk_proto::Bytes(vec![0xEE;32]),"reason":"epoch closed"});

        let rem_dir = mk_db_session(&sessions, "notify-removed", b"[]", "[]", |p| put_notify(p, 1, rem_val.clone()));
        let fail_dir = mk_db_session(&sessions, "notify-failed", b"[]", "[]", |p| put_notify(p, 2, fail_val));
        let aside_dir = mk_db_session(&sessions, ".gone-rescued", b"[]", "[]", |p| put_notify(p, 1, rem_val));
        let held_dir = mk_db_session(&sessions, "detached-held", b"[]", "[]", |_| {});
        crate::store::open(&held_dir.join("session.db")).unwrap().execute("INSERT INTO held (seq, line) VALUES (1, '{\"type\":\"removed\"}')", []).unwrap();

        assert!(delete_stopped(home.path().to_owned(), own.clone()).await.unwrap().is_empty());
        assert!(rem_dir.exists() && fail_dir.exists() && held_dir.exists() && !aside_dir.exists());

        // Rescued signed leave from `.gone-rescued`'s `node/notify/*` matches verbatim.
        let rescued: lmk_node::Leave = serde_json::from_slice(&std::fs::read(home.path().join("leaves").join(lmk_node::fp(&leave.sig.0))).unwrap()).unwrap();
        assert_eq!(rescued, leave);

        // `remove_empty_session` preserves both un-acked notifications and unprinted held lines.
        for dir in [&rem_dir, &held_dir] {
            crate::remove_empty_session(dir, std::sync::Arc::new(SessionLock::try_acquire(dir).unwrap())).unwrap();
            assert!(dir.exists());
        }
        // Once `held` drains, GC removes the 0-group session.
        crate::store::open(&held_dir.join("session.db")).unwrap().execute("DELETE FROM held", []).unwrap();
        assert!(delete_stopped(home.path().to_owned(), own).await.unwrap().is_empty());
        assert!(!held_dir.exists());
    }

    #[tokio::test]
    async fn gc_and_teardown_preserve_pending_joins_across_clock_offsets() {
        struct ResetClock;
        impl Drop for ResetClock {
            fn drop(&mut self) {
                let t = lmk_proto::clock::now();
                lmk_proto::clock::heard(t, t, t);
            }
        }
        let _reset = ResetClock;

        let home = tempfile::tempdir().unwrap();
        let sessions = home.path().join("sessions");
        let own = sessions.join("own");
        std::fs::create_dir_all(&own).unwrap();

        let t_local = lmk_proto::clock::now();
        let put_join = |name: &str, expires: u64, created_local_ms: Option<u64>| {
            let mut row = serde_json::json!({
                "secret":([1u8;16]),"domain":"relay.example.com","service_key":([2u8;32]),"group":([3u8;16]),
                "by":([4u8;32]),"joined":1u64,"invite_pk":([5u8;32]),"carrier_url":"https://relay.example.com",
                "key_package":lmk_proto::Bytes(vec![6u8;32]),"key_package_ref":([7u8;32]),"joiner_eph_sk":([8u8;32]),
                "joiner_eph_pk":([9u8;32]),"join_req_tag":([10u8;32]),"join_resp_tag":([11u8;32]),"expires":expires,
            });
            if let Some(ts) = created_local_ms {
                row["created_local_ms"] = serde_json::json!(ts);
            }
            mk_db_session(&sessions, name, b"[]", "[]", |p| {
                let mut k = b"node/joining/".to_vec();
                k.extend_from_slice(&[0x11u8; 32]);
                p.put(&k, &serde_json::to_vec(&row).unwrap()).unwrap();
            })
        };

        let active = put_join("join-active", lmk_proto::clock::corrected() + 600_000, Some(t_local));
        let expired = put_join("join-expired", lmk_proto::clock::corrected().saturating_sub(60_000), Some(t_local.saturating_sub(25 * 3600 * 1000)));
        let skewed = put_join("join-skewed", t_local.saturating_sub(120_000), Some(t_local.saturating_sub(24 * 3600 * 1000 - 180_000)));
        let legacy_2h = put_join("join-legacy-2h", t_local.saturating_sub(2 * 3600 * 1000), None);
        let legacy_old = put_join("join-legacy-old", t_local.saturating_sub(lmk_proto::clock::MAX_OFFSET + 2 * 3600 * 1000), None);

        // Collector runs with +2h clock offset: active, skewed, and legacy-2h stay; expired and legacy-old go.
        let t_gc = lmk_proto::clock::now();
        lmk_proto::clock::heard(t_gc, t_gc, t_gc.saturating_add(2 * 3600 * 1000));
        assert!(delete_stopped(home.path().to_owned(), own).await.unwrap().is_empty());
        assert!(active.exists() && skewed.exists() && legacy_2h.exists());
        assert!(!expired.exists() && !legacy_old.exists());

        crate::remove_empty_session(&active, std::sync::Arc::new(SessionLock::try_acquire(&active).unwrap())).unwrap();
        assert!(active.exists(), "remove_empty_session must preserve unexpired PendingJoin");
    }

    #[tokio::test]
    async fn finish_aside_keeps_lock_ordered_during_dir_removal() {
        let home = tempfile::tempdir().unwrap();
        let sessions = home.path().join("sessions");
        let own = sessions.join("own");
        std::fs::create_dir_all(&own).unwrap();
        let aside_dir = mk_db_session(&sessions, ".gone-lock-order", b"[]", "[]", |_| {});

        let held = SessionLock::try_acquire(&aside_dir).unwrap();
        assert!(delete_stopped(home.path().to_owned(), own.clone()).await.unwrap().is_empty());
        assert!(aside_dir.exists(), "finish_aside must skip locked .gone-* dir");
        drop(held);

        #[cfg(unix)]
        let (stop_monitor, monitor) = {
            let probe = std::fs::OpenOptions::new().write(true).open(aside_dir.join("session.lock")).unwrap();
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let (flag, dir_clone) = (stop.clone(), aside_dir.clone());
            let monitor = std::thread::spawn(move || {
                let (mut seen_locked, mut raced) = (false, false);
                while !flag.load(std::sync::atomic::Ordering::Relaxed) {
                    match probe.try_lock() {
                        Ok(()) => {
                            let exists = dir_clone.exists();
                            let _ = probe.unlock();
                            if seen_locked && exists { raced = true; break; }
                        }
                        Err(std::fs::TryLockError::WouldBlock) => seen_locked = true,
                        Err(_) => break,
                    }
                    std::thread::yield_now();
                }
                raced
            });
            (stop, monitor)
        };

        assert!(delete_stopped(home.path().to_owned(), own).await.unwrap().is_empty());
        #[cfg(unix)]
        {
            stop_monitor.store(true, std::sync::atomic::Ordering::Relaxed);
            assert!(!monitor.join().unwrap(), "finish_aside released session.lock before remove_dir_all completed");
        }
        assert!(!aside_dir.exists());
    }
}
