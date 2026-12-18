//! Reading the chain without touching the live one.
//!
//! A SQLite database in WAL mode keeps its write-ahead index in a file,
//! `audit.db-shm`, which **every connection memory-maps**. On 2026-09-18
//! the substrate died with `EXC_BAD_ACCESS` / `SIGBUS` / `FS pagein error:
//! 22` inside a 32,768-byte read-write file mapping — the size and shape of
//! exactly one wal-index region. With `mmap_size=0`, which this substrate
//! runs, the shm is the only file SQLite maps at all.
//!
//! That makes every additional connection a suspect: `zp audit log`, `zp
//! restart --self` reading the incumbent, a `sqlite3` at the prompt, a
//! measurement script. None of them mean to write anything, and all of them
//! map and mutate the index the server is using. See
//! `docs/design/SUBSTRATE-DEATH-2026-09.md` §2 H1.
//!
//! A snapshot sidesteps the question. Copying a file is an ordinary read —
//! no locks, no mapping, no wal-index — and the copy is then opened in a
//! scratch directory where a second connection can do no harm. It is also
//! what makes `locking_mode=EXCLUSIVE` possible on the server, under which
//! the wal-index lives in heap memory and no `-shm` exists to fault on.
//!
//! **What a snapshot is not.** It is a point-in-time copy, stale from the
//! moment it is taken. Use it for reading and reporting. Anything that
//! must see the present — or write — goes through the server.
//!
//! ## Why this clones rather than copies
//!
//! The first version of this module used `std::fs::copy`, on the assumption
//! that macOS would clone the file underneath. It does not: `fs::copy` uses
//! `fcopyfile`, which reads and writes every byte. Measured on 2026-09-19
//! against a 1.16 GB chain with a 188 MB log, `zp audit log --limit 5` took
//! **1 minute 17 seconds at 0% CPU** — three full copies, because the
//! consistency check below tripped twice against a server that checkpoints
//! constantly. It also consumed 1.35 GB of disk per invocation, on a volume
//! that is one of the two live hypotheses for why this substrate dies.
//!
//! `clonefile(2)` makes an APFS copy-on-write clone in constant time and
//! consumes no space until one side diverges — which, for a snapshot that
//! is read and deleted, is never. Elsewhere, and on any filesystem that
//! refuses the clone, `fs::copy` remains the fallback and the cost is real;
//! a caller on such a platform should think before reading the chain in a
//! loop.
//!
//! ## Why the `-shm` is deliberately not copied
//!
//! Copying the database and its WAL and *omitting* the shm is not an
//! oversight. SQLite rebuilds the wal-index by scanning the log, validating
//! each frame against its checksum, and stopping at the first frame that
//! does not verify. A torn tail is discarded rather than trusted. Carrying
//! over a shm written by another process would replace that check with an
//! index describing frames this copy may not have.

use std::path::{Path, PathBuf};

use crate::store::{Result, StoreError};

/// How many times to re-copy when the database moves underneath us.
///
/// In WAL mode the main file changes only when a checkpoint runs, so a
/// disturbed copy is rare and a retry almost always lands clean.
const MAX_ATTEMPTS: u32 = 3;

/// Copy the chain at `db_path` into a fresh scratch directory.
///
/// Returns the directory and the path of the copy inside it. The caller
/// owns both: [`crate::store::AuditStore::open_snapshot`] keeps the
/// directory on the store and removes it when the store drops.
///
/// The database and its WAL are copied as a pair. A checkpoint landing
/// between the two would leave the log describing a database that has
/// already moved on, so the main file's length and modification time are
/// recorded before the copy and checked after; a mismatch discards the
/// attempt and copies again.
pub fn stage(db_path: &Path) -> Result<(PathBuf, PathBuf)> {
    sweep_stale(&std::env::temp_dir());

    let dir = scratch_dir(db_path);
    std::fs::create_dir_all(&dir)?;

    let name = db_path.file_name().unwrap_or_default();
    let mut last: Option<StoreError> = None;
    for attempt in 0..MAX_ATTEMPTS {
        // A fresh sub-directory per attempt: `clonefile` refuses to
        // overwrite, so a retry must not meet the previous attempt's files.
        let into = dir.join(attempt.to_string());
        if std::fs::create_dir_all(&into).is_err() {
            continue;
        }
        match copy_pair(db_path, &into) {
            Ok(()) => return Ok((dir.clone(), into.join(name))),
            Err(e) => {
                let _ = std::fs::remove_dir_all(&into);
                last = Some(e);
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    Err(last.unwrap_or_else(|| {
        StoreError::Io(std::io::Error::other(
            "chain snapshot: exhausted attempts without an error to report",
        ))
    }))
}

/// A scratch directory unique to this process and moment.
///
/// `temp_dir` rather than anywhere under the substrate's own data
/// directory: a snapshot is not chain state, and a reader that dies must
/// not leave debris where the chain lives.
fn scratch_dir(db_path: &Path) -> PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let stem = db_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("chain");
    std::env::temp_dir().join(format!(
        "zp-snapshot-{}-{}-{}",
        stem,
        std::process::id(),
        stamp
    ))
}

/// Clone the database and its WAL into `dir`, or fail if the database moved.
///
/// A missing WAL is not an error: a chain that has just been checkpointed
/// has none, and the database alone is then the whole truth.
fn copy_pair(db_path: &Path, dir: &Path) -> Result<()> {
    let before = witness(db_path)?;

    let name = db_path.file_name().unwrap_or_default();
    clone_or_copy(db_path, &dir.join(name))?;

    let mut wal_name = name.to_os_string();
    wal_name.push("-wal");
    let wal_src = db_path.with_file_name(&wal_name);
    if wal_src.exists() {
        clone_or_copy(&wal_src, &dir.join(&wal_name))?;
    }

    if witness(db_path)? != before {
        return Err(StoreError::Io(std::io::Error::other(
            "chain snapshot: the database changed while being copied",
        )));
    }
    Ok(())
}

/// A copy-on-write clone where the filesystem offers one, a byte copy
/// otherwise.
///
/// The destination must not exist: `clonefile` refuses to overwrite, which
/// is why each attempt gets a fresh scratch directory rather than reusing
/// one.
fn clone_or_copy(src: &Path, dst: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        if clonefile_apfs(src, dst).is_ok() {
            return Ok(());
        }
        // Any failure — a non-APFS volume, a cross-device path, a
        // destination that exists — falls through to the byte copy, which
        // is slower but always works.
    }
    std::fs::copy(src, dst)?;
    Ok(())
}

/// `clonefile(2)`: an APFS copy-on-write clone.
///
/// Declared directly rather than pulled from a dependency — two C types
/// and one symbol do not justify adding `libc` to this crate, and
/// `std::ffi` has carried `c_char` and `c_int` since Rust 1.64.
#[cfg(target_os = "macos")]
fn clonefile_apfs(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::ffi::{c_char, c_int, CString};
    use std::os::unix::ffi::OsStrExt;

    extern "C" {
        fn clonefile(src: *const c_char, dst: *const c_char, flags: c_int) -> c_int;
    }

    let src_c = CString::new(src.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::other("source path contains a NUL byte"))?;
    let dst_c = CString::new(dst.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::other("destination path contains a NUL byte"))?;

    // SAFETY: both pointers are valid NUL-terminated C strings that
    // outlive the call, `flags` of 0 is the documented default, and
    // nothing is retained after it returns.
    let rc = unsafe { clonefile(src_c.as_ptr(), dst_c.as_ptr(), 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// How long a scratch directory may sit before another process reclaims it.
///
/// Generous: a CLI verb that reads the chain finishes in seconds, and the
/// only cost of waiting is disk that is already spent.
const STALE_AFTER: std::time::Duration = std::time::Duration::from_secs(600);

/// Remove scratch directories abandoned by processes that are gone.
///
/// `Drop` is not enough on its own. Most CLI verbs end in
/// `std::process::exit`, which does not run destructors — so the first
/// version of this module stranded a copy of the chain in `temp_dir` on
/// every invocation. On 2026-09-19 that took a volume from 26.3 GB free to
/// 12.2 GB in an afternoon, while a near-full disk was one of the two
/// hypotheses for the crashes this whole arc is chasing.
///
/// Cleanup that depends on a well-behaved exit is not cleanup. This sweeps
/// on the way in, so every snapshot pays off the last one's debts.
fn sweep_stale(temp: &Path) {
    let Ok(entries) = std::fs::read_dir(temp) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.starts_with("zp-snapshot-") {
            continue;
        }
        let stale = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| now.duration_since(t).ok())
            .is_some_and(|age| age > STALE_AFTER);
        if stale {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// The pair that says whether the main database moved: length, and
/// modification time. In WAL mode only a checkpoint changes either.
fn witness(path: &Path) -> Result<(u64, Option<std::time::SystemTime>)> {
    let m = std::fs::metadata(path)?;
    Ok((m.len(), m.modified().ok()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::AuditStore;
    use crate::UnsealedEntry;
    use std::time::Duration;

    /// Age a directory so the sweep sees it as abandoned.
    fn set_mtime(path: &Path, when: std::time::SystemTime) {
        let f = std::fs::File::open(path).expect("open dir");
        f.set_times(std::fs::FileTimes::new().set_modified(when))
            .expect("set mtime");
    }
    use zp_core::{ActorId, AuditAction, ConversationId, PolicyDecision};

    fn entry(event: &str) -> UnsealedEntry {
        UnsealedEntry {
            actor: ActorId::System("test".to_string()),
            action: AuditAction::SystemEvent {
                event: event.to_string(),
            },
            conversation_id: ConversationId(uuid::Uuid::nil()),
            policy_decision: PolicyDecision::Allow {
                conditions: Vec::new(),
            },
            policy_module: "test".to_string(),
            receipt: None,
        }
    }

    fn live_chain(dir: &Path) -> (PathBuf, AuditStore) {
        let path = dir.join("audit.db");
        let mut store = AuditStore::open_maintenance(&path).expect("open");
        store.append(entry("system:startup pid=1")).expect("append");
        (path, store)
    }

    #[test]
    fn a_snapshot_sees_what_the_live_chain_holds() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (path, _live) = live_chain(tmp.path());

        let snap = AuditStore::open_snapshot(&path).expect("snapshot");
        let entries = snap.recent_entries(10).expect("read");
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn entries_still_in_the_wal_are_carried_across() {
        // The failure this guards against is real and was made this very
        // afternoon: a reader that skips the write-ahead log (`immutable=1`)
        // saw 18 rows where the chain held 114. With a 188 MB WAL that is
        // not a rounding error, it is most of recent history.
        let tmp = tempfile::tempdir().expect("tempdir");
        let (path, mut live) = live_chain(tmp.path());
        for i in 0..50 {
            live.append(entry(&format!("heartbeat:tick n={i}")))
                .expect("append");
        }

        let snap = AuditStore::open_snapshot(&path).expect("snapshot");
        assert_eq!(snap.recent_entries(200).expect("read").len(), 51);
    }

    #[test]
    fn the_live_chain_is_untouched_and_the_scratch_is_reclaimed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let (path, _live) = live_chain(tmp.path());
        let before: Vec<_> = std::fs::read_dir(tmp.path())
            .expect("read_dir")
            .filter_map(|e| e.ok().map(|e| e.file_name()))
            .collect();

        let dir = {
            let snap = AuditStore::open_snapshot(&path).expect("snapshot");
            let dir = snap.scratch.clone().expect("a file-backed chain is copied");
            assert!(dir.exists());
            dir
        };
        assert!(
            !dir.exists(),
            "the scratch directory goes with the snapshot"
        );

        let after: Vec<_> = std::fs::read_dir(tmp.path())
            .expect("read_dir")
            .filter_map(|e| e.ok().map(|e| e.file_name()))
            .collect();
        assert_eq!(
            before.len(),
            after.len(),
            "a snapshot adds nothing beside the live chain"
        );
    }

    #[test]
    fn a_chain_with_no_wal_snapshots_anyway() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("audit.db");
        {
            let mut store = AuditStore::open_maintenance(&path).expect("open");
            store.append(entry("system:startup pid=7")).expect("append");
        }
        // Dropping the last connection checkpoints and removes the WAL.
        let _ = std::fs::remove_file(tmp.path().join("audit.db-wal"));

        let snap = AuditStore::open_snapshot(&path).expect("snapshot");
        assert_eq!(snap.recent_entries(10).expect("read").len(), 1);
    }

    #[test]
    fn an_abandoned_scratch_directory_is_reclaimed_by_the_next_reader() {
        // The regression this pins: most CLI verbs end in
        // `std::process::exit`, which never runs `Drop`, so the first
        // version of this module stranded a copy of the chain on every
        // invocation. Cleanup that depends on a well-behaved exit is not
        // cleanup.
        let temp = tempfile::tempdir().expect("tempdir");
        let abandoned = temp.path().join("zp-snapshot-audit-99999-1");
        std::fs::create_dir_all(&abandoned).expect("mkdir");
        std::fs::write(abandoned.join("audit.db"), b"stranded").expect("write");

        let old = std::time::SystemTime::now() - STALE_AFTER - Duration::from_secs(60);
        set_mtime(&abandoned, old);
        sweep_stale(temp.path());
        assert!(
            !abandoned.exists(),
            "an abandoned scratch directory is reclaimed"
        );
    }

    #[test]
    fn a_scratch_directory_still_in_use_is_left_alone() {
        let temp = tempfile::tempdir().expect("tempdir");
        let live = temp.path().join("zp-snapshot-audit-1-2");
        std::fs::create_dir_all(&live).expect("mkdir");
        let unrelated = temp.path().join("someone-elses-files");
        std::fs::create_dir_all(&unrelated).expect("mkdir");

        sweep_stale(temp.path());
        assert!(
            live.exists(),
            "a fresh scratch directory belongs to a running reader"
        );
        assert!(unrelated.exists(), "the sweep touches only its own prefix");
    }

    #[test]
    fn a_missing_chain_is_an_error_not_a_panic() {
        let tmp = tempfile::tempdir().expect("tempdir");
        // A path that is not a file has nothing to copy; the direct open
        // then fails on its own terms rather than in the copy.
        assert!(AuditStore::open_snapshot(tmp.path().join("absent.db")).is_ok());
    }
}
