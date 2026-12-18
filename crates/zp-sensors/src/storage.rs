//! Storage the chain sits on: how large it has grown, and how much room
//! is left.
//!
//! Added 2026-09-18 for `SUBSTRATE-DEATH-2026-09.md` Phase 1. Across 151
//! runs the substrate's median uptime before the chain goes quiet is 1,801
//! seconds, and the one surviving crash report is a `SIGBUS` on a pagein of
//! a 32 KB read-write file mapping — the shape of SQLite's write-ahead
//! index, which with `mmap_size=0` is the only file it maps. Two
//! hypotheses fit: the index rebuilt under a live mapping, or a page that
//! could not be allocated on a volume at 97.3%.
//!
//! Neither could be tested, because the size of the write-ahead log and
//! the free space on its volume at the moment of each death were recorded
//! nowhere — not in a receipt, not in a log, not in the crash report. This
//! module is what closes that gap: two `stat`s and a `statvfs`, attached to
//! `system:startup` for the baseline and to every heartbeat for the
//! trajectory. A per-run sample cannot show a log growing toward a death.
//!
//! Best-effort throughout. A file that cannot be stat'd contributes
//! nothing rather than failing the caller: a substrate must not decline to
//! boot, or to beat, because it could not measure its own disk.

use std::path::Path;

/// Sizes, in bytes, of the chain and the volume beneath it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StorageFacts {
    /// The main database file.
    pub db_bytes: Option<u64>,
    /// Its write-ahead log, **as a file**. This is a high-water mark, not a
    /// backlog: SQLite reuses the file from the top after a checkpoint
    /// instead of truncating it, so the number can rise and never fall.
    ///
    /// The comment here used to read "a log 48× its checkpoint threshold
    /// means checkpoints are running and failing to reset it". That was
    /// wrong, and reading it that way is what delayed this correction.
    /// Measured 2026-09-22 on ALPHA: 196,668,232 bytes, 47,735 frames of
    /// capacity, against 636 frames actually in the log. The file records
    /// that the log *once* held that much — a real incident, undated,
    /// because nothing was watching when it happened — and will go on
    /// reporting it for the life of the file.
    ///
    /// For the backlog, see `AuditStore::wal_state`, which the heartbeat
    /// emits beside this as `wal_frames` and `wal_checkpointed`.
    pub wal_bytes: Option<u64>,
    /// Free space on the volume holding them, as an unprivileged process
    /// may use it (`f_bavail`, not `f_bfree`).
    pub free_bytes: Option<u64>,
}

impl StorageFacts {
    /// Read the facts for a database at `db_path`. Its WAL is the same
    /// path with `-wal` appended, per SQLite's naming.
    pub fn read(db_path: &Path) -> Self {
        let mut wal = db_path.as_os_str().to_os_string();
        wal.push("-wal");
        StorageFacts {
            db_bytes: size_of(db_path),
            wal_bytes: size_of(Path::new(&wal)),
            free_bytes: db_path.parent().and_then(free_space),
        }
    }

    /// The attributes to append to a lifecycle receipt. Empty when nothing
    /// could be read, so a caller can append it unconditionally and a
    /// reader never sees a key with no value.
    ///
    /// Keys are whitespace-free and values unquoted, per the event-string
    /// shape the chain pins.
    pub fn attrs(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(v) = self.db_bytes {
            parts.push(format!("db_bytes={}", v));
        }
        if let Some(v) = self.wal_bytes {
            parts.push(format!("wal_bytes={}", v));
        }
        if let Some(v) = self.free_bytes {
            parts.push(format!("free_bytes={}", v));
        }
        parts.join(" ")
    }
}

fn size_of(path: &Path) -> Option<u64> {
    std::fs::metadata(path).ok().map(|m| m.len())
}

/// Free space on the volume containing `dir`, via `statvfs`.
///
/// `f_bavail` rather than `f_bfree`: the reserved blocks a privileged
/// process could still use are not room this substrate has. Reporting them
/// would overstate the headroom by exactly the margin that matters when a
/// volume is nearly full.
///
/// The `cfg` matches this crate's `libc` dependency, which is declared for
/// these three targets only. A wider `cfg(unix)` would name a crate that
/// is not there.
#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "linux"))]
// The widths differ by target: `f_bavail` is `u32` on macOS and `u64` on
// Linux, and `f_frsize` is `c_ulong` on both. The casts are load-bearing
// where this substrate actually runs and redundant where CI compiles it,
// so the lint fires on a correctness measure rather than a defect.
#[allow(clippy::unnecessary_cast)]
fn free_space(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;

    let c_path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: `c_path` is a valid NUL-terminated C string that outlives
    // the call, and `stat` is fully initialised by `statvfs` on success.
    // Nothing is retained after the call returns.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }
    let frag = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    Some((stat.f_bavail as u64).saturating_mul(frag))
}

#[cfg(not(any(target_os = "macos", target_os = "freebsd", target_os = "linux")))]
fn free_space(_dir: &Path) -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_database_and_its_log_are_measured_together() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("audit.db");
        std::fs::write(&db, vec![0u8; 4096]).expect("db");
        std::fs::write(dir.path().join("audit.db-wal"), vec![0u8; 8192]).expect("wal");

        let facts = StorageFacts::read(&db);
        assert_eq!(facts.db_bytes, Some(4096));
        assert_eq!(facts.wal_bytes, Some(8192));
        let attrs = facts.attrs();
        assert!(attrs.starts_with("db_bytes=4096 wal_bytes=8192"));
        assert!(
            !attrs.contains("  "),
            "keys stay whitespace-separated singly"
        );
    }

    #[test]
    fn a_database_with_no_log_yet_omits_the_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = dir.path().join("audit.db");
        std::fs::write(&db, b"x").expect("db");

        let facts = StorageFacts::read(&db);
        assert_eq!(facts.wal_bytes, None);
        assert!(!facts.attrs().contains("wal_bytes"));
        assert!(facts.attrs().contains("db_bytes=1"));
    }

    #[test]
    fn nothing_readable_is_an_empty_string_not_a_bare_key() {
        // A caller appends this unconditionally; a reader must never meet
        // `wal_bytes=` with nothing after it.
        let facts = StorageFacts::default();
        assert_eq!(facts.attrs(), "");
    }

    #[test]
    fn a_missing_database_measures_what_it_can() {
        let dir = tempfile::tempdir().expect("tempdir");
        let facts = StorageFacts::read(&dir.path().join("absent.db"));
        assert_eq!(facts.db_bytes, None);
        assert_eq!(facts.wal_bytes, None);
    }
}
