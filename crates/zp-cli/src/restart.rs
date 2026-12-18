//! `zp restart --self`: what the chain knows about the server process.
//!
//! The server writes `system:startup pid=… port=…` when it is up and
//! `system:shutdown pid=… reason=…` when it leaves cleanly. Those two
//! receipts are how a restart finds the incumbent and how it knows the
//! replacement is up — not `lsof` on the port, and not `spawn()` returning.
//!
//! Departure is the one question the port does answer, and the process
//! table does not. See [`departed_from`].

use std::path::Path;
use std::time::Duration;

/// How long `zp restart --self` waits for the child's startup receipt
/// before declining to claim success. A hardware-gated Genesis waits on a
/// touch, which waits on a person; five minutes is generous, not lax.
pub const READY_WAIT: Duration = Duration::from_secs(300);

// The incumbent fold and the boot-context assembly live in
// `zp_core::lifecycle` — the server needs them at boot too (it asks the
// same question this command does: what did the prior run leave behind?),
// and a fold in the CLI is not reachable from there. Re-exported so
// `restart::ChainIncumbent` keeps reading as it did.
pub use zp_core::lifecycle::{incumbent_from_events, ChainIncumbent};

fn event_of(entry: &zp_core::AuditEntry) -> Option<&str> {
    match &entry.action {
        zp_core::AuditAction::SystemEvent { event } => Some(event.as_str()),
        _ => None,
    }
}

fn family_is(entry: &zp_core::AuditEntry, family: &str) -> bool {
    event_of(entry).is_some_and(|e| zp_core::EventFacts::parse(e).family == family)
}

/// The incumbent, read from the chain at `db_path`.
///
/// Targeted reads rather than one window: the latest `system:startup`,
/// then the `system:shutdown` and `system:exit` receipts written since it.
/// A window of the last N entries would have to be wider than the whole
/// uptime — `system:sweep` alone writes every five minutes — and a window
/// that is not wide enough answers "no record" for a server that is
/// simply old.
pub fn read_incumbent(db_path: &Path) -> ChainIncumbent {
    let Ok(store) = zp_audit::AuditStore::open_snapshot(db_path) else {
        return ChainIncumbent::NoRecord;
    };
    let latest = store
        .search_chain(Some("system:startup"), None, 5)
        .unwrap_or_default()
        .into_iter()
        .find(|e| family_is(e, "system:startup"));
    let Some(latest) = latest else {
        return ChainIncumbent::NoRecord;
    };
    let endings: Vec<zp_core::AuditEntry> = ["system:shutdown", "system:exit"]
        .iter()
        .flat_map(|family| {
            store
                .search_chain(Some(family), Some(latest.timestamp), 20)
                .unwrap_or_default()
        })
        .collect();
    let events: Vec<&str> = endings
        .iter()
        .chain(std::iter::once(&latest))
        .filter_map(event_of)
        .collect();
    incumbent_from_events(events.into_iter())
}

/// Whether the chain carries `system:startup pid=<pid>`.
pub fn started(db_path: &Path, pid: u32) -> bool {
    let Ok(store) = zp_audit::AuditStore::open_snapshot(db_path) else {
        return false;
    };
    let want = pid.to_string();
    store
        .search_chain(Some("system:startup"), None, 20)
        .unwrap_or_default()
        .iter()
        .filter_map(event_of)
        .any(|e| {
            let facts = zp_core::EventFacts::parse(e);
            facts.family == "system:startup" && facts.attrs.get("pid") == Some(&want.as_str())
        })
}

/// Pids *listening* on `port`, per `lsof`. Empty when nothing does, or when
/// `lsof` is unavailable — callers treat both as "nothing known to be there".
///
/// Listening only. `lsof -ti :port` also returns every process with a
/// connection to the port — on the first run of this command, 2026-09-12,
/// that was pid 57558, a client, reported as "not the server the chain
/// knows" and the restart refused. The previous implementation would have
/// killed it. `-sTCP:LISTEN` is the difference between the server and its
/// callers.
pub fn pids_on_port(port: u16) -> Vec<u32> {
    let Ok(out) = std::process::Command::new("lsof")
        .args(["-nP", "-t", &format!("-iTCP:{}", port), "-sTCP:LISTEN"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.trim().parse::<u32>().ok())
        .collect()
}

/// `kill -0`: the process exists and we may signal it.
pub fn process_alive(pid: u32) -> bool {
    std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Is `pid` a zombie — exited, but not yet reaped by its parent?
///
/// [`process_alive`] cannot tell: `kill -0` asks whether the pid exists and
/// may be signalled, and a zombie satisfies both. `ps` is the portable place
/// the state is visible.
pub fn process_is_zombie(pid: u32) -> bool {
    std::process::Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().starts_with('Z'))
        .unwrap_or(false)
}

/// Has the incumbent finished with the substrate — may a replacement start?
///
/// The predicate this command needs is not "has that pid gone". It is "is
/// the old server done with the port and done with the chain", and on
/// 2026-09-21 those came apart. `zp restart --self` signalled pid 7733 at
/// 18:18:16; the server drained and wrote `system:exit … after_s=3 drain=ok`
/// at 18:18:18; and `kill -0` went on reporting it alive for the remaining
/// seventeen seconds, because the server runs in the foreground and its
/// parent was an idle interactive shell that had not reaped it. The restart
/// refused, started nothing, and left the node down until the operator
/// noticed. The identical refusal on 2026-09-18 is what opened
/// `BOOT-INTEGRITY-2026-09.md` Phase 2, and it was never a slow shutdown.
///
/// Two witnesses, and both are needed:
///
/// * **The port is free.** A zombie holds no descriptors, so the kernel
///   released the listener at exit. This is the binding question, answered
///   directly. `zp-dev.sh` has polled the port all along, which is why its
///   SIGTERM path never hit this.
/// * **The old process is past doing anything further.** The port alone is
///   not enough: a graceful shutdown that closed its listener first would
///   free the port while still writing to the chain, and starting a second
///   server beside it is the hazard `ChainIncumbent::Exiting` exists to
///   prevent — pid 63930 was in that state for nineteen seconds on
///   2026-09-18. The exit receipt is written from the last statement before
///   `run_server` returns, so `ShutDown(pid)` means there is nothing after
///   it but unwinding.
///
/// A process that was killed outright writes no receipt, so `gone` and
/// `zombie` stand in for it — a corpse is also past doing anything further.
/// Whether the departure was *clean* is a separate question, and the caller
/// reports it from the receipt rather than gating on it.
pub(crate) fn departed_from(
    port_holders: &[u32],
    incumbent: &ChainIncumbent,
    pid: u32,
    alive: bool,
    zombie: bool,
) -> bool {
    if !port_holders.is_empty() {
        return false;
    }
    // The chain's `system:exit` receipt is an announcement, not the
    // departure. Until 2026-11-14 it was accepted on its own, and the
    // twelve orphan daemons found that morning had each written
    // `system:exit … drain=ok` and kept running — portless, deaf to
    // SIGTERM, still driving Regent and officers against the chain. The
    // 2026-09-21 case this shortcut was added for (an exited server that
    // `kill -0` still reported alive) is a *zombie*, and `zombie` already
    // covers it. Only the kernel's word commits.
    let _ = (incumbent, pid);
    !alive || zombie
}

/// Poll [`departed_from`] until it holds or `within` elapses.
pub fn wait_for_departure(pid: u32, port: u16, db_path: &Path, within: Duration) -> bool {
    let deadline = std::time::Instant::now() + within;
    loop {
        let holders: Vec<u32> = pids_on_port(port)
            .into_iter()
            .filter(|p| *p != std::process::id())
            .collect();
        if departed_from(
            &holders,
            &read_incumbent(db_path),
            pid,
            process_alive(pid),
            process_is_zombie(pid),
        ) {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_held_port_is_never_a_departure() {
        // Even with the exit receipt on chain: something is listening, and
        // a second server cannot bind beside it.
        assert!(!departed_from(
            &[7733],
            &ChainIncumbent::ShutDown(7733),
            7733,
            false,
            false
        ));
    }

    #[test]
    fn the_exit_receipt_departs_an_unreaped_corpse() {
        // The 2026-09-21 case: port released, receipt written, and `kill -0`
        // still saying yes because nobody had reaped it.
        assert!(departed_from(
            &[],
            &ChainIncumbent::ShutDown(7733),
            7733,
            true,
            true
        ));
        // The receipt alone, with the process alive and not a zombie, is
        // not a departure — that shape is the 2026-11-14 orphan.
        assert!(!departed_from(
            &[],
            &ChainIncumbent::ShutDown(7733),
            7733,
            true,
            false
        ));
        // And the same shape before the receipt exists is not a departure —
        // a draining server that closed its listener first still writes.
        assert!(!departed_from(
            &[],
            &ChainIncumbent::Exiting(7733),
            7733,
            true,
            false
        ));
    }

    #[test]
    fn a_kill_leaves_no_receipt_and_is_still_a_departure() {
        for (alive, zombie) in [(false, false), (true, true)] {
            assert!(
                departed_from(&[], &ChainIncumbent::Running(7733), 7733, alive, zombie),
                "alive={alive} zombie={zombie}"
            );
        }
    }

    #[test]
    fn another_runs_receipt_does_not_depart_this_one() {
        // `ShutDown` for a different pid says nothing about ours.
        assert!(!departed_from(
            &[],
            &ChainIncumbent::ShutDown(29098),
            7733,
            true,
            false
        ));
    }
}
