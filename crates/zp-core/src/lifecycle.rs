//! Boot integrity: what the chain says about the run before this one.
//!
//! The server writes `system:startup pid=… port=…` when it is up and
//! `system:shutdown pid=… reason=…` when it leaves cleanly. A run that
//! ends without its shutdown receipt leaves the chain unable to say
//! whether it was killed, crashed, or is still alive — and the measurement
//! of 2026-09-18 found 137 of 145 recorded runs in exactly that state.
//!
//! The fix is not to make shutdown more reliable — a `SIGBUS` cannot be
//! made to write a receipt. It is to make the *next* boot say what it
//! found, so the silence is recorded by the one process that is certainly
//! running when the question can be answered (III.19, detectability over
//! invulnerability; III.20, forward-only recovery).
//!
//! Phase 2 (2026-09-18) splits the ending in two. `system:shutdown` is
//! written when the signal arrives, *before* teardown; the run that
//! prompted this arc wrote it and then kept running for nineteen more
//! seconds, finishing an in-flight inference. A receipt written at the
//! intention to leave cannot attest to the leaving, so `system:exit` is
//! written from the last statement before the process returns, and
//! `clean` now means both are present.
//!
//! This module is pure: folds over events and parts, no store access. Its
//! callers — `zp restart --self` and the server's own boot — do the reads.

use std::collections::HashSet;

/// The server process, by the chain's account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainIncumbent {
    /// The most recent `system:startup` has no matching `system:shutdown`.
    /// The process may still have died — check the process table.
    Running(u32),
    /// The most recent startup was followed by its own shutdown *and*
    /// exit receipts. The process is gone, and said so on its way out.
    ShutDown(u32),
    /// The most recent startup was followed by a shutdown receipt with no
    /// exit receipt after it. The process meant to leave; whether it
    /// arrived is not on the chain. It may still be draining.
    Exiting(u32),
    /// No startup receipt at all.
    NoRecord,
}

/// Fold lifecycle events, newest first, into the incumbent.
///
/// Newest-first is the store's `search_chain` order, and it is the right
/// direction for this question: the first `system:startup` we meet is the
/// latest boot, and any `system:shutdown` met before it is later in time.
pub fn incumbent_from_events<'a>(
    events_newest_first: impl Iterator<Item = &'a str>,
) -> ChainIncumbent {
    let mut announced: HashSet<u32> = HashSet::new();
    let mut exited: HashSet<u32> = HashSet::new();
    for event in events_newest_first {
        let facts = crate::EventFacts::parse(event);
        let pid = facts.attrs.get("pid").and_then(|p| p.parse::<u32>().ok());
        match (facts.family, pid) {
            ("system:shutdown", Some(p)) => {
                announced.insert(p);
            }
            ("system:exit", Some(p)) => {
                exited.insert(p);
            }
            ("system:startup", Some(p)) => {
                return if exited.contains(&p) {
                    ChainIncumbent::ShutDown(p)
                } else if announced.contains(&p) {
                    ChainIncumbent::Exiting(p)
                } else {
                    ChainIncumbent::Running(p)
                };
            }
            _ => {}
        }
    }
    ChainIncumbent::NoRecord
}

/// The exit receipt's event string, built where it can be tested.
///
/// `after_s` is the drain: seconds from the signal to the last statement
/// before the process returns. It is the measurement `zp restart --self`
/// needs — its 20-second window was a guess, and the first run to exceed
/// it took 28 seconds waiting on one inference.
///
/// `reason=unsignalled` is a listener that returned on its own — an error,
/// or a bind that closed — rather than a session that was asked to end.
/// There is no signal to measure from, so there is no `after_s`.
pub fn exit_event(pid: u32, signal: Option<(&str, u64)>, drain_ok: bool) -> String {
    match signal {
        Some((reason, after_s)) => format!(
            "system:exit pid={} reason={} after_s={} drain={}",
            pid,
            reason,
            after_s,
            if drain_ok { "ok" } else { "error" }
        ),
        None => format!(
            "system:exit pid={} reason=unsignalled drain={}",
            pid,
            if drain_ok { "ok" } else { "error" }
        ),
    }
}

/// How the run before this one ended, by the chain's account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PriorRun {
    /// Both its `system:shutdown` and its `system:exit` receipts are on
    /// the chain: it meant to leave, and it arrived.
    Clean,
    /// It announced its shutdown and never confirmed the exit. Killed
    /// during teardown, or still wedged in drain when this boot started.
    /// Distinct from `Silent`: this run saw the signal.
    ///
    /// Every run recorded before 2026-09-18 reads `announced`, because
    /// `system:exit` did not exist to be written. That is not a false
    /// report — the chain genuinely holds no confirmation for them — but
    /// it is history rather than a finding.
    Announced,
    /// A startup with no matching shutdown. The process left without
    /// saying so: killed, crashed, or the host went down.
    Silent,
    /// No startup receipt at all — a fresh chain, or one older than the
    /// lifecycle receipts themselves.
    #[default]
    None,
}

impl PriorRun {
    /// The word that goes on the chain. Stable: `substrate_validate` and
    /// the measurement scripts match on it.
    pub fn as_str(self) -> &'static str {
        match self {
            PriorRun::Clean => "clean",
            PriorRun::Announced => "announced",
            PriorRun::Silent => "silent",
            PriorRun::None => "none",
        }
    }

    /// Parse the word back — for readers of `system:startup`.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "clean" => Some(PriorRun::Clean),
            "announced" => Some(PriorRun::Announced),
            "silent" => Some(PriorRun::Silent),
            "none" => Some(PriorRun::None),
            _ => None,
        }
    }
}

/// How much of an entry hash goes on the chain. Enough to find the entry
/// by prefix, short enough that the receipt stays readable.
const ENTRY_HASH_PREFIX: usize = 12;

/// What this boot found on the chain before it wrote anything.
///
/// Built once, at boot, from a read of the chain tail; rendered onto
/// `system:startup` by [`BootContext::attrs`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BootContext {
    pub prior_run: PriorRun,
    /// The pid of the prior run, when there was one.
    pub prior_pid: Option<u32>,
    /// The first [`ENTRY_HASH_PREFIX`] hex of the last entry on the chain
    /// before this boot — the point the prior run stopped writing.
    pub prior_last_entry: Option<String>,
    /// Seconds between that entry and this boot. How long the substrate
    /// was down, or — for a silent run — how long it had been dead before
    /// anyone noticed.
    pub gap_s: Option<i64>,
}

impl BootContext {
    /// Assemble from the parts a boot can read: the incumbent fold, the
    /// last entry on the chain (`entry_hash`, unix seconds), and now.
    ///
    /// The last entry is independent of the incumbent: a chain with no
    /// startup receipt at all still has a tail, and the gap to it is still
    /// worth recording.
    pub fn from_parts(
        incumbent: ChainIncumbent,
        last_entry: Option<(&str, i64)>,
        now_unix: i64,
    ) -> Self {
        let (prior_run, prior_pid) = match incumbent {
            ChainIncumbent::ShutDown(pid) => (PriorRun::Clean, Some(pid)),
            ChainIncumbent::Exiting(pid) => (PriorRun::Announced, Some(pid)),
            ChainIncumbent::Running(pid) => (PriorRun::Silent, Some(pid)),
            ChainIncumbent::NoRecord => (PriorRun::None, None),
        };
        let (prior_last_entry, gap_s) = match last_entry {
            Some((hash, at)) => {
                let short: String = hash.chars().take(ENTRY_HASH_PREFIX).collect();
                let short = if short.is_empty() { None } else { Some(short) };
                // Clock skew — or a chain written by a host whose clock
                // has since moved back — must not put a negative on the
                // receipt. Zero is the honest floor.
                (short, Some((now_unix - at).max(0)))
            }
            None => (None, None),
        };
        BootContext {
            prior_run,
            prior_pid,
            prior_last_entry,
            gap_s,
        }
    }

    /// Whether this boot followed a run that never said goodbye at all.
    pub fn is_silent(&self) -> bool {
        self.prior_run == PriorRun::Silent
    }

    /// Whether the prior run's ending is unconfirmed — it died without
    /// warning, or it announced its shutdown and never confirmed it. The
    /// server warns on either; `substrate_validate` counts them apart,
    /// because a teardown that hangs and a process that is shot are
    /// different faults with different fixes.
    pub fn is_unclean(&self) -> bool {
        matches!(self.prior_run, PriorRun::Silent | PriorRun::Announced)
    }

    /// The attributes to append to `system:startup`. Always non-empty —
    /// `prior_run` is always known, even when it is `none`.
    ///
    /// Keys are whitespace-free and values unquoted, per the event-string
    /// shape the chain pins.
    pub fn attrs(&self) -> String {
        let mut out = format!("prior_run={}", self.prior_run.as_str());
        if let Some(pid) = self.prior_pid {
            out.push_str(&format!(" prior_pid={}", pid));
        }
        if let Some(hash) = &self.prior_last_entry {
            out.push_str(&format!(" prior_last_entry={}", hash));
        }
        if let Some(gap) = self.gap_s {
            out.push_str(&format!(" gap_s={}", gap));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fold(events: &[&str]) -> ChainIncumbent {
        incumbent_from_events(events.iter().copied())
    }

    #[test]
    fn the_latest_startup_without_a_shutdown_is_running() {
        assert_eq!(
            fold(&[
                "heartbeat:tick n=3",
                "system:startup version=0.1.0 pid=58111 port=17010",
                "system:shutdown pid=3371 reason=signal",
                "system:startup version=0.1.0 pid=3371 port=17010",
            ]),
            ChainIncumbent::Running(58111)
        );
    }

    #[test]
    fn a_startup_followed_by_its_own_shutdown_and_exit_is_shut_down() {
        assert_eq!(
            fold(&[
                "system:exit pid=58111 reason=sigterm after_s=3 drain=ok",
                "system:shutdown pid=58111 reason=signal",
                "system:startup version=0.1.0 pid=58111 port=17010",
            ]),
            ChainIncumbent::ShutDown(58111)
        );
    }

    #[test]
    fn a_shutdown_with_no_exit_is_only_announced() {
        // The shape pid 63930 held for nineteen seconds on 2026-09-18:
        // the signal was heard and written down, and the process was
        // still finishing an inference. Reading this as "shut down"
        // is how a restart starts a second server beside a live one.
        assert_eq!(
            fold(&[
                "system:shutdown pid=63930 reason=sigterm",
                "system:startup version=0.1.0 pid=63930 port=17010",
            ]),
            ChainIncumbent::Exiting(63930)
        );
    }

    #[test]
    fn another_processs_exit_does_not_confirm_this_one() {
        assert_eq!(
            fold(&[
                "system:exit pid=1 reason=sigterm after_s=0 drain=ok",
                "system:shutdown pid=63930 reason=sigterm",
                "system:startup version=0.1.0 pid=63930 port=17010",
            ]),
            ChainIncumbent::Exiting(63930)
        );
    }

    #[test]
    fn an_exit_without_an_announcement_still_confirms() {
        // A listener that returned on its own writes an exit receipt and
        // no shutdown receipt. The process is gone either way, and the
        // fold answers the question it was asked.
        assert_eq!(
            fold(&[
                "system:exit pid=77 reason=unsignalled drain=error",
                "system:startup version=0.1.0 pid=77 port=17010",
            ]),
            ChainIncumbent::ShutDown(77)
        );
    }

    #[test]
    fn the_exit_event_carries_the_drain() {
        assert_eq!(
            exit_event(63930, Some(("sigterm", 28)), true),
            "system:exit pid=63930 reason=sigterm after_s=28 drain=ok"
        );
        assert_eq!(
            exit_event(77, None, false),
            "system:exit pid=77 reason=unsignalled drain=error"
        );
    }

    #[test]
    fn an_announced_prior_run_is_unclean_but_not_silent() {
        let ctx = BootContext::from_parts(
            ChainIncumbent::Exiting(63930),
            Some(("0a0a0a0a0a0155", 1_000)),
            1_019,
        );
        assert_eq!(ctx.prior_run, PriorRun::Announced);
        assert!(!ctx.is_silent());
        assert!(ctx.is_unclean());
        assert_eq!(
            ctx.attrs(),
            "prior_run=announced prior_pid=63930 prior_last_entry=0a0a0a0a0a01 gap_s=19"
        );
    }

    #[test]
    fn another_processs_shutdown_does_not_close_this_startup() {
        // A stale shutdown from an older pid, written after this boot (it
        // cannot happen in practice, but the fold must not be fooled by
        // proximity).
        assert_eq!(
            fold(&[
                "system:shutdown pid=1 reason=signal",
                "system:startup version=0.1.0 pid=58111 port=17010",
            ]),
            ChainIncumbent::Running(58111)
        );
    }

    #[test]
    fn no_startup_is_no_record() {
        assert_eq!(
            fold(&["heartbeat:tick n=1", "system:shutdown pid=9 reason=signal"]),
            ChainIncumbent::NoRecord
        );
        assert_eq!(fold(&[]), ChainIncumbent::NoRecord);
    }

    #[test]
    fn a_silent_prior_run_carries_its_pid_and_the_gap() {
        let ctx = BootContext::from_parts(
            ChainIncumbent::Running(58519),
            Some(("0a0a0a0a0a0377031f", 1_000_000)),
            1_005_618,
        );
        assert_eq!(ctx.prior_run, PriorRun::Silent);
        assert!(ctx.is_silent());
        assert!(ctx.is_unclean());
        assert_eq!(
            ctx.attrs(),
            "prior_run=silent prior_pid=58519 prior_last_entry=0a0a0a0a0a03 gap_s=5618"
        );
    }

    #[test]
    fn a_clean_prior_run_says_so() {
        let ctx =
            BootContext::from_parts(ChainIncumbent::ShutDown(4242), Some(("00ff11", 500)), 500);
        assert_eq!(ctx.prior_run, PriorRun::Clean);
        assert!(!ctx.is_silent());
        assert!(!ctx.is_unclean());
        // Short hashes are carried whole rather than padded.
        assert_eq!(
            ctx.attrs(),
            "prior_run=clean prior_pid=4242 prior_last_entry=00ff11 gap_s=0"
        );
    }

    #[test]
    fn an_empty_chain_still_reports_a_prior_run() {
        let ctx = BootContext::from_parts(ChainIncumbent::NoRecord, None, 99);
        assert_eq!(ctx.attrs(), "prior_run=none");
        assert_eq!(ctx.prior_pid, None);
        assert_eq!(ctx.gap_s, None);
    }

    #[test]
    fn a_chain_with_a_tail_but_no_startup_still_reports_the_gap() {
        let ctx =
            BootContext::from_parts(ChainIncumbent::NoRecord, Some(("deadbeefcafebabe", 10)), 70);
        assert_eq!(
            ctx.attrs(),
            "prior_run=none prior_last_entry=deadbeefcafe gap_s=60"
        );
    }

    #[test]
    fn a_backwards_clock_floors_the_gap_at_zero() {
        let ctx =
            BootContext::from_parts(ChainIncumbent::Running(7), Some(("abc123def456", 900)), 100);
        assert_eq!(ctx.gap_s, Some(0));
    }

    #[test]
    fn the_words_round_trip() {
        for run in [
            PriorRun::Clean,
            PriorRun::Announced,
            PriorRun::Silent,
            PriorRun::None,
        ] {
            assert_eq!(PriorRun::parse(run.as_str()), Some(run));
        }
        assert_eq!(PriorRun::parse("elsewhere"), None);
    }
}
