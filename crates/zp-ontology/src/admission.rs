//! Which receipts become which objects.
//!
//! The Cartographer used to treat every chain entry as equally able to found
//! a Trajectory. On ALPHA, 2026-09-07, that produced 44,136 trajectories
//! with a median of 2 receipts each, 84% of them founded by telemetry — the
//! 60-second canary, officer heartbeats, and `cognitive:input`, the receipt
//! recording that a prompt was composed. S2 wired the Regent to read the most
//! recently active trajectory, so it would have been handed the substrate's
//! own instrumentation as "the work thread you are in".
//!
//! The table lives in `admission.toml` beside this file and is baked in with
//! `include_str!`. Baked rather than read from disk because the mapping is a
//! governance statement about what the substrate is for, and a governance
//! statement that can be edited under a running process without a rebuild is
//! a different kind of object than one that cannot.
//!
//! Parsed once, lazily, and a malformed table is a startup panic rather than
//! a silent fallback: admitting everything is precisely the failure this
//! exists to prevent, so failing closed would be worse than failing loudly.

use std::collections::BTreeMap;
use std::sync::OnceLock;

/// What a receipt is allowed to become.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Disposition {
    /// May open a Trajectory. Something set out to be done.
    Founds,
    /// A choice with authority behind it.
    Decision,
    /// Something learned that outlives the cycle that learned it.
    Insight,
    /// An open question put to the operator; neither answered nor a failure.
    Awaiting,
    /// A durable thing produced, that exists at a location.
    Artifact,
    /// Something that went wrong, notably or repeatedly.
    Friction,
    /// Attaches to the current trajectory. Never founds one, never a subject.
    Evidence,
    /// Not represented at all. Test fixtures and scaffolding.
    Ignore,
}

impl Disposition {
    pub fn as_str(&self) -> &'static str {
        match self {
            Disposition::Founds => "founds",
            Disposition::Decision => "decision",
            Disposition::Insight => "insight",
            Disposition::Awaiting => "awaiting",
            Disposition::Artifact => "artifact",
            Disposition::Friction => "friction",
            Disposition::Evidence => "evidence",
            Disposition::Ignore => "ignore",
        }
    }

    fn from_section(s: &str) -> Option<Self> {
        Some(match s {
            "founds" => Disposition::Founds,
            "decision" => Disposition::Decision,
            "insight" => Disposition::Insight,
            "awaiting" => Disposition::Awaiting,
            "artifact" => Disposition::Artifact,
            "friction" => Disposition::Friction,
            "evidence" => Disposition::Evidence,
            "ignore" => Disposition::Ignore,
            _ => return None,
        })
    }

    /// Whether an object of this disposition hangs off a trajectory.
    /// Everything except `Founds` (which is the trajectory) and the two
    /// non-materialising dispositions.
    pub fn materialises_child(&self) -> bool {
        matches!(
            self,
            Disposition::Decision
                | Disposition::Insight
                | Disposition::Awaiting
                | Disposition::Artifact
                | Disposition::Friction
        )
    }
}

const TABLE: &str = include_str!("../admission.toml");

/// Longest key first, so lookup can take the first match.
fn table() -> &'static Vec<(String, Disposition)> {
    static PARSED: OnceLock<Vec<(String, Disposition)>> = OnceLock::new();
    PARSED.get_or_init(|| {
        let doc: BTreeMap<String, toml::Value> =
            toml::from_str(TABLE).expect("admission.toml is malformed");
        let mut out: Vec<(String, Disposition)> = Vec::new();
        for (section, value) in &doc {
            let Some(disp) = Disposition::from_section(section) else {
                continue; // [meta] and anything else non-dispositional
            };
            let Some(t) = value.as_table() else { continue };
            for key in t.keys() {
                out.push((key.clone(), disp));
            }
        }
        // A family listed twice has two answers, and which one wins would
        // depend on BTreeMap iteration order. That is a table defect, not a
        // runtime condition to resolve.
        let mut seen = out.clone();
        seen.sort();
        seen.dedup_by(|a, b| a.0 == b.0);
        assert_eq!(
            seen.len(),
            out.len(),
            "admission.toml maps a receipt family to more than one disposition"
        );
        // Longest first: `chain:canary:missed` must be found before
        // `chain:canary`.
        out.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        out
    })
}

/// `[meta].version` of the baked-in table. Recorded in the ontology's
/// provenance so a graph says which admission vocabulary materialised it.
/// A table without a version is a malformed table — `table()` already
/// panics on malformation at first use, and this does the same.
pub fn version() -> u32 {
    static VERSION: OnceLock<u32> = OnceLock::new();
    *VERSION.get_or_init(|| {
        let doc: BTreeMap<String, toml::Value> =
            toml::from_str(TABLE).expect("admission.toml is malformed");
        doc.get("meta")
            .and_then(|m| m.get("version"))
            .and_then(|v| v.as_integer())
            .and_then(|v| u32::try_from(v).ok())
            .expect("admission.toml [meta].version is missing or not a u32")
    })
}

/// The disposition of a receipt event.
///
/// **Longest listed prefix wins, matching one direction only:** the event may
/// be longer than the key, never shorter. `chain:canary:missed` resolves
/// against the key `chain:canary:missed` in preference to `chain:canary`, and
/// the bare `chain:canary` never inherits from its more specific sibling.
///
/// The first draft of this matched both directions, which put the 60-second
/// liveness probe — 15,177 of them — into `Friction` by way of
/// `chain:canary:missed`. The substrate's heartbeat recorded as its largest
/// source of trouble. Direction is not a detail here.
///
/// An unlisted family is `Evidence`. A new receipt family should have to
/// argue its way up to founding a thread rather than inherit the right by
/// being new.
pub fn disposition(event: Option<&str>) -> Disposition {
    let Some(event) = event else {
        // No event at all. On ALPHA 669 trajectories were founded by such
        // receipts and titled "(untitled)" — a thread whose subject is
        // missing by construction.
        return Disposition::Evidence;
    };
    let family = event_family(event);
    for (key, disp) in table() {
        if family == key || family.starts_with(&format!("{key}:")) {
            return *disp;
        }
    }
    Disposition::Evidence
}

/// The identity half of a chain event.
///
/// Re-exported from [`zp_core::event`] rather than implemented here. The split
/// between a receipt's identity and its payload is one substrate concern and
/// wants one implementation (P8); this module owns *classification*, not
/// parsing.
///
/// A chain event is `<family> <payload>` — a colon-delimited family followed
/// by free-form detail, the shape 38 emitting families use and
/// `zp_regent::context` already parses deliberately. `disposition` matched the
/// whole string as though an event were a bare identifier, written without
/// checking what producers emit: the producer-consumer rule in
/// MODEL-ADMISSION-PIPELINE §10.6, violated from the consumer side. The cost
/// was `cognitive:initiative:warranted` — a `[founds]` key emitted 25,652+
/// times on ALPHA and matching none of them.
pub use zp_core::event_family;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_parses_and_is_unambiguous() {
        // Also exercises the duplicate assertion inside table().
        assert!(!table().is_empty(), "admission table is empty");
    }

    #[test]
    fn a_bare_family_never_inherits_from_a_more_specific_sibling() {
        // The defect that made the substrate's heartbeat its largest friction.
        assert_eq!(disposition(Some("chain:canary")), Disposition::Evidence);
        assert_eq!(
            disposition(Some("chain:canary:verified")),
            Disposition::Evidence
        );
        assert_eq!(
            disposition(Some("chain:canary:missed")),
            Disposition::Friction
        );
    }

    #[test]
    fn keys_are_whitespace_free() {
        // Runtime companion to zp-discipline's
        // `no_admission_key_contains_whitespace`. `disposition` matches on the
        // family — everything before the first whitespace — so a key holding
        // whitespace can never match any event. It would sit in the table
        // looking like a decision, with no reachable input.
        for (key, disp) in table() {
            assert!(
                !key.chars().any(char::is_whitespace),
                "admission key {key:?} ({disp:?}) contains whitespace and can \
                 never match an event family",
            );
            assert!(!key.is_empty(), "admission table holds an empty key");
        }
    }

    #[test]
    fn payload_after_the_family_does_not_defeat_matching() {
        // Verbatim from the ALPHA chain. Every one of these carried a listed
        // family and matched nothing before `event_family` existed.
        assert_eq!(
            disposition(Some(
                "cognitive:initiative:warranted source=timer warrant=none resolvable=false"
            )),
            disposition(Some("cognitive:initiative:warranted")),
            "payload changed the disposition of a listed family",
        );
        assert_eq!(
            disposition(Some(
                "invariant:vault_custody:violated severity=CRITICAL the vault holds nothing"
            )),
            disposition(Some("invariant:vault_custody:violated")),
        );
        // Pipe- and brace-delimited payloads are the same shape.
        assert_eq!(
            disposition(Some("regent:tool:completed:chain_query | success=true")),
            disposition(Some("regent:tool:completed:chain_query")),
        );
        assert_eq!(
            disposition(Some("emission_coherence:summary {\"cycle_id\":\"regent\"}")),
            disposition(Some("emission_coherence:summary")),
        );
    }

    #[test]
    fn the_family_is_everything_before_the_first_whitespace() {
        assert_eq!(event_family("chain:canary:missed"), "chain:canary:missed");
        assert_eq!(
            event_family("chain:canary:missed reader 1 probe_ms=8"),
            "chain:canary:missed"
        );
        assert_eq!(event_family(""), "");
        assert_eq!(event_family(" leading"), "");
    }

    #[test]
    fn payload_cannot_smuggle_a_family_past_admission() {
        // The split is one-directional on purpose: payload can never promote a
        // receipt. An unlisted family stays Evidence however suggestive its
        // detail is, and a listed one keeps its disposition however the
        // payload is phrased.
        assert_eq!(
            disposition(Some("totally:unlisted foundation:proposal")),
            Disposition::Evidence,
        );
        assert_eq!(
            disposition(Some("chain:canary cognitive:initiative:warranted")),
            disposition(Some("chain:canary")),
        );
    }

    #[test]
    fn longer_events_match_their_key() {
        // Real events carry more segments than the table's keys.
        assert_eq!(
            disposition(Some("governance_request:warning:disk_pressure")),
            Disposition::Awaiting
        );
        assert_eq!(
            disposition(Some("regent:intent:respond")),
            Disposition::Decision
        );
        assert_eq!(
            disposition(Some("delegation:granted:chain_query")),
            Disposition::Founds
        );
    }

    #[test]
    fn telemetry_is_evidence() {
        for e in [
            "cognitive:input",
            "coherence:verified",
            "officer:std",
            "officer:sen",
            "posture:computed",
            "regent:inference",
            "cognitive:observer",
        ] {
            assert_eq!(disposition(Some(e)), Disposition::Evidence, "{e}");
        }
    }

    #[test]
    fn an_officer_acting_differs_from_an_officer_existing() {
        assert_eq!(
            disposition(Some("officer:cleo:action")),
            Disposition::Friction
        );
        assert_eq!(
            disposition(Some("officer:cleo:heartbeat")),
            Disposition::Evidence
        );
    }

    #[test]
    fn unlisted_and_eventless_default_to_evidence() {
        assert_eq!(
            disposition(Some("something:nobody:listed")),
            Disposition::Evidence
        );
        assert_eq!(disposition(None), Disposition::Evidence);
    }

    #[test]
    fn test_fixtures_are_not_represented() {
        assert_eq!(
            disposition(Some("some_new_thing:happening")),
            Disposition::Ignore
        );
        assert_eq!(
            disposition(Some("some_unknown_event:foo")),
            Disposition::Ignore
        );
    }

    #[test]
    fn founding_is_rare() {
        // If this grows large the table has drifted back toward admitting
        // everything, which is the condition it exists to prevent.
        let founds = table()
            .iter()
            .filter(|(_, d)| *d == Disposition::Founds)
            .count();
        assert!(
            founds <= 12,
            "{founds} families may found a trajectory — too many"
        );
    }
}
