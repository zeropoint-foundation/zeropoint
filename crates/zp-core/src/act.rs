//! Acts performed: what was done, and on whose word.
//!
//! # The distinction this module exists to make
//!
//! The substrate can know an act happened in exactly two ways, and they are
//! not the same kind of knowledge:
//!
//! **Attested** — the substrate dispatched the act and observed the outcome.
//! It holds the dispatch receipt. Nothing is being taken on trust; the record
//! is a record of something the substrate did.
//!
//! **Testified** — an actor reported that it did something. The substrate has
//! the report and nothing else. It did not dispatch it, did not observe it,
//! and cannot check it. The receipt is a faithful record of a *claim*.
//!
//! Both belong on the chain. An external agent that edits files and runs
//! commands leaves no trace otherwise — on 2026-09-09 this substrate held
//! 862,000 receipts about its own heartbeat and not one about the two days it
//! was substantially repaired, because the work happened outside it. Refusing
//! testimony does not make the record more honest, only emptier.
//!
//! But they must never look the same. A corpus where a claim is
//! indistinguishable from an observation reads as evidence and is not, and
//! this substrate exists to make that distinction elsewhere — derived versus
//! declared, measured versus asserted. Blurring it in the record of *acts*
//! would be the same defect in the one place it would matter most.
//!
//! # How the distinction is enforced
//!
//! Not by a flag a caller sets. [`Act::attested`] requires the dispatch
//! receipt id — the thing that only exists if the substrate actually ran the
//! act. A caller who does not have one cannot construct an attestation, so
//! the honest path is the only reachable one rather than the recommended one.
//!
//! The provenance is in the **family**, not the payload:
//! `act:attested:{verb}` and `act:testified:{verb}`. A consumer classifying a
//! receipt reads the family (`zp_core::event_family`), so provenance survives
//! every reader that exists and every reader that will. Putting it in the
//! payload would hide it from admission, from titles, and from anything that
//! matches on identity — which is exactly how `warrant=none` stayed invisible
//! for 21,391 receipts.

use serde::{Deserialize, Serialize};

/// Whose word the record rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActProvenance {
    /// The substrate dispatched this and observed the outcome.
    Attested,
    /// An actor reported this. Nothing verified it.
    Testified,
}

impl ActProvenance {
    pub fn family_prefix(&self) -> &'static str {
        match self {
            Self::Attested => "act:attested",
            Self::Testified => "act:testified",
        }
    }

    /// Whether the substrate is the source of this knowledge.
    pub fn is_first_hand(&self) -> bool {
        matches!(self, Self::Attested)
    }
}

/// How an act turned out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActOutcome {
    Ok,
    Failed,
    Partial,
}

impl ActOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failed => "failed",
            Self::Partial => "partial",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ok" => Some(Self::Ok),
            "failed" => Some(Self::Failed),
            "partial" => Some(Self::Partial),
            _ => None,
        }
    }
}

/// An act, ready to become a chain event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Act {
    provenance: ActProvenance,
    verb: String,
    target: Option<String>,
    outcome: ActOutcome,
    by: String,
    /// For attested acts, the dispatch receipt. Structurally absent otherwise.
    dispatch_receipt: Option<String>,
    /// A hash, a commit, a run id — whatever a later reader could check
    /// against. Optional, and its absence is itself informative.
    evidence: Option<String>,
    /// When the act was written to a local spool because the substrate was
    /// unreachable or the session had lapsed. The receipt's own chain
    /// timestamp is when it was anchored; the gap between the two is the
    /// outage, and a reader can see it. Absent when anchored directly.
    spooled_at: Option<String>,
    detail: String,
}

impl Act {
    /// Record an act the substrate dispatched and observed.
    ///
    /// `dispatch_receipt` is required and is the whole point: it is the
    /// artifact only the dispatch path holds. A caller without one cannot
    /// reach this constructor, so attestation cannot be claimed by a caller
    /// who merely believes it is entitled to.
    pub fn attested(
        dispatch_receipt: impl Into<String>,
        verb: impl Into<String>,
        by: impl Into<String>,
        outcome: ActOutcome,
    ) -> Result<Self, ActError> {
        let receipt = dispatch_receipt.into();
        if receipt.trim().is_empty() {
            return Err(ActError::AttestationWithoutDispatch);
        }
        Ok(Self {
            provenance: ActProvenance::Attested,
            verb: validate_verb(verb.into())?,
            target: None,
            outcome,
            by: slug_or(by.into(), "unknown"),
            dispatch_receipt: Some(receipt),
            evidence: None,
            spooled_at: None,
            detail: String::new(),
        })
    }

    /// Record an act an actor reported.
    ///
    /// Takes no dispatch receipt because there isn't one, and takes no
    /// provenance argument because there is nothing to choose. This is the
    /// only constructor an external caller can reach.
    pub fn testified(
        verb: impl Into<String>,
        by: impl Into<String>,
        outcome: ActOutcome,
    ) -> Result<Self, ActError> {
        Ok(Self {
            provenance: ActProvenance::Testified,
            verb: validate_verb(verb.into())?,
            target: None,
            outcome,
            by: slug_or(by.into(), "unknown"),
            dispatch_receipt: None,
            evidence: None,
            spooled_at: None,
            detail: String::new(),
        })
    }

    pub fn with_target(mut self, target: impl Into<String>) -> Self {
        let t = target.into();
        if !t.trim().is_empty() {
            self.target = Some(one_token(&t));
        }
        self
    }

    pub fn with_evidence(mut self, evidence: impl Into<String>) -> Self {
        let e = evidence.into();
        if !e.trim().is_empty() {
            self.evidence = Some(one_token(&e));
        }
        self
    }

    /// Mark the act as having waited in a local spool (RFC 3339). Only the
    /// CLI's spool-and-forward path sets this; a direct anchor leaves it
    /// absent, so presence alone says "the substrate was not reachable when
    /// the operator spoke".
    pub fn with_spooled_at(mut self, at: impl Into<String>) -> Self {
        let a = at.into();
        if !a.trim().is_empty() {
            self.spooled_at = Some(one_token(&a));
        }
        self
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = detail
            .into()
            .chars()
            .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
            .collect::<String>()
            .trim()
            .to_string();
        self
    }

    pub fn provenance(&self) -> ActProvenance {
        self.provenance
    }

    /// Render as a chain event: `<family> key=value … <detail>`.
    ///
    /// Attributes are single tokens per the rule in [`crate::event`]; the
    /// detail is prose and goes last.
    pub fn to_event(&self) -> String {
        let mut s = format!("{}:{}", self.provenance.family_prefix(), self.verb);
        s.push_str(&format!(" outcome={}", self.outcome.as_str()));
        s.push_str(&format!(" by={}", self.by));
        if let Some(t) = &self.target {
            s.push_str(&format!(" target={t}"));
        }
        if let Some(e) = &self.evidence {
            s.push_str(&format!(" evidence={e}"));
        }
        if let Some(d) = &self.dispatch_receipt {
            s.push_str(&format!(" dispatch={}", one_token(d)));
        }
        if let Some(a) = &self.spooled_at {
            s.push_str(&format!(" spooled_at={a}"));
        }
        if !self.detail.is_empty() {
            s.push(' ');
            s.push_str(&self.detail);
        }
        s
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActError {
    /// A verb must be a short slug: it becomes part of the family, and
    /// families are the substrate's vocabulary. Free-form verbs would make
    /// every act its own family and every count meaningless.
    BadVerb(String),
    /// Attestation was requested without the dispatch receipt that would
    /// make it true.
    AttestationWithoutDispatch,
}

impl std::fmt::Display for ActError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadVerb(v) => write!(
                f,
                "act verb {v:?} must be 1-32 chars of [a-z0-9_] — it becomes part of the receipt family"
            ),
            Self::AttestationWithoutDispatch => write!(
                f,
                "an attested act requires the dispatch receipt id; without it the claim is testimony"
            ),
        }
    }
}

impl std::error::Error for ActError {}

fn validate_verb(v: String) -> Result<String, ActError> {
    let v = v.trim().to_lowercase();
    let ok = !v.is_empty()
        && v.len() <= 32
        && v.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if ok {
        Ok(v)
    } else {
        Err(ActError::BadVerb(v))
    }
}

/// Collapse to a single whitespace-free token, because attribute values are
/// one token by the parsing rule and a value with a space in it would silently
/// become detail.
fn one_token(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join("_")
}

fn slug_or(s: String, fallback: &str) -> String {
    let t = one_token(s.trim());
    if t.is_empty() {
        fallback.to_string()
    } else {
        t
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn spooled_at_renders_as_one_token_and_is_absent_by_default() {
        let a = Act::testified("edit", "operator", ActOutcome::Ok).unwrap();
        assert!(!a.to_event().contains("spooled_at="));
        let b = Act::testified("edit", "operator", ActOutcome::Ok)
            .unwrap()
            .with_spooled_at("2026-11-01T17:00:00Z")
            .with_detail("while the daemon was down");
        let ev = b.to_event();
        assert!(ev.contains(" spooled_at=2026-11-01T17:00:00Z"), "{ev}");
        // attributes precede the prose detail
        assert!(ev.find("spooled_at=").unwrap() < ev.find("while the daemon").unwrap());
        // empty value leaves it absent rather than emitting `spooled_at=`
        let c = Act::testified("edit", "operator", ActOutcome::Ok)
            .unwrap()
            .with_spooled_at("  ");
        assert!(!c.to_event().contains("spooled_at="));
    }

    use super::*;
    use crate::event::EventFacts;

    #[test]
    fn attestation_requires_the_dispatch_receipt() {
        // The enforcement that makes this module worth having. A caller
        // without a dispatch receipt cannot produce an attestation, so the
        // distinction does not depend on callers being careful.
        assert_eq!(
            Act::attested("", "edit", "regent", ActOutcome::Ok).unwrap_err(),
            ActError::AttestationWithoutDispatch
        );
        assert!(Act::attested("rcpt-abc", "edit", "regent", ActOutcome::Ok).is_ok());
    }

    #[test]
    fn testimony_cannot_be_dressed_as_attestation() {
        // There is no provenance argument to get wrong: `testified` is the
        // only constructor reachable without a dispatch receipt, and it hard
        //-codes its own provenance.
        let a = Act::testified("edit", "claude", ActOutcome::Ok).unwrap();
        assert_eq!(a.provenance(), ActProvenance::Testified);
        assert!(!a.provenance().is_first_hand());
        assert!(a.to_event().starts_with("act:testified:edit"));
        assert!(!a.to_event().contains("dispatch="));
    }

    #[test]
    fn provenance_is_in_the_family_not_the_payload() {
        // Consumers classify on the family. Provenance in the payload would
        // be invisible to admission, to titles, and to every matcher — the
        // way `warrant=none` was invisible across 21,391 receipts.
        let t = Act::testified("run", "goose", ActOutcome::Failed).unwrap();
        let a = Act::attested("rcpt-1", "run", "regent", ActOutcome::Failed).unwrap();
        assert_eq!(EventFacts::parse(&t.to_event()).family, "act:testified:run");
        assert_eq!(EventFacts::parse(&a.to_event()).family, "act:attested:run");
    }

    #[test]
    fn the_event_parses_back_into_its_parts() {
        let e = Act::testified("edit", "claude", ActOutcome::Ok)
            .unwrap()
            .with_target("crates/zp-audit/src/chain.rs")
            .with_evidence("blake3:deadbeef")
            .with_detail("added a float round-trip tripwire")
            .to_event();
        let f = EventFacts::parse(&e);
        assert_eq!(f.family, "act:testified:edit");
        assert_eq!(f.get("outcome"), Some("ok"));
        assert_eq!(f.get("by"), Some("claude"));
        assert_eq!(f.get("target"), Some("crates/zp-audit/src/chain.rs"));
        assert_eq!(f.get("evidence"), Some("blake3:deadbeef"));
        assert_eq!(f.detail, "added a float round-trip tripwire");
    }

    #[test]
    fn values_with_spaces_do_not_leak_into_detail() {
        // An attribute value is one token. A target containing a space would
        // otherwise be silently truncated with its tail landing in prose.
        let e = Act::testified("edit", "some agent", ActOutcome::Ok)
            .unwrap()
            .with_target("two words")
            .to_event();
        let f = EventFacts::parse(&e);
        assert_eq!(f.get("target"), Some("two_words"));
        assert_eq!(f.get("by"), Some("some_agent"));
        assert_eq!(f.detail, "");
    }

    #[test]
    fn verbs_are_slugs_because_they_become_families() {
        assert!(Act::testified("edit files please", "x", ActOutcome::Ok).is_err());
        assert!(Act::testified("", "x", ActOutcome::Ok).is_err());
        assert!(Act::testified("run_tests", "x", ActOutcome::Ok).is_ok());
        assert!(Act::testified("EDIT", "x", ActOutcome::Ok).is_ok()); // lowercased
    }

    #[test]
    fn newlines_never_split_a_receipt() {
        let e = Act::testified("edit", "x", ActOutcome::Ok)
            .unwrap()
            .with_detail("first line\nsecond line")
            .to_event();
        assert!(!e.contains('\n'));
    }
}
