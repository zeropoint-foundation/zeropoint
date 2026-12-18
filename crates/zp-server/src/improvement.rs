//! Improvement-loop operator surface — Stage 1t tie-off declaration.
//!
//! Spec: `docs/design/IMPROVEMENT-LOOP-DISCIPLINE-2026-07.md` §"Stage 1t — Tied
//! off" and §"`reopen_watch` — the two tiers".
//!
//! # Why this exists (2026-09-16)
//!
//! `improvement:tieoff:declared` was registered in `KNOWN_RECEIPT_PREFIXES`
//! and admitted in `zp-ontology/admission.toml` ahead of any emitter. Nothing
//! could write one. The only chain-writing verb an operator had within reach,
//! `zp emit`, would have recorded `emit:improvement:tieoff:declared` under
//! `System("zp-emit")` — a different family, attributed to a tool rather than
//! to the operator. So every tie-off lived only in documents and in
//! `tools/corpus-lint/reservations.toml`, which the chain cannot see. The
//! first to need recording was the deferral of SKILL-PROPOSAL-LOOP-2026-09
//! Phase 1.
//!
//! # Shape
//!
//! `POST /api/v1/improvement/tieoff` → one `SystemEvent`:
//!
//! ```text
//! improvement:tieoff:declared {"arc_id":"…","subject":"…","disposition":"deferred",…}
//! ```
//!
//! actor `ActorId::Operator`, same channel and namespace as standing
//! corrections. The family name follows the registry, not the Stage 1t schema
//! block's older `improvement:tied_off:<arc_id>` spelling; the spec is amended
//! to match on the same date.
//!
//! # What is enforced, and why here
//!
//! Stage 1t's rules are cheap to state and were, until now, enforced only by
//! `corpus-lint` over prose. A chain receipt is harder to correct than a
//! paragraph, so the rules are checked before the append rather than after:
//!
//! - `disposition` ∈ `declined | deferred | open | limited`
//! - `deferred` and `open` require `reopen_condition` **and** a watch other
//!   than `none` — a revisit claim with no trigger is a permanent absence
//!   wearing a temporary label
//! - `reopen_watch` is `none`, `reviewed:<cadence>`, or `watched:<predicate>`
//!   where the predicate is one of the four declared forms
//! - `limited` carries no reopen condition — it declares a boundary
//!
//! Evaluating a watch is not this module's job; the canary cannot evaluate
//! predicates yet (spec §"Not yet built"). This module makes tie-offs
//! *readable on chain* so they can later become *watchable*.

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::AppState;

/// Receipt family. Registered in `substrate_validate::KNOWN_RECEIPT_PREFIXES`.
pub const EVENT_PREFIX_TIEOFF_DECLARED: &str = "improvement:tieoff:declared";

/// The four predicate forms `reopen_watch` may name when `watched:`.
///
/// Deliberately closed. Per the spec, a fifth form requires a reopen
/// condition that needs it, argued in the spec first.
pub const WATCH_PREDICATES: &[&str] = &[
    "receipt_exists",
    "artifact_exists",
    "metric_threshold",
    "invariant_violated",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    Declined,
    Deferred,
    Open,
    Limited,
}

impl Disposition {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "declined" => Some(Self::Declined),
            "deferred" => Some(Self::Deferred),
            "open" => Some(Self::Open),
            "limited" => Some(Self::Limited),
            _ => None,
        }
    }

    /// Whether this disposition claims the branch will be revisited.
    fn claims_revisit(self) -> bool {
        matches!(self, Self::Deferred | Self::Open)
    }
}

/// A Stage 1t tie-off as it lands on chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tieoff {
    /// Arc this terminates. Derived from `origin_ref` and `subject` when the
    /// caller has no prior `improvement:proposed` arc to cite.
    pub arc_id: String,
    /// One line naming the branch set aside.
    pub subject: String,
    pub disposition: Disposition,
    pub rationale: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternatives_considered: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reopen_condition: Option<String>,
    /// `none`, `reviewed:<cadence>`, or `watched:<predicate>(…)`.
    pub reopen_watch: String,
    /// Document and section where the branch arose.
    pub origin_ref: String,
    pub tied_off_at: String,
    #[serde(default)]
    pub issued_by: String,
}

/// What the caller sends. Everything the server can fill is optional.
#[derive(Debug, Clone, Deserialize)]
pub struct TieoffRequest {
    #[serde(default)]
    pub arc_id: Option<String>,
    pub subject: String,
    pub disposition: String,
    pub rationale: String,
    #[serde(default)]
    pub alternatives_considered: Vec<String>,
    #[serde(default)]
    pub reopen_condition: Option<String>,
    #[serde(default)]
    pub reopen_watch: Option<String>,
    pub origin_ref: String,
}

/// Content-derived arc id: first 16 hex of SHA-256 over `origin_ref::subject`.
///
/// Stable across re-declaration, so declaring the same branch twice produces
/// the same arc id and the second receipt reads as a re-declaration of the
/// first rather than a new arc.
pub fn derive_arc_id(origin_ref: &str, subject: &str) -> String {
    let mut h = Sha256::new();
    h.update(origin_ref.trim().as_bytes());
    h.update(b"::");
    h.update(subject.trim().as_bytes());
    format!("{:x}", h.finalize())[..16].to_string()
}

/// Validate a watch string against the two-tier grammar.
pub fn validate_watch(watch: &str) -> Result<(), String> {
    let w = watch.trim();
    if w == "none" {
        return Ok(());
    }
    if let Some(cadence) = w.strip_prefix("reviewed:") {
        if cadence.trim().is_empty() {
            return Err("`reviewed:` needs a cadence, e.g. `reviewed: monthly rerun of …`".into());
        }
        return Ok(());
    }
    if let Some(pred) = w.strip_prefix("watched:") {
        let pred = pred.trim();
        let name = pred.split('(').next().unwrap_or("").trim();
        if !WATCH_PREDICATES.contains(&name) {
            return Err(format!(
                "unknown watch predicate `{name}`; expected one of {}",
                WATCH_PREDICATES.join(", ")
            ));
        }
        if !(pred.contains('(') && pred.ends_with(')')) {
            return Err(format!("predicate `{name}` needs arguments: `{name}(…)`"));
        }
        return Ok(());
    }
    Err("reopen_watch must be `none`, `reviewed:<cadence>` or `watched:<predicate>(…)`".into())
}

impl TieoffRequest {
    /// Apply Stage 1t's rules and fill server-side fields.
    pub fn into_tieoff(self, now_rfc3339: String, issued_by: String) -> Result<Tieoff, String> {
        let subject = self.subject.trim().to_string();
        let rationale = self.rationale.trim().to_string();
        let origin_ref = self.origin_ref.trim().to_string();
        if subject.is_empty() {
            return Err("subject is required".into());
        }
        if rationale.is_empty() {
            return Err(
                "rationale is required — a tie-off without a reason is an allowlist entry".into(),
            );
        }
        if origin_ref.is_empty() {
            return Err("origin_ref is required — name the document and section".into());
        }
        let disposition = Disposition::parse(&self.disposition).ok_or_else(|| {
            format!(
                "unknown disposition `{}`; expected declined, deferred, open or limited",
                self.disposition
            )
        })?;

        let reopen_condition = self
            .reopen_condition
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let reopen_watch = self
            .reopen_watch
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "none".to_string());
        validate_watch(&reopen_watch)?;

        if disposition.claims_revisit() {
            if reopen_condition.is_none() {
                return Err(format!(
                    "`{}` requires reopen_condition — what must become true to pick this up",
                    self.disposition.trim()
                ));
            }
            if reopen_watch == "none" {
                return Err(format!(
                    "`{}` requires a reopen_watch other than `none` — a deferral with no way \
                     of noticing its trigger is a permanent absence",
                    self.disposition.trim()
                ));
            }
        }
        if disposition == Disposition::Limited && reopen_condition.is_some() {
            return Err("`limited` declares a boundary and takes no reopen_condition".into());
        }

        let arc_id = self
            .arc_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| derive_arc_id(&origin_ref, &subject));

        Ok(Tieoff {
            arc_id,
            subject,
            disposition,
            rationale,
            alternatives_considered: self.alternatives_considered,
            reopen_condition,
            reopen_watch,
            origin_ref,
            tied_off_at: now_rfc3339,
            issued_by,
        })
    }
}

impl Tieoff {
    /// `prefix + space + JSON`, per the `chain_events_carry_a_prefix` pin.
    pub fn to_event_string(&self) -> String {
        format!(
            "{} {}",
            EVENT_PREFIX_TIEOFF_DECLARED,
            serde_json::to_string(self).unwrap_or_else(|_| "{}".to_string())
        )
    }
}

/// `POST /api/v1/improvement/tieoff` — declare a Stage 1t tie-off on chain.
pub async fn tieoff_handler(
    State(state): State<AppState>,
    Json(req): Json<TieoffRequest>,
) -> (StatusCode, Json<serde_json::Value>) {
    // Same best-effort operator identity as `correction_issue_handler`.
    let issued_by = zp_core::paths::home()
        .ok()
        .and_then(|home| std::fs::read_to_string(home.join("genesis.json")).ok())
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| {
            v.get("genesis_public_key")
                .and_then(|k| k.as_str().map(String::from))
        })
        .unwrap_or_default();

    let tieoff = match req.into_tieoff(chrono::Utc::now().to_rfc3339(), issued_by) {
        Ok(t) => t,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "error": e,
                    "hint": "see IMPROVEMENT-LOOP-DISCIPLINE-2026-07 §Stage 1t",
                })),
            );
        }
    };

    let entry = zp_audit::UnsealedEntry {
        actor: zp_core::ActorId::Operator,
        action: zp_core::AuditAction::SystemEvent {
            event: tieoff.to_event_string(),
        },
        conversation_id: zp_core::ConversationId(
            uuid::Uuid::parse_str("00000000-0002-7000-8001-000000000001").unwrap(),
        ),
        policy_decision: zp_core::PolicyDecision::Allow {
            conditions: Vec::new(),
        },
        policy_module: "operator-improvement".to_string(),
        receipt: None,
    };

    let entry_hash = match state.0.audit_store.lock() {
        Ok(mut store) => match store.append(entry) {
            Ok(sealed) => sealed.entry_hash,
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": format!("Failed to anchor tie-off: {e}") })),
                );
            }
        },
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("Audit store lock poisoned: {e}") })),
            );
        }
    };

    tracing::info!(
        arc_id = %tieoff.arc_id,
        disposition = ?tieoff.disposition,
        "operator declared improvement tie-off"
    );

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "arc_id": tieoff.arc_id,
            "disposition": tieoff.disposition,
            "reopen_watch": tieoff.reopen_watch,
            "entry_hash": entry_hash,
        })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(disposition: &str) -> TieoffRequest {
        TieoffRequest {
            arc_id: None,
            subject: "skill proposal loop phase 1".into(),
            disposition: disposition.into(),
            rationale: "no outcome signal".into(),
            alternatives_considered: vec![],
            reopen_condition: None,
            reopen_watch: None,
            origin_ref: "docs/design/SKILL-PROPOSAL-LOOP-2026-09.md §7".into(),
        }
    }

    fn build(r: TieoffRequest) -> Result<Tieoff, String> {
        r.into_tieoff("2026-09-16T00:00:00Z".into(), String::new())
    }

    #[test]
    fn deferred_without_condition_is_refused() {
        let mut r = req("deferred");
        r.reopen_watch = Some("reviewed: monthly".into());
        assert!(build(r).unwrap_err().contains("reopen_condition"));
    }

    #[test]
    fn open_without_watch_is_refused() {
        let mut r = req("open");
        r.reopen_condition = Some("evidence arrives".into());
        assert!(build(r).unwrap_err().contains("reopen_watch"));
    }

    #[test]
    fn deferred_with_both_is_accepted() {
        let mut r = req("deferred");
        r.reopen_condition = Some("an outcome family records failure".into());
        r.reopen_watch = Some("watched: receipt_exists(regent:tool:failed:)".into());
        let t = build(r).unwrap();
        assert_eq!(t.disposition, Disposition::Deferred);
        assert_eq!(t.arc_id.len(), 16);
    }

    #[test]
    fn declined_needs_nothing_further() {
        let t = build(req("declined")).unwrap();
        assert_eq!(t.reopen_watch, "none");
    }

    #[test]
    fn limited_rejects_a_reopen_condition() {
        let mut r = req("limited");
        r.reopen_condition = Some("never".into());
        assert!(build(r).is_err());
    }

    #[test]
    fn unknown_disposition_is_refused() {
        assert!(build(req("postponed"))
            .unwrap_err()
            .contains("unknown disposition"));
    }

    #[test]
    fn watch_grammar() {
        assert!(validate_watch("none").is_ok());
        assert!(validate_watch("reviewed: monthly rerun").is_ok());
        assert!(validate_watch("watched: metric_threshold(x, >=, 40)").is_ok());
        assert!(validate_watch("reviewed:").is_err());
        assert!(validate_watch("watched: receipt_seen(x)").is_err());
        assert!(validate_watch("watched: receipt_exists").is_err());
        assert!(validate_watch("sometime").is_err());
    }

    #[test]
    fn arc_id_is_stable_and_explicit_id_wins() {
        let a = derive_arc_id("doc §1", "branch");
        assert_eq!(a, derive_arc_id(" doc §1 ", "branch "));
        let mut r = req("declined");
        r.arc_id = Some("abc123".into());
        assert_eq!(build(r).unwrap().arc_id, "abc123");
    }

    #[test]
    fn event_string_carries_the_registered_prefix_then_json() {
        let t = build(req("declined")).unwrap();
        let ev = t.to_event_string();
        let (prefix, json) = ev.split_once(' ').unwrap();
        assert_eq!(prefix, EVENT_PREFIX_TIEOFF_DECLARED);
        let back: Tieoff = serde_json::from_str(json).unwrap();
        assert_eq!(back, t);
    }
}
