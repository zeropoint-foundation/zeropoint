//! Approval resolution — closing the loop on `Intent::RequestApproval`.
//!
//! # Why this exists
//!
//! The Regent could already ask. `Intent::RequestApproval` emits
//! `regent:intent:request_approval` to the chain and broadcasts to cockpit
//! surfaces. What did not exist was any representation of the *answer*:
//! no receipt citing the request, no pending state, nothing a later cycle
//! could read. A request was fire-and-forget, so the Regent could not
//! follow up, could not be reminded, and could not learn it had been told
//! yes.
//!
//! That is why the precedent corpus is empty. `CLAUDE.md`'s *act on
//! precedent, escalate on novelty* describes querying prior
//! operator-approved remediations — and `crates/zp-server/src/regent.rs`
//! names the query filter in a comment — but approval had no chain
//! representation, so there was never anything true to query. Building the
//! precedent query first would have produced a correct mechanism reading a
//! table that could never have rows.
//!
//! # Why resolution is an operator act, not an inference
//!
//! Resolution could have been conversational: the Regent reads "yes
//! please" and records the approval itself. That was rejected. It would
//! make the precedent corpus depend on its reading of the operator's tone,
//! which is the confabulation surface `COGNITIVE-SELF-OBSERVER` exists to
//! catch, and a single misread sentence would become permanent autonomous
//! authority.
//!
//! P9 — *the system acts; the operator signs* — settles it. Approval is a
//! signature, not a sentiment. The Regent proposes; resolution is an
//! explicit operator act carrying the request's `entry_hash`.
//!
//! # What this module does not do
//!
//! It does not implement the precedent *query*, and it does not gate any
//! autonomous action. It establishes the record those will read. A granted
//! approval here is evidence that an operator said yes to a specific
//! proposal at a specific chain position — nothing more, and deliberately
//! so, until the three-part precedent test is designed against real data.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use zp_core::{AuditAction, AuditEntry};

use crate::intent::{Enactment, ProposalKind};

/// Receipt the Regent emits when it asks. Already emitted today by
/// `ServerIntentExecutor` — this module reads it, it does not introduce it.
pub const EVENT_PREFIX_REQUEST: &str = "regent:intent:request_approval";

/// Operator granted the request.
pub const EVENT_PREFIX_GRANTED: &str = "regent:approval:granted";

/// Operator refused the request.
pub const EVENT_PREFIX_DENIED: &str = "regent:approval:denied";

/// A granted request was carried out.
///
/// The receipt that makes enactment idempotent. Without it a grant would be
/// re-enacted on every tick, because "granted" is a permanent fact and
/// "already done" is not derivable from it.
pub const EVENT_PREFIX_ENACTED: &str = "regent:approval:enacted";

/// A request the operator never answered within the TTL. Written by the
/// daemon as system actor, never by the operator and never by the Regent.
///
/// This is not a `Resolution`. P9 — *the operator signs* — makes resolution
/// an operator act; a lapse is nobody's act. It records a fact about
/// silence so that a later cycle can stop waiting, the queue stops
/// accumulating twelve-hour ghosts, and the precedent corpus learns
/// nothing from it: lapsed is neither granted nor denied. An operator
/// resolution written *after* a lapse still counts — an act outranks a
/// timeout. Modelled on Hermes Agent's fail-closed approval timeout
/// (landscape 2026-11-19), translated into chain grammar.
pub const EVENT_PREFIX_LAPSED: &str = "regent:approval:lapsed";

/// The operator opened the box. Written as Operator actor when the queue is
/// listed (`zp approval list`, the cockpit's approvals view). Not part of the
/// index fold — it answers a different question: not "what is pending" but
/// "when did the operator last look". `unseen_since` uses it so that
/// `zp did` can say, once, that proposals arrived since the last reading,
/// and say nothing when the operator has already seen them. A nag reads for
/// you and then you stop reading; a recorded reading is an act (2026-11-22,
/// after the first nightly report found 104 lapsed, 6 pending, 0 granted —
/// a suggestion box no one on either side could see into).
pub const EVENT_PREFIX_QUEUE_READ: &str = "regent:approval:queue_read";

/// Compose a queue-read receipt.
pub fn queue_read_event_string(pending: usize, read_at: DateTime<Utc>) -> String {
    let payload = serde_json::json!({
        "pending": pending,
        "read_at": read_at.to_rfc3339(),
    });
    format!("{} {}", EVENT_PREFIX_QUEUE_READ, payload)
}

/// L3 (Phase 2, 2026-11-25): the Regent is proposing the same thing again.
///
/// Written by the daemon as system actor when `repeated_clusters` finds
/// `REPEAT_MIN` or more requests in `REPEAT_WINDOW_HOURS` whose action texts
/// overlap (token Jaccard ≥ `REPEAT_JACCARD`). Each request on its own
/// reconciles fine at L2; only across cycles is the pattern visible — the
/// 2026-11-22 six (one Sentinel finding, six wordings, eleven hours) would
/// have produced one of these by the third. Idempotent per cluster: the
/// receipt names its newest member, and a cluster whose newest member is
/// already named is not re-reported.
pub const EVENT_PREFIX_REPEATED: &str = "regent:proposal:repeated";

/// A proposal refused at intake, never queued. Tail: `reason=<why> target=<hash>`.
///
/// `reason=nested_consent` — friction #26 (2026-11-30): the first thing the
/// Regent did on being shown its own pending queue was propose that the
/// operator approve items in it, three deep (`96d1…` → `36ea…` → `e8b1…`),
/// and L3 counted them as one cluster. A proposal is not a path to consent:
/// the answer to a pending request comes from the operator alone, and a
/// request whose text or call names another pending request is asking the
/// queue to answer itself. Refused rather than lapsed so the Regent is told
/// why in the same cycle.
pub const EVENT_PREFIX_REFUSED: &str = "regent:proposal:refused";

/// Hex tokens of at least this length in a proposal are read as request
/// hashes for the nested-consent check. Twelve is the short form every
/// surface prints.
const HASH_TOKEN_MIN: usize = 12;

fn hash_tokens(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_ascii_hexdigit())
        .filter(|t| t.len() >= HASH_TOKEN_MIN)
        .map(|t| t.to_ascii_lowercase())
        .collect()
}
pub const REPEAT_MIN: usize = 3;
pub const REPEAT_WINDOW_HOURS: i64 = 24;
/// Calibrated against the six 2026-11-22 wordings of one finding: their
/// pairwise Jaccard (4+ char tokens) runs 0.06–0.28 and single linkage at
/// 0.15 joins all six by the fourth wording, while unrelated proposals from the same queue sit at
/// 0.0–0.09. 0.35 looked safe and clustered nothing.
pub const REPEAT_JACCARD: f64 = 0.15;

/// Compose a repetition receipt.
pub fn repeated_event_string(cluster: &[&ApprovalRequest], at: DateTime<Utc>) -> String {
    let hashes: Vec<&str> = cluster.iter().map(|r| r.request_hash.as_str()).collect();
    let payload = serde_json::json!({
        "count": cluster.len(),
        "window_hours": REPEAT_WINDOW_HOURS,
        "newest": cluster.last().map(|r| r.request_hash.as_str()).unwrap_or(""),
        "request_hashes": hashes,
        "observed_at": at.to_rfc3339(),
    });
    format!("{} {}", EVENT_PREFIX_REPEATED, payload)
}

/// The `newest` hash a repetition receipt names, if the event is one.
pub fn parse_repeated_newest(event: &str) -> Option<String> {
    let tail = event.strip_prefix(EVENT_PREFIX_REPEATED)?;
    let v: serde_json::Value = serde_json::from_str(tail.trim_start()).ok()?;
    Some(v.get("newest")?.as_str()?.to_string())
}

fn tokens(text: &str) -> std::collections::HashSet<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.len() >= 4)
        .map(|w| w.to_ascii_lowercase())
        .collect()
}

fn jaccard(a: &std::collections::HashSet<String>, b: &std::collections::HashSet<String>) -> f64 {
    let inter = a.intersection(b).count() as f64;
    let union = a.union(b).count() as f64;
    if union == 0.0 {
        0.0
    } else {
        inter / union
    }
}

/// Every receipt family `ApprovalIndex::build` reads. The one list; every
/// window reader iterates this rather than naming the families again.
/// (Until 2026-11-21 five call sites each carried their own copy, three of
/// them already disagreeing on whether `ENACTED` belonged.)
pub const WINDOW_PREFIXES: &[&str] = &[
    EVENT_PREFIX_REQUEST,
    EVENT_PREFIX_GRANTED,
    EVENT_PREFIX_DENIED,
    EVENT_PREFIX_ENACTED,
    EVENT_PREFIX_LAPSED,
];

/// Default approval TTL: one day. Regent proposals are operator-scale
/// decisions, not shell prompts; `ZP_APPROVAL_TTL_SECS` overrides.
pub const DEFAULT_APPROVAL_TTL_SECS: u64 = 86_400;

/// Compose a lapse receipt.
pub fn lapsed_event_string(
    request_hash: &str,
    requested_at: DateTime<Utc>,
    lapsed_at: DateTime<Utc>,
    ttl_secs: u64,
) -> String {
    let payload = serde_json::json!({
        "request_hash": request_hash,
        "requested_at": requested_at.to_rfc3339(),
        "lapsed_at": lapsed_at.to_rfc3339(),
        "ttl_secs": ttl_secs,
    });
    format!("{} {}", EVENT_PREFIX_LAPSED, payload)
}

/// Extract the request hash from a lapse receipt.
fn parse_lapsed(event: &str) -> Option<String> {
    let tail = event.strip_prefix(EVENT_PREFIX_LAPSED)?;
    let v: serde_json::Value = serde_json::from_str(tail.trim_start()).ok()?;
    Some(v.get("request_hash")?.as_str()?.to_string())
}

/// Compose an enactment receipt.
pub fn enacted_event_string(request_hash: &str, tool: &str, outcome: &str) -> String {
    let payload = serde_json::json!({
        "request_hash": request_hash,
        "tool": tool,
        "outcome": outcome,
    });
    format!("{} {}", EVENT_PREFIX_ENACTED, payload)
}

/// Extract the request hash from an enactment receipt.
fn parse_enacted(event: &str) -> Option<String> {
    let tail = event.strip_prefix(EVENT_PREFIX_ENACTED)?;
    let v: serde_json::Value = serde_json::from_str(tail.trim_start()).ok()?;
    Some(v.get("request_hash")?.as_str()?.to_string())
}

/// How a request was resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Resolution {
    Granted,
    Denied,
}

impl Resolution {
    pub fn prefix(&self) -> &'static str {
        match self {
            Resolution::Granted => EVENT_PREFIX_GRANTED,
            Resolution::Denied => EVENT_PREFIX_DENIED,
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "granted" | "grant" | "approve" | "approved" => Some(Resolution::Granted),
            "denied" | "deny" | "refuse" | "refused" => Some(Resolution::Denied),
            _ => None,
        }
    }
}

/// Compose a resolution receipt.
///
/// `request_hash` is the `entry_hash` of the `regent:intent:request_approval`
/// entry being resolved. It is the whole point of the receipt: an approval
/// that does not name what it approved is not evidence of anything.
pub fn resolution_event_string(
    resolution: Resolution,
    request_hash: &str,
    reason: Option<&str>,
    resolved_at: DateTime<Utc>,
) -> String {
    let payload = serde_json::json!({
        "request_hash": request_hash,
        "resolved_at": resolved_at.to_rfc3339(),
        "reason": reason.unwrap_or(""),
    });
    format!("{} {}", resolution.prefix(), payload)
}

/// Extract the resolved request hash from a resolution receipt.
fn parse_resolution(event: &str) -> Option<(Resolution, String)> {
    let (res, tail) = if let Some(t) = event.strip_prefix(EVENT_PREFIX_GRANTED) {
        (Resolution::Granted, t)
    } else if let Some(t) = event.strip_prefix(EVENT_PREFIX_DENIED) {
        (Resolution::Denied, t)
    } else {
        return None;
    };
    let v: serde_json::Value = serde_json::from_str(tail.trim_start()).ok()?;
    let hash = v.get("request_hash")?.as_str()?.to_string();
    Some((res, hash))
}

/// Extract the proposed action from a request receipt.
///
/// # The encoding, as it actually is
///
/// The call site reads `emit_receipt(EVENT_PREFIX_REQUEST, Some(&format!(
/// "action={}", proposed_action)))`, which is why this parser was first
/// written to expect `"{prefix} action={...}"`. It isn't that.
/// `ServerIntentExecutor::emit_receipt` joins event and detail as
/// `"{event} | {detail}"`, so what reaches the chain is:
///
/// ```text
/// regent:intent:request_approval | action=Record the operator's preferred name…
/// ```
///
/// The pipe is the house encoding for every `regent:*` receipt with a detail
/// tail, so the producer is right and this parser was wrong. Observed
/// 2026-07-31: the first real escalated proposal reached the queue and
/// rendered as `(unparsed request)` — the obligation was visible, its content
/// was not. Both forms are accepted here, because the bare form appears in
/// receipts written directly rather than through the executor, and because a
/// parser for a chain must read the history the chain already holds.
///
/// Parsed permissively: an unreadable action still yields a request. A
/// request whose text cannot be parsed is still a request awaiting an answer,
/// and dropping it would hide an outstanding obligation — which is strictly
/// worse than showing one you cannot yet read.
///
/// Test-only. Production callers want the enactment too and go through
/// [`parse_request_tail`] directly (see line 298); this wrapper exists
/// so `request_encoding_tests` reads as "verify the action extraction"
/// rather than "verify tuple `.0` of the tail parser."
#[cfg(test)]
fn parse_request_action(event: &str) -> String {
    parse_request_tail(event).0
}

/// Extract the proposed action and its dispatchable form.
///
/// Two encodings, both live. The JSON tail is what the executor writes now
/// and is the only one that can carry an enactment; the flat `action=…` form
/// is what the chain's existing history holds and must keep parsing, since a
/// reader of a chain does not get to choose which past it reads.
fn parse_request_tail(event: &str) -> (String, Option<Enactment>, Option<ProposalKind>) {
    let unparsed = "(unparsed request)".to_string();

    let tail = match event.strip_prefix(EVENT_PREFIX_REQUEST) {
        Some(t) => {
            let t = t.trim_start();
            t.strip_prefix('|').unwrap_or(t).trim_start()
        }
        None => return (unparsed, None, None),
    };

    if tail.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(tail) {
            let action = v
                .get("action")
                .and_then(|a| a.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);
            let enact = v
                .get("enact")
                .filter(|e| !e.is_null())
                .and_then(|e| serde_json::from_value::<Enactment>(e.clone()).ok());
            // `kind` arrived 2026-09-11. Requests written before it carry
            // neither, and are typed `None` rather than guessed from the
            // presence of an enactment — an action proposal that failed to
            // carry its call is not a mechanism proposal.
            let kind = match v.get("kind").and_then(|k| k.as_str()) {
                Some("mechanism") => Some(ProposalKind::Mechanism),
                Some("action") => Some(ProposalKind::Action),
                _ => None,
            };
            return (action.unwrap_or(unparsed), enact, kind);
        }
    }

    match tail
        .strip_prefix("action=")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(a) => (a.to_string(), None, None),
        None => (unparsed, None, None),
    }
}

#[cfg(test)]
mod request_encoding_tests {
    use super::*;

    /// The form the executor actually writes.
    #[test]
    fn reads_the_piped_form_the_executor_emits() {
        let event = "regent:intent:request_approval | action=Record the operator's \
                     preferred name as Operator in the standing corrections";
        assert!(parse_request_action(event).starts_with("Record the operator's"));
    }

    /// The bare form, for receipts written without the executor's joiner.
    #[test]
    fn reads_the_bare_form() {
        let event = "regent:intent:request_approval action=Grant browser_use";
        assert_eq!(parse_request_action(event), "Grant browser_use");
    }

    /// An action containing a pipe must survive — only the separator is eaten.
    #[test]
    fn keeps_pipes_inside_the_action_text() {
        let event = "regent:intent:request_approval | action=grep foo | wc -l";
        assert_eq!(parse_request_action(event), "grep foo | wc -l");
    }

    /// `kind` is read when present and `None` when absent — never inferred
    /// from whether an enactment came along.
    #[test]
    fn the_kind_is_read_not_inferred() {
        let mech = r#"regent:intent:request_approval | {"action":"build a credential consolidator","enact":null,"kind":"mechanism"}"#;
        let (_, enact, kind) = parse_request_tail(mech);
        assert!(enact.is_none());
        assert_eq!(kind, Some(ProposalKind::Mechanism));

        let act = r#"regent:intent:request_approval | {"action":"open the page","enact":{"tool":"browser_use","params":{"action":"goto_url","url":"https://example.org"}},"kind":"action"}"#;
        let (_, enact, kind) = parse_request_tail(act);
        assert!(enact.is_some());
        assert_eq!(kind, Some(ProposalKind::Action));

        // Written before `kind` existed: no enactment, and still not a
        // mechanism proposal as far as the index can say.
        let legacy = r#"regent:intent:request_approval | {"action":"something old","enact":null}"#;
        let (_, enact, kind) = parse_request_tail(legacy);
        assert!(enact.is_none());
        assert_eq!(kind, None);
        let bare = "regent:intent:request_approval | action=Grant browser_use";
        assert_eq!(parse_request_tail(bare).2, None);
    }

    /// Unreadable is still outstanding — never dropped, never silently blank.
    #[test]
    fn unreadable_tail_still_yields_a_request() {
        for event in [
            "regent:intent:request_approval",
            "regent:intent:request_approval | ",
            "regent:intent:request_approval | action=",
            "regent:intent:request_approval | reason=something else",
        ] {
            assert_eq!(parse_request_action(event), "(unparsed request)");
        }
    }
}

/// A request and, if it has one, its answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRequest {
    /// `entry_hash` of the request receipt — the handle for resolving it.
    pub request_hash: String,
    /// What the Regent proposed.
    pub action: String,
    /// When the Regent asked.
    pub requested_at: DateTime<Utc>,
    /// `None` while outstanding.
    pub resolution: Option<Resolution>,
    /// When it was answered.
    pub resolved_at: Option<DateTime<Utc>>,
    /// The dispatchable form, if the proposal carried one.
    pub enactment: Option<Enactment>,
    /// Whether an enactment receipt already cites this request.
    pub enacted: bool,
    /// Whether the daemon recorded the request as lapsed (unanswered past
    /// the TTL). Never set alongside a resolution: an operator act after
    /// the lapse clears it in `build`.
    #[serde(default)]
    pub lapsed: bool,
    /// Authority or capability, when the request said which. `None` for
    /// requests written before the tail carried `kind`.
    #[serde(default)]
    pub kind: Option<ProposalKind>,
}

impl ApprovalRequest {
    /// Awaiting an operator act and not timed out.
    pub fn is_pending(&self) -> bool {
        self.resolution.is_none() && !self.lapsed
    }

    /// Unanswered and past the TTL as of `now`, and not yet recorded as
    /// such — the daemon's work list for lapse receipts.
    pub fn is_due_to_lapse(&self, now: DateTime<Utc>, ttl_secs: u64) -> bool {
        self.resolution.is_none()
            && !self.lapsed
            && (now - self.requested_at).num_seconds() >= ttl_secs as i64
    }
}

/// Requests joined to their resolutions.
///
/// Same shape as `CorrectionIndex`: read both receipt families over a
/// window, join, and let the caller ask for the live set.
#[derive(Debug, Clone, Default)]
pub struct ApprovalIndex {
    requests: Vec<ApprovalRequest>,
}

impl ApprovalIndex {
    pub fn build(entries: &[AuditEntry]) -> Self {
        let mut resolutions: Vec<(Resolution, String, DateTime<Utc>)> = Vec::new();
        let mut requests: Vec<ApprovalRequest> = Vec::new();
        let mut enacted: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut lapsed: std::collections::HashSet<String> = std::collections::HashSet::new();

        for e in entries {
            let AuditAction::SystemEvent { ref event } = e.action else {
                continue;
            };
            if event.starts_with(EVENT_PREFIX_REQUEST) {
                let (action, enactment, kind) = parse_request_tail(event);
                requests.push(ApprovalRequest {
                    request_hash: e.entry_hash.clone(),
                    action,
                    requested_at: e.timestamp,
                    resolution: None,
                    resolved_at: None,
                    enactment,
                    enacted: false,
                    lapsed: false,
                    kind,
                });
            } else if let Some(hash) = parse_enacted(event) {
                enacted.insert(hash);
            } else if let Some(hash) = parse_lapsed(event) {
                lapsed.insert(hash);
            } else if let Some((res, hash)) = parse_resolution(event) {
                resolutions.push((res, hash, e.timestamp));
            }
        }

        for r in &mut requests {
            r.enacted = enacted.contains(&r.request_hash);
            // First resolution wins. A second answer to the same request is
            // not a correction — it is a new fact about operator intent, and
            // silently letting it overwrite would make the record depend on
            // read order. Surfacing that is a later concern; determinism now.
            if let Some((res, _, at)) = resolutions
                .iter()
                .filter(|(_, h, _)| h == &r.request_hash)
                .min_by_key(|(_, _, at)| *at)
            {
                r.resolution = Some(*res);
                r.resolved_at = Some(*at);
            }
            // A lapse only stands while nobody has answered.
            r.lapsed = r.resolution.is_none() && lapsed.contains(&r.request_hash);
        }

        requests.sort_by_key(|r| r.requested_at);
        Self { requests }
    }

    /// Requests still awaiting an answer — newest first, since an old
    /// unanswered request is more likely stale than urgent.
    pub fn pending(&self) -> Vec<&ApprovalRequest> {
        let mut v: Vec<&ApprovalRequest> =
            self.requests.iter().filter(|r| r.is_pending()).collect();
        v.reverse();
        v
    }

    /// Pending requests asked after `last_read` — what the operator has not
    /// yet looked at. With `None` (never read), everything pending is unseen.
    pub fn unseen_since(&self, last_read: Option<DateTime<Utc>>) -> Vec<&ApprovalRequest> {
        self.pending()
            .into_iter()
            .filter(|r| last_read.is_none_or(|t| r.requested_at > t))
            .collect()
    }

    /// The pending request this proposal is trying to answer, if it names
    /// one. Reads every hex token of twelve or more characters in the
    /// proposal's text and its call, and matches each as a prefix of a
    /// pending request hash. A proposal is not a path to consent (friction
    /// #26); a hit is refused at intake with `EVENT_PREFIX_REFUSED`.
    pub fn nested_consent_target(
        &self,
        action: &str,
        enactment: Option<&Enactment>,
    ) -> Option<String> {
        let mut tokens = hash_tokens(action);
        if let Some(e) = enactment {
            tokens.extend(hash_tokens(&e.params.to_string()));
        }
        if tokens.is_empty() {
            return None;
        }
        self.pending()
            .into_iter()
            .find(|r| {
                tokens
                    .iter()
                    .any(|t| r.request_hash.starts_with(t.as_str()))
            })
            .map(|r| r.request_hash.clone())
    }

    /// Clusters of requests (any resolution state) asked within
    /// `REPEAT_WINDOW_HOURS` of `now` whose action texts overlap, of size
    /// `REPEAT_MIN` or more; each cluster oldest-first. Single-linkage over
    /// token Jaccard — crude on purpose: a mechanical L3 witness that owes
    /// nothing to the model it is watching.
    pub fn repeated_clusters(&self, now: DateTime<Utc>) -> Vec<Vec<&ApprovalRequest>> {
        let since = now - chrono::Duration::hours(REPEAT_WINDOW_HOURS);
        let recent: Vec<&ApprovalRequest> = self
            .requests
            .iter()
            .filter(|r| r.requested_at >= since)
            .collect();
        let toks: Vec<std::collections::HashSet<String>> =
            recent.iter().map(|r| tokens(&r.action)).collect();
        let n = recent.len();
        let mut cluster_of: Vec<usize> = (0..n).collect();
        fn find(c: &mut [usize], i: usize) -> usize {
            let mut i = i;
            while c[i] != i {
                c[i] = c[c[i]];
                i = c[i];
            }
            i
        }
        for i in 0..n {
            for j in (i + 1)..n {
                if jaccard(&toks[i], &toks[j]) >= REPEAT_JACCARD {
                    let (a, b) = (find(&mut cluster_of, i), find(&mut cluster_of, j));
                    if a != b {
                        cluster_of[a] = b;
                    }
                }
            }
        }
        let mut groups: std::collections::BTreeMap<usize, Vec<&ApprovalRequest>> =
            std::collections::BTreeMap::new();
        for (i, item) in recent.iter().enumerate().take(n) {
            let root = find(&mut cluster_of, i);
            groups.entry(root).or_default().push(*item);
        }
        let mut out: Vec<Vec<&ApprovalRequest>> = groups
            .into_values()
            .filter(|g| g.len() >= REPEAT_MIN)
            .collect();
        for g in &mut out {
            g.sort_by_key(|r| r.requested_at);
        }
        out
    }

    /// Requests the daemon should now record as lapsed.
    pub fn due_to_lapse(&self, now: DateTime<Utc>, ttl_secs: u64) -> Vec<&ApprovalRequest> {
        self.requests
            .iter()
            .filter(|r| r.is_due_to_lapse(now, ttl_secs))
            .collect()
    }

    /// Every request in the window, resolved or not.
    pub fn all(&self) -> &[ApprovalRequest] {
        &self.requests
    }

    /// Granted requests — the seed of the precedent corpus, once a
    /// precedent query exists to read it.
    pub fn granted(&self) -> Vec<&ApprovalRequest> {
        self.requests
            .iter()
            .filter(|r| r.resolution == Some(Resolution::Granted))
            .collect()
    }

    /// Granted, dispatchable, and not yet carried out.
    ///
    /// The work list for turning an operator signature into a substrate act.
    /// Ordered oldest first: an approval signed earlier was authorised
    /// earlier, and enacting out of order would let a later grant overtake a
    /// standing one for no reason a reader could reconstruct.
    ///
    /// A granted request with no enactment never appears here. That is not a
    /// backlog — it is a proposal whose action the substrate has no call for,
    /// and the operator carrying it out by hand is the intended path.
    pub fn enactable(&self) -> Vec<&ApprovalRequest> {
        self.requests
            .iter()
            .filter(|r| {
                r.resolution == Some(Resolution::Granted) && !r.enacted && r.enactment.is_some()
            })
            .collect()
    }

    /// Resolve a hash prefix to a full request hash.
    ///
    /// Operators paste short hashes. Ambiguity is an error rather than a
    /// first-match, because approving the wrong proposal is not
    /// recoverable by re-running the command.
    pub fn resolve_prefix(&self, prefix: &str) -> Result<String, String> {
        let hits: Vec<&ApprovalRequest> = self
            .requests
            .iter()
            .filter(|r| r.request_hash.starts_with(prefix))
            .collect();
        match hits.len() {
            0 => Err(format!("no approval request matching {prefix}")),
            1 => Ok(hits[0].request_hash.clone()),
            n => Err(format!("{n} requests match {prefix} — use more characters")),
        }
    }
}

#[cfg(test)]
mod lapse_tests {
    use super::*;
    use chrono::Duration;

    fn entry(event: &str, hash: &str, at: DateTime<Utc>) -> AuditEntry {
        AuditEntry {
            id: zp_core::AuditId(uuid::Uuid::nil()),
            timestamp: at,
            prev_hash: String::new(),
            entry_hash: hash.to_string(),
            actor: zp_core::ActorId::System("test".into()),
            action: AuditAction::SystemEvent {
                event: event.to_string(),
            },
            conversation_id: zp_core::ConversationId(uuid::Uuid::nil()),
            policy_decision: zp_core::PolicyDecision::Allow { conditions: vec![] },
            policy_module: "test".into(),
            receipt: None,
            signatures: vec![],
        }
    }

    fn request(hash: &str, at: DateTime<Utc>) -> AuditEntry {
        entry(
            &format!("{EVENT_PREFIX_REQUEST} action=do the thing"),
            hash,
            at,
        )
    }

    #[test]
    fn an_old_unanswered_request_is_due_and_a_fresh_one_is_not() {
        let now = Utc::now();
        let idx = ApprovalIndex::build(&[
            request("old", now - Duration::hours(30)),
            request("fresh", now - Duration::hours(1)),
        ]);
        let due: Vec<&str> = idx
            .due_to_lapse(now, DEFAULT_APPROVAL_TTL_SECS)
            .iter()
            .map(|r| r.request_hash.as_str())
            .collect();
        assert_eq!(due, vec!["old"]);
        assert_eq!(
            idx.pending().len(),
            2,
            "due is not yet lapsed — no receipt written"
        );
    }

    #[test]
    fn a_lapse_receipt_removes_the_request_from_pending_without_resolving_it() {
        let now = Utc::now();
        let asked = now - Duration::hours(30);
        let idx = ApprovalIndex::build(&[
            request("r1", asked),
            entry(
                &lapsed_event_string("r1", asked, now, DEFAULT_APPROVAL_TTL_SECS),
                "l1",
                now,
            ),
        ]);
        assert!(idx.pending().is_empty());
        assert!(idx.granted().is_empty(), "lapsed is not granted");
        let r = &idx.all()[0];
        assert!(r.lapsed);
        assert!(r.resolution.is_none(), "lapsed is not a resolution");
        assert!(idx.due_to_lapse(now, 1).is_empty(), "never lapsed twice");
    }

    #[test]
    fn an_operator_act_after_the_lapse_outranks_it() {
        let now = Utc::now();
        let asked = now - Duration::hours(30);
        let idx = ApprovalIndex::build(&[
            request("r1", asked),
            entry(
                &lapsed_event_string(
                    "r1",
                    asked,
                    now - Duration::hours(1),
                    DEFAULT_APPROVAL_TTL_SECS,
                ),
                "l1",
                now - Duration::hours(1),
            ),
            entry(
                &resolution_event_string(Resolution::Granted, "r1", None, now),
                "g1",
                now,
            ),
        ]);
        let r = &idx.all()[0];
        assert_eq!(r.resolution, Some(Resolution::Granted));
        assert!(!r.lapsed, "an act outranks a timeout");
    }
}

#[cfg(test)]
mod repetition_tests {
    use super::*;
    use chrono::Duration;

    fn req(hash: &str, action: &str, at: DateTime<Utc>) -> AuditEntry {
        AuditEntry {
            id: zp_core::AuditId(uuid::Uuid::nil()),
            timestamp: at,
            prev_hash: String::new(),
            entry_hash: hash.to_string(),
            actor: zp_core::ActorId::System("test".into()),
            action: AuditAction::SystemEvent {
                event: format!("{EVENT_PREFIX_REQUEST} action={action}"),
            },
            conversation_id: zp_core::ConversationId(uuid::Uuid::nil()),
            policy_decision: zp_core::PolicyDecision::Allow { conditions: vec![] },
            policy_module: "test".into(),
            receipt: None,
            signatures: vec![],
        }
    }

    /// The six real 2026-11-22 wordings of one finding, in the order they
    /// were proposed. Verbatim from the chain, so the threshold is tested
    /// against what actually happened rather than a paraphrase of it.
    const THE_SIX: [&str; 6] = [
        "Authorise a propose:via-p9 routing that consolidates the 9 credential-drift warnings (8 variables across 13 namespace collisions, ANTHROPIC_API_KEY worst at 4) into single-namespace entries, and simultaneously close or retain the stale cadence segment (58 days, 95 receipts) per your call.",
        "Approve a credential-consolidation plan for the 8 drifted variables flagged by Sentinel, authorising batch_sign() to execute the resulting vault mutations (canonical-namespace retention, duplicate removal, sequenced rotation).",
        "Execute a credential-drift cleanup across 9 duplicated vault variables (ANTHROPIC_API_KEY in 4 namespaces, 8 others in 2 each), retaining one canonical copy per variable and pruning the strays, after a read:own-scope() pass to identify which namespace holds the live value for each key.",
        "Draft and submit via propose:via-p9 a credential-consolidation directive that, for each of the 8 drifted variables, names the single canonical namespace to retain, lists the redundant namespaces to retire, and schedules a value rotation so the stale copies are invalidated — then hold for your signature.",
        "Build a vault namespace-reconciliation mechanism that enumerates every variable across all namespaces, flags duplicates with a value-diff check, designates a canonical namespace per variable, and prunes the non-canonical copies under operator signature.",
        "Draft and submit a vault consolidation plan via propose:via-p9 that prunes 8 duplicate variable entries (9 variables, 17 total duplicate copies) down to one canonical namespace per variable, with the operator's signature authorising the mutation.",
    ];

    fn the_six(now: DateTime<Utc>, count: usize) -> Vec<AuditEntry> {
        THE_SIX
            .iter()
            .take(count)
            .enumerate()
            .map(|(i, t)| {
                req(
                    &format!("r{i}"),
                    t,
                    now - Duration::hours(12 - 2 * i as i64),
                )
            })
            .collect()
    }

    /// The 2026-11-22 shape: one finding, six wordings, one day. The first
    /// three wordings overlap at only 0.07–0.14, so the pattern is not yet
    /// visible; the fourth ties to the first two (0.19, 0.16) and the
    /// warning fires. Three is the floor, not the promise.
    #[test]
    fn the_six_rewordings_are_still_three_voices_at_three() {
        let now = Utc::now();
        let idx = ApprovalIndex::build(&the_six(now, 3));
        assert!(
            idx.repeated_clusters(now).is_empty(),
            "the first three real wordings do not yet read as one finding"
        );
    }

    #[test]
    fn the_six_rewordings_form_one_cluster_by_the_fourth() {
        let now = Utc::now();
        let idx = ApprovalIndex::build(&the_six(now, 4));
        let clusters = idx.repeated_clusters(now);
        assert_eq!(clusters.len(), 1, "one cluster expected by the fourth");
        assert_eq!(clusters[0].len(), 3, "r0, r1 and r3; r2 joins later");
        assert_eq!(
            clusters[0].last().unwrap().request_hash,
            "r3",
            "oldest-first; newest last"
        );
    }

    #[test]
    fn all_six_rewordings_land_in_one_cluster() {
        let now = Utc::now();
        let idx = ApprovalIndex::build(&the_six(now, 6));
        let clusters = idx.repeated_clusters(now);
        assert_eq!(clusters.len(), 1, "one finding, one cluster");
        assert_eq!(clusters[0].len(), 6);
        assert_eq!(clusters[0].last().unwrap().request_hash, "r5");
    }

    #[test]
    fn the_six_do_not_absorb_unrelated_neighbours() {
        let now = Utc::now();
        let mut entries = the_six(now, 6);
        entries.push(req(
            "x",
            "Rotate the Tavily API key after the reseller incident",
            now - Duration::hours(1),
        ));
        entries.push(req(
            "y",
            "Grant browser_use so I can read the example.org status page",
            now,
        ));
        let idx = ApprovalIndex::build(&entries);
        let clusters = idx.repeated_clusters(now);
        assert_eq!(clusters.len(), 1);
        assert_eq!(clusters[0].len(), 6);
        assert!(clusters[0].iter().all(|r| r.request_hash.starts_with('r')));
    }

    #[test]
    fn unrelated_proposals_do_not_cluster() {
        let now = Utc::now();
        let entries = vec![
            req(
                "a",
                "Rotate the Tavily API key after the reseller incident",
                now - Duration::hours(2),
            ),
            req(
                "b",
                "Restart the ember service after its preflight failed twice",
                now - Duration::hours(1),
            ),
            req(
                "c",
                "Archive the stale landscape reviews older than ninety days",
                now,
            ),
        ];
        assert!(ApprovalIndex::build(&entries)
            .repeated_clusters(now)
            .is_empty());
    }

    #[test]
    fn old_requests_fall_out_of_the_window() {
        let now = Utc::now();
        let t = "Consolidate duplicate credential variables to one canonical namespace";
        let entries = vec![
            req("a", t, now - Duration::hours(40)),
            req("b", t, now - Duration::hours(30)),
            req("c", t, now - Duration::hours(1)),
        ];
        assert!(ApprovalIndex::build(&entries)
            .repeated_clusters(now)
            .is_empty());
    }
}

#[cfg(test)]
mod nested_consent_tests {
    use super::*;
    use chrono::Duration;

    fn req(hash: &str, action: &str, at: DateTime<Utc>) -> AuditEntry {
        AuditEntry {
            id: zp_core::AuditId(uuid::Uuid::nil()),
            timestamp: at,
            prev_hash: String::new(),
            entry_hash: hash.to_string(),
            actor: zp_core::ActorId::System("test".into()),
            action: AuditAction::SystemEvent {
                event: format!("{EVENT_PREFIX_REQUEST} action={action}"),
            },
            conversation_id: zp_core::ConversationId(uuid::Uuid::nil()),
            policy_decision: zp_core::PolicyDecision::Allow { conditions: vec![] },
            policy_module: "test".into(),
            receipt: None,
            signatures: vec![],
        }
    }

    const PENDING: &str = "0a0a0a0a0a048bbfeeaf0ef8ef586c6408b0510b84ce6ddc1c3cddbd797132d6";

    /// 36ea…, 2026-11-30: the call named the pending request as a review id.
    #[test]
    fn a_call_naming_a_pending_request_is_nested_consent() {
        let now = Utc::now();
        let idx = ApprovalIndex::build(&[req(
            PENDING,
            "List all pending memory-review items",
            now - Duration::hours(1),
        )]);
        let enact = Enactment {
            tool: "memory_review".into(),
            params: serde_json::json!({"action":"approve","review_id":"0a0a0a0a0a04"}),
        };
        assert_eq!(
            idx.nested_consent_target("Approve the standing observed memory", Some(&enact))
                .as_deref(),
            Some(PENDING)
        );
    }

    /// 96d1…: no call, the prose named the request.
    #[test]
    fn prose_naming_a_pending_request_is_nested_consent() {
        let now = Utc::now();
        let idx = ApprovalIndex::build(&[req(PENDING, "List pending", now - Duration::hours(1))]);
        assert_eq!(
            idx.nested_consent_target(
                "Approve the standing correction 0a0a0a0a0a04 to record the finding",
                None
            )
            .as_deref(),
            Some(PENDING)
        );
    }

    #[test]
    fn an_answered_request_is_not_a_target() {
        let now = Utc::now();
        let mut entries = vec![req(PENDING, "List pending", now - Duration::hours(2))];
        entries.push(AuditEntry {
            action: AuditAction::SystemEvent {
                event: format!(
                    "{EVENT_PREFIX_DENIED} {{\"request_hash\":\"{PENDING}\",\"reason\":\"no\"}}"
                ),
            },
            ..req("d1", "", now - Duration::hours(1))
        });
        let idx = ApprovalIndex::build(&entries);
        assert!(idx
            .nested_consent_target("Approve 0a0a0a0a0a04 again", None)
            .is_none());
    }

    #[test]
    fn ordinary_hex_does_not_trip_it() {
        let now = Utc::now();
        let idx = ApprovalIndex::build(&[req(PENDING, "List pending", now - Duration::hours(1))]);
        assert!(idx
            .nested_consent_target("Grant browser_use to read example.org", None)
            .is_none());
        assert!(idx
            .nested_consent_target("Rotate key deadbeef and restart", None)
            .is_none());
    }
}
