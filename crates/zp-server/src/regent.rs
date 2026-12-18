//! Regent integration — wires the cognitive loop into zp-server.
//!
//! Handles:
//! - Constructing the Regent from server config
//! - Implementing `IntentExecutor` to bridge intents to chain receipts
//! - Gate evaluation and tool dispatch for `Intent::Execute`
//! - Spawning the cognitive loop
//! - Providing the `RegentHandle` for cockpit surfaces

use std::sync::Arc;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};
use uuid::Uuid;

use zp_audit::{AuditStore, UnsealedEntry};

use crate::chain_seal;
use zp_core::policy::ActionType;
use zp_core::{
    ActorId, AuditAction, CapabilityGrant, ConversationId, GrantedCapability, PolicyDecision,
};
use zp_policy::GovernanceGate;

use zp_regent::config::RegentConfig;
use zp_regent::error::RegentError;
use zp_regent::inference::InferenceBackend;
use zp_regent::intent::Intent;
use zp_regent::loop_runner::{IntentExecutor, IntentOutcome, RegentHandle};
use zp_regent::regent::Regent;

/// The Regent's tool surface: capability name and delegation scope.
///
/// **Single source of truth.** Both the `CapabilityGrant` the gate honours and
/// the `DelegationSummary` list the Regent perceives are built from this array.
/// They were previously two hand-maintained lists and drifted: `browser_use`
/// appeared in the perceived-delegation list but not in the grant, so the
/// Regent believed she held a capability the gate would deny (2026-07-26).
///
/// Presence in this array **is** the grant. Adding an entry grants the
/// capability; that is an authority decision, not a lint fix.
///
/// `browser_use` was granted 2026-07-26. Three defects were closed at the
/// same time, because granting is what made them reachable: the domain gate
/// was a substring test against the whole URL, the three Python parameter
/// interpolations escaped only single quotes, and the `js` action carried no
/// URL and so never reached the gate at all. The gate is now host-anchored,
/// parameters are encoded as JSON string literals, and `js` pre-flights
/// `page_info()` and is held to the same allowlist, failing closed when the
/// focused tab's URL cannot be read.
///
/// The `web:allowed_domains` scope selector is not yet read by anything.
/// What `browser_use` may open is loopback plus the operator's
/// `[deployment] browser_allow` list, read from config rather than from the
/// delegation; moving the list onto the delegation is the follow-up that
/// makes the scope real.
// The Regent's granted tool surface now has ONE declaration, in
// `zp_regent::tools`. This was the copy that actually conferred capability
// while two more lived in `zp-regent`; all three drifted twice. See that
// module for the incidents and for the false premise that kept them apart.
use zp_regent::tools::REGENT_TOOLS;

/// Capabilities the Regent may *propose* but never dispatch on its own.
///
/// Delegation says a capability exists and the Regent may reach for it.
/// This says reaching is not enough — an operator signature is required for
/// the specific call, every time, until precedent says otherwise.
///
/// `browser_use` is here because it is the one tool that acts outside the
/// substrate. Observed 2026-08-01: a work arc opened on "compact the chain
/// down to the last 1000 entries" lost the thread, copied fragments of its
/// own chain receipts into its plan for four cycles, and then dispatched
/// `browser_use` with `goto_url https://example.com` — a URL nothing in the
/// conversation had mentioned, in a request that had nothing to do with the
/// web. The model's own leaked reasoning called it "a placeholder". Only the
/// harness timing out after 15s stopped the navigation.
///
/// The domain allowlist bounds *where* it can go. It says nothing about
/// whether going was ever asked for, and a confused cycle is exactly the
/// condition under which that question matters most.
const APPROVAL_REQUIRED_TOOLS: &[&str] = &["browser_use"];

/// What each capability actually reads: `(tool, required, optional)`.
///
/// The dispatch arms below are the only place that knows this, and until now
/// they were the only place that stated it — so a proposal could name
/// parameters no arm would ever look at, and the operator would be asked to
/// sign a call the tool could not perform.
///
/// Projected onto `DelegationSummary`, so the Regent validates against what
/// the server told it rather than against a copy it keeps. A tool absent from
/// this table is not validated: unknown contract, not empty contract.
const TOOL_PARAMS: &[(&str, &[&str], &[&str])] = &[
    (
        "browser_use",
        &["action"],
        &["url", "expression", "selector"],
    ),
    (
        // `reasoning_model` is canonical: it is the name the config field,
        // `reconfigure_inference`'s parameter, this tool's own output JSON and
        // the shadow battery's prompt all use. `model` predates it and stays
        // accepted so anything taught the older name keeps working. Before D3
        // only `model` was declared and read, so a call using the name every
        // other surface teaches was dropped without a word.
        "self_configure",
        &[],
        &[
            "endpoint",
            "reasoning_model",
            "model",
            "api_key",
            "routing_model",
            "force",
        ],
    ),
    ("chain_query", &[], &["limit", "filter", "since"]),
    ("chain_compact", &[], &["retain"]),
    ("memory_list", &[], &["stage"]),
    ("memory_review", &["action"], &["review_id", "reason"]),
];

// ── Conversation namespace ──────────────────────────────────────────────────

/// Dedicated `ConversationId` for all Regent receipts.
/// UUID `00000000-0002-7000-8001-000000000001` — regent namespace.
fn regent_conv_id() -> ConversationId {
    ConversationId(Uuid::parse_str("00000000-0002-7000-8001-000000000001").unwrap())
}

/// Dedicated `ConversationId` for inference-observer JSONL events per
/// OBSERVATION-PLANE-2026-07 §"Inference telemetry" (Surface 7).
/// UUID `00000000-0002-7000-8001-000000000003` — inference-observer namespace.
fn inference_observer_conv_id() -> ConversationId {
    ConversationId(Uuid::parse_str("00000000-0002-7000-8001-000000000003").unwrap())
}

/// Actor identity for the Regent in all gate evaluations and receipts.
fn regent_actor() -> ActorId {
    ActorId::System("regent".to_string())
}

// ── Receipt helper for background tasks ─────────────────────────────────────

/// Emit a receipt from a background task that doesn't have `&self`.
/// Byte budget for the `params=` field on `regent:intent:execute`.
const PARAMS_RECEIPT_BYTES: usize = 400;

/// Extra rows fetched by `chain_query` so that excluding the Regent's own
/// dispatch footprints still leaves a full page.
const FOOTPRINT_MARGIN: usize = 16;

/// Resolve a `since` value the routing model sent. Absolute forms are
/// RFC 3339 or `YYYY-MM-DD`; relative forms are `today`, `yesterday`, or
/// `<N>d` / `<N> days` (N days before `now`, at midnight UTC). Anything
/// else is `None`, and the response says so — a date that did not parse is
/// not a date that matched nothing.
fn resolve_since(
    raw: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Option<chrono::DateTime<chrono::Utc>> {
    resolve_since_in(raw, now, &chrono::Local)
}

/// `resolve_since` in a named zone — the operator's, because "yesterday"
/// is theirs. Resolved against UTC until 2026-09-11 02:29, when a
/// follow-up asked at 19:29 local (-07:00) got a different day's receipts
/// than the question it followed: UTC had turned the page. The server runs
/// on the operator's machine, so its local zone is the operator's.
fn resolve_since_in<Tz: chrono::TimeZone>(
    raw: &str,
    now: chrono::DateTime<chrono::Utc>,
    zone: &Tz,
) -> Option<chrono::DateTime<chrono::Utc>> {
    let raw = raw.trim();
    if let Ok(d) = chrono::DateTime::parse_from_rfc3339(raw) {
        return Some(d.with_timezone(&chrono::Utc));
    }
    let local_midnight = |day: chrono::NaiveDate| {
        zone.from_local_datetime(&day.and_hms_opt(0, 0, 0)?)
            .single()
            .map(|dt| dt.with_timezone(&chrono::Utc))
    };
    if let Ok(d) = chrono::NaiveDate::parse_from_str(raw, "%Y-%m-%d") {
        return local_midnight(d);
    }
    let local_now = now.with_timezone(zone);
    let midnight = |days_back: i64| {
        local_midnight((local_now.clone() - chrono::Duration::days(days_back)).date_naive())
    };
    match raw.to_ascii_lowercase().as_str() {
        "today" => midnight(0),
        "yesterday" => midnight(1),
        other => {
            let digits: String = other.chars().take_while(|c| c.is_ascii_digit()).collect();
            let rest = other[digits.len()..].trim();
            if !digits.is_empty() && matches!(rest, "d" | "day" | "days") {
                digits.parse::<i64>().ok().and_then(midnight)
            } else {
                None
            }
        }
    }
}

/// Is this `filter` the menu's placeholder rather than a value? The routing
/// model sent `"family-prefix"` verbatim on 2026-09-10. Angle brackets,
/// ellipses, and the placeholder words themselves are not families.
fn filter_is_placeholder(f: &str) -> bool {
    let f = f.trim();
    f.is_empty()
        || f.contains('<')
        || f.contains('>')
        || f.contains('…')
        || matches!(
            f.to_ascii_lowercase().replace(['_', ' '], "-").as_str(),
            "family-prefix" | "family" | "prefix" | "keyword" | "filter" | "string"
        )
}

/// Per-family tally of a page of events: `count`, and for every attr
/// whose value is numeric-ish (`28`, `920983ms`, `25/31`, `0.75`) its
/// `min`, `max`, and `latest`, as the original strings. Events arrive
/// newest first, so `latest` is the first seen. Families with no numeric
/// attrs still get their count.
fn family_tally<'a>(events_newest_first: impl Iterator<Item = &'a str>) -> Vec<serde_json::Value> {
    use std::collections::BTreeMap;
    struct Stat {
        min: (f64, String),
        max: (f64, String),
        latest: String,
    }
    let mut families: BTreeMap<String, (usize, BTreeMap<String, Stat>)> = BTreeMap::new();
    for event in events_newest_first {
        let facts = zp_core::EventFacts::parse(event);
        let (count, attrs) = families.entry(facts.family.to_string()).or_default();
        *count += 1;
        for (k, v) in &facts.attrs {
            let Some(n) = numeric_value(v) else { continue };
            match attrs.get_mut(*k) {
                None => {
                    attrs.insert(
                        k.to_string(),
                        Stat {
                            min: (n, v.to_string()),
                            max: (n, v.to_string()),
                            latest: v.to_string(),
                        },
                    );
                }
                Some(st) => {
                    if n < st.min.0 {
                        st.min = (n, v.to_string());
                    }
                    if n > st.max.0 {
                        st.max = (n, v.to_string());
                    }
                }
            }
        }
    }
    families
        .into_iter()
        .map(|(family, (count, attrs))| {
            let attrs: serde_json::Map<String, serde_json::Value> = attrs
                .into_iter()
                .map(|(k, st)| {
                    (
                        k,
                        serde_json::json!({ "min": st.min.1, "max": st.max.1, "latest": st.latest }),
                    )
                })
                .collect();
            serde_json::json!({ "family": family, "count": count, "attrs": attrs })
        })
        .collect()
}

/// The number in an attr value, for ordering: a plain number, a number
/// with a unit suffix (`920983ms`, `45s`), or a fraction (`25/31` → 0.806).
fn numeric_value(v: &str) -> Option<f64> {
    if let Some((num, den)) = v.split_once('/') {
        let (n, d) = (num.parse::<f64>().ok()?, den.parse::<f64>().ok()?);
        return if d == 0.0 { None } else { Some(n / d) };
    }
    let digits: String = v
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == '-')
        .collect();
    if digits.is_empty() || digits == "-" || digits == "." {
        return None;
    }
    // A value that is all digits-and-unit, not a word that starts with one.
    let rest = &v[digits.len()..];
    if !rest.chars().all(|c| c.is_ascii_alphabetic() || c == '%') {
        return None;
    }
    digits.parse::<f64>().ok()
}

#[cfg(test)]
mod family_tally_tests {
    use super::*;

    #[test]
    fn numeric_values_are_read_with_units_and_as_fractions() {
        assert_eq!(numeric_value("28"), Some(28.0));
        assert_eq!(numeric_value("920983ms"), Some(920983.0));
        assert_eq!(numeric_value("25/31"), Some(25.0 / 31.0));
        assert_eq!(numeric_value("0.75"), Some(0.75));
        assert_eq!(numeric_value("qwen3:8b"), None);
        assert_eq!(numeric_value("derived"), None);
        assert_eq!(
            numeric_value("01a09875-c2c1"),
            None,
            "an id is not a number"
        );
    }

    /// Task #3's receipts, three of them: the tally says per model what the
    /// operator worked out by hand — best pass rate, lowest latency — with
    /// the receipts' own strings, so the model copies rather than divides.
    #[test]
    fn the_tally_gives_each_family_its_extremes_as_written() {
        let events = [
            "regent:model_evaluated:qwen3.6:27b-mlx passed=27/31 latency=4318504ms",
            "regent:model_evaluated:gemma4:26b-mlx passed=28/31 latency=920983ms",
            "regent:model_evaluated:qwen3.6:27b-mlx passed=29/31 latency=4564042ms",
            "regent:model_evaluated:qwen3.6:27b-mlx passed=28/31 latency=4273118ms",
        ];
        let tally = family_tally(events.iter().copied());
        assert_eq!(tally.len(), 2);
        let q = tally
            .iter()
            .find(|t| t["family"] == "regent:model_evaluated:qwen3.6:27b-mlx")
            .expect("qwen family");
        assert_eq!(q["count"], 3);
        assert_eq!(q["attrs"]["passed"]["max"], "29/31");
        assert_eq!(q["attrs"]["passed"]["min"], "27/31");
        assert_eq!(q["attrs"]["passed"]["latest"], "27/31", "newest first");
        assert_eq!(q["attrs"]["latency"]["min"], "4273118ms");
        let g = tally
            .iter()
            .find(|t| t["family"] == "regent:model_evaluated:gemma4:26b-mlx")
            .expect("gemma family");
        assert_eq!(g["count"], 1);
        assert_eq!(g["attrs"]["latency"]["max"], "920983ms");
    }

    #[test]
    fn a_family_without_numbers_is_counted_not_dropped() {
        let tally = family_tally(
            ["delegation:granted:regent grant=grant-01a0 grantor=genesis"].into_iter(),
        );
        assert_eq!(tally[0]["family"], "delegation:granted:regent");
        assert_eq!(tally[0]["count"], 1);
        assert!(tally[0]["attrs"].as_object().unwrap().is_empty());
    }
}

#[cfg(test)]
mod chain_query_param_tests {
    use super::*;

    fn at(s: &str) -> chrono::DateTime<chrono::Utc> {
        chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S")
            .unwrap()
            .and_utc()
    }

    #[test]
    fn relative_since_resolves_against_the_operators_clock() {
        let now = at("2026-09-10T17:36:44");
        let utc = chrono::Utc;
        assert_eq!(
            resolve_since_in("yesterday", now, &utc),
            Some(at("2026-09-09T00:00:00"))
        );
        assert_eq!(
            resolve_since_in("today", now, &utc),
            Some(at("2026-09-10T00:00:00"))
        );
        assert_eq!(
            resolve_since_in("7d", now, &utc),
            Some(at("2026-09-03T00:00:00"))
        );
        assert_eq!(
            resolve_since_in("2 days", now, &utc),
            Some(at("2026-09-08T00:00:00"))
        );
        assert_eq!(
            resolve_since_in("Yesterday ", now, &utc),
            Some(at("2026-09-09T00:00:00"))
        );
    }

    /// The case that was measured: 02:29 UTC on the 11th is 19:29 on the
    /// 10th at -07:00, and the operator's "yesterday" is the 9th. Midnight
    /// of the 9th at -07:00 is 07:00 UTC.
    #[test]
    fn yesterday_across_utc_midnight_is_still_the_operators_yesterday() {
        let now = at("2026-09-11T02:29:54");
        let pdt = chrono::FixedOffset::west_opt(7 * 3600).unwrap();
        assert_eq!(
            resolve_since_in("yesterday", now, &pdt),
            Some(at("2026-09-09T07:00:00"))
        );
        assert_eq!(
            resolve_since_in("today", now, &pdt),
            Some(at("2026-09-10T07:00:00"))
        );
        // And a bare date is that day's local midnight, not UTC's.
        assert_eq!(
            resolve_since_in("2026-09-09", now, &pdt),
            Some(at("2026-09-09T07:00:00"))
        );
        // UTC would have said the 10th — the defect.
        assert_eq!(
            resolve_since_in("yesterday", now, &chrono::Utc),
            Some(at("2026-09-10T00:00:00"))
        );
    }

    #[test]
    fn absolute_since_is_taken_as_given() {
        let now = at("2026-09-10T17:36:44");
        let utc = chrono::Utc;
        assert_eq!(
            resolve_since_in("2026-09-09", now, &utc),
            Some(at("2026-09-09T00:00:00"))
        );
        assert_eq!(
            resolve_since_in("2026-09-09T12:00:00+00:00", now, &utc),
            Some(at("2026-09-09T12:00:00"))
        );
        // A hallucinated year is still a date; the clock in the prompt is
        // what stops it, not this parser.
        assert_eq!(
            resolve_since_in("2023-10-04", now, &utc),
            Some(at("2023-10-04T00:00:00"))
        );
    }

    #[test]
    fn unparseable_since_is_none_not_epoch() {
        let now = at("2026-09-10T17:36:44");
        assert_eq!(resolve_since("YYYY-MM-DD", now), None);
        assert_eq!(resolve_since("last week", now), None);
        assert_eq!(resolve_since("", now), None);
    }

    #[test]
    fn every_error_variant_has_a_class() {
        // The match in `failure_class` is exhaustive, so this list failing to
        // compile is the first alarm; the assertions below are the second,
        // for a variant classified into the wrong bucket by copy-paste.
        let cases: Vec<(RegentError, &str)> = vec![
            (
                RegentError::Execution("unknown tool: propose".into()),
                "unknown_tool",
            ),
            (RegentError::Execution("boom".into()), "execution"),
            (
                RegentError::Rejected("memory_review: unknown action 'x'".into()),
                "rejected",
            ),
            (RegentError::ChainRead("poisoned".into()), "chain_read"),
            (RegentError::Inference("timeout".into()), "inference"),
            (
                RegentError::OfficerQuery("no officer".into()),
                "officer_query",
            ),
            (
                RegentError::ReceiptEmission("append refused".into()),
                "receipt_emission",
            ),
            (
                RegentError::ContextOverflow {
                    current: 9,
                    limit: 8,
                },
                "context_overflow",
            ),
            (RegentError::NoBackend, "no_backend"),
            (
                RegentError::OperatorRequired {
                    reason: "signature".into(),
                },
                "operator_required",
            ),
            (
                RegentError::InsufficientDelegation {
                    action: "spawn".into(),
                },
                "insufficient_delegation",
            ),
            (RegentError::IntentParse("not json".into()), "intent_parse"),
        ];
        for (err, expected) in cases {
            assert_eq!(failure_class(&err), expected, "{err:?}");
        }
    }

    #[test]
    fn failure_detail_redacts_what_it_carries() {
        let home = zp_core::paths::user_home().expect("home");
        let err = RegentError::Execution(format!("secret=hunter2 opening {}/x", home.display()));
        let detail = failure_detail(&err);
        assert!(detail.starts_with("class=execution bytes="), "{detail}");
        assert!(!detail.contains("hunter2"), "{detail}");
        assert!(
            !detail.contains(home.to_string_lossy().as_ref()),
            "{detail}"
        );
        // The message is there — that is the point of the amendment.
        assert!(detail.contains("opening ~/x"), "{detail}");
    }

    #[test]
    fn failure_message_cannot_manufacture_attributes() {
        // The hazard the neutralisation exists for: a message that quotes a
        // parameter would otherwise parse as a field of the receipt itself.
        let err = RegentError::Execution("chain_query: filter=cognitive rejected | retry".into());
        let event = format!("regent:tool:failed:chain_query {}", failure_detail(&err));
        let facts = zp_core::EventFacts::parse(&event);
        assert_eq!(facts.family, "regent:tool:failed:chain_query");
        let keys: Vec<&str> = facts.attrs.keys().copied().collect();
        assert_eq!(keys, vec!["bytes", "class"], "{event}");
        assert!(facts.detail.contains("filter:cognitive"), "{event}");
    }

    #[test]
    fn failure_message_truncates_on_a_char_boundary() {
        let err = RegentError::Execution("é".repeat(400));
        let raw = err.to_string();
        let detail = failure_detail(&err);
        // `bytes=` is the untruncated length, so truncation stays visible.
        assert!(
            detail.starts_with(&format!("class=execution bytes={} ", raw.len())),
            "{detail}"
        );
        assert!(detail.ends_with("..."), "{detail}");
        assert!(detail.len() < raw.len(), "{} bytes", detail.len());
    }

    #[test]
    fn failure_message_scrubs_before_it_truncates() {
        // The key is placed to straddle the cut: after truncation only
        // `sk-` plus ten characters would survive, which is shorter than the
        // minimum the redaction rule matches. Scrub first or it ships.
        let key = format!("sk-{}", "a".repeat(40));
        let err = RegentError::Execution(format!("{} {}", "p".repeat(124), key));
        let raw = err.to_string();
        assert!(
            raw.find(&key).expect("key in message") < FAILURE_MESSAGE_BYTES,
            "the key must start before the cut for this test to mean anything"
        );
        let detail = failure_detail(&err);
        assert!(!detail.contains("sk-aaaa"), "{detail}");
        assert!(detail.contains("sk-<redacted>"), "{detail}");
    }

    #[test]
    fn completion_detail_reports_result_not_success() {
        let ok = completion_detail(&serde_json::json!({"rows": [1, 2]}));
        assert!(ok.starts_with("result=ok output_bytes="), "{ok}");
        assert!(!ok.contains("success="), "{ok}");

        let reported = completion_detail(&serde_json::json!({"error": "no such thing"}));
        assert!(reported.starts_with("result=error_reported "), "{reported}");

        let counted = completion_detail(&serde_json::json!({"count": 3, "may_be_truncated": true}));
        assert!(counted.contains(" count=3"), "{counted}");
        assert!(counted.contains(" may_be_truncated=true"), "{counted}");
    }

    #[test]
    fn placeholders_are_not_filters() {
        for p in [
            "family-prefix",
            "family_prefix",
            "FAMILY PREFIX",
            "<family prefix>",
            "…",
            "",
            "keyword",
        ] {
            assert!(filter_is_placeholder(p), "{p:?} should be a placeholder");
        }
        for real in [
            "delegation:",
            "regent:model_evaluated:",
            "inference:",
            "ApiCallProxied",
        ] {
            assert!(!filter_is_placeholder(real), "{real:?} is a real filter");
        }
    }
}

/// The detail string for `regent:tool:completed:*`: what came back, its size,
/// and — when the tool reports them — `count` and `may_be_truncated`, so a
/// chain reader can grade "found nothing" against "looked at nothing"
/// without the tool body.
///
/// `success=true` was removed 2026-09-17 per `OUTCOME-RECORDING-2026-09.md`
/// §3 (operator decisions D1/D2). It was a constant in a field that reads as
/// a measurement: across 1,712 completion receipts the chain had never once
/// recorded a failure, because a dispatch that errors returns before this
/// function is reached. Failures are now their own family
/// (`regent:tool:failed:*`), and `result=` reports only what this site can
/// witness — whether the returned value carries an `error` of its own.
fn completion_detail(output: &serde_json::Value) -> String {
    let result = if output.get("error").is_some() {
        "error_reported"
    } else {
        "ok"
    };
    let mut detail = format!(
        "result={} output_bytes={}",
        result,
        output.to_string().len()
    );
    if let Some(count) = output.get("count").and_then(|v| v.as_u64()) {
        detail.push_str(&format!(" count={}", count));
    }
    if let Some(t) = output.get("may_be_truncated").and_then(|v| v.as_bool()) {
        detail.push_str(&format!(" may_be_truncated={}", t));
    }
    detail
}

/// The class of a failed dispatch, for `regent:tool:failed:*`.
///
/// Per `OUTCOME-RECORDING-2026-09.md` D2 (amended 2026-09-20) the receipt
/// carries the class and a sanitised, truncated message — see
/// `failure_message` for what survives that passage and why.
///
/// `unknown_tool` is split out of `Execution` because it is the actionable
/// one: it means the Regent named a tool that does not exist — observed on
/// the 2026-08/09 chain as `propose`, `propose:via-p9`,
/// `proposal:forge:restart_tool:ollama` — and it was invisible, since the
/// dispatch returned before any receipt.
///
/// `rejected` is the same argument one step in: a malformed call never ran,
/// so grouping it with the substrate failing to run a good one makes the
/// count answer neither question. Both are caller defects the Regent can
/// fix by calling differently; `execution` is not.
///
/// The match is exhaustive on purpose. A new `RegentError` variant must be
/// classified here or the crate does not compile, which is the property a
/// `_ => "other"` arm would quietly remove.
fn failure_class(err: &RegentError) -> &'static str {
    match err {
        RegentError::Execution(msg) if msg.starts_with("unknown tool: ") => "unknown_tool",
        RegentError::Execution(_) => "execution",
        RegentError::Rejected(_) => "rejected",
        RegentError::ChainRead(_) => "chain_read",
        RegentError::Inference(_) => "inference",
        RegentError::OfficerQuery(_) => "officer_query",
        RegentError::ReceiptEmission(_) => "receipt_emission",
        RegentError::ContextOverflow { .. } => "context_overflow",
        RegentError::NoBackend => "no_backend",
        RegentError::OperatorRequired { .. } => "operator_required",
        RegentError::InsufficientDelegation { .. } => "insufficient_delegation",
        RegentError::IntentParse(_) => "intent_parse",
    }
}

/// Byte budget for the error message carried on `regent:tool:failed:*`.
///
/// Long enough for the shape the dispatch arms emit — `memory_review:
/// unknown action 'x' — use list_pending, approve, or deny` is 64 bytes —
/// and short enough that a paragraph from an upstream backend cannot
/// dominate the receipt.
const FAILURE_MESSAGE_BYTES: usize = 160;

/// The error message as a receipt may carry it.
///
/// `OUTCOME-RECORDING-2026-09.md` D2 originally recorded the class alone.
/// The first six failures the outcome family caught (2026-09-19, all
/// `memory_review`, all `class=execution`) proved the cost: the class named
/// the bucket, not the defect, and reading it took a chain query, a source
/// read and a guess. D2 is amended to (b) — class plus scrubbed message —
/// with the passage below as its boundary.
///
/// Scrubbing runs **first**, before truncation: `scrub_secrets` matches on
/// minimum lengths (`sk-[A-Za-z0-9]{16,}` and friends), so a key the
/// truncator had already cut in half would no longer match the rule that
/// exists to redact it. `AuditStore::append` scrubs again at the chain
/// boundary and that remains the enforcement point
/// (`INFORMATION-CUSTODY-TIERS-2026-08.md` §5) — this call is so that what
/// reaches it is a whole string rather than a fragment.
///
/// `=` and `|` are neutralised because `EventFacts::parse` reads any
/// `k=v`-shaped token as an attribute: a message quoting `filter=cognitive`
/// would otherwise manufacture a `filter` attr on a receipt that has no such
/// field, and every attrs-based reader would believe it.
fn failure_message(raw: &str) -> String {
    let scrubbed = zp_audit::scrub::scrub_secrets(raw);
    let redacted = zp_core::paths::redact_user_home(&scrubbed);
    let neutralised: String = redacted
        .chars()
        .map(|c| match c {
            '=' => ':',
            '|' => '/',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect();
    let mut msg = neutralised.split_whitespace().collect::<Vec<_>>().join(" ");
    if msg.len() > FAILURE_MESSAGE_BYTES {
        let cut = (0..=FAILURE_MESSAGE_BYTES)
            .rev()
            .find(|i| msg.is_char_boundary(*i))
            .unwrap_or(0);
        msg.truncate(cut);
        msg.push_str("...");
    }
    msg
}

/// The detail string for `regent:tool:failed:*`.
///
/// `bytes` is the length of the message *before* sanitising and truncation —
/// which is what makes a truncated message detectable as one, and what keeps
/// the count comparable across the amendment.
fn failure_detail(err: &RegentError) -> String {
    let raw = err.to_string();
    let head = format!("class={} bytes={}", failure_class(err), raw.len());
    let msg = failure_message(&raw);
    if msg.is_empty() {
        head
    } else {
        format!("{} {}", head, msg)
    }
}

fn emit_receipt_to_store(store: &Arc<std::sync::Mutex<AuditStore>>, event: &str) {
    let mut guard = match store.lock() {
        Ok(s) => s,
        Err(e) => {
            warn!("shadow battery receipt: audit store lock poisoned: {}", e);
            return;
        }
    };
    let entry = UnsealedEntry {
        actor: regent_actor(),
        action: AuditAction::SystemEvent {
            event: event.to_string(),
        },
        conversation_id: regent_conv_id(),
        policy_decision: PolicyDecision::Allow {
            conditions: Vec::new(),
        },
        policy_module: "regent".to_string(),
        receipt: None,
    };
    if let Err(e) = guard.append(entry) {
        warn!("shadow battery receipt emission failed: {}", e);
    }
}

// ── Inference-observer receipt emission (OBSERVATION-PLANE §7) ─────────────

/// Append one inference-observer JSONL event to the audit chain under the
/// inference-observer conversation namespace. Called from the tail loop
/// spawned by `spawn_inference_observer_tail`.
///
/// The `raw` argument is the exact JSONL line the emitter wrote — passed
/// through verbatim so downstream chain readers can re-parse via
/// `zp_inference_observer::InferenceObservation` and see byte-identical
/// evidence to what the Python-side emitter observed.
fn emit_inference_observer_receipt(store: &Arc<std::sync::Mutex<AuditStore>>, raw: &str) {
    let mut guard = match store.lock() {
        Ok(s) => s,
        Err(e) => {
            warn!(
                "inference observer receipt: audit store lock poisoned: {}",
                e
            );
            return;
        }
    };
    let entry = UnsealedEntry {
        actor: regent_actor(),
        action: AuditAction::SystemEvent {
            event: raw.to_string(),
        },
        conversation_id: inference_observer_conv_id(),
        policy_decision: PolicyDecision::Allow {
            conditions: Vec::new(),
        },
        policy_module: "inference-observer".to_string(),
        receipt: None,
    };
    if let Err(e) = guard.append(entry) {
        warn!("inference observer receipt emission failed: {}", e);
    }
}

/// Spawn the inference-observer tail as a background OS thread.
///
/// A plain `std::thread`, not `spawn_blocking`: this loop never ends, and a
/// never-ending task on tokio's blocking pool holds one of its threads for the
/// process lifetime and keeps runtime teardown waiting forever — the mechanism
/// behind the twelve orphan daemons of 2026-11-14 (the hard exit in
/// `run_server` now bounds that regardless). A daemon loop is an OS thread.
///
/// Reads DFlash observation JSONL events produced by
/// `scripts/dflash-observation-emitter.py` and appends each one as a
/// `SystemEvent` audit entry under the inference-observer conversation
/// namespace.
///
/// Tolerates a missing observation file (emitter not running, no events
/// today yet) with a 60-second retry loop. Follows the emitter's daily
/// UTC rotation — reopens against today's file when the date rolls.
///
/// The observation directory defaults to
/// `~/projects/zeropoint/.observations/inference/` matching the emitter's
/// default. Override via `ZP_INFERENCE_OBSERVATION_DIR` env for testing.
fn spawn_inference_observer_tail(audit_store: Arc<std::sync::Mutex<AuditStore>>) {
    let spawned = std::thread::Builder::new()
        .name("inference-observer-tail".into())
        .spawn(move || {
            let base = std::env::var("ZP_INFERENCE_OBSERVATION_DIR")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|_| {
                    // Seam 19: home resolution goes through the paths carrier, not
                    // a raw `HOME` read. `user_home` (the operator's home) rather
                    // than `home` (the ZeroPoint data root, `~/ZeroPoint`) — this
                    // path is a source checkout, not substrate state. Pinned by
                    // `no_raw_home_lookup`, which had been failing on this site
                    // since 2026-08-01.
                    //
                    // Not `user_home_or(fallback)`: the fallback here is a
                    // complete alternative path, not a substitute home, and
                    // joining the suffix onto it would yield
                    // `/tmp/zp-observations/inference/projects/zeropoint/...`.
                    match zp_core::paths::user_home() {
                        Ok(h) => h.join("projects/zeropoint/.observations/inference"),
                        Err(_) => std::path::PathBuf::from("/tmp/zp-observations/inference"),
                    }
                });

            info!(observations_dir = ?base, "inference observer tail: starting");

            loop {
                // Emitter rotates daily by UTC date; match that.
                let now = chrono::Utc::now();
                let filename = format!("drafter_acceptance-{}.jsonl", now.format("%Y%m%d"));
                let path = base.join(&filename);

                if !path.exists() {
                    // Emitter not running or no events today. Retry.
                    std::thread::sleep(std::time::Duration::from_secs(60));
                    continue;
                }

                info!(?path, "inference observer tail: opened");

                let audit_store_cb = audit_store.clone();
                let config = zp_inference_observer::TailConfig {
                    path: path.clone(),
                    poll_interval: std::time::Duration::from_secs(2),
                    from_beginning: false,
                    stop_at_eof: false,
                };

                let result = zp_inference_observer::tail(config, move |tailed| {
                    emit_inference_observer_receipt(&audit_store_cb, &tailed.raw_line);
                });

                if let Err(e) = result {
                    warn!(
                        "inference observer tail returned error, retrying in 60s: {}",
                        e
                    );
                }
                std::thread::sleep(std::time::Duration::from_secs(60));
            }
        });
    if let Err(e) = spawned {
        warn!("inference observer tail: could not spawn thread: {}", e);
    }
}

// ── IntentExecutor ──────────────────────────────────────────────────────────

/// Server-side intent executor — bridges Regent intents to chain receipts,
/// gate evaluation, tool dispatch, and response delivery.
pub struct ServerIntentExecutor {
    audit_store: Arc<std::sync::Mutex<AuditStore>>,
    gate: Arc<GovernanceGate>,
    /// Host boundary for tool effects this executor performs itself — today
    /// the `browser_use` harness spawn (R1, BROKER-SEAM-REMEDIATION §4.4).
    host: Arc<dyn zp_host::HostContext>,
    /// Broadcast channel for SSE event delivery to cockpit surfaces.
    event_tx: tokio::sync::broadcast::Sender<crate::events::EventStreamItem>,
    /// Inference backend for tools that need model access (e.g. model_evaluate).
    inference: Arc<InferenceBackend>,
    /// System monitor — shared with the loop runner for system_status queries.
    system_monitor: Arc<tokio::sync::Mutex<zp_regent::awareness::SystemMonitor>>,
    /// Reference to the Regent for self_configure tool.
    regent: Arc<Mutex<Regent>>,
    /// Operator name from Genesis, for evaluation battery construction.
    operator_name: String,
    /// Genesis public key prefix, for evaluation battery construction.
    genesis_prefix: String,
    /// Memory promotion engine — for memory_list and memory_review tools.
    promotion_engine: Arc<std::sync::Mutex<zp_memory::PromotionEngine>>,
    /// Review queue — for memory_review tool (submit/decide reviews).
    review_queue: Option<Arc<std::sync::Mutex<zp_memory::ReviewQueue>>>,
    /// Shared reference to the vault key, resolved lazily by a background thread.
    /// The Regent checks this at `self_configure` time, not spawn time — avoids
    /// the startup race where the Regent spawns before keychain resolution finishes.
    vault_key: Arc<std::sync::OnceLock<Option<zp_keys::ResolvedVaultKey>>>,
    /// Path to vault.json on disk.
    vault_path: std::path::PathBuf,
    /// Sites `browser_use` may open beyond loopback, as `(host, path prefix)`.
    /// Set from the operator's `[deployment] browser_allow`; empty otherwise.
    browser_allow: Vec<(String, String)>,
}

impl ServerIntentExecutor {
    /// Gate a URL the Regent's browser is about to load, as an `ApiCall`.
    ///
    /// `browser_use` has its own host-anchored allowed-sites list, but
    /// until 2026-11-15 a navigation never reached the egress policy and left
    /// no record of *where* the browser went — only that `browser_use` was
    /// called. Evaluating it here applies the operator's egress.toml, the
    /// built-in deny list and per-model overrides (attributed to the Regent's
    /// reasoning model), and seals an Allow receipt carrying
    /// `egress=<host>:<port>` that `zp egress reconcile` can match against
    /// the browser's sockets.
    ///
    /// Covers the top-level navigation only. Sub-resources the page then
    /// loads are fetched by the browser itself and are outside this check;
    /// the domain list and the host firewall are what bound those.
    ///
    /// `Ok(Err(reason))` is a policy refusal; `Err` is a chain that could not
    /// record the decision, which refuses too.
    fn gate_browser_navigation(&self, url: &str) -> Result<Result<(), String>, RegentError> {
        let origin_model = self
            .regent
            .try_lock()
            .ok()
            .map(|r| r.config().reasoning_model.clone())
            .filter(|m| !m.is_empty());
        let context = zp_core::policy::PolicyContext {
            action: ActionType::ApiCall {
                endpoint: url.to_string(),
            },
            trust_tier: zp_core::policy::TrustTier::Tier2,
            channel: zp_core::Channel::Api,
            conversation_id: regent_conv_id(),
            skill_ids: vec![],
            tool_names: vec!["browser_use/navigate".to_string()],
            mesh_context: None,
            origin_model,
        };
        let gate_result = self.gate.evaluate(&context, regent_actor());
        if let Err(e) = chain_seal::seal_or_refuse(
            &self.audit_store,
            gate_result.unsealed.clone(),
            "regent:browser_navigation",
        ) {
            return Err(match e {
                chain_seal::SealFailure::LockPoisoned(msg) => RegentError::ChainRead(msg),
                chain_seal::SealFailure::AppendRejected(msg) => RegentError::ReceiptEmission(
                    format!("browser navigation receipt append failed: {msg}"),
                ),
            });
        }
        if gate_result.is_blocked() {
            let reason = match &gate_result.decision {
                PolicyDecision::Block { reason, .. } => reason.clone(),
                _ => "policy denied".to_string(),
            };
            return Ok(Err(reason));
        }
        Ok(Ok(()))
    }

    // Twelve collaborators, held for the Regent's lifetime. See the note on
    // `zp_regent::loop_runner::start_loop` — same construction seam, same
    // reason it is not folded into a config struct here.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        audit_store: Arc<std::sync::Mutex<AuditStore>>,
        gate: Arc<GovernanceGate>,
        host: Arc<dyn zp_host::HostContext>,
        event_tx: tokio::sync::broadcast::Sender<crate::events::EventStreamItem>,
        inference: Arc<InferenceBackend>,
        system_monitor: Arc<tokio::sync::Mutex<zp_regent::awareness::SystemMonitor>>,
        regent: Arc<Mutex<Regent>>,
        operator_name: String,
        genesis_prefix: String,
        promotion_engine: Arc<std::sync::Mutex<zp_memory::PromotionEngine>>,
        review_queue: Option<Arc<std::sync::Mutex<zp_memory::ReviewQueue>>>,
        vault_key: Arc<std::sync::OnceLock<Option<zp_keys::ResolvedVaultKey>>>,
        vault_path: std::path::PathBuf,
    ) -> Self {
        Self {
            audit_store,
            gate,
            host,
            event_tx,
            inference,
            system_monitor,
            regent,
            operator_name,
            genesis_prefix,
            promotion_engine,
            review_queue,
            vault_key,
            vault_path,
            browser_allow: Vec::new(),
        }
    }

    /// Declare the sites `browser_use` may open beyond loopback.
    pub fn with_browser_allow(mut self, browser_allow: Vec<(String, String)>) -> Self {
        self.browser_allow = browser_allow;
        self
    }

    /// Resolve the vault master key bytes lazily from the shared OnceLock.
    /// Returns None if the keychain thread hasn't finished yet or resolution failed.
    fn vault_master_key(&self) -> Option<[u8; 32]> {
        self.vault_key
            .get()
            .and_then(|k| k.as_ref())
            .map(|resolved| *resolved.key)
    }

    /// May this call proceed without asking?
    ///
    /// Two ways, and they are different in kind. **Precedent** — the operator
    /// signed this exact call before, so §III.10's autonomous envelope
    /// already covers it and it may proceed indefinitely. **A pending
    /// grant** — the operator signed it just now and it has not yet been
    /// enacted, which is a single-use authorisation the enactment drain
    /// consumes.
    ///
    /// Precedent is checked first because it is the cheaper answer and the
    /// more permanent one, and because an act covered by precedent should not
    /// consume a pending grant that was meant for something else.
    fn is_authorised_call(&self, tool: &str, params: &serde_json::Value) -> bool {
        let entries = self.approval_window();

        if let Some(p) =
            zp_regent::precedent::PrecedentIndex::build(&entries).authorises(tool, params)
        {
            // An autonomous act names the signature it relies on. Without
            // this the envelope grows silently, and §III.10 requires every
            // extension of autonomous scope to trace to a specific operator
            // signature at a specific moment — which is only true if the
            // trace is written down at the moment it is used.
            info!(
                tool,
                granted_request = %zp_regent::text::preview(&p.granted_request, 12),
                granted_at = %p.granted_at.to_rfc3339(),
                "regent: acting on operator precedent"
            );
            self.emit_receipt(
                "regent:precedent:cited",
                Some(&format!(
                    "tool={} context={} granted_request={}",
                    tool, p.context_signature, p.granted_request
                )),
            );
            return true;
        }

        zp_regent::approvals::ApprovalIndex::build(&entries)
            .enactable()
            .iter()
            .any(|r| r.enactment.as_ref().is_some_and(|e| e.tool == tool))
    }

    /// An unanswered request for this same call, if one is already queued.
    ///
    /// Returns the existing request hash. Only *pending* requests count — a
    /// previously denied call may legitimately be proposed again, since a
    /// denial answers one moment rather than settling a question forever, and
    /// a granted one is handled by precedent instead.
    fn pending_duplicate_of(&self, enactment: &zp_regent::intent::Enactment) -> Option<String> {
        let sig = zp_regent::precedent::context_signature(&enactment.tool, &enactment.params);
        let entries = self.approval_window();
        zp_regent::approvals::ApprovalIndex::build(&entries)
            .pending()
            .iter()
            .find(|r| {
                r.enactment.as_ref().is_some_and(|e| {
                    e.tool == enactment.tool
                        && zp_regent::precedent::context_signature(&e.tool, &e.params) == sig
                })
            })
            .map(|r| r.request_hash.clone())
    }

    /// The pending request this proposal names, if any — see
    /// `zp_regent::approvals::EVENT_PREFIX_REFUSED`.
    fn nested_consent_target(
        &self,
        action: &str,
        enactment: Option<&zp_regent::intent::Enactment>,
    ) -> Option<String> {
        let entries = self.approval_window();
        zp_regent::approvals::ApprovalIndex::build(&entries)
            .nested_consent_target(action, enactment)
    }

    /// The pending mechanism proposal, if one is waiting on the operator.
    /// Mechanism proposals are the requests without an enactment: they ask
    /// for a capability to be built, not for a call to be signed.
    fn pending_mechanism_proposal(&self) -> Option<String> {
        let entries = self.approval_window();
        zp_regent::approvals::ApprovalIndex::build(&entries)
            .pending()
            .iter()
            .find(|r| matches!(r.kind, Some(zp_regent::intent::ProposalKind::Mechanism)))
            .map(|r| r.request_hash.clone())
    }

    /// The pending action proposal that carries no call, if one is waiting.
    fn pending_unenacted_action_proposal(&self) -> Option<String> {
        let entries = self.approval_window();
        zp_regent::approvals::ApprovalIndex::build(&entries)
            .pending()
            .iter()
            .find(|r| {
                matches!(r.kind, Some(zp_regent::intent::ProposalKind::Action))
                    && r.enactment.is_none()
            })
            .map(|r| r.request_hash.clone())
    }

    /// The chain slice both the approval index and the precedent index read.
    fn approval_window(&self) -> Vec<zp_core::AuditEntry> {
        let store = match self.audit_store.lock() {
            Ok(s) => s,
            Err(e) => {
                warn!("approval window: audit store lock poisoned: {}", e);
                return Vec::new();
            }
        };
        let mut acc = Vec::new();
        for prefix in zp_regent::approvals::WINDOW_PREFIXES
            .iter()
            .copied()
            .chain([zp_regent::precedent::EVENT_PREFIX_REVOKED])
        {
            acc.extend(
                store
                    .search_chain_by_event_prefix(prefix, 1024)
                    .unwrap_or_default(),
            );
        }
        acc
    }

    /// Emit a Regent intent as a chain receipt.
    fn emit_receipt(&self, event: &str, detail: Option<&str>) {
        let mut store = match self.audit_store.lock() {
            Ok(s) => s,
            Err(e) => {
                warn!("regent receipt: audit store lock poisoned: {}", e);
                return;
            }
        };

        // Encode detail into the event string — SystemEvent only has one field.
        let event_str = match detail {
            Some(d) => format!("{} | {}", event, d),
            None => event.to_string(),
        };

        let entry = UnsealedEntry {
            actor: regent_actor(),
            action: AuditAction::SystemEvent { event: event_str },
            conversation_id: regent_conv_id(),
            policy_decision: PolicyDecision::Allow {
                conditions: Vec::new(),
            },
            policy_module: "regent".to_string(),
            receipt: None,
        };

        if let Err(e) = store.append(entry) {
            warn!("regent receipt emission failed: {}", e);
        }
    }

    /// Emit a structured remediation receipt.
    ///
    /// The chain's memory of autonomous Regent actions: evidence that an act
    /// happened.
    ///
    /// **Not precedent.** This doc used to instruct future cycles to query
    /// `regent:remediation:*` "to determine whether the Regent has precedent
    /// for autonomous action", and the emission below logged "precedent
    /// established". Both were wrong in the same way: this receipt is emitted
    /// by the Regent, `actor: System("regent")`, about its own act. Reading
    /// it as authority would let the Regent widen its own envelope by having
    /// acted once — the inversion of P9, and invisible, because the resulting
    /// system looks like it works.
    ///
    /// KEEL §III.10 and the glossary are explicit that precedent is
    /// *operator-signed*. See `zp_regent::precedent`, which sources it from
    /// `regent:approval:granted` (`actor: ActorId::Operator`) instead.
    fn emit_remediation_receipt(
        &self,
        tool: &str,
        finding_type: &str,
        entries_affected: u64,
        outcome: &str,
    ) {
        let mut store = match self.audit_store.lock() {
            Ok(s) => s,
            Err(e) => {
                warn!(
                    "regent remediation receipt: audit store lock poisoned: {}",
                    e
                );
                return;
            }
        };

        // The event string encodes the remediation verb.
        // Metadata goes in a structured format parseable by precedent queries.
        let event = format!(
            "regent:remediation:{} finding_type={} entries_affected={} outcome={}",
            tool, finding_type, entries_affected, outcome,
        );

        let entry = UnsealedEntry {
            actor: regent_actor(),
            action: AuditAction::SystemEvent { event },
            conversation_id: regent_conv_id(),
            policy_decision: PolicyDecision::Allow {
                conditions: Vec::new(),
            },
            policy_module: "regent".to_string(),
            receipt: None,
        };

        if let Err(e) = store.append(entry) {
            warn!("regent remediation receipt emission failed: {}", e);
        } else {
            info!(
                tool,
                finding_type, entries_affected, "regent: remediation receipt emitted"
            );
        }
    }

    /// Spawn the shadow validation battery as a background task.
    ///
    /// Runs `run_battery` for each pending candidate, then updates pin
    /// state and emits chain receipts. The groomed model stays active
    /// throughout — operator interactions are never degraded.
    fn spawn_shadow_battery(&self) {
        let regent = Arc::clone(&self.regent);
        let inference = Arc::clone(&self.inference);
        let audit_store = Arc::clone(&self.audit_store);

        tokio::spawn(async move {
            // Snapshot candidates and dossier corpus while holding the lock briefly.
            let (candidates, active_model) = {
                let regent_guard = regent.lock().await;
                let candidates: Vec<(String, zp_regent::shadow_validation::EvaluationTier)> =
                    regent_guard
                        .shadow_candidates()
                        .into_iter()
                        .filter(|c| matches!(c.state, zp_regent::ShadowCandidateState::Pending))
                        .map(|c| {
                            let tier = zp_regent::shadow_validation::determine_tier(
                                &c.model,
                                regent_guard.dossier_corpus(),
                            );
                            (c.model.clone(), tier)
                        })
                        .collect();

                let active = regent_guard.config().reasoning_model.clone();
                (candidates, active)
            };

            if candidates.is_empty() {
                debug!("shadow battery: no pending candidates, skipping");
                return;
            }

            info!(
                count = candidates.len(),
                active = %active_model,
                "shadow battery: evaluating candidates"
            );

            // Run battery for each candidate.
            for (candidate_model, tier) in &candidates {
                let result =
                    zp_regent::shadow_validation::run_battery(&inference, candidate_model, *tier)
                        .await;

                // Emit per-check receipts.
                for check in &result.checks {
                    let event = format!(
                        "regent:config:inference:shadow_result | candidate={} check={} passed={} latency={}ms detail={}",
                        candidate_model, check.check, check.passed, check.latency_ms,
                        &check.detail[..check.detail.len().min(200)],
                    );
                    emit_receipt_to_store(&audit_store, &event);
                }

                // Update candidate state based on result.
                let mut regent_guard = regent.lock().await;
                if result.passed {
                    regent_guard.pass_shadow_candidate(candidate_model);
                    info!(
                        candidate = %candidate_model,
                        summary = %result.summary,
                        "shadow battery: candidate PASSED"
                    );
                } else {
                    regent_guard.reject_shadow_candidate(candidate_model, result.summary.clone());
                    let event = format!(
                        "regent:config:inference:shadow_rejected | candidate={} reason={}",
                        candidate_model, result.summary,
                    );
                    emit_receipt_to_store(&audit_store, &event);
                    info!(
                        candidate = %candidate_model,
                        summary = %result.summary,
                        "shadow battery: candidate REJECTED"
                    );
                }
            }

            // After all candidates evaluated, check if any passed.
            // If exactly one passed, auto-promote it.
            // If multiple passed, leave for operator selection.
            let mut regent_guard = regent.lock().await;
            let passed: Vec<String> = regent_guard
                .shadow_candidates()
                .into_iter()
                .filter(|c| matches!(c.state, zp_regent::ShadowCandidateState::Passed))
                .map(|c| c.model.clone())
                .collect();

            if passed.len() == 1 {
                let winner = &passed[0];
                if let Some(old_model) = regent_guard.promote_shadow_candidate(winner) {
                    let event = format!(
                        "regent:config:inference | reasoning={} via=shadow_evaluation prior={}",
                        winner, old_model,
                    );
                    emit_receipt_to_store(&audit_store, &event);
                    info!(
                        model = %winner,
                        prior = %old_model,
                        "shadow battery: auto-promoted single passing candidate"
                    );
                }
            } else if passed.is_empty() {
                info!("shadow battery: all candidates rejected — groomed model stays active");
            } else {
                info!(
                    passed = ?passed,
                    "shadow battery: multiple candidates passed — awaiting operator selection"
                );
            }
        });
    }

    /// Dispatch a tool call. Phase 0+: substrate queries and model evaluation.
    async fn dispatch_tool(
        &self,
        tool: &str,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, RegentError> {
        // D3 (CONFABULATED-TOOL-DISPATCH-2026-09 §2b): enforce the declared
        // contract here, not only on the proposal path. `params_violation`
        // had exactly one call site — `compose_proposal`, which builds
        // `Intent::RequestApproval` — so the same payload was refused by name
        // when the Regent asked for a signature and silently swallowed when
        // she executed directly. Observed 2026-09-28: `self_configure`
        // carrying `reasoning_model` had every extracted value come back
        // `None`, took the no-parameters branch, returned the current
        // configuration, wrote no receipt, and was reported as a success.
        //
        // `Rejected` rather than `Execution`: nothing was attempted, so
        // nothing failed, and the fix is a different call rather than a retry.
        if let Some(entry) = TOOL_PARAMS.iter().find(|(t, _, _)| *t == tool) {
            let contract =
                zp_regent::context::DelegationSummary::contract_only(entry.0, entry.1, entry.2);
            if let Some(why) = contract.params_violation(params) {
                warn!(
                    tool,
                    reason = %why,
                    "dispatch refused — parameters the tool cannot read"
                );
                return Err(RegentError::Rejected(why));
            }
        }

        match tool {
            "chain_query" => {
                let limit = params.get("limit").and_then(|v| v.as_u64()).unwrap_or(20) as usize;
                let now = chrono::Utc::now();

                // The routing model copies. On 2026-09-10 it sent
                // `filter:"family-prefix"` — the placeholder text from its
                // own menu, verbatim — and the LIKE matched exactly one row:
                // the dispatch receipt that had just recorded those params.
                // A placeholder is not a filter; say so rather than search
                // for it.
                let raw_filter = params.get("filter").and_then(|v| v.as_str());
                let (filter, filter_ignored) = match raw_filter {
                    Some(f) if filter_is_placeholder(f) => (None, Some(f.to_string())),
                    Some(f) => (Some(f), None),
                    None => (None, None),
                };

                // `since` accepts a date the model computed, or a relative
                // word the server computes. The routing tier dated
                // "yesterday" as 2023-10-04 twice, once with the clock in
                // its prompt; a 1.7B router does arithmetic badly and copies
                // well, so the arithmetic moves here.
                let raw_since = params.get("since").and_then(|v| v.as_str());
                let since = raw_since.and_then(|raw| resolve_since(raw, now));
                let since_unparsed = match (raw_since, since) {
                    (Some(raw), None) => Some(raw.to_string()),
                    _ => None,
                };

                let store = self
                    .audit_store
                    .lock()
                    .map_err(|e| RegentError::ChainRead(e.to_string()))?;

                // `since` is a predicate the store enforces, not a
                // post-filter over the most recent N. The previous shape
                // ("fetch limit*20 and narrow") could not reach yesterday on
                // a chain writing 19k rows a day, and reported the miss as
                // "0 found, not truncated". See `AuditStore::search_chain`.
                //
                // A search must not find its own footprints: every
                // `regent:intent:execute` receipt carries the params that
                // were sent, so a keyword search for X matches every past
                // search for X. Those are excluded unless the family itself
                // is what was asked for. Fetch a margin to keep the page
                // full after exclusion; truncation is judged on the fetch.
                let footprint_family = "regent:intent:execute";
                let asked_for_footprints = filter.is_some_and(|f| {
                    footprint_family.starts_with(f) || f.starts_with(footprint_family)
                });
                let fetch = if asked_for_footprints {
                    limit
                } else {
                    limit + FOOTPRINT_MARGIN
                };
                // Archive-aware on purpose (Task #33: live-only hid
                // post-compaction receipts from the operator). The archive
                // has no index, so this can run for seconds — off the
                // async worker, or it starves the runtime driver.
                let fetched =
                    tokio::task::block_in_place(|| store.search_chain(filter, since, fetch))
                        .map_err(|e| RegentError::ChainRead(e.to_string()))?;
                let fetched_len = fetched.len();
                let entries: Vec<_> = fetched
                    .into_iter()
                    .filter(|e| {
                        asked_for_footprints
                            || !matches!(&e.action,
                                AuditAction::SystemEvent { event }
                                    if zp_core::EventFacts::parse(event).family == footprint_family)
                    })
                    .take(limit)
                    .collect();

                let summaries: Vec<_> = entries
                    .iter()
                    .map(|e| {
                        // The event string, not the Debug form of the enum.
                        // `SystemEvent { event: "…" }` made the model parse
                        // Rust syntax to find the receipt.
                        let event = match &e.action {
                            AuditAction::SystemEvent { event } => event.clone(),
                            other => format!("{:?}", other),
                        };
                        serde_json::json!({
                            "id": e.id.0,
                            "event": event,
                            "actor": format!("{:?}", e.actor),
                            // In the operator's zone, with offset, so the
                            // model's day boundaries are the operator's —
                            // the same zone NOW and `since` use.
                            "timestamp": e.timestamp.with_timezone(&chrono::Local).to_rfc3339(),
                        })
                    })
                    .collect();
                // The span actually returned, so the model can see whether
                // its page reached the bound it asked for.
                let newest = entries
                    .first()
                    .map(|e| e.timestamp.with_timezone(&chrono::Local).to_rfc3339());
                let oldest = entries
                    .last()
                    .map(|e| e.timestamp.with_timezone(&chrono::Local).to_rfc3339());
                // The substrate's own tally. A 1.7B router copies well and
                // computes badly, and the 8B reasoner is not much better at
                // arithmetic over twenty entries: task #3 (2026-09-13) needed
                // "best pass rate and lowest latency per model" read off
                // twenty-two `regent:model_evaluated:*` receipts. Per family,
                // count and each numeric attr's min / max / latest, as the
                // original strings — numbers to copy, not to derive.
                let by_family = family_tally(entries.iter().filter_map(|e| match &e.action {
                    AuditAction::SystemEvent { event } => Some(event.as_str()),
                    _ => None,
                }));
                Ok(serde_json::json!({
                    "entries": summaries,
                    "count": summaries.len(),
                    "by_family": by_family,
                    // Say what the window was, so "count" is not mistaken for
                    // "all". The model cannot tell a page from a total unless
                    // told. With `since` enforced in SQL, a full page means
                    // "more may exist in range"; a short page means "this is
                    // everything in range" — and that claim is now true.
                    "since": since.map(|s| s.with_timezone(&chrono::Local).to_rfc3339()),
                    "since_unparsed": since_unparsed,
                    "filter": filter,
                    "filter_ignored": filter_ignored,
                    "limit": limit,
                    "newest_returned": newest,
                    "oldest_returned": oldest,
                    "may_be_truncated": fetched_len >= fetch,
                    "format": "event is `<family> key=value …`; filter by family prefix",
                }))
            }

            "governance_posture" => {
                let store = self
                    .audit_store
                    .lock()
                    .map_err(|e| RegentError::ChainRead(e.to_string()))?;
                let count = store
                    .entry_count()
                    .map_err(|e| RegentError::ChainRead(e.to_string()))?;
                Ok(serde_json::json!({
                    "chain_length": count,
                    "gate_active": true,
                }))
            }

            "model_evaluate" => {
                zp_regent::evaluation::dispatch_model_evaluate(
                    &self.inference,
                    params,
                    &self.operator_name,
                    &self.genesis_prefix,
                )
                .await
            }

            "system_status" => {
                zp_regent::awareness::dispatch_system_status(&self.system_monitor).await
            }

            "batch_sign" => {
                // Remediation tool: retroactively sign unsigned entries.
                // This is the Regent's immune response to Sentinel findings
                // about unsigned entries on the chain.
                let mut store = self
                    .audit_store
                    .lock()
                    .map_err(|e| RegentError::ChainRead(e.to_string()))?;
                let unsigned_before = store
                    .unsigned_entry_count()
                    .map_err(|e| RegentError::ChainRead(e.to_string()))?;
                if unsigned_before == 0 {
                    return Ok(serde_json::json!({
                        "signed": 0,
                        "message": "No unsigned entries found — chain is fully signed."
                    }));
                }
                let signed = store
                    .backfill_signatures()
                    .map_err(|e| RegentError::Execution(format!("batch_sign failed: {}", e)))?;
                // Release the store lock before emitting the remediation receipt,
                // which acquires its own lock.
                drop(store);
                info!(signed, "regent: batch_sign remediation completed");

                // Emit structured remediation receipt — the chain's memory of
                // this autonomous action. Future cycles query these for precedent.
                self.emit_remediation_receipt("batch_sign", "unsigned_entries", signed, "signed");

                Ok(serde_json::json!({
                    "signed": signed,
                    "message": format!("Signed {} previously unsigned entries.", signed)
                }))
            }

            "chain_compact" => {
                // Maintenance tool: archive old chain entries to keep the
                // active chain fast. Retains the most recent entries.
                let retain = params
                    .get("retain")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(10_000) as usize;
                let mut store = self
                    .audit_store
                    .lock()
                    .map_err(|e| RegentError::ChainRead(e.to_string()))?;
                let total = store
                    .entry_count()
                    .map_err(|e| RegentError::ChainRead(e.to_string()))?;
                if total <= retain {
                    return Ok(serde_json::json!({
                        "archived": 0,
                        "retained": total,
                        "message": format!("Chain has {} entries — below retain threshold of {}.", total, retain)
                    }));
                }
                let archived = store
                    .compact_chain(retain)
                    .map_err(|e| RegentError::Execution(format!("chain_compact failed: {}", e)))?;
                drop(store);
                info!(
                    archived,
                    retain, "regent: chain_compact maintenance completed"
                );

                self.emit_remediation_receipt(
                    "chain_compact",
                    "chain_growth",
                    archived as u64,
                    "archived",
                );

                Ok(serde_json::json!({
                    "archived": archived,
                    "retained": retain,
                    "message": format!("Archived {} entries, retained {}.", archived, retain)
                }))
            }

            "browser_use" => {
                // Domain-restricted browser automation via browser-harness CLI.
                // (host, required path prefix). Matching is host-anchored:
                // the URL's parsed host must equal the entry or be a
                // subdomain of it, and the path must start with the prefix.
                //
                // Previously this was a substring test against the whole
                // URL, which `https://evil.example/?x=example.org`
                // and `https://example.org.attacker.net/` both passed.
                //
                // Loopback is always reachable. Everything else is what the
                // operator declared under `[deployment] browser_allow`; the
                // binary carries no sites of its own.
                let mut allowed: Vec<(&str, &str)> = vec![("localhost", "/"), ("127.0.0.1", "/")];
                allowed.extend(
                    self.browser_allow
                        .iter()
                        .map(|(host, prefix)| (host.as_str(), prefix.as_str())),
                );
                #[cfg(test)]
                allowed.push(("example.com", "/"));
                let allowed_domains: &[(&str, &str)] = &allowed;

                /// Run one `browser-harness` invocation to completion.
                ///
                /// Extracted so the `js` action can pre-flight `page_info()`
                /// through the same path before its expression is allowed to
                /// run — the domain gate has to be enforced substrate-side,
                /// not by the generated Python.
                async fn run_harness(
                    host: &Arc<dyn zp_host::HostContext>,
                    py_code: &str,
                ) -> std::io::Result<std::process::Output> {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};

                    // Longer than `browser-harness` takes to fail on its own,
                    // which is the whole point.
                    //
                    // Measured 2026-08-04: with no debuggable browser
                    // reachable, the harness spends ~61s trying to bring up
                    // its daemon and then exits with a precise diagnosis —
                    // `DevToolsActivePort not found`, naming every profile
                    // directory it searched and the setting to enable. At 15s,
                    // and then at 60s, this timeout killed it just before it
                    // could say any of that, and the operator got "timed out"
                    // instead. A supervisor that cuts its child off
                    // mid-sentence turns every diagnosable failure into an
                    // undiagnosable one.
                    //
                    // So the ceiling sits above the harness's own, and the
                    // harness's own stderr is what reaches the operator.
                    // Configurable because the right number is a property of
                    // the operator's machine, not of this substrate.
                    let secs = std::env::var("ZP_BROWSER_TIMEOUT_SECS")
                        .ok()
                        .and_then(|v| v.parse::<u64>().ok())
                        .unwrap_or(90);

                    // R1 (BROKER-SEAM-REMEDIATION §4.4): the spawn goes
                    // through the host boundary. This is the Regent driving
                    // a real browser with a script it wrote; the dispatch-
                    // level seal records that the tool was *called*, and this
                    // is what records that a process was *started*. Under
                    // `ZP_BROKER_REQUIRED=1` the child lives in `zp-hostd`.
                    //
                    // The previous form used `kill_on_drop`; `HostChild` has
                    // no drop-kill, so the timeout arm kills explicitly.
                    let cwd = zp_core::paths::home()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_else(|_| ".".to_string());
                    let req = zp_host::SpawnRequest::new(
                        "browser-harness",
                        Vec::<String>::new(),
                        cwd,
                        "regent",
                        "exec/browser-harness",
                    )
                    .with_stdin_piped();
                    let spawned = host.spawn_process(req).await.map_err(|e| match e {
                        zp_host::HostError::Io(io) => io,
                        other => std::io::Error::other(other.to_string()),
                    })?;
                    let mut child = spawned.child;

                    {
                        let mut stdin = child.stdin.take().ok_or_else(|| {
                            std::io::Error::other("browser-harness stdin was not piped")
                        })?;
                        stdin.write_all(py_code.as_bytes()).await?;
                        // EOF — without it browser-harness waits for more input.
                        stdin.shutdown().await?;
                    }

                    let mut stdout = child.stdout.take();
                    let mut stderr = child.stderr.take();
                    let collect = async {
                        let mut out = Vec::new();
                        let mut err = Vec::new();
                        if let Some(ref mut r) = stdout {
                            r.read_to_end(&mut out).await?;
                        }
                        if let Some(ref mut r) = stderr {
                            r.read_to_end(&mut err).await?;
                        }
                        let status = child.wait().await?;
                        Ok::<_, std::io::Error>((status, out, err))
                    };

                    let started = std::time::Instant::now();
                    match tokio::time::timeout(std::time::Duration::from_secs(secs), collect).await
                    {
                        Ok(Ok((status, stdout, stderr))) => {
                            debug!(
                                elapsed_ms = started.elapsed().as_millis() as u64,
                                "browser-harness completed"
                            );
                            // `std::process::Output` wants a std `ExitStatus`;
                            // rebuild one from the host's code/signal (Unix).
                            use std::os::unix::process::ExitStatusExt;
                            let raw = match (status.code(), status.signal()) {
                                (Some(c), _) => (c & 0xff) << 8,
                                (None, Some(sig)) => sig & 0x7f,
                                (None, None) => 0,
                            };
                            Ok(std::process::Output {
                                status: std::process::ExitStatus::from_raw(raw),
                                stdout,
                                stderr,
                            })
                        }
                        Ok(Err(e)) => Err(e),
                        Err(_) => {
                            // Timeout: the `collect` future was dropped, but
                            // `child` was moved into it, so kill through a
                            // fresh handle is not possible here — the broker
                            // side reaps on connection close, and the local
                            // side's Child is dropped with the future. Report
                            // as before.
                            Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                format!(
                                    "browser-harness did not finish within {secs}s. \
                                     Raise ZP_BROWSER_TIMEOUT_SECS if this machine \
                                     needs longer to start a browser."
                                ),
                            ))
                        }
                    }
                }

                /// Encode a parameter as a Python string literal.
                ///
                /// JSON string syntax is a subset of Python's, so a
                /// `serde_json` encoding is a safe literal: quotes,
                /// backslashes, newlines and control characters are all
                /// escaped. The previous single-quote-only escape let a
                /// raw newline in `url`, `expression` or `selector` break
                /// out of the literal and execute as Python in the
                /// browser-harness process.
                fn py_str(s: &str) -> String {
                    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
                }

                /// Host-anchored allowlist check. Returns false on any URL
                /// that fails to parse, on non-http(s) schemes, and on any
                /// host that is not an exact match or a dot-boundary
                /// subdomain of an allowlisted host.
                fn domain_allowed(raw: &str, allow: &[(&str, &str)]) -> bool {
                    let parsed = match reqwest::Url::parse(raw) {
                        Ok(u) => u,
                        Err(_) => return false,
                    };
                    if !matches!(parsed.scheme(), "http" | "https") {
                        return false;
                    }
                    let host = match parsed.host_str() {
                        Some(h) => h.to_ascii_lowercase(),
                        None => return false,
                    };
                    let path = parsed.path();
                    allow.iter().any(|(d, prefix)| {
                        let d = d.to_ascii_lowercase();
                        let host_ok = host == d || host.ends_with(&format!(".{}", d));
                        host_ok && path.starts_with(prefix)
                    })
                }

                // Recover action + URL from params. Small models often emit
                // {"intent":"execute","tool":"browser_use"} with no params
                // even when the operator said "navigate to X". Default to
                // goto_url when a URL is present, page_info otherwise.
                let raw_action = params.get("action").and_then(|v| v.as_str()).unwrap_or("");
                let raw_url = params.get("url").and_then(|v| v.as_str()).unwrap_or("");

                // If model didn't provide action but we have a URL, infer goto_url.
                // If neither, try to extract a URL from the operator's original
                // request stored in the recent chain context.
                let (action, url) = if !raw_action.is_empty() {
                    (raw_action.to_string(), raw_url.to_string())
                } else if !raw_url.is_empty() {
                    ("goto_url".to_string(), raw_url.to_string())
                } else {
                    // Last resort: scan allowed domains — if the operator likely
                    // named one, use it. This handles the common case where the
                    // model emits bare {"tool":"browser_use"} for "navigate to
                    // example.org".
                    // For now, default to page_info (safe, no URL needed).
                    ("page_info".to_string(), String::new())
                };

                // Domain gate: if action involves a URL, validate it.
                if !url.is_empty() && !domain_allowed(&url, allowed_domains) {
                    return Ok(serde_json::json!({
                        "error": "domain_blocked",
                        "message": format!("URL '{}' is not in allowed_domains", url),
                        "allowed": allowed_domains
                            .iter()
                            .map(|(d, p)| format!("{}{}", d, p))
                            .collect::<Vec<_>>(),
                    }));
                }
                // Egress gate: the navigation is an outbound fetch like any
                // other — policy-checked and receipted with its destination.
                if !url.is_empty() {
                    if let Err(reason) = self.gate_browser_navigation(&url)? {
                        return Ok(serde_json::json!({
                            "error": "egress_denied",
                            "message": reason,
                        }));
                    }
                }

                // Build the Python snippet for browser-harness.
                // Always start with ensure_real_tab() to avoid hung-tab
                // timeouts (a tab with stalled JS blocks Runtime.evaluate).
                let py_code = match action.as_str() {
                    "goto_url" => {
                        if url.is_empty() {
                            return Ok(serde_json::json!({
                                "error": "missing_url",
                                "message": "goto_url requires a 'url' parameter",
                            }));
                        }
                        format!(
                            "ensure_real_tab()\ncdp(\"Page.bringToFront\")\ngoto_url({})\nwait(2)\ninfo = page_info()\nimport json; print(json.dumps(info))",
                            py_str(&url)
                        )
                    }
                    "page_info" => {
                        "ensure_real_tab()\ncdp(\"Page.bringToFront\")\ninfo = page_info()\nimport json; print(json.dumps(info))".to_string()
                    }
                    "js" => {
                        // Pre-flight: `js` carries no URL of its own, so the
                        // domain gate above never sees it. Read the focused
                        // tab's URL first and hold the expression to the same
                        // host-anchored allowlist every other action obeys.
                        let probe = run_harness(
                            &self.host,
                            "ensure_real_tab()\ncdp(\"Page.bringToFront\")\ninfo = page_info()\nimport json; print(json.dumps(info))",
                        )
                        .await;
                        let current_url = match probe {
                            Ok(out) if out.status.success() => {
                                let stdout = String::from_utf8_lossy(&out.stdout);
                                serde_json::from_str::<serde_json::Value>(stdout.trim())
                                    .ok()
                                    .and_then(|v| {
                                        v.get("url").and_then(|u| u.as_str()).map(String::from)
                                    })
                            }
                            _ => None,
                        };
                        // Fail closed: an unreadable tab is not an allowed tab.
                        let Some(current_url) = current_url else {
                            return Ok(serde_json::json!({
                                "error": "tab_url_unavailable",
                                "message": "Could not read the focused tab's URL; js refused.",
                            }));
                        };
                        if !domain_allowed(&current_url, allowed_domains) {
                            return Ok(serde_json::json!({
                                "error": "domain_blocked",
                                "message": format!(
                                    "Focused tab '{}' is not in allowed_domains; js refused.",
                                    current_url
                                ),
                                "allowed": allowed_domains
                                    .iter()
                                    .map(|(d, p)| format!("{}{}", d, p))
                                    .collect::<Vec<_>>(),
                            }));
                        }
                        if let Err(reason) = self.gate_browser_navigation(&current_url)? {
                            return Ok(serde_json::json!({
                                "error": "egress_denied",
                                "message": reason,
                            }));
                        }
                        let expr = params.get("expression").and_then(|v| v.as_str()).unwrap_or("null");
                        format!(
                            "ensure_real_tab()\ncdp(\"Page.bringToFront\")\nresult = js({})\nprint(result)",
                            py_str(expr)
                        )
                    }
                    "list_tabs" => {
                        "tabs = list_tabs()\nimport json; print(json.dumps([{{'url': t.get('url',''), 'title': t.get('title','')}} for t in tabs[:20]]))".to_string()
                    }
                    "wait_for_element" => {
                        let sel = params.get("selector").and_then(|v| v.as_str()).unwrap_or("body");
                        format!(
                            "ensure_real_tab()\ncdp(\"Page.bringToFront\")\nwait_for_element({})\nprint('found')",
                            py_str(sel)
                        )
                    }
                    _ => {
                        return Ok(serde_json::json!({
                            "error": "unknown_action",
                            "message": format!("browser_use action '{}' not recognized", action),
                            "supported": ["goto_url", "page_info", "js", "list_tabs", "wait_for_element"],
                        }));
                    }
                };

                let output = run_harness(&self.host, &py_code).await;

                match output {
                    Ok(out) => {
                        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                        if out.status.success() {
                            // Try to parse as JSON; if not, return as string.
                            let result = serde_json::from_str::<serde_json::Value>(&stdout)
                                .unwrap_or_else(|_| serde_json::json!({"output": stdout}));
                            Ok(result)
                        } else {
                            // Name the remedy, don't just relay the traceback.
                            //
                            // The harness's stderr for the common failure is a
                            // Python traceback ending in `DevToolsActivePort
                            // not found in [...]` with twenty-five profile
                            // paths inline. Passed verbatim into the model's
                            // context it crowds out everything else and gets
                            // narrated as a story about directories — the
                            // operator hears that something failed and not
                            // what to do about it.
                            //
                            // Exactly one browser_use failure has a remedy the
                            // operator can act on in ten seconds, so that one
                            // gets said plainly and the traceback is kept,
                            // truncated, underneath it.
                            //
                            // Truncated through `text::preview` rather than a
                            // byte slice: this stderr is Python output and
                            // carries typographic quotes — "Can't get
                            // application" arrived with a multi-byte
                            // apostrophe on 2026-08-04, which is precisely
                            // the shape that panicked the evaluation sweep 54
                            // times before `preview` existed.
                            let remedy = if stderr.contains("DevToolsActivePort not found")
                                || stderr.contains("remote-debugging")
                            {
                                Some(
                                    "No debuggable browser is reachable. In your browser, \
                                     open chrome://inspect/#remote-debugging, enable \
                                     \"Allow remote debugging for this browser instance\", \
                                     and accept the prompt. Alternatively set BU_CDP_WS to \
                                     a remote browser's websocket URL.",
                                )
                            } else {
                                None
                            };
                            Ok(serde_json::json!({
                                "error": "browser_harness_failed",
                                "remedy": remedy,
                                "stderr": zp_regent::text::preview(&stderr, 600),
                                "exit_code": out.status.code(),
                            }))
                        }
                    }
                    Err(e) => Err(RegentError::Execution(format!(
                        "browser-harness spawn failed: {}",
                        e
                    ))),
                }
            }

            "memory_list" => {
                // Query the memory promotion engine — stage filter, stats, review-due.
                let stage_filter = params.get("stage").and_then(|v| v.as_str());

                let engine = self
                    .promotion_engine
                    .lock()
                    .map_err(|e| RegentError::ChainRead(format!("promotion engine lock: {}", e)))?;

                let all = engine.all_memories();
                let filtered: Vec<_> = if let Some(stage_str) = stage_filter {
                    all.iter()
                        .filter(|m| m.stage.to_string() == stage_str)
                        .collect()
                } else {
                    all.iter().collect()
                };

                let now = chrono::Utc::now();
                let mut by_stage: std::collections::HashMap<String, usize> =
                    std::collections::HashMap::new();
                let mut expired = 0usize;
                let mut review_due = 0usize;
                for m in &all {
                    *by_stage.entry(m.stage.to_string()).or_default() += 1;
                    if m.expires_at.is_some_and(|e| e <= now) {
                        expired += 1;
                    }
                    if m.review_due_at.is_some_and(|r| r <= now) {
                        review_due += 1;
                    }
                }

                let entries: Vec<_> = filtered
                    .iter()
                    .take(50) // cap output for cognitive context budget
                    .map(|m| {
                        serde_json::json!({
                            "id": m.id,
                            "stage": m.stage.to_string(),
                            "category": m.category,
                            "confidence": m.confidence,
                            "reinforcement_count": m.reinforcement_count,
                            "content_preview": &m.content[..m.content.len().min(120)],
                            "created_at": m.created_at.to_rfc3339(),
                            "expires_at": m.expires_at.map(|t| t.to_rfc3339()),
                            "review_due_at": m.review_due_at.map(|t| t.to_rfc3339()),
                        })
                    })
                    .collect();

                Ok(serde_json::json!({
                    "total": all.len(),
                    "shown": entries.len(),
                    "by_stage": by_stage,
                    "expired": expired,
                    "review_due": review_due,
                    "memories": entries,
                }))
            }

            "memory_review" => {
                // Act on RequiresReview promotions.
                // action: "approve" | "deny" | "list_pending"
                let action = params
                    .get("action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("list_pending");

                match action {
                    "list_pending" => {
                        let rq = self.review_queue.as_ref().ok_or_else(|| {
                            RegentError::Execution("review queue not initialized".to_string())
                        })?;
                        let queue = rq.lock().map_err(|e| {
                            RegentError::Execution(format!("review queue lock: {}", e))
                        })?;
                        let pending = queue.pending_reviews();
                        let items: Vec<_> = pending
                            .iter()
                            .map(|p| {
                                serde_json::json!({
                                    "review_id": p.id,
                                    "memory_id": p.memory_id,
                                    "current_stage": p.current_stage.to_string(),
                                    "target_stage": p.target_stage.to_string(),
                                    "evidence": p.evidence,
                                    "requestor": p.requestor,
                                    "requested_at": p.requested_at.to_rfc3339(),
                                })
                            })
                            .collect();
                        Ok(serde_json::json!({
                            "pending_count": items.len(),
                            "reviews": items,
                        }))
                    }
                    "approve" | "deny" => {
                        let review_id = params
                            .get("review_id")
                            .and_then(|v| v.as_str())
                            .ok_or_else(|| {
                                RegentError::Rejected(
                                    "review_id required for approve/deny".to_string(),
                                )
                            })?;
                        let reason = params
                            .get("reason")
                            .and_then(|v| v.as_str())
                            .unwrap_or("Regent review decision");

                        let rq = self.review_queue.as_ref().ok_or_else(|| {
                            RegentError::Execution("review queue not initialized".to_string())
                        })?;

                        // Look up the pending review to check target stage.
                        // The Regent can review Remembered; IdentityBearing requires operator.
                        {
                            let queue = rq.lock().map_err(|e| {
                                RegentError::Execution(format!("review queue lock: {}", e))
                            })?;
                            let pending = queue.pending_reviews();
                            if let Some(p) = pending.iter().find(|p| p.id == review_id) {
                                if p.target_stage == zp_memory::MemoryStage::IdentityBearing {
                                    return Ok(serde_json::json!({
                                        "error": "operator_required",
                                        "message": "IdentityBearing promotion requires operator review, not Regent.",
                                        "review_id": review_id,
                                        "memory_id": p.memory_id,
                                    }));
                                }
                            }
                        }

                        let decision = if action == "approve" {
                            zp_memory::ReviewDecision::Approve {
                                reviewer: "regent".to_string(),
                                comment: Some(reason.to_string()),
                            }
                        } else {
                            zp_memory::ReviewDecision::Reject {
                                reason: reason.to_string(),
                                action: zp_memory::ReviewAction::KeepAtCurrentStage,
                                reviewer: "regent".to_string(),
                            }
                        };

                        let mut queue = rq.lock().map_err(|e| {
                            RegentError::Execution(format!("review queue lock: {}", e))
                        })?;
                        let outcome = queue.process_decision(review_id, decision);

                        // If approved, execute the promotion from the returned request.
                        if let zp_memory::ReviewOutcome::Approved {
                            ref promotion_request,
                        } = outcome
                        {
                            let mut engine = self.promotion_engine.lock().map_err(|e| {
                                RegentError::ChainRead(format!("promotion engine lock: {}", e))
                            })?;
                            let promote_result = engine.promote(promotion_request);
                            drop(engine);

                            self.emit_receipt(
                                "regent:memory:review_approve",
                                Some(&format!(
                                    "memory_id={}, target={}",
                                    promotion_request.memory_id, promotion_request.target_stage
                                )),
                            );

                            return Ok(serde_json::json!({
                                "action": "approved",
                                "review_id": review_id,
                                "memory_id": promotion_request.memory_id,
                                "target_stage": promotion_request.target_stage.to_string(),
                                "promotion_result": format!("{:?}", promote_result),
                            }));
                        }

                        self.emit_receipt(
                            &format!("regent:memory:review_{}", action),
                            Some(&format!("review_id={}", review_id)),
                        );

                        Ok(serde_json::json!({
                            "action": action,
                            "review_id": review_id,
                            "outcome": format!("{:?}", outcome),
                        }))
                    }
                    _ => Err(RegentError::Rejected(format!(
                        "memory_review: unknown action '{}' — use list_pending, approve, or deny",
                        action
                    ))),
                }
            }

            "self_configure" => {
                // Self-modification tool: the Regent changes her own inference config.
                // API keys go to vault — never in cognitive context or chain receipts.
                let new_endpoint = params
                    .get("endpoint")
                    .and_then(|v| v.as_str())
                    .map(String::from);
                let new_api_key = params.get("api_key").and_then(|v| v.as_str());
                let new_reasoning = params
                    .get("reasoning_model")
                    .or_else(|| params.get("model"))
                    .and_then(|v| v.as_str())
                    .map(String::from);
                let new_routing = params
                    .get("routing_model")
                    .and_then(|v| v.as_str())
                    .map(String::from);
                let force = params
                    .get("force")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);

                if new_endpoint.is_none()
                    && new_api_key.is_none()
                    && new_reasoning.is_none()
                    && new_routing.is_none()
                {
                    // No changes — return current config.
                    let regent_guard = self.regent.lock().await;
                    let cfg = regent_guard.config();
                    let key_source_label = match &cfg.api_key_source {
                        zp_regent::config::ApiKeySource::None => "none",
                        zp_regent::config::ApiKeySource::Vault(_) => "vault",
                        zp_regent::config::ApiKeySource::RawLegacy(_) => "raw_legacy",
                    };
                    let provider = regent_guard.inference().provider();
                    let pin_status = match regent_guard.operator_pin() {
                        Some(pin) => {
                            let status_detail = match &pin.status {
                                zp_regent::PinStatus::Active => serde_json::json!({
                                    "state": "active",
                                }),
                                zp_regent::PinStatus::Evaluating {
                                    candidates,
                                    active_model,
                                } => {
                                    let candidate_list: Vec<serde_json::Value> = candidates
                                        .iter()
                                        .map(|c| {
                                            serde_json::json!({
                                                "model": c.model,
                                                "state": format!("{:?}", c.state),
                                            })
                                        })
                                        .collect();
                                    serde_json::json!({
                                        "state": "evaluating",
                                        "candidates": candidate_list,
                                        "serving": active_model,
                                        "note": "shadow validation in progress — groomed model stays active",
                                    })
                                }
                                zp_regent::PinStatus::Rejected {
                                    candidate_model,
                                    reason,
                                } => serde_json::json!({
                                    "state": "rejected",
                                    "candidate": candidate_model,
                                    "reason": reason,
                                    "hint": "use force=true to override, or pick a different model",
                                }),
                            };
                            serde_json::json!({
                                "active": matches!(pin.status, zp_regent::PinStatus::Active),
                                "reasoning_model": pin.reasoning_model,
                                "routing_model": pin.routing_model,
                                "pinned_at": pin.pinned_at.to_rfc3339(),
                                "lifecycle": status_detail,
                                "hint": "use model='auto' to clear pin and let the router score from dossier corpus",
                            })
                        }
                        None => serde_json::json!({
                            "active": false,
                            "mode": "router scores from dossier corpus",
                        }),
                    };
                    return Ok(serde_json::json!({
                        "status": "current_config",
                        "endpoint": cfg.inference_endpoint,
                        "reasoning_model": cfg.reasoning_model,
                        "routing_model": cfg.routing_model,
                        "api_key_source": key_source_label,
                        "operator_pin": pin_status,
                        "provider": provider.name,
                        "auth_strategy": format!("{:?}", provider.auth),
                        "protocol": format!("{:?}", provider.response_format),
                    }));
                }

                // Handle API key: write to vault, never to cognitive context.
                let mut new_key_source: Option<zp_regent::config::ApiKeySource> = None;
                if let Some(raw_key) = new_api_key {
                    let vault_store_path = "system/regent/inference/api_key";
                    if let Some(vmk) = self.vault_master_key() {
                        match zp_trust::CredentialVault::load_or_create(&vmk, &self.vault_path) {
                            Ok(mut vault) => {
                                if let Err(e) = vault.store_tiered(
                                    vault_store_path,
                                    raw_key.as_bytes(),
                                    zp_trust::vault::VaultTier::System,
                                ) {
                                    return Err(RegentError::Execution(format!(
                                        "failed to store API key in vault: {}",
                                        e
                                    )));
                                }
                                if let Err(e) = vault.save(&self.vault_path) {
                                    return Err(RegentError::Execution(format!(
                                        "failed to persist vault: {}",
                                        e
                                    )));
                                }
                                new_key_source = Some(zp_regent::config::ApiKeySource::Vault(
                                    vault_store_path.to_string(),
                                ));
                                info!(
                                    "self_configure: API key stored in vault at {}",
                                    vault_store_path
                                );
                            }
                            Err(e) => {
                                return Err(RegentError::Execution(format!(
                                    "failed to open vault for API key storage: {}",
                                    e
                                )));
                            }
                        }
                    } else {
                        return Err(RegentError::Execution(
                            "vault key not available — cannot store API key securely".to_string(),
                        ));
                    }
                }

                info!(
                    new_endpoint = ?new_endpoint,
                    new_reasoning = ?new_reasoning,
                    new_routing = ?new_routing,
                    has_new_key = new_key_source.is_some(),
                    "regent: self_configure — reconfiguring inference"
                );

                let result = {
                    let mut regent_guard = self.regent.lock().await;
                    regent_guard.reconfigure_inference(
                        new_endpoint,
                        new_reasoning,
                        new_routing,
                        new_key_source.clone(),
                        force,
                    )
                };

                // If key was stored in vault, resolve it into the inference backend.
                if let Some(zp_regent::config::ApiKeySource::Vault(ref path)) = new_key_source {
                    if let Some(vmk) = self.vault_master_key() {
                        if let Ok(vault) =
                            zp_trust::CredentialVault::load_or_create(&vmk, &self.vault_path)
                        {
                            if let Ok(key_bytes) = vault.retrieve(path) {
                                if let Ok(key_str) = std::str::from_utf8(&key_bytes) {
                                    let mut regent_guard = self.regent.lock().await;
                                    regent_guard
                                        .inference_mut()
                                        .set_resolved_key(key_str.to_string());
                                }
                            }
                        }
                    }
                }

                // Emit a config receipt — records key SOURCE, never the key value.
                let key_source_label = match &new_key_source {
                    Some(zp_regent::config::ApiKeySource::Vault(p)) => format!("vault:{}", p),
                    Some(_) => "changed".to_string(),
                    None => "unchanged".to_string(),
                };

                // Receipt type depends on whether we're evaluating or reconfigured.
                // D1 (CONFABULATED-TOOL-DISPATCH-2026-09): a request that
                // changed nothing writes nothing. Before this, a
                // self_configure naming the already-active model emitted a
                // three-receipt shadow ceremony for a no-op.
                let receipt_event = match result["status"].as_str() {
                    Some("no_change") => "",
                    Some("evaluating") => "regent:config:inference:shadow_start",
                    _ => "regent:config:inference",
                };
                // D4: on a shadow start the load-bearing model is the
                // CANDIDATE. `reconfigure_inference` reverts config inside the
                // shadow branch, so `changes.reasoning_model.to` is the model
                // that stays serving — which meant the opening receipt of an
                // election named the model it was replacing. The 2026-09-30
                // election of qwen3.8:27b-mlx recorded
                // `shadow_start | reasoning=qwen3:8b`.
                //
                // `shadow_result` and `shadow_rejected` already say `candidate=`.
                // This makes all three agree.
                let (model_key, model_value) = match result["candidate"].as_str() {
                    Some(c) => ("candidate", c),
                    None => (
                        "reasoning",
                        result["changes"]["reasoning_model"]["to"]
                            .as_str()
                            .unwrap_or("?"),
                    ),
                };
                if !receipt_event.is_empty() {
                    self.emit_receipt(
                        receipt_event,
                        Some(&format!(
                            "{}={} routing={} api_key_source={} via={}",
                            model_key,
                            model_value,
                            result["changes"]["routing_model"]["to"]
                                .as_str()
                                .unwrap_or("?"),
                            key_source_label,
                            if force {
                                "force_cut"
                            } else if result["status"].as_str() == Some("evaluating") {
                                "shadow_evaluation"
                            } else {
                                "direct"
                            },
                        )),
                    );
                }

                // If entering shadow evaluation, spawn the battery as a background task.
                if result["status"].as_str() == Some("evaluating") {
                    self.spawn_shadow_battery();
                }

                Ok(result)
            }

            "substrate_validate" => {
                // Deterministic substrate validation primitive.
                //
                // Walks the chain, checks canonical disciplines (chain integrity,
                // canary, cognitive sandwich, standing corrections, officer
                // heartbeats, receipt inventory), emits a chain-anchored
                // `substrate:validation:regent:<id>` receipt, returns structured
                // findings for Regent to narrate.
                //
                // Separates deterministic structural validation from Regent's
                // narration judgment per SUBSTRATE-SELF-CONSTRUCTION discipline.
                // Regent authorized to invoke per standing correction
                // `regent.authority.substrate_validation`.
                let report = crate::substrate_validate::run_substrate_validation(&self.audit_store);
                Ok(report)
            }

            // ── Phase 1 tools ─────────────────────────────────────────
            // Per docs/REGENT-PHASE-0-1-DESIGN-2026-07.md.
            //
            // Status split (2026-08):
            //   - `chart_generate`, `report_assemble`, `save_to_artifacts`
            //     are wired: they appear in REGENT_TOOLS, the gate
            //     honours them, and these arms dispatch to real
            //     implementations. chart_generate and report_assemble
            //     emit `regent:tool:artifact:*` receipts with a blake3
            //     content hash for anchoring per design doc §1.6.
            //     save_to_artifacts persists bytes to
            //     ~/ZeroPoint/artifacts/<hash>.<ext> and emits an
            //     `artifact:library:candidate` receipt per
            //     ARTIFACT-LIBRARY-2026-05 candidate lifecycle.
            //   - `web_search`, `web_fetch`, `image_generate` remain
            //     scaffold: NOT in REGENT_TOOLS, so the gate blocks any
            //     attempt. These arms are belt-and-suspenders "gate
            //     somehow bypassed" failure mode returning a clear
            //     scaffold error rather than the confusing "unknown
            //     tool" fallback.
            "web_search" => Err(crate::regent_tools::not_yet_implemented("web_search")),
            "web_fetch" => Err(crate::regent_tools::not_yet_implemented("web_fetch")),
            "image_generate" => Err(crate::regent_tools::not_yet_implemented("image_generate")),
            "chart_generate" => self.dispatch_chart_generate(params).await,
            "report_assemble" => self.dispatch_report_assemble(params).await,
            "save_to_artifacts" => self.dispatch_save_to_artifacts(params).await,

            _ => Err(RegentError::Execution(format!("unknown tool: {}", tool))),
        }
    }

    /// Dispatch `chart_generate`: parse params into `ChartSpec`, produce
    /// a deterministic SVG chart, emit an `artifact` receipt carrying
    /// the blake3 hash of the SVG so the chain records the exact bytes
    /// produced. Returns `{ "svg": <string>, "content_hash": <hex>,
    /// "type": <string> }` to Regent.
    ///
    /// Expected params shape (all fields required unless noted):
    /// ```json
    /// {
    ///   "type": "bar" | "line" | "pie",
    ///   "title": "optional title string",
    ///   "labels": ["A", "B", "C"],
    ///   "series": [
    ///     {"name": "series 1", "values": [10.0, 20.0, 15.0]},
    ///     ...
    ///   ]
    /// }
    /// ```
    async fn dispatch_chart_generate(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, RegentError> {
        let spec = parse_chart_spec(params)?;
        let svg = crate::regent_tools::generate_chart_html(&spec)?;
        let hash = blake3::hash(svg.as_bytes()).to_hex().to_string();
        self.emit_receipt(
            "regent:tool:artifact:chart_generate",
            Some(&format!(
                "hash={}, type={}, bytes={}",
                hash,
                spec.chart_type,
                svg.len()
            )),
        );
        Ok(serde_json::json!({
            "svg": svg,
            "content_hash": hash,
            "type": spec.chart_type,
        }))
    }

    /// Dispatch `report_assemble`: parse params into fragments, produce
    /// a deterministic dark-themed HTML report, emit an `artifact`
    /// receipt carrying the blake3 hash of the HTML per design doc §1.6
    /// content-address-anchoring intent. Returns `{ "html": <string>,
    /// "content_hash": <hex>, "fragment_count": <number> }` to Regent.
    ///
    /// Expected params shape:
    /// ```json
    /// {
    ///   "fragments": [
    ///     {
    ///       "heading": "optional",
    ///       "body_html": "<p>content</p>",
    ///       "chart_svg": "<svg>...</svg>"  // optional; usually the
    ///                                       // return of chart_generate
    ///     },
    ///     ...
    ///   ]
    /// }
    /// ```
    async fn dispatch_report_assemble(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, RegentError> {
        let fragments = parse_report_fragments(params)?;
        let html = crate::regent_tools::assemble_report_html(&fragments)?;
        let hash = blake3::hash(html.as_bytes()).to_hex().to_string();
        self.emit_receipt(
            "regent:tool:artifact:report_assemble",
            Some(&format!(
                "hash={}, fragments={}, bytes={}",
                hash,
                fragments.len(),
                html.len()
            )),
        );
        Ok(serde_json::json!({
            "html": html,
            "content_hash": hash,
            "fragment_count": fragments.len(),
        }))
    }

    /// Dispatch `save_to_artifacts`: persist bytes under
    /// `~/ZeroPoint/artifacts/<hash>.<ext>`, emit an
    /// `artifact:library:candidate` receipt per ARTIFACT-LIBRARY-2026-05
    /// candidate lifecycle, return the on-disk path plus hash.
    ///
    /// Expected params shape:
    /// ```json
    /// {
    ///   "name": "competitive-analysis.html",  // used only for extension
    ///                                          // and receipt narration;
    ///                                          // filename is <hash>.<ext>
    ///   "content_base64": "PGh0bWw+..."       // OR "content" for raw text
    /// }
    /// ```
    /// Exactly one of `content_base64` or `content` must be present.
    /// `content_base64` is required for any bytes that are not UTF-8
    /// (images, PDFs); `content` is a convenience for HTML/SVG/text.
    ///
    /// Path safety: `name` must be a bare filename (no `/`, no `..`,
    /// non-empty). The tool rejects anything else — the file always
    /// lands directly under `~/ZeroPoint/artifacts/`, never in a
    /// subdirectory or elsewhere on disk.
    ///
    /// Idempotency: filename is `<blake3-hash>.<ext>`. Writing the
    /// same content twice is a no-op-in-effect; the receipt is emitted
    /// each time so the chain records every call.
    ///
    /// Returns `{ "path": "<abs-path>", "content_hash": "<hex>",
    ///            "bytes": N, "already_existed": true|false }`.
    async fn dispatch_save_to_artifacts(
        &self,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, RegentError> {
        let (name, content) = parse_save_to_artifacts(params)?;
        validate_artifact_name(&name)?;
        let hash = blake3::hash(&content).to_hex().to_string();

        // Resolve destination — canonical ZP data root, no raw home lookup.
        let dir = zp_core::paths::home()
            .map_err(|e| {
                RegentError::Execution(format!(
                    "save_to_artifacts: could not resolve ZeroPoint home: {}",
                    e
                ))
            })?
            .join("artifacts");
        std::fs::create_dir_all(&dir).map_err(|e| {
            RegentError::Execution(format!("save_to_artifacts: mkdir {:?} failed: {}", dir, e))
        })?;

        // Filename is content-addressed. Extension comes from `name`
        // (mime hint); falls back to ".bin" if `name` has none.
        let ext = std::path::Path::new(&name)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("bin");
        let filename = format!("{}.{}", hash, ext);
        let final_path = dir.join(&filename);

        let already_existed = final_path.exists();
        let bytes_len = content.len();

        if !already_existed {
            // Atomic write: tempfile in the same dir (same filesystem)
            // → rename. Avoids partial-write visibility if the process
            // is killed mid-write.
            let tmp_path = dir.join(format!("{}.tmp", filename));
            std::fs::write(&tmp_path, &content).map_err(|e| {
                RegentError::Execution(format!(
                    "save_to_artifacts: write to {:?} failed: {}",
                    tmp_path, e
                ))
            })?;
            std::fs::rename(&tmp_path, &final_path).map_err(|e| {
                // Best-effort cleanup of the tempfile on rename failure.
                let _ = std::fs::remove_file(&tmp_path);
                RegentError::Execution(format!(
                    "save_to_artifacts: rename {:?} -> {:?} failed: {}",
                    tmp_path, final_path, e
                ))
            })?;
        }

        // Chain-anchor the candidate. Receipt name follows
        // ARTIFACT-LIBRARY-2026-05 candidate lifecycle. The summary
        // carries hash + filename + bytes + suggested-name so an
        // operator reading the chain can locate the file and know what
        // Regent claimed it was.
        self.emit_receipt(
            "artifact:library:candidate",
            Some(&format!(
                "hash={}, filename={}, bytes={}, name={}, already_existed={}",
                hash, filename, bytes_len, name, already_existed
            )),
        );

        Ok(serde_json::json!({
            "path": final_path.to_string_lossy(),
            "content_hash": hash,
            "bytes": bytes_len,
            "already_existed": already_existed,
        }))
    }
}

// ── Phase 1 tool parameter parsers ──────────────────────────────────────────
//
// serde_json → typed spec. Kept in this file so `regent_tools.rs` stays a
// pure-function module with no JSON-parsing surface. Rejects malformed input
// with `RegentError::Execution` carrying a message that names the missing
// or wrong-shaped field, so Regent gets a diagnostic it can act on rather
// than a bare "expected string" error.

fn parse_chart_spec(
    params: &serde_json::Value,
) -> Result<crate::regent_tools::ChartSpec, RegentError> {
    let chart_type = params
        .get("type")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            RegentError::Rejected(
                "chart_generate: missing required 'type' string (bar|line|pie)".to_string(),
            )
        })?
        .to_string();
    let title = params
        .get("title")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let labels = params
        .get("labels")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            RegentError::Rejected("chart_generate: missing required 'labels' array".to_string())
        })?
        .iter()
        .map(|v| v.as_str().unwrap_or("").to_string())
        .collect::<Vec<_>>();
    let series_raw = params
        .get("series")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            RegentError::Rejected(
                "chart_generate: missing required 'series' array (\
                 [{\"name\":..., \"values\":[...]}])"
                    .to_string(),
            )
        })?;
    let mut series = Vec::with_capacity(series_raw.len());
    for (i, entry) in series_raw.iter().enumerate() {
        let name = entry
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                RegentError::Rejected(format!("chart_generate: series[{}] missing 'name'", i))
            })?
            .to_string();
        let values = entry
            .get("values")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                RegentError::Rejected(format!(
                    "chart_generate: series[{}] missing 'values' array",
                    i
                ))
            })?
            .iter()
            .map(|v| v.as_f64().unwrap_or(0.0))
            .collect::<Vec<_>>();
        series.push(crate::regent_tools::ChartSeries { name, values });
    }
    Ok(crate::regent_tools::ChartSpec {
        chart_type,
        title,
        labels,
        series,
    })
}

/// Parse `save_to_artifacts` params. Returns (name, content_bytes).
///
/// Accepts either `content_base64` (required for non-UTF-8 bytes) or
/// `content` (convenience for HTML/SVG/text). If both are present,
/// `content_base64` wins with a diagnostic — a Regent that provides
/// both is likely confused about which to send, and picking the more
/// general form (bytes) is the safer default.
fn parse_save_to_artifacts(params: &serde_json::Value) -> Result<(String, Vec<u8>), RegentError> {
    let name = params
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            RegentError::Rejected(
                "save_to_artifacts: missing required 'name' string \
                 (used for extension + receipt narration; filename is <hash>.<ext>)"
                    .to_string(),
            )
        })?
        .to_string();

    if let Some(b64) = params.get("content_base64").and_then(|v| v.as_str()) {
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| {
                RegentError::Rejected(format!(
                    "save_to_artifacts: 'content_base64' failed to decode: {}",
                    e
                ))
            })?;
        return Ok((name, bytes));
    }

    if let Some(text) = params.get("content").and_then(|v| v.as_str()) {
        return Ok((name, text.as_bytes().to_vec()));
    }

    Err(RegentError::Rejected(
        "save_to_artifacts: missing content — provide either \
         'content_base64' (any bytes, base64-encoded) or 'content' \
         (UTF-8 text like HTML/SVG)"
            .to_string(),
    ))
}

/// Reject anything other than a bare filename. Guards against path
/// traversal and against wandering out of the artifact directory. The
/// content-addressed filename is derived downstream; `name` contributes
/// only extension + receipt narration.
fn validate_artifact_name(name: &str) -> Result<(), RegentError> {
    if name.is_empty() {
        return Err(RegentError::Rejected(
            "save_to_artifacts: 'name' must not be empty".to_string(),
        ));
    }
    if name.contains('/') || name.contains('\\') {
        return Err(RegentError::Rejected(format!(
            "save_to_artifacts: 'name' must be a bare filename (no path \
             separators); got {:?}",
            name
        )));
    }
    if name == "." || name == ".." || name.starts_with('/') {
        return Err(RegentError::Rejected(format!(
            "save_to_artifacts: 'name' must be a bare filename; got {:?}",
            name
        )));
    }
    // Reject NUL byte (would truncate the filename on some platforms).
    if name.contains('\0') {
        return Err(RegentError::Rejected(
            "save_to_artifacts: 'name' contains NUL byte".to_string(),
        ));
    }
    Ok(())
}

fn parse_report_fragments(
    params: &serde_json::Value,
) -> Result<Vec<crate::regent_tools::ReportFragment>, RegentError> {
    let raw = params
        .get("fragments")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            RegentError::Rejected("report_assemble: missing required 'fragments' array".to_string())
        })?;
    let mut out = Vec::with_capacity(raw.len());
    for (i, entry) in raw.iter().enumerate() {
        let heading = entry
            .get("heading")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let body_html = entry
            .get("body_html")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                RegentError::Rejected(format!(
                    "report_assemble: fragments[{}] missing 'body_html' string",
                    i
                ))
            })?
            .to_string();
        let chart_svg = entry
            .get("chart_svg")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        out.push(crate::regent_tools::ReportFragment {
            heading,
            body_html,
            chart_svg,
        });
    }
    Ok(out)
}

#[async_trait::async_trait]
impl IntentExecutor for ServerIntentExecutor {
    async fn execute(&self, intent: &Intent) -> Result<IntentOutcome, RegentError> {
        match intent {
            Intent::Respond {
                content,
                target_surface,
            } => {
                let surface = target_surface.as_deref().unwrap_or("default");
                debug!(
                    surface,
                    content_len = content.len(),
                    "regent: delivering response"
                );
                self.emit_receipt(
                    "regent:intent:respond",
                    Some(&format!("surface={}, len={}", surface, content.len())),
                );

                // Broadcast the response to SSE listeners for cockpit delivery.
                let _ = self.event_tx.send(crate::events::EventStreamItem {
                    category: "regent".to_string(),
                    event_type: "regent:response".to_string(),
                    summary: Some(format!(
                        "Regent response ({} chars) via {}",
                        content.len(),
                        surface
                    )),
                    entry_hash: None,
                    timestamp: chrono::Utc::now().to_rfc3339(),
                });

                Ok(IntentOutcome::Delivered)
            }

            Intent::Delegate {
                task,
                capability,
                constraints: _,
            } => {
                debug!(
                    task = task.as_str(),
                    capability = capability.as_str(),
                    "regent: delegation intent"
                );
                self.emit_receipt(
                    "regent:intent:delegate",
                    Some(&format!("capability={}, task={}", capability, task)),
                );
                // TODO: sub-agent dispatch. For now, receipt only.
                Ok(IntentOutcome::Observed)
            }

            Intent::Execute { tool, params } => {
                debug!(tool = tool.as_str(), "regent: execute intent");

                // 1. Emit intent receipt — with the parameters. Until
                // 2026-09-10 this said only `tool=chain_query`, so the chain
                // could not show what the Regent asked for; grading task #1
                // ("0 delegation receipts yesterday" against 11 on disk) had
                // to guess whether `since` was ever sent. Bounded, because a
                // `save_to_artifacts` payload is not a receipt.
                let params_json = params.to_string();
                let params_shown = zp_regent::text::preview(&params_json, PARAMS_RECEIPT_BYTES);
                self.emit_receipt(
                    "regent:intent:execute",
                    Some(&format!(
                        "tool={} params={}{}",
                        tool,
                        params_shown,
                        if params_shown.len() < params_json.len() {
                            " params_truncated=true"
                        } else {
                            ""
                        }
                    )),
                );

                // 2. Evaluate gate
                let context = zp_core::policy::PolicyContext {
                    action: ActionType::ToolCall { name: tool.clone() },
                    trust_tier: zp_core::policy::TrustTier::Tier2,
                    channel: zp_core::Channel::Api,
                    conversation_id: regent_conv_id(),
                    skill_ids: vec![],
                    tool_names: vec![tool.clone()],
                    mesh_context: None,
                    origin_model: None,
                };
                let gate_result = self.gate.evaluate(&context, regent_actor());

                // 3. Append the gate decision to the chain — or refuse the call.
                //
                // `HOST-BROKER-2026-08.md` §1: the request is recorded "before
                // the effect occurs", and the boundary "refuses if the chain
                // cannot record it". Until 2026-09-16 this site logged a warning
                // and dispatched anyway, which is §1's definition of failing
                // open — "the effect happens and no verifiable record of it
                // exists". The poisoned-lock branch already refused; the
                // rejected-append branch, the likelier fault, did not.
                //
                // `zp_host::system::SystemHostContext::seal_or_refuse` has held
                // this discipline for the canonical host boundary since it was
                // written: "an effect the chain cannot record is an effect this
                // crate will not perform." The Regent's own tool dispatch did
                // not, which left the apex cognitive agent with a weaker
                // guarantee than the crate it delegates to — the inversion
                // `HOST-BROKER` §10 Phase 3 names when it sequences zp-regent
                // first.
                //
                // The lock, the append and the two failure branches live in
                // `crate::chain_seal`, which is this crate's single pre-effect
                // chain boundary and carries the refusal test. Open-coding
                // them here is what let this site and `proxy.rs` drift apart
                // in the first place.
                if let Err(e) = chain_seal::seal_or_refuse(
                    &self.audit_store,
                    gate_result.unsealed.clone(),
                    "regent:tool_dispatch",
                ) {
                    return Err(match e {
                        chain_seal::SealFailure::LockPoisoned(msg) => RegentError::ChainRead(msg),
                        chain_seal::SealFailure::AppendRejected(msg) => {
                            RegentError::ReceiptEmission(format!(
                                "gate receipt append failed for {tool}: {msg}"
                            ))
                        }
                    });
                }

                // 4. If blocked, return denial
                if gate_result.is_blocked() {
                    let reason = match &gate_result.decision {
                        PolicyDecision::Block { reason, .. } => reason.clone(),
                        _ => "policy denied".to_string(),
                    };
                    debug!(
                        tool = tool.as_str(),
                        reason = reason.as_str(),
                        "regent: gate denied tool"
                    );
                    return Ok(IntentOutcome::ToolDenied {
                        tool: tool.clone(),
                        reason,
                    });
                }

                // 4.5 Approval-required capabilities.
                //
                // Checked against the chain rather than a flag, because the
                // chain is where the signature lives. A granted, dispatchable,
                // not-yet-enacted approval naming this tool is the authority;
                // nothing else is. The enactment drain emits
                // `regent:approval:enacted` immediately after dispatching,
                // which closes the window.
                if APPROVAL_REQUIRED_TOOLS.contains(&tool.as_str())
                    && !self.is_authorised_call(tool, params)
                {
                    let reason = format!(
                        "{tool} requires an operator signature for the specific call. \
                         Propose it with request_approval, naming the tool and its \
                         parameters, and it will run once signed."
                    );
                    warn!(
                        tool = tool.as_str(),
                        "regent: unsigned dispatch of an approval-required tool refused"
                    );
                    self.emit_receipt(
                        "regent:tool:refused:unsigned",
                        Some(&format!("tool={}", tool)),
                    );
                    return Ok(IntentOutcome::ToolRefusedUnsigned {
                        tool: tool.clone(),
                        reason,
                    });
                }

                // 5. Dispatch tool.
                //
                // The error arm exists because `dispatch_tool(…).await?`
                // returned before any receipt: the gate receipt was on chain,
                // nothing after it was, and the next entry in the namespace
                // was the following cycle's `cognitive:input:composed`. 404 of
                // 2,063 gated dispatches in the 30 days to 2026-09-16 have
                // that shape — §III.19's silence, at the substrate's most
                // active surface (`OUTCOME-RECORDING-2026-09.md` §2).
                //
                // The receipt is emitted before the error propagates, and the
                // error itself is unchanged: this records, it does not handle.
                // Unlike the pre-effect append at step 3, this one cannot
                // refuse anything — the dispatch already happened — so a
                // failed append here degrades to a log line and is caught by
                // the coverage check (D5) rather than by refusal.
                let output = match self.dispatch_tool(tool, params).await {
                    Ok(output) => output,
                    Err(e) => {
                        warn!(
                            tool = tool.as_str(),
                            class = failure_class(&e),
                            "regent: tool dispatch failed: {}",
                            e
                        );
                        self.emit_receipt(
                            &format!("regent:tool:failed:{}", tool),
                            Some(&failure_detail(&e)),
                        );
                        return Err(e);
                    }
                };

                // 6. Emit completion receipt — with the result's shape, not
                // its body. `success=true` alone said the dispatch returned;
                // a reader could not tell an empty page from a full one.
                self.emit_receipt(
                    &format!("regent:tool:completed:{}", tool),
                    Some(&completion_detail(&output)),
                );

                debug!(tool = tool.as_str(), "regent: tool completed");
                Ok(IntentOutcome::ToolCompleted {
                    tool: tool.clone(),
                    output,
                })
            }

            Intent::Remember { key, content } => {
                debug!(key = key.as_str(), "regent: remember intent");

                // This arm used to read `content: _`. It emitted a receipt
                // naming the key and dropped what the Regent was trying to
                // remember on the floor — so the substrate could not record
                // anything it was deliberately told, only what it happened to
                // observe of itself through the receipt pipeline. Asked to
                // remember an operator's preferred name on 2026-07-31, it
                // said it had; nothing was stored, and nothing could be.
                if content.trim().is_empty() {
                    warn!(
                        key = key.as_str(),
                        "regent: remember with empty content — nothing to record"
                    );
                    return Ok(IntentOutcome::Observed);
                }

                // Receipt first, because the memory cites it. A memory entry
                // whose provenance receipt does not exist is an assertion, not
                // a record.
                let receipt_id = {
                    let event = format!("regent:intent:remember key={key}");
                    let entry = UnsealedEntry {
                        actor: regent_actor(),
                        action: AuditAction::SystemEvent { event },
                        conversation_id: regent_conv_id(),
                        policy_decision: PolicyDecision::Allow {
                            conditions: Vec::new(),
                        },
                        policy_module: "regent".to_string(),
                        receipt: None,
                    };
                    let mut store = self
                        .audit_store
                        .lock()
                        .map_err(|e| RegentError::ChainRead(e.to_string()))?;
                    match store.append(entry) {
                        Ok(sealed) => sealed.entry_hash,
                        Err(e) => {
                            warn!("remember receipt emission failed: {}", e);
                            return Ok(IntentOutcome::Observed);
                        }
                    }
                };

                // Through the existing door, not a second one.
                // `register_from_observation` is how every other memory in the
                // substrate comes into being; routing this through it means
                // deliberate memory obeys the same lifecycle, expiry and
                // promotion rules as observed memory, and `memory_list` sees
                // it without knowing it is different.
                //
                // Enters at `Observed`, which carries a 24h expiry. That is
                // the honest stage: the Regent heard something once. Durability
                // is earned the same way authority is — by reinforcement, or by
                // promotion through the review queue to `IdentityBearing`,
                // which takes an operator signature. A thing said once and
                // never again is allowed to fade.
                //
                // Confidence 0.5: stated, unverified, unreinforced. Not 1.0 —
                // the operator saying something makes the *observation*
                // reliable, not the Regent's rendering of it, and this content
                // is the Regent's paraphrase of what it heard.
                const REGENT_STATED_CONFIDENCE: f64 = 0.5;
                let memory_id = {
                    let mut engine = self.promotion_engine.lock().map_err(|e| {
                        RegentError::Execution(format!("promotion engine lock: {e}"))
                    })?;
                    engine.register_from_observation(
                        &receipt_id,
                        content,
                        key,
                        REGENT_STATED_CONFIDENCE,
                        &receipt_id,
                    )
                };

                info!(
                    key = key.as_str(),
                    memory_id = memory_id.as_str(),
                    "regent: recorded a memory at Observed"
                );
                self.emit_receipt(
                    "regent:memory:recorded",
                    Some(&format!(
                        "key={key} memory_id={memory_id} stage=Observed receipt={receipt_id}"
                    )),
                );

                Ok(IntentOutcome::ToolCompleted {
                    tool: "remember".to_string(),
                    output: serde_json::json!({
                        "recorded": true,
                        "memory_id": memory_id,
                        "key": key,
                        "stage": "Observed",
                        "provenance_receipt": receipt_id,
                        "note": "Provisional. Observed-stage memories expire in 24h \
                                 unless reinforced, and become durable only through \
                                 promotion — which reaches IdentityBearing on an \
                                 operator signature.",
                    }),
                })
            }

            Intent::RequestApproval {
                kind,
                proposed_action,
                reason,
                finding,
                failed_limb,
                expected_outcome,
                draft,
                enactment,
            } => {
                // Already waiting on an answer for this exact call?
                //
                // Observed 2026-08-04: four pending proposals carried
                // `browser_use {"action":"goto_url","url":"https://example.org"}`
                // — byte-identical, raised across three days, because asking
                // again always minted a new one. Seven pending in total, most
                // of them the same question.
                //
                // A duplicate authorises nothing new. Granting one creates
                // precedent for that context signature and the rest become
                // redundant while still demanding attention, so the queue
                // grows monotonically with re-asking. The operator's reading
                // of that queue is the scarce resource the whole approval
                // surface runs on.
                //
                // Keyed on the context signature rather than the prose,
                // because the prose is model-authored and varies —
                // "Approve the use of browser_use to navigate to X" and
                // "Open X and tell me what's there" are the same act.
                // A proposal is not a path to consent. Friction #26,
                // 2026-11-30: shown its own pending queue for the first
                // time, the Regent proposed that the operator approve items
                // in it — `96d1…` to approve `36ea…` to approve `e8b1…`. A
                // request whose text or call names a pending request is
                // asking the queue to answer itself; refused here, with the
                // reason on chain, so the next cycle's Tier 1 line can say
                // why rather than let it lapse in silence.
                if let Some(target) =
                    self.nested_consent_target(proposed_action, enactment.as_ref())
                {
                    info!(
                        target = %zp_regent::text::preview(&target, 12),
                        action = proposed_action.as_str(),
                        "regent: proposal names a pending request — refused as nested consent"
                    );
                    self.emit_receipt(
                        zp_regent::approvals::EVENT_PREFIX_REFUSED,
                        Some(&format!("reason=nested_consent target={target}")),
                    );
                    return Ok(IntentOutcome::ApprovalRequested);
                }

                if let Some(existing) = enactment
                    .as_ref()
                    .and_then(|e| self.pending_duplicate_of(e))
                {
                    info!(
                        existing = %zp_regent::text::preview(&existing, 12),
                        action = proposed_action.as_str(),
                        "regent: identical proposal already pending — not queueing another"
                    );
                    self.emit_receipt(
                        "regent:proposal:duplicate",
                        Some(&format!("existing={existing} reason=same_enactment")),
                    );
                    return Ok(IntentOutcome::ApprovalRequested);
                }

                // A mechanism proposal has no enactment to key on, so the
                // check above never applied to it, and its prose is
                // model-authored and never byte-identical. Observed
                // 2026-09-11: eighteen `improvement:proposed` receipts in
                // seven hours, every one "consolidate the duplicate API
                // keys", raised on scheduled wakes while the first still
                // waited for the operator. The rule: while one mechanism
                // proposal is pending, a second is a duplicate. The operator
                // has not answered the first; stacking more asks does not
                // make a capability exist, it makes the queue unreadable,
                // and the queue is the resource the approval surface runs
                // on. A different need waits its turn behind the pending
                // one — a smaller cost than eighteen copies of the same.
                // An action proposal with no enactment is the same shape as a
                // mechanism proposal for dedupe purposes: nothing to key on
                // but prose. Measured 2026-09-12 02:41–03:20 UTC: "Investigate
                // credential drift", "Restart the ollama tool", each
                // `kind:"action" enact:null`, each a new pending request
                // while the operator had answered none of them. The routing
                // rule that produces these carries no call, so they arrive
                // without one by construction; until it does, one at a time.
                if matches!(kind, zp_regent::intent::ProposalKind::Action) && enactment.is_none() {
                    if let Some(existing) = self.pending_unenacted_action_proposal() {
                        info!(
                            existing = %zp_regent::text::preview(&existing, 12),
                            action = proposed_action.as_str(),
                            "regent: an unenacted action proposal is already pending — not queueing another"
                        );
                        self.emit_receipt(
                            "regent:proposal:duplicate",
                            Some(&format!(
                                "existing={existing} reason=unenacted_action_pending"
                            )),
                        );
                        return Ok(IntentOutcome::ApprovalRequested);
                    }
                }
                if matches!(kind, zp_regent::intent::ProposalKind::Mechanism) {
                    if let Some(existing) = self.pending_mechanism_proposal() {
                        info!(
                            existing = %zp_regent::text::preview(&existing, 12),
                            action = proposed_action.as_str(),
                            "regent: a mechanism proposal is already pending — not queueing another"
                        );
                        self.emit_receipt(
                            "regent:proposal:duplicate",
                            Some(&format!("existing={existing} reason=mechanism_pending")),
                        );
                        return Ok(IntentOutcome::ApprovalRequested);
                    }
                }

                info!(
                    action = proposed_action.as_str(),
                    reason = reason.as_str(),
                    kind = ?kind,
                    "regent: proposal"
                );

                // Two terminal states, two receipt families. Per
                // EXECUTION-AUTHORITY-MODEL Phase 7, proposing an action
                // asks for authority and proposing a mechanism asks for a
                // capability; conflating them would put capability
                // requests through a review path built for one-off
                // approvals.
                let detail = format!(
                    "action={} limb={} finding={} outcome={} draft={}",
                    proposed_action,
                    failed_limb.as_deref().unwrap_or("unstated"),
                    finding.as_deref().unwrap_or("unstated"),
                    expected_outcome.as_deref().unwrap_or("unstated"),
                    if draft.is_some() { "yes" } else { "no" },
                );
                match kind {
                    zp_regent::intent::ProposalKind::Action => {
                        self.emit_receipt("regent:proposal:action", Some(&detail));
                    }
                    zp_regent::intent::ProposalKind::Mechanism => {
                        self.emit_receipt("improvement:proposed", Some(&detail));
                    }
                }
                // Retained: the approval queue keys on this prefix, and it
                // is what `zp approval list` joins resolutions against.
                //
                // JSON tail rather than `action=…` so the enactment travels
                // *with* the request. Whatever enacts a grant has to find
                // what it authorises without re-asking a model — the
                // operator signed a specific call, not a fresh
                // interpretation of a sentence. `parse_request_tail` reads
                // both this and the flat form the chain's history holds.
                let request_tail = serde_json::json!({
                    "action": proposed_action,
                    "enact": enactment,
                    "kind": match kind {
                        zp_regent::intent::ProposalKind::Action => "action",
                        zp_regent::intent::ProposalKind::Mechanism => "mechanism",
                    },
                });
                self.emit_receipt(
                    "regent:intent:request_approval",
                    Some(&request_tail.to_string()),
                );

                // Broadcast approval request to cockpit surfaces.
                let _ = self.event_tx.send(crate::events::EventStreamItem {
                    category: "regent".to_string(),
                    event_type: "regent:approval_request".to_string(),
                    summary: Some(format!("Approval needed: {}", proposed_action)),
                    entry_hash: None,
                    timestamp: chrono::Utc::now().to_rfc3339(),
                });

                Ok(IntentOutcome::ApprovalRequested)
            }

            Intent::Observe { observation } => {
                debug!(observation = observation.as_str(), "regent: observe");
                self.emit_receipt("regent:intent:observe", Some(observation));
                Ok(IntentOutcome::Observed)
            }

            Intent::Escalate {
                reason,
                prompt: _,
                estimated_tokens,
            } => {
                info!(
                    reason = reason.as_str(),
                    estimated_tokens, "regent: cloud escalation intent"
                );
                self.emit_receipt(
                    "regent:intent:escalate",
                    Some(&format!("reason={}, tokens={}", reason, estimated_tokens)),
                );
                // TODO: cloud escalation path with mandate validation.
                Ok(IntentOutcome::Observed)
            }

            Intent::Continue { .. } => {
                // Continue is handled by the loop runner's arc logic —
                // it never reaches the executor. If it does, treat as
                // a no-op observation to avoid panics.
                debug!(
                    "regent: Continue intent reached executor (unexpected); treating as observed"
                );
                Ok(IntentOutcome::Observed)
            }
        }
    }
}

// ── Startup ─────────────────────────────────────────────────────────────────

/// Configuration for the Regent, populated from server config.
pub struct ServerRegentConfig {
    pub enabled: bool,
    pub inference_endpoint: String,
    /// Raw API key from config.toml — will be migrated to vault on first use.
    pub inference_api_key: Option<String>,
    pub reasoning_model: String,
    pub routing_model: String,
    pub loop_interval_secs: u64,
    pub display_name: String,
    /// Signer for requests to this server's own gate, taken from `AppState`.
    ///
    /// `None` pre-Genesis. Carried through `ServerRegentConfig` rather than as
    /// a separate `spawn_regent` argument because it originates in server
    /// config assembly like every other field here — but it stops at
    /// `RegentConfig`, which is serde-derived and has no business holding a
    /// live capability. From here it goes to the inference backends directly.
    pub gate_signer: Option<std::sync::Arc<dyn zp_core::provider::RequestSigner>>,
    /// The substrate's own proxy base — e.g. `http://127.0.0.1:17010`, no
    /// path (W5 3c). Computed at the `ServerRegentConfig` construction site
    /// in `lib.rs` from `ServerConfig::port`, which by then reflects
    /// whatever the operator's `--port`/env/config actually resolved to —
    /// not a schema default that could drift from it. Carried the same way
    /// as `gate_signer`: it goes straight to both `InferenceBackend::new`
    /// call sites, never onto `RegentConfig`.
    pub proxy_base: String,
    /// Sites `browser_use` may open beyond loopback, as `(host, path prefix)`
    /// — the operator's `[deployment] browser_allow`. Empty by default: the
    /// binary carries no list of its own.
    pub browser_allow: Vec<(String, String)>,
}

// `impl Default for ServerRegentConfig` removed 2026-09-01 (HARNESS-SEAM S4
// unification): it was dead code (zero callers -- the struct is always
// populated via the one real construction site in `zp-server/src/lib.rs`,
// which derives `reasoning_model`/`routing_model` from `ServerConfig`,
// itself derived from `ZpConfig`'s sole `Sourced::default_value`
// declaration) and its removal eliminates a fourth, independently
// hardcoded copy of the same two model-name literals.

/// Spawn the Regent cognitive loop if enabled. Returns the handle.
// Eight: `ServerRegentConfig` already absorbs the configuration; what remains
// are the live handles the spawned task needs, which a config struct cannot
// hold.
#[allow(clippy::too_many_arguments)]
pub async fn spawn_regent(
    config: ServerRegentConfig,
    audit_store: Arc<std::sync::Mutex<AuditStore>>,
    audit_reader: Arc<std::sync::Mutex<AuditStore>>,
    gate: Arc<GovernanceGate>,
    host: Arc<dyn zp_host::HostContext>,
    event_tx: tokio::sync::broadcast::Sender<crate::events::EventStreamItem>,
    data_dir: &str,
    // Resolved path to the ontology the Cartographer writes. Passed in rather
    // than derived here: the parameter above is called `data_dir` and lib.rs
    // populates it with `config.home_dir`, which is a different directory.
    // Deriving the path from it produced an empty database beside the real
    // one and a consumer that read nothing, with no error on either side.
    // Both now call `cartographer::ontology_db_path` on the same field.
    ontology_db_path: std::path::PathBuf,
    promotion_engine: Arc<std::sync::Mutex<zp_memory::PromotionEngine>>,
    review_queue: Option<Arc<std::sync::Mutex<zp_memory::ReviewQueue>>>,
    vault_key: Arc<std::sync::OnceLock<Option<zp_keys::ResolvedVaultKey>>>,
) -> Option<RegentHandle> {
    if !config.enabled {
        debug!("Regent disabled (`[regent] enabled = false`) — cognitive loop not spawned");
        return None;
    }

    // Resolve vault path for Regent's scoped secret access.
    let vault_path = zp_core::paths::vault_path()
        .unwrap_or_else(|_| std::path::PathBuf::from(data_dir).join("vault.json"));

    // Convert raw API key from config.toml to ApiKeySource.
    // If vault is available, migrate the key to vault immediately.
    // Otherwise, use RawLegacy (transition path — key in memory).
    //
    // ── No wait, and nothing to wait for, 2026-08-06 ──────────────────
    //
    // This block previously carried the comment "we wait briefly here since
    // this is a one-time migration path" above a closure that did not wait, and
    // read an `OnceLock` that `AppState::init` populated from a background
    // thread. `spawn_regent` runs immediately after `init`, so all four
    // `resolve_vmk()` call sites below lost that race on every boot and took
    // the legacy branch.
    //
    // The consequence was not a slow migration — it was no migration, ever.
    // `~/ZeroPoint/vault.json` did not exist on a substrate that had been
    // running for months, the operator's cloud-inference credential lived in
    // `config.toml` as plaintext, and `ApiKeySource::RawLegacy` — documented as
    // a transition path — was the permanent steady state. The vault was
    // complete and correct the whole time: ChaCha20-Poly1305, per-tier derived
    // keys, `store_tiered`, `save`. Built, and orphaned by startup ordering.
    //
    // The first fix here was a bounded poll with a timeout. That is the same
    // race with a longer fuse: a magic number, a silent fallback when it
    // expires, and every consumer still coping with "not yet". It was replaced
    // by resolving the key synchronously in `AppState::init`, which is correct
    // because `resolve_vault_key` reads the credential store only through
    // `load_sovereign_root`'s process-scoped cache — already warmed by the boot
    // ceremony — so it costs a cache read and a KDF.
    //
    // `init` therefore returns fully-formed state, and this read is populated
    // by construction. There is no race left to lose.
    let resolve_vmk = || -> Option<[u8; 32]> {
        vault_key
            .get()
            .and_then(|k| k.as_ref())
            .map(|resolved| *resolved.key)
    };
    let api_key_source = if let Some(raw_key) = config.inference_api_key {
        if let Some(vmk) = resolve_vmk() {
            // Migrate to vault on first startup.
            let vault_store_path = "system/regent/inference/api_key";
            match zp_trust::CredentialVault::load_or_create(&vmk, &vault_path) {
                Ok(mut vault) => {
                    if let Err(e) = vault.store_tiered(
                        vault_store_path,
                        raw_key.as_bytes(),
                        zp_trust::vault::VaultTier::System,
                    ) {
                        warn!("failed to migrate regent API key to vault: {} — using in-memory fallback", e);
                        zp_regent::config::ApiKeySource::RawLegacy(raw_key)
                    } else if let Err(e) = vault.save(&vault_path) {
                        warn!("failed to persist vault after API key migration: {} — using in-memory fallback", e);
                        zp_regent::config::ApiKeySource::RawLegacy(raw_key)
                    } else {
                        info!(
                            "migrated regent API key from config.toml to vault at {}",
                            vault_store_path
                        );
                        zp_regent::config::ApiKeySource::Vault(vault_store_path.to_string())
                    }
                }
                Err(e) => {
                    warn!(
                        "failed to open vault for API key migration: {} — using in-memory fallback",
                        e
                    );
                    zp_regent::config::ApiKeySource::RawLegacy(raw_key)
                }
            }
        } else {
            // No vault key available — use legacy path.
            warn!("vault key not available — regent API key stored in memory (will not persist across restarts)");
            zp_regent::config::ApiKeySource::RawLegacy(raw_key)
        }
    } else {
        // No key in config.toml — check vault for a previously-stored key
        // (e.g. from a prior self_configure session). Vault is source of truth.
        let vault_store_path = "system/regent/inference/api_key";
        if let Some(vmk) = resolve_vmk() {
            match zp_trust::CredentialVault::load_or_create(&vmk, &vault_path) {
                Ok(vault) => match vault.retrieve(vault_store_path) {
                    Ok(_) => {
                        info!(
                            "found existing regent API key in vault at {} — using vault source",
                            vault_store_path
                        );
                        zp_regent::config::ApiKeySource::Vault(vault_store_path.to_string())
                    }
                    Err(_) => {
                        debug!("no regent API key in vault — starting without cloud inference");
                        zp_regent::config::ApiKeySource::None
                    }
                },
                Err(_) => zp_regent::config::ApiKeySource::None,
            }
        } else {
            zp_regent::config::ApiKeySource::None
        }
    };

    // Env overrides for the two model tiers.
    //
    // The routing tier is the substrate's least examined and most
    // consequential component: a 1.7b classifier picking one of six intents
    // from a long prompt, upstream of every guard. Across 2026-08-01..04 it
    // proposed a standing correction for a memory, chose `remember` for a
    // question, invented a `self_configure` parameter, reached for a browser
    // mid-chain-compaction, and never once selected `request_approval` on its
    // own. Nearly every downstream defect traced back to it.
    //
    // `reason()` already collapses to a single call when the two models
    // match, so setting ZP_REGENT_ROUTING_MODEL equal to the reasoning model
    // puts the larger model in charge of intent selection with no code
    // change. That makes the hypothesis testable in one restart and
    // reversible in another, which is worth more than an argument about it.
    // The ZpConfig-derived authority, cloned before the env-var override
    // below is applied. Passed to `Regent::new` as `default_config` --
    // HARNESS-SEAM S4 unification (2026-09-01): the sole declarant for
    // these two models is zp_config::ZpConfig's Sourced::default_value in
    // schema.rs; everything from here down, including the
    // ZP_REGENT_REASONING_MODEL/ZP_REGENT_ROUTING_MODEL env override, is a
    // deviation from that authority that `Regent::new`'s pin-detection
    // logic should be able to see.
    let default_config = RegentConfig {
        enabled: true,
        inference_endpoint: config.inference_endpoint.clone(),
        api_key_source: api_key_source.clone(),
        reasoning_model: config.reasoning_model.clone(),
        routing_model: config.routing_model.clone(),
        max_context_tokens: 8192,
        loop_interval_secs: config.loop_interval_secs,
        cloud_mandate: None,
        display_name: config.display_name.clone(),
    };

    let reasoning_model = std::env::var("ZP_REGENT_REASONING_MODEL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or(config.reasoning_model);
    let routing_model = std::env::var("ZP_REGENT_ROUTING_MODEL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or(config.routing_model);
    if routing_model == reasoning_model {
        info!(
            model = routing_model.as_str(),
            "regent: single-tier inference — one model for routing and composition"
        );
    } else {
        info!(
            routing = routing_model.as_str(),
            reasoning = reasoning_model.as_str(),
            "regent: two-tier inference"
        );
    }

    // Both backends below need these, and `config` is partially moved by the
    // `RegentConfig` literal that follows.
    let gate_signer = config.gate_signer.clone();
    let proxy_base = config.proxy_base.clone();
    let browser_allow = config.browser_allow.clone();

    let regent_config = RegentConfig {
        enabled: true,
        inference_endpoint: config.inference_endpoint,
        api_key_source: api_key_source.clone(),
        reasoning_model,
        routing_model,
        max_context_tokens: 8192,
        loop_interval_secs: config.loop_interval_secs,
        cloud_mandate: None,
        display_name: config.display_name,
    };

    let data_path = std::path::Path::new(data_dir);
    let mut inference_backend =
        InferenceBackend::new(&regent_config, gate_signer.clone(), proxy_base.clone());
    // R1: the executor's backend starts `ollama serve` through the same host
    // boundary as every other effect in this process.
    inference_backend.set_host(host.clone());

    // If key is in vault, resolve it now and inject into the backend.
    if let zp_regent::config::ApiKeySource::Vault(ref path) = api_key_source {
        if let Some(vmk) = resolve_vmk() {
            match zp_trust::CredentialVault::load_or_create(&vmk, &vault_path) {
                Ok(vault) => match vault.retrieve(path) {
                    Ok(key_bytes) => {
                        if let Ok(key_str) = std::str::from_utf8(&key_bytes) {
                            inference_backend.set_resolved_key(key_str.to_string());
                            info!("resolved regent inference API key from vault");
                        }
                    }
                    Err(e) => warn!("failed to resolve API key from vault: {}", e),
                },
                Err(e) => warn!("failed to open vault for API key resolution: {}", e),
            }
        }
    }

    let inference = Arc::new(inference_backend);

    // Load sovereign identity once — shared by both Regent and executor.
    // No independent load inside Regent::new(); this is the single owner.
    let sovereign = zp_regent::context::SovereignIdentity::load(data_path);
    if let Some(ref sov) = sovereign {
        info!(
            operator = %sov.operator_name,
            genesis_pubkey_prefix = %&sov.genesis_pubkey[..8.min(sov.genesis_pubkey.len())],
            "Regent loaded sovereign identity"
        );
    } else {
        warn!("Regent has no sovereign identity — genesis.json not found or malformed");
    }
    let (operator_name, genesis_prefix) = match &sovereign {
        Some(sov) => (
            sov.operator_name.clone(),
            sov.genesis_pubkey[..8.min(sov.genesis_pubkey.len())].to_string(),
        ),
        None => ("unknown".to_string(), "00000000".to_string()),
    };

    let mut regent = Regent::new(
        regent_config,
        default_config,
        data_path,
        sovereign,
        gate_signer,
        proxy_base,
    );
    // R1: the Regent's own inference server start and memory persistence go
    // through the host boundary. Before this call the apex agent had no path
    // to the broker at all (BROKER-SEAM-REMEDIATION §4.1).
    regent.set_host(host.clone());

    // Inject the vault-resolved key into the Regent's OWN InferenceBackend.
    // (spawn_regent also creates a separate backend for ServerIntentExecutor —
    // the Regent's backend is the one that does cognitive inference, so it
    // needs the key too.)
    if let zp_regent::config::ApiKeySource::Vault(ref path) = api_key_source {
        if let Some(vmk) = resolve_vmk() {
            if let Ok(vault) = zp_trust::CredentialVault::load_or_create(&vmk, &vault_path) {
                if let Ok(key_bytes) = vault.retrieve(path) {
                    if let Ok(key_str) = std::str::from_utf8(&key_bytes) {
                        regent.inference_mut().set_resolved_key(key_str.to_string());
                        info!("resolved regent inference API key from vault (regent backend)");
                    }
                }
            }
        }
    }

    // Load model dossier corpus — the router's evidence base.
    // Reads models/*/model_dossier.toml from the source tree.
    //
    // TIE-OFF (Stage 1t, 2026-07-26) — disposition: deferred.
    // This resolves the dossier corpus from CARGO_MANIFEST_DIR, which is
    // the *build host's* path. On any machine other than the one that
    // compiled the binary the read fails, load_from_dir warns and returns
    // an empty corpus, and every routing decision silently falls through
    // to route_from_config. BRAVO has therefore never exercised
    // dossier-based routing. The `.unwrap_or_else` below is dead code:
    // `.parent().parent()` cannot return None for a valid manifest dir.
    //
    // Not fixed here because where the dossier corpus should live at
    // runtime is an architecture decision, not a substitution — the
    // candidates (zp_core::paths data root, a config field, ZP_SOURCE_DIR)
    // differ in how they behave across Substrate Forms, and Sovereign Form
    // ships a built OS with no source tree at all.
    //
    // Reopen condition: the Substrate Form question is decided, OR any
    // attempt to run the server off a machine other than its build host.
    // See docs/design/CONNECTION-INTEGRITY-PROGRAM-2026-07.md §3 C7.
    let models_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")) // BUILD-PATH-TIEOFF: see above
        .parent()
        .and_then(|p| p.parent())
        .map(|root| root.join("models"))
        .unwrap_or_else(|| data_path.join("models"));
    let dossier_corpus = Arc::new(zp_regent::routing::DossierCorpus::load_from_dir(
        &models_dir,
    ));

    // Extract H3 entropy baselines from the corpus for the emission
    // analyzer. Dossiers without a calibrated `[entropy_baseline]` are
    // silently skipped: H3 (token-entropy anomaly) simply doesn't fire
    // for models whose baselines aren't measured yet. See
    // docs/design/REGENT-DOOM-LOOP-DETECTION-2026-07.md §Heuristic 3.
    let entropy_baselines = dossier_corpus.entropy_baselines();
    info!(
        h3_baselines = entropy_baselines.len(),
        dossiers_scanned = dossier_corpus.dossiers.len(),
        "H3 entropy-baseline scan complete"
    );

    regent.set_dossier_corpus(dossier_corpus);

    // ── Attach the ontology read handle ──────────────────────────────────
    //
    // The consumer half of S2. Attached unconditionally, and deliberately not
    // gated on `cartographer_enabled`: the ordering the producer-consumer rule
    // asks for is consumer first, exercised, *then* producer. Gating this on
    // the producer would invert that and mean the read path first runs on the
    // same day the write path does, with no cycle in between that proves the
    // Regent composes correctly against an empty store.
    //
    // With the Cartographer off, ontology.db has no trajectory rows, the read
    // returns None every cycle, and the composed prompt is byte-identical to
    // one composed with no handle at all. Opening the store creates the file
    // and its schema, which is the same thing the Cartographer's own open
    // does, so this does not commit the substrate to anything it was not
    // already going to do the moment the producer is enabled.
    //
    // A failure to open is a warning, not a startup failure. The Regent
    // reasons without the ontology today and must keep being able to.
    match zp_ontology::store::OntologyStore::open(&ontology_db_path) {
        Ok(store) => {
            regent.attach_ontology(Arc::new(store));
            info!(
                path = %ontology_db_path.display(),
                exists = ontology_db_path.exists(),
                "Regent attached ontology read handle (consumer for L4)"
            );
        }
        Err(e) => warn!(
            path = %ontology_db_path.display(),
            error = %e,
            "Regent could not open the ontology store; composing without it"
        ),
    }

    // ── Attach the substrate-maps reader ─────────────────────────────────
    //
    // The Regent's read handle on the four maps regenerated by the
    // post-commit hook (ARCHITECTURE-MAP, DISCIPLINE-PINS-MAP,
    // connections.json, source-manifest+manifest). Wires substrate
    // perception as a Tier 2 cognitive input — see
    // `zp_regent::substrate_maps` for the shape of what gets read.
    //
    // Root is taken from `ZP_WORKSPACE_ROOT` at runtime rather than a
    // compile-time `CARGO_MANIFEST_DIR` derivation — that would trip
    // `no_build_time_paths_at_runtime`, and legitimately so: a released
    // binary would look for maps under the builder's absolute path.
    // When the env var is unset the reader is not attached; perceive()
    // composes exactly as it did before, without adding a class to the
    // composition summary. This is the working state for a released or
    // relocated binary that no longer carries the source tree.
    match std::env::var("ZP_WORKSPACE_ROOT") {
        Ok(root_str) => {
            let root = std::path::PathBuf::from(&root_str);
            let reader = std::sync::Arc::new(zp_regent::substrate_maps::SubstrateMapsReader::new(
                root.clone(),
            ));
            regent.attach_substrate_maps(reader);
            info!(
                workspace_root = %root.display(),
                "Regent attached substrate-maps reader (ZP_WORKSPACE_ROOT)"
            );
        }
        Err(_) => {
            info!("ZP_WORKSPACE_ROOT unset; Regent composing without substrate-maps class");
        }
    }

    // Reconstitute operator pin from chain — chain supersedes config.toml.
    // Scan recent entries for the most recent regent:config:inference* receipt.
    // Handles three receipt types:
    //   regent:config:inference           → active pin (restore normally)
    //   regent:config:inference:shadow_start → shadow was in progress (re-enter evaluating)
    //   regent:config:inference:shadow_rejected → shadow failed (set rejected state)
    // If the receipt says "auto", the pin is cleared (router scores freely).
    if let Ok(store) = audit_store.lock() {
        if let Ok(entries) = store.recent_entries(500) {
            for entry in &entries {
                if let zp_core::AuditAction::SystemEvent { ref event } = entry.action {
                    if event.starts_with("regent:config:inference") {
                        if let Some(detail) = event.split(" | ").nth(1) {
                            let mut reasoning: Option<String> = None;
                            let mut routing: Option<String> = None;
                            // D4: `candidate=` is what the shadow receipts name.
                            // `shadow_rejected` has always emitted it while this
                            // parser read only `reasoning=`, so a rejected
                            // candidate reconstituted as "unknown"; `shadow_start`
                            // emitted `reasoning=` holding the ACTIVE model, so a
                            // crash mid-battery re-entered evaluating with the
                            // active model as its own candidate. Reading both,
                            // preferring `candidate=`, fixes each and keeps the
                            // receipts already on the chain readable.
                            let mut candidate: Option<String> = None;

                            for part in detail.split_whitespace() {
                                if let Some(val) = part.strip_prefix("reasoning=") {
                                    reasoning = Some(val.to_string());
                                } else if let Some(val) = part.strip_prefix("routing=") {
                                    routing = Some(val.to_string());
                                } else if let Some(val) = part.strip_prefix("candidate=") {
                                    candidate = Some(val.to_string());
                                }
                            }

                            let r_auto = reasoning.as_deref() == Some("auto");
                            let rt_auto = routing.as_deref() == Some("auto");

                            if r_auto && rt_auto {
                                regent.clear_operator_pin();
                                info!("chain reconstitution: operator pin cleared (auto)");
                            } else if event.starts_with("regent:config:inference:shadow_start") {
                                // Shadow was in progress when ZP shut down.
                                // Re-enter evaluating state — battery will re-run.
                                let candidate = candidate
                                    .as_deref()
                                    .or(reasoning.as_deref())
                                    .filter(|m| *m != "auto" && *m != "?")
                                    .unwrap_or("unknown")
                                    .to_string();
                                let active = regent.config().reasoning_model.clone();
                                regent.set_shadow_evaluating(
                                    candidate.clone(),
                                    active,
                                    routing
                                        .as_ref()
                                        .filter(|m| *m != "auto" && *m != "?")
                                        .cloned(),
                                );
                                info!(
                                    candidate = %candidate,
                                    "chain reconstitution: shadow evaluation was in progress, re-entering evaluating state"
                                );
                            } else if event.starts_with("regent:config:inference:shadow_rejected") {
                                // Shadow was rejected. Set rejected state so the
                                // Regent can surface findings on first interaction.
                                let candidate = candidate
                                    .as_deref()
                                    .or(reasoning.as_deref())
                                    .unwrap_or("unknown")
                                    .to_string();
                                regent.set_shadow_rejected(
                                    candidate.clone(),
                                    "shadow validation failed (see prior receipts)".to_string(),
                                );
                                info!(
                                    candidate = %candidate,
                                    "chain reconstitution: shadow evaluation was rejected"
                                );
                            } else {
                                // Normal regent:config:inference — active pin.
                                if let Some(ref m) = reasoning {
                                    if m != "auto" && m != "?" {
                                        regent.apply_chain_pin(Some(m.clone()), None);
                                    }
                                }
                                if let Some(ref m) = routing {
                                    if m != "auto" && m != "?" {
                                        regent.apply_chain_pin(None, Some(m.clone()));
                                    }
                                }
                                info!(
                                    reasoning = ?reasoning,
                                    routing = ?routing,
                                    "chain reconstitution: operator pin restored from receipt"
                                );
                            }
                        }
                        break; // Most recent receipt found — stop scanning.
                    }
                }
            }
        }
    }

    let regent = Arc::new(Mutex::new(regent));

    // System monitor — shared between the loop runner and the executor
    // so the Regent can query system_status and the loop can manage tasks.
    let system_monitor = Arc::new(tokio::sync::Mutex::new(
        zp_regent::awareness::SystemMonitor::new(inference.clone()),
    ));

    // Long window (Phase 6): seed the monitor with the previous session's
    // profile so this session can be compared against it. Same shape as
    // the pin reconstitution above — scan recent entries for the most
    // recent matching receipt and parse its inline key=value detail.
    //
    // Absence is normal, not an error: a first run, or a prior session too
    // short to have a window, leaves this None and the comparison simply
    // does not render.
    // The scan and the seed are deliberately separated. `audit_store` is a
    // std::sync::Mutex; holding its guard across the `.await` below would
    // make this future !Send and fail to compile inside the spawn.
    let prior_profile = {
        let mut found = None;
        if let Ok(store) = audit_store.lock() {
            if let Ok(entries) = store.recent_entries(500) {
                found = entries.iter().rev().find_map(|entry| {
                    let zp_core::AuditAction::SystemEvent { ref event } = entry.action else {
                        return None;
                    };
                    if !event.starts_with("regent:awareness:session_profile") {
                        return None;
                    }
                    let mut cycles = 0u64;
                    let mut samples = 0usize;
                    let mut mem_delta = 0f64;
                    let mut mem_rising = false;
                    let mut models = 0i64;
                    let mut tasks = 0i64;
                    for part in event.split_whitespace() {
                        if let Some(v) = part.strip_prefix("cycles=") {
                            cycles = v.parse().unwrap_or(0);
                        } else if let Some(v) = part.strip_prefix("samples=") {
                            samples = v.parse().unwrap_or(0);
                        } else if let Some(v) = part.strip_prefix("mem_delta=") {
                            mem_delta = v.parse().unwrap_or(0.0);
                        } else if let Some(v) = part.strip_prefix("mem_rising=") {
                            mem_rising = v == "true";
                        } else if let Some(v) = part.strip_prefix("models=") {
                            models = v.parse().unwrap_or(0);
                        } else if let Some(v) = part.strip_prefix("tasks=") {
                            tasks = v.parse().unwrap_or(0);
                        }
                    }
                    // A profile with no samples parsed is a malformed receipt,
                    // not a short session — do not seed from it.
                    if samples == 0 {
                        return None;
                    }
                    Some(zp_regent::context::SessionProfile {
                        cycles,
                        samples,
                        memory_usage_delta: mem_delta,
                        memory_monotonic_rising: mem_rising,
                        loaded_model_delta: models,
                        active_task_delta: tasks,
                    })
                });
            }
        }
        found
    };

    if let Some(profile) = prior_profile {
        tracing::info!(
            prior_cycles = profile.cycles,
            prior_samples = profile.samples,
            "seeded long window from prior session profile"
        );
        system_monitor.lock().await.set_prior_session(profile);
    }

    let executor = Arc::new(
        ServerIntentExecutor::new(
            audit_store.clone(),
            gate,
            host.clone(),
            event_tx.clone(),
            inference.clone(),
            system_monitor.clone(),
            regent.clone(),
            operator_name.clone(),
            genesis_prefix.clone(),
            promotion_engine,
            review_queue,
            vault_key,
            vault_path,
        )
        .with_browser_allow(browser_allow),
    );

    // ── Regent startup delegation ───────────────────────────────────
    // Emit a scoped CapabilityGrant for the Regent's Phase 0 tools.
    // The gate checks this grant when evaluating regent tool calls.
    {
        let tools: Vec<String> = REGENT_TOOLS.iter().map(|t| t.name.to_string()).collect();
        // Bound to this process: the grant says which boot it belongs to,
        // and the next boot supersedes it by that fact rather than by guess.
        let grant = CapabilityGrant::new(
            "genesis".to_string(), // grantor: substrate itself
            "regent".to_string(),  // grantee: regent actor
            GrantedCapability::ToolCall {
                tools: tools.clone(),
            },
            format!(
                "{}{}",
                zp_core::REGENT_STARTUP_RECEIPT_PREFIX,
                Uuid::now_v7()
            ),
        )
        .with_constraint(zp_core::Constraint::Custom {
            name: "boot".to_string(),
            value: serde_json::json!({ "pid": std::process::id() }),
        });

        // The grant was previously bound to `_grant` and dropped: every field
        // below existed here and went on the floor, while the comment under it
        // claimed a delegation receipt was emitted and the entry carried
        // `receipt: None`. `zp_audit::RecoveryEngine` reads exactly these three
        // extension keys to rebuild in-flight grants after a restart, so
        // forward-only recovery has never been able to see this delegation —
        // measured 2026-08-09: 94 `delegation:granted:regent` entries, zero
        // carrying a receipt. See docs/design/CHANNEL-BOUNDARY-2026-08.md.
        //
        // Not separately signed, and that is deliberate rather than an omission:
        // `spawn_regent` holds no receipt signing key, `compute_entry_hash`
        // covers the `receipt` field, and `AuditStore::append` signs the entry.
        // The receipt is therefore tamper-evident within the chain. Per the
        // channel boundary, this claim exists to be reconstituted locally, not
        // to travel — a receipt that leaves the machine would need its own
        // signature.
        // Built by the shared helper rather than inline, and that is the whole
        // point: `zp_core::capability_grant_receipt` is what the round-trip test
        // in `zp-audit` exercises against the real `RecoveryEngine`. A producer
        // that assembles the receipt itself is untested by construction — which
        // is precisely the shape of defect this arc exists to remove, and it was
        // briefly reintroduced here before being caught.
        let scope = format!("tool:call:{}", tools.join(","));
        let delegation_receipt = zp_core::capability_grant_receipt(&grant, &scope);

        // Emit delegation receipt on the chain. The event comes from the one
        // formatter every delegation producer uses, and the grant's JSON
        // goes in `conditions[0]` like every other grant's — until
        // 2026-09-11 it was absent here, so `reconstruct_grants` (and
        // therefore `zp revoke --grantee regent`, and any "which grants are
        // live" answer) never saw a startup grant at all.
        let entry = UnsealedEntry {
            actor: ActorId::System("genesis".to_string()),
            action: AuditAction::SystemEvent {
                event: crate::tool_chain::delegation_event("granted", &grant),
            },
            conversation_id: regent_conv_id(),
            policy_decision: PolicyDecision::Allow {
                conditions: serde_json::to_string(&grant).ok().into_iter().collect(),
            },
            policy_module: "regent-startup".to_string(),
            receipt: Some(delegation_receipt),
        };

        let granted = match audit_store.lock() {
            Ok(mut store) => match store.append(entry) {
                Err(e) => {
                    warn!("regent startup delegation receipt failed: {}", e);
                    false
                }
                Ok(_) => {
                    // Derived, not spelled: the spelled list said ten tools
                    // while REGENT_TOOLS granted fourteen.
                    info!("regent startup delegation granted: {}", tools.join(", "));
                    true
                }
            },
            Err(_) => false,
        };

        // The previous boot's grant died with its process; say so on the
        // chain, naming this grant as the replacement. Only once this one
        // is on the chain — a supersession that names a grant the chain
        // does not have would be a revocation with no successor.
        if granted {
            let superseded =
                crate::tool_chain::supersede_prior_startup_grants(&audit_store, &grant);
            if !superseded.is_empty() {
                info!(
                    "regent startup: superseded {} prior startup grant(s): {}",
                    superseded.len(),
                    superseded.join(", ")
                );
            }
        }
    }

    // Preload models into memory before starting the loop.
    // This eliminates cold-start latency on the first operator interaction.
    {
        let regent_guard = regent.lock().await;
        regent_guard.preload_models().await;
    }

    // Cognitive event channel — bridges zp-regent telemetry to the SSE stream.
    let (cognitive_tx, _) = zp_regent::events::event_channel();
    {
        let sse_tx = event_tx.clone();
        let mut cognitive_rx = cognitive_tx.subscribe();
        tokio::spawn(async move {
            loop {
                match cognitive_rx.recv().await {
                    Ok(evt) => {
                        let item = crate::events::EventStreamItem {
                            category: "cognition".to_string(),
                            event_type: format!("regent:{}", evt.phase),
                            summary: evt.detail.clone(),
                            entry_hash: None,
                            timestamp: evt.timestamp.clone(),
                        };
                        let _ = sse_tx.send(item);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                        debug!("cognitive event bridge lagged by {} events", n);
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        });
    }

    // Build delegation summaries so the Regent knows its tools.
    // Eventually read from chain; for now, static from startup grant.
    // Built from REGENT_TOOLS so what the Regent perceives and what the
    // gate honours cannot disagree. Previously a parallel hand-maintained
    // list; see REGENT_TOOLS for the drift that motivated collapsing them.
    let delegations: Vec<zp_regent::context::DelegationSummary> = REGENT_TOOLS
        .iter()
        .map(|tool| {
            let (capability, scope) = (tool.name, tool.scope);
            let (required, optional) = TOOL_PARAMS
                .iter()
                .find(|(t, _, _)| *t == capability)
                .map(|(_, r, o)| (*r, *o))
                .unwrap_or((&[], &[]));
            zp_regent::context::DelegationSummary {
                capability: capability.to_string(),
                scope: scope.to_string(),
                granted_at: chrono::Utc::now(),
                expires_at: None,
                required_params: required.iter().map(|s| s.to_string()).collect(),
                optional_params: optional.iter().map(|s| s.to_string()).collect(),
            }
        })
        .collect();

    // Inference-observer tail — reads DFlash observation JSONL events
    // (from scripts/dflash-observation-emitter.py) and appends each event
    // as a SystemEvent under the inference-observer conversation namespace.
    // See OBSERVATION-PLANE-2026-07 §"Inference telemetry" (Surface 7) and
    // MODEL-DOSSIER-2026-07 §"Continuous drift signal". Tolerates missing
    // observation file (emitter not running); retries every 60s.
    spawn_inference_observer_tail(audit_store.clone());

    let handle = zp_regent::loop_runner::start_loop(
        regent,
        executor,
        audit_store,
        audit_reader,
        config.loop_interval_secs,
        Some(cognitive_tx),
        inference,
        system_monitor,
        operator_name,
        genesis_prefix,
        delegations,
        entropy_baselines,
    );

    info!("Regent cognitive loop started (models preloaded)");
    Some(handle)
}

#[cfg(test)]
mod phase1_dispatch_tests {
    use super::*;

    #[test]
    fn parse_chart_spec_valid_bar() {
        let params = serde_json::json!({
            "type": "bar",
            "title": "Q3",
            "labels": ["A", "B"],
            "series": [{"name": "s1", "values": [1.0, 2.0]}]
        });
        let spec = parse_chart_spec(&params).unwrap();
        assert_eq!(spec.chart_type, "bar");
        assert_eq!(spec.title.as_deref(), Some("Q3"));
        assert_eq!(spec.labels, vec!["A".to_string(), "B".to_string()]);
        assert_eq!(spec.series.len(), 1);
        assert_eq!(spec.series[0].values, vec![1.0, 2.0]);
    }

    #[test]
    fn parse_chart_spec_missing_type() {
        let params = serde_json::json!({
            "labels": ["A"],
            "series": [{"name": "s", "values": [1.0]}]
        });
        let err = parse_chart_spec(&params).unwrap_err();
        assert!(err.to_string().contains("'type'"));
    }

    #[test]
    fn parse_chart_spec_missing_series_name() {
        let params = serde_json::json!({
            "type": "bar",
            "labels": ["A"],
            "series": [{"values": [1.0]}]
        });
        let err = parse_chart_spec(&params).unwrap_err();
        assert!(err.to_string().contains("series[0]"));
        assert!(err.to_string().contains("'name'"));
    }

    #[test]
    fn parse_report_fragments_valid() {
        let params = serde_json::json!({
            "fragments": [
                {"heading": "H", "body_html": "<p>b</p>"},
                {"body_html": "<p>c</p>", "chart_svg": "<svg/>"}
            ]
        });
        let frags = parse_report_fragments(&params).unwrap();
        assert_eq!(frags.len(), 2);
        assert_eq!(frags[0].heading.as_deref(), Some("H"));
        assert!(frags[1].heading.is_none());
        assert_eq!(frags[1].chart_svg.as_deref(), Some("<svg/>"));
    }

    #[test]
    fn parse_report_fragments_missing_body_html() {
        let params = serde_json::json!({
            "fragments": [{"heading": "H"}]
        });
        let err = parse_report_fragments(&params).unwrap_err();
        assert!(err.to_string().contains("body_html"));
    }

    #[test]
    fn parse_report_fragments_missing_fragments_array() {
        let params = serde_json::json!({});
        let err = parse_report_fragments(&params).unwrap_err();
        assert!(err.to_string().contains("fragments"));
    }

    // ── save_to_artifacts parser + validator ───────────────────────────

    #[test]
    fn parse_save_to_artifacts_accepts_content_text() {
        let params = serde_json::json!({
            "name": "report.html",
            "content": "<p>hi</p>",
        });
        let (name, bytes) = parse_save_to_artifacts(&params).unwrap();
        assert_eq!(name, "report.html");
        assert_eq!(bytes, b"<p>hi</p>");
    }

    #[test]
    fn parse_save_to_artifacts_accepts_content_base64() {
        // Base64 of "hello"
        let params = serde_json::json!({
            "name": "test.bin",
            "content_base64": "aGVsbG8=",
        });
        let (name, bytes) = parse_save_to_artifacts(&params).unwrap();
        assert_eq!(name, "test.bin");
        assert_eq!(bytes, b"hello");
    }

    #[test]
    fn parse_save_to_artifacts_base64_wins_over_content_when_both_present() {
        // If Regent sends both, prefer bytes (safer default).
        let params = serde_json::json!({
            "name": "test.bin",
            "content_base64": "aGVsbG8=",  // "hello"
            "content": "goodbye",
        });
        let (_, bytes) = parse_save_to_artifacts(&params).unwrap();
        assert_eq!(bytes, b"hello");
    }

    #[test]
    fn parse_save_to_artifacts_missing_name() {
        let params = serde_json::json!({"content": "x"});
        let err = parse_save_to_artifacts(&params).unwrap_err();
        assert!(err.to_string().contains("'name'"));
    }

    #[test]
    fn parse_save_to_artifacts_missing_content() {
        let params = serde_json::json!({"name": "x.html"});
        let err = parse_save_to_artifacts(&params).unwrap_err();
        assert!(err.to_string().contains("missing content"));
    }

    #[test]
    fn parse_save_to_artifacts_bad_base64() {
        let params = serde_json::json!({
            "name": "test.bin",
            "content_base64": "not_valid_base64!!!",
        });
        let err = parse_save_to_artifacts(&params).unwrap_err();
        assert!(err.to_string().contains("failed to decode"));
    }

    #[test]
    fn validate_artifact_name_accepts_plain_filenames() {
        assert!(validate_artifact_name("report.html").is_ok());
        assert!(validate_artifact_name("chart.svg").is_ok());
        assert!(validate_artifact_name("data.bin").is_ok());
        assert!(validate_artifact_name("no-extension").is_ok());
        assert!(validate_artifact_name("with_underscore.txt").is_ok());
    }

    #[test]
    fn validate_artifact_name_rejects_path_separators() {
        assert!(validate_artifact_name("sub/file.html").is_err());
        assert!(validate_artifact_name("windows\\file.html").is_err());
    }

    #[test]
    fn validate_artifact_name_rejects_traversal() {
        assert!(validate_artifact_name("..").is_err());
        assert!(validate_artifact_name(".").is_err());
        assert!(validate_artifact_name("/etc/passwd").is_err());
    }

    #[test]
    fn validate_artifact_name_rejects_empty() {
        assert!(validate_artifact_name("").is_err());
    }

    #[test]
    fn validate_artifact_name_rejects_nul_byte() {
        assert!(validate_artifact_name("file\0.html").is_err());
    }
}

// ── Dispatch fixture: the behavioural exits for D1, D3 and D4 ───────────────
//
// `tool_contracts_are_enforced_on_dispatch` and
// `dispatch_arms_must_validate_their_params` both read source. They assert
// that the guard appears before the match, and that each arm's reads agree
// with its declared contract. Neither executes a dispatch, so both are
// statements about a component — which is the exact criticism
// `SEAM-VERIFICATION-GAP-2026-10` §9.6 makes of checks that pass their own
// mutation. The three defects they stand in for were behavioural: a call was
// accepted and did nothing, and a receipt named the wrong model. Those are
// facts about what `dispatch_tool` *does*.
//
// The whole path is testable offline. `reconfigure_inference` is synchronous
// and touches no network: it mutates config, sets the operator pin, and
// returns JSON. The contract check runs before the match and touches no
// collaborator at all. So the twelve collaborators below are real objects
// rather than mocks, and the assertions are on the chain the dispatch
// actually wrote.
#[cfg(test)]
mod dispatch_behaviour_tests {
    use super::*;
    use tempfile::TempDir;

    /// The model names this fixture elects *between*. Written here, once,
    /// because `single_declarant_model_election` forbids a second
    /// `reasoning_model: "…"` struct-literal declarant and
    /// `RegentConfig::for_tests` is the sanctioned way for a fixture to name
    /// models explicitly.
    const ACTIVE_REASONING: &str = "qwen3:8b";
    const ACTIVE_ROUTING: &str = "qwen3:1.7b";
    const CANDIDATE: &str = "qwen3.8:27b-mlx";

    /// A real `ServerIntentExecutor` over a temp chain.
    ///
    /// The `TempDir` is returned because dropping it deletes the audit
    /// database out from under the store, and a chain read then fails rather
    /// than returning the receipts under test — which would make every
    /// assertion below vacuous instead of failing.
    fn fixture() -> (ServerIntentExecutor, TempDir) {
        let dir = TempDir::new().expect("tempdir");
        let store = AuditStore::open_unsigned(dir.path().join("audit.db")).expect("open store");
        let audit_store = Arc::new(std::sync::Mutex::new(store));

        let config = RegentConfig::for_tests(ACTIVE_REASONING, ACTIVE_ROUTING);
        // The proxy base is never dialled: nothing here reaches inference, so
        // it is taken from the config's own sentinel endpoint rather than
        // written as a loopback literal. This file is already an `allow_path`
        // exemption for `no_raw_peer_url_outside_zp_net`, so a literal here
        // would pass the pin and grow the `allowlist-interior` ratchet — which
        // is what it did on the first attempt at this commit, 2026-10-16.
        let proxy_base = config.inference_endpoint.clone();
        let inference = Arc::new(InferenceBackend::new(&config, None, proxy_base.clone()));

        let regent = Regent::new(
            config.clone(),
            config.clone(),
            dir.path(),
            None,
            None,
            proxy_base,
        );

        let fixture_gate = Arc::new(GovernanceGate::new("dispatch-behaviour-fixture"));
        let fixture_host: Arc<dyn zp_host::HostContext> = Arc::new(
            zp_host::SystemHostContext::new(Arc::clone(&fixture_gate), Arc::clone(&audit_store)),
        );
        let executor = ServerIntentExecutor::new(
            audit_store,
            fixture_gate,
            fixture_host,
            tokio::sync::broadcast::channel(16).0,
            Arc::clone(&inference),
            Arc::new(Mutex::new(zp_regent::awareness::SystemMonitor::new(
                inference,
            ))),
            Arc::new(Mutex::new(regent)),
            "fixture-operator".to_string(),
            "zp1fixture".to_string(),
            Arc::new(std::sync::Mutex::new(zp_memory::PromotionEngine::new(
                "fixture",
                zp_memory::PromotionThresholds::default(),
            ))),
            None,
            Arc::new(std::sync::OnceLock::new()),
            dir.path().join("vault.json"),
        );

        (executor, dir)
    }

    /// Every `SystemEvent` on the chain, oldest first.
    fn chain_events(executor: &ServerIntentExecutor) -> Vec<String> {
        let store = executor.audit_store.lock().expect("store lock");
        let mut events: Vec<String> = store
            .recent_entries(64)
            .expect("read chain")
            .into_iter()
            .filter_map(|e| match e.action {
                AuditAction::SystemEvent { event } => Some(event),
                _ => None,
            })
            .collect();
        events.reverse();
        events
    }

    /// The fixture itself, asserted before anything is concluded from it.
    ///
    /// Without this, a fixture whose store silently failed to open would make
    /// `chain_events` return empty and the "wrote no receipt" test below pass
    /// for the wrong reason. §9.4's `model_evaluate` miscount is what this
    /// guard is for: a check reporting agreement because it saw nothing.
    #[tokio::test]
    async fn the_fixture_starts_on_an_empty_chain_and_can_write_to_it() {
        let (executor, _dir) = fixture();
        assert!(
            chain_events(&executor).is_empty(),
            "fixture chain should start empty"
        );
        executor.emit_receipt("regent:fixture:probe", Some("detail"));
        assert_eq!(
            chain_events(&executor),
            vec!["regent:fixture:probe | detail".to_string()],
            "the fixture's chain must be readable and writable, or every \
             assertion in this module is vacuous rather than failing"
        );
    }

    /// D3's behavioural exit.
    ///
    /// Observed 2026-09-28: `self_configure {"reasoning_model": …}` named a
    /// parameter the handler did not read, reached the no-parameters branch,
    /// returned the current configuration and was reported to the operator as
    /// a completed reconfiguration. The name is declared now, so the live
    /// reproduction uses a misspelling — the same shape, and the one that will
    /// still be a mistake after any future rename.
    #[tokio::test]
    async fn a_parameter_the_tool_cannot_read_is_refused_by_name() {
        let (executor, _dir) = fixture();
        let params = serde_json::json!({ "mdoel": CANDIDATE });

        let outcome = executor.dispatch_tool("self_configure", &params).await;

        match outcome {
            Err(RegentError::Rejected(why)) => assert!(
                why.contains("mdoel"),
                "the refusal must name the offending parameter so the Regent \
                 can fix the call rather than retry it; got: {why}"
            ),
            other => panic!(
                "a call naming a parameter the tool cannot read must be \
                 refused with RegentError::Rejected — nothing was attempted, \
                 so nothing failed. Got: {other:?}"
            ),
        }

        assert!(
            chain_events(&executor).is_empty(),
            "a refused call must leave no trace of a reconfiguration on the \
             chain. The 2026-09-28 defect was precisely a chain that recorded \
             success for a call that changed nothing."
        );
    }

    /// The companion to the above: a pin satisfied by refusing everything is
    /// not a pin. The canonical parameter name must still get through.
    #[tokio::test]
    async fn the_canonical_parameter_name_is_not_refused() {
        let (executor, _dir) = fixture();
        let params = serde_json::json!({ "reasoning_model": CANDIDATE });

        let result = executor
            .dispatch_tool("self_configure", &params)
            .await
            .expect("a correctly-named election must not be refused");

        assert_eq!(
            result["status"].as_str(),
            Some("evaluating"),
            "a new model enters shadow evaluation rather than cutting over; \
             the groomed model stays serving"
        );
    }

    /// D3's exit names a third clause: the same payload must be refused
    /// *identically* on the execute and proposal paths.
    ///
    /// It is closable cheaply because the two paths share a declarant. The
    /// proposal path checks `delegation.params_violation(..)` against the
    /// `DelegationSummary` set built in `spawn_regent`, and that builder reads
    /// the required/optional pair out of `TOOL_PARAMS` — the same table
    /// `dispatch_tool`'s preamble reads. So this asserts string identity
    /// rather than two independently-plausible refusals.
    ///
    /// The contract is rebuilt here from `TOOL_PARAMS` rather than reaching
    /// into `spawn_regent`'s local. That duplicates the construction, not the
    /// facts: a drift in the parameter names cannot hide from this test,
    /// because both sides still read the one table.
    #[tokio::test]
    async fn both_authority_paths_refuse_the_same_payload_identically() {
        let (executor, _dir) = fixture();
        let params = serde_json::json!({ "mdoel": CANDIDATE });

        let execute_why = match executor.dispatch_tool("self_configure", &params).await {
            Err(RegentError::Rejected(why)) => why,
            other => panic!("execute path should refuse: {other:?}"),
        };

        let (required, optional) = TOOL_PARAMS
            .iter()
            .find(|(t, _, _)| *t == "self_configure")
            .map(|(_, r, o)| (*r, *o))
            .expect("self_configure should have a declared contract");
        let proposal_why = zp_regent::context::DelegationSummary::contract_only(
            "self_configure",
            required,
            optional,
        )
        .params_violation(&params)
        .expect("proposal path should refuse the same payload");

        assert_eq!(
            execute_why, proposal_why,
            "the operator-signed path and the autonomous path must refuse the \
             same call in the same words. The asymmetry that ran the wrong way \
             — signature path defended, autonomous path open — is the finding \
             of SEAM-VERIFICATION-GAP-2026-10 §4.2."
        );
    }

    /// D4's behavioural exit.
    ///
    /// The 2026-09-30 election of `qwen3.8:27b-mlx` recorded
    /// `shadow_start | reasoning=qwen3:8b` — the model being replaced, not the
    /// one under test. `reconfigure_inference` reverts config inside the
    /// shadow branch, so `changes.reasoning_model.to` is the *outgoing* model;
    /// the load-bearing name is the candidate. This asserts the receipt the
    /// dispatch actually wrote, which is the only place the defect was
    /// visible.
    #[tokio::test]
    async fn the_opening_receipt_of_an_election_names_the_candidate() {
        let (executor, _dir) = fixture();
        let params = serde_json::json!({ "reasoning_model": CANDIDATE });

        executor
            .dispatch_tool("self_configure", &params)
            .await
            .expect("election dispatch");

        let events = chain_events(&executor);
        let start = events
            .iter()
            .find(|e| e.starts_with("regent:config:inference:shadow_start"))
            .unwrap_or_else(|| {
                panic!("an election must open with a shadow_start receipt; chain: {events:?}")
            });

        assert!(
            start.contains(&format!("candidate={CANDIDATE}")),
            "the opening receipt must name the candidate under evaluation. \
             Got: {start}"
        );
        assert!(
            !start.contains(&format!("reasoning={ACTIVE_REASONING}")),
            "the opening receipt must not name the model being replaced as \
             though it were the subject of the election — that is the \
             2026-09-30 defect verbatim. Got: {start}"
        );
    }

    /// D1's behavioural exit, which the same fixture closes for free.
    ///
    /// Before D1, a `self_configure` naming the already-active model emitted a
    /// three-receipt shadow ceremony for a no-op.
    #[tokio::test]
    async fn a_request_that_changes_nothing_writes_nothing() {
        let (executor, _dir) = fixture();
        let params = serde_json::json!({ "reasoning_model": ACTIVE_REASONING });

        let result = executor
            .dispatch_tool("self_configure", &params)
            .await
            .expect("no-change dispatch");

        assert_eq!(
            result["status"].as_str(),
            Some("no_change"),
            "electing the already-active model is not an election"
        );
        assert!(
            result["candidate"].is_null(),
            "a request that changes nothing names no candidate"
        );
        assert!(
            chain_events(&executor).is_empty(),
            "a no-op must write no receipt. The chain is the substrate's \
             memory; a ceremony recorded for a no-op is a false memory."
        );
    }
}
