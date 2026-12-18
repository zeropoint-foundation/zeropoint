//! Discipline: the tool-lifecycle vocabulary is parsed in exactly one way.
//!
//! # Why
//!
//! A chain event is `<family> <payload>` — a colon-delimited identity, then a
//! space-delimited free-form tail. `zp_core::EventFacts::parse` is the one
//! place that knows where the identity ends. A consumer that reaches for
//! `event.strip_prefix("tool:…")` on the raw string is re-deriving that
//! boundary, and it gets it wrong the moment a producer carries detail.
//!
//! `emit_tool_receipt` began appending its detail to the event string on
//! 2026-08-06. On 2026-09-09, registering Ollama as a governed tool required
//! writing the first test that fed a real producer's output to its real
//! consumer, and it found eight sites still splitting the raw string. Five
//! were wrong in a way that changes an answer:
//!
//! - `tool_state::derive_system_state` keyed tools by name-plus-payload, so
//!   every detail-bearing receipt minted a phantom tool
//!   (`"goose launch_method=cli storage=vault"`) and the real tool's timeline
//!   lost the event.
//! - `zp_officers::chain_reads::classify_tool_lifecycle` returned the same
//!   string as `tool_name`, and Forge puts that into
//!   `ProposedMutation::RestartTool { tool }` — a mutation proposal naming a
//!   tool that cannot exist.
//! - `tool_chain::latest_receipt_id_on_wire` matched with `ends_with`, which a
//!   payload defeats, reporting "no receipt on the wire" for receipts that
//!   were on it.
//! - `onboard::preflight` built its freshness set from the payload-bearing
//!   name, so no preflight could ever count as fresh.
//! - `query_bead_zeros` produced the `known_tools` list that `zp scan` compares
//!   against for typosquatting — names no tool can equal.
//!
//! Two more were the same shape in less load-bearing places
//! (`query_tool_readiness`, `extract_tool_name_from_event` — a function whose
//! entire job is to answer "which tool", answering
//! `"goose launch_method=cli storage=vault"`), and one,
//! `extract_lifecycle_event_type`, was correct only by accident: it slices
//! before the tool name, so the payload fell outside the window. It goes
//! through the parser now too, because "correct by accident" is precisely what
//! the other seven were until a producer started carrying detail.
//!
//! Every one failed silently and in the reassuring direction: a well-formed
//! state object about a thing that does not exist, or an absence reported
//! where there was a presence. None was visible from the producer or the
//! consumer alone.
//!
//! # Scope, and what is deliberately not covered
//!
//! This pin covers the `tool:` vocabulary only. That is where a mis-parsed
//! identity becomes a *name a mutation acts on*, so it is the scope where the
//! cost is highest and the audit is complete.
//!
//! Twelve further sites (thirteen lines) do raw colon-surgery on other
//! vocabularies —
//! `epoch:anchored:`, `delegation:granted:`, `officer:`, `invariant:`,
//! `provider:canonicalized:`, and the `splitn(4, ':')` calls in
//! `analysis.rs` and `narration.rs`. They are enumerated by file and line in
//! `docs/review/substrate-standing-followups.md` rather than left as a count
//! in a comment: each needs checking against whether its producers carry
//! payload, and widening this pin before that survey is done would be
//! asserting a conclusion nobody has measured. `boundary.rs`'s
//! `extract_event_prefix` is outside the `tool:` scope but was fixed in the
//! same pass, because the heartbeat this pin arrived with makes it wrong: its
//! `take(2)` keeps the payload for any two-segment family, and
//! `substrate:heartbeat cadence_s=60 uptime_s=N` is one — 1,440 new "domains"
//! a day feeding S4 domain clustering, which would then have been measuring
//! uptime.
//!
//! Runtime companions:
//! `tool_state::tests::detail_in_the_event_string_does_not_become_part_of_the_tool_name`,
//! `chain_reads::tests::the_tool_name_stops_where_the_payload_starts`,
//! `boundary::tests::a_two_segment_family_does_not_cluster_by_its_payload`.

use zp_discipline::Discipline;

#[test]
fn tool_identity_is_not_carved_out_of_a_raw_event_string() {
    Discipline::new("tool_identity_is_not_carved_out_of_a_raw_event_string")
        .cite_invariant(
            "P8 (one canonical path per substrate concern); \
             MODEL-ADMISSION-PIPELINE §10.6 (producer-consumer agreement)",
        )
        .rationale(
            "A chain event is `<family> <payload>`. Carving a tool name out of the raw \
             string absorbs the payload into the name, and that name reaches \
             ProposedMutation::RestartTool. Parse with zp_core::EventFacts::parse and \
             use its `family`.",
        )
        .scan_extensions(&["rs"])
        .forbid_pattern(r#"\bevent\.strip_prefix\s*\(\s*"tool:"#)
        .forbid_pattern(r#"\bevent\.splitn\s*\(\s*\d+\s*,\s*':'"#)
        // The definition of the boundary.
        .allow_path("crates/zp-core/src/event.rs")
        // Discipline pins quote the forbidden shapes in prose.
        .allow_path("crates/zp-discipline/tests/")
        // Surveyed above, not yet audited — see "Scope".
        .allow_path("crates/zp-cli/src/secure.rs")
        .allow_path("crates/zp-server/src/analysis.rs")
        .skip_lines_containing("//")
        .assert();
}
