//! The Regent struct — the apex cognitive entity.
//!
//! The Regent is the operator's primary agent. It holds the cognitive
//! loop, the persona, the memory store, and the inference backend.
//! It does not hold mutable references to the chain or the gate —
//! those are passed in per-cycle, same pattern as officers.

use tracing::{debug, info, warn};

// Prompt templates loaded at compile time from prompts/ directory.
// Override at runtime by placing files in ~/ZeroPoint/assets/prompts/.
const PROMPT_UNIFIED_SYSTEM: &str = include_str!("../prompts/unified_system.md");
const PROMPT_UNIFIED_TOOLS: &str = include_str!("../prompts/unified_tools.md");
const PROMPT_UNIFIED_NO_TOOLS: &str = include_str!("../prompts/unified_no_tools.md");
const PROMPT_ROUTING_TOOLS: &str = include_str!("../prompts/routing_with_tools.md");
const PROMPT_ROUTING_NO_TOOLS: &str = include_str!("../prompts/routing_no_tools.md");
const PROMPT_COMPOSE: &str = include_str!("../prompts/compose.md");

/// The one renderer for compose.md's `{now_section}`. Both the production
/// composer and the evaluation battery go through it, so the clock the
/// battery grades a model against is the same shape the Regent sees in
/// service.
pub(crate) fn render_now_section(at: chrono::DateTime<chrono::Utc>) -> String {
    render_now_section_in(at, &chrono::Local)
}

/// The clock in a named zone. "Yesterday" is the operator's yesterday: at
/// 02:29 UTC on 2026-09-11 — 19:29 the evening before, where the operator
/// sat — a UTC clock had already turned the page, and a query for "those
/// grants from yesterday" silently became a query about a different day.
/// The server runs on the operator's machine, so its local zone is theirs.
pub(crate) fn render_now_section_in<Tz: chrono::TimeZone>(
    at: chrono::DateTime<chrono::Utc>,
    zone: &Tz,
) -> String
where
    Tz::Offset: std::fmt::Display,
{
    let local = at.with_timezone(zone);
    format!(
        "The current time is {} ({}, UTC{}). Yesterday was {}.",
        local.format("%Y-%m-%dT%H:%M:%S%:z"),
        local.format("%A"),
        local.format("%:z"),
        (local.clone() - chrono::Duration::days(1)).format("%Y-%m-%d"),
    )
}

#[cfg(test)]
mod now_section_tests {
    use super::*;

    #[test]
    fn yesterday_is_the_operators_yesterday_not_utcs() {
        // 02:29 UTC on the 11th is 19:29 on the 10th at -07:00.
        let at = chrono::NaiveDateTime::parse_from_str("2026-09-11T02:29:54", "%Y-%m-%dT%H:%M:%S")
            .unwrap()
            .and_utc();
        let pdt = chrono::FixedOffset::west_opt(7 * 3600).unwrap();
        let rendered = render_now_section_in(at, &pdt);
        assert!(rendered.contains("2026-09-10T19:29:54-07:00"), "{rendered}");
        assert!(rendered.contains("Yesterday was 2026-09-09"), "{rendered}");
        assert!(rendered.contains("Thursday"), "{rendered}");

        let utc_rendered = render_now_section_in(at, &chrono::Utc);
        assert!(
            utc_rendered.contains("Yesterday was 2026-09-10"),
            "{utc_rendered}"
        );
    }
}
const PROMPT_PROPOSE: &str = include_str!("../prompts/propose.md");

use crate::config::RegentConfig;
use crate::context::{
    ChainSnapshot, CockpitSource, CognitiveContext, DelegationSummary, FindingSummary,
    MemoryFragment, OperatorInput, SovereignIdentity, SystemAwareness,
};
use crate::corrections::CorrectionIndex;
use crate::error::RegentError;
use crate::inference::{ChatMessage, InferenceBackend, InferenceRequest};
use crate::intent::Intent;
use crate::memory::MemoryStore;
use crate::persona::Persona;

use zp_officers::finding::Finding;
use zp_officers::officer::ChainReader;

// ── Cognitive Input Plane composition constants ─────────────────────────────

/// Matrix specification version (per COGNITIVE-INPUT-PLANE-2026-07.md §"Layer A / Layer B split").
/// Bumped when composition rules change via canonicalization ceremony.
// v1.1 (2026-09-07): added substrate_map_facets + substrate_maps_hash to
// CompositionSummary — the Regent now perceives the four regenerated maps
// (connections, sources, architecture, discipline pins) as a Tier 2 class.
const COGNITIVE_INPUT_MATRIX_VERSION: &str = "v1.1";

/// Upper bound on standing-correction chain query. Standing corrections are rare
/// operator events; 1024 comfortably covers even a mature substrate's active
/// correction corpus while bounding query cost.
const CORRECTION_SEARCH_LIMIT: usize = 1024;
/// Pending proposals shown to the Regent per cycle, newest first.
const PENDING_APPROVALS_LIMIT: usize = 12;

/// Bound on the number of standing corrections presented at Tier 1 in a single
/// cycle. Set high enough to include realistic full active-correction sets while
/// bounding the context-window impact under adversarial correction floods.
const TIER1_CORRECTION_LIMIT: usize = 32;

/// Chain-search bound for bedrock invariant receipts.
///
/// Every boot emits one per invariant, so this covers roughly the last hundred
/// boots at the current set size — deep enough that the most recent observation
/// of each is always present, bounded so a long-lived chain does not make the
/// query unbounded.
const GROUND_SEARCH_LIMIT: usize = 512;

/// Cheap categorisation of what triggered this perception, for composition receipts.
fn perception_invocation_reason(
    operator_input: &Option<OperatorInput>,
    work_arc: &Option<crate::context::WorkArc>,
    has_tool_results: bool,
) -> String {
    if operator_input.is_some() {
        "operator_directive".to_string()
    } else if work_arc.is_some() {
        "work_arc_continuation".to_string()
    } else if has_tool_results {
        "tool_dispatch_narration".to_string()
    } else {
        "autonomous_cycle".to_string()
    }
}

/// Cognitive mode per COGNITIVE-MODE-AND-AGENCY-2026-07.md §3.
///
/// Two modes are reachable today. Committed and Reactive are specified and
/// blocked on subsystems that do not exist (`regent:commitment:*`, breaker
/// state reaching the invocation reason) — see that doc's §3 table. Do not
/// invent mappings for them here; that would be a capability claim the
/// runtime cannot support.
///
/// `"continuation"` is a placeholder, not a mode — it marks that a
/// continuation cycle (`work_arc_continuation` / `tool_dispatch_narration`)
/// should inherit the mode of the cycle that opened the flow, per §3.1. No
/// flow tracking exists yet (m2), so resolution against the preceding act
/// receipt is deferred to the analysis layer rather than guessed here.
pub(crate) fn cognitive_mode(invocation_reason: &str) -> &'static str {
    match invocation_reason {
        "operator_directive" => "conversational",
        "autonomous_cycle" => "stewardship",
        "work_arc_continuation" | "tool_dispatch_narration" => "continuation",
        _ => "unknown",
    }
}

/// Render active standing corrections into a Tier 1 system-prompt section.
///
/// Standing corrections are chain-anchored operator claims that persist across
/// cognitive cycles. They live in the system prompt (above operator directive
/// in the user prompt) so they get the boundary-weight LLMs give to prompt
/// tops — per COGNITIVE-INPUT-PLANE-2026-07.md §"Priority ordering IS signal".
///
/// Returns an empty string when no corrections are active — the template's
/// `{standing_corrections_section}` placeholder disappears cleanly.
fn build_standing_corrections_section(context: &CognitiveContext) -> String {
    if context.standing_corrections.is_empty() {
        return String::new();
    }

    let mut out = String::from("STANDING CORRECTIONS (chain-anchored, operator-signed; these override any default behavior):\n");
    for active in &context.standing_corrections {
        let c = &active.correction;
        let type_label = match c.correction_type {
            crate::corrections::CorrectionType::Factual => "FACT",
            crate::corrections::CorrectionType::Boundary => "BOUNDARY",
            crate::corrections::CorrectionType::Prohibition => "PROHIBITION",
            crate::corrections::CorrectionType::Preference => "PREFERENCE",
        };
        out.push_str(&format!(
            "  • [{}] {} (priority {}): {}",
            type_label, c.domain, c.priority, c.content.assertion
        ));
        if let Some(ref neg) = c.content.negation {
            out.push_str(&format!("\n      DO NOT: {}", neg));
        }
        out.push('\n');
    }
    out.push_str(
        "These corrections are load-bearing; violating them contradicts operator authority.",
    );
    out
}

/// Render the Regent's own outstanding proposals.
///
/// Empty string when nothing is pending — silence is the correct rendering
/// of nothing (see the trajectory note below). When something is pending the
/// section says three things: these exist, do not propose them again, and
/// list them if asked.
fn build_pending_approvals_section(context: &CognitiveContext) -> String {
    if context.pending_approvals.is_empty() {
        // Not silence. The "silence is the correct rendering of nothing"
        // rule below is about instrumentation; the state of her own queue is
        // a fact she is asked for. Without this line, asked "bring up any
        // pending proposals" on 2026-11-22 with none pending, she went to
        // chain_query and hedged ("would you like me to check another data
        // source?") instead of saying so.
        return match context.approvals_last_read {
            Some(t) => format!(
                "YOUR PROPOSALS AWAITING THE OPERATOR: none pending. The operator last opened the \
                 queue {}. If asked, say exactly that; do not go looking elsewhere.\n",
                t.to_rfc3339()
            ),
            None => "YOUR PROPOSALS AWAITING THE OPERATOR: none pending; the operator has never \
                     opened the queue. If asked, say exactly that.\n"
                .to_string(),
        };
    }
    let now = context.assembled_at;
    let last_read = context.approvals_last_read;
    let unseen = context
        .pending_approvals
        .iter()
        .filter(|r| last_read.is_none_or(|t| r.requested_at > t))
        .count();
    let mut out = format!(
        "YOUR PROPOSALS AWAITING THE OPERATOR — {} pending, {} not yet seen by the operator{} \
         (already asked; do NOT propose these again in any wording or through any other tool; \
         if the operator asks what is pending, list these with seen/unseen):\n",
        context.pending_approvals.len(),
        unseen,
        match last_read {
            Some(t) => format!("; operator last opened the queue {}", t.to_rfc3339()),
            None => "; the operator has never opened the queue".to_string(),
        }
    );
    for r in &context.pending_approvals {
        let age_h = (now - r.requested_at).num_minutes().max(0) as f64 / 60.0;
        let short = &r.request_hash[..12.min(r.request_hash.len())];
        let via = r
            .enactment
            .as_ref()
            .map(|e| format!(" via {}", e.tool))
            .unwrap_or_default();
        let seen = if last_read.is_none_or(|t| r.requested_at > t) {
            "UNSEEN"
        } else {
            "seen"
        };
        out.push_str(&format!(
            "  • {short} [{seen}] (asked {age_h:.1}h ago{via}): {}\n",
            crate::text::preview(&r.action, 160)
        ));
    }
    out.push_str(
        "A proposal stays pending until the operator grants, denies, or it lapses after a day. \
         Silence is not a prompt to rephrase. A proposal that asks the operator to approve, \
         deny or triage another proposal is refused at intake and never reaches the queue: \
         the answer to a pending request comes from the operator alone.",
    );
    if let Some((count, newest)) = &context.recent_repetition {
        out.push_str(&format!(
            "\nTHE CHAIN HAS RECORDED YOU PROPOSING THE SAME THING {count} TIMES IN THE LAST DAY \
             (newest {newest}). Do not propose it again. If it matters, say once that it is \
             waiting on the operator.",
        ));
    }
    out
}

/// Render the active trajectory — what thread of work this cycle is inside.
///
/// Returns an empty string when there is no trajectory, and the caller pushes
/// nothing. The alternative, a line reading "no active trajectory", tells a
/// small model that its own bookkeeping is a topic; the observed failure mode
/// in this file's history is a model answering about its instrumentation
/// instead of about the operator's question. Silence is the correct rendering
/// of nothing.
///
/// Placed low in the prompt, below the operator request and below officer
/// findings. This is orientation, not instruction: it says what the work has
/// been about, and it must never outrank what the operator just asked. The
/// idle time is stated because a trajectory last touched four days ago is a
/// different claim from one touched four minutes ago, and the title alone
/// cannot carry that difference.
fn build_trajectory_section(context: &CognitiveContext) -> String {
    let Some(t) = context.ontology_trajectory.as_ref() else {
        return String::new();
    };
    let idle = if t.idle_secs < 90 {
        "just now".to_string()
    } else if t.idle_secs < 5400 {
        format!("{} minutes ago", t.idle_secs / 60)
    } else if t.idle_secs < 172_800 {
        format!("{} hours ago", t.idle_secs / 3600)
    } else {
        format!("{} days ago", t.idle_secs / 86_400)
    };
    format!(
        "CURRENT WORK THREAD (from the substrate's own record, not memory):\n  • {} — {}, \
last activity {}, {} receipt{} attributed.\n  This is context for orientation. If the operator's \
request is about something else, answer the request.",
        t.title,
        t.status,
        idle,
        t.receipt_count,
        if t.receipt_count == 1 { "" } else { "s" },
    )
}

/// Render bedrock invariants — whether the substrate she is standing on holds.
///
/// Placed above standing corrections in the composed prompt, which is the only
/// thing in Tier 1 that outranks them. A correction tells her what is true about
/// the world; a violated invariant tells her the floor is missing. Reasoning
/// carefully within a corrected frame, on a substrate whose credential store has
/// vanished, is worse than not reasoning at all — it produces confident output
/// resting on premises that no longer hold.
///
/// Violations only. The verified ones are chain-anchored and counted in the
/// composition record, and putting six lines of *everything is fine* at the top
/// of every cycle would push the operator's directive further from the boundary
/// where attention actually lands (§III.21). Silence here means intact, and the
/// composition summary is where "the check ran and found nothing" is evidenced.
///
/// Returns an empty string when everything holds, so the template placeholder
/// disappears cleanly — same convention as the corrections section.
fn build_substrate_ground_section(context: &CognitiveContext) -> String {
    let violations: Vec<_> = context
        .substrate_ground
        .iter()
        .filter(|g| g.is_violation())
        .collect();

    // Logged before the early return, unconditionally.
    //
    // The first version of this sat below the `violations.is_empty()` branch,
    // which made "never called" and "called, nothing to show" produce the same
    // silence — an instrument that cannot observe the case it was added for.
    // Distinguishing them is the whole question: no line means this path is not
    // the one composing her prompt; `ground_total = 0` means the context
    // reaching the composer is not the context the summary counted; and
    // `violations = 1` with a section emitted means it is in the prompt and
    // carries no weight. Three different fixes.
    info!(
        ground_total = context.substrate_ground.len(),
        violations = violations.len(),
        "substrate ground section evaluated"
    );

    if violations.is_empty() {
        return String::new();
    }

    let mut out =
        String::from("SUBSTRATE INTEGRITY — the following premises DO NOT currently hold:\n");
    for g in violations {
        // Age matters: bedrock evaluates at boot, so a violation may predate
        // anything in this cycle. "The vault is missing" and "the vault was
        // missing when this machine booted nine hours ago" are different
        // claims, and the detail text is present-tense in both cases.
        let age = if g.age_secs < 90 {
            "just now".to_string()
        } else if g.age_secs < 5400 {
            format!("{} min ago", g.age_secs / 60)
        } else {
            format!("{} h ago", g.age_secs / 3600)
        };
        out.push_str(&format!(
            "  • [{}] {} — {} (observed {})\n",
            g.severity, g.invariant, g.detail, age
        ));
    }
    out.push_str(
        "These are facts about your own substrate, not findings about the world. \
         Do not assert that an affected surface is working, and say plainly that \
         the premise is broken if asked to act on it.",
    );

    out
}

/// The Regent — ZeroPoint's apex cognitive entity.
///
/// Governs on behalf of the sovereign operator. Its authority is
/// always delegated, never inherent. Every action is chain-anchored
/// and officer-observed.
/// Why a cycle deliberates, or that it does not.
///
/// Decided once per cycle in [`Regent::begin_cycle`] and reported on the chain,
/// so the wake policy is legible from the record rather than inferable from a
/// conjunction of early returns. That opacity is what let 25,335 consecutive
/// cycles skip inference unnoticed (SEAM-006).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wake {
    /// Nothing changed and no schedule fired. Short-circuit before inference.
    Quiet,
    /// The officer-finding set differs from the previous cycle — something
    /// appeared, cleared, or changed severity.
    Novelty,
    /// Scheduled deliberation. The floor that stops a static substrate from
    /// going indefinitely without a considered view.
    Scheduled,
}

impl Wake {
    /// Short marker for the chain event string.
    pub fn as_str(self) -> &'static str {
        match self {
            Wake::Quiet => "quiet",
            Wake::Novelty => "novelty",
            Wake::Scheduled => "scheduled",
        }
    }

    /// Whether this cycle should run inference.
    pub fn deliberates(self) -> bool {
        !matches!(self, Wake::Quiet)
    }
}

pub struct Regent {
    /// Configuration.
    config: RegentConfig,

    /// The ZpConfig-derived authority for `reasoning_model` / `routing_model`
    /// (HARNESS-SEAM S4 unification, 2026-09-01), captured once at
    /// construction. `clear_operator_pin()` and `reconfigure_inference()`'s
    /// `"auto"` branches reset `config` back to these values rather than
    /// calling a bare `RegentConfig::default()` (which no longer exists) --
    /// this is what lets those `&mut self` methods reach the authority
    /// without needing a `ZpConfig` in scope.
    default_config: RegentConfig,

    /// The persona — shapes how the Regent communicates.
    persona: Persona,

    /// Persistent memory across cognitive cycles.
    memory: MemoryStore,

    /// Local inference backend.
    inference: InferenceBackend,

    /// The sovereign operator's identity, loaded from Genesis at startup.
    /// None only if genesis.json doesn't exist or is malformed.
    sovereign: Option<SovereignIdentity>,

    /// How many cycles have run since startup.
    cycle_count: u64,

    /// Fingerprints of the officer-finding sets recently deliberated on,
    /// newest last, at most `RECENT_FINDING_SETS`.
    ///
    /// Novelty, not severity, is what wakes the Regent — see `Wake`. Empty
    /// before the first cycle, which makes the first cycle after every start
    /// novel by definition and therefore deliberative. That is deliberate: a
    /// restart is exactly when the standing picture should be re-read.
    ///
    /// A *set* of recent fingerprints rather than the previous one: until
    /// 2026-09-12 novelty meant "differs from last cycle", so a finding set
    /// that flapped A→B→A→B — a tool reported down, then up, then down —
    /// was novel every single cycle. Measured that night: the Regent
    /// deliberated on nearly every cycle for seven hours and ran a read
    /// tool every two to five minutes against the same two findings. A set
    /// it has seen in the last `RECENT_FINDING_SETS` cycles is not news.
    recent_finding_fingerprints: std::collections::VecDeque<u64>,

    /// Why this cycle is deliberating, or that it is not. Set by
    /// [`Regent::begin_cycle`], read by `reason()`.
    wake: Wake,

    /// Model dossier corpus — the router's evidence base.
    /// Loaded at startup from `models/*/model_dossier.toml`.
    /// None if no dossiers exist or the router is not yet active.
    dossier_corpus: Option<std::sync::Arc<crate::routing::DossierCorpus>>,

    /// Operator's explicit model pin — set via self_configure, cleared via
    /// self_configure with model="auto". When set, the router respects this
    /// over dossier scoring. When None, the router scores freely.
    operator_pin: Option<OperatorModelPin>,

    /// Read handle on the ontology the Cartographer writes.
    ///
    /// `None` until `attach_ontology` is called, and `None` is a working
    /// state, not a degraded one: with the Cartographer disabled there is
    /// nothing to read, and perceive() composes exactly as it did before.
    /// That is the point of attaching it separately from construction — the
    /// consumer is provably in place and exercised before the producer is
    /// switched on, per the ordering in MODEL-ADMISSION-PIPELINE-2026-08
    /// §10.6 and `docs/handoffs/substrate-sequencing-2026-08.md` §S2.
    ///
    /// Read-only by construction: nothing in zp-regent calls a mutating
    /// method on it, and nothing should. The Cartographer owns the write
    /// side. Two writers to one store is how a hash-linked chain and its
    /// derived view drift apart without either one being wrong.
    ontology: Option<std::sync::Arc<zp_ontology::store::OntologyStore>>,

    /// Reader on the four substrate maps regenerated by the post-commit
    /// hook. `None` until `attach_substrate_maps` is called; a working
    /// state, not degraded — perceive() composes exactly as it did before
    /// the reader existed. Attached separately from construction for the
    /// same reason as `ontology`: consumer provably in place and exercised
    /// before we lean on it downstream.
    ///
    /// Read-only by construction. The map tools own the write side (they
    /// are Python scripts run from the post-commit hook, not Rust code
    /// paths). Two writers to one map is how the reader's freshness
    /// signal (`SubstrateMapsSummary::agreement`) becomes uninterpretable.
    substrate_maps: Option<std::sync::Arc<crate::substrate_maps::SubstrateMapsReader>>,
}

/// An operator's explicit model selection — distinct from config defaults.
/// Set when the operator actively chooses a model via self_configure.
/// The receipt on chain provides audit trail; this is the operational state.
#[derive(Debug, Clone)]
pub struct OperatorModelPin {
    /// The pinned reasoning model (e.g. "zai-org/GLM-5.2").
    pub reasoning_model: Option<String>,
    /// The pinned routing model, if separately pinned.
    pub routing_model: Option<String>,
    /// When the pin was set (for informational purposes).
    pub pinned_at: chrono::DateTime<chrono::Utc>,
    /// Pin lifecycle status — evaluating, active, or rejected.
    pub status: PinStatus,
}

/// Pin lifecycle states for shadow-first model switching.
///
/// When the operator requests a model change, the pin enters `Evaluating`
/// while the validation battery runs against one or more candidates.
/// The groomed model stays active during this phase. On battery completion,
/// the best candidate is promoted to `Active` or findings are surfaced.
/// The operator can force-cut at any time, bypassing the shadow phase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinStatus {
    /// Shadow evaluation in progress. The `active_model` continues serving
    /// inference; one or more candidates are being validated in parallel.
    Evaluating {
        candidates: Vec<ShadowCandidate>,
        active_model: String,
    },
    /// Pin is live — this model serves inference.
    Active,
    /// Shadow evaluation completed with findings. The active model
    /// (pre-switch) remains in use until the operator acts.
    Rejected {
        candidate_model: String,
        reason: String,
    },
}

/// A candidate model under shadow evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowCandidate {
    /// The model identifier (e.g. "zai-org/GLM-5.2").
    pub model: String,
    /// Current evaluation state.
    pub state: ShadowCandidateState,
}

/// Per-candidate evaluation state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShadowCandidateState {
    /// Battery not yet started.
    Pending,
    /// Battery in progress.
    Running,
    /// Battery passed — eligible for promotion.
    Passed,
    /// Battery failed.
    Failed { reason: String },
}

impl Regent {
    /// Create a new Regent from configuration.
    ///
    /// `sovereign` is loaded once at startup (in `spawn_regent`) and
    /// threaded through — the Regent never loads it independently.
    /// This eliminates the dual-load redundancy and ensures one
    /// sovereign identity for the entire process.
    ///
    /// `gate_signer` is threaded the same way and for the same reason: it is
    /// derived once in `AppState::init`, beside the verifier's `expected_kid`
    /// and from the same sovereign-root load, so signer and verifier cannot
    /// drift. `None` pre-Genesis. It goes to the inference backend rather
    /// than onto `RegentConfig` — it is a live capability, not configuration.
    ///
    /// `proxy_base` (W5 3c) is the substrate's own address — e.g.
    /// `http://127.0.0.1:17010`, no path — threaded the same way as
    /// `gate_signer` and for the same reason: it goes straight to the
    /// inference backend, which is the only thing that needs it, rather than
    /// onto `RegentConfig`. See `ServerRegentConfig::proxy_base` in
    /// `zp-server` for where it is computed.
    pub fn new(
        config: RegentConfig,
        default_config: RegentConfig,
        data_dir: &std::path::Path,
        sovereign: Option<SovereignIdentity>,
        gate_signer: Option<std::sync::Arc<dyn zp_core::provider::RequestSigner>>,
        proxy_base: String,
    ) -> Self {
        let inference = InferenceBackend::new(&config, gate_signer, proxy_base);
        let memory = MemoryStore::new(data_dir);
        let persona = Persona {
            name: config.display_name.clone(),
            ..Persona::default()
        };

        // If config models differ from the ZpConfig-derived authority, the
        // operator set them explicitly — treat as a startup pin.
        let has_reasoning_pin = config.reasoning_model != default_config.reasoning_model;
        let has_routing_pin = config.routing_model != default_config.routing_model;
        let operator_pin = if has_reasoning_pin || has_routing_pin {
            Some(OperatorModelPin {
                reasoning_model: if has_reasoning_pin {
                    Some(config.reasoning_model.clone())
                } else {
                    None
                },
                routing_model: if has_routing_pin {
                    Some(config.routing_model.clone())
                } else {
                    None
                },
                pinned_at: chrono::Utc::now(),
                status: PinStatus::Active,
            })
        } else {
            None
        };

        Self {
            config,
            default_config,
            persona,
            memory,
            inference,
            sovereign,
            cycle_count: 0,
            recent_finding_fingerprints: std::collections::VecDeque::new(),
            wake: Wake::Quiet,
            dossier_corpus: None,
            operator_pin,
            ontology: None,
            substrate_maps: None,
        }
    }

    /// Attach the model dossier corpus for inference routing.
    pub fn set_dossier_corpus(&mut self, corpus: std::sync::Arc<crate::routing::DossierCorpus>) {
        self.dossier_corpus = Some(corpus);
    }

    /// Attach a read handle on the ontology store.
    ///
    /// Safe to call whether or not the Cartographer is enabled: an empty
    /// store yields `None` from every read and the composed prompt is
    /// byte-identical to one composed without a store at all.
    pub fn attach_ontology(&mut self, store: std::sync::Arc<zp_ontology::store::OntologyStore>) {
        self.ontology = Some(store);
    }

    /// Whether an ontology handle is attached. Exists so the caller can
    /// report the wiring without reaching into the field, and so a test can
    /// assert the consumer is present independently of there being anything
    /// to consume.
    pub fn has_ontology(&self) -> bool {
        self.ontology.is_some()
    }

    /// Attach a reader for the four substrate maps.
    ///
    /// Safe to call whether or not the maps have been regenerated: an
    /// empty workspace yields `None` from `read()` and the composed
    /// prompt is byte-identical to one composed without a reader at all.
    /// See `crate::substrate_maps` for the shape of what gets perceived.
    pub fn attach_substrate_maps(
        &mut self,
        reader: std::sync::Arc<crate::substrate_maps::SubstrateMapsReader>,
    ) {
        self.substrate_maps = Some(reader);
    }

    /// Whether a substrate-maps reader is attached. Mirror of
    /// `has_ontology` — a wiring probe, independent of whether the reader
    /// currently resolves any facet.
    pub fn has_substrate_maps(&self) -> bool {
        self.substrate_maps.is_some()
    }

    /// Clear the operator pin — router scores freely from dossier corpus.
    /// Also resets config models to compiled defaults so route_from_config
    /// doesn't accidentally use a stale pinned model name.
    pub fn clear_operator_pin(&mut self) {
        self.operator_pin = None;
        self.config.reasoning_model = self.default_config.reasoning_model.clone();
        self.config.routing_model = self.default_config.routing_model.clone();
    }

    /// Promote a shadow candidate to active — the validation battery passed.
    /// Updates config models and sets PinStatus::Active.
    /// Returns the promoted model name, or None if not evaluating.
    /// Promote a passing shadow candidate to active. Returns the prior
    /// active model name (for receipt/logging), or None if not evaluating.
    pub fn promote_shadow_candidate(&mut self, model: &str) -> Option<String> {
        let pin = self.operator_pin.as_mut()?;
        match &pin.status {
            PinStatus::Evaluating {
                candidates,
                active_model,
            } => {
                if !candidates.iter().any(|c| c.model == model) {
                    return None;
                }
                let prior = active_model.clone();
                self.config.reasoning_model = model.to_string();
                pin.reasoning_model = Some(model.to_string());
                pin.status = PinStatus::Active;
                pin.pinned_at = chrono::Utc::now();
                info!(model = %model, prior = %prior, "shadow candidate promoted to active");
                Some(prior)
            }
            _ => None,
        }
    }

    /// Reject a shadow candidate — mark it as failed in the candidate list.
    /// If all candidates are now failed, transition the pin to Rejected.
    /// Returns the candidate model name, or None if not evaluating.
    pub fn reject_shadow_candidate(&mut self, model: &str, reason: String) -> Option<String> {
        let pin = self.operator_pin.as_mut()?;
        match &mut pin.status {
            PinStatus::Evaluating { candidates, .. } => {
                // Mark the specific candidate as failed.
                for c in candidates.iter_mut() {
                    if c.model == model {
                        c.state = ShadowCandidateState::Failed {
                            reason: reason.clone(),
                        };
                    }
                }
                // If all candidates have resolved (passed or failed), check if
                // any passed. If none passed, transition to Rejected.
                let all_resolved = candidates.iter().all(|c| {
                    matches!(
                        c.state,
                        ShadowCandidateState::Passed | ShadowCandidateState::Failed { .. }
                    )
                });
                if all_resolved {
                    let any_passed = candidates
                        .iter()
                        .any(|c| matches!(c.state, ShadowCandidateState::Passed));
                    if !any_passed {
                        let summary = candidates
                            .iter()
                            .filter_map(|c| match &c.state {
                                ShadowCandidateState::Failed { reason } => {
                                    Some(format!("{}: {}", c.model, reason))
                                }
                                _ => None,
                            })
                            .collect::<Vec<_>>()
                            .join("; ");
                        pin.status = PinStatus::Rejected {
                            candidate_model: model.to_string(),
                            reason: summary,
                        };
                    }
                }
                info!(model = %model, "shadow candidate rejected");
                Some(model.to_string())
            }
            _ => None,
        }
    }

    /// Mark a shadow candidate as passed.
    pub fn pass_shadow_candidate(&mut self, model: &str) {
        if let Some(ref mut pin) = self.operator_pin {
            if let PinStatus::Evaluating { candidates, .. } = &mut pin.status {
                for c in candidates.iter_mut() {
                    if c.model == model {
                        c.state = ShadowCandidateState::Passed;
                    }
                }
            }
        }
    }

    /// Get the list of candidates currently under shadow evaluation.
    pub fn shadow_candidates(&self) -> Vec<&ShadowCandidate> {
        match &self.operator_pin {
            Some(OperatorModelPin {
                status: PinStatus::Evaluating { candidates, .. },
                ..
            }) => candidates.iter().collect(),
            _ => vec![],
        }
    }

    /// Check if the Regent is currently shadow-evaluating any model.
    pub fn is_shadow_evaluating(&self) -> bool {
        matches!(
            &self.operator_pin,
            Some(OperatorModelPin {
                status: PinStatus::Evaluating { .. },
                ..
            })
        )
    }

    /// Set the pin to Evaluating state — used by chain reconstitution
    /// when a shadow_start receipt is found without a subsequent result.
    pub fn set_shadow_evaluating(
        &mut self,
        candidate: String,
        active: String,
        routing: Option<String>,
    ) {
        self.operator_pin = Some(OperatorModelPin {
            reasoning_model: Some(candidate.clone()),
            routing_model: routing,
            pinned_at: chrono::Utc::now(),
            status: PinStatus::Evaluating {
                candidates: vec![ShadowCandidate {
                    model: candidate,
                    state: ShadowCandidateState::Pending,
                }],
                active_model: active,
            },
        });
    }

    /// Set the pin to Rejected state — used by chain reconstitution
    /// when a shadow_rejected receipt is found.
    pub fn set_shadow_rejected(&mut self, candidate: String, reason: String) {
        self.operator_pin = Some(OperatorModelPin {
            reasoning_model: Some(candidate.clone()),
            routing_model: None,
            pinned_at: chrono::Utc::now(),
            status: PinStatus::Rejected {
                candidate_model: candidate,
                reason,
            },
        });
    }

    /// Apply a chain-sourced model pin. Updates both the pin and the config
    /// so the inference backend uses the right model name.
    pub fn apply_chain_pin(&mut self, reasoning: Option<String>, routing: Option<String>) {
        let pin = self.operator_pin.get_or_insert(OperatorModelPin {
            reasoning_model: None,
            routing_model: None,
            pinned_at: chrono::Utc::now(),
            status: PinStatus::Active,
        });
        if let Some(ref m) = reasoning {
            pin.reasoning_model = Some(m.clone());
            self.config.reasoning_model = m.clone();
        }
        if let Some(ref m) = routing {
            pin.routing_model = Some(m.clone());
            self.config.routing_model = m.clone();
        }
    }

    /// Resolve which model to use for a given intent category.
    ///
    /// Priority: operator pin > dossier scoring > config defaults.
    /// When pinned, the router is bypassed entirely — the operator's
    /// explicit choice takes precedence over all evidence-based scoring.
    fn resolve_model(
        &self,
        category: &crate::routing::IntentCategory,
        awareness: Option<&crate::context::SystemAwareness>,
    ) -> crate::routing::RouteDecision {
        // Operator pin takes priority over everything.
        if let Some(ref pin) = self.operator_pin {
            // During shadow evaluation, serve the active (groomed) model.
            // The candidate is being validated; the operator isn't degraded.
            let effective_model = match &pin.status {
                PinStatus::Evaluating { active_model, .. } => Some(active_model.as_str()),
                PinStatus::Rejected { .. } => {
                    // Rejected — fall through to router scoring.
                    // The pin records findings but doesn't direct inference.
                    None
                }
                PinStatus::Active => match category {
                    crate::routing::IntentCategory::Routing => pin
                        .routing_model
                        .as_deref()
                        .or(pin.reasoning_model.as_deref()),
                    _ => pin.reasoning_model.as_deref(),
                },
            };
            if let Some(model) = effective_model {
                // Derive tier from backend protocol, not model name.
                let tier = match self.inference.protocol() {
                    crate::inference::InferenceProtocol::OpenAI => {
                        crate::routing::InferenceTier::Cloud {
                            provider: self.inference.provider().name.clone(),
                        }
                    }
                    crate::inference::InferenceProtocol::Ollama => {
                        crate::routing::InferenceTier::Local
                    }
                };
                let rationale = match &pin.status {
                    PinStatus::Evaluating { candidates, .. } => {
                        let names: Vec<&str> =
                            candidates.iter().map(|c| c.model.as_str()).collect();
                        format!(
                            "operator pin (evaluating [{}]): serving {}",
                            names.join(", "),
                            model
                        )
                    }
                    _ => format!("operator pin: {}", model),
                };
                return crate::routing::RouteDecision {
                    model: model.to_string(),
                    endpoint: self.config.inference_endpoint.clone(),
                    tier,
                    rationale,
                    alternatives_rejected: vec![],
                };
            }
        }

        // No pin — route through dossier corpus or config defaults.
        match &self.dossier_corpus {
            Some(corpus) if !corpus.is_empty() => {
                crate::routing::Router::route(category, corpus, awareness, &self.config)
            }
            _ => crate::routing::Router::route_from_config(category, &self.config),
        }
    }

    /// Dispatch an inference request to the right backend based on tier.
    /// Local → Ollama directly. Cloud → cloud endpoint (with fallback).
    async fn infer(
        &self,
        request: &InferenceRequest,
        tier: &crate::routing::InferenceTier,
    ) -> Result<String, RegentError> {
        match tier {
            crate::routing::InferenceTier::Local => self.inference.chat_local(request).await,
            crate::routing::InferenceTier::Cloud { .. } => self.inference.chat(request).await,
        }
    }

    /// Short label for the active model(s) — used in telemetry events.
    pub fn model_label(&self) -> String {
        if self.config.routing_model == self.config.reasoning_model {
            self.config.routing_model.clone()
        } else {
            format!(
                "{}/{}",
                self.config.routing_model, self.config.reasoning_model
            )
        }
    }

    /// The cognitive loop: Perceive → Reason → Decide.
    ///
    /// This is the core of the Regent. Each call is one cycle:
    /// 1. **Perceive**: assemble cognitive context from chain state,
    ///    officer findings, operator input, and memory.
    /// 2. **Reason**: run local inference over the context to understand
    ///    what's happening and what matters.
    /// 3. **Decide**: produce an Intent — the Regent's chosen action.
    ///
    /// The caller (zp-server's loop runner) handles execution of the
    /// Intent: emitting receipts, dispatching to sub-agents, delivering
    /// responses through cockpit surfaces.
    /// Cadence for scheduled deliberation: think every Nth cycle even when
    /// nothing has changed.
    ///
    /// Novelty alone would let a genuinely static substrate go indefinitely
    /// without the Regent forming a view — which is the state that produced
    /// 25,335 consecutive un-thought cycles. The schedule is the floor, not
    /// the mechanism. Conservative on purpose: each deliberation is a real
    /// inference call, and the point is a heartbeat of judgement rather than
    /// continuous reasoning.
    ///
    /// Should move to `RegentConfig` — it is a policy number living in code,
    /// which is the shape of defect that produced SEAM-006.
    pub const DELIBERATE_EVERY_N_CYCLES: u64 = 20;

    /// How many distinct recent finding sets count as "seen". Sixteen
    /// distinct sets is well beyond what a flapping pair produces and well
    /// under what a genuinely changing substrate does; a set older than that
    /// is news again, and the scheduled floor deliberates regardless.
    pub const RECENT_FINDING_SETS: usize = 16;

    /// Fingerprint the officer-finding set for novelty detection.
    ///
    /// Over `(event_key, severity)` only, sorted. Deliberately **excludes**:
    ///
    /// - `timestamp` — it changes every cycle, so including it would make
    ///   every cycle novel and the gate would never close. The failure would
    ///   look like the Regent working, which is worse than the current state.
    /// - `summary` and `detail` — findings that carry counts ("50 chain
    ///   entries, 7 findings") would churn their fingerprint on data that has
    ///   not changed in kind.
    ///
    /// Severity *is* included: a finding escalating from Warning to Error is a
    /// change worth waking for, even though its identity is the same.
    fn fingerprint_findings(findings: &[Finding]) -> u64 {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};

        let mut keys: Vec<String> = findings
            .iter()
            .map(|f| format!("{}|{:?}", f.event_key(), f.severity))
            .collect();
        keys.sort();

        let mut h = DefaultHasher::new();
        keys.hash(&mut h);
        h.finish()
    }

    /// Advance the cycle counter and return the new value.
    ///
    /// `cycle()` increments this itself, but the production loop does not go
    /// through `cycle()` — `loop_runner::run_cycle` calls `perceive()` and
    /// `reason()` directly. So the counter never moved: all 25,335 autonomous
    /// observations on the live chain as of 2026-08-09 read `cycle 0`, and the
    /// chain could not order the Regent's own cycles or show where restarts
    /// fell. Callers that drive the phases separately must call this once at
    /// the top of each cycle.
    pub fn begin_cycle(&mut self, findings: &[Finding]) -> u64 {
        self.cycle_count += 1;

        let fingerprint = Self::fingerprint_findings(findings);
        let novel = !self.recent_finding_fingerprints.contains(&fingerprint);
        if novel {
            self.recent_finding_fingerprints.push_back(fingerprint);
            while self.recent_finding_fingerprints.len() > Self::RECENT_FINDING_SETS {
                self.recent_finding_fingerprints.pop_front();
            }
        }

        // Novelty first: if the picture changed, that is the reason, and the
        // schedule is irrelevant. Reporting the weaker reason when a stronger
        // one applies would make the chain misleading about why she woke.
        self.wake = if novel {
            Wake::Novelty
        } else if self
            .cycle_count
            .is_multiple_of(Self::DELIBERATE_EVERY_N_CYCLES)
        {
            Wake::Scheduled
        } else {
            Wake::Quiet
        };

        self.cycle_count
    }

    /// Why the current cycle is deliberating, or that it is not.
    pub fn wake(&self) -> Wake {
        self.wake
    }

    pub async fn cycle(
        &mut self,
        chain: &ChainReader<'_>,
        findings: &[Finding],
        operator_input: Option<OperatorInput>,
        delegations: &[DelegationSummary],
        system_awareness: Option<SystemAwareness>,
    ) -> Result<Intent, RegentError> {
        self.cycle_count += 1;
        debug!(cycle = self.cycle_count, "regent cycle starting");

        // ── Phase 1: Perceive ──────────────────────────────────────────
        let context = self.perceive(
            chain,
            findings,
            operator_input,
            delegations,
            system_awareness,
            Vec::new(),
            None,
            None,
            None,
        )?;

        // ── Phase 2: Reason ────────────────────────────────────────────
        let intent = self.reason(&context).await?;

        // ── Phase 3: Post-cycle memory maintenance ─────────────────────
        if let Err(e) = self.memory.flush().await {
            warn!("memory flush failed: {}", e);
        }

        debug!(
            cycle = self.cycle_count,
            intent = intent.receipt_event(),
            "regent cycle complete"
        );

        Ok(intent)
    }

    /// Phase 1: Perceive — assemble cognitive context.
    ///
    /// Public within the crate so `run_cycle` can call perceive separately
    /// from reason — the sync/async split prevents holding a std::sync::Mutex
    /// guard across an await point.
    // Ten parameters: perception's inputs are the substrate's observable
    // surfaces, and each is separately optional at the call site.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn perceive(
        &mut self,
        chain: &ChainReader<'_>,
        findings: &[Finding],
        operator_input: Option<OperatorInput>,
        delegations: &[DelegationSummary],
        system_awareness: Option<SystemAwareness>,
        tool_results: Vec<crate::context::ToolResult>,
        work_arc: Option<crate::context::WorkArc>,
        prior_response: Option<crate::context::PriorResponse>,
        cycle_directive: Option<String>,
    ) -> Result<CognitiveContext, RegentError> {
        // Read recent chain entries (compressed for context efficiency).
        let recent_entries = chain
            .recent_entries(50)
            .map_err(|e| RegentError::ChainRead(e.to_string()))?;

        let recent_chain: Vec<ChainSnapshot> = recent_entries
            .iter()
            .map(ChainSnapshot::from_entry)
            .collect();

        // One clock read for the whole composition. Findings are stamped with
        // their age against it and corrections are indexed against it, so every
        // recency claim in a single context refers to the same instant rather
        // than to whenever its own line happened to execute.
        let now = chrono::Utc::now();

        // Compress officer findings, carrying observation age — a finding's
        // summary is present-tense, so delivering it without recency turns a
        // stale observation into a false claim. See `FindingSummary`.
        let officer_findings: Vec<FindingSummary> = findings
            .iter()
            .map(|f| FindingSummary::from_finding_at(f, now))
            .collect();

        // Retrieve relevant memories based on current context.
        let memory_fragments = self.retrieve_relevant_memories(&operator_input);

        // ── Standing corrections (Tier 1 cognitive input) ────────────────
        // Query the full chain — corrections live indefinitely once issued
        // (until superseded / revoked / expired). Search by both event
        // prefixes so revocations are included in the index build. `now` is
        // bound above, shared with the finding-recency stamps.
        let mut correction_entries = chain
            .search_by_keyword(
                crate::corrections::EVENT_PREFIX_STANDING,
                CORRECTION_SEARCH_LIMIT,
            )
            .unwrap_or_default();
        let mut revocation_entries = chain
            .search_by_keyword(
                crate::corrections::EVENT_PREFIX_REVOKED,
                CORRECTION_SEARCH_LIMIT,
            )
            .unwrap_or_default();
        correction_entries.append(&mut revocation_entries);

        let index = CorrectionIndex::build(&correction_entries, now);
        let standing_corrections: Vec<crate::corrections::ActiveStandingCorrection> = index
            .top_k_by_priority(TIER1_CORRECTION_LIMIT)
            .into_iter()
            .cloned()
            .collect();

        // ── Pending approvals (Tier 1 cognitive input) ───────────────────
        // What she has asked and not yet been answered. Archive-aware by the
        // kind index: a request from six days ago is still pending today, and
        // a live-only read is how the queue went blind on 2026-11-14..21.
        let pending_approvals: Vec<crate::approvals::ApprovalRequest> = {
            let mut entries = Vec::new();
            for prefix in crate::approvals::WINDOW_PREFIXES {
                entries.extend(
                    chain
                        .search_by_event_prefix(prefix, CORRECTION_SEARCH_LIMIT)
                        .unwrap_or_default(),
                );
            }
            crate::approvals::ApprovalIndex::build(&entries)
                .pending()
                .into_iter()
                .take(PENDING_APPROVALS_LIMIT)
                .cloned()
                .collect()
        };
        let approvals_last_read: Option<chrono::DateTime<chrono::Utc>> = chain
            .search_by_event_prefix(crate::approvals::EVENT_PREFIX_QUEUE_READ, 1)
            .ok()
            .and_then(|v| v.first().map(|e| e.timestamp));
        let recent_repetition: Option<(usize, String)> = chain
            .search_by_event_prefix(crate::approvals::EVENT_PREFIX_REPEATED, 1)
            .ok()
            .and_then(|v| v.into_iter().next())
            .filter(|e| now - e.timestamp < chrono::Duration::hours(24))
            .and_then(|e| match &e.action {
                zp_core::AuditAction::SystemEvent { event } => {
                    let tail = event.strip_prefix(crate::approvals::EVENT_PREFIX_REPEATED)?;
                    let v: serde_json::Value = serde_json::from_str(tail.trim_start()).ok()?;
                    let count = v.get("count")?.as_u64()? as usize;
                    let newest = v.get("newest")?.as_str()?.chars().take(12).collect();
                    Some((count, newest))
                }
                _ => None,
            });

        // ── Bedrock invariants (Tier 1 cognitive input) ──────────────────
        //
        // Whether the substrate she is running on is intact. Read from the
        // chain rather than plumbed through from the server: `bedrock::check`
        // anchors `invariant:<name>:verified|violated` at every boot, and the
        // chain is already an input she has. No new channel, and she sees the
        // same evidence the operator does.
        //
        // One entry per distinct invariant, most recent observation wins.
        // Receipts accumulate across boots, so taking the latest per name gives
        // current state without having to reconstruct boot batches — and a
        // violation that was fixed reads as verified on the next boot, which is
        // exactly the clearing behaviour an alarm needs to be worth having.
        let substrate_ground: Vec<crate::context::GroundFinding> = {
            let entries = chain
                .search_by_keyword(crate::context::GROUND_EVENT_PREFIX, GROUND_SEARCH_LIMIT)
                .unwrap_or_default();

            let mut latest: std::collections::BTreeMap<String, crate::context::GroundFinding> =
                std::collections::BTreeMap::new();
            for e in &entries {
                let zp_core::AuditAction::SystemEvent { event } = &e.action else {
                    continue;
                };
                if let Some(g) = crate::context::GroundFinding::parse(event, e.timestamp, now) {
                    // Keep the newest observation for each invariant. Chain
                    // order is not relied on — compare timestamps directly.
                    match latest.get(&g.invariant) {
                        Some(prev) if prev.observed_at >= g.observed_at => {}
                        _ => {
                            latest.insert(g.invariant.clone(), g);
                        }
                    }
                }
            }

            // Violations first. Per *context is a priority-weighted stream*,
            // ordering is signal: a violation buried under six verified
            // invariants is a violation she may not weigh.
            let mut v: Vec<_> = latest.into_values().collect();
            v.sort_by_key(|g| (g.holds, g.invariant.clone()));
            v
        };

        // ── Substrate maps ──────────────────────────────────────────────
        //
        // Read the four maps regenerated by the post-commit hook — the
        // substrate's own view of its shape at commit granularity. Read
        // failures collapse to `None` per facet (see `substrate_maps.rs`);
        // an entirely absent workspace collapses to `None` on the whole.
        // Either way perceive() composes without them and the composition
        // summary records `substrate_map_facets: 0`.
        //
        // Read before the CompositionSummary is constructed so the hash of
        // what was perceived can be anchored in it.
        let substrate_maps = self
            .substrate_maps
            .as_ref()
            .and_then(|reader| reader.read());
        let substrate_map_facets = substrate_maps
            .as_ref()
            .map(|s| {
                [
                    s.connections.is_some(),
                    s.sources.is_some(),
                    s.architecture.is_some(),
                    s.discipline_pins.is_some(),
                ]
                .iter()
                .filter(|&&b| b)
                .count()
            })
            .unwrap_or(0);
        let substrate_maps_hash =
            crate::context::CompositionSummary::hash_maps(substrate_maps.as_ref());

        // ── Composition provenance ──────────────────────────────────────
        // Structural hashes only — no content bloat on chain per cycle.
        //
        // Authorship: standing corrections are always operator-issued today
        // (`StandingCorrection::issued_by` is the operator's Genesis key —
        // no Regent-authored standing correction exists in this runtime),
        // and officer findings are always officer-authored by construction.
        // So `self_authorship_ratio` is 0.0 on every cycle until Regent
        // corpus authorship (Class 2/3 per §III.27) exists — the expected
        // baseline per ZEP-self-referential-authorship-2026-07.md §10.
        let standing_correction_authorship =
            crate::context::ClassAuthorship::all_operator(standing_corrections.len());
        let officer_finding_authorship =
            crate::context::ClassAuthorship::all_officer(officer_findings.len());
        let self_authorship_ratio = crate::context::tier_weighted_self_authorship_ratio(
            &standing_correction_authorship,
            &officer_finding_authorship,
        );

        let composition_summary = Some(crate::context::CompositionSummary {
            matrix_version: COGNITIVE_INPUT_MATRIX_VERSION.to_string(),
            standing_correction_count: standing_corrections.len(),
            standing_corrections_hash: crate::context::CompositionSummary::hash_corrections(
                &standing_corrections,
            ),
            standing_correction_authorship,
            substrate_ground_count: substrate_ground.len(),
            substrate_ground_violations: substrate_ground
                .iter()
                .filter(|g| g.is_violation())
                .count(),
            substrate_ground_hash: crate::context::CompositionSummary::hash_ground(
                &substrate_ground,
            ),
            officer_finding_count: officer_findings.len(),
            officer_findings_hash: crate::context::CompositionSummary::hash_findings(
                &officer_findings,
            ),
            officer_finding_authorship,
            recent_chain_count: recent_chain.len(),
            active_delegation_count: delegations.len(),
            invocation_reason: perception_invocation_reason(
                &operator_input,
                &work_arc,
                !tool_results.is_empty(),
            ),
            self_authorship_ratio,
            substrate_map_facets,
            substrate_maps_hash,
        });

        // ── Ontology read ───────────────────────────────────────────────
        //
        // The one read the Regent makes of the Cartographer's output. It uses
        // the same `now` as every other recency claim in this composition, so
        // "idle 40 minutes" and a finding's age refer to the same instant.
        //
        // A read failure is swallowed to `None` on purpose, and this is the
        // only place in perceive() that does so. Every other input here is
        // load-bearing: a chain read that fails must fail the cycle, because
        // reasoning over a chain you could not read is reasoning over nothing.
        // The trajectory is the opposite — it is context about context. A
        // locked or absent ontology.db should cost the Regent one optional
        // line of a prompt, not the cycle. The failure is logged rather than
        // silent, because "no trajectory" and "could not read the trajectory"
        // are different facts and only one of them is normal.
        let ontology_trajectory = self.ontology.as_ref().and_then(|store| {
            match store.most_recently_active_trajectory() {
                Ok(t) => t.map(|t| crate::context::TrajectorySummary {
                    title: t.title,
                    status: t.status.as_str().to_string(),
                    created_at: t.created_at,
                    last_active: t.last_active,
                    idle_secs: (now - t.last_active).num_seconds().max(0),
                    receipt_count: t.receipt_refs.len(),
                }),
                Err(e) => {
                    warn!("perceive: ontology read failed, composing without it: {e}");
                    None
                }
            }
        });

        Ok(CognitiveContext {
            assembled_at: now,
            sovereign: self.sovereign.clone(),
            recent_chain,
            officer_findings,
            posture_summary: None, // TODO: wire governance posture
            pending_input: operator_input,
            memory_fragments,
            standing_corrections,
            pending_approvals,
            approvals_last_read,
            recent_repetition,
            substrate_ground,
            active_delegations: {
                // The Regent's seeded floor per REGENT-ONBOARDING-CEREMONY-2026-09
                // §3 — four capabilities every Regent has by KEEL default,
                // non-refusable. Merged into whatever operator-issued delegations
                // arrived at `perceive`, so downstream code sees a Regent whose
                // action space is bounded by both the floor and the operator's
                // explicit grants. Without this merge the Regent boots with
                // zero delegations, hits the propose-only branch in
                // `build_available_actions`, and answers every operator input
                // with a PROPOSAL — the 2026-09-06 first-exercise finding.
                let mut all = crate::onboarding::floor::seeded_floor(now);
                all.extend_from_slice(delegations);
                all
            },
            system_awareness,
            tool_results,
            work_arc,
            prior_response,
            cycle_directive,
            ontology_trajectory,
            substrate_maps,
            composition_summary,
        })
    }

    /// Phase 2: Reason — two-tier inference over cognitive context.
    ///
    /// Tier 1 (routing): Small/fast model decides intent type.
    ///   - Execute → return immediately, caller dispatches tool.
    ///   - Observe → return immediately.
    ///   - Respond → escalate to Tier 2.
    ///
    /// Tier 2 (reasoning): Large model composes the actual response.
    ///   - Only fires for Respond intents.
    ///   - Full context, natural language output.
    ///
    /// Public within the crate so `run_cycle` can call it after perceive,
    /// with the AuditStore lock already dropped.
    pub(crate) async fn reason(&self, context: &CognitiveContext) -> Result<Intent, RegentError> {
        // If there's no operator input and nothing demanding attention, just
        // observe. `ATTENTION_FLOOR`, not `INTERRUPT_FLOOR` — this cycle is
        // already running, so the question is whether to think, not whether to
        // wake. See `Severity`'s type docs (DECIDED-004 MEANWHILE-3).
        let has_urgent = context
            .officer_findings
            .iter()
            .any(|f| f.demands_attention());

        // Skip inference only when there's genuinely nothing to do:
        // no operator input, no urgent findings, no tool results from a
        // prior turn that need narration — and no work arc.
        //
        // The arc clause was missing, and its absence was operator-visible.
        // Observed 2026-08-01: the operator asked to compact the chain and
        // be asked first. Routing returned `continue`, which opens an arc.
        // The arc loop re-entered `run_cycle` with the input already
        // consumed and no tool having run, so all three original conditions
        // held and this returned `Observe` without inferring at all —
        // `reason_ms=0`. The loop then handed the operator the observation
        // string as their answer: "cycle 0: 50 chain entries, 0 findings,
        // no input, no urgency."
        //
        // A cycle resuming an arc always has something to do; the arc's
        // `progress` is a standing instruction from the cycle that opened
        // it. Treating that as "no input" mistakes *who is speaking* for
        // *whether anything was said*. `perception_invocation_reason`
        // already tells these apart as `work_arc_continuation`; this guard
        // simply never asked.
        if context.pending_input.is_none()
            && !has_urgent
            && context.tool_results.is_empty()
            && context.work_arc.is_none()
            // Novelty and the scheduled floor (SEAM-006, QUESTION-004,
            // decided 2026-08-09). The four conditions above are all
            // *reactive* — she thinks when spoken to, when something is
            // already broken, when a tool returned, or when mid-arc. Nothing
            // let an accumulated picture cause her to form a view, so seven
            // standing findings sat unread for 25,335 cycles. `Wake` is the
            // declared policy; it is decided in `begin_cycle` and named on
            // the chain rather than implied by this conjunction.
            && !self.wake.deliberates()
        {
            // `gate=short_circuit` is the load-bearing part of this string.
            // This return happens BEFORE any inference — no model call, no
            // reasoning. A cycle that deliberated and *chose* to observe
            // produces the same `regent:intent:observe` event, so without this
            // marker the chain cannot tell "thought about it and stood down"
            // from "never thought at all". On 2026-08-09 that was 25,335
            // entries of the latter, indistinguishable from the former.
            //
            // Absence of the marker means inference ran. Keep it that way: if
            // this guard grows another early exit, mark that one too.
            return Ok(Intent::Observe {
                observation: format!(
                    "cycle {}: {} chain entries, {} findings, no input, no urgency \
                     | gate=short_circuit reason_ms=0 urgent_threshold=Error|Critical \
                     wake={} deliberate_every={}",
                    self.cycle_count,
                    context.recent_chain.len(),
                    context.officer_findings.len(),
                    self.wake.as_str(),
                    Self::DELIBERATE_EVERY_N_CYCLES,
                ),
            });
        }

        // Fast path: same model for both tiers → single call with full
        // prompt. Two calls with the same model just doubles latency.
        if self.config.routing_model == self.config.reasoning_model {
            let intent = self.unified_inference(context).await?;
            return Ok(Self::bind_operator_named_families(intent, context));
        }

        // ── Two-tier path: different models ───────────────────────────
        let intent = self.route(context).await?;
        let intent = Self::bind_operator_named_families(intent, context);

        match &intent {
            Intent::Execute { .. } | Intent::Observe { .. } => Ok(intent),

            Intent::Respond { .. } => {
                let composed = self.compose(context).await?;
                Ok(self.escalate_if_unbacked(context, composed).await)
            }

            // A proposal is reasoning prose. Routing decided *that* it
            // proposes; the composer writes *what* the proposal says. This
            // arm previously fell through, which left the four fields the
            // authority model requires being authored by the 1.7b
            // classifier from a terse routing prompt.
            Intent::RequestApproval {
                kind,
                proposed_action,
                ..
            } => {
                let (kind, seed) = (*kind, proposed_action.clone());
                match self.compose_proposal(context, kind, &seed).await {
                    Ok(p) => Ok(p),
                    Err(e) => {
                        // A failed compose must not silently downgrade the
                        // proposal into a bare refusal — that is the floor
                        // Phase 7 forbids. Keep the router's seed and say
                        // the body is missing.
                        warn!("proposal compose failed, emitting seed only: {}", e);
                        Ok(Intent::RequestApproval {
                            kind,
                            proposed_action: seed,
                            reason: "proposal body could not be composed".to_string(),
                            finding: None,
                            failed_limb: None,
                            expected_outcome: None,
                            draft: None,
                            enactment: None,
                        })
                    }
                }
            }

            _ => Ok(intent),
        }
    }

    /// Write the body of a proposal at the compose tier.
    ///
    /// Per `docs/EXECUTION-AUTHORITY-MODEL-2026-07.md` §Phase 7 a proposal
    /// carries the finding, the proposed action, which limb failed, and the
    /// expected outcome — and, for an operator request where the mechanism
    /// exists but authority does not, a draft of the artifact itself.
    async fn compose_proposal(
        &self,
        context: &CognitiveContext,
        kind: crate::intent::ProposalKind,
        seed: &str,
    ) -> Result<Intent, RegentError> {
        use crate::intent::ProposalKind;

        let persona_fragment = self.persona.system_prompt_fragment();
        let user_prompt = self.build_user_prompt(context);

        let sovereign_section = match &context.sovereign {
            Some(sov) => format!(
                "IDENTITY: You serve operator {} (genesis: {}…).",
                sov.operator_name,
                &sov.genesis_pubkey[..8.min(sov.genesis_pubkey.len())]
            ),
            None => "IDENTITY: No sovereign identity loaded.".to_string(),
        };

        let kind_guidance = match kind {
            ProposalKind::Action => {
                "A mechanism for this exists — you simply are not authorised to \
                 invoke it. You are asking for authority, not for a capability. \
                 failed_limb is one of: no authority | no precedent | novel context. \
                 If the thing being asked for is an artifact the substrate stores, \
                 draft it."
            }
            ProposalKind::Mechanism => {
                "No mechanism for this exists anywhere in the substrate. You are \
                 asking for a capability to be built, not for permission. \
                 failed_limb is: no mechanism. Leave draft empty unless you can \
                 describe the shape the mechanism would take. Do not propose a \
                 workaround using a tool that does something adjacent — say what \
                 is missing."
            }
        };

        let system_prompt = PROMPT_PROPOSE
            .replace("{persona}", &persona_fragment)
            .replace("{sovereign_section}", &sovereign_section)
            .replace(
                "{substrate_ground_section}",
                &build_substrate_ground_section(context),
            )
            .replace(
                "{standing_corrections_section}",
                &build_standing_corrections_section(context),
            )
            .replace(
                "{pending_approvals_section}",
                &build_pending_approvals_section(context),
            )
            .replace(
                "{available_actions}",
                &Self::build_available_actions(context),
            )
            .replace(
                "{proposal_kind}",
                match kind {
                    ProposalKind::Action => "propose an action (asking for authority)",
                    ProposalKind::Mechanism => "propose a mechanism (asking for capability)",
                },
            )
            .replace("{proposal_seed}", seed)
            .replace("{kind_guidance}", kind_guidance);

        let route = self.resolve_model(
            &crate::routing::IntentCategory::Conversation,
            context.system_awareness.as_ref(),
        );

        info!(
            model = %route.model,
            kind = ?kind,
            seed = seed,
            "regent PROPOSE tier"
        );

        let request = InferenceRequest {
            model: route.model,
            messages: vec![
                ChatMessage {
                    role: "system".to_string(),
                    content: system_prompt,
                },
                ChatMessage {
                    role: "user".to_string(),
                    content: user_prompt,
                },
            ],
            // Structured output: the four fields are a contract, not prose.
            format: Some(serde_json::json!("json")),
            temperature: 0.3,
            stream: false,
            options: Some(serde_json::json!({ "num_predict": 512 })),
            keep_alive: Some(serde_json::json!(-1)),
            think: Some(false),
        };

        let raw = self.infer(&request, &route.tier).await?;
        let v: serde_json::Value = serde_json::from_str(strip_markdown_fences(&raw).trim())
            .map_err(|e| RegentError::Inference(format!("proposal parse failed: {e} — {raw}")))?;

        let field = |k: &str| {
            v.get(k)
                .and_then(|x| x.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
        };

        let proposed_action = field("proposed_action").unwrap_or_else(|| seed.to_string());
        let reason = field("failed_limb")
            .map(|l| format!("{l}: {proposed_action}"))
            .unwrap_or_else(|| "approval required".to_string());

        // The dispatchable form, when the model named one. Validated against
        // the delegation set the Regent actually holds: a proposal naming a
        // tool it cannot call would produce a grant the substrate cannot
        // honour, which is the same broken promise one layer further down.
        let enactment = v.get("enactment").and_then(|e| {
            let tool = e.get("tool")?.as_str()?.trim();
            if tool.is_empty() || tool.eq_ignore_ascii_case("none") {
                return None;
            }
            let Some(delegation) = context
                .active_delegations
                .iter()
                .find(|d| d.capability == tool)
            else {
                warn!(
                    tool,
                    "proposal named a tool the Regent does not hold — enactment dropped, \
                     proposal stands on its prose"
                );
                return None;
            };

            let params = e.get("params").cloned().unwrap_or(serde_json::Value::Null);

            // Holding the tool is not enough. A proposal may only ask for a
            // signature on a call the tool can actually perform — otherwise
            // the operator signs something that reaches a no-op branch and
            // reports success. Observed 2026-08-04: an enactment of
            // `self_configure {"config": ...}` for a tool with no `config`
            // parameter, carrying a corrupted value inside it.
            if let Some(why) = delegation.params_violation(&params) {
                warn!(
                    tool,
                    reason = %why,
                    "proposal named parameters the tool cannot read — enactment dropped, \
                     proposal stands on its prose"
                );
                return None;
            }

            Some(crate::intent::Enactment {
                tool: tool.to_string(),
                params,
            })
        });

        Ok(Intent::RequestApproval {
            kind,
            proposed_action,
            reason,
            finding: field("finding"),
            failed_limb: field("failed_limb"),
            expected_outcome: field("expected_outcome"),
            draft: field("draft"),
            enactment,
        })
    }

    /// Single-model fast path: one inference call handles both routing
    /// and response generation. Used when routing_model == reasoning_model.
    async fn unified_inference(&self, context: &CognitiveContext) -> Result<Intent, RegentError> {
        let user_prompt = self.build_user_prompt(context);
        let has_delegations = !context.active_delegations.is_empty();

        // System prompt assembled from template files.
        let sovereign_section = match &context.sovereign {
            Some(sov) => format!(
                "IDENTITY: You serve operator {} (genesis public key: {}…).\nYou address this operator by name when relevant.",
                sov.operator_name,
                &sov.genesis_pubkey[..8.min(sov.genesis_pubkey.len())]
            ),
            None => "IDENTITY: No sovereign identity loaded.".to_string(),
        };

        let tool_section = if has_delegations {
            PROMPT_UNIFIED_TOOLS.trim()
        } else {
            PROMPT_UNIFIED_NO_TOOLS.trim()
        };

        let standing_corrections_section = build_standing_corrections_section(context);
        let substrate_ground_section = build_substrate_ground_section(context);

        let system_prompt = PROMPT_UNIFIED_SYSTEM
            .replace("{sovereign_section}", &sovereign_section)
            .replace("{now_section}", &render_now_section(context.assembled_at))
            .replace("{substrate_ground_section}", &substrate_ground_section)
            .replace(
                "{standing_corrections_section}",
                &standing_corrections_section,
            )
            .replace(
                "{pending_approvals_section}",
                &build_pending_approvals_section(context),
            )
            .replace("{tool_section}", tool_section);

        // Route through dossier corpus if available; fall back to config default.
        let route = self.resolve_model(
            &crate::routing::IntentCategory::Conversation,
            context.system_awareness.as_ref(),
        );

        info!(
            system_len = system_prompt.len(),
            user_len = user_prompt.len(),
            model = %route.model,
            rationale = %route.rationale,
            "regent UNIFIED inference"
        );

        let request = InferenceRequest {
            model: route.model,
            messages: vec![
                ChatMessage {
                    role: "system".to_string(),
                    content: system_prompt,
                },
                ChatMessage {
                    role: "user".to_string(),
                    content: user_prompt,
                },
            ],
            // Constrained decoding — forces the model to produce valid JSON
            // matching this schema. Without this, small models output tool
            // names as plain text or produce malformed JSON with unescaped
            // quotes.
            //
            // The enum is the reachable-intent set, not a hint: constrained
            // decoding makes an absent variant literally unemittable.
            // `remember` was missing while `parse_intent` had an arm for it
            // and the executor had a handler — so `Intent::Remember` was
            // unreachable by construction, and the substrate could not be
            // told to keep anything. Adding a variant here is what makes the
            // rest of that path load-bearing.
            format: Some(serde_json::json!({
                "type": "object",
                "properties": {
                    "intent": {
                        "type": "string",
                        "enum": ["execute", "respond", "observe", "continue", "request_approval", "remember"]
                    },
                    "tool": { "type": "string" },
                    "params": { "type": "object" },
                    // Fields the non-execute intents carry. Absent from
                    // `properties`, constrained decoding gives the model no
                    // slot to put them in — so 2026-08-04, with the larger
                    // model finally selecting the right intents, `remember`
                    // arrived with no `key` ("unnamed") and
                    // `request_approval` with no `action` ("unspecified
                    // action"). Both parsed, both defaulted, both useless.
                    //
                    // Same defect as the intent enum one layer down: the
                    // schema is the reachable surface, not documentation of
                    // it, and anything it omits cannot be emitted no matter
                    // how well the prompt asks.
                    "key": { "type": "string" },
                    "action": { "type": "string" },
                    "kind": { "type": "string", "enum": ["action", "mechanism"] },
                    "content": { "type": "string" },
                    "progress": { "type": "string" }
                },
                "required": ["intent"]
            })),
            temperature: 0.3,
            stream: false,
            options: Some(serde_json::json!({
                "num_predict": 512
            })),
            keep_alive: Some(serde_json::json!(-1)),
            think: Some(false),
        };

        let response = self.infer(&request, &route.tier).await?;

        info!(
            response_len = response.len(),
            response_preview = %crate::text::preview(&response, 200),
            "regent UNIFIED response"
        );

        if response.is_empty() {
            warn!("unified inference returned empty response");
            return Ok(Intent::Respond {
                content: "(regent: model returned empty response)".to_string(),
                target_surface: None,
            });
        }

        // Try to parse as JSON intent first; if that fails, treat the
        // entire response as a natural-language answer.
        match parse_intent(&response) {
            // Same Phase 7 guard as the two-tier path. Without this the
            // escalation silently disappears whenever routing_model ==
            // reasoning_model — a mechanism present in one path and absent in
            // the other is the failure shape this whole subsystem exists to
            // catch.
            Ok(Intent::Respond {
                content,
                target_surface,
            }) => Ok(match self.escalate_if_unbacked(context, content).await {
                Intent::Respond { content, .. } => Intent::Respond {
                    content,
                    target_surface,
                },
                escalated => escalated,
            }),
            Ok(intent) => Ok(intent),
            Err(_) => {
                debug!(raw = %response, "unified response not valid JSON — treating as natural language");
                Ok(Intent::Respond {
                    content: response,
                    target_surface: None,
                })
            }
        }
    }

    /// Phase 7 escalation — turn a false claim of having proposed into a real
    /// proposal.
    ///
    /// Per `docs/EXECUTION-AUTHORITY-MODEL-2026-07.md` §Phase 7 a cycle has
    /// three terminal states: act, propose an action, propose a mechanism.
    /// When the composing tier writes *"it needs your signature to persist"*
    /// it has chosen the second — it simply had no way to enact that choice,
    /// because routing already decided this turn was a plain response and the
    /// composer cannot dispatch.
    ///
    /// So the prose is not merely wrong; it is a correct terminal state
    /// expressed by the only means available to a tier that can only write.
    /// This reads that signal and honours it: re-run at the propose tier so
    /// the sentence becomes true and the operator has something to sign.
    ///
    /// # Why the composer overrides the router here
    ///
    /// Routing is a 1.7b classifier working from a ~245-character prompt;
    /// composition is the reasoning model with full context. When they
    /// disagree about whether a turn is a proposal, the composer is the better
    /// evidence. This is the one place that disagreement is detectable, since
    /// it surfaces as a claim the cycle's own record contradicts.
    ///
    /// # Two triggers
    ///
    /// A `ToolRefusedUnsigned` in this cycle's results escalates
    /// structurally, carrying the refused call into the proposal. Everything
    /// else goes through the language check below, which escalates only on
    /// `PendingArtifact` — a response that directs the
    /// operator to sign or approve something. A bare enactment claim ("I have
    /// configured the endpoint") is left to detection: it asserts a completed
    /// act rather than a pending one, so there is no proposal to construct
    /// from it, and manufacturing one would invent an intent the model never
    /// expressed. Escalation happens at most once per cycle and never
    /// recurses — `compose_proposal` yields `RequestApproval`, which is not a
    /// content-bearing intent and is not re-checked.
    ///
    /// Falls back to the original prose on any failure. A proposal that cannot
    /// be composed must not cost the operator the answer they asked for.
    async fn escalate_if_unbacked(&self, context: &CognitiveContext, composed: String) -> Intent {
        // ── Structural trigger, checked first ────────────────────────────
        //
        // A `ToolRefusedUnsigned` is the substrate saying: the capability is
        // yours, this call is not, and a signature is the missing thing. That
        // is not a matter of interpretation the way prose is, so it does not
        // go through the marker list below.
        //
        // Observed 2026-08-01: asked to open a URL, the Regent was refused
        // for want of a signature and answered "Would you like me to draft a
        // request to open example.com?" — an offer to propose. Per
        // EXECUTION-AUTHORITY-MODEL Phase 7 proposing *is* a terminal state,
        // so offering to do it is the floor Phase 7 forbids: the operator has
        // to say yes before anything signable exists, and `zp approval list`
        // stays empty in the meantime.
        //
        // The proposal carries the refused call verbatim. The operator then
        // signs the same tool and the same parameters that were actually
        // attempted, rather than a second model's paraphrase of what the
        // first one wanted — which is the difference between a signature that
        // authorises an act and one that authorises a description.
        if let Some(call) = context
            .tool_results
            .iter()
            .rev()
            .find_map(|r| r.refused_call.clone())
        {
            // Seed from the *call*, not the directive.
            //
            // Seeding from `cycle_directive` produced a proposal whose prose
            // described the operator's request while its enactment carried
            // whatever the router had reached for. Observed 2026-08-01: asked
            // for the receipt chain, the router dispatched
            // `browser_use goto_url example.com`; the refusal escalated; and
            // the queued proposal read "Provide the receipt chain" with a
            // browser navigation attached. Signing it would have authorised
            // an act its own text did not describe — the exact failure this
            // subsystem exists to prevent, one layer further in.
            //
            // The prose must be about the call, because the call is what a
            // signature authorises. Where the router chose badly, that now
            // shows up as a visibly absurd proposal the operator denies,
            // rather than a plausible one that does something else.
            // A degenerate call is not a proposal.
            //
            // Observed 2026-08-03: the operator said "hi"; routing reached for
            // `browser_use` with no parameters; the guard refused it; and this
            // escalation faithfully turned that into "PROPOSAL: Call
            // browser_use with parameters {}". Saying "approved" produced a
            // second one. The escalation was working exactly as written and
            // the result was queue spam.
            //
            // There is nothing here for an operator to weigh — the call names
            // no target and would fail its own parameter validation if it ran.
            // Proposing it spends operator attention on router noise, and an
            // operator who reads enough meaningless proposals stops reading
            // them, which is the habit the whole approval surface depends on.
            //
            // Refusal still happened, is still logged, and still emitted
            // `regent:tool:refused:unsigned`. What is suppressed is the
            // *request for a signature*, not the record of the reach.
            let degenerate = call
                .params
                .as_object()
                .map(|o| o.is_empty())
                .unwrap_or(call.params.is_null());
            if degenerate {
                warn!(
                    tool = %call.tool,
                    "refused call carries no parameters — not proposing a call the \
                     operator cannot weigh"
                );
                return Intent::Respond {
                    content: composed,
                    target_surface: None,
                };
            }

            let seed = format!(
                "call {} with parameters {} — attempted in service of: {}",
                call.tool,
                serde_json::to_string(&call.params).unwrap_or_else(|_| "{}".to_string()),
                context
                    .cycle_directive
                    .as_deref()
                    .unwrap_or("(no operator directive this cycle)")
            );
            warn!(
                tool = %call.tool,
                "call refused for want of a signature — proposing it rather than offering to"
            );
            match self
                .compose_proposal(context, crate::intent::ProposalKind::Action, &seed)
                .await
            {
                Ok(Intent::RequestApproval {
                    kind,
                    proposed_action,
                    reason,
                    finding,
                    failed_limb,
                    expected_outcome,
                    draft,
                    ..
                }) => {
                    return Intent::RequestApproval {
                        kind,
                        proposed_action,
                        reason,
                        finding,
                        failed_limb,
                        expected_outcome,
                        draft,
                        enactment: Some(call),
                    }
                }
                Ok(other) => return other,
                Err(e) => {
                    warn!("refusal escalation failed, falling back to prose: {}", e);
                }
            }
        }

        let enacted = crate::cognitive_observer::EnactedActs {
            intent: "respond".to_string(),
            tools_run: context
                .tool_results
                .iter()
                .map(|r| r.tool.clone())
                .collect(),
            proposal_emitted: false,
            // Pre-emission check inside compose: no chain read here, so the
            // effect check stays silent (None) and the post-emission observer
            // in the loop runner does it with the reader.
            effects_observed: None,
        };

        let directs_operator_to_sign =
            crate::cognitive_observer::verify_claims(&composed, &enacted)
                .iter()
                .any(|c| c.kind == crate::cognitive_observer::ClaimKind::PendingArtifact);

        if !directs_operator_to_sign {
            return Intent::Respond {
                content: composed,
                target_surface: None,
            };
        }

        // Seed from the operator's own words where we have them. The composed
        // prose describes an artifact that does not exist; the request does
        // not, and it is what the proposal should be about.
        let seed = match context.pending_input.as_ref() {
            Some(input) => input.content.clone(),
            None => composed.clone(),
        };

        warn!(
            seed = %crate::text::preview(&seed, 120),
            "response directed the operator to sign nothing — escalating to propose tier"
        );

        match self
            .compose_proposal(context, crate::intent::ProposalKind::Action, &seed)
            .await
        {
            Ok(proposal) => proposal,
            Err(e) => {
                warn!("escalation failed, returning composed prose: {}", e);
                Intent::Respond {
                    content: composed,
                    target_surface: None,
                }
            }
        }
    }

    /// Tier 1: Route — fast intent classification.
    ///
    /// Small model, minimal prompt, low token budget.
    /// Decides WHAT to do, not HOW to respond.
    async fn route(&self, context: &CognitiveContext) -> Result<Intent, RegentError> {
        let user_prompt = self.build_user_prompt(context);

        // Condensed context for the router — just enough to decide intent.
        let system_prompt = self.build_routing_prompt(context);

        let route = self.resolve_model(
            &crate::routing::IntentCategory::Routing,
            context.system_awareness.as_ref(),
        );

        info!(
            system_len = system_prompt.len(),
            user_len = user_prompt.len(),
            model = %route.model,
            rationale = %route.rationale,
            "regent ROUTE tier"
        );

        let request = InferenceRequest {
            model: route.model,
            messages: vec![
                ChatMessage {
                    role: "system".to_string(),
                    content: system_prompt,
                },
                ChatMessage {
                    role: "user".to_string(),
                    content: user_prompt,
                },
            ],
            format: Some(serde_json::json!({
                "type": "object",
                "properties": {
                    "intent": {
                        "type": "string",
                        "enum": ["execute", "respond", "observe", "continue", "request_approval", "remember"]
                    },
                    "tool": { "type": "string" },
                    "params": { "type": "object" },
                    // Fields the non-execute intents carry. Absent from
                    // `properties`, constrained decoding gives the model no
                    // slot to put them in — so 2026-08-04, with the larger
                    // model finally selecting the right intents, `remember`
                    // arrived with no `key` ("unnamed") and
                    // `request_approval` with no `action` ("unspecified
                    // action"). Both parsed, both defaulted, both useless.
                    //
                    // Same defect as the intent enum one layer down: the
                    // schema is the reachable surface, not documentation of
                    // it, and anything it omits cannot be emitted no matter
                    // how well the prompt asks.
                    "key": { "type": "string" },
                    "action": { "type": "string" },
                    "kind": { "type": "string", "enum": ["action", "mechanism"] },
                    // Present in the unified schema and missing here, which
                    // would silently drop the body of every `remember` if the
                    // substrate returned to two-tier routing.
                    "content": { "type": "string" },
                    "progress": { "type": "string" }
                },
                "required": ["intent"]
            })),
            temperature: 0.1,
            stream: false,
            options: Some(serde_json::json!({
                "num_predict": 64
            })),
            keep_alive: Some(serde_json::json!(-1)),
            think: Some(false),
        };

        let response = self.infer(&request, &route.tier).await?;

        info!(
            response_len = response.len(),
            response = %response,
            "regent ROUTE response"
        );

        if response.is_empty() {
            warn!("routing model returned empty — falling through to respond");
            return Ok(Intent::Respond {
                content: String::new(),
                target_surface: None,
            });
        }

        parse_intent(&response)
    }

    /// Tier 2: Compose — deep reasoning for operator responses.
    ///
    /// Large model, full context, natural language output.
    /// Only called when Tier 1 decides the intent is Respond.
    async fn compose(&self, context: &CognitiveContext) -> Result<String, RegentError> {
        let persona_fragment = self.persona.system_prompt_fragment();
        let user_prompt = self.build_user_prompt(context);

        let sovereign_section = match &context.sovereign {
            Some(sov) => format!(
                "IDENTITY: You serve operator {} (genesis: {}…).",
                sov.operator_name,
                &sov.genesis_pubkey[..8.min(sov.genesis_pubkey.len())]
            ),
            None => "IDENTITY: No sovereign identity loaded.".to_string(),
        };

        let standing_corrections_section = build_standing_corrections_section(context);

        // The clock. Until 2026-09-10 the prompt carried none, and "yesterday"
        // resolved to a date from the model's weights — `2023-10-01` in the
        // draft that surfaced it. `assembled_at` was already on the context;
        // it never reached the model. Weekday included because "last Tuesday"
        // is a thing operators say, and the model cannot derive it.
        let now_section = render_now_section(context.assembled_at);

        let available_actions = Self::build_available_actions(context);

        let system_prompt = PROMPT_COMPOSE
            .replace("{persona}", &persona_fragment)
            .replace("{sovereign_section}", &sovereign_section)
            .replace("{now_section}", &now_section)
            .replace("{available_actions}", &available_actions)
            .replace(
                "{substrate_ground_section}",
                &build_substrate_ground_section(context),
            )
            .replace(
                "{standing_corrections_section}",
                &standing_corrections_section,
            )
            .replace(
                "{pending_approvals_section}",
                &build_pending_approvals_section(context),
            );

        let route = self.resolve_model(
            &crate::routing::IntentCategory::Conversation,
            context.system_awareness.as_ref(),
        );

        info!(
            system_len = system_prompt.len(),
            user_len = user_prompt.len(),
            model = %route.model,
            rationale = %route.rationale,
            "regent COMPOSE tier"
        );

        let request = InferenceRequest {
            model: route.model,
            messages: vec![
                ChatMessage {
                    role: "system".to_string(),
                    content: system_prompt,
                },
                ChatMessage {
                    role: "user".to_string(),
                    content: user_prompt,
                },
            ],
            format: None,
            temperature: 0.3,
            stream: false,
            options: Some(serde_json::json!({
                "num_predict": 512
            })),
            keep_alive: Some(serde_json::json!(-1)),
            think: Some(false),
        };

        let response = self.infer(&request, &route.tier).await?;

        info!(
            response_len = response.len(),
            response_preview = %crate::text::preview(&response, 200),
            "regent COMPOSE response"
        );

        if response.is_empty() {
            return Ok("(regent: reasoning model returned empty response)".to_string());
        }

        Ok(response)
    }

    /// Build the routing prompt — minimal, for intent classification only.
    /// One line on what a capability returns and how to ask it, for the
    /// compose menu. Only where the shape is not obvious from the signature.
    /// Distinct from `tool_hint` below, which is a *routing* hint — "when the
    /// operator asks X, emit this intent" — for the routing prompt.
    ///
    /// Added 2026-09-10 after the Regent, asked about its own evaluation
    /// sweep, drafted a query for fields named `sweep_count`,
    /// `loaded_models`, `resource_cost`. None exist. Its receipts say
    /// `regent:model_evaluated:<model> passed=N/M latency=Nms`, and nothing
    /// had ever told it so. A tool whose output format the caller has to
    /// guess is a tool the caller will call wrong.
    fn tool_returns_hint(capability: &str) -> Option<&'static str> {
        match capability {
            "chain_query" => Some(
                "returns chain receipts; each `event` is `<family> key=value …`. \
                 Filter by family prefix — your own receipts start `regent:` \
                 (e.g. filter:\"regent:model_evaluated:\"); the inference probe's \
                 start `inference:`; proxied calls are `ApiCallProxied`. Use \
                 `since` for date ranges (it is enforced: a short page is \
                 everything in range). If `may_be_truncated` is true, `count` is \
                 a page, not a total — say so, or narrow with `filter`. Results \
                 are newest first; `oldest_returned` shows how far back the page \
                 reached. `by_family` is the substrate's own tally: per family, \
                 `count` and each numeric attr's min / max / latest, computed \
                 from the entries — for comparisons and rankings, read those \
                 numbers rather than working them out from the entries.",
            ),
            _ => None,
        }
    }

    /// Call signature for a granted capability, for the routing menu.
    ///
    /// Presence is derived from active delegations; only the *syntax* is
    /// declared here. A capability with no entry is offered as `name()`.
    fn tool_signature(capability: &str) -> String {
        match capability {
            "chain_query" => {
                // No placeholder words: the routing model copies what it
                // sees, and on 2026-09-10 it sent `filter:"family-prefix"`.
                // Real families and relative dates are things it can copy
                // correctly; the server resolves "yesterday".
                "chain_query(limit:50, filter:\"delegation:\" or \"regent:\" or \"inference:\" or \"tool:\", since:\"yesterday\" or \"today\" or \"7d\")".to_string()
            }
            "model_evaluate" => "model_evaluate(model:\"name\")".to_string(),
            // Both of these named a parameter and not its values, which is
            // the defect the `chain_query` comment above records — found
            // again on 2026-09-20, this time by measurement rather than by
            // reading. `regent:tool:failed:memory_review class=execution`
            // fired six times in 43 hours, always one millisecond after its
            // gate, always with `action` set to a sentence:
            //
            //     params={"action":"review credential drift findings", …}
            //
            // `memory_review` accepts `list_pending|approve|deny` and
            // rejects anything else with a 125-byte error, which is exactly
            // the `bytes=125` on the receipt. (Those six read
            // `class=execution` because that was the only class they could
            // have had; from 2026-09-21 the same failure reads
            // `class=rejected` and carries the message.) The routing model was not
            // wrong to invent a value — it was told there was a parameter
            // called `action` and nothing about what could go in it.
            //
            // Every one of those failures was invisible before outcome
            // recording landed on 2026-09-18: dispatch success was
            // hardcoded `true`. This is the first defect that arc surfaced
            // end to end.
            //
            // `memory_list` fails more quietly for the same reason: `stage`
            // is matched by string equality against `MemoryStage`'s Display
            // form, so a wrong value returns an empty list rather than an
            // error. Silent and wrong beats loud and wrong for nobody.
            "memory_list" => {
                "memory_list(stage?:\"transient|observed|interpreted|trusted|remembered|identity_bearing\")"
                    .to_string()
            }
            "memory_review" => {
                "memory_review(action:\"list_pending|approve|deny\",review_id?,reason?)".to_string()
            }
            "browser_use" => {
                "browser_use(action:\"goto_url|page_info|js|list_tabs|wait_for_element\",url?,expression?,selector?)"
                    .to_string()
            }
            "chart_generate" => {
                "chart_generate(type:\"bar|line|pie\",title?,labels:[\"...\"],series:[{name,values:[...]}])"
                    .to_string()
            }
            "report_assemble" => {
                "report_assemble(fragments:[{heading?,body_html,chart_svg?}])"
                    .to_string()
            }
            "save_to_artifacts" => {
                "save_to_artifacts(name:\"filename.ext\",content:\"...\" OR content_base64:\"...\")"
                    .to_string()
            }
            other => format!("{other}()"),
        }
    }

    /// Routing-tier hint for capabilities a small model routinely mis-routes.
    /// Emitted only when the capability is actually delegated.
    fn tool_hint(capability: &str) -> Option<&'static str> {
        match capability {
            "chain_query" => Some(
                "- Operator asks what was written / recorded / happened on the chain yesterday, today, or since a date → {\"intent\":\"execute\",\"tool\":\"chain_query\",\"params\":{\"filter\":\"delegation:\",\"since\":\"yesterday\",\"limit\":50}} — put the family the operator named in filter (delegation receipts → \"delegation:\", your own receipts → \"regent:\", inference probes → \"inference:\"); put the operator's word in since (\"yesterday\", \"today\", \"7d\", or a date)",
            ),
            "self_configure" => Some(
                "- Operator asks what model, endpoint, or inference config you are running → {\"intent\":\"execute\",\"tool\":\"self_configure\",\"params\":{}}\n\
                 - Operator tells you to change, switch, set, or reconfigure your reasoning model → {\"intent\":\"execute\",\"tool\":\"self_configure\",\"params\":{\"reasoning_model\":\"THE NAME THE OPERATOR SAID, COPIED EXACTLY\"}} — copy the name character for character; do not substitute the model you are currently running. This mechanism exists and you hold it: do not answer that no mechanism exists. The named model becomes a candidate under shadow evaluation and you keep serving on the current one until its battery passes.",
            ),
            "substrate_validate" => Some(
                "- Operator asks for substrate validation, health, or posture report → {\"intent\":\"execute\",\"tool\":\"substrate_validate\",\"params\":{}}",
            ),
            "browser_use" => Some(
                "- Operator asks you to open, visit, navigate to, or read a web page → {\"intent\":\"execute\",\"tool\":\"browser_use\",\"params\":{\"action\":\"goto_url\",\"url\":\"https://…\"}}",
            ),
            "chart_generate" => Some(
                "- Operator asks you to visualize data as a chart / graph / plot → {\"intent\":\"execute\",\"tool\":\"chart_generate\",\"params\":{\"type\":\"bar\",\"title\":\"…\",\"labels\":[\"A\",\"B\"],\"series\":[{\"name\":\"…\",\"values\":[10,20]}]}}",
            ),
            "report_assemble" => Some(
                "- Operator asks you to assemble a report / writeup / summary from findings → {\"intent\":\"execute\",\"tool\":\"report_assemble\",\"params\":{\"fragments\":[{\"heading\":\"…\",\"body_html\":\"<p>…</p>\"}]}}",
            ),
            "save_to_artifacts" => Some(
                "- Operator asks you to save / persist / write out an artifact you have produced → {\"intent\":\"execute\",\"tool\":\"save_to_artifacts\",\"params\":{\"name\":\"report.html\",\"content\":\"<!DOCTYPE html>…\"}}",
            ),
            _ => None,
        }
    }

    /// Build the routing prompt.
    ///
    /// The tool menu is **derived from active delegations**, not hardcoded.
    /// Per the working heuristic *the chain configures the cockpit; cockpits
    /// are pure projections*: the Regent's tool menu is a cockpit affordance,
    /// and affordances are a projection of currently-granted capability over
    /// the verb set. A parallel hand-maintained list drifts — on 2026-07-26 a
    /// static menu omitted `self_configure`, so the routing model could never
    /// select it, and a standing correction requiring config verification
    /// became unsatisfiable. Deriving the menu makes that class of bug
    /// structurally impossible.
    fn build_routing_prompt(&self, context: &CognitiveContext) -> String {
        if context.active_delegations.is_empty() {
            return PROMPT_ROUTING_NO_TOOLS.trim().to_string();
        }

        let mut caps: Vec<&str> = context
            .active_delegations
            .iter()
            .map(|d| d.capability.as_str())
            .collect();
        caps.sort_unstable();
        caps.dedup();

        // A scheduled wake is not a request. On 2026-09-11 the Regent ran
        // `chain_query {"filter":"delegation:","since":"yesterday"}` at
        // 15:34, 16:03 and 16:32 with no operator input, and raised the
        // same "consolidate credentials" mechanism proposal eighteen times
        // in seven hours: every twentieth cycle (`DELIBERATE_EVERY_N_CYCLES`)
        // deliberates without input, the rules below offered no "nothing to
        // do", and the hints — written as "Operator asks … →" with a
        // complete example — were copied by a router that copies. Nobody
        // asked. On such a wake the hints are withheld and `observe` is the
        // named default; a tool runs only for a finding that needs one.
        let unsolicited = Self::is_unsolicited_wake(context);
        // On such a wake the menu itself shrinks to the tools that act on
        // the substrate (`RegentTool::unsolicited`). The banner alone was
        // not enough — see the 18:03–18:18 report_assemble run on
        // 2026-09-11 — because a router that copies will copy a signature
        // as readily as a hint.
        let caps: Vec<&str> = if unsolicited {
            caps.into_iter()
                .filter(|c| crate::tools::may_run_unsolicited(c))
                .collect()
        } else {
            caps
        };
        let tools = caps
            .iter()
            .map(|c| Self::tool_signature(c))
            .collect::<Vec<_>>()
            .join(", ");
        let mut hints = if unsolicited {
            String::new()
        } else {
            caps.iter()
                .filter_map(|c| Self::tool_hint(c))
                .map(|h| format!("{h}\n"))
                .collect::<String>()
        };
        // A family the operator named is the thing to copy. Shown as its
        // own line, after the examples, so it is the last filter the router
        // sees before it answers.
        if !unsolicited && caps.contains(&"chain_query") {
            if let Some(input) = context.pending_input.as_ref() {
                for family in named_families(&input.content) {
                    hints.push_str(&format!(
                        "- The operator named the receipt family \"{family}\" → chain_query with \
                         filter:\"{family}\" exactly as written\n"
                    ));
                }
            }
        }
        let wake_section = if unsolicited {
            "\nTHIS IS A SCHEDULED WAKE. No operator request this cycle; there is no one to \
             report to, so do not assemble reports or artifacts, and do not repeat a tool \
             you ran on a previous wake.\n\
             - Default → {\"intent\":\"observe\",\"observation\":\"one sentence on the substrate's state\"}\n\
             - You just ran a tool and have its result → \"observe\" with what it showed; the arc is done\n\
             - A FINDING below names a fault one of the tools above repairs → \"execute\" that tool\n\
             - A FINDING needs a capability that does not exist, and you have not already \
             proposed it → \"request_approval\" kind \"mechanism\"\n"
                .to_string()
        } else {
            String::new()
        };

        // The routing tier is the one that fills `params`. Until 2026-09-10
        // only compose.md carried the clock, so the model that wrote
        // `since` had none and dated "yesterday" 2023-10-04 — on the run
        // *after* the clock was added to the wrong tier.
        PROMPT_ROUTING_TOOLS
            .trim()
            .replace("{now_section}", &render_now_section(context.assembled_at))
            .replace("{tools}", &tools)
            .replace("{wake_section}", &wake_section)
            .replace("{tool_hints}", &hints)
    }

    /// A cycle nobody asked for: no operator input now, and no operator
    /// directive carried in from an earlier turn of the same arc.
    ///
    /// The first version of this also required "no tool result and no arc",
    /// which made the restriction last exactly one turn. Measured
    /// 2026-09-12 01:40–02:17 UTC: a scheduled wake ran `system_status`
    /// (allowed), the narration turn that followed had a tool result, was
    /// therefore "solicited", got the full menu with hints, and reached for
    /// `report_assemble`, `chart_generate`, and `chain_query` — the exact
    /// tools the wake had been denied. An arc that began unasked stays
    /// unasked for every turn of it; `cycle_directive` is the operator's
    /// question when there was one, carried by the arc, and `None` when
    /// there was not.
    fn is_unsolicited_wake(context: &CognitiveContext) -> bool {
        context.pending_input.is_none() && context.cycle_directive.is_none()
    }

    /// The action menu, rendered for the composing tier.
    ///
    /// The compose model writes prose and cannot dispatch tools — routing does
    /// that. But without knowing what *can* be done it invents offers it cannot
    /// honour ("shall I check the active model for you?" when no such tool was
    /// reachable). Giving it the same derived list makes its offers accurate.
    fn build_available_actions(context: &CognitiveContext) -> String {
        if context.active_delegations.is_empty() {
            return "None. You cannot take actions this cycle — answer from context only."
                .to_string();
        }
        let mut caps: Vec<&str> = context
            .active_delegations
            .iter()
            .map(|d| d.capability.as_str())
            .collect();
        caps.sort_unstable();
        caps.dedup();
        // Bare names until 2026-09-10 — `chain_query, model_evaluate` — so
        // the model knew a capability's name and nothing about how to call
        // it or what came back. Signature and hint now, one per line.
        caps.iter()
            .map(|c| match Self::tool_returns_hint(c) {
                Some(h) => format!("- {} — {}", Self::tool_signature(c), h),
                None => format!("- {}", Self::tool_signature(c)),
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Is this chain entry the Regent's own reasoning rather than evidence?
    ///
    /// Deliberately narrow. Only the receipts a cycle writes *about itself* are
    /// filtered — the composition it reasoned from, the intent it chose, the act
    /// it recorded, and the observer's verdict on it. Everything else the Regent
    /// emits, including `regent:tool:completed:*` and gate decisions, is a fact
    /// about the substrate and stays.
    ///
    /// The distinction that matters is not "did the Regent write it" but "is it
    /// evidence, or is it an echo".
    fn is_own_bookkeeping(action_summary: &str) -> bool {
        const SELF_REFERENTIAL: &[&str] = &[
            "cognitive:input:composed",
            "cognitive:act:recorded",
            "cognitive:observer:verified",
            "regent:intent:",
        ];
        SELF_REFERENTIAL.iter().any(|p| action_summary.contains(p))
    }

    /// Build the user prompt from cognitive context.
    fn build_user_prompt(&self, context: &CognitiveContext) -> String {
        let mut parts = Vec::new();

        // Operator input FIRST — when the operator speaks, their request
        // is the primary directive. Everything else is context.
        // Small models latch onto the first substantial content; burying
        // operator input after officer findings causes confabulation
        // (model responds to findings, never reaches the actual request).
        if let Some(ref input) = context.pending_input {
            let source = match input.source {
                CockpitSource::Regent => "Regent",
                CockpitSource::Cli => "CLI",
                CockpitSource::Browser => "Browser",
                CockpitSource::Autonomous => "Autonomous",
            };
            parts.push(format!(
                "OPERATOR REQUEST (respond to THIS, not to findings below):\n{} ({source}): {}",
                "Operator", input.content,
            ));
        }

        // CONVERSATION CONTINUITY: the Regent's own prior turn.
        //
        // This was previously framed as a SELF-CHECK asking the Regent to
        // verify whether her prior response was confabulated. That framing
        // broke multi-turn threads: told to distrust her own last turn, a
        // small model resets to a neutral response and abandons whatever
        // the thread established. Observed 2026-07-26 — "shall I retrieve
        // that?" / "yes please" produced "I am here. What would you like
        // to do?" because the mirror instructed suspicion of the offer.
        //
        // Post-emission verification belongs to the Cognitive Self-Observer
        // (KEEL §II.17), which is implemented and running. Doing it here too
        // violates P8 (one canonical path per substrate concern) and the
        // prompt-side copy degrades cognition while the real one works.
        //
        // This comment described the block as "neutral continuity context"
        // while the text it rendered read "If your previous turn offered to
        // do something and the operator has now accepted, do that thing."
        // That is not neutral, and it fired on messages that accepted
        // nothing.
        //
        // Observed 2026-08-01: after an arc stalled on "compact the chain
        // down to the last 1000 entries", the operator said "hi". The mirror
        // presented the compaction request and the stall report as the
        // conversation, with an instruction to act on acceptance. Routing
        // opened a fresh arc on chain compaction, then dispatched
        // `chain_compact` — off a greeting. The prior turn had not offered
        // anything; it had reported a failure. The mirror could not tell the
        // difference, and neither clause checked the message actually in
        // front of it.
        //
        // The exchange is memory. The current message governs. That
        // distinction is now in the text rather than only in this comment.
        if context.pending_input.is_some() {
            // Only mirror an actual conversational turn. `last_prior_response`
            // captures every non-error cycle response, including an autonomous
            // cycle's observe narration ("cycle 1: 55 chain entries, 0 findings,
            // no input, no urgency"). That is not something the Regent said *to
            // the operator*, and presenting it as such — then instructing her to
            // continue the conversation — makes her recite cycle telemetry at
            // the operator. Observed 2026-07-26 immediately after this block was
            // reframed from self-check to continuity: the prior framing had been
            // accidentally suppressing it by instructing distrust of the prior turn.
            //
            // A conversational turn is one that had an operator question.
            if let Some(prior) = context
                .prior_response
                .as_ref()
                .filter(|p| p.operator_question.is_some())
            {
                let q = prior.operator_question.as_deref().unwrap_or_default();
                // Truncate long responses to avoid burning context on the mirror.
                let r = if prior.response_content.len() > 300 {
                    format!("{}…", crate::text::preview(&prior.response_content, 300))
                } else {
                    prior.response_content.clone()
                };
                parts.push(format!(
                    "CONVERSATION SO FAR — this is memory. The operator's current \
                     message is at the top of this prompt and governs the turn.\n\
                     Operator: \"{}\"\n\
                     You: \"{}\"\n\
                     Treat that exchange as what you remember saying, not as something \
                     to evaluate. If the operator's current message accepts something \
                     you offered above, do that thing and do not offer again. If it \
                     opens a different subject — or is only a greeting — follow the \
                     current message and let the previous one go.",
                    q, r,
                ));
            }
        }

        // Work arc context — if resuming a multi-cycle task.
        if let Some(ref arc) = context.work_arc {
            parts.push(format!(
                "{}WORK ARC IN PROGRESS (cycle {}/{}): {}\n{}\
                 Do one concrete thing now:\n\
                 - \"execute\" a tool, if a step remains that you can take\n\
                 - \"request_approval\", if the next step needs the operator to sign\n\
                 - \"respond\", to tell the operator what you accomplished\n\
                 Repeating the plan is not progress. Answering \"continue\" with \
                 the same text twice stops the arc.",
                match context.cycle_directive.as_deref() {
                    Some(q) => format!("THE OPERATOR ASKED: {q}\n"),
                    None => String::new(),
                },
                arc.cycles_completed + 1,
                arc.max_cycles,
                arc.progress,
                // One informed turn before the hard stop.
                //
                // The stall detector ends an arc that repeats itself, which
                // is right, but it ended it *silently from the model's side*:
                // nothing in the prompt ever said continuing was failing, so
                // the model had no reason to try a different route. Observed
                // 2026-08-01 — a router with `request_approval` available
                // answered `continue` on every cycle of every attempt, and
                // filled `progress` by copying the nearest salient string in
                // its context. That is not a plan, it is a completion. Tell
                // it plainly that this move is exhausted and name the ones
                // that are not.
                if arc.stall_count > 0 {
                    format!(
                        "You have already answered \"continue\" {} time(s) with this \
                         same plan and dispatched no tool. Continuing again ends this \
                         arc with nothing done. Do not answer \"continue\". If the \
                         next step needs the operator to sign, answer \
                         \"request_approval\" and name the tool. If you cannot \
                         proceed at all, answer \"respond\" and say why.\n",
                        arc.stall_count
                    )
                } else {
                    String::new()
                }
            ));
        }

        // Tool results from prior turns in this cycle.
        // These appear when the Regent has already acted and needs to
        // compose a narration of what she did.
        if !context.tool_results.is_empty() {
            let results: Vec<String> = context
                .tool_results
                .iter()
                .map(|r| {
                    let status = if r.succeeded { "OK" } else { "FAILED" };
                    format!("[{}] {} → {}", status, r.tool, r.output)
                })
                .collect();
            // Restate the question. Without it this block instructs the
            // model to answer something it can no longer see, and the
            // observed response to that is another tool call.
            let asked = match context.cycle_directive.as_deref() {
                Some(q) => format!("THE OPERATOR ASKED: {q}\n\n"),
                None => String::new(),
            };
            parts.push(format!(
                "{asked}YOUR PRIOR ACTIONS THIS CYCLE:\n{}\n\
                 Now answer using the SPECIFIC results above. \
                 Include actual data: URLs, titles, status codes, counts — whatever the tool returned. \
                 Do NOT give a generic summary. Relay what you actually observed. \
                 Do NOT repeat a tool call you have already made above — you have its result.",
                results.join("\n")
            ));
        }

        // Officer findings — attention-hierarchical.
        // When the operator is speaking, findings are compressed to a
        // one-line summary so the model's attention stays on the human.
        // Full findings only surface when no operator input is present
        // (stewardship mode) or when findings are critical-severity.
        if !context.officer_findings.is_empty() {
            let is_conversation = context.pending_input.is_some();
            if is_conversation {
                // `INTERRUPT_FLOOR` — the operator is speaking, so only
                // findings worth breaking into that survive compression.
                let critical: Vec<String> = context
                    .officer_findings
                    .iter()
                    .filter(|f| f.interrupts())
                    .map(|f| format!("[{}] {}: {}", f.severity, f.officer, f.summary))
                    .collect();
                let total = context.officer_findings.len();
                if critical.is_empty() {
                    parts.push(format!(
                        "({} officer findings pending — none critical, will address in next idle cycle)",
                        total
                    ));
                } else {
                    parts.push(format!(
                        "CRITICAL findings ({}), plus {} other findings deferred:\n{}",
                        critical.len(),
                        total - critical.len(),
                        critical.join("\n")
                    ));
                }
            } else {
                // Stewardship mode — full findings.
                let findings: Vec<String> = context
                    .officer_findings
                    .iter()
                    .map(|f| format!("[{}] {}: {}", f.severity, f.officer, f.summary))
                    .collect();
                parts.push(format!("Officer findings:\n{}", findings.join("\n")));
            }
        }

        // Recent chain activity — compressed in conversation mode.
        if !context.recent_chain.is_empty() {
            let is_conversation = context.pending_input.is_some();
            if is_conversation {
                // Operator is talking — chain is background context, not primary.
                parts.push(format!(
                    "({} recent chain entries — available via chain_query if needed)",
                    context.recent_chain.len()
                ));
            } else {
                // Stewardship mode — chain context for autonomous reasoning,
                // minus the Regent's own cognitive bookkeeping.
                //
                // The chain is both the substrate's memory and the Regent's
                // context, so anything written during a cycle is read back in
                // the next one. For substrate events that is the point. For
                // the Regent's own intent and composition receipts it is a
                // mirror, and a mirror in a feedback path is an oscillator.
                //
                // Observed 2026-08-01: a stalled arc emitted three receipts a
                // cycle — composed, intent:continue, act:recorded. Ten cycles
                // filled the fifty-entry window, so the last ten entries
                // rendered to the model were its own "continue" decisions.
                // It continued. A greeting afterwards opened a fresh arc on
                // the same subject, because that is what the chain said the
                // Regent had been doing.
                //
                // Tool completions and gate decisions stay: those are
                // evidence about the world. Intents and compositions are the
                // Regent's own reasoning, and it does not need to read its
                // own mind to know it.
                let recent: Vec<String> = context
                    .recent_chain
                    .iter()
                    .rev()
                    .filter(|e| !Self::is_own_bookkeeping(&e.action_summary))
                    .take(10)
                    .map(|e| {
                        format!(
                            "{}: {} ({}{})",
                            e.timestamp.format("%H:%M:%S"),
                            e.action_summary,
                            e.actor,
                            if e.signed { ", signed" } else { "" }
                        )
                    })
                    .collect();
                let omitted = context.recent_chain.len().saturating_sub(recent.len());
                parts.push(format!(
                    "Recent chain ({} of {} entries; {} of your own cognitive \
                     bookkeeping omitted):\n{}",
                    recent.len(),
                    context.recent_chain.len(),
                    omitted,
                    recent.join("\n")
                ));
            }
        }

        // Medium-window trends — stewardship mode only.
        //
        // Phase 6's scope is the Regent observing "whether her own
        // perception and action quality is changing." That is a
        // stewardship concern; when the operator is mid-conversation,
        // drift telemetry is exactly the noise the attention hierarchy
        // above exists to suppress.
        //
        // This block is the trends' consumer. Without it the window
        // would compute every cycle and be read by nothing — the
        // emitted-not-consumed condition (C5) in
        // CONNECTION-INTEGRITY-PROGRAM-2026-07.md §3, created on
        // arrival by the change that added the measurement.
        if context.pending_input.is_none() {
            if let Some(t) = context
                .system_awareness
                .as_ref()
                .and_then(|a| a.trends.as_ref())
            {
                let mut notes = Vec::new();
                if t.memory_usage_delta.abs() >= 0.05 {
                    notes.push(format!(
                        "memory usage {} {:.0} points over {} cycles{}",
                        if t.memory_usage_delta > 0.0 {
                            "up"
                        } else {
                            "down"
                        },
                        t.memory_usage_delta.abs() * 100.0,
                        t.samples,
                        if t.memory_monotonic_rising {
                            ", rising every cycle"
                        } else {
                            ""
                        },
                    ));
                }
                if t.loaded_model_delta != 0 {
                    notes.push(format!("loaded models {:+}", t.loaded_model_delta));
                }
                if t.active_task_delta != 0 {
                    notes.push(format!("your background tasks {:+}", t.active_task_delta));
                }
                // Long window: compare this session against the last.
                // Drift invisible inside one session shows up here.
                if let Some(prior) = context
                    .system_awareness
                    .as_ref()
                    .and_then(|a| a.prior_session.as_ref())
                {
                    let now = t.memory_usage_delta;
                    let then = prior.memory_usage_delta;
                    // Only remark when the change is both material and
                    // larger than last session's. A session that drifts
                    // less than the one before it is not news.
                    if now.abs() >= 0.05 && now.abs() > then.abs() * 1.5 {
                        notes.push(format!(
                            "memory drift this session is larger than last session's \
                             ({:+.0} points vs {:+.0} over {} cycles)",
                            now * 100.0,
                            then * 100.0,
                            prior.cycles
                        ));
                    }
                }

                if !notes.is_empty() {
                    parts.push(format!(
                        "TRENDS ({} cycles): {}.\n\
                         These are observations, not instructions. Mention them only if \
                         they bear on what you are doing.",
                        t.samples,
                        notes.join("; ")
                    ));
                }
            }
        }

        // Memory fragments.
        if !context.memory_fragments.is_empty() {
            let mems: Vec<String> = context
                .memory_fragments
                .iter()
                .map(|m| format!("[{}] {}", m.key, m.content))
                .collect();
            parts.push(format!("Relevant memories:\n{}", mems.join("\n")));
        }

        // Current work thread. Below memories and above the autonomous
        // remediation prompt: it is the weakest input in this function, and
        // it is deliberately the last thing that can be read as orientation
        // before anything that can be read as instruction.
        let trajectory_section = build_trajectory_section(context);
        if !trajectory_section.is_empty() {
            parts.push(trajectory_section);
        }

        // Autonomous remediation prompt: when there are urgent findings
        // but no operator input, explicitly frame this as a remediation
        // cycle so the model knows to act rather than just describe.
        // Only fires on the first turn — once tool results exist, the
        // Regent has already acted and should now narrate.
        if context.pending_input.is_none() && context.tool_results.is_empty() {
            // Same floor as `reason`'s guard above — if it was worth thinking
            // about, it is worth being told to act on.
            let has_urgent = context
                .officer_findings
                .iter()
                .any(|f| f.demands_attention());
            if has_urgent {
                parts.push(
                    "AUTONOMOUS CYCLE: No operator input. Officer findings above require your attention. \
                     If you have a tool that can fix a reported problem, use it now."
                        .to_string(),
                );
            }
        }

        parts.join("\n\n")
    }

    /// Retrieve memories relevant to the current context.
    fn retrieve_relevant_memories(&mut self, input: &Option<OperatorInput>) -> Vec<MemoryFragment> {
        let mut fragments = Vec::new();

        // If there's operator input, search for keyword matches.
        if let Some(ref input) = input {
            let keywords: Vec<&str> = input.content.split_whitespace().collect();
            for kw in keywords.iter().take(5) {
                if kw.len() < 4 {
                    continue; // Skip short words.
                }
                for entry in self.memory.search_by_keyword(kw) {
                    fragments.push(MemoryFragment {
                        key: entry.key.clone(),
                        content: entry.content.clone(),
                        relevance_score: 0.5, // MVP: no vector scoring yet.
                        stored_at: entry.created_at,
                    });
                }
            }
        }

        // Always include the most recent memories as background context.
        for entry in self.memory.recent(3) {
            if !fragments.iter().any(|f| f.key == entry.key) {
                fragments.push(MemoryFragment {
                    key: entry.key.clone(),
                    content: entry.content.clone(),
                    relevance_score: 0.3,
                    stored_at: entry.created_at,
                });
            }
        }

        // Deduplicate and limit.
        fragments.sort_by(|a, b| {
            b.relevance_score
                .partial_cmp(&a.relevance_score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        fragments.truncate(10);
        fragments
    }

    /// Access the Regent's persona (for cockpit rendering).
    pub fn persona(&self) -> &Persona {
        &self.persona
    }

    /// Access the Regent's config.
    pub fn config(&self) -> &RegentConfig {
        &self.config
    }

    /// Current operator model pin, if any.
    pub fn operator_pin(&self) -> Option<&OperatorModelPin> {
        self.operator_pin.as_ref()
    }

    /// Access to the dossier corpus — for shadow validation tier determination.
    pub fn dossier_corpus(&self) -> Option<&crate::routing::DossierCorpus> {
        self.dossier_corpus.as_deref()
    }

    /// The corpus as a shared handle, for work that outlives the lock.
    ///
    /// The background evaluation sweep needs it to pick each model's probe
    /// depth (`PROBE-HARMONY-2026-09.md` D3) and runs for an hour, so it
    /// cannot hold the Regent's mutex to read it.
    pub fn dossier_corpus_handle(&self) -> Option<std::sync::Arc<crate::routing::DossierCorpus>> {
        self.dossier_corpus.clone()
    }

    /// Mutable access to the inference backend — for vault key injection.
    pub fn inference(&self) -> &InferenceBackend {
        &self.inference
    }

    pub fn inference_mut(&mut self) -> &mut InferenceBackend {
        &mut self.inference
    }

    /// How many cognitive cycles have run.
    pub fn cycle_count(&self) -> u64 {
        self.cycle_count
    }

    /// Check if the inference backend is healthy.
    pub async fn inference_healthy(&self) -> bool {
        self.inference.health_check().await.unwrap_or(false)
    }

    /// Preload routing and reasoning models into memory.
    ///
    /// Called at startup to eliminate cold-start latency on the first
    /// operator interaction. Models are pinned with keep_alive=-1.
    ///
    /// **Inference hygiene**: unloads all currently loaded models first
    /// to clear stale KV cache from prior ZP sessions. Without this,
    /// a model pinned with keep_alive=-1 survives ZP restarts and
    /// serves responses from the old session's prompt context.
    pub async fn preload_models(&self) {
        // Unload stale models — the substrate controls its inference layer.
        self.inference.unload_all().await;

        let mut models = vec![self.config.routing_model.as_str()];
        if self.config.reasoning_model != self.config.routing_model {
            models.push(self.config.reasoning_model.as_str());
        }
        self.inference.preload(&models).await;
    }

    /// Flush persistent memory to disk.
    pub async fn flush_memory(&mut self) -> Result<(), std::io::Error> {
        self.memory.flush().await
    }

    /// Attach the host boundary through which this Regent's own effects —
    /// starting the inference server, persisting memory — are performed.
    ///
    /// R1 of `BROKER-SEAM-REMEDIATION-2026-10.md`. Before this, `zp-regent`
    /// had no dependency on `zp-host` at all: the apex agent was the one
    /// component structurally unable to reach the broker. The server calls
    /// this once at construction with the same `HostContext` every other
    /// effect in the process uses, so `ZP_BROKER_REQUIRED` governs the
    /// Regent too.
    pub fn set_host(&mut self, host: std::sync::Arc<dyn zp_host::HostContext>) {
        self.inference.set_host(host.clone());
        self.memory.set_host(host);
    }

    /// Reconfigure the inference backend at runtime.
    ///
    /// Called by the `self_configure` tool — the Regent changes her own
    /// cognitive substrate without a restart. Updates config fields and
    /// the inference backend in one atomic operation (behind the Mutex).
    pub fn reconfigure_inference(
        &mut self,
        endpoint: Option<String>,
        reasoning_model: Option<String>,
        routing_model: Option<String>,
        api_key_source: Option<crate::config::ApiKeySource>,
        force: bool,
    ) -> serde_json::Value {
        let old_endpoint = self.config.inference_endpoint.clone();
        let old_reasoning = self.config.reasoning_model.clone();
        let old_routing = self.config.routing_model.clone();
        let old_protocol = format!("{:?}", self.inference.protocol());

        // "auto" clears the operator pin — router takes over.
        let auto_reasoning = reasoning_model.as_deref() == Some("auto");
        let auto_routing = routing_model.as_deref() == Some("auto");

        if auto_reasoning && auto_routing {
            // Full auto — clear pin entirely, reset to the authority.
            self.operator_pin = None;
            self.config.reasoning_model = self.default_config.reasoning_model.clone();
            self.config.routing_model = self.default_config.routing_model.clone();
            info!("operator pin cleared — router will score from dossier corpus");
        } else if auto_reasoning {
            // Clear just the reasoning pin.
            if let Some(ref mut pin) = self.operator_pin {
                pin.reasoning_model = None;
            }
            self.config.reasoning_model = self.default_config.reasoning_model.clone();
        } else if auto_routing {
            // Clear just the routing pin.
            if let Some(ref mut pin) = self.operator_pin {
                pin.routing_model = None;
            }
            self.config.routing_model = self.default_config.routing_model.clone();
        }

        if let Some(ref ep) = endpoint {
            self.config.inference_endpoint = ep.clone();
        }
        if !auto_reasoning {
            if let Some(ref m) = reasoning_model {
                self.config.reasoning_model = m.clone();
            }
        }
        if !auto_routing {
            if let Some(ref m) = routing_model {
                self.config.routing_model = m.clone();
            }
        }
        if let Some(ref source) = api_key_source {
            self.config.api_key_source = source.clone();
        }

        // D1 (CONFABULATED-TOOL-DISPATCH-2026-09): a request that changes
        // nothing is not an election. Before this guard, `self_configure`
        // called with the active model's own name — which is exactly what a
        // model too weak to relay a parameter emits — entered Evaluating, ran
        // a battery, and wrote an operator pin indistinguishable from a
        // deliberate cut-over. `candidate` below falls back to the active
        // reasoning model when none is named, so this fired on a routing-only
        // change too. Neither case has anything to validate.
        //
        // Computed after the config mutations above: every field is compared
        // against its pre-change value, so this is true only when nothing moved.
        let no_change = !force
            && !auto_reasoning
            && !auto_routing
            && api_key_source.is_none()
            && self.config.reasoning_model == old_reasoning
            && self.config.routing_model == old_routing
            && self.config.inference_endpoint == old_endpoint;

        // Set operator pin if models were explicitly changed (not auto).
        if !no_change
            && (reasoning_model.is_some() && !auto_reasoning
                || routing_model.is_some() && !auto_routing)
        {
            if force {
                // Force-cut: pin immediately active, config updated above.
                let pin = self.operator_pin.get_or_insert(OperatorModelPin {
                    reasoning_model: None,
                    routing_model: None,
                    pinned_at: chrono::Utc::now(),
                    status: PinStatus::Active,
                });
                pin.status = PinStatus::Active;
                if let Some(ref m) = reasoning_model {
                    if !auto_reasoning {
                        pin.reasoning_model = Some(m.clone());
                        pin.pinned_at = chrono::Utc::now();
                    }
                }
                if let Some(ref m) = routing_model {
                    if !auto_routing {
                        pin.routing_model = Some(m.clone());
                        pin.pinned_at = chrono::Utc::now();
                    }
                }
            } else {
                // Shadow-first: enter evaluating state. The groomed model
                // stays active; the candidate will be validated before cut-over.
                let candidate = reasoning_model
                    .as_ref()
                    .filter(|_| !auto_reasoning)
                    .cloned()
                    .unwrap_or_else(|| self.config.reasoning_model.clone());
                let active = old_reasoning.clone();

                // Don't update config models yet — the active model stays
                // until the shadow battery passes. Revert config to pre-change.
                self.config.reasoning_model = old_reasoning.clone();
                self.config.routing_model = old_routing.clone();

                self.operator_pin = Some(OperatorModelPin {
                    reasoning_model: Some(candidate.clone()),
                    routing_model: routing_model.as_ref().filter(|_| !auto_routing).cloned(),
                    pinned_at: chrono::Utc::now(),
                    status: PinStatus::Evaluating {
                        candidates: vec![ShadowCandidate {
                            model: candidate,
                            state: ShadowCandidateState::Pending,
                        }],
                        active_model: active,
                    },
                });
                info!(
                    pin = ?self.operator_pin,
                    "shadow-first: evaluating candidate, groomed model stays active"
                );
            }
        }

        // Reconfigure the inference backend (endpoint change).
        self.inference
            .reconfigure(self.config.inference_endpoint.clone(), None);

        // If key source changed, update the backend.
        if let Some(source) = api_key_source {
            self.inference.set_api_key_source(source);
        }

        let new_protocol = format!("{:?}", self.inference.protocol());
        let provider = self.inference.provider();
        let key_source_label = match &self.config.api_key_source {
            crate::config::ApiKeySource::None => "none",
            crate::config::ApiKeySource::Vault(_) => "vault",
            crate::config::ApiKeySource::RawLegacy(_) => "raw_legacy",
        };

        // Build status based on pin state. A no-change request reports as
        // such so the caller writes no receipt — see D1 above.
        let (status_label, note, candidate) = if no_change {
            (
                "no_change",
                format!(
                    "Already on {}. Nothing changed, no battery ran, and nothing \
                     was written to the chain.",
                    self.config.reasoning_model
                ),
                None,
            )
        } else {
            match &self.operator_pin {
                Some(OperatorModelPin { status: PinStatus::Evaluating { candidates, active_model }, .. }) => {
                    let names: Vec<&str> = candidates.iter().map(|c| c.model.as_str()).collect();
                    (
                        "evaluating",
                        format!(
                            "Shadow evaluation started for [{}]. You're still on {} while I validate prompt compatibility. \
                             Chain-anchored — pin reconstitutes from receipts at startup.",
                            names.join(", "), active_model,
                        ),
                        // D4: the candidate, carried out so the emitter can name
                        // it. The shadow branch reverts config before this point,
                        // so `changes.reasoning_model.to` below is the model that
                        // STAYS SERVING — which made `shadow_start` name the wrong
                        // model in its one load-bearing field. See
                        // REGENT-SELF-BUILDOUT-TRAJECTORY §Gate 3's 2026-09-30 stamp.
                        Some(names.join(", ")),
                    )
                }
                _ => (
                    "reconfigured",
                    "Change is chain-anchored. Pin reconstitutes from the most recent regent:config:inference receipt at startup.".to_string(),
                    None,
                ),
            }
        };

        serde_json::json!({
            "status": status_label,
            // Present only while evaluating. The emitter keys the receipt's model
            // field off this: `candidate=` when a shadow battery is starting,
            // `reasoning=` otherwise.
            "candidate": candidate,
            "changes": {
                "endpoint": {
                    "from": old_endpoint,
                    "to": self.config.inference_endpoint,
                },
                "reasoning_model": {
                    "from": old_reasoning,
                    "to": self.config.reasoning_model,
                },
                "routing_model": {
                    "from": old_routing,
                    "to": self.config.routing_model,
                },
                "protocol": {
                    "from": old_protocol,
                    "to": new_protocol,
                },
                "api_key_source": key_source_label,
                "provider": provider.name,
                "auth_strategy": format!("{:?}", provider.auth),
            },
            "note": note,
        })
    }
}

// ── Intent parsing ──────────────────────────────────────────────────────────

/// Parse a model response into a structured Intent.
///
/// Strips markdown fences if present, then attempts JSON parse.
/// Falls through to `Intent::Respond` on any parse failure — the model's
/// raw text becomes the operator response. This means the Regent always
/// produces a valid intent, never a parse error that stops the loop.
/// Receipt families the operator named in their message.
///
/// A family is a colon-delimited token — `regent:model_evaluated:`,
/// `delegation:granted:regent`, `tool:health:` — usually quoted or in
/// backticks. Anything that looks like one and is not a URL scheme or a
/// clock time counts. Order of appearance, deduplicated.
pub(crate) fn named_families(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in text.split_whitespace() {
        let tok = raw.trim_matches(|c: char| !(c.is_ascii_alphanumeric() || c == ':' || c == '_'));
        let tok = tok.trim_end_matches(['.', ',', ';', ')']);
        let looks_like_family = tok.contains(':')
            && tok.chars().next().is_some_and(|c| c.is_ascii_lowercase())
            && tok.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, ':' | '_' | '.' | '-')
            })
            && !tok.ends_with("://")
            && !raw.contains("://");
        if looks_like_family && !out.iter().any(|f| f == tok) {
            out.push(tok.to_string());
        }
    }
    out
}

impl Regent {
    /// A `chain_query` whose filter is a menu item the operator's family
    /// begins with is narrowed to the operator's family.
    ///
    /// Task #3, 2026-09-13: asked for `regent:model_evaluated:` receipts,
    /// the router sent `filter:"regent:"` — one of the signature's four
    /// examples, and a prefix of what was asked — and the page it got back
    /// held fifty of the ~1,400 `regent:` receipts written per day, none of
    /// them evaluations. The operator's words are the authority; where the
    /// router's filter is a strict prefix of a family the operator named,
    /// the operator's family is used, and the receipt says so
    /// (`filter_routed` keeps what the router chose).
    fn bind_operator_named_families(intent: Intent, context: &CognitiveContext) -> Intent {
        let Intent::Execute { tool, mut params } = intent else {
            return intent;
        };
        if tool != "chain_query" {
            return Intent::Execute { tool, params };
        }
        let Some(input) = context.pending_input.as_ref() else {
            return Intent::Execute { tool, params };
        };
        let routed = params
            .get("filter")
            .and_then(|f| f.as_str())
            .map(str::to_string);
        let named = named_families(&input.content);
        let narrowed = match routed.as_deref() {
            Some(f) => named
                .iter()
                .find(|n| n.starts_with(f) && n.as_str() != f)
                .cloned(),
            None => named.first().cloned(),
        };
        if let Some(family) = narrowed {
            if let Some(obj) = params.as_object_mut() {
                if let Some(r) = routed {
                    obj.insert("filter_routed".into(), serde_json::Value::String(r));
                }
                obj.insert("filter".into(), serde_json::Value::String(family));
            }
        }
        Intent::Execute { tool, params }
    }
}

#[cfg(test)]
mod named_family_tests {
    use super::*;

    #[test]
    fn families_are_read_out_of_prose_quotes_and_backticks() {
        let text = "Query the chain for `regent:model_evaluated:` receipts from the last 7 days, \
                    and compare with \"delegation:granted:regent\". See https://example.com:8080/x at 10:30.";
        assert_eq!(
            named_families(text),
            vec![
                "regent:model_evaluated:".to_string(),
                "delegation:granted:regent".to_string()
            ]
        );
    }

    #[test]
    fn a_routed_prefix_is_narrowed_to_the_operators_family() {
        let mut ctx = super::tests::ctx_with(None);
        ctx.pending_input = Some(crate::context::OperatorInput {
            content: "Query the chain for `regent:model_evaluated:` receipts from the last 7 days."
                .into(),
            received_at: chrono::Utc::now(),
            source: crate::context::CockpitSource::Cli,
        });
        let routed = Intent::Execute {
            tool: "chain_query".into(),
            params: serde_json::json!({"filter":"regent:","limit":50,"since":"7d"}),
        };
        let Intent::Execute { params, .. } = Regent::bind_operator_named_families(routed, &ctx)
        else {
            panic!("still an execute");
        };
        assert_eq!(params["filter"], "regent:model_evaluated:");
        assert_eq!(params["filter_routed"], "regent:");
        assert_eq!(params["since"], "7d", "other params untouched");
    }

    #[test]
    fn a_filter_that_is_not_a_prefix_of_what_was_named_is_left_alone() {
        let mut ctx = super::tests::ctx_with(None);
        ctx.pending_input = Some(crate::context::OperatorInput {
            content: "Compare `regent:model_evaluated:` with what the heartbeat wrote.".into(),
            received_at: chrono::Utc::now(),
            source: crate::context::CockpitSource::Cli,
        });
        let routed = Intent::Execute {
            tool: "chain_query".into(),
            params: serde_json::json!({"filter":"inference:","limit":50}),
        };
        let Intent::Execute { params, .. } = Regent::bind_operator_named_families(routed, &ctx)
        else {
            panic!("still an execute");
        };
        assert_eq!(
            params["filter"], "inference:",
            "the router chose a different family on purpose"
        );
        assert!(params.get("filter_routed").is_none());
    }
}

pub fn parse_intent(response: &str) -> Result<Intent, RegentError> {
    let trimmed = strip_markdown_fences(response);

    // Try JSON parse on the raw response first.
    let value: serde_json::Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(_) => {
            // JSON parse failed. If think tags are present, they may be
            // corrupting the JSON. Strip them and retry — but log the
            // presence as a diagnostic signal for model characterization.
            let cleaned = strip_think_tags(trimmed);
            if cleaned != trimmed {
                warn!(
                    original_len = trimmed.len(),
                    cleaned_len = cleaned.len(),
                    "parse_intent: think tags found in model output — stripping for JSON parse"
                );
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&cleaned) {
                    // Think tags were the only problem — JSON is valid underneath.
                    v
                } else if let Some(intent) = recover_execute_intent(&cleaned) {
                    return Ok(intent);
                } else {
                    debug!("parse_intent: still not valid JSON after stripping think tags");
                    return Ok(Intent::Respond {
                        content: response.to_string(),
                        target_surface: None,
                    });
                }
            } else if let Some(intent) = recover_execute_intent(trimmed) {
                // No think tags, but looks like a malformed tool dispatch.
                return Ok(intent);
            } else {
                // Not JSON and not recoverable — treat as text reply.
                debug!("parse_intent: not JSON, falling through to Respond");
                return Ok(Intent::Respond {
                    content: response.to_string(),
                    target_surface: None,
                });
            }
        }
    };

    // If the JSON doesn't have an "intent" field, the model has produced
    // something other than a structured intent — likely a raw context dump
    // or free-form JSON. Treat it as a confused response rather than
    // silently defaulting to "respond" with empty content.
    let intent_type = match value.get("intent").and_then(|v| v.as_str()) {
        Some(t) => t,
        None => {
            // Detect context dump: JSON with chain/findings/memory keys.
            let is_context_dump = value.get("recent_chain").is_some()
                || value.get("officer_findings").is_some()
                || value.get("memory_fragments").is_some()
                || value.get("active_delegations").is_some();

            if is_context_dump {
                warn!("model returned raw cognitive context instead of intent — suppressing");
                return Ok(Intent::Respond {
                    content: "I received your message but couldn't formulate a proper response. \
                              Could you rephrase?"
                        .to_string(),
                    target_surface: None,
                });
            }

            // Other unstructured JSON — check if it has a "content" field
            // that looks like a response.
            if let Some(content) = value.get("content").and_then(|v| v.as_str()) {
                if !content.is_empty() {
                    return Ok(Intent::Respond {
                        content: content.to_string(),
                        target_surface: None,
                    });
                }
            }

            // Fallback: render the JSON as the response rather than
            // returning empty content the operator never sees.
            debug!("parse_intent: JSON without 'intent' field, treating as plain response");
            return Ok(Intent::Respond {
                content: response.to_string(),
                target_surface: None,
            });
        }
    };

    match intent_type {
        "execute" => {
            let raw_tool = value.get("tool").and_then(|v| v.as_str()).ok_or_else(|| {
                RegentError::IntentParse("execute intent missing 'tool' field".to_string())
            })?;

            // Sanitize tool name. qwen3:1.7b sometimes embeds params inside
            // the tool string with escaped quotes, producing values like:
            //   chain_query","params":{"limit":5}}
            // Extract the actual tool name by matching known tools as prefixes.
            let (tool, recovered_params) = sanitize_tool_name(raw_tool);

            let params = if let Some(rp) = recovered_params {
                // Params were embedded in the tool string — use them.
                rp
            } else {
                value
                    .get("params")
                    .cloned()
                    .unwrap_or(serde_json::Value::Object(serde_json::Map::new()))
            };

            if tool != raw_tool {
                warn!(
                    raw_tool,
                    sanitized = tool.as_str(),
                    "parse_intent: sanitized malformed tool name"
                );
            }

            Ok(Intent::Execute { tool, params })
        }

        "respond" => {
            let content = value
                .get("content")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let target_surface = value
                .get("target_surface")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            Ok(Intent::Respond {
                content,
                target_surface,
            })
        }

        "observe" => {
            let observation = value
                .get("content")
                .or_else(|| value.get("observation"))
                .and_then(|v| v.as_str())
                .unwrap_or("no observation")
                .to_string();
            Ok(Intent::Observe { observation })
        }

        "request_approval" => {
            let proposed_action = value
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("unspecified action")
                .to_string();
            let reason = value
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("no reason given")
                .to_string();
            // The router fills `kind` and `proposed_action`. Everything
            // else is written by the compose tier — see `compose_proposal`.
            let kind = crate::intent::ProposalKind::parse(
                value
                    .get("kind")
                    .and_then(|v| v.as_str())
                    .unwrap_or("action"),
            );
            Ok(Intent::RequestApproval {
                kind,
                proposed_action,
                reason,
                finding: None,
                failed_limb: None,
                expected_outcome: None,
                draft: None,
                enactment: None,
            })
        }

        "continue" => {
            let progress = value
                .get("progress")
                .and_then(|v| v.as_str())
                .unwrap_or("continuing")
                .to_string();
            Ok(Intent::Continue { progress })
        }

        "remember" => {
            let key = value
                .get("key")
                .and_then(|v| v.as_str())
                .unwrap_or("unnamed")
                .to_string();
            let content = value
                .get("content")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            Ok(Intent::Remember { key, content })
        }

        "delegate" => {
            let task = value
                .get("task")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let capability = value
                .get("capability")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let constraints = value
                .get("constraints")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            Ok(Intent::Delegate {
                task,
                capability,
                constraints,
            })
        }

        _ => {
            // Unknown intent type — fall through to respond with raw content.
            debug!(
                intent_type,
                "parse_intent: unknown intent type, falling through to Respond"
            );
            Ok(Intent::Respond {
                content: response.to_string(),
                target_surface: None,
            })
        }
    }
}

/// Strip `<think>...</think>` blocks and stray `</think>` tags for JSON parsing.
///
/// Used only in `parse_intent` when the raw response fails JSON parse.
/// The inference layer intentionally preserves think tags in its output
/// so they can be logged as a diagnostic signal for model characterization.
/// This function strips them only when needed to attempt JSON recovery.
fn strip_think_tags(s: &str) -> String {
    let mut result = s.to_string();

    // Strip <think>...</think> blocks.
    while let Some(start) = result.find("<think>") {
        if let Some(end) = result[start..].find("</think>") {
            let remove_end = start + end + "</think>".len();
            result = format!("{}{}", &result[..start], &result[remove_end..]);
        } else {
            // Open <think> with no close — strip from <think> to end.
            result = result[..start].to_string();
            break;
        }
    }

    // Strip stray </think> tags (no matching open).
    result = result.replace("</think>", "");

    result.trim().to_string()
}

/// Attempt to recover an Execute intent from malformed JSON.
///
/// When constrained decoding is active, the model sometimes produces JSON
/// that is structurally valid per the grammar but semantically wrong — e.g.,
/// escaped quotes inside string values, or the entire tool+params serialized
/// into a single field. This function looks for recognizable patterns and
/// extracts the tool name, dispatching with empty params (the dispatch layer
/// provides defaults).
///
/// Known failure patterns from qwen3:1.7b:
/// - `{"intent":"execute","tool":"chain_query\",\"params\":{\"limit\":5}}`
///   (escaped quotes embedding params into the tool field)
/// - Tool name followed by `()` or `(limit:5)` style syntax
fn recover_execute_intent(raw: &str) -> Option<Intent> {
    // Must look like it contains an execute intent.
    if !raw.contains("execute") {
        return None;
    }

    // Known tool names — try to find one in the raw text.
    // One declaration, in `crate::tools`. This was a private copy that
    // silently disagreed with the granted set twice — see that module.
    for tool in crate::tools::tool_names() {
        if raw.contains(tool) {
            warn!(
                tool,
                raw_preview = crate::text::preview(raw, 120),
                "parse_intent: recovered execute intent from malformed JSON"
            );
            return Some(Intent::Execute {
                tool: tool.to_string(),
                params: serde_json::Value::Object(serde_json::Map::new()),
            });
        }
    }

    None
}

/// Sanitize a tool name extracted from parsed JSON.
///
/// qwen3:1.7b sometimes produces valid JSON where the `tool` field contains
/// embedded params with escaped quotes:
///   `chain_query","params":{"limit":5}}`
///
/// This function checks if the raw tool value starts with a known tool name
/// and extracts just the name. If the garbage after the name looks like
/// embedded params, it attempts to recover those too.
///
/// Returns (sanitized_tool_name, optional_recovered_params).
///
/// # Drift
///
/// This is the *third* declaration of the granted tool set. `REGENT_TOOLS`
/// in `zp-server` is the one that actually confers capability;
/// `recover_execute_intent` above carries a second copy; this is the third.
/// All three had already diverged the same way — `substrate_validate` was
/// granted and missing from both copies here, so a malformed emission of it
/// fell through unsanitized and dispatched as an unknown tool.
///
/// RESOLVED 2026-08-09. The claim that followed — that neither crate could
/// see the other's const, so the duplication was structural — was false.
/// `zp-server` depends on `zp-regent`, so the shared const was always
/// possible. All three now read `crate::tools::REGENT_TOOLS`.
fn sanitize_tool_name(raw: &str) -> (String, Option<serde_json::Value>) {
    // One declaration, in `crate::tools`. Prefix-freedom of the names is
    // asserted there, which is what makes `starts_with` safe here.
    for tool in crate::tools::tool_names() {
        if let Some(remainder) = raw.strip_prefix(tool) {
            if raw.len() == tool.len() {
                // Exact match — no sanitization needed.
                return (raw.to_string(), None);
            }

            // Tool name is a prefix of the raw value — there's garbage after it.
            // Try to extract params from the garbage.
            // Common pattern: `","params":{"limit":5}}` or `", "params": ...`
            // Try to find a JSON object in the remainder.
            if let Some(brace_start) = remainder.find('{') {
                let params_candidate = &remainder[brace_start..];
                // qwen3 emits Python dict syntax about as often as JSON:
                //   browser_use','params':{'action':'goto_url','url':'...'}
                // Observed 2026-08-01 — the tool name recovered, the params
                // did not, and the proposal that followed read
                // "would run: browser_use {}". An enactment missing its
                // parameters is not a smaller version of the act; it is a
                // different one, and it is the one the operator would sign.
                //
                // Naive and deliberately so: an apostrophe inside a value
                // defeats it, and the fallback is the same empty params we
                // already had. Better to recover the common case than to
                // drop every one of them.
                let requoted = params_candidate.replace('\'', "\"");
                if let Ok(params) = serde_json::from_str::<serde_json::Value>(params_candidate)
                    .or_else(|_| serde_json::from_str::<serde_json::Value>(&requoted))
                {
                    // Successfully recovered params from the tool string.
                    debug!(
                        tool,
                        recovered_params = %params,
                        "sanitize_tool_name: recovered embedded params"
                    );
                    return (tool.to_string(), Some(params));
                }
            }

            // Couldn't recover params — just return the clean tool name.
            return (tool.to_string(), None);
        }
    }

    // Not a known tool prefix — return as-is.
    (raw.to_string(), None)
}

/// Strip markdown code fences from a model response.
///
/// Models often wrap JSON in ```json ... ``` blocks. This removes them
/// so the JSON parser sees clean input.
pub fn strip_markdown_fences(s: &str) -> &str {
    let trimmed = s.trim();

    // Check for ```json or ``` prefix. strip_prefix rather than a byte
    // slice: `&trimmed[7..]` panics if byte 7 is not a char boundary, which
    // a model emitting a non-ASCII fence would produce.
    let without_prefix = if let Some(rest) = trimmed.strip_prefix("```json") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix("```") {
        rest
    } else {
        return trimmed;
    };

    // Remove trailing ```.
    let without_suffix = if without_prefix.trim_end().ends_with("```") {
        let end = without_prefix.trim_end();
        &end[..end.len() - 3]
    } else {
        without_prefix
    };

    without_suffix.trim()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every enum-valued parameter must show its values, not just its name.
    ///
    /// `zp-server`'s dispatcher is the source of truth for what these accept:
    /// `memory_review` matches `list_pending | approve | deny` and returns
    /// `RegentError::Rejected` for anything else; `memory_list` filters by
    /// `MemoryStage`'s Display form and returns an empty list for anything
    /// else. Neither is reachable from this crate, so this test pins the
    /// correspondence by hand and this comment is the reason it exists.
    ///
    /// Written after the routing model sent
    /// `action="review credential drift findings"` six times in 43 hours —
    /// a sentence where a literal was wanted. It had been told the parameter
    /// existed and nothing about its range.
    #[test]
    fn enum_parameters_declare_their_values() {
        let review = Regent::tool_signature("memory_review");
        for value in ["list_pending", "approve", "deny"] {
            assert!(
                review.contains(value),
                "memory_review signature must offer `{value}`; the dispatcher \
                 rejects anything else. Got: {review}"
            );
        }

        let list = Regent::tool_signature("memory_list");
        for value in [
            "transient",
            "observed",
            "interpreted",
            "trusted",
            "remembered",
        ] {
            assert!(
                list.contains(value),
                "memory_list signature must offer stage `{value}`; a wrong \
                 stage filters to nothing rather than erroring. Got: {list}"
            );
        }
    }

    // ── S2: the ontology consumer ────────────────────────────────────────
    //
    // These test the *read path*, not the Cartographer. The exit condition
    // for S2 is that the Regent demonstrably consumes what the producer
    // emits, and the ordering the producer-consumer rule asks for means that
    // has to be provable while the producer is still switched off. So the
    // fixtures write trajectories directly into an ontology store, which is
    // the one place in this codebase that is allowed to do so outside the
    // Cartographer, and it is allowed because a test that used the
    // Cartographer would be testing the producer.

    /// A Regent with nothing attached — no dossiers, no ontology, no pin.
    /// Enough to exercise prompt composition, which is all these tests do.
    /// The tempdir is leaked into the returned value's lifetime by keeping it
    /// alive in the caller; MemoryStore only needs the path to exist.
    fn test_regent() -> Regent {
        let dir = std::env::temp_dir().join(format!(
            "zp-regent-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        Regent::new(
            RegentConfig::for_tests("qwen3:8b", "qwen3:1.7b"),
            RegentConfig::for_tests("qwen3:8b", "qwen3:1.7b"),
            &dir,
            None,
            None,
            // Routed through zp_net rather than a raw literal --
            // no_raw_peer_url_outside_zp_net applies to test fixtures too.
            zp_net::peer_url("127.0.0.1", 17010),
        )
    }

    fn traj(title: &str, idle_secs: i64, receipts: usize) -> crate::context::TrajectorySummary {
        let now = chrono::Utc::now();
        crate::context::TrajectorySummary {
            title: title.to_string(),
            status: "active".to_string(),
            created_at: now - chrono::Duration::seconds(idle_secs + 600),
            last_active: now - chrono::Duration::seconds(idle_secs),
            idle_secs,
            receipt_count: receipts,
        }
    }

    pub(super) fn ctx_with(t: Option<crate::context::TrajectorySummary>) -> CognitiveContext {
        CognitiveContext {
            assembled_at: chrono::Utc::now(),
            sovereign: None,
            recent_chain: Vec::new(),
            officer_findings: Vec::new(),
            posture_summary: None,
            pending_input: None,
            memory_fragments: Vec::new(),
            standing_corrections: Vec::new(),
            pending_approvals: Vec::new(),
            approvals_last_read: None,
            recent_repetition: None,
            substrate_ground: Vec::new(),
            active_delegations: Vec::new(),
            system_awareness: None,
            tool_results: Vec::new(),
            work_arc: None,
            prior_response: None,
            cycle_directive: None,
            ontology_trajectory: t,
            substrate_maps: None,
            composition_summary: None,
        }
    }

    fn ctx_with_tools() -> CognitiveContext {
        let mut ctx = ctx_with(None);
        ctx.active_delegations = crate::onboarding::floor::seeded_floor(ctx.assembled_at);
        for (capability, scope) in [
            ("chain_query", "audit_chain"),
            ("report_assemble", "artifact:report"),
            ("batch_sign", "audit_chain"),
        ] {
            ctx.active_delegations
                .push(crate::context::DelegationSummary {
                    capability: capability.into(),
                    scope: scope.into(),
                    granted_at: ctx.assembled_at,
                    expires_at: None,
                    required_params: Vec::new(),
                    optional_params: Vec::new(),
                });
        }
        ctx
    }

    /// A scheduled wake gets no "Operator asks …" hints and an explicit
    /// `observe` default; an operator turn gets the hints and no wake
    /// banner. The 2026-09-11 loop — chain_query every twenty minutes,
    /// eighteen identical proposals — was the router copying an example
    /// written for a request nobody had made.
    fn finding(finding_type: &str) -> zp_officers::finding::Finding {
        zp_officers::finding::Finding {
            officer: "forge",
            domain: "operations",
            finding_type: finding_type.to_string(),
            severity: zp_officers::finding::Severity::Warning,
            summary: String::new(),
            detail: serde_json::Value::Null,
            timestamp: chrono::Utc::now(),
            cross_domain_depth: 0,
        }
    }

    /// A finding set that flaps between two states is news the first time
    /// each state appears and not thereafter. The scheduled floor still
    /// deliberates every `DELIBERATE_EVERY_N_CYCLES`.
    #[test]
    fn a_flapping_finding_set_is_not_novel_every_cycle() {
        let mut regent = test_regent();
        let down = [finding("tool_down")];
        let up: [zp_officers::finding::Finding; 0] = [];

        regent.begin_cycle(&down);
        assert_eq!(regent.wake(), Wake::Novelty, "first sight of a set is news");
        regent.begin_cycle(&up);
        assert_eq!(
            regent.wake(),
            Wake::Novelty,
            "so is the first sight of the other"
        );

        let mut deliberated = 0;
        for _ in 0..30 {
            regent.begin_cycle(&down);
            if regent.wake().deliberates() {
                deliberated += 1;
            }
            regent.begin_cycle(&up);
            if regent.wake().deliberates() {
                deliberated += 1;
            }
        }
        // Sixty cycles of A/B flapping: only the scheduled floor fires —
        // every twentieth cycle — never novelty.
        assert!(
            deliberated <= 60 / Regent::DELIBERATE_EVERY_N_CYCLES as usize + 1,
            "flapping deliberated {deliberated} times in 60 cycles"
        );

        regent.begin_cycle(&[finding("tool_down"), finding("health_flipflop")]);
        assert_eq!(regent.wake(), Wake::Novelty, "a genuinely new set is news");
    }

    /// The family the operator named is the last filter the router sees,
    /// verbatim, after the menu of examples it would otherwise pick from.
    #[test]
    fn a_family_the_operator_names_is_offered_verbatim() {
        let regent = test_regent();
        let mut asked = ctx_with_tools();
        asked.pending_input = Some(crate::context::OperatorInput {
            content: "Query the chain for `regent:model_evaluated:` receipts from the last 7 days."
                .to_string(),
            source: CockpitSource::Cli,
            received_at: chrono::Utc::now(),
        });
        let prompt = regent.build_routing_prompt(&asked);
        assert!(
            prompt.contains("filter:\"regent:model_evaluated:\" exactly as written"),
            "{prompt}"
        );

        let mut plain = ctx_with_tools();
        plain.pending_input = Some(crate::context::OperatorInput {
            content: "what delegation receipts were written yesterday?".to_string(),
            source: CockpitSource::Cli,
            received_at: chrono::Utc::now(),
        });
        let prompt = regent.build_routing_prompt(&plain);
        assert!(
            !prompt.contains("The operator named the receipt family"),
            "{prompt}"
        );
    }

    #[test]
    fn a_scheduled_wake_is_not_offered_the_request_hints() {
        let regent = test_regent();

        let quiet = ctx_with_tools();
        let prompt = regent.build_routing_prompt(&quiet);
        assert!(prompt.contains("THIS IS A SCHEDULED WAKE"), "{prompt}");
        assert!(prompt.contains("\"intent\":\"observe\""), "{prompt}");
        assert!(
            !prompt.contains("Operator asks what was written"),
            "{prompt}"
        );
        assert!(!prompt.contains("{wake_section}"), "{prompt}");
        // The menu shrinks to the acting tools: chain_query and
        // report_assemble are granted but not offered unasked; batch_sign is.
        assert!(!prompt.contains("chain_query("), "{prompt}");
        assert!(!prompt.contains("report_assemble("), "{prompt}");
        assert!(prompt.contains("batch_sign("), "{prompt}");

        let mut asked = ctx_with_tools();
        asked.pending_input = Some(crate::context::OperatorInput {
            content: "what delegation receipts were written yesterday?".to_string(),
            source: CockpitSource::Cli,
            received_at: chrono::Utc::now(),
        });
        let prompt = regent.build_routing_prompt(&asked);
        assert!(!prompt.contains("THIS IS A SCHEDULED WAKE"), "{prompt}");
        assert!(
            prompt.contains("Operator asks what was written"),
            "{prompt}"
        );
        assert!(!prompt.contains("{wake_section}"), "{prompt}");
        assert!(prompt.contains("chain_query("), "{prompt}");
        assert!(prompt.contains("report_assemble("), "{prompt}");
    }

    /// The restriction lasts the whole arc. A narration turn after a tool
    /// ran on an unsolicited wake is still unsolicited; the same turn
    /// inside an operator-directed arc is not.
    #[test]
    fn an_unsolicited_arc_stays_unsolicited_through_its_narration_turn() {
        let regent = test_regent();
        let mut ctx = ctx_with_tools();
        ctx.tool_results.push(crate::context::ToolResult {
            tool: "system_status".into(),
            succeeded: true,
            output: "{}".into(),
            refused_call: None,
        });
        assert!(Regent::is_unsolicited_wake(&ctx));
        let prompt = regent.build_routing_prompt(&ctx);
        assert!(!prompt.contains("report_assemble("), "{prompt}");
        assert!(!prompt.contains("chain_query("), "{prompt}");

        ctx.cycle_directive = Some("what delegation receipts were written yesterday?".into());
        assert!(!Regent::is_unsolicited_wake(&ctx));
        let prompt = regent.build_routing_prompt(&ctx);
        assert!(prompt.contains("chain_query("), "{prompt}");
    }

    #[test]
    fn no_trajectory_renders_nothing_at_all() {
        // Not "no active trajectory" — nothing. A prompt that narrates the
        // absence of its own instrumentation invites the model to reason
        // about the instrumentation. Asserting emptiness rather than
        // asserting some phrase is the point of the test.
        assert_eq!(build_trajectory_section(&ctx_with(None)), "");
    }

    #[test]
    fn a_trajectory_renders_its_title_and_its_age() {
        let s = build_trajectory_section(&ctx_with(Some(traj("chain compaction", 7200, 12))));
        assert!(s.contains("chain compaction"), "title must survive: {s}");
        assert!(s.contains("2 hours ago"), "idle time must be stated: {s}");
        assert!(
            s.contains("12 receipts"),
            "evidence count must be stated: {s}"
        );
        // Orientation, not instruction. The operator's request outranks it and
        // the text has to say so, because position alone has not been enough
        // in this file's history.
        assert!(
            s.contains("answer the request"),
            "must yield to the operator: {s}"
        );
    }

    #[test]
    fn one_receipt_is_not_pluralised() {
        let s = build_trajectory_section(&ctx_with(Some(traj("t", 0, 1))));
        assert!(s.contains("1 receipt attributed"), "{s}");
    }

    #[test]
    fn idle_time_reads_as_a_human_would_say_it() {
        for (secs, want) in [
            (0i64, "just now"),
            (89, "just now"),
            (600, "10 minutes ago"),
            (7200, "2 hours ago"),
            (259_200, "3 days ago"),
        ] {
            let s = build_trajectory_section(&ctx_with(Some(traj("t", secs, 1))));
            assert!(
                s.contains(want),
                "idle {secs}s should read {want:?}, got: {s}"
            );
        }
    }

    #[test]
    fn the_prompt_carries_the_trajectory_and_never_above_the_operator() {
        // The regression this guards is ordering, not presence. Officer
        // findings above operator input caused observed confabulation (see
        // build_user_prompt); a work-thread banner above it would do the same
        // thing for the same reason.
        let mut ctx = ctx_with(Some(traj("receipt chain audit", 300, 4)));
        ctx.pending_input = Some(crate::context::OperatorInput {
            content: "what is the start of the chain".to_string(),
            source: CockpitSource::Cli,
            received_at: chrono::Utc::now(),
        });
        let regent = test_regent();
        let prompt = regent.build_user_prompt(&ctx);
        let thread = prompt
            .find("CURRENT WORK THREAD")
            .expect("thread section present");
        let request = prompt
            .find("OPERATOR REQUEST")
            .expect("operator request present");
        assert!(
            request < thread,
            "operator request must precede the work thread"
        );
    }

    #[test]
    fn an_unattached_ontology_is_a_working_state() {
        // `None` is not degraded. A Regent with no ontology handle must
        // compose exactly what it composed before the field existed.
        let regent = test_regent();
        assert!(!regent.has_ontology());
        let with = regent.build_user_prompt(&ctx_with(None));
        assert!(!with.contains("CURRENT WORK THREAD"));
    }

    #[test]
    fn parse_execute_intent() {
        let json = r#"{"intent": "execute", "tool": "chain_query", "params": {"limit": 5}}"#;
        let intent = parse_intent(json).unwrap();
        match intent {
            Intent::Execute { tool, params } => {
                assert_eq!(tool, "chain_query");
                assert_eq!(params["limit"], 5);
            }
            other => panic!("expected Execute, got {:?}", other),
        }
    }

    #[test]
    fn parse_respond_intent() {
        let json = r#"{"intent": "respond", "content": "hello operator"}"#;
        let intent = parse_intent(json).unwrap();
        match intent {
            Intent::Respond { content, .. } => {
                assert_eq!(content, "hello operator");
            }
            other => panic!("expected Respond, got {:?}", other),
        }
    }

    #[test]
    fn parse_with_markdown_fences() {
        let fenced = "```json\n{\"intent\": \"observe\", \"content\": \"all quiet\"}\n```";
        let intent = parse_intent(fenced).unwrap();
        match intent {
            Intent::Observe { observation } => {
                assert_eq!(observation, "all quiet");
            }
            other => panic!("expected Observe, got {:?}", other),
        }
    }

    #[test]
    fn parse_plain_text_falls_through() {
        let text = "I don't have enough context to answer that question.";
        let intent = parse_intent(text).unwrap();
        match intent {
            Intent::Respond { content, .. } => {
                assert_eq!(content, text);
            }
            other => panic!("expected Respond fallthrough, got {:?}", other),
        }
    }

    #[test]
    fn strip_fences_json() {
        assert_eq!(
            strip_markdown_fences("```json\n{\"a\": 1}\n```"),
            "{\"a\": 1}"
        );
    }

    #[test]
    fn strip_fences_plain() {
        assert_eq!(strip_markdown_fences("```\n{\"a\": 1}\n```"), "{\"a\": 1}");
    }

    #[test]
    fn strip_fences_none() {
        assert_eq!(strip_markdown_fences("{\"a\": 1}"), "{\"a\": 1}");
    }

    // ── D1: no-op elections (CONFABULATED-TOOL-DISPATCH-2026-09) ──────────

    #[test]
    fn candidate_equal_to_active_is_not_an_election() {
        // A model too weak to relay a parameter emits the ACTIVE model's own
        // name as the candidate — the observed 2026-09-28 failure. That used
        // to enter Evaluating, draw a Tier1 battery (one check, ~5s) and write
        // an operator pin indistinguishable from a deliberate cut-over.
        let mut r = test_regent();
        let out = r.reconfigure_inference(None, Some("qwen3:8b".into()), None, None, false);

        assert_eq!(out["status"], "no_change");
        assert!(
            !r.is_shadow_evaluating(),
            "a model evaluated against itself validates nothing"
        );
        assert!(
            r.operator_pin.is_none(),
            "a no-op must not write a pin the chain will reconstitute"
        );
    }

    #[test]
    fn a_real_candidate_still_elects_and_leaves_the_active_model_serving() {
        let mut r = test_regent();
        let out = r.reconfigure_inference(None, Some("qwen3.8:27b-mlx".into()), None, None, false);

        assert_eq!(out["status"], "evaluating");
        assert!(r.is_shadow_evaluating());
        assert_eq!(
            r.config.reasoning_model, "qwen3:8b",
            "the groomed model serves until the battery passes"
        );
    }

    // ── D4: an election names the candidate ───────────────────────────────

    #[test]
    fn an_election_names_the_candidate_not_the_model_it_replaces() {
        // The shadow branch reverts config before the result is built, so
        // `changes.reasoning_model.to` is the model that STAYS SERVING. The
        // emitter keys the receipt's model field off `candidate` precisely
        // because these two differ — before D4 it used the former, and the
        // 2026-09-30 election of qwen3.8:27b-mlx recorded
        // `shadow_start | reasoning=qwen3:8b`.
        let mut r = test_regent();
        let out = r.reconfigure_inference(None, Some("qwen3.8:27b-mlx".into()), None, None, false);

        assert_eq!(out["status"], "evaluating");
        assert_eq!(out["candidate"], "qwen3.8:27b-mlx");
        assert_eq!(
            out["changes"]["reasoning_model"]["to"], "qwen3:8b",
            "the active model is what config still holds"
        );
        assert_ne!(
            out["candidate"], out["changes"]["reasoning_model"]["to"],
            "these differing is the whole reason shadow_start must say candidate="
        );
    }

    #[test]
    fn a_request_that_changes_nothing_names_no_candidate() {
        let mut r = test_regent();
        let out = r.reconfigure_inference(None, Some("qwen3:8b".into()), None, None, false);

        assert_eq!(out["status"], "no_change");
        assert!(
            out["candidate"].is_null(),
            "no election, so no candidate for the emitter to name"
        );
    }
}
