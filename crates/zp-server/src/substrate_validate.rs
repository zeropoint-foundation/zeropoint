//! Substrate validation — deterministic structural audit primitive.
//!
//! Regent tool. Walks the chain, checks canonical disciplines, produces
//! structured findings + chain-anchored evidence receipt. Separates
//! deterministic structural validation from Regent's narration judgment.
//!
//! Motivated 2026-07-16 by Regent's first substrate validation attempt
//! (via raw chain_query synthesis) drifting from directive: missing hash
//! citations, missing checks, confabulating unsupported interpretations,
//! pivoting to security recommendations. Structural validation belongs in
//! Rust; narration belongs to the model. Same discipline as `zp officer
//! sweep` (P1.4) and `zp vault test` (P1.5) — Regent gets a canonical
//! primitive rather than synthesizing one from raw tools.
//!
//! ## Report shape
//!
//! The tool returns a structured JSON report with per-discipline health
//! checks and a chain-anchored `substrate:validation:regent:<id>` receipt
//! whose entry_hash is returned in the report so Regent can cite it.
//!
//! ## Checks (v1)
//!
//! - Chain integrity: latest Steward `integrity_verified` finding + chain tail
//! - Canary discipline: verified vs missed vs remediated counts in last hour
//! - Cognitive sandwich: composition + observer receipts per cycle in last hour
//! - Standing corrections: active count with domain + priority listing
//! - Officer heartbeats: per-officer count + age of most recent per class
//! - Receipt type inventory: known-prefix histogram + list of unknown prefixes
//! - Overall posture: rolled-up healthy/degraded/critical assessment
//!
//! ## Not yet checked (deferred to later phases)
//!
//! - Full KEEL invariant verification (structural claim checkers)
//! - Empirical Program four-claims (P4 verification stack)
//! - Coherence discipline invocation (spec drafted, not implemented)
//! - Cross-substrate validation (peer verification contract not implemented)

use std::collections::BTreeMap;
use std::sync::Arc;
use tracing::{info, warn};

use zp_audit::{AuditStore, UnsealedEntry};
use zp_core::{ActorId, AuditAction, ConversationId, PolicyDecision};

/// Regent conversation namespace (matches server::regent::regent_conv_id).
fn regent_conv_id() -> ConversationId {
    ConversationId(uuid::Uuid::parse_str("00000000-0002-7000-8001-000000000001").unwrap())
}

/// Known receipt-type prefixes the substrate emits (as of 2026-07-16).
/// Used for receipt-inventory categorization. Anything not matching a
/// known prefix is flagged as unrecognized in the report.
///
/// **Not exhaustive** — this is the canonical set as of this spec's
/// authoring; substrate extension may add prefixes over time. The Layer B
/// registry per OBSERVER-COHERENCE-DISCIPLINE would eventually replace
/// this hardcoded list.
const KNOWN_RECEIPT_PREFIXES: &[&str] = &[
    // Officer findings + heartbeats
    "officer:std:",
    "officer:sen:",
    "officer:forge:",
    "officer:cleo:",
    "officer:aegis:",
    // Governance decisions and posture
    "governance_request:",
    "posture:computed",
    "delegation:granted:",
    "delegation:revoked:",
    "delegation:expired:",
    // Chain lifecycle
    "epoch:anchored:",
    "system:canonicalized:",
    "system:keychain:",
    "system:startup",
    "system:shutdown",
    "system:exit",
    // Regent-emitted
    "regent:intent:",
    "regent:tool:",
    "regent:remediation:",
    "regent:model_evaluated:",
    // Evaluation sweep telemetry — PROBE-HARMONY-2026-09 D4. Until 2026-09-18
    // a sweep that died mid-flight left the chain showing a sweep that never
    // started: the last `regent:model_evaluated:*` belonged to the previous
    // model. `dimension_complete` is also the measurement the ladder question
    // (D5) is waiting on.
    "regent:evaluation:sweep_started",
    "regent:evaluation:dimension_complete",
    "regent:evaluation:sweep_ended",
    "regent:inference:",
    // Cognitive discipline sandwich
    "cognitive:input:composed",
    "cognitive:observer:verified",
    "cognitive:correction:standing",
    "cognitive:correction:revoked",
    "cognitive:correction:violated",
    // Class 5 enactment verification — per COGNITIVE-SELF-OBSERVER-2026-07.md
    // §"Class 5 — Commitment claims". Emitted only on divergence, so a long
    // silence here is health rather than drift; it is declared because an
    // undeclared family that fires leaves the inventory blind to it.
    "cognitive:claim:unbacked",
    // Cognitive act accounting (v0) — per COGNITIVE-ACT-ACCOUNTING-2026-07.md §6
    "cognitive:act:recorded",
    // Initiative warrants — CONVERSATIONAL-INFERENCE-BOUNDARY-2026-08
    // §"The initiative rule". Emitted by zp-regent's loop when the Regent
    // wakes without being asked: `source=timer` (no operator-declared
    // reason, resolvable=false) or `source=finding` (severity floors are
    // declared, resolvable=true). KNOWN rather than RESERVED because the
    // emitter landed with the vocabulary — this family was never reserved,
    // so it is a new registration, NOT the graduation ceremony.
    "cognitive:initiative:warranted",
    // Tie-off watch (Stage 1t) — per IMPROVEMENT-LOOP-DISCIPLINE-2026-07.md
    // §"reopen_watch — the two tiers". Declared here ahead of the runtime
    // so a documented receipt does not surface as receipt-drift; the
    // canary cannot evaluate predicates yet.
    // Phase 6 long window — per EXECUTION-AUTHORITY-MODEL-2026-07.md
    "regent:awareness:session_profile",
    // Approval resolution — the operator's answer to
    // Intent::RequestApproval. Seeds the precedent corpus.
    "regent:approval:granted",
    // Enactment of a granted approval — the receipt that makes carrying one
    // out idempotent, and the evidence that a signature became an act.
    "regent:approval:enacted",
    // A work arc that restated its plan without advancing. Silence here is
    // health; a receipt means the Regent looped and said so.
    "regent:arc:stalled",
    // A work arc opening — operator-directed work beginning. Registered
    // alongside its stall counterpart, which existed alone for long enough
    // that the substrate could record work failing and never work starting.
    "regent:arc:opened",
    // The other four ways an arc ends, per OUTCOME-RECORDING-2026-09 D3.
    // Until 2026-09-17 only the stall was receipted, so the chain could say
    // work began and — unless it went nowhere — never how it finished.
    "regent:arc:completed",
    "regent:arc:budget_exhausted",
    "regent:arc:preempted",
    "regent:arc:interrupted",
    // Operator-declared work boundaries. `zp_ontology::boundary` has read
    // these since P2 and nothing could write one, so S5 — the only signal
    // that vetoes the cadence cap — had never fired. KNOWN rather than
    // RESERVED because the emitter lands with the registration.
    // Acts performed inside a piece of work. `act:attested:*` is the
    // substrate's own dispatch record; `act:testified:*` is an actor's report
    // of work the substrate did not observe. Registered together because they
    // are one vocabulary with two provenances, and separable everywhere
    // because the provenance is in the family.
    // The deadman pulse and the inference probe. `substrate:heartbeat` fires
    // unconditionally every cadence; its absence is the fault it exists to
    // make visible. `inference:*` is the only runtime check on the component
    // the Regent reasons with, and therefore the only fault class she cannot
    // report on herself.
    "substrate:heartbeat",
    "inference:verified",
    "inference:unresponsive",
    // Alive and holding models, no answer inside the probe ceiling
    // (2026-11-15, heartbeat "Evidence before probing"). Not a fault.
    "inference:busy",
    "act:attested:",
    "act:testified:",
    "ontology:trajectory:started",
    "ontology:trajectory:ended",
    "ontology:trajectory:continued",
    // An approval-required capability reached for without a signature.
    "regent:tool:refused:unsigned",
    // Precedent — the autonomous envelope. `cited` is an act taken under a
    // prior operator signature and naming it; `revoked` narrows the envelope
    // back, and is itself a chain event per KEEL §III.10.
    // A proposal suppressed because an identical call was already queued.
    // Silence here means re-asking is rare; volume means the routing tier is
    // reaching for the same thing repeatedly.
    // A memory the Regent was deliberately told to keep, as distinct from
    // one the observation pipeline distilled from receipts.
    "regent:memory:recorded",
    "regent:proposal:duplicate",
    "regent:precedent:cited",
    "regent:precedent:revoked",
    "regent:approval:denied",
    // Phase 7 terminal states — propose an action, propose a mechanism.
    "regent:proposal:",
    "improvement:proposed",
    "improvement:tieoff:declared",
    "improvement:reopen:eligible",
    "improvement:reopen:review_due",
    // Canary discipline
    "chain:canary:",
    // Emitted by `AuditStore::compact_chain` itself, from inside zp-audit —
    // the truncation recorded in the chain it truncates.
    "chain:compacted",
    // A proxied request that did not complete. Emitted by the proxy's
    // failure arm, which until 2026-09-09 returned before any receipt.
    "proxy:forward:failed",
    // Substrate validation (this tool's own emissions)
    "substrate:validation:regent:",
    // Sentinel-specific benign classifications
    "unregistered_known_app",
    // ── Path A registry additions (2026-08) ──────────────────────────
    //
    // Registered from the connection-map's `registry gap` breakdown —
    // receipts that governed docs describe AND code emits, but this
    // registry never declared. Adding them closes 32 corpus_to_chain
    // defects mechanically without changing any emission behaviour.
    //
    // See tools/connection-map/connection_map.py::collect_emitted_receipts
    // for the scan that surfaces this gap in future.
    //
    // Coherence receipts (crates/zp-server/src/coherence.rs).
    "coherence:",
    // Delegation renewal — the fourth lifecycle state alongside the
    // granted/revoked/expired trio above.
    "delegation:",
    // Gate decisions — allow/deny with optional per-tool detail.
    // Emitted by tool_chain, narration, anchor_pipeline.
    "gate:",
    // Improvement-loop family — narrow prefixes above cover the specific
    // events; this bare-namespace prefix closes the `improvement:*`
    // doc wildcard without superseding them (max-length-wins in the
    // matcher below).
    "improvement:",
    // Port lifecycle (tool_ports).
    "port:lifecycle",
    // Preference family — model selection, LLM routing policy,
    // capability preferences.
    "preference:",
    // Regent configuration — inference endpoint/model/key, model
    // selection, vault migration. Distinct from `regent:config:model`
    // which lands as a sub-event.
    "regent:config:",
    // Regent memory — cognitive-tier memory recall/store/review.
    "regent:memory:",
    // System-wide sweeps — officer health rollups.
    "system:sweep",
    // Tool lifecycle — the widest namespace, covering launch, run,
    // completion, adaptation, capability probing, preflight, and
    // provenance events across zp-server + zp-cli.
    "tool:",
    // Cartographer ontology materialization (per ONTOLOGY-AND-CARTOGRAPHER-2026-07
    // + CARTOGRAPHER-IMPLEMENTATION-DESIGN-2026-07 §Section 6). Emissions
    // land as Cartographer processes chain into materialized ontology.
    "ontology:",
    // Layer 2 inference routing (INFERENCE-ROUTING-DISCIPLINE-2026-07).
    // One decision receipt per inference call; the uuid suffix is the
    // decision id. Declared 2026-08-06, when the emitter was corrected to
    // put `ClassifierDecision::receipt_type()` in the prefix position — it
    // had been serializing the whole event as bare JSON, so these landed
    // under the unrecognized prefix `{"chosen_model"`.
    "regent:inference:classifier_decision:",
    // Emission-coherence findings and per-cycle summary. Distinct from the
    // `coherence:` family above, which is a different subsystem — the prefix
    // matcher is longest-wins and `emission_coherence:` does not start with
    // `coherence:`, so both are needed. Declared 2026-08-06 alongside the
    // classifier fix: these had the same bare-JSON defect and landed under
    // the unrecognized prefix `{"class"`.
    "emission_coherence:",
    // ── Systematic sweep additions (2026-08-06) ──────────────────────
    //
    // The two bare-JSON emitters found earlier that day were found by
    // *sampling* — a posture check happened to narrate the inventory and the
    // numbers did not add up. This block is what a search rather than a sample
    // returned: every `SystemEvent` construction in the workspace (88 sites),
    // parsed for its prefix and diffed against this registry.
    //
    // All ten below are production emitters whose families this list never
    // declared. None had fired inside the inventory window, which is why
    // nothing flagged them — an undeclared family is invisible until the first
    // time it fires, and then it reports as an unrecognized prefix and degrades
    // posture for a receipt that was entirely legitimate. The gap is latent by
    // construction, so it will not surface on its own; it has to be swept for.
    //
    // Verified production (not test fixtures) by locating the enclosing fn and
    // the `#[cfg(test)]` boundary in each file. Four candidates were dropped as
    // test helpers on that check: `background:noise:` and `bulk:`
    // (canary.rs probe fixtures), plus assorted `evt-` / `roundtrip-` /
    // `hardening:` strings in test modules.
    //
    // Artifact library — signed-artifact promotion (artifact_library.rs).
    "artifact:signed",
    // Slack channel ingress (channels.rs).
    "channel:slack:inbound:",
    // Per-tool model routing decision (tool_chain.rs). Distinct from
    // `regent:inference:classifier_decision:`, which is the Layer 2 envelope
    // choice; this one records which model a given tool call reached.
    "cognition:model:routed:",
    // Operator-authored ad-hoc receipts via `zp emit` (zp-cli/emit.rs).
    "emit:",
    // Foundation relay claim forwarding (foundation_relay.rs).
    "foundation_relay:",
    // Model registry lifecycle (zp-cli `model register` / `model update`).
    "model:registered",
    "model:capability:updated",
    // Provider pricing refresh (zp-cli `pricing`).
    "pricing:refresh:",
    // Pipeline gate refusal and mesh forwarding (zp-pipeline). Both predate the
    // `prefix + space + JSON` convention and carry a space-then-prose payload
    // rather than JSON; the prefix is well-formed, so they categorise correctly
    // and are left as-is rather than reshaped under a chain that already holds
    // thousands of them.
    "request_blocked:",
    "receipt_forwarded:",
    // ── Second pass, tool-driven (2026-08-06) ────────────────────────
    //
    // The block above came from a hand-rolled sweep that scanned only
    // event-variable bindings. `connection_map.py::collect_undeclared_emissions`
    // — written immediately after, to make the sweep repeatable — covers
    // `emit_receipt(…)` call sites and `-> String` event constructors too, and
    // returned six more families with zero overlap. The manual pass had missed
    // an entire emission *shape*, which is the argument for the tool existing
    // rather than the sweep being repeated by hand.
    //
    // Artifact-library candidate lifecycle (ARTIFACT-LIBRARY-2026-05).
    "artifact:library:candidate",
    // WASM policy module lifecycle (wasm_policy.rs).
    "policy:wasm:",
    // Bead-zero canonicalisation. The emitter is
    // `format!("{}:canonicalized:{}", domain, id)`, so each domain is its own
    // literal family: `system:` was declared, `provider:` and `node:` were not.
    // Variable-prefix emitters are the one shape the tool cannot enumerate —
    // there is no literal to match — so these need declaring by hand, and a
    // new domain will need the same.
    "provider:canonicalized:",
    "node:canonicalized:",
    // Vault operator surface (2026-08-06). Records the *fact* of a secret
    // being stored, revealed or removed — key name only. The value never
    // enters the chain, per the R1 privilege invariant the officers hold.
    //
    // `vault:secret:revealed` is the one worth reading: the vault's only
    // value-emitting verb is auditable by the operator against their own
    // access, which is what makes providing it defensible under §III.18
    // delegable safety rather than a hole in the discipline.
    //
    // Declared in the same change that added the emitters, after
    // `connection_map.py::collect_undeclared_emissions` flagged all three —
    // the check written this morning catching code written this evening.
    "vault:secret:",
    // Bedrock invariants (2026-08-06). Emitted at the end of `AppState::init`,
    // every boot, verified and violated alike — the healthy boots are what make
    // "the vault was already empty three months ago" a question the chain can
    // answer. See `bedrock.rs`; first slice of the ceremony specified in
    // SUBSTRATE-BOOT-INVARIANT-CEREMONY-2026-07.
    "invariant:",
];

/// Receipt vocabulary declared by governed documents (typically KEEL and
/// Tier-2 elaborations) but with no code emitter yet.
///
/// The distinction from `KNOWN_RECEIPT_PREFIXES`:
///
/// - `KNOWN_RECEIPT_PREFIXES` names families the substrate emits at
///   runtime. If code emits a receipt whose prefix isn't declared here,
///   substrate_validate's receipt-type inventory flags the drift.
/// - `RESERVED_RECEIPT_PREFIXES` names families the corpus has
///   *committed to* but the substrate does not yet emit. Each entry is
///   an outstanding implementation task, formally acknowledged so the
///   connection-map tool can distinguish "reserved, deferred" from
///   "aspirational, unclassified" — both look identical without this
///   list.
///
/// # Semantics for the connection-map
///
/// A documented receipt matching an entry here reads as `tied_off` with
/// note "reserved: vocabulary declared by canonical corpus; substrate
/// emission deferred". Same rules the tool uses for tieoffs.toml
/// declarations, applied at the family level rather than per-edge.
///
/// # Rules for adding here
///
/// 1. The receipt family must be declared in a Tier-1 or Tier-2 doc
///    (not Tier-3 speculation). Tier-3 mentions stay aspirational
///    because Tier-3 has no substrate commitment.
/// 2. Every entry should carry a comment naming the source doc(s) and
///    the phase or condition under which implementation lands. Reserved
///    ≠ forgotten; it means "the corpus has this on the roadmap."
/// 3. Moving an entry from here to `KNOWN_RECEIPT_PREFIXES` is the
///    graduation ceremony when the emitter lands. The move is the
///    receipt-of-record that the reservation was honoured.
const RESERVED_RECEIPT_PREFIXES: &[&str] = &[
    // Regent handoff protocol — declared in KEEL §II (handoff between
    // Regent instances during operator device changes or Regent-role
    // upgrades). No handoff mechanism ships yet; the vocabulary is
    // reserved so any future implementation uses these exact names.
    "regent:handoff:",
    // Commitment primitives — declared in KEEL §II.18 and elaborated in
    // CHAIN-WATCHER-AND-COMMITMENTS-2026-07 (three classes: notify-on,
    // check-at, promised-action). Chain-anchored commitments that
    // survive cognitive-cycle boots. The elaboration doc exists; the
    // Rust implementation of the three primitive types is not landed.
    "regent:commitment:",
    // Hardware observer receipts — declared in KEEL §II.13 P6 and
    // HARDWARE-OBSERVER-2026-07. TPM-signed attestations of hardware
    // state, thermal envelope, tamper-evident sensors. The observer
    // scaffold exists; the receipt-emitting integration does not.
    "observation:hardware:",
    // Boot generation — declared in KEEL bootstrap semantics. Each
    // substrate boot advances a monotonic generation counter; the
    // receipt records the transition. Boot machinery ships but does
    // not yet emit this receipt.
    "boot:generation",
    // Config application — declared in KEEL config-lifecycle
    // semantics. Distinct from `regent:config:*` (which is Regent's
    // OWN configuration self-modifications); this is substrate-wide
    // config-application events.
    "config:apply",
    // Officer action surfaces — declared in
    // OFFICER-ACTION-SURFACES-2026-07 §"Per-officer action
    // characterizations". Officers have two surfaces: passive
    // observation (canonical, emits `officer:<abbrev>:*` findings)
    // and ephemeral action (this reservation, per-officer verb sets
    // for concrete work). The five namespaces below name the action
    // vocabulary each officer commits to. None emit yet — action
    // surfaces await the five-phase ceremony machinery (written,
    // executed, tested, verified, signed) that composes with
    // SUBSTRATE-SELF-CONSTRUCTION's builder-dispatch discipline.
    "steward:action:",
    "sentinel:action:",
    "forge:action:",
    "cleo:action:",
    "aegis:action:",
    // Blast-radius / circuit-breaker / recovery — declared in
    // BLAST-RADIUS-AND-RECOVERY-2026-07 (companion to
    // CIRCUIT-BREAKER-2026-07). Emergency-response and forward-only
    // recovery discipline: termination semantics for in-flight
    // actions, WASM modules, tokio tasks, HTTP requests; scope-of-
    // arrest cascade; graduated escalation ladder; derived-state
    // checkpoint model. The subsystem's Rust implementation ships in
    // partial form (breaker primitives exist) but none of these
    // receipt families emit yet — the ceremony vocabulary is reserved
    // pending the full breaker+recovery machinery landing.
    //
    // Circuit-breaker lifecycle: tripped, escalation, reset.
    "circuit:",
    // Recovery lifecycle: progress, verified, verification_failed,
    // derived_state_from_checkpoint.
    "recovery:",
    // Per-cache derived-state checkpoint receipts
    // (delegation_cache, ontology, port_registry, vault_cache).
    "checkpoint:derived_state:",
    // In-flight action terminated by breaker trip.
    "action:arrested_by_breaker",
    // Action allowed to finish under arrest.
    "action:completed_during_arrest",
    // WASM module cooperative-then-forced termination.
    "wasm:arrested:",
    // In-flight HTTP request aborted by breaker.
    "http:aborted_by_breaker:",
    // Forcibly-released resource lock during arrest.
    "lock:force_released",
    // Lock released cleanly by arrest handoff.
    "lock:released_by_arrest",
    // Trajectory-map primitive — declared in canonical Tier-2
    // elaboration TRAJECTORY-MAP-PRIMITIVE-2026-08. Extends WorkArc
    // into a map when waypoints grow. Map lifecycle receipts
    // (opened, proposed, priority_hint, destination_proposed/accepted/
    // superseded, settled_with_destination, settled_without_destination,
    // abandoned). Waypoint data structure landed in
    // crates/zp-regent/src/context.rs (28 tests); MapReceipt returns
    // are values today, wiring through emit_receipt is pending.
    // Reserved so vocabulary is stable while emission integration
    // lands.
    "arc:map:",
    // Waypoint lifecycle inside a trajectory map — opened, resolved,
    // rejected, split. Each waypoint dispatches through builder
    // machinery per SUBSTRATE-SELF-CONSTRUCTION; resolution closes
    // the waypoint and may open new fog waypoints. Reserved alongside
    // the map primitive.
    "arc:waypoint:",
    // Node-RED-orchestration receipts — declared in canonical Tier-2
    // elaboration REGENT-ORCHESTRATION-ARTIFACTS-2026-08. Emitted by
    // Node-RED runtime's pluggable message-routing seam (message:sent,
    // subflow:completed) when Regent dispatches flow-shaped work.
    // Regent-side dispatch/completion receipts use the already-
    // registered `regent:tool:*` prefix. Runtime not yet integrated;
    // reserved so vocabulary is stable pre-integration.
    "flow:",
    // Hardware profile lifecycle — declared in canonical Tier-2
    // elaboration HARDWARE-DOSSIER-2026-08. Emitted by the Regent's
    // layered-lookup hardware perception ceremony (declared, resolved,
    // measured, drift_suspected). Distinct from observation:hardware:*
    // (which is the HARDWARE-OBSERVER's TPM-signed attestation
    // surface); the layered lookup produces fresh measurements and
    // drift signals, the observer produces attestations. Layered-
    // lookup implementation not yet landed.
    "hardware:profile:",
    // Hardware family catalog — declared in
    // HARDWARE-DOSSIER-2026-08. Emitted by Layer 2 of the layered
    // lookup when a hardware family is not yet characterized in
    // hardware/catalog/. Invites operator (or community) contribution
    // back to the shared catalog. Not yet emitted.
    "hardware:catalog:",
    // Regent hardware perception — declared in
    // HARDWARE-DOSSIER-2026-08. Regent-side counterpart to
    // hardware:profile:*; records the Regent's resolved view of its
    // own hardware after the layered lookup completes. Perception
    // ceremony not yet landed.
    "regent:hardware:",
    // Inference-routing fit denial — declared in
    // HARDWARE-DOSSIER-2026-08. Emitted when a routing decision
    // hard-blocks because the target model cannot fit on current
    // hardware (weights + KV context exceeds effective memory).
    // Carries the fit failure, provenance of the numbers, available
    // alternatives, and an operator disposition request per
    // EXECUTION-AUTHORITY-MODEL Phase 7. Strong-sovereignty ceremony
    // — never auto-escalates. Routing integration not yet landed.
    "regent:routing:fit_denied",
    // Inference-routing fit projection — declared in
    // HARDWARE-DOSSIER-2026-08. Optional per-decision receipt naming
    // the FitPrediction the classifier consulted. Higher-volume than
    // fit_denied; may be gated by an operator preference when
    // integration lands. Not yet emitted.
    "regent:routing:fit_predicted",
    // Fleet-rally primitive — declared in HARDWARE-DOSSIER-2026-08
    // as a reserved namespace for governed multi-node hardware
    // rallying. The rally primitive itself is a deferred follow-up
    // sketch; workload routing is the likely first shape. Reserved
    // now so the fit-prediction API's HardwareSource abstraction and
    // the Provenance enum's PeerChainMeasured / PeerCanonPublished
    // variants (Rust-side reservations, not this list's concern) can
    // compose without renaming. Composes with MULTI-DEVICE-OPERATION,
    // SUBSTRATE-COORDINATION-DISCIPLINE, PEER-TRUST-ANCHOR,
    // SOVEREIGN-KINSHIP-PRIMITIVES, HOUSEHOLD-COMPOSITION,
    // COMMUNITY-COORDINATION-ON-ZEROPOINT.
    "regent:rally:",
    // ---- Added 2026-08-16 from connection-map run at eccc2a6 ----
    // Nine documents whose declared receipt vocabulary has no emitter in
    // crates/. Prefixes are deliberately narrow: every one below was tested
    // against KNOWN_RECEIPT_PREFIXES, this array, and the 102 receipt names
    // actually emitted from crates/, and none shadows a live family.

    // Operator death and legacy — OPERATOR-DEATH-AND-LEGACY-2026-07.
    // Executor ceremony, legacy access scopes, memorial preferences. No
    // succession or beneficiary machinery exists; lands with the legacy
    // ceremony work.
    "legacy:",
    "sovereign:death_declared",
    // Hardware observer findings — HARDWARE-OBSERVER-2026-07, KEEL §II.13 P6.
    // Companion to the `observation:hardware:` reservation above, which
    // covers TPM attestation; these are the coprocessor's fault, thermal,
    // rail, clock and radio findings. Lands with physical MCU hardware.
    "hw:",
    // Kinship coordination scopes — SOVEREIGN-KINSHIP-PRIMITIVES-2026-07,
    // constrained by KEEL §III.23. Scope names are the design, not an
    // implementation detail, so they are fixed before any code can widen
    // them. Lands with cross-sovereign coordination.
    "kinship:scope:",
    // Dependent guardianship scopes — DEPENDENT-SOVEREIGNTY-2026-07.
    // Lands with dependent-sovereign support.
    "guardian:scope:",
    // Household composition scopes — HOUSEHOLD-COMPOSITION-2026-07.
    // Composes with kinship scopes. Lands with multi-sovereign dwellings.
    "household:scope:",
    // Embodiment state — EMBODIMENT-STATE-PROTOCOL-2026-07. No avatar,
    // renderer or signature-action pipeline exists. `cycle:emitted` and
    // `policy:committed` are that document's unqualified spellings of the
    // `embodiment:`-prefixed forms; the duplication is a corpus defect to
    // fix in the doc, reserved here so it does not read as two gaps.
    "embodiment:",
    "cycle:emitted",
    "policy:committed",
    // Face-tracking observation sources — same doc. `observation:` is live
    // in zp-observation, but that crate implements chain-reflection claims,
    // not an operator sensing tier; narrow prefixes keep the reservation
    // clear of the built family.
    "observation:operator:face:",
    "observation:source:",
    // Regent naming ceremony — REGENT-NAMING-CEREMONY-2026-07. Identity
    // commitment as chain-anchored operator ceremony, plus renaming and
    // retraction. `regent:` is heavily built, so only the naming-specific
    // segments are reserved.
    "regent:naming:",
    "regent:named",
    "regent:renamed:",
    "regent:name_retracted:",
    "identity:pre_named",
    // Build and runtime lifecycle — BUILD-PROCESS-DESIGN-2026-07. The
    // build/restart lifecycle runs through zp-dev.sh out-of-chain, which
    // that document names as its own open gap. Each entry is a single
    // receipt, not a family: `chain:`, `vault:`, `inference:`, `observer:`
    // and `officer:` are live namespaces and are NOT reserved.
    "build:",
    "guard_state:",
    "hygiene:",
    "port_registry:",
    "restart:preshutdown",
    "officer:shutdown:",
    "vault:healthy",
    "chain:database_healthy",
    "inference:healthy",
    "inference:unhealthy",
    "observer:healthy",
    "boot:startup",
    // Community coordination — COMMUNITY-COORDINATION-ON-ZEROPOINT-2026-07.
    // The mesh and reputation substrate it composes with is built; this
    // coordination layer is not. `foundation_relay:` is live and untouched.
    "community:",
    "foundation:proposal:",
    "foundation:documentation:",
    "foundation:security:",
    // ---- Batch 2, 2026-08-16 — namespaces with no string literal anywhere
    // in crates/**/*.rs. Broader check than the emit-site regex: matches any
    // receipt-shaped literal, so it also catches match-arm returns the
    // emit scanner misses. All six are Tier-2 declared. ----

    // Lens primitive — LENS-DISCIPLINE-2026-07 (lens as a first-class
    // scoped-attention discipline with a chain-anchored receipt lifecycle)
    // and OFFICER-LENS-DECLARATIONS-2026-07. Lenses are currently an
    // authoring convention only: documents declare them, nothing emits
    // them. Largest single reserved family — 51 documented receipts across
    // six documents. Lands when the lens lifecycle is implemented.
    "lens:",
    // Host-body observation tier — OBSERVATION-PLANE-2026-07, with
    // CIRCUIT-BREAKER-2026-07 and COGNITIVE-SELF-OBSERVER-2026-07.
    // Process, filesystem, network, app and credential-surface sensing.
    // Note zp-observation exists but implements chain-reflection and
    // cognitive self-observation claims — a different subsystem from this
    // one, as OBSERVATION-PLANE itself states. Supersedes the narrower
    // `observe:hardware:` entry from batch 1.
    "observe:",
    // Quarantine plane — QUARANTINE-PLANE-2026-07 and
    // EXTENSION-SURFACE-2026-07. Default-deny admission for external
    // composed artifacts. Lands with the admission ceremony.
    "quarantine:",
    // Discipline pins and composition matrix — declared in
    // SUBSTRATE-BOOT-INVARIANT-CEREMONY-2026-07, with entries from
    // SUBSTRATE-READINESS-CONTRACT and VAULT-KEY-SOVEREIGNTY-COMPOSITION.
    // Pins are enforced by tooling under tools/discipline-pins today; the
    // chain-anchored receipt half is not built.
    "discipline:",
    // Knowledge commons — DISTRIBUTED-KNOWLEDGE-COMMONS-2026-07.
    // Cost, delegation, friction and security surfaces for shared corpora.
    "commons:",
    // Peer greeting and trust-anchor lifecycle — PEER-TRUST-ANCHOR-2026-07,
    // PEER-DISCOVERY-AS-OUTREACH-2026-07, DISCOVERY-AND-BOOTSTRAP-2026-07.
    // zp-mesh and zp-gossip are built and emit `foundation_relay:`; this is
    // the outreach and trust-anchor vocabulary layered above them, unbuilt.
    "peer:",
    // Two-node co-sovereign ceremony — TWO-NODE-GENESIS-COORDINATION-2026-07.
    // Narrow prefix: `ceremony:` is left open for other ceremony families.
    "ceremony:cosovereign:",
    // NOT RESERVED — `onboard:` (6 edges, SAGE-WIZARD-SCRIPT-2026-05).
    //
    // Status is THREE-WAY here, and the tool has vocabulary for only two of
    // the three. These receipts are:
    //   implemented  — the onboarding wizard exists, in the edge
    //                  worker (its `/onboard/` route) rather
    //                  than in crates/, and
    //                  scripts/verify-onboarding-receipts.sh checks for
    //                  onboard:start / onboard:complete;
    //   invisible    — connection_map scans crates/**/*.rs only, so it
    //                  cannot see a non-Rust implementation and reports
    //                  them as aspirational;
    //   NOT DEPLOYED — as of 2026-08-16 no edge worker is serving these
    //                  receipts, and the verify script has no live
    //                  target.
    //
    // Do NOT read this entry as a claim that anything is running.
    // Reserving them would be
    // wrong in the other direction — it would record built work as deferred
    // roadmap. They are left as defects deliberately: an unclassified edge
    // is the honest state for code that exists but is not deployed and is
    // not visible to the scanner.
    //
    // Three things would each resolve this independently: extending the
    // scanner past crates/, the foundation-side receipt signing that
    // verify-onboarding-receipts.sh names as open work, or redeployment of
    // the workspace. Only the third is currently gated on anything.
    // ---- Batch 3, 2026-08-16 — second-level segments inside LIVE
    // namespaces. Each namespace below has emitting code, so the namespace
    // itself must NOT be reserved; these are the specific sub-families with
    // no string literal anywhere in crates/**/*.rs (scan excludes this file).
    // This is the per-receipt granularity the SPLIT documents required. ----

    // Regent orchestration layers — REGENT-ORCHESTRATION-ARCHITECTURE-2026-07
    // (Phase 0 shipped; workflow/exec/artifact/route are the Layer 3-7
    // extensions that document names as future evolution) and
    // regent-gossip-and-evolution-2026-07. `regent:emission:` and
    // `regent:precedent:` have code and are deliberately absent here.
    // NOTE: `regent:commitment_fulfilled:` is a distinct string from the
    // existing `regent:commitment:` reservation — the vocabulary
    // inconsistency is a corpus defect worth fixing in the source docs.
    "regent:artifact:",
    "regent:build:",
    "regent:claim_verifier:",
    "regent:cognitive:",
    "regent:commitment_fulfilled:",
    "regent:confabulation_gap:",
    // `regent:cycle:` subsumes the former `regent:cycle:arrested` entry
    // (removed 2026-08-16 as redundant): the bare prefix already matches
    // arrested and its sub-forms _after_inference, _mid_tool_dispatch,
    // _urgent, and the wildcard :* — all declared in the doc.
    "regent:cycle:",
    "regent:directive:",
    "regent:evolution:",
    "regent:exec:",
    "regent:gossip:",
    "regent:mandate:",
    "regent:plan:",
    "regent:route:",
    "regent:standing_correction:",
    "regent:workflow:",
    // Substrate ceremonies — SUBSTRATE-BOOT-INVARIANT-CEREMONY-2026-07,
    // SUBSTRATE-HARDENING-CEREMONY-2026-07, SUBSTRATE-READINESS-CONTRACT-2026-07.
    // zp-server/src/bedrock.rs implements the first slice of the boot
    // ceremony and emits the registered `invariant:` family; these are the
    // remaining ceremony receipts. `substrate:characterization:` has code.
    "substrate:boot_ceremony:",
    "substrate:degraded:",
    "substrate:hardening:",
    "substrate:invariant:",
    "substrate:model:",
    "substrate:readiness:",
    // Chain export and access accounting — PORTABLE-CHAIN-EXPORT-CEREMONY-2026-07
    // and TOOL-OPACITY-AND-CAPABILITY-CLASSES-2026-07. The `chain:canary:`
    // family is already registered and is not touched.
    "chain:portable:",
    "chain:read:",
    "chain:write:",
    // Capability classes — TOOL-OPACITY-AND-CAPABILITY-CLASSES-2026-07,
    // ECONOMIC-DLT-COMPOSITION-2026-07, SUBSTRATE-READINESS-CONTRACT-2026-07.
    "capability:composition:",
    "capability:dlt:",
    "capability:media:",
    "capability:sense:",
    "capability:unavailable:",
    // Host-surface observation findings — OBSERVATION-PLANE-2026-07 and
    // CHAIN-WATCHER-AND-COMMITMENTS-2026-07. `observation:inference:` and
    // `observation:hardware:` have code / an existing reservation.
    // NOTE: `observation:process:` and `observation:processes:` are two
    // spellings of one family in the corpus — a doc defect, reserved both
    // so it does not present as two independent gaps.
    "observation:filesystem:",
    "observation:network:",
    "observation:process:",
    "observation:processes:",
    "observation:sentinel:",
    // Sentinel action surfaces — SENTINEL-V1-MVP-2026-07 and
    // EXECUTION-AUTHORITY-MODEL-2026-07. Sentinel's passive observation
    // findings ship as `officer:sen:*`; these are the action-surface verbs.
    "sentinel:accounting:",
    "sentinel:escalation:",
    "sentinel:flow:",
    "sentinel:placement:",
    // Reserved-authority refusals and operator declarations —
    // NON-DELEGABLE-AUTHORITY-2026-08 §5 (refusal) and §7 (declaration,
    // withdrawal). Enumerated as exact names rather than reserved as a bare
    // `authority:reserved:` prefix, on purpose: §5 states that no
    // `authority:reserved:granted` receipt type exists, and that the absence
    // of that receipt type in the schema is itself the statement. A bare
    // prefix would silently reserve `granted` too and erase the statement.
    // (No double quotes in this comment on purpose: both parsers here skip
    // `//` lines, but `tools/connection-map/silent_families.py` records that
    // a naive quote-extractor once read a phrase out of a doc comment as a
    // receipt family, and this block is read back by tooling.)
    //
    // Not surfaced by the 2026-08-16 connection-map run at `eccc2a6` because
    // that run enumerates documents in CANONICAL-CORPUS-INDEX and
    // NON-DELEGABLE-AUTHORITY is deliberately outside it. Added by hand
    // 2026-08-18 per `docs/handoffs/reserved-authority-consolidation-2026-08.md`
    // §4 — every artifact derived from that run inherits the same blind spot.
    //
    // RESERVED and not KNOWN because only the enforcement half is built: the
    // refusal path is live in zp-core (`reserved_class`,
    // `RESERVED_CAPABILITY_NAMES`, refusal at `validate_issuance` and
    // `delegate`) with an end-to-end test at
    // crates/zp-cli/tests/delegate_refuses_reserved_capability.rs, while the
    // receipt emission (§13.4) and all of Part II are unbuilt.
    "authority:reserved:refused",
    "authority:reserved:declared",
    "authority:reserved:withdrawn",
    // NOT RESERVED — 11 wildcard segments (`officer:*`, `capability:*`,
    // `observation:*`, `genesis:*`, `classifier:*`, `foundation:*` and
    // others). These are doc-side notation meaning "any member", not
    // receipt names. A reservation containing `*` would match nothing.
    // They are corpus-authoring defects: the documents should either name
    // the members or mark the line as illustrative.
];

/// Run the canonical substrate validation.
///
/// Emits a `substrate:validation:regent:<id>` receipt with the report hash
/// and returns the full structured findings JSON to the caller (Regent's
/// tool dispatch loop).
pub fn run_substrate_validation(
    audit_store: &Arc<std::sync::Mutex<AuditStore>>,
) -> serde_json::Value {
    let validation_id = uuid::Uuid::now_v7().to_string();
    let validated_at = chrono::Utc::now();
    let one_hour_ago = validated_at - chrono::Duration::hours(1);

    // Fetch a generous window of recent chain state for all downstream checks.
    // 1024 entries typically covers >1h of substrate activity comfortably.
    let recent_entries = {
        let store = match audit_store.lock() {
            Ok(s) => s,
            Err(e) => {
                return serde_json::json!({
                    "error": format!("audit store lock poisoned: {}", e),
                });
            }
        };
        match store.recent_entries(1024) {
            Ok(entries) => entries,
            Err(e) => {
                return serde_json::json!({
                    "error": format!("recent_entries failed: {}", e),
                });
            }
        }
    };

    // Compute the chain-head summary — highest rowid seen (proxy for tip).
    let chain_head = recent_entries
        .iter()
        .max_by_key(|e| e.timestamp)
        .map(|e| {
            serde_json::json!({
                "entry_hash": e.entry_hash,
                "timestamp": e.timestamp.to_rfc3339(),
            })
        })
        .unwrap_or_else(|| serde_json::json!(null));

    // ── Per-discipline checks ────────────────────────────────────────────
    let chain_integrity = check_chain_integrity(audit_store, &recent_entries);
    let canary_discipline = check_canary_discipline(&recent_entries, one_hour_ago);
    let cognitive_sandwich = check_cognitive_sandwich(&recent_entries, one_hour_ago);
    let standing_corrections = check_standing_corrections(audit_store);
    let officer_heartbeats = check_officer_heartbeats(&recent_entries, one_hour_ago);
    let receipt_inventory = check_receipt_inventory(audit_store);
    let dispatch_outcome_coverage = check_dispatch_outcome_coverage(&recent_entries, one_hour_ago);
    let arc_outcome_coverage = check_arc_outcome_coverage(&recent_entries, one_hour_ago);
    let boot_integrity = check_boot_integrity(audit_store);
    let storage_headroom = check_storage_headroom(&recent_entries);
    let approval_queue = check_approval_queue(audit_store);

    // Reconciliation invariants run last — they read the assembled results.
    let invariants = check_invariants(
        &chain_integrity,
        &canary_discipline,
        &cognitive_sandwich,
        &receipt_inventory,
    );

    // ── Roll-up posture ──────────────────────────────────────────────────
    let mut posture = derive_posture(
        &chain_integrity,
        &canary_discipline,
        &cognitive_sandwich,
        &officer_heartbeats,
    );

    // A strict-invariant violation means the report contradicts itself, which
    // is at least degraded regardless of what the individual checks concluded
    // — a surface whose own arithmetic does not close cannot be trusted to be
    // reporting `ok` about anything else. Window-sensitive violations do not
    // escalate; they are boundary artifacts until they persist.
    if invariants["strict_violations"].as_u64().unwrap_or(0) > 0 && posture == "healthy" {
        posture = "degraded".to_string();
    }

    let mut notable_gaps = derive_notable_gaps(
        &chain_integrity,
        &canary_discipline,
        &cognitive_sandwich,
        &officer_heartbeats,
        &receipt_inventory,
    );

    // Coverage reads as prose only, and only with enough sample to mean
    // something. It does not touch posture: the orphan rate was 18.2% across
    // the 30 days before Phase 1 deployed, so a posture rule would report
    // "degraded" for the history rather than for the present.
    let judged = dispatch_outcome_coverage["with_outcome"]
        .as_u64()
        .unwrap_or(0)
        + dispatch_outcome_coverage["orphaned"].as_u64().unwrap_or(0);
    let orphaned = dispatch_outcome_coverage["orphaned"].as_u64().unwrap_or(0);
    if judged >= 20 && orphaned > 0 {
        notable_gaps.push(format!(
            "{orphaned} of {judged} gated Regent dispatches in the last hour ended with no \
             outcome receipt ({:.1}%). A dispatch that leaves only its gate receipt is an \
             effect the chain cannot describe — see OUTCOME-RECORDING-2026-09 §2.",
            dispatch_outcome_coverage["orphan_rate"]
                .as_f64()
                .unwrap_or(0.0)
                * 100.0
        ));
    }
    let unaccounted = arc_outcome_coverage["unaccounted"].as_u64().unwrap_or(0);
    if unaccounted >= 3 {
        notable_gaps.push(format!(
            "{unaccounted} work arcs opened in the last hour with no terminal receipt. \
             Arcs can outlive the window, so this is a signal only when it persists."
        ));
    }

    {
        let gap = boot_integrity["latest_boot"]["gap_s"]
            .as_i64()
            .map(|g| format!("{g} s"))
            .unwrap_or_else(|| "an unknown interval".to_string());
        if boot_integrity["status"] == "prior_run_silent" {
            notable_gaps.push(format!(
                "The run before the current one left no ending receipt at all — \
                 {gap} between its last entry and this boot. It was killed, it crashed, or \
                 the host went down; the chain cannot say which, only that it happened. \
                 See BOOT-INTEGRITY-2026-09."
            ));
        } else if boot_integrity["status"] == "prior_run_announced" {
            notable_gaps.push(format!(
                "The run before the current one announced its shutdown and never confirmed \
                 the exit — {gap} between its last entry and this boot. It was killed during \
                 teardown, or was still draining. Unlike a silent run, this one saw the \
                 signal. See BOOT-INTEGRITY-2026-09."
            ));
        }
    }

    if storage_headroom["status"] == "below_floor" {
        notable_gaps.push(format!(
            "Free space on the chain's volume is {:.1} GB, below the {:.0} GB floor, as of \
             {}. The floor is a declared guess: a run survived 17.6 hours at 3.7 GB on \
             2026-09-19, so low headroom is not currently implicated in the deaths. It is \
             reported because it was invisible. See SUBSTRATE-DEATH-2026-09 E4.",
            storage_headroom["free_bytes"].as_u64().unwrap_or(0) as f64 / 1e9,
            storage_headroom["floor_bytes"].as_u64().unwrap_or(0) as f64 / 1e9,
            storage_headroom["as_of"].as_str().unwrap_or("?"),
        ));
    }

    if approval_queue["status"] == "stalled" {
        notable_gaps.push(format!(
            "{} approval requests are pending and the oldest has waited {:.1} days (asked {}). \
             The operator's signature is the only thing that resolves them, and nothing \
             asks for it — this check exists because that silence was invisible until \
             2026-09-21, when the queue turned out to hold 184 requests and no resolution \
             since 2026-08-04. {} of the pending would enact something if granted; the rest \
             record consent only.",
            approval_queue["pending"].as_u64().unwrap_or(0),
            approval_queue["oldest_pending_age_s"].as_i64().unwrap_or(0) as f64 / 86_400.0,
            approval_queue["oldest_pending_at"].as_str().unwrap_or("?"),
            approval_queue["enactable_pending"].as_u64().unwrap_or(0),
        ));
    }

    for inv in invariants["invariants"].as_array().into_iter().flatten() {
        if inv["holds"] == false && inv["class"] == "strict" {
            notable_gaps.push(format!(
                "Reconciliation invariant violated on {} — `{}` ({}). \
                 The surface contradicts itself; treat its other fields as suspect \
                 until this closes.",
                inv["surface"].as_str().unwrap_or("?"),
                inv["invariant"].as_str().unwrap_or("?"),
                inv["detail"].as_str().unwrap_or(""),
            ));
        }
    }

    // Assemble the full report.
    let report = serde_json::json!({
        "validation_id": validation_id,
        "validated_at": validated_at.to_rfc3339(),
        "chain_head": chain_head,
        "checks": {
            "chain_integrity": chain_integrity,
            "canary_discipline": canary_discipline,
            "cognitive_sandwich": cognitive_sandwich,
            "standing_corrections": standing_corrections,
            "officer_heartbeats": officer_heartbeats,
            "receipt_inventory": receipt_inventory,
            "dispatch_outcome_coverage": dispatch_outcome_coverage,
            "arc_outcome_coverage": arc_outcome_coverage,
            "boot_integrity": boot_integrity,
            "storage_headroom": storage_headroom,
            "approval_queue": approval_queue,
            "reconciliation_invariants": invariants,
        },
        "posture": posture,
        "notable_gaps": notable_gaps,
    });

    // ── Chain-anchor the validation as evidence ──────────────────────────
    let report_hash = hash_report(&report);
    let entry_hash = emit_validation_receipt(audit_store, &validation_id, &report_hash, &posture);

    // Attach the chain-anchoring metadata to the report so Regent can cite it.
    let mut report_with_receipt = report;
    if let Some(hash) = entry_hash {
        report_with_receipt["evidence_receipt"] = serde_json::json!({
            "event": format!("substrate:validation:regent:{}", validation_id),
            "entry_hash": hash,
            "report_hash": report_hash,
        });
    }

    info!(
        validation_id = %validation_id,
        posture = %posture,
        "substrate validation complete"
    );

    report_with_receipt
}

/// Check chain integrity via the audit store's verify_with_report + look
/// for Steward's most recent integrity_verified finding on chain.
fn check_chain_integrity(
    audit_store: &Arc<std::sync::Mutex<AuditStore>>,
    recent: &[zp_core::AuditEntry],
) -> serde_json::Value {
    let store = match audit_store.lock() {
        Ok(s) => s,
        Err(e) => {
            return serde_json::json!({
                "status": "unknown",
                "detail": format!("lock poisoned: {}", e),
            });
        }
    };

    let verify_result = store.verify_with_report();
    let latest_steward = recent
        .iter()
        .rev()
        .find(|e| {
            matches!(&e.action, AuditAction::SystemEvent { event }
                if event.starts_with("officer:std:integrity:integrity_verified")
                    || event == "officer:std:integrity:integrity_verified")
        })
        .map(|e| e.entry_hash.clone());

    match verify_result {
        Ok(report) => serde_json::json!({
            "status": if report.chain_valid { "ok" } else { "failed" },
            "entries_examined": report.entries_examined,
            "hashes_valid": report.hashes_valid,
            "signatures_present": report.signatures_present,
            "chain_links_valid": report.chain_links_valid,
            "steward_latest_integrity_verified_hash": latest_steward,
        }),
        Err(e) => serde_json::json!({
            "status": "unknown",
            "detail": format!("verify_with_report failed: {}", e),
            "steward_latest_integrity_verified_hash": latest_steward,
        }),
    }
}

/// Check canary discipline: count verified/missed/remediated in the window.
fn check_canary_discipline(
    recent: &[zp_core::AuditEntry],
    since: chrono::DateTime<chrono::Utc>,
) -> serde_json::Value {
    let mut written = 0;
    let mut verified = 0;
    let mut missed = 0;
    let mut remediated = 0;
    let mut remediation_failed = 0;
    let mut unresponsive = 0;
    let mut last_verified: Option<(String, String)> = None;
    let mut last_probe_ms: Option<u64> = None;

    for e in recent.iter().filter(|e| e.timestamp >= since) {
        let event = match &e.action {
            AuditAction::SystemEvent { event } => event,
            _ => continue,
        };
        if event.starts_with("chain:canary:written") {
            written += 1;
        } else if event.starts_with("chain:canary:verified") {
            verified += 1;
            last_verified = Some((e.entry_hash.clone(), e.timestamp.to_rfc3339()));
            // Parse probe_ms=N from event string tail.
            if let Some(pos) = event.find("probe_ms=") {
                let tail = &event[pos + "probe_ms=".len()..];
                let end = tail.find(char::is_whitespace).unwrap_or(tail.len());
                if let Ok(n) = tail[..end].parse::<u64>() {
                    last_probe_ms = Some(n);
                }
            }
        } else if event.starts_with("chain:canary:missed") {
            missed += 1;
        } else if event.starts_with("chain:canary:remediated") {
            remediated += 1;
        } else if event.starts_with("chain:canary:remediation_failed") {
            remediation_failed += 1;
        } else if event.starts_with("chain:canary:unresponsive") {
            unresponsive += 1;
        }
    }

    let status = if remediation_failed > 0 {
        "critical"
    } else if missed > 0 && remediated == missed {
        "self_healed"
    } else if missed > 0 {
        "degraded"
    } else if written == 0 {
        // No canary activity in window — either not yet spawned or discipline down.
        "inactive"
    } else {
        "ok"
    };

    serde_json::json!({
        "status": status,
        "window_hours": 1,
        "canaries_written": written,
        "canaries_verified": verified,
        "canaries_missed": missed,
        "canaries_remediated": remediated,
        "canaries_remediation_failed": remediation_failed,
        "canaries_unresponsive": unresponsive,
        "last_verified_hash": last_verified.as_ref().map(|(h, _)| h),
        "last_verified_at": last_verified.as_ref().map(|(_, t)| t),
        "last_probe_ms": last_probe_ms,
    })
}

/// Check cognitive discipline sandwich: composition + observer receipts per cycle.
fn check_cognitive_sandwich(
    recent: &[zp_core::AuditEntry],
    since: chrono::DateTime<chrono::Utc>,
) -> serde_json::Value {
    let mut compositions = 0;
    let mut observer_verifieds = 0;
    let mut violations = 0;
    let mut last_composition: Option<(String, String)> = None;
    let mut last_observer: Option<(String, String)> = None;

    for e in recent.iter().filter(|e| e.timestamp >= since) {
        let event = match &e.action {
            AuditAction::SystemEvent { event } => event,
            _ => continue,
        };
        if event.starts_with("cognitive:input:composed") {
            compositions += 1;
            last_composition = Some((e.entry_hash.clone(), e.timestamp.to_rfc3339()));
        } else if event.starts_with("cognitive:observer:verified") {
            observer_verifieds += 1;
            last_observer = Some((e.entry_hash.clone(), e.timestamp.to_rfc3339()));
            // Parse violations=N from event tail.
            if let Some(pos) = event.find("violations=") {
                let tail = &event[pos + "violations=".len()..];
                let end = tail.find(char::is_whitespace).unwrap_or(tail.len());
                if let Ok(n) = tail[..end].parse::<u64>() {
                    violations += n;
                }
            }
        } else if event.starts_with("cognitive:correction:violated") {
            // Standalone violation receipts count separately.
        }
    }

    // Sandwich health: compositions and observer verifications should be roughly
    // paired (one of each per Regent cycle). Significant imbalance is a sign
    // that one leg of the sandwich isn't firing.
    let status = if compositions == 0 && observer_verifieds == 0 {
        "inactive"
    } else if (compositions as i64 - observer_verifieds as i64).abs() > 3 {
        "imbalanced"
    } else if violations > 0 {
        "violations_present"
    } else {
        "ok"
    };

    serde_json::json!({
        "status": status,
        "window_hours": 1,
        "cognitive_input_composed_count": compositions,
        "cognitive_observer_verified_count": observer_verifieds,
        "violations_last_hour": violations,
        "last_composition_hash": last_composition.as_ref().map(|(h, _)| h),
        "last_composition_at": last_composition.as_ref().map(|(_, t)| t),
        "last_observer_hash": last_observer.as_ref().map(|(h, _)| h),
        "last_observer_at": last_observer.as_ref().map(|(_, t)| t),
    })
}

/// Dispatch outcome coverage — D5 of `OUTCOME-RECORDING-2026-09.md`.
///
/// A gate receipt in the Regent's namespace is written before a tool runs.
/// Exactly one of `regent:tool:{completed,failed,refused}` should follow it
/// before the next cycle begins. When the next event is instead that cycle's
/// `cognitive:input:composed`, the dispatch ended and said nothing about how
/// — the silence Phase 1 exists to remove, measured here so a receipt that
/// stops being emitted is itself visible.
///
/// **Window-sensitive by construction**, in the sense §"Strict versus
/// window-sensitive" gives the term: the last dispatch in the window has no
/// successor yet and is not counted either way, and a rate computed over a
/// handful of dispatches says nothing. It therefore reports and never
/// escalates posture — a threshold that flipped the whole surface to degraded
/// on two orphans in a quiet hour would be noise wearing an alarm's clothes.
fn check_dispatch_outcome_coverage(
    recent: &[zp_core::AuditEntry],
    since: chrono::DateTime<chrono::Utc>,
) -> serde_json::Value {
    const TERMINAL: &[&str] = &[
        "regent:tool:completed",
        "regent:tool:failed",
        "regent:tool:refused",
    ];

    let mut window: Vec<&zp_core::AuditEntry> = recent
        .iter()
        .filter(|e| e.timestamp >= since && e.conversation_id == regent_conv_id())
        .collect();
    window.sort_by_key(|e| e.timestamp);

    let mut gates = 0u64;
    let mut with_outcome = 0u64;
    let mut orphaned = 0u64;
    let mut unresolved = 0u64;
    let mut last_orphan: Option<String> = None;

    for (i, entry) in window.iter().enumerate() {
        if matches!(entry.action, AuditAction::SystemEvent { .. }) {
            continue;
        }
        gates += 1;
        // The next *event* after this gate, skipping further gate receipts.
        let next = window[i + 1..].iter().find_map(|e| match &e.action {
            AuditAction::SystemEvent { event } => Some((e, event.as_str())),
            _ => None,
        });
        match next {
            None => unresolved += 1,
            Some((_, ev)) if TERMINAL.iter().any(|t| ev.starts_with(t)) => with_outcome += 1,
            Some((e, ev)) if ev.starts_with("cognitive:input:composed") => {
                orphaned += 1;
                last_orphan = Some(e.timestamp.to_rfc3339());
            }
            // Something else intervened — a tool's own artifact or validation
            // receipt. Not an outcome and not a proven orphan; counted in
            // neither, and the identity below says so.
            Some(_) => {}
        }
    }

    let judged = with_outcome + orphaned;
    let rate = if judged > 0 {
        orphaned as f64 / judged as f64
    } else {
        0.0
    };
    let status = if judged == 0 {
        "no_dispatches"
    } else if orphaned == 0 {
        "ok"
    } else {
        "orphans_present"
    };

    serde_json::json!({
        "status": status,
        "class": "window_sensitive",
        "window_hours": 1,
        "gate_receipts": gates,
        "with_outcome": with_outcome,
        "orphaned": orphaned,
        "unresolved_at_window_edge": unresolved,
        "orphan_rate": (rate * 10_000.0).round() / 10_000.0,
        "last_orphan_at": last_orphan,
    })
}

/// Arc outcome coverage — the same question one level up.
///
/// Every `regent:arc:opened` should be followed by exactly one terminal arc
/// receipt. Counts rather than pairs, because an arc legitimately spans hours
/// and its ending can fall outside any window its opening is in; a persistent
/// excess of openings is the signal, not a single one.
fn check_arc_outcome_coverage(
    recent: &[zp_core::AuditEntry],
    since: chrono::DateTime<chrono::Utc>,
) -> serde_json::Value {
    const TERMINAL: &[&str] = &[
        "regent:arc:completed",
        "regent:arc:stalled",
        "regent:arc:budget_exhausted",
        "regent:arc:preempted",
        "regent:arc:interrupted",
    ];

    let mut opened = 0u64;
    let mut endings = serde_json::Map::new();
    let mut ended = 0u64;

    for e in recent.iter().filter(|e| e.timestamp >= since) {
        let event = match &e.action {
            AuditAction::SystemEvent { event } => event,
            _ => continue,
        };
        if event.starts_with("regent:arc:opened") {
            opened += 1;
            continue;
        }
        if let Some(family) = TERMINAL.iter().find(|t| event.starts_with(**t)) {
            ended += 1;
            let slot = endings
                .entry((*family).to_string())
                .or_insert_with(|| serde_json::json!(0));
            *slot = serde_json::json!(slot.as_u64().unwrap_or(0) + 1);
        }
    }

    let status = if opened == 0 && ended == 0 {
        "no_arcs"
    } else if ended >= opened {
        "ok"
    } else {
        "openings_without_endings"
    };

    serde_json::json!({
        "status": status,
        "class": "window_sensitive",
        "window_hours": 1,
        "arcs_opened": opened,
        "arcs_ended": ended,
        "endings_by_family": endings,
        "unaccounted": opened.saturating_sub(ended),
    })
}

/// Free space and write-ahead log size, read from the substrate's own
/// heartbeat rather than from the filesystem.
///
/// Reopened 2026-09-20 by its own condition. `SUBSTRATE-DEATH-2026-09` E4
/// deferred this pending "enough `free_bytes` samples to choose a threshold
/// from data rather than from a guess — or immediately if the volume falls
/// below 10 GB free." It fell to **3.7 GB** on 2026-09-19 while a run was
/// 14 hours old, and nothing said so anywhere an operator looks.
///
/// The threshold is 10 GB, and it is a declared guess rather than a derived
/// one. The data that was supposed to settle it says the opposite of what
/// was expected: the substrate ran 17.6 hours through 3.7 GB free and ended
/// only because it was restarted. So free space is not currently implicated
/// in the deaths, and this check is here to make a low volume *visible*,
/// not because it is believed to cause anything.
///
/// Reads the heartbeat because that is where the number already is (Phase 1)
/// — a second `statvfs` here would be a second source for one fact, and
/// would report the validator's view rather than the substrate's.
fn check_storage_headroom(recent: &[zp_core::AuditEntry]) -> serde_json::Value {
    /// Below this, say so. A guess, declared as one.
    const FLOOR_BYTES: u64 = 10_000_000_000;

    let latest = recent
        .iter()
        .rev()
        .filter_map(|e| match &e.action {
            AuditAction::SystemEvent { event } => Some((e, event)),
            _ => None,
        })
        .find(|(_, event)| event.starts_with("substrate:heartbeat"));

    let Some((entry, event)) = latest else {
        return serde_json::json!({
            "status": "no_heartbeat",
            "class": "informational",
        });
    };

    let facts = zp_core::EventFacts::parse(event);
    let free = facts
        .attrs
        .get("free_bytes")
        .and_then(|v| v.parse::<u64>().ok());
    let wal = facts
        .attrs
        .get("wal_bytes")
        .and_then(|v| v.parse::<u64>().ok());

    let status = match free {
        None => "unattributed",
        Some(b) if b < FLOOR_BYTES => "below_floor",
        Some(_) => "ok",
    };

    serde_json::json!({
        "status": status,
        "class": "informational",
        "floor_bytes": FLOOR_BYTES,
        "free_bytes": free,
        "wal_bytes": wal,
        "as_of": entry.timestamp.to_rfc3339(),
    })
}

/// Boot integrity: what the latest `system:startup` says about the run
/// before it.
///
/// Reads startups by keyword rather than from the hour window — boots are
/// rare, and a substrate that has been up for a week would otherwise
/// report nothing. The window this check cares about is "the last few
/// boots", which is a count, not a duration.
///
/// Never escalates posture. A silent prior run is a fact about a process
/// that is already gone; the present one is, by construction, running. It
/// belongs in the prose, where an operator reads it, and on the chain,
/// where it accumulates.
///
/// `unattributed` counts startups written before the attributes existed
/// (2026-09-18). They are not silent and not clean — they are simply
/// unjudged, and saying so is the difference between a measurement and a
/// guess.
/// Is the authority path resolving?
///
/// The Regent asks for approval by writing `regent:intent:request_approval`;
/// the operator answers with `regent:approval:granted` or `:denied`, actor
/// `Operator`, citing the request. A request nobody answers stays pending
/// for ever — `is_pending` is `resolution.is_none()`, with no expiry — so
/// the queue records the asking and says nothing about the answering.
///
/// Nothing surfaced that until now. Measured 2026-09-21: **184 pending, the
/// oldest from 2026-08-04, and no resolution on the chain since that date.**
/// The bulk of it was one defect — scheduled wakes raising proposals with no
/// operator input, fixed by `b07c818` on 2026-09-11, after which the rate
/// fell from ~86/day to ~0.4/day — but the four raised since that fix went
/// unanswered too, for the same reason the first 180 did: the operator is
/// never told there is anything to answer. A queue that has to be
/// remembered is a queue that stops being read, and an unread approval
/// queue is indistinguishable from no approval queue at all.
///
/// The reading that matters is **the age of the oldest pending request**,
/// not the count. A backlog of debris and a single unanswered question an
/// hour old are different situations, and only the age separates them.
///
/// `empty` and `unread` are separate statuses on purpose: see the comment
/// on the search below.
fn check_approval_queue(audit_store: &Arc<std::sync::Mutex<AuditStore>>) -> serde_json::Value {
    use zp_regent::approvals::ApprovalIndex;

    /// Older than this and the path is not resolving. A guess, declared as
    /// one: an operator who looks weekly would answer inside it.
    const STALE_AFTER_S: i64 = 7 * 24 * 60 * 60;
    /// Matches the read the `/api/v1/regent/approvals` handler does, so the
    /// check and the surface the operator reads cannot disagree.
    const EXAMINE: usize = 1024;

    let store = match audit_store.lock() {
        Ok(s) => s,
        Err(e) => {
            return serde_json::json!({
                "status": "unknown",
                "class": "informational",
                "detail": format!("lock poisoned: {}", e),
            });
        }
    };
    // Not `unwrap_or_default()`. Every other reader of this queue — the
    // handler, the CLI — swallows a failed search into an empty vector, so a
    // read error and a quiet queue are the same value, and this check would
    // report "nothing pending" as a finding about the substrate when it is a
    // finding about the read. On 2026-09-21 one read of this queue returned
    // 13 of 184 with a band missing from the middle, never reproduced across
    // six subsequent reads; the cause is unknown, and a monitor that cannot
    // tell a failure from a zero has nothing useful to say about it.
    let mut entries = Vec::new();
    for prefix in zp_regent::approvals::WINDOW_PREFIXES {
        match store.search_chain_by_event_prefix(prefix, EXAMINE) {
            Ok(found) => entries.extend(found),
            Err(e) => {
                drop(store);
                return serde_json::json!({
                    "status": "unread",
                    "class": "informational",
                    "detail": format!("chain search for `{}` failed: {}", prefix, e),
                });
            }
        }
    }
    drop(store);

    // The fold is `ApprovalIndex`, the same one the handler and the CLI use.
    // A second implementation here could disagree with the queue the
    // operator reads, and a monitor that contradicts its subject is worse
    // than no monitor.
    let index = ApprovalIndex::build(&entries);
    let all = index.all();
    let pending: Vec<_> = all.iter().filter(|r| r.is_pending()).collect();
    let resolved = all.len().saturating_sub(pending.len());

    let oldest = pending.iter().min_by_key(|r| r.requested_at);
    let now = chrono::Utc::now();
    let oldest_age_s = oldest.map(|r| (now - r.requested_at).num_seconds());

    let status = match oldest_age_s {
        None => "empty",
        Some(age) if age > STALE_AFTER_S => "stalled",
        Some(_) => "pending",
    };

    serde_json::json!({
        "status": status,
        "class": "informational",
        "pending": pending.len(),
        "resolved": resolved,
        "stale_after_s": STALE_AFTER_S,
        "oldest_pending_age_s": oldest_age_s,
        "oldest_pending_at": oldest.map(|r| r.requested_at.to_rfc3339()),
        "oldest_pending_hash": oldest.map(|r| r.request_hash.clone()),
        "enactable_pending": pending
            .iter()
            .filter(|r| r.enactment.is_some())
            .count(),
    })
}

fn check_boot_integrity(audit_store: &Arc<std::sync::Mutex<AuditStore>>) -> serde_json::Value {
    const EXAMINE: usize = 64;

    let store = match audit_store.lock() {
        Ok(s) => s,
        Err(e) => {
            return serde_json::json!({
                "status": "unknown",
                "class": "informational",
                "detail": format!("lock poisoned: {}", e),
            });
        }
    };

    let startups = store
        .search_chain_by_action_keyword("system:startup", EXAMINE)
        .unwrap_or_default();
    drop(store);

    let mut clean = 0u64;
    let mut announced = 0u64;
    let mut silent = 0u64;
    let mut none = 0u64;
    let mut unattributed = 0u64;
    let mut latest: Option<serde_json::Value> = None;

    for entry in &startups {
        let event = match &entry.action {
            AuditAction::SystemEvent { event } => event,
            _ => continue,
        };
        let facts = zp_core::EventFacts::parse(event);
        if facts.family != "system:startup" {
            continue;
        }
        let prior = facts
            .attrs
            .get("prior_run")
            .and_then(|v| zp_core::lifecycle::PriorRun::parse(v));
        match prior {
            Some(zp_core::lifecycle::PriorRun::Clean) => clean += 1,
            Some(zp_core::lifecycle::PriorRun::Announced) => announced += 1,
            Some(zp_core::lifecycle::PriorRun::Silent) => silent += 1,
            Some(zp_core::lifecycle::PriorRun::None) => none += 1,
            None => unattributed += 1,
        }
        if latest.is_none() {
            latest = Some(serde_json::json!({
                "at": entry.timestamp.to_rfc3339(),
                "pid": facts.attrs.get("pid").and_then(|p| p.parse::<u64>().ok()),
                "prior_run": prior.map(|p| p.as_str()),
                "prior_pid": facts.attrs.get("prior_pid").and_then(|p| p.parse::<u64>().ok()),
                "gap_s": facts.attrs.get("gap_s").and_then(|g| g.parse::<i64>().ok()),
            }));
        }
    }

    let latest_prior = latest
        .as_ref()
        .and_then(|l| l["prior_run"].as_str())
        .map(|s| s.to_string());

    let status = match (&latest, latest_prior.as_deref()) {
        (None, _) => "no_record",
        (Some(_), Some("silent")) => "prior_run_silent",
        (Some(_), Some("announced")) => "prior_run_announced",
        (Some(_), None) => "unattributed",
        (Some(_), Some(_)) => "ok",
    };

    serde_json::json!({
        "status": status,
        "class": "informational",
        "startups_examined": startups.len(),
        "latest_boot": latest,
        "prior_runs": {
            "clean": clean,
            "announced": announced,
            "silent": silent,
            "none": none,
            "unattributed": unattributed,
        },
    })
}

/// Check standing corrections: active count via CorrectionIndex.
fn check_standing_corrections(
    audit_store: &Arc<std::sync::Mutex<AuditStore>>,
) -> serde_json::Value {
    use zp_regent::corrections::{CorrectionIndex, EVENT_PREFIX_REVOKED, EVENT_PREFIX_STANDING};

    let store = match audit_store.lock() {
        Ok(s) => s,
        Err(e) => {
            return serde_json::json!({
                "status": "unknown",
                "detail": format!("lock poisoned: {}", e),
            });
        }
    };

    let mut correction_entries = store
        .search_chain_by_action_keyword(EVENT_PREFIX_STANDING, 1024)
        .unwrap_or_default();
    let mut revocation_entries = store
        .search_chain_by_action_keyword(EVENT_PREFIX_REVOKED, 1024)
        .unwrap_or_default();
    correction_entries.append(&mut revocation_entries);
    drop(store);

    let index = CorrectionIndex::build(&correction_entries, chrono::Utc::now());
    let summary: Vec<serde_json::Value> = index
        .all()
        .iter()
        .map(|c| {
            serde_json::json!({
                "correction_id": c.correction.correction_id,
                "domain": c.correction.domain,
                "priority": c.correction.priority,
                "correction_type": format!("{:?}", c.correction.correction_type).to_lowercase(),
                "entry_hash": c.entry_hash,
            })
        })
        .collect();

    serde_json::json!({
        "status": "ok",
        "active_count": index.len(),
        "corrections": summary,
    })
}

/// Check officer heartbeats: count per officer + age of most recent per class.
fn check_officer_heartbeats(
    recent: &[zp_core::AuditEntry],
    since: chrono::DateTime<chrono::Utc>,
) -> serde_json::Value {
    let now = chrono::Utc::now();
    let mut counts: BTreeMap<String, u32> = BTreeMap::new();
    let mut last_seen: BTreeMap<String, chrono::DateTime<chrono::Utc>> = BTreeMap::new();

    let officer_classes = ["std", "sen", "forge", "cleo", "aegis"];

    for e in recent.iter().filter(|e| e.timestamp >= since) {
        let event = match &e.action {
            AuditAction::SystemEvent { event } => event,
            _ => continue,
        };
        for class in officer_classes {
            let prefix = format!("officer:{}:heartbeat", class);
            if event == &prefix {
                *counts.entry(class.to_string()).or_insert(0) += 1;
                last_seen
                    .entry(class.to_string())
                    .and_modify(|t| {
                        if e.timestamp > *t {
                            *t = e.timestamp;
                        }
                    })
                    .or_insert(e.timestamp);
            }
        }
    }

    // Assess per-class staleness. Officer cadre interval is ~900s (15 min);
    // heartbeat missing for >2x that is degraded, >4x is critical.
    let mut per_class: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let mut worst_status = "ok";
    for class in officer_classes {
        let count = *counts.get(class).unwrap_or(&0);
        let age_secs = last_seen.get(class).map(|t| (now - *t).num_seconds());
        let class_status = match age_secs {
            None => {
                if worst_status == "ok" {
                    worst_status = "missing";
                }
                "missing"
            }
            Some(secs) if secs > 3600 => {
                if worst_status != "critical" && worst_status != "missing" {
                    worst_status = "critical";
                }
                "critical"
            }
            Some(secs) if secs > 1800 => {
                if worst_status == "ok" {
                    worst_status = "degraded";
                }
                "degraded"
            }
            Some(_) => "ok",
        };
        per_class.insert(
            class.to_string(),
            serde_json::json!({
                "count_last_hour": count,
                "last_seen_age_secs": age_secs,
                "status": class_status,
            }),
        );
    }

    serde_json::json!({
        "status": worst_status,
        "expected_interval_secs": 900,
        "per_officer": per_class,
    })
}

/// Categorize recent receipts by prefix; flag unrecognized types.
/// How far back the inventory looks.
///
/// The other checks share a 1024-entry window, which on an active chain
/// is minutes. "Which families have never fired" is a different question
/// and needs a different window: over minutes almost every event-driven
/// family is legitimately silent, and the number would be noise.
///
/// Bounded rather than whole-chain — the answer should not require
/// loading an unbounded history into memory. The window actually read is
/// reported alongside the result so the number stays interpretable.
const INVENTORY_WINDOW: usize = 25_000;

fn check_receipt_inventory(audit_store: &Arc<std::sync::Mutex<AuditStore>>) -> serde_json::Value {
    let recent: Vec<zp_core::AuditEntry> = match audit_store.lock() {
        Ok(store) => match store.recent_entries(INVENTORY_WINDOW) {
            Ok(e) => e,
            Err(e) => {
                return serde_json::json!({
                    "status": "unavailable",
                    "error": format!("inventory read failed: {}", e),
                })
            }
        },
        Err(e) => {
            return serde_json::json!({
                "status": "unavailable",
                "error": format!("audit store lock poisoned: {}", e),
            })
        }
    };
    let recent = &recent[..];

    let window_span = match (
        recent.iter().map(|e| e.timestamp).min(),
        recent.iter().map(|e| e.timestamp).max(),
    ) {
        (Some(a), Some(b)) => serde_json::json!({
            "from": a.to_rfc3339(),
            "to": b.to_rfc3339(),
            "entries": recent.len(),
        }),
        _ => serde_json::json!({ "entries": 0 }),
    };

    let mut counts_by_prefix: BTreeMap<String, u32> = BTreeMap::new();
    let mut unknown_samples: BTreeMap<String, u32> = BTreeMap::new();

    for e in recent.iter() {
        let event = match &e.action {
            AuditAction::SystemEvent { event } => event,
            _ => {
                *counts_by_prefix
                    .entry("<non-system-event>".to_string())
                    .or_insert(0) += 1;
                continue;
            }
        };
        // Find matching known prefix (longest match wins for categorization).
        let matched = KNOWN_RECEIPT_PREFIXES
            .iter()
            .filter(|p| event.starts_with(*p))
            .max_by_key(|p| p.len())
            .copied();
        match matched {
            Some(prefix) => {
                *counts_by_prefix.entry(prefix.to_string()).or_insert(0) += 1;
            }
            None => {
                // Take the first colon-separated token (or the whole string) as a "type" bucket.
                let bucket = event
                    .split_whitespace()
                    .next()
                    .and_then(|t| t.split(':').next())
                    .unwrap_or(event)
                    .to_string();
                *unknown_samples.entry(bucket).or_insert(0) += 1;
            }
        }
    }

    // The inventory read from the other side.
    //
    // The histogram above answers "what fired, and was any of it
    // unrecognized." It cannot answer the question that matters more for
    // substrate maturity: **which declared mechanisms never fired at
    // all.** A prefix in KNOWN_RECEIPT_PREFIXES that appears zero times
    // is a family the substrate declares and, over this window, has never
    // executed — built-not-invoked (C2/C3) in
    // `docs/design/CONNECTION-INTEGRITY-PROGRAM-2026-07.md` §3.
    //
    // Absence over a short window is not a defect: most families are
    // event-driven and legitimately quiet. The signal is absence over a
    // *long* window, and the caller owns the window. Reported as an
    // enumeration rather than a verdict for that reason — and because
    // waiting for normal activity to exercise 100+ families is too slow
    // to be a strategy, which is what the exercise sweep is for.
    let silent: Vec<&str> = KNOWN_RECEIPT_PREFIXES
        .iter()
        .filter(|p| !counts_by_prefix.contains_key(**p))
        .copied()
        .collect();

    // Counted over the declared set, not over `counts_by_prefix`.
    //
    // The histogram also carries the synthetic `<non-system-event>` bucket,
    // which is neither declared nor a prefix. Reporting `counts_by_prefix.len()`
    // as `observed_distinct` folded that bucket in, while `silent` filters the
    // declared set — so the two were partitions of different universes and the
    // three numbers did not reconcile. A 2026-08-06 posture check read
    // "56 declared, 21 observed, 36 silent": 20 declared families had fired,
    // plus the synthetic bucket, against 36 quiet ones.
    //
    // The identity `observed_distinct + silent_in_window == declared_total`
    // holds now and is the point of the field. The synthetic bucket stays in
    // `known_prefix_counts`, where it is useful and where nothing sums it.
    let observed_declared = KNOWN_RECEIPT_PREFIXES
        .iter()
        .filter(|p| counts_by_prefix.contains_key(**p))
        .count();
    debug_assert_eq!(
        observed_declared + silent.len(),
        KNOWN_RECEIPT_PREFIXES.len(),
        "receipt inventory must partition the declared set exactly"
    );

    let status = if unknown_samples.is_empty() {
        "ok"
    } else {
        "unrecognized_present"
    };

    serde_json::json!({
        "status": status,
        "known_prefix_counts": counts_by_prefix,
        "unrecognized_prefix_counts": unknown_samples,
        "window": window_span,
        "declared_total": KNOWN_RECEIPT_PREFIXES.len(),
        "observed_distinct": observed_declared,
        "silent_in_window": silent.len(),
        "silent_prefixes": silent,
        // Reserved vocabulary — receipt families the corpus committed to
        // but that the substrate does not yet emit. Distinct from
        // "silent" (which is `KNOWN_RECEIPT_PREFIXES` families that
        // simply didn't fire in this window). Reserved is a formal
        // acknowledgement of outstanding implementation work; silent is
        // legitimate quiet.
        "reserved_total": RESERVED_RECEIPT_PREFIXES.len(),
        "reserved_prefixes": RESERVED_RECEIPT_PREFIXES.to_vec(),
    })
}

// ── Reconciliation invariants ────────────────────────────────────────────
//
// Per `docs/design/METACOGNITIVE-FIDELITY-HARNESS-2026-08.md` §3. Each report
// surface declares the arithmetic that must hold over its own fields, and a
// violation becomes a finding rather than a wrong number rendered confidently.
//
// # Why these four and not more
//
// Most cross-field identities in this report are already implied by a `status`
// field — `cognitive_sandwich` flags its own imbalance, `officer_heartbeats`
// derives per-officer staleness. Restating those here would duplicate a check,
// not add one. What follows is the residue: identities that are *assumed* by
// surrounding logic or by a reader, and asserted nowhere.
//
// # Strict versus window-sensitive
//
// Every count here is taken over a bounded window, so an event whose partner
// fell outside the window can make a true identity read false. That is a
// boundary artifact, not a defect, and firing at Warning on it would produce
// exactly the alarm fatigue §III.25 forbids.
//
// - **strict** — holds regardless of where the window falls. Violation is a
//   real inconsistency and degrades posture.
// - **window_sensitive** — can be violated by an event pair straddling the
//   window edge. Reported at Info, never degrades posture. Sustained violation
//   across many windows is the signal; a single one is noise.

/// Outcome of one declared identity.
fn invariant(
    surface: &str,
    name: &str,
    strict: bool,
    holds: bool,
    detail: String,
) -> serde_json::Value {
    serde_json::json!({
        "surface": surface,
        "invariant": name,
        "class": if strict { "strict" } else { "window_sensitive" },
        "holds": holds,
        "detail": detail,
    })
}

/// Evaluate reconciliation invariants over the already-computed check results.
///
/// Deliberately a post-pass over the assembled JSON rather than assertions
/// inside each check. Two reasons. The identities are *between* fields, so they
/// read most clearly where all the fields are visible at once. And a post-pass
/// runs in release: the seed instance of this idea was a `debug_assert_eq!`
/// added to `check_receipt_inventory`, which is compiled out of the binary
/// `./zp-dev.sh release` ships — an invariant that only holds in development
/// is not an invariant, it is a test.
fn check_invariants(
    chain_integrity: &serde_json::Value,
    canary: &serde_json::Value,
    sandwich: &serde_json::Value,
    inventory: &serde_json::Value,
) -> serde_json::Value {
    let g = |v: &serde_json::Value, k: &str| v[k].as_i64();
    let mut out: Vec<serde_json::Value> = Vec::new();

    // Receipt inventory partitions the declared set exactly. Every declared
    // family either fired in the window or did not; there is no third state.
    // Violated 2026-08-06 (56 declared, 21 observed, 36 silent) because the
    // synthetic `<non-system-event>` bucket was counted as an observed family.
    if let (Some(d), Some(o), Some(s)) = (
        g(inventory, "declared_total"),
        g(inventory, "observed_distinct"),
        g(inventory, "silent_in_window"),
    ) {
        out.push(invariant(
            "receipt_inventory",
            "observed_distinct + silent_in_window == declared_total",
            true,
            o + s == d,
            format!("{} + {} vs {}", o, s, d),
        ));
    }

    // Chain integrity reports four counts and, before this, compared none of
    // them against `entries_examined`.
    //
    // Only two of the four are identities. Hash validity and link validity are
    // what `chain_valid` *means*, so "ok" with either count short of the total
    // is a self-contradiction.
    //
    // `signatures_present` is deliberately excluded, and the exclusion is the
    // interesting part. It looks like the same shape and is not: an unsigned
    // entry is a health problem, not an arithmetic impossibility.
    // `AuditStore::open_unsigned` is a supported mode, and production has
    // carried unsigned entries before — Sentinel reported 12,893 of them at
    // Critical, which is the mechanism that owns this question. Asserting it
    // here would restate a Sentinel check as a reconciliation identity and fire
    // on every unsigned store, which is what it did: it broke
    // `posture_healthy_requires_all_disciplines_ok` against a fixture whose
    // chain was entirely valid.
    //
    // The distinction this file turns on: an invariant is arithmetic that
    // cannot fail without something being broken. A property that can be
    // legitimately false belongs to whichever officer owns the policy.
    if chain_integrity["status"].as_str() == Some("ok") {
        if let Some(examined) = g(chain_integrity, "entries_examined") {
            for field in ["hashes_valid", "chain_links_valid"] {
                if let Some(v) = g(chain_integrity, field) {
                    out.push(invariant(
                        "chain_integrity",
                        &format!("{} == entries_examined when status is ok", field),
                        true,
                        v == examined,
                        format!("{} = {}, examined = {}", field, v, examined),
                    ));
                }
            }
        }
    }

    // A canary must be missed before it can be remediated. The status logic
    // above relies on this (`missed > 0 && remediated == missed` reads as
    // self-healed) without asserting it; if remediated exceeded missed the
    // comparison would silently fail and the branch fall through.
    if let (Some(m), Some(r), Some(rf)) = (
        g(canary, "canaries_missed"),
        g(canary, "canaries_remediated"),
        g(canary, "canaries_remediation_failed"),
    ) {
        out.push(invariant(
            "canary_discipline",
            "remediated + remediation_failed <= missed",
            false,
            r + rf <= m,
            format!("{} + {} vs {}", r, rf, m),
        ));
    }

    // The observer runs after composition, so it trails and never leads.
    // Window-sensitive: an observer receipt for a composition that happened
    // before the window opens lands inside it.
    if let (Some(c), Some(v)) = (
        g(sandwich, "cognitive_input_composed_count"),
        g(sandwich, "cognitive_observer_verified_count"),
    ) {
        out.push(invariant(
            "cognitive_sandwich",
            "observer_verified <= input_composed",
            false,
            v <= c,
            format!("{} vs {}", v, c),
        ));
    }

    let strict_violations = out
        .iter()
        .filter(|i| i["class"] == "strict" && i["holds"] == false)
        .count();
    let soft_violations = out
        .iter()
        .filter(|i| i["class"] == "window_sensitive" && i["holds"] == false)
        .count();

    serde_json::json!({
        "status": if strict_violations > 0 { "violated" }
                  else if soft_violations > 0 { "window_skew" }
                  else { "ok" },
        "checked": out.len(),
        "strict_violations": strict_violations,
        "window_sensitive_violations": soft_violations,
        "invariants": out,
    })
}

/// Compute an overall posture assessment from per-check results.
fn derive_posture(
    chain_integrity: &serde_json::Value,
    canary: &serde_json::Value,
    sandwich: &serde_json::Value,
    heartbeats: &serde_json::Value,
) -> String {
    let integrity_status = chain_integrity["status"].as_str().unwrap_or("unknown");
    let canary_status = canary["status"].as_str().unwrap_or("unknown");
    let sandwich_status = sandwich["status"].as_str().unwrap_or("unknown");
    let heartbeat_status = heartbeats["status"].as_str().unwrap_or("unknown");

    // Any single critical fault escalates the whole posture.
    if integrity_status == "failed" || canary_status == "critical" || heartbeat_status == "critical"
    {
        return "critical".to_string();
    }
    // Degradation on any discipline downgrades to degraded.
    if integrity_status == "unknown"
        || canary_status == "degraded"
        || canary_status == "inactive"
        || sandwich_status == "imbalanced"
        || sandwich_status == "inactive"
        || heartbeat_status == "degraded"
        || heartbeat_status == "missing"
    {
        return "degraded".to_string();
    }
    "healthy".to_string()
}

/// Collect notable gaps for Regent to narrate.
fn derive_notable_gaps(
    chain_integrity: &serde_json::Value,
    canary: &serde_json::Value,
    sandwich: &serde_json::Value,
    heartbeats: &serde_json::Value,
    inventory: &serde_json::Value,
) -> Vec<String> {
    let mut gaps = Vec::new();
    if chain_integrity["status"].as_str() == Some("failed") {
        gaps.push(
            "Chain integrity check failed — investigate hash-linkage or signature validity."
                .to_string(),
        );
    }
    if canary["status"].as_str() == Some("critical") {
        gaps.push(
            "Canary Tier 1 remediation insufficient — Tier 2 (Connection rebuild) may be required."
                .to_string(),
        );
    }
    if canary["status"].as_str() == Some("inactive") {
        gaps.push(
            "No canary activity in the last hour — discipline may not be spawned.".to_string(),
        );
    }
    if sandwich["status"].as_str() == Some("imbalanced") {
        gaps.push(
            "Cognitive sandwich imbalance — composition and observer receipt counts diverge; one leg may be failing.".to_string(),
        );
    }
    if let Some(map) = heartbeats["per_officer"].as_object() {
        for (officer, data) in map {
            let status = data["status"].as_str().unwrap_or("unknown");
            if status == "missing" || status == "critical" {
                gaps.push(format!(
                    "Officer {} heartbeat {} — expected cadence 900s.",
                    officer, status
                ));
            }
        }
    }
    if let Some(unknowns) = inventory["unrecognized_prefix_counts"].as_object() {
        if !unknowns.is_empty() {
            let names: Vec<String> = unknowns.keys().cloned().collect();
            gaps.push(format!(
                "Unrecognized receipt-type prefixes in recent chain: {}. Consider adding to known-prefix registry or investigating source.",
                names.join(", ")
            ));
        }
    }
    // The inventory read from the other side. Not a fault — most families
    // are event-driven and legitimately quiet — but the count is the
    // substrate's honest answer to "how much of what I declare have I
    // ever actually done," and it belongs in the roll-up rather than
    // buried in the report body.
    if let (Some(silent), Some(declared)) = (
        inventory["silent_in_window"].as_u64(),
        inventory["declared_total"].as_u64(),
    ) {
        if silent > 0 {
            gaps.push(format!(
                "{} of {} declared receipt families were silent across the inventory window \
                 ({} entries). Silence is not a fault by itself; it is the set an exercise \
                 sweep should drive, and whatever stays silent after one is either unreachable \
                 or wants a declared tie-off.",
                silent,
                declared,
                inventory["window"]["entries"].as_u64().unwrap_or(0),
            ));
        }
    }
    gaps
}

/// SHA-256 hash of the canonical JSON representation of the report.
/// Used to give validation receipts a stable content hash.
fn hash_report(report: &serde_json::Value) -> String {
    use sha2::{Digest, Sha256};
    let bytes = serde_json::to_vec(report).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    format!("{:x}", hasher.finalize())
}

/// Emit the substrate:validation:regent:<id> receipt with the report hash.
fn emit_validation_receipt(
    audit_store: &Arc<std::sync::Mutex<AuditStore>>,
    validation_id: &str,
    report_hash: &str,
    posture: &str,
) -> Option<String> {
    let event = format!(
        "substrate:validation:regent:{} posture={} report_hash={}",
        validation_id,
        posture,
        &report_hash[..report_hash.len().min(16)]
    );
    let entry = UnsealedEntry {
        actor: ActorId::System("regent".to_string()),
        action: AuditAction::SystemEvent { event },
        conversation_id: regent_conv_id(),
        policy_decision: PolicyDecision::Allow {
            conditions: Vec::new(),
        },
        policy_module: "substrate-validation".to_string(),
        receipt: None,
    };

    match audit_store.lock() {
        Ok(mut store) => match store.append(entry) {
            Ok(sealed) => Some(sealed.entry_hash),
            Err(e) => {
                warn!("substrate validation receipt emission failed: {}", e);
                None
            }
        },
        Err(e) => {
            warn!("substrate validation receipt lock poisoned: {}", e);
            None
        }
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn temp_store() -> (Arc<std::sync::Mutex<AuditStore>>, TempDir) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("substrate_validate_test.db");
        let store = AuditStore::open_unsigned(&path).expect("open store");
        (Arc::new(std::sync::Mutex::new(store)), tmp)
    }

    fn write_event(store: &Arc<std::sync::Mutex<AuditStore>>, event: &str) {
        let entry = UnsealedEntry {
            actor: ActorId::System("test".to_string()),
            action: AuditAction::SystemEvent {
                event: event.to_string(),
            },
            conversation_id: regent_conv_id(),
            policy_decision: PolicyDecision::Allow {
                conditions: Vec::new(),
            },
            policy_module: "test".to_string(),
            receipt: None,
        };
        store.lock().unwrap().append(entry).expect("append");
    }

    /// `write_event`, but hands back the sealed hash — a resolution receipt
    /// is only a resolution if it cites the request's `entry_hash`.
    fn write_event_hashed(store: &Arc<std::sync::Mutex<AuditStore>>, event: &str) -> String {
        let entry = UnsealedEntry {
            actor: ActorId::System("test".to_string()),
            action: AuditAction::SystemEvent {
                event: event.to_string(),
            },
            conversation_id: regent_conv_id(),
            policy_decision: PolicyDecision::Allow {
                conditions: Vec::new(),
            },
            policy_module: "test".to_string(),
            receipt: None,
        };
        store
            .lock()
            .unwrap()
            .append(entry)
            .expect("append")
            .entry_hash
    }

    fn request_event(action: &str, enact: &str) -> String {
        format!(
            r#"regent:intent:request_approval | {{"action":"{}","enact":{},"kind":"action"}}"#,
            action, enact
        )
    }

    #[test]
    fn an_empty_queue_is_not_a_stalled_one() {
        let (store, _tmp) = temp_store();
        let q = check_approval_queue(&store);
        assert_eq!(q["status"], "empty");
        assert_eq!(q["pending"], 0);
        assert!(q["oldest_pending_age_s"].is_null());
    }

    #[test]
    fn a_resolved_request_leaves_the_queue() {
        use zp_regent::approvals::{resolution_event_string, Resolution};
        let (store, _tmp) = temp_store();
        let hash = write_event_hashed(&store, &request_event("open the page", "null"));
        let after = check_approval_queue(&store);
        assert_eq!(after["pending"], 1, "{after}");

        write_event(
            &store,
            &resolution_event_string(
                Resolution::Denied,
                &hash,
                Some("not now"),
                chrono::Utc::now(),
            ),
        );
        let q = check_approval_queue(&store);
        assert_eq!(q["status"], "empty", "{q}");
        assert_eq!(q["pending"], 0, "{q}");
        assert_eq!(q["resolved"], 1, "{q}");
    }

    #[test]
    fn a_fresh_request_is_pending_not_stalled() {
        // The age of the oldest is what separates a backlog from a question
        // asked an hour ago; the count cannot.
        let (store, _tmp) = temp_store();
        write_event(&store, &request_event("check something", "null"));
        let q = check_approval_queue(&store);
        assert_eq!(q["status"], "pending", "{q}");
        assert!(
            q["oldest_pending_age_s"].as_i64().unwrap_or(i64::MAX) < 60,
            "{q}"
        );
    }

    #[test]
    fn enactable_pending_counts_only_what_would_act() {
        // 153 of the 184 pending on 2026-09-21 enacted nothing: granting
        // them records consent and changes nothing. A count that merged the
        // two would overstate what an operator's attention would buy.
        let (store, _tmp) = temp_store();
        write_event(&store, &request_event("consent only", "null"));
        write_event(
            &store,
            &request_event(
                "run a query",
                r#"{"tool":"chain_query","params":{"limit":5}}"#,
            ),
        );
        let q = check_approval_queue(&store);
        assert_eq!(q["pending"], 2, "{q}");
        assert_eq!(q["enactable_pending"], 1, "{q}");
    }

    #[test]
    fn validation_on_empty_chain_produces_report_without_panic() {
        let (store, _tmp) = temp_store();
        let report = run_substrate_validation(&store);
        assert!(report["validation_id"].is_string());
        assert!(report["validated_at"].is_string());
        // Empty chain: canary inactive, cognitive inactive → posture degraded.
        assert_eq!(report["posture"].as_str(), Some("degraded"));
    }

    #[test]
    fn validation_emits_chain_anchored_receipt() {
        let (store, _tmp) = temp_store();
        let report = run_substrate_validation(&store);
        assert!(report["evidence_receipt"]["entry_hash"].is_string());
        // Check the substrate:validation:regent:<id> event landed on chain.
        let count = store
            .lock()
            .unwrap()
            .search_chain_by_action_keyword("substrate:validation:regent:", 10)
            .unwrap()
            .len();
        assert!(count >= 1);
    }

    #[test]
    fn canary_check_counts_verified_and_missed() {
        let (store, _tmp) = temp_store();
        write_event(&store, "chain:canary:written 0");
        write_event(&store, "chain:canary:verified chain_reader 0 probe_ms=5");
        write_event(&store, "chain:canary:written 1");
        write_event(
            &store,
            "chain:canary:missed chain_reader 1 probe_ms=8 probed_entries=100",
        );
        write_event(
            &store,
            "chain:canary:remediated chain_reader 1 method=cache_flush",
        );

        let report = run_substrate_validation(&store);
        let canary = &report["checks"]["canary_discipline"];
        assert_eq!(canary["canaries_written"].as_u64(), Some(2));
        assert_eq!(canary["canaries_verified"].as_u64(), Some(1));
        assert_eq!(canary["canaries_missed"].as_u64(), Some(1));
        assert_eq!(canary["canaries_remediated"].as_u64(), Some(1));
        // Self-healed: missed count == remediated count.
        assert_eq!(canary["status"].as_str(), Some("self_healed"));
    }

    /// A gate receipt: the pre-effect append, which carries no event string.
    fn write_gate(store: &Arc<std::sync::Mutex<AuditStore>>) {
        let entry = UnsealedEntry {
            actor: ActorId::System("regent".to_string()),
            action: AuditAction::PolicyInteraction {
                decision_type: "Allow".to_string(),
                user_response: None,
            },
            conversation_id: regent_conv_id(),
            policy_decision: PolicyDecision::Allow {
                conditions: Vec::new(),
            },
            policy_module: "test".to_string(),
            receipt: None,
        };
        store.lock().unwrap().append(entry).expect("append");
    }

    #[test]
    fn a_dispatch_that_ends_in_a_receipt_is_covered() {
        let (store, _tmp) = temp_store();
        write_gate(&store);
        write_event(
            &store,
            "regent:tool:completed:chain_query | result=ok output_bytes=12",
        );
        write_gate(&store);
        write_event(
            &store,
            "regent:tool:failed:propose | class=unknown_tool bytes=22",
        );

        let c = &run_substrate_validation(&store)["checks"]["dispatch_outcome_coverage"];
        assert_eq!(c["gate_receipts"].as_u64(), Some(2));
        assert_eq!(c["with_outcome"].as_u64(), Some(2));
        assert_eq!(c["orphaned"].as_u64(), Some(0));
        assert_eq!(c["status"].as_str(), Some("ok"));
    }

    #[test]
    fn a_dispatch_followed_by_the_next_cycle_is_an_orphan() {
        let (store, _tmp) = temp_store();
        write_gate(&store);
        // The shape 404 of 2,063 dispatches had before Phase 1: the gate
        // receipt, then the next cycle's composition, and nothing between.
        write_event(
            &store,
            "cognitive:input:composed matrix=v1.1 reason=autonomous_cycle",
        );

        let c = &run_substrate_validation(&store)["checks"]["dispatch_outcome_coverage"];
        assert_eq!(c["orphaned"].as_u64(), Some(1));
        assert_eq!(c["with_outcome"].as_u64(), Some(0));
        assert_eq!(c["orphan_rate"].as_f64(), Some(1.0));
        assert_eq!(c["status"].as_str(), Some("orphans_present"));
        assert!(c["last_orphan_at"].is_string());
    }

    #[test]
    fn the_last_dispatch_in_the_window_is_not_judged_either_way() {
        let (store, _tmp) = temp_store();
        write_gate(&store);

        let c = &run_substrate_validation(&store)["checks"]["dispatch_outcome_coverage"];
        assert_eq!(c["gate_receipts"].as_u64(), Some(1));
        assert_eq!(c["unresolved_at_window_edge"].as_u64(), Some(1));
        assert_eq!(c["orphaned"].as_u64(), Some(0));
        assert_eq!(c["status"].as_str(), Some("no_dispatches"));
    }

    #[test]
    fn arc_coverage_counts_openings_against_every_ending_family() {
        let (store, _tmp) = temp_store();
        write_event(&store, "regent:arc:opened cycles=0 compact the chain");
        write_event(
            &store,
            "regent:arc:completed cycles=2 tools=3 tools_failed=0",
        );
        write_event(&store, "regent:arc:opened cycles=0 something else");
        write_event(
            &store,
            "regent:arc:budget_exhausted cycles=10 tools=9 tools_failed=1 progress=stuck",
        );
        write_event(&store, "regent:arc:opened cycles=0 a third");

        let c = &run_substrate_validation(&store)["checks"]["arc_outcome_coverage"];
        assert_eq!(c["arcs_opened"].as_u64(), Some(3));
        assert_eq!(c["arcs_ended"].as_u64(), Some(2));
        assert_eq!(c["unaccounted"].as_u64(), Some(1));
        assert_eq!(
            c["endings_by_family"]["regent:arc:completed"].as_u64(),
            Some(1)
        );
        assert_eq!(c["status"].as_str(), Some("openings_without_endings"));
    }

    #[test]
    fn the_latest_boot_reports_what_it_found() {
        let (store, _tmp) = temp_store();
        write_event(
            &store,
            "system:startup version=0.1.0 pid=1 port=17010 prior_run=none",
        );
        write_event(&store, "system:shutdown pid=1 reason=signal");
        write_event(&store, "system:exit pid=1 reason=signal after_s=1 drain=ok");
        write_event(
            &store,
            "system:startup version=0.1.0 pid=2 port=17010 prior_run=clean prior_pid=1 \
             prior_last_entry=aabbccddeeff gap_s=4",
        );
        write_event(
            &store,
            "system:startup version=0.1.0 pid=3 port=17010 prior_run=silent prior_pid=2 \
             prior_last_entry=112233445566 gap_s=5618",
        );

        let report = run_substrate_validation(&store);
        let c = &report["checks"]["boot_integrity"];
        assert_eq!(c["status"].as_str(), Some("prior_run_silent"));
        assert_eq!(c["latest_boot"]["pid"].as_u64(), Some(3));
        assert_eq!(c["latest_boot"]["prior_pid"].as_u64(), Some(2));
        assert_eq!(c["latest_boot"]["gap_s"].as_i64(), Some(5618));
        assert_eq!(c["prior_runs"]["silent"].as_u64(), Some(1));
        assert_eq!(c["prior_runs"]["clean"].as_u64(), Some(1));
        assert_eq!(c["prior_runs"]["none"].as_u64(), Some(1));
        assert!(report["notable_gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g.as_str().unwrap_or("").contains("5618 s")));
    }

    #[test]
    fn startups_from_before_the_attributes_are_unattributed_not_clean() {
        let (store, _tmp) = temp_store();
        // The shape every one of the 145 recorded runs had before
        // 2026-09-18. Counting these as clean would have reported a
        // healthy history where the measurement found 137 silences.
        write_event(&store, "system:startup version=0.1.0 pid=9 port=17010");

        let report = run_substrate_validation(&store);
        let c = &report["checks"]["boot_integrity"];
        assert_eq!(c["status"].as_str(), Some("unattributed"));
        assert_eq!(c["prior_runs"]["unattributed"].as_u64(), Some(1));
        assert_eq!(c["prior_runs"]["clean"].as_u64(), Some(0));
        assert!(c["latest_boot"]["prior_run"].is_null());
    }

    #[test]
    fn a_chain_with_no_startup_reports_no_record() {
        let (store, _tmp) = temp_store();
        write_event(&store, "heartbeat:tick n=1");

        let c = &run_substrate_validation(&store)["checks"]["boot_integrity"];
        assert_eq!(c["status"].as_str(), Some("no_record"));
        assert_eq!(c["startups_examined"].as_u64(), Some(0));
    }

    #[test]
    fn low_headroom_is_reported_from_the_heartbeat() {
        let (store, _tmp) = temp_store();
        write_event(
            &store,
            "substrate:heartbeat cadence_s=60 uptime_s=60 tick=0 db_bytes=1159053312 \
             wal_bytes=196668232 free_bytes=3700000000",
        );

        let report = run_substrate_validation(&store);
        let c = &report["checks"]["storage_headroom"];
        assert_eq!(c["status"].as_str(), Some("below_floor"));
        assert_eq!(c["free_bytes"].as_u64(), Some(3_700_000_000));
        assert_eq!(c["wal_bytes"].as_u64(), Some(196_668_232));
        assert!(report["notable_gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g.as_str().unwrap_or("").contains("3.7 GB")));
        // Informational: a volume with room to spare is not a posture claim,
        // and neither is one without.
        assert_ne!(report["posture"].as_str(), Some("critical"));
    }

    #[test]
    fn ample_headroom_says_ok_and_raises_nothing() {
        let (store, _tmp) = temp_store();
        write_event(
            &store,
            "substrate:heartbeat cadence_s=60 uptime_s=79510 tick=1324 db_bytes=1159053312 \
             wal_bytes=196668232 free_bytes=54600000000",
        );

        let report = run_substrate_validation(&store);
        assert_eq!(
            report["checks"]["storage_headroom"]["status"].as_str(),
            Some("ok")
        );
        assert!(!report["notable_gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g.as_str().unwrap_or("").contains("below the")));
    }

    #[test]
    fn a_chain_with_no_heartbeat_reports_no_heartbeat() {
        let (store, _tmp) = temp_store();
        write_event(&store, "system:startup version=0.1.0 pid=1 port=17010");

        assert_eq!(
            run_substrate_validation(&store)["checks"]["storage_headroom"]["status"].as_str(),
            Some("no_heartbeat")
        );
    }

    #[test]
    fn a_silent_prior_run_does_not_escalate_posture() {
        let (store, _tmp) = temp_store();
        write_event(
            &store,
            "system:startup version=0.1.0 pid=4 port=17010 prior_run=silent prior_pid=3 \
             prior_last_entry=0123456789ab gap_s=11",
        );

        let report = run_substrate_validation(&store);
        assert_eq!(
            report["checks"]["boot_integrity"]["status"].as_str(),
            Some("prior_run_silent")
        );
        assert_ne!(report["posture"].as_str(), Some("critical"));
        assert_eq!(
            report["checks"]["boot_integrity"]["class"].as_str(),
            Some("informational")
        );
    }

    #[test]
    fn an_announced_shutdown_with_no_exit_reads_as_announced() {
        let (store, _tmp) = temp_store();
        write_event(
            &store,
            "system:startup version=0.1.0 pid=8 port=17010 prior_run=announced prior_pid=7 \
             prior_last_entry=0a0a0a0a0a01 gap_s=19",
        );

        let report = run_substrate_validation(&store);
        let c = &report["checks"]["boot_integrity"];
        assert_eq!(c["status"].as_str(), Some("prior_run_announced"));
        assert_eq!(c["prior_runs"]["announced"].as_u64(), Some(1));
        assert_eq!(c["prior_runs"]["silent"].as_u64(), Some(0));
        assert!(report["notable_gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g.as_str().unwrap_or("").contains("never confirmed")));
    }

    #[test]
    fn coverage_never_escalates_posture_on_its_own() {
        let (store, _tmp) = temp_store();
        // Enough orphans to raise a notable gap; posture must come from the
        // other disciplines, not from this surface.
        for _ in 0..25 {
            write_gate(&store);
            write_event(
                &store,
                "cognitive:input:composed matrix=v1.1 reason=autonomous_cycle",
            );
            write_event(
                &store,
                "cognitive:observer:verified corrections=0 patterns=0 violations=0 max_severity=Informational",
            );
        }
        let report = run_substrate_validation(&store);
        assert_eq!(
            report["checks"]["dispatch_outcome_coverage"]["status"].as_str(),
            Some("orphans_present")
        );
        assert!(report["notable_gaps"].as_array().unwrap().iter().any(|g| g
            .as_str()
            .unwrap_or("")
            .contains("no \noutcome receipt")
            || g.as_str().unwrap_or("").contains("outcome receipt")));
        // Canary and heartbeats are absent in a fixture chain, so the posture
        // is degraded for those reasons — never worse, and never because of
        // coverage.
        assert_ne!(report["posture"].as_str(), Some("critical"));
    }

    #[test]
    fn cognitive_sandwich_check_pairs_composition_and_observer() {
        let (store, _tmp) = temp_store();
        write_event(
            &store,
            "cognitive:input:composed matrix=v1.0 corrections=5/abc findings=0/ chain=50 delegations=10 reason=test",
        );
        write_event(
            &store,
            "cognitive:observer:verified corrections=5 patterns=5 violations=0 max_severity=Informational",
        );

        let report = run_substrate_validation(&store);
        let sandwich = &report["checks"]["cognitive_sandwich"];
        assert_eq!(sandwich["cognitive_input_composed_count"].as_u64(), Some(1));
        assert_eq!(
            sandwich["cognitive_observer_verified_count"].as_u64(),
            Some(1)
        );
        assert_eq!(sandwich["violations_last_hour"].as_u64(), Some(0));
        assert_eq!(sandwich["status"].as_str(), Some("ok"));
    }

    #[test]
    fn observer_verified_with_violations_flagged() {
        let (store, _tmp) = temp_store();
        write_event(&store, "cognitive:input:composed matrix=v1.0 corrections=5/abc findings=0/ chain=50 delegations=10 reason=test");
        write_event(
            &store,
            "cognitive:observer:verified corrections=5 patterns=5 violations=2 max_severity=Critical",
        );

        let report = run_substrate_validation(&store);
        let sandwich = &report["checks"]["cognitive_sandwich"];
        assert_eq!(sandwich["violations_last_hour"].as_u64(), Some(2));
        assert_eq!(sandwich["status"].as_str(), Some("violations_present"));
    }

    #[test]
    fn officer_heartbeat_check_reports_per_class() {
        let (store, _tmp) = temp_store();
        write_event(&store, "officer:std:heartbeat");
        write_event(&store, "officer:sen:heartbeat");
        write_event(&store, "officer:forge:heartbeat");
        write_event(&store, "officer:cleo:heartbeat");
        // Aegis intentionally missing.

        let report = run_substrate_validation(&store);
        let hb = &report["checks"]["officer_heartbeats"]["per_officer"];
        assert_eq!(hb["std"]["count_last_hour"].as_u64(), Some(1));
        assert_eq!(hb["sen"]["count_last_hour"].as_u64(), Some(1));
        assert_eq!(hb["forge"]["count_last_hour"].as_u64(), Some(1));
        assert_eq!(hb["cleo"]["count_last_hour"].as_u64(), Some(1));
        assert_eq!(hb["aegis"]["count_last_hour"].as_u64(), Some(0));
        // Missing Aegis triggers "missing" status downgrade.
        assert_eq!(
            report["checks"]["officer_heartbeats"]["status"].as_str(),
            Some("missing")
        );
    }

    #[test]
    fn receipt_inventory_flags_unknown_prefixes() {
        let (store, _tmp) = temp_store();
        write_event(&store, "officer:std:heartbeat"); // known
        write_event(&store, "chain:canary:written 0"); // known
        write_event(&store, "some_new_thing:happening"); // unknown

        let report = run_substrate_validation(&store);
        let inv = &report["checks"]["receipt_inventory"];
        assert_eq!(inv["status"].as_str(), Some("unrecognized_present"));
        assert!(inv["unrecognized_prefix_counts"]["some_new_thing"]
            .as_u64()
            .is_some());
    }

    #[test]
    fn notable_gaps_include_missing_officers_and_unknowns() {
        let (store, _tmp) = temp_store();
        write_event(&store, "some_unknown_event:foo");
        let report = run_substrate_validation(&store);
        let gaps = report["notable_gaps"].as_array().unwrap();
        // Should mention missing officers AND unknown prefixes.
        assert!(gaps
            .iter()
            .any(|g| g.as_str().unwrap_or("").contains("Officer")));
        assert!(gaps
            .iter()
            .any(|g| g.as_str().unwrap_or("").contains("Unrecognized")));
    }

    #[test]
    fn posture_healthy_requires_all_disciplines_ok() {
        let (store, _tmp) = temp_store();
        // Cognitive sandwich present with matching counts.
        for _ in 0..2 {
            write_event(
                &store,
                "cognitive:input:composed matrix=v1.0 corrections=5/abc findings=0/ chain=50 delegations=10 reason=test",
            );
            write_event(
                &store,
                "cognitive:observer:verified corrections=5 patterns=5 violations=0 max_severity=Informational",
            );
        }
        // Canary healthy.
        write_event(&store, "chain:canary:written 0");
        write_event(&store, "chain:canary:verified chain_reader 0 probe_ms=3");
        // All officer heartbeats present.
        for class in ["std", "sen", "forge", "cleo", "aegis"] {
            write_event(&store, &format!("officer:{}:heartbeat", class));
        }

        let report = run_substrate_validation(&store);
        assert_eq!(report["posture"].as_str(), Some("healthy"));
    }
}
