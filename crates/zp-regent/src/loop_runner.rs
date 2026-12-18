//! Loop runner — drives the Regent's cognitive loop on a timer.
//!
//! Analogous to the officer sweep runner: wakes the Regent periodically,
//! assembles context, runs one cognitive cycle, and handles the resulting
//! Intent. Also accepts operator input injected from cockpit surfaces.
//!
//! The loop runner is also the Regent's system steward — it tracks idle
//! time, manages background tasks (model evaluation sweeps, future
//! maintenance), cancels background work when the operator needs
//! attention, and assembles SystemAwareness for each cognitive cycle.
//! The Regent actively maintains system harmony based on this awareness.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot, Mutex};
use tracing::{debug, info, warn};

use serde::{Deserialize, Serialize};
use serde_json;

use crate::awareness::{BackgroundTask, SystemMonitor};
use crate::context::{
    BackgroundTaskKind, CockpitSource, DelegationSummary, OperatorInput, ToolResult, WorkArc,
};
use crate::error::RegentError;
use crate::evaluation;
use crate::events::{CognitiveEvent, EventTx, Phase};
use crate::inference::InferenceBackend;
use crate::intent::Intent;
use crate::regent::Regent;

use zp_audit::AuditStore;
use zp_officers::finding::Finding;
use zp_officers::officer::ChainReader;

/// What happened when an intent was executed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IntentOutcome {
    /// Tool ran successfully.
    ToolCompleted {
        tool: String,
        output: serde_json::Value,
    },
    /// Gate denied the tool call.
    ToolDenied { tool: String, reason: String },
    /// The capability exists and is delegated, but this specific call has
    /// no operator signature.
    ///
    /// Distinct from `ToolDenied` on purpose. A gate denial says the act is
    /// not permitted; this says it is not permitted *yet*, and names the
    /// thing that would permit it. That difference is the whole basis for
    /// escalating to a proposal, and deriving it by matching words in a
    /// denial string would make a control-flow decision out of prose.
    ToolRefusedUnsigned { tool: String, reason: String },
    /// Response was delivered to a cockpit surface.
    Delivered,
    /// Observation recorded (no visible effect).
    Observed,
    /// Approval request sent to operator.
    ApprovalRequested,
}

/// What a single cognitive cycle produced — used by the arc loop
/// in `start_loop` to decide whether to run another cycle.
enum CycleOutcome {
    /// The Regent is done — deliver this response to the operator.
    Done(String),
    /// The Regent wants to continue — re-enter with accumulated state.
    Continue {
        progress: String,
        tool_results: Vec<ToolResult>,
    },
}

/// Message type for the Regent's input channel.
pub enum RegentMessage {
    /// Operator input from a cockpit surface.
    OperatorInput {
        content: String,
        source: CockpitSource,
        /// If present, the loop sends the Regent's response text back.
        reply_tx: Option<oneshot::Sender<String>>,
    },

    /// Officer findings from a sweep cycle.
    OfficerFindings(Vec<Finding>),

    /// Shutdown signal.
    Shutdown,
}

/// Handle to send messages to the running Regent loop.
#[derive(Clone)]
pub struct RegentHandle {
    tx: mpsc::Sender<RegentMessage>,
}

impl RegentHandle {
    /// Send operator input to the Regent (fire-and-forget).
    pub async fn send_input(
        &self,
        content: String,
        source: CockpitSource,
    ) -> Result<(), RegentError> {
        self.tx
            .send(RegentMessage::OperatorInput {
                content,
                source,
                reply_tx: None,
            })
            .await
            .map_err(|_| RegentError::Inference("regent loop not running".to_string()))
    }

    /// Send operator input and wait for the Regent's response.
    pub async fn send_input_and_wait(
        &self,
        content: String,
        source: CockpitSource,
    ) -> Result<String, RegentError> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(RegentMessage::OperatorInput {
                content,
                source,
                reply_tx: Some(tx),
            })
            .await
            .map_err(|_| RegentError::Inference("regent loop not running".to_string()))?;

        rx.await
            .map_err(|_| RegentError::Inference("regent loop dropped reply channel".to_string()))
    }

    /// Forward officer findings to the Regent.
    pub async fn send_findings(&self, findings: Vec<Finding>) -> Result<(), RegentError> {
        self.tx
            .send(RegentMessage::OfficerFindings(findings))
            .await
            .map_err(|_| RegentError::Inference("regent loop not running".to_string()))
    }

    /// Request graceful shutdown.
    pub async fn shutdown(&self) -> Result<(), RegentError> {
        self.tx
            .send(RegentMessage::Shutdown)
            .await
            .map_err(|_| RegentError::Inference("regent loop not running".to_string()))
    }
}

/// Callback for intent execution. The caller (zp-server) provides this
/// to handle intents — emit receipts, deliver responses, dispatch sub-agents.
#[async_trait::async_trait]
pub trait IntentExecutor: Send + Sync {
    /// Execute an intent and return what happened.
    async fn execute(&self, intent: &Intent) -> Result<IntentOutcome, RegentError>;
}

/// Maximum tool-call turns per cognitive cycle.
/// Allows execute-then-narrate: the Regent acts, sees the result,
/// and composes a response — all within one cycle. 3 turns covers
/// act → narrate with one spare. Prevents runaway loops.
const MAX_TOOL_TURNS: u32 = 3;

/// Maximum cognitive cycles per work arc.
/// The Regent can chain up to this many cycles via Continue intents before
/// the loop forces a stop. 10 covers any realistic remediation sequence
/// while preventing runaway. Each cycle allows MAX_TOOL_TURNS tool calls,
/// so the theoretical max is 10 × 3 = 30 tool invocations per arc.
const MAX_ARC_CYCLES: u32 = 10;

/// Consecutive no-change cycles before an arc is declared stalled.
///
/// Two, not one: a single repeat can be a model restating itself on the way
/// to acting, and cutting an arc off at the first repetition would kill
/// legitimate slow starts. Two identical cycles with no tool dispatched is
/// not a slow start — it is a loop.
const ARC_STALL_LIMIT: u32 = 2;

/// Default idle threshold before the Regent considers background maintenance.
/// The Regent won't start heavy work (model evaluation) until the operator
/// has been idle for at least this long.
const IDLE_THRESHOLD_SECS: u64 = 300; // 5 minutes

/// How often the watchdog re-asks the memory question during a sweep.
///
/// An order of magnitude finer than the sweep's own unit of work: a collapse
/// level measured 801s on 2026-09-18, so a 30s sample costs one probe request
/// of delay at worst and catches pressure well before the level ends.
const WATCHDOG_INTERVAL_SECS: u64 = 30;

/// Start the Regent's cognitive loop. Returns a handle for sending messages.
///
/// The loop runs until shutdown is requested. It wakes on:
/// 1. Operator input (immediate cycle, cancels background tasks).
/// 2. Officer findings — immediate cycle only at `Severity::INTERRUPT_FLOOR`.
///    Findings at `ATTENTION_FLOOR` are stored and reasoned about on the next
///    scheduled cycle; they do not start one. "Urgent" is two thresholds, not
///    one — see `Severity`'s type docs (DECIDED-004 MEANWHILE-3).
/// 3. Timer (autonomous cycle — system awareness + harmony maintenance).
///
/// `delegations` — the tools granted to the Regent at startup. Passed into
/// every cognitive cycle so the Regent's prompt includes the tool section.
/// Eventually this will be read from the chain; for now it's static.
// Eleven parameters, against clippy's threshold of seven. Bundling them into
// a config struct is the obvious refactor and is deliberately not done here:
// this is the Regent's construction seam, every argument is a distinct
// collaborator the loop owns for its lifetime, and folding them into one type
// would move the wiring decision out of the call site that makes it. Recorded
// as a shape worth revisiting, not as noise to be silenced.
#[allow(clippy::too_many_arguments)]
pub fn start_loop(
    regent: Arc<Mutex<Regent>>,
    executor: Arc<dyn IntentExecutor>,
    audit_store: Arc<std::sync::Mutex<AuditStore>>,
    // Read-only handle for perceive(). Reads through the writer's mutex
    // held it for seconds per cycle (search_chain over 2M rows) and every
    // append in the process queued behind perception — 2026-11-13.
    audit_reader: Arc<std::sync::Mutex<AuditStore>>,
    interval_secs: u64,
    cognitive_event_tx: Option<EventTx>,
    inference: Arc<InferenceBackend>,
    monitor: Arc<Mutex<SystemMonitor>>,
    operator_name: String,
    genesis_prefix: String,
    delegations: Vec<DelegationSummary>,
    // H3 (token-entropy anomaly) baselines per model variant. Built by
    // the caller from the dossier corpus so start_loop stays free of
    // TOML-schema knowledge. Empty map → H3 stays silent.
    entropy_baselines: std::collections::HashMap<String, zp_emission_coherence::EntropyBaseline>,
) -> RegentHandle {
    let (tx, mut rx) = mpsc::channel::<RegentMessage>(64);

    // Emission-coherence analyzer per REGENT-DOOM-LOOP-DETECTION §Part II.
    // Holds the rolling window for H2 (length-distribution collapse) and
    // entropy baselines for H3 across cycles. Config defaults: 20-cycle
    // window, CV threshold 0.15. H3 baselines come from `entropy_baselines`
    // (this parameter), extracted at the caller site from the dossier
    // corpus — every `[entropy_baseline]` section with `state = "calibrated"`
    // and non-zero `std_dev` becomes an entry keyed by `target_variant`.
    // Dossiers without a calibrated baseline are skipped: H3 simply doesn't
    // fire for models whose baselines aren't measured yet.
    //
    // First-shipping discipline per the doc: instrumentation only. Findings
    // are chain-anchored via SystemEvent receipts; response classification
    // does NOT yet gate delivery or trigger retries. The R1/R2 wiring lands
    // after the substrate has accumulated evidence of false-positive rates.
    let analyzer_config = zp_emission_coherence::AnalyzerConfig {
        entropy_baselines,
        ..Default::default()
    };
    info!(
        h3_baselines = analyzer_config.entropy_baselines.len(),
        "emission-coherence analyzer starting"
    );
    let emission_analyzer: Arc<std::sync::Mutex<zp_emission_coherence::EmissionAnalyzer>> =
        Arc::new(std::sync::Mutex::new(
            zp_emission_coherence::EmissionAnalyzer::new(analyzer_config),
        ));

    tokio::spawn(async move {
        let mut latest_findings: Vec<Finding> = Vec::new();
        let interval = if interval_secs > 0 {
            Some(tokio::time::interval(std::time::Duration::from_secs(
                interval_secs,
            )))
        } else {
            None
        };

        let mut interval = interval;

        info!("regent cognitive loop started (system awareness active)");

        // Mirror: the Regent's prior response, carried across cycles.
        // Updated after each cycle completes; fed into the next perceive()
        // so she can see what she said and self-evaluate.
        let mut last_prior_response: Option<crate::context::PriorResponse> = None;

        loop {
            let message = if let Some(ref mut interval) = interval {
                tokio::select! {
                    msg = rx.recv() => msg,
                    _ = interval.tick() => {
                        // Autonomous wake — check system state, maybe do maintenance.
                        //
                        // This is unsolicited initiative: nothing asked for it.
                        // Note the shape below — an autonomous wake is
                        // constructed as `OperatorInput` with empty content,
                        // so the type system does not distinguish "the
                        // operator asked" from "I woke myself"; only
                        // `CockpitSource::Autonomous` carries the difference.
                        // The warrant receipt records the distinction on chain
                        // where it cannot be lost in a refactor.
                        emit_initiative_warrant_receipt(
                            &audit_store,
                            "timer",
                            "none",
                            false,
                        );
                        Some(RegentMessage::OperatorInput {
                            content: String::new(),
                            source: CockpitSource::Autonomous,
                            reply_tx: None,
                        })
                    }
                }
            } else {
                rx.recv().await
            };

            let message = match message {
                Some(m) => m,
                None => break, // Channel closed.
            };

            match message {
                RegentMessage::Shutdown => {
                    info!("regent loop shutting down");
                    // Cancel all background tasks before exit.
                    monitor.lock().await.cancel_all();
                    break;
                }

                RegentMessage::OfficerFindings(findings) => {
                    // Unsolicited initiative with a resolvable warrant: the
                    // severity floors are declared thresholds, so a
                    // finding-driven wake traces to something the operator
                    // set. Contrast the timer arm above, which traces to
                    // nothing.
                    emit_initiative_warrant_receipt(
                        &audit_store,
                        "finding",
                        &format!("severity_floor/count={}", findings.len()),
                        true,
                    );
                    latest_findings = findings;
                    // `INTERRUPT_FLOOR` — findings below it are retained in
                    // `latest_findings` and reach the next scheduled cycle,
                    // where `reason` applies `ATTENTION_FLOOR`. Continuing
                    // here drops the cycle, not the finding.
                    let has_interrupting = latest_findings.iter().any(|f| f.severity.interrupts());
                    if !has_interrupting {
                        continue;
                    }
                    debug!("finding at interrupt floor — triggering immediate cycle");
                    // Fall through to run_cycle below.
                }

                RegentMessage::OperatorInput {
                    content,
                    source,
                    reply_tx,
                } => {
                    // Enact whatever the operator has granted since the last
                    // tick, before reasoning about anything new. A signature
                    // that has been sitting unhonoured is the oldest
                    // outstanding instruction in the system.
                    drain_enactable_approvals(&audit_store, &executor).await;

                    let is_operator = !content.is_empty();
                    // Capture operator question for the mirror before content is moved.
                    let operator_question_for_mirror = if is_operator {
                        Some(content.clone())
                    } else {
                        None
                    };

                    if is_operator {
                        // Operator is active — cancel background tasks, reset idle timer.
                        monitor.lock().await.operator_active();
                    }

                    let operator_input = if content.is_empty() {
                        None
                    } else {
                        Some(OperatorInput {
                            content,
                            received_at: chrono::Utc::now(),
                            source,
                        })
                    };

                    // ── Arc loop: run cycles until Done or budget exhausted ──
                    let cycle_directive_for_arc: Option<String> =
                        operator_input.as_ref().map(|i| i.content.clone());
                    let mut arc: Option<WorkArc> = None;
                    let mut arc_input = operator_input;
                    // Mirror: carry the prior response into the first cycle.
                    // Updated after each cycle so the Regent always sees her
                    // most recent output in the next perceive().
                    let mut cycle_prior = last_prior_response.take();
                    // Whether the answer came from the substrate rather than
                    // from the Regent. A stall notice and a budget-exhausted
                    // notice are written here, by the loop, about the Regent —
                    // they are the correct thing to tell an *operator* and the
                    // wrong thing to hand back to the Regent as "what you
                    // said", because it never said it.
                    //
                    // Observed 2026-08-01: after an arc stalled, the mirror
                    // presented the stall notice as the Regent's own prior
                    // turn. The next message was "hi", and routing answered
                    // {"intent":"continue","progress":"I started on ",
                    // "tool":"chain_compact"} — lifting the opening words of
                    // the notice verbatim into its plan. Rewording the
                    // mirror's instructions did not stop it, because the
                    // problem was never the instruction: a small model given
                    // text in the "you said this" slot will continue it.
                    let mut substrate_authored = false;
                    let response = loop {
                        let awareness = monitor.lock().await.snapshot().await;

                        let outcome = run_cycle(
                            &regent,
                            &executor,
                            &audit_store,
                            &audit_reader,
                            &latest_findings,
                            arc_input.take(),
                            &cognitive_event_tx,
                            Some(awareness),
                            &delegations,
                            arc.clone(),
                            cycle_prior.take(),
                            &emission_analyzer,
                        )
                        .await;

                        match outcome {
                            CycleOutcome::Done(response) => {
                                if let Some(ref a) = arc {
                                    info!(
                                        cycles = a.cycles_completed,
                                        tools = a.tool_history.len(),
                                        "work arc completed"
                                    );
                                    // Completed means the loop returned Done.
                                    // It does *not* mean the directive was
                                    // satisfied — that is the operator's to
                                    // say, through `zp did` (D4).
                                    emit_arc_terminal_receipt(&audit_store, ARC_COMPLETED, a, None);
                                    emit(
                                        &cognitive_event_tx,
                                        CognitiveEvent::new(Phase::ArcEnd, 0).with_detail(format!(
                                            "cycles={} tools={}",
                                            a.cycles_completed,
                                            a.tool_history.len()
                                        )),
                                    );
                                }
                                break response;
                            }
                            CycleOutcome::Continue {
                                progress,
                                tool_results,
                            } => {
                                let is_new_arc = arc.is_none();
                                let current = arc.get_or_insert_with(|| WorkArc {
                                    progress: String::new(),
                                    cycles_completed: 0,
                                    max_cycles: MAX_ARC_CYCLES,
                                    tool_history: Vec::new(),
                                    stall_count: 0,
                                    directive: cycle_directive_for_arc.clone(),
                                    waypoints: Vec::new(),
                                    destination_hypotheses: Vec::new(),
                                    settlement: crate::context::SettlementState::Open,
                                });
                                // Read the arc's prior state before overwriting it.
                                let no_advance = !is_new_arc
                                    && current.progress == progress
                                    && current.tool_history.len() == tool_results.len();
                                current.stall_count = if no_advance {
                                    current.stall_count + 1
                                } else {
                                    0
                                };
                                current.progress = progress.clone();
                                current.cycles_completed += 1;
                                current.tool_history = tool_results;

                                if is_new_arc {
                                    // Both, deliberately. The cockpit event is
                                    // for a human watching now; the receipt is
                                    // for the substrate remembering later, and
                                    // only the second can found a trajectory.
                                    emit_arc_opened_receipt(
                                        &audit_store,
                                        current.directive.as_deref(),
                                        &progress,
                                    );
                                    emit(
                                        &cognitive_event_tx,
                                        CognitiveEvent::new(Phase::ArcStart, 0)
                                            .with_detail(progress.clone()),
                                    );
                                }

                                info!(
                                    cycle = current.cycles_completed,
                                    max = MAX_ARC_CYCLES,
                                    progress = progress.as_str(),
                                    "work arc continuing"
                                );

                                emit(
                                    &cognitive_event_tx,
                                    CognitiveEvent::new(Phase::ArcProgress, 0).with_detail(
                                        format!(
                                            "{}/{}: {}",
                                            current.cycles_completed, MAX_ARC_CYCLES, progress
                                        ),
                                    ),
                                );

                                // Stall check, ahead of the budget check —
                                // an arc that is going nowhere should say so
                                // rather than spend nine more cycles proving
                                // it, and "stopped after 10 cycles (budget)"
                                // is indistinguishable from work attempted.
                                if current.stall_count >= ARC_STALL_LIMIT {
                                    warn!(
                                        cycles = current.cycles_completed,
                                        stalls = current.stall_count,
                                        progress = progress.as_str(),
                                        "work arc stalled — same plan, no tool dispatched"
                                    );
                                    emit(
                                        &cognitive_event_tx,
                                        CognitiveEvent::new(Phase::ArcEnd, 0).with_detail(format!(
                                            "stalled after {} cycles: {}",
                                            current.cycles_completed, progress
                                        )),
                                    );
                                    emit_arc_terminal_receipt(
                                        &audit_store,
                                        ARC_STALLED,
                                        current,
                                        Some(&format!(
                                            "progress={}",
                                            crate::text::preview(&progress, 160)
                                        )),
                                    );
                                    substrate_authored = true;
                                    break format!(
                                        "I started on \"{progress}\" and then made no \
                                         progress on it — {} cycles with the same plan and \
                                         no tool run. I have stopped rather than keep \
                                         going in circles. Tell me what to do differently, \
                                         or ask me to try a specific step.",
                                        current.cycles_completed
                                    );
                                }

                                // Budget check.
                                if current.cycles_completed >= MAX_ARC_CYCLES {
                                    warn!(
                                        cycles = current.cycles_completed,
                                        "work arc hit budget — forcing stop"
                                    );
                                    emit_arc_terminal_receipt(
                                        &audit_store,
                                        ARC_BUDGET_EXHAUSTED,
                                        current,
                                        Some(&format!(
                                            "progress={}",
                                            crate::text::preview(&progress, 160)
                                        )),
                                    );
                                    substrate_authored = true;
                                    break format!(
                                        "Work arc stopped after {} cycles (budget). Last: {}",
                                        current.cycles_completed, progress
                                    );
                                }

                                // Preemption check: if operator sent new input while
                                // the arc was running, break the arc to handle it.
                                // Non-blocking check — don't await.
                                if let Ok(msg) = rx.try_recv() {
                                    match msg {
                                        RegentMessage::Shutdown => {
                                            info!("regent loop shutting down mid-arc");
                                            emit_arc_terminal_receipt(
                                                &audit_store,
                                                ARC_INTERRUPTED,
                                                current,
                                                Some("by=shutdown"),
                                            );
                                            monitor.lock().await.cancel_all();
                                            // Can't break outer loop from here;
                                            // return and let outer loop handle next recv.
                                            break format!(
                                                "Work arc interrupted by shutdown after {} cycles",
                                                current.cycles_completed
                                            );
                                        }
                                        RegentMessage::OperatorInput { .. } => {
                                            info!(
                                                cycle = current.cycles_completed,
                                                "operator input preempted work arc"
                                            );
                                            // The receipt also makes the
                                            // dropped message visible: the
                                            // TODO below discards the input
                                            // that preempted the arc, and
                                            // until now nothing recorded that
                                            // it had arrived at all.
                                            emit_arc_terminal_receipt(
                                                &audit_store,
                                                ARC_PREEMPTED,
                                                current,
                                                Some("by=operator_input"),
                                            );
                                            // TODO: re-queue this message so the outer
                                            // loop processes it next. For now, break arc.
                                            break format!(
                                                "Work arc preempted by operator after {} cycles. Last: {}",
                                                current.cycles_completed, progress
                                            );
                                        }
                                        RegentMessage::OfficerFindings(f) => {
                                            latest_findings = f;
                                            // Continue the arc — findings are context,
                                            // not preemption.
                                        }
                                    }
                                }

                                // Next cycle — no operator input, arc state carries forward.
                                continue;
                            }
                        }
                    };

                    // Mirror: capture the Regent's response for the next cycle.
                    //
                    // Only what the Regent actually composed. Errors were
                    // already excluded; substrate-authored notices are too,
                    // for the same reason — the mirror's contract is "this is
                    // what you said", and putting anything else in that slot
                    // makes it a suggestion instead of a memory.
                    last_prior_response = if !substrate_authored && !response.starts_with("error:")
                    {
                        let model = {
                            let rg = regent.lock().await;
                            rg.model_label()
                        };
                        Some(crate::context::PriorResponse {
                            operator_question: operator_question_for_mirror,
                            response_content: response.clone(),
                            model_used: model,
                        })
                    } else {
                        None
                    };

                    if let Some(tx) = reply_tx {
                        let _ = tx.send(response);
                    }

                    // ── Harmony: consider background maintenance on idle ──
                    if !is_operator {
                        let dossiers = regent.lock().await.dossier_corpus_handle();
                        maybe_start_background_work(
                            &monitor,
                            &inference,
                            &audit_store,
                            &operator_name,
                            &genesis_prefix,
                            dossiers,
                        )
                        .await;
                    }

                    continue;
                }
            }

            // Critical finding path — run cycle with no operator input.
            // Critical findings can trigger arcs too (e.g., multi-step remediation).
            let mut arc: Option<WorkArc> = None;
            loop {
                let awareness = monitor.lock().await.snapshot().await;
                let outcome = run_cycle(
                    &regent,
                    &executor,
                    &audit_store,
                    &audit_reader,
                    &latest_findings,
                    None,
                    &cognitive_event_tx,
                    Some(awareness),
                    &delegations,
                    arc.clone(),
                    None, // No mirror for autonomous cycles — no operator question to reflect on.
                    &emission_analyzer,
                )
                .await;

                match outcome {
                    CycleOutcome::Done(_) => {
                        if let Some(ref a) = arc {
                            emit_arc_terminal_receipt(&audit_store, ARC_COMPLETED, a, None);
                            emit(
                                &cognitive_event_tx,
                                CognitiveEvent::new(Phase::ArcEnd, 0).with_detail(format!(
                                    "cycles={} tools={}",
                                    a.cycles_completed,
                                    a.tool_history.len()
                                )),
                            );
                        }
                        break;
                    }
                    CycleOutcome::Continue {
                        progress,
                        tool_results,
                    } => {
                        let is_new_arc = arc.is_none();
                        let current = arc.get_or_insert_with(|| WorkArc {
                            progress: String::new(),
                            cycles_completed: 0,
                            max_cycles: MAX_ARC_CYCLES,
                            tool_history: Vec::new(),
                            stall_count: 0,
                            // Findings-triggered: no operator directive.
                            directive: None,
                            waypoints: Vec::new(),
                            destination_hypotheses: Vec::new(),
                            settlement: crate::context::SettlementState::Open,
                        });
                        let no_advance = !is_new_arc
                            && current.progress == progress
                            && current.tool_history.len() == tool_results.len();
                        current.stall_count = if no_advance {
                            current.stall_count + 1
                        } else {
                            0
                        };
                        current.progress = progress.clone();
                        current.cycles_completed += 1;
                        current.tool_history = tool_results;

                        if is_new_arc {
                            emit(
                                &cognitive_event_tx,
                                CognitiveEvent::new(Phase::ArcStart, 0)
                                    .with_detail(progress.clone()),
                            );
                        }
                        emit(
                            &cognitive_event_tx,
                            CognitiveEvent::new(Phase::ArcProgress, 0).with_detail(format!(
                                "{}/{}: {}",
                                current.cycles_completed, MAX_ARC_CYCLES, progress
                            )),
                        );

                        if current.stall_count >= ARC_STALL_LIMIT {
                            warn!(
                                cycles = current.cycles_completed,
                                progress = progress.as_str(),
                                "critical finding arc stalled — same plan, no tool dispatched"
                            );
                            emit(
                                &cognitive_event_tx,
                                CognitiveEvent::new(Phase::ArcEnd, 0).with_detail("stalled"),
                            );
                            emit_arc_terminal_receipt(
                                &audit_store,
                                ARC_STALLED,
                                current,
                                Some(&format!(
                                    "progress={}",
                                    crate::text::preview(&progress, 160)
                                )),
                            );
                            break;
                        }

                        if current.cycles_completed >= MAX_ARC_CYCLES {
                            warn!("critical finding arc hit budget");
                            emit_arc_terminal_receipt(
                                &audit_store,
                                ARC_BUDGET_EXHAUSTED,
                                current,
                                Some(&format!(
                                    "progress={}",
                                    crate::text::preview(&progress, 160)
                                )),
                            );
                            emit(
                                &cognitive_event_tx,
                                CognitiveEvent::new(Phase::ArcEnd, 0)
                                    .with_detail("budget_exhausted"),
                            );
                            break;
                        }
                    }
                }
            }
        }

        // Long window (Phase 6): emit this session's medium-window
        // summary before the loop exits, so the next session can compare.
        // Emitted before the memory flush — a failed flush should not
        // cost the profile.
        {
            let cycles = regent.lock().await.cycle_count();
            let profile = monitor.lock().await.session_profile(cycles);
            match profile {
                Some(p) => emit_session_profile_receipt(&audit_store, &p),
                // Below MIN_TREND_SAMPLES there is no window to summarise.
                // A short session emitting a profile of two points would
                // pollute the cross-session comparison it exists to serve.
                None => info!("session too short for a profile; none emitted"),
            }
        }

        // Flush memory on shutdown.
        let mut regent = regent.lock().await;
        if let Err(e) = regent.flush_memory().await {
            warn!("memory flush on shutdown failed: {}", e);
        }
        info!("regent loop exited");
    });

    RegentHandle { tx }
}

/// Check if conditions are right for background maintenance work.
///
/// The Regent considers:
/// - Idle time (operator hasn't interacted for IDLE_THRESHOLD_SECS, AND the
///   backend has forwarded no real inference for as long)
/// - No active background task of the same kind already running
/// - Memory pressure isn't critical (don't pile on)
///
/// This is the Regent's harmony decision — she actively chooses when
/// background work fits the system's current state.
#[allow(clippy::too_many_arguments)]
async fn maybe_start_background_work(
    monitor: &Arc<Mutex<SystemMonitor>>,
    inference: &Arc<InferenceBackend>,
    audit_store: &Arc<std::sync::Mutex<AuditStore>>,
    operator_name: &str,
    genesis_prefix: &str,
    dossiers: Option<Arc<crate::routing::DossierCorpus>>,
) {
    let mut mon = monitor.lock().await;

    // Already running a model evaluation — don't pile on. Checked FIRST so
    // that the backend-idle question below is only ever asked when no sweep
    // is running, which is what lets a sweep's own traffic not count.
    if mon.has_active_task(&BackgroundTaskKind::ModelEvaluation) {
        return;
    }

    // Operator quiet is necessary, not sufficient.
    if mon.idle_secs() < IDLE_THRESHOLD_SECS {
        return;
    }

    // The backend must be quiet too. Until 2026-09-10 this gate did not
    // exist, and "idle" meant only that the operator had stopped typing —
    // while the Regent's timer wakes and the officers kept the backend busy
    // regardless. The sweep then loaded eleven models in rotation, three
    // full cycles on 2026-09-09, evicting the working model each time.
    match zp_core::inference_activity::backend_idle_secs() {
        Some(secs) if secs < IDLE_THRESHOLD_SECS => {
            debug!(
                backend_idle_secs = secs,
                "skipping background evaluation — backend served real inference recently"
            );
            return;
        }
        // `None` is a cold process that has never forwarded an inference.
        // Nothing is contending, so a sweep is permissible.
        _ => {}
    }

    // Memory: refuse at High as well as Critical. Loading a 27B model at
    // 80–90% usage is how a process arrives at Critical; the old gate let it.
    // (Quick check without a full snapshot — just read memory.)
    let awareness = mon.snapshot().await;
    if matches!(
        awareness.memory.level,
        crate::context::PressureLevel::High | crate::context::PressureLevel::Critical
    ) {
        debug!(level = ?awareness.memory.level, "skipping background evaluation — memory pressure");
        return;
    }

    // ── Spawn model evaluation sweep ──────────────────────────────
    let cancel_flag = mon.new_cancel_flag();
    // The sweep is told to stop two ways: by the operator (this flag, set by
    // `operator_active`) and by the substrate itself when memory rises under
    // it. The gates above are read once, at the door; the watchdog spawned
    // below is what re-asks the memory question for the hour the sweep runs
    // (`PROBE-HARMONY-2026-09.md` D2).
    let stop = evaluation::StopSignal::new(cancel_flag.clone());
    let stop_for_sweep = stop.clone();
    let stop_for_watchdog = stop.clone();
    let monitor_for_watchdog = monitor.clone();
    let inference_clone = inference.clone();
    let audit_clone = audit_store.clone();
    let operator = operator_name.to_string();
    let prefix = genesis_prefix.to_string();

    info!("regent: system idle, starting background model evaluation sweep");

    // Memory watchdog. Samples at a cadence an order of magnitude finer than
    // the sweep's own unit of work, and exits with it — a watchdog outliving
    // the thing it watches is the next defect along.
    let watchdog = tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(WATCHDOG_INTERVAL_SECS)).await;
            let mut mon = monitor_for_watchdog.lock().await;
            if !mon.has_active_task(&BackgroundTaskKind::ModelEvaluation) {
                break;
            }
            let awareness = mon.snapshot().await;
            drop(mon);
            if matches!(
                awareness.memory.level,
                crate::context::PressureLevel::High | crate::context::PressureLevel::Critical
            ) {
                warn!(
                    level = ?awareness.memory.level,
                    "memory pressure during evaluation sweep — stopping it"
                );
                stop_for_watchdog.memory.store(true, Ordering::Relaxed);
                break;
            }
        }
    });

    let handle = tokio::spawn(async move {
        let emit_receipt: evaluation::ReceiptEmitter = {
            let store = audit_clone.clone();
            Box::new(move |report: &evaluation::EvaluationReport| {
                let entry = zp_audit::UnsealedEntry {
                    actor: zp_core::ActorId::System("regent".to_string()),
                    action: zp_core::AuditAction::SystemEvent {
                        event: format!(
                            "regent:model_evaluated:{} passed={}/{} latency={}ms",
                            report.model,
                            report.passed,
                            report.total_tests,
                            report.total_latency_ms
                        ),
                    },
                    conversation_id: zp_core::ConversationId(
                        uuid::Uuid::parse_str("00000000-0002-7000-8001-000000000001").unwrap(),
                    ),
                    policy_decision: zp_core::PolicyDecision::Allow {
                        conditions: Vec::new(),
                    },
                    policy_module: "regent-evaluation".to_string(),
                    receipt: None,
                };

                if let Ok(mut s) = store.lock() {
                    if let Err(e) = s.append(entry) {
                        warn!("evaluation receipt emission failed: {}", e);
                    }
                }
            })
        };

        // Sweep telemetry goes on the same channel as everything else the
        // loop emits about itself: prefix, space, attributes.
        let events: evaluation::SweepEventSink = {
            let store = audit_clone.clone();
            Arc::new(move |event: String| append_regent_event(&store, event))
        };

        let result = evaluation::run_evaluation_sweep(
            inference_clone,
            operator,
            prefix,
            stop_for_sweep,
            emit_receipt,
            events.clone(),
            dossiers,
        )
        .await;
        watchdog.abort();
        events(evaluation::sweep_ended_event(
            result.stop_reason,
            result.models_evaluated,
            result.total_models_discovered,
            result.total_latency_ms,
        ));
        // Cancelled or complete, the sweep's traffic is over. Anything the
        // proxy sees after this is real work.
        zp_core::inference_activity::note_evaluation_ended();

        if result.stop_reason != evaluation::StopReason::Complete {
            info!(
                evaluated = result.models_evaluated,
                total = result.total_models_discovered,
                reason = result.stop_reason.as_str(),
                "evaluation sweep stopped — partial results on chain"
            );
        } else {
            info!(
                evaluated = result.models_evaluated,
                total_ms = result.total_latency_ms,
                "evaluation sweep completed — all results on chain"
            );
        }
    });

    mon.register_task(BackgroundTask {
        kind: BackgroundTaskKind::ModelEvaluation,
        started_at: chrono::Utc::now(),
        cancel: cancel_flag,
        join_handle: handle,
    });
}

/// Run one cognitive cycle with multi-turn tool calling.
///
/// Lock ordering is load-bearing:
/// - `perceive()` needs `AuditStore` (std::sync::Mutex) via ChainReader.
/// - `reason()` is async (inference call) — cannot hold std::sync::MutexGuard
///   across an await or the future won't be Send.
/// - `executor.execute()` needs `AuditStore` for gate evaluation and receipts.
///
/// Solution: lock regent (tokio::Mutex, Send-safe), then lock audit_store
/// (std::sync::Mutex) only for the sync `perceive()` call, drop it, then
/// call async `reason()` and `execute()` without holding the std guard.
/// Returns a CycleOutcome: Done with response text, or Continue with
/// accumulated tool results for the next cycle in a work arc.
/// Helper: emit a cognitive event if a sender is wired.
fn emit(tx: &Option<EventTx>, event: CognitiveEvent) {
    if let Some(tx) = tx {
        let _ = tx.send(event);
    }
}

// Same eleven collaborators as `start_loop`, borrowed for one cycle.
#[allow(clippy::too_many_arguments)]
async fn run_cycle(
    regent: &Arc<Mutex<Regent>>,
    executor: &Arc<dyn IntentExecutor>,
    audit_store: &Arc<std::sync::Mutex<AuditStore>>,
    audit_reader: &Arc<std::sync::Mutex<AuditStore>>,
    findings: &[Finding],
    initial_input: Option<OperatorInput>,
    event_tx: &Option<EventTx>,
    system_awareness: Option<crate::context::SystemAwareness>,
    delegations: &[DelegationSummary],
    work_arc: Option<WorkArc>,
    prior_response: Option<crate::context::PriorResponse>,
    emission_analyzer: &Arc<std::sync::Mutex<zp_emission_coherence::EmissionAnalyzer>>,
) -> CycleOutcome {
    // Retained for every turn of this cycle. `current_input.take()` below
    // hands the operator's message to perceive exactly once, so that a
    // narration turn is not re-read as a new directive — correct, but it
    // also left later turns with no idea what was asked.
    let cycle_directive: Option<String> = initial_input
        .as_ref()
        .map(|i| i.content.clone())
        // An arc continuation has no input of its own; the directive it is
        // serving belongs to the arc.
        .or_else(|| work_arc.as_ref().and_then(|a| a.directive.clone()));
    let mut current_input = initial_input;
    // If resuming a work arc, seed tool_results with the arc's history
    // so the Regent sees what she's already done across prior cycles.
    let mut tool_results: Vec<ToolResult> = work_arc
        .as_ref()
        .map(|arc| arc.tool_history.clone())
        .unwrap_or_default();

    let cycle_t0 = std::time::Instant::now();
    // Wall-clock start, for reading the chain's effect receipts written
    // during this cycle (Phase 2 L2 reconciliation).
    let cycle_started_at = chrono::Utc::now();
    emit(
        event_tx,
        CognitiveEvent::new(Phase::CycleStart, 0).with_detail(format!(
            "findings={} arc={}",
            findings.len(),
            work_arc.is_some()
        )),
    );

    // Cognitive act accounting (v0, per COGNITIVE-ACT-ACCOUNTING-2026-07.md
    // §6 / BRIEF-cognitive-act-v0-m0-2026-07.md §2). The act receipt cites
    // the composition receipt it reasoned from, so the most recent
    // composition emitted this cycle is tracked here — updated every turn,
    // read at every post-composition exit (including after the loop, for
    // the max-turns fallback path).
    let mut last_composition_hash: Option<String> = None;
    let mut last_composition_summary: Option<crate::context::CompositionSummary> = None;

    for turn in 0..MAX_TOOL_TURNS {
        // Lock the regent first (async-safe tokio Mutex).
        let mut regent_guard = regent.lock().await;
        // The counter lives on Regent and is incremented by `Regent::cycle()`,
        // which this loop does not call — it drives perceive/reason directly.
        // Without this the chain records every autonomous cycle as "cycle 0".
        let cycle_no = regent_guard.begin_cycle(findings);
        debug!(
            cycle = cycle_no,
            turn,
            wake = regent_guard.wake().as_str(),
            "regent cycle starting"
        );

        // ── Perceive ─────────────────────────────────────────────
        let perceive_t0 = std::time::Instant::now();
        let context = {
            let store = match audit_reader.lock() {
                Ok(s) => s,
                Err(e) => {
                    warn!("regent cycle: audit store lock poisoned: {}", e);
                    emit(
                        event_tx,
                        CognitiveEvent::new(Phase::Error, cycle_t0.elapsed().as_millis() as u64)
                            .with_detail("audit store lock poisoned"),
                    );
                    return CycleOutcome::Done(format!("error: audit store lock poisoned: {}", e));
                }
            };
            let chain_reader = ChainReader::new(&store);
            // perceive() is synchronous and reads the chain for seconds
            // (search_chain over 2M rows, three times). Run on a worker, it
            // blocks that worker — and any task resident on it, such as the
            // HTTP connection carrying an operator's `zp did`, is not stolen
            // by the thirteen idle workers beside it. Sampled 2026-11-13:
            // one worker in sqlite3_step, thirteen parked, testify unserved
            // for the length of the scan. `block_in_place` hands this
            // worker's duties to a fresh thread for the duration.
            match tokio::task::block_in_place(|| {
                regent_guard.perceive(
                    &chain_reader,
                    findings,
                    current_input.take(),
                    delegations,
                    system_awareness.clone(),
                    tool_results.clone(),
                    work_arc.clone(),
                    // Mirror: only show prior response on first turn of the cycle.
                    // Subsequent turns (tool dispatch → narration) don't need it.
                    if turn == 0 {
                        prior_response.clone()
                    } else {
                        None
                    },
                    // Unlike the mirror above, this is passed on *every* turn.
                    // It is the one thing a narration turn cannot do without.
                    cycle_directive.clone(),
                )
            }) {
                Ok(ctx) => ctx,
                Err(e) => {
                    warn!("regent perceive failed: {}", e);
                    emit(
                        event_tx,
                        CognitiveEvent::new(Phase::Error, cycle_t0.elapsed().as_millis() as u64)
                            .with_detail(format!("perceive: {}", e)),
                    );
                    return CycleOutcome::Done(format!("error: perceive failed: {}", e));
                }
            }
        };
        let perceive_ms = perceive_t0.elapsed().as_millis() as u64;
        emit(
            event_tx,
            CognitiveEvent::new(Phase::Perceive, perceive_ms).with_detail(format!(
                "chain={} findings={} delegations={} corrections={} prior_tools={}",
                context.recent_chain.len(),
                context.officer_findings.len(),
                context.active_delegations.len(),
                context.standing_corrections.len(),
                context.tool_results.len(),
            )),
        );
        info!(perceive_ms, turn, "regent perceive completed");

        // ── Composition receipt ──────────────────────────────────
        // Chain-anchor the structural composition of Regent's context so
        // future analysis can verify what she was given to reason with
        // per COGNITIVE-INPUT-PLANE-2026-07.md Step 6. Structural only
        // (hashes, counts) — no content bloat on chain per cycle.
        if let Some(ref summary) = context.composition_summary {
            last_composition_hash = emit_composition_receipt(audit_store, summary);
            last_composition_summary = Some(summary.clone());
        }

        // ── Reason (inference) ───────────────────────────────────
        let reason_t0 = std::time::Instant::now();
        emit(
            event_tx,
            CognitiveEvent::new(Phase::InferenceStart, 0).with_detail(format!(
                "model={} turn={}",
                regent_guard.model_label(),
                turn
            )),
        );

        let intent = match regent_guard.reason(&context).await {
            Ok(i) => i,
            Err(e) => {
                warn!("regent reason failed: {}", e);
                emit(
                    event_tx,
                    CognitiveEvent::new(Phase::Error, cycle_t0.elapsed().as_millis() as u64)
                        .with_detail(format!("reason: {}", e)),
                );
                // A cycle where reasoning failed is precisely the kind of
                // act the accounting layer exists to make visible — the
                // exit a bottom-of-function emit would silently drop.
                emit_cognitive_act_receipt(
                    audit_store,
                    last_composition_hash.as_deref(),
                    last_composition_summary.as_ref(),
                    None, // no intent — reasoning never produced one
                    "reason_failed",
                    turn,
                );
                return CycleOutcome::Done(format!("error: reason failed: {}", e));
            }
        };
        let reason_ms = reason_t0.elapsed().as_millis() as u64;
        emit(
            event_tx,
            CognitiveEvent::new(Phase::InferenceEnd, reason_ms)
                .with_detail(format!("intent={}", intent.receipt_event())),
        );
        emit(
            event_tx,
            CognitiveEvent::new(Phase::IntentParsed, 0)
                .with_detail(intent.receipt_event().to_string()),
        );
        info!(
            reason_ms,
            turn,
            intent = intent.receipt_event(),
            "regent reason completed"
        );

        // ── Fallback diagnostics ─────────────────────────────────
        // If cloud inference failed and the backend fell back to local
        // Ollama, drain the event and emit a chain receipt. This makes
        // fallback auditable — the Regent can query her own chain for
        // repeated fallbacks and escalate to the operator.
        if let Some(fb) = regent_guard.inference().take_fallback_event() {
            warn!(
                cloud_provider = %fb.cloud_provider,
                cloud_error = %fb.cloud_error,
                fallback_model = %fb.fallback_model,
                "inference fell back to local Ollama — emitting chain receipt"
            );
            let entry = zp_audit::UnsealedEntry {
                actor: zp_core::ActorId::System("regent".to_string()),
                action: zp_core::AuditAction::SystemEvent {
                    event: format!(
                        "regent:inference:fallback provider={} error={} fallback_model={}",
                        fb.cloud_provider, fb.cloud_error, fb.fallback_model,
                    ),
                },
                conversation_id: zp_core::ConversationId(
                    uuid::Uuid::parse_str("00000000-0002-7000-8001-000000000001").unwrap(),
                ),
                policy_decision: zp_core::PolicyDecision::Allow {
                    conditions: Vec::new(),
                },
                policy_module: "regent-inference".to_string(),
                receipt: None,
            };
            if let Ok(mut s) = audit_store.lock() {
                if let Err(e) = s.append(entry) {
                    warn!("fallback receipt emission failed: {}", e);
                }
            }
        }

        // ── Layer 2 classifier decision ────────────────────────
        // Per INFERENCE-ROUTING-DISCIPLINE-2026-07 §Layer 2 — every
        // inference call generates a classifier decision. Advisory-only
        // in first-shipping: envelopes today are single-model, so every
        // decision is SoleAuthorized. Chain-anchoring even the trivial
        // case builds the empirical foundation for evidence-based
        // routing when multi-model envelopes ship via operator ceremony.
        // Which model actually served this cycle. Captured here because
        // `regent_guard` is dropped below (see the comment at the drop) and
        // the emission-coherence hook that needs it runs after that point.
        // Peeked, not drained — see `InferenceBackend::last_served_model`.
        let served_this_cycle = regent_guard.inference().last_served_model();

        if let Some(decision) = regent_guard.inference().take_classifier_decision() {
            // `prefix + space + JSON`, matching every other emitter on the
            // chain (`cognitive:correction:standing {…}`, `…:violated {…}`).
            //
            // Until 2026-08-06 this one serialized the whole event as bare
            // JSON, with `receipt_type()` — the canonical key, documented and
            // format-tested on `ClassifierDecision` — demoted to a payload
            // field. The receipt-type inventory partitions the chain by leading
            // token, so these registered their first serialized key as a
            // prefix: `{"chosen_model"`, because serde sorts keys and
            // `chosen_model` precedes `class`. They surfaced in a posture check
            // as two receipts with an unrecognized prefix, invisible to every
            // prefix-scoped query in between.
            //
            // `class` and `receipt_type` leave the payload — the prefix now
            // carries both structurally (P4, every bit counts).
            //
            // Forward-only: the two malformed receipts stay on the chain as
            // history. Chain is truth and is not rewritten.
            let payload = serde_json::to_string(&serde_json::json!({
                "decision_id": decision.decision_id,
                "chosen_model": decision.chosen_model,
                "envelope_size": decision.envelope_size,
                "routable_count": decision.routable_count,
                "selection_reason": decision.selection_reason,
                "query_hint": decision.query_hint,
                "timestamp": decision.timestamp,
            }))
            .unwrap_or_else(|_| "{}".to_string());
            let event = format!("{} {}", decision.receipt_type(), payload);
            let entry = zp_audit::UnsealedEntry {
                actor: zp_core::ActorId::System("regent".to_string()),
                action: zp_core::AuditAction::SystemEvent { event },
                conversation_id: zp_core::ConversationId(
                    uuid::Uuid::parse_str("00000000-0002-7000-8001-000000000004").unwrap(),
                ),
                policy_decision: zp_core::PolicyDecision::Allow {
                    conditions: Vec::new(),
                },
                policy_module: "regent-inference-classifier".to_string(),
                receipt: None,
            };
            if let Ok(mut s) = audit_store.lock() {
                if let Err(e) = s.append(entry) {
                    warn!("classifier decision receipt emission failed: {}", e);
                }
            }
        }

        // Post-cycle memory maintenance.
        if let Err(e) = regent_guard.flush_memory().await {
            warn!("memory flush failed: {}", e);
        }

        // Drop regent lock before calling executor (which acquires audit_store).
        drop(regent_guard);

        // ── Enrich browser_use params ────────────────────────────────
        // Small models often emit {"tool":"browser_use"} with no params
        // even when the operator said "navigate to X". Extract the URL
        // from the operator's input and inject it.
        let intent = if let Intent::Execute { tool, params } = &intent {
            if tool == "browser_use" && params.as_object().is_some_and(|m| m.is_empty()) {
                if let Some(ref input) = context.pending_input {
                    // Whatever address the operator named. Whether it may be
                    // opened is the dispatch arm's decision, not this one's.
                    match url_named_in(&input.content) {
                        Some(url) => {
                            info!(%url, "enriching browser_use params from operator input");
                            Intent::Execute {
                                tool: tool.clone(),
                                params: serde_json::json!({
                                    "action": "goto_url",
                                    "url": url,
                                }),
                            }
                        }
                        None => intent,
                    }
                } else {
                    intent
                }
            } else {
                intent
            }
        } else {
            intent
        };

        match &intent {
            Intent::Execute { tool, .. } => {
                emit(
                    event_tx,
                    CognitiveEvent::new(Phase::ToolDispatch, 0)
                        .with_detail(format!("{}  turn={}", tool, turn)),
                );
                let tool_t0 = std::time::Instant::now();

                let mut refused_call: Option<crate::intent::Enactment> = None;
                let (response, succeeded) = match executor.execute(&intent).await {
                    Ok(IntentOutcome::ToolCompleted { tool: _, output }) => {
                        let s = serde_json::to_string_pretty(&output)
                            .unwrap_or_else(|_| output.to_string());
                        (s, true)
                    }
                    Ok(IntentOutcome::ToolDenied { tool, reason }) => {
                        (format!("{} denied: {}", tool, reason), false)
                    }
                    Ok(IntentOutcome::ToolRefusedUnsigned { tool, reason }) => {
                        // Keep the call itself, not just the fact of refusal.
                        if let Intent::Execute { tool: t, params } = &intent {
                            refused_call = Some(crate::intent::Enactment {
                                tool: t.clone(),
                                params: params.clone(),
                            });
                        }
                        (format!("{} refused: {}", tool, reason), false)
                    }
                    Ok(_) => ("completed".to_string(), true),
                    Err(e) => {
                        warn!("tool execution failed: {}", e);
                        (format!("error: tool execution failed: {}", e), false)
                    }
                };
                let tool_ms = tool_t0.elapsed().as_millis() as u64;

                emit(
                    event_tx,
                    CognitiveEvent::new(Phase::ToolComplete, tool_ms)
                        .with_detail(format!("response_len={}", response.len())),
                );

                // Feed result back for the next turn — the Regent will
                // see it and can compose a narration or act again.
                tool_results.push(ToolResult {
                    tool: tool.clone(),
                    output: response,
                    succeeded,
                    refused_call,
                });

                info!(
                    turn,
                    tool_ms, "tool completed — continuing cycle for narration"
                );
                continue;
            }

            Intent::Continue { progress } => {
                // The Regent wants another cycle. Return Continue with
                // accumulated tool results so the arc loop re-enters.
                let total_ms = cycle_t0.elapsed().as_millis() as u64;
                emit(
                    event_tx,
                    CognitiveEvent::new(Phase::CycleEnd, total_ms)
                        .with_detail(format!("continue: {}", progress)),
                );
                info!(
                    turns = turn + 1,
                    total_ms,
                    progress = progress.as_str(),
                    "regent requesting continue"
                );
                // One act per turn within a continuing flow — per
                // COGNITIVE-MODE-AND-AGENCY-2026-07.md §3.1, each turn is
                // one Deliberation; the flow spans them.
                emit_cognitive_act_receipt(
                    audit_store,
                    last_composition_hash.as_deref(),
                    last_composition_summary.as_ref(),
                    Some(intent.receipt_event()),
                    "continue",
                    turn,
                );
                return CycleOutcome::Continue {
                    progress: progress.clone(),
                    tool_results,
                };
            }

            _ => {
                let response = match &intent {
                    Intent::Respond { content, .. } => content.clone(),
                    Intent::Observe { observation } => observation.clone(),
                    Intent::RequestApproval {
                        kind,
                        proposed_action,
                        finding,
                        failed_limb,
                        expected_outcome,
                        draft,
                        enactment,
                        ..
                    } => {
                        // Render the proposal the operator has to act on.
                        // A bare "[approval requested] x: y" was the floor
                        // EXECUTION-AUTHORITY-MODEL Phase 7 forbids — it
                        // names a limitation without giving anything to
                        // approve or reject.
                        let header = match kind {
                            crate::intent::ProposalKind::Action => "PROPOSAL (needs your approval)",
                            crate::intent::ProposalKind::Mechanism => {
                                "PROPOSAL (capability request)"
                            }
                        };
                        let mut out = format!("{header}\n{proposed_action}");
                        if let Some(f) = finding {
                            out.push_str(&format!("\n\nWhy: {f}"));
                        }
                        if let Some(l) = failed_limb {
                            out.push_str(&format!("\nBlocked by: {l}"));
                        }
                        if let Some(o) = expected_outcome {
                            out.push_str(&format!("\nIf approved: {o}"));
                        }
                        if let Some(d) = draft {
                            out.push_str(&format!(
                                "\n\nDraft (unsigned — honoured this session only, \
                                 will not survive a restart):\n{d}"
                            ));
                        }
                        // The call itself, verbatim. A signature authorises an
                        // act, not a description of one, and the operator
                        // cannot weigh what they are not shown — least of all
                        // when the prose and the call come from different
                        // sources and can disagree.
                        if let Some(e) = enactment {
                            out.push_str(&format!(
                                "\n\nWould run: {} {}",
                                e.tool,
                                serde_json::to_string(&e.params)
                                    .unwrap_or_else(|_| "{}".to_string())
                            ));
                        }
                        out
                    }
                    // Rendered before execution, so it must not claim an
                    // outcome execution can refuse. Observed 2026-08-04: a
                    // routing turn produced `remember` with no content, the
                    // executor correctly declined to record it, and this
                    // still told the operator "Noted, under \"unnamed\"" —
                    // a claim of an act that did not happen, in the same
                    // shape the Class 5 verifier exists to catch.
                    Intent::Remember { content, .. } if content.trim().is_empty() => {
                        "I moved to record something and had nothing to record — no \
                         content came through. Tell me what you would like me to keep."
                            .to_string()
                    }
                    Intent::Remember { key, content } => format!(
                        "Noted, under \"{key}\":\n{content}\n\n\
                         Provisional — this is an Observed-stage memory. It \
                         expires in 24 hours unless reinforced, and becomes \
                         durable only through promotion, which reaches \
                         identity-bearing on your signature."
                    ),
                    _ => format!("{:?}", intent.receipt_event()),
                };
                if let Err(e) = executor.execute(&intent).await {
                    warn!("intent execution failed: {}", e);
                }
                let total_ms = cycle_t0.elapsed().as_millis() as u64;

                emit(
                    event_tx,
                    CognitiveEvent::new(Phase::ResponseDelivered, 0)
                        .with_detail(format!("len={}", response.len())),
                );

                // ── Cognitive Self-Observer (P2.2) ──────────────────────
                // Post-emission verification of Regent's response against
                // active standing corrections. Only meaningful for content-
                // bearing intents (Respond / Observe); skip for tool-dispatch
                // envelope strings that aren't operator-facing content.
                if matches!(&intent, Intent::Respond { .. } | Intent::Observe { .. }) {
                    // Ground truth for claim verification, taken from this
                    // cycle directly — never re-derived from the chain.
                    // L0 witnesses for this cycle: `host:spawned` receipts
                    // written since it began. `None` if the reader is
                    // unavailable — the effect check then stays silent
                    // rather than reporting a gap it cannot see.
                    let effects_observed: Option<Vec<String>> = tokio::task::block_in_place(|| {
                        let store = audit_reader.lock().ok()?;
                        let entries = store
                            .search_chain_by_event_prefix("host:spawned", 64)
                            .ok()?;
                        Some(
                            entries
                                .iter()
                                .filter(|e| e.timestamp >= cycle_started_at)
                                .filter_map(|e| match &e.action {
                                    zp_core::AuditAction::SystemEvent { event } => event
                                        .split_whitespace()
                                        .find_map(|kv| kv.strip_prefix("tool="))
                                        .map(|t| t.to_string()),
                                    _ => None,
                                })
                                .collect(),
                        )
                    });
                    let enacted = crate::cognitive_observer::EnactedActs {
                        intent: intent.receipt_event().to_string(),
                        tools_run: tool_results.iter().map(|r| r.tool.clone()).collect(),
                        proposal_emitted: matches!(&intent, Intent::RequestApproval { .. }),
                        effects_observed,
                    };
                    run_cognitive_observer(
                        audit_store,
                        &response,
                        &context.standing_corrections,
                        &enacted,
                    );

                    // Emission-coherence hook (H1/H2/H3) per
                    // REGENT-DOOM-LOOP-DETECTION-2026-07 §Part III. Same
                    // post-emission slot as the cognitive observer. First-
                    // shipping discipline: findings are chain-anchored;
                    // response delivery is unaffected (log-and-continue
                    // for all classes). R1 retry / R2 escalate wiring
                    // lands after false-positive rates are measured.
                    run_emission_coherence(
                        audit_store,
                        emission_analyzer,
                        &response,
                        served_this_cycle.as_ref(),
                    );
                }

                emit(
                    event_tx,
                    CognitiveEvent::new(Phase::CycleEnd, total_ms).with_detail(format!(
                        "turns={} perceive={}ms inference={}ms",
                        turn + 1,
                        perceive_ms,
                        reason_ms
                    )),
                );

                info!(turns = turn + 1, total_ms, "regent cycle complete");
                emit_cognitive_act_receipt(
                    audit_store,
                    last_composition_hash.as_deref(),
                    last_composition_summary.as_ref(),
                    Some(intent.receipt_event()),
                    "done",
                    turn,
                );
                return CycleOutcome::Done(response);
            }
        }
    }

    // Max turns reached — return the last tool result if we have one,
    // otherwise the model kept executing tools without ever narrating.
    let total_ms = cycle_t0.elapsed().as_millis() as u64;
    let fallback = if let Some(last) = tool_results.last() {
        emit(
            event_tx,
            CognitiveEvent::new(Phase::CycleEnd, total_ms).with_detail(format!(
                "max_turns_reached tools_executed={}",
                tool_results.len()
            )),
        );
        info!(
            turns = MAX_TOOL_TURNS,
            tools = tool_results.len(),
            total_ms,
            "regent hit max tool turns — returning last tool output"
        );
        last.output.clone()
    } else {
        emit(
            event_tx,
            CognitiveEvent::new(Phase::CycleEnd, total_ms).with_detail("max_tool_turns_reached"),
        );
        warn!(
            turns = MAX_TOOL_TURNS,
            total_ms, "regent hit max tool turns, forcing stop"
        );
        "error: max tool turns reached".to_string()
    };
    // Only the Execute branch's `continue;` reaches this point — Continue,
    // Done, and the RequestApproval/Observe/other arm of Done all `return`
    // earlier in the loop — so the last intent produced before falling out
    // of the loop was always Execute.
    emit_cognitive_act_receipt(
        audit_store,
        last_composition_hash.as_deref(),
        last_composition_summary.as_ref(),
        Some("execute"),
        "done_fallback",
        MAX_TOOL_TURNS.saturating_sub(1),
    );
    CycleOutcome::Done(fallback)
}

// ── Composition receipt emission (P2.1) ──────────────────────────────────────

/// Emit `cognitive:initiative:warranted` when the Regent wakes without being
/// asked.
///
/// Per `CONVERSATIONAL-INFERENCE-BOUNDARY-2026-08` §"The initiative rule":
/// the Regent does not initiate deepening of the operator relationship, and
/// every unsolicited surfacing carries a warrant traceable to an
/// operator-declared reason — an expiring delegation, a committed deadline,
/// a substrate fault, an upgrade proposal, a declared crisis trigger.
/// Relational maintenance is not a warrant.
///
/// The initiative point is the **wake**, not the send. This loop has three
/// wake sources (see `start`'s docs) and two of them are unsolicited. The
/// timer arm is the one with no operator-declared reason behind it at all:
/// it fires because a duration elapsed. That is emitted honestly as
/// `warrant=none resolvable=false` rather than suppressed.
///
/// Detectability before enforcement, per KEEL §III.19. An unresolvable
/// warrant is not yet refused — it is made countable, so the ratio of
/// warranted to unwarranted initiative is a chain query rather than an
/// opinion. Refusal is a later decision that needs this evidence first.
fn emit_initiative_warrant_receipt(
    audit_store: &Arc<std::sync::Mutex<AuditStore>>,
    source: &str,
    warrant: &str,
    resolvable: bool,
) {
    // The wake source belongs in the family path, not in the payload.
    //
    // A chain event is `<family> <payload>`, and admission classifies on the
    // family alone. While `source` lived in the payload, the timer arm and
    // the finding arm were the same family to every consumer downstream —
    // so `cognitive:initiative:warranted` could only be all-founding or
    // all-evidence, and on ALPHA that meant 21,391 clock ticks would have
    // opened threads alongside 4,261 warranted initiatives.
    //
    // These are not one kind of event with a detail that differs. A wake
    // that traces to an operator-declared severity floor and a wake that
    // traces to a duration elapsing are different things, and the substrate
    // was already saying so in prose. Saying it in the identity lets
    // admission act on it: `:timer` is listed as evidence, the family stays
    // in [founds], and longest-prefix-wins does the rest.
    //
    // `KNOWN_RECEIPT_PREFIXES` matches by `starts_with`, so the existing
    // registration of `cognitive:initiative:warranted` still covers both —
    // this is a narrowing of an already-registered family, not a new one,
    // and not a graduation ceremony.
    let event = format!(
        "cognitive:initiative:warranted:{} warrant={} resolvable={}",
        source, warrant, resolvable,
    );

    let entry = zp_audit::UnsealedEntry {
        actor: zp_core::ActorId::System("regent".to_string()),
        action: zp_core::AuditAction::SystemEvent { event },
        conversation_id: zp_core::ConversationId(
            uuid::Uuid::parse_str("00000000-0002-7000-8001-000000000001").unwrap(),
        ),
        policy_decision: zp_core::PolicyDecision::Allow {
            conditions: Vec::new(),
        },
        policy_module: "regent-initiative".to_string(),
        receipt: None,
    };

    match audit_store.lock() {
        Ok(mut store) => {
            if let Err(e) = store.append(entry) {
                warn!("initiative warrant receipt emission failed: {}", e);
            }
        }
        Err(e) => warn!("initiative warrant: audit store lock poisoned: {}", e),
    }
}

/// Emit `regent:awareness:session_profile` at shutdown.
///
/// Phase 6's long window: each session's medium-window summary lands on
/// chain so the next startup can compare against it. Structural only —
/// counts and deltas — per the same no-content discipline the
/// composition receipt follows.
fn emit_session_profile_receipt(
    audit_store: &Arc<std::sync::Mutex<AuditStore>>,
    profile: &crate::context::SessionProfile,
) {
    let event = format!(
        "regent:awareness:session_profile cycles={} samples={} mem_delta={:.4} \
         mem_rising={} models={} tasks={}",
        profile.cycles,
        profile.samples,
        profile.memory_usage_delta,
        profile.memory_monotonic_rising,
        profile.loaded_model_delta,
        profile.active_task_delta,
    );

    let entry = zp_audit::UnsealedEntry {
        actor: zp_core::ActorId::System("regent".to_string()),
        action: zp_core::AuditAction::SystemEvent { event },
        conversation_id: zp_core::ConversationId(
            uuid::Uuid::parse_str("00000000-0002-7000-8001-000000000001").unwrap(),
        ),
        policy_decision: zp_core::PolicyDecision::Allow {
            conditions: Vec::new(),
        },
        policy_module: "regent-awareness".to_string(),
        receipt: None,
    };

    match audit_store.lock() {
        Ok(mut store) => {
            if let Err(e) = store.append(entry) {
                warn!("session profile receipt emission failed: {}", e);
            } else {
                info!(
                    cycles = profile.cycles,
                    samples = profile.samples,
                    "session profile emitted"
                );
            }
        }
        Err(e) => warn!("session profile: audit store lock poisoned: {}", e),
    }
}

/// Emit a `cognitive:input:composed` chain receipt for a cycle's perception.
///
/// Structural provenance only — matrix version, per-class source hashes, counts.
/// The chain now has verifiable evidence of what Regent was given to reason with
/// at time T, without the chain-bloat cost of storing every prompt.
///
/// Per COGNITIVE-INPUT-PLANE-2026-07.md Step 6.
///
/// Returns the appended entry's chain hash on success (`None` on failure) so
/// callers — namely the cognitive-act receipt (below) — can cite the
/// composition they reasoned from, per
/// COGNITIVE-ACT-ACCOUNTING-2026-07.md §6.
fn emit_composition_receipt(
    audit_store: &Arc<std::sync::Mutex<AuditStore>>,
    summary: &crate::context::CompositionSummary,
) -> Option<String> {
    // Encode summary metadata inline in the event string (existing pattern for
    // chain-anchored regent events — see server::regent::emit_remediation_receipt).
    // `ground=<count>/<violations>/<hash>` sits first among the input classes
    // because it is Tier 1 above corrections — and because the distinction it
    // records is the one that cannot be recovered later. `ground=0/0/` means
    // no bedrock invariant reached this cycle at all, which is a substrate
    // whose premises were never examined; `ground=5/0/<hash>` means they were
    // examined and held. Without the count in the receipt those two are
    // indistinguishable after the fact, and "Regent was reasoning over intact
    // premises" stops being a checkable claim.
    let event = format!(
        "cognitive:input:composed matrix={} ground={}/{}/{} corrections={}/{} findings={}/{} chain={} delegations={} reason={}",
        summary.matrix_version,
        summary.substrate_ground_count,
        summary.substrate_ground_violations,
        &summary.substrate_ground_hash[..summary.substrate_ground_hash.len().min(12)],
        summary.standing_correction_count,
        &summary.standing_corrections_hash[..summary.standing_corrections_hash.len().min(12)],
        summary.officer_finding_count,
        &summary.officer_findings_hash[..summary.officer_findings_hash.len().min(12)],
        summary.recent_chain_count,
        summary.active_delegation_count,
        summary.invocation_reason,
    );

    let entry = zp_audit::UnsealedEntry {
        actor: zp_core::ActorId::System("regent".to_string()),
        action: zp_core::AuditAction::SystemEvent { event },
        conversation_id: zp_core::ConversationId(
            uuid::Uuid::parse_str("00000000-0002-7000-8001-000000000001").unwrap(),
        ),
        policy_decision: zp_core::PolicyDecision::Allow {
            conditions: Vec::new(),
        },
        policy_module: "regent-cognitive-input".to_string(),
        receipt: None,
    };

    match audit_store.lock() {
        Ok(mut store) => match store.append(entry) {
            Ok(appended) => Some(appended.entry_hash),
            Err(e) => {
                warn!("composition receipt emission failed: {}", e);
                None
            }
        },
        Err(e) => {
            warn!("composition receipt: audit store lock poisoned: {}", e);
            None
        }
    }
}

// ── Cognitive act receipt emission (v0) ───────────────────────────────────────

/// Emit a `cognitive:act:recorded` chain receipt at cycle exit.
///
/// v0 per COGNITIVE-ACT-ACCOUNTING-2026-07.md §6 / BRIEF-cognitive-act-v0-m0
/// -2026-07.md §2 and §5: cites the composition receipt this act reasoned
/// from (a cycle-completion record referencing a perception-time one), not
/// emitted beside it. Called at every post-composition exit of `run_cycle` —
/// `reason_failed`, `continue`, `done`, `done_fallback` — so the reason-failed
/// path (the one exit a bottom-of-function emit would silently drop) is
/// covered.
///
/// Structural only — hashes, counts, enums — per the same no-chain-bloat
/// discipline `emit_composition_receipt` follows. `frame`, `suppressed`,
/// `operation` and `flow_ref` from the full Deliberation schema are absent
/// by v0 scope, not by omission; asserted fields (`basis`, `alternatives`,
/// ...) are v1+.
fn emit_cognitive_act_receipt(
    audit_store: &Arc<std::sync::Mutex<AuditStore>>,
    composition_receipt_hash: Option<&str>,
    summary: Option<&crate::context::CompositionSummary>,
    intent_kind: Option<&str>,
    outcome: &str,
    turn: u32,
) {
    // Mode, reason, attended, and sar all derive from the composition this
    // act reasoned from. `summary` should always be `Some` here — the
    // composition receipt is emitted every turn before any of this
    // function's call sites are reached — but degrade structurally rather
    // than panic if a future exit path is added without threading it.
    let (mode, reason, attended, sar) = match summary {
        Some(s) => (
            crate::regent::cognitive_mode(&s.invocation_reason),
            s.invocation_reason.as_str(),
            s.attended_class_count(),
            s.self_authorship_ratio,
        ),
        None => ("unknown", "unknown", 0, 0.0),
    };

    let event = format!(
        "cognitive:act:recorded cycle={} mode={} reason={} intent={} outcome={} turn={} attended={} sar={}",
        composition_receipt_hash.unwrap_or("none"),
        mode,
        reason,
        intent_kind.unwrap_or("none"),
        outcome,
        turn,
        attended,
        sar,
    );

    let entry = zp_audit::UnsealedEntry {
        actor: zp_core::ActorId::System("regent".to_string()),
        action: zp_core::AuditAction::SystemEvent { event },
        conversation_id: zp_core::ConversationId(
            uuid::Uuid::parse_str("00000000-0002-7000-8001-000000000001").unwrap(),
        ),
        policy_decision: zp_core::PolicyDecision::Allow {
            conditions: Vec::new(),
        },
        policy_module: "regent-cognitive-act".to_string(),
        receipt: None,
    };

    match audit_store.lock() {
        Ok(mut store) => {
            if let Err(e) = store.append(entry) {
                warn!("cognitive act receipt emission failed: {}", e);
            }
        }
        Err(e) => {
            warn!("cognitive act receipt: audit store lock poisoned: {}", e);
        }
    }
}

// ── Cognitive Self-Observer runtime (P2.2) ───────────────────────────────────

/// Chain-anchor the moment operator-directed work begins.
///
/// # Why this exists
///
/// `admission.toml` lists `regent:arc` under `[founds]` with the note "a work
/// arc opening is the closest thing the substrate has to 'a piece of work
/// started'". Nothing ever emitted one. The only receipt matching that key
/// was `regent:arc:stalled`, so the substrate recorded that work *failed to
/// progress* and never that work *began* — and on ALPHA 2026-09-08 the three
/// signal-founded trajectories in an 862,000-entry chain were all stalls.
///
/// `Phase::ArcStart` already existed and went to the cockpit event channel.
/// The opening was observable and unrecorded, which is the difference between
/// a UI affordance and substrate memory: when the Regent was asked what had
/// been going on, she answered "no mechanism", correctly, because operator
/// work left no trace that could found a thread.
///
/// The directive rides in the payload as free-form detail rather than as a
/// `key=value` attribute, because it is prose and the parsing rule in
/// `zp_core::event` gives a value one token. `derive_trajectory_title` reads
/// that detail, so a thread opened by real work is named after the work
/// instead of after the receipt family that happened to found it.
fn emit_arc_opened_receipt(
    audit_store: &Arc<std::sync::Mutex<AuditStore>>,
    directive: Option<&str>,
    progress: &str,
) {
    // Prefer the operator's own words. `progress` is the Regent's first-cycle
    // restatement and is the honest fallback when no directive was carried.
    let subject = directive
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .unwrap_or(progress);
    let event = format!(
        "regent:arc:opened cycles=0 {}",
        crate::text::preview(subject, 160)
    );
    let entry = zp_audit::UnsealedEntry {
        actor: zp_core::ActorId::System("regent".to_string()),
        action: zp_core::AuditAction::SystemEvent { event },
        conversation_id: zp_core::ConversationId(
            uuid::Uuid::parse_str("00000000-0002-7000-8001-000000000001").unwrap(),
        ),
        policy_decision: zp_core::PolicyDecision::Allow {
            conditions: Vec::new(),
        },
        policy_module: "regent-work-arc".to_string(),
        receipt: None,
    };
    match audit_store.lock() {
        Ok(mut store) => {
            if let Err(e) = store.append(entry) {
                warn!("arc opened receipt emission failed: {}", e);
            }
        }
        Err(e) => warn!("arc opened receipt: audit store lock poisoned: {}", e),
    }
}

/// Receipt families for the five ways a work arc ends.
///
/// Siblings rather than one `regent:arc:closed outcome=…` family, per
/// `OUTCOME-RECORDING-2026-09.md` D3: `regent:arc:stalled` was already
/// registered, admitted as friction, and used as a parsing fixture, and
/// migrating a family with live readers to gain tidiness is the half-state
/// `CLAUDE.md` warns about. Every sibling still matches the `regent:arc:`
/// prefix that founds a trajectory.
const ARC_COMPLETED: &str = "regent:arc:completed";
const ARC_STALLED: &str = "regent:arc:stalled";
const ARC_BUDGET_EXHAUSTED: &str = "regent:arc:budget_exhausted";
const ARC_PREEMPTED: &str = "regent:arc:preempted";
const ARC_INTERRUPTED: &str = "regent:arc:interrupted";

/// Append a `SystemEvent` in the Regent's namespace.
///
/// The three arc emitters and the evaluation sweep were each open-coding the
/// same `UnsealedEntry`; the sweep's telemetry made it four, which is where a
/// shape stops being a coincidence. Failures log and continue: these are
/// records of something that already happened, and refusing here would arrest
/// the loop over a receipt (`chain_seal` governs the pre-effect appends).
fn append_regent_event(audit_store: &Arc<std::sync::Mutex<AuditStore>>, event: String) {
    let entry = zp_audit::UnsealedEntry {
        actor: zp_core::ActorId::System("regent".to_string()),
        action: zp_core::AuditAction::SystemEvent { event },
        conversation_id: zp_core::ConversationId(
            uuid::Uuid::parse_str("00000000-0002-7000-8001-000000000001").unwrap(),
        ),
        policy_decision: zp_core::PolicyDecision::Allow {
            conditions: Vec::new(),
        },
        policy_module: "regent-work-arc".to_string(),
        receipt: None,
    };
    match audit_store.lock() {
        Ok(mut store) => {
            if let Err(e) = store.append(entry) {
                warn!("regent event append failed: {}", e);
            }
        }
        Err(e) => warn!("regent event append: audit store lock poisoned: {}", e),
    }
}

/// The event string for an arc's terminal receipt.
///
/// `cycles` / `tools` / `tools_failed` on every sibling, so "ended" and "ended
/// having achieved something" are distinguishable without reading the arc's
/// prose — `tools_failed` is readable only because `ToolResult.succeeded`
/// already carried the fact that nothing put on chain (the gap
/// `regent:tool:failed:*` closes at the dispatch site).
///
/// Pure, so the grammar is testable without an audit store.
fn arc_terminal_event(family: &str, arc: &WorkArc, extra: Option<&str>) -> String {
    let failed = arc.tool_history.iter().filter(|t| !t.succeeded).count();
    let mut event = format!(
        "{} cycles={} tools={} tools_failed={}",
        family,
        arc.cycles_completed,
        arc.tool_history.len(),
        failed
    );
    if let Some(extra) = extra {
        event.push(' ');
        event.push_str(extra);
    }
    event
}

/// Chain-anchor how an arc ended.
///
/// A stall was the only ending the chain recorded until 2026-09-17: an arc
/// that completed, ran out of budget, was preempted by the operator or was
/// cut short by shutdown left an `info!` in a log that rotates and an
/// ephemeral cockpit event, so the substrate's record showed work opening and
/// then simply ceasing — indistinguishable from work still running. Per
/// `OUTCOME-RECORDING-2026-09.md` §III.19 is the governing claim: an ending
/// nobody can see is the silence, not the ending.
fn emit_arc_terminal_receipt(
    audit_store: &Arc<std::sync::Mutex<AuditStore>>,
    family: &str,
    arc: &WorkArc,
    extra: Option<&str>,
) {
    append_regent_event(audit_store, arc_terminal_event(family, arc, extra));
}

// ── Enactment of granted approvals ───────────────────────────────────────────

/// Turn operator signatures into substrate acts.
///
/// # Why this exists
///
/// Observed 2026-07-31. A proposal was escalated, queued, rendered, granted,
/// and chain-anchored — and the standing correction it proposed was never
/// created. `ApprovalIndex` appeared in exactly two places outside its own
/// module, both HTTP handlers, and `regent:approval:granted` was read only to
/// stop resolved requests showing in the queue. Nothing consumed a grant.
///
/// The operator signed and the system did not act. That is the mirror of the
/// defect that produced the proposal in the first place — a claimed act
/// without authority, then authority without an act — and it is the worse
/// half, because the first was caught by a verifier and this one presented as
/// success at every visible surface: the queue emptied, the receipt anchored,
/// the command printed a tick.
///
/// # Why it dispatches rather than reasons
///
/// The enactment carried on the request is dispatched verbatim. No model is
/// consulted. The operator signed a specific call, and re-deriving that call
/// from the proposal's prose at enactment time would reintroduce exactly the
/// confabulation surface the Class 5 verifier exists to catch — with the
/// operator's signature already attached to it.
///
/// # Runs on the idle tick
///
/// Called from the message loop, which ticks every ~60s with empty content,
/// so an approval signed while nothing else is happening is honoured within
/// the minute rather than waiting for the next conversation.
async fn drain_enactable_approvals(
    audit_store: &Arc<std::sync::Mutex<AuditStore>>,
    executor: &Arc<dyn IntentExecutor>,
) {
    let work: Vec<(String, crate::intent::Enactment)> = {
        let store = match audit_store.lock() {
            Ok(s) => s,
            Err(e) => {
                warn!("approval enactment: audit store lock poisoned: {}", e);
                return;
            }
        };
        let mut entries = Vec::new();
        for prefix in crate::approvals::WINDOW_PREFIXES {
            entries.extend(
                store
                    .search_chain_by_event_prefix(prefix, 1024)
                    .unwrap_or_default(),
            );
        }
        crate::approvals::ApprovalIndex::build(&entries)
            .enactable()
            .iter()
            .filter_map(|r| r.enactment.clone().map(|e| (r.request_hash.clone(), e)))
            .collect()
    };

    if work.is_empty() {
        return;
    }

    for (request_hash, enactment) in work {
        let short = &request_hash[..12.min(request_hash.len())];
        info!(
            tool = %enactment.tool,
            request = short,
            "enacting granted approval"
        );

        let intent = Intent::Execute {
            tool: enactment.tool.clone(),
            params: enactment.params.clone(),
        };

        // The gate still runs. An operator's signature authorises the act; it
        // does not exempt it from policy, and a disagreement between the two
        // is worth a receipt rather than a bypass.
        let outcome = match executor.execute(&intent).await {
            Ok(IntentOutcome::ToolCompleted { .. }) => "completed".to_string(),
            Ok(IntentOutcome::ToolDenied { reason, .. }) => {
                warn!(
                    tool = %enactment.tool,
                    request = short,
                    reason = %reason,
                    "granted approval denied at the gate — operator authority and \
                     gate policy disagree about the same act"
                );
                format!("denied: {reason}")
            }
            Ok(_) => "unexpected_outcome".to_string(),
            Err(e) => {
                warn!(
                    tool = %enactment.tool,
                    request = short,
                    "enactment failed: {}", e
                );
                format!("error: {e}")
            }
        };

        // Receipt regardless of outcome. A failed enactment that leaves no
        // trace would be retried on every tick forever, and an operator
        // reading the chain would see a grant with nothing after it — the
        // same silence this function was written to end.
        let event =
            crate::approvals::enacted_event_string(&request_hash, &enactment.tool, &outcome);
        let entry = zp_audit::UnsealedEntry {
            actor: zp_core::ActorId::System("regent".to_string()),
            action: zp_core::AuditAction::SystemEvent { event },
            conversation_id: zp_core::ConversationId(
                uuid::Uuid::parse_str("00000000-0002-7000-8001-000000000001").unwrap(),
            ),
            policy_decision: zp_core::PolicyDecision::Allow {
                conditions: Vec::new(),
            },
            policy_module: "regent-approval-enactment".to_string(),
            receipt: None,
        };
        match audit_store.lock() {
            Ok(mut store) => {
                if let Err(e) = store.append(entry) {
                    warn!("enactment receipt emission failed: {}", e);
                }
            }
            Err(e) => warn!("enactment receipt: audit store lock poisoned: {}", e),
        }
    }
}

/// Emit chain receipts for act claims the cycle's own record contradicts.
///
/// Runs on every content-bearing response, independent of the standing
/// correction corpus, because its ground truth is the cycle rather than the
/// corpus. Emits nothing when the response is clean — unlike the corrections
/// observer, which anchors a summary every time. The asymmetry is deliberate:
/// the corrections observer's summary proves *it ran* against a corpus that
/// may be empty, whereas this check's inputs are always present, so a receipt
/// here always means a real divergence.
///
/// Per `COGNITIVE-SELF-OBSERVER-2026-07.md` §"Class 5 — Commitment claims".
/// Detection only in this slice: the finding is chain-anchored and logged, and
/// the response still reaches the operator unaltered. Suppression, annotation,
/// and escalation to the propose tier are the natural next moves and are
/// deliberately not taken here — rewriting an emitted response is an authority
/// decision (P9), not an observer's call to make on its own.
fn emit_unbacked_claim_receipts(
    audit_store: &Arc<std::sync::Mutex<AuditStore>>,
    response: &str,
    enacted: &crate::cognitive_observer::EnactedActs,
) -> (usize, usize) {
    let claims = crate::cognitive_observer::verify_claims(response, enacted);
    let effects_checked = enacted
        .effects_observed
        .as_ref()
        .map(|_| {
            enacted
                .tools_run
                .iter()
                .filter(|t| crate::cognitive_observer::SPAWNING_TOOLS.contains(&t.as_str()))
                .count()
        })
        .unwrap_or(0);
    if claims.is_empty() {
        return (0, effects_checked);
    }

    for c in &claims {
        warn!(
            kind = ?c.kind,
            phrase = %c.matched_phrase,
            intent = %c.intent,
            tools_run = c.tools_run.len(),
            severity = ?c.severity,
            excerpt = %c.excerpt,
            "regent claimed an act this cycle did not perform"
        );
    }

    let mut store = match audit_store.lock() {
        Ok(s) => s,
        Err(e) => {
            warn!("unbacked claim receipt: audit store lock poisoned: {}", e);
            return (claims.len(), effects_checked);
        }
    };
    for c in &claims {
        let entry = zp_audit::UnsealedEntry {
            actor: zp_core::ActorId::System("regent".to_string()),
            action: zp_core::AuditAction::SystemEvent {
                // A narrated-tool gap carries `regent:confabulation_gap:`,
                // the prefix reserved for this class and probed by Gate 4.
                // The other kinds keep `cognitive:claim:unbacked`: an
                // over-claim about enactment or a pending ceremony is an
                // observer finding about the response, while naming a tool a
                // cycle never dispatched is the confabulation class the
                // trajectory document asks the substrate to witness.
                event: match c.kind {
                    crate::cognitive_observer::ClaimKind::NarratedTool => {
                        crate::cognitive_observer::confabulation_gap_event_string(c)
                    }
                    _ => crate::cognitive_observer::unbacked_claim_event_string(c),
                },
            },
            conversation_id: zp_core::ConversationId(
                uuid::Uuid::parse_str("00000000-0002-7000-8001-000000000001").unwrap(),
            ),
            policy_decision: zp_core::PolicyDecision::Allow {
                conditions: Vec::new(),
            },
            policy_module: "cognitive-self-observer".to_string(),
            receipt: None,
        };
        if let Err(e) = store.append(entry) {
            warn!("unbacked claim receipt emission failed: {}", e);
        }
    }
    (claims.len(), effects_checked)
}

/// Run the Cognitive Self-Observer against Regent's response and chain-anchor
/// findings.
///
/// Emits one `cognitive:correction:violated` receipt per detected violation,
/// plus one `cognitive:observer:verified` summary receipt documenting what
/// was checked. The summary is emitted even when there are no violations —
/// chain-anchored evidence that the observer ran.
///
/// Per COGNITIVE-SELF-OBSERVER-2026-07.md §"Report" and §"Provenance".
fn run_cognitive_observer(
    audit_store: &Arc<std::sync::Mutex<AuditStore>>,
    response: &str,
    corrections: &[crate::corrections::ActiveStandingCorrection],
    enacted: &crate::cognitive_observer::EnactedActs,
) {
    // Class 5 (enactment subset) runs first and unconditionally. Its ground
    // truth is the cycle's own record, not the correction corpus, so an empty
    // corpus must not skip it — which is exactly what would have happened had
    // this been folded in below the fast path. See
    // `cognitive_observer.rs` §"Class 5 (enactment subset)".
    let (unbacked, effects_checked) = emit_unbacked_claim_receipts(audit_store, response, enacted);

    // Liveness (Phase 2, 2026-11-25). Until now an empty correction corpus
    // skipped the summary receipt, so on a substrate with no standing
    // corrections the observer was invisible by construction: the sandwich
    // check read "23 compositions, 2 verifications" while the observer had
    // run on every content cycle. An observer that leaves no trace is
    // indistinguishable from one that is off. The summary now always lands,
    // carrying the Class 5 tally; the cost is one row per content-bearing
    // cycle, not per tick.
    let report = crate::cognitive_observer::verify_against_corrections(response, corrections);
    let liveness_tail = format!(
        " claims_unbacked={} effects_checked={} tools_run={}",
        unbacked,
        effects_checked,
        enacted.tools_run.len()
    );

    if !report.is_clean() {
        info!(
            violations = report.violations.len(),
            corrections = report.corrections_checked,
            patterns = report.patterns_checked,
            max_severity = ?report.max_severity,
            "cognitive observer flagged violations"
        );
    }

    // Emit per-violation receipts first, then the summary.
    let mut store_guard = match audit_store.lock() {
        Ok(s) => s,
        Err(e) => {
            warn!("observer receipt: audit store lock poisoned: {}", e);
            return;
        }
    };

    for violation in &report.violations {
        let event = crate::cognitive_observer::violation_event_string(violation);
        let entry = zp_audit::UnsealedEntry {
            actor: zp_core::ActorId::System("regent".to_string()),
            action: zp_core::AuditAction::SystemEvent { event },
            conversation_id: zp_core::ConversationId(
                uuid::Uuid::parse_str("00000000-0002-7000-8001-000000000001").unwrap(),
            ),
            policy_decision: zp_core::PolicyDecision::Allow {
                conditions: Vec::new(),
            },
            policy_module: "cognitive-self-observer".to_string(),
            receipt: None,
        };
        if let Err(e) = store_guard.append(entry) {
            warn!("violation receipt emission failed: {}", e);
        }
    }

    // Summary always — chain-anchored proof the observer ran.
    let summary_event = format!(
        "{}{}",
        crate::cognitive_observer::summary_event_string(&report),
        liveness_tail
    );
    let summary_entry = zp_audit::UnsealedEntry {
        actor: zp_core::ActorId::System("regent".to_string()),
        action: zp_core::AuditAction::SystemEvent {
            event: summary_event,
        },
        conversation_id: zp_core::ConversationId(
            uuid::Uuid::parse_str("00000000-0002-7000-8001-000000000001").unwrap(),
        ),
        policy_decision: zp_core::PolicyDecision::Allow {
            conditions: Vec::new(),
        },
        policy_module: "cognitive-self-observer".to_string(),
        receipt: None,
    };
    if let Err(e) = store_guard.append(summary_entry) {
        warn!("observer summary receipt emission failed: {}", e);
    }
}

/// Emission-coherence hook — runs H1/H2/H3 heuristics against Regent's
/// response and chain-anchors the outcome per REGENT-DOOM-LOOP-DETECTION-
/// 2026-07 §Part III (receipt shapes) and §Part IV (immediate shipping
/// discipline: instrumentation before remediation).
///
/// Emits at most one summary receipt per cycle plus one per-finding receipt
/// per fired heuristic. When no heuristic fires, no receipts are emitted
/// (chain hygiene — silent-when-clean matches CSO's fast path).
///
/// Current shipping shape does NOT gate delivery on the outcome. R1 retry
/// and R2 escalate wiring lands once the substrate has accumulated enough
/// evidence to calibrate false-positive rates per DL6 in Part IX.
///
/// Token IDs and log-probs are unavailable at this integration site today:
/// - `token_ids: &[]` — H1's token-level n-gram check silently skips
///   (word-level check still runs against the response text).
/// - `log_probs: None` — H3 silently skips regardless of baseline
///   availability. **This is a protocol blocker, not an oversight.** The
///   Regent's local path speaks Ollama's native `/api/chat`, which returns
///   no per-token log-probabilities at all; surfacing them means the hot
///   path speaks OpenAI-compat locally, which is a decision about the
///   canonical inference layer rather than a field to fill in. See
///   `MODEL-ADMISSION-PIPELINE-2026-08.md` §10.4.
///
/// Model identity **is** now threaded (2026-08-18), per
/// INFERENCE-ROUTING-DISCIPLINE-2026-07 §Layer 1. This changes no behaviour
/// on its own — H3 still skips on absent log-probs — and was landed
/// separately for exactly that reason: it is owed by Layer 1 independently
/// of H3, and folding it into a protocol migration would have hidden a
/// correctness fix inside an architecture change.
fn run_emission_coherence(
    audit_store: &Arc<std::sync::Mutex<AuditStore>>,
    analyzer: &Arc<std::sync::Mutex<zp_emission_coherence::EmissionAnalyzer>>,
    response: &str,
    served: Option<&crate::inference::ServedModel>,
) {
    // Before 2026-08-18 this was the literal string "unknown", which no
    // dossier carries — so the H3 baseline lookup could not match even with
    // a calibrated baseline present. That was a gate nobody had counted.
    //
    // `effective()` falls back to the requested model when the backend
    // reports none; `None` here means no call completed this cycle, which is
    // distinct from a call that declined to name its model.
    let model = served.map(|s| s.effective()).unwrap_or("unknown");

    let em_response = zp_emission_coherence::Response {
        cycle_id: "regent",
        model,
        token_ids: &[],
        text: response,
        log_probs: None,
        sampling_params: zp_emission_coherence::SamplingParams::default(),
    };

    let outcome = match analyzer.lock() {
        Ok(mut guard) => guard.analyze(&em_response),
        Err(e) => {
            warn!("emission-coherence analyzer lock poisoned: {}", e);
            return;
        }
    };

    // Silent when clean.
    if outcome.findings.is_empty() {
        return;
    }

    info!(
        findings = outcome.findings.len(),
        response_class = ?outcome.response_class,
        receipt_family = ?outcome.receipt_family,
        "emission-coherence flagged"
    );

    let mut store_guard = match audit_store.lock() {
        Ok(s) => s,
        Err(e) => {
            warn!(
                "emission-coherence receipt: audit store lock poisoned: {}",
                e
            );
            return;
        }
    };

    // Per-finding receipts.
    //
    // `prefix + space + JSON`. These emitted bare JSON until 2026-08-06, so the
    // receipt-type inventory bucketed them under their first serialized key —
    // `{"class"`, serde sorting alphabetically — and no prefix-scoped query
    // could reach them. Same defect the Layer 2 classifier receipts carried,
    // found in the same posture check. `class` leaves the payload; the prefix
    // now carries it.
    for finding in &outcome.findings {
        let payload = match serde_json::to_string(&serde_json::json!({
            "heuristic": finding.name,
            "severity": finding.severity,
            "evidence": finding.evidence,
        })) {
            Ok(s) => s,
            Err(e) => {
                warn!("emission-coherence event serialization failed: {}", e);
                continue;
            }
        };
        let event = format!("emission_coherence:finding {}", payload);
        let entry = zp_audit::UnsealedEntry {
            actor: zp_core::ActorId::System("regent".to_string()),
            action: zp_core::AuditAction::SystemEvent { event },
            conversation_id: zp_core::ConversationId(
                uuid::Uuid::parse_str("00000000-0002-7000-8001-000000000002").unwrap(),
            ),
            policy_decision: zp_core::PolicyDecision::Allow {
                conditions: Vec::new(),
            },
            policy_module: "regent-emission-coherence".to_string(),
            receipt: None,
        };
        if let Err(e) = store_guard.append(entry) {
            warn!("emission-coherence finding receipt emission failed: {}", e);
        }
    }

    // Summary receipt — prefixed, per the note on the per-finding loop above.
    //
    // `receipt_family` / `receipt_type` stay in the payload: unlike the
    // classifier case they describe the *emission being analysed*, not this
    // receipt, so they are cargo rather than identity.
    let summary_payload = match serde_json::to_string(&serde_json::json!({
        "receipt_family": outcome.receipt_family,
        "receipt_type": outcome.receipt_family.receipt_type(),
        "response_class": outcome.response_class,
        "cycle_id": outcome.cycle_id,
        "model": outcome.model,
        "finding_count": outcome.findings.len(),
        "deliverable": outcome.deliverable,
    })) {
        Ok(s) => s,
        Err(e) => {
            warn!("emission-coherence summary serialization failed: {}", e);
            return;
        }
    };
    let summary_event = format!("emission_coherence:summary {}", summary_payload);
    let summary_entry = zp_audit::UnsealedEntry {
        actor: zp_core::ActorId::System("regent".to_string()),
        action: zp_core::AuditAction::SystemEvent {
            event: summary_event,
        },
        conversation_id: zp_core::ConversationId(
            uuid::Uuid::parse_str("00000000-0002-7000-8001-000000000002").unwrap(),
        ),
        policy_decision: zp_core::PolicyDecision::Allow {
            conditions: Vec::new(),
        },
        policy_module: "regent-emission-coherence".to_string(),
        receipt: None,
    };
    if let Err(e) = store_guard.append(summary_entry) {
        warn!("emission-coherence summary receipt emission failed: {}", e);
    }
}

#[cfg(test)]
mod arc_terminal_tests {
    use super::*;
    use crate::context::{SettlementState, ToolResult};

    fn arc(cycles: u32, results: &[bool]) -> WorkArc {
        WorkArc {
            progress: "compact the chain".into(),
            cycles_completed: cycles,
            max_cycles: MAX_ARC_CYCLES,
            tool_history: results
                .iter()
                .map(|ok| ToolResult {
                    tool: "chain_query".into(),
                    output: String::new(),
                    succeeded: *ok,
                    refused_call: None,
                })
                .collect(),
            stall_count: 0,
            directive: None,
            waypoints: Vec::new(),
            destination_hypotheses: Vec::new(),
            settlement: SettlementState::Open,
        }
    }

    #[test]
    fn every_terminal_family_carries_the_same_three_counts() {
        for family in [
            ARC_COMPLETED,
            ARC_STALLED,
            ARC_BUDGET_EXHAUSTED,
            ARC_PREEMPTED,
            ARC_INTERRUPTED,
        ] {
            let ev = arc_terminal_event(family, &arc(3, &[true, false, true]), None);
            assert_eq!(ev, format!("{family} cycles=3 tools=3 tools_failed=1"));
        }
    }

    #[test]
    fn the_families_share_the_prefix_that_founds_a_trajectory() {
        for family in [
            ARC_COMPLETED,
            ARC_STALLED,
            ARC_BUDGET_EXHAUSTED,
            ARC_PREEMPTED,
            ARC_INTERRUPTED,
        ] {
            assert!(family.starts_with("regent:arc:"), "{family}");
        }
    }

    #[test]
    fn extra_is_appended_as_one_more_attribute() {
        let ev = arc_terminal_event(ARC_PREEMPTED, &arc(1, &[]), Some("by=operator_input"));
        assert_eq!(
            ev,
            "regent:arc:preempted cycles=1 tools=0 tools_failed=0 by=operator_input"
        );
        // The pin in `chain_events_carry_a_prefix`: family, then a space.
        let (family, rest) = ev.split_once(' ').unwrap();
        assert_eq!(family, ARC_PREEMPTED);
        assert!(rest.starts_with("cycles="));
    }

    #[test]
    fn an_arc_that_ran_nothing_says_so_rather_than_omitting_the_field() {
        let ev = arc_terminal_event(ARC_COMPLETED, &arc(0, &[]), None);
        assert!(ev.contains("tools=0 tools_failed=0"), "{ev}");
    }
}

/// The first web address named in `text`, if there is one.
///
/// An explicit `http://` or `https://` address is returned as written. A bare
/// host (`example.org`, `example.org/status`) gets `https://`. A token whose
/// last label is a file extension (`config.toml`, `main.rs`) is not a host.
///
/// This only recovers what the operator asked for. It grants nothing: the
/// `browser_use` dispatch arm decides whether the address may be opened.
fn url_named_in(text: &str) -> Option<String> {
    const NOT_A_SITE: &[&str] = &[
        "toml", "json", "md", "rs", "txt", "js", "html", "py", "sh", "yml", "yaml", "lock", "log",
        "db", "pdf", "csv",
    ];
    const EDGE_PUNCTUATION: &[char] = &[
        '"', '\'', '`', '(', ')', '<', '>', '[', ']', ',', '.', ';', ':', '!', '?',
    ];
    for raw in text.split_whitespace() {
        let token = raw.trim_matches(EDGE_PUNCTUATION);
        let lower = token.to_ascii_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") {
            return Some(token.to_string());
        }
        let host = lower.split('/').next().unwrap_or("");
        let mut labels = host.rsplit('.');
        let tld = labels.next().unwrap_or("");
        let has_name = labels.next().is_some_and(|label| !label.is_empty());
        let host_shaped = host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
        let tld_shaped = tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic());
        if has_name && host_shaped && tld_shaped && !NOT_A_SITE.contains(&tld) {
            return Some(format!("https://{token}"));
        }
    }
    None
}

#[cfg(test)]
mod url_named_in_tests {
    use super::url_named_in;

    #[test]
    fn an_explicit_address_is_returned_as_written() {
        assert_eq!(
            url_named_in("please open https://example.org/Status."),
            Some("https://example.org/Status".to_string())
        );
    }

    #[test]
    fn a_bare_host_gets_https() {
        assert_eq!(
            url_named_in("navigate to example.org"),
            Some("https://example.org".to_string())
        );
        assert_eq!(
            url_named_in("check (example.org/status), then report"),
            Some("https://example.org/status".to_string())
        );
    }

    #[test]
    fn file_names_versions_and_abbreviations_are_not_hosts() {
        for text in [
            "read config.toml and main.rs",
            "we are on v0.1.0, e.g. the current build",
            "hi",
            "",
        ] {
            assert_eq!(url_named_in(text), None, "{text:?}");
        }
    }
}
