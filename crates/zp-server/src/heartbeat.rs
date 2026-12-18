//! The deadman pulse: the substrate asserting, on a fixed cadence, that it is
//! observing — and probing the one dependency it cannot report on itself.
//!
//! # Why silence has to be the alarm
//!
//! Every defect found on 2026-09-08/09 was absence read as presence. A P2
//! check that could not tell tampering from a float parser. An admission key
//! reported absent when it was unreachable. `proposals=0` meaning both
//! "nothing to propose" and "forbidden to propose". A census printing a
//! verdict over an 11%-complete walk. In each, silence defaulted to fine.
//!
//! A deadman pulse inverts that. Health is asserted, not assumed, and its
//! absence is a fact with a duration rather than a hole nobody can see. If
//! `zp serve` is down for six hours the chain currently just... lacks entries,
//! and nothing distinguishes that from a quiet night. With a pulse at a known
//! cadence, a reader computes expected against actual and the substrate can
//! say when it was not observing. See `tools/chain-check/heartbeat_gaps.py`.
//!
//! The substrate holds both conventions today and it is worth being explicit
//! about which applies here. Officer attestations say "silence is not
//! approval; the chain must carry explicit sign-off". The arc-stall receipt
//! says "Silence here is health". For liveness only the first is coherent: a
//! mechanism whose absence looks like health is not a mechanism.
//!
//! # Why the inference probe rides along
//!
//! Asked why Ollama was failing, the Regent answered with the inference error
//! itself — she cannot diagnose a fault in the thing she thinks with, and no
//! amount of capability changes that. It is the one fault class that must be
//! observed by something that does not reason.
//!
//! The workspace had exactly one runtime probe, for chain reads. The
//! substrate checked that it could read its own memory every sixty seconds
//! and never checked whether it could think. Ollama appeared only as a URL in
//! `proxy.rs` and in first-run detection.
//!
//! # Registration: why the probe also speaks the tool-lifecycle vocabulary
//!
//! Ollama existed in this substrate only as a *provider* — a row in the proxy
//! catalogue and a URL in config. The lifecycle machinery that makes a thing
//! governable is keyed on *tools*: `derive_system_state` reduces `tool:*`
//! receipts into a `ToolPhase`, `ToolPhase::should_auto_recover` is true for
//! `Down`, and Forge watches `tool:health:down:` and turns it into a
//! `ProposedMutation::RestartTool`. All of that was already built. Ollama was
//! simply not in the vocabulary, so `derive_system_state` had no entry for it
//! and Forge had nothing to watch.
//!
//! So the probe emits twice, into two conversations, and the split is the point:
//!
//! - The **heartbeat conversation** gets `inference:verified` /
//!   `inference:unresponsive` every cycle. That is the *level* — a sample at a
//!   known cadence, whose absence `heartbeat_gaps.py` can measure.
//! - The **tool-lifecycle conversation** gets `tool:health:{up,down}:ollama` on
//!   *transition*, plus a re-assertion every `LIFECYCLE_REASSERT_SECS`. That is
//!   what `derive_system_state` is: a newest-event-wins state machine that wants
//!   edges, not samples.
//!
//! Level-triggering into the lifecycle conversation was the obvious thing and it
//! is wrong. That consumer reads a fixed 2,000-entry window; 1,440 health
//! receipts a day would evict every other tool's `configured` / `preflight` /
//! `launched` history inside two days and collapse them all to
//! `ToolPhase::Unknown`. A producer that overruns its consumer's window is the
//! §10.6 failure — the receipt is emitted, and the reader cannot represent it.
//!
//! The known cost, stated rather than discovered later: under edge-triggering
//! `ToolState::health_stale` reads true for Ollama between transitions, because
//! `HEALTH_STALE_SECS` is 120. Stale there already means "unknown from this
//! conversation, not down" — the field's own comment says so for idle proxied
//! tools — and the substrate's actual knowledge is in the heartbeat
//! conversation. Bending a shared constant for one tool would misreport the rest.
//!
//! # Evidence before probing (2026-11-15)
//!
//! Two earlier revisions of this file narrowed *which* model the probe asks
//! for, because the probe kept loading a model nobody was using and evicting
//! the one somebody was. Neither stopped it from forcing a load. On
//! 2026-11-15 an egress canary drove `qwen3.8:27b-mlx` through Ollama
//! directly — not through ZP's proxy, so `last_inference_model()` never saw
//! it — and with 7–17 GB of system memory free each probe of `qwen3:8b`
//! evicted the 27B, which then reloaded for 45 s on the canary's next turn.
//! Two probes timed out at 47 s and 51 s and were written as
//! `inference:unresponsive`. Ollama was thinking the whole time, just not
//! about the probe. The instrument was the load it reported.
//!
//! The cycle is now, in order:
//!
//! 1. **Evidence.** If the proxy saw a real completion succeed within the
//!    last cadence, that is proof inference works. Emit
//!    `inference:verified source=observed` and send nothing.
//! 2. **Residency.** Ask the backend what it has loaded (`/api/ps`, cheap,
//!    no inference). If anything is resident, probe *that* — the Regent's
//!    model if it is among them, otherwise whatever is loaded — so the probe
//!    never forces a load and never evicts. This also covers clients ZP does
//!    not proxy. If nothing is resident the machine is idle and probing the
//!    Regent's model evicts nothing.
//! 3. **Probe** the completion path, as before — the 2026-09-09 lesson
//!    stands: `/api/tags` answered while completions failed, so a cheap
//!    endpoint alone would have reported health the Regent could not use.
//!    `/api/ps` only chooses *what* to probe; it never stands in for the probe.
//! 4. **Classify a timeout.** If the probe gets no answer inside the ceiling
//!    and the backend still reports resident models, it is `inference:busy`
//!    — alive, holding models, occupied. `inference:unresponsive` is kept for
//!    refusals, errors, transport failures, and silence from an idle backend.
//!
//! A backend without `/api/ps` (an OpenAI-compatible server that is not
//! Ollama) falls back to the previous behaviour: probe the Regent's model.
//!
//! # What this deliberately does not do
//!
//! It does not remediate. Registration makes Ollama *visible* to the operations
//! officer; enactment of what Forge then proposes is a separate link that does
//! not exist yet — `ProposedMutation` has no enactor anywhere in the workspace.
//! The honest consequence of this commit is that Forge will begin producing
//! `RestartTool{tool: "ollama"}` proposals that nothing applies. That is the
//! intended intermediate state: the proposals are the evidence that the
//! remediation path is warranted, and they are dated and signed when it is built.
//!
//! Restarting Ollama also requires owning its lifecycle, and ZP does not — it is
//! an external application ZP discovered, not a managed tool it launched. Process
//! control around `zp_host` is what `no_raw_variable_spawn_outside_zp_host`
//! exists to prevent. Whether the endpoint is even local is derived here and put
//! in the registration receipt, so an enactor can refuse a remote one on the
//! record instead of assuming.
//!
//! It also does not catch its own death. A pulse emitted from inside
//! `zp serve` stops when `zp serve` stops, which is precisely the case it
//! cannot report. That layer belongs to the OS — launchd `KeepAlive` — and
//! the gap this leaves in the chain is what makes the outage legible
//! afterwards even though nothing witnessed it at the time.
//!
//! # The volume tradeoff, stated
//!
//! At a 60s cadence this adds ~1,440 receipts a day to a chain already 99%
//! self-observation. That is a real cost and it is accepted deliberately: a
//! conditional heartbeat defeats its own purpose, because the absence of a
//! pulse that only fires sometimes says nothing. Admission classifies these
//! as evidence, so they can never found a trajectory.

use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::time::interval;
use tracing::{info, warn};

use zp_audit::{AuditStore, UnsealedEntry};
use zp_core::{ActorId, AuditAction, ConversationId, PolicyDecision};

use crate::tool_chain::emit_tool_receipt_as;
use crate::tool_state::events as te;

/// The name Ollama is governed under.
///
/// It must match the proxy's provider segment and the `acknowledged_listeners`
/// entry operators already write as `{ name = "ollama", port = 11434 }`. Three
/// spellings of one dependency would be three things the substrate cannot tell
/// are the same thing.
pub const GOVERNED_TOOL: &str = "ollama";

/// Actor on the lifecycle receipts this module emits. Not `zp-preflight`:
/// see `emit_tool_receipt_as`.
const LIFECYCLE_ACTOR: &str = "heartbeat";

/// Re-assert the current health into the lifecycle conversation at least this
/// often, even without a transition. Bounds `health_age_secs` so a reader gets
/// a number with a known ceiling, at 48 receipts a day rather than 1,440.
const LIFECYCLE_REASSERT_SECS: u64 = 1800;

/// Matches the chain-read canary. One cadence for the substrate's two
/// liveness disciplines means one number for a reader to hold.
const HEARTBEAT_INTERVAL_SECS: u64 = 60;

/// How long to wait for the backend to answer before recording no response.
///
/// Was 20s, chosen before there was any data. Eight hours of probing on
/// 2026-09-09 said 20s was inside the distribution, not past it: successful
/// probes ran to 10.4s at p90 and 17.8s at maximum, so the ceiling sat 2.2
/// seconds above the slowest observed *success*. Every one of the 101
/// recorded timeouts landed at exactly the ceiling, which is what a clipped
/// tail looks like — an unknown share of them were slow answers the probe
/// stopped waiting for, filed identically to a backend that never spoke.
///
/// 45s is ~2.5x the observed maximum success and still inside the 60s cadence,
/// so a slow cycle cannot overlap the next one. It is a patience limit, not a
/// health threshold: exceeding it now means "did not answer within 45s", which
/// is a fact, where "timeout" was a verdict the data did not support.
const INFERENCE_PROBE_TIMEOUT_SECS: u64 = 45;

/// Separate, short ceiling for establishing the TCP connection.
///
/// The distinction this exists to make: a backend that refuses or never
/// accepts a connection is not the same fault as one that accepts, takes the
/// request, and goes quiet. The first is a process that is gone; the second is
/// a process that is alive and stuck, and only the second is a candidate for
/// "wait longer". Before this, `is_timeout()` was matched before
/// `is_connect()`, so a connect timeout — which is both — was reported as
/// though the backend had answered nothing after twenty seconds of thinking.
const INFERENCE_CONNECT_TIMEOUT_SECS: u64 = 5;

/// Ceiling on the residency query. `/api/ps` reads scheduler state and does
/// no inference; a backend that cannot answer it in three seconds is treated
/// as "residency unknown", and the cycle falls back to probing the Regent's
/// model as it did before 2026-11-15.
const RESIDENCY_TIMEOUT_SECS: u64 = 3;

/// How many resident model names ride in a `busy` receipt.
const RESIDENT_NAMES_IN_RECEIPT: usize = 4;

/// What the heartbeat asks of `zp_core::inference_activity`: a real
/// completion within the window, as (age in seconds, model). A field rather
/// than a direct call so tests can supply evidence without writing the
/// process-global slot that every other test in this binary reads.
type ObservationSource = Box<dyn Fn(u64) -> Option<(u64, Option<String>)> + Send + Sync>;

/// The heartbeat's own conversation.
///
/// Until 2026-09-10 this was `…-0002-…-0001` — the Regent's conversation,
/// picked on 2026-09-09 without checking what already used it. Twenty-odd
/// sites did, including the evaluation sweep. Harmless in practice because
/// every reader filters by family, but two things claiming one identity is
/// the shape the ledger's standing constraint was written for, and the
/// author of that constraint had violated it the same morning. Fixed types
/// are `0000` tool lifecycle, `0001` (see lib.rs), `0002` Regent, `0003`
/// canary, `0004` compaction. There is no registry; that absence is filed.
fn heartbeat_conv_id() -> ConversationId {
    ConversationId(uuid::Uuid::parse_str("00000000-0005-7000-8001-000000000001").unwrap())
}

fn heartbeat_actor() -> ActorId {
    ActorId::System("heartbeat".to_string())
}

pub struct HeartbeatRuntime {
    audit_store: Arc<std::sync::Mutex<AuditStore>>,
    interval_secs: u64,
    started: Instant,
    /// Where to probe. Held so tests can point elsewhere.
    inference_url: String,
    /// The model to ask for when nothing has been asked for yet.
    ///
    /// Until 2026-09-10 this was `llm.model` and was used every cycle — the
    /// pipeline's provider-pool model, not the Regent's. The Regent thinks
    /// with `regent.reasoning_model`, and can reconfigure itself at runtime
    /// besides. So the probe was loading a 15GB model the brain did not use,
    /// once a minute, and each load could evict the one it did. The liveness
    /// instrument was part of the thrash it was measuring.
    ///
    /// Now the probe asks for whatever the proxy last forwarded — derived,
    /// not declared — and this field is only the fallback for a cold process.
    /// See `probe_model()`.
    fallback_model: String,
    /// The models the Regent thinks with. A derived model is probed only if
    /// it is one of these.
    ///
    /// "Whatever the proxy last forwarded" turned out to include the
    /// evaluation sweep: on the night of 2026-09-11 the last-forwarded model
    /// was `phi4-reasoning:latest`, the probe asked a 14B reasoning model
    /// for a completion with the backend saturated, timed out at the 45 s
    /// ceiling, and wrote `tool:health:down:ollama`. Ollama was up. Forge
    /// filed `tool_down` and `health_flipflop`, and the Regent spent the
    /// night acting on them. The liveness instrument was part of the thrash
    /// it measured — the same sentence as the previous version of this
    /// field, one layer down.
    regent_models: Vec<String>,
    /// Last health reported into the *lifecycle* conversation, and when.
    /// `None` until the first cycle, which therefore always reports.
    last_lifecycle_report: std::sync::Mutex<Option<(bool, Instant)>>,
    /// Monotonic pulse counter for this process, from 0.
    ///
    /// Added with `MissedTickBehavior::Delay`, which those two changes make
    /// necessary together. Delay re-bases the schedule after a slow cycle, so
    /// a probe running to the new 45s ceiling under scheduling lag can push a
    /// pulse past the 60s cadence. `heartbeat_gaps.py` computes blindness
    /// from timestamp deltas against `cadence_s` — so a late pulse would have
    /// been reported as a blind period, and the substrate would have accused
    /// itself of not observing when it was merely slow.
    ///
    /// That is the deadman acquiring the exact defect it was built to fix.
    /// The counter is the discriminating field: contiguous ticks across a
    /// stretched interval mean slow, a jump means pulses genuinely lost, and
    /// a reset means the process restarted — which makes the gap before it
    /// real downtime rather than an anomaly to explain away.
    tick: std::sync::atomic::AtomicU64,
    /// Patience for one completion probe. `INFERENCE_PROBE_TIMEOUT_SECS` in
    /// production; shortened in tests so a timeout does not cost 45 s.
    probe_timeout: Duration,
    /// Where evidence of real inference comes from. See [`ObservationSource`].
    observe: ObservationSource,
}

impl HeartbeatRuntime {
    pub fn new(
        audit_store: Arc<std::sync::Mutex<AuditStore>>,
        inference_url: String,
        fallback_model: String,
        regent_models: Vec<String>,
    ) -> Self {
        Self {
            audit_store,
            interval_secs: HEARTBEAT_INTERVAL_SECS,
            started: Instant::now(),
            inference_url,
            fallback_model,
            regent_models,
            last_lifecycle_report: std::sync::Mutex::new(None),
            tick: std::sync::atomic::AtomicU64::new(0),
            probe_timeout: Duration::from_secs(INFERENCE_PROBE_TIMEOUT_SECS),
            observe: Box::new(zp_core::inference_activity::last_success_within),
        }
    }

    #[cfg(test)]
    fn with_probe_timeout(mut self, d: Duration) -> Self {
        self.probe_timeout = d;
        self
    }

    #[cfg(test)]
    fn with_observation(mut self, f: ObservationSource) -> Self {
        self.observe = f;
        self
    }

    /// Which model to probe given what the backend has resident.
    ///
    /// Preference: the model [`probe_model`](Self::probe_model) would pick,
    /// if it is loaded (keeps its `derived` / `configured` source); else a
    /// resident Regent model; else the first resident model. The last two
    /// are labelled `resident`. Never a model that is not loaded — that is
    /// the whole point: the probe must not cause the load it then measures.
    fn choose_resident(&self, resident: &[String]) -> Option<(String, &'static str)> {
        if resident.is_empty() {
            return None;
        }
        let (preferred, src) = self.probe_model();
        if resident.iter().any(|r| same_model(r, &preferred)) {
            return Some((preferred, src));
        }
        if let Some(r) = resident
            .iter()
            .find(|r| self.regent_models.iter().any(|m| same_model(r, m)))
        {
            return Some((r.clone(), "resident"));
        }
        Some((resident[0].clone(), "resident"))
    }

    /// Models the backend currently holds in memory, from Ollama's
    /// `/api/ps`. `Err` means residency is unknown — not that nothing is
    /// loaded — and the cycle falls back to the pre-2026-11-15 behaviour.
    async fn resident_models(&self) -> Result<Vec<String>, String> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(RESIDENCY_TIMEOUT_SECS))
            .connect_timeout(Duration::from_secs(INFERENCE_CONNECT_TIMEOUT_SECS))
            .build()
            .map_err(|e| format!("client_build:{e}"))?;
        let url = format!("{}/api/ps", self.inference_url.trim_end_matches('/'));
        let resp = client.get(&url).send().await.map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("status_{}", resp.status().as_u16()));
        }
        let v: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
        Ok(v["models"]
            .as_array()
            .map(|ms| {
                ms.iter()
                    .filter_map(|m| m["name"].as_str().or_else(|| m["model"].as_str()))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default())
    }

    /// Which model to probe this cycle, and where that answer came from.
    ///
    /// `derived` — the model the proxy most recently forwarded a completion
    /// for. That is what the substrate is actually using, whatever any
    /// config key says. `configured` — nothing has been forwarded yet, so the
    /// Regent's configured reasoning model stands in. The source rides in the
    /// receipt so a reader can tell a probe of the real working model from a
    /// probe of a guess.
    fn probe_model(&self) -> (String, &'static str) {
        match zp_core::inference_activity::last_inference_model() {
            Some(m) if self.regent_models.contains(&m) => (m, "derived"),
            // Forwarded, but not the Regent's — the evaluation sweep, or the
            // pipeline. Probing it would measure that workload, not liveness.
            Some(_) => (self.fallback_model.clone(), "configured"),
            None => (self.fallback_model.clone(), "configured"),
        }
    }

    /// Does this probe failure mean the *process* is unreachable?
    ///
    /// Only a connect-class failure is a death. `no_response` is a live
    /// process that did not finish a completion inside the ceiling — busy,
    /// loading, or genuinely wedged — and `status_N` is a live process
    /// refusing the request. Both are reported as the level
    /// (`inference:unresponsive`) every cycle; neither is a `tool:health:down`
    /// edge, because the consumer of that edge is Forge's `RestartTool`
    /// proposal, and restarting a busy backend is the wrong remedy for busy.
    /// On 2026-09-11/12 a night of `no_response` under the evaluation sweep
    /// produced fourteen health transitions and a `tool_down` finding for a
    /// backend that answered every cheap request it was given.
    fn failure_is_a_death(reason: &str) -> bool {
        matches!(reason, "connect_refused" | "connect_timeout" | "transport")
            || reason.starts_with("client_build")
    }

    /// Is the backend we probe on this machine?
    ///
    /// Derived from the endpoint, not declared. An operator who points
    /// `ZP_OLLAMA_URL` at another host has a dependency whose health is still
    /// worth reporting but which nothing here may restart, and that difference
    /// belongs on the registration receipt where an enactor can read it —
    /// rather than being assumed by whatever eventually tries.
    fn endpoint_is_local(&self) -> bool {
        endpoint_is_local(&self.inference_url)
    }

    /// The registration receipt: the entry that makes Ollama exist for
    /// `derive_system_state` at all. Without it the tool has no timeline and
    /// the first `tool:health:down:` arrives for a tool nobody declared.
    fn register_governed_tool(&self) {
        // No `model=` here. Registration is about the endpoint; the model
        // probed varies by cycle and each health receipt names its own.
        let detail = format!(
            "endpoint={} fallback_model={} local={} probe=v1/chat/completions cadence_s={}",
            self.inference_url,
            self.fallback_model,
            self.endpoint_is_local(),
            self.interval_secs
        );
        emit_tool_receipt_as(
            &self.audit_store,
            LIFECYCLE_ACTOR,
            &te::for_tool(te::CONFIGURED, GOVERNED_TOOL),
            Some(&detail),
        );
        info!(
            tool = GOVERNED_TOOL,
            endpoint = %self.inference_url,
            local = self.endpoint_is_local(),
            "registered the inference backend as a governed tool — Forge can now see it"
        );
    }

    /// Report health into the lifecycle conversation on transition, or once the
    /// last report has aged past `LIFECYCLE_REASSERT_SECS`.
    fn report_lifecycle_health(&self, healthy: bool, detail: &str) {
        let mut guard = match self.last_lifecycle_report.lock() {
            Ok(g) => g,
            Err(e) => {
                warn!("heartbeat: lifecycle report lock poisoned: {}", e);
                return;
            }
        };
        let due = match *guard {
            None => true,
            Some((was, at)) => {
                was != healthy || at.elapsed() >= Duration::from_secs(LIFECYCLE_REASSERT_SECS)
            }
        };
        if !due {
            return;
        }
        let event = te::for_tool(
            if healthy {
                te::HEALTH_UP
            } else {
                te::HEALTH_DOWN
            },
            GOVERNED_TOOL,
        );
        emit_tool_receipt_as(&self.audit_store, LIFECYCLE_ACTOR, &event, Some(detail));
        *guard = Some((healthy, Instant::now()));
    }

    /// Registration + one cycle. `cfg(test)` deliberately: `run()` is the only
    /// production caller of either half, and a `pub` method for callers that do
    /// not exist is the same thing as a receipt family with no consumer.
    #[cfg(test)]
    async fn register_and_run_one_cycle(&self) {
        self.register_governed_tool();
        self.run_one_cycle().await;
    }

    pub fn spawn(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move { self.run().await })
    }

    async fn run(self) {
        info!(
            cadence_s = self.interval_secs,
            fallback_model = %self.fallback_model,
            "substrate heartbeat: runtime started — absence of this pulse is a fault, not a default"
        );
        self.register_governed_tool();
        let mut ticker = interval(Duration::from_secs(self.interval_secs));
        // A cycle can now take up to 45s. `interval`'s default is Burst: after
        // a slow cycle it fires the missed ticks back-to-back to catch up,
        // which would emit several pulses in the same second and make the
        // `cadence_s` on each of them a lie. Delay re-bases the schedule
        // instead, so the pulse stays a statement about wall-clock time.
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await; // first tick is immediate; let boot settle
        loop {
            ticker.tick().await;
            self.run_one_cycle().await;
        }
    }

    pub async fn run_one_cycle(&self) {
        // The pulse fires first and unconditionally. If the inference probe
        // panicked or hung past its timeout, the substrate should still have
        // said it was alive — the two facts are independent and conflating
        // them would make a thinking fault look like a death.
        self.emit_pulse();

        // 1. Evidence: a real completion inside the last cadence is proof.
        if let Some((age_s, model)) = (self.observe)(self.interval_secs) {
            let model = model.unwrap_or_else(|| "unnamed".to_string());
            self.emit_inference_observed(age_s, &model);
            self.report_lifecycle_health(
                true,
                &format!("source=observed observed_age_s={age_s} model={model}"),
            );
            return;
        }

        // 2. Residency: probe what is loaded; force no load.
        let resident = self.resident_models().await;
        let (model, model_source) = match &resident {
            Ok(r) => self
                .choose_resident(r)
                .unwrap_or_else(|| self.probe_model()),
            Err(_) => self.probe_model(),
        };

        // 3. Probe the completion path.
        let start = Instant::now();
        let outcome = self.probe_inference(&model).await;
        let probe_ms = start.elapsed().as_millis() as u64;
        match outcome {
            Ok(()) => {
                self.emit_inference_verified(probe_ms, &model, model_source);
                self.report_lifecycle_health(
                    true,
                    &format!(
                        "probe_ms={} model={} model_source={}",
                        probe_ms, model, model_source
                    ),
                );
            }
            Err(reason) => {
                // 4. Silence from a backend that still holds models is busy.
                if reason == "no_response" {
                    if let Ok(after) = self.resident_models().await {
                        if !after.is_empty() {
                            info!(
                                probe_ms,
                                model = %model,
                                resident = ?after,
                                "heartbeat: inference backend busy (resident models, no answer inside the ceiling)"
                            );
                            self.emit_inference_busy(probe_ms, &model, model_source, &after);
                            self.report_lifecycle_health(
                                true,
                                &format!(
                                    "probe_ms={} model={} model_source={} busy=true",
                                    probe_ms, model, model_source
                                ),
                            );
                            return;
                        }
                    }
                }
                warn!(
                    probe_ms,
                    model = %model,
                    model_source,
                    reason = %reason,
                    "heartbeat: inference backend unresponsive"
                );
                self.emit_inference_unresponsive(probe_ms, &model, model_source, &reason);
                self.report_lifecycle_health(
                    !Self::failure_is_a_death(&reason),
                    &format!(
                        "probe_ms={} model={} model_source={} reason={}",
                        probe_ms, model, model_source, reason
                    ),
                );
            }
        }
    }

    /// Ask the backend for a one-token completion.
    ///
    /// Deliberately a completion and not `/api/tags`. On 2026-09-09 Ollama
    /// served `/api/tags` correctly while `/v1/chat/completions` failed, so a
    /// liveness check on the cheap endpoint would have reported health that
    /// the Regent could not use. Probe the path the substrate depends on.
    async fn probe_inference(&self, model: &str) -> Result<(), String> {
        let client = match reqwest::Client::builder()
            .timeout(self.probe_timeout)
            .connect_timeout(Duration::from_secs(INFERENCE_CONNECT_TIMEOUT_SECS))
            .build()
        {
            Ok(c) => c,
            Err(e) => return Err(format!("client_build:{e}")),
        };
        let url = format!(
            "{}/v1/chat/completions",
            self.inference_url.trim_end_matches('/')
        );
        let body = serde_json::json!({
            "model": model,
            "messages": [{ "role": "user", "content": "ping" }],
            "max_tokens": 1,
            "stream": false,
        });
        match client.post(&url).json(&body).send().await {
            Ok(r) if r.status().is_success() => Ok(()),
            Ok(r) => Err(format!("status_{}", r.status().as_u16())),
            // ORDER MATTERS, and it was wrong until 2026-09-09. A connect
            // timeout satisfies both `is_timeout()` and `is_connect()`;
            // testing timeout first collapsed "could not reach the process"
            // into "the process did not answer". They call for opposite
            // responses — one is a candidate for restart, the other for
            // patience — so they cannot share a receipt.
            Err(e) if e.is_connect() => Err(if e.is_timeout() {
                "connect_timeout".to_string()
            } else {
                "connect_refused".to_string()
            }),
            // Connected, request sent, silence. The backend is alive and not
            // answering. Named for what was observed rather than for the
            // mechanism that gave up.
            Err(e) if e.is_timeout() => Err("no_response".to_string()),
            Err(_) => Err("transport".to_string()),
        }
    }

    fn append(&self, event: String, module: &str) {
        let entry = UnsealedEntry {
            actor: heartbeat_actor(),
            action: AuditAction::SystemEvent { event },
            conversation_id: heartbeat_conv_id(),
            policy_decision: PolicyDecision::Allow {
                conditions: Vec::new(),
            },
            policy_module: module.to_string(),
            receipt: None,
        };
        match self.audit_store.lock() {
            Ok(mut store) => {
                if let Err(e) = store.append(entry) {
                    warn!("heartbeat: append failed: {}", e);
                }
            }
            Err(e) => warn!("heartbeat: audit store lock poisoned: {}", e),
        }
    }

    /// The pulse. `cadence_s` rides in the payload so a reader can compute
    /// expected-against-actual without knowing this constant — a gap analysis
    /// that hardcoded the cadence would silently mis-measure the day someone
    /// changed it.
    fn emit_pulse(&self) {
        let tick = self.tick.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // Storage rides the pulse so a death can be read against a
        // trajectory rather than a single boot-time sample: a write-ahead
        // log growing toward a fault is visible here and nowhere else.
        // See SUBSTRATE-DEATH-2026-09 §3 E1.
        let storage = zp_core::paths::audit_db_path()
            .map(|p| zp_sensors::storage::StorageFacts::read(&p))
            .unwrap_or_default();
        // `wal_bytes` above is the file, which only grows; these are the
        // frames actually in the log and how many are already in the
        // database. Both ride the pulse because the pair is the reading: a
        // rising `wal_frames` with a flat `wal_checkpointed` is checkpoint
        // starvation happening, which the file size cannot show and did not
        // show through five days of looking straight at it. See
        // `AuditStore::wal_state` for why this costs a PASSIVE checkpoint.
        let wal = match self.audit_store.lock() {
            Ok(store) => store.wal_state(),
            Err(e) => {
                warn!("heartbeat: audit store lock poisoned: {}", e);
                None
            }
        };
        let wal_attrs = match wal {
            Some((frames, checkpointed)) => {
                format!("wal_frames={} wal_checkpointed={}", frames, checkpointed)
            }
            None => String::new(),
        };
        // Either tail can be empty — an unreadable volume, a store that
        // cannot checkpoint — so the whitespace is normalised rather than
        // assumed. A double space would parse the same, but the chain is
        // read by people too.
        let event = format!(
            "substrate:heartbeat cadence_s={} uptime_s={} tick={} {} {}",
            self.interval_secs,
            self.started.elapsed().as_secs(),
            tick,
            storage.attrs(),
            wal_attrs,
        );
        self.append(
            event.split_whitespace().collect::<Vec<_>>().join(" "),
            "heartbeat",
        );
    }

    /// `ceiling_s` rides along for the same reason `cadence_s` does on the
    /// pulse: a reader comparing `probe_ms` against a patience limit must not
    /// have to know this build's constant. The 2026-09-09 analysis could only
    /// tell that 101 timeouts had been clipped because the ceiling happened to
    /// be legible in source at the time; the receipt should not depend on that.
    ///
    /// It also makes one anomaly self-evident. On 2026-09-09 a probe recorded
    /// `probe_ms=38169` against a 20s client timeout — 18 seconds that the
    /// request cannot account for, because the task was not being scheduled.
    /// `probe_ms` meaningfully exceeding `ceiling_s * 1000` is a statement
    /// about this process, not about the backend.
    fn emit_inference_verified(&self, probe_ms: u64, model: &str, model_source: &str) {
        self.append(
            format!(
                "inference:verified source=probe probe_ms={} ceiling_s={} model={} model_source={}",
                probe_ms,
                self.probe_timeout.as_secs(),
                model,
                model_source
            ),
            "heartbeat",
        );
    }

    /// Verified by a real completion the proxy saw, not by a probe. No
    /// `probe_ms`: nothing was timed, and a latency reader must not mistake
    /// zero for a fast answer.
    fn emit_inference_observed(&self, observed_age_s: u64, model: &str) {
        self.append(
            format!(
                "inference:verified source=observed observed_age_s={} window_s={} model={}",
                observed_age_s, self.interval_secs, model
            ),
            "heartbeat",
        );
    }

    /// Alive and holding models, but no answer to one token inside the
    /// ceiling. The remedy for busy is patience, not restart.
    fn emit_inference_busy(
        &self,
        probe_ms: u64,
        model: &str,
        model_source: &str,
        resident: &[String],
    ) {
        let shown: Vec<&str> = resident
            .iter()
            .take(RESIDENT_NAMES_IN_RECEIPT)
            .map(String::as_str)
            .collect();
        self.append(
            format!(
                "inference:busy probe_ms={} ceiling_s={} model={} model_source={} resident={} resident_count={}",
                probe_ms,
                self.probe_timeout.as_secs(),
                model,
                model_source,
                shown.join(","),
                resident.len()
            ),
            "heartbeat",
        );
    }

    fn emit_inference_unresponsive(
        &self,
        probe_ms: u64,
        model: &str,
        model_source: &str,
        reason: &str,
    ) {
        self.append(
            format!(
                "inference:unresponsive probe_ms={} ceiling_s={} model={} model_source={} reason={}",
                probe_ms,
                self.probe_timeout.as_secs(),
                model,
                model_source,
                reason
            ),
            "heartbeat",
        );
    }
}

/// Host-locality of an inference endpoint. Free function: the registration
/// receipt's `local=` field is a claim about the world, and a claim worth
/// putting in the chain is worth testing without standing up a store.
fn endpoint_is_local(url: &str) -> bool {
    let u = url.to_ascii_lowercase();
    let after_scheme = u.split("//").nth(1).unwrap_or(&u);
    let authority = after_scheme.split('/').next().unwrap_or("");
    // Strip userinfo, then the port, then IPv6 brackets.
    let host = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let host = if host.starts_with('[') {
        host.split(']')
            .next()
            .unwrap_or(host)
            .trim_start_matches('[')
    } else {
        host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host)
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "0.0.0.0")
}

/// Ollama model identity: a name with no tag means `:latest`. Config may say
/// `qwen3` where `/api/ps` reports `qwen3:latest`; both are one model.
fn same_model(a: &str, b: &str) -> bool {
    fn norm(s: &str) -> String {
        let s = s.trim().to_ascii_lowercase();
        if s.contains(':') {
            s
        } else {
            format!("{s}:latest")
        }
    }
    norm(a) == norm(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zp_core::EventFacts;

    #[test]
    fn the_pulse_carries_its_own_cadence() {
        // A gap analysis must not have to hardcode the cadence. If someone
        // changes the constant, a reader that assumed 60s would report
        // outages that never happened, or miss ones that did.
        let e = format!(
            "substrate:heartbeat cadence_s={} uptime_s=120",
            HEARTBEAT_INTERVAL_SECS
        );
        let f = EventFacts::parse(&e);
        assert_eq!(f.family, "substrate:heartbeat");
        assert_eq!(f.int("cadence_s"), Some(HEARTBEAT_INTERVAL_SECS as i64));
        assert_eq!(f.int("uptime_s"), Some(120));
    }

    fn temp_store() -> (Arc<std::sync::Mutex<AuditStore>>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = AuditStore::open_unsigned(dir.path().join("audit.db")).expect("open");
        (Arc::new(std::sync::Mutex::new(store)), dir)
    }

    /// A loopback address with nothing listening. Port 1 refuses immediately,
    /// so these tests do not wait on `INFERENCE_PROBE_TIMEOUT_SECS`.
    fn dead_endpoint() -> String {
        zp_net::peer_url("127.0.0.1", 1)
    }

    fn lifecycle_events(store: &Arc<std::sync::Mutex<AuditStore>>) -> Vec<String> {
        let s = store.lock().unwrap();
        s.get_entries(crate::tool_chain::tool_lifecycle_conv_id(), 500)
            .unwrap()
            .into_iter()
            .filter_map(|e| match e.action {
                AuditAction::SystemEvent { event } => Some(event),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn locality_is_read_off_the_endpoint_not_assumed() {
        // The registration receipt carries `local=`. An enactor will refuse a
        // remote backend on the strength of it, so it has to be a fact.
        //
        // The local cases come from `zp_net::peer_url` rather than from
        // literals. That is the stronger property and it was not the first
        // version of this test: hand-written URL strings pin the parser to my
        // spelling of loopback, where the builder's is the one the substrate
        // actually emits. If `normalize_host` ever changes, this disagrees.
        // (`no_raw_peer_url_outside_zp_net` is what pointed that out.)
        for host in ["localhost", "127.0.0.1", "::1"] {
            let url = zp_net::peer_url(host, 11434);
            assert!(endpoint_is_local(&url), "{url}");
            assert!(
                endpoint_is_local(&url.to_uppercase()),
                "case is not significant in a host: {url}"
            );
            let with_path = zp_net::peer_url_with_path(host, 11434, "/v1");
            assert!(endpoint_is_local(&with_path), "{with_path}");
        }

        for host in ["ollama.internal", "10.0.0.7"] {
            let url = format!("http://{host}:11434");
            assert!(!endpoint_is_local(&url), "{url}");
        }

        // Shapes that read as loopback to a substring match. `local=true` on
        // the registration receipt is what an enactor will restart a process
        // on, so a false positive here is a false positive with hands.
        for host in [
            "localhost.evil.example",
            "127.0.0.1.evil.example",
            "user@example.com",
            "localhost@evil.example",
        ] {
            let url = format!("http://{host}:11434");
            assert!(!endpoint_is_local(&url), "{url}");
        }

        // Userinfo in front of a genuinely local host is still local.
        assert!(endpoint_is_local("http://user@localhost:11434"));
    }

    /// A completion that did not finish is not a dead process. Only the
    /// connect-class reasons cross into the lifecycle conversation as
    /// `down`, because `down` is what Forge turns into a restart.
    #[test]
    fn only_an_unreachable_process_is_a_death() {
        for dead in [
            "connect_refused",
            "connect_timeout",
            "transport",
            "client_build:x",
        ] {
            assert!(HeartbeatRuntime::failure_is_a_death(dead), "{dead}");
        }
        for alive in ["no_response", "status_500", "status_404"] {
            assert!(
                !HeartbeatRuntime::failure_is_a_death(alive),
                "{alive} is busy or refusing, not dead"
            );
        }
    }

    /// The derived model is probed only if it is one the Regent thinks with.
    /// A sweep target that happens to be the last thing forwarded is not a
    /// liveness probe, it is a load test.
    #[test]
    fn a_sweep_target_is_not_the_probe_model() {
        let (store, _dir) = temp_store();
        let hb = HeartbeatRuntime::new(
            store,
            dead_endpoint(),
            "qwen3:1.7b".into(),
            vec!["qwen3:8b".into(), "qwen3:1.7b".into()],
        );
        zp_core::inference_activity::note_inference(Some("phi4-reasoning:latest"));
        assert_eq!(hb.probe_model(), ("qwen3:1.7b".to_string(), "configured"));
        zp_core::inference_activity::note_inference(Some("qwen3:8b"));
        assert_eq!(hb.probe_model(), ("qwen3:8b".to_string(), "derived"));
    }

    #[tokio::test]
    async fn health_reports_are_edges_not_samples() {
        // The lifecycle conversation is read through a fixed 2,000-entry
        // window. A 60s level-triggered health receipt would evict every other
        // tool's history from it inside two days. Steady state must be silent
        // there — the level lives in the heartbeat conversation instead.
        let (store, _dir) = temp_store();
        let hb = HeartbeatRuntime::new(
            store.clone(),
            dead_endpoint(),
            "probe".into(),
            vec!["probe".into()],
        );

        hb.report_lifecycle_health(false, "reason=connect_refused");
        hb.report_lifecycle_health(false, "reason=connect_refused");
        hb.report_lifecycle_health(false, "reason=connect_refused");
        let after_three_downs = lifecycle_events(&store);
        assert_eq!(
            after_three_downs.len(),
            1,
            "unchanged health re-emitted into the lifecycle conversation: {after_three_downs:?}"
        );

        hb.report_lifecycle_health(true, "probe_ms=12");
        let evs = lifecycle_events(&store);
        assert_eq!(
            evs.len(),
            2,
            "the transition itself must be recorded: {evs:?}"
        );
        assert!(
            evs.iter().any(|e| e.starts_with("tool:health:up:ollama")),
            "{evs:?}"
        );
        assert!(
            evs.iter().any(|e| e.starts_with("tool:health:down:ollama")),
            "{evs:?}"
        );
    }

    #[tokio::test]
    async fn registration_puts_ollama_in_the_vocabulary_the_consumer_reads() {
        // §10.6: name the consumer and confirm it can represent what the
        // producer emits. The consumer is `derive_system_state`, and the way
        // this fails silently is emitting the right family into the wrong
        // conversation — the receipt exists, the reader never sees it.
        let (store, _dir) = temp_store();
        let hb = HeartbeatRuntime::new(
            store.clone(),
            dead_endpoint(),
            "probe".into(),
            vec!["probe".into()],
        );
        hb.register_and_run_one_cycle().await;

        let state = crate::tool_state::derive_system_state(&store);
        let derived: Vec<&String> = state.tools.keys().collect();
        let ollama = state.tools.get(GOVERNED_TOOL).unwrap_or_else(|| {
            panic!(
                "no tool named `{}` in derived state; derived {:?}",
                GOVERNED_TOOL, derived
            )
        });

        assert_eq!(
            ollama.phase,
            crate::tool_state::ToolPhase::Down,
            "a refused probe must derive as Down, not Unknown"
        );
        assert!(
            ollama.phase.should_auto_recover(),
            "Down is the phase the recovery path keys on"
        );
        assert!(
            ollama.configured_at.is_some(),
            "registration receipt missing — the tool would have no timeline"
        );
    }

    #[tokio::test]
    async fn the_pulse_is_not_filed_under_the_tool() {
        // Liveness of `zp serve` and health of the backend are different
        // facts. If the pulse landed in the lifecycle conversation it would
        // read as tool traffic and drown the window it shares.
        let (store, _dir) = temp_store();
        let hb = HeartbeatRuntime::new(
            store.clone(),
            dead_endpoint(),
            "probe".into(),
            vec!["probe".into()],
        );
        hb.register_and_run_one_cycle().await;
        let evs = lifecycle_events(&store);
        assert!(
            !evs.iter().any(|e| e.starts_with("substrate:heartbeat")),
            "{evs:?}"
        );
        assert!(!evs.iter().any(|e| e.starts_with("inference:")), "{evs:?}");
    }

    #[test]
    fn a_failure_receipt_says_what_was_observed_not_what_we_gave_up_on() {
        // Three worlds that produced one word ("timeout") until 2026-09-09:
        // the process is gone, the process is unreachable, the process is
        // alive and silent. They call for opposite responses — restart,
        // investigate, wait — so they cannot share a reason.
        for (reason, expect) in [
            ("connect_refused", "nothing accepted the connection"),
            ("connect_timeout", "connection never established"),
            ("no_response", "connected, asked, silence"),
            ("status_500", "answered, badly"),
        ] {
            let e = format!(
                "inference:unresponsive probe_ms=45000 ceiling_s={} model=m reason={}",
                INFERENCE_PROBE_TIMEOUT_SECS, reason
            );
            let f = EventFacts::parse(&e);
            assert_eq!(f.get("reason"), Some(reason), "{expect}");
        }
    }

    #[test]
    fn the_patience_limit_rides_in_the_receipt() {
        // The 2026-09-09 analysis could only tell that 101 timeouts had been
        // clipped at the ceiling because the constant was legible in source
        // that day. A reader should not need the source.
        let e = format!(
            "inference:verified probe_ms=17776 ceiling_s={} model=m",
            INFERENCE_PROBE_TIMEOUT_SECS
        );
        let f = EventFacts::parse(&e);
        let ceiling_ms = f.int("ceiling_s").unwrap() * 1000;
        assert!(
            f.int("probe_ms").unwrap() < ceiling_ms,
            "the slowest success observed on ALPHA must sit inside the ceiling,              or the ceiling is still clipping the distribution"
        );
    }

    #[test]
    fn the_probe_cannot_outlast_the_cadence() {
        // A probe permitted to run longer than the interval would overlap the
        // next cycle, and `MissedTickBehavior::Delay` would then stretch the
        // pulse — making `cadence_s` describe a schedule the pulse is no
        // longer keeping.
        //
        // Both operands are constants, so these hold at compile time rather
        // than at test time: a violation is a build error in this file, and
        // the test is where the reason for it is written down. The messages
        // cannot interpolate the values — a const panic takes a literal —
        // and the constants are twenty lines up.
        const {
            assert!(
                INFERENCE_PROBE_TIMEOUT_SECS < HEARTBEAT_INTERVAL_SECS,
                "the probe ceiling must stay under the heartbeat cadence"
            );
        }
        const {
            assert!(
                INFERENCE_CONNECT_TIMEOUT_SECS < INFERENCE_PROBE_TIMEOUT_SECS,
                "the connect ceiling must be the tighter of the two, or a \
                 connect failure is indistinguishable from a slow answer"
            );
        }
    }

    #[tokio::test]
    async fn the_pulse_carries_the_wal_backlog_not_just_the_file() {
        // `wal_bytes` is a high-water mark and cannot fall; the frame counts
        // are what a reader needs to tell pressure from a scar. Measured on
        // ALPHA 2026-09-22, the two disagreed by 47,099 frames.
        let (store, _dir) = temp_store();
        let hb = HeartbeatRuntime::new(
            store.clone(),
            dead_endpoint(),
            "probe".into(),
            vec!["probe".into()],
        );
        hb.emit_pulse();

        let s = store.lock().unwrap();
        let pulse = s
            .get_entries(&heartbeat_conv_id(), 100)
            .unwrap()
            .into_iter()
            .find_map(|e| match e.action {
                AuditAction::SystemEvent { event } if event.starts_with("substrate:heartbeat") => {
                    Some(event)
                }
                _ => None,
            })
            .expect("a pulse");
        let facts = EventFacts::parse(&pulse);
        assert!(facts.get("wal_frames").is_some(), "{pulse}");
        assert!(facts.get("wal_checkpointed").is_some(), "{pulse}");
        // Whitespace is normalised, so no key is ever empty or doubled.
        assert!(!pulse.contains("  "), "{pulse}");
    }

    #[tokio::test]
    async fn a_slow_pulse_is_not_a_missing_one() {
        // With MissedTickBehavior::Delay a slow cycle stretches the interval,
        // and a reader computing blindness from timestamps alone would call
        // that an outage. The tick counter is what separates "late" from
        // "absent": contiguous ticks mean the substrate was observing, however
        // long it took to say so.
        let (store, _dir) = temp_store();
        let hb = HeartbeatRuntime::new(
            store.clone(),
            dead_endpoint(),
            "probe".into(),
            vec!["probe".into()],
        );
        hb.emit_pulse();
        hb.emit_pulse();
        hb.emit_pulse();

        let s = store.lock().unwrap();
        let ticks: Vec<i64> = s
            .get_entries(&heartbeat_conv_id(), 100)
            .unwrap()
            .iter()
            .filter_map(|e| match &e.action {
                AuditAction::SystemEvent { event } => {
                    let f = EventFacts::parse(event);
                    (f.family == "substrate:heartbeat")
                        .then(|| f.int("tick"))
                        .flatten()
                }
                _ => None,
            })
            .collect();
        let mut ticks = ticks;
        ticks.sort();
        assert_eq!(ticks, vec![0, 1, 2], "the pulse must number itself");
    }

    #[test]
    fn liveness_and_thinking_are_separate_receipts() {
        // Conflating them would make a backend fault look like a death, and
        // the whole value of the pulse is that its absence means one thing.
        let pulse = EventFacts::parse("substrate:heartbeat cadence_s=60 uptime_s=1");
        let bad = EventFacts::parse(
            "inference:unresponsive probe_ms=20000 model=qwen3:1.7b reason=timeout",
        );
        assert_eq!(pulse.family, "substrate:heartbeat");
        assert_eq!(bad.family, "inference:unresponsive");
        assert_eq!(bad.get("reason"), Some("timeout"));
        assert_eq!(bad.int("probe_ms"), Some(20000));
    }

    // ── Evidence before probing (2026-11-15) ────────────────────────────────
    //
    // A fake backend that answers `/api/ps` and `/v1/chat/completions`,
    // counts both, remembers the model each completion asked for, and can be
    // told to stall. Every assertion below is on an effect — was a probe
    // sent, for which model, and what landed on the chain — not on a return.

    struct FakeBackend {
        url: String,
        ps_hits: Arc<std::sync::atomic::AtomicUsize>,
        completions: Arc<std::sync::atomic::AtomicUsize>,
        asked_for: Arc<std::sync::Mutex<Vec<String>>>,
    }

    /// `ps`: `Some(names)` answers `/api/ps` with those models; `None` answers
    /// 404 (not Ollama). `stall_ms`: completions wait this long first.
    async fn fake_backend(ps: Option<Vec<&'static str>>, stall_ms: u64) -> FakeBackend {
        use std::sync::atomic::Ordering;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = zp_net::bind_loopback(0).await.expect("bind").v4;
        let port = listener.local_addr().unwrap().port();
        let ps_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let completions = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let asked_for = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (p, c, a) = (ps_hits.clone(), completions.clone(), asked_for.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let (p, c, a, ps) = (p.clone(), c.clone(), a.clone(), ps.clone());
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    // Read the head, then Content-Length bytes of body.
                    let head_end = loop {
                        let n = match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let len = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())?
                        })
                        .unwrap_or(0);
                    while buf.len() < head_end + len {
                        match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
                    let (status, body) = if path.starts_with("/api/ps") {
                        p.fetch_add(1, Ordering::SeqCst);
                        match ps {
                            Some(names) => {
                                let models: Vec<_> = names
                                    .iter()
                                    .map(|n| serde_json::json!({ "name": n, "model": n }))
                                    .collect();
                                (
                                    "200 OK",
                                    serde_json::json!({ "models": models }).to_string(),
                                )
                            }
                            None => ("404 Not Found", "{}".to_string()),
                        }
                    } else if path.starts_with("/v1/chat/completions") {
                        c.fetch_add(1, Ordering::SeqCst);
                        let req: serde_json::Value =
                            serde_json::from_slice(&buf[head_end..]).unwrap_or_default();
                        if let Some(m) = req["model"].as_str() {
                            a.lock().unwrap().push(m.to_string());
                        }
                        if stall_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(stall_ms)).await;
                        }
                        (
                            "200 OK",
                            r#"{"choices":[{"message":{"content":"p"}}]}"#.to_string(),
                        )
                    } else {
                        ("404 Not Found", "{}".to_string())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        FakeBackend {
            url: zp_net::peer_url("127.0.0.1", port),
            ps_hits,
            completions,
            asked_for,
        }
    }

    fn heartbeat_events(store: &Arc<std::sync::Mutex<AuditStore>>) -> Vec<String> {
        let s = store.lock().unwrap();
        s.get_entries(&heartbeat_conv_id(), 500)
            .unwrap()
            .into_iter()
            .filter_map(|e| match e.action {
                AuditAction::SystemEvent { event } => Some(event),
                _ => None,
            })
            .filter(|e| e.starts_with("inference:"))
            .collect()
    }

    fn no_evidence() -> ObservationSource {
        Box::new(|_| None)
    }

    fn regent(store: Arc<std::sync::Mutex<AuditStore>>, url: String) -> HeartbeatRuntime {
        HeartbeatRuntime::new(store, url, "qwen3:8b".into(), vec!["qwen3:8b".into()])
    }

    /// The case that motivated the change: a real completion moments ago is
    /// proof, and the probe would only add load.
    #[tokio::test]
    async fn recent_real_inference_is_evidence_and_no_probe_is_sent() {
        let fake = fake_backend(Some(vec!["qwen3:8b"]), 0).await;
        let (store, _dir) = temp_store();
        let hb = regent(store.clone(), fake.url.clone())
            .with_observation(Box::new(|_| Some((12, Some("qwen3:8b".to_string())))));
        hb.run_one_cycle().await;

        use std::sync::atomic::Ordering;
        assert_eq!(fake.completions.load(Ordering::SeqCst), 0, "no probe sent");
        assert_eq!(
            fake.ps_hits.load(Ordering::SeqCst),
            0,
            "not even residency asked"
        );
        let evs = heartbeat_events(&store);
        assert_eq!(evs.len(), 1, "{evs:?}");
        let f = EventFacts::parse(&evs[0]);
        assert_eq!(f.family, "inference:verified");
        assert_eq!(f.get("source"), Some("observed"));
        assert_eq!(f.int("observed_age_s"), Some(12));
        assert_eq!(
            f.get("probe_ms"),
            None,
            "nothing was timed; no latency claimed"
        );
        assert!(lifecycle_events(&store)
            .iter()
            .any(|e| e.contains("health:up")));
    }

    /// Something else is using the backend (the canary on 2026-11-15, through
    /// Ollama directly). The probe asks the loaded model, not the Regent's.
    #[tokio::test]
    async fn a_resident_model_is_probed_instead_of_forcing_a_load() {
        let fake = fake_backend(Some(vec!["qwen3.8:27b-mlx"]), 0).await;
        let (store, _dir) = temp_store();
        let hb = regent(store.clone(), fake.url.clone()).with_observation(no_evidence());
        hb.run_one_cycle().await;

        assert_eq!(
            *fake.asked_for.lock().unwrap(),
            vec!["qwen3.8:27b-mlx".to_string()],
            "probed the resident model; did not load qwen3:8b"
        );
        let evs = heartbeat_events(&store);
        let f = EventFacts::parse(&evs[0]);
        assert_eq!(f.family, "inference:verified");
        assert_eq!(f.get("source"), Some("probe"));
        assert_eq!(f.get("model_source"), Some("resident"));
    }

    /// When the Regent's model is among the resident ones it is still the
    /// one probed, and keeps its own provenance.
    #[tokio::test]
    async fn the_regents_model_is_preferred_when_it_is_resident() {
        let fake = fake_backend(Some(vec!["gemma4:26b-mlx", "qwen3:8b"]), 0).await;
        let (store, _dir) = temp_store();
        let hb = regent(store.clone(), fake.url.clone()).with_observation(no_evidence());
        hb.run_one_cycle().await;

        assert_eq!(
            *fake.asked_for.lock().unwrap(),
            vec!["qwen3:8b".to_string()]
        );
        let evs = heartbeat_events(&store);
        let f = EventFacts::parse(&evs[0]);
        // `derived` or `configured` — which one depends on the process-wide
        // last-forwarded model, which other tests in this binary write. Either
        // is the Regent's own provenance; what must not appear is `resident`.
        assert!(
            matches!(f.get("model_source"), Some("derived") | Some("configured")),
            "{:?}",
            f.get("model_source")
        );
    }

    /// Alive, holding models, silent inside the ceiling: busy, not
    /// unresponsive — and not a lifecycle down.
    #[tokio::test]
    async fn silence_while_models_are_resident_is_busy() {
        let fake = fake_backend(Some(vec!["qwen3.8:27b-mlx"]), 2_000).await;
        let (store, _dir) = temp_store();
        let hb = regent(store.clone(), fake.url.clone())
            .with_observation(no_evidence())
            .with_probe_timeout(Duration::from_millis(300));
        hb.run_one_cycle().await;

        let evs = heartbeat_events(&store);
        assert_eq!(evs.len(), 1, "{evs:?}");
        let f = EventFacts::parse(&evs[0]);
        assert_eq!(f.family, "inference:busy", "{evs:?}");
        assert_eq!(f.get("resident"), Some("qwen3.8:27b-mlx"));
        assert_eq!(f.int("resident_count"), Some(1));
        assert!(!evs.iter().any(|e| e.starts_with("inference:unresponsive")));
        assert!(!lifecycle_events(&store)
            .iter()
            .any(|e| e.contains("health:down")));
    }

    /// Silence from an idle backend — nothing resident — is still
    /// unresponsive. Busy needs evidence of occupation.
    #[tokio::test]
    async fn silence_from_an_idle_backend_is_still_unresponsive() {
        let fake = fake_backend(Some(vec![]), 2_000).await;
        let (store, _dir) = temp_store();
        let hb = regent(store.clone(), fake.url.clone())
            .with_observation(no_evidence())
            .with_probe_timeout(Duration::from_millis(300));
        hb.run_one_cycle().await;

        let evs = heartbeat_events(&store);
        let f = EventFacts::parse(&evs[0]);
        assert_eq!(f.family, "inference:unresponsive");
        assert_eq!(f.get("reason"), Some("no_response"));
        assert_eq!(
            *fake.asked_for.lock().unwrap(),
            vec!["qwen3:8b".to_string()]
        );
    }

    /// A backend that is not Ollama has no `/api/ps`. Residency is unknown,
    /// and the cycle behaves exactly as it did before 2026-11-15.
    #[tokio::test]
    async fn without_residency_the_probe_falls_back_to_the_regents_model() {
        let fake = fake_backend(None, 0).await;
        let (store, _dir) = temp_store();
        let hb = regent(store.clone(), fake.url.clone()).with_observation(no_evidence());
        hb.run_one_cycle().await;

        assert_eq!(
            *fake.asked_for.lock().unwrap(),
            vec!["qwen3:8b".to_string()]
        );
        let evs = heartbeat_events(&store);
        let f = EventFacts::parse(&evs[0]);
        assert_eq!(f.family, "inference:verified");
        // `derived` or `configured` — which one depends on the process-wide
        // last-forwarded model, which other tests in this binary write. Either
        // is the Regent's own provenance; what must not appear is `resident`.
        assert!(
            matches!(f.get("model_source"), Some("derived") | Some("configured")),
            "{:?}",
            f.get("model_source")
        );
    }

    #[test]
    fn an_untagged_name_is_the_latest_tag() {
        assert!(same_model("qwen3", "qwen3:latest"));
        assert!(same_model("Qwen3:8B", "qwen3:8b"));
        assert!(!same_model("qwen3:8b", "qwen3:latest"));
    }
}
