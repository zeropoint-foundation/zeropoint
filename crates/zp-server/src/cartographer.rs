//! Cartographer — background task that materializes the ontology from
//! the receipt chain.
//!
//! Per `docs/design/CARTOGRAPHER-IMPLEMENTATION-DESIGN-2026-07.md` §Section 3.
//!
//! ## P3 scope (this file)
//!
//! - Startup: open `ontology.db`, catchup from `last_processed_sequence`
//! - Per-receipt processing pipeline:
//!   - Project `AuditEntry` → `BoundaryInput`
//!   - Load current active trajectory from ontology (or None on cold start)
//!   - Evaluate boundary via `zp_ontology::evaluate_boundary`
//!   - On `NewTrajectory`: create Trajectory row, link receipt, advance HWM
//!   - On `ContinueTrajectory`: update trajectory's last_active, link receipt
//! - Notifier hook (`AppendNotifier`) pushing rowids into a bounded tokio channel
//! - Steady-state loop consuming the channel
//! - Backpressure: bounded channel with catchup-mode fallback
//!
//! ## Deferred to P3.1+
//!
//! - Cartographer's own receipt emission (`ontology:cartographer:startup`,
//!   `ontology:trajectory:created`, etc.) — requires signing-key derivation
//!   integrated with sovereignty loader; separate arc.
//! - `multi_conversation_history` tracking (stubbed to `false` in v1;
//!   defer to P4 with per-trajectory conversation-id set persistence).
//! - Dormant → resumption matching (P4).
//! - Object CREATE/UPDATE for sub-objects (Decision, Insight, Artifact,
//!   Friction) — currently only Trajectory materialization is wired.
//! - Graceful-shutdown ceremony beyond channel-drain (P3.2).
//! - Operator-correction receipt consumption (P6).
//!
//! ## Determinism (ONTOLOGY-DETERMINISM-GAP-2026-11)
//!
//! The ontology is a derived cache; the claim it can honestly make is that it
//! is a *function* of (chain prefix, boundary config, admission table,
//! Cartographer version). Four things in this file hold that claim:
//!
//! - [`rebuild_from_chain`] — drop every derived row and replay from genesis,
//!   as a function rather than a runbook step.
//! - [`Provenance`] is recorded on every pass and **compared on startup**: a
//!   graph built under a different config, table or code refuses to be caught
//!   up on top of and asks for a rebuild. `ZP_CARTOGRAPHER_REBUILD=1` does it.
//! - Catchup is fail-fast. A per-entry failure used to be logged and skipped,
//!   with the high-water mark advancing past it, so a transient error during
//!   replay produced a different graph with no record that it had.
//! - The chain head's `entry_hash` is recorded with the sequence, so the
//!   prefix the graph is a function of is named by content, not rowid.
//!
//! The test for all of it is `tests/cartographer_determinism.rs`: the same
//! chain materialised twice, and once in one pass versus in small batches,
//! renders byte-identical through `OntologyStore::canonical_dump`.

use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

use zp_audit::{AppendNotifier, AuditStore};
use zp_core::{ActorId, AuditAction, AuditEntry};
use zp_ontology::admission::{disposition, Disposition};
use zp_ontology::boundary::extract_event_prefix;
use zp_ontology::objects::{
    Artifact, ArtifactStatus, ArtifactType, Decision, DecisionStatus, Friction, FrictionSeverity,
    FrictionStatus, Insight,
};
use zp_ontology::{
    cadence_cap_vetoed, cadence_forces_boundary, canonicalize_boundary_signals, derive_object_id,
    derive_trajectory_id, evaluate_boundary, signal_explicit_marker, BoundaryConfig,
    BoundaryDecision, BoundaryInput, BoundaryReason, BoundarySignals, ObjectId, ObjectType,
    OntologyStore, Provenance, Trajectory, TrajectoryContext, TrajectoryStatus,
};

/// Environment variable that asks the Cartographer to rebuild the graph from
/// genesis at startup instead of catching up. Read once, like
/// `ZP_CARTOGRAPHER_ENABLED`.
pub const REBUILD_ENV: &str = "ZP_CARTOGRAPHER_REBUILD";

/// What this binary, under this config, would build. Compared against what
/// the store says built it.
pub fn current_provenance(boundary_config: &BoundaryConfig) -> Provenance {
    Provenance {
        cartographer_version: env!("CARGO_PKG_VERSION").to_string(),
        boundary_config_json: serde_json::to_string(boundary_config)
            .unwrap_or_else(|_| "{}".to_string()),
        admission_version: zp_ontology::admission::version(),
    }
}

/// Startup provenance check. `Ok(true)` means the store is ours to catch up;
/// `Ok(false)` means it was built by something else and must be rebuilt
/// first; `Err` is a store fault.
pub fn provenance_matches(ontology: &OntologyStore, current: &Provenance) -> Result<bool, String> {
    match ontology
        .provenance()
        .map_err(|e| format!("provenance: {e}"))?
    {
        None => {
            // Fresh store, or one from before provenance was recorded. A
            // fresh store has nothing to be wrong about; an old one has an
            // empty graph only if it was never run. Either way, stamp it and
            // treat the graph as ours — the alternative is refusing every
            // pre-existing ontology.db on the first upgrade, which is correct
            // but not useful. `object_count > 0` with no provenance is logged
            // so the operator can choose to rebuild.
            let n = ontology
                .object_count()
                .map_err(|e| format!("object_count: {e}"))?;
            if n > 0 {
                warn!(
                    objects = n,
                    "Cartographer: ontology.db has {n} objects and no recorded provenance — \
                     adopting it under the current config. Set {REBUILD_ENV}=1 to rebuild instead."
                );
            }
            ontology
                .set_provenance(current)
                .map_err(|e| format!("set_provenance: {e}"))?;
            Ok(true)
        }
        Some(stored) if &stored == current => Ok(true),
        Some(stored) => {
            error!(
                stored_version = %stored.cartographer_version,
                current_version = %current.cartographer_version,
                stored_admission = stored.admission_version,
                current_admission = current.admission_version,
                config_differs = stored.boundary_config_json != current.boundary_config_json,
                "Cartographer: ontology.db was materialised under a different \
                 (version, boundary config, admission table) — refusing to catch up on top of it. \
                 Set {REBUILD_ENV}=1 to rebuild from genesis."
            );
            Ok(false)
        }
    }
}

/// Drop every derived row and replay the chain from genesis under the current
/// config, recording provenance and the chain head. The runbook's "delete
/// `ontology.db` and restart" as a function: callable, testable, and not
/// paid for with a sovereign-root ceremony.
pub async fn rebuild_from_chain(
    ontology: &OntologyStore,
    audit_store: &Arc<std::sync::Mutex<AuditStore>>,
    boundary_config: &BoundaryConfig,
    batch_size: usize,
) -> Result<usize, String> {
    ontology
        .reset_for_rebuild()
        .map_err(|e| format!("reset_for_rebuild: {e}"))?;
    ontology
        .set_provenance(&current_provenance(boundary_config))
        .map_err(|e| format!("set_provenance: {e}"))?;
    let n = run_catchup(ontology, audit_store, 0, boundary_config, batch_size).await?;
    ontology
        .finish_rebuild()
        .map_err(|e| format!("finish_rebuild: {e}"))?;
    info!(receipts = n, "Cartographer rebuild from genesis complete");
    Ok(n)
}

// ── Config ─────────────────────────────────────────────────────────────────

/// Cartographer runtime configuration.
pub struct CartographerConfig {
    pub enabled: bool,
    /// Path to the ontology.db file. Defaults to `<data_dir>/ontology.db`.
    pub ontology_db_path: PathBuf,
    /// Boundary detection thresholds and tunables.
    pub boundary_config: BoundaryConfig,
    /// Bounded channel capacity for notifier → task communication.
    /// Default 1000. Overflow triggers catchup-mode fallback.
    pub channel_capacity: usize,
    /// Batch size for chain catchup fetches. Default 500.
    pub catchup_batch_size: usize,
}

impl Default for CartographerConfig {
    fn default() -> Self {
        CartographerConfig {
            enabled: false,
            ontology_db_path: PathBuf::from("ontology.db"),
            boundary_config: BoundaryConfig::default(),
            channel_capacity: 1000,
            catchup_batch_size: 500,
        }
    }
}

// ── Notifier ───────────────────────────────────────────────────────────────

/// Notifier implementing `AppendNotifier` that pushes sealed-entry rowids
/// into the Cartographer's processing channel.
///
/// Non-blocking per the `AppendNotifier` contract — uses `try_send` and drops
/// on overflow (triggering catchup-mode fallback on the consumer side).
pub struct CartographerNotifier {
    tx: mpsc::Sender<i64>,
}

impl CartographerNotifier {
    pub fn new(tx: mpsc::Sender<i64>) -> Self {
        CartographerNotifier { tx }
    }
}

impl AppendNotifier for CartographerNotifier {
    fn notify(&self, _entry: &AuditEntry, sequence: i64) {
        // try_send prevents blocking the append path. On full channel we drop
        // the notification; consumer detects gap via last_processed_sequence
        // and enters catchup mode.
        if self.tx.try_send(sequence).is_err() {
            debug!(
                sequence,
                "Cartographer notifier channel full — signal dropped; catchup will recover"
            );
        }
    }
}

/// The one place the ontology database path is computed.
///
/// It exists because the Cartographer and the Regent each derived it
/// independently and derived it differently. The Cartographer used
/// `config.data_dir`; the Regent used the argument `spawn_regent` calls
/// `data_dir`, which `lib.rs` populates with `config.home_dir`. On this
/// machine that is `~/ZeroPoint` against `~/ZeroPoint/data`, so the producer
/// wrote one file and the consumer opened another, empty one — and neither
/// logged anything wrong, because opening a fresh ontology store is a normal
/// thing to succeed at.
///
/// P8: one canonical path per substrate concern. Two call sites deriving the
/// same path from different fields is that principle being violated in the
/// most literal sense available.
pub fn ontology_db_path(data_dir: &str) -> std::path::PathBuf {
    std::path::PathBuf::from(data_dir).join("ontology.db")
}

// ── Task ───────────────────────────────────────────────────────────────────

/// Spawn the Cartographer background task.
///
/// The task:
/// 1. Opens the ontology store, migrates schema
/// 2. Catches up from `last_processed_sequence` by paging through chain
/// 3. Enters steady-state loop consuming from the notifier channel
///
/// Returns a `CartographerNotifier` the caller must install via
/// `AuditStore::set_notifier`. If `config.enabled` is false, returns None.
pub fn spawn_cartographer_task(
    config: CartographerConfig,
    audit_store: Arc<std::sync::Mutex<AuditStore>>,
) -> Option<Arc<CartographerNotifier>> {
    if !config.enabled {
        debug!("Cartographer disabled — task not spawned");
        return None;
    }

    let (tx, mut rx) = mpsc::channel::<i64>(config.channel_capacity);
    let notifier = Arc::new(CartographerNotifier::new(tx));

    tokio::spawn(async move {
        // ── Startup: open ontology store ──────────────────────────────────
        let ontology = match OntologyStore::open(&config.ontology_db_path) {
            Ok(s) => s,
            Err(e) => {
                error!(
                    path = %config.ontology_db_path.display(),
                    error = %e,
                    "Cartographer failed to open ontology store — task exiting"
                );
                return;
            }
        };

        // ── Provenance: is this graph ours to extend? ─────────────────────
        let current = current_provenance(&config.boundary_config);
        let rebuild_requested = std::env::var(REBUILD_ENV)
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        let interrupted = ontology.rebuild_in_progress().unwrap_or(false);
        if rebuild_requested || interrupted {
            if interrupted && !rebuild_requested {
                warn!("Cartographer: a previous rebuild did not finish — rebuilding from genesis");
            }
            match rebuild_from_chain(
                &ontology,
                &audit_store,
                &config.boundary_config,
                config.catchup_batch_size,
            )
            .await
            {
                Ok(_) => {}
                Err(e) => {
                    error!(error = %e, "Cartographer rebuild failed — task exiting");
                    return;
                }
            }
        } else {
            match provenance_matches(&ontology, &current) {
                Ok(true) => {}
                Ok(false) => {
                    // Fail closed. Catching up would produce a graph that no
                    // single (chain, config, code) triple explains.
                    error!(
                        "Cartographer: provenance mismatch — task exiting without materialising"
                    );
                    return;
                }
                Err(e) => {
                    error!(error = %e, "Cartographer provenance check failed — task exiting");
                    return;
                }
            }
        }

        let starting_hwm = ontology
            .last_processed_sequence()
            .unwrap_or(None)
            .unwrap_or(0);
        info!(
            last_processed_sequence = starting_hwm,
            chain_head = ?ontology.chain_head_hash().unwrap_or(None),
            cartographer_version = %current.cartographer_version,
            admission_version = current.admission_version,
            "Cartographer starting"
        );

        // ── Catchup: page through chain from HWM ──────────────────────────
        if let Err(e) = run_catchup(
            &ontology,
            &audit_store,
            starting_hwm,
            &config.boundary_config,
            config.catchup_batch_size,
        )
        .await
        {
            error!(error = %e, "Cartographer catchup failed — task exiting");
            return;
        }

        // ── Steady state: consume notifier channel ────────────────────────
        info!("Cartographer entering steady-state loop");
        while let Some(sequence) = rx.recv().await {
            let expected_hwm = ontology
                .last_processed_sequence()
                .unwrap_or(None)
                .unwrap_or(0);
            if sequence <= expected_hwm {
                // Already processed (catchup covered it) — skip.
                continue;
            }
            if sequence > expected_hwm + 1 {
                // Gap: notifier dropped one or more signals. Trigger catchup.
                warn!(
                    expected = expected_hwm + 1,
                    got = sequence,
                    "Cartographer detected sequence gap — entering catchup"
                );
                if let Err(e) = run_catchup(
                    &ontology,
                    &audit_store,
                    expected_hwm,
                    &config.boundary_config,
                    config.catchup_batch_size,
                )
                .await
                {
                    error!(error = %e, "Cartographer gap-catchup failed — continuing");
                }
                continue;
            }
            // Normal path: process this receipt.
            if let Err(e) =
                process_one_receipt(&ontology, &audit_store, sequence, &config.boundary_config)
                    .await
            {
                error!(sequence, error = %e, "Cartographer per-receipt processing failed");
            }
        }

        info!("Cartographer channel closed — task exiting");
    });

    Some(notifier)
}

// ── Catchup ────────────────────────────────────────────────────────────────

pub async fn run_catchup(
    ontology: &OntologyStore,
    audit_store: &Arc<std::sync::Mutex<AuditStore>>,
    starting_after: i64,
    boundary_config: &BoundaryConfig,
    batch_size: usize,
) -> Result<usize, String> {
    let mut cursor = starting_after;
    let mut total_processed = 0usize;

    loop {
        // Fetch a batch of receipts after cursor.
        let batch: Vec<(i64, AuditEntry)> = {
            let guard = audit_store.lock().map_err(|e| format!("audit lock: {e}"))?;
            guard
                .export_entries_after_rowid(cursor, batch_size)
                .map_err(|e| format!("export_entries_after_rowid: {e}"))?
        };

        if batch.is_empty() {
            break;
        }

        for (rowid, entry) in batch {
            // Fail-fast. The previous shape logged and continued, and the
            // next entry's success advanced the high-water mark past the
            // failure — so a transient store error during a replay yielded a
            // graph missing one receipt, with `last_processed_sequence`
            // asserting it was there. The HWM is only set inside a
            // successful `process_entry`, so stopping here leaves it at the
            // last entry actually folded in, and the next start resumes
            // from exactly there.
            if let Err(e) = process_entry(ontology, &entry, rowid, boundary_config) {
                error!(
                    rowid,
                    error = %e,
                    processed = total_processed,
                    "Cartographer catchup: per-entry failure — stopping so the high-water mark stays honest"
                );
                return Err(format!("catchup stopped at rowid {rowid}: {e}"));
            }
            cursor = rowid;
            total_processed += 1;
        }
    }

    if total_processed > 0 {
        info!(count = total_processed, "Cartographer catchup complete");
    }
    Ok(total_processed)
}

async fn process_one_receipt(
    ontology: &OntologyStore,
    audit_store: &Arc<std::sync::Mutex<AuditStore>>,
    sequence: i64,
    boundary_config: &BoundaryConfig,
) -> Result<(), String> {
    // Fetch the specific entry by re-using export_entries_after_rowid
    // with a narrow window. Not ideal — could add a get_by_rowid, but for
    // P3 v1 this works.
    let batch = {
        let guard = audit_store.lock().map_err(|e| format!("audit lock: {e}"))?;
        guard
            .export_entries_after_rowid(sequence - 1, 1)
            .map_err(|e| format!("export_entries_after_rowid: {e}"))?
    };

    let (rowid, entry) = match batch.into_iter().next() {
        Some(pair) => pair,
        None => {
            debug!(sequence, "Cartographer: no entry at requested sequence");
            return Ok(());
        }
    };

    process_entry(ontology, &entry, rowid, boundary_config)
}

// ── Per-entry processing ───────────────────────────────────────────────────

pub fn process_entry(
    ontology: &OntologyStore,
    entry: &AuditEntry,
    rowid: i64,
    boundary_config: &BoundaryConfig,
) -> Result<(), String> {
    let input = project_to_boundary_input(entry);

    // ── Admission ────────────────────────────────────────────────────────
    //
    // Before this, every entry could found a trajectory. On ALPHA that gave
    // 44,136 trajectories with a median of two receipts, 84% of them founded
    // by telemetry — the 60-second canary and `cognitive:input`, the receipt
    // recording that a prompt was composed. The Regent reads the most
    // recently active trajectory, so it was being handed the substrate's own
    // instrumentation as the subject of its work.
    //
    // `admission.toml` decides what a receipt may become. Evidence still
    // attaches to whatever trajectory is current — nothing is lost from the
    // record — it simply stops being able to *name* a thread.
    let disp = disposition(input.event.as_deref());
    if disp == Disposition::Ignore {
        // Test fixtures in the recognized-prefix list. Admitting these would
        // write scaffolding into the permanent derived record. The high-water
        // mark still advances: ignored is processed, not skipped.
        ontology
            .set_last_processed_sequence(rowid)
            .map_err(|e| format!("set_last_processed_sequence: {e}"))?;
        ontology
            .set_chain_head_hash(&entry.entry_hash)
            .map_err(|e| format!("set_chain_head_hash: {e}"))?;
        return Ok(());
    }

    let current = ontology
        .most_recently_active_trajectory()
        .map_err(|e| format!("most_recently_active_trajectory: {e}"))?;

    // Child materialisation used to happen here, ahead of the trajectory
    // logic, and returned early. That had two consequences, both measured on
    // ALPHA 2026-09-08 after the first full rebuild:
    //
    //   * it wrote an `object_receipts` row against the trajectory without
    //     appending to that trajectory's `receipt_refs`, so the two views of
    //     "which receipts belong to this trajectory" disagreed by exactly the
    //     number of child materialisations — 126,912 of 833,549;
    //   * it skipped the cadence cap entirely, since the cap is only reached
    //     through the trajectory branch below.
    //
    // So the trajectory is resolved first now, and children are materialised
    // against whatever it turns out to be. A child object needs a thread to
    // hang from — Decision, Insight, Artifact and Friction all carry a
    // trajectory_id — and resolving first guarantees one exists, including on
    // a cold substrate where the first admitted receipt of any kind opens it.
    match current {
        None => {
            // Cold start: no trajectory exists yet. Always create new with
            // a synthetic "cold_start" signals marker so the derived ID is
            // stable across rebuilds — same first-receipt always produces
            // the same first-trajectory ID.
            let cold_start_signals = r#"{"conversation":0.0000,"time_gap":0.0000,"explicit_marker":null,"cold_start":true}"#;
            create_new_trajectory(
                ontology,
                &input,
                entry,
                1.0,
                cold_start_signals,
                // The first thread on a fresh substrate is not a detected
                // boundary and not a cadence cut. Recorded as the cap so it
                // seeds no domain profile either — the first receipt the
                // substrate ever wrote is no more entitled to name a thread
                // than the 251st.
                BoundaryReason::ReceiptCountCap,
            )?;
        }
        Some(traj) => {
            // Only a founding receipt may open a new thread. Everything else
            // that reaches here is Evidence, and evidence extends whatever is
            // current rather than starting something. Without this the
            // boundary detector was being asked to decide whether a canary
            // read began a new piece of work, a question with no good answer.
            let ctx = trajectory_context_from(&traj);
            let decision = if disp == Disposition::Founds {
                evaluate_boundary(&input, &ctx, boundary_config)
            } else {
                // Evidence cannot *start* a thread — asking the detector
                // whether a canary read began new work is a question with no
                // good answer, which is why this branch exists at all.
                //
                // But "should this thread close?" is a different question from
                // "does this receipt open one", and evidence is entitled to an
                // answer. Routing evidence past `evaluate_boundary` took the
                // cadence cap with it, and one trajectory reached 168,628
                // receipts against a cap of 250 because after the founding
                // receipt nothing ever asked again.
                let marker = signal_explicit_marker(&input);
                let signals = BoundarySignals {
                    conversation: 0.0,
                    time_gap: 0.0,
                    domain: 0.0,
                    explicit_marker: marker,
                };
                if cadence_forces_boundary(&ctx, boundary_config, marker) {
                    BoundaryDecision::NewTrajectory {
                        confidence: 1.0,
                        signals,
                        reason: BoundaryReason::ReceiptCountCap,
                    }
                } else {
                    // An operator continuity marker still vetoes the cap (P9:
                    // the operator's statement beats a mechanical threshold).
                    // It is logged rather than applied silently — an override
                    // nobody can see is how a trajectory reaches six figures
                    // without anyone having consented to it.
                    if cadence_cap_vetoed(&ctx, boundary_config, marker) {
                        warn!(
                            traj = %traj.id.to_hex(),
                            receipts = ctx.receipt_count,
                            cap = boundary_config.trajectory_receipt_cap,
                            "Cartographer: cadence cap suppressed by operator continuity marker"
                        );
                    }
                    BoundaryDecision::ContinueTrajectory {
                        confidence: 0.0,
                        signals,
                    }
                }
            };
            match decision {
                BoundaryDecision::NewTrajectory {
                    confidence,
                    signals,
                    reason,
                } => {
                    debug!(
                        prior_traj = %traj.id.to_hex(),
                        new_confidence = confidence,
                        "Cartographer: boundary detected"
                    );
                    let signals_json = canonicalize_boundary_signals(&signals);
                    create_new_trajectory(
                        ontology,
                        &input,
                        entry,
                        confidence,
                        &signals_json,
                        reason,
                    )?;
                }
                BoundaryDecision::ContinueTrajectory {
                    confidence: _,
                    signals: _,
                } => {
                    // Extend the current trajectory: update last_active,
                    // append receipt_refs, update boundary-detection state,
                    // link receipt row.
                    let mut updated = traj.clone();
                    updated.last_active = input.timestamp;
                    updated.receipt_refs.push(entry.id.clone());

                    // P4 boundary-detection state update — records this
                    // receipt's conversation_id and event prefix so future
                    // S1/S4 evaluations have accurate context.
                    let event_prefix = input.event.as_deref().map(extract_event_prefix);
                    updated.record_receipt_context(
                        input.conversation_id.clone(),
                        event_prefix.as_deref(),
                    );

                    ontology
                        .update_object(&updated)
                        .map_err(|e| format!("update trajectory: {e}"))?;
                    ontology
                        .link_receipt(&updated.id, &entry.id, Some("evidence"))
                        .map_err(|e| format!("link_receipt: {e}"))?;
                }
            }
        }
    }

    // The receipt is now attached to a trajectory — either one it founded or
    // one it extended, and in both cases `object_receipts` and that
    // trajectory's `receipt_refs` were written together. If the receipt also
    // *names* something, that object is created here, under whichever
    // trajectory it landed in.
    if disp.materialises_child() {
        let traj = ontology
            .most_recently_active_trajectory()
            .map_err(|e| format!("most_recently_active_trajectory: {e}"))?
            .ok_or_else(|| {
                // Unreachable: the match above creates a trajectory on every
                // path. Stated rather than unwrapped so a future edit that
                // breaks the guarantee fails here with its own name on it.
                "no trajectory after resolution — process_entry invariant broken".to_string()
            })?;
        let child_id = materialise_child(ontology, entry, &input, disp, &traj.id)?;
        // The child carries this receipt in its payload `receipt_refs`, so it
        // needs the matching `object_receipts` row too. Without it the child
        // has the same split-view defect the trajectory had, just somewhere
        // the reconciler does not currently look.
        ontology
            .link_receipt(&child_id, &entry.id, Some("origin"))
            .map_err(|e| format!("link_receipt(child): {e}"))?;
    }

    // Advance high-water mark. Idempotent — replaying same rowid is fine.
    // The chain head's hash goes with it: the sequence names a rowid, and a
    // different chain could have the same rowid; the hash names the prefix.
    ontology
        .set_last_processed_sequence(rowid)
        .map_err(|e| format!("set_last_processed_sequence: {e}"))?;
    ontology
        .set_chain_head_hash(&entry.entry_hash)
        .map_err(|e| format!("set_chain_head_hash: {e}"))?;
    Ok(())
}

// ── Child materialisers ────────────────────────────────────────────────────
//
// Decision, Insight, Artifact and Friction have been defined in objects.rs
// and implemented OntologyObject since P3, and nothing has ever created one.
// The store was ready; only the Cartographer never made anything to put in
// it. That is why a Trajectory ended up meaning everything — with a
// one-object vocabulary, every receipt that mattered had to become a thread.
//
// Titles here are still derived from the event, as trajectory titles are.
// That remains v1 (cartographer.rs derive_trajectory_title) and is the next
// thing to improve; admission fixes *what* is represented, not yet how well
// it is named.

/// A short, human-facing name for a receipt, from its event string.
fn title_from_event(input: &BoundaryInput, fallback: &str) -> String {
    match &input.event {
        Some(e) => e.replace(':', " · "),
        None => fallback.to_string(),
    }
}

/// Severity from the event's second segment where officers encode one.
///
/// `governance_request:{severity}:{subject}` (zp-officers/src/request.rs:103)
/// carries it; most families do not, and guessing for those would put a
/// confident number on an absence.
fn severity_from_event(event: Option<&str>) -> FrictionSeverity {
    let seg = event.and_then(|e| e.split(':').nth(1)).unwrap_or("");
    match seg {
        "critical" => FrictionSeverity::Critical,
        "high" => FrictionSeverity::High,
        "warning" | "medium" => FrictionSeverity::Medium,
        _ => FrictionSeverity::Low,
    }
}

fn materialise_child(
    ontology: &OntologyStore,
    entry: &AuditEntry,
    input: &BoundaryInput,
    disp: Disposition,
    trajectory_id: &ObjectId,
) -> Result<ObjectId, String> {
    let now = input.timestamp;
    let title = title_from_event(input, "(no event)");

    match disp {
        Disposition::Decision => {
            let id = derive_object_id(ObjectType::Decision, &entry.entry_hash, &title);
            let obj = Decision {
                id,
                trajectory_id: *trajectory_id,
                title,
                description: String::new(),
                status: DecisionStatus::Active,
                superseded_by: None,
                created_at: now,
                receipt_refs: vec![entry.id.clone()],
            };
            ontology
                .insert_object(&obj)
                .map_err(|e| format!("insert decision: {e}"))?;
            Ok(obj.id)
        }

        Disposition::Insight | Disposition::Awaiting => {
            // An unanswered governance request is something a later cycle
            // needs to know, which is what an Insight is. Tagged so the two
            // can be told apart without re-deriving from the event.
            let tag = if disp == Disposition::Awaiting {
                "awaiting-decision"
            } else {
                "observed"
            };
            let id = derive_object_id(ObjectType::Insight, &entry.entry_hash, &title);
            let obj = Insight {
                id,
                trajectory_id: *trajectory_id,
                title,
                description: String::new(),
                tags: vec![tag.to_string()],
                created_at: now,
                receipt_refs: vec![entry.id.clone()],
            };
            ontology
                .insert_object(&obj)
                .map_err(|e| format!("insert insight: {e}"))?;
            Ok(obj.id)
        }

        Disposition::Artifact => {
            let id = derive_object_id(ObjectType::Artifact, &entry.entry_hash, &title);
            let obj = Artifact {
                id,
                trajectory_id: *trajectory_id,
                title,
                artifact_type: ArtifactType::Document,
                location: String::new(),
                author: entry.actor.clone(),
                status: ArtifactStatus::Current,
                related_decision: None,
                created_at: now,
                receipt_refs: vec![entry.id.clone()],
            };
            ontology
                .insert_object(&obj)
                .map_err(|e| format!("insert artifact: {e}"))?;
            Ok(obj.id)
        }

        Disposition::Friction => {
            // Friction accumulates rather than multiplies. The struct carries
            // `occurrences`, `first_seen` and `last_seen` precisely so that
            // the same problem happening a hundred times is one object with a
            // count, not a hundred objects — which is the shape the rest of
            // this file got wrong for trajectories.
            //
            // The id is derived from the trajectory and the title rather than
            // from the receipt, so a recurrence collides with itself by
            // construction and there is no separate dedup path to keep in
            // step.
            let id = derive_object_id(ObjectType::Friction, &trajectory_id.to_hex(), &title);
            match ontology
                .get_object::<Friction>(&id)
                .map_err(|e| format!("get friction: {e}"))?
            {
                Some(mut existing) => {
                    existing.occurrences = existing.occurrences.saturating_add(1);
                    existing.last_seen = now;
                    existing.receipt_refs.push(entry.id.clone());
                    ontology
                        .update_object(&existing)
                        .map_err(|e| format!("update friction: {e}"))?;
                    Ok(existing.id)
                }
                None => {
                    let obj = Friction {
                        id,
                        trajectory_id: *trajectory_id,
                        title,
                        description: String::new(),
                        severity: severity_from_event(input.event.as_deref()),
                        status: FrictionStatus::Active,
                        occurrences: 1,
                        first_seen: now,
                        last_seen: now,
                        workaround: None,
                        created_at: now,
                        receipt_refs: vec![entry.id.clone()],
                    };
                    ontology
                        .insert_object(&obj)
                        .map_err(|e| format!("insert friction: {e}"))?;
                    Ok(obj.id)
                }
            }
        }

        // Founds, Evidence and Ignore never reach here — materialises_child
        // is the guard, and this arm exists so a new disposition added to the
        // enum fails to compile rather than falling through silently.
        Disposition::Founds | Disposition::Evidence | Disposition::Ignore => Err(format!(
            "materialise_child called for {disp:?}, which materialises nothing"
        )),
    }
}

// ── Helpers ────────────────────────────────────────────────────────────────

fn project_to_boundary_input(entry: &AuditEntry) -> BoundaryInput {
    let event = match &entry.action {
        AuditAction::SystemEvent { event } => Some(event.clone()),
        _ => None,
    };
    BoundaryInput {
        conversation_id: entry.conversation_id.clone(),
        timestamp: entry.timestamp,
        event,
    }
}

/// Create a new Trajectory for the current receipt, insert it, and link
/// the receipt as origin. Used by both the cold-start branch (no prior
/// trajectory exists) and the NewTrajectory decision branch (boundary
/// detected against prior trajectory).
///
/// On cold-start, `signals_json` should represent a synthetic "cold_start"
/// marker so the derived ID is stable across rebuilds; on boundary
/// detection, callers pass the actual canonicalized signals JSON.
fn create_new_trajectory(
    ontology: &OntologyStore,
    input: &BoundaryInput,
    entry: &AuditEntry,
    boundary_confidence: f32,
    signals_json: &str,
    founded_by: BoundaryReason,
) -> Result<(), String> {
    let id = derive_trajectory_id(&entry.entry_hash, signals_json);

    // Initialize boundary-detection state with this originating receipt's
    // conversation_id + event prefix, so S1 and S4 have context immediately.
    //
    // Except when the cadence cap forced the boundary. Then the originating
    // receipt is whichever one happened to be number 251 — it did not start
    // anything, it merely arrived at the moment a counter tripped. Seeding a
    // domain profile from it states "this thread is about chain:canary" on
    // the evidence of one arbitrary receipt, and S4 scores that claim at full
    // strength: +0.8 for a foreign namespace, over the 0.5 threshold on its
    // own. The next founding receipt then closes the thread immediately.
    //
    // Measured on ALPHA 2026-09-08, after the cap began founding from
    // evidence receipts: 96 one-receipt trajectories, 69 of them seeded by a
    // canary. Damping S4 by receipt count removed those and created 112
    // two-receipt ones instead, because a warmup only moves the count at
    // which a thin profile becomes decisive. Not seeding is the fix; the
    // profile then accumulates from receipts the thread actually contains.
    //
    // The conversation seed is kept in both cases. Conversation identity is a
    // fact about the receipt, true whichever way the boundary was decided,
    // and S1 is not scoring an accumulated distribution.
    let mut event_prefix_counts = std::collections::BTreeMap::new();
    if founded_by != BoundaryReason::ReceiptCountCap {
        if let Some(p) = input.event.as_deref().map(extract_event_prefix) {
            event_prefix_counts.insert(p, 1u32);
        }
    }

    let traj = Trajectory {
        id,
        title: derive_trajectory_title(input, founded_by),
        status: TrajectoryStatus::Active,
        boundary_confidence,
        parent_id: None,
        tags: vec![],
        created_at: input.timestamp,
        last_active: input.timestamp,
        receipt_refs: vec![entry.id.clone()],
        dominant_conversation_id: input.conversation_id.clone(),
        seen_conversation_ids: vec![input.conversation_id.clone()],
        event_prefix_counts,
        founded_by: Some(founded_by),
    };
    ontology
        .insert_object(&traj)
        .map_err(|e| format!("insert new trajectory: {e}"))?;
    ontology
        .link_receipt(&traj.id, &entry.id, Some("origin"))
        .map_err(|e| format!("link_receipt: {e}"))?;
    Ok(())
}

fn trajectory_context_from(traj: &Trajectory) -> TrajectoryContext {
    // P4: real per-trajectory state carried by Trajectory struct.
    // dominant_conversation_id and event-prefix distribution are
    // populated on every ContinueTrajectory update via
    // Trajectory::record_receipt_context.
    TrajectoryContext {
        dominant_conversation_id: traj.dominant_conversation_id.clone(),
        multi_conversation_history: traj.has_multi_conversation_history(),
        last_active: traj.last_active,
        receipt_count: traj.receipt_refs.len() as u32,
        dominant_event_prefix: traj.dominant_event_prefix(),
        top_prefixes: traj.top_event_prefixes(3),
    }
}

fn derive_trajectory_title(input: &BoundaryInput, founded_by: BoundaryReason) -> String {
    // A cadence cut has no subject, and saying so is the whole point.
    //
    // The cap fires because a counter reached 250, and the receipt that
    // crossed it did not begin anything. Naming the segment after that
    // receipt produced titles like "Trajectory: chain:canary" — 493 of them
    // on ALPHA — which read as statements about what the thread was about
    // and were determined by arrival order. 723 were "(untitled)" simply
    // because the crossing receipt carried no event at all.
    //
    // Deriving instead from the segment's dominant content does not rescue
    // it: measured, no event family exceeds 24% of a 250-receipt window, so
    // the honest label for a slice of continuous telemetry is that it is a
    // slice. A name is not owed to everything.
    if founded_by == BoundaryReason::ReceiptCountCap {
        return "(cadence segment)".to_string();
    }

    // An end marker closes work; it does not open any. S5 scores it at +1.0
    // because a boundary genuinely is here, so the receipt after it starts a
    // new thread — but the marker itself carries no subject, and naming the
    // interval after the marker's own family produced threads called
    // "Trajectory: ontology:trajectory". What follows an `end` is the gap
    // before the next declared piece of work, and calling it that is more
    // useful than pretending it is one.
    if founded_by == BoundaryReason::ExplicitEndMarker {
        return "(between threads)".to_string();
    }

    let Some(event) = input.event.as_deref() else {
        return "(untitled)".to_string();
    };

    // A founding receipt that carries prose is describing its own subject —
    // `regent:arc:opened cycles=0 investigate the shadow credential warning`.
    // That is a producer stating what the work is, which beats any inference
    // this function could make from the family name.
    let facts = zp_core::EventFacts::parse(event);
    if !facts.detail.is_empty() {
        return facts.detail;
    }

    // Otherwise the family prefix, which at least says what kind of thing
    // opened the thread. Still v1: it names a receipt family, not a subject.
    let prefix = facts
        .family
        .split(':')
        .take(2)
        .collect::<Vec<_>>()
        .join(":");
    format!("Trajectory: {prefix}")
}

// ── ActorId placeholder (silence unused-import warning if any) ─────────────
#[allow(dead_code)]
fn _actor_id_marker(_: ActorId) {}
