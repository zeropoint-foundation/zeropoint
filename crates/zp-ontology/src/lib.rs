//! ZeroPoint ontology layer + Cartographer materialization.
//!
//! Derived object graph over the receipt chain. Cartographer materializes
//! Trajectories, Decisions, Insights, Artifacts, Frictions from chain-anchored
//! receipts; officers, Regent, and dashboards query the ontology via
//! `OntologyReader` snapshots.
//!
//! ## Design docs
//!
//! - `docs/design/ONTOLOGY-AND-CARTOGRAPHER-2026-07.md` — parent what-spec
//! - `docs/design/CARTOGRAPHER-IMPLEMENTATION-DESIGN-2026-07.md` — how-spec
//!
//! ## Phase status (re-verified against symbols 2026-09-21)
//!
//! The block below was last accurate on 2026-07-25 and then went stale in the
//! worst direction: it claimed P1-P3 pending while the code implementing them
//! sat underneath it, which cost a later reader three wrong conclusions before
//! anyone read past the comment. **This list is prose; the symbols are the
//! truth.** Re-verify before trusting it, and correct it in the commit that
//! moves a phase rather than the one after.
//!
//! - **P0 (scaffolding + schema + meta)**: landed
//! - **P1 (object CRUD)**: landed — `store::insert_object` / `get_object` /
//!   `update_object`, `link_receipt` / `receipts_for`, `insert_relationship` /
//!   `relationships_from` / `relationships_to`; the five object types in
//!   `objects`; content-addressed IDs in `id` (`derive_trajectory_id`,
//!   `derive_object_id`, `derive_relationship_id`)
//! - **P2 (Tier 1 boundary detection: S1, S2, S5)**: landed in `boundary`,
//!   with confidence fusion
//! - **P3 (Cartographer background task in zp-server)**: landed at
//!   `zp_server::cartographer`, spawned from `zp_server::lib` — but gated on
//!   `cartographer_enabled`, which defaults to **false** and is read only from
//!   the `ZP_CARTOGRAPHER_ENABLED` env var, not from `ZpConfig`. Cartographer's
//!   own receipt emission (`ontology:cartographer:*`, `ontology:trajectory:*`)
//!   is deferred to P3.2 pending signing-key derivation, so with the flag on it
//!   materialises into `ontology.db` and leaves no chain evidence that it ran
//!   — a silent subsystem, against KEEL III.19. Derive the key before flipping
//!   the flag, or the run proves nothing observable.
//! - **P4 (full 5-signal boundary detection + resumption)**: partial — S4
//!   (domain clustering) landed; S3 (actor transition) is not implemented and
//!   is deferred in `boundary`'s own header; dormant-trajectory resumption
//!   matching is not implemented (`s2_dormant_secs` is config, not mechanism)
//! - **P5 (OntologyReader + officer integration)**: pending — `OntologyReader`
//!   and `open_reader` appear in doc comments only; no implementation exists
//! - **P6 (operator correction CLI verbs)**: pending — no `zp trajectory`
//!   verbs in `zp-cli`
//! - **P7 (Aegis v2 integration)**: pending — `zp_officers::aegis` names the
//!   Cartographer in prose and reads no ontology
//!
//! Note for corpus readers: the documented receipt names
//! `ontology:trajectory:created` / `updated` / `completed` do not match the
//! implemented `started` / `continued` / `ended`. That is a rename that never
//! propagated back to the design docs, and it is what `corpus-lint`'s
//! `receipt-drift` check is reporting.

pub mod admission;
pub mod boundary;
pub mod error;
pub mod id;
pub mod objects;
pub mod relationships;
pub mod store;

pub use admission::{disposition, Disposition};
pub use boundary::{
    cadence_cap_vetoed, cadence_forces_boundary, canonicalize_boundary_signals,
    classify_explicit_marker, evaluate_boundary, signal_conversation_continuity,
    signal_explicit_marker, signal_time_gap, BoundaryConfig, BoundaryDecision, BoundaryInput,
    BoundaryReason, BoundarySignals, ExplicitMarkerKind, TrajectoryContext,
};
pub use error::{ReadError, StoreError};
pub use id::{
    derive_object_id, derive_relationship_id, derive_trajectory_id, ObjectId, ObjectType,
};
pub use objects::{
    Artifact, ArtifactStatus, ArtifactType, Decision, DecisionStatus, Friction, FrictionSeverity,
    FrictionStatus, Insight, OntologyObject, Trajectory, TrajectoryStatus,
};
pub use relationships::{ObjectRef, Relationship, RelationshipKind};
pub use store::{meta_keys, OntologyStore, Provenance};
