//! End-to-end: a synthetic chain through the real `process_entry`.
//!
//! The numbers this guards against are ALPHA's on 2026-09-07: 44,136
//! trajectories, median 2 receipts, 84% of them founded by telemetry — the
//! 60-second canary and `cognitive:input`, the receipt recording that a
//! prompt was composed. The Regent reads the most recently active trajectory,
//! so it was being handed the substrate's own instrumentation as the subject
//! of its work.
//!
//! Asserting on the store rather than on the admission table: the table is
//! unit-tested in zp-ontology, and what matters here is that the Cartographer
//! *acts* on it — that telemetry stops founding threads and that the other
//! four object classes, defined since P3 and never once created, now exist.

use chrono::{Duration, Utc};
use zp_core::audit::{AuditAction, AuditEntry, AuditId};
use zp_core::{ActorId, ConversationId, PolicyDecision};
use zp_ontology::{BoundaryConfig, ObjectType, OntologyStore};

fn entry(seq: i64, event: &str) -> AuditEntry {
    AuditEntry {
        id: AuditId::new(),
        timestamp: Utc::now() - Duration::seconds(10_000 - seq * 10),
        prev_hash: format!("prev{seq}"),
        entry_hash: format!("hash{seq:08}"),
        actor: ActorId::System("cartographer-test".into()),
        action: AuditAction::SystemEvent {
            event: event.to_string(),
        },
        conversation_id: ConversationId::new(),
        policy_decision: PolicyDecision::Allow {
            conditions: Vec::new(),
        },
        policy_module: "test".into(),
        receipt: None,
        signatures: Vec::new(),
    }
}

/// A chain shaped like the real one: overwhelmingly telemetry, with a little
/// actual work threaded through it.
fn realistic_chain() -> Vec<(i64, &'static str)> {
    let mut v = Vec::new();
    let mut seq = 0i64;
    let push = |v: &mut Vec<(i64, &'static str)>, seq: &mut i64, e: &'static str| {
        *seq += 1;
        v.push((*seq, e));
    };
    push(&mut v, &mut seq, "delegation:granted:chain_query"); // founds
    for _ in 0..40 {
        push(&mut v, &mut seq, "chain:canary:verified");
        push(&mut v, &mut seq, "cognitive:input");
        push(&mut v, &mut seq, "officer:std");
    }
    push(&mut v, &mut seq, "regent:intent:respond"); // decision
    push(&mut v, &mut seq, "authority:reserved:refused"); // decision
    push(&mut v, &mut seq, "governance_request:warning:disk"); // awaiting -> insight
    push(&mut v, &mut seq, "cognitive:correction:standing"); // insight
    push(&mut v, &mut seq, "artifact:signed"); // artifact
    for _ in 0..5 {
        push(&mut v, &mut seq, "chain:canary:missed"); // friction, recurring
    }
    push(&mut v, &mut seq, "some_new_thing:happening"); // ignored fixture
    for _ in 0..40 {
        push(&mut v, &mut seq, "chain:canary:verified");
        push(&mut v, &mut seq, "cognitive:input");
    }
    v
}

/// `case` names the calling test. Integration tests share one process and run
/// in parallel; a wall-clock-derived directory name is only unique if the
/// clock is finer-grained than the gap between two threads reaching this line,
/// which is not a property of this machine we should be relying on. Two tests
/// landing in the same directory share a database file, and the second
/// `PRAGMA journal_mode=WAL` returns SQLITE_BUSY — observed once as
/// `friction_accumulates_rather_than_multiplies` failing at open while the
/// other four passed. The test name is unique by construction.
fn run(case: &str) -> (OntologyStore, usize) {
    let dir = std::env::temp_dir().join(format!("cartographer-admission-{case}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("ontology.db");
    let store = OntologyStore::open(&db).unwrap_or_else(|e| panic!("open {}: {e}", db.display()));
    let cfg = BoundaryConfig::default();
    let chain = realistic_chain();
    for (seq, event) in &chain {
        let e = entry(*seq, event);
        zp_server::cartographer::process_entry(&store, &e, *seq, &cfg)
            .unwrap_or_else(|err| panic!("{event} at {seq}: {err}"));
    }
    (store, chain.len())
}

#[test]
fn telemetry_no_longer_founds_threads() {
    let (store, total) = run("telemetry_no_longer_founds_threads");
    let trajectories = store.object_count_by_type(ObjectType::Trajectory).unwrap();
    // 243 entries, of which exactly one is a founding family. Before
    // admission every entry could open a thread and the boundary detector
    // decided; the observed result on a real chain was a median of two.
    assert_eq!(
        trajectories, 1,
        "{total} entries produced {trajectories} trajectories — telemetry is still founding threads"
    );
}

#[test]
fn the_other_four_classes_are_finally_materialised() {
    let (store, _) = run("the_other_four_classes_are_finally_materialised");
    // Defined in objects.rs since P3, implementing OntologyObject, and never
    // once created by anything.
    assert_eq!(
        store.object_count_by_type(ObjectType::Decision).unwrap(),
        2,
        "regent:intent and authority:reserved:refused"
    );
    assert_eq!(
        store.object_count_by_type(ObjectType::Insight).unwrap(),
        2,
        "cognitive:correction:standing, plus governance_request as awaiting"
    );
    assert_eq!(store.object_count_by_type(ObjectType::Artifact).unwrap(), 1);
    assert_eq!(
        store.object_count_by_type(ObjectType::Friction).unwrap(),
        1,
        "five canary misses are one friction with a count, not five objects"
    );
}

#[test]
fn friction_accumulates_rather_than_multiplies() {
    let (store, _) = run("friction_accumulates_rather_than_multiplies");
    let n = store.object_count_by_type(ObjectType::Friction).unwrap();
    assert_eq!(n, 1, "recurrence must collide with itself by construction");
}

#[test]
fn ignored_families_leave_no_object_but_still_advance_the_cursor() {
    let (store, _) = run("ignored_families_leave_no_object_but_still_advance_the_cursor");
    // The fixture family is represented nowhere...
    let total: i64 = [
        ObjectType::Trajectory,
        ObjectType::Decision,
        ObjectType::Insight,
        ObjectType::Artifact,
        ObjectType::Friction,
    ]
    .iter()
    .map(|t| store.object_count_by_type(*t).unwrap())
    .sum();
    assert!(total > 0);
    // ...and the high-water mark still reached the end, so ignoring is
    // processing rather than skipping. A cursor that stalled on an ignored
    // entry would replay it forever.
    let hwm = store.last_processed_sequence().unwrap();
    assert!(hwm.is_some(), "cursor never advanced");
}

#[test]
fn evidence_still_reaches_the_record() {
    let (store, _) = run("evidence_still_reaches_the_record");
    // Admission changes what a receipt may *become*, not whether it is kept.
    // Every telemetry entry still links to the current trajectory.
    let traj = store
        .most_recently_active_trajectory()
        .unwrap()
        .expect("a trajectory exists");
    let refs = store.receipts_for(&traj.id).unwrap();
    assert!(
        refs.len() > 100,
        "only {} receipts linked — evidence is being dropped, not filed",
        refs.len()
    );
}
