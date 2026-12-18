//! The ontology is a derived cache. The claim it can make is that it is a
//! *function* of (chain prefix, boundary config, admission table, Cartographer
//! version) — and the test for a function is to call it twice.
//!
//! `ONTOLOGY-DETERMINISM-GAP-2026-11`. Each test here is one of that record's
//! exits. The comparison is `OntologyStore::canonical_dump`, a sorted text
//! rendering of every derived row with `meta` excluded (`last_processed_at`
//! is wall-clock by design and is not part of the graph).
//!
//! The chain is a real `AuditStore` (unsigned, test-support), appended in
//! order, so timestamps and hashes are whatever the store assigns — identical
//! across every materialisation because it is the same chain.

use std::sync::{Arc, Mutex};

use zp_audit::{AuditStore, UnsealedEntry};
use zp_core::{ActorId, AuditAction, ConversationId, PolicyDecision};
use zp_ontology::{BoundaryConfig, OntologyStore, Provenance};
use zp_server::cartographer::{
    current_provenance, provenance_matches, rebuild_from_chain, run_catchup,
};

/// A chain shaped like the real one — telemetry with work threaded through,
/// several conversations, a cadence cap's worth of receipts — appended to a
/// real store so sequence, timestamp and hash come from the chain.
fn chain(dir: &std::path::Path) -> (Arc<Mutex<AuditStore>>, usize) {
    let mut store = AuditStore::open_unsigned(dir.join("audit.db")).unwrap();
    let convs: Vec<ConversationId> = (0..3).map(|_| ConversationId::new()).collect();
    let mut n = 0usize;
    let mut push = |store: &mut AuditStore, conv: usize, event: &str| {
        store
            .append(UnsealedEntry {
                actor: ActorId::System("determinism-test".into()),
                action: AuditAction::SystemEvent {
                    event: event.to_string(),
                },
                conversation_id: convs[conv].clone(),
                policy_decision: PolicyDecision::Allow {
                    conditions: Vec::new(),
                },
                policy_module: "test".into(),
                receipt: None,
            })
            .unwrap();
        n += 1;
    };

    push(&mut store, 0, "delegation:granted:chain_query");
    for i in 0..120 {
        push(&mut store, i % 3, "chain:canary:verified");
        push(&mut store, i % 3, "cognitive:input");
        if i % 10 == 0 {
            push(&mut store, i % 3, "regent:intent:respond");
        }
        if i % 25 == 0 {
            push(
                &mut store,
                (i + 1) % 3,
                "regent:arc:opened cycles=0 investigate something",
            );
        }
        if i % 17 == 0 {
            push(&mut store, i % 3, "chain:canary:missed");
        }
    }
    push(&mut store, 1, "authority:reserved:refused");
    push(&mut store, 2, "artifact:signed");
    push(&mut store, 2, "governance_request:warning:disk");
    for _ in 0..200 {
        push(&mut store, 0, "officer:std");
    }
    push(&mut store, 1, "improvement:proposed");
    for _ in 0..30 {
        push(&mut store, 1, "cognitive:input");
    }
    (Arc::new(Mutex::new(store)), n)
}

fn fresh(dir: &std::path::Path, name: &str) -> OntologyStore {
    OntologyStore::open(dir.join(format!("{name}.db"))).unwrap()
}

#[tokio::test]
async fn the_same_chain_materialises_to_the_same_graph_twice() {
    let tmp = tempfile::tempdir().unwrap();
    let (audit, n) = chain(tmp.path());
    let cfg = BoundaryConfig::default();

    let a = fresh(tmp.path(), "a");
    let b = fresh(tmp.path(), "b");
    let na = rebuild_from_chain(&a, &audit, &cfg, 500).await.unwrap();
    let nb = rebuild_from_chain(&b, &audit, &cfg, 500).await.unwrap();

    assert_eq!(na, n);
    assert_eq!(nb, n);
    let da = a.canonical_dump().unwrap();
    let db = b.canonical_dump().unwrap();
    assert!(!da.is_empty(), "the fixture materialises something");
    assert!(
        a.object_count().unwrap() > 5,
        "more than one thread and some children"
    );
    assert_eq!(da, db, "two materialisations of one chain are one graph");
}

#[tokio::test]
async fn batching_does_not_change_the_graph() {
    // Path independence: one pass of 500 versus many passes of 7 must agree.
    // Batch boundaries are where a `most_recently_active_trajectory` read
    // happens against a partially written store, so this is where an
    // order-dependent read would show.
    let tmp = tempfile::tempdir().unwrap();
    let (audit, _) = chain(tmp.path());
    let cfg = BoundaryConfig::default();

    let one = fresh(tmp.path(), "one");
    let many = fresh(tmp.path(), "many");
    rebuild_from_chain(&one, &audit, &cfg, 500).await.unwrap();
    rebuild_from_chain(&many, &audit, &cfg, 7).await.unwrap();

    assert_eq!(
        one.canonical_dump().unwrap(),
        many.canonical_dump().unwrap()
    );
}

#[tokio::test]
async fn incremental_catchup_equals_a_rebuild() {
    // A store caught up in two sittings (as a running server does) must equal
    // a store rebuilt from genesis in one.
    let tmp = tempfile::tempdir().unwrap();
    let (audit, n) = chain(tmp.path());
    let cfg = BoundaryConfig::default();

    let whole = fresh(tmp.path(), "whole");
    rebuild_from_chain(&whole, &audit, &cfg, 500).await.unwrap();

    let inc = fresh(tmp.path(), "inc");
    inc.set_provenance(&current_provenance(&cfg)).unwrap();
    let half = (n / 2) as i64;
    // First sitting: everything up to `half`.
    let first = run_catchup(&inc, &audit, 0, &cfg, half as usize)
        .await
        .unwrap();
    assert!(first >= half as usize);
    // Pretend the server restarted: resume from the recorded high-water mark.
    let hwm = inc.last_processed_sequence().unwrap().unwrap();
    let rest = run_catchup(&inc, &audit, hwm, &cfg, 500).await.unwrap();
    assert_eq!(first + rest, n);

    assert_eq!(
        whole.canonical_dump().unwrap(),
        inc.canonical_dump().unwrap()
    );
    assert_eq!(
        whole.chain_head_hash().unwrap(),
        inc.chain_head_hash().unwrap()
    );
    assert!(
        whole.chain_head_hash().unwrap().unwrap().len() > 8,
        "the chain head is named by hash, not just rowid"
    );
}

#[tokio::test]
async fn a_graph_built_under_different_config_refuses_to_be_extended() {
    let tmp = tempfile::tempdir().unwrap();
    let (audit, _) = chain(tmp.path());
    let cfg = BoundaryConfig::default();

    let store = fresh(tmp.path(), "stale");
    rebuild_from_chain(&store, &audit, &cfg, 500).await.unwrap();

    // Same chain, same code — but someone recalibrated the detector.
    let mut recalibrated = cfg;
    recalibrated.boundary_threshold += 0.1;
    let now = current_provenance(&recalibrated);
    assert!(
        !provenance_matches(&store, &now).unwrap(),
        "a recalibration must not be allowed to extend a graph built under the old weights"
    );
    // And the matching provenance is accepted.
    assert!(provenance_matches(&store, &current_provenance(&cfg)).unwrap());

    // A different admission vocabulary is the same refusal.
    let other_table = Provenance {
        admission_version: now.admission_version + 1,
        ..current_provenance(&cfg)
    };
    assert!(!provenance_matches(&store, &other_table).unwrap());
}

#[tokio::test]
async fn a_fresh_store_is_adopted_and_stamped() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = BoundaryConfig::default();
    let store = fresh(tmp.path(), "fresh");
    assert_eq!(store.provenance().unwrap(), None);
    assert!(provenance_matches(&store, &current_provenance(&cfg)).unwrap());
    assert_eq!(store.provenance().unwrap(), Some(current_provenance(&cfg)));
}

#[tokio::test]
async fn an_interrupted_rebuild_leaves_the_flag_set_and_a_finished_one_clears_it() {
    let tmp = tempfile::tempdir().unwrap();
    let (audit, _) = chain(tmp.path());
    let cfg = BoundaryConfig::default();
    let store = fresh(tmp.path(), "flag");
    store.reset_for_rebuild().unwrap();
    assert!(
        store.rebuild_in_progress().unwrap(),
        "mid-rebuild, the store says so"
    );
    rebuild_from_chain(&store, &audit, &cfg, 500).await.unwrap();
    assert!(!store.rebuild_in_progress().unwrap());
}
