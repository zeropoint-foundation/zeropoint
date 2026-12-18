//! R1 of `BROKER-SEAM-REMEDIATION-2026-10.md`: the Regent's own effects go
//! through the host boundary, and without one they do not happen.
//!
//! Asserted on effects, in the `zp-host/tests/fail_closed.rs` idiom — a file
//! that does not exist is evidence; an `Err` on its own is not.

use std::sync::{Arc, Mutex};

use zp_audit::AuditStore;
use zp_host::{HostContext, SystemHostContext};
use zp_policy::GovernanceGate;
use zp_regent::memory::MemoryStore;

fn host_over(store: AuditStore) -> Arc<dyn HostContext> {
    Arc::new(SystemHostContext::new(
        Arc::new(GovernanceGate::new("regent-host-boundary-tests")),
        Arc::new(Mutex::new(store)),
    ))
}

#[tokio::test]
async fn memory_without_a_host_refuses_and_writes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let mut mem = MemoryStore::new(tmp.path());
    mem.remember("k".into(), "v".into(), vec![]);

    let r = mem.flush().await;

    assert!(r.is_err(), "no host ⇒ refusal");
    assert!(
        !tmp.path().join("regent-memory.json").exists(),
        "and the pre-R1 std::fs::write path is gone, not a fallback"
    );
}

#[tokio::test]
async fn memory_with_an_unwritable_chain_refuses_and_writes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("audit.db");
    drop(AuditStore::open_unsigned(&db).unwrap());
    let ro = AuditStore::open_readonly(&db).unwrap();

    let mut mem = MemoryStore::new(tmp.path());
    mem.set_host(host_over(ro));
    mem.remember("k".into(), "v".into(), vec![]);

    let r = mem.flush().await;

    assert!(r.is_err(), "seal fails ⇒ refusal: {r:?}");
    assert!(
        !tmp.path().join("regent-memory.json").exists(),
        "unwritable chain ⇒ no effect"
    );
}

#[tokio::test]
async fn memory_with_a_host_persists_and_leaves_a_receipt() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(Mutex::new(
        AuditStore::open_unsigned(tmp.path().join("audit.db")).unwrap(),
    ));
    let host: Arc<dyn HostContext> = Arc::new(SystemHostContext::new(
        Arc::new(GovernanceGate::new("regent-host-boundary-tests")),
        store.clone(),
    ));
    let before = store.lock().unwrap().entry_count().unwrap();

    let mut mem = MemoryStore::new(tmp.path());
    mem.set_host(host);
    mem.remember("k".into(), "v".into(), vec![]);
    mem.flush().await.expect("brokered flush");

    let path = tmp.path().join("regent-memory.json");
    assert!(path.exists());
    assert!(std::fs::read_to_string(&path).unwrap().contains("\"v\""));
    assert_eq!(
        store.lock().unwrap().entry_count().unwrap(),
        before + 1,
        "exactly one gate entry for the write"
    );
    // A second flush with nothing dirty is a no-op — no second receipt.
    mem.flush().await.unwrap();
    assert_eq!(store.lock().unwrap().entry_count().unwrap(), before + 1);
}
