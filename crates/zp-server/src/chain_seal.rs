//! The chain-append boundary for `zp-server`.
//!
//! `HOST-BROKER-2026-08.md` §1 states the invariant this module exists to
//! hold: a process running agent-directed code "cannot cause a host effect …
//! except by asking a process it does not control, which records the request
//! in the chain before the effect occurs and refuses if the chain cannot
//! record it."  The failure mode §1 names is failing *open* — "the effect
//! happens and no verifiable record of it exists."
//!
//! `zp_host::system::SystemHostContext::seal_or_refuse` has held that
//! discipline for the host boundary since it was written.  `zp-server` had no
//! equivalent: its two pre-effect append sites — the Regent's tool dispatch
//! and the inference proxy — each open-coded the lock, the append, and the
//! two failure branches.  Both were fixed on 2026-09-16, independently and
//! by hand, which is the duplication this module removes.  One boundary, one
//! set of failure branches, one place to test.
//!
//! The contract callers rely on: **every** return path from
//! [`seal_or_refuse`] other than `Ok` means nothing was written, and the
//! caller must perform no effect.  Callers propagate the error *before* the
//! side effect, never after.
//!
//! Refusals log at `error`, not `warn`, for the reason `zp-host` gives: an
//! unwritable chain is the substrate's most serious non-crash condition, and
//! is an infrastructure fault rather than a policy outcome.
//!
//! Scope note: this module governs the *pre-effect* append — the one that can
//! still refuse.  Sites that record an effect which has already happened
//! (`proxy.rs`'s forward-failed and `ApiCallProxied` receipts) cannot refuse
//! anything and are deliberately not routed through here; they are tracked
//! separately under `HOST-BROKER` §10.

use std::sync::{Arc, Mutex};

use tracing::error;
use zp_audit::{AuditStore, UnsealedEntry};

/// Why the chain could not record a request.
///
/// Both variants mean the same thing to a caller — nothing was written, so
/// perform no effect — and are distinguished only so callers can map them
/// onto their own error vocabularies.
#[derive(Debug, Clone)]
pub enum SealFailure {
    /// The audit store mutex was poisoned by a panic in another holder.
    LockPoisoned(String),
    /// The store rejected the append (read-only, I/O, schema, chain fault).
    AppendRejected(String),
}

impl std::fmt::Display for SealFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // Deliberately opaque: this string reaches HTTP clients. A
            // poisoned lock says nothing useful to a caller and the panic
            // detail belongs in the operator log, which the helper wrote.
            Self::LockPoisoned(_) => write!(f, "audit store unavailable"),
            Self::AppendRejected(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for SealFailure {}

impl SealFailure {
    /// The underlying failure text, for internal error types and logs.
    /// Unlike the `Display` impl, this does not redact the poisoned-lock detail, so
    /// it must not be returned to a network client.
    pub fn detail(&self) -> &str {
        match self {
            Self::LockPoisoned(msg) | Self::AppendRejected(msg) => msg,
        }
    }
}

/// Seal an entry into the chain, or refuse.
///
/// Returns the sealed entry hash on success.  On any failure the chain holds
/// no record of this request and the caller must not perform the effect.
///
/// `site` names the calling boundary for the operator-facing log line.
pub fn seal_or_refuse(
    store: &Arc<Mutex<AuditStore>>,
    unsealed: UnsealedEntry,
    site: &str,
) -> Result<String, SealFailure> {
    let mut guard = store.lock().map_err(|e| {
        error!("zp-server: {site}: audit store lock poisoned — refusing action: {e}");
        SealFailure::LockPoisoned(e.to_string())
    })?;

    guard
        .append(unsealed)
        .map(|sealed| sealed.entry_hash)
        .map_err(|e| {
            error!("zp-server: {site}: gate receipt append rejected — refusing action: {e}");
            SealFailure::AppendRejected(e.to_string())
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zp_core::{ActorId, AuditAction, ConversationId, PolicyDecision};

    fn sample() -> UnsealedEntry {
        UnsealedEntry::new(
            ActorId::System("chain-seal-test".to_string()),
            AuditAction::SystemEvent {
                event: "chain-seal:test".to_string(),
            },
            ConversationId::new(),
            PolicyDecision::Allow { conditions: vec![] },
            "zp-server::chain_seal",
        )
    }

    #[test]
    fn writable_store_seals_and_returns_a_hash() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chain.db");
        let store = Arc::new(Mutex::new(AuditStore::open_unsigned(&path).unwrap()));

        let before = store.lock().unwrap().entry_count().unwrap();
        let hash = seal_or_refuse(&store, sample(), "test").expect("writable store must seal");
        let after = store.lock().unwrap().entry_count().unwrap();

        assert!(!hash.is_empty(), "sealed entry must carry a hash");
        assert_eq!(after, before + 1, "exactly one entry must be appended");
    }

    /// The load-bearing test. A read-only store is the cheapest reproduction
    /// of "the chain cannot record it": `AuditStore::append` rejects the
    /// write structurally, before any I/O. What this asserts is not that an
    /// error is returned — it is that **no entry was written**, which is the
    /// half of §1 a `warn!`-and-continue site used to violate silently.
    #[test]
    fn readonly_store_refuses_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chain.db");
        // Create and close a writable store so the file and schema exist.
        drop(AuditStore::open_unsigned(&path).unwrap());

        let ro = Arc::new(Mutex::new(AuditStore::open_readonly(&path).unwrap()));
        let before = ro.lock().unwrap().entry_count().unwrap();

        let err = seal_or_refuse(&ro, sample(), "test")
            .expect_err("a read-only chain must refuse, not silently drop");
        assert!(
            matches!(err, SealFailure::AppendRejected(_)),
            "expected AppendRejected, got {err:?}"
        );

        let after = ro.lock().unwrap().entry_count().unwrap();
        assert_eq!(after, before, "a refused seal must write nothing");

        // Reopen writable and confirm the refusal left no trace there either.
        let reopened = AuditStore::open_unsigned(&path).unwrap();
        assert_eq!(
            reopened.entry_count().unwrap(),
            before,
            "a refused seal must not appear on reopen"
        );
    }

    #[test]
    fn poisoned_lock_detail_is_not_exposed_to_clients() {
        let err = SealFailure::LockPoisoned("PoisonError { .. } at src/whatever.rs".to_string());
        assert_eq!(err.to_string(), "audit store unavailable");
        assert!(err.detail().contains("PoisonError"));
    }
}
