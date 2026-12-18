//! The Officer trait and scoped read handles.
//!
//! Officers are read-only observers. The trait enforces this: read handles
//! to substrate state, one output path (returning findings), no mutable
//! references. If an officer needs something changed, it proposes. The
//! operator signs.

use crate::finding::Finding;
use zp_audit::store::AuditStore;
use zp_core::AuditEntry;

/// Read-only view of the audit chain.
///
/// Wraps `&AuditStore` behind a curated API so officers can read chain
/// entries but never append, modify, or access the underlying connection.
pub struct ChainReader<'a> {
    store: &'a AuditStore,
}

impl<'a> ChainReader<'a> {
    pub fn new(store: &'a AuditStore) -> Self {
        Self { store }
    }

    /// Get the most recent N entries from the chain, in chronological order
    /// (oldest of the N first, newest last). Reads the *tail* of the chain,
    /// not the head — so on a 5000-entry chain with limit=1000, you get
    /// entries 4001–5000 in ascending order.
    ///
    /// The order is the store's. `AuditStore::recent_entries` fetches the
    /// tail newest-first and restores chronological order before returning,
    /// and that is the one place the restoring happens. From 2026-07-03 to
    /// 2026-09-12 this method reversed the window a second time — written
    /// against the store's pre-07-02 contract, one day after the store
    /// changed — so every officer read its window backwards: `entries.last()`
    /// was the oldest entry in the window, not the newest. Forge reported
    /// ollama "down for ~50 minutes" against a fresh `up` (the 50 minutes was
    /// the window's span, and `since` was whichever event had just aged to
    /// the window's edge); Steward reported `chain_silence` at boot on a chain
    /// that had never stopped writing. `recent_entries_are_chronological`
    /// below pins the contract end to end, through a real store.
    pub fn recent_entries(&self, limit: usize) -> Result<Vec<AuditEntry>, ChainReadError> {
        self.store
            .recent_entries(limit)
            .map_err(|e| ChainReadError::StoreError(e.to_string()))
    }

    /// Get the latest hash in the chain.
    pub fn latest_hash(&self) -> Result<String, ChainReadError> {
        self.store
            .get_latest_hash()
            .map_err(|e| ChainReadError::StoreError(e.to_string()))
    }

    /// Verify chain integrity and return the report.
    pub fn verify(&self) -> Result<zp_audit::verifier::VerificationReport, ChainReadError> {
        self.store
            .verify_with_report()
            .map_err(|e| ChainReadError::StoreError(e.to_string()))
    }

    /// Newest entries whose event starts with `prefix`, across live and
    /// archive, by the kind index. For state folded from receipt families
    /// (approvals, delegations, corrections) that must be complete regardless
    /// of compaction. See `AuditStore::search_chain_by_event_prefix`.
    pub fn search_by_event_prefix(
        &self,
        prefix: &str,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, ChainReadError> {
        self.store
            .search_chain_by_event_prefix(prefix, limit)
            .map_err(|e| ChainReadError::StoreError(e.to_string()))
    }

    /// Search chain entries by action keyword.
    pub fn search_by_keyword(
        &self,
        keyword: &str,
        limit: usize,
    ) -> Result<Vec<AuditEntry>, ChainReadError> {
        self.store
            .search_chain_by_action_keyword(keyword, limit)
            .map_err(|e| ChainReadError::StoreError(e.to_string()))
    }

    /// Get entries after a specific rowid (for incremental scanning).
    pub fn entries_after_rowid(
        &self,
        after_rowid: i64,
        limit: usize,
    ) -> Result<Vec<(i64, AuditEntry)>, ChainReadError> {
        self.store
            .export_entries_after_rowid(after_rowid, limit)
            .map_err(|e| ChainReadError::StoreError(e.to_string()))
    }
}

/// Read-only view of vault key names.
///
/// Officers see key *names* but never values. This is the structural
/// enforcement of the read-only invariant for credential state: an
/// officer can detect orphaned namespaces, naming convention violations,
/// or missing expected keys without ever touching secrets.
pub struct VaultKeyLister {
    /// Cached list of key names from the vault.
    key_names: Vec<String>,
    /// Names that are references, not values: `tools/<t>/VAR` →
    /// `providers/<p>/<field>`. A ref is the vault's design for a shared
    /// credential; a lister that cannot see it reports the design as drift
    /// (Sentinel did, 2026-09 through 2026-12).
    refs: std::collections::HashSet<String>,
}

impl VaultKeyLister {
    /// Create from a pre-collected list of key names.
    ///
    /// The caller (sweep runner) reads `vault.list()` once per sweep
    /// while holding the vault key, then passes the names here. The
    /// officer never touches the vault directly.
    pub fn new(key_names: Vec<String>) -> Self {
        Self {
            key_names,
            refs: Default::default(),
        }
    }

    /// As `new`, with the names that are references.
    pub fn with_refs(key_names: Vec<String>, refs: impl IntoIterator<Item = String>) -> Self {
        Self {
            key_names,
            refs: refs.into_iter().collect(),
        }
    }

    /// Whether `name` is a reference into the provider pool.
    pub fn is_ref(&self, name: &str) -> bool {
        self.refs.contains(name)
    }

    /// All key names in the vault.
    pub fn all_keys(&self) -> &[String] {
        &self.key_names
    }

    /// Key names under a given prefix (e.g., "tools/example-tool/").
    pub fn keys_with_prefix(&self, prefix: &str) -> Vec<&str> {
        self.key_names
            .iter()
            .filter(|k| k.starts_with(prefix))
            .map(|k| k.as_str())
            .collect()
    }

    /// Count of keys.
    pub fn count(&self) -> usize {
        self.key_names.len()
    }

    /// Unique namespace prefixes (everything before the first `/`).
    pub fn namespaces(&self) -> Vec<String> {
        let mut ns: Vec<String> = self
            .key_names
            .iter()
            .filter_map(|k| k.split('/').next().map(|s| s.to_string()))
            .collect();
        ns.sort();
        ns.dedup();
        ns
    }
}

/// Errors from reading substrate state.
#[derive(Debug, thiserror::Error)]
pub enum ChainReadError {
    #[error("audit store error: {0}")]
    StoreError(String),
}

/// The Officer trait — the contract all officers implement.
///
/// Officers are stateless between sweeps: they receive read handles,
/// produce findings, and return them. The sweep runner manages
/// activation, finding emission, and loop prevention.
pub trait Officer: Send + Sync {
    /// Short name used in receipt events (e.g., "std", "sen", "forge").
    fn name(&self) -> &'static str;

    /// Domain this officer is responsible for.
    fn domain(&self) -> &'static str;

    /// Chain event prefixes this officer watches for real-time activation.
    /// E.g., Steward watches for hash discontinuity patterns.
    fn watch_patterns(&self) -> &[&'static str];

    /// Run the full diagnostic sweep.
    ///
    /// Called periodically (default: every 15 minutes) and on real-time
    /// trigger matches. Returns all findings from this sweep cycle.
    fn sweep(&self, chain: &ChainReader<'_>, vault_keys: &VaultKeyLister) -> Vec<Finding>;

    /// Evaluate a single chain entry for real-time activation.
    ///
    /// Called for each new chain entry that matches `watch_patterns()`.
    /// Returns findings if the entry warrants immediate attention.
    /// Default: delegates to sweep (suboptimal but correct).
    fn evaluate_entry(
        &self,
        _entry: &AuditEntry,
        chain: &ChainReader<'_>,
        vault_keys: &VaultKeyLister,
    ) -> Vec<Finding> {
        // Default: run full sweep. Officers can override for
        // targeted real-time checks that don't need the full suite.
        self.sweep(chain, vault_keys)
    }
}

#[cfg(test)]
mod recent_entries_tests {
    use super::ChainReader;
    use zp_audit::store::AuditStore;
    use zp_audit::UnsealedEntry;
    use zp_core::{ActorId, AuditAction, ConversationId, PolicyDecision};

    fn append_event(store: &mut AuditStore, event: &str) {
        store
            .append(UnsealedEntry {
                actor: ActorId::System("test".to_string()),
                action: AuditAction::SystemEvent {
                    event: event.to_string(),
                },
                conversation_id: ConversationId::new(),
                policy_decision: PolicyDecision::Allow {
                    conditions: Vec::new(),
                },
                policy_module: "test".to_string(),
                receipt: None,
            })
            .expect("append");
    }

    fn event_of(entry: &zp_core::AuditEntry) -> &str {
        match &entry.action {
            AuditAction::SystemEvent { event } => event,
            other => panic!("expected a SystemEvent, got {other:?}"),
        }
    }

    /// The window an officer reads is the tail of the chain in the order it
    /// was written: `first()` is the oldest entry of the window, `last()` is
    /// the newest entry on the chain. Every officer's "last known state" is
    /// `states.last()`; this is the test that would have caught two months of
    /// them reading the window backwards (see `recent_entries` above).
    #[test]
    fn recent_entries_are_chronological() {
        let mut store = AuditStore::open_maintenance(":memory:").expect("open store");
        for event in ["first", "second", "third", "fourth"] {
            append_event(&mut store, event);
        }
        let chain = ChainReader::new(&store);

        let window = chain.recent_entries(3).expect("read");
        let events: Vec<&str> = window.iter().map(event_of).collect();
        assert_eq!(
            events,
            ["second", "third", "fourth"],
            "the window is the tail of the chain, oldest first"
        );
        assert_eq!(
            event_of(window.last().expect("non-empty")),
            "fourth",
            "last() is the newest entry on the chain"
        );

        // The reader adds no ordering of its own: it hands back exactly what
        // the store documents. One place restores chronological order, and
        // this pins that it is not two.
        let direct = store.recent_entries(3).expect("read");
        assert_eq!(
            direct.iter().map(event_of).collect::<Vec<_>>(),
            events,
            "ChainReader and AuditStore agree on the window's order"
        );
    }
}
