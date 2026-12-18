//! zp-audit: Hash-chained, always-on audit trail for ZeroPoint v2.
//!
//! This crate provides an append-only, integrity-verified audit system using SQLite
//! and blake3 for cryptographic hashing. All audit entries form a hash chain where
//! each entry includes the hash of the previous entry, preventing tampering.

pub mod catalog_verify;
pub mod chain;
pub mod collective_audit;
pub mod notify;
pub mod reconstitute;
pub mod recovery;
pub mod revocation;
pub mod scrub;
pub mod signer;
pub mod snapshot;
pub mod store;
pub mod verifier;

pub use chain::{genesis_hash, recompute_entry_hash, seal_entry, UnsealedEntry};
pub use collective_audit::{
    response_tip_consistent, verify_peer_chain, verify_response, AuditChallenge, AuditRange,
    AuditResponse, CompactAuditEntry, PeerAuditAttestation, MAX_ENTRIES_PER_RESPONSE,
};
pub use notify::{AppendNotifier, SharedNotifier};
pub use reconstitute::{
    compute_blast_radius, BlastRadiusReport, ReconstitutedState, ReconstitutionAnomaly,
    ReconstitutionConfig, ReconstitutionEngine, ReconstitutionEntry,
};
pub use recovery::{
    Checkpoint, RecoveredState, RecoveryConfig, RecoveryEngine, RecoveryReceipt, ShutdownMarker,
};
pub use revocation::RevocationIndex;
pub use signer::{is_statement_class, AuditSigner, STATEMENT_CLASS_PREFIXES};
pub use store::{AuditStore, Result, StoreError, TailEntry, TailProbes};
pub use verifier::{
    verify_linkage, verify_linkage_report, ChainVerifier, EntryVerification, VerificationReport,
};
