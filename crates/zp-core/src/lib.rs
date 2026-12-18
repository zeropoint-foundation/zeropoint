//! ZeroPoint v2 Core — shared types, traits, and error definitions.
//!
//! This crate is the foundation that all other ZeroPoint crates depend on.
//! It defines the vocabulary types used across the system: requests, responses,
//! capabilities, policy decisions, audit entries, and the trait interfaces
//! that the deterministic core enforces.

pub mod act;
pub mod audit;
pub mod authority_ref;
pub mod capability;
pub mod capability_grant;
pub mod crypto_inventory;
pub mod delegation_chain;
pub mod episode;
pub mod epistemic;
pub mod error;
pub mod event;
pub mod governance;
pub mod grant_table;
pub mod inference_activity;
pub mod internal_token;
pub mod lease;
pub mod lifecycle;
pub mod paths;
pub mod policy;
pub mod provider;
pub mod receipt_emission;
pub mod receipt_extensions;
pub mod revocation;
pub mod skill;
pub mod types;

// Seams 17, 20, 5 live in zp-receipt (because zp-core depends on
// zp-receipt — putting the modules in zp-core would create a cycle).
// Re-export at zp-core's root so downstream callers see one canonical
// public surface: `zp_core::canonical_bytes`, `zp_core::Signable`,
// `zp_core::verify_signature`.
pub mod canonical {
    pub use zp_receipt::canonical::*;
}
pub mod signable {
    pub use zp_receipt::signable::*;
}
// `verify` requires zp-receipt's `signing` feature (which is enabled by
// default). If a downstream crate disables zp-receipt's default features,
// the `zp_receipt::verify` module won't exist — but that's not the typical
// case in this workspace, where signing is always on.
pub mod verify {
    pub use zp_receipt::verify::*;
}

// Re-export commonly used types at crate root
pub use act::{Act, ActError, ActOutcome, ActProvenance};
pub use audit::{ActorId, AuditAction, AuditEntry, AuditId};
pub use authority_ref::{AuthorityRef, AuthorityRefType};
pub use capability::{
    Capability, InferenceTier, ModelClass, ModelPreference, PipelineResult, ToolDefinition,
};
pub use capability_grant::{
    reserved_class, CapabilityGrant, Constraint, ConstraintContext, ConstraintViolation,
    DelegationError, GrantProvenance, GrantedCapability, GranteeType, IssuanceError,
    RedelegationPolicy, RenewalError, ReservedReason, RESERVED_PROBE_CAPABILITY,
};
pub use delegation_chain::{ChainError, DelegationChain};
pub use episode::{Episode, EpisodeId, Feedback, FeedbackRating, Outcome, Pattern};
pub use epistemic::{Epistemic, EpistemicError, EpistemicStatus, StatusTransition};
pub use error::ZpError;
pub use event::{event_family, EventFacts};
pub use governance::{
    ConsensusThreshold, EventOrigin, EventProvenance, GovernanceActor, GovernanceDecision,
    GovernanceEvent, GovernanceEventType,
};
pub use grant_table::{reconstruct_grants, GrantSnapshot, REGENT_STARTUP_RECEIPT_PREFIX};
pub use internal_token::{
    InternalCapabilityToken, InternalScope, InternalTokenAuthority, TokenError,
};
pub use lease::{LeaseFailureMode, LeasePolicy};
pub use lifecycle::{incumbent_from_events, BootContext, ChainIncumbent, PriorRun};
pub use policy::{
    ActionType, FileOperation, MeshAction, MeshPeerContext, PolicyMetadata, ReviewTarget,
    RiskLevel, SanitizePattern,
};
pub use policy::{PolicyContext, PolicyDecision, TrustTier};
pub use provider::{ProviderCapabilities, ProviderHealth, ProviderId};
pub use receipt_emission::{
    capability_grant_receipt, certificate_rotation_receipts, emit_authorization_receipt,
    emit_delegation_receipt, emit_revocation_receipt,
};
pub use revocation::{CascadePolicy, RevocationClaim, RevocationReason};
pub use skill::{CandidateStatus, SkillCandidate, SkillId, SkillManifest, SkillOrigin, SkillStats};
pub use types::*;
pub use zp_receipt::canonical::{
    canonical_bytes, canonical_bytes_of, canonical_hash, canonical_hash_bytes,
    canonical_hash_bytes_of, canonical_hash_of, canonical_string,
};
pub use zp_receipt::signable::{signable_from_serialize, Signable};
pub use zp_receipt::verify::{verify_signature, verify_signed, VerifyError};
