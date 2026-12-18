//! Claim 4 — delegation narrowing at the chain verifier.
//!
//! `CapabilityGrant::delegate()` builds a correctly narrowed child. An
//! adversary does not call `delegate()`: they construct a grant by hand and
//! present a chain. The property Claim 4 needs is therefore about
//! `DelegationChain::verify()`:
//!
//!   if `verify()` accepts a chain, no hop widens authority.
//!
//! Each RED test below hand-builds one widening and asserts the chain is
//! rejected. As of 2026-12-13 `verify()` accepts all of them. They are the
//! acceptance criteria for the verifier fix; none should be weakened to pass.
//!
//! Operator rulings these tests encode (2026-12-13):
//!   R1. An unsigned grant is never valid in a chain when signatures are
//!       required (KEEL II.13 principle 1).
//!   R2. Ninth invariant: a child's constraints are at least as tight as its
//!       parent's.
//!   R3. `prefix/*` covers only paths under `prefix/`.
//!   R4. Whitepaper §5.2 plus R2 is the canonical invariant list.
//!
//!   R5. Custom capability parameters must equal the parent's exactly.
//!   R6. Local chains are verified against a trust anchor
//!       (`verify_anchored`): root signed by the substrate's identity key,
//!       each child by that key or its parent's `subject_public_key`. Mesh
//!       chains are out of scope for now.
//!
//!   R7. Invariant 5 is strict: a leased child never outlives its leased
//!       parent. Renewal caps a child at its parent's expiry (2026-12-14).
//!
//! Run: `cargo test -p zp-core --test claim4_chain_narrowing`
//! Expected: 23 passed, 0 ignored. (Before the verifier fix in e05a3d8 the
//! eleven `red_*` tests failed.)

use chrono::{Duration, Utc};
use ed25519_dalek::SigningKey;
use zp_core::{
    CapabilityGrant, Constraint, DelegationChain, GrantProvenance, GrantedCapability, LeasePolicy,
    RedelegationPolicy, RenewalError, TrustTier, RESERVED_PROBE_CAPABILITY,
};

fn read(scope: &str) -> GrantedCapability {
    GrantedCapability::Read {
        scope: vec![scope.to_string()],
    }
}

fn root() -> CapabilityGrant {
    CapabilityGrant::new(
        "alice".to_string(),
        "bob".to_string(),
        read("data/*"),
        "r0".to_string(),
    )
    .with_max_delegation_depth(3)
}

/// A child produced the honest way. Tests then tamper with exactly one field.
fn honest_child(parent: &CapabilityGrant) -> CapabilityGrant {
    parent
        .delegate("charlie".to_string(), read("data/public"), "r1".to_string())
        .expect("honest delegation must succeed")
}

/// A child built by hand for cases where `delegate()` itself refuses. It
/// copies every inherited term from the parent, so the only defect is the one
/// the calling test is about.
fn forged_child(parent: &CapabilityGrant, capability: GrantedCapability) -> CapabilityGrant {
    let mut child = CapabilityGrant::new(
        parent.grantee.clone(),
        "mallory".to_string(),
        capability,
        "r-forged".to_string(),
    );
    child.parent_grant_id = Some(parent.id.clone());
    child.delegation_depth = parent.delegation_depth + 1;
    child.max_delegation_depth = parent.max_delegation_depth;
    child.constraints = parent.constraints.clone();
    child.trust_tier = parent.trust_tier;
    child.expires_at = parent.expires_at;
    child.lease_policy = parent.lease_policy.clone();
    child.renewal_authorities = parent.renewal_authorities.clone();
    child.revocable_by = parent.revocable_by.clone();
    child.redelegation = parent.redelegation.clone();
    child
}

fn accepted(chain: Vec<CapabilityGrant>, verify_signatures: bool) -> bool {
    DelegationChain::verify(chain, verify_signatures).is_ok()
}

// ── Controls: these pass today and must keep passing ───────────────────

#[test]
fn control_honest_chain_is_accepted() {
    let root = root();
    let child = honest_child(&root);
    assert!(accepted(vec![root, child], false));
}

#[test]
fn control_scope_escalation_is_rejected() {
    let root = root();
    let mut child = honest_child(&root);
    child.capability = read("*");
    assert!(!accepted(vec![root, child], false));
}

// ── Whitepaper §5.2 invariant 5: child expiration ≤ parent expiration ──

#[test]
fn red_child_cannot_outlive_parent() {
    let root = root().with_expiration(Utc::now() + Duration::hours(1));
    let mut child = honest_child(&root);
    child.expires_at = Some(Utc::now() + Duration::days(365));
    assert!(
        !accepted(vec![root, child], false),
        "child expiring after its parent must be rejected"
    );
}

#[test]
fn red_child_cannot_drop_expiry() {
    let root = root().with_expiration(Utc::now() + Duration::hours(1));
    let mut child = honest_child(&root);
    child.expires_at = None;
    assert!(
        !accepted(vec![root, child], false),
        "child with no expiry under an expiring parent must be rejected"
    );
}

// ── Whitepaper §5.2 invariant 4: child trust tier ≥ parent trust tier ──

#[test]
fn red_child_cannot_lower_trust_tier() {
    let root = root().with_trust_tier(TrustTier::Tier2);
    let mut child = honest_child(&root);
    child.trust_tier = TrustTier::Tier0;
    assert!(
        !accepted(vec![root, child], false),
        "child requiring a lower tier than its parent must be rejected"
    );
}

// ── R2, ninth invariant: child constraints at least as tight ───────────

#[test]
fn red_child_cannot_drop_constraints() {
    let root = root().with_constraint(Constraint::MaxCost(1.0));
    let mut child = honest_child(&root);
    child.constraints.clear();
    assert!(
        !accepted(vec![root, child], false),
        "child that sheds a parent constraint must be rejected"
    );
}

#[test]
fn red_child_cannot_loosen_max_cost() {
    let root = root().with_constraint(Constraint::MaxCost(1.0));
    let mut child = honest_child(&root);
    child.constraints = vec![Constraint::MaxCost(1000.0)];
    assert!(
        !accepted(vec![root, child], false),
        "child with a higher cost ceiling than its parent must be rejected"
    );
}

// ── R1 / invariant 8: all signatures verify ────────────────────────────

#[test]
fn red_unsigned_grant_rejected_when_signatures_required() {
    let key_alice = SigningKey::generate(&mut rand::rngs::OsRng);
    let mut root = root();
    root.sign(&key_alice);
    let child = honest_child(&root); // never signed
    assert!(
        !accepted(vec![root, child], true),
        "an unsigned grant must not pass when signatures are required"
    );
}

// ── Rules delegate() enforces that verify() must enforce too ───────────

#[test]
fn red_standing_forbidden_parent_cannot_have_a_child() {
    let mut root = root();
    root.provenance = GrantProvenance::Standing {
        operator_key: "alice".to_string(),
    };
    root.redelegation = RedelegationPolicy::Forbidden;
    assert!(
        root.delegate("charlie".to_string(), read("data/public"), "r1".to_string())
            .is_err(),
        "precondition: delegate() refuses this"
    );
    let child = forged_child(&root, read("data/public"));
    assert!(
        !accepted(vec![root, child], false),
        "a child under a standing, redelegation-forbidden parent must be rejected"
    );
}

#[test]
fn red_requires_approval_parent_cannot_have_a_child() {
    let mut root = root();
    root.redelegation = RedelegationPolicy::RequiresApproval;
    assert!(
        root.delegate("charlie".to_string(), read("data/public"), "r1".to_string())
            .is_err(),
        "precondition: delegate() refuses this"
    );
    let child = forged_child(&root, read("data/public"));
    assert!(
        !accepted(vec![root, child], false),
        "a child under an approval-required parent must be rejected"
    );
}

#[test]
fn red_ceremony_tier_cannot_be_delegated() {
    let root = root().with_trust_tier(TrustTier::Tier5);
    assert!(
        root.delegate("charlie".to_string(), read("data/public"), "r1".to_string())
            .is_err(),
        "precondition: delegate() refuses this"
    );
    let child = forged_child(&root, read("data/public"));
    assert!(
        !accepted(vec![root, child], false),
        "a chain delegating Tier 5 authority must be rejected"
    );
}

#[test]
fn red_reserved_capability_cannot_appear_in_a_child() {
    let reserved = || GrantedCapability::Custom {
        name: RESERVED_PROBE_CAPABILITY.to_string(),
        parameters: serde_json::Value::Null,
    };
    let mut root = root();
    root.capability = reserved();
    assert!(
        root.delegate("charlie".to_string(), reserved(), "r1".to_string())
            .is_err(),
        "precondition: delegate() refuses this"
    );
    let child = forged_child(&root, reserved());
    assert!(
        !accepted(vec![root, child], false),
        "a chain delegating a reserved capability must be rejected"
    );
}

// ── R3: `prefix/*` covers only paths under `prefix/` ───────────────────

#[test]
fn red_glob_does_not_cover_sibling_prefixes() {
    let parent = read("data/*");
    assert!(parent.contains(&read("data/public")), "control");
    assert!(
        !parent.contains(&read("database/secrets")),
        "`data/*` must not cover `database/secrets`"
    );
    assert!(
        !parent.contains(&read("data-private/key")),
        "`data/*` must not cover `data-private/key`"
    );
}

// ── R5: Custom capability parameters must match exactly ────────────────

#[test]
fn custom_capability_parameters_cannot_change() {
    let custom = |limit: u64| GrantedCapability::Custom {
        name: "x:transfer".to_string(),
        parameters: serde_json::json!({ "limit": limit }),
    };
    assert!(custom(1).contains(&custom(1)), "control: identical is fine");
    assert!(
        !custom(1).contains(&custom(1000)),
        "a child with different parameters must not be contained"
    );
}

// ── R6: trust anchor (local chains) ────────────────────────────────────
//
// `verify()` checks each signature against the key embedded in the same
// grant, so it proves integrity, not authority. `verify_anchored` requires
// the root to be signed by a trusted key, and each child to be signed by
// that key or by its parent's `subject_public_key`.

fn hex_key(key: &SigningKey) -> String {
    key.verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn anchored(chain: Vec<CapabilityGrant>, anchor: &SigningKey) -> bool {
    DelegationChain::verify_anchored(chain, &hex_key(anchor)).is_ok()
}

#[test]
fn anchored_chain_signed_by_the_substrate_is_accepted() {
    let substrate = SigningKey::generate(&mut rand::rngs::OsRng);
    let mut root = root();
    root.sign(&substrate);
    let mut child = honest_child(&root);
    child.sign(&substrate);
    assert!(anchored(vec![root, child], &substrate));
}

#[test]
fn anchored_child_signed_by_its_delegator_is_accepted() {
    let substrate = SigningKey::generate(&mut rand::rngs::OsRng);
    let bob = SigningKey::generate(&mut rand::rngs::OsRng);
    let mut root = root().with_subject_public_key(hex_key(&bob));
    root.sign(&substrate);
    let mut child = honest_child(&root);
    child.sign(&bob);
    assert!(anchored(vec![root, child], &substrate));
}

#[test]
fn anchored_self_signed_chain_is_rejected() {
    let substrate = SigningKey::generate(&mut rand::rngs::OsRng);
    let mallory = SigningKey::generate(&mut rand::rngs::OsRng);
    let mut root = root();
    root.sign(&mallory);
    let mut child = honest_child(&root);
    child.sign(&mallory);
    assert!(
        accepted(vec![root.clone(), child.clone()], true),
        "control: plain verify() accepts a self-signed chain"
    );
    assert!(
        !anchored(vec![root, child], &substrate),
        "a chain whose root is not signed by the trusted key must be rejected"
    );
}

#[test]
fn anchored_child_signed_by_a_stranger_is_rejected() {
    let substrate = SigningKey::generate(&mut rand::rngs::OsRng);
    let bob = SigningKey::generate(&mut rand::rngs::OsRng);
    let mallory = SigningKey::generate(&mut rand::rngs::OsRng);
    let mut root = root().with_subject_public_key(hex_key(&bob));
    root.sign(&substrate);
    let mut child = honest_child(&root);
    child.sign(&mallory);
    assert!(
        !anchored(vec![root, child], &substrate),
        "a child signed by neither the trusted key nor its delegator must be rejected"
    );
}

#[test]
fn anchored_unsigned_chain_is_rejected() {
    let substrate = SigningKey::generate(&mut rand::rngs::OsRng);
    let root = root();
    let child = honest_child(&root);
    assert!(!anchored(vec![root, child], &substrate));
}

// ── R7: invariant 5 is strict for leased grants too ────────────────────

fn leased_pair() -> (CapabilityGrant, CapabilityGrant) {
    let parent = root()
        .with_lease_policy(LeasePolicy::standard_8h())
        .with_redelegation_policy(RedelegationPolicy::Allowed {
            max_subtree_depth: 2,
        });
    let child = honest_child(&parent);
    assert!(
        parent.has_lease() && child.has_lease(),
        "both must be leased"
    );
    (parent, child)
}

#[test]
fn leased_honest_chain_is_accepted() {
    let (parent, child) = leased_pair();
    assert!(accepted(vec![parent, child], false));
}

#[test]
fn leased_child_cannot_outlive_leased_parent() {
    let (parent, mut child) = leased_pair();
    child.expires_at = parent.expires_at.map(|t| t + Duration::hours(1));
    assert!(
        !accepted(vec![parent, child], false),
        "a leased child expiring after its leased parent must be rejected"
    );
}

#[test]
fn renewal_is_capped_at_the_parents_expiry() {
    let (parent, mut child) = leased_pair();
    let parent_expiry = Utc::now() + Duration::minutes(10);
    let renewed = child
        .renew_within(Some(parent_expiry))
        .expect("renewal under a live parent succeeds");
    assert_eq!(
        renewed, parent_expiry,
        "an 8h lease is cut to the parent's 10 minutes"
    );
    assert_eq!(child.expires_at, Some(parent_expiry));

    // The capped child still verifies under a parent with that expiry.
    let mut parent = parent;
    parent.expires_at = Some(parent_expiry);
    assert!(accepted(vec![parent, child], false));
}

#[test]
fn renewal_is_refused_under_an_expired_parent() {
    let (_parent, mut child) = leased_pair();
    let err = child
        .renew_within(Some(Utc::now() - Duration::minutes(1)))
        .unwrap_err();
    assert_eq!(err, RenewalError::ParentExpired);
}
