//! Audit-chain signer — owns Ed25519 signing for [`crate::AuditStore::append`].
//!
//! # Where the seed comes from
//!
//! The signer wraps an Ed25519 [`SigningKey`] derived from the Genesis seed
//! by [`zp_keys::derive_audit_signer_seed`]. This crate does not depend on
//! `zp-keys` (to avoid a dep cycle and to keep `AuditStore` testable without
//! a sovereignty unlock); callers in `zp-cli` / `zp-server` are responsible
//! for performing the derivation at startup and constructing an `AuditSigner`
//! via [`AuditSigner::from_seed`].
//!
//! # What it produces
//!
//! [`AuditSigner::sign_entry`] takes a sealed entry hash (the hex string from
//! [`crate::chain::seal_entry`]) and returns a [`SignatureBlock`] ready to be
//! pushed into [`zp_core::AuditEntry::signatures`]:
//!
//! - `algorithm = SignatureAlgorithm::Ed25519`
//! - `key_id    = hex(public_key_bytes)`
//! - `signature_b64 = base64(ed25519_signature)`
//!
//! The signed material is the entry-hash hex string's bytes — same convention
//! the chain verifier reads in [`crate::verifier::ChainVerifier::verify_block`].
//!
//! # Hash-then-sign discipline
//!
//! Sealing computes the entry hash with `signatures: []` (see
//! [`crate::chain::compute_entry_hash`]). Signing happens after sealing,
//! over the resulting hash. The hash is therefore well-defined before
//! any signature exists, and the signature column never feeds back into
//! the hash. This is the standard hash-then-sign pattern; see whitepaper §
//! "signing is gravity."

use ed25519_dalek::{Signer as _, SigningKey};
use zp_core::SignatureBlock;

/// The audit-chain signer.
///
/// Holds an Ed25519 signing key for the lifetime of an [`crate::AuditStore`].
/// `Clone` is intentionally not implemented — exactly one signer should live
/// per store, and duplicating signing keys via Clone is a smell.
pub struct AuditSigner {
    signing_key: SigningKey,
    /// Cached hex-encoded public key, populated lazily for `key_id`.
    public_key_hex: String,
    /// Post-quantum half (ML-DSA-65), when the identity is hybrid.
    /// `HYBRID-SUCCESSION-2026-12` §3.3: signs seals and statement-class
    /// entries only — 3,309 bytes per signature is not paid on every
    /// heartbeat, and the chain hash carries attribution from a signed
    /// seal to everything under it.
    pq: Option<zp_receipt::PqSigner>,
}

/// Event-kind prefixes whose entries carry the post-quantum signature
/// beside Ed25519 — the points where attribution matters in its own
/// right rather than through a seal. Kept beside the signer so the append
/// path and the verifier read one list.
pub const STATEMENT_CLASS_PREFIXES: &[&str] = &[
    "epoch:anchored:",
    "identity:",
    "act:testified:",
    "act:attested:",
    "delegation:",
    "regent:approval:granted",
    "regent:approval:denied",
    "regent:approval:enacted",
    "gate:denied:",
    "system:startup",
    "system:shutdown",
    "system:exit",
    "tool:canonicalized",
    "chain:anchor:",
    "crypto:inventory",
];

/// Whether an action is statement-class (see [`STATEMENT_CLASS_PREFIXES`]).
pub fn is_statement_class(action: &zp_core::AuditAction) -> bool {
    match action {
        zp_core::AuditAction::SystemEvent { event } => STATEMENT_CLASS_PREFIXES
            .iter()
            .any(|p| event.starts_with(p)),
        _ => false,
    }
}

impl AuditSigner {
    /// Construct an `AuditSigner` from a 32-byte Ed25519 seed.
    ///
    /// Production callers obtain this seed via
    /// [`zp_keys::derive_audit_signer_seed`] applied to the in-memory Genesis
    /// secret. Tests can pass any 32 bytes; an `AuditSigner::generate()`
    /// helper exists for that purpose.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(seed);
        let public_key_hex = hex::encode(signing_key.verifying_key().to_bytes());
        Self {
            signing_key,
            public_key_hex,
            pq: None,
        }
    }

    /// Generate a fresh random signer. Test-only — production signers must
    /// be derived from Genesis so chain verification is reproducible from
    /// the sovereignty seed alone.
    #[cfg(test)]
    pub fn generate() -> Self {
        use rand::RngCore;
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        Self::from_seed(&seed)
    }

    /// The hex-encoded 32-byte Ed25519 public key. This is the `key_id`
    /// that appears in every [`SignatureBlock`] this signer produces, and
    /// what the verifier matches against its known-keys list.
    pub fn public_key_hex(&self) -> &str {
        &self.public_key_hex
    }

    /// Sign an entry hash, returning a populated Ed25519 [`SignatureBlock`].
    ///
    /// `entry_hash` is the hex string returned by
    /// [`crate::chain::seal_entry`] — always `hex(blake3(...))`.
    ///
    /// Produces preimage version 2: signs the raw 32-byte blake3 hash rather
    /// than the hex string. This is the standard hash-then-sign convention.
    /// The chain verifier reads `block.preimage_version` to reconstruct the
    /// correct preimage — v1 entries (hex string) and v2 entries (raw bytes)
    /// are both verifiable.
    pub fn sign_entry(&self, entry_hash: &str) -> SignatureBlock {
        use base64::Engine;
        // Decode hex → raw 32 bytes. entry_hash is always valid hex from
        // compute_entry_hash (blake3::hash(...).to_hex()).
        let raw_hash = hex::decode(entry_hash)
            .expect("entry_hash is always valid hex from compute_entry_hash");
        let signature = self.signing_key.sign(&raw_hash);
        let signature_b64 = base64::engine::general_purpose::STANDARD.encode(signature.to_bytes());
        SignatureBlock::ed25519_v2(&self.public_key_hex, &signature_b64)
    }

    /// Attach the post-quantum half, from the seed
    /// [`zp_keys::derive_pq_signer_seed`] derives from the same Genesis.
    pub fn with_pq_seed(mut self, seed: &[u8; 32]) -> Self {
        self.pq = Some(zp_receipt::PqSigner::from_seed_bytes(seed));
        self
    }

    /// Hex-encoded ML-DSA-65 verifying key, when the identity is hybrid.
    pub fn pq_verifying_key_hex(&self) -> Option<String> {
        self.pq.as_ref().map(|p| p.verifying_key_hex())
    }

    /// Every signature block an entry receives: Ed25519 always; ML-DSA-65
    /// over the same raw hash when the identity is hybrid and the entry is
    /// statement-class. Sorted canonically (algorithm name, key id).
    pub fn sign_entry_blocks(&self, entry_hash: &str, statement: bool) -> Vec<SignatureBlock> {
        use base64::Engine;
        let mut blocks = vec![self.sign_entry(entry_hash)];
        if let (true, Some(pq)) = (statement, self.pq.as_ref()) {
            let raw_hash = hex::decode(entry_hash)
                .expect("entry_hash is always valid hex from compute_entry_hash");
            let sig = pq.sign_bytes(&raw_hash);
            let sig_b64 = base64::engine::general_purpose::STANDARD.encode(sig);
            blocks.push(SignatureBlock::ml_dsa_65(&pq.verifying_key_hex(), &sig_b64));
        }
        blocks.sort_by(|a, b| a.canonical_sort_key().cmp(&b.canonical_sort_key()));
        blocks
    }
}

impl std::fmt::Debug for AuditSigner {
    /// Redact the signing key in debug output. The public key is fine to
    /// print; the secret material never appears in logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditSigner")
            .field("public_key_hex", &self.public_key_hex)
            .field("signing_key", &"<redacted>")
            .field("pq", &self.pq.as_ref().map(|_| "ML-DSA-65"))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zp_core::SignatureAlgorithm;

    #[test]
    fn sign_then_verify_roundtrips() {
        use base64::Engine;

        let seed = [0x55u8; 32];
        let signer = AuditSigner::from_seed(&seed);
        let entry_hash = "deadbeef".repeat(8); // 64-char hex

        let block = signer.sign_entry(&entry_hash);
        assert!(matches!(block.algorithm, SignatureAlgorithm::Ed25519));
        assert_eq!(block.key_id, signer.public_key_hex);

        // Verify the produced signature via the canonical primitive (Seam 5).
        let pk_bytes = hex::decode(&block.key_id).expect("key_id is hex");
        let pk_array: [u8; 32] = pk_bytes.try_into().unwrap();

        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(&block.signature_b64)
            .expect("signature_b64 is base64");
        let sig_array: [u8; 64] = sig_bytes.try_into().unwrap();

        // Block is preimage_version 2 — signed bytes are raw hash, not hex string.
        assert_eq!(block.preimage_version, 2);
        let raw_hash = hex::decode(&entry_hash).expect("entry_hash is valid hex");
        zp_receipt::verify::verify_signature(&pk_array, &raw_hash, &sig_array)
            .expect("signature must verify under the signer's own pk");

        // Sanity: a different hash must NOT verify under the same sig.
        let wrong_hash = hex::decode("ff".repeat(32)).unwrap();
        assert!(zp_receipt::verify::verify_signature(&pk_array, &wrong_hash, &sig_array).is_err());
    }

    #[test]
    fn deterministic_from_seed() {
        let seed = [7u8; 32];
        let a = AuditSigner::from_seed(&seed);
        let b = AuditSigner::from_seed(&seed);
        assert_eq!(a.public_key_hex(), b.public_key_hex());

        let entry_hash = "aabbccdd".repeat(8);
        let block_a = a.sign_entry(&entry_hash);
        let block_b = b.sign_entry(&entry_hash);
        // Ed25519 is deterministic per RFC 8032 — same key + same message →
        // same signature.
        assert_eq!(block_a.signature_b64, block_b.signature_b64);
    }

    #[test]
    fn debug_redacts_signing_key() {
        let signer = AuditSigner::from_seed(&[0xAAu8; 32]);
        let s = format!("{:?}", signer);
        assert!(s.contains("<redacted>"));
        assert!(!s.contains("AAAAAAAA")); // no raw seed bytes
    }
}

#[cfg(test)]
mod hybrid_tests {
    use super::*;
    use zp_core::AuditAction;

    #[test]
    fn statement_class_is_by_prefix() {
        let ev = |e: &str| AuditAction::SystemEvent { event: e.into() };
        assert!(is_statement_class(&ev("epoch:anchored:4 {}")));
        assert!(is_statement_class(&ev("act:testified:decide outcome=ok")));
        assert!(is_statement_class(&ev("system:startup version=0.1.0")));
        assert!(!is_statement_class(&ev("chain:canary:written n=1")));
        assert!(!is_statement_class(&ev("officer:sentinel:heartbeat")));
    }

    #[test]
    fn hybrid_signer_adds_the_pq_block_only_on_statements() {
        let signer = AuditSigner::from_seed(&[5u8; 32]).with_pq_seed(&[6u8; 32]);
        let hash = blake3::hash(b"x").to_hex().to_string();
        let plain = signer.sign_entry_blocks(&hash, false);
        assert_eq!(plain.len(), 1);
        let stmt = signer.sign_entry_blocks(&hash, true);
        assert_eq!(stmt.len(), 2);
        let pq = stmt
            .iter()
            .find(|b| b.algorithm.is_ml_dsa_65())
            .expect("pq block");
        assert_eq!(Some(pq.key_id.clone()), signer.pq_verifying_key_hex());
        // The block verifies over the raw hash.
        use base64::Engine;
        let sig = base64::engine::general_purpose::STANDARD
            .decode(&pq.signature_b64)
            .unwrap();
        let raw = hex::decode(&hash).unwrap();
        assert_eq!(
            zp_receipt::PqSigner::verify_bytes(&pq.key_id, &raw, &sig),
            Ok(true)
        );
    }

    #[test]
    fn classical_signer_is_unchanged() {
        let signer = AuditSigner::from_seed(&[5u8; 32]);
        let hash = blake3::hash(b"x").to_hex().to_string();
        assert_eq!(signer.sign_entry_blocks(&hash, true).len(), 1);
        assert!(signer.pq_verifying_key_hex().is_none());
    }
}
