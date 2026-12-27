//! Mesh identity — X25519 + Ed25519 keypair, Reticulum layout.
//!
//! Every agent on the mesh has an identity consisting of:
//! - An **X25519 encryption keypair** (256-bit) for key exchange
//! - An **Ed25519 signing keypair** (256-bit) for authentication and receipts
//!
//! The combined 512-bit public key is `x25519_pub ‖ ed25519_pub` — the
//! order the Reticulum reference implementation uses
//! (`RNS.Identity.get_public_key()`), so the identity hash
//! `SHA256(public_key)[..16]` is the same hash an `rnsd` node computes.
//! `RETICULUM-CONFORMANCE-2026-11` §2 records that this order was reversed
//! before 2026-11-26 and that every hash derived from it changed when it
//! was corrected.
//!
//! Private keys use the same layout: `x25519_prv(32) ‖ ed25519_prv(32)`,
//! which is the byte layout of a Reticulum identity file, so an identity
//! created by `rnid` can be loaded here and vice versa.

use ed25519_dalek::{Signer as DalekSigner, SigningKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

use crate::error::{MeshError, MeshResult};
use crate::token::Token;

/// Combined public key: 32 bytes X25519 + 32 bytes Ed25519 = 64 bytes.
pub const PUBLIC_KEY_SIZE: usize = 64;

/// Combined private key, Reticulum identity-file layout: 64 bytes.
pub const PRIVATE_KEY_SIZE: usize = 64;

/// Truncated hash length in bytes (`RNS.Reticulum.TRUNCATED_HASHLENGTH // 8`).
pub const HASH_SIZE: usize = 16;

/// Length of the key derived for identity encryption
/// (`RNS.Identity.DERIVED_KEY_LENGTH`): 64 bytes ⇒ AES-256-CBC Token.
pub const DERIVED_KEY_LENGTH: usize = 64;

/// SHA-256 of `data`, truncated to 16 bytes (`RNS.Identity.truncated_hash`).
pub fn truncated_hash(data: &[u8]) -> [u8; HASH_SIZE] {
    let full = Sha256::digest(data);
    let mut out = [0u8; HASH_SIZE];
    out.copy_from_slice(&full[..HASH_SIZE]);
    out
}

/// A mesh agent identity — the cryptographic root of trust.
///
/// Contains both encryption (X25519) and signing (Ed25519) keypairs.
/// The signing key is shared with `zp-trust::Signer` for receipt signing.
/// The encryption key is what peers encrypt packets to.
pub struct MeshIdentity {
    /// Ed25519 signing key (for authentication, receipts, announces)
    signing_key: SigningKey,
    /// X25519 static secret (for ECDH key exchange)
    encryption_secret: StaticSecret,
    /// Cached X25519 public key
    encryption_public: X25519PublicKey,
}

impl MeshIdentity {
    /// Generate a new random identity.
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let encryption_secret = StaticSecret::random_from_rng(OsRng);
        let encryption_public = X25519PublicKey::from(&encryption_secret);
        Self {
            signing_key,
            encryption_secret,
            encryption_public,
        }
    }

    /// Create from existing Ed25519 secret key bytes.
    ///
    /// Derives the X25519 key deterministically from the Ed25519 secret
    /// using HKDF, so that `zp-trust::Signer` keys can be promoted to
    /// mesh identities without managing two separate secrets. The derived
    /// X25519 key is an ordinary X25519 key on the wire; nothing in
    /// Reticulum constrains how a node chooses its keys.
    pub fn from_ed25519_secret(secret: &[u8; 32]) -> MeshResult<Self> {
        let signing_key = SigningKey::from_bytes(secret);

        let hk = hkdf::Hkdf::<Sha256>::new(Some(b"zp-mesh-x25519-derive-v1"), secret);
        let mut x_secret_bytes = [0u8; 32];
        hk.expand(b"x25519-static-secret", &mut x_secret_bytes)
            .map_err(|e| MeshError::InvalidKeyMaterial(e.to_string()))?;

        let encryption_secret = StaticSecret::from(x_secret_bytes);
        let encryption_public = X25519PublicKey::from(&encryption_secret);

        Ok(Self {
            signing_key,
            encryption_secret,
            encryption_public,
        })
    }

    /// Load a Reticulum private key: `x25519_prv(32) ‖ ed25519_prv(32)`.
    ///
    /// This is the byte layout of an identity file written by `rnid` or
    /// `RNS.Identity.to_file`, so an identity can be shared between a
    /// ZeroPoint node and a Reticulum program.
    pub fn from_rns_private_key(prv: &[u8; PRIVATE_KEY_SIZE]) -> MeshResult<Self> {
        let mut x = [0u8; 32];
        let mut e = [0u8; 32];
        x.copy_from_slice(&prv[..32]);
        e.copy_from_slice(&prv[32..]);
        let encryption_secret = StaticSecret::from(x);
        let encryption_public = X25519PublicKey::from(&encryption_secret);
        Ok(Self {
            signing_key: SigningKey::from_bytes(&e),
            encryption_secret,
            encryption_public,
        })
    }

    /// Export the Reticulum private key layout: `x25519_prv ‖ ed25519_prv`.
    /// Handle with care.
    pub fn rns_private_key(&self) -> [u8; PRIVATE_KEY_SIZE] {
        let mut out = [0u8; PRIVATE_KEY_SIZE];
        out[..32].copy_from_slice(&self.encryption_secret.to_bytes());
        out[32..].copy_from_slice(self.signing_key.as_bytes());
        out
    }

    /// Create from a `zp-trust::Signer` — promotes a trust-layer identity to mesh.
    pub fn from_signer(signer: &zp_trust::Signer) -> MeshResult<Self> {
        Self::from_ed25519_secret(&signer.secret_key())
    }

    // ── Public keys ──────────────────────────────────────────────

    /// The Ed25519 verifying (public) key — 32 bytes.
    pub fn signing_public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// The X25519 public key — 32 bytes.
    pub fn encryption_public_key(&self) -> [u8; 32] {
        self.encryption_public.to_bytes()
    }

    /// Combined 64-byte public key (X25519 ‖ Ed25519).
    ///
    /// This is the canonical identity representation on the mesh — the
    /// bytes `RNS.Identity.get_public_key()` returns, carried verbatim in
    /// announce packets.
    pub fn combined_public_key(&self) -> [u8; PUBLIC_KEY_SIZE] {
        combine_public_keys(&self.encryption_public_key(), &self.signing_public_key())
    }

    /// The 128-bit identity hash: `SHA256(combined_public_key)[..16]`
    /// (`RNS.Identity.hash`).
    ///
    /// This is *not* a routable destination. Destinations are
    /// `SHA256(name_hash ‖ identity_hash)[..16]` — see
    /// [`DestinationHash::from_name_and_identity`](crate::destination::DestinationHash::from_name_and_identity).
    pub fn identity_hash(&self) -> [u8; HASH_SIZE] {
        truncated_hash(&self.combined_public_key())
    }

    /// Alias of [`identity_hash`](Self::identity_hash), kept for callers
    /// that use the identity hash as the peer's address in the registry.
    pub fn destination_hash(&self) -> [u8; HASH_SIZE] {
        self.identity_hash()
    }

    /// Human-readable hex representation of the identity hash.
    pub fn address(&self) -> String {
        hex::encode(self.identity_hash())
    }

    /// Derive the libp2p [`PeerId`](libp2p_identity::PeerId) from this
    /// identity's Ed25519 public key.
    ///
    /// The PeerId is a multihash of the protobuf-encoded public key
    /// per the libp2p peer-id spec. For Ed25519 keys (32 bytes), the
    /// canonicalized form is short enough that the multihash uses the
    /// `identity` (no-hash) function, which means the public key can
    /// be extracted from the PeerId — this mapping is reversible.
    ///
    /// **Architecture II.6 / II.10 — same Ed25519 key, two addresses,
    /// no third identity primitive.** A node speaks both stacks (Reticulum
    /// and libp2p) using the same cryptographic identity; downstream
    /// systems can route on whichever address is appropriate to the
    /// transport in use.
    pub fn libp2p_peer_id(&self) -> libp2p_identity::PeerId {
        let ed_pub_bytes = self.signing_public_key();
        let ed_pub = libp2p_identity::ed25519::PublicKey::try_from_bytes(&ed_pub_bytes)
            .expect("Ed25519 verifying key must round-trip through libp2p_identity");
        let pub_key: libp2p_identity::PublicKey = ed_pub.into();
        libp2p_identity::PeerId::from_public_key(&pub_key)
    }

    // ── Signing ──────────────────────────────────────────────────

    /// Sign data with the Ed25519 key.
    pub fn sign(&self, data: &[u8]) -> [u8; 64] {
        let sig = self.signing_key.sign(data);
        sig.to_bytes()
    }

    /// Verify a signature against this identity's public key.
    ///
    /// Routes through `zp_receipt::verify::verify_signature` (Seam 5).
    pub fn verify(&self, data: &[u8], signature: &[u8; 64]) -> bool {
        let pk = self.signing_key.verifying_key().to_bytes();
        zp_receipt::verify::verify_signature(&pk, data, signature).is_ok()
    }

    /// Verify a signature against an arbitrary Ed25519 public key.
    ///
    /// Routes through `zp_receipt::verify::verify_signature` (Seam 5).
    /// Returns `Ok(true)` on success, `Ok(false)` if the signature does
    /// not verify, and `Err(MeshError::InvalidKeyMaterial)` only when
    /// `public_key` is structurally invalid (not a curve point).
    pub fn verify_with_key(
        public_key: &[u8; 32],
        data: &[u8],
        signature: &[u8; 64],
    ) -> MeshResult<bool> {
        match zp_receipt::verify::verify_signature(public_key, data, signature) {
            Ok(()) => Ok(true),
            Err(zp_receipt::verify::VerifyError::Mismatch) => Ok(false),
            Err(zp_receipt::verify::VerifyError::InvalidPublicKey) => Err(
                MeshError::InvalidKeyMaterial("invalid Ed25519 public key".into()),
            ),
            Err(zp_receipt::verify::VerifyError::InvalidSignature) => Ok(false),
        }
    }

    // ── Key exchange ─────────────────────────────────────────────

    /// Perform X25519 Diffie-Hellman key exchange with a peer's public key.
    ///
    /// Returns the 32-byte shared secret. Both sides compute the same value.
    pub fn key_exchange(&self, peer_public: &[u8; 32]) -> [u8; 32] {
        let peer = X25519PublicKey::from(*peer_public);
        self.encryption_secret.diffie_hellman(&peer).to_bytes()
    }

    // ── Identity encryption (RNS.Identity.encrypt / decrypt) ─────

    /// Decrypt a ciphertext produced by [`PeerIdentity::encrypt`] (or
    /// `RNS.Identity.encrypt`) for this identity.
    ///
    /// Layout: `ephemeral_x25519_pub(32) ‖ Token`. The Token key is
    /// `HKDF-SHA256(ikm = X25519(ephemeral, ours), salt = identity_hash, L = 64)`.
    pub fn decrypt(&self, ciphertext: &[u8]) -> MeshResult<Vec<u8>> {
        if ciphertext.len() < 32 + Token::OVERHEAD {
            return Err(MeshError::InvalidPacket(format!(
                "identity ciphertext too short: {} bytes",
                ciphertext.len()
            )));
        }
        let mut eph = [0u8; 32];
        eph.copy_from_slice(&ciphertext[..32]);
        let shared = self.key_exchange(&eph);
        let key = derive_identity_key(&shared, &self.identity_hash())?;
        Token::new(&key)?.decrypt(&ciphertext[32..])
    }

    // ── Secret access (for persistence) ──────────────────────────

    /// Export the Ed25519 secret key bytes. Handle with care.
    pub fn signing_secret(&self) -> [u8; 32] {
        *self.signing_key.as_bytes()
    }
}

/// `x25519_pub ‖ ed25519_pub` — the Reticulum public-key layout.
pub fn combine_public_keys(x25519_pub: &[u8; 32], ed25519_pub: &[u8; 32]) -> [u8; PUBLIC_KEY_SIZE] {
    let mut combined = [0u8; PUBLIC_KEY_SIZE];
    combined[..32].copy_from_slice(x25519_pub);
    combined[32..].copy_from_slice(ed25519_pub);
    combined
}

/// Split a combined public key into `(x25519_pub, ed25519_pub)`.
pub fn split_public_key(combined: &[u8; PUBLIC_KEY_SIZE]) -> ([u8; 32], [u8; 32]) {
    let mut x = [0u8; 32];
    let mut e = [0u8; 32];
    x.copy_from_slice(&combined[..32]);
    e.copy_from_slice(&combined[32..]);
    (x, e)
}

/// The identity-encryption KDF: `HKDF-SHA256(ikm, salt = identity_hash)`
/// expanded to 64 bytes with no info/context (`RNS.Identity.get_context()`
/// is `None`).
pub fn derive_identity_key(
    shared_secret: &[u8; 32],
    identity_hash: &[u8; HASH_SIZE],
) -> MeshResult<[u8; DERIVED_KEY_LENGTH]> {
    let hk = hkdf::Hkdf::<Sha256>::new(Some(identity_hash), shared_secret);
    let mut key = [0u8; DERIVED_KEY_LENGTH];
    hk.expand(&[], &mut key)
        .map_err(|e| MeshError::KeyExchangeFailed(e.to_string()))?;
    Ok(key)
}

impl std::fmt::Debug for MeshIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeshIdentity")
            .field("address", &self.address())
            .field("encryption_pub", &hex::encode(self.encryption_public_key()))
            .field("signing_pub", &hex::encode(self.signing_public_key()))
            .finish()
    }
}

impl std::fmt::Display for MeshIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<{}>", self.address())
    }
}

/// A verified peer identity — public keys only (no secrets).
///
/// Learned from announce packets or link establishment.
/// Stored in the mesh routing table for destination resolution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerIdentity {
    /// Ed25519 public key — 32 bytes
    pub signing_key: [u8; 32],
    /// X25519 public key — 32 bytes
    pub encryption_key: [u8; 32],
    /// Cached 128-bit identity hash (`SHA256(x25519 ‖ ed25519)[..16]`).
    /// Named `destination_hash` for historical reasons; it keys the peer
    /// registry. Routable destinations derive from it with a name hash.
    pub destination_hash: [u8; 16],
    /// When this identity was first seen
    pub first_seen: chrono::DateTime<chrono::Utc>,
    /// When this identity was last announced
    pub last_announced: chrono::DateTime<chrono::Utc>,
    /// Number of hops in the last announce
    pub hops: u8,
}

impl PeerIdentity {
    /// Reconstruct from combined 64-byte public key (from announce packet).
    pub fn from_combined_key(combined: &[u8; PUBLIC_KEY_SIZE], hops: u8) -> MeshResult<Self> {
        let (encryption_key, signing_key) = split_public_key(combined);
        let destination_hash = truncated_hash(combined);
        let now = chrono::Utc::now();
        Ok(Self {
            signing_key,
            encryption_key,
            destination_hash,
            first_seen: now,
            last_announced: now,
            hops,
        })
    }

    /// Combined 64-byte public key (X25519 ‖ Ed25519).
    pub fn combined_public_key(&self) -> [u8; PUBLIC_KEY_SIZE] {
        combine_public_keys(&self.encryption_key, &self.signing_key)
    }

    /// The identity hash.
    pub fn identity_hash(&self) -> [u8; HASH_SIZE] {
        self.destination_hash
    }

    /// Hex address string.
    pub fn address(&self) -> String {
        hex::encode(self.destination_hash)
    }

    /// Derive the libp2p [`PeerId`](libp2p_identity::PeerId) for this peer.
    ///
    /// See [`MeshIdentity::libp2p_peer_id`] for the spec. Returns
    /// `Err(MeshError::InvalidKeyMaterial)` if the peer's signing-key
    /// bytes don't form a valid Ed25519 public key (which would also
    /// mean signature verification would fail).
    pub fn libp2p_peer_id(&self) -> MeshResult<libp2p_identity::PeerId> {
        let ed_pub = libp2p_identity::ed25519::PublicKey::try_from_bytes(&self.signing_key)
            .map_err(|e| MeshError::InvalidKeyMaterial(e.to_string()))?;
        let pub_key: libp2p_identity::PublicKey = ed_pub.into();
        Ok(libp2p_identity::PeerId::from_public_key(&pub_key))
    }

    /// Verify a signature from this peer.
    pub fn verify(&self, data: &[u8], signature: &[u8; 64]) -> MeshResult<bool> {
        MeshIdentity::verify_with_key(&self.signing_key, data, signature)
    }

    /// Encrypt `plaintext` for this peer (`RNS.Identity.encrypt`).
    ///
    /// A fresh ephemeral X25519 key is generated per call; output is
    /// `ephemeral_pub(32) ‖ Token`, decryptable by [`MeshIdentity::decrypt`]
    /// on the peer and by `RNS.Identity.decrypt` on a Reticulum node.
    pub fn encrypt(&self, plaintext: &[u8]) -> MeshResult<Vec<u8>> {
        let eph = StaticSecret::random_from_rng(OsRng);
        self.encrypt_with_ephemeral(&eph, plaintext, None)
    }

    /// [`encrypt`](Self::encrypt) with a caller-supplied ephemeral key and
    /// IV — for conformance vectors only.
    pub fn encrypt_with_ephemeral(
        &self,
        ephemeral: &StaticSecret,
        plaintext: &[u8],
        iv: Option<[u8; 16]>,
    ) -> MeshResult<Vec<u8>> {
        let eph_pub = X25519PublicKey::from(ephemeral);
        let shared = ephemeral
            .diffie_hellman(&X25519PublicKey::from(self.encryption_key))
            .to_bytes();
        let key = derive_identity_key(&shared, &self.destination_hash)?;
        let token = Token::new(&key)?;
        let body = match iv {
            Some(iv) => token.encrypt_with_iv(plaintext, iv),
            None => token.encrypt(plaintext),
        };
        let mut out = Vec::with_capacity(32 + body.len());
        out.extend_from_slice(eph_pub.as_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_identity() {
        let id = MeshIdentity::generate();
        assert_eq!(id.signing_public_key().len(), 32);
        assert_eq!(id.encryption_public_key().len(), 32);
        assert_eq!(id.combined_public_key().len(), 64);
        assert_eq!(id.identity_hash().len(), 16);
        assert_eq!(id.address().len(), 32); // 16 bytes = 32 hex chars
    }

    #[test]
    fn combined_key_is_x25519_then_ed25519() {
        let id = MeshIdentity::generate();
        let c = id.combined_public_key();
        assert_eq!(&c[..32], &id.encryption_public_key());
        assert_eq!(&c[32..], &id.signing_public_key());
    }

    #[test]
    fn rns_private_key_round_trips() {
        let id = MeshIdentity::generate();
        let prv = id.rns_private_key();
        let again = MeshIdentity::from_rns_private_key(&prv).unwrap();
        assert_eq!(again.combined_public_key(), id.combined_public_key());
        assert_eq!(again.identity_hash(), id.identity_hash());
    }

    #[test]
    fn test_deterministic_from_secret() {
        let secret = [0x42u8; 32];
        let id1 = MeshIdentity::from_ed25519_secret(&secret).unwrap();
        let id2 = MeshIdentity::from_ed25519_secret(&secret).unwrap();

        assert_eq!(id1.signing_public_key(), id2.signing_public_key());
        assert_eq!(id1.encryption_public_key(), id2.encryption_public_key());
        assert_eq!(id1.identity_hash(), id2.identity_hash());
    }

    #[test]
    fn test_sign_and_verify() {
        let id = MeshIdentity::generate();
        let data = b"test message for mesh transport";
        let sig = id.sign(data);

        assert!(id.verify(data, &sig));
        assert!(!id.verify(b"tampered", &sig));
    }

    #[test]
    fn test_key_exchange_symmetric() {
        let alice = MeshIdentity::generate();
        let bob = MeshIdentity::generate();

        let shared_a = alice.key_exchange(&bob.encryption_public_key());
        let shared_b = bob.key_exchange(&alice.encryption_public_key());

        assert_eq!(shared_a, shared_b);
    }

    #[test]
    fn identity_encrypt_round_trip() {
        let bob = MeshIdentity::generate();
        let bob_peer = PeerIdentity::from_combined_key(&bob.combined_public_key(), 0).unwrap();
        let ct = bob_peer.encrypt(b"for bob only").unwrap();
        assert_eq!(ct.len(), 32 + 16 + 16 + 32);
        assert_eq!(bob.decrypt(&ct).unwrap(), b"for bob only");

        let mallory = MeshIdentity::generate();
        assert!(mallory.decrypt(&ct).is_err());
    }

    #[test]
    fn test_from_signer_compatibility() {
        let signer = zp_trust::Signer::generate();
        let mesh_id = MeshIdentity::from_signer(&signer).unwrap();
        assert_eq!(mesh_id.signing_public_key(), signer.public_key());
    }

    #[test]
    fn test_peer_identity_from_combined() {
        let id = MeshIdentity::generate();
        let combined = id.combined_public_key();
        let peer = PeerIdentity::from_combined_key(&combined, 3).unwrap();

        assert_eq!(peer.destination_hash, id.identity_hash());
        assert_eq!(peer.signing_key, id.signing_public_key());
        assert_eq!(peer.encryption_key, id.encryption_public_key());
        assert_eq!(peer.combined_public_key(), combined);
        assert_eq!(peer.hops, 3);
    }

    #[test]
    fn test_peer_verify_signature() {
        let id = MeshIdentity::generate();
        let data = b"peer verification test";
        let sig = id.sign(data);

        let peer = PeerIdentity::from_combined_key(&id.combined_public_key(), 0).unwrap();
        assert!(peer.verify(data, &sig).unwrap());
    }

    #[test]
    fn test_display_format() {
        let id = MeshIdentity::generate();
        let display = format!("{}", id);
        assert!(display.starts_with('<'));
        assert!(display.ends_with('>'));
        assert_eq!(display.len(), 34); // <32 hex chars>
    }

    // ── libp2p PeerId mapping (Architecture II.6 / II.10) ────────

    #[test]
    fn test_libp2p_peer_id_is_deterministic() {
        let secret = [0x77u8; 32];
        let id1 = MeshIdentity::from_ed25519_secret(&secret).unwrap();
        let id2 = MeshIdentity::from_ed25519_secret(&secret).unwrap();
        assert_eq!(id1.libp2p_peer_id(), id2.libp2p_peer_id());
    }

    /// Pins the PeerId a fixed Ed25519 key maps to. Recorded under
    /// libp2p-identity 0.2 before the move to 0.3, so a dependency
    /// upgrade that changes the mapping fails here rather than silently
    /// giving every node a new network identity.
    #[test]
    fn test_libp2p_peer_id_known_value() {
        let id = MeshIdentity::from_ed25519_secret(&[0x77u8; 32]).unwrap();
        assert_eq!(
            id.libp2p_peer_id().to_base58(),
            "12D3KooWPJMiEvJ35ads69T4zVAVvihYwqvsA3HwPG47xhFPpUXQ"
        );
    }

    #[test]
    fn test_libp2p_peer_id_distinct_per_identity() {
        let id1 = MeshIdentity::generate();
        let id2 = MeshIdentity::generate();
        assert_ne!(id1.libp2p_peer_id(), id2.libp2p_peer_id());
    }

    #[test]
    fn test_libp2p_peer_id_round_trip() {
        let id = MeshIdentity::generate();
        let peer_id = id.libp2p_peer_id();
        let re_derived = {
            let ed_pub =
                libp2p_identity::ed25519::PublicKey::try_from_bytes(&id.signing_public_key())
                    .unwrap();
            let pubkey: libp2p_identity::PublicKey = ed_pub.into();
            libp2p_identity::PeerId::from_public_key(&pubkey)
        };
        assert_eq!(peer_id, re_derived);
    }

    #[test]
    fn test_peer_identity_libp2p_peer_id_matches_self_derive() {
        let id = MeshIdentity::generate();
        let combined = id.combined_public_key();
        let peer = PeerIdentity::from_combined_key(&combined, 1).unwrap();
        assert_eq!(id.libp2p_peer_id(), peer.libp2p_peer_id().unwrap());
    }

    #[test]
    fn test_libp2p_peer_id_differs_from_identity_hash() {
        let id = MeshIdentity::generate();
        assert_eq!(id.identity_hash().len(), 16);
        assert_ne!(id.libp2p_peer_id().to_bytes().len(), 16);
    }
}
