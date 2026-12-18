//! Mesh destinations — the routing primitive.
//!
//! A destination is a routable endpoint on the mesh, identified by a
//! 128-bit hash. Destinations can be:
//!
//! - **Single**: Point-to-point, asymmetrically encrypted (one identity)
//! - **Group**: Symmetrically encrypted for multiple recipients
//! - **Plain**: Unencrypted broadcast (used for discovery)
//! - **Link**: Established encrypted channel (session-keyed)
//!
//! Hashing follows `RNS.Destination` exactly:
//!
//! ```text
//! full_name   = app_name "." aspect1 "." aspect2 …
//! name_hash   = SHA256(full_name)[..10]
//! dest (SINGLE/GROUP) = SHA256(name_hash ‖ identity_hash)[..16]
//! dest (PLAIN)        = SHA256(name_hash)[..16]
//! ```

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::identity::{truncated_hash, HASH_SIZE, PUBLIC_KEY_SIZE};

/// `RNS.Identity.NAME_HASH_LENGTH // 8`.
pub const NAME_HASH_SIZE: usize = 10;

/// `app_name.aspect1.aspect2…` — `RNS.Destination.expand_name`.
pub fn full_name(app_name: &str, aspects: &[&str]) -> String {
    let mut name = String::from(app_name);
    for aspect in aspects {
        name.push('.');
        name.push_str(aspect);
    }
    name
}

/// `SHA256(full_name)[..10]` — `RNS.Destination.name_hash`.
pub fn name_hash(app_name: &str, aspects: &[&str]) -> [u8; NAME_HASH_SIZE] {
    let full = Sha256::digest(full_name(app_name, aspects).as_bytes());
    let mut out = [0u8; NAME_HASH_SIZE];
    out.copy_from_slice(&full[..NAME_HASH_SIZE]);
    out
}

/// 128-bit destination hash — the mesh address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DestinationHash(pub [u8; 16]);

impl DestinationHash {
    /// Create from raw 16-byte hash.
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// The *identity hash* of a combined 64-byte public key:
    /// `SHA256(x25519 ‖ ed25519)[..16]`.
    ///
    /// This is `RNS.Identity.hash`, not a routable destination. It is kept
    /// as a `DestinationHash` because the peer registry is keyed by it;
    /// packets on the wire address a named destination
    /// ([`from_name_and_identity`](Self::from_name_and_identity)).
    pub fn from_public_key(combined_key: &[u8; PUBLIC_KEY_SIZE]) -> Self {
        Self(truncated_hash(combined_key))
    }

    /// `SHA256(name_hash ‖ identity_hash)[..16]` — `RNS.Destination.hash`
    /// for a SINGLE or GROUP destination.
    pub fn from_name_and_identity(
        app_name: &str,
        aspects: &[&str],
        identity_hash: &[u8; HASH_SIZE],
    ) -> Self {
        Self::from_name_hash_and_identity(&name_hash(app_name, aspects), identity_hash)
    }

    /// As [`from_name_and_identity`](Self::from_name_and_identity), from an
    /// already-computed name hash (as carried in an announce).
    pub fn from_name_hash_and_identity(
        name_hash: &[u8; NAME_HASH_SIZE],
        identity_hash: &[u8; HASH_SIZE],
    ) -> Self {
        let mut material = [0u8; NAME_HASH_SIZE + HASH_SIZE];
        material[..NAME_HASH_SIZE].copy_from_slice(name_hash);
        material[NAME_HASH_SIZE..].copy_from_slice(identity_hash);
        Self(truncated_hash(&material))
    }

    /// Create from app name + aspects + the owner's combined public key.
    ///
    /// Equivalent to [`from_name_and_identity`](Self::from_name_and_identity)
    /// with `identity_hash = SHA256(combined_key)[..16]`.
    pub fn from_name_and_key(
        app_name: &str,
        aspects: &[&str],
        combined_key: &[u8; PUBLIC_KEY_SIZE],
    ) -> Self {
        Self::from_name_and_identity(app_name, aspects, &truncated_hash(combined_key))
    }

    /// `SHA256(name_hash)[..16]` — `RNS.Destination.hash(None, …)` for a
    /// PLAIN destination (no identity).
    pub fn plain(app_name: &str, aspects: &[&str]) -> Self {
        Self(truncated_hash(&name_hash(app_name, aspects)))
    }

    /// Hex string representation.
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Parse from hex string.
    pub fn from_hex(hex_str: &str) -> Result<Self, crate::error::MeshError> {
        let bytes = hex::decode(hex_str)
            .map_err(|e| crate::error::MeshError::InvalidPacket(e.to_string()))?;
        if bytes.len() != 16 {
            return Err(crate::error::MeshError::InvalidPacket(format!(
                "destination hash must be 16 bytes, got {}",
                bytes.len()
            )));
        }
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&bytes);
        Ok(Self(arr))
    }

    /// Raw bytes.
    pub fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl std::fmt::Display for DestinationHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "<{}>", self.to_hex())
    }
}

/// Type of destination — determines encryption mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum DestinationType {
    /// Point-to-point encrypted with elliptic curve (identity-keyed).
    Single = 0b00,
    /// Symmetrically encrypted for multiple recipients (shared key).
    Group = 0b01,
    /// Unencrypted broadcast.
    Plain = 0b10,
    /// Established encrypted channel (session-keyed link).
    Link = 0b11,
}

impl DestinationType {
    /// Parse from the 2-bit field in the packet header.
    pub fn from_bits(bits: u8) -> Option<Self> {
        match bits & 0b11 {
            0b00 => Some(Self::Single),
            0b01 => Some(Self::Group),
            0b10 => Some(Self::Plain),
            0b11 => Some(Self::Link),
            _ => None,
        }
    }

    /// Encode as 2-bit field.
    pub fn to_bits(self) -> u8 {
        self as u8
    }
}

/// The ZeroPoint agent destination name: `zeropoint.agent.receipts`.
pub const AGENT_APP_NAME: &str = "zeropoint";
/// Aspects of the ZeroPoint agent destination.
pub const AGENT_ASPECTS: [&str; 2] = ["agent", "receipts"];

/// A named destination on the mesh.
///
/// Combines the hash (for routing) with metadata about the destination
/// type and the application/aspect naming.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Destination {
    /// The 128-bit routing hash.
    pub hash: DestinationHash,

    /// Destination type (single, group, plain, link).
    pub destination_type: DestinationType,

    /// Application name (e.g., "zeropoint").
    pub app_name: String,

    /// Aspects (e.g., ["agent", "receipts"]).
    pub aspects: Vec<String>,
}

impl Destination {
    /// The single-identity destination a ZeroPoint agent announces:
    /// `zeropoint.agent.receipts` under the agent's identity.
    pub fn agent(combined_key: &[u8; PUBLIC_KEY_SIZE]) -> Self {
        Self::agent_for_identity(&truncated_hash(combined_key))
    }

    /// [`agent`](Self::agent) from an identity hash.
    pub fn agent_for_identity(identity_hash: &[u8; HASH_SIZE]) -> Self {
        let hash =
            DestinationHash::from_name_and_identity(AGENT_APP_NAME, &AGENT_ASPECTS, identity_hash);
        Self {
            hash,
            destination_type: DestinationType::Single,
            app_name: AGENT_APP_NAME.into(),
            aspects: AGENT_ASPECTS.iter().map(|s| s.to_string()).collect(),
        }
    }

    /// Create a plain broadcast destination for discovery:
    /// `zeropoint.discovery.announce`, hashed as a Reticulum PLAIN destination.
    pub fn discovery() -> Self {
        Self {
            hash: DestinationHash::plain("zeropoint", &["discovery", "announce"]),
            destination_type: DestinationType::Plain,
            app_name: "zeropoint".into(),
            aspects: vec!["discovery".into(), "announce".into()],
        }
    }

    /// The 10-byte name hash of this destination.
    pub fn name_hash(&self) -> [u8; NAME_HASH_SIZE] {
        let aspects: Vec<&str> = self.aspects.iter().map(String::as_str).collect();
        name_hash(&self.app_name, &aspects)
    }

    /// `app.aspect.aspect`.
    pub fn full_name(&self) -> String {
        let aspects: Vec<&str> = self.aspects.iter().map(String::as_str).collect();
        full_name(&self.app_name, &aspects)
    }
}

impl std::fmt::Display for Destination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.full_name(), self.hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::MeshIdentity;

    #[test]
    fn test_destination_hash_from_public_key() {
        let id = MeshIdentity::generate();
        let hash = DestinationHash::from_public_key(&id.combined_public_key());
        assert_eq!(hash.0, id.identity_hash());
    }

    #[test]
    fn test_destination_hash_hex_roundtrip() {
        let id = MeshIdentity::generate();
        let hash = DestinationHash::from_public_key(&id.combined_public_key());
        let hex_str = hash.to_hex();
        let parsed = DestinationHash::from_hex(&hex_str).unwrap();
        assert_eq!(hash, parsed);
    }

    #[test]
    fn test_destination_type_bits_roundtrip() {
        for dt in [
            DestinationType::Single,
            DestinationType::Group,
            DestinationType::Plain,
            DestinationType::Link,
        ] {
            let bits = dt.to_bits();
            assert_eq!(DestinationType::from_bits(bits), Some(dt));
        }
    }

    #[test]
    fn test_named_destination_deterministic() {
        let id = MeshIdentity::generate();
        let key = id.combined_public_key();

        let h1 = DestinationHash::from_name_and_key("zeropoint", &["agent", "receipts"], &key);
        let h2 = DestinationHash::from_name_and_key("zeropoint", &["agent", "receipts"], &key);
        assert_eq!(h1, h2);
        assert_eq!(h1, Destination::agent(&key).hash);

        let h3 = DestinationHash::from_name_and_key("other", &["agent", "receipts"], &key);
        assert_ne!(h1, h3);
        assert_ne!(
            h1,
            DestinationHash::from_public_key(&key),
            "a destination is not an identity hash"
        );
    }

    #[test]
    fn name_hash_is_the_reference_formula() {
        let nh = name_hash("zeropoint", &["regent", "intent"]);
        let expected = &Sha256::digest(b"zeropoint.regent.intent")[..10];
        assert_eq!(&nh[..], expected);
    }

    #[test]
    fn test_agent_destination() {
        let id = MeshIdentity::generate();
        let dest = Destination::agent(&id.combined_public_key());
        assert_eq!(dest.destination_type, DestinationType::Single);
        assert_eq!(dest.app_name, "zeropoint");
        assert_eq!(dest.full_name(), "zeropoint.agent.receipts");
    }

    #[test]
    fn test_discovery_destination() {
        let d1 = Destination::discovery();
        let d2 = Destination::discovery();
        assert_eq!(d1.hash, d2.hash); // Well-known hash
        assert_eq!(d1.destination_type, DestinationType::Plain);
        assert_eq!(
            d1.hash,
            DestinationHash(truncated_hash(&name_hash(
                "zeropoint",
                &["discovery", "announce"]
            )))
        );
    }
}
