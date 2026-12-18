//! Interface Access Codes — `RNS.Transport.handle_outgoing_ifac` /
//! `handle_ifac` (RNS 1.6.1).
//!
//! A Reticulum interface configured with a `network_name` and/or a
//! `passphrase` admits only packets that carry a valid access code. The
//! code is derived from a key both sides compute from the shared secret:
//!
//! ```text
//! origin   = SHA256(network_name) ‖ SHA256(passphrase)      (each only if set)
//! ifac_key = HKDF-SHA256(ikm = SHA256(origin), salt = IFAC_SALT, L = 64)
//! identity = Identity.from_bytes(ifac_key)                  (x25519 ‖ ed25519 private)
//! ```
//!
//! On the way out, for a raw packet `raw`:
//!
//! ```text
//! ifac  = identity.sign(raw)[-size:]
//! mask  = HKDF-SHA256(ikm = ifac, salt = ifac_key, L = len(raw) + size)
//! wire  = [raw[0] | 0x80, raw[1]] ‖ ifac ‖ raw[2:]
//! wire[i] ^= mask[i]   for every i outside the ifac bytes
//! wire[0] |= 0x80
//! ```
//!
//! On the way in, the mask is recovered from the (unmasked) `ifac` bytes in
//! place, the flag cleared, the original reassembled, and `ifac` compared
//! against `sign(original)[-size:]`. A mismatch is an *IFAC violation* and
//! the packet is dropped. An interface with IFAC drops any packet without
//! the flag; an interface without IFAC drops any packet with it.
//!
//! The access code is the tail of an Ed25519 signature, so a node without
//! the secret cannot forge it, and the mask hides the header from anyone
//! without the key. It is not encryption of the payload — that is the
//! destination's or the link's job — it is admission control.

use ed25519_dalek::Signer;
use hkdf::Hkdf;
use sha2::{Digest, Sha256};

use crate::error::{MeshError, MeshResult};

/// `RNS.Reticulum.IFAC_SALT`.
pub const IFAC_SALT: [u8; 32] = [
    0xad, 0xf5, 0x4d, 0x88, 0x2c, 0x9a, 0x9b, 0x80, 0x77, 0x1e, 0xb4, 0x99, 0x5d, 0x70, 0x2d, 0x4a,
    0x3e, 0x73, 0x33, 0x91, 0xb2, 0xa0, 0xf5, 0x3f, 0x41, 0x6d, 0x9f, 0x90, 0x7e, 0x55, 0xcf, 0xf8,
];
/// `RNS.Reticulum.IFAC_MIN_SIZE`, in bytes.
pub const IFAC_MIN_SIZE: usize = 1;
/// `Interface.DEFAULT_IFAC_SIZE` for TCP, Auto and backbone interfaces,
/// in bytes (KISS/RNode/pipe interfaces default to 8).
pub const DEFAULT_IFAC_SIZE: usize = 16;
/// An Ed25519 signature is 64 bytes; the code is its tail.
pub const IFAC_MAX_SIZE: usize = 64;
/// Flag bit in the first header byte.
pub const IFAC_FLAG: u8 = 0x80;

/// The access-code material for one interface.
pub struct Ifac {
    key: [u8; 64],
    signing: ed25519_dalek::SigningKey,
    size: usize,
    network_name: Option<String>,
}

impl std::fmt::Debug for Ifac {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ifac")
            .field("size", &self.size)
            .field("network_name", &self.network_name)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl Ifac {
    /// Derive the access-code key for a network name and/or passphrase.
    /// At least one must be given. `size` is the code length in bytes
    /// (`DEFAULT_IFAC_SIZE` for TCP); the reference accepts 1..=64.
    pub fn derive(
        network_name: Option<&str>,
        passphrase: Option<&str>,
        size: usize,
    ) -> MeshResult<Self> {
        if network_name.is_none() && passphrase.is_none() {
            return Err(MeshError::InvalidKeyMaterial(
                "IFAC needs a network name or a passphrase".into(),
            ));
        }
        if !(IFAC_MIN_SIZE..=IFAC_MAX_SIZE).contains(&size) {
            return Err(MeshError::InvalidKeyMaterial(format!(
                "IFAC size must be {IFAC_MIN_SIZE}..={IFAC_MAX_SIZE} bytes, not {size}"
            )));
        }
        let mut origin = Vec::with_capacity(64);
        if let Some(n) = network_name {
            origin.extend_from_slice(&Sha256::digest(n.as_bytes()));
        }
        if let Some(p) = passphrase {
            origin.extend_from_slice(&Sha256::digest(p.as_bytes()));
        }
        let origin_hash = Sha256::digest(&origin);
        let hk = Hkdf::<Sha256>::new(Some(&IFAC_SALT), &origin_hash);
        let mut key = [0u8; 64];
        hk.expand(&[], &mut key)
            .map_err(|e| MeshError::KeyExchangeFailed(e.to_string()))?;
        // `Identity.from_bytes(ifac_key)`: x25519 private ‖ ed25519 private.
        let mut ed = [0u8; 32];
        ed.copy_from_slice(&key[32..]);
        let signing = ed25519_dalek::SigningKey::from_bytes(&ed);
        Ok(Self {
            key,
            signing,
            size,
            network_name: network_name.map(str::to_string),
        })
    }

    /// Code length in bytes.
    pub fn size(&self) -> usize {
        self.size
    }

    /// The 64-byte derived key (what the reference calls `ifac_key`).
    pub fn key(&self) -> &[u8; 64] {
        &self.key
    }

    /// The network name, if one was configured.
    pub fn network_name(&self) -> Option<&str> {
        self.network_name.as_deref()
    }

    fn code_for(&self, raw: &[u8]) -> Vec<u8> {
        let sig = self.signing.sign(raw).to_bytes();
        sig[64 - self.size..].to_vec()
    }

    fn mask(&self, ifac: &[u8], len: usize) -> Vec<u8> {
        let hk = Hkdf::<Sha256>::new(Some(&self.key), ifac);
        let mut mask = vec![0u8; len];
        hk.expand(&[], &mut mask)
            .expect("mask length is a packet length");
        mask
    }

    /// `Transport.handle_outgoing_ifac`: the wire form of `raw`.
    pub fn wrap(&self, raw: &[u8]) -> MeshResult<Vec<u8>> {
        if raw.len() < 2 {
            return Err(MeshError::InvalidPacket("packet too short for IFAC".into()));
        }
        let ifac = self.code_for(raw);
        let mask = self.mask(&ifac, raw.len() + self.size);
        let mut wire = Vec::with_capacity(raw.len() + self.size);
        wire.push(raw[0] | IFAC_FLAG);
        wire.push(raw[1]);
        wire.extend_from_slice(&ifac);
        wire.extend_from_slice(&raw[2..]);
        for (i, b) in wire.iter_mut().enumerate() {
            if i < 2 || i >= 2 + self.size {
                *b ^= mask[i];
            }
        }
        wire[0] |= IFAC_FLAG;
        Ok(wire)
    }

    /// `Transport.handle_ifac`: recover and verify `raw` from its wire
    /// form. Returns `IfacViolation` when the code does not check out.
    pub fn unwrap(&self, wire: &[u8]) -> MeshResult<Vec<u8>> {
        if wire.len() <= 2 + self.size {
            return Err(MeshError::IfacViolation(
                "insufficient packet size for IFAC packet".into(),
            ));
        }
        if wire[0] & IFAC_FLAG == 0 {
            return Err(MeshError::IfacViolation(
                "missing IFAC flag on packet for IFAC-enabled interface".into(),
            ));
        }
        let ifac = &wire[2..2 + self.size];
        let mask = self.mask(ifac, wire.len());
        let mut raw = Vec::with_capacity(wire.len() - self.size);
        raw.push((wire[0] ^ mask[0]) & !IFAC_FLAG);
        raw.push(wire[1] ^ mask[1]);
        for i in 2 + self.size..wire.len() {
            raw.push(wire[i] ^ mask[i]);
        }
        if self.code_for(&raw) == ifac {
            Ok(raw)
        } else {
            Err(MeshError::IfacViolation("invalid IFAC on packet".into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_sets_the_flag() {
        let ifac = Ifac::derive(Some("zp-test"), Some("zp-pass"), DEFAULT_IFAC_SIZE).unwrap();
        let raw = [0x00u8, 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        let wire = ifac.wrap(&raw).unwrap();
        assert_eq!(wire.len(), raw.len() + DEFAULT_IFAC_SIZE);
        assert_ne!(wire[0] & IFAC_FLAG, 0);
        assert_eq!(ifac.unwrap(&wire).unwrap(), raw);
    }

    #[test]
    fn wrong_secret_is_a_violation_not_a_decode() {
        let a = Ifac::derive(Some("net"), Some("one"), 16).unwrap();
        let b = Ifac::derive(Some("net"), Some("two"), 16).unwrap();
        let wire = a.wrap(&[0u8; 40]).unwrap();
        assert!(matches!(b.unwrap(&wire), Err(MeshError::IfacViolation(_))));
        let mut tampered = wire.clone();
        tampered[30] ^= 1;
        assert!(matches!(
            a.unwrap(&tampered),
            Err(MeshError::IfacViolation(_))
        ));
    }

    #[test]
    fn name_only_passphrase_only_and_sizes() {
        assert!(Ifac::derive(None, None, 16).is_err());
        assert!(Ifac::derive(Some("n"), None, 0).is_err());
        assert!(Ifac::derive(Some("n"), None, 65).is_err());
        let n = Ifac::derive(Some("n"), None, 8).unwrap();
        let p = Ifac::derive(None, Some("n"), 8).unwrap();
        // Reference property: the origin is the concatenation of whichever
        // hashes are present, so a name alone and a passphrase alone with
        // the same text derive the same key.
        assert_eq!(n.key(), p.key());
        let q = Ifac::derive(None, Some("other"), 8).unwrap();
        let raw = [0u8; 20];
        assert_eq!(n.unwrap(&n.wrap(&raw).unwrap()).unwrap(), raw);
        assert!(n.unwrap(&q.wrap(&raw).unwrap()).is_err());
    }

    #[test]
    fn mask_leaves_the_code_bytes_in_the_clear() {
        let ifac = Ifac::derive(Some("zp-test"), None, 16).unwrap();
        let raw = [0x11u8; 30];
        let wire = ifac.wrap(&raw).unwrap();
        let code = ifac.code_for(&raw);
        assert_eq!(&wire[2..18], &code[..]);
    }
}
