//! `RNS.Cryptography.Token` — Reticulum's modified Fernet.
//!
//! A token is `iv(16) ‖ AES-CBC(PKCS7(plaintext)) ‖ HMAC-SHA256(iv ‖ ciphertext)`.
//! Fernet's version byte and timestamp are omitted (they leak initiator
//! metadata and cost bytes). The key is either 32 bytes (AES-128-CBC:
//! `signing_key = key[..16]`, `encryption_key = key[16..]`) or 64 bytes
//! (AES-256-CBC: `key[..32]`, `key[32..]`). Overhead is 48 bytes.
//!
//! Used for identity encryption (`RNS.Identity.encrypt`, 64-byte derived
//! key) and link encryption (`RNS.Link`, 64-byte key in the default
//! `MODE_AES256_CBC`).

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::error::{MeshError, MeshResult};

type HmacSha256 = Hmac<Sha256>;
type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;
type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

/// AES block size; also the IV length.
pub const BLOCK_SIZE: usize = 16;
/// HMAC-SHA256 tag length.
pub const HMAC_SIZE: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenMode {
    Aes128Cbc,
    Aes256Cbc,
}

/// A symmetric encryption token keyed for one direction-agnostic session.
pub struct Token {
    mode: TokenMode,
    signing_key: Vec<u8>,
    encryption_key: Vec<u8>,
}

impl Token {
    /// `iv(16) ‖ … ‖ hmac(32)` — `RNS.Identity.TOKEN_OVERHEAD`.
    pub const OVERHEAD: usize = BLOCK_SIZE + HMAC_SIZE;

    /// Build a token from a 32-byte (AES-128) or 64-byte (AES-256) key.
    pub fn new(key: &[u8]) -> MeshResult<Self> {
        match key.len() {
            32 => Ok(Self {
                mode: TokenMode::Aes128Cbc,
                signing_key: key[..16].to_vec(),
                encryption_key: key[16..].to_vec(),
            }),
            64 => Ok(Self {
                mode: TokenMode::Aes256Cbc,
                signing_key: key[..32].to_vec(),
                encryption_key: key[32..].to_vec(),
            }),
            n => Err(MeshError::InvalidKeyMaterial(format!(
                "token key must be 128 or 256 bits, not {}",
                n * 8
            ))),
        }
    }

    pub fn mode(&self) -> TokenMode {
        self.mode
    }

    /// Encrypt with a random IV.
    pub fn encrypt(&self, plaintext: &[u8]) -> Vec<u8> {
        use rand::RngCore;
        let mut iv = [0u8; BLOCK_SIZE];
        rand::rngs::OsRng.fill_bytes(&mut iv);
        self.encrypt_with_iv(plaintext, iv)
    }

    /// Encrypt with a caller-chosen IV. Only for conformance vectors —
    /// an IV must never be reused under one key.
    pub fn encrypt_with_iv(&self, plaintext: &[u8], iv: [u8; BLOCK_SIZE]) -> Vec<u8> {
        let mut buf = vec![0u8; plaintext.len() + BLOCK_SIZE];
        buf[..plaintext.len()].copy_from_slice(plaintext);
        let n = match self.mode {
            TokenMode::Aes128Cbc => Aes128CbcEnc::new_from_slices(&self.encryption_key, &iv)
                .expect("key and iv lengths checked in new()")
                .encrypt_padded_mut::<Pkcs7>(&mut buf, plaintext.len())
                .expect("buffer has room for padding")
                .len(),
            TokenMode::Aes256Cbc => Aes256CbcEnc::new_from_slices(&self.encryption_key, &iv)
                .expect("key and iv lengths checked in new()")
                .encrypt_padded_mut::<Pkcs7>(&mut buf, plaintext.len())
                .expect("buffer has room for padding")
                .len(),
        };
        buf.truncate(n);
        let ciphertext = buf;
        let mut out = Vec::with_capacity(BLOCK_SIZE + ciphertext.len() + HMAC_SIZE);
        out.extend_from_slice(&iv);
        out.extend_from_slice(&ciphertext);
        let mut mac = HmacSha256::new_from_slice(&self.signing_key).expect("any key length");
        mac.update(&out);
        out.extend_from_slice(&mac.finalize().into_bytes());
        out
    }

    /// Verify the HMAC without decrypting.
    pub fn verify_hmac(&self, token: &[u8]) -> bool {
        if token.len() <= HMAC_SIZE {
            return false;
        }
        let (body, tag) = token.split_at(token.len() - HMAC_SIZE);
        let mut mac = HmacSha256::new_from_slice(&self.signing_key).expect("any key length");
        mac.update(body);
        mac.verify_slice(tag).is_ok()
    }

    /// Verify and decrypt.
    pub fn decrypt(&self, token: &[u8]) -> MeshResult<Vec<u8>> {
        if token.len() < Self::OVERHEAD + BLOCK_SIZE {
            return Err(MeshError::InvalidPacket(format!(
                "token too short: {} bytes",
                token.len()
            )));
        }
        if !self.verify_hmac(token) {
            return Err(MeshError::InvalidPacket("token HMAC was invalid".into()));
        }
        let iv = &token[..BLOCK_SIZE];
        let mut buf = token[BLOCK_SIZE..token.len() - HMAC_SIZE].to_vec();
        if buf.is_empty() || !buf.len().is_multiple_of(BLOCK_SIZE) {
            return Err(MeshError::InvalidPacket(
                "token ciphertext is not block-aligned".into(),
            ));
        }
        let plaintext = match self.mode {
            TokenMode::Aes128Cbc => Aes128CbcDec::new_from_slices(&self.encryption_key, iv)
                .expect("lengths checked")
                .decrypt_padded_mut::<Pkcs7>(&mut buf)
                .map(|p| p.to_vec()),
            TokenMode::Aes256Cbc => Aes256CbcDec::new_from_slices(&self.encryption_key, iv)
                .expect("lengths checked")
                .decrypt_padded_mut::<Pkcs7>(&mut buf)
                .map(|p| p.to_vec()),
        };
        plaintext.map_err(|e| MeshError::InvalidPacket(format!("could not decrypt token: {e}")))
    }
}

impl Drop for Token {
    fn drop(&mut self) {
        for b in self.signing_key.iter_mut() {
            *b = 0;
        }
        for b in self.encryption_key.iter_mut() {
            *b = 0;
        }
    }
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Token")
            .field("mode", &self.mode)
            .field("keys", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_both_modes() {
        for key in [vec![0x11u8; 32], vec![0x22u8; 64]] {
            let t = Token::new(&key).unwrap();
            for msg in [&b""[..], b"zp", &[0xABu8; 500][..]] {
                let ct = t.encrypt(msg);
                assert_eq!(ct.len() % BLOCK_SIZE, 0);
                assert_eq!(t.decrypt(&ct).unwrap(), msg);
            }
        }
    }

    #[test]
    fn overhead_is_48_plus_padding() {
        let t = Token::new(&[0u8; 64]).unwrap();
        // 2 bytes of plaintext pad to one block.
        assert_eq!(t.encrypt(b"zp").len(), Token::OVERHEAD + BLOCK_SIZE);
        // A full block of plaintext pads to two.
        assert_eq!(
            t.encrypt(&[0u8; 16]).len(),
            Token::OVERHEAD + 2 * BLOCK_SIZE
        );
    }

    #[test]
    fn tampering_is_detected() {
        let t = Token::new(&[7u8; 64]).unwrap();
        let mut ct = t.encrypt(b"hello");
        ct[20] ^= 1;
        assert!(t.decrypt(&ct).is_err());
        let other = Token::new(&[8u8; 64]).unwrap();
        assert!(other.decrypt(&t.encrypt(b"hello")).is_err());
    }

    #[test]
    fn rejects_bad_key_lengths() {
        assert!(Token::new(&[0u8; 16]).is_err());
        assert!(Token::new(&[0u8; 48]).is_err());
    }
}
