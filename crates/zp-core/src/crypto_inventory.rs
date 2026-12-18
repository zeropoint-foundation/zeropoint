//! What the substrate's trust rests on, stated as a list a reader can hold
//! against the day's news.
//!
//! This is a *build-time* inventory: it names the primitives the workspace
//! compiles in and the role each plays. It changes only when `Cargo.lock`
//! and the code that calls these primitives change, which is the point —
//! `zp doctor` and the boot receipt report it so that a claim like "RSA-2048
//! is broken" or "a CRQC exists" can be answered from the chain in one
//! line: *which of these does it touch?*
//!
//! Kept by hand and checked by `inventory_matches_lockfile` in the
//! hardening tests, so a new cipher cannot arrive unnamed.

/// One primitive and the role it plays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Primitive {
    /// Algorithm as the literature names it.
    pub algorithm: &'static str,
    /// Crate that provides it, as `Cargo.lock` names it.
    pub crate_name: &'static str,
    /// Where the substrate uses it.
    pub role: &'static str,
    /// Exposure class against a cryptographically relevant quantum computer.
    pub quantum: Quantum,
    /// A public advisory that names this primitive for replacement, if one
    /// has. Dated so the chain records when the substrate knew.
    pub advisory: Option<&'static str>,
}

/// NSA, 2026-12-02, "Immediate Actions to Push Toward Post-Quantum":
/// frontier AI companies "have privately disclosed discoveries that affect
/// the security of some cryptographic systems in use today"; the
/// inventory-and-replace list names EdDSA and every curve other than
/// P-384/P-521. No algorithm is named as broken; the 256-bit curves are the
/// ones left unblessed. Recorded here on 2026-12-04.
pub const ADVISORY_NSA_2026_12: &str = "NSA-2026-12-02";

/// How a primitive fails against a CRQC. The distinction that matters for
/// a sovereign chain is *when* the break bites: a signature can only be
/// forged after the attacker has the machine (and only against keys still
/// in use); a key agreement captured today is opened the day the machine
/// exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quantum {
    /// Shor-class break; forgery possible only at the time of attack.
    SignatureForgeableLater,
    /// Shor-class break; recorded traffic becomes readable later
    /// (harvest-now, decrypt-later).
    HarvestNowDecryptLater,
    /// Grover halves the effective security; 256-bit margins hold.
    GroverHalved,
    /// Post-quantum by construction.
    PostQuantum,
}

/// Every asymmetric and symmetric primitive compiled into the substrate.
pub const INVENTORY: &[Primitive] = &[
    Primitive {
        algorithm: "Ed25519",
        crate_name: "ed25519-dalek",
        role: "receipt, envelope and mesh signatures; operator identity",
        advisory: Some(ADVISORY_NSA_2026_12),
        quantum: Quantum::SignatureForgeableLater,
    },
    Primitive {
        algorithm: "X25519",
        crate_name: "x25519-dalek",
        role: "mesh link key agreement",
        advisory: Some(ADVISORY_NSA_2026_12),
        quantum: Quantum::HarvestNowDecryptLater,
    },
    Primitive {
        algorithm: "BLAKE3",
        crate_name: "blake3",
        role: "chain hashing, Merkle roots, content addressing",
        advisory: None,
        quantum: Quantum::GroverHalved,
    },
    Primitive {
        algorithm: "SHA-256",
        crate_name: "sha2",
        role: "mesh HMAC and HKDF; OpenTimestamps commitments",
        advisory: None,
        quantum: Quantum::GroverHalved,
    },
    Primitive {
        algorithm: "HKDF-SHA256",
        crate_name: "hkdf",
        role: "mesh link key derivation",
        advisory: None,
        quantum: Quantum::GroverHalved,
    },
    Primitive {
        algorithm: "AES-128/256-CBC + HMAC-SHA256",
        crate_name: "aes",
        role: "mesh link tokens (Reticulum wire compatibility)",
        advisory: None,
        quantum: Quantum::GroverHalved,
    },
    Primitive {
        algorithm: "ChaCha20-Poly1305",
        crate_name: "chacha20poly1305",
        role: "vault at rest; keyring sealing",
        advisory: None,
        quantum: Quantum::GroverHalved,
    },
    Primitive {
        algorithm: "AES-256-GCM",
        crate_name: "aes-gcm",
        role: "artifact and gate-envelope sealing",
        advisory: None,
        quantum: Quantum::GroverHalved,
    },
];

/// Post-quantum primitives compiled into the shipped binaries.
///
/// ML-DSA-65 moved here from `DORMANT` on 2026-12-06 when `zp-keys` enabled
/// `pq-signing` for the hybrid succession certificate
/// (`HYBRID-SUCCESSION-2026-12`). Compiled in and used for succession;
/// hybrid blocks on seals and statement-class receipts follow in step 3.
pub const POST_QUANTUM: &[Primitive] = &[Primitive {
    algorithm: "ML-DSA-65",
    crate_name: "ml-dsa",
    role: "hybrid succession certificate (proof of possession); PQ audit signer seed derived from Genesis",
    advisory: None,
    quantum: Quantum::PostQuantum,
}];

/// Primitives present in the source tree but compiled into no shipped
/// binary — behind a Cargo feature nothing enables. Named so that a reader
/// of `zp doctor` cannot mistake "written" for "running". Found by the
/// lockfile check, not by memory: `4c090a4` landed ML-DSA-65 hybrid
/// signing (`zp-receipt`, feature `pq-signing`) and the inventory's first
/// draft said "no PQ anywhere". ML-DSA-65 sat here 2026-11-30 → 12-06.
pub const DORMANT: &[Primitive] = &[];

/// Algorithm families none of the substrate's *own* trust rests on: no
/// receipt, key, envelope, vault or link uses them. A reader checking a
/// headline against the substrate should find the answer here before the
/// list above.
///
/// Not the same as "not in the binary": outbound TLS (`rustls`/`ring`, used
/// to reach OpenTimestamps calendars and model vendors) verifies whatever
/// certificate the far side presents, RSA included. A break there lets an
/// attacker impersonate a calendar or a vendor to this node — a transport
/// concern the chain already treats as untrusted input — not forge a
/// receipt or open a vault.
pub const ABSENT: &[&str] = &[
    "RSA",
    "DSA",
    "ECDSA/secp256k1",
    "NIST P-curves",
    "DH (finite field)",
];

/// The transport caveat in one line, for doctor.
pub const TRANSPORT_NOTE: &str =
    "outbound TLS (rustls/ring) accepts RSA and P-curve certificates from calendars and vendors; that is transport trust, not chain trust";

/// One line for a receipt or a doctor row.
pub fn summary() -> String {
    let sig: Vec<&str> = INVENTORY
        .iter()
        .filter(|p| p.quantum == Quantum::SignatureForgeableLater)
        .map(|p| p.algorithm)
        .collect();
    let kex: Vec<&str> = INVENTORY
        .iter()
        .filter(|p| p.quantum == Quantum::HarvestNowDecryptLater)
        .map(|p| p.algorithm)
        .collect();
    let sym: Vec<&str> = INVENTORY
        .iter()
        .filter(|p| p.quantum == Quantum::GroverHalved)
        .map(|p| p.algorithm)
        .collect();
    let names = |list: &[Primitive]| -> String {
        if list.is_empty() {
            "none".to_string()
        } else {
            list.iter()
                .map(|p| p.algorithm)
                .collect::<Vec<_>>()
                .join(",")
        }
    };
    let pq = names(POST_QUANTUM);
    let dormant = names(DORMANT);
    let flagged: Vec<String> = INVENTORY
        .iter()
        .filter_map(|p| p.advisory.map(|a| format!("{}@{a}", p.algorithm)))
        .collect();
    let flagged = if flagged.is_empty() {
        "none".to_string()
    } else {
        flagged.join(",")
    };
    format!(
        "sig={} kex={} sym/hash={} pq={} dormant={} absent={} flagged={}",
        sig.join(","),
        kex.join(","),
        sym.join(","),
        pq,
        dormant,
        ABSENT.join(","),
        flagged
    )
}

/// Primitives a public advisory has named for replacement.
pub fn flagged() -> Vec<&'static Primitive> {
    INVENTORY.iter().filter(|p| p.advisory.is_some()).collect()
}

/// The chain-event form, `crypto:inventory …`, written once per boot.
pub fn boot_event() -> String {
    format!("crypto:inventory {}", summary())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_names_every_exposure_class_present() {
        let s = summary();
        assert!(s.contains("sig=Ed25519"));
        assert!(s.contains("kex=X25519"));
        assert!(s.contains("pq=ML-DSA-65"));
        assert!(s.contains("dormant=none"));
        assert!(s.contains("flagged=Ed25519@NSA-2026-12-02,X25519@NSA-2026-12-02"));
        assert!(s.contains("absent=RSA"));
    }

    #[test]
    fn no_primitive_is_listed_twice() {
        let mut names: Vec<&str> = INVENTORY.iter().map(|p| p.algorithm).collect();
        names.sort_unstable();
        let n = names.len();
        names.dedup();
        assert_eq!(n, names.len());
    }
}
