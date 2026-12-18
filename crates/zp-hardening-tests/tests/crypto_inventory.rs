//! The hand-kept crypto inventory must match what the workspace actually
//! compiles. A cipher that arrives in `Cargo.lock` unnamed in the
//! inventory is a trust claim nobody made; a named one that has left the
//! build is a claim nobody can keep.

use std::collections::HashSet;
use zp_core::crypto_inventory::{ABSENT, DORMANT, INVENTORY, POST_QUANTUM};

/// The workspace lockfile as it was when this test was built: content
/// embedded at compile time, not a path resolved later (C7).
const LOCKFILE: &str = include_str!("../../../Cargo.lock");

fn lockfile_crates() -> HashSet<String> {
    LOCKFILE
        .lines()
        .filter_map(|l| l.strip_prefix("name = \""))
        .map(|rest| rest.trim_end_matches('"').to_string())
        .collect()
}

#[test]
fn every_inventoried_crate_is_in_the_build() {
    let crates = lockfile_crates();
    for p in INVENTORY.iter().chain(POST_QUANTUM).chain(DORMANT) {
        assert!(
            crates.contains(p.crate_name),
            "{} ({}) is inventoried but not in Cargo.lock",
            p.algorithm,
            p.crate_name
        );
    }
}

#[test]
fn no_crypto_crate_arrives_unnamed() {
    // Crates that would mean a new primitive is in play. Extend this list
    // when adding one *and* name it in the inventory.
    const WATCH: &[&str] = &[
        "rsa",
        "dsa",
        "p256",
        "p384",
        "k256",
        "ecdsa",
        "ml-kem",
        "ml-dsa",
        "pqcrypto",
        "pqcrypto-kyber",
        "pqcrypto-mlkem",
        "kyber",
        "dilithium",
        "sphincsplus",
        "x448",
        "ed448-goldilocks",
        "aes-siv",
        "xchacha20poly1305",
        "argon2",
        "scrypt",
        "pbkdf2",
        "secp256k1",
        "bls12_381",
    ];
    let crates = lockfile_crates();
    let named: HashSet<&str> = INVENTORY
        .iter()
        .chain(POST_QUANTUM)
        .chain(DORMANT)
        .map(|p| p.crate_name)
        .collect();
    let unnamed: Vec<&str> = WATCH
        .iter()
        .copied()
        .filter(|c| crates.contains(*c) && !named.contains(c))
        .collect();
    assert!(
        unnamed.is_empty(),
        "crypto crates in Cargo.lock not named in zp_core::crypto_inventory: {unnamed:?}"
    );
}

#[test]
fn absent_families_are_absent() {
    let crates = lockfile_crates();
    // ABSENT is prose for the reader; this is the machine form of the
    // same claim.
    assert!(ABSENT.contains(&"RSA"));
    for c in ["rsa", "dsa", "p256", "p384", "k256", "secp256k1"] {
        assert!(!crates.contains(c), "`{c}` is in the build; ABSENT lies");
    }
}

#[test]
fn pq_signing_is_enabled_exactly_where_the_inventory_says() {
    // The inventory may not lag the build in either direction: ML-DSA-65
    // is POST_QUANTUM iff some crate enables `pq-signing` (zp-keys, since
    // 2026-12-06, for the hybrid succession certificate), and DORMANT iff
    // none does.
    let mut root = std::env::current_dir().expect("cwd");
    while !root.join("Cargo.lock").exists() {
        assert!(
            root.pop(),
            "no Cargo.lock above {}",
            std::env::current_dir().unwrap().display()
        );
    }
    let mut enablers = Vec::new();
    for entry in std::fs::read_dir(root.join("crates")).expect("crates dir") {
        let dir = entry.expect("entry").path();
        let toml = dir.join("Cargo.toml");
        let Ok(text) = std::fs::read_to_string(&toml) else {
            continue;
        };
        if dir.file_name().and_then(|n| n.to_str()) == Some("zp-receipt") {
            continue;
        }
        if text.contains("pq-signing") {
            enablers.push(toml.display().to_string());
        }
    }
    let active = POST_QUANTUM.iter().any(|p| p.crate_name == "ml-dsa");
    let dormant = DORMANT.iter().any(|p| p.crate_name == "ml-dsa");
    assert!(
        active != dormant,
        "ML-DSA-65 must be in exactly one of POST_QUANTUM / DORMANT"
    );
    assert_eq!(
        active,
        !enablers.is_empty(),
        "pq-signing enablers {enablers:?} disagree with the inventory (active={active})"
    );
}
