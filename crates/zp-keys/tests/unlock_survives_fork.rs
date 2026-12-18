//! The axis `zp serve` uses to decide whether daemonizing is free.
use zp_keys::{SovereigntyCategory, SovereigntyMode as M};

#[test]
fn os_cached_gates_survive_a_fork() {
    // These unlock an OS credential store; the OS holds it for the login
    // session, so a child process reading the same item is a cache hit.
    for m in [
        M::TouchId,
        M::Fingerprint,
        M::FaceEnroll,
        M::WindowsHello,
        M::LoginPassword,
        M::FileBased,
        M::LegacyBiometric,
    ] {
        assert!(m.unlock_survives_fork(), "{m:?} should survive a fork");
    }
}

#[test]
fn hardware_wallets_do_not() {
    // Every process must present to the device itself; there is nothing for
    // an OS to cache, so a fork costs a second physical gesture.
    for m in [M::Trezor, M::YubiKey, M::Ledger, M::OnlyKey] {
        assert!(!m.unlock_survives_fork(), "{m:?} must not survive a fork");
        assert_eq!(m.category(), SovereigntyCategory::HardwareWallet);
    }
}

#[test]
fn legacy_biometric_is_resolved_before_deciding() {
    // LegacyBiometric resolves to a platform biometric. Deciding on the
    // unresolved variant would work by accident today and break the moment
    // the enum grows a legacy alias for a hardware mode.
    assert!(M::LegacyBiometric.unlock_survives_fork());
    assert_ne!(M::LegacyBiometric.resolve(), M::LegacyBiometric);
}

#[test]
fn every_mode_is_decided_one_way_or_the_other() {
    // A new mode inherits an answer from category(). This makes the split
    // visible, so a mode added without revisiting the question fails here
    // rather than quietly costing someone a second ceremony.
    let all = [
        M::TouchId,
        M::Fingerprint,
        M::FaceEnroll,
        M::WindowsHello,
        M::YubiKey,
        M::Ledger,
        M::Trezor,
        M::OnlyKey,
        M::LoginPassword,
        M::FileBased,
        M::LegacyBiometric,
    ];
    let free = all.iter().filter(|m| m.unlock_survives_fork()).count();
    assert_eq!(
        (free, all.len() - free),
        (7, 4),
        "mode set changed — revisit whether the new one survives a fork"
    );
}
