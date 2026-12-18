//! Identity succession — `HYBRID-SUCCESSION-2026-12` §3.2 and §4.
//!
//! `POST /api/v1/identity/extend` binds a post-quantum half to the Genesis
//! identity. The daemon holds the sovereign root (unlocked once at boot by
//! the operator's ceremony — `singular_sovereign_root`), derives the
//! ML-DSA-65 half from it (`derive_pq_signer_seed`), issues a hybrid
//! succession certificate (Ed25519 attests and continues; ML-DSA-65 proves
//! possession over the same body), writes the certificate beside the keys,
//! and records `identity:succession:hybrid` on the chain. That receipt is
//! an anchor trigger: the seal that follows is the certificate's
//! *existed-by* proof, which is what distinguishes the operator's
//! succession from a later forgery if the curve is weak (§2).
//!
//! Refuses if a hybrid certificate already exists: succession happens once;
//! a second one is a different act with a different name.

use axum::{extract::State, http::StatusCode, Json};
use serde::Deserialize;
use std::path::Path;

use crate::AppState;

/// Where the certificate lives, beside the keys it binds.
pub const CERT_FILENAME: &str = "succession.hybrid.json";

/// Receipt family for the succession act.
pub const EVENT_PREFIX: &str = "identity:succession:hybrid";

#[derive(Deserialize, Default)]
pub struct ExtendRequest {
    /// Why now. Recorded in the certificate body and the receipt.
    #[serde(default)]
    pub reason: Option<String>,
}

pub fn cert_path(home_dir: &Path) -> std::path::PathBuf {
    home_dir.join("keys").join(CERT_FILENAME)
}

pub async fn extend_handler(
    State(state): State<AppState>,
    Json(req): Json<ExtendRequest>,
) -> (StatusCode, Json<serde_json::Value>) {
    let home_dir = state.0.home_dir.clone();
    let path = cert_path(&home_dir);
    if path.exists() {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": "a hybrid succession certificate already exists",
                "path": path.display().to_string(),
            })),
        );
    }

    // The root is already in the process cache from the boot ceremony;
    // this is a cache hit, never a second touch.
    let genesis_record = home_dir.join("genesis.json");
    let genesis_secret = match zp_keys::load_sovereign_root(&genesis_record) {
        Ok(s) => *s,
        Err(e) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "error": format!("sovereign root unavailable: {e}") })),
            );
        }
    };
    let ed25519 = ed25519_dalek::SigningKey::from_bytes(&genesis_secret);
    let pq_seed = zp_keys::derive_pq_signer_seed(&genesis_secret);
    let pq = zp_receipt::PqSigner::from_seed_bytes(&pq_seed);

    let reason = req
        .reason
        .clone()
        .unwrap_or_else(|| "NSA-2026-12-02 advisory: EdDSA named for replacement".to_string());
    let cert = match zp_keys::rotation::RotationCertificate::issue_hybrid(
        &ed25519,
        &pq,
        zp_keys::certificate::KeyRole::Genesis,
        1,
        None,
        Some(reason.clone()),
    ) {
        Ok(c) => c,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("certificate issue failed: {e}") })),
            );
        }
    };
    // Verify what we are about to write; a certificate that does not
    // verify here will not verify anywhere.
    match cert.verify_hybrid() {
        Ok(true) => {}
        other => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(
                    serde_json::json!({ "error": format!("certificate failed self-verification: {other:?}") }),
                ),
            );
        }
    }
    let cert_hash = cert.content_hash();
    let cert_json = match serde_json::to_vec_pretty(&cert) {
        Ok(j) => j,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("serialize: {e}") })),
            );
        }
    };
    if let Err(e) = write_private(&path, &cert_json) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": format!("write {}: {e}", path.display()) })),
        );
    }

    let ed_pub = hex::encode(ed25519.verifying_key().to_bytes());
    let pq_pub = pq.verifying_key_hex();
    let detail = serde_json::json!({
        "cert_id": cert.body.id,
        "cert_hash": cert_hash,
        "ed25519": ed_pub,
        "ml_dsa_65_prefix": &pq_pub[..32],
        "ml_dsa_65_blake3": blake3::hash(pq_pub.as_bytes()).to_hex().to_string(),
        "effective_at": cert.body.effective_at.to_rfc3339(),
        "reason": reason,
    });
    let entry = zp_audit::UnsealedEntry {
        actor: zp_core::ActorId::Operator,
        action: zp_core::AuditAction::SystemEvent {
            event: format!("{EVENT_PREFIX} {detail}"),
        },
        conversation_id: zp_core::ConversationId(uuid::Uuid::nil()),
        policy_decision: zp_core::PolicyDecision::Allow {
            conditions: vec![detail.to_string()],
        },
        policy_module: "identity-succession".to_string(),
        receipt: None,
    };
    let entry_hash = match state.0.audit_store.lock() {
        Ok(mut store) => match store.append(entry) {
            Ok(sealed) => sealed.entry_hash,
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": format!("chain append failed: {e}") })),
                );
            }
        },
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": format!("audit store lock poisoned: {e}") })),
            );
        }
    };

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "extended": true,
            "cert_path": path.display().to_string(),
            "cert_hash": cert_hash,
            "entry_hash": entry_hash,
            "ed25519": ed_pub,
            "ml_dsa_65": pq_pub,
            "effective_at": cert.body.effective_at.to_rfc3339(),
        })),
    )
}

/// Load the certificate if the identity has been extended.
pub fn load_cert(home_dir: &Path) -> Option<zp_keys::rotation::RotationCertificate> {
    let bytes = std::fs::read(cert_path(home_dir)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
