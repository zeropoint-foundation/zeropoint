//! The active-grant table, reconstructed from chain receipts.
//!
//! A grant's life is written on the chain as `delegation:granted:*`,
//! `delegation:renewed:*`, `delegation:revoked:*` and `delegation:expired:*`
//! entries, each carrying its JSON body in `policy_decision.conditions[0]`.
//! Replaying them in order yields the table every "which grants are live"
//! answer reads from — `zp grants`, `zp revoke`, `zp delegate --renew`, and,
//! since 2026-09-12, the server's own startup, which supersedes the previous
//! boot's grant. Until then the replay lived in `zp-cli` alone and the server
//! had no way to ask the question.

use chrono::{DateTime, Utc};

use crate::{AuditAction, AuditEntry, CapabilityGrant, PolicyDecision, RevocationClaim};

/// One grant as the chain currently describes it.
#[derive(Debug, Clone)]
pub struct GrantSnapshot {
    pub grant: CapabilityGrant,
    pub revoked: bool,
    /// `Debug` rendering of the `RevocationReason`, or `LeaseExpired`.
    pub revoked_reason: Option<String>,
    pub last_renewed_at: Option<DateTime<Utc>>,
    pub renewal_count: u32,
}

impl GrantSnapshot {
    /// Not revoked and not expired by the chain's account. Lease state is a
    /// separate question (`CapabilityGrant::is_past_grace`).
    pub fn is_live(&self) -> bool {
        !self.revoked
    }
}

/// Receipt-id prefix the server stamps on the grant it issues the Regent at
/// boot. It is how a startup grant is told apart from an operator's
/// `zp delegate` with the same grantor and grantee.
pub const REGENT_STARTUP_RECEIPT_PREFIX: &str = "rcpt-regent-startup-";

impl CapabilityGrant {
    /// The grant the server issues its own Regent at boot — `genesis` →
    /// `regent`, receipt id under [`REGENT_STARTUP_RECEIPT_PREFIX`].
    pub fn is_regent_startup_grant(&self) -> bool {
        self.grantor == "genesis"
            && self.grantee == "regent"
            && self.receipt_id.starts_with(REGENT_STARTUP_RECEIPT_PREFIX)
    }

    /// The pid of the process a startup grant was issued to, carried as a
    /// `Constraint::Custom { name: "boot", value: { "pid": N } }`. `None`
    /// for grants that are not bound to a process.
    pub fn boot_pid(&self) -> Option<u32> {
        self.constraints.iter().find_map(|c| match c {
            crate::Constraint::Custom { name, value } if name == "boot" => {
                value.get("pid").and_then(|p| p.as_u64()).map(|p| p as u32)
            }
            _ => None,
        })
    }
}

/// Replay delegation receipts, oldest first, into the grant table. Entries
/// that are not delegation events, or carry no JSON body, are skipped. The
/// result is sorted by `created_at` ascending.
pub fn reconstruct_grants(chain: &[AuditEntry]) -> Vec<GrantSnapshot> {
    let mut grants: std::collections::HashMap<String, GrantSnapshot> = Default::default();
    for entry in chain {
        let AuditAction::SystemEvent { event } = &entry.action else {
            continue;
        };
        let PolicyDecision::Allow { conditions } = &entry.policy_decision else {
            continue;
        };
        let Some(body) = conditions.first() else {
            continue;
        };

        if event.starts_with("delegation:granted:") {
            if let Ok(g) = serde_json::from_str::<CapabilityGrant>(body) {
                grants.insert(
                    g.id.clone(),
                    GrantSnapshot {
                        grant: g,
                        revoked: false,
                        revoked_reason: None,
                        last_renewed_at: None,
                        renewal_count: 0,
                    },
                );
            }
        } else if event.starts_with("delegation:renewed:") {
            if let Ok(g) = serde_json::from_str::<CapabilityGrant>(body) {
                if let Some(snap) = grants.get_mut(&g.id) {
                    snap.grant = g.clone();
                    snap.last_renewed_at = g.last_renewed_at.or(Some(entry.timestamp));
                    snap.renewal_count = g.renewal_count;
                }
            }
        } else if event.starts_with("delegation:revoked:") {
            if let Ok(claim) = serde_json::from_str::<RevocationClaim>(body) {
                if let Some(snap) = grants.get_mut(&claim.target_grant_id) {
                    snap.revoked = true;
                    snap.revoked_reason = Some(format!("{:?}", claim.reason));
                }
            }
        } else if event.starts_with("delegation:expired:") {
            if let Ok(g) = serde_json::from_str::<CapabilityGrant>(body) {
                if let Some(snap) = grants.get_mut(&g.id) {
                    snap.revoked = true;
                    snap.revoked_reason = Some("LeaseExpired".to_string());
                }
            }
        }
    }
    let mut v: Vec<_> = grants.into_values().collect();
    v.sort_by_key(|a| a.grant.created_at);
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ActorId, AuditId, ConversationId, GrantedCapability};

    fn entry(event: &str, body: String) -> AuditEntry {
        AuditEntry {
            id: AuditId(uuid::Uuid::now_v7()),
            timestamp: Utc::now(),
            prev_hash: String::new(),
            entry_hash: String::new(),
            actor: ActorId::System("test".into()),
            action: AuditAction::SystemEvent {
                event: event.to_string(),
            },
            conversation_id: ConversationId::new(),
            policy_decision: PolicyDecision::Allow {
                conditions: vec![body],
            },
            policy_module: "test".into(),
            receipt: None,
            signatures: Vec::new(),
        }
    }

    fn startup_grant() -> CapabilityGrant {
        CapabilityGrant::new(
            "genesis".to_string(),
            "regent".to_string(),
            GrantedCapability::ToolCall {
                tools: vec!["system_status".into()],
            },
            format!("{}{}", REGENT_STARTUP_RECEIPT_PREFIX, uuid::Uuid::now_v7()),
        )
    }

    #[test]
    fn a_startup_grant_is_recognised_by_its_receipt_prefix_not_its_parties() {
        assert!(startup_grant().is_regent_startup_grant());
        let operator_grant = CapabilityGrant::new(
            "genesis".to_string(),
            "regent".to_string(),
            GrantedCapability::ToolCall { tools: vec![] },
            "rcpt-delegate-cli".to_string(),
        );
        assert!(
            !operator_grant.is_regent_startup_grant(),
            "same grantor and grantee, issued by the operator: not a startup grant"
        );
    }

    #[test]
    fn boot_pid_is_read_from_the_boot_constraint() {
        let g = startup_grant().with_constraint(crate::Constraint::Custom {
            name: "boot".into(),
            value: serde_json::json!({ "pid": 58111 }),
        });
        assert_eq!(g.boot_pid(), Some(58111));
        assert_eq!(startup_grant().boot_pid(), None);
    }

    #[test]
    fn a_superseded_grant_is_not_live_and_the_replacement_is() {
        let old = startup_grant();
        let new = startup_grant();
        let claim = RevocationClaim::new(
            old.id.clone(),
            "genesis".to_string(),
            crate::AuthorityRef::genesis("revocation_authority"),
            crate::CascadePolicy::GrantOnly,
            crate::RevocationReason::Superseded {
                new_grant_id: new.id.clone(),
            },
        );
        let chain = vec![
            entry(
                "delegation:granted:regent",
                serde_json::to_string(&old).unwrap(),
            ),
            entry(
                "delegation:granted:regent",
                serde_json::to_string(&new).unwrap(),
            ),
            entry(
                "delegation:revoked:regent",
                serde_json::to_string(&claim).unwrap(),
            ),
        ];
        let table = reconstruct_grants(&chain);
        let by_id = |id: &str| table.iter().find(|s| s.grant.id == id).expect("in table");
        assert!(!by_id(&old.id).is_live());
        assert!(
            by_id(&old.id)
                .revoked_reason
                .as_deref()
                .unwrap_or("")
                .contains(&new.id),
            "the reason names the replacement"
        );
        assert!(by_id(&new.id).is_live());
    }
}
