//! CLI handlers for mesh networking subcommands.
//!
//! Implements: `zp mesh status`, `zp mesh peers`, `zp mesh link`,
//! `zp mesh challenge`, `zp mesh grant`, and `zp mesh save`.
//!
//! Addresses shown and accepted here are *identity hashes* (the peer
//! registry key). Packets are addressed to the Reticulum destination a
//! peer announced, which `zp mesh peers` shows in its own column.

use anyhow::{bail, Result};
use zp_mesh::transport::AgentTransport;
use zp_pipeline::Pipeline;

/// `zp mesh status` — print local identity, interface count, runtime stats,
/// and persistent store status.
pub async fn status(pipeline: &Pipeline) -> Result<()> {
    let bridge = match pipeline.mesh_bridge() {
        Some(b) => b,
        None => bail!("Mesh is not initialized. Use --mesh to enable."),
    };

    let node = bridge.node();
    let identity = node.identity();

    println!();
    println!("Mesh Node Status");
    println!("{}", "=".repeat(60));
    println!("Identity:        {}", identity.address());
    println!(
        "Destination:     {}  ({})",
        node.destination().hash.to_hex(),
        node.destination().full_name()
    );
    println!(
        "Public Key:      {}",
        hex::encode(identity.combined_public_key())
    );
    match node.announce_stamp().await {
        Some(stamp) => println!("Announce stamp:  value {:.2}", stamp.value),
        None => println!("Announce stamp:  none yet (announces go unstamped)"),
    }
    println!(
        "Interfaces:      {}",
        node.interfaces_snapshot().await.len()
    );

    // Peer count
    let peers = node.known_peers().await;
    println!("Known Peers:     {}", peers.len());

    let linked = peers.iter().filter(|p| p.has_link).count();
    println!("Active Links:    {}", linked);

    // Runtime stats
    if let Some(rt) = pipeline.mesh_runtime() {
        let stats = rt.stats().await;
        println!();
        println!("Runtime");
        println!("{}", "-".repeat(40));
        println!("Running:              {}", rt.is_running());
        println!("Packets received:     {}", stats.packets_received);
        println!("Envelopes dispatched: {}", stats.envelopes_dispatched);
        println!("Deserialize errors:   {}", stats.deserialize_errors);
        println!("Announces seen:       {}", stats.announces_seen);
        println!("Links established:    {}", stats.links_established);
        println!("Link errors:          {}", stats.link_errors);
        println!("Keepalives sent:      {}", stats.keepalives_sent);
        println!("Links gone stale:     {}", stats.links_stale);
        println!("Links timed out:      {}", stats.links_timed_out);
        println!(
            "Resources received:   {} ({} bytes)",
            stats.resources_received, stats.resource_bytes_received
        );
        println!("Resources sent:       {}", stats.resources_sent);
        println!("Decrypt errors:       {}", stats.decrypt_errors);
        println!("Packets skipped:      {}", stats.packets_skipped);
    } else {
        println!("Runtime:         not started");
    }

    // Store status
    if pipeline.mesh_store().is_some() {
        println!();
        println!("Store:           connected (SQLite)");
    } else {
        println!();
        println!("Store:           none");
    }

    println!();
    Ok(())
}

/// `zp mesh peers` — list known peers with address, link status, capabilities,
/// and reputation grade.
pub async fn peers(pipeline: &Pipeline) -> Result<()> {
    let bridge = match pipeline.mesh_bridge() {
        Some(b) => b,
        None => bail!("Mesh is not initialized. Use --mesh to enable."),
    };

    let node = bridge.node();
    let peers = node.known_peers().await;
    let reputations = node.all_peer_reputations().await;

    println!();
    if peers.is_empty() {
        println!("No known peers.");
        println!();
        return Ok(());
    }

    println!(
        "{:<34} {:<34} {:<5} {:<5} {:<10} {:<10} Agent",
        "Identity", "Destination", "Hops", "Link", "Grade", "Signals"
    );
    println!("{}", "-".repeat(110));

    for peer in &peers {
        // Look up pre-computed reputation score for this peer
        let dest_hash = hex_to_dest_hash(&peer.address);
        let (grade, signals) =
            if let Some(score) = dest_hash.as_ref().and_then(|h| reputations.get(h)) {
                (
                    format!("{}", score.grade),
                    format!("+{} -{}", score.positive_signals, score.negative_signals),
                )
            } else {
                ("Unknown".to_string(), "-".to_string())
            };

        let link_str = if peer.has_link { "yes" } else { "no" };
        let agent_name = peer
            .capabilities
            .as_ref()
            .map(|c| c.name.as_str())
            .unwrap_or("-");

        let dest_display = peer.destination.as_deref().unwrap_or("(not announced)");

        println!(
            "{:<34} {:<34} {:<5} {:<5} {:<10} {:<10} {}",
            peer.address, dest_display, peer.hops, link_str, grade, signals, agent_name
        );
    }

    println!();
    println!("{} peer(s) total", peers.len());
    println!();
    Ok(())
}

/// `zp mesh link <peer>` — bring up a Reticulum link to a peer's announced
/// destination (LINKREQUEST → LRPROOF → LRRTT, then LINKIDENTIFY), and wait
/// for it to become active.
pub async fn link(pipeline: &Pipeline, peer_address: &str, timeout_secs: u64) -> Result<()> {
    let bridge = match pipeline.mesh_bridge() {
        Some(b) => b,
        None => bail!("Mesh is not initialized. Use --mesh to enable."),
    };
    if pipeline.mesh_runtime().is_none() {
        bail!("The mesh runtime is not running; the handshake needs it to receive the proof.");
    }
    let node = bridge.node();
    let peer_hash = hex_to_dest_hash(peer_address)
        .ok_or_else(|| anyhow::anyhow!("Invalid peer address: {}", peer_address))?;

    let destination = match node.destination_for_peer(&peer_hash).await {
        Some(d) => d,
        None => bail!(
            "Peer {} has not announced a destination; wait for its announce (zp mesh peers).",
            peer_address
        ),
    };

    println!();
    println!(
        "Linking to {} at destination {}…",
        peer_address,
        destination.to_hex()
    );
    let link_id = node.initiate_link(destination).await?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    loop {
        match node.link_state(&link_id).await {
            Some(zp_mesh::link::LinkState::Active) => {
                let (sent, received, rtt_ms, _) =
                    node.link_counters(&link_id).await.unwrap_or_default();
                println!(
                    "Link {} active (rtt {:?} ms, sent {}, received {}).",
                    hex::encode(link_id),
                    rtt_ms,
                    sent,
                    received
                );
                println!();
                return Ok(());
            }
            Some(zp_mesh::link::LinkState::Closed) | None => bail!(
                "Link {} closed before it became active.",
                hex::encode(link_id)
            ),
            _ if std::time::Instant::now() > deadline => {
                bail!(
                    "No proof within {timeout_secs}s; link {} still pending.",
                    hex::encode(link_id)
                );
            }
            _ => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
        }
    }
}

/// `zp mesh challenge <peer>` — send an audit challenge to a peer.
pub async fn challenge(
    pipeline: &Pipeline,
    peer_address: &str,
    since_hash: Option<&str>,
) -> Result<()> {
    let bridge = match pipeline.mesh_bridge() {
        Some(b) => b,
        None => bail!("Mesh is not initialized. Use --mesh to enable."),
    };

    let peer_hash = hex_to_dest_hash(peer_address)
        .ok_or_else(|| anyhow::anyhow!("Invalid peer address: {}", peer_address))?;

    println!();
    println!("Challenging peer audit trail...");
    println!("Peer:  {}", peer_address);

    let result = if let Some(hash) = since_hash {
        println!("Since: {}", hash);
        bridge
            .challenge_peer_audit_since(&peer_hash, hash.to_string())
            .await
    } else {
        // Request the 100 most recent entries
        bridge.challenge_peer_audit(&peer_hash, 100).await
    };

    match result {
        Ok(challenge) => {
            println!();
            println!("Challenge sent successfully.");
            println!("Challenge ID: {}", challenge.id);
            println!("Waiting for response from the peer...");
            println!("(Responses are processed asynchronously by the runtime.)");
        }
        Err(e) => {
            println!();
            println!("Failed to send challenge: {}", e);
        }
    }

    println!();
    Ok(())
}

/// `zp mesh grant <peer>` — grant a capability to a peer via delegation.
pub async fn grant(
    pipeline: &Pipeline,
    peer_address: &str,
    capability_type: &str,
    scope: &str,
) -> Result<()> {
    let bridge = match pipeline.mesh_bridge() {
        Some(b) => b,
        None => bail!("Mesh is not initialized. Use --mesh to enable."),
    };

    let peer_hash = hex_to_dest_hash(peer_address)
        .ok_or_else(|| anyhow::anyhow!("Invalid peer address: {}", peer_address))?;

    let scope_vec: Vec<String> = scope.split(',').map(|s| s.trim().to_string()).collect();

    let capability = match capability_type {
        "read" => zp_core::GrantedCapability::Read { scope: scope_vec },
        "write" => zp_core::GrantedCapability::Write { scope: scope_vec },
        "execute" => zp_core::GrantedCapability::Execute {
            languages: scope_vec,
        },
        "api" => zp_core::GrantedCapability::ApiCall {
            endpoints: scope_vec,
        },
        "mesh-send" => zp_core::GrantedCapability::MeshSend {
            destinations: scope_vec,
        },
        "config" => zp_core::GrantedCapability::ConfigChange {
            settings: scope_vec,
        },
        _ => bail!(
            "Unknown capability type '{}'. Use: read, write, execute, api, mesh-send, or config.",
            capability_type
        ),
    };

    println!();
    println!("Granting Capability");
    println!("{}", "=".repeat(60));
    println!("From:       {}", bridge.address());
    println!("To:         {}", peer_address);
    println!("Capability: {:?}", &capability);

    let grant = zp_core::CapabilityGrant::new(
        bridge.address(),
        peer_address.to_string(),
        capability,
        uuid::Uuid::new_v4().to_string(),
    );
    println!("Grant ID:   {}", grant.id);

    match bridge.send_delegation_to(&peer_hash, &grant).await {
        Ok(()) => {
            println!();
            println!("Delegation sent successfully.");
        }
        Err(e) => {
            println!();
            println!("Failed to send delegation: {}", e);
        }
    }

    println!();
    Ok(())
}

/// `zp mesh save` — persist current mesh state to the SQLite store.
pub async fn save(pipeline: &Pipeline) -> Result<()> {
    if !pipeline.has_mesh() {
        bail!("Mesh is not initialized. Use --mesh to enable.");
    }

    println!();
    println!("Saving mesh state...");

    match pipeline.save_mesh_state().await {
        Ok(()) => {
            println!("Mesh state saved successfully.");
        }
        Err(e) => {
            println!("Failed to save mesh state: {}", e);
        }
    }

    println!();
    Ok(())
}

/// Parse a hex peer address into a 16-byte destination hash.
fn hex_to_dest_hash(hex_addr: &str) -> Option<[u8; 16]> {
    let bytes = hex::decode(hex_addr).ok()?;
    if bytes.len() >= 16 {
        let mut hash = [0u8; 16];
        hash.copy_from_slice(&bytes[..16]);
        Some(hash)
    } else {
        None
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hex_to_dest_hash_valid() {
        let hex = "0102030405060708090a0b0c0d0e0f10";
        let hash = hex_to_dest_hash(hex).unwrap();
        assert_eq!(
            hash,
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
        );
    }

    #[test]
    fn test_hex_to_dest_hash_too_short() {
        let hex = "0102030405";
        assert!(hex_to_dest_hash(hex).is_none());
    }

    #[test]
    fn test_hex_to_dest_hash_invalid_hex() {
        let hex = "not-a-hex-string";
        assert!(hex_to_dest_hash(hex).is_none());
    }

    #[test]
    fn test_hex_to_dest_hash_longer_than_16() {
        let hex = "0102030405060708090a0b0c0d0e0f101112131415";
        let hash = hex_to_dest_hash(hex).unwrap();
        assert_eq!(
            hash,
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
        );
    }
}
