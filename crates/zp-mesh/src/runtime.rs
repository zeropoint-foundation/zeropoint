//! Mesh runtime — the event loop that drives live packet dispatch.
//!
//! The `MeshRuntime` provides a background task that continuously polls all
//! attached interfaces for inbound packets, deserializes them into
//! `MeshEnvelope`s, and dispatches to the appropriate handler on `MeshNode`.
//!
//! ## Design
//!
//! ```text
//! ┌──────────────────────────────────────────────────────┐
//! │  MeshRuntime                                          │
//! │                                                       │
//! │  loop {                                               │
//! │    for iface in node.interfaces() {                   │
//! │      if let Some(packet) = iface.recv() {             │
//! │        let envelope = MeshEnvelope::from_msgpack(..); │
//! │        match envelope.envelope_type {                 │
//! │          Receipt          → handle receipt            │
//! │          Delegation       → handle delegation         │
//! │          PolicyAdvert..   → handle policy sync        │
//! │          AuditChallenge   → handle audit              │
//! │          ReputationSum..  → handle reputation         │
//! │          ...                                          │
//! │        }                                              │
//! │      }                                                │
//! │    }                                                  │
//! │    yield / sleep                                      │
//! │  }                                                    │
//! └──────────────────────────────────────────────────────┘
//! ```
//!
//! ## Shutdown
//!
//! Graceful shutdown is signaled via a `tokio::sync::watch` channel.
//! Call `runtime.shutdown()` to stop the event loop, or drop the runtime.
//!
//! ## Callbacks
//!
//! The runtime dispatches most envelope types internally via `MeshNode` methods.
//! For envelope types that require pipeline-level processing (e.g., inbound
//! receipts that need reputation gating), the runtime sends them through an
//! `mpsc` channel that the pipeline can consume.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::destination::DestinationType;
use crate::envelope::{EnvelopeType, MeshEnvelope};
use crate::packet::{PacketContext, PacketType};
use crate::transport::{LinkPacketOutcome, MeshNode, SignedAnnounce};

/// An inbound envelope that the runtime dispatched but the consumer
/// may want to process further (e.g., inbound receipts for the pipeline).
#[derive(Debug, Clone)]
pub struct InboundEnvelope {
    /// The deserialized envelope.
    pub envelope: MeshEnvelope,
    /// The sender's destination hash (derived from envelope.sender).
    pub sender_hash: [u8; 16],
    /// Which interface received this packet.
    pub interface_name: String,
}

/// Statistics from the runtime event loop.
#[derive(Debug, Clone, Default)]
pub struct RuntimeStats {
    /// Total packets received across all interfaces.
    pub packets_received: u64,
    /// Total envelopes successfully deserialized.
    pub envelopes_dispatched: u64,
    /// Packets that failed to deserialize.
    pub deserialize_errors: u64,
    /// Announce packets seen (not envelope-dispatched).
    pub announces_seen: u64,
    /// Peers successfully discovered and registered.
    pub peers_discovered: u64,
    /// Packets skipped (not addressed to us, or a type we do not handle).
    pub packets_skipped: u64,
    /// Data packets addressed to us that did not decrypt.
    pub decrypt_errors: u64,
    /// Links established (either side).
    pub links_established: u64,
    /// Link-layer errors (bad requests, proofs, or link packets).
    pub link_errors: u64,
    /// Keepalives (`0xFF`) sent by the watchdog on idle initiator links.
    pub keepalives_sent: u64,
    /// Links marked stale by the watchdog (no inbound for `stale_time`).
    pub links_stale: u64,
    /// Links the watchdog closed: establishment or stale-grace timeouts.
    pub links_timed_out: u64,
    /// Resources received in full and verified.
    pub resources_received: u64,
    /// Payload bytes delivered by received resources.
    pub resource_bytes_received: u64,
    /// Resources we sent that the peer proved.
    pub resources_sent: u64,
}

/// Configuration for the mesh runtime.
#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    /// How long to sleep between poll cycles when no packets are available.
    /// Lower values = lower latency but higher CPU usage.
    pub poll_interval: Duration,
    /// Maximum number of packets to process per poll cycle.
    /// Prevents a flood of packets from starving other tasks.
    pub max_packets_per_cycle: usize,
    /// Channel capacity for inbound envelopes sent to the consumer.
    pub inbound_channel_capacity: usize,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_millis(50),
            max_packets_per_cycle: 100,
            inbound_channel_capacity: 256,
        }
    }
}

/// The mesh runtime — drives the MeshNode event loop.
///
/// Polls interfaces for inbound packets, dispatches envelope types
/// to the appropriate MeshNode handlers, and forwards certain
/// envelopes (e.g., inbound receipts) to a consumer channel.
pub struct MeshRuntime {
    /// Handle to the background task.
    task: Option<JoinHandle<()>>,
    /// Shutdown signal sender.
    shutdown_tx: watch::Sender<bool>,
    /// Receiver for inbound envelopes that need pipeline processing.
    inbound_rx: Option<mpsc::Receiver<InboundEnvelope>>,
    /// Runtime stats (shared with the background task).
    stats: Arc<tokio::sync::RwLock<RuntimeStats>>,
    // Note: the per-peer replay-nonce cache (Seam 8 — runtime path)
    // lives entirely inside the spawned task. The task gets the only
    // `Arc<RwLock<...>>` it needs at start time; nothing on the
    // outside ever reads it. Storing it on the struct as well would
    // be duplication for no observability gain (and Rust would warn
    // it dead). If a future surface needs cache-shape introspection,
    // expose a `cache_size()` method that returns a bare `usize`
    // rather than re-exposing the inner type.
}

impl MeshRuntime {
    /// Start the runtime event loop for the given mesh node.
    ///
    /// Returns a `MeshRuntime` that owns the background task and
    /// provides a channel for consuming inbound envelopes.
    pub fn start(node: Arc<MeshNode>, config: RuntimeConfig) -> Self {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (inbound_tx, inbound_rx) = mpsc::channel(config.inbound_channel_capacity);
        let stats = Arc::new(tokio::sync::RwLock::new(RuntimeStats::default()));
        // Per-peer replay-nonce cache for Seam 8 (runtime path). Owned
        // entirely by the spawned task — see the comment on the
        // struct definition for why we don't retain a copy here.
        let task_nonces = Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new()));

        let task_stats = stats.clone();
        let task = tokio::spawn(async move {
            run_event_loop(
                node,
                config,
                shutdown_rx,
                inbound_tx,
                task_stats,
                task_nonces,
            )
            .await;
        });

        info!("Mesh runtime started");

        Self {
            task: Some(task),
            shutdown_tx,
            inbound_rx: Some(inbound_rx),
            stats,
        }
    }

    /// Start with default configuration.
    pub fn start_default(node: Arc<MeshNode>) -> Self {
        Self::start(node, RuntimeConfig::default())
    }

    /// Take the inbound envelope receiver.
    ///
    /// The caller (typically the pipeline) uses this to receive envelopes
    /// that need further processing (receipts, guard requests, etc.).
    /// Can only be called once — subsequent calls return None.
    pub fn take_inbound_rx(&mut self) -> Option<mpsc::Receiver<InboundEnvelope>> {
        self.inbound_rx.take()
    }

    /// Signal the runtime to shut down gracefully.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        info!("Mesh runtime shutdown signaled");
    }

    /// Get a snapshot of the runtime statistics.
    pub async fn stats(&self) -> RuntimeStats {
        self.stats.read().await.clone()
    }

    /// Check if the runtime task is still running.
    pub fn is_running(&self) -> bool {
        self.task
            .as_ref()
            .map(|t| !t.is_finished())
            .unwrap_or(false)
    }

    /// Wait for the runtime task to complete (after shutdown).
    pub async fn join(mut self) {
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for MeshRuntime {
    fn drop(&mut self) {
        // Signal shutdown on drop
        let _ = self.shutdown_tx.send(true);
    }
}

/// The main event loop — runs in a background task.
async fn run_event_loop(
    node: Arc<MeshNode>,
    config: RuntimeConfig,
    mut shutdown_rx: watch::Receiver<bool>,
    inbound_tx: mpsc::Sender<InboundEnvelope>,
    stats: Arc<tokio::sync::RwLock<RuntimeStats>>,
    recent_nonces: Arc<crate::transport::NonceCache<[u8; 16]>>,
) {
    info!("Mesh runtime event loop running");

    loop {
        // Check for shutdown
        if *shutdown_rx.borrow() {
            info!("Mesh runtime shutting down");
            break;
        }

        let mut had_packets = false;
        let mut cycle_count = 0;

        // Link watchdog: keepalives, stale marking, timeouts. Cheap when
        // nothing is due (a time comparison per link).
        let wd = node.link_watchdog().await;
        if wd != crate::transport::LinkWatchdogReport::default() {
            let mut s = stats.write().await;
            s.keepalives_sent += wd.keepalives_sent;
            s.links_stale += wd.went_stale;
            s.links_timed_out += wd.timed_out;
        }

        // Poll all interfaces
        let interfaces = node.interfaces_snapshot().await;
        for iface in &interfaces {
            if !iface.is_online() || !iface.config().enabled {
                continue;
            }

            // Drain packets from this interface up to the per-cycle limit
            loop {
                if cycle_count >= config.max_packets_per_cycle {
                    break;
                }

                match iface.recv().await {
                    Ok(Some(mut packet)) => {
                        had_packets = true;
                        cycle_count += 1;
                        {
                            let mut s = stats.write().await;
                            s.packets_received += 1;
                        }
                        // `RNS.Transport.inbound`: every received packet
                        // has travelled one more hop; at PATHFINDER_M it
                        // is dropped.
                        packet.header.hops = packet.header.hops.saturating_add(1);
                        if packet.header.hops >= crate::packet::MAX_HOPS {
                            stats.write().await.packets_skipped += 1;
                            continue;
                        }

                        let iface_name = iface.config().name.clone();

                        // Handle announce packets specially
                        if packet.header.packet_type == PacketType::Announce {
                            {
                                let mut s = stats.write().await;
                                s.announces_seen += 1;
                            }
                            handle_announce_packet(
                                &node,
                                &packet,
                                &iface_name,
                                &stats,
                                &recent_nonces,
                            )
                            .await;
                            continue;
                        }

                        // A HEADER_2 packet names the transport node that
                        // should carry it. We are not a transport node: if
                        // it is not addressed to us as the next hop it is
                        // someone else's to forward (`Transport.inbound`).
                        if let Some(tid) = packet.transport_id {
                            if tid.0 != node.identity().identity_hash() {
                                stats.write().await.packets_skipped += 1;
                                continue;
                            }
                        }

                        // Link establishment packets (Reticulum link handshake).
                        if packet.header.packet_type == PacketType::LinkRequest {
                            match node.handle_link_request(&packet).await {
                                Ok(()) => {}
                                Err(e) => {
                                    debug!(error = %e, "Link request refused");
                                    stats.write().await.link_errors += 1;
                                }
                            }
                            continue;
                        }
                        if packet.header.packet_type == PacketType::Proof {
                            if packet.context == PacketContext::ResourceProof
                                && packet.header.destination_type == DestinationType::Link
                            {
                                match node.handle_link_packet(&packet).await {
                                    Ok(LinkPacketOutcome::ResourceSent(_)) => {
                                        stats.write().await.resources_sent += 1
                                    }
                                    Ok(_) => {}
                                    Err(e) => {
                                        debug!(error = %e, "Resource proof rejected");
                                        stats.write().await.link_errors += 1;
                                    }
                                }
                            } else if packet.context == PacketContext::LrProof {
                                match node.handle_link_proof(&packet).await {
                                    Ok(()) => stats.write().await.links_established += 1,
                                    Err(e) => {
                                        debug!(error = %e, "Link proof rejected");
                                        stats.write().await.link_errors += 1;
                                    }
                                }
                            } else {
                                stats.write().await.packets_skipped += 1;
                            }
                            continue;
                        }

                        // Data: either over a link (link-encrypted) or to
                        // our destination (identity-encrypted). Anything
                        // else is not for us.
                        let plaintext = if packet.header.destination_type == DestinationType::Link {
                            match node.handle_link_packet(&packet).await {
                                Ok(LinkPacketOutcome::Data(pt)) => pt,
                                Ok(LinkPacketOutcome::Resource(pt)) => {
                                    let mut s = stats.write().await;
                                    s.resources_received += 1;
                                    s.resource_bytes_received += pt.len() as u64;
                                    drop(s);
                                    pt
                                }
                                Ok(LinkPacketOutcome::ResourceSent(_)) => {
                                    stats.write().await.resources_sent += 1;
                                    continue;
                                }
                                Ok(LinkPacketOutcome::Established) => {
                                    stats.write().await.links_established += 1;
                                    continue;
                                }
                                Ok(LinkPacketOutcome::Handled) => continue,
                                Err(e) => {
                                    debug!(error = %e, "Link packet rejected");
                                    stats.write().await.link_errors += 1;
                                    continue;
                                }
                            }
                        } else if packet.destination == node.destination().hash {
                            match node.identity().decrypt(&packet.data) {
                                Ok(pt) => pt,
                                Err(e) => {
                                    debug!(error = %e, interface = %iface_name, "Data packet to us did not decrypt");
                                    stats.write().await.decrypt_errors += 1;
                                    continue;
                                }
                            }
                        } else {
                            stats.write().await.packets_skipped += 1;
                            continue;
                        };

                        // Attempt to deserialize as a MeshEnvelope
                        match MeshEnvelope::from_msgpack(&plaintext) {
                            Ok(envelope) => {
                                let sender_hash = sender_hash_from_address(&envelope.sender);

                                debug!(
                                    envelope_type = ?envelope.envelope_type,
                                    sender = %envelope.sender,
                                    seq = envelope.seq,
                                    interface = %iface_name,
                                    "Dispatching inbound envelope"
                                );

                                dispatch_envelope(
                                    &node,
                                    &envelope,
                                    &sender_hash,
                                    &iface_name,
                                    &inbound_tx,
                                    &stats,
                                )
                                .await;
                            }
                            Err(e) => {
                                debug!(
                                    error = %e,
                                    interface = %iface_name,
                                    data_len = plaintext.len(),
                                    "Failed to deserialize packet as MeshEnvelope"
                                );
                                let mut s = stats.write().await;
                                s.deserialize_errors += 1;
                            }
                        }
                    }
                    Ok(None) => {
                        // No more packets on this interface
                        break;
                    }
                    Err(e) => {
                        warn!(
                            error = %e,
                            interface = %iface.config().name,
                            "Error receiving packet from interface"
                        );
                        break;
                    }
                }
            }
        }

        // If no packets were available, sleep before the next poll cycle.
        // If packets were processed, immediately loop again to check for more.
        if !had_packets {
            tokio::select! {
                _ = tokio::time::sleep(config.poll_interval) => {}
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        info!("Mesh runtime shutting down (during sleep)");
                        break;
                    }
                }
            }
        }
    }

    info!("Mesh runtime event loop stopped");
}

/// Handle an inbound announce packet.
///
/// The packet is a Reticulum announce ([`crate::announce::Announce`]):
/// `public_key ‖ name_hash ‖ random_hash ‖ [ratchet] ‖ signature ‖ app_data`,
/// signature-verified and destination-checked by `Announce::parse`. For a
/// ZeroPoint peer, `app_data` is the canonical-bytes `SignedAnnounce`
/// envelope (Seam 8 — replay protection lives there). Announces from
/// other Reticulum destinations (no envelope) still register the
/// destination → identity mapping so they can be addressed and linked to.
async fn handle_announce_packet(
    node: &Arc<MeshNode>,
    packet: &crate::packet::Packet,
    iface_name: &str,
    stats: &Arc<tokio::sync::RwLock<RuntimeStats>>,
    recent_nonces: &Arc<crate::transport::NonceCache<[u8; 16]>>,
) {
    let announce = match crate::announce::Announce::parse(packet) {
        Ok(a) => a,
        Err(e) => {
            debug!(error = %e, "Announce rejected");
            return;
        }
    };

    let peer_identity = match announce.peer_identity() {
        Ok(pi) => pi,
        Err(e) => {
            warn!(error = %e, "Failed to create PeerIdentity from announce");
            return;
        }
    };
    let dest_hash = peer_identity.destination_hash;

    node.register_destination(
        announce.destination,
        announce.identity_hash,
        announce.name_hash,
    )
    .await;
    // Path table: the next hop is the transport node that re-emitted this
    // announce (its `transport_id`), or the destination itself when heard
    // directly. Hops were incremented on receipt, so a direct announce is 1.
    let next_hop = announce
        .transport_id
        .map(|t| t.0)
        .unwrap_or(announce.destination.0);
    node.register_path(
        announce.destination,
        next_hop,
        packet.header.hops,
        iface_name,
        announce.announced_unix_time(),
    )
    .await;

    // A ZeroPoint peer carries its envelope as app_data. Anything else is
    // a plain Reticulum destination: known, addressable, uncapabilitied.
    let envelope: Option<SignedAnnounce> = if announce.app_data.is_empty() {
        None
    } else {
        match serde_json::from_slice(&announce.app_data) {
            Ok(env) => Some(env),
            Err(e) => {
                debug!(
                    error = %e,
                    destination = %announce.destination,
                    "Announce app_data is not a SignedAnnounce; registering as a plain Reticulum destination"
                );
                None
            }
        }
    };

    let Some(envelope) = envelope else {
        node.register_peer(peer_identity, None).await;
        let mut s = stats.write().await;
        s.peers_discovered += 1;
        return;
    };

    // Replay-protection check (Seam 8 — runtime-path closure).
    if let Err(e) =
        crate::transport::check_and_record_announce_freshness(recent_nonces, dest_hash, &envelope)
            .await
    {
        debug!(
            peer_address = %hex::encode(dest_hash),
            error = %e,
            "Announce replay check failed, skipping"
        );
        return;
    }

    let capabilities = envelope.capabilities;
    node.register_peer(peer_identity, Some(capabilities.clone()))
        .await;

    debug!(
        peer_address = %hex::encode(dest_hash),
        destination = %announce.destination,
        agent_name = %capabilities.name,
        hops = announce.hops,
        stamped = announce.ext.is_some(),
        "Peer discovered and registered from announce"
    );

    {
        let mut s = stats.write().await;
        s.peers_discovered += 1;
    }
}

/// Dispatch a single envelope to the appropriate handler.
async fn dispatch_envelope(
    node: &Arc<MeshNode>,
    envelope: &MeshEnvelope,
    sender_hash: &[u8; 16],
    interface_name: &str,
    inbound_tx: &mpsc::Sender<InboundEnvelope>,
    stats: &Arc<tokio::sync::RwLock<RuntimeStats>>,
) {
    let result = match envelope.envelope_type {
        // --- Receipts: forward to pipeline via channel ---
        EnvelopeType::Receipt | EnvelopeType::ReceiptChain => {
            forward_to_pipeline(envelope, sender_hash, interface_name, inbound_tx).await;
            Ok(())
        }

        // --- Delegations: handle + forward to pipeline ---
        EnvelopeType::Delegation => match node.handle_delegation_envelope(envelope).await {
            Ok(_grant) => {
                forward_to_pipeline(envelope, sender_hash, interface_name, inbound_tx).await;
                Ok(())
            }
            Err(e) => Err(e),
        },

        // --- Guard requests/responses: forward to pipeline ---
        EnvelopeType::GuardRequest | EnvelopeType::GuardResponse => {
            forward_to_pipeline(envelope, sender_hash, interface_name, inbound_tx).await;
            Ok(())
        }

        // --- Agent announce: log and forward to pipeline ---
        EnvelopeType::AgentAnnounce => {
            forward_to_pipeline(envelope, sender_hash, interface_name, inbound_tx).await;
            Ok(())
        }

        // --- Policy sync: handled internally by MeshNode ---
        EnvelopeType::PolicyAdvertisement
        | EnvelopeType::PolicyPullRequest
        | EnvelopeType::PolicyPullResponse
        | EnvelopeType::PolicyProposal
        | EnvelopeType::PolicyVote
        | EnvelopeType::PolicyAgreement
        | EnvelopeType::PolicyChunk => node.handle_policy_envelope(envelope, sender_hash).await,

        // --- Audit: handled internally by MeshNode ---
        EnvelopeType::AuditChallenge
        | EnvelopeType::AuditResponse
        | EnvelopeType::AuditAttestation => node.handle_audit_envelope(envelope, sender_hash).await,

        // --- Reputation: handled internally by MeshNode ---
        EnvelopeType::ReputationSummary => {
            node.handle_reputation_envelope(envelope, sender_hash).await
        }
    };

    match result {
        Ok(()) => {
            let mut s = stats.write().await;
            s.envelopes_dispatched += 1;
        }
        Err(e) => {
            warn!(
                envelope_type = ?envelope.envelope_type,
                sender = %envelope.sender,
                error = %e,
                "Failed to dispatch envelope"
            );
        }
    }
}

/// Forward an envelope to the pipeline consumer via the mpsc channel.
async fn forward_to_pipeline(
    envelope: &MeshEnvelope,
    sender_hash: &[u8; 16],
    interface_name: &str,
    inbound_tx: &mpsc::Sender<InboundEnvelope>,
) {
    let inbound = InboundEnvelope {
        envelope: envelope.clone(),
        sender_hash: *sender_hash,
        interface_name: interface_name.to_string(),
    };

    if let Err(e) = inbound_tx.try_send(inbound) {
        warn!(
            error = %e,
            envelope_type = ?envelope.envelope_type,
            "Inbound envelope channel full or closed, dropping envelope"
        );
    }
}

/// Derive a 16-byte destination hash from a hex address string.
///
/// If the address is a valid 32-char hex string, decode it.
/// Otherwise, hash it and take the first 16 bytes.
pub fn sender_hash_from_address(address: &str) -> [u8; 16] {
    if address.len() == 32 {
        if let Ok(bytes) = hex::decode(address) {
            if bytes.len() == 16 {
                let mut hash = [0u8; 16];
                hash.copy_from_slice(&bytes);
                return hash;
            }
        }
    }
    // Fallback: hash the address string
    let full_hash = blake3::hash(address.as_bytes());
    let mut hash = [0u8; 16];
    hash.copy_from_slice(&full_hash.as_bytes()[..16]);
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::destination::DestinationHash;
    use crate::envelope::CompactReceipt;
    use crate::identity::MeshIdentity;
    use crate::interface::Interface as _;
    use crate::interface::LoopbackInterface;
    use crate::packet::{Packet, PacketContext, PacketType};
    use crate::transport::{AgentCapabilities, AgentTransport};
    use std::sync::Arc;

    /// Helper: create a MeshNode with a loopback interface and return both.
    async fn setup_node_with_loopback() -> (Arc<MeshNode>, Arc<LoopbackInterface>) {
        let id = MeshIdentity::generate();
        let node = Arc::new(MeshNode::new(id));
        let lo = Arc::new(LoopbackInterface::new());
        node.attach_interface(lo.clone()).await;
        (node, lo)
    }

    /// Helper: a DATA packet to `node`'s destination, identity-encrypted,
    /// as a Reticulum peer would send it.
    fn packet_to(node: &MeshNode, plaintext: &[u8], context: PacketContext) -> Packet {
        let me = crate::identity::PeerIdentity::from_combined_key(
            &node.identity().combined_public_key(),
            0,
        )
        .unwrap();
        let ct = me.encrypt(plaintext).unwrap();
        Packet::data(node.destination().hash, ct, context).unwrap()
    }

    /// Helper: a receipt envelope's msgpack bytes, as a peer would send them.
    /// `rationale_len` pads the policy rationale so a test can choose which
    /// side of ENCRYPTED_MDU the envelope lands on.
    fn receipt_envelope_bytes(sender_id: &MeshIdentity, seq: u64, rationale_len: usize) -> Vec<u8> {
        let receipt = zp_receipt::Receipt::execution("test-peer")
            .status(zp_receipt::Status::Success)
            .trust_grade(zp_receipt::TrustGrade::C)
            .policy_full(zp_receipt::PolicyDecision {
                decision: zp_receipt::Decision::Allow,
                policy_id: Some("zp-guard-v2".into()),
                trust_tier: None,
                rationale: Some("r".repeat(rationale_len)),
            })
            .finalize();
        let compact = CompactReceipt::from_receipt(&receipt);
        let envelope = MeshEnvelope::receipt(sender_id, &compact, seq).unwrap();
        envelope.to_msgpack().unwrap()
    }

    /// Two nodes on the two ends of one wire, both runtimes running.
    /// Returns (a, b, a_runtime, b_runtime).
    async fn two_nodes() -> (Arc<MeshNode>, Arc<MeshNode>, MeshRuntime, MeshRuntime) {
        let (wa, wb) = crate::interface::PairInterface::pair();
        let a = Arc::new(MeshNode::new(MeshIdentity::generate()));
        let b = Arc::new(MeshNode::new(MeshIdentity::generate()));
        a.attach_interface(wa).await;
        b.attach_interface(wb).await;
        let cfg = RuntimeConfig {
            poll_interval: Duration::from_millis(5),
            ..Default::default()
        };
        let ra = MeshRuntime::start(a.clone(), cfg.clone());
        let rb = MeshRuntime::start(b.clone(), cfg);
        (a, b, ra, rb)
    }

    /// Announce `a` to `b`, then bring up a link a → b. Returns the link id.
    async fn announce_and_link(a: &Arc<MeshNode>, b: &Arc<MeshNode>) -> [u8; 16] {
        a.announce(&make_test_capabilities()).await.unwrap();
        b.announce(&make_test_capabilities()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            b.peer_by_address(&a.identity().address()).await.is_some(),
            "b learned a"
        );
        assert!(
            a.peer_by_address(&b.identity().address()).await.is_some(),
            "a learned b"
        );

        let link_id = a.initiate_link(b.destination().hash).await.unwrap();
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            if a.link_state(&link_id).await == Some(crate::link::LinkState::Active)
                && b.link_state(&link_id).await == Some(crate::link::LinkState::Active)
            {
                return link_id;
            }
        }
        panic!(
            "link did not establish: a={:?} b={:?}",
            a.link_state(&link_id).await,
            b.link_state(&link_id).await
        );
    }

    #[tokio::test]
    async fn test_runtime_starts_and_stops() {
        let (node, _lo) = setup_node_with_loopback().await;

        let runtime = MeshRuntime::start_default(node);
        assert!(runtime.is_running());

        runtime.shutdown();
        // Give it a moment to stop
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!runtime.is_running());
    }

    #[tokio::test]
    async fn test_runtime_dispatches_receipt() {
        // A plain receipt envelope now fits ENCRYPTED_MDU (dense wire form,
        // 2026-11). This test is about dispatch *over a link*, so the
        // rationale is padded until the envelope exceeds ENCRYPTED_MDU
        // (383) while staying within LINK_MDU (431).
        let (a, b, ra, mut rb) = two_nodes().await;
        let mut inbound_rx = rb.take_inbound_rx().unwrap();
        let link_id = announce_and_link(&a, &b).await;

        let bytes = receipt_envelope_bytes(a.identity(), 1, 230);
        assert!(
            bytes.len() > crate::packet::ENCRYPTED_MDU,
            "the fixture needs a link"
        );
        assert!(
            bytes.len() <= crate::packet::LINK_MDU,
            "the fixture must fit a link packet"
        );
        a.send_to_peer(
            &b.identity().identity_hash(),
            &bytes,
            PacketContext::Receipt,
        )
        .await
        .unwrap();

        let inbound = tokio::time::timeout(Duration::from_secs(2), inbound_rx.recv())
            .await
            .expect("timeout waiting for inbound envelope")
            .expect("channel closed");

        assert_eq!(inbound.envelope.envelope_type, EnvelopeType::Receipt);
        assert_eq!(inbound.interface_name, "pair-b");
        assert_eq!(inbound.sender_hash, a.identity().identity_hash());
        assert_eq!(
            a.active_link_to(&b.identity().identity_hash()).await,
            Some(link_id)
        );

        let stats = rb.stats().await;
        assert_eq!(stats.links_established, 1);
        assert_eq!(stats.envelopes_dispatched, 1);
        assert_eq!(stats.decrypt_errors, 0);

        ra.shutdown();
        rb.shutdown();
    }

    #[tokio::test]
    async fn link_survives_idle_on_keepalives_and_dies_when_the_peer_vanishes() {
        let (a, b, ra, rb) = two_nodes().await;
        let link_id = announce_and_link(&a, &b).await;
        let ka = Duration::from_millis(100);
        let grace = Duration::from_millis(50);
        assert!(a.override_link_timing(&link_id, ka, grace).await);
        assert!(b.override_link_timing(&link_id, ka, grace).await);

        // Idle for several keepalive intervals: the initiator pings, the
        // responder answers, both sides stay active.
        tokio::time::sleep(ka * 5).await;
        assert_eq!(
            a.link_state(&link_id).await,
            Some(crate::link::LinkState::Active)
        );
        assert_eq!(
            b.link_state(&link_id).await,
            Some(crate::link::LinkState::Active)
        );
        let sa = ra.stats().await;
        assert!(
            sa.keepalives_sent >= 2,
            "initiator sent {} keepalives",
            sa.keepalives_sent
        );
        assert_eq!(sa.links_stale, 0);
        assert_eq!(
            rb.stats().await.keepalives_sent,
            0,
            "a responder never originates keepalives"
        );

        // The peer vanishes without a LINKCLOSE: no replies, so the
        // initiator goes stale after 2 × keepalive and closes after the
        // grace, sending a LINKCLOSE the peer (now gone) would have honoured.
        assert!(b.drop_link_silently(&link_id).await);
        let deadline = tokio::time::Instant::now() + ka * 2 + grace + Duration::from_secs(2);
        while a.link_state(&link_id).await.is_some() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "initiator never timed out"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let sa = ra.stats().await;
        assert_eq!(sa.links_stale, 1);
        assert_eq!(sa.links_timed_out, 1);
        assert_eq!(a.active_link_to(&b.identity().identity_hash()).await, None);

        ra.shutdown();
        rb.shutdown();
    }

    // ── Path table and HEADER_2 origination (§6e) ──────────────────────

    /// A node whose only interface is one end of a pair; the other end is
    /// returned raw so a test can inject packets and read what comes out.
    async fn node_on_a_wire() -> (
        Arc<MeshNode>,
        MeshRuntime,
        Arc<crate::interface::PairInterface>,
    ) {
        let (wa, wb) = crate::interface::PairInterface::pair();
        let a = Arc::new(MeshNode::new(MeshIdentity::generate()));
        a.attach_interface(wa).await;
        let cfg = RuntimeConfig {
            poll_interval: Duration::from_millis(5),
            ..Default::default()
        };
        let ra = MeshRuntime::start(a.clone(), cfg);
        (a, ra, wb)
    }

    /// `far`'s announce as a transport node `relay` would re-emit it:
    /// HEADER_2, transport id = relay, one hop already on it.
    fn relayed_announce(far: &MeshIdentity, relay: [u8; 16]) -> Packet {
        let dest = crate::destination::Destination::agent(&far.combined_public_key());
        let mut pkt = crate::announce::Announce::packet(far, &dest, b"", None).unwrap();
        pkt.header.header_type_2 = true;
        pkt.header.propagation = crate::packet::PropagationType::Transport;
        pkt.header.hops = 1;
        pkt.transport_id = Some(DestinationHash(relay));
        Packet::from_bytes(&pkt.to_bytes()).unwrap()
    }

    #[tokio::test]
    async fn a_direct_announce_teaches_a_one_hop_path_and_data_goes_header_1() {
        let (a, ra, wire) = node_on_a_wire().await;
        let far = MeshIdentity::generate();
        let dest = crate::destination::Destination::agent(&far.combined_public_key());
        let announce = crate::announce::Announce::packet(&far, &dest, b"", None).unwrap();
        wire.send(&announce).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let path = a.path_to(&dest.hash).await.expect("path learned");
        assert_eq!(path.hops, 1);
        assert_eq!(
            path.next_hop, dest.hash.0,
            "heard directly: next hop is the destination"
        );
        assert_eq!(path.interface, "pair-a");

        a.send_to_peer(&far.identity_hash(), b"hi", PacketContext::None)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let out = wire.recv().await.unwrap().expect("packet on the wire");
        assert!(!out.header.header_type_2);
        assert_eq!(out.destination, dest.hash);
        ra.shutdown();
    }

    #[tokio::test]
    async fn a_relayed_announce_teaches_a_two_hop_path_and_data_goes_header_2_via_the_relay() {
        let (a, ra, wire) = node_on_a_wire().await;
        let far = MeshIdentity::generate();
        let relay = [0xABu8; 16];
        let dest = crate::destination::Destination::agent(&far.combined_public_key());
        wire.send(&relayed_announce(&far, relay)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let path = a
            .path_to(&dest.hash)
            .await
            .expect("path learned through the relay");
        assert_eq!(path.hops, 2, "one hop on arrival, incremented on receipt");
        assert_eq!(path.next_hop, relay);

        a.send_to_peer(&far.identity_hash(), b"hi", PacketContext::None)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let out = wire.recv().await.unwrap().expect("packet on the wire");
        assert!(out.header.header_type_2, "inserted into transport");
        assert_eq!(
            out.header.propagation,
            crate::packet::PropagationType::Transport
        );
        assert_eq!(out.transport_id, Some(DestinationHash(relay)));
        assert_eq!(
            out.destination, dest.hash,
            "destination unchanged behind the next hop"
        );
        assert_eq!(out.header.hops, 0);
        // And it still decrypts at the far end.
        assert_eq!(far.decrypt(&out.data).unwrap(), b"hi");

        // A link request takes the same route.
        let link_id = a.initiate_link(dest.hash).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let lr = wire
            .recv()
            .await
            .unwrap()
            .expect("link request on the wire");
        assert_eq!(lr.header.packet_type, PacketType::LinkRequest);
        assert!(lr.header.header_type_2);
        assert_eq!(lr.transport_id, Some(DestinationHash(relay)));
        assert_eq!(
            crate::link::link_id_from_request_packet(&lr),
            link_id,
            "link id ignores the transport header"
        );
        ra.shutdown();
    }

    #[tokio::test]
    async fn path_replacement_follows_the_reference_rules() {
        let a = MeshNode::new(MeshIdentity::generate());
        let d = DestinationHash([1u8; 16]);
        assert!(a.register_path(d, [2; 16], 3, "x", 100).await);
        // Same hops, older announce: no.
        assert!(!a.register_path(d, [3; 16], 3, "x", 90).await);
        // Same hops, newer: yes.
        assert!(a.register_path(d, [3; 16], 3, "x", 110).await);
        // More hops, newer: no — a longer route does not displace a shorter one.
        assert!(!a.register_path(d, [4; 16], 4, "x", 120).await);
        // Fewer hops, newer: yes.
        assert!(a.register_path(d, [5; 16], 2, "y", 130).await);
        let p = a.path_to(&d).await.unwrap();
        assert_eq!(
            (p.next_hop, p.hops, p.interface.as_str()),
            ([5; 16], 2, "y")
        );
        assert_eq!(a.hops_to(&d).await, Some(2));
        assert_eq!(a.hops_to(&DestinationHash([9; 16])).await, None);
    }

    #[tokio::test]
    async fn a_header_2_packet_for_another_transport_node_is_not_ours() {
        let (a, ra, wire) = node_on_a_wire().await;
        let me = crate::identity::PeerIdentity::from_combined_key(
            &a.identity().combined_public_key(),
            0,
        )
        .unwrap();
        let ct = me.encrypt(b"not for you to carry").unwrap();
        let mut pkt = Packet::data(a.destination().hash, ct, PacketContext::None).unwrap();
        pkt.header.header_type_2 = true;
        pkt.header.propagation = crate::packet::PropagationType::Transport;
        pkt.transport_id = Some(DestinationHash([0xEE; 16]));
        wire.send(&Packet::from_bytes(&pkt.to_bytes()).unwrap())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let s = ra.stats().await;
        assert_eq!(s.packets_received, 1);
        assert_eq!(
            s.packets_skipped, 1,
            "addressed to another next hop: skipped, not decrypted"
        );
        assert_eq!(s.decrypt_errors, 0);
        ra.shutdown();
    }

    #[tokio::test]
    async fn an_envelope_larger_than_a_link_packet_crosses_as_a_resource() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();
        let (a, b, ra, mut rb) = two_nodes().await;
        let mut inbound_rx = rb.take_inbound_rx().unwrap();
        let link_id = announce_and_link(&a, &b).await;

        // 20 KB guard request (a forwarded type): random so it does not compress, many parts,
        // hashmap updates past the first 74, window growth.
        use rand::RngCore;
        let mut payload = vec![0u8; 20_000];
        rand::rngs::OsRng.fill_bytes(&mut payload);
        let env = MeshEnvelope::new(a.identity(), EnvelopeType::GuardRequest, payload.clone(), 9)
            .unwrap();
        let bytes = env.to_msgpack().unwrap();
        assert!(bytes.len() > crate::packet::LINK_MDU);
        a.send_to_peer(&b.identity().identity_hash(), &bytes, PacketContext::None)
            .await
            .unwrap();

        let inbound = match tokio::time::timeout(Duration::from_secs(10), inbound_rx.recv()).await {
            Ok(Some(i)) => i,
            other => panic!(
                "resource not delivered: {other:?}; a={:#?} b={:#?}",
                ra.stats().await,
                rb.stats().await
            ),
        };
        assert_eq!(inbound.envelope.envelope_type, EnvelopeType::GuardRequest);
        assert_eq!(inbound.envelope.payload, payload);
        assert_eq!(inbound.envelope.seq, 9);
        assert!(inbound
            .envelope
            .verify(&a.identity().signing_public_key())
            .unwrap());
        assert_eq!(inbound.sender_hash, a.identity().identity_hash());

        // The sender saw the proof.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let sa = ra.stats().await;
        let sb = rb.stats().await;
        assert_eq!(sa.resources_sent, 1);
        assert_eq!(sb.resources_received, 1);
        assert_eq!(sb.resource_bytes_received, bytes.len() as u64);
        assert_eq!(sb.envelopes_dispatched, 1);
        assert_eq!(sa.link_errors + sb.link_errors, 0);
        assert_eq!(
            a.link_state(&link_id).await,
            Some(crate::link::LinkState::Active)
        );

        ra.shutdown();
        rb.shutdown();
    }

    #[tokio::test]
    async fn link_close_from_either_side_removes_it_on_the_other() {
        // Initiator closes.
        let (a, b, ra, rb) = two_nodes().await;
        let link_id = announce_and_link(&a, &b).await;
        a.close_link(&link_id).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(a.link_state(&link_id).await, None);
        assert_eq!(
            b.link_state(&link_id).await,
            None,
            "responder honours LINKCLOSE"
        );
        ra.shutdown();
        rb.shutdown();

        // Responder closes.
        let (a, b, ra, rb) = two_nodes().await;
        let link_id = announce_and_link(&a, &b).await;
        b.close_link(&link_id).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(b.link_state(&link_id).await, None);
        assert_eq!(
            a.link_state(&link_id).await,
            None,
            "initiator honours LINKCLOSE"
        );
        ra.shutdown();
        rb.shutdown();
    }

    #[tokio::test]
    async fn test_runtime_small_data_goes_identity_encrypted_without_a_link() {
        let (a, b, ra, rb) = two_nodes().await;
        a.announce(&make_test_capabilities()).await.unwrap();
        b.announce(&make_test_capabilities()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        let ad = crate::policy_sync::PolicyAdvertisement {
            modules: vec![crate::policy_sync::PolicyModuleInfo {
                name: "test_policy".to_string(),
                content_hash: "abc123".to_string(),
                size_bytes: 100,
                min_tier: 0,
            }],
            sender_tier: 1,
        };
        let bytes = MeshEnvelope::policy_advertisement(a.identity(), &ad, 1)
            .unwrap()
            .to_msgpack()
            .unwrap();
        assert!(bytes.len() <= crate::packet::ENCRYPTED_MDU);
        assert_eq!(a.active_link_to(&b.identity().identity_hash()).await, None);
        a.send_to_peer(
            &b.identity().identity_hash(),
            &bytes,
            PacketContext::Receipt,
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(b
            .peer_policy_advertisement(&a.identity().identity_hash())
            .await
            .is_some());
        assert_eq!(rb.stats().await.decrypt_errors, 0);
        ra.shutdown();
        rb.shutdown();
    }

    #[tokio::test]
    async fn test_runtime_dispatches_policy_advertisement() {
        let (node, lo) = setup_node_with_loopback().await;

        let mut runtime = MeshRuntime::start(
            node.clone(),
            RuntimeConfig {
                poll_interval: Duration::from_millis(10),
                ..Default::default()
            },
        );
        let _inbound_rx = runtime.take_inbound_rx().unwrap();

        // Inject a policy advertisement packet
        let sender_id = MeshIdentity::generate();
        let ad = crate::policy_sync::PolicyAdvertisement {
            modules: vec![crate::policy_sync::PolicyModuleInfo {
                name: "test_policy".to_string(),
                content_hash: "abc123".to_string(),
                size_bytes: 100,
                min_tier: 0,
            }],
            sender_tier: 1,
        };
        let envelope = MeshEnvelope::policy_advertisement(&sender_id, &ad, 1).unwrap();
        let envelope_bytes = envelope.to_msgpack().unwrap();
        let packet = packet_to(&node, &envelope_bytes, PacketContext::Receipt);
        lo.inject(&packet).await;

        // Wait for dispatch
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Policy advertisements are handled internally — check stats
        let stats = runtime.stats().await;
        assert!(stats.envelopes_dispatched >= 1);

        // Check the node stored the advertisement
        let sender_hash = sender_hash_from_address(&sender_id.address());
        let stored = node.peer_policy_advertisement(&sender_hash).await;
        assert!(stored.is_some());
        assert_eq!(stored.unwrap().modules[0].name, "test_policy");

        runtime.shutdown();
    }

    #[tokio::test]
    async fn test_runtime_dispatches_reputation_summary() {
        let (node, lo) = setup_node_with_loopback().await;

        let mut runtime = MeshRuntime::start(
            node.clone(),
            RuntimeConfig {
                poll_interval: Duration::from_millis(10),
                ..Default::default()
            },
        );
        let _inbound_rx = runtime.take_inbound_rx().unwrap();

        // Inject a reputation summary packet
        let sender_id = MeshIdentity::generate();
        let summary = crate::reputation::CompactReputationSummary {
            peer: "target_peer".to_string(),
            sc: 0.85,
            gr: "E".to_string(),
            ps: 10,
            ns: 1,
            ts: 1700000000,
        };
        let envelope = MeshEnvelope::reputation_summary(&sender_id, &summary, 1).unwrap();
        let envelope_bytes = envelope.to_msgpack().unwrap();
        let packet = packet_to(&node, &envelope_bytes, PacketContext::Receipt);
        lo.inject(&packet).await;

        // Wait for dispatch
        tokio::time::sleep(Duration::from_millis(200)).await;

        let stats = runtime.stats().await;
        assert!(stats.envelopes_dispatched >= 1);

        // Check the node stored the summary
        let sender_hash = sender_hash_from_address(&sender_id.address());
        let stored = node.received_summaries_from(&sender_hash).await;
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].peer, "target_peer");

        runtime.shutdown();
    }

    #[tokio::test]
    async fn test_runtime_handles_multiple_packets() {
        let (a, b, ra, mut rb) = two_nodes().await;
        let mut inbound_rx = rb.take_inbound_rx().unwrap();
        announce_and_link(&a, &b).await;

        for seq in 0..5 {
            let bytes = receipt_envelope_bytes(a.identity(), seq, 230);
            a.send_to_peer(
                &b.identity().identity_hash(),
                &bytes,
                PacketContext::Receipt,
            )
            .await
            .unwrap();
        }

        let mut received = Vec::new();
        for _ in 0..5 {
            let inbound = tokio::time::timeout(Duration::from_secs(2), inbound_rx.recv())
                .await
                .expect("timeout")
                .expect("closed");
            received.push(inbound);
        }

        assert_eq!(received.len(), 5);
        for env in &received {
            assert_eq!(env.envelope.envelope_type, EnvelopeType::Receipt);
        }
        assert_eq!(rb.stats().await.envelopes_dispatched, 5);

        ra.shutdown();
        rb.shutdown();
    }

    #[tokio::test]
    async fn test_runtime_stats_count_errors() {
        let (node, lo) = setup_node_with_loopback().await;

        let mut runtime = MeshRuntime::start(
            node.clone(),
            RuntimeConfig {
                poll_interval: Duration::from_millis(10),
                ..Default::default()
            },
        );
        let _inbound_rx = runtime.take_inbound_rx().unwrap();

        // Inject a packet (to us, properly encrypted) whose plaintext
        // won't deserialize.
        let packet = packet_to(&node, b"not-valid-msgpack", PacketContext::Receipt);
        lo.inject(&packet).await;

        // Wait for processing
        tokio::time::sleep(Duration::from_millis(200)).await;

        let stats = runtime.stats().await;
        assert_eq!(stats.packets_received, 1);
        assert_eq!(stats.deserialize_errors, 1);
        assert_eq!(stats.envelopes_dispatched, 0);

        runtime.shutdown();
    }

    #[tokio::test]
    async fn test_runtime_graceful_join() {
        let (node, _lo) = setup_node_with_loopback().await;

        let runtime = MeshRuntime::start(
            node,
            RuntimeConfig {
                poll_interval: Duration::from_millis(10),
                ..Default::default()
            },
        );

        runtime.shutdown();

        // join() should complete quickly after shutdown
        let join_result = tokio::time::timeout(Duration::from_secs(2), runtime.join()).await;
        assert!(join_result.is_ok(), "Runtime did not join within timeout");
    }

    #[tokio::test]
    async fn test_runtime_drop_signals_shutdown() {
        let (node, _lo) = setup_node_with_loopback().await;

        let runtime = MeshRuntime::start(
            node,
            RuntimeConfig {
                poll_interval: Duration::from_millis(10),
                ..Default::default()
            },
        );

        let _task = runtime.task.as_ref().unwrap().abort_handle();
        drop(runtime);

        // The task should eventually finish (Drop sends shutdown signal)
        tokio::time::sleep(Duration::from_millis(200)).await;
        // AbortHandle doesn't give us is_finished, but the task should have stopped
        // This test mainly verifies that Drop doesn't panic.
    }

    #[tokio::test]
    async fn test_sender_hash_from_valid_address() {
        let id = MeshIdentity::generate();
        let addr = id.address();
        assert_eq!(addr.len(), 32); // hex-encoded 16 bytes

        let hash = sender_hash_from_address(&addr);
        let expected = hex::decode(&addr).unwrap();
        assert_eq!(&hash[..], &expected[..]);
    }

    #[tokio::test]
    async fn test_sender_hash_from_invalid_address() {
        let hash = sender_hash_from_address("short");
        // Should fall back to blake3 hash
        assert_ne!(hash, [0u8; 16]);
    }

    #[tokio::test]
    async fn test_runtime_dispatches_audit_attestation() {
        use chrono::DateTime;
        let (node, lo) = setup_node_with_loopback().await;

        let mut runtime = MeshRuntime::start(
            node.clone(),
            RuntimeConfig {
                poll_interval: Duration::from_millis(10),
                ..Default::default()
            },
        );
        let _inbound_rx = runtime.take_inbound_rx().unwrap();

        // Inject an audit attestation
        let sender_id = MeshIdentity::generate();
        let attestation = zp_audit::PeerAuditAttestation {
            id: "att-runtime-test".to_string(),
            peer: "peer-abc".to_string(),
            oldest_hash: "aaa".to_string(),
            newest_hash: "bbb".to_string(),
            entries_verified: 3,
            chain_valid: true,
            signatures_valid: 1,
            timestamp: DateTime::from_timestamp(1700000000, 0).unwrap(),
            signature: None,
        };
        let envelope = MeshEnvelope::audit_attestation(&sender_id, &attestation, 1).unwrap();
        let envelope_bytes = envelope.to_msgpack().unwrap();
        let packet = packet_to(&node, &envelope_bytes, PacketContext::Receipt);
        lo.inject(&packet).await;

        // Wait for dispatch
        tokio::time::sleep(Duration::from_millis(200)).await;

        let stats = runtime.stats().await;
        assert!(stats.envelopes_dispatched >= 1);

        // Check attestation was stored
        let sender_hash = sender_hash_from_address(&sender_id.address());
        let stored = node.peer_attestations(&sender_hash).await;
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].id, "att-runtime-test");

        runtime.shutdown();
    }

    #[tokio::test]
    async fn test_runtime_dispatches_delegation() {
        let (node, lo) = setup_node_with_loopback().await;

        let mut runtime = MeshRuntime::start(
            node.clone(),
            RuntimeConfig {
                poll_interval: Duration::from_millis(10),
                ..Default::default()
            },
        );
        let mut inbound_rx = runtime.take_inbound_rx().unwrap();

        // Inject a delegation envelope
        let sender_id = MeshIdentity::generate();
        let grant = zp_core::CapabilityGrant::new(
            "alice".to_string(),
            "bob".to_string(),
            zp_core::GrantedCapability::Read {
                scope: vec!["data/*".to_string()],
            },
            "rcpt-1".to_string(),
        );
        let compact = crate::envelope::CompactDelegation::from_grant(&grant);
        let envelope = MeshEnvelope::delegation(&sender_id, &compact, 1).unwrap();
        let envelope_bytes = envelope.to_msgpack().unwrap();
        let packet = packet_to(&node, &envelope_bytes, PacketContext::Receipt);
        lo.inject(&packet).await;

        // The delegation should both be stored on the node AND forwarded to pipeline
        let inbound = tokio::time::timeout(Duration::from_secs(2), inbound_rx.recv())
            .await
            .expect("timeout")
            .expect("closed");
        assert_eq!(inbound.envelope.envelope_type, EnvelopeType::Delegation);

        // Check that the node stored the delegation chain
        let chain = node.get_delegation_chain(&grant.id).await;
        assert!(chain.is_some());

        runtime.shutdown();
    }

    /// Helper: create an announce packet and inject it into the loopback.
    async fn inject_announce_packet(
        lo: &LoopbackInterface,
        sender_id: &MeshIdentity,
        capabilities: &AgentCapabilities,
    ) {
        // Seam 8: announce wire format is the canonical-bytes
        // serialization of a `SignedAnnounce` envelope (capabilities
        // + announced_at + nonce), not bare capabilities. Wrapping
        // here ensures the runtime's `serde_json::from_slice::
        // <SignedAnnounce>` parses successfully — and that the
        // anti-replay metadata is part of the signed preimage.
        let envelope = SignedAnnounce::new(capabilities.clone());
        inject_announce_envelope(lo, sender_id, &envelope).await;
    }

    /// Helper: inject a pre-constructed [`SignedAnnounce`] envelope.
    ///
    /// Lets replay-protection tests stamp a specific `announced_at` /
    /// `nonce` so we can exercise the runtime's replay-check carrier
    /// (`transport::check_and_record_announce_freshness`) directly.
    async fn inject_announce_envelope(
        lo: &LoopbackInterface,
        sender_id: &MeshIdentity,
        envelope: &SignedAnnounce,
    ) {
        // Seam 17: canonical-bytes serialization so verifiers can
        // recompute the same bytes deterministically. It rides as the
        // Reticulum announce's app_data.
        let announce_data = zp_core::canonical_bytes_of(envelope).unwrap();
        let dest = crate::destination::Destination::agent(&sender_id.combined_public_key());
        let packet =
            crate::announce::Announce::packet(sender_id, &dest, &announce_data, None).unwrap();
        lo.inject(&packet).await;
    }

    fn make_test_capabilities() -> AgentCapabilities {
        AgentCapabilities {
            name: "test-agent".to_string(),
            version: "1.0.0".to_string(),
            receipt_types: vec!["execution".to_string()],
            skills: vec!["shell".to_string()],
            actor_type: "agent".to_string(),
            trust_tier: "tier0".to_string(),
        }
    }

    #[tokio::test]
    async fn test_runtime_handles_announce_discovery() {
        let (node, lo) = setup_node_with_loopback().await;

        let mut runtime = MeshRuntime::start(
            node.clone(),
            RuntimeConfig {
                poll_interval: Duration::from_millis(10),
                ..Default::default()
            },
        );
        let _inbound_rx = runtime.take_inbound_rx().unwrap();

        // Create a test peer identity and capabilities
        let peer_id = MeshIdentity::generate();
        let capabilities = make_test_capabilities();

        // Inject an announce packet
        inject_announce_packet(&lo, &peer_id, &capabilities).await;

        // Wait for processing
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Verify the peer was registered
        let peers = node.known_peers().await;
        assert!(!peers.is_empty(), "Peer should be registered");

        let peer = peers.iter().find(|p| p.address == peer_id.address());
        assert!(peer.is_some(), "Specific peer should be found");
        assert_eq!(peer.unwrap().hops, 1);

        // Verify capabilities were stored
        let peer_caps = peer.unwrap().capabilities.as_ref();
        assert!(peer_caps.is_some());
        assert_eq!(peer_caps.unwrap().name, "test-agent");
        assert_eq!(peer_caps.unwrap().version, "1.0.0");

        // Check stats
        let stats = runtime.stats().await;
        assert_eq!(stats.announces_seen, 1);
        assert_eq!(stats.peers_discovered, 1);

        runtime.shutdown();
    }

    /// Replay protection (Seam 8 — runtime path).
    ///
    /// A second announce with the same nonce must be rejected. Both
    /// packets are seen (`announces_seen == 2`), but only the first
    /// causes a peer registration (`peers_discovered == 1`).
    #[tokio::test]
    async fn test_runtime_rejects_announce_replay() {
        let (node, lo) = setup_node_with_loopback().await;

        let mut runtime = MeshRuntime::start(
            node.clone(),
            RuntimeConfig {
                poll_interval: Duration::from_millis(10),
                ..Default::default()
            },
        );
        let _inbound_rx = runtime.take_inbound_rx().unwrap();

        let peer_id = MeshIdentity::generate();
        let capabilities = make_test_capabilities();

        // Build one envelope and inject it twice — same nonce both
        // times. The second injection exercises the replay-cache hit.
        let envelope = SignedAnnounce::new(capabilities.clone());
        inject_announce_envelope(&lo, &peer_id, &envelope).await;
        // Drain the first packet end-to-end before the second one
        // arrives so the cache write completes first.
        tokio::time::sleep(Duration::from_millis(150)).await;
        inject_announce_envelope(&lo, &peer_id, &envelope).await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        let stats = runtime.stats().await;
        assert_eq!(
            stats.announces_seen, 2,
            "both packets must reach handle_announce_packet"
        );
        assert_eq!(
            stats.peers_discovered, 1,
            "replay must not produce a second discovery"
        );

        // The peer should be registered exactly once.
        let peers = node.known_peers().await;
        let matches: Vec<_> = peers
            .iter()
            .filter(|p| p.address == peer_id.address())
            .collect();
        assert_eq!(matches.len(), 1, "peer registered exactly once");

        runtime.shutdown();
    }

    /// Replay protection — ancient timestamp (Seam 8 — runtime path).
    ///
    /// An announce stamped 10 minutes in the past is outside the
    /// 5-minute `REPLAY_WINDOW` and must be dropped before the cache
    /// is even touched.
    #[tokio::test]
    async fn test_runtime_rejects_ancient_announce() {
        use chrono::Utc;

        let (node, lo) = setup_node_with_loopback().await;

        let mut runtime = MeshRuntime::start(
            node.clone(),
            RuntimeConfig {
                poll_interval: Duration::from_millis(10),
                ..Default::default()
            },
        );
        let _inbound_rx = runtime.take_inbound_rx().unwrap();

        let peer_id = MeshIdentity::generate();
        let capabilities = make_test_capabilities();

        let mut envelope = SignedAnnounce::new(capabilities);
        envelope.announced_at = Utc::now() - chrono::Duration::minutes(10);
        inject_announce_envelope(&lo, &peer_id, &envelope).await;

        tokio::time::sleep(Duration::from_millis(200)).await;

        let stats = runtime.stats().await;
        assert_eq!(stats.announces_seen, 1);
        assert_eq!(
            stats.peers_discovered, 0,
            "ancient announce must be rejected on the timestamp window"
        );
        assert!(node.known_peers().await.is_empty());

        runtime.shutdown();
    }

    /// Replay protection — future-dated timestamp (Seam 8 — runtime path).
    ///
    /// Symmetric rejection. Forward-stamping is the adversarial move
    /// that lets a captured announce stay "fresh" longer; rejecting
    /// it for the same window collapses both attack surfaces.
    #[tokio::test]
    async fn test_runtime_rejects_future_dated_announce() {
        use chrono::Utc;

        let (node, lo) = setup_node_with_loopback().await;

        let mut runtime = MeshRuntime::start(
            node.clone(),
            RuntimeConfig {
                poll_interval: Duration::from_millis(10),
                ..Default::default()
            },
        );
        let _inbound_rx = runtime.take_inbound_rx().unwrap();

        let peer_id = MeshIdentity::generate();
        let capabilities = make_test_capabilities();

        let mut envelope = SignedAnnounce::new(capabilities);
        envelope.announced_at = Utc::now() + chrono::Duration::minutes(10);
        inject_announce_envelope(&lo, &peer_id, &envelope).await;

        tokio::time::sleep(Duration::from_millis(200)).await;

        let stats = runtime.stats().await;
        assert_eq!(stats.announces_seen, 1);
        assert_eq!(stats.peers_discovered, 0);
        assert!(node.known_peers().await.is_empty());

        runtime.shutdown();
    }
}
