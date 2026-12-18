//! Agent transport — the bridge between ZeroPoint and the mesh.
//!
//! Defines the `AgentTransport` trait that any transport layer must implement,
//! and provides `MeshNode` as the Reticulum-compatible implementation.
//!
//! ## Design
//!
//! The `AgentTransport` trait is intentionally simple — it abstracts over
//! the details of link establishment, routing, and packet encoding.
//! A pipeline or agent interacts with it at the level of:
//!
//! - **Announce**: "I exist, here are my capabilities"
//! - **Send receipt**: "Here is proof of what I did"
//! - **Request receipt**: "Show me proof of what you did"
//! - **Delegate**: "Please do this work for me"
//!
//! The `MeshNode` handles the rest: identity management, link caching,
//! interface multiplexing, announce propagation, and packet routing.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

use crate::capability_exchange::{CapabilityPolicy, CapabilityRequest, NegotiationResult};
use crate::destination::{Destination, DestinationHash};
use crate::envelope::{CompactReceipt, MeshEnvelope};
use crate::error::{MeshError, MeshResult};
use crate::identity::{MeshIdentity, PeerIdentity};
use crate::interface::Interface;
use crate::link::Link;
use crate::packet::{Packet, PacketContext};
use crate::policy_sync::{
    self, PolicyAdvertisement, PolicyAgreement, PolicyChunk, PolicyModuleInfo, PolicyProposal,
    PolicyPullRequest, TransferState,
};

/// Agent capabilities announced to the mesh.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentCapabilities {
    /// Human-readable agent name.
    pub name: String,
    /// Agent version.
    pub version: String,
    /// Supported receipt types.
    pub receipt_types: Vec<String>,
    /// Available skills/tools.
    pub skills: Vec<String>,
    /// Actor type (human, codex, agent).
    pub actor_type: String,
    /// Trust tier this agent operates at.
    pub trust_tier: String,
}

/// Signed announce envelope — what actually goes on the wire.
///
/// # The wire (Seam 8)
///
/// The signed-and-canonicalized form of an announce. Wraps
/// [`AgentCapabilities`] with anti-replay metadata that's covered by
/// the same signature, so a captured announce cannot be re-broadcast
/// indefinitely.
///
/// ## Replay protection
///
/// - **`announced_at`** — the issuer's wall-clock timestamp. The
///   verifier rejects announces outside `±REPLAY_WINDOW` from now,
///   bounding the size of the per-peer nonce cache and rejecting
///   ancient or future-dated payloads outright.
///
/// - **`nonce`** — a 16-byte random value. The verifier maintains a
///   per-peer recently-seen-nonces cache; an announce whose nonce is
///   already in the cache is rejected as a replay. Cache eviction is
///   tied to the same window — entries older than `REPLAY_WINDOW` are
///   dropped, which is safe because their timestamps would also fail
///   the window check.
///
/// ## Why the envelope is signed, not the capabilities
///
/// The signature covers the canonical bytes of `SignedAnnounce`, not
/// just the inner `AgentCapabilities`. If only the capabilities were
/// signed, an attacker could splice the timestamp/nonce off and replace
/// them with fresh values — the signature would still verify because
/// it didn't cover them. Signing the envelope means tampering with the
/// timestamp or nonce invalidates the signature.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedAnnounce {
    /// What the agent claims to be / can do.
    pub capabilities: AgentCapabilities,
    /// Issuer-side timestamp (UTC). Verifiers reject anything outside
    /// `±REPLAY_WINDOW` from their own `Utc::now()`.
    pub announced_at: chrono::DateTime<Utc>,
    /// 16-byte random nonce, hex-encoded for canonical-bytes
    /// serialization stability. Verifiers reject any announce whose
    /// (peer_address, nonce) pair is already in the recently-seen
    /// cache.
    pub nonce: String,
}

impl SignedAnnounce {
    /// Construct a fresh announce envelope around the given
    /// capabilities. Generates a random 16-byte nonce and stamps the
    /// current UTC time.
    pub fn new(capabilities: AgentCapabilities) -> Self {
        use rand::RngCore;
        let mut nonce_bytes = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        Self {
            capabilities,
            announced_at: Utc::now(),
            nonce: hex::encode(nonce_bytes),
        }
    }
}

/// What an announce taught us about a destination: `(identity_hash, name_hash)`.
pub type AnnouncedDestination = ([u8; 16], [u8; 10]);

/// The largest resource this node accepts from a peer, in payload bytes.
pub const RESOURCE_MAX_ACCEPT: usize = crate::resource::MAX_EFFICIENT_SIZE;

/// `RNS.Transport.PATH_TIMEOUT`: how long a learned path is kept after
/// the announce that taught it.
pub const PATH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60 * 60 * 24 * 7);

/// One row of the path table (`RNS.Transport.path_table`): how to reach an
/// announced destination.
#[derive(Debug, Clone)]
pub struct PathEntry {
    /// The node to address a HEADER_2 packet to: the transport node that
    /// re-emitted the announce, or the destination itself when it was
    /// heard directly.
    pub next_hop: [u8; 16],
    /// Hops to the destination, as the announce arrived (≥ 1).
    pub hops: u8,
    /// Name of the interface the announce arrived on; packets to this
    /// destination go out there only.
    pub interface: String,
    /// The announce's embedded emission time, so a stale re-announce
    /// cannot replace a newer path (`announce_emitted > path_timebase`).
    pub announced_at: u64,
    /// When the entry expires.
    pub expires: std::time::Instant,
}

/// What one `MeshNode::link_watchdog` pass did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinkWatchdogReport {
    pub keepalives_sent: u64,
    pub closes_sent: u64,
    pub went_stale: u64,
    pub timed_out: u64,
}

/// What [`MeshNode::handle_link_packet`] did with a link packet.
#[derive(Debug)]
pub enum LinkPacketOutcome {
    /// Link-encrypted application data, decrypted.
    Data(Vec<u8>),
    /// A resource transfer completed: the reassembled, verified payload.
    Resource(Vec<u8>),
    /// A resource we sent was proved received by the peer.
    ResourceSent([u8; 32]),
    /// The RTT packet completed the responder side of a handshake.
    Established,
    /// A keepalive or close, handled.
    Handled,
}

/// Test support: the three-packet handshake plus identify, in process.
/// Returns `(initiator_link, responder_link)`, both active.
#[cfg(any(test, feature = "test-support"))]
pub fn test_handshake(initiator: &MeshIdentity, responder: &MeshIdentity) -> (Link, Link) {
    let dest = Destination::agent(&responder.combined_public_key()).hash;
    let (mut ours, request) = Link::initiate(initiator, dest, Some(responder.signing_public_key()));
    ours.set_remote_identity(responder.identity_hash());
    let (mut theirs, proof) = Link::accept(responder, &request).expect("accept");
    let rtt = ours.validate_proof(&proof).expect("proof");
    theirs.receive_rtt(&rtt).expect("rtt");
    let identify = ours.identify_packet(initiator).expect("identify");
    theirs.receive_identify(&identify).expect("identify");
    (ours, theirs)
}

/// Tolerance window for announce timestamps. Announces outside
/// `now ± REPLAY_WINDOW` are rejected; nonces older than this are
/// evicted from the per-peer cache.
///
/// Five minutes leaves room for moderate clock skew across mesh peers
/// while keeping the cache footprint bounded.
pub const REPLAY_WINDOW: chrono::Duration = chrono::Duration::minutes(5);

/// Recently-seen announce nonces, keyed by whatever scope the caller replays
/// against — a bare destination hash in the runtime, `(hash, source)` in
/// discovery, where scoping per-source keeps legitimate multi-backend delivery
/// from reading as replay.
///
/// Each queue holds `(nonce_hex, announced_at)` oldest-first, so eviction is a
/// walk from the front. Named because the same four-deep generic appears in
/// four signatures across three modules, where writing it inline hides which
/// of them are talking about the same cache.
pub type NonceCache<K> =
    RwLock<HashMap<K, std::collections::VecDeque<(String, chrono::DateTime<Utc>)>>>;

/// Replay-protection check shared by the DiscoveryManager poll path
/// and the MeshRuntime direct-announce path (Seam 8 — singular
/// carrier).
///
/// Both paths receive [`SignedAnnounce`] envelopes; both need
/// identical replay semantics. Rather than duplicate the algorithm,
/// each caller maintains its own cache (`HashMap<K, VecDeque<...>>`)
/// keyed by whatever scoping makes sense for its layer
/// (`(dest_hash, source)` for DiscoveryManager; `dest_hash` for
/// the single-source runtime), and delegates the check here.
///
/// # Algorithm
///
/// 1. Reject if `signed_at` is outside `±REPLAY_WINDOW` from
///    `Utc::now()` (ancient or future-dated payloads).
/// 2. Look up the per-key queue. Evict any entries older than
///    `REPLAY_WINDOW` (eviction is safe — those would fail the
///    timestamp check on their own anyway).
/// 3. Reject if the envelope's nonce is already in the queue
///    (replay).
/// 4. On accept, push `(nonce, signed_at)` to the queue.
///
/// # Errors
///
/// Returns [`MeshError::AnnounceTimestampSkewed`] for window
/// violations and [`MeshError::AnnounceReplayDetected`] for nonce
/// reuse. The cache is mutated only on accept; failures leave it
/// unchanged.
pub async fn check_and_record_announce_freshness<K>(
    cache: &NonceCache<K>,
    key: K,
    envelope: &SignedAnnounce,
) -> crate::error::MeshResult<()>
where
    K: std::hash::Hash + Eq,
{
    let now = Utc::now();
    let skew = now.signed_duration_since(envelope.announced_at);
    let skew_abs = if skew < chrono::Duration::zero() {
        -skew
    } else {
        skew
    };
    if skew_abs > REPLAY_WINDOW {
        return Err(crate::error::MeshError::AnnounceTimestampSkewed {
            skew_secs: skew.num_seconds(),
        });
    }

    let mut cache_guard = cache.write().await;
    let queue = cache_guard
        .entry(key)
        .or_insert_with(std::collections::VecDeque::new);

    while let Some((_n, ts)) = queue.front() {
        if now.signed_duration_since(*ts) >= REPLAY_WINDOW {
            queue.pop_front();
        } else {
            break;
        }
    }

    if queue.iter().any(|(n, _)| n == &envelope.nonce) {
        return Err(crate::error::MeshError::AnnounceReplayDetected);
    }

    queue.push_back((envelope.nonce.clone(), envelope.announced_at));
    Ok(())
}

/// The transport trait — implemented by any agent communication layer.
///
/// This is the interface that `zp-pipeline` and other consumers use.
/// It abstracts over the physical transport completely.
#[async_trait]
pub trait AgentTransport: Send + Sync {
    /// Get our mesh address.
    fn address(&self) -> String;

    /// Announce our presence and capabilities to the mesh.
    async fn announce(&self, capabilities: &AgentCapabilities) -> MeshResult<()>;

    /// Send a receipt to a specific destination.
    async fn send_receipt(
        &self,
        destination: &str,
        receipt: &zp_receipt::Receipt,
    ) -> MeshResult<()>;

    /// Broadcast a receipt to all known peers.
    async fn broadcast_receipt(&self, receipt: &zp_receipt::Receipt) -> MeshResult<()>;

    /// Get the list of known peers.
    async fn known_peers(&self) -> Vec<PeerInfo>;

    /// Check if a destination is reachable.
    async fn is_reachable(&self, destination: &str) -> bool;
}

/// Information about a known peer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerInfo {
    /// Hex address.
    pub address: String,
    /// Number of hops away.
    pub hops: u8,
    /// Last time we heard from this peer.
    pub last_seen: chrono::DateTime<Utc>,
    /// Their announced capabilities (if known).
    pub capabilities: Option<AgentCapabilities>,
    /// Whether we have an active link to this peer.
    pub has_link: bool,
    /// The Reticulum destination the peer announced (hex), if it has.
    /// Packets to the peer are addressed here, not to `address`.
    pub destination: Option<String>,
}

/// A mesh node — the runtime for agent mesh communication.
///
/// Manages identity, interfaces, routing, and peer tracking.
/// Implements `AgentTransport` for use by the pipeline.
pub struct MeshNode {
    /// Our cryptographic identity.
    identity: MeshIdentity,
    /// Our agent destination.
    destination: Destination,
    /// Attached interfaces.
    interfaces: RwLock<Vec<Arc<dyn Interface>>>,
    /// Known peers (destination hash → peer identity).
    pub(crate) peers: RwLock<HashMap<[u8; 16], PeerIdentity>>,
    /// Peer capabilities (destination hash → capabilities).
    pub(crate) peer_capabilities: RwLock<HashMap<[u8; 16], AgentCapabilities>>,
    /// Active links (link id → link).
    links: RwLock<HashMap<[u8; 16], Link>>,
    /// Announced destinations (destination hash → (identity hash, name hash)).
    known_destinations: RwLock<HashMap<[u8; 16], AnnouncedDestination>>,
    /// The destination each peer announced (identity hash → destination).
    peer_destinations: RwLock<HashMap<[u8; 16], DestinationHash>>,
    /// Path table (destination hash → how to reach it), learned from
    /// announces. `RETICULUM-CONFORMANCE-2026-11` §6e.
    paths: RwLock<HashMap<[u8; 16], PathEntry>>,
    /// Our destination's announce stamp (RNS 1.x), once generated.
    announce_stamp: RwLock<Option<crate::stamps::DestinationStamp>>,
    /// Sequence counter for envelope ordering.
    sequence: RwLock<u64>,

    // --- Phase 3: Policy propagation state ---
    /// Policy advertisements received from peers (peer dest hash → ad).
    peer_policies: RwLock<HashMap<[u8; 16], PolicyAdvertisement>>,
    /// Active chunked transfers (content hash → transfer state).
    active_transfers: RwLock<HashMap<String, TransferState>>,
    /// Policy agreements per peer (peer dest hash → agreement).
    pub(crate) policy_agreements: RwLock<HashMap<[u8; 16], PolicyAgreement>>,

    // --- Phase 3 Step 2: Delegation state ---
    /// Delegation chains received from peers, keyed by leaf grant ID.
    pub(crate) delegation_chains: RwLock<HashMap<String, Vec<zp_core::CapabilityGrant>>>,

    // --- Phase 3 Step 3: Collective audit state ---
    /// Peer audit attestations (peer dest hash → attestations received).
    pub(crate) peer_audit_attestations:
        RwLock<HashMap<[u8; 16], Vec<zp_audit::PeerAuditAttestation>>>,

    // --- Phase 3 Step 4: Reputation state ---
    /// Per-peer reputation ledgers (peer dest hash → reputation).
    pub(crate) peer_reputations: RwLock<HashMap<[u8; 16], crate::reputation::PeerReputation>>,
    /// Reputation summaries received from other peers (peer dest hash → summaries).
    received_reputation_summaries:
        RwLock<HashMap<[u8; 16], Vec<crate::reputation::CompactReputationSummary>>>,
}

impl MeshNode {
    /// Create a new mesh node with the given identity.
    pub fn new(identity: MeshIdentity) -> Self {
        let destination = Destination::agent(&identity.combined_public_key());

        info!(
            address = %identity.address(),
            "Mesh node created"
        );

        Self {
            identity,
            destination,
            interfaces: RwLock::new(Vec::new()),
            peers: RwLock::new(HashMap::new()),
            peer_capabilities: RwLock::new(HashMap::new()),
            links: RwLock::new(HashMap::new()),
            known_destinations: RwLock::new(HashMap::new()),
            peer_destinations: RwLock::new(HashMap::new()),
            paths: RwLock::new(HashMap::new()),
            announce_stamp: RwLock::new(None),
            sequence: RwLock::new(0),
            peer_policies: RwLock::new(HashMap::new()),
            active_transfers: RwLock::new(HashMap::new()),
            policy_agreements: RwLock::new(HashMap::new()),
            delegation_chains: RwLock::new(HashMap::new()),
            peer_audit_attestations: RwLock::new(HashMap::new()),
            peer_reputations: RwLock::new(HashMap::new()),
            received_reputation_summaries: RwLock::new(HashMap::new()),
        }
    }

    /// Create from a zp-trust Signer (promotes existing identity to mesh).
    pub fn from_signer(signer: &zp_trust::Signer) -> MeshResult<Self> {
        let identity = MeshIdentity::from_signer(signer)?;
        Ok(Self::new(identity))
    }

    /// Attach a physical interface to this node.
    pub async fn attach_interface(&self, interface: Arc<dyn Interface>) {
        let config = interface.config();
        info!(
            name = %config.name,
            interface_type = %config.interface_type,
            mtu = config.mtu,
            "Interface attached"
        );
        self.interfaces.write().await.push(interface);
    }

    /// Get a snapshot of all attached interfaces (for the runtime event loop).
    pub async fn interfaces_snapshot(&self) -> Vec<Arc<dyn Interface>> {
        self.interfaces.read().await.clone()
    }

    /// Get our identity.
    pub fn identity(&self) -> &MeshIdentity {
        &self.identity
    }

    /// Get our destination.
    pub fn destination(&self) -> &Destination {
        &self.destination
    }

    /// Register a peer we've learned about (from announce or handshake).
    pub async fn register_peer(&self, peer: PeerIdentity, capabilities: Option<AgentCapabilities>) {
        let dest_hash = peer.destination_hash;
        debug!(
            address = %peer.address(),
            hops = peer.hops,
            "Peer registered"
        );
        self.peers.write().await.insert(dest_hash, peer);
        if let Some(caps) = capabilities {
            self.peer_capabilities.write().await.insert(dest_hash, caps);
        }
    }

    /// Address a data packet to a peer the Reticulum way.
    ///
    /// Up to [`crate::packet::ENCRYPTED_MDU`] (383) bytes go as a single
    /// packet encrypted to the peer's identity (`RNS.Identity.encrypt`),
    /// addressed to the destination the peer announced (or its
    /// `zeropoint.agent.receipts` destination). Larger plaintext, up to
    /// [`crate::packet::LINK_MDU`] (431), needs an active link to the peer
    /// ([`initiate_link`](Self::initiate_link)); without one this refuses
    /// with [`MeshError::PacketTooLarge`] rather than sending anything
    /// a Reticulum node would drop. A receipt envelope (~420 bytes) is in
    /// the second class — `RETICULUM-CONFORMANCE-2026-11` §4.
    pub async fn send_to_peer(
        &self,
        peer_identity_hash: &[u8; 16],
        plaintext: &[u8],
        context: PacketContext,
    ) -> MeshResult<()> {
        let peer = self
            .peers
            .read()
            .await
            .get(peer_identity_hash)
            .cloned()
            .ok_or_else(|| {
                MeshError::NoPeer(format!(
                    "peer {} not found in registry — has it announced?",
                    hex::encode(peer_identity_hash)
                ))
            })?;

        // Prefer an active link when one exists: forward secrecy and the
        // larger MDU.
        if let Some(link_id) = self.active_link_to(peer_identity_hash).await {
            // Larger than one link packet: a resource (the context is the
            // envelope's to carry; the receiver gets the whole payload).
            if plaintext.len() > crate::packet::LINK_MDU {
                return self.send_resource(&link_id, plaintext).await.map(|_| ());
            }
            return self.send_on_link(&link_id, plaintext, context).await;
        }

        if plaintext.len() > crate::packet::ENCRYPTED_MDU {
            return Err(MeshError::PacketTooLarge {
                size: plaintext.len(),
                mtu: crate::packet::ENCRYPTED_MDU,
            });
        }
        let ciphertext = peer.encrypt(plaintext)?;
        let dest = self
            .destination_for_peer(peer_identity_hash)
            .await
            .unwrap_or_else(|| Destination::agent_for_identity(peer_identity_hash).hash);
        let packet = Packet::data(dest, ciphertext, context)?;
        self.send_routed(&packet).await
    }

    /// An active link whose remote destination belongs to `peer`, if any.
    pub async fn active_link_to(&self, peer_identity_hash: &[u8; 16]) -> Option<[u8; 16]> {
        let dest = self
            .destination_for_peer(peer_identity_hash)
            .await
            .unwrap_or_else(|| Destination::agent_for_identity(peer_identity_hash).hash);
        let links = self.links.read().await;
        links
            .values()
            .find(|l| {
                l.is_active()
                    && (l.remote_identity == Some(*peer_identity_hash)
                        || (l.is_initiator && l.remote_destination == dest))
            })
            .map(|l| l.id)
    }

    /// Record that `destination` is served by `identity_hash` (from an
    /// announce). Lets a peer be addressed at the destination it actually
    /// announced rather than the ZeroPoint default name.
    pub async fn register_destination(
        &self,
        destination: DestinationHash,
        identity_hash: [u8; 16],
        name_hash: [u8; 10],
    ) {
        self.known_destinations
            .write()
            .await
            .insert(destination.0, (identity_hash, name_hash));
        self.peer_destinations
            .write()
            .await
            .insert(identity_hash, destination);
    }

    /// Learn a path from an announce (`Transport.inbound`, the announce
    /// branch). `next_hop` is the announce's `transport_id` when it came
    /// through a transport node, else the destination itself. Replaces an
    /// existing path only if this announce is at most as many hops and was
    /// emitted later than the one that taught the current path — a stale
    /// re-announce from a longer route does not displace a fresh short one.
    /// Returns whether the table changed.
    pub async fn register_path(
        &self,
        destination: DestinationHash,
        next_hop: [u8; 16],
        hops: u8,
        interface: &str,
        announced_at: u64,
    ) -> bool {
        let now = std::time::Instant::now();
        let mut paths = self.paths.write().await;
        if let Some(existing) = paths.get(&destination.0) {
            let expired = now >= existing.expires;
            let better = hops <= existing.hops && announced_at > existing.announced_at;
            if !expired && !better {
                return false;
            }
        }
        paths.insert(
            destination.0,
            PathEntry {
                next_hop,
                hops: hops.max(1),
                interface: interface.to_string(),
                announced_at,
                expires: now + PATH_TIMEOUT,
            },
        );
        true
    }

    /// The path to a destination, if one was learned and has not expired.
    pub async fn path_to(&self, destination: &DestinationHash) -> Option<PathEntry> {
        let paths = self.paths.read().await;
        paths
            .get(&destination.0)
            .filter(|p| std::time::Instant::now() < p.expires)
            .cloned()
    }

    /// Hops to a destination per the path table (`Transport.hops_to`), if known.
    pub async fn hops_to(&self, destination: &DestinationHash) -> Option<u8> {
        self.path_to(destination).await.map(|p| p.hops)
    }

    /// Send a packet addressed to a destination the way `Transport._outbound`
    /// does: with a known path of more than one hop, as `HEADER_2 |
    /// TRANSPORT` carrying the next hop's transport id, on the interface the
    /// path came from; with a one-hop path, directly on that interface;
    /// with no path, broadcast on every interface. Announces and link
    /// packets (addressed to a link id, routed by transport nodes' link
    /// tables) are not routed this way.
    pub async fn send_routed(&self, packet: &Packet) -> MeshResult<()> {
        if packet.header.packet_type == crate::packet::PacketType::Announce
            || packet.header.destination_type == crate::destination::DestinationType::Link
        {
            return self.send_on_interfaces(packet).await;
        }
        match self.path_to(&packet.destination).await {
            Some(path) if path.hops > 1 => {
                let mut p = packet.clone();
                p.header.header_type_2 = true;
                p.header.propagation = crate::packet::PropagationType::Transport;
                p.transport_id = Some(DestinationHash(path.next_hop));
                debug!(
                    destination = %packet.destination,
                    next_hop = %hex::encode(path.next_hop),
                    hops = path.hops,
                    interface = %path.interface,
                    "Packet inserted into transport (HEADER_2)"
                );
                self.send_on_interface(&path.interface, &p).await
            }
            Some(path) => self.send_on_interface(&path.interface, packet).await,
            None => self.send_on_interfaces(packet).await,
        }
    }

    /// Send on one named interface; falls back to all if it is gone.
    async fn send_on_interface(&self, name: &str, packet: &Packet) -> MeshResult<()> {
        let iface = {
            let interfaces = self.interfaces.read().await;
            interfaces.iter().find(|i| i.config().name == name).cloned()
        };
        match iface {
            Some(iface) if iface.is_online() && iface.config().enabled => {
                if packet.wire_size() > iface.config().mtu {
                    return Err(MeshError::PacketTooLarge {
                        size: packet.wire_size(),
                        mtu: iface.config().mtu,
                    });
                }
                iface.send(packet).await
            }
            _ => self.send_on_interfaces(packet).await,
        }
    }

    /// The destination a peer announced, if any.
    pub async fn destination_for_peer(&self, identity_hash: &[u8; 16]) -> Option<DestinationHash> {
        self.peer_destinations
            .read()
            .await
            .get(identity_hash)
            .copied()
    }

    /// The identity behind an announced destination, if known.
    pub async fn identity_for_destination(
        &self,
        destination: &DestinationHash,
    ) -> Option<[u8; 16]> {
        self.known_destinations
            .read()
            .await
            .get(&destination.0)
            .map(|(id, _)| *id)
    }

    /// Generate this node's destination announce stamp (RNS 1.x,
    /// `Transport.DESTINATION_VALUE` = 25.0 by default) on `threads`
    /// threads. Announces sent before this completes carry no stamp,
    /// which the reference accepts (`STAMPS_ENFORCED = False`); announces
    /// after it carry the stamp. Blocking: call from a blocking task.
    pub fn generate_announce_stamp(
        &self,
        target_value: f64,
        threads: usize,
    ) -> MeshResult<crate::stamps::DestinationStamp> {
        let material = crate::stamps::announce_stamp_material(
            self.destination.hash.as_bytes(),
            &self.identity.combined_public_key(),
            &self.destination.name_hash(),
        );
        crate::stamps::generate_announce_stamp(&material, target_value, threads)
    }

    /// Install a previously generated (or persisted) announce stamp.
    pub async fn set_announce_stamp(&self, stamp: crate::stamps::DestinationStamp) {
        *self.announce_stamp.write().await = Some(stamp);
    }

    /// The installed announce stamp, if any.
    pub async fn announce_stamp(&self) -> Option<crate::stamps::DestinationStamp> {
        self.announce_stamp.read().await.clone()
    }

    // ── Reticulum link handling (driven by the runtime) ──────────

    /// Accept an inbound LINKREQUEST addressed to our destination: derive
    /// the link, store it in `Handshake` state and send the LRPROOF.
    pub async fn handle_link_request(&self, packet: &Packet) -> MeshResult<()> {
        if packet.destination != self.destination.hash {
            return Err(MeshError::InvalidPacket(format!(
                "link request for {} is not for our destination {}",
                packet.destination, self.destination.hash
            )));
        }
        let (link, proof) = Link::accept(&self.identity, packet)?;
        debug!(link_id = %link.id_hex(), "Inbound link request accepted, sending proof");
        self.links.write().await.insert(link.id, link);
        self.send_on_interfaces(&proof).await
    }

    /// Validate an inbound LRPROOF for a link we initiated; on success the
    /// link is active and the LRRTT packet is sent.
    pub async fn handle_link_proof(&self, packet: &Packet) -> MeshResult<()> {
        let mut links = self.links.write().await;
        let link = links.get_mut(&packet.destination.0).ok_or_else(|| {
            MeshError::InvalidPacket(format!("no pending link {}", packet.destination))
        })?;
        let rtt = link.validate_proof(packet)?;
        info!(
            link_id = %link.id_hex(),
            peer = %link.remote_destination,
            rtt_ms = ?link.rtt_ms,
            "Link established (initiator)"
        );
        // ZeroPoint peers identify themselves so the responder can key
        // the link to an identity (Reticulum initiators are anonymous
        // until they do).
        let identify = link.identify_packet(&self.identity)?;
        link.note_outbound(std::time::Instant::now(), false);
        drop(links);
        self.send_on_interfaces(&rtt).await?;
        self.send_on_interfaces(&identify).await
    }

    /// Handle a DATA packet addressed to a link: RTT (completes the
    /// responder side), keepalive, close, or link-encrypted data.
    pub async fn handle_link_packet(&self, packet: &Packet) -> MeshResult<LinkPacketOutcome> {
        let mut links = self.links.write().await;
        let link = links
            .get_mut(&packet.destination.0)
            .ok_or_else(|| MeshError::InvalidPacket(format!("no link {}", packet.destination)))?;
        match packet.context {
            PacketContext::LrRtt => {
                link.receive_rtt(packet)?;
                info!(
                    link_id = %link.id_hex(),
                    rtt_ms = ?link.rtt_ms,
                    "Link established (responder)"
                );
                Ok(LinkPacketOutcome::Established)
            }
            PacketContext::Keepalive => {
                let now = std::time::Instant::now();
                let is_ping = packet.data == [0xFF];
                link.note_inbound(now, is_ping);
                if is_ping && link.should_reply_keepalive(now) {
                    let reply = link.keepalive_reply_packet()?;
                    link.note_outbound(now, true);
                    drop(links);
                    self.send_on_interfaces(&reply).await?;
                }
                Ok(LinkPacketOutcome::Handled)
            }
            PacketContext::LinkIdentify => {
                let peer = link.receive_identify(packet)?;
                let link_id = link.id;
                drop(links);
                debug!(link_id = %hex::encode(link_id), peer = %peer.address(), "Link peer identified");
                self.register_peer(peer, None).await;
                Ok(LinkPacketOutcome::Handled)
            }
            PacketContext::ResourceAdv => {
                let adv =
                    crate::resource::ResourceAdvertisement::unpack(&link.decrypt(&packet.data)?)?;
                if link.incoming_resources.iter().any(|r| r.hash == adv.hash()) {
                    return Ok(LinkPacketOutcome::Handled);
                }
                let (rx, req) =
                    crate::resource::IncomingResource::accept(link, &adv, RESOURCE_MAX_ACCEPT)?;
                debug!(link_id = %link.id_hex(), hash = %hex::encode(rx.hash), parts = rx.total_parts(), "Resource advertised, accepting");
                link.incoming_resources.push(rx);
                link.note_outbound(std::time::Instant::now(), false);
                drop(links);
                self.send_on_interfaces(&req).await?;
                Ok(LinkPacketOutcome::Handled)
            }
            PacketContext::ResourceReq => {
                let plaintext = link.decrypt(&packet.data)?;
                let pad = if plaintext.first() == Some(&crate::resource::HASHMAP_IS_EXHAUSTED) {
                    1 + crate::resource::MAPHASH_LEN
                } else {
                    1
                };
                if plaintext.len() < pad + 32 {
                    return Err(MeshError::InvalidPacket("short resource request".into()));
                }
                let hash: [u8; 32] = plaintext[pad..pad + 32].try_into().unwrap();
                let mut outgoing = std::mem::take(&mut link.outgoing_resources);
                let mut to_send = Vec::new();
                let mut result = Ok(());
                for res in outgoing.iter_mut().filter(|r| r.hash == hash) {
                    match res.request(link, &plaintext) {
                        Ok(pkts) => to_send.extend(pkts),
                        Err(e) => result = Err(e),
                    }
                }
                link.outgoing_resources = outgoing;
                if !to_send.is_empty() {
                    link.note_outbound(std::time::Instant::now(), false);
                }
                drop(links);
                for p in to_send {
                    self.send_on_interfaces(&p).await?;
                }
                result.map(|_| LinkPacketOutcome::Handled)
            }
            PacketContext::ResourceHmu => {
                let plaintext = link.decrypt(&packet.data)?;
                if plaintext.len() < 32 {
                    return Err(MeshError::InvalidPacket(
                        "short resource hashmap update".into(),
                    ));
                }
                let hash: [u8; 32] = plaintext[..32].try_into().unwrap();
                let mut incoming = std::mem::take(&mut link.incoming_resources);
                let mut to_send = Vec::new();
                let mut result = Ok(());
                for res in incoming.iter_mut().filter(|r| r.hash == hash) {
                    match res.hashmap_update_packet(link, &plaintext) {
                        Ok(Some(p)) => to_send.push(p),
                        Ok(None) => {}
                        Err(e) => result = Err(e),
                    }
                }
                link.incoming_resources = incoming;
                drop(links);
                for p in to_send {
                    self.send_on_interfaces(&p).await?;
                }
                result.map(|_| LinkPacketOutcome::Handled)
            }
            PacketContext::Resource => {
                link.note_inbound(std::time::Instant::now(), false);
                let mut incoming = std::mem::take(&mut link.incoming_resources);
                let mut to_send = Vec::new();
                let mut completed = None;
                let mut result = Ok(());
                for res in incoming.iter_mut() {
                    match res.receive_part(link, &packet.data) {
                        Ok(out) => {
                            to_send.extend(out.send);
                            if let Some(d) = out.data {
                                completed = Some((res.hash, d));
                            }
                        }
                        Err(e) => result = Err(e),
                    }
                }
                if let Some((h, _)) = &completed {
                    incoming.retain(|r| r.hash != *h);
                }
                incoming.retain(|r| {
                    r.status != crate::resource::ResourceStatus::Failed
                        && r.status != crate::resource::ResourceStatus::Corrupt
                });
                link.incoming_resources = incoming;
                link.packets_received += 1;
                drop(links);
                for p in to_send {
                    self.send_on_interfaces(&p).await?;
                }
                result?;
                match completed {
                    Some((h, d)) => {
                        debug!(hash = %hex::encode(h), bytes = d.len(), "Resource received");
                        Ok(LinkPacketOutcome::Resource(d))
                    }
                    None => Ok(LinkPacketOutcome::Handled),
                }
            }
            PacketContext::ResourceProof => {
                // Unencrypted PROOF packet to the link: hash ‖ proof.
                if packet.data.len() != 64 {
                    return Err(MeshError::InvalidPacket("malformed resource proof".into()));
                }
                let hash: [u8; 32] = packet.data[..32].try_into().unwrap();
                link.note_inbound(std::time::Instant::now(), false);
                let mut proved = false;
                for res in link
                    .outgoing_resources
                    .iter_mut()
                    .filter(|r| r.hash == hash)
                {
                    proved |= res.validate_proof(&packet.data);
                }
                if proved {
                    link.outgoing_resources.retain(|r| r.hash != hash);
                    Ok(LinkPacketOutcome::ResourceSent(hash))
                } else {
                    Err(MeshError::InvalidPacket(
                        "resource proof did not verify".into(),
                    ))
                }
            }
            PacketContext::LinkClose => {
                if link.receive_close(packet)? {
                    let id = link.id;
                    links.remove(&id);
                    debug!(link_id = %hex::encode(id), "Link closed by peer");
                }
                Ok(LinkPacketOutcome::Handled)
            }
            _ => Ok(LinkPacketOutcome::Data(link.receive_data(packet)?)),
        }
    }

    /// Initiate a link to an announced destination. The destination's
    /// identity must be known (from its announce). Returns the link id;
    /// the link becomes active when the proof arrives through the runtime.
    pub async fn initiate_link(&self, destination: DestinationHash) -> MeshResult<[u8; 16]> {
        let identity_hash = self
            .identity_for_destination(&destination)
            .await
            .ok_or_else(|| {
                MeshError::NoPeer(format!("destination {destination} has not announced"))
            })?;
        let peer = self
            .peers
            .read()
            .await
            .get(&identity_hash)
            .cloned()
            .ok_or_else(|| {
                MeshError::NoPeer(format!("identity {} unknown", hex::encode(identity_hash)))
            })?;
        let (mut link, request) =
            Link::initiate(&self.identity, destination, Some(peer.signing_key));
        link.set_remote_identity(identity_hash);
        link.set_hops(peer.hops);
        let id = link.id;
        self.links.write().await.insert(id, link);
        self.send_routed(&request).await?;
        debug!(link_id = %hex::encode(id), destination = %destination, "Link request sent");
        Ok(id)
    }

    /// Send link-encrypted data over an active link.
    pub async fn send_on_link(
        &self,
        link_id: &[u8; 16],
        plaintext: &[u8],
        context: PacketContext,
    ) -> MeshResult<()> {
        let packet = {
            let mut links = self.links.write().await;
            let link = links.get_mut(link_id).ok_or_else(|| {
                MeshError::InvalidPacket(format!("no link {}", hex::encode(link_id)))
            })?;
            if !link.is_active() {
                return Err(MeshError::LinkStateError {
                    expected: "active".into(),
                    actual: link.state.to_string(),
                });
            }
            link.packets_sent += 1;
            link.note_outbound(std::time::Instant::now(), false);
            link.data_packet(plaintext, context)?
        };
        self.send_on_interfaces(&packet).await
    }

    /// One pass of the link watchdog over every link (`RNS.Link.
    /// __watchdog_job`, driven by the runtime tick instead of a thread per
    /// link): sends due keepalives, marks idle links stale, and tears down
    /// links that timed out — in establishment or after the stale grace —
    /// sending `LINKCLOSE` where the reference does.
    pub async fn link_watchdog(&self) -> LinkWatchdogReport {
        let now = std::time::Instant::now();
        let mut report = LinkWatchdogReport::default();
        let mut to_send = Vec::new();
        {
            let mut links = self.links.write().await;
            let mut closed = Vec::new();
            for (id, link) in links.iter_mut() {
                let out = link.watchdog(now);
                if let Some(p) = out.send {
                    if out.closed {
                        report.closes_sent += 1;
                    } else {
                        report.keepalives_sent += 1;
                    }
                    to_send.push(p);
                }
                if out.went_stale {
                    report.went_stale += 1;
                    debug!(link_id = %hex::encode(id), "Link stale: nothing heard for stale_time");
                }
                if out.closed {
                    report.timed_out += 1;
                    info!(link_id = %hex::encode(id), "Link timed out, closed");
                    closed.push(*id);
                }
            }
            for id in closed {
                links.remove(&id);
            }
        }
        for p in to_send {
            if let Err(e) = self.send_on_interfaces(&p).await {
                debug!(error = %e, "Link watchdog send failed");
            }
        }
        report
    }

    /// Test support: shrink a link's timers (see `Link::override_timing`).
    #[cfg(any(test, feature = "test-support"))]
    pub async fn override_link_timing(
        &self,
        link_id: &[u8; 16],
        keepalive: std::time::Duration,
        stale_grace: std::time::Duration,
    ) -> bool {
        match self.links.write().await.get_mut(link_id) {
            Some(l) => {
                l.override_timing(keepalive, stale_grace);
                true
            }
            None => false,
        }
    }

    /// Test support: forget a link without telling the peer, to simulate a
    /// peer that vanished.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn drop_link_silently(&self, link_id: &[u8; 16]) -> bool {
        self.links.write().await.remove(link_id).is_some()
    }

    /// Send `data` over an active link as a Reticulum resource
    /// (`RNS.Resource(data, link)`): advertised now, transferred as the
    /// peer requests parts, proved when it has them all. Returns the
    /// resource hash; `LinkPacketOutcome::ResourceSent` reports the proof.
    pub async fn send_resource(&self, link_id: &[u8; 16], data: &[u8]) -> MeshResult<[u8; 32]> {
        let (hash, adv) = {
            let mut links = self.links.write().await;
            let link = links.get_mut(link_id).ok_or_else(|| {
                MeshError::InvalidPacket(format!("no link {}", hex::encode(link_id)))
            })?;
            if !link.is_active() {
                return Err(MeshError::LinkStateError {
                    expected: "active".into(),
                    actual: link.state.to_string(),
                });
            }
            let (res, adv) = crate::resource::OutgoingResource::new(link, data, true)?;
            let hash = res.hash;
            debug!(link_id = %link.id_hex(), hash = %hex::encode(hash), parts = res.parts(), bytes = data.len(), "Resource advertised");
            link.outgoing_resources.push(res);
            link.note_outbound(std::time::Instant::now(), false);
            (hash, adv)
        };
        self.send_on_interfaces(&adv).await?;
        Ok(hash)
    }

    /// Close a link: send LINKCLOSE and drop it.
    pub async fn close_link(&self, link_id: &[u8; 16]) -> MeshResult<()> {
        let packet = {
            let mut links = self.links.write().await;
            let Some(link) = links.get_mut(link_id) else {
                return Ok(());
            };
            let p = link.close_packet();
            link.close();
            links.remove(link_id);
            p?
        };
        self.send_on_interfaces(&packet).await
    }

    /// State of a link, if known.
    pub async fn link_state(&self, link_id: &[u8; 16]) -> Option<crate::link::LinkState> {
        self.links.read().await.get(link_id).map(|l| l.state)
    }

    /// `(packets_sent, packets_received, rtt_ms, remote_identity)` of a link.
    pub async fn link_counters(
        &self,
        link_id: &[u8; 16],
    ) -> Option<(u64, u64, Option<u64>, Option<[u8; 16]>)> {
        self.links.read().await.get(link_id).map(|l| {
            (
                l.packets_sent,
                l.packets_received,
                l.rtt_ms,
                l.remote_identity,
            )
        })
    }

    /// Ids of links in `Active` state that we did not initiate.
    pub async fn inbound_active_links(&self) -> Vec<[u8; 16]> {
        self.links
            .read()
            .await
            .values()
            .filter(|l| !l.is_initiator && l.is_active())
            .map(|l| l.id)
            .collect()
    }

    /// Test support: run the link handshake with `peer` in-process so that
    /// `self` holds an active initiator link to `peer` and the returned
    /// `Link` is `peer`'s active responder side (for decrypting what
    /// `self` sends). Nothing goes over an interface.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn install_test_link(&self, peer: &MeshIdentity) -> Link {
        let (ours, theirs) = test_handshake(&self.identity, peer);
        let peer_identity = PeerIdentity::from_combined_key(&peer.combined_public_key(), 1)
            .expect("valid peer key");
        self.register_peer(peer_identity, None).await;
        self.links.write().await.insert(ours.id, ours);
        theirs
    }

    /// Test support: the mirror of [`install_test_link`](Self::install_test_link):
    /// `peer` initiates, `self` holds the active responder side (with the
    /// peer identified), and the returned `Link` is `peer`'s initiator side
    /// for producing packets `self`'s runtime will decrypt.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn install_test_link_from(&self, peer: &MeshIdentity) -> Link {
        let (theirs, ours) = test_handshake(peer, &self.identity);
        let peer_identity = PeerIdentity::from_combined_key(&peer.combined_public_key(), 1)
            .expect("valid peer key");
        self.register_peer(peer_identity, None).await;
        self.links.write().await.insert(ours.id, ours);
        theirs
    }

    /// Test support: link two nodes in-process — `a` initiator, `b`
    /// responder — each holding its own side, each registered as the
    /// other's peer. Data between them then travels over their interfaces
    /// as link packets. Returns the link id.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn link_test_nodes(a: &MeshNode, b: &MeshNode) -> [u8; 16] {
        let (ours, theirs) = test_handshake(&a.identity, &b.identity);
        let id = ours.id;
        a.register_peer(
            PeerIdentity::from_combined_key(&b.identity.combined_public_key(), 1).unwrap(),
            None,
        )
        .await;
        b.register_peer(
            PeerIdentity::from_combined_key(&a.identity.combined_public_key(), 1).unwrap(),
            None,
        )
        .await;
        a.links.write().await.insert(id, ours);
        b.links.write().await.insert(id, theirs);
        id
    }

    /// Look up a registered peer by address string (hex-encoded destination hash).
    ///
    /// Returns `None` if the peer hasn't been registered (via announce or
    /// prior handshake). Use `register_peer()` first.
    pub async fn peer_by_address(&self, address: &str) -> Option<PeerIdentity> {
        let dest = DestinationHash::from_hex(address).ok()?;
        self.peers.read().await.get(&dest.0).cloned()
    }

    /// Establish a link using an address string.
    ///
    /// Resolves the address to a registered `PeerIdentity`, initiates the
    /// handshake, and negotiates capabilities. The peer must have been
    /// previously registered via `register_peer()` (typically from an
    /// announce packet).
    ///
    /// This is the primary entry point for bridge code that only has an
    /// address string rather than a full `MeshIdentity`.
    pub async fn establish_link_by_address(
        &self,
        peer_address: &str,
        _our_policy: &CapabilityPolicy,
        _our_request: &CapabilityRequest,
        _their_request: &CapabilityRequest,
    ) -> MeshResult<NegotiationResult> {
        let dest = DestinationHash::from_hex(peer_address).map_err(|_| {
            MeshError::InvalidPacket(format!("invalid peer address: {}", peer_address))
        })?;

        let peer_identity = self
            .peers
            .read()
            .await
            .get(&dest.0)
            .cloned()
            .ok_or_else(|| {
                MeshError::NoPeer(format!(
                    "peer {} not found in registry — has it announced?",
                    peer_address
                ))
            })?;

        // Initiate the handshake from our side. The peer's identity
        // Ed25519 key (from its announce) is what will verify the proof.
        let (link, packet) = Link::initiate(&self.identity, dest, Some(peer_identity.signing_key));

        // Send the LinkRequest packet to the peer
        self.send_on_interfaces(&packet).await?;

        // NOTE: In the current synchronous test harness, Link::accept() is
        // called locally. In the async mesh runtime, the responder's
        // LinkProof arrives via the packet dispatcher. For now we store the
        // pending link and return a "pending" result — the runtime's inbound
        // handler will complete the handshake when the proof arrives.
        info!(
            link_id = %link.id_hex(),
            peer = peer_address,
            "Link request sent, awaiting proof"
        );

        self.links.write().await.insert(link.id, link);

        // Return a partial result — the link is Pending until the proof arrives.
        // Grants will be populated when the runtime completes the handshake.
        Ok(NegotiationResult {
            initiator_grants: vec![],
            responder_grants: vec![],
            denied: vec![],
            effective_tier: zp_core::TrustTier::Tier0,
        })
    }

    /// Establish a link with capability negotiation.
    ///
    /// Performs the 3-packet handshake with a peer, then negotiates
    /// capabilities based on the provided policy and request.
    ///
    /// Returns the negotiation result. The link (with stored grants)
    /// is added to the node's active links.
    pub async fn establish_link(
        &self,
        peer: &MeshIdentity,
        our_policy: &CapabilityPolicy,
        our_request: &CapabilityRequest,
        their_request: &CapabilityRequest,
    ) -> MeshResult<NegotiationResult> {
        let peer_dest = Destination::agent(&peer.combined_public_key()).hash;

        // Step 1: Initiate the handshake
        let (mut link, request) =
            Link::initiate(&self.identity, peer_dest, Some(peer.signing_public_key()));
        link.set_remote_identity(peer.identity_hash());

        // Step 2: Peer accepts (in a real deployment this goes over the wire)
        let (mut peer_link, proof) = Link::accept(peer, &request)?;

        // Step 3: Validate the proof; the RTT packet activates the peer side.
        let rtt = link.validate_proof(&proof)?;
        peer_link.receive_rtt(&rtt)?;

        // Step 4: Negotiate capabilities on the active link
        let receipt_id = format!("link-{}", hex::encode(link.id));
        let result =
            link.negotiate_capabilities(our_policy, our_request, their_request, &receipt_id)?;

        info!(
            link_id = %link.id_hex(),
            local_grants = result.initiator_grants.len(),
            remote_grants = result.responder_grants.len(),
            denied = result.denied.len(),
            effective_tier = ?result.effective_tier,
            "Link established with capabilities"
        );

        // Store the link
        self.links.write().await.insert(link.id, link);

        Ok(result)
    }

    /// Get a snapshot of active link capabilities for a given peer.
    pub async fn link_grants_for_peer(
        &self,
        peer_address: &str,
    ) -> Option<(
        Vec<zp_core::capability_grant::CapabilityGrant>,
        Vec<zp_core::capability_grant::CapabilityGrant>,
    )> {
        let links = self.links.read().await;
        let identity = DestinationHash::from_hex(peer_address).ok()?.0;
        let agent_dest = Destination::agent_for_identity(&identity).hash;
        links
            .values()
            .find(|l| {
                l.is_active()
                    && (l.remote_identity == Some(identity) || l.remote_destination == agent_dest)
            })
            .map(|l| (l.local_grants.clone(), l.remote_grants.clone()))
    }

    /// Get the next sequence number.
    async fn next_seq(&self) -> u64 {
        let mut seq = self.sequence.write().await;
        *seq += 1;
        *seq
    }

    /// Send a packet out on all suitable interfaces.
    async fn send_on_interfaces(&self, packet: &Packet) -> MeshResult<()> {
        let interfaces = self.interfaces.read().await;
        if interfaces.is_empty() {
            return Err(MeshError::NoInterfaces);
        }

        let mut sent = false;
        for iface in interfaces.iter() {
            if iface.is_online() && iface.config().enabled {
                let wire_size = packet.wire_size();
                if wire_size <= iface.config().mtu {
                    match iface.send(packet).await {
                        Ok(()) => {
                            sent = true;
                            debug!(
                                interface = %iface.config().name,
                                size = wire_size,
                                "Packet sent"
                            );
                        }
                        Err(e) => {
                            warn!(
                                interface = %iface.config().name,
                                error = %e,
                                "Send failed on interface"
                            );
                        }
                    }
                } else {
                    debug!(
                        interface = %iface.config().name,
                        wire_size,
                        mtu = iface.config().mtu,
                        "Packet too large for interface, skipping"
                    );
                }
            }
        }

        if sent {
            Ok(())
        } else {
            Err(MeshError::InterfaceError("no interface could send".into()))
        }
    }

    // =========================================================================
    // Phase 3: Policy Propagation
    // =========================================================================

    /// Broadcast a policy advertisement to all known peers.
    ///
    /// Builds a signed PolicyAdvertisement envelope and sends it
    /// to every registered peer over all attached interfaces.
    pub async fn advertise_policies(
        &self,
        modules: Vec<PolicyModuleInfo>,
        our_tier: u8,
    ) -> MeshResult<()> {
        let peers = self.peers.read().await;
        let peer_hashes: Vec<[u8; 16]> = peers.keys().copied().collect();
        drop(peers);

        if peer_hashes.is_empty() {
            debug!("No peers to advertise policies to");
            return Ok(());
        }

        let ad = PolicyAdvertisement {
            modules,
            sender_tier: our_tier,
        };

        let seq = self.next_seq().await;
        let envelope = MeshEnvelope::policy_advertisement(&self.identity, &ad, seq)?;
        let envelope_bytes = envelope.to_msgpack()?;

        for dest_hash in &peer_hashes {
            if let Err(e) = self
                .send_to_peer(dest_hash, &envelope_bytes, PacketContext::Receipt)
                .await
            {
                warn!(
                    peer = %hex::encode(dest_hash),
                    error = %e,
                    "Failed to send policy advertisement to peer"
                );
            }
        }

        info!(
            peer_count = peer_hashes.len(),
            "Policy advertisement broadcast complete"
        );

        Ok(())
    }

    /// Send a policy pull request to a specific peer.
    ///
    /// Requests the given content hashes from the peer. The peer will
    /// respond with a PolicyPullResponse followed by PolicyChunks.
    pub async fn request_policies(
        &self,
        peer: &[u8; 16],
        hashes: Vec<String>,
        our_tier: u8,
    ) -> MeshResult<()> {
        let pull_request = PolicyPullRequest {
            content_hashes: hashes,
            requester_tier: our_tier,
        };

        let payload = rmp_serde::to_vec_named(&pull_request)
            .map_err(|e| MeshError::Serialization(e.to_string()))?;
        let seq = self.next_seq().await;
        let envelope = MeshEnvelope::new(
            &self.identity,
            crate::envelope::EnvelopeType::PolicyPullRequest,
            payload,
            seq,
        )?;
        let envelope_bytes = envelope.to_msgpack()?;

        self.send_to_peer(peer, &envelope_bytes, PacketContext::Receipt)
            .await?;

        debug!(
            peer = %hex::encode(peer),
            "Policy pull request sent"
        );

        Ok(())
    }

    /// Propose a set of policies to govern a link with a peer.
    ///
    /// Sends a PolicyProposal envelope. The peer should reply with a PolicyVote.
    pub async fn propose_policy_agreement(
        &self,
        peer: &[u8; 16],
        hashes: Vec<String>,
        our_tier: u8,
    ) -> MeshResult<String> {
        let proposal_id = policy_sync::new_proposal_id();

        let proposal = PolicyProposal {
            proposal_id: proposal_id.clone(),
            proposed_hashes: hashes,
            proposer_tier: our_tier,
        };

        let payload = rmp_serde::to_vec_named(&proposal)
            .map_err(|e| MeshError::Serialization(e.to_string()))?;
        let seq = self.next_seq().await;
        let envelope = MeshEnvelope::new(
            &self.identity,
            crate::envelope::EnvelopeType::PolicyProposal,
            payload,
            seq,
        )?;
        let envelope_bytes = envelope.to_msgpack()?;

        self.send_to_peer(peer, &envelope_bytes, PacketContext::Receipt)
            .await?;

        info!(
            proposal_id = %proposal_id,
            peer = %hex::encode(peer),
            "Policy proposal sent"
        );

        Ok(proposal_id)
    }

    /// Handle an inbound policy-related envelope.
    ///
    /// Routes to the correct handler based on envelope type.
    /// Stores state in `peer_policies`, `active_transfers`, or `policy_agreements`.
    pub async fn handle_policy_envelope(
        &self,
        envelope: &MeshEnvelope,
        sender_hash: &[u8; 16],
    ) -> MeshResult<()> {
        match envelope.envelope_type {
            crate::envelope::EnvelopeType::PolicyAdvertisement => {
                let ad: PolicyAdvertisement = rmp_serde::from_slice(&envelope.payload)
                    .map_err(|e| MeshError::Serialization(e.to_string()))?;
                info!(
                    sender = %hex::encode(sender_hash),
                    module_count = ad.modules.len(),
                    "Received policy advertisement"
                );
                self.peer_policies.write().await.insert(*sender_hash, ad);
            }
            crate::envelope::EnvelopeType::PolicyChunk => {
                let chunk: PolicyChunk = rmp_serde::from_slice(&envelope.payload)
                    .map_err(|e| MeshError::Serialization(e.to_string()))?;
                let hash = chunk.content_hash.clone();
                let mut transfers = self.active_transfers.write().await;
                let state = transfers.entry(hash.clone()).or_insert_with(|| {
                    TransferState::new(chunk.content_hash.clone(), 0, chunk.total_chunks)
                });
                state.receive_chunk(&chunk);

                if state.is_complete() {
                    info!(
                        content_hash = %hash,
                        "Policy chunk transfer complete"
                    );
                }
            }
            crate::envelope::EnvelopeType::PolicyAgreement => {
                let agreement: PolicyAgreement = rmp_serde::from_slice(&envelope.payload)
                    .map_err(|e| MeshError::Serialization(e.to_string()))?;
                info!(
                    sender = %hex::encode(sender_hash),
                    enforced = agreement.enforced.len(),
                    "Received policy agreement"
                );
                self.policy_agreements
                    .write()
                    .await
                    .insert(*sender_hash, agreement);
            }
            _ => {
                debug!(
                    envelope_type = ?envelope.envelope_type,
                    "Unhandled envelope type in policy handler"
                );
            }
        }
        Ok(())
    }

    /// Remove incomplete transfers older than `max_age`.
    pub async fn cleanup_stale_transfers(&self, max_age: chrono::Duration) {
        let cutoff = Utc::now() - max_age;
        let mut transfers = self.active_transfers.write().await;
        let before = transfers.len();
        transfers.retain(|_hash, state| state.started_at > cutoff);
        let removed = before - transfers.len();
        if removed > 0 {
            info!(removed, "Cleaned up stale policy transfers");
        }
    }

    /// Get a snapshot of the policy advertisement from a specific peer.
    pub async fn peer_policy_advertisement(&self, peer: &[u8; 16]) -> Option<PolicyAdvertisement> {
        self.peer_policies.read().await.get(peer).cloned()
    }

    /// Get a snapshot of the policy agreement with a specific peer.
    pub async fn peer_policy_agreement(&self, peer: &[u8; 16]) -> Option<PolicyAgreement> {
        self.policy_agreements.read().await.get(peer).cloned()
    }

    /// Check if a chunked transfer is complete.
    pub async fn is_transfer_complete(&self, content_hash: &str) -> bool {
        self.active_transfers
            .read()
            .await
            .get(content_hash)
            .map(|s| s.is_complete())
            .unwrap_or(false)
    }

    // =========================================================================
    // Phase 3 Step 2: Capability Delegation
    // =========================================================================

    /// Send a delegation envelope to a specific peer.
    ///
    /// Wraps a `CapabilityGrant` (the delegated child grant) in a signed
    /// Delegation envelope and sends it to the specified peer.
    pub async fn send_delegation(
        &self,
        peer: &[u8; 16],
        grant: &zp_core::CapabilityGrant,
    ) -> MeshResult<()> {
        let compact = crate::envelope::CompactDelegation::from_grant(grant);
        let seq = self.next_seq().await;
        let envelope = MeshEnvelope::delegation(&self.identity, &compact, seq)?;

        let packet_data = envelope.to_msgpack()?;

        info!(
            grant_id = %grant.id,
            depth = grant.delegation_depth,
            "Sending delegation to peer"
        );

        self.send_to_peer(peer, &packet_data, PacketContext::Receipt)
            .await
    }

    /// Handle an inbound delegation envelope from a peer.
    ///
    /// Deserializes the grant, stores it in the delegation chains map,
    /// and returns the grant for further processing.
    pub async fn handle_delegation_envelope(
        &self,
        envelope: &MeshEnvelope,
    ) -> MeshResult<zp_core::CapabilityGrant> {
        let compact = envelope.extract_delegation()?;
        let grant = compact.to_grant();

        debug!(
            grant_id = %grant.id,
            depth = grant.delegation_depth,
            "Received delegation from peer"
        );

        // Store in our delegation chains
        let leaf_id = grant.id.clone();
        self.delegation_chains
            .write()
            .await
            .insert(leaf_id, vec![grant.clone()]);

        Ok(grant)
    }

    /// Store a full delegation chain received from a peer.
    ///
    /// The chain should be ordered root → leaf. It is verified before storage.
    pub async fn store_delegation_chain(
        &self,
        chain: Vec<zp_core::CapabilityGrant>,
    ) -> MeshResult<()> {
        // Verify the chain
        let verified = zp_core::DelegationChain::verify(chain.clone(), false)
            .map_err(|e| MeshError::InvalidPacket(format!("invalid delegation chain: {}", e)))?;

        let leaf_id = verified.leaf().id.clone();

        info!(
            leaf_id = %leaf_id,
            depth = verified.current_depth(),
            chain_len = verified.len(),
            "Delegation chain stored"
        );

        self.delegation_chains.write().await.insert(leaf_id, chain);

        Ok(())
    }

    /// Get a stored delegation chain by the leaf grant ID.
    pub async fn get_delegation_chain(
        &self,
        leaf_grant_id: &str,
    ) -> Option<Vec<zp_core::CapabilityGrant>> {
        self.delegation_chains
            .read()
            .await
            .get(leaf_grant_id)
            .cloned()
    }

    /// List all stored delegation chain leaf IDs.
    pub async fn delegation_chain_ids(&self) -> Vec<String> {
        self.delegation_chains
            .read()
            .await
            .keys()
            .cloned()
            .collect()
    }

    // =========================================================================
    // Phase 3 Step 3: Collective Audit
    // =========================================================================

    /// Send an audit challenge to a specific peer.
    ///
    /// Wraps an `AuditChallenge` in a signed envelope and sends it.
    pub async fn send_audit_challenge(
        &self,
        peer: &[u8; 16],
        challenge: &zp_audit::AuditChallenge,
    ) -> MeshResult<()> {
        let seq = self.next_seq().await;
        let envelope = MeshEnvelope::audit_challenge(&self.identity, challenge, seq)?;
        let packet_data = envelope.to_msgpack()?;

        info!(
            challenge_id = %challenge.id,
            peer = %hex::encode(peer),
            "Sending audit challenge"
        );

        self.send_to_peer(peer, &packet_data, PacketContext::Receipt)
            .await
    }

    /// Send an audit response to a specific peer.
    ///
    /// Wraps an `AuditResponse` in a signed envelope and sends it.
    pub async fn send_audit_response(
        &self,
        peer: &[u8; 16],
        response: &zp_audit::AuditResponse,
    ) -> MeshResult<()> {
        let seq = self.next_seq().await;
        let envelope = MeshEnvelope::audit_response(&self.identity, response, seq)?;
        let packet_data = envelope.to_msgpack()?;

        debug!(
            challenge_id = %response.challenge_id,
            entries = response.entries.len(),
            "Sending audit response"
        );

        self.send_to_peer(peer, &packet_data, PacketContext::Receipt)
            .await
    }

    /// Broadcast a peer audit attestation to all known peers.
    ///
    /// After verifying a peer's audit chain, share the attestation
    /// with the mesh so others can build a reputation map.
    pub async fn broadcast_audit_attestation(
        &self,
        attestation: &zp_audit::PeerAuditAttestation,
    ) -> MeshResult<()> {
        let peers = self.peers.read().await;
        let peer_hashes: Vec<[u8; 16]> = peers.keys().copied().collect();
        drop(peers);

        if peer_hashes.is_empty() {
            debug!("No peers to broadcast audit attestation to");
            return Ok(());
        }

        let seq = self.next_seq().await;
        let envelope = MeshEnvelope::audit_attestation(&self.identity, attestation, seq)?;
        let envelope_bytes = envelope.to_msgpack()?;

        for dest_hash in &peer_hashes {
            if let Err(e) = self
                .send_to_peer(dest_hash, &envelope_bytes, PacketContext::Receipt)
                .await
            {
                warn!(
                    peer = %hex::encode(dest_hash),
                    error = %e,
                    "Failed to broadcast audit attestation"
                );
            }
        }

        info!(
            attestation_id = %attestation.id,
            peer_count = peer_hashes.len(),
            "Audit attestation broadcast complete"
        );

        Ok(())
    }

    /// Handle an inbound audit-related envelope.
    ///
    /// Routes to the correct handler based on envelope type.
    /// Stores attestations in `peer_audit_attestations`.
    pub async fn handle_audit_envelope(
        &self,
        envelope: &MeshEnvelope,
        sender_hash: &[u8; 16],
    ) -> MeshResult<()> {
        match envelope.envelope_type {
            crate::envelope::EnvelopeType::AuditChallenge => {
                let challenge = envelope.extract_audit_challenge()?;
                info!(
                    challenge_id = %challenge.id,
                    sender = %hex::encode(sender_hash),
                    "Received audit challenge"
                );
                // The caller is responsible for building and sending the response.
                // We just log it here; in a full implementation, we'd invoke
                // the audit store to build a response.
            }
            crate::envelope::EnvelopeType::AuditResponse => {
                let response = envelope.extract_audit_response()?;
                info!(
                    challenge_id = %response.challenge_id,
                    entries = response.entries.len(),
                    sender = %hex::encode(sender_hash),
                    "Received audit response"
                );
                // Verify the chain and produce an attestation
                let attestation =
                    zp_audit::verify_peer_chain(&hex::encode(sender_hash), &response.entries);

                // Store the attestation
                self.peer_audit_attestations
                    .write()
                    .await
                    .entry(*sender_hash)
                    .or_default()
                    .push(attestation);
            }
            crate::envelope::EnvelopeType::AuditAttestation => {
                let attestation = envelope.extract_audit_attestation()?;
                info!(
                    attestation_id = %attestation.id,
                    peer = %attestation.peer,
                    chain_valid = attestation.chain_valid,
                    sender = %hex::encode(sender_hash),
                    "Received audit attestation"
                );
                // Store the attestation under the sender
                self.peer_audit_attestations
                    .write()
                    .await
                    .entry(*sender_hash)
                    .or_default()
                    .push(attestation);
            }
            _ => {
                debug!(
                    envelope_type = ?envelope.envelope_type,
                    "Unhandled envelope type in audit handler"
                );
            }
        }
        Ok(())
    }

    /// Get all audit attestations received from a specific peer.
    pub async fn peer_attestations(&self, peer: &[u8; 16]) -> Vec<zp_audit::PeerAuditAttestation> {
        self.peer_audit_attestations
            .read()
            .await
            .get(peer)
            .cloned()
            .unwrap_or_default()
    }

    /// Store an audit attestation for a peer.
    ///
    /// Used by the pipeline bridge to store attestations produced
    /// from `handle_audit_response` without going through the envelope path.
    pub async fn store_attestation(
        &self,
        peer: &[u8; 16],
        attestation: zp_audit::PeerAuditAttestation,
    ) {
        self.peer_audit_attestations
            .write()
            .await
            .entry(*peer)
            .or_default()
            .push(attestation);
    }

    /// Get all audit attestations across all peers.
    pub async fn all_attestations(&self) -> HashMap<[u8; 16], Vec<zp_audit::PeerAuditAttestation>> {
        self.peer_audit_attestations.read().await.clone()
    }

    // =========================================================================
    // Phase 3 Step 4: Reputation
    // =========================================================================

    /// Record a reputation signal for a peer.
    pub async fn record_reputation_signal(
        &self,
        peer: &[u8; 16],
        signal: crate::reputation::ReputationSignal,
    ) {
        self.peer_reputations
            .write()
            .await
            .entry(*peer)
            .or_default()
            .record(signal);
    }

    /// Compute the current reputation score for a peer.
    pub async fn compute_peer_reputation(
        &self,
        peer: &[u8; 16],
    ) -> crate::reputation::ReputationScore {
        let peer_hex = hex::encode(peer);
        let weights = crate::reputation::ReputationWeights::default();
        let now = chrono::Utc::now();

        let reps = self.peer_reputations.read().await;
        match reps.get(peer) {
            Some(rep) => rep.compute_score(&peer_hex, &weights, now),
            None => {
                let empty = crate::reputation::PeerReputation::new();
                empty.compute_score(&peer_hex, &weights, now)
            }
        }
    }

    /// Compute reputation scores for all known peers.
    pub async fn all_peer_reputations(
        &self,
    ) -> HashMap<[u8; 16], crate::reputation::ReputationScore> {
        let weights = crate::reputation::ReputationWeights::default();
        let now = chrono::Utc::now();
        let reps = self.peer_reputations.read().await;
        let peers = self.peers.read().await;

        let mut scores = HashMap::new();
        for peer_hash in peers.keys() {
            let peer_hex = hex::encode(peer_hash);
            let score = match reps.get(peer_hash) {
                Some(rep) => rep.compute_score(&peer_hex, &weights, now),
                None => {
                    let empty = crate::reputation::PeerReputation::new();
                    empty.compute_score(&peer_hex, &weights, now)
                }
            };
            scores.insert(*peer_hash, score);
        }
        scores
    }

    /// Read-only access to the peer reputations map.
    ///
    /// Returns a read guard for direct score computation with custom weights.
    pub async fn peer_reputations_read(
        &self,
    ) -> tokio::sync::RwLockReadGuard<'_, HashMap<[u8; 16], crate::reputation::PeerReputation>>
    {
        self.peer_reputations.read().await
    }

    /// Broadcast our reputation view of a specific peer to the mesh.
    pub async fn broadcast_reputation_summary(&self, about_peer: &[u8; 16]) -> MeshResult<()> {
        let score = self.compute_peer_reputation(about_peer).await;
        let summary = crate::reputation::CompactReputationSummary::from_score(&score);

        let peers = self.peers.read().await;
        let peer_hashes: Vec<[u8; 16]> = peers.keys().copied().collect();
        drop(peers);

        if peer_hashes.is_empty() {
            debug!("No peers to broadcast reputation summary to");
            return Ok(());
        }

        let seq = self.next_seq().await;
        let envelope = MeshEnvelope::reputation_summary(&self.identity, &summary, seq)?;
        let envelope_bytes = envelope.to_msgpack()?;

        for dest_hash in &peer_hashes {
            if let Err(e) = self
                .send_to_peer(dest_hash, &envelope_bytes, PacketContext::Receipt)
                .await
            {
                warn!(
                    peer = %hex::encode(dest_hash),
                    error = %e,
                    "Failed to broadcast reputation summary"
                );
            }
        }

        info!(
            about_peer = %hex::encode(about_peer),
            grade = %score.grade,
            "Reputation summary broadcast complete"
        );

        Ok(())
    }

    /// Handle an inbound reputation summary envelope.
    pub async fn handle_reputation_envelope(
        &self,
        envelope: &MeshEnvelope,
        sender_hash: &[u8; 16],
    ) -> MeshResult<()> {
        let summary = envelope.extract_reputation_summary()?;
        info!(
            about_peer = %summary.peer,
            grade = %summary.gr,
            score = summary.sc,
            sender = %hex::encode(sender_hash),
            "Received reputation summary"
        );

        self.received_reputation_summaries
            .write()
            .await
            .entry(*sender_hash)
            .or_default()
            .push(summary);

        Ok(())
    }

    /// Get reputation summaries received from a specific peer.
    pub async fn received_summaries_from(
        &self,
        sender: &[u8; 16],
    ) -> Vec<crate::reputation::CompactReputationSummary> {
        self.received_reputation_summaries
            .read()
            .await
            .get(sender)
            .cloned()
            .unwrap_or_default()
    }

    /// Automatically record reputation signals from audit attestation storage.
    ///
    /// Call this after handling audit envelopes to keep reputation in sync.
    pub async fn update_reputation_from_attestations(&self, peer: &[u8; 16]) {
        let attestations = self.peer_attestations(peer).await;
        for att in &attestations {
            let signal = crate::reputation::signal_from_attestation(att);
            self.record_reputation_signal(peer, signal).await;
        }
    }
}

impl std::fmt::Debug for MeshNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MeshNode")
            .field("address", &self.identity.address())
            .field("destination", &self.destination.to_string())
            .finish()
    }
}

#[async_trait]
impl AgentTransport for MeshNode {
    fn address(&self) -> String {
        self.identity.address()
    }

    async fn announce(&self, capabilities: &AgentCapabilities) -> MeshResult<()> {
        // The ZeroPoint envelope (capabilities + anti-replay nonce and
        // timestamp, Seam 8 / Seam 17) rides as Reticulum `app_data`; the
        // Reticulum announce signature covers it.
        let envelope = SignedAnnounce::new(capabilities.clone());
        let app_data = zp_core::canonical_bytes_of(&envelope)
            .map_err(|e| MeshError::Serialization(e.to_string()))?;
        let stamp = self.announce_stamp.read().await.clone();
        let packet = crate::announce::Announce::packet(
            &self.identity,
            &self.destination,
            &app_data,
            stamp.as_ref(),
        )?;

        info!(
            address = %self.identity.address(),
            destination = %self.destination.hash,
            capabilities = capabilities.name,
            stamped = stamp.is_some(),
            "Announcing on mesh"
        );

        self.send_on_interfaces(&packet).await
    }

    async fn send_receipt(
        &self,
        destination: &str,
        receipt: &zp_receipt::Receipt,
    ) -> MeshResult<()> {
        let dest_hash = DestinationHash::from_hex(destination)?;

        // Compact the receipt
        let compact = CompactReceipt::from_receipt(receipt);
        let seq = self.next_seq().await;
        let envelope = MeshEnvelope::receipt(&self.identity, &compact, seq)?;
        let envelope_bytes = envelope.to_msgpack()?;

        debug!(
            receipt_id = %receipt.id,
            destination = destination,
            size = envelope_bytes.len(),
            "Sending receipt over mesh"
        );

        self.send_to_peer(&dest_hash.0, &envelope_bytes, PacketContext::Receipt)
            .await
    }

    async fn broadcast_receipt(&self, receipt: &zp_receipt::Receipt) -> MeshResult<()> {
        let peers = self.peers.read().await;
        let peer_hashes: Vec<[u8; 16]> = peers.keys().copied().collect();
        drop(peers);

        if peer_hashes.is_empty() {
            debug!("No peers to broadcast to");
            return Ok(());
        }

        for dest_hash in peer_hashes {
            let hex = hex::encode(dest_hash);
            if let Err(e) = self.send_receipt(&hex, receipt).await {
                warn!(destination = %hex, error = %e, "Broadcast to peer failed");
            }
        }

        Ok(())
    }

    async fn known_peers(&self) -> Vec<PeerInfo> {
        let peers = self.peers.read().await;
        let caps = self.peer_capabilities.read().await;
        let links = self.links.read().await;
        let announced = self.peer_destinations.read().await;

        peers
            .values()
            .map(|peer| {
                let id = peer.destination_hash;
                let dest = announced
                    .get(&id)
                    .copied()
                    .unwrap_or_else(|| Destination::agent_for_identity(&id).hash);
                // A link is "to this peer" if the peer identified over it
                // (LINKIDENTIFY) or we initiated it to the peer's destination.
                let has_link = links.values().any(|l| {
                    l.is_active()
                        && (l.remote_identity == Some(id)
                            || (l.is_initiator && l.remote_destination == dest))
                });

                PeerInfo {
                    address: peer.address(),
                    hops: peer.hops,
                    last_seen: peer.last_announced,
                    capabilities: caps.get(&id).cloned(),
                    has_link,
                    destination: announced.get(&id).map(|d| d.to_hex()),
                }
            })
            .collect()
    }

    async fn is_reachable(&self, destination: &str) -> bool {
        if let Ok(hash) = DestinationHash::from_hex(destination) {
            self.peers.read().await.contains_key(&hash.0)
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::interface::LoopbackInterface;

    fn test_capabilities() -> AgentCapabilities {
        AgentCapabilities {
            name: "test-agent".into(),
            version: "0.1.0".into(),
            receipt_types: vec!["execution".into(), "intent".into()],
            skills: vec!["shell".into(), "python".into()],
            actor_type: "agent".into(),
            trust_tier: "tier0".into(),
        }
    }

    #[tokio::test]
    async fn known_peers_reports_links_by_identity() {
        let node = MeshNode::new(MeshIdentity::generate());
        let peer = MeshIdentity::generate();
        node.register_peer(
            PeerIdentity::from_combined_key(&peer.combined_public_key(), 1).unwrap(),
            None,
        )
        .await;
        assert!(!node.known_peers().await[0].has_link);
        let _ = node.install_test_link(&peer).await;
        let info = &node.known_peers().await[0];
        assert!(
            info.has_link,
            "an initiator link to the peer's destination counts"
        );
        assert_eq!(
            info.destination, None,
            "no announce seen, so no announced destination"
        );

        // Responder side: a peer that linked to us and identified.
        let other = MeshNode::new(MeshIdentity::generate());
        let initiator = MeshIdentity::generate();
        let _ = other.install_test_link_from(&initiator).await;
        assert!(
            other.known_peers().await[0].has_link,
            "an identified inbound link counts"
        );
    }

    #[tokio::test]
    async fn test_mesh_node_creation() {
        let id = MeshIdentity::generate();
        let node = MeshNode::new(id);
        assert!(!node.address().is_empty());
        assert_eq!(node.address().len(), 32);
    }

    #[tokio::test]
    async fn test_mesh_node_from_signer() {
        let signer = zp_trust::Signer::generate();
        let node = MeshNode::from_signer(&signer).unwrap();

        // The signing public key should match
        let mesh_pub = node.identity().signing_public_key();
        assert_eq!(mesh_pub, signer.public_key());
    }

    #[tokio::test]
    async fn test_announce_on_loopback() {
        let id = MeshIdentity::generate();
        let node = MeshNode::new(id);

        let lo = Arc::new(LoopbackInterface::new());
        node.attach_interface(lo.clone()).await;

        let caps = test_capabilities();
        node.announce(&caps).await.unwrap();

        // The announce should be in the loopback buffer
        let received = lo.recv().await.unwrap();
        assert!(received.is_some());

        let pkt = received.unwrap();
        assert_eq!(pkt.header.packet_type, crate::packet::PacketType::Announce);
    }

    #[tokio::test]
    async fn test_send_receipt_over_mesh() {
        let alice_id = MeshIdentity::generate();
        let bob_id = MeshIdentity::generate();

        let alice_node = MeshNode::new(alice_id);
        let lo = Arc::new(LoopbackInterface::new());
        alice_node.attach_interface(lo.clone()).await;

        // A link to bob (which also registers him as a peer). A dense
        // receipt envelope would fit a single identity-encrypted packet
        // too; the link is installed so this test exercises the link path,
        // which send_to_peer prefers when one is active.
        let mut bob_link = alice_node.install_test_link(&bob_id).await;

        // Create a test receipt
        let receipt = zp_receipt::Receipt::execution("test-agent")
            .status(zp_receipt::Status::Success)
            .trust_grade(zp_receipt::TrustGrade::C)
            .finalize();

        // Send it
        let bob_addr = bob_id.address();
        alice_node.send_receipt(&bob_addr, &receipt).await.unwrap();

        // Verify it arrived on the loopback
        let received = lo.recv().await.unwrap();
        assert!(received.is_some());

        let pkt = received.unwrap();
        assert_eq!(pkt.context, PacketContext::Receipt);
        assert_eq!(
            pkt.header.destination_type,
            crate::destination::DestinationType::Link
        );

        // Decode the envelope and extract the receipt
        let plaintext = bob_link.receive_data(&pkt).unwrap();
        let envelope = MeshEnvelope::from_msgpack(&plaintext).unwrap();
        let compact = envelope.extract_receipt().unwrap();
        assert!(compact.id.starts_with("rcpt-"));
        assert_eq!(compact.st, "success");
        assert_eq!(compact.tg, "C");
    }

    #[tokio::test]
    async fn test_broadcast_receipt() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);
        let lo = Arc::new(LoopbackInterface::new());
        node.attach_interface(lo.clone()).await;

        // Add two peers, each with a link (receipts need one)
        for _ in 0..2 {
            let peer_id = MeshIdentity::generate();
            let _ = node.install_test_link(&peer_id).await;
        }

        let receipt = zp_receipt::Receipt::execution("broadcaster")
            .status(zp_receipt::Status::Success)
            .trust_grade(zp_receipt::TrustGrade::D)
            .finalize();

        node.broadcast_receipt(&receipt).await.unwrap();

        // Should have 2 packets in loopback (one per peer)
        let p1 = lo.recv().await.unwrap();
        let p2 = lo.recv().await.unwrap();
        assert!(p1.is_some());
        assert!(p2.is_some());
    }

    #[tokio::test]
    async fn test_known_peers() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);

        let peer_id = MeshIdentity::generate();
        let peer = PeerIdentity::from_combined_key(&peer_id.combined_public_key(), 3).unwrap();
        let caps = test_capabilities();
        node.register_peer(peer, Some(caps.clone())).await;

        let peers = node.known_peers().await;
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].hops, 3);
        assert!(peers[0].capabilities.is_some());
        assert_eq!(peers[0].capabilities.as_ref().unwrap().name, "test-agent");
    }

    #[tokio::test]
    async fn test_reachability() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);

        let peer_id = MeshIdentity::generate();
        let peer_addr = peer_id.address();
        let peer = PeerIdentity::from_combined_key(&peer_id.combined_public_key(), 1).unwrap();
        node.register_peer(peer, None).await;

        assert!(node.is_reachable(&peer_addr).await);
        assert!(!node.is_reachable("0000000000000000000000000000dead").await);
    }

    #[tokio::test]
    async fn test_no_interfaces_error() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);

        let receipt = zp_receipt::Receipt::execution("test")
            .status(zp_receipt::Status::Success)
            .trust_grade(zp_receipt::TrustGrade::D)
            .finalize();

        let result = node
            .send_receipt("0000000000000000000000000000dead", &receipt)
            .await;
        assert!(result.is_err());
    }

    // ====================================================================
    // Link Establishment with Capability Negotiation (Phase 2 Step 2)
    // ====================================================================

    use crate::capability_exchange::{CapabilityPolicy, CapabilityRequest};
    use zp_core::capability_grant::GrantedCapability;
    use zp_core::policy::TrustTier;

    #[tokio::test]
    async fn test_establish_link_with_capabilities() {
        let alice_id = MeshIdentity::generate();
        let bob_id = MeshIdentity::generate();
        let alice_node = MeshNode::new(alice_id);

        let policy = CapabilityPolicy::allow_all();
        let our_request = CapabilityRequest {
            requested: vec![GrantedCapability::Read {
                scope: vec!["*".to_string()],
            }],
            offered: vec![GrantedCapability::Write {
                scope: vec!["logs/*".to_string()],
            }],
            claimed_tier: TrustTier::Tier1,
        };
        let their_request = CapabilityRequest {
            requested: vec![GrantedCapability::MeshSend {
                destinations: vec!["*".to_string()],
            }],
            offered: vec![GrantedCapability::Read {
                scope: vec!["data/*".to_string()],
            }],
            claimed_tier: TrustTier::Tier1,
        };

        let result = alice_node
            .establish_link(&bob_id, &policy, &our_request, &their_request)
            .await
            .unwrap();

        // We granted MeshSend to peer
        assert!(!result.responder_grants.is_empty());
        // We got Read from peer (they offered Read, we requested Read)
        assert!(!result.initiator_grants.is_empty());

        // Verify the link is stored
        let links = alice_node.links.read().await;
        assert_eq!(links.len(), 1);
        let link = links.values().next().unwrap();
        assert!(link.is_active());
        assert!(!link.remote_grants.is_empty());
    }

    #[tokio::test]
    async fn test_establish_link_deny_all_policy() {
        let alice_id = MeshIdentity::generate();
        let bob_id = MeshIdentity::generate();
        let alice_node = MeshNode::new(alice_id);

        let policy = CapabilityPolicy::deny_all();
        let our_request = CapabilityRequest {
            requested: vec![],
            offered: vec![],
            claimed_tier: TrustTier::Tier0,
        };
        let their_request = CapabilityRequest {
            requested: vec![
                GrantedCapability::Read {
                    scope: vec!["*".to_string()],
                },
                GrantedCapability::Write {
                    scope: vec!["*".to_string()],
                },
            ],
            offered: vec![],
            claimed_tier: TrustTier::Tier2,
        };

        let result = alice_node
            .establish_link(&bob_id, &policy, &our_request, &their_request)
            .await
            .unwrap();

        // Everything denied — link is active but with no grants
        assert!(result.responder_grants.is_empty());
        assert_eq!(result.denied.len(), 2);
        assert_eq!(result.effective_tier, TrustTier::Tier0);
    }

    // ====================================================================
    // Policy Propagation (Phase 3 Step 1)
    // ====================================================================

    use crate::envelope::EnvelopeType;
    use crate::policy_sync::{PolicyAdvertisement, PolicyAgreement, PolicyChunk, PolicyModuleInfo};

    fn sample_policy_info(name: &str) -> PolicyModuleInfo {
        PolicyModuleInfo {
            name: name.to_string(),
            content_hash: blake3::hash(name.as_bytes()).to_hex().to_string(),
            size_bytes: 500,
            min_tier: 0,
        }
    }

    #[tokio::test]
    async fn test_advertise_policies_broadcasts() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);
        let lo = Arc::new(LoopbackInterface::new());
        node.attach_interface(lo.clone()).await;

        // Register two peers
        let mut peer_ids = Vec::new();
        for _ in 0..2 {
            let peer_id = MeshIdentity::generate();
            let peer = PeerIdentity::from_combined_key(&peer_id.combined_public_key(), 1).unwrap();
            node.register_peer(peer, None).await;
            peer_ids.push(peer_id);
        }

        let modules = vec![sample_policy_info("safety_gate")];
        node.advertise_policies(modules, 1).await.unwrap();

        // Should have sent 2 packets (one per peer)
        let p1 = lo.recv().await.unwrap();
        let p2 = lo.recv().await.unwrap();
        assert!(p1.is_some());
        assert!(p2.is_some());

        // Decode one and verify it's a PolicyAdvertisement envelope
        let pkt = p1.unwrap();
        // Packets are identity-encrypted to whichever peer they address.
        let plaintext = peer_ids
            .iter()
            .find_map(|id| id.decrypt(&pkt.data).ok())
            .expect("decrypts for one of the peers");
        let envelope = MeshEnvelope::from_msgpack(&plaintext).unwrap();
        assert_eq!(envelope.envelope_type, EnvelopeType::PolicyAdvertisement);
    }

    #[tokio::test]
    async fn test_request_policies_sends_pull_request() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);
        let lo = Arc::new(LoopbackInterface::new());
        node.attach_interface(lo.clone()).await;

        let peer_id = MeshIdentity::generate();
        let peer = PeerIdentity::from_combined_key(&peer_id.combined_public_key(), 1).unwrap();
        let peer_hash = peer.destination_hash;
        node.register_peer(peer, None).await;

        node.request_policies(&peer_hash, vec!["abc123".to_string()], 1)
            .await
            .unwrap();

        let received = lo.recv().await.unwrap();
        assert!(received.is_some());
        let pkt = received.unwrap();
        let envelope = MeshEnvelope::from_msgpack(&peer_id.decrypt(&pkt.data).unwrap()).unwrap();
        assert_eq!(envelope.envelope_type, EnvelopeType::PolicyPullRequest);
    }

    #[tokio::test]
    async fn test_handle_advertisement_stores_peer_info() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);

        let sender_id = MeshIdentity::generate();
        let sender_hash = [0xABu8; 16];

        let ad = PolicyAdvertisement {
            modules: vec![sample_policy_info("test_policy")],
            sender_tier: 2,
        };

        let envelope = MeshEnvelope::policy_advertisement(&sender_id, &ad, 1).unwrap();
        node.handle_policy_envelope(&envelope, &sender_hash)
            .await
            .unwrap();

        let stored = node.peer_policy_advertisement(&sender_hash).await;
        assert!(stored.is_some());
        let stored = stored.unwrap();
        assert_eq!(stored.modules.len(), 1);
        assert_eq!(stored.modules[0].name, "test_policy");
        assert_eq!(stored.sender_tier, 2);
    }

    #[tokio::test]
    async fn test_propose_policy_agreement_sends_proposal() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);
        let lo = Arc::new(LoopbackInterface::new());
        node.attach_interface(lo.clone()).await;

        let peer_id = MeshIdentity::generate();
        let peer = PeerIdentity::from_combined_key(&peer_id.combined_public_key(), 1).unwrap();
        let peer_hash = peer.destination_hash;
        node.register_peer(peer, None).await;

        let proposal_id = node
            .propose_policy_agreement(&peer_hash, vec!["hash_a".into(), "hash_b".into()], 2)
            .await
            .unwrap();

        assert!(proposal_id.starts_with("pprop-"));

        let received = lo.recv().await.unwrap();
        assert!(received.is_some());
        let pkt = received.unwrap();
        let envelope = MeshEnvelope::from_msgpack(&peer_id.decrypt(&pkt.data).unwrap()).unwrap();
        assert_eq!(envelope.envelope_type, EnvelopeType::PolicyProposal);
    }

    #[tokio::test]
    async fn test_handle_policy_chunk_and_completion() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);
        let sender_id = MeshIdentity::generate();
        let sender_hash = [0xCDu8; 16];

        let data = vec![0xCAu8, 0xFE, 0xBA, 0xBE, 0xDE, 0xAD];
        let content_hash = blake3::hash(&data).to_hex().to_string();

        // Send 2 chunks
        let chunk0 = PolicyChunk {
            content_hash: content_hash.clone(),
            chunk_index: 0,
            total_chunks: 2,
            data: vec![0xCA, 0xFE, 0xBA],
        };
        let chunk1 = PolicyChunk {
            content_hash: content_hash.clone(),
            chunk_index: 1,
            total_chunks: 2,
            data: vec![0xBE, 0xDE, 0xAD],
        };

        let env0 = MeshEnvelope::policy_chunk(&sender_id, &chunk0, 1).unwrap();
        node.handle_policy_envelope(&env0, &sender_hash)
            .await
            .unwrap();
        assert!(!node.is_transfer_complete(&content_hash).await);

        let env1 = MeshEnvelope::policy_chunk(&sender_id, &chunk1, 2).unwrap();
        node.handle_policy_envelope(&env1, &sender_hash)
            .await
            .unwrap();
        assert!(node.is_transfer_complete(&content_hash).await);
    }

    #[tokio::test]
    async fn test_cleanup_stale_transfers() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);

        // Manually insert a stale transfer
        {
            let mut transfers = node.active_transfers.write().await;
            let mut state = TransferState::new("stale_hash".to_string(), 100, 3);
            // Backdate the started_at to make it stale
            state.started_at = Utc::now() - chrono::Duration::hours(2);
            transfers.insert("stale_hash".to_string(), state);

            // Also insert a fresh one
            let fresh = TransferState::new("fresh_hash".to_string(), 100, 3);
            transfers.insert("fresh_hash".to_string(), fresh);
        }

        // Cleanup anything older than 1 hour
        node.cleanup_stale_transfers(chrono::Duration::hours(1))
            .await;

        let transfers = node.active_transfers.read().await;
        assert_eq!(transfers.len(), 1);
        assert!(transfers.contains_key("fresh_hash"));
        assert!(!transfers.contains_key("stale_hash"));
    }

    #[tokio::test]
    async fn test_handle_policy_agreement_stores() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);
        let sender_id = MeshIdentity::generate();
        let sender_hash = [0xEFu8; 16];

        let agreement = PolicyAgreement {
            proposal_id: "pprop-test".to_string(),
            enforced: vec!["hash_a".to_string()],
            rejected: vec!["hash_b".to_string()],
        };

        let payload = rmp_serde::to_vec_named(&agreement).unwrap();
        let envelope =
            MeshEnvelope::new(&sender_id, EnvelopeType::PolicyAgreement, payload, 1).unwrap();

        node.handle_policy_envelope(&envelope, &sender_hash)
            .await
            .unwrap();

        let stored = node.peer_policy_agreement(&sender_hash).await;
        assert!(stored.is_some());
        let stored = stored.unwrap();
        assert_eq!(stored.enforced, vec!["hash_a"]);
        assert_eq!(stored.rejected, vec!["hash_b"]);
    }

    #[tokio::test]
    async fn test_establish_link_empty_negotiation() {
        let alice_id = MeshIdentity::generate();
        let bob_id = MeshIdentity::generate();
        let alice_node = MeshNode::new(alice_id);

        let policy = CapabilityPolicy::allow_all();
        let empty = CapabilityRequest {
            requested: vec![],
            offered: vec![],
            claimed_tier: TrustTier::Tier0,
        };

        let result = alice_node
            .establish_link(&bob_id, &policy, &empty, &empty)
            .await
            .unwrap();

        // No grants requested = no grants issued
        assert!(result.responder_grants.is_empty());
        assert!(result.initiator_grants.is_empty());
        assert!(result.denied.is_empty());

        // But link is still active
        let links = alice_node.links.read().await;
        assert_eq!(links.len(), 1);
        assert!(links.values().next().unwrap().is_active());
    }

    // ====================================================================
    // Phase 3 Step 2: Delegation transport tests
    // ====================================================================

    #[tokio::test]
    async fn test_send_delegation_creates_packet() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);
        let lo = Arc::new(LoopbackInterface::new());
        node.attach_interface(lo.clone()).await;

        let peer_id = MeshIdentity::generate();
        let peer_hash = peer_id.identity_hash();
        // A link, so this test exercises the link path (send_to_peer
        // prefers an active link; a dense delegation envelope would also
        // fit one identity-encrypted packet).
        let mut peer_link = node.install_test_link(&peer_id).await;

        // Create a delegation grant
        let grant = zp_core::CapabilityGrant::new(
            "alice".to_string(),
            "bob".to_string(),
            zp_core::GrantedCapability::Read {
                scope: vec!["data/*".to_string()],
            },
            "receipt_1".to_string(),
        );

        let child = grant
            .delegate(
                "charlie".to_string(),
                zp_core::GrantedCapability::Read {
                    scope: vec!["data/public".to_string()],
                },
                "receipt_2".to_string(),
            )
            .unwrap();

        let result = node.send_delegation(&peer_hash, &child).await;
        assert!(result.is_ok());

        // Verify a packet was sent
        let received = lo.recv().await.unwrap();
        assert!(received.is_some());
        let pkt = received.unwrap();
        let envelope = MeshEnvelope::from_msgpack(&peer_link.receive_data(&pkt).unwrap()).unwrap();
        assert_eq!(envelope.envelope_type, EnvelopeType::Delegation);
    }

    #[tokio::test]
    async fn test_handle_delegation_envelope_stores() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);
        let sender_id = MeshIdentity::generate();

        let grant = zp_core::CapabilityGrant::new(
            "alice".to_string(),
            "bob".to_string(),
            zp_core::GrantedCapability::Read {
                scope: vec!["data/*".to_string()],
            },
            "receipt_1".to_string(),
        );

        let compact = crate::envelope::CompactDelegation::from_grant(&grant);
        let envelope = MeshEnvelope::delegation(&sender_id, &compact, 1).unwrap();

        let received = node.handle_delegation_envelope(&envelope).await.unwrap();
        assert_eq!(received.id, grant.id);

        // Should be stored
        let chain = node.get_delegation_chain(&grant.id).await;
        assert!(chain.is_some());
        assert_eq!(chain.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn test_store_delegation_chain_verifies() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);

        let root = zp_core::CapabilityGrant::new(
            "alice".to_string(),
            "bob".to_string(),
            zp_core::GrantedCapability::Read {
                scope: vec!["data/*".to_string()],
            },
            "receipt_root".to_string(),
        );

        let child = root
            .delegate(
                "charlie".to_string(),
                zp_core::GrantedCapability::Read {
                    scope: vec!["data/public".to_string()],
                },
                "receipt_child".to_string(),
            )
            .unwrap();

        let leaf_id = child.id.clone();
        node.store_delegation_chain(vec![root, child])
            .await
            .unwrap();

        let chain = node.get_delegation_chain(&leaf_id).await;
        assert!(chain.is_some());
        assert_eq!(chain.unwrap().len(), 2);

        let ids = node.delegation_chain_ids().await;
        assert_eq!(ids.len(), 1);
        assert_eq!(ids[0], leaf_id);
    }

    // ====================================================================
    // Phase 3 Step 3: Collective Audit transport tests
    // ====================================================================

    #[tokio::test]
    async fn test_send_audit_challenge_creates_packet() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);
        let lo = Arc::new(LoopbackInterface::new());
        node.attach_interface(lo.clone()).await;

        let peer_id = MeshIdentity::generate();
        let peer = PeerIdentity::from_combined_key(&peer_id.combined_public_key(), 1).unwrap();
        let peer_hash = peer.destination_hash;
        node.register_peer(peer, None).await;

        let challenge = zp_audit::AuditChallenge::recent(5);
        node.send_audit_challenge(&peer_hash, &challenge)
            .await
            .unwrap();

        let received = lo.recv().await.unwrap();
        assert!(received.is_some());
        let pkt = received.unwrap();
        let envelope = MeshEnvelope::from_msgpack(&peer_id.decrypt(&pkt.data).unwrap()).unwrap();
        assert_eq!(envelope.envelope_type, EnvelopeType::AuditChallenge);
    }

    #[tokio::test]
    async fn test_send_audit_response_creates_packet() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);
        let lo = Arc::new(LoopbackInterface::new());
        node.attach_interface(lo.clone()).await;

        let peer_id = MeshIdentity::generate();
        let peer = PeerIdentity::from_combined_key(&peer_id.combined_public_key(), 1).unwrap();
        let peer_hash = peer.destination_hash;
        node.register_peer(peer, None).await;

        let response = zp_audit::AuditResponse {
            challenge_id: "chal-test".to_string(),
            entries: vec![],
            chain_tip: "tip_hash".to_string(),
            total_available: 0,
            has_more: false,
        };
        node.send_audit_response(&peer_hash, &response)
            .await
            .unwrap();

        let received = lo.recv().await.unwrap();
        assert!(received.is_some());
        let pkt = received.unwrap();
        let envelope = MeshEnvelope::from_msgpack(&peer_id.decrypt(&pkt.data).unwrap()).unwrap();
        assert_eq!(envelope.envelope_type, EnvelopeType::AuditResponse);
    }

    #[tokio::test]
    async fn test_handle_audit_response_stores_attestation() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);
        let sender_id = MeshIdentity::generate();
        let sender_hash = [0xAAu8; 16];

        // Build a response with some compact entries
        let response = zp_audit::AuditResponse {
            challenge_id: "chal-abc".to_string(),
            entries: vec![
                zp_audit::CompactAuditEntry {
                    id: "e1".to_string(),
                    ts: 1000,
                    ph: "genesis".to_string(),
                    eh: "hash1".to_string(),
                    ac: "s:test".to_string(),
                    at: "tool".to_string(),
                    pd: "allow".to_string(),
                    pm: "default".to_string(),
                    sg: None,
                },
                zp_audit::CompactAuditEntry {
                    id: "e2".to_string(),
                    ts: 1001,
                    ph: "hash1".to_string(),
                    eh: "hash2".to_string(),
                    ac: "s:test".to_string(),
                    at: "msg".to_string(),
                    pd: "allow".to_string(),
                    pm: "default".to_string(),
                    sg: None,
                },
            ],
            chain_tip: "hash2".to_string(),
            total_available: 2,
            has_more: false,
        };

        let envelope = MeshEnvelope::audit_response(&sender_id, &response, 1).unwrap();
        node.handle_audit_envelope(&envelope, &sender_hash)
            .await
            .unwrap();

        // Should have stored an attestation
        let attestations = node.peer_attestations(&sender_hash).await;
        assert_eq!(attestations.len(), 1);
        assert!(attestations[0].chain_valid);
        assert_eq!(attestations[0].entries_verified, 2);
    }

    #[tokio::test]
    async fn test_handle_audit_attestation_stores() {
        use chrono::DateTime;
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);
        let sender_id = MeshIdentity::generate();
        let sender_hash = [0xBBu8; 16];

        let attestation = zp_audit::PeerAuditAttestation {
            id: "att-xyz".to_string(),
            peer: "peer-target".to_string(),
            oldest_hash: "aaa".to_string(),
            newest_hash: "bbb".to_string(),
            entries_verified: 10,
            chain_valid: true,
            signatures_valid: 5,
            timestamp: DateTime::from_timestamp(1700000000, 0).unwrap(),
            signature: None,
        };

        let envelope = MeshEnvelope::audit_attestation(&sender_id, &attestation, 1).unwrap();
        node.handle_audit_envelope(&envelope, &sender_hash)
            .await
            .unwrap();

        let stored = node.peer_attestations(&sender_hash).await;
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].id, "att-xyz");
        assert_eq!(stored[0].peer, "peer-target");
        assert!(stored[0].chain_valid);
    }

    #[tokio::test]
    async fn test_broadcast_audit_attestation() {
        use chrono::DateTime;
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);
        let lo = Arc::new(LoopbackInterface::new());
        node.attach_interface(lo.clone()).await;

        // Register two peers
        let mut peer_ids = Vec::new();
        for _ in 0..2 {
            let peer_id = MeshIdentity::generate();
            let peer = PeerIdentity::from_combined_key(&peer_id.combined_public_key(), 1).unwrap();
            node.register_peer(peer, None).await;
            peer_ids.push(peer_id);
        }

        let attestation = zp_audit::PeerAuditAttestation {
            id: "att-broadcast".to_string(),
            peer: "peer-verified".to_string(),
            oldest_hash: "first".to_string(),
            newest_hash: "last".to_string(),
            entries_verified: 3,
            chain_valid: true,
            signatures_valid: 1,
            timestamp: DateTime::from_timestamp(1700000000, 0).unwrap(),
            signature: None,
        };

        node.broadcast_audit_attestation(&attestation)
            .await
            .unwrap();

        // Should have 2 packets (one per peer)
        let p1 = lo.recv().await.unwrap();
        let p2 = lo.recv().await.unwrap();
        assert!(p1.is_some());
        assert!(p2.is_some());

        // Decode one and verify
        let pkt = p1.unwrap();
        // Packets are identity-encrypted to whichever peer they address.
        let plaintext = peer_ids
            .iter()
            .find_map(|id| id.decrypt(&pkt.data).ok())
            .expect("decrypts for one of the peers");
        let envelope = MeshEnvelope::from_msgpack(&plaintext).unwrap();
        assert_eq!(envelope.envelope_type, EnvelopeType::AuditAttestation);
    }

    #[tokio::test]
    async fn test_handle_audit_response_broken_chain() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);
        let sender_id = MeshIdentity::generate();
        let sender_hash = [0xCCu8; 16];

        // Build a response with broken chain links
        let response = zp_audit::AuditResponse {
            challenge_id: "chal-broken".to_string(),
            entries: vec![
                zp_audit::CompactAuditEntry {
                    id: "e1".to_string(),
                    ts: 1000,
                    ph: "genesis".to_string(),
                    eh: "hash1".to_string(),
                    ac: "s:test".to_string(),
                    at: "tool".to_string(),
                    pd: "allow".to_string(),
                    pm: "default".to_string(),
                    sg: None,
                },
                zp_audit::CompactAuditEntry {
                    id: "e2".to_string(),
                    ts: 1001,
                    ph: "TAMPERED".to_string(), // broken link!
                    eh: "hash2".to_string(),
                    ac: "s:test".to_string(),
                    at: "msg".to_string(),
                    pd: "allow".to_string(),
                    pm: "default".to_string(),
                    sg: None,
                },
            ],
            chain_tip: "hash2".to_string(),
            total_available: 2,
            has_more: false,
        };

        let envelope = MeshEnvelope::audit_response(&sender_id, &response, 1).unwrap();
        node.handle_audit_envelope(&envelope, &sender_hash)
            .await
            .unwrap();

        // Attestation should exist but chain_valid should be false
        let attestations = node.peer_attestations(&sender_hash).await;
        assert_eq!(attestations.len(), 1);
        assert!(!attestations[0].chain_valid);
    }

    #[tokio::test]
    async fn test_all_attestations() {
        use chrono::DateTime;
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);
        let sender1 = MeshIdentity::generate();
        let sender2 = MeshIdentity::generate();
        let hash1 = [0x11u8; 16];
        let hash2 = [0x22u8; 16];

        let att1 = zp_audit::PeerAuditAttestation {
            id: "att-1".to_string(),
            peer: "p1".to_string(),
            oldest_hash: "a".to_string(),
            newest_hash: "b".to_string(),
            entries_verified: 1,
            chain_valid: true,
            signatures_valid: 0,
            timestamp: DateTime::from_timestamp(1700000000, 0).unwrap(),
            signature: None,
        };
        let att2 = zp_audit::PeerAuditAttestation {
            id: "att-2".to_string(),
            peer: "p2".to_string(),
            oldest_hash: "c".to_string(),
            newest_hash: "d".to_string(),
            entries_verified: 2,
            chain_valid: true,
            signatures_valid: 1,
            timestamp: DateTime::from_timestamp(1700000000, 0).unwrap(),
            signature: None,
        };

        let env1 = MeshEnvelope::audit_attestation(&sender1, &att1, 1).unwrap();
        let env2 = MeshEnvelope::audit_attestation(&sender2, &att2, 2).unwrap();

        node.handle_audit_envelope(&env1, &hash1).await.unwrap();
        node.handle_audit_envelope(&env2, &hash2).await.unwrap();

        let all = node.all_attestations().await;
        assert_eq!(all.len(), 2);
        assert!(all.contains_key(&hash1));
        assert!(all.contains_key(&hash2));
    }

    // ====================================================================
    // Phase 3 Step 4: Reputation transport tests
    // ====================================================================

    #[tokio::test]
    async fn test_record_and_compute_reputation() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);
        let peer_hash = [0xAAu8; 16];

        // Record some signals
        let n = chrono::Utc::now();
        node.record_reputation_signal(
            &peer_hash,
            crate::reputation::signal_from_receipt("r1", true, n),
        )
        .await;
        node.record_reputation_signal(
            &peer_hash,
            crate::reputation::signal_from_delegation("d1", true, n),
        )
        .await;

        let score = node.compute_peer_reputation(&peer_hash).await;
        assert!(score.score > 0.5);
        assert_eq!(score.positive_signals, 2);
        assert_eq!(score.negative_signals, 0);
    }

    #[tokio::test]
    async fn test_compute_unknown_peer_reputation() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);
        let unknown = [0xFFu8; 16];

        let score = node.compute_peer_reputation(&unknown).await;
        assert_eq!(score.grade, crate::reputation::ReputationGrade::Unknown);
    }

    #[tokio::test]
    async fn test_broadcast_reputation_summary() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);
        let lo = Arc::new(LoopbackInterface::new());
        node.attach_interface(lo.clone()).await;

        // Register a peer
        let peer_id = MeshIdentity::generate();
        let peer = PeerIdentity::from_combined_key(&peer_id.combined_public_key(), 1).unwrap();
        let _peer_hash = peer.destination_hash;
        node.register_peer(peer, None).await;

        // Record some signals about a different peer (the "about" peer)
        let about_hash = [0xBBu8; 16];
        let n = chrono::Utc::now();
        node.record_reputation_signal(
            &about_hash,
            crate::reputation::signal_from_receipt("r1", true, n),
        )
        .await;

        node.broadcast_reputation_summary(&about_hash)
            .await
            .unwrap();

        let received = lo.recv().await.unwrap();
        assert!(received.is_some());
        let pkt = received.unwrap();
        let envelope = MeshEnvelope::from_msgpack(&peer_id.decrypt(&pkt.data).unwrap()).unwrap();
        assert_eq!(
            envelope.envelope_type,
            crate::envelope::EnvelopeType::ReputationSummary
        );
    }

    #[tokio::test]
    async fn test_handle_reputation_envelope_stores() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);
        let sender_id = MeshIdentity::generate();
        let sender_hash = [0xCCu8; 16];

        let summary = crate::reputation::CompactReputationSummary {
            peer: "target_peer".to_string(),
            sc: 0.85,
            gr: "E".to_string(),
            ps: 10,
            ns: 1,
            ts: 1700000000,
        };

        let envelope = MeshEnvelope::reputation_summary(&sender_id, &summary, 1).unwrap();
        node.handle_reputation_envelope(&envelope, &sender_hash)
            .await
            .unwrap();

        let stored = node.received_summaries_from(&sender_hash).await;
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].peer, "target_peer");
        assert!((stored[0].sc - 0.85).abs() < 0.001);
    }

    #[tokio::test]
    async fn test_all_peer_reputations() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);

        // Register two peers
        let peer1_id = MeshIdentity::generate();
        let peer1 = PeerIdentity::from_combined_key(&peer1_id.combined_public_key(), 1).unwrap();
        let hash1 = peer1.destination_hash;
        node.register_peer(peer1, None).await;

        let peer2_id = MeshIdentity::generate();
        let peer2 = PeerIdentity::from_combined_key(&peer2_id.combined_public_key(), 2).unwrap();
        let hash2 = peer2.destination_hash;
        node.register_peer(peer2, None).await;

        // Record signals for peer1 only
        let n = chrono::Utc::now();
        node.record_reputation_signal(
            &hash1,
            crate::reputation::signal_from_receipt("r1", true, n),
        )
        .await;

        let all = node.all_peer_reputations().await;
        assert_eq!(all.len(), 2);
        // Peer1 should have signals, peer2 should be unknown
        assert!(all[&hash1].positive_signals > 0);
        assert_eq!(
            all[&hash2].grade,
            crate::reputation::ReputationGrade::Unknown
        );
    }

    #[tokio::test]
    async fn test_update_reputation_from_attestations() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);
        let peer_hash = [0xDDu8; 16];
        let sender_id = MeshIdentity::generate();

        // Simulate receiving an audit response that creates an attestation
        let response = zp_audit::AuditResponse {
            challenge_id: "chal-rep".to_string(),
            entries: vec![zp_audit::CompactAuditEntry {
                id: "e1".to_string(),
                ts: 1000,
                ph: "genesis".to_string(),
                eh: "hash1".to_string(),
                ac: "s:test".to_string(),
                at: "tool".to_string(),
                pd: "allow".to_string(),
                pm: "default".to_string(),
                sg: None,
            }],
            chain_tip: "hash1".to_string(),
            total_available: 1,
            has_more: false,
        };

        let envelope = MeshEnvelope::audit_response(&sender_id, &response, 1).unwrap();
        node.handle_audit_envelope(&envelope, &peer_hash)
            .await
            .unwrap();

        // Now update reputation from attestations
        node.update_reputation_from_attestations(&peer_hash).await;

        let score = node.compute_peer_reputation(&peer_hash).await;
        // Should have a positive audit signal
        assert!(score.positive_signals > 0);
    }

    #[tokio::test]
    async fn test_store_delegation_chain_rejects_invalid() {
        let node_id = MeshIdentity::generate();
        let node = MeshNode::new(node_id);

        // Create a chain with broken link
        let root = zp_core::CapabilityGrant::new(
            "alice".to_string(),
            "bob".to_string(),
            zp_core::GrantedCapability::Read {
                scope: vec!["*".to_string()],
            },
            "r".to_string(),
        );

        let mut fake_child = zp_core::CapabilityGrant::new(
            "bob".to_string(),
            "charlie".to_string(),
            zp_core::GrantedCapability::Read {
                scope: vec!["*".to_string()],
            },
            "r2".to_string(),
        );
        fake_child.parent_grant_id = Some("wrong-parent-id".to_string());
        fake_child.delegation_depth = 1;

        let result = node.store_delegation_chain(vec![root, fake_child]).await;
        assert!(result.is_err());
    }
}
