//! Mesh link — the Reticulum link handshake (`RNS.Link`), byte for byte.
//!
//! ```text
//! Initiator                                    Destination (responder)
//!     │                                              │
//!     │── LINKREQUEST ──────────────────────────────▶│  data = eph_x25519_pub(32) ‖ eph_ed25519_pub(32) ‖ signalling(3)
//!     │                                              │  link_id = SHA256(hashable part w/o signalling)[..16]
//!     │◀────────────────────── PROOF ctx=LRPROOF ────│  data = sig(64) ‖ eph_x25519_pub(32) ‖ signalling(3)
//!     │                                              │  signed = link_id ‖ dest_eph_pub ‖ dest_identity_ed25519_pub ‖ signalling
//!     │── DATA ctx=LRRTT (link-encrypted) ──────────▶│  msgpack(rtt seconds)
//!     │                                              │
//!     │◀═══════ Token(AES-256-CBC + HMAC) ══════════▶│  key = HKDF(X25519 shared, salt = link_id, L = 64)
//! ```
//!
//! The initiator is anonymous: both its keys are ephemeral. The destination
//! proves its identity by signing with its identity Ed25519 key; its X25519
//! key is ephemeral, so the session has forward secrecy. Once active, the
//! link carries data (`Packet::link_data`, encrypted with the link Token),
//! keepalives (`0xFF` → `0xFE`, unencrypted) and a close (`LINKCLOSE`,
//! encrypted link_id).
//!
//! ## Lifecycle (`RNS.Link.__watchdog_job`)
//!
//! [`Link::watchdog`] is the reference's watchdog as a pure step over an
//! injected `now`, so the runtime drives it on its tick and tests drive it
//! with a clock they control:
//!
//! * `Pending`/`Handshake` for longer than the establishment timeout
//!   (initiator: first-hop 6 s + 6 s × hops; responder: 6 s × hops +
//!   `KEEPALIVE`) → `Closed`, no packet.
//! * `Active`: once the RTT is known, `keepalive = clamp(rtt × 360 / 1.75,
//!   5 s, 360 s)` and `stale_time = 2 × keepalive`. When the link has been
//!   idle (no inbound *or* no outbound) for a keepalive, the initiator sends
//!   `0xFF`, at most once per keepalive; the responder answers `0xFE` if it
//!   has sent nothing for a keepalive. No inbound for `stale_time` →
//!   `Stale`.
//! * `Stale` for `rtt × 4 + 5 s` → `LINKCLOSE` sent, `Closed`. Any inbound
//!   while `Stale` returns the link to `Active`.
//!
//! The initiator does not count an inbound `0xFF` as activity (the
//! reference ignores it); everything else inbound refreshes `last_inbound`.
//!
//! Only `MODE_AES256_CBC` is enabled, as in the reference.

use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signer as DalekSigner, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

use crate::capability_exchange::{
    negotiate, CapabilityPolicy, CapabilityRequest, NegotiationResult,
};
use crate::destination::DestinationHash;
use crate::error::{MeshError, MeshResult};
use crate::identity::{truncated_hash, MeshIdentity};
use crate::packet::{Packet, PacketContext, PacketType, MTU};
use crate::token::Token;
use zp_core::capability_grant::CapabilityGrant;

/// `RNS.Link.ECPUBSIZE` — two 32-byte public keys.
pub const ECPUBSIZE: usize = 64;
/// `RNS.Link.LINK_MTU_SIZE` — the MTU/mode signalling field.
pub const LINK_MTU_SIZE: usize = 3;
/// `RNS.Link.KEYSIZE`.
pub const KEYSIZE: usize = 32;

/// `RNS.Reticulum.DEFAULT_PER_HOP_TIMEOUT`: establishment timeout per hop.
pub const ESTABLISHMENT_TIMEOUT_PER_HOP: Duration = Duration::from_secs(6);
/// `RNS.Link.KEEPALIVE_MAX_RTT`: the RTT at which keepalive hits its maximum.
pub const KEEPALIVE_MAX_RTT: f64 = 1.75;
/// `RNS.Link.KEEPALIVE_TIMEOUT_FACTOR`.
pub const KEEPALIVE_TIMEOUT_FACTOR: u32 = 4;
/// `RNS.Link.STALE_GRACE`.
pub const STALE_GRACE: Duration = Duration::from_secs(5);
/// `RNS.Link.KEEPALIVE_MAX` (and the default before an RTT is known).
pub const KEEPALIVE_MAX: Duration = Duration::from_secs(360);
/// `RNS.Link.KEEPALIVE_MIN`.
pub const KEEPALIVE_MIN: Duration = Duration::from_secs(5);
/// `RNS.Link.STALE_FACTOR`.
pub const STALE_FACTOR: u32 = 2;

/// What the watchdog asks the owner to do after one step.
#[derive(Debug, Default)]
pub struct WatchdogOutcome {
    /// A packet to put on the wire: a keepalive, or the `LINKCLOSE` of a
    /// link that just timed out.
    pub send: Option<Packet>,
    /// The link transitioned to `Closed` in this step (timed out) and can
    /// be dropped by the owner.
    pub closed: bool,
    /// The link transitioned to `Stale` in this step.
    pub went_stale: bool,
}
const MTU_BYTEMASK: u32 = 0x1F_FFFF;
const MODE_BYTEMASK: u8 = 0xE0;

/// `RNS.Link` encryption modes. Only AES-256-CBC is enabled upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum LinkMode {
    Aes128Cbc = 0x00,
    Aes256Cbc = 0x01,
}

impl LinkMode {
    pub const DEFAULT: Self = Self::Aes256Cbc;

    fn from_byte(b: u8) -> MeshResult<Self> {
        match b {
            0x00 => Ok(Self::Aes128Cbc),
            0x01 => Ok(Self::Aes256Cbc),
            m => Err(MeshError::InvalidPacket(format!(
                "link mode {m} not enabled"
            ))),
        }
    }

    fn derived_key_length(self) -> usize {
        match self {
            Self::Aes128Cbc => 32,
            Self::Aes256Cbc => 64,
        }
    }
}

/// `RNS.Link.signalling_bytes(mtu, mode)`: 3 bytes, big-endian, of
/// `(mtu & 0x1FFFFF) + ((mode << 5) & 0xE0) << 16`.
pub fn signalling_bytes(mtu: usize, mode: LinkMode) -> [u8; LINK_MTU_SIZE] {
    let value =
        (mtu as u32 & MTU_BYTEMASK) + (((((mode as u8) << 5) & MODE_BYTEMASK) as u32) << 16);
    let be = value.to_be_bytes();
    [be[1], be[2], be[3]]
}

fn mtu_from_signalling(s: &[u8]) -> usize {
    ((((s[0] as u32) << 16) + ((s[1] as u32) << 8) + s[2] as u32) & MTU_BYTEMASK) as usize
}

fn mode_from_signalling(s: &[u8]) -> MeshResult<LinkMode> {
    LinkMode::from_byte((s[0] & MODE_BYTEMASK) >> 5)
}

/// `RNS.Link.link_id_from_lr_packet`: the truncated hash of the packet's
/// hashable part with any signalling bytes removed, so the link id does
/// not depend on MTU negotiation.
pub fn link_id_from_request_packet(packet: &Packet) -> [u8; 16] {
    let mut hashable = packet.hashable_part();
    if packet.data.len() > ECPUBSIZE {
        let diff = packet.data.len() - ECPUBSIZE;
        hashable.truncate(hashable.len() - diff);
    }
    truncated_hash(&hashable)
}

/// Link state machine (`RNS.Link` status).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinkState {
    /// Request sent (initiator) — waiting for proof.
    Pending,
    /// Keys derived, proof sent (responder) — waiting for RTT.
    Handshake,
    /// Established.
    Active,
    /// Established but nothing heard from the peer for `stale_time`;
    /// torn down after a grace period unless something arrives
    /// (`RNS.Link.STALE`).
    Stale,
    /// Link is being closed.
    Closing,
    /// Link has been closed or timed out.
    Closed,
}

impl std::fmt::Display for LinkState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pending => write!(f, "pending"),
            Self::Handshake => write!(f, "handshake"),
            Self::Active => write!(f, "active"),
            Self::Stale => write!(f, "stale"),
            Self::Closing => write!(f, "closing"),
            Self::Closed => write!(f, "closed"),
        }
    }
}

/// The derived link key (`RNS.Link.derived_key`), zeroised on drop.
#[derive(Clone)]
pub struct SessionKeys {
    key: Vec<u8>,
}

impl SessionKeys {
    /// Raw key bytes (32 or 64, by mode).
    pub fn as_bytes(&self) -> &[u8] {
        &self.key
    }

    fn token(&self) -> MeshResult<Token> {
        Token::new(&self.key)
    }
}

impl std::fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionKeys")
            .field("len", &self.key.len())
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl Drop for SessionKeys {
    fn drop(&mut self) {
        for b in self.key.iter_mut() {
            *b = 0;
        }
    }
}

/// `HKDF-SHA256(ikm = shared, salt = link_id, L = mode key length)`.
fn derive_link_key(
    shared: &[u8; 32],
    link_id: &[u8; 16],
    mode: LinkMode,
) -> MeshResult<SessionKeys> {
    let hk = hkdf::Hkdf::<Sha256>::new(Some(link_id), shared);
    let mut key = vec![0u8; mode.derived_key_length()];
    hk.expand(&[], &mut key)
        .map_err(|e| MeshError::KeyExchangeFailed(e.to_string()))?;
    Ok(SessionKeys { key })
}

/// An encrypted link between two mesh identities.
///
/// Links carry receipts, delegation requests, and guard evaluations
/// between ZeroPoint agents over any physical medium.
pub struct Link {
    /// Unique link identifier (truncated hash of the link request).
    pub id: [u8; 16],
    /// Current state.
    pub state: LinkState,
    /// Our identity hash.
    pub local_identity: DestinationHash,
    /// The destination the link was requested to.
    pub remote_destination: DestinationHash,
    /// The Ed25519 key that signs for the peer: on the initiator, the
    /// destination identity's key; on the responder, the initiator's
    /// ephemeral key.
    pub remote_signing_key: Option<[u8; 32]>,
    /// The peer's identity hash, when known: set by the initiator from the
    /// destination's announce, and on the responder by a `LINKIDENTIFY`
    /// from the (otherwise anonymous) initiator.
    pub remote_identity: Option<[u8; 16]>,
    /// Session key (present from Handshake on).
    pub session_keys: Option<SessionKeys>,
    /// When the link became active.
    pub established_at: Option<DateTime<Utc>>,
    /// Round-trip time measured at establishment, in milliseconds.
    pub rtt_ms: Option<u64>,
    /// Number of packets sent over this link.
    pub packets_sent: u64,
    /// Number of packets received over this link.
    pub packets_received: u64,
    /// Whether we initiated this link.
    pub is_initiator: bool,
    /// Capability grants we hold (from the remote peer to us).
    pub local_grants: Vec<CapabilityGrant>,
    /// Capability grants we issued (from us to the remote peer).
    pub remote_grants: Vec<CapabilityGrant>,
    /// Negotiated link MTU.
    pub mtu: usize,
    /// Encryption mode.
    pub mode: LinkMode,
    /// Resources we are sending on this link (`Link.outgoing_resources`).
    pub outgoing_resources: Vec<crate::resource::OutgoingResource>,
    /// Resources we are receiving on this link (`Link.incoming_resources`).
    pub incoming_resources: Vec<crate::resource::IncomingResource>,

    /// Our ephemeral X25519 secret (until the shared key is derived).
    prv: Option<StaticSecret>,
    /// Our X25519 public key for this link.
    pub_bytes: [u8; 32],
    /// Our Ed25519 key for this link: ephemeral on the initiator; the
    /// identity key on the responder (held only as its public bytes there,
    /// signing is done through [`MeshIdentity`] in [`accept`](Self::accept)).
    sig_prv: Option<SigningKey>,
    sig_pub_bytes: [u8; 32],
    /// The peer's X25519 public key for this link.
    peer_pub_bytes: Option<[u8; 32]>,
    request_time: Instant,

    // ── Lifecycle (`RNS.Link` timing state) ──
    /// Hops to the peer as far as this side knows (1 when unknown).
    hops: u8,
    establishment_timeout: Duration,
    keepalive: Duration,
    stale_time: Duration,
    stale_grace: Duration,
    activated_at: Option<Instant>,
    last_inbound: Option<Instant>,
    last_outbound: Option<Instant>,
    last_keepalive: Option<Instant>,
    stale_since: Option<Instant>,
}

impl std::fmt::Debug for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Link")
            .field("id", &hex::encode(self.id))
            .field("state", &self.state)
            .field("remote_destination", &self.remote_destination)
            .field("is_initiator", &self.is_initiator)
            .field("mtu", &self.mtu)
            .field("mode", &self.mode)
            .finish()
    }
}

impl Link {
    /// Create a new outgoing link (initiator side). Returns the link and the
    /// LINKREQUEST packet to send. `remote_signing_key` is the destination
    /// identity's Ed25519 key, learned from its announce; without it the
    /// proof cannot be verified and [`validate_proof`](Self::validate_proof)
    /// refuses.
    pub fn initiate(
        local: &MeshIdentity,
        remote_destination: DestinationHash,
        remote_signing_key: Option<[u8; 32]>,
    ) -> (Self, Packet) {
        use rand::rngs::OsRng;
        let prv = StaticSecret::random_from_rng(OsRng);
        let pub_bytes = X25519PublicKey::from(&prv).to_bytes();
        let sig_prv = SigningKey::generate(&mut OsRng);
        let sig_pub_bytes = sig_prv.verifying_key().to_bytes();
        let mode = LinkMode::DEFAULT;

        let mut request_data = Vec::with_capacity(ECPUBSIZE + LINK_MTU_SIZE);
        request_data.extend_from_slice(&pub_bytes);
        request_data.extend_from_slice(&sig_pub_bytes);
        request_data.extend_from_slice(&signalling_bytes(MTU, mode));
        let packet = Packet::link_request(remote_destination, request_data)
            .expect("link request is 67 bytes");
        let id = link_id_from_request_packet(&packet);

        let link = Self {
            id,
            state: LinkState::Pending,
            local_identity: DestinationHash(local.identity_hash()),
            remote_destination,
            remote_signing_key,
            remote_identity: None,
            session_keys: None,
            established_at: None,
            rtt_ms: None,
            packets_sent: 0,
            packets_received: 0,
            is_initiator: true,
            local_grants: Vec::new(),
            remote_grants: Vec::new(),
            mtu: MTU,
            mode,
            outgoing_resources: Vec::new(),
            incoming_resources: Vec::new(),
            prv: Some(prv),
            pub_bytes,
            sig_prv: Some(sig_prv),
            sig_pub_bytes,
            peer_pub_bytes: None,
            request_time: Instant::now(),
            hops: 1,
            // `get_first_hop_timeout` (default: one per-hop timeout) plus
            // one per hop; `set_hops` adjusts when the path is known.
            establishment_timeout: ESTABLISHMENT_TIMEOUT_PER_HOP * 2,
            keepalive: KEEPALIVE_MAX,
            stale_time: KEEPALIVE_MAX * STALE_FACTOR,
            stale_grace: STALE_GRACE,
            activated_at: None,
            last_inbound: None,
            last_outbound: Some(Instant::now()),
            last_keepalive: None,
            stale_since: None,
        };

        (link, packet)
    }

    /// Accept an incoming LINKREQUEST (responder side)
    /// (`RNS.Link.validate_request` + `handshake` + `prove`). Returns the
    /// link in `Handshake` state and the LRPROOF packet to send.
    pub fn accept(local: &MeshIdentity, request: &Packet) -> MeshResult<(Self, Packet)> {
        if request.header.packet_type != PacketType::LinkRequest {
            return Err(MeshError::InvalidPacket("not a link request".into()));
        }
        let data = &request.data;
        if data.len() != ECPUBSIZE && data.len() != ECPUBSIZE + LINK_MTU_SIZE {
            return Err(MeshError::InvalidPacket(format!(
                "invalid link request payload size of {} bytes",
                data.len()
            )));
        }
        let mut peer_pub = [0u8; 32];
        let mut peer_sig_pub = [0u8; 32];
        peer_pub.copy_from_slice(&data[..32]);
        peer_sig_pub.copy_from_slice(&data[32..64]);

        let (mtu, mode) = if data.len() == ECPUBSIZE + LINK_MTU_SIZE {
            let s = &data[ECPUBSIZE..];
            (
                mtu_from_signalling(s).max(1).min(MTU_BYTEMASK as usize),
                mode_from_signalling(s)?,
            )
        } else {
            (MTU, LinkMode::DEFAULT)
        };
        let mtu = if mtu == 0 { MTU } else { mtu };

        use rand::rngs::OsRng;
        let prv = StaticSecret::random_from_rng(OsRng);
        let pub_bytes = X25519PublicKey::from(&prv).to_bytes();
        let id = link_id_from_request_packet(request);

        // handshake()
        let shared = prv
            .diffie_hellman(&X25519PublicKey::from(peer_pub))
            .to_bytes();
        let keys = derive_link_key(&shared, &id, mode)?;

        // prove()
        let sig_pub_bytes = local.signing_public_key();
        let signalling = signalling_bytes(mtu, mode);
        let mut signed = Vec::with_capacity(16 + 64 + LINK_MTU_SIZE);
        signed.extend_from_slice(&id);
        signed.extend_from_slice(&pub_bytes);
        signed.extend_from_slice(&sig_pub_bytes);
        signed.extend_from_slice(&signalling);
        let signature = local.sign(&signed);
        let mut proof_data = Vec::with_capacity(64 + 32 + LINK_MTU_SIZE);
        proof_data.extend_from_slice(&signature);
        proof_data.extend_from_slice(&pub_bytes);
        proof_data.extend_from_slice(&signalling);
        let proof =
            Packet::proof_with_context(DestinationHash(id), proof_data, PacketContext::LrProof)?;

        let link = Self {
            id,
            state: LinkState::Handshake,
            local_identity: DestinationHash(local.identity_hash()),
            remote_destination: request.destination,
            remote_signing_key: Some(peer_sig_pub),
            remote_identity: None,
            session_keys: Some(keys),
            established_at: None,
            rtt_ms: None,
            packets_sent: 0,
            packets_received: 0,
            is_initiator: false,
            local_grants: Vec::new(),
            remote_grants: Vec::new(),
            mtu,
            mode,
            outgoing_resources: Vec::new(),
            incoming_resources: Vec::new(),
            prv: None,
            pub_bytes,
            sig_prv: None,
            sig_pub_bytes,
            peer_pub_bytes: Some(peer_pub),
            request_time: Instant::now(),
            hops: request.header.hops.max(1),
            // `ESTABLISHMENT_TIMEOUT_PER_HOP * max(1, hops) + KEEPALIVE`.
            establishment_timeout: ESTABLISHMENT_TIMEOUT_PER_HOP
                * request.header.hops.max(1) as u32
                + KEEPALIVE_MAX,
            keepalive: KEEPALIVE_MAX,
            stale_time: KEEPALIVE_MAX * STALE_FACTOR,
            stale_grace: STALE_GRACE,
            activated_at: None,
            last_inbound: Some(Instant::now()),
            last_outbound: Some(Instant::now()),
            last_keepalive: None,
            stale_since: None,
        };
        Ok((link, proof))
    }

    /// Validate an LRPROOF (initiator side) (`RNS.Link.validate_proof`).
    /// On success the link is `Active` and the LRRTT packet to send is
    /// returned.
    pub fn validate_proof(&mut self, proof: &Packet) -> MeshResult<Packet> {
        if !self.is_initiator || self.state != LinkState::Pending {
            return Err(MeshError::LinkStateError {
                expected: "pending (initiator)".into(),
                actual: self.state.to_string(),
            });
        }
        if proof.header.packet_type != PacketType::Proof
            || proof.context != PacketContext::LrProof
            || proof.destination.0 != self.id
        {
            return Err(MeshError::InvalidPacket("not a proof for this link".into()));
        }
        let data = &proof.data;
        let (body, signalling): (&[u8], Vec<u8>) = match data.len() {
            n if n == 64 + 32 + LINK_MTU_SIZE => {
                let s = &data[96..];
                let mode = mode_from_signalling(s)?;
                if mode != self.mode {
                    return Err(MeshError::InvalidPacket(
                        "invalid link mode in proof".into(),
                    ));
                }
                let mtu = mtu_from_signalling(s);
                self.mtu = if mtu == 0 { MTU } else { mtu };
                (&data[..96], signalling_bytes(self.mtu, mode).to_vec())
            }
            n if n == 64 + 32 => (&data[..], Vec::new()),
            n => {
                return Err(MeshError::InvalidPacket(format!(
                    "invalid link proof size {n}"
                )))
            }
        };
        let signalling: &[u8] = &signalling;

        let Some(remote_key) = self.remote_signing_key else {
            return Err(MeshError::InvalidPacket(
                "destination identity unknown; cannot verify link proof".into(),
            ));
        };
        let mut peer_pub = [0u8; 32];
        peer_pub.copy_from_slice(&body[64..96]);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&body[..64]);

        let mut signed = Vec::with_capacity(16 + 64 + 3);
        signed.extend_from_slice(&self.id);
        signed.extend_from_slice(&peer_pub);
        signed.extend_from_slice(&remote_key);
        signed.extend_from_slice(signalling);
        if !MeshIdentity::verify_with_key(&remote_key, &signed, &sig)? {
            return Err(MeshError::InvalidPacket(
                "link proof signature verification failed".into(),
            ));
        }

        let prv = self.prv.take().ok_or_else(|| MeshError::LinkStateError {
            expected: "ephemeral key present".into(),
            actual: "consumed".into(),
        })?;
        let shared = prv
            .diffie_hellman(&X25519PublicKey::from(peer_pub))
            .to_bytes();
        self.session_keys = Some(derive_link_key(&shared, &self.id, self.mode)?);
        self.peer_pub_bytes = Some(peer_pub);
        self.state = LinkState::Active;
        self.established_at = Some(Utc::now());
        let rtt = self.request_time.elapsed();
        self.rtt_ms = Some(rtt.as_millis() as u64);
        let now = Instant::now();
        self.activate(now);
        // The RTT packet returned below goes straight out (`rtt_packet.send();
        // self.had_outbound()`), and the proof that just arrived is inbound.
        self.note_inbound(now, false);
        self.note_outbound(now, false);

        // RTT packet: msgpack float64 of the RTT in seconds, link-encrypted.
        let mut rtt_data = Vec::with_capacity(9);
        rtt_data.push(0xCB);
        rtt_data.extend_from_slice(&rtt.as_secs_f64().to_be_bytes());
        self.data_packet(&rtt_data, PacketContext::LrRtt)
    }

    /// Handle the LRRTT packet (responder side). On success the link is `Active`.
    pub fn receive_rtt(&mut self, packet: &Packet) -> MeshResult<()> {
        if self.is_initiator || self.state != LinkState::Handshake {
            return Err(MeshError::LinkStateError {
                expected: "handshake (responder)".into(),
                actual: self.state.to_string(),
            });
        }
        if packet.context != PacketContext::LrRtt || packet.destination.0 != self.id {
            return Err(MeshError::InvalidPacket(
                "not an RTT packet for this link".into(),
            ));
        }
        let plaintext = self.decrypt(&packet.data)?;
        let peer_rtt = if plaintext.len() == 9 && plaintext[0] == 0xCB {
            f64::from_be_bytes(plaintext[1..].try_into().unwrap())
        } else {
            0.0
        };
        let measured = self.request_time.elapsed().as_secs_f64();
        self.rtt_ms = Some((measured.max(peer_rtt) * 1000.0) as u64);
        self.state = LinkState::Active;
        self.established_at = Some(Utc::now());
        self.hops = packet.header.hops.max(1);
        self.activate(Instant::now());
        self.note_inbound(Instant::now(), false);
        self.packets_received += 1;
        Ok(())
    }

    // ── Lifecycle ─────────────────────────────────────────────────────

    /// `activated_at` and the RTT-derived keepalive (`__update_keepalive`).
    fn activate(&mut self, now: Instant) {
        self.activated_at = Some(now);
        let rtt = self.rtt_ms.unwrap_or(0) as f64 / 1000.0;
        let secs = (rtt * (KEEPALIVE_MAX.as_secs_f64() / KEEPALIVE_MAX_RTT))
            .min(KEEPALIVE_MAX.as_secs_f64())
            .max(KEEPALIVE_MIN.as_secs_f64());
        self.keepalive = Duration::from_secs_f64(secs);
        self.stale_time = self.keepalive * STALE_FACTOR;
    }

    /// Record inbound activity (`__receive`): refreshes `last_inbound` and
    /// revives a `Stale` link. An initiator ignores the peer's `0xFF`
    /// (`is_initiator_keepalive`), as the reference does.
    pub fn note_inbound(&mut self, now: Instant, is_initiator_keepalive: bool) {
        if self.state == LinkState::Closed || (self.is_initiator && is_initiator_keepalive) {
            return;
        }
        self.last_inbound = Some(now);
        if self.state == LinkState::Stale {
            self.state = LinkState::Active;
            self.stale_since = None;
        }
    }

    /// Record outbound activity (`had_outbound`).
    pub fn note_outbound(&mut self, now: Instant, is_keepalive: bool) {
        self.last_outbound = Some(now);
        if is_keepalive {
            self.last_keepalive = Some(now);
        }
    }

    /// Whether a responder should answer an inbound `0xFF` now: only if it
    /// has sent nothing for a keepalive interval (`__receive`, KEEPALIVE).
    ///
    /// With one RTT of slack, deliberately. The initiator pings exactly one
    /// keepalive after its last send; the responder's last send (its reply
    /// to that) happened one transit later, so the reference's exact gate
    /// `now >= last_outbound + keepalive` fails by microseconds for every
    /// other ping. Unanswered pings put the initiator at the edge of its
    /// stale time, and at the minimum keepalive the stale grace (5 s + 4 ×
    /// RTT) exceeds the next reply's arrival by only two RTTs. The reference
    /// gets away with it because its watchdog's sleeps overshoot; a 5 ms
    /// tick does not. Answering a ping that arrives within an RTT of the
    /// gate costs at most one extra 1-byte packet per keepalive.
    pub fn should_reply_keepalive(&self, now: Instant) -> bool {
        let slack = Duration::from_millis(self.rtt_ms.unwrap_or(0)).max(Duration::from_millis(10));
        !self.is_initiator
            && matches!(self.state, LinkState::Active | LinkState::Stale)
            && self
                .last_outbound
                .map(|t| now + slack >= t + self.keepalive)
                .unwrap_or(true)
    }

    /// Hops to the peer, for the establishment timeout (initiator side,
    /// when the path table knows it).
    pub fn set_hops(&mut self, hops: u8) {
        self.hops = hops.max(1);
        if self.is_initiator {
            self.establishment_timeout =
                ESTABLISHMENT_TIMEOUT_PER_HOP + ESTABLISHMENT_TIMEOUT_PER_HOP * self.hops as u32;
        }
    }

    /// The keepalive interval in force.
    pub fn keepalive(&self) -> Duration {
        self.keepalive
    }

    /// The idle time after which the link is marked stale.
    pub fn stale_time(&self) -> Duration {
        self.stale_time
    }

    /// Time since the last inbound packet (or activation), if active.
    pub fn no_inbound_for(&self, now: Instant) -> Option<Duration> {
        let base = match (self.last_inbound, self.activated_at) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        }?;
        Some(now.saturating_duration_since(base))
    }

    /// Shrink the timers so a test can watch a whole lifecycle in
    /// milliseconds. The ratios the reference fixes (`stale = 2 ×
    /// keepalive`) are kept; the grace is set directly.
    #[cfg(any(test, feature = "test-support"))]
    pub fn override_timing(&mut self, keepalive: Duration, stale_grace: Duration) {
        self.keepalive = keepalive;
        self.stale_time = keepalive * STALE_FACTOR;
        self.stale_grace = stale_grace;
    }

    /// One step of `RNS.Link.__watchdog_job` at `now`. Pure apart from the
    /// link's own state; the owner sends `outcome.send` and drops the link
    /// when `outcome.closed`.
    pub fn watchdog(&mut self, now: Instant) -> WatchdogOutcome {
        let mut out = WatchdogOutcome::default();
        match self.state {
            LinkState::Pending | LinkState::Handshake => {
                if now >= self.request_time + self.establishment_timeout {
                    // Reference: status CLOSED, teardown_reason TIMEOUT, no
                    // teardown packet (nothing to encrypt it under yet on
                    // the initiator; the responder's peer never completed).
                    self.close();
                    out.closed = true;
                }
            }
            LinkState::Active => {
                let last_inbound = match (self.last_inbound, self.activated_at) {
                    (Some(a), Some(b)) => a.max(b),
                    (a, b) => a.or(b).unwrap_or(self.request_time),
                };
                let last_outbound = self.last_outbound.unwrap_or(self.request_time);
                if now >= last_inbound + self.keepalive || now >= last_outbound + self.keepalive {
                    if self.is_initiator
                        && self
                            .last_keepalive
                            .map(|t| now >= t + self.keepalive)
                            .unwrap_or(true)
                    {
                        if let Ok(p) = self.keepalive_packet() {
                            out.send = Some(p);
                            self.note_outbound(now, true);
                        }
                    }
                    if now >= last_inbound + self.stale_time {
                        self.state = LinkState::Stale;
                        self.stale_since = Some(now);
                        out.went_stale = true;
                    }
                }
            }
            LinkState::Stale => {
                let rtt = Duration::from_millis(self.rtt_ms.unwrap_or(0));
                let grace = rtt * KEEPALIVE_TIMEOUT_FACTOR + self.stale_grace;
                let since = self.stale_since.unwrap_or(now);
                if now >= since + grace {
                    // `__teardown_packet()` then CLOSED / TIMEOUT.
                    out.send = self.close_packet().ok();
                    self.close();
                    out.closed = true;
                }
            }
            LinkState::Closing | LinkState::Closed => {}
        }
        out
    }

    /// Encrypt with the link Token.
    pub fn encrypt(&self, plaintext: &[u8]) -> MeshResult<Vec<u8>> {
        let keys = self
            .session_keys
            .as_ref()
            .ok_or_else(|| MeshError::LinkStateError {
                expected: "keys derived".into(),
                actual: self.state.to_string(),
            })?;
        Ok(keys.token()?.encrypt(plaintext))
    }

    /// Encrypt with a caller-chosen IV — conformance vectors only.
    #[cfg(any(test, feature = "test-support"))]
    pub fn encrypt_with_iv(&self, plaintext: &[u8], iv: [u8; 16]) -> MeshResult<Vec<u8>> {
        let keys = self
            .session_keys
            .as_ref()
            .ok_or_else(|| MeshError::LinkStateError {
                expected: "keys derived".into(),
                actual: self.state.to_string(),
            })?;
        Ok(keys.token()?.encrypt_with_iv(plaintext, iv))
    }

    /// Replace the derived key — conformance vectors only, so a link built
    /// here can hold the key the reference derived.
    #[cfg(any(test, feature = "test-support"))]
    pub fn install_session_key_for_test(&mut self, key: &[u8]) {
        self.session_keys = Some(SessionKeys { key: key.to_vec() });
        self.state = LinkState::Active;
    }

    /// Decrypt with the link Token.
    pub fn decrypt(&self, ciphertext: &[u8]) -> MeshResult<Vec<u8>> {
        let keys = self
            .session_keys
            .as_ref()
            .ok_or_else(|| MeshError::LinkStateError {
                expected: "keys derived".into(),
                actual: self.state.to_string(),
            })?;
        keys.token()?.decrypt(ciphertext)
    }

    /// An encrypted DATA packet over this link (`RNS.Packet(link, data, context)`).
    pub fn data_packet(&self, plaintext: &[u8], context: PacketContext) -> MeshResult<Packet> {
        if plaintext.len() > crate::packet::LINK_MDU {
            return Err(MeshError::PacketTooLarge {
                size: plaintext.len(),
                mtu: crate::packet::LINK_MDU,
            });
        }
        Packet::link_data(DestinationHash(self.id), self.encrypt(plaintext)?, context)
    }

    /// Decrypt an inbound DATA packet for this link.
    pub fn receive_data(&mut self, packet: &Packet) -> MeshResult<Vec<u8>> {
        if packet.destination.0 != self.id {
            return Err(MeshError::InvalidPacket(
                "packet is not for this link".into(),
            ));
        }
        let pt = self.decrypt(&packet.data)?;
        self.note_inbound(Instant::now(), false);
        self.packets_received += 1;
        Ok(pt)
    }

    /// Initiator keepalive: `0xFF`, unencrypted (`RNS.Link.send_keepalive`).
    pub fn keepalive_packet(&self) -> MeshResult<Packet> {
        Packet::link_data(
            DestinationHash(self.id),
            vec![0xFF],
            PacketContext::Keepalive,
        )
    }

    /// Responder keepalive reply: `0xFE`.
    pub fn keepalive_reply_packet(&self) -> MeshResult<Packet> {
        Packet::link_data(
            DestinationHash(self.id),
            vec![0xFE],
            PacketContext::Keepalive,
        )
    }

    /// `LINKCLOSE`: the link id, link-encrypted (`RNS.Link.__teardown_packet`).
    pub fn close_packet(&self) -> MeshResult<Packet> {
        self.data_packet(&self.id, PacketContext::LinkClose)
    }

    /// Handle an inbound `LINKCLOSE`; closes the link if it decrypts to our id.
    pub fn receive_close(&mut self, packet: &Packet) -> MeshResult<bool> {
        let pt = self.decrypt(&packet.data)?;
        if pt == self.id {
            self.close();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// `LINKIDENTIFY` (`RNS.Link.identify`): reveal `identity` to the peer
    /// over the encrypted link. Plaintext is `public_key(64) ‖
    /// sign(link_id ‖ public_key)`. Initiator side; the destination already
    /// proved itself in the handshake.
    pub fn identify_packet(&self, identity: &MeshIdentity) -> MeshResult<Packet> {
        if !self.is_active() {
            return Err(MeshError::LinkStateError {
                expected: "active".into(),
                actual: self.state.to_string(),
            });
        }
        let public_key = identity.combined_public_key();
        let mut signed = Vec::with_capacity(16 + 64);
        signed.extend_from_slice(&self.id);
        signed.extend_from_slice(&public_key);
        let signature = identity.sign(&signed);
        let mut plaintext = Vec::with_capacity(64 + 64);
        plaintext.extend_from_slice(&public_key);
        plaintext.extend_from_slice(&signature);
        self.data_packet(&plaintext, PacketContext::LinkIdentify)
    }

    /// Handle a `LINKIDENTIFY`; on a valid signature records the peer's
    /// identity and returns it.
    pub fn receive_identify(
        &mut self,
        packet: &Packet,
    ) -> MeshResult<crate::identity::PeerIdentity> {
        if self.is_initiator {
            return Err(MeshError::InvalidPacket(
                "identify is sent by the initiator, not received by it".into(),
            ));
        }
        let plaintext = self.decrypt(&packet.data)?;
        if plaintext.len() != 64 + 64 {
            return Err(MeshError::InvalidPacket("malformed link identify".into()));
        }
        let mut public_key = [0u8; 64];
        public_key.copy_from_slice(&plaintext[..64]);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&plaintext[64..]);
        let mut signed = Vec::with_capacity(16 + 64);
        signed.extend_from_slice(&self.id);
        signed.extend_from_slice(&public_key);
        let (_, ed) = crate::identity::split_public_key(&public_key);
        if !MeshIdentity::verify_with_key(&ed, &signed, &sig)? {
            return Err(MeshError::SignatureVerificationFailed);
        }
        let peer = crate::identity::PeerIdentity::from_combined_key(&public_key, 0)?;
        self.remote_identity = Some(peer.destination_hash);
        self.note_inbound(Instant::now(), false);
        self.packets_received += 1;
        Ok(peer)
    }

    /// Record the peer's identity hash (initiator side, from the registry).
    pub fn set_remote_identity(&mut self, identity_hash: [u8; 16]) {
        self.remote_identity = Some(identity_hash);
    }

    /// Sign with this link's Ed25519 key (initiator: ephemeral). The
    /// responder signs with its identity, not through the link.
    pub fn sign(&self, message: &[u8]) -> Option<[u8; 64]> {
        self.sig_prv.as_ref().map(|k| k.sign(message).to_bytes())
    }

    /// Our X25519 public key on this link.
    pub fn public_key(&self) -> [u8; 32] {
        self.pub_bytes
    }

    /// Our Ed25519 public key on this link.
    pub fn signing_public_key(&self) -> [u8; 32] {
        self.sig_pub_bytes
    }

    /// The peer's X25519 public key on this link, once known.
    pub fn peer_public_key(&self) -> Option<[u8; 32]> {
        self.peer_pub_bytes
    }

    /// Set the remote peer's Ed25519 signing key (initiator: the destination
    /// identity's key) before [`validate_proof`](Self::validate_proof).
    pub fn set_remote_signing_key(&mut self, key: [u8; 32]) {
        self.remote_signing_key = Some(key);
    }

    /// Negotiate capabilities on this link.
    ///
    /// Called after the handshake is complete. Both sides exchange
    /// capability requests, and the negotiation produces grants
    /// that are stored on the link.
    pub fn negotiate_capabilities(
        &mut self,
        our_policy: &CapabilityPolicy,
        our_request: &CapabilityRequest,
        their_request: &CapabilityRequest,
        receipt_id: &str,
    ) -> MeshResult<NegotiationResult> {
        if self.state != LinkState::Active {
            return Err(MeshError::LinkStateError {
                expected: "active".into(),
                actual: self.state.to_string(),
            });
        }

        let our_address = hex::encode(self.local_identity.0);
        let their_address = hex::encode(self.remote_destination.0);

        let result = negotiate(
            our_policy,
            our_request,
            their_request,
            &our_address,
            &their_address,
            receipt_id,
        );

        self.local_grants = result.initiator_grants.clone();
        self.remote_grants = result.responder_grants.clone();

        Ok(result)
    }

    /// Check whether this link has a specific capability grant for the remote peer.
    pub fn has_remote_grant(&self, capability_name: &str) -> bool {
        self.remote_grants
            .iter()
            .any(|g| g.capability.name() == capability_name)
    }

    /// Check whether this link has a specific capability grant for us.
    pub fn has_local_grant(&self, capability_name: &str) -> bool {
        self.local_grants
            .iter()
            .any(|g| g.capability.name() == capability_name)
    }

    /// Close the link.
    pub fn close(&mut self) {
        self.state = LinkState::Closed;
        self.session_keys = None; // Zeroize via Drop
        self.prv = None;
        self.sig_prv = None;
        self.local_grants.clear();
        self.remote_grants.clear();
        self.outgoing_resources.clear();
        self.incoming_resources.clear();
    }

    /// Whether this link is established and ready for data. A `Stale`
    /// link still is: the reference keeps decrypting on a stale link and
    /// returns it to `ACTIVE` on the first inbound packet.
    pub fn is_active(&self) -> bool {
        matches!(self.state, LinkState::Active | LinkState::Stale) && self.session_keys.is_some()
    }

    /// Hex representation of the link ID.
    pub fn id_hex(&self) -> String {
        hex::encode(self.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::destination::Destination;

    /// Run the three-packet handshake between two in-memory peers.
    fn handshake() -> (Link, Link, MeshIdentity, MeshIdentity) {
        let alice = MeshIdentity::generate();
        let bob = MeshIdentity::generate();
        let bob_dest = Destination::agent(&bob.combined_public_key()).hash;

        let (mut alice_link, request) =
            Link::initiate(&alice, bob_dest, Some(bob.signing_public_key()));
        assert_eq!(alice_link.state, LinkState::Pending);
        assert!(alice_link.is_initiator);

        // Over the wire.
        let request = Packet::from_bytes(&request.to_bytes()).unwrap();
        let (mut bob_link, proof) = Link::accept(&bob, &request).unwrap();
        assert_eq!(bob_link.state, LinkState::Handshake);
        assert_eq!(bob_link.id, alice_link.id);

        let proof = Packet::from_bytes(&proof.to_bytes()).unwrap();
        let rtt = alice_link.validate_proof(&proof).unwrap();
        assert_eq!(alice_link.state, LinkState::Active);

        let rtt = Packet::from_bytes(&rtt.to_bytes()).unwrap();
        bob_link.receive_rtt(&rtt).unwrap();
        assert_eq!(bob_link.state, LinkState::Active);

        (alice_link, bob_link, alice, bob)
    }

    // ── Lifecycle (`__watchdog_job`), with an injected clock ──────────

    #[test]
    fn keepalive_is_derived_from_rtt_within_the_reference_bounds() {
        let (mut a, _, _, _) = handshake();
        // In-process RTT is ~0: clamps to the minimum.
        assert_eq!(a.keepalive(), KEEPALIVE_MIN);
        assert_eq!(a.stale_time(), KEEPALIVE_MIN * STALE_FACTOR);
        // The reference formula: rtt * (360 / 1.75), clamped [5, 360].
        a.rtt_ms = Some(500);
        a.activate(Instant::now());
        assert!((a.keepalive().as_secs_f64() - 500.0 / 1000.0 * (360.0 / 1.75)).abs() < 1e-6);
        a.rtt_ms = Some(3_000);
        a.activate(Instant::now());
        assert_eq!(a.keepalive(), KEEPALIVE_MAX);
    }

    #[test]
    fn establishment_times_out_without_a_packet() {
        let alice = MeshIdentity::generate();
        let bob = MeshIdentity::generate();
        let bob_dest = Destination::agent(&bob.combined_public_key()).hash;
        let (mut pending, request) =
            Link::initiate(&alice, bob_dest, Some(bob.signing_public_key()));
        let t0 = pending.request_time;
        // Initiator: first-hop 6 s + 6 s × 1 hop = 12 s.
        assert_eq!(pending.establishment_timeout, Duration::from_secs(12));
        let out = pending.watchdog(t0 + Duration::from_secs(11));
        assert!(!out.closed && out.send.is_none());
        assert_eq!(pending.state, LinkState::Pending);
        let out = pending.watchdog(t0 + Duration::from_secs(12));
        assert!(
            out.closed,
            "pending link must close at the establishment timeout"
        );
        assert!(
            out.send.is_none(),
            "no LINKCLOSE for a link that never came up"
        );
        assert_eq!(pending.state, LinkState::Closed);

        // Responder: 6 s × hops + KEEPALIVE (360 s).
        let request = Packet::from_bytes(&request.to_bytes()).unwrap();
        let (mut handshake, _) = Link::accept(&bob, &request).unwrap();
        assert_eq!(
            handshake.establishment_timeout,
            Duration::from_secs(6) + KEEPALIVE_MAX
        );
        let t0 = handshake.request_time;
        assert!(!handshake.watchdog(t0 + Duration::from_secs(365)).closed);
        assert!(handshake.watchdog(t0 + Duration::from_secs(366)).closed);
    }

    #[test]
    fn initiator_sends_keepalive_when_idle_once_per_interval() {
        let (mut a, _, _, _) = handshake();
        let t0 = a.activated_at.unwrap();
        let ka = a.keepalive();
        assert!(a.watchdog(t0 + ka / 2).send.is_none());
        let out = a.watchdog(t0 + ka);
        let p = out.send.expect("keepalive due");
        assert_eq!(p.context, PacketContext::Keepalive);
        assert_eq!(p.data, [0xFF]);
        assert!(!out.closed && !out.went_stale);
        // Not again until another interval has passed since that one.
        assert!(a.watchdog(t0 + ka + ka / 2).send.is_none());
        assert!(a.watchdog(t0 + 2 * ka).send.is_some());
    }

    #[test]
    fn responder_never_originates_keepalives_and_replies_only_when_idle() {
        let (_, mut b, _, _) = handshake();
        let t0 = b.activated_at.unwrap();
        let ka = b.keepalive();
        // Outbound nothing for a keepalive: the watchdog stays quiet on the
        // responder (it only ever answers).
        assert!(b.watchdog(t0 + ka).send.is_none());
        // Reply rule: only if nothing was sent for a keepalive.
        b.note_outbound(t0, false);
        assert!(!b.should_reply_keepalive(t0 + ka / 2));
        assert!(b.should_reply_keepalive(t0 + ka));
        let (mut a, _, _, _) = handshake();
        assert!(
            !a.should_reply_keepalive(t0 + 10 * ka),
            "an initiator never replies"
        );
        let before = a.last_inbound;
        a.note_inbound(t0 + 10 * ka, true);
        assert_eq!(
            a.last_inbound, before,
            "an initiator ignores an inbound 0xFF"
        );
        a.note_inbound(t0 + 10 * ka, false);
        assert_eq!(a.last_inbound, Some(t0 + 10 * ka));
    }

    #[test]
    fn stale_then_torn_down_with_a_close_unless_something_arrives() {
        let (mut a, _, _, _) = handshake();
        let t0 = a.activated_at.unwrap();
        let ka = a.keepalive();
        // Keep sending so only the inbound side is idle.
        let out = a.watchdog(t0 + 2 * ka);
        assert!(
            out.went_stale,
            "no inbound for stale_time (2 × keepalive) → stale"
        );
        assert_eq!(a.state, LinkState::Stale);
        assert!(a.is_active(), "a stale link still carries data");
        // Something arrives: back to active.
        a.note_inbound(t0 + 2 * ka + Duration::from_millis(1), false);
        assert_eq!(a.state, LinkState::Active);

        // Now let it go stale and expire: rtt × 4 + STALE_GRACE after.
        let t1 = t0 + 2 * ka + Duration::from_millis(1);
        let out = a.watchdog(t1 + 2 * ka);
        assert!(out.went_stale);
        let stale_at = t1 + 2 * ka;
        let grace =
            Duration::from_millis(a.rtt_ms.unwrap()) * KEEPALIVE_TIMEOUT_FACTOR + STALE_GRACE;
        assert!(
            !a.watchdog(stale_at + grace - Duration::from_millis(1))
                .closed
        );
        let out = a.watchdog(stale_at + grace);
        assert!(out.closed);
        let close = out.send.expect("LINKCLOSE on stale timeout");
        assert_eq!(close.context, PacketContext::LinkClose);
        assert_eq!(a.state, LinkState::Closed);
        assert!(a.session_keys.is_none(), "keys purged on close");
    }

    #[test]
    fn override_timing_keeps_the_stale_ratio() {
        let (mut a, _, _, _) = handshake();
        a.override_timing(Duration::from_millis(100), Duration::from_millis(50));
        assert_eq!(a.keepalive(), Duration::from_millis(100));
        assert_eq!(a.stale_time(), Duration::from_millis(200));
    }

    #[test]
    fn full_handshake_establishes_both_sides() {
        let (a, b, _, _) = handshake();
        assert!(a.is_active() && b.is_active());
        assert_eq!(
            a.session_keys.as_ref().unwrap().as_bytes(),
            b.session_keys.as_ref().unwrap().as_bytes()
        );
        assert_eq!(a.mtu, MTU);
        assert_eq!(b.mtu, MTU);
    }

    #[test]
    fn wire_shapes_match_the_reference() {
        let alice = MeshIdentity::generate();
        let (link, req) = Link::initiate(&alice, DestinationHash([1; 16]), None);
        assert_eq!(req.data.len(), 67);
        assert_eq!(req.to_bytes()[0], 0x02, "LINKREQUEST, single, broadcast");
        assert_eq!(&req.data[64..], &signalling_bytes(500, LinkMode::Aes256Cbc));
        assert_eq!(
            signalling_bytes(500, LinkMode::Aes256Cbc),
            [0x20, 0x01, 0xF4]
        );
        // link id ignores the signalling bytes
        let mut short = req.clone();
        short.data.truncate(64);
        assert_eq!(link_id_from_request_packet(&short), link.id);

        let bob = MeshIdentity::generate();
        let (_, proof) = Link::accept(&bob, &req).unwrap();
        assert_eq!(proof.data.len(), 64 + 32 + 3);
        assert_eq!(proof.to_bytes()[0], 0x0F, "PROOF to a LINK destination");
        assert_eq!(proof.context, PacketContext::LrProof);
        assert_eq!(proof.destination.0, link.id);
    }

    #[test]
    fn data_round_trips_encrypted() {
        let (mut a, mut b, _, _) = handshake();
        let pkt = a
            .data_packet(b"receipt bytes", PacketContext::Receipt)
            .unwrap();
        assert_ne!(pkt.data, b"receipt bytes");
        assert_eq!(pkt.to_bytes()[0], 0x0C, "DATA to a LINK destination");
        let pkt = Packet::from_bytes(&pkt.to_bytes()).unwrap();
        assert_eq!(b.receive_data(&pkt).unwrap(), b"receipt bytes");
        let back = b.data_packet(b"ack", PacketContext::None).unwrap();
        assert_eq!(a.receive_data(&back).unwrap(), b"ack");
    }

    #[test]
    fn identify_reveals_the_initiator_to_the_responder() {
        let (a, mut b, alice, _) = handshake();
        assert_eq!(
            b.remote_identity, None,
            "initiators are anonymous by default"
        );
        let pkt = a.identify_packet(&alice).unwrap();
        assert_eq!(pkt.context, PacketContext::LinkIdentify);
        let peer = b.receive_identify(&pkt).unwrap();
        assert_eq!(peer.destination_hash, alice.identity_hash());
        assert_eq!(b.remote_identity, Some(alice.identity_hash()));
        // A forged identify (signed by someone else) is rejected.
        let mallory = MeshIdentity::generate();
        let mut forged = a.identify_packet(&mallory).unwrap();
        let mut pt = a.decrypt(&forged.data).unwrap();
        pt[..64].copy_from_slice(&alice.combined_public_key());
        forged.data = a.encrypt(&pt).unwrap();
        assert!(b.receive_identify(&forged).is_err());
    }

    #[test]
    fn close_packet_closes_the_peer() {
        let (a, mut b, _, _) = handshake();
        let close = a.close_packet().unwrap();
        assert_eq!(close.context, PacketContext::LinkClose);
        assert!(b.receive_close(&close).unwrap());
        assert_eq!(b.state, LinkState::Closed);
        assert!(b.session_keys.is_none());
    }

    #[test]
    fn proof_from_the_wrong_identity_is_rejected() {
        let alice = MeshIdentity::generate();
        let bob = MeshIdentity::generate();
        let mallory = MeshIdentity::generate();
        let (mut link, req) = Link::initiate(
            &alice,
            DestinationHash([1; 16]),
            Some(bob.signing_public_key()),
        );
        let (_, proof) = Link::accept(&mallory, &req).unwrap();
        assert!(link.validate_proof(&proof).is_err());
        assert_eq!(link.state, LinkState::Pending);
    }

    #[test]
    fn proof_cannot_be_verified_without_the_destination_key() {
        let alice = MeshIdentity::generate();
        let bob = MeshIdentity::generate();
        let (mut link, req) = Link::initiate(&alice, DestinationHash([1; 16]), None);
        let (_, proof) = Link::accept(&bob, &req).unwrap();
        assert!(
            link.validate_proof(&proof).is_err(),
            "no trust-on-first-use"
        );
        link.set_remote_signing_key(bob.signing_public_key());
        assert!(link.validate_proof(&proof).is_ok());
    }

    #[test]
    fn tampered_proof_is_rejected() {
        let alice = MeshIdentity::generate();
        let bob = MeshIdentity::generate();
        let (mut link, req) = Link::initiate(
            &alice,
            DestinationHash([1; 16]),
            Some(bob.signing_public_key()),
        );
        let (_, mut proof) = Link::accept(&bob, &req).unwrap();
        proof.data[70] ^= 1;
        assert!(link.validate_proof(&proof).is_err());
    }

    #[test]
    fn malformed_requests_are_refused() {
        let bob = MeshIdentity::generate();
        let bad = Packet::link_request(DestinationHash([1; 16]), vec![0u8; 80]).unwrap();
        assert!(Link::accept(&bob, &bad).is_err());
        let not_lr =
            Packet::data(DestinationHash([1; 16]), vec![0u8; 64], PacketContext::None).unwrap();
        assert!(Link::accept(&bob, &not_lr).is_err());
    }

    #[test]
    fn keys_are_ephemeral_per_link() {
        let alice = MeshIdentity::generate();
        let (l1, _) = Link::initiate(&alice, DestinationHash([1; 16]), None);
        let (l2, _) = Link::initiate(&alice, DestinationHash([1; 16]), None);
        assert_ne!(l1.public_key(), l2.public_key());
        assert_ne!(l1.signing_public_key(), l2.signing_public_key());
        assert_ne!(l1.public_key(), alice.encryption_public_key());
    }

    // ====================================================================
    // Capability Negotiation on Link (Phase 2 Step 2)
    // ====================================================================

    use crate::capability_exchange::{CapabilityPolicy, CapabilityRequest};
    use zp_core::capability_grant::GrantedCapability;
    use zp_core::policy::TrustTier;

    fn establish_link() -> (Link, Link, MeshIdentity, MeshIdentity) {
        handshake()
    }

    #[test]
    fn test_negotiate_capabilities_on_link() {
        let (mut alice_link, _, _, _) = establish_link();

        let policy = CapabilityPolicy::allow_all();
        let our_request = CapabilityRequest {
            requested: vec![GrantedCapability::Read {
                scope: vec!["*".to_string()],
            }],
            offered: vec![],
            claimed_tier: TrustTier::Tier1,
        };
        let their_request = CapabilityRequest {
            requested: vec![GrantedCapability::Write {
                scope: vec!["logs/*".to_string()],
            }],
            offered: vec![GrantedCapability::Read {
                scope: vec!["*".to_string()],
            }],
            claimed_tier: TrustTier::Tier1,
        };

        let result = alice_link
            .negotiate_capabilities(&policy, &our_request, &their_request, "rcpt-001")
            .unwrap();

        assert!(!result.responder_grants.is_empty());
        assert!(alice_link.has_remote_grant("write"));
        assert!(!result.initiator_grants.is_empty());
        assert!(alice_link.has_local_grant("read"));
    }

    #[test]
    fn test_negotiate_capabilities_deny_all() {
        let (mut alice_link, _, _, _) = establish_link();

        let policy = CapabilityPolicy::deny_all();
        let our_request = CapabilityRequest {
            requested: vec![],
            offered: vec![],
            claimed_tier: TrustTier::Tier0,
        };
        let their_request = CapabilityRequest {
            requested: vec![GrantedCapability::Read {
                scope: vec!["*".to_string()],
            }],
            offered: vec![],
            claimed_tier: TrustTier::Tier1,
        };

        let result = alice_link
            .negotiate_capabilities(&policy, &our_request, &their_request, "rcpt-002")
            .unwrap();

        assert!(result.responder_grants.is_empty());
        assert!(result.initiator_grants.is_empty());
        assert!(!result.denied.is_empty());
        assert!(!alice_link.has_remote_grant("read"));
    }

    #[test]
    fn test_negotiate_requires_active_link() {
        let alice = MeshIdentity::generate();
        let (mut pending_link, _) = Link::initiate(&alice, DestinationHash([2; 16]), None);

        let policy = CapabilityPolicy::allow_all();
        let empty_request = CapabilityRequest {
            requested: vec![],
            offered: vec![],
            claimed_tier: TrustTier::Tier0,
        };

        let result = pending_link.negotiate_capabilities(
            &policy,
            &empty_request,
            &empty_request,
            "rcpt-003",
        );
        assert!(result.is_err(), "Cannot negotiate on a pending link");
    }

    #[test]
    fn test_close_clears_grants() {
        let (mut alice_link, _, _, _) = establish_link();

        let policy = CapabilityPolicy::allow_all();
        let their_request = CapabilityRequest {
            requested: vec![GrantedCapability::Read {
                scope: vec!["*".to_string()],
            }],
            offered: vec![],
            claimed_tier: TrustTier::Tier1,
        };
        let our_request = CapabilityRequest {
            requested: vec![],
            offered: vec![],
            claimed_tier: TrustTier::Tier0,
        };

        alice_link
            .negotiate_capabilities(&policy, &our_request, &their_request, "rcpt-004")
            .unwrap();
        assert!(!alice_link.remote_grants.is_empty());

        alice_link.close();
        assert!(alice_link.local_grants.is_empty());
        assert!(alice_link.remote_grants.is_empty());
        assert!(!alice_link.is_active());
    }

    #[test]
    fn test_negotiate_bilateral_grants_stored() {
        let (mut alice_link, _, _, _) = establish_link();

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

        let result = alice_link
            .negotiate_capabilities(&policy, &our_request, &their_request, "rcpt-005")
            .unwrap();

        assert!(alice_link.has_remote_grant("mesh_send"));
        assert!(alice_link.has_local_grant("read"));
        assert_eq!(alice_link.local_grants.len(), result.initiator_grants.len());
        assert_eq!(
            alice_link.remote_grants.len(),
            result.responder_grants.len()
        );
    }

    #[test]
    fn test_negotiate_empty_preserves_active_link() {
        let (mut alice_link, _, _, _) = establish_link();

        let policy = CapabilityPolicy::allow_all();
        let empty = CapabilityRequest {
            requested: vec![],
            offered: vec![],
            claimed_tier: TrustTier::Tier0,
        };

        let result = alice_link
            .negotiate_capabilities(&policy, &empty, &empty, "rcpt-006")
            .unwrap();

        assert!(result.initiator_grants.is_empty());
        assert!(result.responder_grants.is_empty());
        assert!(alice_link.is_active());
    }

    #[test]
    fn test_has_grant_queries() {
        let (mut alice_link, _, _, _) = establish_link();

        assert!(!alice_link.has_local_grant("read"));
        assert!(!alice_link.has_remote_grant("write"));

        let policy = CapabilityPolicy::allow_all();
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
            claimed_tier: TrustTier::Tier1,
        };

        alice_link
            .negotiate_capabilities(&policy, &our_request, &their_request, "rcpt-007")
            .unwrap();

        assert!(alice_link.has_remote_grant("read"));
        assert!(alice_link.has_remote_grant("write"));
        assert!(!alice_link.has_remote_grant("execute"));
        assert!(!alice_link.has_local_grant("read"));
    }
}
