//! Mesh packet types — the Reticulum wire format, byte for byte.
//!
//! ## Wire Layout (`RNS.Packet.pack` / `unpack`)
//!
//! ```text
//! HEADER_1: flags(1) ‖ hops(1) ‖ destination_hash(16)                   ‖ context(1) ‖ data
//! HEADER_2: flags(1) ‖ hops(1) ‖ transport_id(16) ‖ destination_hash(16) ‖ context(1) ‖ data
//! ```
//!
//! The context byte is **always present**. Bit 5 of the flags byte is the
//! *context flag*, a one-bit field the reference uses to signal that an
//! announce carries a ratchet; it does not govern the context byte.
//!
//! ### Flags byte
//!
//! ```text
//! Bit 7:    IFAC flag (0 = open, 1 = interface-authenticated)
//! Bit 6:    Header type (0 = HEADER_1, 1 = HEADER_2)
//! Bit 5:    Context flag (announce: ratchet present)
//! Bit 4:    Transport type (0 = broadcast, 1 = transport)
//! Bits 3-2: Destination type (00 single, 01 group, 10 plain, 11 link)
//! Bits 1-0: Packet type (00 data, 01 announce, 10 link request, 11 proof)
//! ```
//!
//! Hops start at 0 at the originator and are incremented by each
//! transport node (`RNS.Transport`). `RETICULUM-CONFORMANCE-2026-11` §2
//! records the pre-2026-11-26 drift (optional context byte, hops = 128,
//! MDU = 465, reversed HEADER_2 address order).

use serde::{Deserialize, Serialize};

use crate::destination::{DestinationHash, DestinationType};
use crate::error::{MeshError, MeshResult};
use crate::identity::truncated_hash;

/// `RNS.Reticulum.MTU`.
pub const MTU: usize = 500;
/// Default maximum packet size (alias of [`MTU`]).
pub const DEFAULT_MTU: usize = MTU;
/// `RNS.Reticulum.HEADER_MAXSIZE`: flags + hops + two 16-byte addresses + context.
pub const HEADER_MAXSIZE: usize = 2 + 16 * 2 + 1;
/// `RNS.Reticulum.HEADER_MINSIZE`: flags + hops + one address + context.
pub const HEADER_MINSIZE: usize = 2 + 16 + 1;
/// `RNS.Reticulum.IFAC_MIN_SIZE`.
pub const IFAC_MIN_SIZE: usize = 1;
/// `RNS.Reticulum.MDU` — maximum data in any packet: 464.
pub const MDU: usize = MTU - HEADER_MAXSIZE - IFAC_MIN_SIZE;
/// `RNS.Packet.ENCRYPTED_MDU` — maximum plaintext in an identity-encrypted
/// packet: 383.
pub const ENCRYPTED_MDU: usize = ((MDU - crate::token::Token::OVERHEAD - 32) / 16) * 16 - 1;
/// `RNS.Link.MDU` — maximum plaintext in a link-encrypted packet: 431.
pub const LINK_MDU: usize =
    ((MTU - IFAC_MIN_SIZE - HEADER_MINSIZE - crate::token::Token::OVERHEAD) / 16) * 16 - 1;

/// Maximum data payload in a packet. Alias of [`MDU`], kept for callers.
pub const MAX_DATA_TYPE1: usize = MDU;
/// Maximum data payload in a HEADER_2 packet — the same [`MDU`]; the
/// reference budgets the second address in `HEADER_MAXSIZE`.
pub const MAX_DATA_TYPE2: usize = MDU;

/// `RNS.Transport.PATHFINDER_M` — packets with this many hops are dropped.
pub const MAX_HOPS: u8 = 128;

/// Packet type — the purpose of this packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum PacketType {
    /// Application data.
    Data = 0b00,
    /// Identity announcement (broadcasts public key).
    Announce = 0b01,
    /// Link establishment request.
    LinkRequest = 0b10,
    /// Cryptographic proof (link proof, delivery confirmation).
    Proof = 0b11,
}

impl PacketType {
    pub fn from_bits(bits: u8) -> Option<Self> {
        match bits & 0b11 {
            0b00 => Some(Self::Data),
            0b01 => Some(Self::Announce),
            0b10 => Some(Self::LinkRequest),
            0b11 => Some(Self::Proof),
            _ => None,
        }
    }

    pub fn to_bits(self) -> u8 {
        self as u8
    }
}

/// Propagation (transport) type — how the packet traverses the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum PropagationType {
    /// Flood to all reachable nodes.
    Broadcast = 0,
    /// Forward via transport nodes toward destination.
    Transport = 1,
}

impl PropagationType {
    pub fn from_bit(bit: u8) -> Self {
        if bit & 1 == 1 {
            Self::Transport
        } else {
            Self::Broadcast
        }
    }

    pub fn to_bit(self) -> u8 {
        self as u8
    }
}

/// The context byte (`RNS.Packet` context constants).
///
/// A transparent byte so unknown values survive a parse/serialise round
/// trip. Values `0xF0..=0xF2` are ZeroPoint-private and unassigned in the
/// reference; the reference's own values are `0x00..=0x0E` and `0xFA..=0xFF`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PacketContext(pub u8);

#[allow(non_upper_case_globals)]
impl PacketContext {
    /// Generic data packet.
    pub const None: Self = Self(0x00);
    /// Packet is part of a resource.
    pub const Resource: Self = Self(0x01);
    /// Resource advertisement.
    pub const ResourceAdv: Self = Self(0x02);
    /// Resource part request.
    pub const ResourceReq: Self = Self(0x03);
    /// Resource hashmap update.
    pub const ResourceHmu: Self = Self(0x04);
    /// Resource proof.
    pub const ResourceProof: Self = Self(0x05);
    /// Resource initiator cancel.
    pub const ResourceIcl: Self = Self(0x06);
    /// Resource receiver cancel.
    pub const ResourceRcl: Self = Self(0x07);
    /// Cache request.
    pub const CacheRequest: Self = Self(0x08);
    /// Request.
    pub const Request: Self = Self(0x09);
    /// Response.
    pub const Response: Self = Self(0x0A);
    /// Path response.
    pub const PathResponse: Self = Self(0x0B);
    /// Command.
    pub const Command: Self = Self(0x0C);
    /// Command status.
    pub const CommandStatus: Self = Self(0x0D);
    /// Link channel data.
    pub const Channel: Self = Self(0x0E);
    /// Link keepalive.
    pub const Keepalive: Self = Self(0xFA);
    /// Link peer identification proof.
    pub const LinkIdentify: Self = Self(0xFB);
    /// Link close.
    pub const LinkClose: Self = Self(0xFC);
    /// Link packet proof.
    pub const LinkProof: Self = Self(0xFD);
    /// Link request round-trip time measurement.
    pub const LrRtt: Self = Self(0xFE);
    /// Link request proof.
    pub const LrProof: Self = Self(0xFF);

    /// ZeroPoint extension: carries a compact receipt. Unassigned in RNS.
    pub const Receipt: Self = Self(0xF0);
    /// ZeroPoint extension: guard evaluation result. Unassigned in RNS.
    pub const GuardResult: Self = Self(0xF1);
    /// ZeroPoint extension: agent delegation. Unassigned in RNS.
    pub const Delegation: Self = Self(0xF2);

    pub fn from_byte(byte: u8) -> Self {
        Self(byte)
    }

    pub fn as_u8(self) -> u8 {
        self.0
    }
}

impl From<u8> for PacketContext {
    fn from(b: u8) -> Self {
        Self(b)
    }
}

/// Decoded packet header.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketHeader {
    /// Interface authentication flag.
    pub ifac: bool,
    /// Header type: false = HEADER_1 (one address), true = HEADER_2 (two addresses).
    pub header_type_2: bool,
    /// Context flag (bit 5). For announces: a ratchet follows the random hash.
    pub context_flag: bool,
    /// Propagation mode.
    pub propagation: PropagationType,
    /// Destination addressing mode.
    pub destination_type: DestinationType,
    /// Purpose of this packet.
    pub packet_type: PacketType,
    /// Hop count: 0 at the originator, incremented in transport.
    pub hops: u8,
}

impl PacketHeader {
    /// Encode header to 2 bytes.
    pub fn encode(&self) -> [u8; 2] {
        let byte1 = (self.ifac as u8) << 7
            | (self.header_type_2 as u8) << 6
            | (self.context_flag as u8) << 5
            | self.propagation.to_bit() << 4
            | (self.destination_type.to_bits() & 0b11) << 2
            | (self.packet_type.to_bits() & 0b11);

        [byte1, self.hops]
    }

    /// Decode header from 2 bytes.
    pub fn decode(bytes: &[u8; 2]) -> MeshResult<Self> {
        let byte1 = bytes[0];

        let ifac = (byte1 >> 7) & 1 == 1;
        let header_type_2 = (byte1 >> 6) & 1 == 1;
        let context_flag = (byte1 >> 5) & 1 == 1;
        let propagation = PropagationType::from_bit((byte1 >> 4) & 1);
        let destination_type = DestinationType::from_bits((byte1 >> 2) & 0b11)
            .ok_or_else(|| MeshError::InvalidPacket("invalid destination type bits".into()))?;
        let packet_type = PacketType::from_bits(byte1 & 0b11)
            .ok_or_else(|| MeshError::InvalidPacket("invalid packet type bits".into()))?;

        Ok(Self {
            ifac,
            header_type_2,
            context_flag,
            propagation,
            destination_type,
            packet_type,
            hops: bytes[1],
        })
    }

    fn originated(
        packet_type: PacketType,
        destination_type: DestinationType,
        propagation: PropagationType,
    ) -> Self {
        Self {
            ifac: false,
            header_type_2: false,
            context_flag: false,
            propagation,
            destination_type,
            packet_type,
            hops: 0,
        }
    }
}

/// A mesh packet — the fundamental unit of transmission.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Packet {
    /// Decoded header fields.
    pub header: PacketHeader,
    /// Destination hash (always present).
    pub destination: DestinationHash,
    /// Transport ID (only in HEADER_2 packets); precedes the destination on the wire.
    pub transport_id: Option<DestinationHash>,
    /// Context byte (always present on the wire).
    pub context: PacketContext,
    /// Payload data. For packets the reference encrypts, this is the
    /// ciphertext (`RNS.Packet.ciphertext`).
    pub data: Vec<u8>,
}

impl Packet {
    /// `RNS.Packet.pack` refuses a packet whose raw size exceeds the MTU;
    /// the data field of a HEADER_1 packet may therefore be up to
    /// `MTU - HEADER_MINSIZE` = 481 bytes ([`MDU`] budgets the larger
    /// HEADER_2 and an IFAC byte, which is what a transport-inserted
    /// announce needs).
    fn check_len(data: &[u8]) -> MeshResult<()> {
        let max = MTU - HEADER_MINSIZE;
        if data.len() > max {
            return Err(MeshError::PacketTooLarge {
                size: data.len(),
                mtu: max,
            });
        }
        Ok(())
    }

    /// Create a data packet to a SINGLE destination. `data` is carried as
    /// given; callers encrypt to the destination identity first
    /// ([`PeerIdentity::encrypt`](crate::identity::PeerIdentity::encrypt)),
    /// as `RNS.Packet.pack` does for every DATA packet to a SINGLE
    /// destination except the exempt contexts.
    pub fn data(
        destination: DestinationHash,
        data: Vec<u8>,
        context: PacketContext,
    ) -> MeshResult<Self> {
        Self::check_len(&data)?;
        Ok(Self {
            header: PacketHeader::originated(
                PacketType::Data,
                DestinationType::Single,
                PropagationType::Broadcast,
            ),
            destination,
            transport_id: None,
            context,
            data,
        })
    }

    /// Create a data packet over an established link (destination type LINK).
    pub fn link_data(
        link_id: DestinationHash,
        data: Vec<u8>,
        context: PacketContext,
    ) -> MeshResult<Self> {
        Self::check_len(&data)?;
        Ok(Self {
            header: PacketHeader::originated(
                PacketType::Data,
                DestinationType::Link,
                PropagationType::Broadcast,
            ),
            destination: link_id,
            transport_id: None,
            context,
            data,
        })
    }

    /// Create an announce packet. `announce_data` is the reference announce
    /// layout — see [`crate::announce`]. Announces are bounded by [`MDU`]
    /// so a transport node can re-emit them with a HEADER_2 header
    /// (`RNS.Packet.pack`: "Transport-inserted announce packet size …
    /// exceeds MTU").
    pub fn announce(destination: DestinationHash, announce_data: Vec<u8>) -> MeshResult<Self> {
        if announce_data.len() > MDU {
            return Err(MeshError::PacketTooLarge {
                size: announce_data.len(),
                mtu: MDU,
            });
        }
        Ok(Self {
            header: PacketHeader::originated(
                PacketType::Announce,
                DestinationType::Single,
                PropagationType::Broadcast,
            ),
            destination,
            transport_id: None,
            context: PacketContext::None,
            data: announce_data,
        })
    }

    /// Create a link request packet.
    pub fn link_request(destination: DestinationHash, request_data: Vec<u8>) -> MeshResult<Self> {
        Self::check_len(&request_data)?;
        Ok(Self {
            header: PacketHeader::originated(
                PacketType::LinkRequest,
                DestinationType::Single,
                PropagationType::Broadcast,
            ),
            destination,
            transport_id: None,
            context: PacketContext::None,
            data: request_data,
        })
    }

    /// Create a proof packet addressed to a link (`LRPROOF` or packet proofs
    /// over links are destination type LINK).
    pub fn proof(destination: DestinationHash, proof_data: Vec<u8>) -> MeshResult<Self> {
        Self::proof_with_context(destination, proof_data, PacketContext::None)
    }

    /// [`proof`](Self::proof) with an explicit context (e.g. [`PacketContext::LrProof`]).
    pub fn proof_with_context(
        destination: DestinationHash,
        proof_data: Vec<u8>,
        context: PacketContext,
    ) -> MeshResult<Self> {
        Self::check_len(&proof_data)?;
        Ok(Self {
            header: PacketHeader::originated(
                PacketType::Proof,
                DestinationType::Link,
                PropagationType::Broadcast,
            ),
            destination,
            transport_id: None,
            context,
            data: proof_data,
        })
    }

    /// Encode to wire format bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.wire_size());
        buf.extend_from_slice(&self.header.encode());
        if self.header.header_type_2 {
            // The reference writes the transport ID before the destination.
            let tid = self.transport_id.unwrap_or(DestinationHash([0u8; 16]));
            buf.extend_from_slice(tid.as_bytes());
        }
        buf.extend_from_slice(self.destination.as_bytes());
        buf.push(self.context.0);
        buf.extend_from_slice(&self.data);
        buf
    }

    /// Decode from wire format bytes (`RNS.Packet.unpack`).
    pub fn from_bytes(raw: &[u8]) -> MeshResult<Self> {
        if raw.len() < 2 {
            return Err(MeshError::InvalidPacket("packet too short".into()));
        }

        let header = PacketHeader::decode(&[raw[0], raw[1]])?;
        if header.hops >= MAX_HOPS {
            return Err(MeshError::InvalidPacket(format!(
                "invalid hop count {}",
                header.hops
            )));
        }
        let mut offset = 2;

        let mut take16 = |what: &str| -> MeshResult<DestinationHash> {
            if raw.len() < offset + 16 {
                return Err(MeshError::InvalidPacket(format!("missing {what}")));
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&raw[offset..offset + 16]);
            offset += 16;
            Ok(DestinationHash(b))
        };

        let transport_id = if header.header_type_2 {
            Some(take16("transport ID")?)
        } else {
            None
        };
        let destination = take16("destination hash")?;

        if raw.len() < offset + 1 {
            return Err(MeshError::InvalidPacket("missing context byte".into()));
        }
        let context = PacketContext(raw[offset]);
        offset += 1;

        let data = raw[offset..].to_vec();
        if data.is_empty() {
            return Err(MeshError::InvalidPacket("zero-length data field".into()));
        }

        Ok(Self {
            header,
            destination,
            transport_id,
            context,
            data,
        })
    }

    /// `RNS.Packet.get_hashable_part`: `(flags & 0x0F) ‖ raw[2..]` for
    /// HEADER_1, or `(flags & 0x0F) ‖ raw[18..]` for HEADER_2 (the
    /// transport ID is excluded so the hash survives transport).
    pub fn hashable_part(&self) -> Vec<u8> {
        let raw = self.to_bytes();
        let mut out = Vec::with_capacity(raw.len());
        out.push(raw[0] & 0x0F);
        let start = if self.header.header_type_2 { 18 } else { 2 };
        out.extend_from_slice(&raw[start..]);
        out
    }

    /// `RNS.Packet.packet_hash`: SHA-256 of the hashable part.
    pub fn packet_hash(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        Sha256::digest(self.hashable_part()).into()
    }

    /// `RNS.Packet.truncated_packet_hash`.
    pub fn truncated_hash(&self) -> [u8; 16] {
        truncated_hash(&self.hashable_part())
    }

    /// Total wire size.
    pub fn wire_size(&self) -> usize {
        let addr_len = if self.header.header_type_2 { 32 } else { 16 };
        2 + addr_len + 1 + self.data.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::MeshIdentity;

    #[test]
    fn constants_are_the_reference_values() {
        assert_eq!(MDU, 464);
        assert_eq!(ENCRYPTED_MDU, 383);
        assert_eq!(LINK_MDU, 431);
        assert_eq!(HEADER_MAXSIZE, 35);
    }

    #[test]
    fn test_header_encode_decode_roundtrip() {
        let header = PacketHeader {
            ifac: true,
            header_type_2: false,
            context_flag: true,
            propagation: PropagationType::Transport,
            destination_type: DestinationType::Single,
            packet_type: PacketType::Data,
            hops: 42,
        };
        let bytes = header.encode();
        let decoded = PacketHeader::decode(&bytes).unwrap();

        assert!(decoded.ifac);
        assert!(!decoded.header_type_2);
        assert!(decoded.context_flag);
        assert_eq!(decoded.propagation, PropagationType::Transport);
        assert_eq!(decoded.destination_type, DestinationType::Single);
        assert_eq!(decoded.packet_type, PacketType::Data);
        assert_eq!(decoded.hops, 42);
    }

    #[test]
    fn test_packet_wire_roundtrip() {
        let id = MeshIdentity::generate();
        let dest = DestinationHash::from_public_key(&id.combined_public_key());

        let original =
            Packet::data(dest, b"hello mesh world".to_vec(), PacketContext::Receipt).unwrap();

        let wire = original.to_bytes();
        assert_eq!(wire.len(), 2 + 16 + 1 + 16);
        assert_eq!(wire[1], 0, "hops originate at zero");
        assert_eq!(wire[18], 0xF0, "context byte is always written");
        let decoded = Packet::from_bytes(&wire).unwrap();

        assert_eq!(decoded.destination, dest);
        assert_eq!(decoded.data, b"hello mesh world");
        assert_eq!(decoded.context, PacketContext::Receipt);
        assert_eq!(decoded.header.packet_type, PacketType::Data);
    }

    #[test]
    fn header2_puts_transport_id_before_destination() {
        let mut p = Packet::announce(DestinationHash([0xDD; 16]), vec![1]).unwrap();
        p.header.header_type_2 = true;
        p.header.propagation = PropagationType::Transport;
        p.transport_id = Some(DestinationHash([0x55; 16]));
        let raw = p.to_bytes();
        assert_eq!(raw[0], 0x51);
        assert_eq!(&raw[2..18], &[0x55; 16]);
        assert_eq!(&raw[18..34], &[0xDD; 16]);
        assert_eq!(raw[34], 0);
        let back = Packet::from_bytes(&raw).unwrap();
        assert_eq!(back.transport_id, Some(DestinationHash([0x55; 16])));
        assert_eq!(back.destination, DestinationHash([0xDD; 16]));
        // The hashable part excludes the transport id.
        assert_eq!(back.hashable_part()[0], 0x51 & 0x0F);
        assert_eq!(&back.hashable_part()[1..17], &[0xDD; 16]);
    }

    #[test]
    fn test_announce_packet() {
        let id = MeshIdentity::generate();
        let dest = DestinationHash::from_public_key(&id.combined_public_key());

        let pkt = Packet::announce(dest, id.combined_public_key().to_vec()).unwrap();
        assert_eq!(pkt.header.packet_type, PacketType::Announce);
        assert_eq!(pkt.header.propagation, PropagationType::Broadcast);
        assert_eq!(pkt.header.hops, 0);
        assert!(pkt.wire_size() <= DEFAULT_MTU);
    }

    #[test]
    fn test_packet_too_large() {
        let dest = DestinationHash([0u8; 16]);
        // Data packets: raw size ≤ MTU (reference `pack`), i.e. 481 bytes of data.
        assert!(Packet::data(
            dest,
            vec![0u8; MTU - HEADER_MINSIZE + 1],
            PacketContext::None
        )
        .is_err());
        let max = Packet::data(dest, vec![0u8; MTU - HEADER_MINSIZE], PacketContext::None).unwrap();
        assert_eq!(max.wire_size(), MTU);
        // A link-MDU plaintext, Token-encrypted, still fits: 432 + 48 + 19 = 499.
        let ct_len = ((LINK_MDU / 16) + 1) * 16 + crate::token::Token::OVERHEAD;
        assert!(Packet::link_data(dest, vec![0u8; ct_len], PacketContext::None).is_ok());
        // Announces: ≤ MDU so transport can re-emit them with HEADER_2.
        assert!(Packet::announce(dest, vec![0u8; MDU + 1]).is_err());
        assert!(Packet::announce(dest, vec![0u8; MDU]).is_ok());
    }

    #[test]
    fn rejects_empty_data_and_overflowing_hops() {
        let mut raw = Packet::data(DestinationHash([1; 16]), vec![9], PacketContext::None)
            .unwrap()
            .to_bytes();
        raw.pop();
        assert!(Packet::from_bytes(&raw).is_err(), "zero-length data");
        let mut raw = Packet::data(DestinationHash([1; 16]), vec![9], PacketContext::None)
            .unwrap()
            .to_bytes();
        raw[1] = MAX_HOPS;
        assert!(Packet::from_bytes(&raw).is_err(), "hops at PATHFINDER_M");
    }

    #[test]
    fn unknown_context_bytes_survive_round_trip() {
        let p = Packet::data(DestinationHash([1; 16]), vec![9], PacketContext(0x7B)).unwrap();
        assert_eq!(
            Packet::from_bytes(&p.to_bytes()).unwrap().context,
            PacketContext(0x7B)
        );
    }

    #[test]
    fn test_all_header_flag_combinations() {
        for ifac in [false, true] {
            for ht2 in [false, true] {
                for ctx in [false, true] {
                    for prop in [PropagationType::Broadcast, PropagationType::Transport] {
                        for dt in [
                            DestinationType::Single,
                            DestinationType::Group,
                            DestinationType::Plain,
                            DestinationType::Link,
                        ] {
                            for pt in [
                                PacketType::Data,
                                PacketType::Announce,
                                PacketType::LinkRequest,
                                PacketType::Proof,
                            ] {
                                let h = PacketHeader {
                                    ifac,
                                    header_type_2: ht2,
                                    context_flag: ctx,
                                    propagation: prop,
                                    destination_type: dt,
                                    packet_type: pt,
                                    hops: 99,
                                };
                                let d = PacketHeader::decode(&h.encode()).unwrap();
                                assert_eq!(d.ifac, ifac);
                                assert_eq!(d.header_type_2, ht2);
                                assert_eq!(d.context_flag, ctx);
                                assert_eq!(d.propagation, prop);
                                assert_eq!(d.destination_type, dt);
                                assert_eq!(d.packet_type, pt);
                                assert_eq!(d.hops, 99);
                            }
                        }
                    }
                }
            }
        }
    }
}
