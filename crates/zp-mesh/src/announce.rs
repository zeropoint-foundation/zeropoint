//! The Reticulum announce — `RNS.Destination._announce` and
//! `RNS.Identity.validate_announce`, byte for byte.
//!
//! ```text
//! announce_data = public_key(64) ‖ name_hash(10) ‖ random_hash(10) ‖ [ratchet(32)] ‖ signature(64) ‖ app_data
//! signed_data   = destination_hash(16) ‖ public_key ‖ name_hash ‖ random_hash ‖ [ratchet] ‖ app_data
//! random_hash   = random(5) ‖ unix_time_be(5)
//! ```
//!
//! The packet's context flag (flags bit 5) is set iff a ratchet is present.
//! `app_data` may end with an 18-byte extension payload carrying a stamp
//! ([`crate::stamps::AnnounceExt`]); the reference strips it before handing
//! `app_data` to the application and so does [`Announce::parse`].
//!
//! ZeroPoint carries its `SignedAnnounce` envelope (capabilities, nonce,
//! `announced_at`) as `app_data`. The Reticulum signature therefore covers
//! the envelope, which is what Seam 8's replay check relies on.

use crate::destination::{DestinationHash, NAME_HASH_SIZE};
use crate::error::{MeshError, MeshResult};
use crate::identity::{truncated_hash, MeshIdentity, PeerIdentity, PUBLIC_KEY_SIZE};
use crate::packet::{Packet, PacketType};
use crate::stamps::{announce_stamp_material, stamp_value, AnnounceExt, DestinationStamp, LR_COST};

/// `RNS.Identity.RATCHETSIZE // 8`.
pub const RATCHET_SIZE: usize = 32;
/// Fixed part of an announce without ratchet: 64 + 10 + 10 + 64.
pub const ANNOUNCE_MIN_LENGTH: usize = PUBLIC_KEY_SIZE + NAME_HASH_SIZE + 10 + 64;

/// A parsed, signature-verified announce.
#[derive(Clone, Debug, PartialEq)]
pub struct Announce {
    /// The announced destination (`packet.destination`).
    pub destination: DestinationHash,
    /// The announcing identity's combined public key (X25519 ‖ Ed25519).
    pub public_key: [u8; PUBLIC_KEY_SIZE],
    /// `SHA256(public_key)[..16]`.
    pub identity_hash: [u8; 16],
    pub name_hash: [u8; NAME_HASH_SIZE],
    pub random_hash: [u8; 10],
    pub ratchet: Option<[u8; RATCHET_SIZE]>,
    pub signature: [u8; 64],
    /// Application data with any extension payload removed.
    pub app_data: Vec<u8>,
    /// The 1.x extension payload, if present and well-formed.
    pub ext: Option<AnnounceExt>,
    /// The stamp's value against this destination's material, if stamped.
    pub stamp_value: Option<f64>,
    /// Hop count from the packet header.
    pub hops: u8,
    /// Transport ID from a HEADER_2 packet, if any.
    pub transport_id: Option<DestinationHash>,
}

impl Announce {
    /// Build the announce payload for `destination` (which must belong to
    /// `identity`). `app_data` is carried as given; `stamp`, when present,
    /// is appended as the 1.x extension payload with `link_cost`.
    ///
    /// The argument list mirrors `Destination._announce`'s inputs one for one
    /// so the conformance vectors can pin every byte.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        identity: &MeshIdentity,
        destination: &DestinationHash,
        name_hash: &[u8; NAME_HASH_SIZE],
        app_data: &[u8],
        stamp: Option<&DestinationStamp>,
        link_cost: f64,
        unix_time: u64,
        random5: [u8; 5],
    ) -> Vec<u8> {
        let public_key = identity.combined_public_key();

        let mut random_hash = [0u8; 10];
        random_hash[..5].copy_from_slice(&random5);
        random_hash[5..].copy_from_slice(&unix_time.to_be_bytes()[3..]);

        let mut app = app_data.to_vec();
        if let Some(stamp) = stamp {
            app.extend_from_slice(
                &AnnounceExt {
                    ext_flags: 0x00,
                    stamp: stamp.stamp,
                    link_cost,
                }
                .to_bytes(),
            );
        }

        let mut signed = Vec::with_capacity(16 + ANNOUNCE_MIN_LENGTH + app.len());
        signed.extend_from_slice(destination.as_bytes());
        signed.extend_from_slice(&public_key);
        signed.extend_from_slice(name_hash);
        signed.extend_from_slice(&random_hash);
        signed.extend_from_slice(&app);
        let signature = identity.sign(&signed);

        let mut data = Vec::with_capacity(ANNOUNCE_MIN_LENGTH + app.len());
        data.extend_from_slice(&public_key);
        data.extend_from_slice(name_hash);
        data.extend_from_slice(&random_hash);
        data.extend_from_slice(&signature);
        data.extend_from_slice(&app);
        data
    }

    /// [`build`](Self::build) with fresh randomness and the current time,
    /// as a ready-to-send packet.
    pub fn packet(
        identity: &MeshIdentity,
        destination: &crate::destination::Destination,
        app_data: &[u8],
        stamp: Option<&DestinationStamp>,
    ) -> MeshResult<Packet> {
        use rand::RngCore;
        let mut random5 = [0u8; 5];
        rand::rngs::OsRng.fill_bytes(&mut random5);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let data = Self::build(
            identity,
            &destination.hash,
            &destination.name_hash(),
            app_data,
            stamp,
            LR_COST,
            now,
            random5,
        );
        Packet::announce(destination.hash, data)
    }

    /// Parse and verify an announce packet (`Identity.validate_announce`):
    /// layout, Ed25519 signature over `signed_data`, and
    /// `destination == SHA256(name_hash ‖ identity_hash)[..16]`.
    ///
    /// Stamps are parsed and valued, not enforced — the caller applies
    /// policy (`STAMPS_ENFORCED` is `False` in the reference).
    pub fn parse(packet: &Packet) -> MeshResult<Self> {
        if packet.header.packet_type != PacketType::Announce {
            return Err(MeshError::InvalidPacket("not an announce".into()));
        }
        Self::parse_data(
            Some(packet.destination),
            packet.header.context_flag,
            &packet.data,
            packet.header.hops,
            packet.transport_id,
        )
    }

    /// [`parse`](Self::parse) on bare announce data. With `destination`
    /// `None` (discovery backends carry announce data without a packet
    /// header) the destination is derived from the announce's own name
    /// hash and identity, which the signature then has to cover.
    pub fn parse_data(
        destination: Option<DestinationHash>,
        with_ratchet: bool,
        data: &[u8],
        hops: u8,
        transport_id: Option<DestinationHash>,
    ) -> MeshResult<Self> {
        let min = ANNOUNCE_MIN_LENGTH + if with_ratchet { RATCHET_SIZE } else { 0 };
        if data.len() < min {
            return Err(MeshError::InvalidPacket(format!(
                "announce too short: {} < {min}",
                data.len()
            )));
        }

        let mut public_key = [0u8; PUBLIC_KEY_SIZE];
        public_key.copy_from_slice(&data[..64]);
        let mut name_hash = [0u8; NAME_HASH_SIZE];
        name_hash.copy_from_slice(&data[64..74]);
        let mut random_hash = [0u8; 10];
        random_hash.copy_from_slice(&data[74..84]);
        let mut off = 84;
        let ratchet = if with_ratchet {
            let mut r = [0u8; RATCHET_SIZE];
            r.copy_from_slice(&data[off..off + RATCHET_SIZE]);
            off += RATCHET_SIZE;
            Some(r)
        } else {
            None
        };
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&data[off..off + 64]);
        off += 64;
        let raw_app_data = &data[off..];

        let identity_hash = truncated_hash(&public_key);
        let expected = DestinationHash::from_name_hash_and_identity(&name_hash, &identity_hash);
        let destination = destination.unwrap_or(expected);

        let mut signed = Vec::with_capacity(16 + data.len());
        signed.extend_from_slice(destination.as_bytes());
        signed.extend_from_slice(&public_key);
        signed.extend_from_slice(&name_hash);
        signed.extend_from_slice(&random_hash);
        if let Some(r) = &ratchet {
            signed.extend_from_slice(r);
        }
        signed.extend_from_slice(raw_app_data);

        let (_, ed25519_pub) = crate::identity::split_public_key(&public_key);
        if !MeshIdentity::verify_with_key(&ed25519_pub, &signed, &signature)? {
            return Err(MeshError::SignatureVerificationFailed);
        }

        if expected != destination {
            return Err(MeshError::InvalidPacket(
                "announce destination mismatch".into(),
            ));
        }

        let (app_data, ext) = AnnounceExt::split_from(raw_app_data);
        let stamp_val = ext.as_ref().map(|e| {
            let material = announce_stamp_material(destination.as_bytes(), &public_key, &name_hash);
            stamp_value(&material, &e.stamp)
        });

        Ok(Self {
            destination,
            public_key,
            identity_hash,
            name_hash,
            random_hash,
            ratchet,
            signature,
            app_data: app_data.to_vec(),
            ext,
            stamp_value: stamp_val,
            hops,
            transport_id,
        })
    }

    /// The announcing peer as a registry entry.
    pub fn peer_identity(&self) -> MeshResult<PeerIdentity> {
        PeerIdentity::from_combined_key(&self.public_key, self.hops)
    }

    /// The unix time embedded in `random_hash[5..]`.
    pub fn announced_unix_time(&self) -> u64 {
        let mut b = [0u8; 8];
        b[3..].copy_from_slice(&self.random_hash[5..]);
        u64::from_be_bytes(b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::destination::Destination;

    #[test]
    fn build_parse_round_trip_without_stamp() {
        let id = MeshIdentity::generate();
        let dest = Destination::agent(&id.combined_public_key());
        let pkt = Announce::packet(&id, &dest, b"{\"hello\":1}", None).unwrap();
        assert_eq!(pkt.header.hops, 0);
        assert!(!pkt.header.context_flag);
        let a = Announce::parse(&pkt).unwrap();
        assert_eq!(a.destination, dest.hash);
        assert_eq!(a.public_key, id.combined_public_key());
        assert_eq!(a.identity_hash, id.identity_hash());
        assert_eq!(a.name_hash, dest.name_hash());
        assert_eq!(a.app_data, b"{\"hello\":1}");
        assert!(a.ext.is_none());
        assert!(a.announced_unix_time() > 1_700_000_000);
    }

    #[test]
    fn stamped_announce_strips_ext_and_values_stamp() {
        let id = MeshIdentity::generate();
        let dest = Destination::agent(&id.combined_public_key());
        let material = announce_stamp_material(
            dest.hash.as_bytes(),
            &id.combined_public_key(),
            &dest.name_hash(),
        );
        let stamp = crate::stamps::generate_announce_stamp(&material, 6.0, 2).unwrap();
        let pkt = Announce::packet(&id, &dest, b"app", Some(&stamp)).unwrap();
        let a = Announce::parse(&pkt).unwrap();
        assert_eq!(a.app_data, b"app");
        let ext = a.ext.unwrap();
        assert_eq!(ext.stamp, stamp.stamp);
        assert_eq!(ext.link_cost, LR_COST);
        assert_eq!(a.stamp_value, Some(stamp.value));
        assert!(a.stamp_value.unwrap() >= 6.0);
    }

    #[test]
    fn tampered_announce_is_rejected() {
        let id = MeshIdentity::generate();
        let dest = Destination::agent(&id.combined_public_key());
        let mut pkt = Announce::packet(&id, &dest, b"app", None).unwrap();
        let n = pkt.data.len();
        pkt.data[n - 1] ^= 1;
        assert!(matches!(
            Announce::parse(&pkt),
            Err(MeshError::SignatureVerificationFailed)
        ));
    }

    #[test]
    fn announce_for_the_wrong_destination_is_rejected() {
        let id = MeshIdentity::generate();
        let dest = Destination::agent(&id.combined_public_key());
        let other = Destination::agent_for_identity(&[7u8; 16]);
        // Sign for `other` with our key: signature valid, destination not ours.
        let data = Announce::build(
            &id,
            &other.hash,
            &dest.name_hash(),
            b"",
            None,
            0.0,
            0,
            [0; 5],
        );
        let pkt = Packet::announce(other.hash, data).unwrap();
        let err = Announce::parse(&pkt).unwrap_err();
        assert!(err.to_string().contains("destination mismatch"), "{err}");
    }
}
