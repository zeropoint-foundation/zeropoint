//! `RNS.Resource` — payloads larger than one packet, over a link.
//!
//! A resource is one encrypted stream cut into `SDU`-sized parts, each
//! identified by a 4-byte *map hash*. The sender advertises; the receiver
//! requests parts by map hash, a window at a time; the sender replies with
//! the parts (and more of the hashmap when asked); when every part is in,
//! the receiver reassembles, verifies, and sends a proof. All of it rides
//! the link's own packets:
//!
//! ```text
//! Sender                                              Receiver
//!   │── DATA ctx=RESOURCE_ADV (link-encrypted) ─────────▶│  msgpack {t,d,n,h,r,o,i,l,q,f,m}
//!   │◀──────── DATA ctx=RESOURCE_REQ (link-encrypted) ───│  flag ‖ [last_map_hash] ‖ hash ‖ map_hash…
//!   │── DATA ctx=RESOURCE (part, not re-encrypted) ─────▶│  ×window
//!   │── DATA ctx=RESOURCE_HMU (link-encrypted) ─────────▶│  hash ‖ msgpack([segment, hashmap])  (when asked)
//!   │          … requests and parts until all received …  │
//!   │◀──────── PROOF ctx=RESOURCE_PRF (not encrypted) ───│  hash ‖ SHA256(data ‖ hash)
//! ```
//!
//! Stream construction (`Resource.__init__`): `data` is the payload;
//! `stream = random(4) ‖ (bz2(data) if smaller else data)`, then
//! `link.encrypt(stream)`. Identifiers: `random_hash` (4 bytes, fresh);
//! `hash = SHA256(data ‖ random_hash)`; `map_hash(part) = SHA256(part ‖
//! random_hash)[..4]`; `expected_proof = SHA256(data ‖ hash)`.
//!
//! This is the first increment: one segment (payloads up to
//! `MAX_EFFICIENT_SIZE`), no metadata, no request/response ids, and no
//! retransmission timers — the state machines here are pure (they return
//! the packets to send) and the owner decides when to give up. The
//! reference's window growth is kept so a transfer to a stock node runs at
//! its pace. `RETICULUM-CONFORMANCE-2026-11` §6f.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};

use crate::destination::DestinationHash;
use crate::error::{MeshError, MeshResult};
use crate::link::Link;
use crate::packet::{Packet, PacketContext, LINK_MDU, MDU};

/// `Resource.MAPHASH_LEN`.
pub const MAPHASH_LEN: usize = 4;
/// `Resource.RANDOM_HASH_SIZE`.
pub const RANDOM_HASH_SIZE: usize = 4;
/// `Resource.SDU` (= `Packet.MDU`): bytes of stream per part.
pub const SDU: usize = MDU;
/// `Resource.MAX_EFFICIENT_SIZE`: the largest single segment.
pub const MAX_EFFICIENT_SIZE: usize = 1024 * 1024 - 1;
/// `ResourceAdvertisement.OVERHEAD`.
pub const ADV_OVERHEAD: usize = 134;
/// `ResourceAdvertisement.HASHMAP_MAX_LEN`: map hashes per advertisement
/// or hashmap update.
pub const HASHMAP_MAX_LEN: usize = (LINK_MDU - ADV_OVERHEAD) / MAPHASH_LEN;
/// `Resource.WINDOW` and friends.
pub const WINDOW: usize = 4;
pub const WINDOW_MIN: usize = 2;
pub const WINDOW_MAX_SLOW: usize = 10;
pub const WINDOW_MAX_FAST: usize = 75;
pub const WINDOW_MAX: usize = WINDOW_MAX_FAST;
pub const WINDOW_FLEXIBILITY: usize = 4;
/// `ResourceAdvertisement.COLLISION_GUARD_SIZE`.
pub const COLLISION_GUARD_SIZE: usize = 2 * WINDOW_MAX + HASHMAP_MAX_LEN;
/// Request flag bytes.
pub const HASHMAP_IS_NOT_EXHAUSTED: u8 = 0x00;
pub const HASHMAP_IS_EXHAUSTED: u8 = 0xFF;
pub const HASHMAP_IS_EMPTY: u8 = 0xFE;
/// Resource flag bits (`ResourceAdvertisement.f`).
const FLAG_ENCRYPTED: u8 = 0x01;
const FLAG_COMPRESSED: u8 = 0x02;
const FLAG_SPLIT: u8 = 0x04;
const FLAG_IS_REQUEST: u8 = 0x08;
const FLAG_IS_RESPONSE: u8 = 0x10;
const FLAG_METADATA: u8 = 0x20;
const FLAG_APP: u8 = 0x40;

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn map_hash(part: &[u8], random_hash: &[u8; RANDOM_HASH_SIZE]) -> [u8; MAPHASH_LEN] {
    let h = sha256(&[part, random_hash]);
    [h[0], h[1], h[2], h[3]]
}

fn random4() -> [u8; 4] {
    use rand::RngCore;
    let mut b = [0u8; 4];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b
}

/// Bytes that travel as msgpack `bin`.
#[derive(Clone, PartialEq, Eq)]
struct Bytes(Vec<u8>);

impl Serialize for Bytes {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        crate::envelope::bin::deserialize(d).map(Bytes)
    }
}

impl std::fmt::Debug for Bytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", hex::encode(&self.0))
    }
}

/// `RNS.ResourceAdvertisement`: what the sender tells the receiver first.
/// Field names are the reference's one-letter msgpack keys, in its order.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResourceAdvertisement {
    /// Transfer size (the encrypted stream).
    pub t: u64,
    /// Data size (the payload before compression/encryption).
    pub d: u64,
    /// Number of parts.
    pub n: u64,
    /// Resource hash.
    h: Bytes,
    /// Random hash.
    r: Bytes,
    /// Original (first-segment) hash.
    o: Bytes,
    /// Segment index (1-based).
    pub i: u64,
    /// Total segments.
    pub l: u64,
    /// Request id, if any.
    q: Option<Bytes>,
    /// Flags: `app<<6 | metadata<<5 | response<<4 | request<<3 | split<<2 | compressed<<1 | encrypted`.
    pub f: u8,
    /// The first `HASHMAP_MAX_LEN` map hashes, or empty if deferred.
    m: Bytes,
}

impl ResourceAdvertisement {
    pub fn hash(&self) -> [u8; 32] {
        self.h.0.as_slice().try_into().unwrap_or([0; 32])
    }
    pub fn random_hash(&self) -> [u8; RANDOM_HASH_SIZE] {
        self.r
            .0
            .as_slice()
            .try_into()
            .unwrap_or([0; RANDOM_HASH_SIZE])
    }
    pub fn hashmap(&self) -> &[u8] {
        &self.m.0
    }
    pub fn is_compressed(&self) -> bool {
        self.f & FLAG_COMPRESSED != 0
    }
    pub fn is_encrypted(&self) -> bool {
        self.f & FLAG_ENCRYPTED != 0
    }
    pub fn is_split(&self) -> bool {
        self.f & FLAG_SPLIT != 0
    }
    pub fn has_metadata(&self) -> bool {
        self.f & FLAG_METADATA != 0
    }
    pub fn is_request(&self) -> bool {
        self.q.is_some() && self.f & FLAG_IS_REQUEST != 0
    }
    pub fn is_response(&self) -> bool {
        self.q.is_some() && self.f & FLAG_IS_RESPONSE != 0
    }
    pub fn app_flag(&self) -> bool {
        self.f & FLAG_APP != 0
    }

    /// `ResourceAdvertisement.pack()`: msgpack of the eleven keys; the
    /// hashmap is dropped if the advertisement would not fit the link MDU.
    pub fn pack(&self) -> MeshResult<Vec<u8>> {
        let packed =
            rmp_serde::to_vec_named(self).map_err(|e| MeshError::Serialization(e.to_string()))?;
        if packed.len() > LINK_MDU {
            let mut deferred = self.clone();
            deferred.m = Bytes(Vec::new());
            return rmp_serde::to_vec_named(&deferred)
                .map_err(|e| MeshError::Serialization(e.to_string()));
        }
        Ok(packed)
    }

    /// `ResourceAdvertisement.unpack()`.
    pub fn unpack(data: &[u8]) -> MeshResult<Self> {
        let adv: Self =
            rmp_serde::from_slice(data).map_err(|e| MeshError::Serialization(e.to_string()))?;
        if adv.t > (MAX_EFFICIENT_SIZE as u64) * 3 {
            return Err(MeshError::InvalidPacket(
                "invalid resource transfer size".into(),
            ));
        }
        if adv.h.0.len() != 32 || adv.r.0.len() != RANDOM_HASH_SIZE {
            return Err(MeshError::InvalidPacket(
                "malformed resource advertisement".into(),
            ));
        }
        Ok(adv)
    }
}

/// Lifecycle of a transfer, both sides (`Resource.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceStatus {
    Advertised,
    Transferring,
    AwaitingProof,
    Complete,
    Failed,
    Corrupt,
}

// ── Sender ────────────────────────────────────────────────────────────────

/// A sent part: its wire bytes and map hash.
struct OutPart {
    data: Vec<u8>,
    map_hash: [u8; MAPHASH_LEN],
    sent: bool,
}

/// The sending side of one resource (one segment).
pub struct OutgoingResource {
    link_id: [u8; 16],
    pub hash: [u8; 32],
    random_hash: [u8; RANDOM_HASH_SIZE],
    expected_proof: [u8; 32],
    parts: Vec<OutPart>,
    hashmap: Vec<u8>,
    data_size: usize,
    transfer_size: usize,
    compressed: bool,
    sent_parts: usize,
    receiver_min_consecutive_height: usize,
    pub status: ResourceStatus,
}

impl std::fmt::Debug for OutgoingResource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutgoingResource")
            .field("hash", &hex::encode(self.hash))
            .field("parts", &self.parts.len())
            .field("transfer_size", &self.transfer_size)
            .field("compressed", &self.compressed)
            .field("status", &self.status)
            .finish()
    }
}

fn bz2_compress(data: &[u8]) -> MeshResult<Vec<u8>> {
    let mut enc = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::best());
    enc.write_all(data)
        .map_err(|e| MeshError::Serialization(e.to_string()))?;
    enc.finish()
        .map_err(|e| MeshError::Serialization(e.to_string()))
}

fn bz2_decompress(data: &[u8], max: usize) -> MeshResult<Vec<u8>> {
    let mut dec = bzip2::read::BzDecoder::new(data);
    let mut out = Vec::new();
    dec.by_ref()
        .take(max as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| MeshError::Serialization(format!("bz2: {e}")))?;
    if out.len() > max {
        return Err(MeshError::InvalidPacket(
            "decompressed resource exceeds maximum size".into(),
        ));
    }
    Ok(out)
}

impl OutgoingResource {
    /// Prepare `data` for transfer over `link` (`Resource.__init__` with
    /// `advertise=False`): compress if it helps and `auto_compress`, prefix
    /// the random bytes, encrypt under the link, cut into parts, build the
    /// hashmap. Returns the resource and its advertisement packet.
    pub fn new(link: &Link, data: &[u8], auto_compress: bool) -> MeshResult<(Self, Packet)> {
        Self::new_with(link, data, auto_compress, random4(), random4())
    }

    /// `new` with the two random values chosen by the caller (vectors).
    pub fn new_with(
        link: &Link,
        data: &[u8],
        auto_compress: bool,
        stream_random: [u8; RANDOM_HASH_SIZE],
        random_hash: [u8; RANDOM_HASH_SIZE],
    ) -> MeshResult<(Self, Packet)> {
        Self::build(link, data, auto_compress, stream_random, random_hash, None)
    }

    /// `new_with` plus a pinned Token IV for the stream — vectors only.
    #[cfg(any(test, feature = "test-support"))]
    pub fn new_with_iv(
        link: &Link,
        data: &[u8],
        auto_compress: bool,
        stream_random: [u8; RANDOM_HASH_SIZE],
        random_hash: [u8; RANDOM_HASH_SIZE],
        iv: [u8; 16],
    ) -> MeshResult<(Self, Packet)> {
        Self::build(
            link,
            data,
            auto_compress,
            stream_random,
            random_hash,
            Some(iv),
        )
    }

    /// The map hashes, concatenated (`Resource.hashmap`).
    pub fn hashmap_bytes(&self) -> &[u8] {
        &self.hashmap
    }

    fn build(
        link: &Link,
        data: &[u8],
        auto_compress: bool,
        stream_random: [u8; RANDOM_HASH_SIZE],
        random_hash: [u8; RANDOM_HASH_SIZE],
        iv: Option<[u8; 16]>,
    ) -> MeshResult<(Self, Packet)> {
        if data.len() > MAX_EFFICIENT_SIZE {
            return Err(MeshError::PacketTooLarge {
                size: data.len(),
                mtu: MAX_EFFICIENT_SIZE,
            });
        }
        let (payload, compressed) = if auto_compress {
            let c = bz2_compress(data)?;
            if c.len() < data.len() {
                (c, true)
            } else {
                (data.to_vec(), false)
            }
        } else {
            (data.to_vec(), false)
        };
        let mut stream = Vec::with_capacity(RANDOM_HASH_SIZE + payload.len());
        stream.extend_from_slice(&stream_random);
        stream.extend_from_slice(&payload);
        let encrypted = match iv {
            #[cfg(any(test, feature = "test-support"))]
            Some(iv) => link.encrypt_with_iv(&stream, iv)?,
            #[cfg(not(any(test, feature = "test-support")))]
            Some(_) => unreachable!("pinned IVs exist only with test-support"),
            None => link.encrypt(&stream)?,
        };

        let hash = sha256(&[data, &random_hash]);
        let expected_proof = sha256(&[data, &hash]);
        let mut parts = Vec::new();
        let mut hashmap = Vec::new();
        for chunk in encrypted.chunks(SDU) {
            let mh = map_hash(chunk, &random_hash);
            hashmap.extend_from_slice(&mh);
            parts.push(OutPart {
                data: chunk.to_vec(),
                map_hash: mh,
                sent: false,
            });
        }
        // The reference re-rolls `random_hash` on a map-hash collision
        // within the guard window; with 32-bit hashes and a caller-chosen
        // value we report it instead, which a retry at the call site fixes.
        for (i, p) in parts.iter().enumerate() {
            let lo = i.saturating_sub(COLLISION_GUARD_SIZE);
            if parts[lo..i].iter().any(|q| q.map_hash == p.map_hash) {
                return Err(MeshError::Serialization(
                    "resource map-hash collision; retry".into(),
                ));
            }
        }
        let res = Self {
            link_id: link.id,
            hash,
            random_hash,
            expected_proof,
            transfer_size: encrypted.len(),
            data_size: data.len(),
            compressed,
            parts,
            hashmap,
            sent_parts: 0,
            receiver_min_consecutive_height: 0,
            status: ResourceStatus::Advertised,
        };
        let adv = res.advertisement_packet(link)?;
        Ok((res, adv))
    }

    /// The advertisement for this resource.
    pub fn advertisement(&self) -> ResourceAdvertisement {
        let end = HASHMAP_MAX_LEN.min(self.parts.len());
        ResourceAdvertisement {
            t: self.transfer_size as u64,
            d: self.data_size as u64,
            n: self.parts.len() as u64,
            h: Bytes(self.hash.to_vec()),
            r: Bytes(self.random_hash.to_vec()),
            o: Bytes(self.hash.to_vec()),
            i: 1,
            l: 1,
            q: None,
            f: FLAG_ENCRYPTED | if self.compressed { FLAG_COMPRESSED } else { 0 },
            m: Bytes(self.hashmap[..end * MAPHASH_LEN].to_vec()),
        }
    }

    /// The `RESOURCE_ADV` packet (link-encrypted).
    pub fn advertisement_packet(&self, link: &Link) -> MeshResult<Packet> {
        link.data_packet(&self.advertisement().pack()?, PacketContext::ResourceAdv)
    }

    pub fn parts(&self) -> usize {
        self.parts.len()
    }
    pub fn transfer_size(&self) -> usize {
        self.transfer_size
    }
    pub fn link_id(&self) -> [u8; 16] {
        self.link_id
    }

    /// `Resource.request()`: answer a `RESOURCE_REQ` (already decrypted)
    /// with the parts asked for and, when asked, a hashmap update. Returns
    /// the packets to send, in order.
    pub fn request(&mut self, link: &Link, request: &[u8]) -> MeshResult<Vec<Packet>> {
        if self.status == ResourceStatus::Failed {
            return Ok(Vec::new());
        }
        if request.is_empty() {
            return Err(MeshError::InvalidPacket("empty resource request".into()));
        }
        self.status = ResourceStatus::Transferring;
        let flag = request[0];
        let (wants_more_hashmap, hashmap_is_empty, pad) = match flag {
            HASHMAP_IS_EMPTY => (true, true, 1),
            HASHMAP_IS_EXHAUSTED => (true, false, 1 + MAPHASH_LEN),
            _ => (false, false, 1),
        };
        if request.len() < pad + 32 {
            return Err(MeshError::InvalidPacket("short resource request".into()));
        }
        let requested = &request[pad + 32..];
        let wanted: Vec<[u8; MAPHASH_LEN]> = requested
            .chunks_exact(MAPHASH_LEN)
            .map(|c| [c[0], c[1], c[2], c[3]])
            .collect();

        let mut out = Vec::new();
        let start = self.receiver_min_consecutive_height.min(self.parts.len());
        let end =
            (self.receiver_min_consecutive_height + COLLISION_GUARD_SIZE).min(self.parts.len());
        for part in &mut self.parts[start..end] {
            if wanted.contains(&part.map_hash) {
                // Parts are slices of the already-encrypted stream: sent as
                // they are, not encrypted again (`Packet.pack`, RESOURCE).
                out.push(Packet::link_data(
                    DestinationHash(self.link_id),
                    part.data.clone(),
                    PacketContext::Resource,
                )?);
                if !part.sent {
                    part.sent = true;
                    self.sent_parts += 1;
                }
            }
        }

        if wants_more_hashmap {
            let last_map_hash = if hashmap_is_empty {
                None
            } else {
                Some(&request[1..1 + MAPHASH_LEN])
            };
            let mut part_index = self.receiver_min_consecutive_height;
            if let Some(last) = last_map_hash {
                let s = self.receiver_min_consecutive_height;
                let e = (s + COLLISION_GUARD_SIZE).min(self.parts.len());
                for part in &self.parts[s..e] {
                    part_index += 1;
                    if part.map_hash == last {
                        break;
                    }
                }
            } else {
                part_index = 0;
            }
            self.receiver_min_consecutive_height = part_index.saturating_sub(1 + WINDOW_MAX);
            if !hashmap_is_empty && !part_index.is_multiple_of(HASHMAP_MAX_LEN) {
                self.status = ResourceStatus::Failed;
                return Err(MeshError::InvalidPacket("resource sequencing error".into()));
            }
            let segment = part_index / HASHMAP_MAX_LEN;
            let hs = segment * HASHMAP_MAX_LEN;
            let he = ((segment + 1) * HASHMAP_MAX_LEN).min(self.parts.len());
            if hs >= he {
                self.status = ResourceStatus::Failed;
                return Err(MeshError::InvalidPacket(
                    "resource hashmap update error".into(),
                ));
            }
            let hashmap = &self.hashmap[hs * MAPHASH_LEN..he * MAPHASH_LEN];
            let update = rmp_serde::to_vec(&(segment as u64, Bytes(hashmap.to_vec())))
                .map_err(|e| MeshError::Serialization(e.to_string()))?;
            let mut hmu = Vec::with_capacity(32 + update.len());
            hmu.extend_from_slice(&self.hash);
            hmu.extend_from_slice(&update);
            out.push(link.data_packet(&hmu, PacketContext::ResourceHmu)?);
        }

        if self.sent_parts == self.parts.len() {
            self.status = ResourceStatus::AwaitingProof;
        }
        Ok(out)
    }

    /// `Resource.validate_proof()`: the receiver's `RESOURCE_PRF` data is
    /// `hash ‖ SHA256(data ‖ hash)`.
    pub fn validate_proof(&mut self, proof_data: &[u8]) -> bool {
        if proof_data.len() == 64
            && proof_data[..32] == self.hash
            && proof_data[32..] == self.expected_proof
        {
            self.status = ResourceStatus::Complete;
            true
        } else {
            false
        }
    }
}

// ── Receiver ──────────────────────────────────────────────────────────────

/// The receiving side of one resource (one segment).
pub struct IncomingResource {
    link_id: [u8; 16],
    pub hash: [u8; 32],
    random_hash: [u8; RANDOM_HASH_SIZE],
    transfer_size: usize,
    data_size: usize,
    compressed: bool,
    encrypted: bool,
    total_parts: usize,
    hashmap: Vec<Option<[u8; MAPHASH_LEN]>>,
    hashmap_height: usize,
    parts: Vec<Option<Vec<u8>>>,
    received_count: usize,
    outstanding_parts: usize,
    consecutive_completed_height: isize,
    window: usize,
    window_max: usize,
    window_min: usize,
    waiting_for_hmu: bool,
    pub status: ResourceStatus,
    data: Option<Vec<u8>>,
}

impl std::fmt::Debug for IncomingResource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IncomingResource")
            .field("hash", &hex::encode(self.hash))
            .field("received", &self.received_count)
            .field("total_parts", &self.total_parts)
            .field("window", &self.window)
            .field("status", &self.status)
            .finish()
    }
}

/// What the receiver wants done after a step.
#[derive(Debug, Default)]
pub struct ReceiveOutcome {
    /// Packets to send (a request, or the proof).
    pub send: Vec<Packet>,
    /// The reassembled, verified payload, when the transfer completed.
    pub data: Option<Vec<u8>>,
}

impl IncomingResource {
    /// `Resource.accept()`: take a decrypted advertisement, build the part
    /// and hashmap tables, and (`hashmap_update(0, …)`) issue the first
    /// request.
    pub fn accept(
        link: &Link,
        adv: &ResourceAdvertisement,
        max_size: usize,
    ) -> MeshResult<(Self, Packet)> {
        if adv.is_split() || adv.l != 1 || adv.i != 1 {
            return Err(MeshError::InvalidPacket(
                "multi-segment resources are not supported yet".into(),
            ));
        }
        if adv.has_metadata() {
            return Err(MeshError::InvalidPacket(
                "resource metadata is not supported yet".into(),
            ));
        }
        if adv.d as usize > max_size || adv.t as usize > max_size + 64 {
            return Err(MeshError::PacketTooLarge {
                size: adv.d as usize,
                mtu: max_size,
            });
        }
        let total_parts = (adv.t as usize).div_ceil(SDU);
        if total_parts != adv.n as usize || total_parts == 0 {
            return Err(MeshError::InvalidPacket(
                "resource part count disagrees with size".into(),
            ));
        }
        let mut res = Self {
            link_id: link.id,
            hash: adv.hash(),
            random_hash: adv.random_hash(),
            transfer_size: adv.t as usize,
            data_size: adv.d as usize,
            compressed: adv.is_compressed(),
            encrypted: adv.is_encrypted(),
            total_parts,
            hashmap: vec![None; total_parts],
            hashmap_height: 0,
            parts: vec![None; total_parts],
            received_count: 0,
            outstanding_parts: 0,
            consecutive_completed_height: -1,
            window: WINDOW,
            window_max: WINDOW_MAX_SLOW,
            window_min: WINDOW_MIN,
            waiting_for_hmu: false,
            status: ResourceStatus::Transferring,
            data: None,
        };
        res.hashmap_update(0, adv.hashmap())?;
        let req = res.request_next(link)?;
        Ok((res, req))
    }

    pub fn total_parts(&self) -> usize {
        self.total_parts
    }
    pub fn received(&self) -> usize {
        self.received_count
    }
    pub fn link_id(&self) -> [u8; 16] {
        self.link_id
    }
    pub fn transfer_size(&self) -> usize {
        self.transfer_size
    }
    pub fn data_size(&self) -> usize {
        self.data_size
    }

    fn hashmap_update(&mut self, segment: usize, hashmap: &[u8]) -> MeshResult<()> {
        let hashes = hashmap.len() / MAPHASH_LEN;
        for i in 0..hashes {
            let idx = i + segment * HASHMAP_MAX_LEN;
            if idx >= self.hashmap.len() {
                break;
            }
            if self.hashmap[idx].is_none() {
                self.hashmap_height += 1;
            }
            let c = &hashmap[i * MAPHASH_LEN..(i + 1) * MAPHASH_LEN];
            self.hashmap[idx] = Some([c[0], c[1], c[2], c[3]]);
        }
        if hashes < 1 && segment != 0 {
            self.status = ResourceStatus::Failed;
            return Err(MeshError::InvalidPacket(
                "invalid resource hashmap update".into(),
            ));
        }
        self.waiting_for_hmu = false;
        Ok(())
    }

    /// `Resource.hashmap_update_packet()`: a decrypted `RESOURCE_HMU`
    /// (`hash ‖ msgpack([segment, hashmap])`). Returns the next request.
    pub fn hashmap_update_packet(
        &mut self,
        link: &Link,
        plaintext: &[u8],
    ) -> MeshResult<Option<Packet>> {
        if self.status == ResourceStatus::Failed || !self.waiting_for_hmu || plaintext.len() < 32 {
            return Ok(None);
        }
        let (segment, hashmap): (u64, Bytes) = rmp_serde::from_slice(&plaintext[32..])
            .map_err(|e| MeshError::Serialization(e.to_string()))?;
        self.hashmap_update(segment as usize, &hashmap.0)?;
        self.request_next(link).map(Some)
    }

    /// `Resource.request_next()`: the `RESOURCE_REQ` for the next window.
    pub fn request_next(&mut self, link: &Link) -> MeshResult<Packet> {
        self.outstanding_parts = 0;
        let mut exhausted = HASHMAP_IS_NOT_EXHAUSTED;
        let mut requested = Vec::new();
        if self.hashmap[0].is_none() {
            exhausted = HASHMAP_IS_EMPTY;
        } else {
            let start = (self.consecutive_completed_height + 1) as usize;
            let mut i = 0;
            let mut pn = start;
            let end = (start + self.window).min(self.parts.len());
            for part in &self.parts[start..end] {
                if part.is_none() {
                    match self.hashmap[pn] {
                        Some(h) => {
                            requested.extend_from_slice(&h);
                            self.outstanding_parts += 1;
                            i += 1;
                        }
                        None => exhausted = HASHMAP_IS_EXHAUSTED,
                    }
                }
                pn += 1;
                if i >= self.window || exhausted == HASHMAP_IS_EXHAUSTED {
                    break;
                }
            }
        }
        let mut req = vec![exhausted];
        if exhausted == HASHMAP_IS_EXHAUSTED {
            let last = self.hashmap[self.hashmap_height - 1].unwrap_or([0; MAPHASH_LEN]);
            req.extend_from_slice(&last);
            self.waiting_for_hmu = true;
        }
        if exhausted == HASHMAP_IS_EMPTY {
            self.waiting_for_hmu = true;
        }
        req.extend_from_slice(&self.hash);
        req.extend_from_slice(&requested);
        link.data_packet(&req, PacketContext::ResourceReq)
    }

    /// `Resource.receive_part()`: a `RESOURCE` packet's data (a slice of
    /// the encrypted stream). Stores it if its map hash is in the current
    /// window; when the window is drained asks for the next; when every
    /// part is in, assembles and proves.
    pub fn receive_part(&mut self, link: &Link, part: &[u8]) -> MeshResult<ReceiveOutcome> {
        let mut out = ReceiveOutcome::default();
        if self.status == ResourceStatus::Failed {
            return Ok(out);
        }
        self.status = ResourceStatus::Transferring;
        let mh = map_hash(part, &self.random_hash);
        let start = (self.consecutive_completed_height + 1) as usize;
        let end = (start + self.window).min(self.hashmap.len());
        for i in start..end {
            if self.hashmap[i] == Some(mh) && self.parts[i].is_none() {
                self.parts[i] = Some(part.to_vec());
                self.received_count += 1;
                self.outstanding_parts = self.outstanding_parts.saturating_sub(1);
                let mut cp = (self.consecutive_completed_height + 1) as usize;
                while cp < self.parts.len() && self.parts[cp].is_some() {
                    self.consecutive_completed_height = cp as isize;
                    cp += 1;
                }
            }
        }

        if self.received_count == self.total_parts {
            let data = self.assemble(link)?;
            let proof = sha256(&[&data, &self.hash]);
            let mut proof_data = Vec::with_capacity(64);
            proof_data.extend_from_slice(&self.hash);
            proof_data.extend_from_slice(&proof);
            // Resource proofs are not encrypted (`Packet.pack`).
            out.send.push(Packet::proof_with_context(
                DestinationHash(self.link_id),
                proof_data,
                PacketContext::ResourceProof,
            )?);
            self.status = ResourceStatus::Complete;
            out.data = Some(data);
        } else if self.outstanding_parts == 0 {
            if self.window < self.window_max {
                self.window += 1;
                if self.window - self.window_min > WINDOW_FLEXIBILITY - 1 {
                    self.window_min += 1;
                }
            }
            out.send.push(self.request_next(link)?);
        }
        Ok(out)
    }

    /// `Resource.assemble()`: join, decrypt, strip the random prefix,
    /// decompress, verify.
    fn assemble(&mut self, link: &Link) -> MeshResult<Vec<u8>> {
        let mut stream = Vec::with_capacity(self.transfer_size);
        for p in &self.parts {
            stream.extend_from_slice(
                p.as_deref()
                    .ok_or_else(|| MeshError::InvalidPacket("missing part".into()))?,
            );
        }
        let plain = if self.encrypted {
            link.decrypt(&stream)?
        } else {
            stream
        };
        if plain.len() < RANDOM_HASH_SIZE {
            self.status = ResourceStatus::Corrupt;
            return Err(MeshError::InvalidPacket("resource stream too short".into()));
        }
        let body = &plain[RANDOM_HASH_SIZE..];
        let data = if self.compressed {
            bz2_decompress(body, self.data_size.max(1))?
        } else {
            body.to_vec()
        };
        if sha256(&[&data, &self.random_hash]) != self.hash {
            self.status = ResourceStatus::Corrupt;
            return Err(MeshError::InvalidPacket("resource hash mismatch".into()));
        }
        self.data = Some(data.clone());
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::destination::Destination;
    use crate::identity::MeshIdentity;
    use crate::link::LinkState;

    fn links() -> (Link, Link) {
        let alice = MeshIdentity::generate();
        let bob = MeshIdentity::generate();
        let bob_dest = Destination::agent(&bob.combined_public_key()).hash;
        let (mut a, request) = Link::initiate(&alice, bob_dest, Some(bob.signing_public_key()));
        let request = Packet::from_bytes(&request.to_bytes()).unwrap();
        let (mut b, proof) = Link::accept(&bob, &request).unwrap();
        let proof = Packet::from_bytes(&proof.to_bytes()).unwrap();
        let rtt = a.validate_proof(&proof).unwrap();
        b.receive_rtt(&Packet::from_bytes(&rtt.to_bytes()).unwrap())
            .unwrap();
        assert_eq!((a.state, b.state), (LinkState::Active, LinkState::Active));
        (a, b)
    }

    /// Run a whole transfer in-process, every packet through its bytes.
    fn transfer(data: &[u8], compress: bool) -> (Vec<u8>, usize, usize) {
        let (a, b) = links();
        let (mut tx, adv) = OutgoingResource::new(&a, data, compress).unwrap();
        let adv = Packet::from_bytes(&adv.to_bytes()).unwrap();
        assert_eq!(adv.context, PacketContext::ResourceAdv);
        let adv = ResourceAdvertisement::unpack(&b.decrypt(&adv.data).unwrap()).unwrap();
        let (mut rx, mut req) = IncomingResource::accept(&b, &adv, MAX_EFFICIENT_SIZE).unwrap();
        let mut rounds = 0;
        let mut packets = 0;
        loop {
            rounds += 1;
            assert!(rounds < 10_000, "transfer did not converge");
            let wire = Packet::from_bytes(&req.to_bytes()).unwrap();
            assert_eq!(wire.context, PacketContext::ResourceReq);
            let replies = tx.request(&a, &a.decrypt(&wire.data).unwrap()).unwrap();
            let mut next = None;
            for p in replies {
                packets += 1;
                let p = Packet::from_bytes(&p.to_bytes()).unwrap();
                match p.context {
                    PacketContext::Resource => {
                        let out = rx.receive_part(&b, &p.data).unwrap();
                        for s in out.send {
                            if s.context == PacketContext::ResourceProof {
                                assert_eq!(s.header.packet_type, crate::packet::PacketType::Proof);
                                assert!(tx.validate_proof(&s.data), "proof must verify");
                                assert_eq!(tx.status, ResourceStatus::Complete);
                                return (out.data.unwrap(), rounds, packets);
                            } else {
                                next = Some(s);
                            }
                        }
                    }
                    PacketContext::ResourceHmu => {
                        if let Some(r) = rx
                            .hashmap_update_packet(&b, &b.decrypt(&p.data).unwrap())
                            .unwrap()
                        {
                            next = Some(r);
                        }
                    }
                    other => panic!("unexpected context {other:?}"),
                }
            }
            req = next.expect("a request or the proof after every round");
        }
    }

    #[test]
    fn a_small_payload_crosses_in_one_part() {
        let data = b"a receipt that does not fit a packet".repeat(3);
        let (got, rounds, _) = transfer(&data, false);
        assert_eq!(got, data);
        assert_eq!(rounds, 1);
    }

    #[test]
    fn a_large_random_payload_crosses_uncompressed() {
        use rand::RngCore;
        let mut data = vec![0u8; 100_000];
        rand::rngs::OsRng.fill_bytes(&mut data);
        let (got, rounds, packets) = transfer(&data, true);
        assert_eq!(got, data);
        // Random data does not compress: sent as is, in ceil(100004+48/464) parts
        // across a growing window, with hashmap updates past the first 74.
        assert!(
            rounds > 1 && packets > 200,
            "rounds {rounds}, packets {packets}"
        );
    }

    #[test]
    fn a_compressible_payload_is_sent_compressed_and_restored() {
        let data = b"the same line over and over\n".repeat(5_000);
        let (a, _) = links();
        let (tx, _) = OutgoingResource::new(&a, &data, true).unwrap();
        assert!(tx.compressed);
        assert!(tx.transfer_size() < data.len() / 10);
        let (got, _, _) = transfer(&data, true);
        assert_eq!(got, data);
    }

    #[test]
    fn advertisement_round_trips_and_defers_a_hashmap_that_does_not_fit() {
        let (a, _) = links();
        let (tx, _) = OutgoingResource::new(&a, &[7u8; 50_000], false).unwrap();
        let adv = tx.advertisement();
        let packed = adv.pack().unwrap();
        assert!(packed.len() <= LINK_MDU);
        let back = ResourceAdvertisement::unpack(&packed).unwrap();
        assert_eq!(back.hash(), tx.hash);
        assert_eq!(back.n as usize, tx.parts());
        assert_eq!(
            back.hashmap().len(),
            HASHMAP_MAX_LEN * MAPHASH_LEN,
            "first 74 map hashes ride the advertisement"
        );
        assert!(!back.is_compressed() && back.is_encrypted() && !back.is_split());
    }

    #[test]
    fn a_tampered_part_is_not_accepted_and_a_bad_proof_is_rejected() {
        let (a, b) = links();
        let (mut tx, adv) = OutgoingResource::new(&a, &[1u8; 2_000], false).unwrap();
        let adv = ResourceAdvertisement::unpack(&b.decrypt(&adv.data).unwrap()).unwrap();
        let (mut rx, req) = IncomingResource::accept(&b, &adv, MAX_EFFICIENT_SIZE).unwrap();
        let replies = tx.request(&a, &a.decrypt(&req.data).unwrap()).unwrap();
        let mut bad = replies[0].data.clone();
        bad[10] ^= 1;
        let out = rx.receive_part(&b, &bad).unwrap();
        assert_eq!(
            rx.received(),
            0,
            "a part whose map hash is not in the window is ignored"
        );
        assert!(out.send.is_empty());
        assert!(!tx.validate_proof(&[0u8; 64]));
        assert!(!tx.validate_proof(&tx.hash.repeat(2)));
    }

    #[test]
    fn oversize_and_unsupported_advertisements_are_refused() {
        let (a, b) = links();
        let (tx, _) = OutgoingResource::new(&a, &[1u8; 10_000], false).unwrap();
        let adv = tx.advertisement();
        assert!(
            IncomingResource::accept(&b, &adv, 5_000).is_err(),
            "over the receiver's cap"
        );
        let mut split = adv.clone();
        split.l = 2;
        assert!(IncomingResource::accept(&b, &split, MAX_EFFICIENT_SIZE).is_err());
        assert!(OutgoingResource::new(&a, &vec![0u8; MAX_EFFICIENT_SIZE + 1], false).is_err());
    }
}
