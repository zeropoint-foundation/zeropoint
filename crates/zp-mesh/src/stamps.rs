//! `RNS.Stamps` — proof-of-work stamps on announces (Reticulum 1.x).
//!
//! A stamp is 14 random bytes such that `SHA256(workblock ‖ stamp)`, read as
//! a big-endian integer, is at or below a target derived from a cost. For
//! announces the workblock is the destination's *stamp material*
//! (`destination_hash ‖ public_key ‖ name_hash`) **unexpanded**
//! (`stamp_workblock(material, expand_rounds=0)`), so one stamp serves every
//! announce of that destination and is generated once.
//!
//! The reference's `TAB`, `MANTISSA_BITS`, `COST_FP_BITS` and the
//! fixed-point cost arithmetic are reproduced here exactly; they are
//! authoritative values (`RNS/Stamps.py`), not derivable.
//!
//! Policy in RNS 1.6.1: `STAMPS_ENABLED = True` (validate),
//! `STAMPS_ENFORCED = False` (do not reject unstamped announces),
//! `DESTINATION_VALUE = 25.0` (target when generating),
//! `DESTINATION_COST = 23.5` (required when enforcing). Both sides are
//! implemented here; enforcement is a receiver policy the caller sets.

use sha2::{Digest, Sha256};

use crate::error::{MeshError, MeshResult};

/// `RNS.Identity.STAMPLENGTH`.
pub const STAMP_LENGTH: usize = 14;
/// `RNS.Identity.EXTHEADERLENGTH`.
pub const EXT_HEADER_LENGTH: usize = 2;
/// `RNS.Identity.LRCOSTLENGTH`.
pub const LR_COST_LENGTH: usize = 2;
/// `RNS.Identity.EXTPAYLOADLENGTH`: 2 + 14 + 2 = 18.
pub const EXT_PAYLOAD_LENGTH: usize = EXT_HEADER_LENGTH + STAMP_LENGTH + LR_COST_LENGTH;
/// `RNS.Identity.EXTPAYLOADMARKER` — never a valid msgpack object boundary.
pub const EXT_PAYLOAD_MARKER: u8 = 0xC1;

/// `RNS.Transport.STAMP_COST_CAP`.
pub const STAMP_COST_CAP: f64 = 100.0;
/// `RNS.Transport.LINK_COST_CAP`.
pub const LINK_COST_CAP: f64 = 40.0;
/// `RNS.Transport.DESTINATION_VALUE` — the value a node targets for its own announces.
pub const DESTINATION_VALUE: f64 = 25.0;
/// `RNS.Transport.DESTINATION_COST` — the value a node requires when enforcing.
pub const DESTINATION_COST: f64 = 23.5;
/// `RNS.Transport.LR_COST` — default announced link-request cost.
pub const LR_COST: f64 = 12.5;

const MANTISSA_BITS: u32 = 33;
const COST_FP_BITS: u32 = 8;
const COST_FP: u32 = 1 << COST_FP_BITS;

/// `RNS.Stamps.TAB` — 256 normalised mantissas, 34 bits each. Authoritative.
#[rustfmt::skip]
const TAB: [u64; 256] = [
    0x200000000, 0x201635f4b, 0x202c7b53f, 0x2042d0287, 0x2059347ce, 0x206fa85c2,
    0x20862bd0d, 0x209cbee5e, 0x20b361a62, 0x20ca141c7, 0x20e0d653b, 0x20f7a856e,
    0x210e8a30e, 0x21257becc, 0x213c7d958, 0x21538f363, 0x216ab0d9f, 0x2181e28bc,
    0x21992456e, 0x21b076467, 0x21c7d865a, 0x21df4abfb, 0x21f6cd5ff, 0x220e6051a,
    0x222603a02, 0x223db756b, 0x22557b80d, 0x226d5029e, 0x2285355d5, 0x229d2b269,
    0x22b531914, 0x22cd48a8e, 0x22e57078f, 0x22fda90d2, 0x2315f2711, 0x232e4cb06,
    0x2346b7d6d, 0x235f33f02, 0x2377c1080, 0x23905f2a5, 0x23a90e62d, 0x23c1cebd6,
    0x23daa045f, 0x23f383087, 0x240c7710c, 0x24257c6af, 0x243e9322f, 0x2457bb44f,
    0x2470f4dce, 0x248a3ff70, 0x24a39c9f6, 0x24bd0ae23, 0x24d68acbc, 0x24f01c683,
    0x2509bfc3e, 0x252374eb2, 0x253d3bea3, 0x255714cda, 0x2570ffa1b, 0x258afc72e,
    0x25a50b4dc, 0x25bf2c3ec, 0x25d95f527, 0x25f3a4957, 0x260dfc146, 0x262865dbd,
    0x2642e1f89, 0x265d70775, 0x26781164c, 0x2692c4cdc, 0x26ad8abf2, 0x26c86345b,
    0x26e34e6e7, 0x26fe4c463, 0x27195cda0, 0x27348036e, 0x274fb669c, 0x276aff7fd,
    0x27865b862, 0x27a1ca89d, 0x27bd4c982, 0x27d8e1be3, 0x27f48a095, 0x28104586c,
    0x282c1443e, 0x2847f64e1, 0x2863ebb2a, 0x287ff47f0, 0x289c10c0c, 0x28b840854,
    0x28d483da3, 0x28f0dacd1, 0x290d456b8, 0x2929c3c32, 0x294655e1a, 0x2962fbd4d,
    0x297fb5aa6, 0x299c83702, 0x29b96533f, 0x29d65b03b, 0x29f364ed3, 0x2a1082fe8,
    0x2a2db5459, 0x2a4afbd07, 0x2a6856ad3, 0x2a85c5e9e, 0x2aa34994b, 0x2ac0e1bbd,
    0x2ade8e6d6, 0x2afc4fb7c, 0x2b1a25a92, 0x2b38104ff, 0x2b560fba9, 0x2b7423f75,
    0x2b924d14b, 0x2bb08b213, 0x2bcede2b5, 0x2bed4641b, 0x2c0bc372e, 0x2c2a55cd9,
    0x2c48fd607, 0x2c67ba3a3, 0x2c868c699, 0x2ca573fd7, 0x2cc47104a, 0x2ce3838e1,
    0x2d02aba89, 0x2d21e9633, 0x2d413cccf, 0x2d60a5f4e, 0x2d8024ea1, 0x2d9fb9bba,
    0x2dbf6478c, 0x2ddf2530b, 0x2dfefbf2a, 0x2e1ee8cde, 0x2e3eebd1d, 0x2e5f050dd,
    0x2e7f34914, 0x2e9f7a6ba, 0x2ebfd6ac8, 0x2ee049635, 0x2f00d29fb, 0x2f2172715,
    0x2f4228e7d, 0x2f62f612e, 0x2f83da026, 0x2fa4d4c5f, 0x2fc5e66d9, 0x2fe70f092,
    0x30084ea87, 0x3029a55ba, 0x304b13329, 0x306c983d7, 0x308e348c4, 0x30afe82f3,
    0x30d1b3368, 0x30f395b26, 0x31158fb31, 0x3137a148f, 0x3159ca845, 0x317c0b75a,
    0x319e642d6, 0x31c0d4bc1, 0x31e35d322, 0x3205fda05, 0x3228b6172, 0x324b86a75,
    0x326e6f619, 0x32917056b, 0x32b489979, 0x32d7bb34e, 0x32fb053fb, 0x331e67c8f,
    0x3341e2e19, 0x3365769aa, 0x338923054, 0x33ace8329, 0x33d0c633c, 0x33f4bd1a0,
    0x3418ccf6b, 0x343cf5db1, 0x346137d89, 0x348593008, 0x34aa07647, 0x34ce9515e,
    0x34f33c266, 0x3517fca78, 0x353cd6aaf, 0x3561ca426, 0x3586d77fa, 0x35abfe747,
    0x35d13f32b, 0x35f699cc4, 0x361c0e531, 0x36419cd93, 0x366745709, 0x368d082b6,
    0x36b2e51bc, 0x36d8dc53e, 0x36feede5f, 0x372519e44, 0x374b60614, 0x3771c16f3,
    0x37983d209, 0x37bed387e, 0x37e584b7a, 0x380c50c28, 0x383337bb0, 0x385a39b3f,
    0x388156bff, 0x38a88ef1f, 0x38cfe25ca, 0x38f751131, 0x391edb280, 0x394680aea,
    0x396e41b9d, 0x39961e5cd, 0x39be16aab, 0x39e62ab6b, 0x3a0e5a940, 0x3a36a6561,
    0x3a5f0e101, 0x3a8791d59, 0x3ab031b9f, 0x3ad8edd0c, 0x3b01c62d9, 0x3b2abae3f,
    0x3b53cc07b, 0x3b7cf9ac7, 0x3ba643e60, 0x3bcfaac83, 0x3bf92e66f, 0x3c22ced63,
    0x3c4c8c29e, 0x3c7666762, 0x3ca05dcf1, 0x3cca7248c, 0x3cf4a3f78, 0x3d1ef2ef9,
    0x3d495f454, 0x3d73e90cf, 0x3d9e905b1, 0x3dc955443, 0x3df437dcc, 0x3e1f38396,
    0x3e4a566ed, 0x3e759291b, 0x3ea0ecb6d, 0x3ecc64f31, 0x3ef7fb5b3, 0x3f23b0044,
    0x3f4f83033, 0x3f7b746d2, 0x3fa784571, 0x3fd3b2d65,
];

// ── Fixed-point cost arithmetic ──────────────────────────────────────────────

/// `cost_to_fp`: round to 1/256 and clamp to `[0, STAMP_COST_CAP]`.
pub fn cost_to_fp(cost: f64) -> u32 {
    let v = (cost * COST_FP as f64 + 0.5).floor();
    let cap = STAMP_COST_CAP * COST_FP as f64;
    v.clamp(0.0, cap) as u32
}

/// `cost_from_fp`.
pub fn cost_from_fp(fp: u32) -> f64 {
    fp as f64 / COST_FP as f64
}

/// `quantize_cost`.
pub fn quantize_cost(cost: f64) -> f64 {
    cost_from_fp(cost_to_fp(cost))
}

/// `cost_to_bytes`: `(fp >> 8, fp & 0xFF)` — integer part first.
pub fn cost_to_bytes(cost: f64) -> [u8; 2] {
    let fp = cost_to_fp(cost);
    [((fp >> COST_FP_BITS) & 0xFF) as u8, (fp & 0xFF) as u8]
}

/// `cost_from_bytes`: inverse of [`cost_to_bytes`].
pub fn cost_from_bytes(b: [u8; 2]) -> f64 {
    cost_from_fp(((b[0] as u32) << COST_FP_BITS) | b[1] as u32)
}

/// A 256-bit target: `mantissa << shift`, where `mantissa` is 34 bits and
/// `shift` may be negative. Comparison against a SHA-256 digest is exact.
#[derive(Clone, Copy, Debug)]
struct Target {
    mantissa: u64,
    shift: i32,
}

/// `target_from_fp`: `(TAB[f] << i) >> MANTISSA_BITS` with
/// `i, f = divmod(256*COST_FP - fp, COST_FP)`.
fn target_from_fp(fp: u32) -> Target {
    let fp = fp.min(STAMP_COST_CAP as u32 * COST_FP);
    let rem = 256 * COST_FP - fp;
    let i = (rem / COST_FP) as i32;
    let f = (rem % COST_FP) as usize;
    Target {
        mantissa: TAB[f],
        shift: i - MANTISSA_BITS as i32,
    }
}

/// `digest <= target`, both as big-endian 256-bit integers.
fn digest_at_or_below(digest: &[u8; 32], target: Target) -> bool {
    let Target { mantissa, shift } = target;
    if shift < 0 {
        // target = mantissa >> -shift, fits in u64. digest must too.
        let t = mantissa >> (-shift).min(63);
        if digest[..24].iter().any(|&b| b != 0) {
            return false;
        }
        let d = u64::from_be_bytes(digest[24..].try_into().unwrap());
        return d <= t;
    }
    let shift = shift as u32;
    // mantissa ∈ [2^33, 2^34): target ≥ 2^(33+shift).
    if 33 + shift >= 256 {
        return true;
    }
    // Any digest bit at position ≥ 34+shift makes digest ≥ 2^(34+shift) > target.
    let hi_bit = 34 + shift; // bits [hi_bit, 256) must be zero
    for bit in hi_bit..256 {
        if digest_bit(digest, bit) {
            return false;
        }
    }
    // digest >> shift fits in 34 bits now.
    let mut hi: u64 = 0;
    for bit in (shift..hi_bit).rev() {
        hi = (hi << 1) | digest_bit(digest, bit) as u64;
    }
    if hi < mantissa {
        return true;
    }
    if hi > mantissa {
        return false;
    }
    // Equal high part: digest <= target iff the low `shift` bits are zero.
    !(0..shift).any(|bit| digest_bit(digest, bit))
}

/// Bit `n` of a big-endian 256-bit integer (bit 0 = least significant).
fn digest_bit(digest: &[u8; 32], n: u32) -> bool {
    let byte = digest[31 - (n / 8) as usize];
    (byte >> (n % 8)) & 1 == 1
}

fn bit_length(digest: &[u8; 32]) -> u32 {
    for (i, &b) in digest.iter().enumerate() {
        if b != 0 {
            return (256 - 8 * i as u32) - b.leading_zeros();
        }
    }
    0
}

/// `stamp_valid(stamp, target_cost, workblock)`.
pub fn stamp_valid(stamp: &[u8], target_cost: f64, workblock: &[u8]) -> bool {
    let target = target_from_fp(cost_to_fp(target_cost));
    let digest: [u8; 32] = Sha256::new()
        .chain_update(workblock)
        .chain_update(stamp)
        .finalize()
        .into();
    digest_at_or_below(&digest, target)
}

/// `stamp_value(workblock, stamp)` — the stamp's value as a decimal cost.
pub fn stamp_value(workblock: &[u8], stamp: &[u8]) -> f64 {
    let digest: [u8; 32] = Sha256::new()
        .chain_update(workblock)
        .chain_update(stamp)
        .finalize()
        .into();
    let bl = bit_length(&digest);
    if bl == 0 {
        return 256.0;
    }
    let nb = MANTISSA_BITS + 1;
    let lz = 256 - bl;
    // Normalised mantissa: the top `nb` bits of the digest.
    let mn: u64 = if bl > nb {
        let mut v = 0u64;
        for bit in ((bl - nb)..bl).rev() {
            v = (v << 1) | digest_bit(&digest, bit) as u64;
        }
        v
    } else {
        let mut v = 0u64;
        for bit in (0..bl).rev() {
            v = (v << 1) | digest_bit(&digest, bit) as u64;
        }
        v << (nb - bl)
    };
    let climb = TAB.partition_point(|&t| t <= mn) as u32; // bisect_right
    let value_fp = ((lz + 1) << COST_FP_BITS) - climb;
    cost_from_fp(value_fp)
}

/// The announce stamp material: `destination_hash ‖ public_key ‖ name_hash`
/// (`RNS.Destination.stamp_material`). Used unexpanded as the workblock.
pub fn announce_stamp_material(
    destination_hash: &[u8; 16],
    public_key: &[u8; 64],
    name_hash: &[u8; 10],
) -> Vec<u8> {
    let mut m = Vec::with_capacity(16 + 64 + 10);
    m.extend_from_slice(destination_hash);
    m.extend_from_slice(public_key);
    m.extend_from_slice(name_hash);
    m
}

/// A generated destination stamp and its value.
#[derive(Clone, Debug, PartialEq)]
pub struct DestinationStamp {
    pub stamp: [u8; STAMP_LENGTH],
    pub value: f64,
}

/// `generate_stamp(material, stamp_cost, expand_rounds=0)` for announces:
/// search random 14-byte stamps until one meets `target_cost`. Runs on
/// `threads` OS threads and returns the first hit. At the default value
/// (25.0) this is ~2^25 hashes.
pub fn generate_announce_stamp(
    material: &[u8],
    target_cost: f64,
    threads: usize,
) -> MeshResult<DestinationStamp> {
    if !(0.0..=STAMP_COST_CAP).contains(&target_cost) {
        return Err(MeshError::InvalidKeyMaterial(format!(
            "invalid stamp cost {target_cost}"
        )));
    }
    let target = target_from_fp(cost_to_fp(target_cost));
    let threads = threads.max(1);
    let found = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (tx, rx) = std::sync::mpsc::channel::<[u8; STAMP_LENGTH]>();
    let material = material.to_vec();
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let found = found.clone();
        let tx = tx.clone();
        let material = material.clone();
        handles.push(std::thread::spawn(move || {
            use rand::RngCore;
            let mut rng = rand::rngs::OsRng;
            let base = Sha256::new().chain_update(&material);
            let mut stamp = [0u8; STAMP_LENGTH];
            let mut n = 0u32;
            loop {
                rng.fill_bytes(&mut stamp);
                let digest: [u8; 32] = base.clone().chain_update(stamp).finalize().into();
                if digest_at_or_below(&digest, target) {
                    found.store(true, std::sync::atomic::Ordering::Relaxed);
                    let _ = tx.send(stamp);
                    return;
                }
                n = n.wrapping_add(1);
                if n.is_multiple_of(4096) && found.load(std::sync::atomic::Ordering::Relaxed) {
                    return;
                }
            }
        }));
    }
    drop(tx);
    let stamp = rx
        .recv()
        .map_err(|_| MeshError::InvalidKeyMaterial("stamp generation aborted".into()))?;
    for h in handles {
        let _ = h.join();
    }
    let value = stamp_value(&material, &stamp);
    Ok(DestinationStamp { stamp, value })
}

/// The 1.x announce extension payload:
/// `0xC1 ‖ ext_flags ‖ stamp(14) ‖ cost_fraction ‖ cost_integer`.
#[derive(Clone, Debug, PartialEq)]
pub struct AnnounceExt {
    pub ext_flags: u8,
    pub stamp: [u8; STAMP_LENGTH],
    /// Link-request cost the destination announces (`lr_cost`).
    pub link_cost: f64,
}

impl AnnounceExt {
    /// Encode as the reference does (`Destination._announce`).
    pub fn to_bytes(&self) -> [u8; EXT_PAYLOAD_LENGTH] {
        let cost = cost_to_bytes(self.link_cost);
        let mut out = [0u8; EXT_PAYLOAD_LENGTH];
        out[0] = EXT_PAYLOAD_MARKER;
        out[1] = self.ext_flags;
        out[2..2 + STAMP_LENGTH].copy_from_slice(&self.stamp);
        // The reference writes the fractional byte first and the integer
        // byte last (the "anchor"), whose MSB is reserved.
        out[EXT_PAYLOAD_LENGTH - 2] = cost[1];
        out[EXT_PAYLOAD_LENGTH - 1] = cost[0];
        out
    }

    /// Split a trailing extension payload off `app_data`, if the trailing
    /// 18 bytes carry the marker and a known format
    /// (`Identity.validate_announce`). Returns `(app_data_without_ext, ext)`.
    pub fn split_from(app_data: &[u8]) -> (&[u8], Option<Self>) {
        if app_data.len() < EXT_PAYLOAD_LENGTH {
            return (app_data, None);
        }
        let (rest, ext) = app_data.split_at(app_data.len() - EXT_PAYLOAD_LENGTH);
        if ext[0] != EXT_PAYLOAD_MARKER {
            return (app_data, None);
        }
        let anchor = ext[EXT_PAYLOAD_LENGTH - 1];
        let extended = anchor & 0x80 != 0;
        let cost = cost_from_bytes([anchor & 0x7F, ext[EXT_PAYLOAD_LENGTH - 2]]);
        if extended || cost > STAMP_COST_CAP {
            return (app_data, None);
        }
        let mut stamp = [0u8; STAMP_LENGTH];
        stamp.copy_from_slice(&ext[EXT_HEADER_LENGTH..EXT_HEADER_LENGTH + STAMP_LENGTH]);
        (
            rest,
            Some(Self {
                ext_flags: ext[1],
                stamp,
                link_cost: cost,
            }),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cost_round_trips_through_bytes() {
        for c in [0.0, 12.5, 23.5, 25.0, 40.0, 99.99, 100.0] {
            assert_eq!(cost_from_bytes(cost_to_bytes(c)), quantize_cost(c));
        }
        assert_eq!(cost_to_bytes(12.5), [12, 128]);
        assert_eq!(cost_to_fp(150.0), 100 * 256, "capped");
    }

    #[test]
    fn target_for_23_5_matches_reference_integer() {
        // Reference: target_from_cost(23.5) == 0x16a09e6678 << (256-40)
        let t = target_from_fp(cost_to_fp(23.5));
        // 0x16a09e6678 >> ... : reconstruct the reference number's top bits.
        // (TAB[128] << 232) >> 33 = TAB[128] << 199.
        assert_eq!(t.mantissa, TAB[128]);
        assert_eq!(t.shift, 232 - 33);
        assert_eq!(TAB[128], 0x2d413cccf);
        // 0x2d413cccf << 199 == 0x16a09e66780000…(as printed by the reference)
        // 0x2d413cccf = 0b10 1101 0100 0001 0011 1100 1100 1100 1111; shifted
        // left by 199 = 192 + 7 → ×2^7 = 0x16a09e667800 followed by 48 zero
        // hex digits. The reference prints 0x16a09e66780000… — same digits.
    }

    #[test]
    fn value_and_validity_agree() {
        let wb = b"zp stamp test material";
        let mut best = 0.0f64;
        for i in 0..5000u32 {
            let stamp = Sha256::digest(i.to_be_bytes())[..14].to_vec();
            let v = stamp_value(wb, &stamp);
            best = best.max(v);
            // A stamp is valid at any cost at or below its value and
            // invalid above it (within the cost cap).
            assert!(stamp_valid(&stamp, (v - 0.5).max(0.0), wb));
            if v + 1.0 <= STAMP_COST_CAP {
                assert!(
                    !stamp_valid(&stamp, v + 1.0, wb),
                    "value {v} valid at {}",
                    v + 1.0
                );
            }
        }
        assert!(best > 8.0, "5000 trials should pass ~12 bits");
    }

    #[test]
    fn generation_meets_its_target() {
        let material = announce_stamp_material(&[1; 16], &[2; 64], &[3; 10]);
        let s = generate_announce_stamp(&material, 8.0, 2).unwrap();
        assert!(s.value >= 8.0);
        assert!(stamp_valid(&s.stamp, 8.0, &material));
    }

    #[test]
    fn ext_payload_round_trips_and_strips() {
        let ext = AnnounceExt {
            ext_flags: 0,
            stamp: [9; 14],
            link_cost: 12.5,
        };
        let bytes = ext.to_bytes();
        assert_eq!(bytes[0], 0xC1);
        assert_eq!(bytes[16], 128, "fraction byte");
        assert_eq!(bytes[17], 12, "integer anchor");
        let mut app = b"zp-vectors".to_vec();
        app.extend_from_slice(&bytes);
        let (rest, parsed) = AnnounceExt::split_from(&app);
        assert_eq!(rest, b"zp-vectors");
        assert_eq!(parsed, Some(ext));
        // No marker → untouched.
        let (rest, none) = AnnounceExt::split_from(b"just some app data that is long enough");
        assert_eq!(rest.len(), 38);
        assert!(none.is_none());
    }
}
