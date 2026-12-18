//! Mesh envelope — receipt-in-mesh carrier.
//!
//! Wraps a ZeroPoint receipt for transmission over mesh links.
//! The primary challenge: a full JSON receipt can be 2-4 KB, but one
//! Reticulum packet carries at most [`crate::packet::ENCRYPTED_MDU`]
//! (383 B) of plaintext to a destination and [`crate::packet::LINK_MDU`]
//! (431 B) over a link.
//!
//! ## Strategy
//!
//! 1. **CompactReceipt**: the essential receipt fields, msgpack-encoded.
//!    A signed execution receipt is ~160 B on the wire.
//!
//! 2. **MeshEnvelope**: the outer wrapper that adds the sender, a sequence
//!    number, a timestamp and an ed25519 signature. ~97 B of overhead.
//!
//! ## Wire encoding (dense, 2026-11)
//!
//! Both types serialise through hand-written `Serialize`/`Deserialize`
//! impls as *positional* msgpack arrays with binary fields — not the
//! `to_vec_named` maps the first version used. The named form spent
//! 213 B on envelope overhead alone (field names, a hex sender, and
//! `Vec<u8>` emitted as an array of integers rather than `bin`), and a
//! signed receipt came to 559 B: more than a link packet holds. The dense
//! form carries the same information in ~257 B.
//!
//! * `MeshEnvelope` → `[type:u8, sender:bin16, seq:uint, ts:int,
//!   payload:bin, signature:bin64]`
//! * `CompactReceipt` → `[id|nil, id_prefix|nil, rt, st, tg, ch:bin32,
//!   ts, pr|nil, pd|nil, ra|nil, sg:bin64|nil, ex:json-str|nil]`.
//!   A finalised receipt's id is `{prefix}-{content_hash}`, so only the
//!   prefix travels; an id of any other shape travels whole.
//!
//! The in-memory structs are unchanged: `sender` is still the hex address,
//! `ch` and `sg` are still hex strings. Only the bytes on the wire moved.
//! A peer still sending the named form is refused with a named error —
//! there is no dual-read; every node re-identifies on this change anyway
//! (RETICULUM-CONFORMANCE-2026-11).

use chrono::Utc;
use serde::de::{self, SeqAccess, Visitor};
use serde::ser::SerializeTuple;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{MeshError, MeshResult};

/// Largest possible `MeshEnvelope` overhead on the wire: array header,
/// type byte, `bin16` sender (2 + 16), a 9-byte `seq`, a 9-byte `ts`,
/// a `bin16` payload header (3) and a `bin8` signature (2 + 64).
/// `envelope_overhead_never_exceeds_the_constant` measures it.
pub const ENVELOPE_OVERHEAD_MAX: usize = 1 + 1 + 18 + 9 + 9 + 3 + 66;

/// Maximum size for a compact receipt so that, enveloped, it fits one
/// link packet (`LINK_MDU`) whatever the sequence number.
pub const MAX_COMPACT_RECEIPT_SIZE: usize = crate::packet::LINK_MDU - ENVELOPE_OVERHEAD_MAX;

// ── Dense-wire helpers ────────────────────────────────────────────────────

/// Borrowed bytes that serialise as msgpack `bin`, not as an array.
struct Bin<'a>(&'a [u8]);

impl Serialize for Bin<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(self.0)
    }
}

/// Owned bytes that deserialise from msgpack `bin` (or, leniently, from
/// an array of integers).
struct BinBuf(Vec<u8>);

impl<'de> Deserialize<'de> for BinBuf {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = BinBuf;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("msgpack bin")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<BinBuf, E> {
                Ok(BinBuf(v.to_vec()))
            }
            fn visit_borrowed_bytes<E: de::Error>(self, v: &'de [u8]) -> Result<BinBuf, E> {
                Ok(BinBuf(v.to_vec()))
            }
            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<BinBuf, E> {
                Ok(BinBuf(v))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<BinBuf, A::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(b) = seq.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(BinBuf(out))
            }
        }
        d.deserialize_bytes(V)
    }
}

/// `#[serde(with = "crate::envelope::bin")]` for a `Vec<u8>` field that
/// must travel as msgpack `bin` rather than as an array of integers (which
/// costs up to two bytes per byte).
pub mod bin {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        super::BinBuf::deserialize(d).map(|b| b.0)
    }
}

/// A hex string on the wire: `bin` when it decodes to exactly `n` bytes,
/// otherwise the string itself (so a malformed value survives a round
/// trip and is rejected by the verifier, not the decoder).
enum HexOrStr<'a> {
    Bin(Vec<u8>),
    Str(&'a str),
}

impl<'a> HexOrStr<'a> {
    fn of(s: &'a str, n: usize) -> Self {
        match hex::decode(s) {
            Ok(b) if b.len() == n && s.len() == 2 * n => HexOrStr::Bin(b),
            _ => HexOrStr::Str(s),
        }
    }
}

impl Serialize for HexOrStr<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            HexOrStr::Bin(b) => s.serialize_bytes(b),
            HexOrStr::Str(t) => s.serialize_str(t),
        }
    }
}

/// The decoded side of [`HexOrStr`]: always a `String` in memory.
struct HexField(String);

impl<'de> Deserialize<'de> for HexField {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = HexField;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("msgpack bin or str")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<HexField, E> {
                Ok(HexField(hex::encode(v)))
            }
            fn visit_borrowed_bytes<E: de::Error>(self, v: &'de [u8]) -> Result<HexField, E> {
                Ok(HexField(hex::encode(v)))
            }
            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<HexField, E> {
                Ok(HexField(hex::encode(v)))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<HexField, E> {
                Ok(HexField(v.to_string()))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<HexField, E> {
                Ok(HexField(v))
            }
        }
        d.deserialize_any(V)
    }
}

/// Compact binary representation of a ZeroPoint receipt.
///
/// Strips optional fields and uses msgpack encoding to produce a
/// representation that fits in a single mesh packet (~160 bytes signed,
/// against a budget of [`MAX_COMPACT_RECEIPT_SIZE`]).
///
/// The full receipt can be reconstructed later by merging with
/// cached metadata (executor details, timing, etc.).
///
/// Serialises as a positional array — see the module docs.
#[derive(Debug, Clone)]
pub struct CompactReceipt {
    /// Receipt ID (e.g., "rcpt-a1b2c3...")
    pub id: String,
    /// Receipt type: "execution", "intent", "approval", etc.
    pub rt: String,
    /// Status: "success", "failed", "denied", etc.
    pub st: String,
    /// Trust grade: "A", "B", "C", "D"
    pub tg: String,
    /// Content hash (Blake3, hex)
    pub ch: String,
    /// Created at (Unix timestamp seconds)
    pub ts: i64,
    /// Parent receipt ID (if chained)
    pub pr: Option<String>,
    /// Policy decision: "allow", "deny", "escalate"
    pub pd: Option<String>,
    /// Policy rationale (short)
    pub ra: Option<String>,
    /// Ed25519 signature over the content hash (hex)
    pub sg: Option<String>,
    /// Extension data (compact JSON, for domain-specific fields)
    pub ex: Option<serde_json::Value>,
}

impl CompactReceipt {
    /// Compress a full receipt into compact form.
    pub fn from_receipt(receipt: &zp_receipt::Receipt) -> Self {
        let tg = match receipt.trust_grade {
            zp_receipt::TrustGrade::A => "A",
            zp_receipt::TrustGrade::B => "B",
            zp_receipt::TrustGrade::C => "C",
            zp_receipt::TrustGrade::D => "D",
        };

        let rt = format!("{}", receipt.receipt_type);

        let st = match receipt.status {
            zp_receipt::Status::Success => "success",
            zp_receipt::Status::Partial => "partial",
            zp_receipt::Status::Failed => "failed",
            zp_receipt::Status::Denied => "denied",
            zp_receipt::Status::Timeout => "timeout",
            zp_receipt::Status::Pending => "pending",
        };

        let (pd, ra) = receipt
            .policy
            .as_ref()
            .map(|p| {
                let decision = match p.decision {
                    zp_receipt::Decision::Allow => "allow",
                    zp_receipt::Decision::Deny => "deny",
                    zp_receipt::Decision::Escalate => "escalate",
                    zp_receipt::Decision::AuditOnly => "audit",
                };
                (Some(decision.to_string()), p.rationale.clone())
            })
            .unwrap_or((None, None));

        Self {
            id: receipt.id.clone(),
            rt: rt.to_string(),
            st: st.to_string(),
            tg: tg.to_string(),
            ch: receipt.content_hash.clone(),
            ts: receipt.created_at.timestamp(),
            pr: receipt.parent_receipt_id.clone(),
            pd,
            ra,
            // F8: prefer the typed `signatures` vec (post-F8). Fall back
            // to the legacy single field for receipts that haven't been
            // re-signed under the new format. The mesh wire format
            // currently carries only one base64 signature; we forward
            // the first Ed25519 block we find.
            sg: receipt
                .signatures
                .iter()
                .find(|b| b.algorithm == zp_receipt::SignatureAlgorithm::Ed25519)
                .map(|b| b.signature_b64.clone())
                .or_else(|| receipt.signature.clone()),
            ex: receipt.extensions.as_ref().map(|e| serde_json::json!(e)),
        }
    }

    /// Encode to msgpack bytes for wire transmission (dense positional
    /// form — see the module docs).
    pub fn to_msgpack(&self) -> MeshResult<Vec<u8>> {
        rmp_serde::to_vec(self).map_err(|e| MeshError::Serialization(e.to_string()))
    }

    /// Decode from msgpack bytes.
    pub fn from_msgpack(data: &[u8]) -> MeshResult<Self> {
        rmp_serde::from_slice(data).map_err(|e| MeshError::Serialization(e.to_string()))
    }

    /// Check if this compact receipt fits in a single mesh packet.
    pub fn fits_single_packet(&self) -> MeshResult<bool> {
        let encoded = self.to_msgpack()?;
        Ok(encoded.len() <= MAX_COMPACT_RECEIPT_SIZE)
    }

    /// Sweep 6 (RFC §3.2) — verify the ed25519 signature in `sg` over the
    /// content hash `ch` using the supplied verifying key.
    ///
    /// Returns:
    /// * `Ok(SignatureStatus::Valid)`     — `sg` present, signature checks.
    /// * `Ok(SignatureStatus::Unsigned)`  — `sg` is `None`.
    /// * `Err(MeshError::Serialization)`  — `sg` is present but malformed
    ///   (not hex, wrong length) or verification failed.
    ///
    /// The signed preimage is exactly the bytes of the hex `ch` string.
    /// This matches the producer contract: peers sign `ch.as_bytes()` with
    /// their ed25519 signing key at receipt-compaction time.
    pub fn verify_signature(
        &self,
        key: &ed25519_dalek::VerifyingKey,
    ) -> MeshResult<SignatureStatus> {
        use ed25519_dalek::{Signature, Verifier};

        let Some(sig_hex) = self.sg.as_deref() else {
            return Ok(SignatureStatus::Unsigned);
        };

        let sig_bytes = hex::decode(sig_hex)
            .map_err(|e| MeshError::Serialization(format!("signature hex: {e}")))?;
        if sig_bytes.len() != 64 {
            return Err(MeshError::Serialization(format!(
                "signature length: expected 64, got {}",
                sig_bytes.len()
            )));
        }
        let mut fixed = [0u8; 64];
        fixed.copy_from_slice(&sig_bytes);
        let sig = Signature::from_bytes(&fixed);

        key.verify(self.ch.as_bytes(), &sig)
            .map(|()| SignatureStatus::Valid)
            .map_err(|e| MeshError::Serialization(format!("signature verify: {e}")))
    }

    /// Sign this compact receipt's content hash with the supplied signing
    /// key, populating `self.sg`. Used by senders and by Sweep 6 tests.
    pub fn sign_content_hash(&mut self, signing: &ed25519_dalek::SigningKey) {
        use ed25519_dalek::Signer;
        let sig = signing.sign(self.ch.as_bytes());
        self.sg = Some(hex::encode(sig.to_bytes()));
    }
}

/// Number of positional elements in the `CompactReceipt` wire array.
const COMPACT_RECEIPT_FIELDS: usize = 12;

impl CompactReceipt {
    /// Split `id` into what travels: `(full id | None, prefix | None)`.
    /// A finalised receipt's id is `{prefix}-{content_hash}`; only the
    /// prefix is sent and the id is rebuilt from `ch` on receipt.
    fn id_parts(&self) -> (Option<&str>, Option<&str>) {
        match self
            .id
            .strip_suffix(&self.ch)
            .and_then(|p| p.strip_suffix('-'))
        {
            Some(prefix) if !prefix.is_empty() && !prefix.contains('-') => (None, Some(prefix)),
            _ => (Some(self.id.as_str()), None),
        }
    }
}

impl Serialize for CompactReceipt {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let (id, prefix) = self.id_parts();
        let ex = self.ex.as_ref().map(|v| v.to_string());
        let mut t = s.serialize_tuple(COMPACT_RECEIPT_FIELDS)?;
        t.serialize_element(&id)?;
        t.serialize_element(&prefix)?;
        t.serialize_element(&self.rt)?;
        t.serialize_element(&self.st)?;
        t.serialize_element(&self.tg)?;
        t.serialize_element(&HexOrStr::of(&self.ch, 32))?;
        t.serialize_element(&self.ts)?;
        t.serialize_element(&self.pr)?;
        t.serialize_element(&self.pd)?;
        t.serialize_element(&self.ra)?;
        t.serialize_element(&self.sg.as_deref().map(|h| HexOrStr::of(h, 64)))?;
        t.serialize_element(&ex)?;
        t.end()
    }
}

impl<'de> Deserialize<'de> for CompactReceipt {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = CompactReceipt;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(
                    f,
                    "a {COMPACT_RECEIPT_FIELDS}-element compact receipt array"
                )
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut q: A) -> Result<CompactReceipt, A::Error> {
                let mut i = 0usize;
                macro_rules! next {
                    () => {{
                        i += 1;
                        q.next_element()?
                            .ok_or_else(|| de::Error::invalid_length(i - 1, &self))?
                    }};
                }
                let id: Option<String> = next!();
                let prefix: Option<String> = next!();
                let rt: String = next!();
                let st: String = next!();
                let tg: String = next!();
                let ch: HexField = next!();
                let ts: i64 = next!();
                let pr: Option<String> = next!();
                let pd: Option<String> = next!();
                let ra: Option<String> = next!();
                let sg: Option<HexField> = next!();
                let ex: Option<String> = next!();
                let ch = ch.0;
                let id = match (id, prefix) {
                    (Some(id), _) => id,
                    (None, Some(p)) => format!("{p}-{ch}"),
                    (None, None) => {
                        return Err(de::Error::custom(
                            "compact receipt carries neither id nor prefix",
                        ))
                    }
                };
                let ex = match ex {
                    None => None,
                    Some(j) => Some(serde_json::from_str(&j).map_err(de::Error::custom)?),
                };
                Ok(CompactReceipt {
                    id,
                    rt,
                    st,
                    tg,
                    ch,
                    ts,
                    pr,
                    pd,
                    ra,
                    sg: sg.map(|h| h.0),
                    ex,
                })
            }
        }
        d.deserialize_tuple(COMPACT_RECEIPT_FIELDS, V)
    }
}

/// Result of verifying a `CompactReceipt` signature against a peer key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureStatus {
    /// `sg` field was present and verified against the supplied key.
    Valid,
    /// `sg` field was absent; nothing to verify.
    Unsigned,
}

/// Compact wire representation of a capability delegation grant.
///
/// Uses short field names and strips non-essential fields to fit within
/// the 465-byte mesh packet MTU when wrapped in a MeshEnvelope.
/// Similar strategy to CompactReceipt.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompactDelegation {
    /// Grant ID (e.g., "grant-...")
    pub id: String,
    /// Capability type: "r"=Read, "w"=Write, "x"=Execute, "a"=Admin, "c"=Composite
    pub ct: String,
    /// Scope strings
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sc: Vec<String>,
    /// Tools (Execute only)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tl: Vec<String>,
    /// Grantor
    pub gr: String,
    /// Grantee
    pub ge: String,
    /// Trust tier (as u8)
    pub tt: u8,
    /// Created at (Unix timestamp)
    pub ts: i64,
    /// Receipt ID
    pub ri: String,
    /// Parent grant ID (if delegated)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pi: Option<String>,
    /// Delegation depth
    #[serde(default)]
    pub dd: u8,
    /// Max delegation depth
    #[serde(default = "default_max_del_depth")]
    pub md: u8,
    /// Expiry (Unix timestamp, if set)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ex: Option<i64>,
}

fn default_max_del_depth() -> u8 {
    3
}

impl CompactDelegation {
    /// Compress a full CapabilityGrant into compact wire form.
    pub fn from_grant(grant: &zp_core::CapabilityGrant) -> Self {
        let (ct, sc, tl) = match &grant.capability {
            zp_core::GrantedCapability::Read { scope } => ("r".to_string(), scope.clone(), vec![]),
            zp_core::GrantedCapability::Write { scope } => ("w".to_string(), scope.clone(), vec![]),
            zp_core::GrantedCapability::Execute { languages } => {
                ("x".to_string(), languages.clone(), vec![])
            }
            zp_core::GrantedCapability::CredentialAccess { credential_refs } => {
                ("cr".to_string(), credential_refs.clone(), vec![])
            }
            zp_core::GrantedCapability::ApiCall { endpoints } => {
                ("ac".to_string(), endpoints.clone(), vec![])
            }
            zp_core::GrantedCapability::ConfigChange { settings } => {
                ("cc".to_string(), settings.clone(), vec![])
            }
            zp_core::GrantedCapability::MeshSend { destinations } => {
                ("ms".to_string(), destinations.clone(), vec![])
            }
            zp_core::GrantedCapability::Custom { name, parameters } => (
                "cu".to_string(),
                vec![name.clone()],
                vec![parameters.to_string()],
            ),
            zp_core::GrantedCapability::ToolCall { tools } => {
                ("tc".to_string(), tools.clone(), vec![])
            }
        };

        let tt = grant.trust_tier.as_u8();

        Self {
            id: grant.id.clone(),
            ct,
            sc,
            tl,
            gr: grant.grantor.clone(),
            ge: grant.grantee.clone(),
            tt,
            ts: grant.created_at.timestamp(),
            ri: grant.receipt_id.clone(),
            pi: grant.parent_grant_id.clone(),
            dd: grant.delegation_depth,
            md: grant.max_delegation_depth,
            ex: grant.expires_at.map(|dt| dt.timestamp()),
        }
    }

    /// Reconstruct a CapabilityGrant from compact form.
    ///
    /// Note: constraints and signature are not preserved in compact form.
    pub fn to_grant(&self) -> zp_core::CapabilityGrant {
        use chrono::{DateTime, Utc};

        let capability = match self.ct.as_str() {
            "r" => zp_core::GrantedCapability::Read {
                scope: self.sc.clone(),
            },
            "w" => zp_core::GrantedCapability::Write {
                scope: self.sc.clone(),
            },
            "x" => zp_core::GrantedCapability::Execute {
                languages: self.sc.clone(),
            },
            "cr" => zp_core::GrantedCapability::CredentialAccess {
                credential_refs: self.sc.clone(),
            },
            "ac" => zp_core::GrantedCapability::ApiCall {
                endpoints: self.sc.clone(),
            },
            "cc" => zp_core::GrantedCapability::ConfigChange {
                settings: self.sc.clone(),
            },
            "ms" => zp_core::GrantedCapability::MeshSend {
                destinations: self.sc.clone(),
            },
            "cu" => zp_core::GrantedCapability::Custom {
                name: self.sc.first().cloned().unwrap_or_default(),
                parameters: self
                    .tl
                    .first()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or(serde_json::Value::Null),
            },
            // `from_grant` emits "tc" for ToolCall; this arm was missing, so a
            // ToolCall grant crossing the mesh decoded as `Read { scope: tools }`
            // — a wildcard tool grant became a wildcard *read* grant. Silent
            // capability-type conversion, no error, no log.
            "tc" => zp_core::GrantedCapability::ToolCall {
                tools: self.sc.clone(),
            },
            // Unknown code from the wire. This cannot be an exhaustive match —
            // `ct` is a string from an untrusted peer, not an enum — so the
            // remaining protection is the *value*. `Read { scope }` granted read
            // access on any code we failed to recognise; `Custom` pairs with no
            // `ActionType`, so `matches_action` returns false for every action
            // and an unrecognised capability authorises nothing.
            unknown => zp_core::GrantedCapability::Custom {
                name: format!("mesh:unrecognised:{unknown}"),
                parameters: serde_json::Value::Null,
            },
        };

        // Wire format clamps unknown tier bytes to Tier2 (the highest tier
        // a pre-T3 peer would have understood). T5 cannot legitimately
        // reach the wire — running nodes never hold it.
        let trust_tier = zp_core::policy::TrustTier::from_u8(self.tt)
            .filter(|t| !t.is_ceremony())
            .unwrap_or(zp_core::policy::TrustTier::Tier2);

        let created_at = DateTime::<Utc>::from_timestamp(self.ts, 0).unwrap_or_else(Utc::now);

        let expires_at = self
            .ex
            .and_then(|ts| DateTime::<Utc>::from_timestamp(ts, 0));

        zp_core::CapabilityGrant {
            id: self.id.clone(),
            capability,
            constraints: Vec::new(),
            grantor: self.gr.clone(),
            grantee: self.ge.clone(),
            trust_tier,
            created_at,
            expires_at,
            receipt_id: self.ri.clone(),
            signature: None,
            signer_public_key: None,
            parent_grant_id: self.pi.clone(),
            delegation_depth: self.dd,
            max_delegation_depth: self.md,
            provenance: zp_core::GrantProvenance::default(),
            issued_via: None,
            // P4 (#197): mesh envelopes do not carry standing-delegation
            // metadata yet — peers exchange these as classic point-in-time
            // grants. The wire format may extend in P5 to carry lease info.
            lease_policy: None,
            renewal_authorities: Vec::new(),
            revocable_by: Vec::new(),
            redelegation: zp_core::RedelegationPolicy::Forbidden,
            revocation_anchor: None,
            last_renewed_at: None,
            renewal_count: 0,
            subject_public_key: None,
            renews: None,
            grantee_type: None,
            task_description: None,
            context_receipts: Vec::new(),
        }
    }

    /// Encode to msgpack bytes.
    pub fn to_msgpack(&self) -> MeshResult<Vec<u8>> {
        rmp_serde::to_vec_named(self).map_err(|e| MeshError::Serialization(e.to_string()))
    }

    /// Decode from msgpack bytes.
    pub fn from_msgpack(data: &[u8]) -> MeshResult<Self> {
        rmp_serde::from_slice(data).map_err(|e| MeshError::Serialization(e.to_string()))
    }
}

/// Envelope type — what kind of payload this envelope carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum EnvelopeType {
    /// A compact receipt.
    Receipt = 0x01,
    /// A delegation request (agent→agent).
    Delegation = 0x02,
    /// A guard evaluation request.
    GuardRequest = 0x03,
    /// A guard evaluation response.
    GuardResponse = 0x04,
    /// An announce with agent capabilities.
    AgentAnnounce = 0x05,
    /// A receipt chain segment (multiple receipts).
    ReceiptChain = 0x06,

    // --- Phase 3: Policy propagation ---
    /// Broadcast of loaded policy module metadata.
    PolicyAdvertisement = 0x10,
    /// Request to pull specific policy modules by hash.
    PolicyPullRequest = 0x11,
    /// Response indicating which modules will be sent.
    PolicyPullResponse = 0x12,
    /// Propose which policies should govern a link.
    PolicyProposal = 0x13,
    /// Vote on a policy proposal.
    PolicyVote = 0x14,
    /// Finalized agreement on enforced policies.
    PolicyAgreement = 0x15,
    /// A chunk of WASM module bytes.
    PolicyChunk = 0x16,

    // --- Phase 3 Step 3: Collective audit ---
    /// An audit challenge requesting chain segments from a peer.
    AuditChallenge = 0x20,
    /// An audit response containing compact audit entries.
    AuditResponse = 0x21,
    /// An attestation that a peer's audit chain was verified.
    AuditAttestation = 0x22,

    // --- Phase 3 Step 4: Reputation ---
    /// A reputation summary broadcast about a peer.
    ReputationSummary = 0x30,
}

impl EnvelopeType {
    /// The type for a wire byte, or `None` for a code this build does not
    /// know. Must list every variant above; `envelope_type_codes_round_trip`
    /// checks it.
    pub fn from_u8(b: u8) -> Option<Self> {
        use EnvelopeType::*;
        Some(match b {
            0x01 => Receipt,
            0x02 => Delegation,
            0x03 => GuardRequest,
            0x04 => GuardResponse,
            0x05 => AgentAnnounce,
            0x06 => ReceiptChain,
            0x10 => PolicyAdvertisement,
            0x11 => PolicyPullRequest,
            0x12 => PolicyPullResponse,
            0x13 => PolicyProposal,
            0x14 => PolicyVote,
            0x15 => PolicyAgreement,
            0x16 => PolicyChunk,
            0x20 => AuditChallenge,
            0x21 => AuditResponse,
            0x22 => AuditAttestation,
            0x30 => ReputationSummary,
            _ => return None,
        })
    }

    /// Every variant, for exhaustiveness checks.
    pub const ALL: [EnvelopeType; 17] = [
        EnvelopeType::Receipt,
        EnvelopeType::Delegation,
        EnvelopeType::GuardRequest,
        EnvelopeType::GuardResponse,
        EnvelopeType::AgentAnnounce,
        EnvelopeType::ReceiptChain,
        EnvelopeType::PolicyAdvertisement,
        EnvelopeType::PolicyPullRequest,
        EnvelopeType::PolicyPullResponse,
        EnvelopeType::PolicyProposal,
        EnvelopeType::PolicyVote,
        EnvelopeType::PolicyAgreement,
        EnvelopeType::PolicyChunk,
        EnvelopeType::AuditChallenge,
        EnvelopeType::AuditResponse,
        EnvelopeType::AuditAttestation,
        EnvelopeType::ReputationSummary,
    ];
}

/// Mesh envelope — the carrier for receipts and agent messages.
///
/// Adds routing metadata, sequencing, and authentication around
/// the payload (typically a CompactReceipt).
///
/// Serialises as `[type:u8, sender:bin16, seq, ts, payload:bin,
/// signature:bin64]` — see the module docs.
#[derive(Debug, Clone)]
pub struct MeshEnvelope {
    /// Envelope type.
    pub envelope_type: EnvelopeType,
    /// Sender's identity hash (16 bytes, hex).
    pub sender: String,
    /// Sequence number (for ordering and dedup).
    pub seq: u64,
    /// Timestamp (Unix seconds).
    pub ts: i64,
    /// The payload (msgpack-encoded inner data).
    pub payload: Vec<u8>,
    /// Ed25519 signature over
    /// (envelope_type ‖ sender bytes ‖ seq ‖ ts ‖ payload), 64 bytes.
    pub signature: Vec<u8>,
}

/// Number of positional elements in the `MeshEnvelope` wire array.
const ENVELOPE_FIELDS: usize = 6;

/// The sender as it travels and as it is signed: the 16 raw bytes when
/// the address is a 32-hex identity hash, else the address's own bytes.
fn sender_wire_bytes(sender: &str) -> Vec<u8> {
    match HexOrStr::of(sender, 16) {
        HexOrStr::Bin(b) => b,
        HexOrStr::Str(s) => s.as_bytes().to_vec(),
    }
}

impl Serialize for MeshEnvelope {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut t = s.serialize_tuple(ENVELOPE_FIELDS)?;
        t.serialize_element(&(self.envelope_type as u8))?;
        t.serialize_element(&HexOrStr::of(&self.sender, 16))?;
        t.serialize_element(&self.seq)?;
        t.serialize_element(&self.ts)?;
        t.serialize_element(&Bin(&self.payload))?;
        t.serialize_element(&Bin(&self.signature))?;
        t.end()
    }
}

impl<'de> Deserialize<'de> for MeshEnvelope {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = MeshEnvelope;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(f, "a {ENVELOPE_FIELDS}-element mesh envelope array")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut q: A) -> Result<MeshEnvelope, A::Error> {
                let mut i = 0usize;
                macro_rules! next {
                    () => {{
                        i += 1;
                        q.next_element()?
                            .ok_or_else(|| de::Error::invalid_length(i - 1, &self))?
                    }};
                }
                let code: u8 = next!();
                let envelope_type = EnvelopeType::from_u8(code).ok_or_else(|| {
                    de::Error::custom(format!("unknown envelope type 0x{code:02x}"))
                })?;
                let sender: HexField = next!();
                let seq: u64 = next!();
                let ts: i64 = next!();
                let payload: BinBuf = next!();
                let signature: BinBuf = next!();
                Ok(MeshEnvelope {
                    envelope_type,
                    sender: sender.0,
                    seq,
                    ts,
                    payload: payload.0,
                    signature: signature.0,
                })
            }
        }
        d.deserialize_tuple(ENVELOPE_FIELDS, V)
    }
}

impl MeshEnvelope {
    /// Create and sign an envelope carrying a compact receipt.
    pub fn receipt(
        identity: &crate::identity::MeshIdentity,
        receipt: &CompactReceipt,
        seq: u64,
    ) -> MeshResult<Self> {
        let payload = receipt.to_msgpack()?;
        Self::new(identity, EnvelopeType::Receipt, payload, seq)
    }

    /// Create and sign an envelope with arbitrary typed payload.
    pub fn new(
        identity: &crate::identity::MeshIdentity,
        envelope_type: EnvelopeType,
        payload: Vec<u8>,
        seq: u64,
    ) -> MeshResult<Self> {
        let sender = identity.address();
        let ts = Utc::now().timestamp();

        let sign_data = signing_material(envelope_type as u8, &sender, seq, ts, &payload);
        let signature = identity.sign(&sign_data).to_vec();

        Ok(Self {
            envelope_type,
            sender,
            seq,
            ts,
            payload,
            signature,
        })
    }

    /// Encode to msgpack bytes for inclusion in a mesh packet (dense
    /// positional form — see the module docs).
    pub fn to_msgpack(&self) -> MeshResult<Vec<u8>> {
        rmp_serde::to_vec(self).map_err(|e| MeshError::Serialization(e.to_string()))
    }

    /// Decode from msgpack bytes.
    ///
    /// The pre-2026-11 named form (a msgpack map) is refused by name rather
    /// than mis-parsed: the first byte of that form is a fixmap marker.
    pub fn from_msgpack(data: &[u8]) -> MeshResult<Self> {
        if let Some(first) = data.first() {
            if (0x80..=0x8f).contains(first) || *first == 0xde || *first == 0xdf {
                return Err(MeshError::Serialization(
                    "legacy named mesh envelope (pre-2026-11 wire form); peer must upgrade".into(),
                ));
            }
        }
        rmp_serde::from_slice(data).map_err(|e| MeshError::Serialization(e.to_string()))
    }

    /// Verify the envelope signature against a known public key.
    pub fn verify(&self, signing_public_key: &[u8; 32]) -> MeshResult<bool> {
        if self.signature.len() != 64 {
            return Err(MeshError::InvalidPacket(format!(
                "signature must be 64 bytes, got {}",
                self.signature.len()
            )));
        }
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&self.signature);

        let sign_data = signing_material(
            self.envelope_type as u8,
            &self.sender,
            self.seq,
            self.ts,
            &self.payload,
        );
        crate::identity::MeshIdentity::verify_with_key(signing_public_key, &sign_data, &sig)
    }

    /// Extract the compact receipt from a Receipt-type envelope.
    pub fn extract_receipt(&self) -> MeshResult<CompactReceipt> {
        if self.envelope_type as u8 != EnvelopeType::Receipt as u8 {
            return Err(MeshError::InvalidPacket(
                "envelope is not a receipt type".into(),
            ));
        }
        CompactReceipt::from_msgpack(&self.payload)
    }

    /// Create and sign an envelope carrying a compact delegation.
    pub fn delegation(
        identity: &crate::identity::MeshIdentity,
        delegation: &CompactDelegation,
        seq: u64,
    ) -> MeshResult<Self> {
        let payload = delegation.to_msgpack()?;
        Self::new(identity, EnvelopeType::Delegation, payload, seq)
    }

    /// Extract the compact delegation from a Delegation-type envelope.
    pub fn extract_delegation(&self) -> MeshResult<CompactDelegation> {
        if self.envelope_type as u8 != EnvelopeType::Delegation as u8 {
            return Err(MeshError::InvalidPacket(
                "envelope is not a delegation type".into(),
            ));
        }
        CompactDelegation::from_msgpack(&self.payload)
    }

    /// Create and sign an envelope carrying a policy advertisement.
    pub fn policy_advertisement(
        identity: &crate::identity::MeshIdentity,
        ad: &crate::policy_sync::PolicyAdvertisement,
        seq: u64,
    ) -> MeshResult<Self> {
        let payload =
            rmp_serde::to_vec_named(ad).map_err(|e| MeshError::Serialization(e.to_string()))?;
        Self::new(identity, EnvelopeType::PolicyAdvertisement, payload, seq)
    }

    /// Create and sign an envelope carrying a policy chunk.
    pub fn policy_chunk(
        identity: &crate::identity::MeshIdentity,
        chunk: &crate::policy_sync::PolicyChunk,
        seq: u64,
    ) -> MeshResult<Self> {
        let payload =
            rmp_serde::to_vec_named(chunk).map_err(|e| MeshError::Serialization(e.to_string()))?;
        Self::new(identity, EnvelopeType::PolicyChunk, payload, seq)
    }

    // =========================================================================
    // Phase 3 Step 3: Collective Audit envelopes
    // =========================================================================

    /// Create and sign an envelope carrying an audit challenge.
    pub fn audit_challenge(
        identity: &crate::identity::MeshIdentity,
        challenge: &zp_audit::AuditChallenge,
        seq: u64,
    ) -> MeshResult<Self> {
        let payload = rmp_serde::to_vec_named(challenge)
            .map_err(|e| MeshError::Serialization(e.to_string()))?;
        Self::new(identity, EnvelopeType::AuditChallenge, payload, seq)
    }

    /// Create and sign an envelope carrying an audit response.
    pub fn audit_response(
        identity: &crate::identity::MeshIdentity,
        response: &zp_audit::AuditResponse,
        seq: u64,
    ) -> MeshResult<Self> {
        let payload = rmp_serde::to_vec_named(response)
            .map_err(|e| MeshError::Serialization(e.to_string()))?;
        Self::new(identity, EnvelopeType::AuditResponse, payload, seq)
    }

    /// Create and sign an envelope carrying a peer audit attestation.
    pub fn audit_attestation(
        identity: &crate::identity::MeshIdentity,
        attestation: &zp_audit::PeerAuditAttestation,
        seq: u64,
    ) -> MeshResult<Self> {
        let payload = rmp_serde::to_vec_named(attestation)
            .map_err(|e| MeshError::Serialization(e.to_string()))?;
        Self::new(identity, EnvelopeType::AuditAttestation, payload, seq)
    }

    /// Extract an audit challenge from an AuditChallenge-type envelope.
    pub fn extract_audit_challenge(&self) -> MeshResult<zp_audit::AuditChallenge> {
        if self.envelope_type as u8 != EnvelopeType::AuditChallenge as u8 {
            return Err(MeshError::InvalidPacket(
                "envelope is not an audit challenge type".into(),
            ));
        }
        rmp_serde::from_slice(&self.payload).map_err(|e| MeshError::Serialization(e.to_string()))
    }

    /// Extract an audit response from an AuditResponse-type envelope.
    pub fn extract_audit_response(&self) -> MeshResult<zp_audit::AuditResponse> {
        if self.envelope_type as u8 != EnvelopeType::AuditResponse as u8 {
            return Err(MeshError::InvalidPacket(
                "envelope is not an audit response type".into(),
            ));
        }
        rmp_serde::from_slice(&self.payload).map_err(|e| MeshError::Serialization(e.to_string()))
    }

    /// Extract a peer audit attestation from an AuditAttestation-type envelope.
    pub fn extract_audit_attestation(&self) -> MeshResult<zp_audit::PeerAuditAttestation> {
        if self.envelope_type as u8 != EnvelopeType::AuditAttestation as u8 {
            return Err(MeshError::InvalidPacket(
                "envelope is not an audit attestation type".into(),
            ));
        }
        rmp_serde::from_slice(&self.payload).map_err(|e| MeshError::Serialization(e.to_string()))
    }

    // =========================================================================
    // Phase 3 Step 4: Reputation envelopes
    // =========================================================================

    /// Create and sign an envelope carrying a reputation summary.
    pub fn reputation_summary(
        identity: &crate::identity::MeshIdentity,
        summary: &crate::reputation::CompactReputationSummary,
        seq: u64,
    ) -> MeshResult<Self> {
        let payload = summary.to_msgpack()?;
        Self::new(identity, EnvelopeType::ReputationSummary, payload, seq)
    }

    /// Extract a reputation summary from a ReputationSummary-type envelope.
    pub fn extract_reputation_summary(
        &self,
    ) -> MeshResult<crate::reputation::CompactReputationSummary> {
        if self.envelope_type as u8 != EnvelopeType::ReputationSummary as u8 {
            return Err(MeshError::InvalidPacket(
                "envelope is not a reputation summary type".into(),
            ));
        }
        crate::reputation::CompactReputationSummary::from_msgpack(&self.payload)
    }

    /// Total wire size of this envelope when msgpack-encoded.
    pub fn wire_size(&self) -> MeshResult<usize> {
        Ok(self.to_msgpack()?.len())
    }
}

/// Build the canonical bytes for signing/verification:
/// `type ‖ sender bytes ‖ seq (BE u64) ‖ ts (BE i64) ‖ payload`, where the
/// sender bytes are the 16-byte identity hash the wire carries.
fn signing_material(envelope_type: u8, sender: &str, seq: u64, ts: i64, payload: &[u8]) -> Vec<u8> {
    let sender = sender_wire_bytes(sender);
    let mut data = Vec::with_capacity(1 + sender.len() + 8 + 8 + payload.len());
    data.push(envelope_type);
    data.extend_from_slice(&sender);
    data.extend_from_slice(&seq.to_be_bytes());
    data.extend_from_slice(&ts.to_be_bytes());
    data.extend_from_slice(payload);
    data
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::MeshIdentity;

    fn make_test_receipt() -> zp_receipt::Receipt {
        zp_receipt::Receipt::execution("test-agent")
            .status(zp_receipt::Status::Success)
            .trust_grade(zp_receipt::TrustGrade::C)
            .executor_type(zp_receipt::ExecutorType::Agent)
            .runtime("shell")
            .action(zp_receipt::Action::shell_command("ls -la", 0))
            .policy_full(zp_receipt::PolicyDecision {
                decision: zp_receipt::Decision::Allow,
                policy_id: Some("zp-guard-v2".into()),
                trust_tier: None,
                rationale: Some("Safe command".into()),
            })
            .finalize()
    }

    // ------------------------------------------------------------
    // Sweep 6 (RFC §3.2) — CompactReceipt signature policy table
    // ------------------------------------------------------------

    fn signing_pair() -> (ed25519_dalek::SigningKey, ed25519_dalek::VerifyingKey) {
        use rand::rngs::OsRng;
        let signing = ed25519_dalek::SigningKey::generate(&mut OsRng);
        let verifying = signing.verifying_key();
        (signing, verifying)
    }

    #[test]
    fn test_sweep6_verify_signature_unsigned() {
        let receipt = make_test_receipt();
        let compact = CompactReceipt::from_receipt(&receipt);
        assert!(compact.sg.is_none());
        let (_s, v) = signing_pair();
        assert_eq!(
            compact.verify_signature(&v).unwrap(),
            SignatureStatus::Unsigned
        );
    }

    #[test]
    fn test_sweep6_verify_signature_valid() {
        let receipt = make_test_receipt();
        let mut compact = CompactReceipt::from_receipt(&receipt);
        let (signing, verifying) = signing_pair();
        compact.sign_content_hash(&signing);
        assert_eq!(
            compact.verify_signature(&verifying).unwrap(),
            SignatureStatus::Valid
        );
    }

    #[test]
    fn test_sweep6_verify_signature_wrong_key_rejected() {
        let receipt = make_test_receipt();
        let mut compact = CompactReceipt::from_receipt(&receipt);
        let (signing, _) = signing_pair();
        let (_, other_verify) = signing_pair();
        compact.sign_content_hash(&signing);
        assert!(compact.verify_signature(&other_verify).is_err());
    }

    #[test]
    fn test_sweep6_verify_signature_tampered_ch_rejected() {
        let receipt = make_test_receipt();
        let mut compact = CompactReceipt::from_receipt(&receipt);
        let (signing, verifying) = signing_pair();
        compact.sign_content_hash(&signing);
        // Tamper with the content hash after signing.
        compact.ch = "0".repeat(64);
        assert!(compact.verify_signature(&verifying).is_err());
    }

    #[test]
    fn test_sweep6_verify_signature_malformed_hex_rejected() {
        let receipt = make_test_receipt();
        let mut compact = CompactReceipt::from_receipt(&receipt);
        compact.sg = Some("not-hex!!!".to_string());
        let (_, verifying) = signing_pair();
        assert!(compact.verify_signature(&verifying).is_err());
    }

    #[test]
    fn test_sweep6_verify_signature_wrong_length_rejected() {
        let receipt = make_test_receipt();
        let mut compact = CompactReceipt::from_receipt(&receipt);
        // Valid hex, but only 32 bytes instead of 64.
        compact.sg = Some("aa".repeat(32));
        let (_, verifying) = signing_pair();
        assert!(compact.verify_signature(&verifying).is_err());
    }

    #[test]
    fn test_compact_receipt_from_full() {
        let receipt = make_test_receipt();
        let compact = CompactReceipt::from_receipt(&receipt);

        assert!(compact.id.starts_with("rcpt-"));
        assert_eq!(compact.rt, "execution");
        assert_eq!(compact.st, "success");
        assert_eq!(compact.tg, "C");
        assert!(!compact.ch.is_empty());
        assert_eq!(compact.pd, Some("allow".to_string()));
        assert_eq!(compact.ra, Some("Safe command".to_string()));
    }

    #[test]
    fn test_compact_receipt_msgpack_roundtrip() {
        let receipt = make_test_receipt();
        let compact = CompactReceipt::from_receipt(&receipt);

        let encoded = compact.to_msgpack().unwrap();
        let decoded = CompactReceipt::from_msgpack(&encoded).unwrap();

        assert_eq!(decoded.id, compact.id);
        assert_eq!(decoded.rt, compact.rt);
        assert_eq!(decoded.tg, compact.tg);
        assert_eq!(decoded.ch, compact.ch);
    }

    #[test]
    fn test_compact_receipt_fits_mtu() {
        let receipt = make_test_receipt();
        let compact = CompactReceipt::from_receipt(&receipt);
        let encoded = compact.to_msgpack().unwrap();

        // A typical receipt should be well under the limit
        println!("Compact receipt size: {} bytes", encoded.len());
        assert!(
            encoded.len() <= MAX_COMPACT_RECEIPT_SIZE,
            "Compact receipt is {} bytes, max is {}",
            encoded.len(),
            MAX_COMPACT_RECEIPT_SIZE,
        );
    }

    #[test]
    fn test_envelope_sign_and_verify() {
        let identity = MeshIdentity::generate();
        let receipt = make_test_receipt();
        let compact = CompactReceipt::from_receipt(&receipt);

        let envelope = MeshEnvelope::receipt(&identity, &compact, 1).unwrap();

        // Verify with correct key
        assert!(envelope.verify(&identity.signing_public_key()).unwrap());

        // Verify with wrong key fails
        let other = MeshIdentity::generate();
        assert!(!envelope.verify(&other.signing_public_key()).unwrap());
    }

    #[test]
    fn test_envelope_extract_receipt() {
        let identity = MeshIdentity::generate();
        let receipt = make_test_receipt();
        let compact = CompactReceipt::from_receipt(&receipt);

        let envelope = MeshEnvelope::receipt(&identity, &compact, 42).unwrap();
        let extracted = envelope.extract_receipt().unwrap();

        assert_eq!(extracted.id, compact.id);
        assert_eq!(extracted.tg, compact.tg);
    }

    #[test]
    fn test_envelope_fits_mesh_packet() {
        let identity = MeshIdentity::generate();
        let receipt = make_test_receipt();
        let compact = CompactReceipt::from_receipt(&receipt);

        let envelope = MeshEnvelope::receipt(&identity, &compact, 1).unwrap();
        let wire_size = envelope.wire_size().unwrap();

        println!("Envelope wire size: {} bytes", wire_size);
        assert!(
            wire_size <= crate::packet::MAX_DATA_TYPE1,
            "Envelope is {} bytes, max data is {}",
            wire_size,
            crate::packet::MAX_DATA_TYPE1,
        );
    }

    // ------------------------------------------------------------
    // Dense wire form (2026-11)
    // ------------------------------------------------------------

    fn signed_compact() -> CompactReceipt {
        let mut compact = CompactReceipt::from_receipt(&make_test_receipt());
        let (signing, _) = signing_pair();
        compact.sign_content_hash(&signing);
        compact
    }

    #[test]
    fn envelope_overhead_never_exceeds_the_constant() {
        let identity = MeshIdentity::generate();
        let payload = vec![0xA5u8; 300];
        let mut env =
            MeshEnvelope::new(&identity, EnvelopeType::Receipt, payload.clone(), 0).unwrap();
        env.seq = u64::MAX;
        env.ts = i64::MAX;
        let wire = env.to_msgpack().unwrap();
        assert!(
            wire.len() - payload.len() <= ENVELOPE_OVERHEAD_MAX,
            "overhead {} > {ENVELOPE_OVERHEAD_MAX}",
            wire.len() - payload.len()
        );
        // And the usual case is far under it.
        let env = MeshEnvelope::new(&identity, EnvelopeType::Receipt, payload.clone(), 7).unwrap();
        let overhead = env.to_msgpack().unwrap().len() - payload.len();
        assert!(overhead <= 100, "typical overhead {overhead}");
    }

    #[test]
    fn a_signed_receipt_fits_one_identity_encrypted_packet() {
        // The reason for the dense form: before it, a signed execution
        // receipt enveloped to 559 B — over LINK_MDU (431), let alone
        // ENCRYPTED_MDU (383). Now it needs neither a link nor a resource.
        let identity = MeshIdentity::generate();
        let compact = signed_compact();
        let env = MeshEnvelope::receipt(&identity, &compact, 1).unwrap();
        let wire = env.wire_size().unwrap();
        assert!(
            wire <= crate::packet::ENCRYPTED_MDU,
            "signed receipt envelope is {wire} B, ENCRYPTED_MDU is {}",
            crate::packet::ENCRYPTED_MDU
        );
        assert!(compact.to_msgpack().unwrap().len() <= MAX_COMPACT_RECEIPT_SIZE);
    }

    #[test]
    fn dense_envelope_round_trips_and_verifies() {
        let identity = MeshIdentity::generate();
        let compact = signed_compact();
        let env = MeshEnvelope::receipt(&identity, &compact, 99).unwrap();
        let wire = env.to_msgpack().unwrap();
        // Positional array of six, sender as bin16, signature as bin8(64).
        assert_eq!(wire[0], 0x90 | ENVELOPE_FIELDS as u8);
        assert_eq!(wire[1], EnvelopeType::Receipt as u8);
        assert_eq!(wire[2], 0xc4, "sender must be msgpack bin");
        assert_eq!(wire[3], 16);
        let back = MeshEnvelope::from_msgpack(&wire).unwrap();
        assert_eq!(back.sender, env.sender);
        assert_eq!(back.seq, 99);
        assert_eq!(back.ts, env.ts);
        assert_eq!(back.signature, env.signature);
        assert!(back.verify(&identity.signing_public_key()).unwrap());
        let r = back.extract_receipt().unwrap();
        assert_eq!(r.id, compact.id);
        assert_eq!(r.ch, compact.ch);
        assert_eq!(r.sg, compact.sg);
        assert_eq!(r.ra, compact.ra);
    }

    #[test]
    fn compact_receipt_elides_a_derivable_id_and_keeps_any_other() {
        let compact = signed_compact();
        let wire = compact.to_msgpack().unwrap();
        // [nil id, "rcpt" prefix, ...]
        assert_eq!(wire[0], 0x90 | COMPACT_RECEIPT_FIELDS as u8);
        assert_eq!(wire[1], 0xc0, "derivable id travels as nil");
        assert_eq!(&wire[2..7], b"\xa4rcpt");
        assert_eq!(CompactReceipt::from_msgpack(&wire).unwrap().id, compact.id);

        let mut odd = compact.clone();
        odd.id = "rcpt-00000001".into();
        let wire = odd.to_msgpack().unwrap();
        assert_ne!(wire[1], 0xc0, "non-derivable id travels whole");
        assert_eq!(
            CompactReceipt::from_msgpack(&wire).unwrap().id,
            "rcpt-00000001"
        );

        // A prefix containing '-' would be ambiguous on rebuild; sent whole.
        let mut dashed = compact.clone();
        dashed.id = format!("a-b-{}", dashed.ch);
        let wire = dashed.to_msgpack().unwrap();
        assert_eq!(CompactReceipt::from_msgpack(&wire).unwrap().id, dashed.id);
    }

    #[test]
    fn compact_receipt_hex_fields_travel_as_bin_and_malformed_ones_as_text() {
        let compact = signed_compact();
        let wire = compact.to_msgpack().unwrap();
        let back = CompactReceipt::from_msgpack(&wire).unwrap();
        assert_eq!(back.ch, compact.ch);
        assert_eq!(back.sg, compact.sg);
        // ch (64 hex) travels as bin8 of 32; sg (128 hex) as bin8 of 64.
        let has = |marker: &[u8]| wire.windows(2).any(|w| w == marker);
        assert!(has(&[0xc4, 32]), "content hash must be bin32");
        assert!(has(&[0xc4, 64]), "signature must be bin64");

        let mut bad = compact.clone();
        bad.ch = "not-hex".into();
        bad.sg = Some("aa".repeat(32)); // valid hex, wrong length
        let back = CompactReceipt::from_msgpack(&bad.to_msgpack().unwrap()).unwrap();
        assert_eq!(back.ch, "not-hex");
        assert_eq!(back.sg.as_deref(), Some("aa".repeat(32).as_str()));
        let (_, verifying) = signing_pair();
        assert!(back.verify_signature(&verifying).is_err());
    }

    #[test]
    fn compact_receipt_extensions_round_trip() {
        let mut compact = signed_compact();
        compact.ex = Some(serde_json::json!({"k": [1, 2, {"z": null}], "s": "é"}));
        compact.pr = Some("rcpt-parent".into());
        let back = CompactReceipt::from_msgpack(&compact.to_msgpack().unwrap()).unwrap();
        assert_eq!(back.ex, compact.ex);
        assert_eq!(back.pr.as_deref(), Some("rcpt-parent"));
    }

    #[test]
    fn envelope_type_codes_round_trip() {
        for t in EnvelopeType::ALL {
            assert_eq!(EnvelopeType::from_u8(t as u8), Some(t));
        }
        assert_eq!(EnvelopeType::from_u8(0x7f), None);
    }

    #[test]
    fn legacy_named_envelope_is_refused_by_name() {
        // What the pre-2026-11 encoder produced: a six-key map.
        let legacy = rmp_serde::to_vec_named(&serde_json::json!({
            "envelope_type": "Receipt", "sender": "00".repeat(16), "seq": 1,
            "ts": 0, "payload": [], "signature": []
        }))
        .unwrap();
        assert_eq!(legacy[0], 0x86);
        let err = MeshEnvelope::from_msgpack(&legacy).unwrap_err();
        assert!(
            err.to_string().contains("legacy named mesh envelope"),
            "{err}"
        );
    }

    #[test]
    fn unknown_envelope_type_code_is_refused() {
        let identity = MeshIdentity::generate();
        let env = MeshEnvelope::new(&identity, EnvelopeType::Receipt, vec![1, 2, 3], 1).unwrap();
        let mut wire = env.to_msgpack().unwrap();
        wire[1] = 0x7f;
        assert!(MeshEnvelope::from_msgpack(&wire).is_err());
    }

    #[test]
    fn test_policy_advertisement_envelope_roundtrip() {
        use crate::policy_sync::{PolicyAdvertisement, PolicyModuleInfo};
        let identity = MeshIdentity::generate();
        let ad = PolicyAdvertisement {
            modules: vec![PolicyModuleInfo {
                name: "safety_gate".to_string(),
                content_hash: "abc123".to_string(),
                size_bytes: 500,
                min_tier: 0,
            }],
            sender_tier: 1,
        };

        let envelope = MeshEnvelope::policy_advertisement(&identity, &ad, 10).unwrap();
        assert_eq!(envelope.envelope_type, EnvelopeType::PolicyAdvertisement);
        assert_eq!(envelope.seq, 10);
        assert!(envelope.verify(&identity.signing_public_key()).unwrap());

        let encoded = envelope.to_msgpack().unwrap();
        let decoded = MeshEnvelope::from_msgpack(&encoded).unwrap();
        assert_eq!(decoded.envelope_type, EnvelopeType::PolicyAdvertisement);

        // Decode the payload back to verify
        let decoded_ad: PolicyAdvertisement = rmp_serde::from_slice(&decoded.payload).unwrap();
        assert_eq!(decoded_ad.modules.len(), 1);
        assert_eq!(decoded_ad.modules[0].name, "safety_gate");
    }

    #[test]
    fn test_policy_chunk_envelope_roundtrip() {
        use crate::policy_sync::PolicyChunk;
        let identity = MeshIdentity::generate();
        let chunk = PolicyChunk {
            content_hash: "deadbeef".to_string(),
            chunk_index: 2,
            total_chunks: 5,
            data: vec![0xCA, 0xFE, 0xBA, 0xBE],
        };

        let envelope = MeshEnvelope::policy_chunk(&identity, &chunk, 42).unwrap();
        assert_eq!(envelope.envelope_type, EnvelopeType::PolicyChunk);
        assert!(envelope.verify(&identity.signing_public_key()).unwrap());

        let decoded_chunk: PolicyChunk = rmp_serde::from_slice(&envelope.payload).unwrap();
        assert_eq!(decoded_chunk.chunk_index, 2);
        assert_eq!(decoded_chunk.total_chunks, 5);
        assert_eq!(decoded_chunk.data, vec![0xCA, 0xFE, 0xBA, 0xBE]);
    }

    #[test]
    fn test_envelope_msgpack_roundtrip() {
        let identity = MeshIdentity::generate();
        let receipt = make_test_receipt();
        let compact = CompactReceipt::from_receipt(&receipt);

        let envelope = MeshEnvelope::receipt(&identity, &compact, 7).unwrap();
        let encoded = envelope.to_msgpack().unwrap();
        let decoded = MeshEnvelope::from_msgpack(&encoded).unwrap();

        assert_eq!(decoded.sender, envelope.sender);
        assert_eq!(decoded.seq, 7);
        assert_eq!(decoded.signature, envelope.signature);
    }

    #[test]
    fn test_compact_delegation_roundtrip() {
        let grant = zp_core::CapabilityGrant::new(
            "alice".to_string(),
            "bob".to_string(),
            zp_core::GrantedCapability::Read {
                scope: vec!["data/*".to_string()],
            },
            "rcpt1".to_string(),
        );

        let compact = CompactDelegation::from_grant(&grant);
        assert_eq!(compact.ct, "r");
        assert_eq!(compact.gr, "alice");
        assert_eq!(compact.ge, "bob");
        assert_eq!(compact.sc, vec!["data/*"]);
        assert_eq!(compact.dd, 0);

        // Msgpack roundtrip
        let bytes = compact.to_msgpack().unwrap();
        let decoded = CompactDelegation::from_msgpack(&bytes).unwrap();
        assert_eq!(decoded.id, compact.id);
        assert_eq!(decoded.ct, "r");
        assert_eq!(decoded.gr, "alice");

        // Reconstruct grant
        let reconstructed = decoded.to_grant();
        assert_eq!(reconstructed.id, grant.id);
        assert_eq!(reconstructed.grantor, "alice");
        assert_eq!(reconstructed.grantee, "bob");
    }

    #[test]
    fn test_compact_delegation_fits_mtu() {
        let grant = zp_core::CapabilityGrant::new(
            "alice".to_string(),
            "bob".to_string(),
            zp_core::GrantedCapability::Read {
                scope: vec!["data/*".to_string()],
            },
            "rcpt1".to_string(),
        );
        let child = grant
            .delegate(
                "charlie".to_string(),
                zp_core::GrantedCapability::Read {
                    scope: vec!["data/public".to_string()],
                },
                "rcpt2".to_string(),
            )
            .unwrap();

        let compact = CompactDelegation::from_grant(&child);
        let identity = MeshIdentity::generate();
        let envelope = MeshEnvelope::delegation(&identity, &compact, 1).unwrap();
        let wire_size = envelope.wire_size().unwrap();

        println!("Delegation envelope wire size: {} bytes", wire_size);
        assert!(
            wire_size <= crate::packet::MAX_DATA_TYPE1,
            "Delegation envelope is {} bytes, max data is {}",
            wire_size,
            crate::packet::MAX_DATA_TYPE1,
        );
    }

    // ====================================================================
    // Phase 3 Step 3: Audit envelope tests
    // ====================================================================

    #[test]
    fn test_audit_challenge_envelope_roundtrip() {
        let identity = MeshIdentity::generate();
        let challenge = zp_audit::AuditChallenge::recent(5);

        let envelope = MeshEnvelope::audit_challenge(&identity, &challenge, 10).unwrap();
        assert_eq!(envelope.envelope_type, EnvelopeType::AuditChallenge);
        assert!(envelope.verify(&identity.signing_public_key()).unwrap());

        // Msgpack roundtrip
        let encoded = envelope.to_msgpack().unwrap();
        let decoded = MeshEnvelope::from_msgpack(&encoded).unwrap();
        assert_eq!(decoded.envelope_type, EnvelopeType::AuditChallenge);

        let extracted = decoded.extract_audit_challenge().unwrap();
        assert_eq!(extracted.id, challenge.id);
    }

    #[test]
    fn test_audit_response_envelope_roundtrip() {
        let identity = MeshIdentity::generate();
        let response = zp_audit::AuditResponse {
            challenge_id: "chal-test".to_string(),
            entries: vec![],
            chain_tip: "abc123".to_string(),
            total_available: 0,
            has_more: false,
        };

        let envelope = MeshEnvelope::audit_response(&identity, &response, 20).unwrap();
        assert_eq!(envelope.envelope_type, EnvelopeType::AuditResponse);
        assert!(envelope.verify(&identity.signing_public_key()).unwrap());

        let extracted = envelope.extract_audit_response().unwrap();
        assert_eq!(extracted.challenge_id, "chal-test");
        assert_eq!(extracted.chain_tip, "abc123");
    }

    #[test]
    fn test_audit_attestation_envelope_roundtrip() {
        use chrono::DateTime;
        let identity = MeshIdentity::generate();
        let attestation = zp_audit::PeerAuditAttestation {
            id: "att-test".to_string(),
            peer: "peer-abc".to_string(),
            oldest_hash: "aaa".to_string(),
            newest_hash: "bbb".to_string(),
            entries_verified: 5,
            chain_valid: true,
            signatures_valid: 3,
            timestamp: DateTime::from_timestamp(1700000000, 0).unwrap(),
            signature: None,
        };

        let envelope = MeshEnvelope::audit_attestation(&identity, &attestation, 30).unwrap();
        assert_eq!(envelope.envelope_type, EnvelopeType::AuditAttestation);
        assert!(envelope.verify(&identity.signing_public_key()).unwrap());

        let extracted = envelope.extract_audit_attestation().unwrap();
        assert_eq!(extracted.id, "att-test");
        assert_eq!(extracted.peer, "peer-abc");
        assert!(extracted.chain_valid);
        assert_eq!(extracted.entries_verified, 5);
    }

    #[test]
    fn test_audit_envelope_wrong_type_errors() {
        let identity = MeshIdentity::generate();
        let challenge = zp_audit::AuditChallenge::recent(3);
        let envelope = MeshEnvelope::audit_challenge(&identity, &challenge, 1).unwrap();

        // Extracting wrong type should fail
        assert!(envelope.extract_audit_response().is_err());
        assert!(envelope.extract_audit_attestation().is_err());
        assert!(envelope.extract_receipt().is_err());
    }

    // ====================================================================
    // Phase 3 Step 4: Reputation envelope tests
    // ====================================================================

    #[test]
    fn test_reputation_summary_envelope_roundtrip() {
        let identity = MeshIdentity::generate();
        let summary = crate::reputation::CompactReputationSummary {
            peer: "target_peer".to_string(),
            sc: 0.82,
            gr: "E".to_string(),
            ps: 15,
            ns: 2,
            ts: 1700000000,
        };

        let envelope = MeshEnvelope::reputation_summary(&identity, &summary, 50).unwrap();
        assert_eq!(envelope.envelope_type, EnvelopeType::ReputationSummary);
        assert!(envelope.verify(&identity.signing_public_key()).unwrap());

        // Msgpack roundtrip
        let encoded = envelope.to_msgpack().unwrap();
        let decoded = MeshEnvelope::from_msgpack(&encoded).unwrap();
        assert_eq!(decoded.envelope_type, EnvelopeType::ReputationSummary);

        let extracted = decoded.extract_reputation_summary().unwrap();
        assert_eq!(extracted.peer, "target_peer");
        assert!((extracted.sc - 0.82).abs() < 0.001);
        assert_eq!(extracted.ps, 15);
    }

    #[test]
    fn test_reputation_envelope_fits_mtu() {
        let identity = MeshIdentity::generate();
        let summary = crate::reputation::CompactReputationSummary {
            peer: "abcdef0123456789abcdef0123456789".to_string(),
            sc: 0.95,
            gr: "E".to_string(),
            ps: 100,
            ns: 5,
            ts: 1700000000,
        };

        let envelope = MeshEnvelope::reputation_summary(&identity, &summary, 1).unwrap();
        let wire_size = envelope.wire_size().unwrap();
        println!("Reputation summary envelope wire size: {} bytes", wire_size);
        assert!(
            wire_size <= crate::packet::MAX_DATA_TYPE1,
            "Reputation envelope is {} bytes, max data is {}",
            wire_size,
            crate::packet::MAX_DATA_TYPE1,
        );
    }

    #[test]
    fn test_delegation_envelope_roundtrip() {
        let identity = MeshIdentity::generate();
        let grant = zp_core::CapabilityGrant::new(
            "alice".to_string(),
            "bob".to_string(),
            zp_core::GrantedCapability::Execute {
                languages: vec!["python".to_string(), "rust".to_string()],
            },
            "rcpt1".to_string(),
        );

        let compact = CompactDelegation::from_grant(&grant);
        let envelope = MeshEnvelope::delegation(&identity, &compact, 5).unwrap();
        assert_eq!(envelope.envelope_type, EnvelopeType::Delegation);
        assert!(envelope.verify(&identity.signing_public_key()).unwrap());

        let extracted = envelope.extract_delegation().unwrap();
        assert_eq!(extracted.id, grant.id);
        assert_eq!(extracted.ct, "x");
        assert_eq!(extracted.sc, vec!["python", "rust"]);
    }
}
