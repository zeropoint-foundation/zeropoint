//! Wire conformance against the Reticulum reference implementation.
//!
//! `RETICULUM-CONFORMANCE-2026-11.md`. The crate header says *"Wire format
//! matches the Reticulum network stack."* This file is where that sentence is
//! checked, byte for byte, against vectors generated from RNS 1.6.1 by
//! `tests/interop/generate_vectors.py` (pinned keys, pinned randomness,
//! pinned time) and committed at `tests/interop/rns-1.6.1-vectors.json`.
//!
//! The method is `rete`'s (github.com/evelant/rete): the Python reference is
//! the specification; a Rust implementation is conformant when it reproduces
//! the reference's bytes. A layer that cannot yet be reproduced is landed
//! `#[ignore]`d with the reason in the attribute — the corpus's convention
//! from `zp-hostd/tests/README-phase5.md` — and names its exit.
//! `cargo test -p zp-mesh --test rns_conformance -- --ignored` shows the red.
//!
//! The live counterpart — a ZeroPoint node joining an `rnsd` network — is
//! `tests/rnsd_interop.rs`. Regenerate vectors only when the reference
//! changes, and say which version.

use serde_json::Value;
use sha2::Sha256;
use x25519_dalek::StaticSecret;
use zp_mesh::announce::Announce;
use zp_mesh::destination::{name_hash, Destination};
use zp_mesh::identity::PeerIdentity;
use zp_mesh::link::{link_id_from_request_packet, signalling_bytes, LinkMode};
use zp_mesh::packet::{ENCRYPTED_MDU, LINK_MDU, MDU};
use zp_mesh::stamps::{self, AnnounceExt};
use zp_mesh::{DestinationHash, MeshIdentity, Packet, PacketContext, PacketType, Token};

fn vectors() -> Value {
    let raw = include_str!("interop/rns-1.6.1-vectors.json");
    serde_json::from_str(raw).expect("vectors.json parses")
}

fn hex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("valid hex")
}

fn arr<const N: usize>(b: &[u8]) -> [u8; N] {
    let mut a = [0u8; N];
    a.copy_from_slice(b);
    a
}

/// The reference identity, loaded from the vector's private key.
fn reference_identity(v: &Value) -> MeshIdentity {
    let mut prv = [0u8; 64];
    prv[..32].copy_from_slice(&hex(&v["identity"]["x25519_private"]));
    prv[32..].copy_from_slice(&hex(&v["identity"]["ed25519_private"]));
    MeshIdentity::from_rns_private_key(&prv).unwrap()
}

// ── Identity ─────────────────────────────────────────────────────────────────

#[test]
fn an_rns_identity_file_loads_to_the_reference_public_key_and_hash() {
    let v = vectors();
    let id = reference_identity(&v);
    assert_eq!(
        hex::encode(id.encryption_public_key()),
        v["identity"]["x25519_public"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(id.signing_public_key()),
        v["identity"]["ed25519_public"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(id.combined_public_key()),
        v["identity"]["public_key_64"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(id.identity_hash()),
        v["identity"]["identity_hash_16"].as_str().unwrap()
    );
    let mut prv = [0u8; 64];
    prv[..32].copy_from_slice(&hex(&v["identity"]["x25519_private"]));
    prv[32..].copy_from_slice(&hex(&v["identity"]["ed25519_private"]));
    assert_eq!(
        id.rns_private_key(),
        prv,
        "round-trips to the identity-file bytes"
    );
}

#[test]
fn identity_hash_from_public_key_matches_reference() {
    let v = vectors();
    let pubkey: [u8; 64] = arr(&hex(&v["identity"]["public_key_64"]));
    assert_eq!(
        DestinationHash::from_public_key(&pubkey).to_hex(),
        v["identity"]["identity_hash_16"].as_str().unwrap()
    );
    let peer = PeerIdentity::from_combined_key(&pubkey, 0).unwrap();
    assert_eq!(
        hex::encode(peer.encryption_key),
        v["identity"]["x25519_public"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(peer.signing_key),
        v["identity"]["ed25519_public"].as_str().unwrap()
    );
}

// ── Destination ──────────────────────────────────────────────────────────────

#[test]
fn name_hash_matches_reference() {
    let v = vectors();
    assert_eq!(
        hex::encode(name_hash("zeropoint", &["regent", "intent"])),
        v["destination"]["name_hash_10"].as_str().unwrap()
    );
    assert_eq!(
        v["destination"]["full_name"].as_str().unwrap(),
        "zeropoint.regent.intent"
    );
}

#[test]
fn destination_hash_matches_reference() {
    let v = vectors();
    let pubkey: [u8; 64] = arr(&hex(&v["identity"]["public_key_64"]));
    let got = DestinationHash::from_name_and_key("zeropoint", &["regent", "intent"], &pubkey);
    assert_eq!(
        got.to_hex(),
        v["destination"]["destination_hash_16"].as_str().unwrap()
    );
    let plain = DestinationHash::plain("zeropoint", &["regent", "intent"]);
    assert_eq!(
        plain.to_hex(),
        v["destination"]["plain_destination_hash_16"]
            .as_str()
            .unwrap()
    );
}

// ── Packet header ────────────────────────────────────────────────────────────

#[test]
fn constants_match_reference() {
    let v = vectors();
    let c = &v["constants"];
    assert_eq!(MDU as u64, c["MDU"].as_u64().unwrap());
    assert_eq!(ENCRYPTED_MDU as u64, c["ENCRYPTED_MDU"].as_u64().unwrap());
    assert_eq!(zp_mesh::packet::MTU as u64, c["MTU"].as_u64().unwrap());
    assert_eq!(
        zp_mesh::packet::HEADER_MAXSIZE as u64,
        c["HEADER_MAXSIZE"].as_u64().unwrap()
    );
    assert_eq!(
        Token::OVERHEAD as u64,
        c["TOKEN_OVERHEAD"].as_u64().unwrap()
    );
    assert_eq!(
        zp_mesh::identity::DERIVED_KEY_LENGTH as u64,
        c["DERIVED_KEY_LENGTH_bytes"].as_u64().unwrap()
    );
    assert_eq!(
        zp_mesh::link::ECPUBSIZE as u64,
        c["link_ECPUBSIZE"].as_u64().unwrap()
    );
    assert_eq!(
        zp_mesh::link::LINK_MTU_SIZE as u64,
        c["link_MTU_signalling_bytes"].as_u64().unwrap()
    );
    assert_eq!(c["hops_at_origin"].as_u64().unwrap(), 0);
    assert_eq!(LINK_MDU, 431);
}

#[test]
fn data_packet_header_matches_reference() {
    let v = vectors();
    let h = &v["data_packet_header1"];
    let dest = DestinationHash::from_bytes(arr(&hex(&h["header_hex"])[2..18]));
    let p = Packet::data(dest, vec![1], PacketContext::None).unwrap();
    assert_eq!(
        hex::encode(&p.to_bytes()[..19]),
        h["header_hex"].as_str().unwrap()
    );
    assert_eq!(p.to_bytes()[0] as u64, h["flags_byte"].as_u64().unwrap());
    assert_eq!(p.to_bytes()[1] as u64, h["hops"].as_u64().unwrap());
    // 5 bytes of plaintext to a SINGLE destination: eph_pub(32) + token(16+16+32).
    assert_eq!(h["ciphertext_len"].as_u64().unwrap(), 32 + 16 + 16 + 32);
}

#[test]
fn announce_packet_header2_matches_reference() {
    let v = vectors();
    let h = &v["announce_packet_header2"];
    let raw = hex(&h["packet_raw"]);
    let p = Packet::from_bytes(&raw).unwrap();
    assert!(p.header.header_type_2);
    assert_eq!(p.transport_id.unwrap().0, [0x55; 16]);
    assert_eq!(
        p.destination.to_hex(),
        v["destination"]["destination_hash_16"].as_str().unwrap()
    );
    assert_eq!(p.to_bytes(), raw, "re-serialises byte-identical");
    assert_eq!(p.to_bytes()[0] as u64, h["flags_byte"].as_u64().unwrap());
    assert_eq!(
        hex::encode(&p.to_bytes()[..35]),
        h["header_hex"].as_str().unwrap()
    );
}

// ── Announce ─────────────────────────────────────────────────────────────────

#[test]
fn reference_announce_parses_verifies_and_reserialises() {
    let v = vectors();
    let raw = hex(&v["announce"]["reference_packet_raw"]);
    let p = Packet::from_bytes(&raw).unwrap();
    assert_eq!(p.header.packet_type, PacketType::Announce);
    assert_eq!(p.header.hops, 0);
    assert_eq!(p.to_bytes(), raw);

    let a = Announce::parse(&p).expect("reference announce validates");
    assert_eq!(
        hex::encode(a.public_key),
        v["identity"]["public_key_64"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(a.name_hash),
        v["destination"]["name_hash_10"].as_str().unwrap()
    );
    assert_eq!(
        a.destination.to_hex(),
        v["destination"]["destination_hash_16"].as_str().unwrap()
    );
    assert_eq!(
        a.app_data,
        hex(&v["announce"]["app_data"]),
        "ext payload stripped"
    );
    assert_eq!(a.announced_unix_time(), 1_700_000_000);
    let ext = a.ext.expect("1.6.1 announces carry a stamp");
    assert_eq!(ext.link_cost, stamps::LR_COST);
    assert!(
        a.stamp_value.unwrap() >= stamps::DESTINATION_VALUE,
        "reference stamp meets its target"
    );
}

#[test]
fn announce_build_reproduces_reference_bytes_without_stamp() {
    // The manual (unstamped) vector was built with the same pinned
    // randomness and time; our builder must reproduce it exactly.
    let v = vectors();
    let id = reference_identity(&v);
    let dest = DestinationHash::from_hex(v["destination"]["destination_hash_16"].as_str().unwrap())
        .unwrap();
    let nh: [u8; 10] = arr(&hex(&v["destination"]["name_hash_10"]));
    let data = Announce::build(
        &id,
        &dest,
        &nh,
        &hex(&v["announce"]["app_data"]),
        None,
        0.0,
        1_700_000_000,
        [0, 1, 2, 3, 4],
    );
    assert_eq!(
        hex::encode(&data),
        v["announce"]["announce_data"].as_str().unwrap()
    );
    let p = Packet::announce(dest, data).unwrap();
    assert_eq!(
        hex::encode(p.to_bytes()),
        v["announce"]["packet_raw"].as_str().unwrap()
    );
    assert_eq!(
        p.to_bytes()[0] as u64,
        v["announce"]["packet_flags_byte"].as_u64().unwrap()
    );
}

#[test]
fn announce_build_reproduces_reference_bytes_with_stamp() {
    // The reference packet carries the destination's stamp; given that
    // stamp, our builder reproduces the reference packet exactly.
    let v = vectors();
    let id = reference_identity(&v);
    let raw = hex(&v["announce"]["reference_packet_raw"]);
    let reference = Announce::parse(&Packet::from_bytes(&raw).unwrap()).unwrap();
    let ext = reference.ext.clone().unwrap();
    let stamp = stamps::DestinationStamp {
        stamp: ext.stamp,
        value: reference.stamp_value.unwrap(),
    };
    let data = Announce::build(
        &id,
        &reference.destination,
        &reference.name_hash,
        &reference.app_data,
        Some(&stamp),
        ext.link_cost,
        1_700_000_000,
        [0, 1, 2, 3, 4],
    );
    let p = Packet::announce(reference.destination, data).unwrap();
    assert_eq!(p.to_bytes(), raw);
}

#[test]
fn our_own_announce_is_a_valid_reference_announce() {
    let id = MeshIdentity::generate();
    let dest = Destination::agent(&id.combined_public_key());
    let material = stamps::announce_stamp_material(
        dest.hash.as_bytes(),
        &id.combined_public_key(),
        &dest.name_hash(),
    );
    let stamp = stamps::generate_announce_stamp(&material, 4.0, 2).unwrap();
    let p = Announce::packet(&id, &dest, b"{}", Some(&stamp)).unwrap();
    let a = Announce::parse(&Packet::from_bytes(&p.to_bytes()).unwrap()).unwrap();
    assert_eq!(a.app_data, b"{}");
    assert_eq!(a.ext.unwrap().stamp, stamp.stamp);
}

// ── Stamps ───────────────────────────────────────────────────────────────────

#[test]
fn stamp_value_and_validity_match_reference() {
    let v = vectors();
    let s = &v["stamps"];
    let material = hex(&s["material"]);
    for case in s["cases"].as_array().unwrap() {
        let stamp = hex(&case["stamp"]);
        let value = stamps::stamp_value(&material, &stamp);
        assert_eq!(
            value,
            case["value"].as_f64().unwrap(),
            "stamp {}",
            case["stamp"]
        );
        for entry in case["valid_at"].as_array().unwrap() {
            let (cost, valid) = (entry[0].as_f64().unwrap(), entry[1].as_bool().unwrap());
            assert_eq!(
                stamps::stamp_valid(&stamp, cost, &material),
                valid,
                "stamp {} at cost {cost}",
                case["stamp"]
            );
        }
    }
    for entry in s["cost_bytes"].as_array().unwrap() {
        let (cost, bytes) = (entry[0].as_f64().unwrap(), hex(&entry[1]));
        assert_eq!(stamps::cost_to_bytes(cost).to_vec(), bytes, "cost {cost}");
    }
}

#[test]
fn ext_payload_encodes_as_reference() {
    let v = vectors();
    let raw = hex(&v["announce"]["reference_packet_raw"]);
    let data = &raw[19..];
    let app_data = hex(&v["announce"]["app_data"]);
    let ext_bytes = &data[148 + app_data.len()..];
    let (rest, ext) = AnnounceExt::split_from(&data[148..]);
    assert_eq!(rest, app_data.as_slice());
    assert_eq!(ext.unwrap().to_bytes().to_vec(), ext_bytes);
}

// ── Identity encryption / Token ──────────────────────────────────────────────

#[test]
fn identity_encrypt_reproduces_reference_ciphertext() {
    let v = vectors();
    let e = &v["identity_encrypt"];
    let id = reference_identity(&v);
    let peer = PeerIdentity::from_combined_key(&id.combined_public_key(), 0).unwrap();
    let eph = StaticSecret::from(arr::<32>(&hex(&e["ephemeral_private"])));
    let iv: [u8; 16] = arr(&hex(&e["iv_pinned_to"]));
    let ct = peer
        .encrypt_with_ephemeral(&eph, &hex(&e["plaintext"]), Some(iv))
        .unwrap();
    assert_eq!(hex::encode(&ct), e["ciphertext"].as_str().unwrap());
    assert_eq!(
        id.decrypt(&hex(&e["ciphertext"])).unwrap(),
        hex(&e["plaintext"])
    );
}

#[test]
fn reference_ciphertext_decrypts_and_tampering_fails() {
    let v = vectors();
    let id = reference_identity(&v);
    let mut ct = hex(&v["identity_encrypt"]["ciphertext"]);
    assert_eq!(id.decrypt(&ct).unwrap(), b"zp");
    ct[40] ^= 1;
    assert!(id.decrypt(&ct).is_err());
}

// ── Links ────────────────────────────────────────────────────────────────────

#[test]
fn link_id_matches_reference() {
    let v = vectors();
    let lr = &v["link_request"];
    let p = Packet::from_bytes(&hex(&lr["packet_raw"])).unwrap();
    assert_eq!(p.header.packet_type, PacketType::LinkRequest);
    assert_eq!(
        hex::encode(p.hashable_part()),
        lr["hashable_part"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(link_id_from_request_packet(&p)),
        lr["link_id_16"].as_str().unwrap()
    );
    // With signalling bytes appended the link id must not change.
    let mut with_sig = p.clone();
    with_sig
        .data
        .extend_from_slice(&signalling_bytes(500, LinkMode::Aes256Cbc));
    assert_eq!(
        hex::encode(link_id_from_request_packet(&with_sig)),
        lr["link_id_16"].as_str().unwrap()
    );
}

#[test]
fn link_handshake_reproduces_reference_keys_proof_and_packets() {
    let v = vectors();
    let l = &v["link"];
    let dest_identity = reference_identity(&v);

    // The reference LR (initiator keys pinned in the vector).
    let request = Packet::from_bytes(&hex(&l["lr_packet_raw"])).unwrap();
    assert_eq!(
        hex::encode(signalling_bytes(500, LinkMode::Aes256Cbc)),
        l["signalling_bytes"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(link_id_from_request_packet(&request)),
        l["link_id"].as_str().unwrap()
    );

    // Responder key derivation with the pinned responder ephemeral:
    // HKDF(X25519 shared, salt = link_id, L = 64).
    let initiator_pub: [u8; 32] = arr(&request.data[..32]);
    let responder_prv = StaticSecret::from(arr::<32>(&hex(&l["responder_x25519_private"])));
    let shared = responder_prv
        .diffie_hellman(&x25519_dalek::PublicKey::from(initiator_pub))
        .to_bytes();
    let link_id: [u8; 16] = arr(&hex(&l["link_id"]));
    let hk = hkdf::Hkdf::<Sha256>::new(Some(&link_id), &shared);
    let mut derived = [0u8; 64];
    hk.expand(&[], &mut derived).unwrap();
    assert_eq!(hex::encode(derived), l["derived_key"].as_str().unwrap());

    // Proof: signed data and (deterministic Ed25519) signature.
    let mut signed = Vec::new();
    signed.extend_from_slice(&link_id);
    signed.extend_from_slice(&hex(&l["responder_x25519_public"]));
    signed.extend_from_slice(&dest_identity.signing_public_key());
    signed.extend_from_slice(&hex(&l["signalling_bytes"]));
    assert_eq!(
        hex::encode(&signed),
        l["proof_signed_data"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(dest_identity.sign(&signed)),
        l["proof_signature"].as_str().unwrap()
    );
    let proof = Packet::from_bytes(&hex(&l["proof_packet_raw"])).unwrap();
    assert_eq!(proof.context, PacketContext::LrProof);
    assert_eq!(proof.to_bytes()[0], 0x0F);
    assert_eq!(proof.destination.0, link_id);
    assert_eq!(&proof.data[..64], &hex(&l["proof_signature"])[..]);

    // Our accept() on the reference LR produces a proof of the same shape
    // whose signature verifies under the destination identity (its
    // ephemeral differs, so bytes differ; the layout and signing rule do not).
    let (link, our_proof) = zp_mesh::Link::accept(&dest_identity, &request).unwrap();
    assert_eq!(link.id, link_id);
    assert_eq!(our_proof.data.len(), proof.data.len());
    assert_eq!(our_proof.to_bytes()[..19], proof.to_bytes()[..19]);
    let mut our_signed = Vec::new();
    our_signed.extend_from_slice(&link_id);
    our_signed.extend_from_slice(&our_proof.data[64..96]);
    our_signed.extend_from_slice(&dest_identity.signing_public_key());
    our_signed.extend_from_slice(&our_proof.data[96..]);
    let our_sig: [u8; 64] = arr(&our_proof.data[..64]);
    assert!(MeshIdentity::verify_with_key(
        &dest_identity.signing_public_key(),
        &our_signed,
        &our_sig
    )
    .unwrap());

    // The derived key opens the reference RTT and data packets.
    let rtt = Packet::from_bytes(&hex(&l["rtt_packet_raw"])).unwrap();
    assert_eq!(rtt.context, PacketContext::LrRtt);
    assert_eq!(rtt.to_bytes()[0], 0x0C, "DATA to a LINK destination");
    let token = Token::new(&derived).unwrap();
    let pt = token.decrypt(&rtt.data).unwrap();
    assert_eq!(hex::encode(&pt), l["rtt_plaintext"].as_str().unwrap());
    assert_eq!(pt[0], 0xCB, "msgpack float64");
    let data = Packet::from_bytes(&hex(&l["data_packet_raw"])).unwrap();
    assert_eq!(
        data.header.destination_type,
        zp_mesh::destination::DestinationType::Link
    );
    assert_eq!(
        token.decrypt(&data.data).unwrap(),
        hex(&l["data_plaintext"])
    );
    // And re-encrypting with the pinned IV reproduces the reference bytes.
    let iv: [u8; 16] = arr(&hex(&l["data_iv"]));
    assert_eq!(
        token.encrypt_with_iv(&hex(&l["data_plaintext"]), iv),
        data.data
    );
}

#[test]
fn ifac_key_and_wire_form_match_reference() {
    let v = vectors();
    let i = &v["ifac"];
    let size = i["size"].as_u64().unwrap() as usize;
    let ifac =
        zp_mesh::ifac::Ifac::derive(i["network_name"].as_str(), i["passphrase"].as_str(), size)
            .unwrap();
    assert_eq!(
        ifac.key()[..],
        hex(&i["ifac_key"])[..],
        "ifac_key derivation"
    );
    let raw = hex(&i["raw"]);
    let wire = hex(&i["wire"]);
    assert_eq!(ifac.wrap(&raw).unwrap(), wire, "handle_outgoing_ifac bytes");
    assert_eq!(
        ifac.unwrap(&wire).unwrap(),
        raw,
        "handle_ifac recovers the packet"
    );
    assert_eq!(wire.len(), raw.len() + size);
    assert_ne!(wire[0] & 0x80, 0);
    assert_eq!(raw[0] & 0x80, 0);

    // Passphrase only, 8-byte code (KISS/RNode default size).
    let ifac8 = zp_mesh::ifac::Ifac::derive(None, i["passphrase"].as_str(), 8).unwrap();
    assert_eq!(ifac8.key()[..], hex(&i["passphrase_only_size8_key"])[..]);
    assert_eq!(
        ifac8.wrap(&raw).unwrap(),
        hex(&i["passphrase_only_size8_wire"])
    );
    // And the reference's 16-byte interface rejects the 8-byte wire, as it would.
    assert!(ifac.unwrap(&hex(&i["passphrase_only_size8_wire"])).is_err());
}

#[test]
fn resource_hash_parts_advertisement_and_proof_match_reference() {
    use zp_mesh::resource::{
        IncomingResource, OutgoingResource, ResourceAdvertisement, MAX_EFFICIENT_SIZE, SDU,
    };
    let v = vectors();
    let r = &v["resource"];
    let l = &v["link"];
    // The link the reference built the resource on: its derived key, as
    // both sides of our own handshake would hold it. We rebuild that link
    // from the vectors' pinned keys exactly as the link vector test does.
    let ident = reference_identity(&v);
    let dest = Destination::agent(&ident.combined_public_key());
    let lr_packet = Packet::from_bytes(&hex(&l["lr_packet_raw"])).unwrap();
    let (mut link, _) = zp_mesh::link::Link::accept(&ident, &lr_packet).unwrap();
    // `accept` derived its own ephemeral key; install the reference's
    // derived key so the Token matches the vectors.
    link.install_session_key_for_test(&hex(&l["derived_key"]));
    let _ = dest;

    let data = hex(&r["data"]);
    let stream_random: [u8; 4] = arr(&hex(&r["stream_random"]));
    let random_hash: [u8; 4] = arr(&hex(&r["random_hash"]));
    let iv: [u8; 16] = arr(&hex(&r["token_iv"]));
    let (mut tx, adv_packet) =
        OutgoingResource::new_with_iv(&link, &data, false, stream_random, random_hash, iv).unwrap();

    assert_eq!(tx.hash[..], hex(&r["hash"])[..], "resource hash");
    assert_eq!(tx.parts(), r["parts"].as_u64().unwrap() as usize);
    assert_eq!(
        tx.transfer_size(),
        r["transfer_size"].as_u64().unwrap() as usize
    );
    assert_eq!(SDU as u64, r["sdu"].as_u64().unwrap());
    assert_eq!(tx.hashmap_bytes(), &hex(&r["hashmap"])[..], "map hashes");
    let adv = tx.advertisement();
    assert_eq!(
        adv.pack().unwrap(),
        hex(&r["advertisement"]),
        "advertisement msgpack"
    );
    assert_eq!(
        ResourceAdvertisement::unpack(&hex(&r["advertisement"])).unwrap(),
        adv
    );
    // The advertisement packet decrypts (under the pinned IV) to the same bytes.
    assert_eq!(
        link.decrypt(&adv_packet.data).unwrap(),
        hex(&r["advertisement"])
    );

    // Our receiver, on the same link, asks for exactly what the reference's would.
    let (mut rx, req) = IncomingResource::accept(&link, &adv, MAX_EFFICIENT_SIZE).unwrap();
    assert_eq!(
        link.decrypt(&req.data).unwrap(),
        hex(&r["first_request"]),
        "first RESOURCE_REQ"
    );

    // Each part packet is byte-identical to the reference's, and feeding
    // the reference's parts to our receiver reassembles and proves.
    let replies = tx.request(&link, &hex(&r["first_request"])).unwrap();
    let want: Vec<Vec<u8>> = r["part_raw"].as_array().unwrap().iter().map(hex).collect();
    assert_eq!(replies.len(), want.len());
    for (p, w) in replies.iter().zip(&want) {
        assert_eq!(p.to_bytes(), *w, "RESOURCE part packet");
    }
    let mut proof = None;
    for w in &want {
        let p = Packet::from_bytes(w).unwrap();
        let out = rx.receive_part(&link, &p.data).unwrap();
        if let Some(d) = out.data {
            assert_eq!(d, data, "reassembled payload");
            proof = out
                .send
                .into_iter()
                .find(|s| s.context == PacketContext::ResourceProof);
        }
    }
    let proof = proof.expect("proof after the last part");
    assert_eq!(proof.data, hex(&r["proof_data"]), "RESOURCE_PRF data");
    assert!(tx.validate_proof(&proof.data));
}
