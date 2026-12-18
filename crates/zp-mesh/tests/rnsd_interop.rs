//! Live interop: a `zp-mesh` node joins a stock Reticulum network.
//!
//! `RETICULUM-CONFORMANCE-2026-11.md` §5, the exit. `tests/rns_conformance.rs`
//! shows the bytes agree with the reference; this shows the *behaviour*
//! does — against a real `RNS.Reticulum` instance (`tests/interop/rns_peer.py`,
//! transport enabled, one TCPServerInterface), not against vectors:
//!
//! 1. our announce is accepted: the peer's announce handler fires and
//!    `Transport.has_path` is true for our destination;
//! 2. the peer's announce is accepted by us: its destination and identity
//!    are registered;
//! 3. we bring up a link to the peer's destination, identify over it, send
//!    data it decrypts, and receive its reply;
//! 4. the peer brings up a link to our destination (our responder side) and
//!    sends data;
//! 5. the peer sends a single identity-encrypted packet to our destination
//!    and we decrypt it — and we send one to its destination and it
//!    decrypts it.
//!
//! Needs `python3` with `rns` (`pip install rns`) on PATH, so it is
//! `#[ignore]`d by default: `cargo test -p zp-mesh --test rnsd_interop -- --ignored`.
//! The interpreter is the literal `python3` (the spawn discipline pin
//! `no_raw_variable_spawn_outside_zp_host` is right that a variable program
//! name does not belong anywhere outside `zp-host`, test harness included).

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use zp_mesh::link::LinkState;
use zp_mesh::runtime::{MeshRuntime, RuntimeConfig};
use zp_mesh::transport::{AgentCapabilities, AgentTransport, MeshNode};
use zp_mesh::{DestinationHash, MeshIdentity, PacketContext, TcpClientInterface};

struct Peer {
    child: Child,
    stdin: std::process::ChildStdin,
    events: mpsc::Receiver<Value>,
    log: Vec<Value>,
}

impl Peer {
    fn start(configdir: &std::path::Path, ifac: Option<(&str, &str)>) -> Self {
        Self::start_with_upstream(configdir, ifac, None)
    }

    /// Start a peer that also connects, as a TCP client, to another peer's
    /// server port — the second node of a two-hop topology.
    fn start_with_upstream(
        configdir: &std::path::Path,
        ifac: Option<(&str, &str)>,
        upstream: Option<u16>,
    ) -> Self {
        // Cargo runs integration tests with the package root as the working
        // directory, so the peer script is addressed relative to it rather
        // than through a build-time path (`no_build_time_paths_at_runtime`).
        let script = std::path::Path::new("tests/interop/rns_peer.py");
        assert!(
            script.is_file(),
            "{} not found; run from the crate root (cargo does)",
            script.display()
        );
        // The peer picks its own free port and reports it in `ready`.
        let mut cmd = Command::new("python3");
        cmd.arg("-I").arg(script).arg("0").arg(configdir);
        if let Some((name, pass)) = ifac {
            // The peer configures its TCPServerInterface with these, as an
            // operator would in `~/.reticulum/config`.
            cmd.env("ZP_RNS_IFAC_NETNAME", name)
                .env("ZP_RNS_IFAC_PASSPHRASE", pass);
        }
        if let Some(port) = upstream {
            cmd.env("ZP_RNS_UPSTREAM", port.to_string());
        }
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("python3 with rns installed");
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, events) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if let Ok(v) = serde_json::from_str::<Value>(&line) {
                    if tx.send(v).is_err() {
                        break;
                    }
                }
            }
        });
        Self {
            child,
            stdin,
            events,
            log: Vec::new(),
        }
    }

    fn send(&mut self, cmd: &str) {
        writeln!(self.stdin, "{cmd}").unwrap();
        self.stdin.flush().unwrap();
    }

    /// Wait for an event with `event == name` satisfying `pred`.
    fn expect(&mut self, name: &str, timeout: Duration, pred: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                panic!(
                    "timed out waiting for `{name}`; events so far: {:#?}",
                    self.log
                );
            }
            match self.events.recv_timeout(left) {
                Ok(v) => {
                    self.log.push(v.clone());
                    if v["event"] == name && pred(&v) {
                        return v;
                    }
                }
                Err(_) => panic!("peer exited waiting for `{name}`; events: {:#?}", self.log),
            }
        }
    }

    fn drain(&mut self) {
        while let Ok(v) = self.events.try_recv() {
            self.log.push(v);
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = writeln!(self.stdin, "quit");
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn wait_for<F, Fut>(what: &str, timeout: Duration, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs python3 with rns installed; cargo test -p zp-mesh --test rnsd_interop -- --ignored"]
async fn a_zeropoint_node_joins_a_reticulum_network() {
    join_a_reticulum_network(None).await;
}

/// The same exchange on a network with a `network_name` and `passphrase`:
/// every packet both ways carries an interface access code
/// (`RETICULUM-CONFORMANCE-2026-11` §6d). Nothing above the interface
/// changes, which is the point.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs python3 with rns installed; cargo test -p zp-mesh --test rnsd_interop -- --ignored"]
async fn a_zeropoint_node_joins_a_passphrased_reticulum_network() {
    join_a_reticulum_network(Some(("zp-interop", "correct horse battery staple"))).await;
}

async fn join_a_reticulum_network(ifac: Option<(&str, &str)>) {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let tmp = tempfile::tempdir().unwrap();
    let mut peer = Peer::start(&tmp.path().join("rns"), ifac);
    let ready = peer.expect("ready", Duration::from_secs(30), |_| true);
    let port = ready["port"].as_u64().unwrap() as u16;
    let peer_dest = DestinationHash::from_hex(ready["destination"].as_str().unwrap()).unwrap();
    let peer_identity = hex::decode(ready["identity"].as_str().unwrap()).unwrap();
    eprintln!(
        "rns {} up on {port}, destination {peer_dest}",
        ready["rns_version"]
    );

    // Our node, on a TCP client interface to the Reticulum instance.
    let node = Arc::new(MeshNode::new(MeshIdentity::generate()));
    let our_ifac = ifac.map(|(name, pass)| {
        zp_mesh::ifac::Ifac::derive(Some(name), Some(pass), zp_mesh::ifac::DEFAULT_IFAC_SIZE)
            .unwrap()
    });
    let tcp = Arc::new(
        TcpClientInterface::connect_with(&format!("127.0.0.1:{port}"), our_ifac)
            .await
            .unwrap(),
    );
    node.attach_interface(tcp.clone()).await;
    wait_for("tcp connect", Duration::from_secs(10), || {
        let tcp = tcp.clone();
        async move { zp_mesh::Interface::is_online(&*tcp) }
    })
    .await;
    let mut runtime = MeshRuntime::start(
        node.clone(),
        RuntimeConfig {
            poll_interval: Duration::from_millis(10),
            ..Default::default()
        },
    );
    let _inbound = runtime.take_inbound_rx();
    let our_dest = node.destination().hash;

    // 1. Our (unstamped) announce is accepted by the Reticulum transport.
    let caps = AgentCapabilities {
        name: "zp-interop".into(),
        version: "0".into(),
        receipt_types: vec![],
        skills: vec![],
        actor_type: "agent".into(),
        trust_tier: "tier0".into(),
    };
    node.announce(&caps).await.unwrap();
    let seen = peer.expect("announce", Duration::from_secs(15), |v| {
        v["destination"].as_str() == Some(&our_dest.to_hex())
    });
    assert_eq!(
        seen["identity"].as_str().unwrap(),
        node.identity().address()
    );
    assert_eq!(seen["has_path"], true, "rnsd registered a path to us");
    assert_eq!(seen["hops"], 1);
    assert!(
        seen["app_data_len"].as_u64().unwrap() > 0,
        "our SignedAnnounce rode as app_data"
    );
    eprintln!("reference saw our unstamped announce as: {seen}");
    assert!(
        seen["stamp_value"].is_null() || seen["stamp_value"].as_f64() == Some(0.0),
        "first announce was unstamped"
    );

    // 1b. A stamped announce (RNS 1.x extension payload) at the reference's
    // required cost is accepted; the reference reads our stamp's value,
    // records the announced link cost, and strips the extension payload
    // before delivering app_data.
    let t0 = Instant::now();
    let stamp = node
        .generate_announce_stamp(
            zp_mesh::stamps::DESTINATION_COST,
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(2),
        )
        .unwrap();
    eprintln!(
        "stamp of value {} generated in {:?}",
        stamp.value,
        t0.elapsed()
    );
    assert!(stamp.value >= zp_mesh::stamps::DESTINATION_COST);
    node.set_announce_stamp(stamp.clone()).await;
    // The reference accepts a re-announce of a known destination only if
    // its embedded emission time (second resolution) is later than the
    // path's: `Transport.inbound`, `announce_emitted > path_timebase`.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    node.announce(&caps).await.unwrap();
    let seen = peer.expect("announce", Duration::from_secs(15), |v| {
        v["destination"].as_str() == Some(&our_dest.to_hex())
            && v["stamp_value"].as_f64().unwrap_or(0.0) > 0.0
    });
    eprintln!("reference saw our stamped announce as: {seen}");
    assert_eq!(
        seen["stamp_value"].as_f64().unwrap(),
        stamp.value,
        "reference values our stamp as we do"
    );
    assert_eq!(
        seen["link_cost"].as_f64().unwrap(),
        zp_mesh::stamps::LR_COST,
        "validated stamp ⇒ link cost recorded"
    );
    assert_eq!(
        seen["app_data_len"], 216,
        "ext payload stripped before app_data is delivered"
    );

    // 2. The peer's announce is accepted by us.
    peer.send("announce");
    let announced = peer.expect("announced", Duration::from_secs(10), |_| true);
    // Stamp generation can delay the actual emission.
    wait_for(
        "peer destination registered",
        Duration::from_secs(90),
        || {
            let node = node.clone();
            async move { node.identity_for_destination(&peer_dest).await.is_some() }
        },
    )
    .await;
    assert_eq!(
        node.identity_for_destination(&peer_dest)
            .await
            .unwrap()
            .to_vec(),
        peer_identity
    );
    assert!(node
        .peer_by_address(ready["identity"].as_str().unwrap())
        .await
        .is_some());
    eprintln!(
        "peer announce accepted (stamp requested: {})",
        announced["stamp"]
    );

    // 2b. A single identity-encrypted packet from us to the peer's
    // destination decrypts there (`RNS.Identity.decrypt` on the far side).
    let peer_identity_hash: [u8; 16] = peer_identity.clone().try_into().unwrap();
    node.send_to_peer(&peer_identity_hash, b"zp-direct", PacketContext::None)
        .await
        .unwrap();
    peer.expect("packet", Duration::from_secs(10), |v| {
        v["data"].as_str() == Some(&hex::encode(b"zp-direct"))
    });

    // 3. We link to the peer's destination, identify, exchange data.
    let link_id = node.initiate_link(peer_dest).await.unwrap();
    wait_for("our link active", Duration::from_secs(15), || {
        let node = node.clone();
        async move { node.link_state(&link_id).await == Some(LinkState::Active) }
    })
    .await;
    let inbound = peer.expect("inbound_link", Duration::from_secs(10), |v| {
        v["link_id"].as_str() == Some(&hex::encode(link_id))
    });
    assert!(inbound["rtt"].as_f64().unwrap() >= 0.0);
    let identified = peer.expect("link_identified", Duration::from_secs(10), |_| true);
    assert_eq!(
        identified["identity"].as_str().unwrap(),
        node.identity().address()
    );

    node.send_on_link(&link_id, b"zp-hello", PacketContext::None)
        .await
        .unwrap();
    let got = peer.expect("link_data", Duration::from_secs(10), |v| {
        v["data"].as_str() == Some(&hex::encode(b"zp-hello"))
    });
    assert_eq!(got["link_id"].as_str().unwrap(), hex::encode(link_id));
    wait_for("peer reply over the link", Duration::from_secs(10), || {
        let node = node.clone();
        async move {
            node.link_counters(&link_id)
                .await
                .map(|c| c.1 >= 1)
                .unwrap_or(false)
        }
    })
    .await;

    // 4. The peer links to us (our responder side) and sends data.
    peer.send(&format!("link {}", our_dest.to_hex()));
    let out = peer.expect("outbound_link", Duration::from_secs(15), |_| true);
    let their_link: [u8; 16] = hex::decode(out["link_id"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    wait_for(
        "their link active on our side",
        Duration::from_secs(10),
        || {
            let node = node.clone();
            async move { node.link_state(&their_link).await == Some(LinkState::Active) }
        },
    )
    .await;
    peer.expect("link_sent", Duration::from_secs(10), |_| true);
    wait_for("their link data received", Duration::from_secs(10), || {
        let node = node.clone();
        async move {
            node.link_counters(&their_link)
                .await
                .map(|c| c.1 >= 1)
                .unwrap_or(false)
        }
    })
    .await;
    assert_eq!(node.inbound_active_links().await, vec![their_link]);

    // 5. A single identity-encrypted packet from the peer decrypts here.
    let before = runtime.stats().await;
    peer.send(&format!("packet {}", our_dest.to_hex()));
    peer.expect("packet_sent", Duration::from_secs(10), |_| true);
    wait_for("direct packet decrypted", Duration::from_secs(10), || {
        let runtime = &runtime;
        let before = before.clone();
        async move {
            let s = runtime.stats().await;
            // Not a MeshEnvelope, so it counts as a deserialize error — after
            // decrypting. A decrypt failure would count there instead.
            s.deserialize_errors > before.deserialize_errors
                && s.decrypt_errors == before.decrypt_errors
        }
    })
    .await;

    // 5b. Resources both ways (§6f). Ours to the peer: 30 KB of random
    //     bytes (incompressible, ~65 parts, hashmap updates past the first
    //     74 would need more; the window grows to the reference's pace).
    //     The peer's to us: 30 KB of a repeating pattern, which it bz2-
    //     compresses, so our decompressor runs against its output.
    {
        use sha2::Digest;
        let mut payload = vec![0u8; 30_000];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut payload);
        let before = runtime.stats().await;
        let hash = node.send_resource(&link_id, &payload).await.unwrap();
        let got = peer.expect("resource", Duration::from_secs(60), |v| {
            v["hash"].as_str() == Some(&hex::encode(hash))
        });
        const RNS_RESOURCE_COMPLETE: u64 = 0x06;
        assert_eq!(
            got["status"].as_u64(),
            Some(RNS_RESOURCE_COMPLETE),
            "reference reassembled and verified our resource"
        );
        assert_eq!(got["size"].as_u64(), Some(payload.len() as u64));
        assert_eq!(
            got["sha256"].as_str().unwrap(),
            hex::encode(sha2::Sha256::digest(&payload))
        );
        wait_for("our resource proved", Duration::from_secs(10), || {
            let runtime = &runtime;
            let before = before.clone();
            async move { runtime.stats().await.resources_sent > before.resources_sent }
        })
        .await;

        peer.send(&format!("resource {} 30000", hex::encode(their_link)));
        let adv = peer.expect("resource_advertised", Duration::from_secs(10), |_| true);
        wait_for("peer's resource received", Duration::from_secs(60), || {
            let runtime = &runtime;
            let before = before.clone();
            async move {
                let s = runtime.stats().await;
                s.resources_received > before.resources_received
                    && s.resource_bytes_received - before.resource_bytes_received == 30_000
            }
        })
        .await;
        let sent = peer.expect("resource_sent", Duration::from_secs(10), |_| true);
        assert_eq!(
            sent["status"].as_u64(),
            Some(RNS_RESOURCE_COMPLETE),
            "reference saw our proof"
        );
        assert_eq!(sent["hash"], adv["hash"]);
    }

    // 6. Lifecycle against the reference. At this RTT both sides derive
    //    the minimum keepalive (5 s) and so a 10 s stale time. Idle for
    //    longer than that: our initiator must ping the peer's responder
    //    (0xFF) and answer the peer's initiator (0xFE), or the reference
    //    marks its link stale and tears it down. Then a LINKCLOSE from each
    //    side must remove the link on the other.
    peer.drain();
    let before = runtime.stats().await;
    let idle = Duration::from_secs(11);
    tokio::time::sleep(idle).await;
    peer.send("status");
    let status = peer.expect("status", Duration::from_secs(10), |_| true);
    let ids: Vec<&str> = status["links"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let states: Vec<u64> = status["link_states"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap())
        .collect();
    const RNS_LINK_ACTIVE: u64 = 0x02;
    let violations: Vec<u64> = status["ifac_violations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap_or(0))
        .collect();
    assert!(
        violations.iter().all(|&n| n == 0),
        "the reference counted IFAC violations on its interfaces: {violations:?}"
    );
    for (want, who) in [
        (link_id, "our link to the peer"),
        (their_link, "the peer's link to us"),
    ] {
        let i = ids
            .iter()
            .position(|h| *h == hex::encode(want))
            .unwrap_or_else(|| panic!("{who} unknown to the peer"));
        assert_eq!(
            states[i], RNS_LINK_ACTIVE,
            "{who} is not ACTIVE on the reference after {idle:?} idle"
        );
    }
    assert_eq!(node.link_state(&link_id).await, Some(LinkState::Active));
    assert_eq!(node.link_state(&their_link).await, Some(LinkState::Active));
    let after = runtime.stats().await;
    assert!(
        after.keepalives_sent > before.keepalives_sent,
        "we sent keepalives on our idle initiator link"
    );
    // A transient Stale is possible and reference-faithful: the responder
    // answers a 0xFF only once *its* last outbound is a keepalive old, and
    // the first ping after data traffic lands a few ms before that, so it
    // goes unanswered; the second is answered at 2 × keepalive, which is
    // also when the stale check fires. The link revives on the reply; what
    // must not happen is a timeout.
    eprintln!(
        "stale transitions during idle: {}",
        after.links_stale - before.links_stale
    );
    assert_eq!(
        after.links_timed_out, before.links_timed_out,
        "no link timed out on our side"
    );

    // LINKCLOSE from us: the peer's closed callback fires for our link.
    node.close_link(&link_id).await.unwrap();
    peer.expect("link_closed", Duration::from_secs(10), |v| {
        v["link_id"].as_str() == Some(&hex::encode(link_id))
    });
    assert_eq!(node.link_state(&link_id).await, None);

    // LINKCLOSE from the peer: we drop their link.
    peer.send(&format!("close {}", hex::encode(their_link)));
    peer.expect("closed", Duration::from_secs(10), |_| true);
    wait_for(
        "their link removed on our side",
        Duration::from_secs(10),
        || {
            let node = node.clone();
            async move { node.link_state(&their_link).await.is_none() }
        },
    )
    .await;

    let stats = runtime.stats().await;
    peer.drain();
    eprintln!("runtime stats: {stats:#?}");
    let istats = zp_mesh::Interface::stats(&*tcp);
    eprintln!("interface stats: {istats:#?}");
    assert_eq!(
        istats.ifac_violations, 0,
        "every packet from the reference carried a valid IFAC (or none, on an open network)"
    );
    assert!(istats.packets_received > 0);
    assert_eq!(stats.decrypt_errors, 0);
    assert_eq!(stats.link_errors, 0);
    assert!(stats.links_established >= 2);
    runtime.shutdown();
}

/// Two hops: our node is attached to transport node A; destination B is a
/// second Reticulum instance attached to A. B's announce reaches us through
/// A as HEADER_2 (transport id A, two hops); everything we send to B must be
/// inserted into transport the same way, and A strips it back to HEADER_1
/// for the last hop. `RETICULUM-CONFORMANCE-2026-11` §6e.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs python3 with rns installed; cargo test -p zp-mesh --test rnsd_interop -- --ignored"]
async fn a_zeropoint_node_reaches_a_destination_two_hops_away() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let tmp = tempfile::tempdir().unwrap();
    let mut a = Peer::start(&tmp.path().join("a"), None);
    let a_ready = a.expect("ready", Duration::from_secs(30), |_| true);
    let a_port = a_ready["port"].as_u64().unwrap() as u16;
    // A transport node re-emits announces and forwards packets under its
    // *transport* identity (`RNS.Transport.identity`), not the identity
    // behind its own destinations — that is what HEADER_2 carries.
    let a_identity: [u8; 16] = hex::decode(a_ready["transport_identity"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let mut b = Peer::start_with_upstream(&tmp.path().join("b"), None, Some(a_port));
    let b_ready = b.expect("ready", Duration::from_secs(30), |_| true);
    let b_dest = DestinationHash::from_hex(b_ready["destination"].as_str().unwrap()).unwrap();
    let b_identity = hex::decode(b_ready["identity"].as_str().unwrap()).unwrap();
    eprintln!(
        "A on {a_port} ({}), B ({}) upstream of A",
        hex::encode(a_identity),
        b_dest
    );

    let node = Arc::new(MeshNode::new(MeshIdentity::generate()));
    let tcp = Arc::new(
        TcpClientInterface::connect(&format!("127.0.0.1:{a_port}"))
            .await
            .unwrap(),
    );
    node.attach_interface(tcp.clone()).await;
    wait_for("tcp connect", Duration::from_secs(10), || {
        let tcp = tcp.clone();
        async move { zp_mesh::Interface::is_online(&*tcp) }
    })
    .await;
    let mut runtime = MeshRuntime::start(
        node.clone(),
        RuntimeConfig {
            poll_interval: Duration::from_millis(10),
            ..Default::default()
        },
    );
    let _inbound = runtime.take_inbound_rx();
    let our_dest = node.destination().hash;
    // Let B's TCP client reach A before anyone announces.
    tokio::time::sleep(Duration::from_secs(2)).await;

    // 1. B announces; A, a transport node, re-emits it to us as HEADER_2.
    b.send("announce");
    b.expect("announced", Duration::from_secs(10), |_| true);
    wait_for("path to B through A", Duration::from_secs(30), || {
        let node = node.clone();
        async move { node.hops_to(&b_dest).await == Some(2) }
    })
    .await;
    let path = node.path_to(&b_dest).await.unwrap();
    assert_eq!(
        path.next_hop, a_identity,
        "next hop is the transport node that re-emitted the announce"
    );
    assert_eq!(path.hops, 2);
    let b_peer_identity = node.identity_for_destination(&b_dest).await.unwrap();
    assert_eq!(b_peer_identity[..], b_identity[..]);

    // 2. Our announce reaches B through A, at two hops.
    let caps = AgentCapabilities {
        name: "zp-interop-2hop".into(),
        version: "0".into(),
        receipt_types: vec![],
        skills: vec![],
        actor_type: "agent".into(),
        trust_tier: "tier0".into(),
    };
    node.announce(&caps).await.unwrap();
    let seen = b.expect("announce", Duration::from_secs(30), |v| {
        v["destination"].as_str() == Some(&our_dest.to_hex())
    });
    assert_eq!(seen["hops"].as_u64(), Some(2), "B sees us two hops away");

    // 3. A direct packet to B is inserted into transport (HEADER_2 via A),
    //    stripped by A for the last hop, and decrypted by B.
    node.send_to_peer(&b_peer_identity, b"zp-two-hops", PacketContext::None)
        .await
        .unwrap();
    b.expect("packet", Duration::from_secs(10), |v| {
        v["data"].as_str() == Some(&hex::encode(b"zp-two-hops"))
    });

    // 4. A link to B: the request rides HEADER_2 through A, A keeps a link
    //    table entry, and the proof, RTT, identify and data come back the
    //    same way.
    let link_id = node.initiate_link(b_dest).await.unwrap();
    wait_for(
        "link active across two hops",
        Duration::from_secs(30),
        || {
            let node = node.clone();
            async move { node.link_state(&link_id).await == Some(LinkState::Active) }
        },
    )
    .await;
    b.expect("inbound_link", Duration::from_secs(10), |v| {
        v["link_id"].as_str() == Some(&hex::encode(link_id))
    });
    b.expect("link_identified", Duration::from_secs(10), |_| true);
    node.send_on_link(&link_id, b"zp-link-two-hops", PacketContext::None)
        .await
        .unwrap();
    b.expect("link_data", Duration::from_secs(10), |v| {
        v["data"].as_str() == Some(&hex::encode(b"zp-link-two-hops"))
    });
    wait_for(
        "B's link reply decrypted here",
        Duration::from_secs(10),
        || {
            let node = node.clone();
            async move {
                node.link_counters(&link_id)
                    .await
                    .map(|c| c.1 >= 1)
                    .unwrap_or(false)
            }
        },
    )
    .await;

    // 5. A packet from B to us: B inserts it into transport via A, A strips
    //    it, we decrypt it (counted as a non-envelope deserialise, as in
    //    the one-hop test).
    let before = runtime.stats().await;
    b.send(&format!("packet {}", our_dest.to_hex()));
    b.expect("packet_sent", Duration::from_secs(10), |_| true);
    wait_for(
        "B's direct packet decrypted",
        Duration::from_secs(10),
        || {
            let runtime = &runtime;
            let before = before.clone();
            async move {
                let s = runtime.stats().await;
                s.deserialize_errors > before.deserialize_errors
                    && s.decrypt_errors == before.decrypt_errors
            }
        },
    )
    .await;

    let stats = runtime.stats().await;
    a.drain();
    b.drain();
    eprintln!("runtime stats: {stats:#?}");
    assert_eq!(stats.decrypt_errors, 0);
    assert_eq!(stats.link_errors, 0);
    runtime.shutdown();
}
