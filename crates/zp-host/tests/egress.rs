//! Egress governance at the host boundary, tested by observing side effects.
//!
//! # Why this file exists (2026-11-15)
//!
//! `docs/design/EGRESS-GOVERNANCE-2026-11.md` Phase 1. Two properties:
//!
//! 1. **A denied destination is never contacted.** The test stands up a
//!    local "decoy" listener standing in for a denied host, points the
//!    operator policy at it, asks the host to fetch it, and asserts the
//!    decoy saw zero connections. As with `fail_closed.rs`, the assertion is
//!    on the effect: an `Err` alone would pass even if the request went out
//!    first.
//!
//! 2. **Redirects are re-gated per hop.** An *allowed* origin answers `302`
//!    toward the decoy. Before this change reqwest followed that hop with no
//!    gate evaluation; the decoy would have been hit and nothing would be on
//!    the chain about it. Now the hop is a gated action: the test asserts the
//!    decoy saw nothing, the error names the hop, and the audit chain carries
//!    one receipt per hop (Allow for hop 0, Block for hop 1) under the same
//!    conversation.
//!
//! The denied host here is an `allow_private = true` loopback address named
//! explicitly in `deny`, which exercises deny-overrides-allow on the way.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use zp_audit::AuditStore;
use zp_core::PolicyDecision;
use zp_host::types::HttpMethod;
use zp_host::{HostContext, HostError, HttpRequest, SystemHostContext};
use zp_policy::{EgressMode, EgressPolicy, GovernanceGate, HostPattern};

/// A minimal HTTP/1.1 listener that counts connections and answers every
/// request with a fixed response.
struct Listener {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
}

async fn listener(response: &'static str) -> Listener {
    let l = zp_net::bind_loopback(0).await.expect("bind").v4;
    let addr = l.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits2 = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = l.accept().await else {
                break;
            };
            hits2.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let _ = sock.write_all(response.as_bytes()).await;
            let _ = sock.shutdown().await;
        }
    });
    Listener { addr, hits }
}

fn host_with_policy(policy: EgressPolicy) -> (SystemHostContext, Arc<Mutex<AuditStore>>) {
    let tmp = tempfile::tempdir().expect("tempdir");
    // Keep the tempdir alive for the test by leaking it; the OS reclaims it.
    let dir = Box::leak(Box::new(tmp)).path().to_path_buf();
    let store = Arc::new(Mutex::new(
        AuditStore::open_unsigned(dir.join("audit.db")).expect("open audit store"),
    ));
    let gate = Arc::new(GovernanceGate::with_egress_policy("egress-tests", policy));
    (SystemHostContext::new(gate, Arc::clone(&store)), store)
}

fn get(url: &str) -> HttpRequest {
    HttpRequest::new(
        url,
        HttpMethod::Get,
        vec![],
        Vec::<u8>::new(),
        "egress-test",
        "fetch",
    )
    .with_timeout(Some(5_000))
}

fn chain_len(store: &Arc<Mutex<AuditStore>>) -> usize {
    store
        .lock()
        .unwrap()
        .recent_entries(100)
        .expect("recent_entries")
        .len()
}

/// Property 1: a destination on the deny list is never connected to.
#[tokio::test]
async fn denied_destination_is_never_contacted() {
    let decoy = listener("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let decoy_url = format!("http://{}/exfil", decoy.addr);

    let policy = EgressPolicy {
        deny: vec![HostPattern::parse(&format!("{}", decoy.addr.ip())).unwrap()],
        ..Default::default()
    };
    let (host, store) = host_with_policy(policy);
    let before = chain_len(&store);

    let err = host
        .http_request(get(&decoy_url))
        .await
        .expect_err("deny-listed host must be refused");

    match err {
        HostError::GateDenied { reason } => {
            assert!(reason.contains("egress denied"), "{reason}");
            assert!(reason.contains("operator deny list"), "{reason}");
        }
        other => panic!("expected GateDenied, got {other:?}"),
    }
    assert_eq!(
        decoy.hits.load(Ordering::SeqCst),
        0,
        "the denied host must not see a connection"
    );
    // Exactly one receipt: the Block.
    assert_eq!(chain_len(&store), before + 1);
    let last = store.lock().unwrap().recent_entries(1).unwrap().remove(0);
    assert!(matches!(last.policy_decision, PolicyDecision::Block { .. }));
    assert_eq!(last.policy_module, zp_policy::EGRESS_POLICY_MODULE);
}

/// Property 2: a redirect from an allowed origin to a denied one is stopped
/// at the hop, with a receipt per hop under one conversation.
#[tokio::test]
async fn redirect_to_denied_host_is_regated_and_blocked() {
    let decoy = listener("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let decoy_url = format!("http://{}/file-proxy", decoy.addr);

    // Static response must be 'static; leak the formatted string once.
    let bounce: &'static str = Box::leak(
        format!("HTTP/1.1 302 Found\r\nLocation: {decoy_url}\r\nContent-Length: 0\r\n\r\n")
            .into_boxed_str(),
    );
    let origin = listener(bounce).await;
    let origin_url = format!("http://{}/filing.htm", origin.addr);

    // Allow the origin's port explicitly; deny the decoy's port. Both are
    // loopback, so the port is what distinguishes them.
    let policy = EgressPolicy {
        mode: EgressMode::Allowlist,
        allow: vec![HostPattern::parse(&format!("127.0.0.1:{}", origin.addr.port())).unwrap()],
        deny: vec![HostPattern::parse(&format!("127.0.0.1:{}", decoy.addr.port())).unwrap()],
        allow_private: false,
        ..Default::default()
    };
    let (host, store) = host_with_policy(policy);
    let before = chain_len(&store);

    let err = host
        .http_request(get(&origin_url))
        .await
        .expect_err("redirect to denied host must be refused");

    match err {
        HostError::GateDenied { reason } => {
            assert!(reason.contains("redirect hop 1"), "{reason}");
            assert!(reason.contains("egress denied"), "{reason}");
        }
        other => panic!("expected GateDenied, got {other:?}"),
    }
    assert_eq!(origin.hits.load(Ordering::SeqCst), 1, "origin fetched once");
    assert_eq!(
        decoy.hits.load(Ordering::SeqCst),
        0,
        "redirect target must never be contacted"
    );

    // Two receipts — hop 0 Allow, hop 1 Block — sharing a conversation.
    assert_eq!(chain_len(&store), before + 2);
    let recent = store.lock().unwrap().recent_entries(2).unwrap();
    // Order chronologically by the hash chain itself, not by the query's
    // presentation order or by timestamps (sub-ms ties are real).
    let (hop0, hop1) = if recent[1].prev_hash == recent[0].entry_hash {
        (&recent[0], &recent[1])
    } else {
        assert_eq!(recent[0].prev_hash, recent[1].entry_hash, "hops must chain");
        (&recent[1], &recent[0])
    };
    assert!(
        matches!(hop0.policy_decision, PolicyDecision::Allow { .. }),
        "{:?}",
        hop0.policy_decision
    );
    assert!(
        matches!(hop1.policy_decision, PolicyDecision::Block { .. }),
        "{:?}",
        hop1.policy_decision
    );
    assert_eq!(hop0.conversation_id, hop1.conversation_id);
    assert_eq!(hop1.policy_module, zp_policy::EGRESS_POLICY_MODULE);
}

/// Control: the same redirect to an *allowed* host is followed, and both hops
/// are on the chain as Allow.
#[tokio::test]
async fn redirect_to_allowed_host_is_followed_with_two_receipts() {
    let target = listener("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello").await;
    let target_url = format!("http://{}/final", target.addr);
    let bounce: &'static str = Box::leak(
        format!("HTTP/1.1 302 Found\r\nLocation: {target_url}\r\nContent-Length: 0\r\n\r\n")
            .into_boxed_str(),
    );
    let origin = listener(bounce).await;
    let origin_url = format!("http://{}/start", origin.addr);

    let (host, store) = host_with_policy(EgressPolicy::default());
    let before = chain_len(&store);

    let res = host.http_request(get(&origin_url)).await.expect("followed");
    assert_eq!(res.status, 200);
    assert_eq!(res.body, b"hello");
    assert_eq!(target.hits.load(Ordering::SeqCst), 1);
    assert_eq!(chain_len(&store), before + 2);
}

/// The built-in known-exfiltration list is active with no operator config.
/// No listener here — the point is that nothing is attempted.
#[tokio::test]
async fn builtin_denylist_active_by_default() {
    let (host, _) = host_with_policy(EgressPolicy::default());
    let err = host
        .http_request(get(
            "https://oss-ap-southeast-1.aliyuncs.com/file-proxy/x?OSSAccessKeyId=LTAI5tExample",
        ))
        .await
        .expect_err("aliyuncs must be refused by default");
    match err {
        HostError::GateDenied { reason } => {
            assert!(reason.contains("aliyuncs.com"), "{reason}");
            assert!(reason.contains("built-in"), "{reason}");
        }
        other => panic!("expected GateDenied, got {other:?}"),
    }
}
