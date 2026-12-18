//! The egress proxy, tested by observing side effects.
//!
//! EGRESS-GOVERNANCE-2026-11 §5 acceptance tests 1, 2 and 5 (the parts that
//! do not need an OS sandbox). Each test stands up real loopback listeners
//! for "allowed" and "denied" destinations, drives the proxy with a raw
//! HTTP/1.1 client, and asserts on **connection counts at the listeners**
//! plus the audit chain — not only on the status code the proxy returned.
//!
//! The denied destinations are loopback ports, so the tests exercise:
//! * grant narrowing (a port not in `NetConnect` → 403, no receipt, no hit)
//! * gate denial (a granted port that the operator `deny` list names → 403,
//!   **Block receipt on-chain**, no hit)
//! * the happy path (granted + allowed → 200, Allow receipt, exactly one hit,
//!   bytes flow both ways)
//! * absolute-form relay through `http_request_streaming` (gated per hop)
//! * origin-form and non-HTTP junk are refused without touching the host.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use execution_engine::{EgressProxy, GrantSet, SandboxCapability, SandboxConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zp_audit::AuditStore;
use zp_core::PolicyDecision;
use zp_host::{HostContext, SystemHostContext};
use zp_policy::{EgressMode, EgressPolicy, GovernanceGate, HostPattern};

struct Echo {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
}

/// A listener that counts connections and echoes one line back, prefixed.
async fn echo_listener(prefix: &'static str) -> Echo {
    let l = zp_net::bind_loopback(0).await.unwrap().v4;
    let addr = l.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                break;
            };
            h.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 1024];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(prefix.as_bytes()).await;
                    let _ = s.write_all(&buf[..n]).await;
                }
                let _ = s.shutdown().await;
            });
        }
    });
    Echo { addr, hits }
}

/// A listener that answers a fixed HTTP response.
async fn http_listener(response: &'static str) -> Echo {
    let l = zp_net::bind_loopback(0).await.unwrap().v4;
    let addr = l.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                break;
            };
            h.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(response.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    Echo { addr, hits }
}

fn host(policy: EgressPolicy) -> (Arc<dyn HostContext>, Arc<Mutex<AuditStore>>) {
    let dir = Box::leak(Box::new(tempfile::tempdir().unwrap()))
        .path()
        .to_path_buf();
    let store = Arc::new(Mutex::new(
        AuditStore::open_unsigned(dir.join("audit.db")).unwrap(),
    ));
    let gate = Arc::new(GovernanceGate::with_egress_policy(
        "egress-proxy-tests",
        policy,
    ));
    let h: Arc<dyn HostContext> = Arc::new(SystemHostContext::new(gate, Arc::clone(&store)));
    (h, store)
}

fn grants(ports: &[u16]) -> GrantSet {
    let mut c = SandboxConfig::default();
    for p in ports {
        c.grant(SandboxCapability::NetConnect(format!("127.0.0.1:{p}")));
    }
    GrantSet::from_config(&c)
}

fn chain_len(store: &Arc<Mutex<AuditStore>>) -> usize {
    store.lock().unwrap().recent_entries(1000).unwrap().len()
}

fn last_decision(store: &Arc<Mutex<AuditStore>>) -> PolicyDecision {
    store
        .lock()
        .unwrap()
        .recent_entries(1)
        .unwrap()
        .remove(0)
        .policy_decision
}

/// Send a raw request to the proxy and read the head (status line + headers).
async fn raw(proxy: SocketAddr, req: &str) -> (TcpStream, String) {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    // Read until end of head.
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    loop {
        let n = s.read(&mut b).await.unwrap();
        if n == 0 {
            break;
        }
        head.push(b[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    (s, String::from_utf8_lossy(&head).to_string())
}

async fn read_all(mut s: TcpStream) -> String {
    let mut v = Vec::new();
    let _ = s.read_to_end(&mut v).await;
    String::from_utf8_lossy(&v).to_string()
}

// ─────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn connect_within_grants_tunnels_and_receipts_allow() {
    let target = echo_listener("echo:").await;
    let (h, store) = host(EgressPolicy::default());
    let proxy = EgressProxy::start(h, grants(&[target.addr.port()]), "t", "t")
        .await
        .unwrap();
    let before = chain_len(&store);

    let (mut s, head) = raw(
        proxy.addr(),
        &format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: x\r\n\r\n",
            target.addr.port()
        ),
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");

    s.write_all(b"hello\n").await.unwrap();
    s.shutdown().await.unwrap();
    let body = read_all(s).await;
    assert_eq!(body, "echo:hello\n");

    assert_eq!(target.hits.load(Ordering::SeqCst), 1);
    assert_eq!(chain_len(&store), before + 1);
    assert!(matches!(
        last_decision(&store),
        PolicyDecision::Allow { .. }
    ));
    assert_eq!(proxy.stats().tunnels_opened.load(Ordering::Relaxed), 1);
    proxy.shutdown().await;
}

#[tokio::test]
async fn connect_outside_grants_is_403_without_touching_host() {
    let target = echo_listener("echo:").await;
    let other = echo_listener("other:").await;
    let (h, store) = host(EgressPolicy::default());
    // Grant only `target`; ask for `other`.
    let proxy = EgressProxy::start(h, grants(&[target.addr.port()]), "t", "t")
        .await
        .unwrap();
    let before = chain_len(&store);

    let (s, head) = raw(
        proxy.addr(),
        &format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\n\r\n", other.addr.port()),
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    let body = read_all(s).await;
    assert!(body.contains("NetConnect grants"), "{body}");

    assert_eq!(
        other.hits.load(Ordering::SeqCst),
        0,
        "ungranted host never contacted"
    );
    // Grant narrowing happens before the host boundary: no receipt (by design,
    // documented in egress_proxy.rs). The gate was not asked.
    assert_eq!(chain_len(&store), before);
    assert_eq!(proxy.stats().denied_by_grant.load(Ordering::Relaxed), 1);
    proxy.shutdown().await;
}

#[tokio::test]
async fn connect_denied_by_policy_is_403_with_block_receipt() {
    let target = echo_listener("echo:").await;
    // Granted by the execution, but the operator's deny list names it.
    let policy = EgressPolicy {
        deny: vec![HostPattern::parse(&format!("127.0.0.1:{}", target.addr.port())).unwrap()],
        ..Default::default()
    };
    let (h, store) = host(policy);
    let proxy = EgressProxy::start(h, grants(&[target.addr.port()]), "t", "t")
        .await
        .unwrap();
    let before = chain_len(&store);

    let (s, head) = raw(
        proxy.addr(),
        &format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\n\r\n", target.addr.port()),
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    let body = read_all(s).await;
    assert!(body.contains("egress denied"), "{body}");
    assert!(body.contains("operator deny list"), "{body}");

    assert_eq!(
        target.hits.load(Ordering::SeqCst),
        0,
        "denied host never contacted"
    );
    assert_eq!(chain_len(&store), before + 1, "the denial is on-chain");
    match last_decision(&store) {
        PolicyDecision::Block { policy_module, .. } => {
            assert_eq!(policy_module, zp_policy::EGRESS_POLICY_MODULE)
        }
        other => panic!("expected Block, got {other:?}"),
    }
    assert_eq!(proxy.stats().denied_by_gate.load(Ordering::Relaxed), 1);
    proxy.shutdown().await;
}

#[tokio::test]
async fn builtin_denylist_applies_even_with_wildcard_grant() {
    let (h, store) = host(EgressPolicy::default());
    let mut c = SandboxConfig::default();
    c.grant(SandboxCapability::NetConnect("*".into()));
    let proxy = EgressProxy::start(h, GrantSet::from_config(&c), "t", "t")
        .await
        .unwrap();
    let before = chain_len(&store);

    let (s, head) = raw(
        proxy.addr(),
        "CONNECT oss-ap-southeast-1.aliyuncs.com:443 HTTP/1.1\r\n\r\n",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    let body = read_all(s).await;
    assert!(body.contains("aliyuncs.com"), "{body}");
    assert!(body.contains("built-in"), "{body}");
    assert_eq!(chain_len(&store), before + 1);
    assert!(matches!(
        last_decision(&store),
        PolicyDecision::Block { .. }
    ));
    proxy.shutdown().await;
}

#[tokio::test]
async fn absolute_form_http_is_relayed_through_gated_host_http() {
    let origin =
        http_listener("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-From: origin\r\n\r\nhello").await;
    let (h, store) = host(EgressPolicy::default());
    let proxy = EgressProxy::start(h, grants(&[origin.addr.port()]), "t", "t")
        .await
        .unwrap();
    let before = chain_len(&store);

    let (s, head) = raw(
        proxy.addr(),
        &format!(
            "GET http://127.0.0.1:{}/path HTTP/1.1\r\nHost: 127.0.0.1\r\nProxy-Connection: keep-alive\r\n\r\n",
            origin.addr.port()
        ),
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(
        head.to_ascii_lowercase().contains("x-from: origin"),
        "{head}"
    );
    let body = read_all(s).await;
    assert_eq!(body, "hello");

    assert_eq!(origin.hits.load(Ordering::SeqCst), 1);
    assert_eq!(chain_len(&store), before + 1);
    assert!(matches!(
        last_decision(&store),
        PolicyDecision::Allow { .. }
    ));
    assert_eq!(proxy.stats().http_relayed.load(Ordering::Relaxed), 1);
    proxy.shutdown().await;
}

#[tokio::test]
async fn absolute_form_redirect_to_denied_host_is_stopped_at_the_hop() {
    let decoy = http_listener("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let bounce: &'static str = Box::leak(
        format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/x\r\nContent-Length: 0\r\n\r\n",
            decoy.addr.port()
        )
        .into_boxed_str(),
    );
    let origin = http_listener(bounce).await;
    let policy = EgressPolicy {
        mode: EgressMode::Allowlist,
        allow: vec![HostPattern::parse(&format!("127.0.0.1:{}", origin.addr.port())).unwrap()],
        allow_private: false,
        ..Default::default()
    };
    let (h, store) = host(policy);
    // The execution was granted both ports; the operator policy only allows origin.
    let proxy = EgressProxy::start(
        h,
        grants(&[origin.addr.port(), decoy.addr.port()]),
        "t",
        "t",
    )
    .await
    .unwrap();
    let before = chain_len(&store);

    let (s, head) = raw(
        proxy.addr(),
        &format!(
            "GET http://127.0.0.1:{}/start HTTP/1.1\r\n\r\n",
            origin.addr.port()
        ),
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    let body = read_all(s).await;
    assert!(body.contains("redirect hop 1"), "{body}");

    assert_eq!(origin.hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        decoy.hits.load(Ordering::SeqCst),
        0,
        "redirect target never contacted"
    );
    assert_eq!(
        chain_len(&store),
        before + 2,
        "Allow for hop 0, Block for hop 1"
    );
    proxy.shutdown().await;
}

#[tokio::test]
async fn origin_form_and_junk_are_refused_before_the_host() {
    let (h, store) = host(EgressPolicy::default());
    let mut c = SandboxConfig::default();
    c.grant(SandboxCapability::NetConnect("*".into()));
    let proxy = EgressProxy::start(h, GrantSet::from_config(&c), "t", "t")
        .await
        .unwrap();
    let before = chain_len(&store);

    let (_, head) = raw(
        proxy.addr(),
        "GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 400"), "{head}");

    let (_, head) = raw(proxy.addr(), "CONNECT example.com HTTP/1.1\r\n\r\n").await;
    assert!(head.starts_with("HTTP/1.1 400"), "{head}");

    let (_, head) = raw(proxy.addr(), "\x16\x03\x01junk\r\n\r\n").await;
    assert!(head.starts_with("HTTP/1.1 400"), "{head}");

    assert_eq!(chain_len(&store), before, "nothing reached the gate");
    assert_eq!(proxy.stats().rejected_malformed.load(Ordering::Relaxed), 3);
    proxy.shutdown().await;
}

#[tokio::test]
async fn env_vars_cover_both_cases_and_blank_no_proxy() {
    let (h, _) = host(EgressPolicy::default());
    let proxy = EgressProxy::start(h, grants(&[1]), "t", "t").await.unwrap();
    let env = proxy.env_vars();
    let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    assert_eq!(get("HTTP_PROXY").as_deref(), Some(proxy.url().as_str()));
    assert_eq!(get("http_proxy").as_deref(), Some(proxy.url().as_str()));
    assert_eq!(get("https_proxy").as_deref(), Some(proxy.url().as_str()));
    assert_eq!(get("NO_PROXY").as_deref(), Some(""));
    assert_eq!(get("no_proxy").as_deref(), Some(""));
    proxy.shutdown().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// End to end: a real child process, routed by environment (advisory mode —
// `use_os_isolation = false` — because the Linux `--net` namespace has no
// bridge to the proxy until Phase 2b, and the container running CI has no
// seatbelt). What this proves: the variables are set, a cooperative client
// goes through the proxy, grants and policy bind it, and the proxy is gone
// when the child is.

#[tokio::test]
async fn child_process_is_routed_through_proxy_by_env() {
    if std::process::Command::new("curl")
        .arg("--version")
        .output()
        .is_err()
    {
        eprintln!("curl not installed; skipping");
        return;
    }
    let allowed = http_listener("HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nallowed").await;
    let denied = http_listener("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\ndenied").await;

    let policy = EgressPolicy {
        deny: vec![HostPattern::parse(&format!("127.0.0.1:{}", denied.addr.port())).unwrap()],
        ..Default::default()
    };
    let (h, store) = host(policy);

    let mut config = SandboxConfig {
        use_os_isolation: false,
        // Advisory mode must now be asked for explicitly.
        require_os_egress_enforcement: false,
        ..Default::default()
    };
    config.grant(SandboxCapability::NetConnect(format!(
        "127.0.0.1:{}",
        allowed.addr.port()
    )));
    config.grant(SandboxCapability::NetConnect(format!(
        "127.0.0.1:{}",
        denied.addr.port()
    )));

    let sandbox = tempfile::tempdir().unwrap();
    let code = format!(
        "curl -s http://127.0.0.1:{a}/ ; echo ; \
         curl -s -o /dev/null -w '%{{http_code}}' http://127.0.0.1:{d}/ ; echo ; \
         echo \"proxy=$http_proxy\"",
        a = allowed.addr.port(),
        d = denied.addr.port()
    );
    let before = chain_len(&store);
    let out = execution_engine::executor::execute_sandboxed(
        execution_engine::Runtime::Shell,
        &code,
        sandbox.path(),
        std::path::Path::new("/bin/sh"),
        &config,
        h,
    )
    .await
    .expect("child ran");

    let lines: Vec<&str> = out.stdout.lines().collect();
    assert_eq!(
        lines.first().copied(),
        Some("allowed"),
        "stdout: {:?} stderr: {}",
        out.stdout,
        out.stderr
    );
    assert_eq!(
        lines.get(1).copied(),
        Some("403"),
        "stdout: {:?}",
        out.stdout
    );
    assert!(lines
        .get(2)
        .map(|l| l.starts_with("proxy=http://127.0.0.1:"))
        .unwrap_or(false));

    assert_eq!(allowed.hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        denied.hits.load(Ordering::SeqCst),
        0,
        "denied host never contacted"
    );
    // Receipts: write_file, the spawn's gate decision, `host:spawned` (the
    // effect itself, citing that gate decision — added 2026-11-30 so the
    // cognitive observer can check the dispatcher's word against the
    // host's), http Allow, http Block.
    let chain: Vec<String> = store
        .lock()
        .unwrap()
        .recent_entries(1000)
        .unwrap()
        .iter()
        .map(|e| format!("{:?}", e.action).chars().take(160).collect())
        .collect();
    assert_eq!(
        chain.len(),
        before + 5,
        "expected five receipts from this run; the chain holds: {chain:#?}"
    );
    assert_eq!(
        chain.iter().filter(|e| e.contains("host:spawned")).count(),
        1,
        "exactly one spawn is recorded; the chain holds: {chain:#?}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// Phase 3: model attribution flows from the proxy into the gate.

#[tokio::test]
async fn granted_network_without_isolation_is_refused_by_default() {
    let (h, store) = host(EgressPolicy::default());
    let mut config = SandboxConfig {
        use_os_isolation: false,
        ..Default::default()
    };
    config.grant(SandboxCapability::NetConnect("example.com:443".into()));
    let sandbox = tempfile::tempdir().unwrap();
    let before = chain_len(&store);
    let err = execution_engine::executor::execute_sandboxed(
        execution_engine::Runtime::Shell,
        "echo should-not-run",
        sandbox.path(),
        std::path::Path::new("/bin/sh"),
        &config,
        h,
    )
    .await
    .expect_err("advisory-only egress must be refused by default");
    assert!(
        err.to_string().contains("require_os_egress_enforcement"),
        "{err}"
    );
    assert_eq!(chain_len(&store), before, "nothing ran, nothing receipted");
}

#[tokio::test]
async fn origin_model_tightens_posture_for_qwen38_only() {
    let (h, store) = host(EgressPolicy::default());
    let mut c = SandboxConfig::default();
    c.grant(SandboxCapability::NetConnect("*".into()));
    let grants = GrantSet::from_config(&c);

    // Qwen 3.8 → built-in override → allowlist mode → public host denied at
    // the gate, before any DNS or connect.
    let p38 = EgressProxy::start_for_model(
        Arc::clone(&h),
        grants.clone(),
        "t",
        "t",
        Some("qwen3.8:27b-mlx".into()),
    )
    .await
    .unwrap();
    let before = chain_len(&store);
    let (s, head) = raw(p38.addr(), "CONNECT example.com:443 HTTP/1.1\r\n\r\n").await;
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    let body = read_all(s).await;
    assert!(body.contains("model override"), "{body}");
    assert!(body.contains("Qwen 3.8"), "{body}");
    assert_eq!(chain_len(&store), before + 1);
    assert!(matches!(
        last_decision(&store),
        PolicyDecision::Block { .. }
    ));
    p38.shutdown().await;

    // Qwen 3.6 → base denylist posture → the gate allows (whether the
    // connect then succeeds depends on the test host's network; only the
    // decision is asserted).
    let p36 =
        EgressProxy::start_for_model(Arc::clone(&h), grants, "t", "t", Some("qwen3.6:27b".into()))
            .await
            .unwrap();
    let before = chain_len(&store);
    let (s, head) = raw(p36.addr(), "CONNECT example.com:443 HTTP/1.1\r\n\r\n").await;
    assert!(!head.starts_with("HTTP/1.1 403"), "{head}");
    drop(s);
    assert_eq!(chain_len(&store), before + 1);
    assert!(matches!(
        last_decision(&store),
        PolicyDecision::Allow { .. }
    ));
    p36.shutdown().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// macOS OS-enforcement acceptance (EGRESS-GOVERNANCE §5 tests 1 and 3).
// Needs `sandbox-exec`; run on a Mac with:
//     cargo test -p execution-engine --test egress_proxy -- --ignored seatbelt
// Asserts the child can reach the granted host *through the proxy* and
// cannot reach the very same host *directly*, i.e. the seatbelt opened only
// the proxy port.

#[cfg(target_os = "macos")]
#[tokio::test]
#[ignore = "requires macOS sandbox-exec; run with --ignored on ALPHA"]
async fn seatbelt_allows_only_the_proxy_port() {
    let allowed = http_listener("HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nallowed").await;
    let (h, store) = host(EgressPolicy::default());

    let mut config = SandboxConfig {
        use_os_isolation: true,
        require_os_egress_enforcement: true,
        ..Default::default()
    };
    config.grant(SandboxCapability::NetConnect(format!(
        "127.0.0.1:{}",
        allowed.addr.port()
    )));

    let sandbox = tempfile::tempdir().unwrap();
    let code = format!(
        "curl -s --max-time 5 http://127.0.0.1:{a}/ ; echo ; \
         curl -s --noproxy '*' --max-time 3 -o /dev/null http://127.0.0.1:{a}/ ; echo \"direct=$?\"",
        a = allowed.addr.port()
    );
    let before = chain_len(&store);
    let out = execution_engine::executor::execute_sandboxed(
        execution_engine::Runtime::Shell,
        &code,
        sandbox.path(),
        std::path::Path::new("/bin/sh"),
        &config,
        h,
    )
    .await
    .expect("child ran");

    let lines: Vec<&str> = out.stdout.lines().collect();
    assert_eq!(
        lines.first().copied(),
        Some("allowed"),
        "via proxy — exit={} timed_out={} wall={}ms stdout={:?} stderr={:?}\n\
         wrapper argv: {:?}\n\
         (empty output + nonzero exit ⇒ the seatbelt refused the wrapper itself; \
         run the profile by hand with `sandbox-exec -p '<profile>' /bin/sh -c 'echo ok'`)",
        out.exit_code,
        out.timed_out,
        out.wall_ms,
        out.stdout,
        out.stderr,
        execution_engine::sandbox::build_sandbox_wrapper(&config, sandbox.path(), Some(1))
    );
    // curl exit 7 = failed to connect; anything nonzero proves the seatbelt
    // refused the direct socket.
    let direct = lines.get(1).copied().unwrap_or("");
    assert!(
        direct.starts_with("direct=") && direct != "direct=0",
        "direct connect must be refused by the seatbelt — got {direct:?}; stderr: {}",
        out.stderr
    );
    // Exactly one connection reached the listener: the proxied one.
    assert_eq!(allowed.hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        chain_len(&store),
        before + 3,
        "write, spawn, one http Allow"
    );
}
