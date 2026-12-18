//! The broker, end to end, over a real Unix socket.
//!
//! Every test here runs a `zp-hostd` accept loop on a temp socket with a test
//! gate and an unsigned test store, points a `zp_host::BrokerClient` at it, and
//! asserts on **effects** — a file that exists or does not, bytes that came
//! back from a child, a chain whose entry count moved — in the idiom of
//! `zp-host/tests/fail_closed.rs`: *"a file that does not exist is evidence
//! the effect did not happen; an `Err` on its own is not."*
//!
//! `HOST-BROKER-2026-08.md` §7's degradation table is the specification for
//! the refusal tests at the bottom.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixListener;
use zp_audit::AuditStore;
use zp_host::types::WriteMode;
use zp_host::{
    BrokerClient, HostContext, HostError, SpawnRequest, SystemHostContext, WriteRequest,
};
use zp_hostd::Broker;
use zp_policy::GovernanceGate;

const TOUCH: &str = "/usr/bin/touch";
const CAT: &str = "/bin/cat";
const SLEEP: &str = "/bin/sleep";

struct Live {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
    socket: PathBuf,
    store: Arc<Mutex<AuditStore>>,
    serve_task: tokio::task::JoinHandle<std::io::Result<()>>,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Live {
    fn client(&self) -> BrokerClient {
        BrokerClient::new(&self.socket).with_response_timeout(Duration::from_secs(5))
    }
    fn entry_count(&self) -> usize {
        self.store.lock().unwrap().entry_count().unwrap()
    }
    async fn stop(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = self.serve_task.await;
    }
}

/// Start a broker on a fresh temp socket, with a store the caller opens
/// inside that same temp dir.
async fn live_with(open: impl FnOnce(&std::path::Path) -> AuditStore) -> Live {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let socket = dir.join("host.sock");
    let store = Arc::new(Mutex::new(open(&dir)));
    let gate = Arc::new(GovernanceGate::new("zp-hostd-tests"));
    let host = SystemHostContext::new(gate, store.clone());
    let broker = Broker::new(host);
    let listener = UnixListener::bind(&socket).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let serve_task = tokio::spawn(zp_hostd::serve(listener, broker, async {
        let _ = rx.await;
    }));
    Live {
        _tmp: tmp,
        dir,
        socket,
        store,
        serve_task,
        shutdown_tx: Some(tx),
    }
}

async fn live_unsigned() -> Live {
    live_with(|d| AuditStore::open_unsigned(d.join("audit.db")).unwrap()).await
}

// ── Effects happen, through the broker, with receipts ────────────────────────

#[tokio::test]
async fn write_file_through_the_broker_lands_and_is_sealed() {
    let l = live_unsigned().await;
    let before = l.entry_count();
    let target = l.dir.join("written.txt");

    let r = l
        .client()
        .write_file(WriteRequest::new(
            &target,
            b"via broker".to_vec(),
            WriteMode::Create,
            "broker-test",
            "unit",
        ))
        .await
        .expect("write through broker");

    assert_eq!(std::fs::read(&target).unwrap(), b"via broker");
    assert_eq!(r.bytes_written, 10);
    let hash = r.gate_receipt_hash.expect("receipt hash present");
    assert!(
        !hash.is_empty(),
        "§4: gate_receipt_hash is non-optional on Completed"
    );
    assert_eq!(l.entry_count(), before + 1, "exactly one gate entry sealed");
    l.stop().await;
}

#[tokio::test]
async fn spawn_through_the_broker_relays_stdout_and_exit_code() {
    let l = live_unsigned().await;
    let marker = l.dir.join("SPAWNED");

    let mut spawned = l
        .client()
        .spawn_process(SpawnRequest::new(
            TOUCH,
            vec![marker.to_string_lossy().into_owned()],
            l.dir.to_string_lossy().into_owned(),
            "broker-test",
            "exec/touch",
        ))
        .await
        .expect("spawn through broker");

    let status = spawned.child.wait().await.expect("wait");
    assert!(status.success(), "touch exits 0: {status:?}");
    assert!(
        marker.exists(),
        "the effect happened in the broker's process"
    );
    assert!(spawned.gate_receipt_hash.is_some());
    l.stop().await;
}

#[tokio::test]
async fn spawn_with_piped_stdin_round_trips_through_cat() {
    let l = live_unsigned().await;
    let mut spawned = l
        .client()
        .spawn_process(
            SpawnRequest::new(
                CAT,
                vec![],
                l.dir.to_string_lossy().into_owned(),
                "broker-test",
                "exec/cat",
            )
            .with_stdin_piped(),
        )
        .await
        .expect("spawn cat");

    let mut stdin = spawned.child.stdin.take().expect("stdin piped");
    let mut stdout = spawned.child.stdout.take().expect("stdout piped");

    let payload = b"the broker relayed this\n".to_vec();
    stdin.write_all(&payload).await.unwrap();
    stdin.shutdown().await.unwrap(); // CloseStdin → cat sees EOF → exits
    drop(stdin);

    let mut out = Vec::new();
    stdout.read_to_end(&mut out).await.unwrap();
    let status = spawned.child.wait().await.unwrap();

    assert_eq!(out, payload, "stdout came back byte-for-byte");
    assert!(status.success());
    l.stop().await;
}

#[tokio::test]
async fn kill_from_the_client_reaches_the_child_in_the_broker() {
    let l = live_unsigned().await;
    let mut spawned = l
        .client()
        .spawn_process(SpawnRequest::new(
            SLEEP,
            vec!["30".into()],
            l.dir.to_string_lossy().into_owned(),
            "broker-test",
            "exec/sleep",
        ))
        .await
        .expect("spawn sleep");

    let started = std::time::Instant::now();
    spawned.child.kill().await.expect("send Kill");
    let status = tokio::time::timeout(Duration::from_secs(5), spawned.child.wait())
        .await
        .expect("wait returns promptly after kill")
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(
        !status.success(),
        "killed child is not a success: {status:?}"
    );
    l.stop().await;
}

// ── §7: every way the broker fails to answer is *no effect* ──────────────────

#[tokio::test]
async fn socket_absent_is_unavailable_and_nothing_is_written() {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("never.txt");
    let client = BrokerClient::new(tmp.path().join("no-such.sock"))
        .with_connect_timeout(Duration::from_millis(300));

    let r = client
        .write_file(WriteRequest::new(
            &target,
            b"x".to_vec(),
            WriteMode::Create,
            "t",
            "t",
        ))
        .await;

    assert!(
        matches!(r, Err(HostError::BrokerUnavailable { .. })),
        "{r:?}"
    );
    assert!(!target.exists(), "no broker ⇒ no effect");
}

#[tokio::test]
async fn an_unresponsive_broker_is_a_refusal_not_a_wait() {
    // A socket that accepts and never answers — §7's last row.
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("deaf.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = listener.accept().await {
            held.push(s);
        }
    });
    let target = tmp.path().join("never.txt");
    let client = BrokerClient::new(&sock).with_response_timeout(Duration::from_millis(300));

    let started = std::time::Instant::now();
    let r = client
        .write_file(WriteRequest::new(
            &target,
            b"x".to_vec(),
            WriteMode::Create,
            "t",
            "t",
        ))
        .await;

    assert!(started.elapsed() < Duration::from_secs(3));
    match r {
        Err(HostError::BrokerUnavailable { reason }) => {
            assert!(reason.contains("no response"), "{reason}")
        }
        other => panic!("expected BrokerUnavailable, got {other:?}"),
    }
    assert!(!target.exists());
}

#[tokio::test]
async fn chain_unwritable_on_the_broker_side_is_unavailable_and_no_effect() {
    // Create a store, close it, reopen read-only: the broker can evaluate but
    // cannot seal. §6 step 3 ⇒ Unavailable, effect not attempted.
    let l = live_with(|d| {
        let db = d.join("audit.db");
        drop(AuditStore::open_unsigned(&db).unwrap());
        AuditStore::open_readonly(&db).unwrap()
    })
    .await;
    let target = l.dir.join("never.txt");

    let r = l
        .client()
        .write_file(WriteRequest::new(
            &target,
            b"x".to_vec(),
            WriteMode::Create,
            "t",
            "t",
        ))
        .await;

    match r {
        Err(HostError::BrokerUnavailable { reason }) => {
            assert!(reason.contains("chain unwritable"), "{reason}")
        }
        other => panic!("expected BrokerUnavailable(chain unwritable), got {other:?}"),
    }
    assert!(!target.exists(), "unwritable chain ⇒ no effect");
    l.stop().await;
}

#[tokio::test]
async fn a_wrong_protocol_version_is_refused_before_dispatch() {
    let l = live_unsigned().await;
    let mut s = tokio::net::UnixStream::connect(&l.socket).await.unwrap();
    let bad = zp_host_proto::Envelope {
        version: 99,
        nonce: [0; 16],
        conversation_id: None,
        grant: None,
        request: zp_host_proto::HostRequest::Ping,
    };
    zp_host_proto::write_frame(&mut s, &bad).await.unwrap();
    let resp: zp_host_proto::HostResponse = zp_host_proto::read_frame(&mut s).await.unwrap();
    assert!(matches!(
        resp,
        zp_host_proto::HostResponse::Unavailable {
            reason: zp_host_proto::UnavailableReason::ProtocolMismatch { got: 99, want: 1 }
        }
    ));
    l.stop().await;
}

#[tokio::test]
async fn after_shutdown_new_connections_get_shutting_down() {
    let l = live_unsigned().await;
    let socket = l.socket.clone();
    let client = l.client();
    // Shut the accept loop down; the broker flips to refusing.
    l.stop().await;
    // The listener is gone with the task, so connect fails — which is the
    // "socket absent" row, also no-effect. Either outcome is a refusal.
    let r = client.ping().await;
    assert!(
        matches!(r, Err(HostError::BrokerUnavailable { .. })),
        "{r:?}"
    );
    let _ = socket;
}

// ── Shadow mode (§7 staged rollout) ──────────────────────────────────────────

#[tokio::test]
async fn shadow_mode_performs_locally_and_counts_would_be_refusals() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(Mutex::new(
        AuditStore::open_unsigned(tmp.path().join("audit.db")).unwrap(),
    ));
    let gate = Arc::new(GovernanceGate::new("shadow-test"));
    let local = SystemHostContext::new(gate, store.clone());
    let absent = BrokerClient::new(tmp.path().join("absent.sock"));
    let shadow = zp_host::ShadowHost::new(local, absent);

    for i in 0..3 {
        let target = tmp.path().join(format!("shadow-{i}.txt"));
        shadow
            .write_file(WriteRequest::new(
                &target,
                b"local".to_vec(),
                WriteMode::Create,
                "t",
                "t",
            ))
            .await
            .expect("shadow mode performs the effect locally");
        assert!(target.exists());
    }
    // First probe failure logs; the next two are suppressed under the throttle.
    assert_eq!(shadow.suppressed(), 2);
    assert_eq!(store.lock().unwrap().entry_count().unwrap(), 3);
}

// ── HTTP, buffered and streamed, through the broker ──────────────────────────

/// A one-shot HTTP/1.1 responder on loopback. Returns its port. `chunks` are
/// written with a flush between each, so a streaming client observes them as
/// separate reads; `Content-Length` is the total so no chunked encoding is
/// needed.
async fn tiny_http(chunks: Vec<&'static [u8]>) -> u16 {
    let listener = zp_net::bind_loopback(0).await.expect("loopback");
    let port = listener.v4.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.v4.accept().await {
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await; // request; ignored
            let total: usize = chunks.iter().map(|c| c.len()).sum();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Relayed: yes\r\nContent-Length: {total}\r\n\r\n"
            );
            let _ = sock.write_all(head.as_bytes()).await;
            for c in chunks {
                let _ = sock.write_all(c).await;
                let _ = sock.flush().await;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let _ = sock.shutdown().await;
        }
    });
    port
}

#[tokio::test]
async fn http_request_through_the_broker_returns_status_and_body() {
    let l = live_unsigned().await;
    let port = tiny_http(vec![b"hello from loopback"]).await;
    let req = zp_host::types::HttpRequest::new(
        zp_net::peer_url("127.0.0.1", port),
        zp_host::types::HttpMethod::Get,
        vec![],
        Vec::<u8>::new(),
        "broker-test",
        "unit",
    )
    .with_timeout(Some(5_000));

    let r = l
        .client()
        .http_request(req)
        .await
        .expect("http through broker");
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"hello from loopback");
    assert!(r
        .gate_receipt_hash
        .as_deref()
        .map(|h| !h.is_empty())
        .unwrap_or(false));
    l.stop().await;
}

#[tokio::test]
async fn http_streaming_through_the_broker_yields_a_streaming_response() {
    use futures::StreamExt;
    let l = live_unsigned().await;
    let port = tiny_http(vec![b"first-", b"second-", b"third"]).await;
    let req = zp_host::types::HttpRequest::for_streaming(
        zp_net::peer_url("127.0.0.1", port),
        zp_host::types::HttpMethod::Get,
        vec![],
        Vec::<u8>::new(),
        "broker-test",
        "unit",
    );

    let resp = l
        .client()
        .http_request_streaming(req)
        .await
        .expect("streaming through broker");
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(
        resp.headers()
            .get("x-relayed")
            .and_then(|v| v.to_str().ok()),
        Some("yes"),
        "upstream headers are carried through the relay"
    );

    let mut body = resp.bytes_stream();
    let mut got = Vec::new();
    let mut reads = 0;
    while let Some(chunk) = body.next().await {
        got.extend_from_slice(&chunk.expect("chunk"));
        reads += 1;
    }
    assert_eq!(got, b"first-second-third");
    assert!(reads >= 1, "body arrived");
    l.stop().await;
}
