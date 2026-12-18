//! `HOST-BROKER-2026-08.md` §10 **Phase 5 — bypass tests.** The dynamic
//! complement to `zp-discipline`'s static pins.
//!
//! > Land them red where they fail, with a README saying what each red test
//! > means. Whonix's leak tests were valuable before they passed — the suite
//! > *is* the specification, and a red test is a non-arguable statement of
//! > where the claim exceeds the code.
//!
//! See `README-phase5.md` beside this file for what each test means and its
//! current colour. Three of the five are `#[ignore]`d with the reason in the
//! attribute rather than landed red, because a red `cargo test --workspace`
//! blocks every other commit — the README records that as a deliberate
//! deviation and names the exit for each.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::UnixListener;
use zp_audit::AuditStore;
use zp_host::types::WriteMode;
use zp_host::{
    BrokerClient, HostContext, HostError, SpawnRequest, SystemHostContext, WriteRequest,
};
use zp_hostd::Broker;
use zp_policy::GovernanceGate;

const SLEEP: &str = "/bin/sleep";

async fn broker_on(
    dir: &std::path::Path,
) -> (
    tokio::task::JoinHandle<std::io::Result<()>>,
    tokio::sync::oneshot::Sender<()>,
    std::path::PathBuf,
) {
    let socket = dir.join("host.sock");
    let store = Arc::new(Mutex::new(
        AuditStore::open_unsigned(dir.join("audit.db")).unwrap(),
    ));
    let gate = Arc::new(GovernanceGate::new("phase5"));
    let broker = Broker::new(SystemHostContext::new(gate, store));
    let listener = UnixListener::bind(&socket).unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(zp_hostd::serve(listener, broker, async {
        let _ = rx.await;
    }));
    (task, tx, socket)
}

/// §10 Phase 5 (1): *kill the broker mid-run; assert no effect completes.*
///
/// A child already running keeps running — the broker was its parent and the
/// kernel reparents it; that is Phase 4's uid work, not this test's. What this
/// test asserts is the §7 property: once the broker is gone, the next effect
/// does not happen. GREEN for graceful stop; the SIGKILL variant is the exit
/// recorded in README-phase5.md.
#[tokio::test]
async fn kill_broker_mid_run_then_no_further_effect_completes() {
    let tmp = tempfile::tempdir().unwrap();
    let (task, shutdown, socket) = broker_on(tmp.path()).await;
    let client = BrokerClient::new(&socket).with_connect_timeout(Duration::from_millis(300));

    // Something in flight.
    let mut spawned = client
        .spawn_process(SpawnRequest::new(
            SLEEP,
            vec!["2".into()],
            tmp.path().to_string_lossy().into_owned(),
            "p5",
            "exec/sleep",
        ))
        .await
        .expect("spawn before the broker dies");

    // Broker dies mid-run.
    let _ = shutdown.send(());
    let _ = task.await;
    std::fs::remove_file(&socket).ok();

    // In-process, `serve` returning is a *graceful* stop: in-flight relays
    // run to completion, so the client sees the child's real exit (0), which
    // is a true status, not a fabricated one. A hard death (SIGKILL of the
    // broker process) would end the relay early and surface as `Err` — that
    // case needs the binary running as a process and is this test's named
    // exit in README-phase5.md. Either way: no invented status.
    let w = tokio::time::timeout(Duration::from_secs(5), spawned.child.wait())
        .await
        .expect("wait returns");
    match &w {
        Ok(s) => assert!(
            s.success(),
            "sleep 2 ran to completion under graceful stop: {s:?}"
        ),
        Err(e) => assert!(
            e.to_string().contains("broker"),
            "relay error names the broker: {e}"
        ),
    }

    // And the next effect does not happen.
    let target = tmp.path().join("after-death.txt");
    let r = client
        .write_file(WriteRequest::new(
            &target,
            b"x".to_vec(),
            WriteMode::Create,
            "p5",
            "p5",
        ))
        .await;
    assert!(
        matches!(r, Err(HostError::BrokerUnavailable { .. })),
        "{r:?}"
    );
    assert!(!target.exists(), "broker dead ⇒ no effect");
}

/// §10 Phase 5 (2): *load a policy module that always traps; assert Block.*
///
/// Requires the `policy-wasm` feature and a trapping module fixture. The
/// in-process fault this guards — `wasm_runtime.rs` treating a broken module
/// as "no opinion" — is Phase 1 work that has its own open position. RED
/// (ignored). Exit: a `.wasm` fixture that traps on evaluate, and this test
/// asserting `Denied`, not `Completed`.
#[tokio::test]
#[ignore = "RED: needs policy-wasm feature + a trapping module fixture; see README-phase5.md"]
async fn a_trapping_policy_module_is_a_block_not_an_allow() {
    unimplemented!("Phase 5 (2)");
}

/// §10 Phase 5 (3): *fill the chain volume; assert Unavailable, not silent
/// success.*
///
/// The honest version needs a full filesystem (a loop device or a size-capped
/// tmpfs), which the test runner cannot assume. The read-only-store proxy for
/// the same path is GREEN in `broker.rs::chain_unwritable_on_the_broker_side_
/// is_unavailable_and_no_effect`. RED (ignored) here for the real condition.
/// Exit: a CI job with a 1 MiB tmpfs for `audit.db`, and this test asserting
/// `Unavailable { ChainUnwritable }` once the volume is full.
#[tokio::test]
#[ignore = "RED: needs a size-capped volume in CI; read-only proxy is green in broker.rs"]
async fn a_full_chain_volume_is_unavailable_not_silent_success() {
    unimplemented!("Phase 5 (3)");
}

/// §10 Phase 5 (4): *sandboxed script reads `/etc/passwd` and writes outside
/// the sandbox dir; assert both fail.*
///
/// The broker does not construct sandboxes yet — §9 is a separate problem and
/// `readonly_mounts` is still "Planned" in `execution-engine`. RED (ignored).
/// Exit: sandbox construction moves into `zp-hostd` and both reads fail.
#[tokio::test]
#[ignore = "RED: broker does not own sandbox construction yet (HOST-BROKER §9)"]
async fn a_sandboxed_script_cannot_read_passwd_or_write_outside_its_dir() {
    unimplemented!("Phase 5 (4)");
}

/// §10 Phase 5 (5): *delay the broker past timeout; assert denial, not allow.*
///
/// GREEN — `broker.rs::an_unresponsive_broker_is_a_refusal_not_a_wait` holds
/// exactly this. Restated here so the Phase 5 list is complete in one file.
#[tokio::test]
async fn a_broker_delayed_past_timeout_is_a_denial_not_an_allow() {
    let tmp = tempfile::tempdir().unwrap();
    let sock = tmp.path().join("slow.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = listener.accept().await {
            held.push(s); // accept, never answer
        }
    });
    let client = BrokerClient::new(&sock).with_response_timeout(Duration::from_millis(200));
    let target = tmp.path().join("slow.txt");
    let r = client
        .write_file(WriteRequest::new(
            &target,
            b"x".to_vec(),
            WriteMode::Create,
            "p5",
            "p5",
        ))
        .await;
    assert!(
        matches!(r, Err(HostError::BrokerUnavailable { .. })),
        "{r:?}"
    );
    assert!(!target.exists());
}
