//! Choosing the `HostContext` implementation at startup — the §7 staged
//! rollout, made into one constructor.
//!
//! `HOST-BROKER-2026-08.md` §7: *"`ZP_BROKER_REQUIRED=0` should ship first,
//! log every request that would have been refused, and flip to `1` only once
//! the logs are quiet. Fail-closed you can't turn on is worse than fail-closed
//! you shipped gradually."*
//!
//! | `ZP_BROKER_REQUIRED` | implementation | effects performed by |
//! |---|---|---|
//! | `1` / `true` | [`BrokerClient`] | the broker, or nobody |
//! | anything else (default) | [`ShadowHost`] | this process, as today — while every call also pings the broker and logs, throttled, when it would have been refused |
//!
//! Dependent crates replace `Arc::new(SystemHostContext::new(gate, store))`
//! with [`build_host`]`(gate, store)` and change nothing else. That is the
//! whole Phase 2 migration on the caller side.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tracing::{info, warn};
use zp_audit::AuditStore;
use zp_policy::GovernanceGate;

use crate::{
    client::BrokerClient,
    context::HostContext,
    error::HostError,
    system::SystemHostContext,
    types::{
        HttpRequest, HttpResult, SpawnRequest, SpawnResult, TunnelRequest, TunnelResult,
        WriteRequest, WriteResult,
    },
};

pub const REQUIRED_ENV: &str = "ZP_BROKER_REQUIRED";

/// Which mode the environment asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrokerMode {
    /// Effects go to the broker or do not happen.
    Required,
    /// Effects happen locally; the broker is probed and its absence logged.
    Shadow,
}

impl BrokerMode {
    pub fn from_env() -> Self {
        match std::env::var(REQUIRED_ENV) {
            Ok(v) if v == "1" || v.eq_ignore_ascii_case("true") => BrokerMode::Required,
            _ => BrokerMode::Shadow,
        }
    }
}

/// Build the process's `HostContext` according to `ZP_BROKER_REQUIRED`.
///
/// In `Required` mode the gate and store are **dropped** — this process holds
/// no chain write handle through the host boundary. In `Shadow` mode they
/// back the local implementation exactly as before.
pub fn build_host(
    gate: Arc<GovernanceGate>,
    audit_store: Arc<Mutex<AuditStore>>,
) -> Arc<dyn HostContext> {
    build_host_with_mode(BrokerMode::from_env(), gate, audit_store)
}

pub fn build_host_with_mode(
    mode: BrokerMode,
    gate: Arc<GovernanceGate>,
    audit_store: Arc<Mutex<AuditStore>>,
) -> Arc<dyn HostContext> {
    let client = match BrokerClient::from_env() {
        Ok(c) => c,
        Err(e) => {
            // No resolvable socket path. In Required mode every call will
            // refuse; in Shadow mode we still need a client to probe with, so
            // point it at a path that cannot exist and let the probe fail
            // loudly rather than silently skipping the probe.
            warn!("zp-host: {e}; broker probes will report unavailable");
            BrokerClient::new("/nonexistent/zp-host.sock")
        }
    };
    match mode {
        BrokerMode::Required => {
            info!(
                socket = %client.socket_path().display(),
                "zp-host: {REQUIRED_ENV}=1 — host effects go through the broker or do not happen"
            );
            drop(gate);
            drop(audit_store);
            Arc::new(client)
        }
        BrokerMode::Shadow => {
            info!(
                socket = %client.socket_path().display(),
                "zp-host: {REQUIRED_ENV} unset — effects performed in-process; broker probed and logged (shadow mode)"
            );
            Arc::new(ShadowHost::new(
                SystemHostContext::new(gate, audit_store),
                client,
            ))
        }
    }
}

/// Shadow mode: the local implementation performs every effect, and every
/// call also probes the broker. When the probe fails, the request is logged
/// as one that `ZP_BROKER_REQUIRED=1` would have refused — throttled so a
/// down broker produces one line a minute, not one per effect.
pub struct ShadowHost {
    local: SystemHostContext,
    client: BrokerClient,
    suppressed: AtomicU64,
    last_logged: Mutex<Option<Instant>>,
    throttle: Duration,
}

impl ShadowHost {
    pub fn new(local: SystemHostContext, client: BrokerClient) -> Self {
        Self {
            local,
            client: client
                .with_connect_timeout(Duration::from_millis(500))
                .with_response_timeout(Duration::from_millis(1500)),
            suppressed: AtomicU64::new(0),
            last_logged: Mutex::new(None),
            throttle: Duration::from_secs(60),
        }
    }

    /// Count of would-be refusals not individually logged since the last
    /// logged one. Exposed for tests.
    pub fn suppressed(&self) -> u64 {
        self.suppressed.load(Ordering::Relaxed)
    }

    async fn probe(&self, verb: &str) {
        if let Err(e) = self.client.ping().await {
            let now = Instant::now();
            let should_log = {
                let mut last = self.last_logged.lock().unwrap_or_else(|p| p.into_inner());
                match *last {
                    Some(t) if now.duration_since(t) < self.throttle => false,
                    _ => {
                        *last = Some(now);
                        true
                    }
                }
            };
            if should_log {
                let n = self.suppressed.swap(0, Ordering::Relaxed);
                warn!(
                    verb,
                    suppressed = n,
                    "zp-host shadow: effect performed locally; {REQUIRED_ENV}=1 would have REFUSED it — {e}"
                );
            } else {
                self.suppressed.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

#[async_trait]
impl HostContext for ShadowHost {
    async fn spawn_process(&self, req: SpawnRequest) -> Result<SpawnResult, HostError> {
        let (r, _) = tokio::join!(self.local.spawn_process(req), self.probe("spawn_process"));
        r
    }
    async fn write_file(&self, req: WriteRequest) -> Result<WriteResult, HostError> {
        let (r, _) = tokio::join!(self.local.write_file(req), self.probe("write_file"));
        r
    }
    async fn http_request(&self, req: HttpRequest) -> Result<HttpResult, HostError> {
        let (r, _) = tokio::join!(self.local.http_request(req), self.probe("http_request"));
        r
    }
    async fn http_request_streaming(
        &self,
        req: HttpRequest,
    ) -> Result<reqwest::Response, HostError> {
        let (r, _) = tokio::join!(
            self.local.http_request_streaming(req),
            self.probe("http_request_streaming")
        );
        r
    }
    async fn open_tunnel(&self, req: TunnelRequest) -> Result<TunnelResult, HostError> {
        // No broker probe: the protocol has no tunnel verb yet, so there is
        // nothing to shadow. Local performs, as for every other verb.
        self.local.open_tunnel(req).await
    }
}
