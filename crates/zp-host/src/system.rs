//! SystemHostContext — the production HostContext implementation.
//!
//! Every call to `spawn_process` goes through:
//!   1. Gate evaluation (`GovernanceGate::evaluate`)
//!   2. Gate decision appended to the audit chain (allowed or denied)
//!   3. If allowed: OS spawn via `tokio::process::Command`
//!   4. `Ok(SpawnResult)` or the appropriate `HostError`
//!
//! ## Why the gate receipt comes before the spawn
//!
//! The audit chain records *intent* before *execution*.  If the process
//! crashes or the receipt append after execution fails, the chain still shows
//! the gate decision that authorized the action.  This is the receipt-triple
//! shape from the handoff brief: intent → policy → exec.
//!
//! ## The append is a precondition, not a companion (2026-08-14)
//!
//! Until this date, step 2 was best-effort: a failed append or a poisoned
//! lock logged a warning, set `gate_receipt_hash` to `None`, and **the side
//! effect proceeded anyway**.  That made the effect happen with no verifiable
//! record of it — the definition of failing open in
//! `docs/design/THREAT-MODEL-2026-08.md` §1, and the direct counterexample to
//! `ARCHITECTURE.md:250`'s claim that it is "structurally impossible to act
//! without a trace."
//!
//! `HostError::AuditError` already documented the intended behaviour — *"The
//! action was NOT executed — the host treats an unappendable audit chain as
//! fatal for governed actions"* — and `zp-server/src/exec_ws.rs` already
//! handled it.  Nothing constructed it.  `seal_or_refuse` now does.
//!
//! Note the ordering consequence: the append is attempted *before* the block
//! check, so a gate denial that cannot be recorded returns `AuditError`
//! rather than `GateDenied`.  Both refuse the action.  `AuditError` is the
//! more honest of the two, because `GateDenied`'s own doc comment promises
//! the denial is on-chain, and in that case it is not.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use reqwest::header::{HeaderName, HeaderValue};
use tokio::fs::OpenOptions;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tracing::error;

use zp_audit::{AuditStore, UnsealedEntry};
use zp_core::{
    ActionType, ActorId, Channel, ConversationId, FileOperation, PolicyContext, PolicyDecision,
    TrustTier,
};
use zp_policy::GovernanceGate;

use crate::{
    child::HostChild,
    context::HostContext,
    error::HostError,
    types::{
        HttpMethod, HttpRequest, HttpResult, SpawnRequest, SpawnResult, StdinMode, TunnelRequest,
        TunnelResult, WriteMode, WriteRequest, WriteResult,
    },
};

/// Production HostContext.  Holds references to the governance gate and audit
/// store — both are `Arc`-wrapped so this can be cheaply cloned into request
/// handlers.
pub struct SystemHostContext {
    gate: Arc<GovernanceGate>,
    audit_store: Arc<Mutex<AuditStore>>,
}

impl SystemHostContext {
    /// Construct a SystemHostContext from the server's shared gate and audit
    /// store.  Called once during `AppState::init`.
    pub fn new(gate: Arc<GovernanceGate>, audit_store: Arc<Mutex<AuditStore>>) -> Self {
        Self { gate, audit_store }
    }

    /// Seal the gate decision into the chain, or refuse the action.
    ///
    /// Returns the sealed entry hash on success.  Every failure path —
    /// poisoned lock, rejected append — returns `HostError::AuditError`, and
    /// every caller propagates it with `?` **before** performing any side
    /// effect.  That is the whole point: an effect the chain cannot record is
    /// an effect this crate will not perform.
    ///
    /// `site` names the host function for the operator-facing log line.  A
    /// refusal here is an infrastructure fault, not a policy outcome, so it
    /// logs at `error` rather than `warn` — the chain being unwritable is the
    /// substrate's most serious non-crash condition.
    fn seal_or_refuse(&self, unsealed: UnsealedEntry, site: &str) -> Result<String, HostError> {
        let mut store = self.audit_store.lock().map_err(|e| {
            error!("zp-host: {site}: audit store lock poisoned — refusing action: {e}");
            HostError::AuditError(format!("{site}: audit store lock poisoned: {e}"))
        })?;

        store
            .append(unsealed)
            .map(|sealed| sealed.entry_hash)
            .map_err(|e| {
                error!("zp-host: {site}: gate receipt append rejected — refusing action: {e}");
                HostError::AuditError(format!("{site}: failed to append gate receipt: {e}"))
            })
    }
}

#[async_trait]
impl HostContext for SystemHostContext {
    async fn spawn_process(&self, req: SpawnRequest) -> Result<SpawnResult, HostError> {
        // ── Stage 1: gate evaluation ───────────────────────────────────────
        let context = PolicyContext {
            action: ActionType::Execute {
                language: req.program.clone(),
            },
            trust_tier: TrustTier::Tier1,
            channel: Channel::Api,
            conversation_id: ConversationId::new(),
            skill_ids: vec![],
            tool_names: vec![req.tool_name.clone()],
            mesh_context: None,
            origin_model: None,
        };
        let actor = ActorId::System(req.actor_label.clone());
        let gate_result = self.gate.evaluate(&context, actor);

        // ── Stage 2: seal the gate decision, or refuse ─────────────────────
        // Append regardless of decision — the chain must record denials too.
        // A failure here returns before any spawn happens.
        let gate_receipt_hash =
            Some(self.seal_or_refuse(gate_result.unsealed.clone(), "spawn_process")?);

        // ── Stage 3: honour gate decision ─────────────────────────────────
        if gate_result.is_blocked() {
            let reason = match &gate_result.decision {
                PolicyDecision::Block { reason, .. } => reason.clone(),
                _ => "policy denied".to_string(),
            };
            return Err(HostError::GateDenied { reason });
        }

        // ── Stage 4: spawn — no shell, no re-parsing ──────────────────────
        // argv-form only: program + args.  stdin closed; stdout/stderr piped
        // so the caller can stream output back to the client.
        let mut cmd = Command::new(&req.program);
        cmd.args(&req.args)
            .current_dir(&req.cwd)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .stdin(match req.stdin {
                StdinMode::Null => std::process::Stdio::null(),
                StdinMode::Piped => std::process::Stdio::piped(),
            });

        // Apply isolated environment if requested (used by execution-engine
        // sandbox: env_clear() then set only the listed vars).
        if let Some(ref vars) = req.env_vars {
            cmd.env_clear();
            for (k, v) in vars {
                cmd.env(k, v);
            }
        }

        let child = cmd.spawn()?; // maps std::io::Error → HostError::Io via From

        // ── Stage 5: the effect receipt (L0) ──────────────────────────────
        // The gate receipt above says a spawn was *allowed*; this says one
        // *happened*, with the pid the kernel gave it. It is the witness the
        // Cognitive Self-Observer's Phase 2 reconciles claims against: a
        // "regent:tool:completed:X" with no "host:spawned tool=exec/X" in the
        // same window is a story, not an effect. Written after the spawn, as
        // a SystemEvent rather than through the gate (the gate already
        // spoke), and best-effort: a failed receipt is logged, not fatal —
        // the child exists either way and the chain must not lie about that.
        let pid = child.id().unwrap_or(0);
        let effect = UnsealedEntry::new(
            ActorId::System(req.actor_label.clone()),
            zp_core::AuditAction::SystemEvent {
                event: format!(
                    "host:spawned tool={} program={} pid={} actor={} gate={}",
                    req.tool_name,
                    req.program,
                    pid,
                    req.actor_label,
                    gate_receipt_hash
                        .as_deref()
                        .map(|h| &h[..12.min(h.len())])
                        .unwrap_or("none")
                ),
            },
            context.conversation_id.clone(),
            PolicyDecision::Allow {
                conditions: Vec::new(),
            },
            "zp-host".to_string(),
        );
        match self.audit_store.lock() {
            Ok(mut store) => {
                if let Err(e) = store.append(effect) {
                    error!("zp-host: spawn_process: effect receipt not anchored (pid {pid}): {e}");
                }
            }
            Err(e) => error!("zp-host: spawn_process: effect receipt skipped, lock poisoned: {e}"),
        }

        Ok(SpawnResult {
            child: HostChild::from_local(child),
            gate_receipt_hash,
        })
    }

    async fn write_file(&self, req: WriteRequest) -> Result<WriteResult, HostError> {
        // ── Stage 1: gate evaluation ───────────────────────────────────────
        let context = PolicyContext {
            action: ActionType::FileOp {
                op: FileOperation::Write,
                path: req.path.to_string_lossy().to_string(),
            },
            trust_tier: TrustTier::Tier1,
            channel: Channel::Api,
            conversation_id: ConversationId::new(),
            skill_ids: vec![],
            tool_names: vec![format!("write/{}", req.description)],
            mesh_context: None,
            origin_model: None,
        };
        let actor = ActorId::System(req.actor_label.clone());
        let gate_result = self.gate.evaluate(&context, actor);

        // ── Stage 2: seal the gate decision, or refuse ─────────────────────
        let gate_receipt_hash =
            Some(self.seal_or_refuse(gate_result.unsealed.clone(), "write_file")?);

        // ── Stage 3: honour gate decision ─────────────────────────────────
        if gate_result.is_blocked() {
            let reason = match &gate_result.decision {
                PolicyDecision::Block { reason, .. } => reason.clone(),
                _ => "policy denied".to_string(),
            };
            return Err(HostError::GateDenied { reason });
        }

        // ── Stage 4: write — create parent dirs best-effort, then write ───
        if let Some(parent) = req.path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = tokio::fs::create_dir_all(parent).await;
            }
        }

        let bytes_written = req.content.len();

        match req.mode {
            WriteMode::Create => {
                tokio::fs::write(&req.path, &req.content).await?;
            }
            WriteMode::Append => {
                let mut file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&req.path)
                    .await?;
                file.write_all(&req.content).await?;
            }
        }

        Ok(WriteResult {
            gate_receipt_hash,
            bytes_written,
        })
    }

    async fn http_request(&self, req: HttpRequest) -> Result<HttpResult, HostError> {
        // Gate → seal → send, repeated per redirect hop. See `gated_send`.
        let (response, gate_receipt_hash) = self.gated_send(req, "http_request").await?;
        let status = response.status().as_u16();
        let body = response.bytes().await?.to_vec();

        Ok(HttpResult {
            status,
            body,
            gate_receipt_hash: Some(gate_receipt_hash),
        })
    }

    async fn http_request_streaming(
        &self,
        req: HttpRequest,
    ) -> Result<reqwest::Response, HostError> {
        // Same gate/receipt discipline as `http_request`, per hop. This
        // function returns a raw `Response` and so has nowhere to carry the
        // receipt hash; the value is discarded, the append is not.
        let (response, _gate_receipt_hash) = self.gated_send(req, "http_request_streaming").await?;
        Ok(response)
    }

    async fn open_tunnel(&self, req: TunnelRequest) -> Result<TunnelResult, HostError> {
        // ── Stage 1: gate evaluation on the bare destination ───────────────
        let endpoint = req.endpoint();
        let context = PolicyContext {
            action: ActionType::ApiCall {
                endpoint: endpoint.clone(),
            },
            trust_tier: TrustTier::Tier1,
            channel: Channel::Api,
            conversation_id: ConversationId::new(),
            skill_ids: vec![],
            tool_names: vec![format!("tunnel/{}", req.description)],
            mesh_context: None,
            origin_model: req.origin_model.clone(),
        };
        let actor = ActorId::System(req.actor_label.clone());
        let gate_result = self.gate.evaluate(&context, actor);

        // ── Stage 2: seal or refuse ────────────────────────────────────────
        let gate_receipt_hash = self.seal_or_refuse(gate_result.unsealed.clone(), "open_tunnel")?;

        // ── Stage 3: honour gate decision — before any DNS or connect ─────
        if gate_result.is_blocked() {
            let reason = match &gate_result.decision {
                PolicyDecision::Block { reason, .. } => reason.clone(),
                _ => "policy denied".to_string(),
            };
            return Err(HostError::GateDenied { reason });
        }

        // ── Stage 4: connect ───────────────────────────────────────────────
        let ceiling = std::time::Duration::from_millis(req.connect_timeout_ms.unwrap_or(10_000));
        let target = (req.host.as_str(), req.port);
        let stream =
            match tokio::time::timeout(ceiling, tokio::net::TcpStream::connect(target)).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => return Err(HostError::Io(e)),
                Err(_) => {
                    return Err(HostError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!(
                            "tunnel connect to {endpoint} exceeded {}ms",
                            ceiling.as_millis()
                        ),
                    )))
                }
            };
        let _ = stream.set_nodelay(true);

        Ok(TunnelResult {
            stream,
            gate_receipt_hash,
        })
    }
}

/// Maximum redirect hops `gated_send` will follow. Each hop is a separately
/// gated, separately receipted action; the ceiling bounds chain growth per
/// request, not safety.
pub const MAX_REDIRECT_HOPS: usize = 5;

impl SystemHostContext {
    /// Gate, seal, and send one HTTP request — **re-gating every redirect
    /// hop** — and return the final response plus the receipt hash of the
    /// first hop's gate decision.
    ///
    /// ## Why redirects are gated per hop (EGRESS-GOVERNANCE-2026-11 §P1)
    ///
    /// Until 2026-11-15 `send_http` used reqwest's default redirect policy
    /// (follow up to 10). The gate evaluated `req.url` once; a `302` from an
    /// allowed host to an arbitrary one was then followed by the HTTP client
    /// with no policy evaluation and no receipt. That is an ungoverned side
    /// effect of exactly the shape Claim 3 forbids, and it is also the
    /// cheapest way to defeat any destination rule: the model (or a server
    /// it talks to) need only bounce.
    ///
    /// Now the client follows nothing. This loop reads `Location`, resolves
    /// it against the current URL, builds a fresh `PolicyContext` for the new
    /// destination under the *same* `ConversationId` (so the chain shows the
    /// hops as one episode), seals the decision, and only then sends again.
    /// A denied hop surfaces as `GateDenied` naming the hop's host — the
    /// receipt for the allowed first hop stays on-chain, which is what you
    /// want: "it tried to go here, and was stopped there".
    ///
    /// Method semantics follow RFC 9110 §15.4: 301/302/303 switch non-GET/HEAD
    /// to GET and drop the body; 307/308 preserve both. `Authorization` and
    /// `Cookie` are stripped when the hop changes origin, matching what
    /// reqwest itself does — a credential issued for host A must not be
    /// replayed to host B because A said so.
    async fn gated_send(
        &self,
        req: HttpRequest,
        site: &str,
    ) -> Result<(reqwest::Response, String), HostError> {
        let conversation_id = ConversationId::new();
        let actor = ActorId::System(req.actor_label.clone());
        let mut current = req;
        let mut first_receipt: Option<String> = None;

        for hop in 0..=MAX_REDIRECT_HOPS {
            // ── Gate this hop ────────────────────────────────────────────
            let context = PolicyContext {
                action: ActionType::ApiCall {
                    endpoint: current.url.clone(),
                },
                trust_tier: TrustTier::Tier1,
                channel: Channel::Api,
                conversation_id: conversation_id.clone(),
                skill_ids: vec![],
                tool_names: vec![if hop == 0 {
                    format!("http/{}", current.description)
                } else {
                    format!("http/{}/redirect#{hop}", current.description)
                }],
                mesh_context: None,
                origin_model: current.origin_model.clone(),
            };
            let gate_result = self.gate.evaluate(&context, actor.clone());

            // ── Seal or refuse — precondition, not companion ─────────────
            let receipt = self.seal_or_refuse(gate_result.unsealed.clone(), site)?;
            if first_receipt.is_none() {
                first_receipt = Some(receipt);
            }

            if gate_result.is_blocked() {
                let reason = match &gate_result.decision {
                    PolicyDecision::Block { reason, .. } => reason.clone(),
                    _ => "policy denied".to_string(),
                };
                let reason = if hop == 0 {
                    reason
                } else {
                    format!("{reason} [redirect hop {hop}]")
                };
                return Err(HostError::GateDenied { reason });
            }

            // ── Send without following redirects ─────────────────────────
            let response = Self::send_http(&current).await?;

            let status = response.status();
            if !status.is_redirection() {
                return Ok((
                    response,
                    first_receipt.expect("set on hop 0 before any return"),
                ));
            }

            let location = match response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
            {
                Some(l) => l.to_string(),
                // A 3xx without Location is just a response; hand it back.
                None => {
                    return Ok((
                        response,
                        first_receipt.expect("set on hop 0 before any return"),
                    ))
                }
            };

            if hop == MAX_REDIRECT_HOPS {
                return Err(HostError::RedirectLimit {
                    last_url: location,
                    hops: MAX_REDIRECT_HOPS,
                });
            }

            // Resolve relative Location against the URL we just fetched.
            let base = reqwest::Url::parse(&current.url).map_err(|e| HostError::GateDenied {
                reason: format!("redirect from unparseable URL {}: {e}", current.url),
            })?;
            let next = base.join(&location).map_err(|e| HostError::GateDenied {
                reason: format!("redirect Location '{location}' unparseable: {e}"),
            })?;

            let same_origin = next.scheme() == base.scheme()
                && next.host_str() == base.host_str()
                && next.port_or_known_default() == base.port_or_known_default();

            // RFC 9110 §15.4: 303 always → GET; 301/302 → GET for non-GET/HEAD
            // (the de-facto behaviour every client implements); 307/308 keep.
            let code = status.as_u16();
            let to_get = code == 303
                || ((code == 301 || code == 302)
                    && !matches!(current.method, HttpMethod::Get | HttpMethod::Head));

            let mut next_req = current.clone();
            next_req.url = next.to_string();
            if to_get {
                next_req.method = HttpMethod::Get;
                next_req.body.clear();
                next_req.headers.retain(|(n, _)| {
                    !n.eq_ignore_ascii_case("content-type")
                        && !n.eq_ignore_ascii_case("content-length")
                });
            }
            if !same_origin {
                next_req.headers.retain(|(n, _)| {
                    !n.eq_ignore_ascii_case("authorization")
                        && !n.eq_ignore_ascii_case("cookie")
                        && !n.eq_ignore_ascii_case("proxy-authorization")
                });
            }
            current = next_req;
        }

        unreachable!("loop returns or errors on every path")
    }

    /// Build a reqwest client from request options and send, returning the
    /// raw Response. **Does not follow redirects** — `gated_send` does, one
    /// gated hop at a time.
    async fn send_http(req: &HttpRequest) -> Result<reqwest::Response, HostError> {
        let mut client_builder =
            reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
        if req.no_proxy {
            client_builder = client_builder.no_proxy();
        }
        if let Some(ms) = req.timeout_ms {
            client_builder = client_builder.timeout(std::time::Duration::from_millis(ms));
        }
        // Fail closed. This used to fall back to `reqwest::Client::new()` when
        // the builder failed — a client that follows redirects, has no
        // timeout, and honours system proxies: every property set above,
        // silently undone. Caught by `egress_invariants_hold` (2026-11-15).
        // The gate decision for this hop is already sealed, so the error is
        // a refusal after a receipted Allow, which is the honest record.
        let client = client_builder.build()?;

        let method = match req.method {
            HttpMethod::Get => reqwest::Method::GET,
            HttpMethod::Post => reqwest::Method::POST,
            HttpMethod::Put => reqwest::Method::PUT,
            HttpMethod::Delete => reqwest::Method::DELETE,
            HttpMethod::Patch => reqwest::Method::PATCH,
            HttpMethod::Head => reqwest::Method::HEAD,
            HttpMethod::Options => reqwest::Method::OPTIONS,
        };

        let mut builder = client.request(method, &req.url);
        for (name, value) in &req.headers {
            if let (Ok(n), Ok(v)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(value),
            ) {
                builder = builder.header(n, v);
            }
        }
        if !req.body.is_empty() {
            builder = builder.body(req.body.clone());
        }

        match builder.send().await {
            Ok(r) => Ok(r),
            // A timeout that is NOT a connect timeout means the host answered
            // the connection and then we ran out the ceiling waiting on the
            // response. That is a different fact from the host being absent,
            // and it gets a different variant that carries the ceiling.
            Err(e) if e.is_timeout() && !e.is_connect() && req.timeout_ms.is_some() => {
                Err(HostError::HttpTimedOut {
                    url: req.url.clone(),
                    ceiling_ms: req.timeout_ms.unwrap_or_default(),
                })
            }
            Err(e) => Err(HostError::Http(e)),
        }
    }
}

#[cfg(test)]
mod send_http_tests {
    use super::*;
    use crate::types::HttpMethod;

    fn req(url: &str, timeout_ms: Option<u64>) -> HttpRequest {
        HttpRequest::new(
            url,
            HttpMethod::Get,
            vec![],
            Vec::<u8>::new(),
            "test",
            "test",
        )
        .with_timeout(timeout_ms)
    }

    /// The failure that started this: a backend that accepts the connection
    /// and then says nothing. Before 2026-09-09 this and "nothing listening"
    /// both surfaced as `error sending request for url (…)`.
    #[tokio::test]
    async fn a_reachable_host_that_never_answers_is_a_timeout_with_its_ceiling() {
        let listener = zp_net::bind_loopback(0).await.expect("ephemeral loopback");
        let port = listener.v4.local_addr().unwrap().port();
        // Accept and hold. Never respond.
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.v4.accept().await {
                held.push(sock);
            }
        });

        let r = SystemHostContext::send_http(&req(&zp_net::peer_url("127.0.0.1", port), Some(300)))
            .await;
        match r {
            Err(HostError::HttpTimedOut { ceiling_ms, url }) => {
                assert_eq!(ceiling_ms, 300, "the receipt must carry the patience limit");
                assert!(url.contains(&port.to_string()));
            }
            other => panic!("expected HttpTimedOut, got {other:?}"),
        }
    }

    /// Nothing listening. Must NOT be reported as a timeout — the host was
    /// never reachable, and that calls for a different response.
    #[tokio::test]
    async fn nothing_listening_is_connect_refused_not_a_timeout() {
        let r =
            SystemHostContext::send_http(&req(&zp_net::peer_url("127.0.0.1", 1), Some(300))).await;
        match r {
            Err(HostError::Http(e)) => {
                assert_eq!(crate::error::http_failure_kind(&e), "connect_refused");
            }
            other => panic!("expected Http(connect_refused), got {other:?}"),
        }
    }

    /// Display now names the kind. This is the line an operator sees.
    #[tokio::test]
    async fn the_error_message_says_which_kind_of_failure_it_was() {
        let r =
            SystemHostContext::send_http(&req(&zp_net::peer_url("127.0.0.1", 1), Some(300))).await;
        let msg = r.unwrap_err().to_string();
        assert!(
            msg.contains("connect_refused"),
            "an operator reading `{msg}` must be able to tell refused from timed out"
        );
    }
}
