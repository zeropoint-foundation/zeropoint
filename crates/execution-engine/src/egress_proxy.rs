//! Egress proxy — the one door out of a network-enabled sandbox.
//!
//! # Why (EGRESS-GOVERNANCE-2026-11 §5)
//!
//! `SandboxCapability::NetConnect(host)` was a policy input the OS never saw.
//! A sandbox either had no network (`unshare --net`, seatbelt `deny default`)
//! or, with `use_os_isolation = false`, the whole host network. There was no
//! way to say "this execution may reach `api.github.com` and nothing else",
//! and so no way for the gate's egress decision to bind a child process.
//!
//! This module gives every network-enabled execution exactly one route out: a
//! loopback HTTP proxy owned by the engine for the lifetime of that execution.
//! The sandbox is told about it through `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`
//! (both cases, because curl ignores upper-case `HTTP_PROXY` by design) and,
//! where the OS wrapper is active, is permitted to connect *only* to the
//! proxy's port. Everything the child sends through it is decided and
//! receipted by the host boundary:
//!
//! * `CONNECT host:port` → [`HostContext::open_tunnel`]: gate on the bare
//!   destination, seal, connect, then splice bytes both ways. TLS stays
//!   end-to-end; the decision is on host:port, not content.
//! * Absolute-form `METHOD http://host/path` → [`HostContext::http_request_streaming`]:
//!   gated per redirect hop exactly like every other host HTTP call.
//!
//! Before either host verb is called, the destination is checked against the
//! execution's `NetConnect` grants (Claim 4 narrowing: the grant can only
//! narrow what the operator's `EgressPolicy` already permits). A grant miss is
//! answered `403` and logged; a policy denial from the gate is answered `403`
//! **and** is on the chain, because the gate sealed it before refusing.
//!
//! # What this is not
//!
//! * Not a general proxy. HTTP/1.x only, one request per connection for the
//!   absolute-form path, no caching, no auth, no FTP/SOCKS. Anything else is
//!   `400`/`405` and, by construction, unreachable.
//! * Not DNS. The child cannot resolve names; the host does, inside
//!   `open_tunnel`. That closes the DNS exfiltration channel and breaks
//!   UDP-based tools, both deliberately.
//! * Not the broker relay. Behind `BrokerClient`, `open_tunnel` answers
//!   `BrokerUnavailable` (no verb on the wire yet); the proxy turns that into
//!   `503` and nothing connects.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::watch;
use zp_host::{HostContext, HostError, HttpMethod, HttpRequest, TunnelRequest};
use zp_policy::{Destination, HostPattern};

use crate::sandbox::{SandboxCapability, SandboxConfig};

/// Upper bound on request head size (request line + headers) the proxy will
/// read before answering `431`. Generous for real clients, small enough that
/// a misbehaving child cannot make the engine buffer unbounded input.
const MAX_HEAD_BYTES: usize = 64 * 1024;

/// Counters exposed for tests and diagnostics.
#[derive(Debug, Default)]
pub struct EgressStats {
    pub tunnels_opened: AtomicU64,
    pub http_relayed: AtomicU64,
    pub denied_by_grant: AtomicU64,
    pub denied_by_gate: AtomicU64,
    pub rejected_malformed: AtomicU64,
}

/// A running proxy bound to one execution.
pub struct EgressProxy {
    addr: SocketAddr,
    stats: Arc<EgressStats>,
    shutdown: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

/// How the proxy decides whether a destination is within this execution's
/// `NetConnect` grants.
#[derive(Debug, Clone)]
pub struct GrantSet {
    patterns: Vec<HostPattern>,
}

impl GrantSet {
    /// Build from a sandbox config's `NetConnect` capabilities. Patterns that
    /// fail to parse are dropped with a warning — a malformed grant must
    /// narrow, never widen.
    pub fn from_config(config: &SandboxConfig) -> Self {
        let mut patterns = Vec::new();
        for cap in &config.capabilities {
            if let SandboxCapability::NetConnect(h) = cap {
                match HostPattern::parse(h) {
                    Ok(p) => patterns.push(p),
                    Err(e) => tracing::warn!(
                        grant = %h,
                        error = %e,
                        "egress proxy: ignoring unparseable NetConnect grant"
                    ),
                }
            }
        }
        Self { patterns }
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    pub fn permits(&self, dest: &Destination) -> Option<&HostPattern> {
        self.patterns.iter().find(|p| p.matches(dest))
    }
}

impl EgressProxy {
    /// Bind on an ephemeral loopback port and start serving.
    ///
    /// `actor_label` and `description` flow into every receipt the proxy
    /// causes, so the chain says which execution asked.
    pub async fn start(
        host: Arc<dyn HostContext>,
        grants: GrantSet,
        actor_label: impl Into<String>,
        description: impl Into<String>,
    ) -> std::io::Result<Self> {
        Self::start_for_model(host, grants, actor_label, description, None).await
    }

    /// As [`EgressProxy::start`], attributing every request the proxy makes
    /// to `origin_model` (see `PolicyContext::origin_model`).
    pub async fn start_for_model(
        host: Arc<dyn HostContext>,
        grants: GrantSet,
        actor_label: impl Into<String>,
        description: impl Into<String>,
        origin_model: Option<String>,
    ) -> std::io::Result<Self> {
        // Canonical bind helper, then keep only IPv4: the child is handed a
        // single `127.0.0.1:<port>` and (on macOS) the seatbelt opens exactly
        // that. A second door on `[::1]` would be a second rule to get wrong.
        let bound = zp_net::bind_loopback(0)
            .await
            .map_err(|e| std::io::Error::other(format!("egress proxy bind: {e}")))?;
        let listener = bound.v4;
        drop(bound.v6);
        let addr = listener.local_addr()?;
        let stats = Arc::new(EgressStats::default());
        let (shutdown, mut shutdown_rx) = watch::channel(false);

        let ctx = Arc::new(ProxyCtx {
            host,
            grants,
            actor_label: actor_label.into(),
            description: description.into(),
            origin_model,
            stats: Arc::clone(&stats),
        });

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() { break; }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((sock, peer)) => {
                                // Loopback-only by bind; still refuse anything else.
                                if !peer.ip().is_loopback() {
                                    continue;
                                }
                                let ctx = Arc::clone(&ctx);
                                tokio::spawn(async move {
                                    if let Err(e) = serve_connection(ctx, sock).await {
                                        tracing::debug!(error = %e, "egress proxy: connection ended");
                                    }
                                });
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "egress proxy: accept failed");
                                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
        });

        tracing::info!(%addr, "egress proxy: listening");
        Ok(Self {
            addr,
            stats,
            shutdown,
            task,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn stats(&self) -> &EgressStats {
        &self.stats
    }

    /// `http://127.0.0.1:<port>` — what goes in the child's proxy variables.
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Environment variables that route a cooperative client through this
    /// proxy. Both cases are set: libcurl reads `http_proxy` (lower) and
    /// refuses `HTTP_PROXY` (upper) in CGI-safe builds; Python `requests`
    /// and Node `undici` read either. `NO_PROXY` is set empty so that an
    /// inherited exclusion cannot carve a hole.
    pub fn env_vars(&self) -> Vec<(String, String)> {
        let u = self.url();
        let mut v = Vec::with_capacity(8);
        for k in [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            v.push((k.to_string(), u.clone()));
        }
        v.push(("NO_PROXY".to_string(), String::new()));
        v.push(("no_proxy".to_string(), String::new()));
        v
    }

    /// Stop accepting. In-flight tunnels finish on their own.
    pub async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        let _ = self.task.await;
    }
}

struct ProxyCtx {
    host: Arc<dyn HostContext>,
    grants: GrantSet,
    actor_label: String,
    description: String,
    origin_model: Option<String>,
    stats: Arc<EgressStats>,
}

/// One client connection: parse the head, dispatch, done.
async fn serve_connection(ctx: Arc<ProxyCtx>, sock: TcpStream) -> std::io::Result<()> {
    let (rd, mut wr) = sock.into_split();
    let mut reader = BufReader::new(rd);

    // ── Request line ────────────────────────────────────────────────────────
    let mut line = String::new();
    let n = reader.read_line(&mut line).await?;
    if n == 0 {
        return Ok(());
    }
    if line.len() > MAX_HEAD_BYTES {
        ctx.stats.rejected_malformed.fetch_add(1, Ordering::Relaxed);
        return respond(&mut wr, 431, "Request Header Fields Too Large", "").await;
    }
    let mut parts = line.trim_end().splitn(3, ' ');
    let (method, target, version) = match (parts.next(), parts.next(), parts.next()) {
        (Some(m), Some(t), Some(v)) if v.starts_with("HTTP/1.") => {
            (m.to_string(), t.to_string(), v.to_string())
        }
        _ => {
            ctx.stats.rejected_malformed.fetch_add(1, Ordering::Relaxed);
            return respond(&mut wr, 400, "Bad Request", "malformed request line").await;
        }
    };

    // ── Headers ─────────────────────────────────────────────────────────────
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut total = line.len();
    loop {
        let mut h = String::new();
        let n = reader.read_line(&mut h).await?;
        total += n;
        if n == 0 || h == "\r\n" || h == "\n" {
            break;
        }
        if total > MAX_HEAD_BYTES {
            ctx.stats.rejected_malformed.fetch_add(1, Ordering::Relaxed);
            return respond(&mut wr, 431, "Request Header Fields Too Large", "").await;
        }
        if let Some((k, v)) = h.trim_end().split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        return serve_connect(ctx, reader, wr, &target, &version).await;
    }

    // Absolute-form only (RFC 9112 §3.2.2). Origin-form means the client is
    // not treating us as a proxy; refuse rather than guess a host.
    if !(target.starts_with("http://") || target.starts_with("https://")) {
        ctx.stats.rejected_malformed.fetch_add(1, Ordering::Relaxed);
        return respond(
            &mut wr,
            400,
            "Bad Request",
            "proxy requires absolute-form request target",
        )
        .await;
    }
    serve_absolute(ctx, reader, wr, &method, &target, headers).await
}

/// `CONNECT host:port` → gated tunnel → byte splice.
async fn serve_connect<R>(
    ctx: Arc<ProxyCtx>,
    client_rd: BufReader<R>,
    mut client_wr: tokio::net::tcp::OwnedWriteHalf,
    target: &str,
    _version: &str,
) -> std::io::Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let dest = match Destination::parse(target) {
        Ok(d) if d.port.is_some() => d,
        _ => {
            ctx.stats.rejected_malformed.fetch_add(1, Ordering::Relaxed);
            return respond(
                &mut client_wr,
                400,
                "Bad Request",
                "CONNECT needs host:port",
            )
            .await;
        }
    };
    let port = dest.port.unwrap_or(443);

    // Grant narrowing first: the execution must have been granted this host.
    if ctx.grants.permits(&dest).is_none() {
        ctx.stats.denied_by_grant.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(
            destination = %dest,
            "egress proxy: CONNECT outside NetConnect grants"
        );
        return respond(
            &mut client_wr,
            403,
            "Forbidden",
            &format!("egress: {dest} is outside this execution's NetConnect grants"),
        )
        .await;
    }

    // Policy + receipt + connect, all on the host side.
    let req = TunnelRequest::new(
        dest.host.clone(),
        port,
        ctx.actor_label.clone(),
        ctx.description.clone(),
    )
    .with_origin_model(ctx.origin_model.clone());
    let tunnel = match ctx.host.open_tunnel(req).await {
        Ok(t) => t,
        Err(HostError::GateDenied { reason }) => {
            ctx.stats.denied_by_gate.fetch_add(1, Ordering::Relaxed);
            return respond(&mut client_wr, 403, "Forbidden", &reason).await;
        }
        Err(HostError::BrokerUnavailable { reason }) => {
            return respond(&mut client_wr, 503, "Service Unavailable", &reason).await;
        }
        Err(HostError::AuditError(e)) => {
            return respond(&mut client_wr, 503, "Service Unavailable", &e).await;
        }
        Err(e) => {
            return respond(&mut client_wr, 502, "Bad Gateway", &e.to_string()).await;
        }
    };
    ctx.stats.tunnels_opened.fetch_add(1, Ordering::Relaxed);

    client_wr
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;

    // Splice. Any bytes the client already pipelined after the head are in
    // the BufReader; drain them first.
    let (mut up_rd, mut up_wr) = tunnel.stream.into_split();
    let buffered = client_rd.buffer().to_vec();
    if !buffered.is_empty() {
        up_wr.write_all(&buffered).await?;
    }
    let mut client_rd = client_rd.into_inner();
    let c2u = async {
        let r = tokio::io::copy(&mut client_rd, &mut up_wr).await;
        let _ = up_wr.shutdown().await;
        r
    };
    let u2c = async {
        let r = tokio::io::copy(&mut up_rd, &mut client_wr).await;
        let _ = client_wr.shutdown().await;
        r
    };
    let _ = tokio::join!(c2u, u2c);
    Ok(())
}

/// Absolute-form request → `http_request_streaming` → relay response.
async fn serve_absolute<R>(
    ctx: Arc<ProxyCtx>,
    mut client_rd: BufReader<R>,
    mut client_wr: tokio::net::tcp::OwnedWriteHalf,
    method: &str,
    target: &str,
    headers: Vec<(String, String)>,
) -> std::io::Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let dest = match Destination::parse(target) {
        Ok(d) => d,
        Err(e) => {
            ctx.stats.rejected_malformed.fetch_add(1, Ordering::Relaxed);
            return respond(&mut client_wr, 400, "Bad Request", &e.to_string()).await;
        }
    };
    if ctx.grants.permits(&dest).is_none() {
        ctx.stats.denied_by_grant.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(destination = %dest, "egress proxy: request outside NetConnect grants");
        return respond(
            &mut client_wr,
            403,
            "Forbidden",
            &format!("egress: {dest} is outside this execution's NetConnect grants"),
        )
        .await;
    }

    let http_method = match method.to_ascii_uppercase().as_str() {
        "GET" => HttpMethod::Get,
        "POST" => HttpMethod::Post,
        "PUT" => HttpMethod::Put,
        "DELETE" => HttpMethod::Delete,
        "PATCH" => HttpMethod::Patch,
        "HEAD" => HttpMethod::Head,
        "OPTIONS" => HttpMethod::Options,
        _ => return respond(&mut client_wr, 405, "Method Not Allowed", "").await,
    };

    // Body: honour Content-Length only. Chunked request bodies are rare from
    // sandboxed scripts and not worth the parser; refuse them explicitly.
    let mut content_length: usize = 0;
    let mut fwd_headers = Vec::new();
    for (k, v) in &headers {
        let kl = k.to_ascii_lowercase();
        match kl.as_str() {
            "content-length" => {
                content_length = v.parse().unwrap_or(0);
            }
            "transfer-encoding" => {
                return respond(
                    &mut client_wr,
                    411,
                    "Length Required",
                    "proxy does not accept chunked request bodies",
                )
                .await;
            }
            // Hop-by-hop and proxy-specific headers are not forwarded.
            "proxy-connection"
            | "proxy-authorization"
            | "connection"
            | "keep-alive"
            | "te"
            | "trailer"
            | "upgrade" => {}
            _ => fwd_headers.push((k.clone(), v.clone())),
        }
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        client_rd.read_exact(&mut body).await?;
    }

    let req = HttpRequest::new(
        target,
        http_method,
        fwd_headers,
        body,
        ctx.actor_label.clone(),
        ctx.description.clone(),
    )
    .with_timeout(Some(60_000))
    .with_origin_model(ctx.origin_model.clone());

    let response = match ctx.host.http_request_streaming(req).await {
        Ok(r) => r,
        Err(HostError::GateDenied { reason }) => {
            ctx.stats.denied_by_gate.fetch_add(1, Ordering::Relaxed);
            return respond(&mut client_wr, 403, "Forbidden", &reason).await;
        }
        Err(HostError::BrokerUnavailable { reason }) => {
            return respond(&mut client_wr, 503, "Service Unavailable", &reason).await;
        }
        Err(HostError::AuditError(e)) => {
            return respond(&mut client_wr, 503, "Service Unavailable", &e).await;
        }
        Err(e) => {
            return respond(&mut client_wr, 502, "Bad Gateway", &e.to_string()).await;
        }
    };
    ctx.stats.http_relayed.fetch_add(1, Ordering::Relaxed);

    // Relay status + headers, then stream the body and close (no keep-alive).
    let status = response.status();
    let mut head = format!(
        "HTTP/1.1 {} {}\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("")
    );
    for (k, v) in response.headers() {
        let kl = k.as_str().to_ascii_lowercase();
        if matches!(
            kl.as_str(),
            "transfer-encoding" | "connection" | "keep-alive" | "content-length"
        ) {
            continue;
        }
        if let Ok(vs) = v.to_str() {
            head.push_str(k.as_str());
            head.push_str(": ");
            head.push_str(vs);
            head.push_str("\r\n");
        }
    }
    head.push_str("Connection: close\r\n\r\n");
    client_wr.write_all(head.as_bytes()).await?;

    use futures::StreamExt;
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        match chunk {
            Ok(b) => client_wr.write_all(&b).await?,
            Err(e) => {
                tracing::debug!(error = %e, "egress proxy: upstream body ended with error");
                break;
            }
        }
    }
    let _ = client_wr.shutdown().await;
    Ok(())
}

async fn respond<W: tokio::io::AsyncWrite + Unpin>(
    wr: &mut W,
    code: u16,
    reason: &str,
    body: &str,
) -> std::io::Result<()> {
    let msg = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    wr.write_all(msg.as_bytes()).await?;
    let _ = wr.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(grants: &[&str]) -> SandboxConfig {
        let mut c = SandboxConfig::default();
        for g in grants {
            c.grant(SandboxCapability::NetConnect((*g).to_string()));
        }
        c
    }

    #[test]
    fn grant_set_parses_and_matches() {
        let g = GrantSet::from_config(&cfg(&["api.github.com", "*.example.org:443"]));
        assert!(g
            .permits(&Destination::parse("api.github.com:443").unwrap())
            .is_some());
        assert!(g
            .permits(&Destination::parse("a.example.org:443").unwrap())
            .is_some());
        assert!(g
            .permits(&Destination::parse("a.example.org:80").unwrap())
            .is_none());
        assert!(g
            .permits(&Destination::parse("example.org:443").unwrap())
            .is_none());
        assert!(g
            .permits(&Destination::parse("evil.com:443").unwrap())
            .is_none());
    }

    #[test]
    fn malformed_grants_narrow_not_widen() {
        let g = GrantSet::from_config(&cfg(&["ex*ample.com", "a b"]));
        assert!(g.is_empty());
        assert!(g
            .permits(&Destination::parse("example.com:443").unwrap())
            .is_none());
    }

    #[test]
    fn empty_grants_permit_nothing() {
        let g = GrantSet::from_config(&SandboxConfig::default());
        assert!(g.is_empty());
        assert!(g
            .permits(&Destination::parse("127.0.0.1:80").unwrap())
            .is_none());
    }
}
