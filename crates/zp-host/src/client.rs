//! `BrokerClient` — `HostContext` over the broker socket.
//!
//! `HOST-BROKER-2026-08.md` §10 Phase 2: *"`zp_host::Client` implements the
//! existing `HostContext` trait over the socket, so the five dependent crates
//! change one constructor call and nothing else."* This is that client.
//!
//! ## What it holds, and does not
//!
//! A socket path and two timeouts. No gate, no audit store, no signing key.
//! The agent process that holds a `BrokerClient` holds no chain write handle
//! — §3 property 1 — which is the whole reason this type exists.
//!
//! ## Degradation (§7)
//!
//! Every way the broker can fail to answer resolves to
//! [`HostError::BrokerUnavailable`] and **no effect**: socket absent, connect
//! refused, no response within `response_timeout`, protocol fault, or the
//! broker's own `Unavailable`. The client never retries as success and never
//! falls back to doing the effect itself. It cannot — it has nothing to do it
//! with.
//!
//! ## Relays
//!
//! `spawn_process` and `http_request_streaming` keep the connection open after
//! the first response and turn the frame stream into the shape callers already
//! consume: a [`HostChild`] with pipe readers, or a `reqwest::Response` whose
//! body streams.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::io::{AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot, Mutex};
use tracing::{debug, warn};
use zp_host_proto::{
    read_frame, write_frame, EffectResult, Envelope, FailureKind, FrameError, HostRequest,
    HostResponse, SpawnControl, SpawnEvent, StreamEvent, PROTOCOL_VERSION, RELAY_CHUNK_BYTES,
};

use crate::{
    child::{ChildControl, HostChild, HostExitStatus, HostPipeReader, HostPipeWriter},
    context::HostContext,
    error::HostError,
    types::{
        HttpRequest, HttpResult, SpawnRequest, SpawnResult, TunnelRequest, TunnelResult,
        WriteRequest, WriteResult,
    },
};

/// Environment variable naming the broker socket. Absent ⇒ [`default_socket_path`].
pub const SOCKET_ENV: &str = "ZP_HOST_SOCKET";

/// `$ZP_HOME/run/host.sock`, via the `zp_core::paths` carrier (Seam 19).
pub fn default_socket_path() -> Result<PathBuf, HostError> {
    zp_core::paths::home()
        .map(|h| h.join("run").join("host.sock"))
        .map_err(|e| HostError::BrokerUnavailable {
            reason: format!("cannot resolve ZP home for socket path: {e}"),
        })
}

/// Socket path from `ZP_HOST_SOCKET`, else the default.
pub fn socket_path_from_env() -> Result<PathBuf, HostError> {
    match std::env::var_os(SOCKET_ENV) {
        Some(p) if !p.is_empty() => Ok(PathBuf::from(p)),
        _ => default_socket_path(),
    }
}

#[derive(Clone)]
pub struct BrokerClient {
    socket_path: PathBuf,
    /// Ceiling on connecting. A socket that accepts and never answers is
    /// covered by `response_timeout`.
    connect_timeout: Duration,
    /// Ceiling on the first `HostResponse`. §7: *"an unresponsive broker is
    /// indistinguishable from a hostile one, and both resolve to no effect."*
    /// Relay traffic after the first response is not subject to it — a
    /// long-running child is not a slow broker.
    response_timeout: Duration,
}

impl BrokerClient {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            connect_timeout: Duration::from_secs(2),
            response_timeout: Duration::from_secs(30),
        }
    }

    pub fn from_env() -> Result<Self, HostError> {
        Ok(Self::new(socket_path_from_env()?))
    }

    pub fn with_connect_timeout(mut self, d: Duration) -> Self {
        self.connect_timeout = d;
        self
    }

    pub fn with_response_timeout(mut self, d: Duration) -> Self {
        self.response_timeout = d;
        self
    }

    pub fn socket_path(&self) -> &std::path::Path {
        &self.socket_path
    }

    fn unavailable(reason: impl Into<String>) -> HostError {
        HostError::BrokerUnavailable {
            reason: reason.into(),
        }
    }

    fn envelope(request: HostRequest) -> Envelope {
        let mut nonce = [0u8; 16];
        // Not a security nonce in Phase 2 — a correlation token for logs. A
        // timestamp-derived value is sufficient and avoids a rand dependency.
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        nonce[..16].copy_from_slice(&t.to_be_bytes());
        Envelope {
            version: PROTOCOL_VERSION,
            nonce,
            conversation_id: None,
            grant: None,
            request,
        }
    }

    /// Connect, send one envelope, read the first response. The stream is
    /// returned so relays can continue on it.
    async fn call(&self, request: HostRequest) -> Result<(HostResponse, UnixStream), HostError> {
        let verb = request.verb();
        let connect =
            tokio::time::timeout(self.connect_timeout, UnixStream::connect(&self.socket_path));
        let mut stream = match connect.await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                return Err(Self::unavailable(format!(
                    "{verb}: connect {}: {e}",
                    self.socket_path.display()
                )))
            }
            Err(_) => {
                return Err(Self::unavailable(format!(
                    "{verb}: connect to {} exceeded {:?}",
                    self.socket_path.display(),
                    self.connect_timeout
                )))
            }
        };

        write_frame(&mut stream, &Self::envelope(request))
            .await
            .map_err(|e| Self::unavailable(format!("{verb}: send: {e}")))?;

        let resp = tokio::time::timeout(
            self.response_timeout,
            read_frame::<_, HostResponse>(&mut stream),
        );
        match resp.await {
            Ok(Ok(r)) => Ok((r, stream)),
            Ok(Err(e)) => Err(Self::unavailable(format!("{verb}: response: {e}"))),
            Err(_) => Err(Self::unavailable(format!(
                "{verb}: no response within {:?} — treating as refused",
                self.response_timeout
            ))),
        }
    }

    /// Liveness probe. Performs no effect. Used by shadow mode (§7 staged
    /// rollout) to learn whether the broker *would* have been reachable.
    pub async fn ping(&self) -> Result<(), HostError> {
        let (resp, _s) = self.call(HostRequest::Ping).await?;
        match resp {
            HostResponse::Completed {
                result: EffectResult::Pong,
                ..
            } => Ok(()),
            HostResponse::Unavailable { reason } => Err(Self::unavailable(reason.to_string())),
            other => Err(Self::unavailable(format!(
                "ping: unexpected reply {other:?}"
            ))),
        }
    }

    /// Map the non-`Completed` responses to `HostError`. `Completed` is
    /// handled per verb by the caller.
    fn non_completed(resp: HostResponse, verb: &str) -> HostError {
        match resp {
            HostResponse::Denied { reason, .. } => HostError::GateDenied { reason },
            HostResponse::Unavailable { reason } => Self::unavailable(reason.to_string()),
            HostResponse::Failed {
                gate_receipt_hash,
                kind,
                message,
            } => HostError::Remote {
                kind: match kind {
                    FailureKind::Io { .. } => "io".to_string(),
                    FailureKind::Http { kind } => format!("http:{kind}"),
                    FailureKind::HttpTimedOut { .. } => "http_timed_out".to_string(),
                },
                message,
                gate_receipt_hash: Some(gate_receipt_hash),
            },
            HostResponse::Completed { result, .. } => Self::unavailable(format!(
                "{verb}: broker returned a result of the wrong shape: {result:?}"
            )),
        }
    }
}

#[async_trait]
impl HostContext for BrokerClient {
    async fn spawn_process(&self, req: SpawnRequest) -> Result<SpawnResult, HostError> {
        let (resp, stream) = self.call(HostRequest::Spawn(req.into())).await?;
        let (gate_receipt_hash, pid) = match resp {
            HostResponse::Completed {
                gate_receipt_hash,
                result: EffectResult::Spawned { pid },
            } => (gate_receipt_hash, pid),
            other => return Err(Self::non_completed(other, "spawn_process")),
        };
        let child = RemoteChild::start(stream, pid);
        Ok(SpawnResult {
            child,
            gate_receipt_hash: Some(gate_receipt_hash),
        })
    }

    async fn write_file(&self, req: WriteRequest) -> Result<WriteResult, HostError> {
        let (resp, _s) = self.call(HostRequest::WriteFile(req.into())).await?;
        match resp {
            HostResponse::Completed {
                gate_receipt_hash,
                result: EffectResult::Written { bytes_written },
            } => Ok(WriteResult {
                gate_receipt_hash: Some(gate_receipt_hash),
                bytes_written,
            }),
            other => Err(Self::non_completed(other, "write_file")),
        }
    }

    async fn http_request(&self, req: HttpRequest) -> Result<HttpResult, HostError> {
        // The broker enforces the request's own timeout upstream; give the
        // first response that ceiling plus headroom rather than the default.
        let ceiling = req
            .timeout_ms
            .map(|ms| Duration::from_millis(ms) + Duration::from_secs(5))
            .unwrap_or(self.response_timeout);
        let client = self
            .clone()
            .with_response_timeout(ceiling.max(self.response_timeout));
        let (resp, _s) = client.call(HostRequest::Http(req.into())).await?;
        match resp {
            HostResponse::Completed {
                gate_receipt_hash,
                result: EffectResult::Http { status, body },
            } => Ok(HttpResult {
                status,
                body,
                gate_receipt_hash: Some(gate_receipt_hash),
            }),
            other => Err(Self::non_completed(other, "http_request")),
        }
    }

    async fn http_request_streaming(
        &self,
        req: HttpRequest,
    ) -> Result<reqwest::Response, HostError> {
        let (resp, stream) = self.call(HostRequest::HttpStream(req.into())).await?;
        let (status, headers) = match resp {
            HostResponse::Completed {
                result: EffectResult::HttpStreamStarted { status, headers },
                ..
            } => (status, headers),
            other => return Err(Self::non_completed(other, "http_request_streaming")),
        };

        // Turn the remaining frames into a byte stream for reqwest::Body.
        let (rd, _wr) = stream.into_split();
        let body_stream = futures::stream::unfold(Some(rd), |state| async move {
            let mut rd = state?;
            match read_frame::<_, StreamEvent>(&mut rd).await {
                Ok(StreamEvent::Chunk(b)) => {
                    Some((Ok::<Bytes, std::io::Error>(Bytes::from(b)), Some(rd)))
                }
                Ok(StreamEvent::End) | Err(FrameError::Closed) => None,
                Ok(StreamEvent::Error(e)) => Some((
                    Err(std::io::Error::other(format!("upstream body: {e}"))),
                    None,
                )),
                Err(e) => Some((Err(std::io::Error::other(format!("relay: {e}"))), None)),
            }
        });

        let mut builder = http::Response::builder().status(status);
        for (k, v) in headers {
            if let (Ok(n), Ok(val)) = (
                http::header::HeaderName::from_bytes(k.as_bytes()),
                http::header::HeaderValue::from_str(&v),
            ) {
                builder = builder.header(n, val);
            }
        }
        let response = builder
            .body(reqwest::Body::wrap_stream(body_stream))
            .map_err(|e| {
                Self::unavailable(format!("http_request_streaming: assemble response: {e}"))
            })?;
        Ok(reqwest::Response::from(response))
    }

    async fn open_tunnel(&self, req: TunnelRequest) -> Result<TunnelResult, HostError> {
        // HOST-BROKER §7: the broker could not take a position. The wire
        // protocol has no tunnel verb (EGRESS-GOVERNANCE-2026-11 §5, Phase 2b),
        // and the only honest answer is "no effect performed" — not a local
        // connect that would bypass the broker's chain.
        Err(HostError::BrokerUnavailable {
            reason: format!(
                "open_tunnel to {} is not relayed by the broker protocol yet; \
                 no connection was attempted",
                req.endpoint()
            ),
        })
    }
}

// ── Spawn relay ──────────────────────────────────────────────────────────────

/// Client side of a spawned child that lives in the broker.
///
/// One task owns the read half and demultiplexes `SpawnEvent` frames into two
/// in-memory pipes (stdout, stderr) and a oneshot for the exit status. The
/// write half is shared between `kill()` and the stdin writer, each sending
/// `SpawnControl` frames.
struct RemoteChild;

impl RemoteChild {
    fn start(stream: UnixStream, pid: Option<u32>) -> HostChild {
        let (rd, wr) = stream.into_split();
        let wr = Arc::new(Mutex::new(wr));

        let (stdout_w, stdout_r) = tokio::io::duplex(RELAY_CHUNK_BYTES * 4);
        let (stderr_w, stderr_r) = tokio::io::duplex(RELAY_CHUNK_BYTES * 4);
        let (exit_tx, exit_rx) = oneshot::channel::<std::io::Result<HostExitStatus>>();

        tokio::spawn(relay_events(rd, stdout_w, stderr_w, exit_tx));

        let stdin = HostPipeWriter::new(RemoteStdin::new(wr.clone()));
        let control = RemoteControl {
            pid,
            wr,
            exit_rx: Some(exit_rx),
            exit: None,
        };
        HostChild::new(
            Some(stdin),
            Some(HostPipeReader::new(stdout_r)),
            Some(HostPipeReader::new(stderr_r)),
            Box::new(control),
        )
    }
}

async fn relay_events(
    mut rd: OwnedReadHalf,
    mut stdout_w: DuplexStream,
    mut stderr_w: DuplexStream,
    exit_tx: oneshot::Sender<std::io::Result<HostExitStatus>>,
) {
    let outcome: std::io::Result<HostExitStatus> = loop {
        match read_frame::<_, SpawnEvent>(&mut rd).await {
            Ok(SpawnEvent::Stdout(b)) => {
                if stdout_w.write_all(&b).await.is_err() {
                    // Reader dropped; keep draining so Exited still arrives.
                    debug!("broker relay: stdout consumer gone");
                }
            }
            Ok(SpawnEvent::Stderr(b)) => {
                if stderr_w.write_all(&b).await.is_err() {
                    debug!("broker relay: stderr consumer gone");
                }
            }
            Ok(SpawnEvent::Exited { code, signal }) => break Ok(HostExitStatus::new(code, signal)),
            Ok(SpawnEvent::RelayError(e)) => {
                break Err(std::io::Error::other(format!("broker relay: {e}")))
            }
            Err(FrameError::Closed) => {
                break Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "broker closed the relay before the child exited",
                ))
            }
            Err(e) => break Err(std::io::Error::other(format!("broker relay frame: {e}"))),
        }
    };
    // Close the pipes so readers see EOF, then deliver the exit status.
    let _ = stdout_w.shutdown().await;
    let _ = stderr_w.shutdown().await;
    let _ = exit_tx.send(outcome);
}

struct RemoteControl {
    pid: Option<u32>,
    wr: Arc<Mutex<OwnedWriteHalf>>,
    exit_rx: Option<oneshot::Receiver<std::io::Result<HostExitStatus>>>,
    exit: Option<HostExitStatus>,
}

#[async_trait]
impl ChildControl for RemoteControl {
    fn id(&self) -> Option<u32> {
        self.pid
    }

    async fn wait(&mut self) -> std::io::Result<HostExitStatus> {
        if let Some(s) = self.exit {
            return Ok(s);
        }
        let rx = self
            .exit_rx
            .take()
            .ok_or_else(|| std::io::Error::other("wait() called twice after a relay failure"))?;
        match rx.await {
            Ok(Ok(s)) => {
                self.exit = Some(s);
                Ok(s)
            }
            Ok(Err(e)) => Err(e),
            Err(_) => Err(std::io::Error::other(
                "broker relay task ended without a status",
            )),
        }
    }

    async fn kill(&mut self) -> std::io::Result<()> {
        let mut wr = self.wr.lock().await;
        write_frame(&mut *wr, &SpawnControl::Kill)
            .await
            .map_err(|e| std::io::Error::other(format!("send Kill to broker: {e}")))
    }
}

/// Stdin writer: each write becomes a `SpawnControl::Stdin` frame; shutdown
/// becomes `CloseStdin`. Writes are forwarded through a channel so `poll_write`
/// never blocks on the shared socket lock.
struct RemoteStdin {
    tx: Option<mpsc::Sender<SpawnControl>>,
}

impl RemoteStdin {
    fn new(wr: Arc<Mutex<OwnedWriteHalf>>) -> Self {
        let (tx, mut rx) = mpsc::channel::<SpawnControl>(16);
        tokio::spawn(async move {
            while let Some(ctl) = rx.recv().await {
                let mut w = wr.lock().await;
                if let Err(e) = write_frame(&mut *w, &ctl).await {
                    warn!("broker relay: stdin frame failed: {e}");
                    break;
                }
            }
        });
        Self { tx: Some(tx) }
    }
}

impl AsyncWrite for RemoteStdin {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let Some(tx) = self.tx.as_ref() else {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "stdin closed",
            )));
        };
        let n = buf.len().min(RELAY_CHUNK_BYTES);
        match tx.try_send(SpawnControl::Stdin(buf[..n].to_vec())) {
            Ok(()) => std::task::Poll::Ready(Ok(n)),
            Err(mpsc::error::TrySendError::Full(_)) => {
                // Back-pressure: yield and let the forwarder drain.
                _cx.waker().wake_by_ref();
                std::task::Poll::Pending
            }
            Err(mpsc::error::TrySendError::Closed(_)) => std::task::Poll::Ready(Err(
                std::io::Error::new(std::io::ErrorKind::BrokenPipe, "broker stdin relay gone"),
            )),
        }
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if let Some(tx) = self.tx.take() {
            let _ = tx.try_send(SpawnControl::CloseStdin);
        }
        std::task::Poll::Ready(Ok(()))
    }
}
