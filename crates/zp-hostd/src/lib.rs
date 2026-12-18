//! `zp-hostd` — the host broker.
//!
//! `HOST-BROKER-2026-08.md` §3: a process the agent does not control, holding
//! the governance gate and the chain writer, speaking four verbs over a Unix
//! socket. This crate is that process. It contains **no policy of its own**:
//! every request is handed to `zp_host::SystemHostContext`, the same
//! gate → seal → effect path that ran in-process before, now running where the
//! agent cannot skip it.
//!
//! ## What is here
//!
//! - [`serve`] — accept loop over a bound `UnixListener`. Library entry so
//!   tests can run a broker on a temp socket with a test gate and store.
//! - [`handle_connection`] — one envelope in, one response out, then the
//!   relay for `Spawn` / `HttpStream`.
//! - The `main.rs` binary resolves config, loads the sovereign root, opens the
//!   signed store, binds the socket at mode 0600, and calls [`serve`].
//!
//! ## What is deliberately not here (Phase 2)
//!
//! - **Grant verification (§5).** The envelope's `grant` slot is accepted and
//!   ignored. Tier is whatever `SystemHostContext` asserts today. Phase 3.
//! - **uid separation (§3 property 3, Phase 4).** The binary runs as whoever
//!   starts it. Until Phase 4, bypassing this process costs nothing — which is
//!   why `ZP_BROKER_REQUIRED` ships at `0`.
//! - **Staged-open carve-out (§7).** The broker serves all four verbs from the
//!   moment the store opens. No "WriteFile under `$ZP_HOME/data/` only" window
//!   yet.
//!
//! ## Degradation (§7), as implemented
//!
//! | condition | response | effect |
//! |---|---|---|
//! | gate blocks | `Denied { gate_receipt_hash }` | none; denial sealed first |
//! | chain unwritable | `Unavailable { ChainUnwritable }` | none |
//! | bad version / frame | `Unavailable { ProtocolMismatch \| MalformedFrame }` | none |
//! | effect authorized, OS/network refuses | `Failed { gate_receipt_hash, kind }` | attempted; pre-entry exists |
//! | shutdown signalled | `Unavailable { ShuttingDown }` for new connections | none |

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tracing::{debug, error, info, warn};
use zp_host::{HostContext, HostError, SystemHostContext};
use zp_host_proto::{
    read_frame, write_frame, EffectResult, Envelope, FailureKind, FrameError, HostRequest,
    HostResponse, SpawnControl, SpawnEvent, StreamEvent, UnavailableReason, PROTOCOL_VERSION,
    RELAY_CHUNK_BYTES,
};

/// How long the broker waits for a connection's envelope before closing it.
/// A client that connects and says nothing is holding a slot, not asking.
pub const ENVELOPE_TIMEOUT: Duration = Duration::from_secs(10);

/// Shared broker state. Clone-cheap.
#[derive(Clone)]
pub struct Broker {
    host: Arc<SystemHostContext>,
    shutting_down: Arc<AtomicBool>,
}

impl Broker {
    pub fn new(host: SystemHostContext) -> Self {
        Self {
            host: Arc::new(host),
            shutting_down: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Flip the broker into refusing new work. In-flight relays finish.
    pub fn begin_shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }
}

/// Accept loop. Returns when `shutdown` resolves. Each connection is handled
/// on its own task; a connection's failure never touches another's.
pub async fn serve(
    listener: UnixListener,
    broker: Broker,
    shutdown: impl std::future::Future<Output = ()>,
) -> std::io::Result<()> {
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => {
                broker.begin_shutdown();
                info!("zp-hostd: shutdown requested; refusing new work");
                return Ok(());
            }
            accepted = listener.accept() => {
                let (stream, _addr) = accepted?;
                let b = broker.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_connection(stream, b).await {
                        debug!("zp-hostd: connection ended: {e}");
                    }
                });
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConnError {
    #[error("frame: {0}")]
    Frame(#[from] FrameError),
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("envelope not received within {0:?}")]
    EnvelopeTimeout(Duration),
}

/// One connection: read the envelope, dispatch, write the response, run the
/// relay if the verb has one.
pub async fn handle_connection(mut stream: UnixStream, broker: Broker) -> Result<(), ConnError> {
    if broker.is_shutting_down() {
        let _ = write_frame(
            &mut stream,
            &HostResponse::Unavailable {
                reason: UnavailableReason::ShuttingDown,
            },
        )
        .await;
        return Ok(());
    }

    let env: Envelope = match tokio::time::timeout(ENVELOPE_TIMEOUT, read_frame(&mut stream)).await
    {
        Ok(Ok(e)) => e,
        Ok(Err(FrameError::Closed)) => return Ok(()),
        Ok(Err(e)) => {
            let _ = write_frame(
                &mut stream,
                &HostResponse::Unavailable {
                    reason: UnavailableReason::MalformedFrame {
                        detail: e.to_string(),
                    },
                },
            )
            .await;
            return Err(e.into());
        }
        Err(_) => return Err(ConnError::EnvelopeTimeout(ENVELOPE_TIMEOUT)),
    };

    if env.version != PROTOCOL_VERSION {
        write_frame(
            &mut stream,
            &HostResponse::Unavailable {
                reason: UnavailableReason::ProtocolMismatch {
                    got: env.version,
                    want: PROTOCOL_VERSION,
                },
            },
        )
        .await?;
        return Ok(());
    }

    let verb = env.request.verb();
    debug!(verb, nonce = ?env.nonce, conv = ?env.conversation_id, "zp-hostd: request");

    match env.request {
        HostRequest::Ping => {
            write_frame(
                &mut stream,
                &HostResponse::Completed {
                    gate_receipt_hash: String::new(),
                    result: EffectResult::Pong,
                },
            )
            .await?;
            Ok(())
        }

        HostRequest::WriteFile(req) => {
            let resp = match broker.host.write_file(req.into()).await {
                Ok(r) => HostResponse::Completed {
                    gate_receipt_hash: r.gate_receipt_hash.unwrap_or_default(),
                    result: EffectResult::Written {
                        bytes_written: r.bytes_written,
                    },
                },
                Err(e) => map_error(e, verb),
            };
            write_frame(&mut stream, &resp).await?;
            Ok(())
        }

        HostRequest::Http(req) => {
            let resp = match broker.host.http_request(req.into()).await {
                Ok(r) => HostResponse::Completed {
                    gate_receipt_hash: r.gate_receipt_hash.unwrap_or_default(),
                    result: EffectResult::Http {
                        status: r.status,
                        body: r.body,
                    },
                },
                Err(e) => map_error(e, verb),
            };
            write_frame(&mut stream, &resp).await?;
            Ok(())
        }

        HostRequest::HttpStream(req) => {
            match broker.host.http_request_streaming(req.into()).await {
                Err(e) => {
                    write_frame(&mut stream, &map_error(e, verb)).await?;
                    Ok(())
                }
                Ok(response) => {
                    let status = response.status().as_u16();
                    let headers = response
                        .headers()
                        .iter()
                        .filter_map(|(k, v)| {
                            v.to_str().ok().map(|s| (k.to_string(), s.to_string()))
                        })
                        .collect();
                    // The streaming method seals but does not return the hash
                    // (pre-existing shape in SystemHostContext); carry an empty
                    // string rather than invent one. Recorded in the note.
                    write_frame(
                        &mut stream,
                        &HostResponse::Completed {
                            gate_receipt_hash: String::new(),
                            result: EffectResult::HttpStreamStarted { status, headers },
                        },
                    )
                    .await?;
                    relay_http_body(stream, response).await
                }
            }
        }

        HostRequest::Spawn(req) => match broker.host.spawn_process(req.into()).await {
            Err(e) => {
                write_frame(&mut stream, &map_error(e, verb)).await?;
                Ok(())
            }
            Ok(spawned) => {
                let pid = spawned.child.id();
                write_frame(
                    &mut stream,
                    &HostResponse::Completed {
                        gate_receipt_hash: spawned.gate_receipt_hash.unwrap_or_default(),
                        result: EffectResult::Spawned { pid },
                    },
                )
                .await?;
                relay_child(stream, spawned.child).await
            }
        },
    }
}

/// `HostError` → wire response. The distinction that matters: `AuditError`
/// is `Unavailable` (nothing was attempted; the chain could not record), and
/// `Io`/`Http` are `Failed` (authorized and sealed, then refused by the OS or
/// network). `GateDenied` lacks the receipt hash in the current `HostError`
/// shape — carried as empty and recorded in the note as a Phase 3 item.
fn map_error(e: HostError, verb: &str) -> HostResponse {
    match e {
        HostError::GateDenied { reason } => HostResponse::Denied {
            gate_receipt_hash: String::new(),
            reason,
        },
        HostError::AuditError(detail) => {
            error!(verb, "zp-hostd: chain unwritable — refusing: {detail}");
            HostResponse::Unavailable {
                reason: UnavailableReason::ChainUnwritable { detail },
            }
        }
        HostError::Io(io) => HostResponse::Failed {
            gate_receipt_hash: String::new(),
            kind: FailureKind::Io {
                os_code: io.raw_os_error(),
            },
            message: io.to_string(),
        },
        HostError::Http(ref re) => HostResponse::Failed {
            gate_receipt_hash: String::new(),
            kind: FailureKind::Http {
                kind: zp_host::error::http_failure_kind(re).to_string(),
            },
            message: e.to_string(),
        },
        HostError::HttpTimedOut { ceiling_ms, .. } => HostResponse::Failed {
            gate_receipt_hash: String::new(),
            kind: FailureKind::HttpTimedOut { ceiling_ms },
            message: e.to_string(),
        },
        // Every followed hop was gated and sealed; the ceiling is a host
        // policy, not a transport fault. Reported as an HTTP-kind failure so
        // existing clients classify it next to its siblings.
        HostError::RedirectLimit { .. } => HostResponse::Failed {
            gate_receipt_hash: String::new(),
            kind: FailureKind::Http {
                kind: "redirect_limit".to_string(),
            },
            message: e.to_string(),
        },
        // A SystemHostContext never produces these; if it ever does, the
        // honest answer is Unavailable, not a fabricated Completed.
        HostError::BrokerUnavailable { reason } => HostResponse::Unavailable {
            reason: UnavailableReason::ChainUnwritable { detail: reason },
        },
        HostError::Remote {
            kind,
            message,
            gate_receipt_hash,
        } => HostResponse::Failed {
            gate_receipt_hash: gate_receipt_hash.unwrap_or_default(),
            kind: FailureKind::Io { os_code: None },
            message: format!("{kind}: {message}"),
        },
    }
}

// ── Relays ───────────────────────────────────────────────────────────────────

async fn relay_http_body(
    mut stream: UnixStream,
    response: reqwest::Response,
) -> Result<(), ConnError> {
    use futures::StreamExt;
    let mut body = response.bytes_stream();
    while let Some(chunk) = body.next().await {
        match chunk {
            Ok(b) => {
                for part in b.chunks(RELAY_CHUNK_BYTES) {
                    write_frame(&mut stream, &StreamEvent::Chunk(part.to_vec())).await?;
                }
            }
            Err(e) => {
                write_frame(&mut stream, &StreamEvent::Error(e.to_string())).await?;
                return Ok(());
            }
        }
    }
    write_frame(&mut stream, &StreamEvent::End).await?;
    Ok(())
}

/// Pump the child's stdout/stderr to the client as `SpawnEvent`s, accept
/// `SpawnControl`s from the client, and finish with `Exited`.
async fn relay_child(stream: UnixStream, mut child: zp_host::HostChild) -> Result<(), ConnError> {
    let (rd, wr) = stream.into_split();
    let wr = Arc::new(tokio::sync::Mutex::new(wr));

    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let stdin = child.stdin.take();

    // Control reader: Stdin / CloseStdin / Kill from the client.
    let (kill_tx, mut kill_rx) = tokio::sync::mpsc::channel::<()>(1);
    let control_task = tokio::spawn(read_controls(rd, stdin, kill_tx));

    let out_wr = wr.clone();
    let out_task = tokio::spawn(async move {
        let mut buf = vec![0u8; RELAY_CHUNK_BYTES];
        if let Some(ref mut r) = stdout {
            loop {
                match r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let mut w = out_wr.lock().await;
                        if write_frame(&mut *w, &SpawnEvent::Stdout(buf[..n].to_vec()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        }
    });
    let err_wr = wr.clone();
    let err_task = tokio::spawn(async move {
        let mut buf = vec![0u8; RELAY_CHUNK_BYTES];
        if let Some(ref mut r) = stderr {
            loop {
                match r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let mut w = err_wr.lock().await;
                        if write_frame(&mut *w, &SpawnEvent::Stderr(buf[..n].to_vec()))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        }
    });

    // Wait for exit, or a Kill from the client.
    let status = tokio::select! {
        s = child.wait() => s,
        _ = kill_rx.recv() => {
            let _ = child.kill().await;
            child.wait().await
        }
    };

    // Let the pipe pumps drain what the child wrote before exiting.
    let _ = out_task.await;
    let _ = err_task.await;
    control_task.abort();

    let event = match status {
        Ok(s) => SpawnEvent::Exited {
            code: s.code(),
            signal: s.signal(),
        },
        Err(e) => SpawnEvent::RelayError(format!("wait: {e}")),
    };
    let mut w = wr.lock().await;
    write_frame(&mut *w, &event).await?;
    let _ = w.shutdown().await;
    Ok(())
}

async fn read_controls(
    mut rd: OwnedReadHalf,
    mut stdin: Option<zp_host::HostPipeWriter>,
    kill_tx: tokio::sync::mpsc::Sender<()>,
) {
    loop {
        match read_frame::<_, SpawnControl>(&mut rd).await {
            Ok(SpawnControl::Stdin(b)) => {
                if let Some(ref mut s) = stdin {
                    if s.write_all(&b).await.is_err() {
                        warn!("zp-hostd: child stdin write failed; dropping stdin");
                        stdin = None;
                    }
                }
            }
            Ok(SpawnControl::CloseStdin) => {
                if let Some(mut s) = stdin.take() {
                    let _ = s.shutdown().await;
                }
            }
            Ok(SpawnControl::Kill) => {
                let _ = kill_tx.send(()).await;
            }
            Err(FrameError::Closed) | Err(_) => {
                // Client went away. Close stdin so a child blocked on it
                // can finish; the exit path still completes.
                if let Some(mut s) = stdin.take() {
                    let _ = s.shutdown().await;
                }
                return;
            }
        }
    }
}

// Keep the unused-half warning quiet when only the read half is consumed.
#[allow(dead_code)]
fn _owned_write_half_is_used(_: OwnedWriteHalf) {}
