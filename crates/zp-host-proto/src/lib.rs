//! `zp-host-proto` — the wire between the agent process and the host broker.
//!
//! `HOST-BROKER-2026-08.md` §4: *"`HostContext` already has exactly the right
//! shape — four methods, typed arguments, no string parsing. The trait becomes
//! the wire."* This crate is that wire, and nothing else. It carries types and
//! a framing codec. It evaluates nothing, decides nothing, performs nothing.
//!
//! ## Framing — and a recorded deviation from §4
//!
//! §4 chose `AF_UNIX SOCK_SEQPACKET` so that message boundaries come from the
//! kernel and there is no framing parser to get wrong. macOS does not
//! implement `SOCK_SEQPACKET` for `AF_UNIX`, and the substrate's operating
//! hardware is a Mac. So the socket is `SOCK_STREAM`, and framing is the
//! smallest parser that exists: a 4-byte big-endian length followed by a
//! JSON body, with a hard ceiling on the length. There is no escape, no
//! delimiter scanning, no partial-message state beyond "how many bytes are
//! left". A frame over [`MAX_FRAME_BYTES`] is a protocol violation and closes
//! the connection; it is never buffered.
//!
//! Fixing the framing here means neither the client nor the broker carries
//! its own. One parser, one place.
//!
//! ## One request per connection
//!
//! A connection carries exactly one [`Envelope`] and its reply. For
//! [`HostRequest::WriteFile`], [`HostRequest::Http`] and
//! [`HostRequest::Ping`] the reply is a single [`HostResponse`]. For
//! [`HostRequest::Spawn`] and [`HostRequest::HttpStream`] the first reply is a
//! `HostResponse` and, if it is `Completed`, the connection then carries a
//! relay — [`SpawnEvent`] / [`SpawnControl`] frames or [`StreamEvent`] frames
//! — until the terminal event. No multiplexing, no request ids, no
//! connection reuse. A connection that misbehaves is closed and the request
//! is over.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Protocol version carried in every [`Envelope`]. The broker refuses any
/// other value with [`UnavailableReason::ProtocolMismatch`].
pub const PROTOCOL_VERSION: u32 = 1;

/// Hard ceiling on one frame's body. Larger than any realistic request
/// (file contents are the only unbounded field) and small enough that a
/// hostile peer cannot make the broker allocate without limit.
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Relay chunk size for stdout/stderr/HTTP-body forwarding.
pub const RELAY_CHUNK_BYTES: usize = 64 * 1024;

// ── Requests ─────────────────────────────────────────────────────────────────

/// How the child's stdin is wired. Mirrors the two shapes callers actually
/// need: `Null` (today's `SystemHostContext` default) and `Piped` (the
/// browser-harness path in `zp-server/src/regent.rs`, which writes a script to
/// the child).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum StdinMode {
    #[default]
    Null,
    Piped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WriteMode {
    Create,
    Append,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Delete,
    Patch,
    Head,
    Options,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpawnReq {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub actor_label: String,
    pub tool_name: String,
    /// `Some` ⇒ the child's environment is exactly this set (`env_clear` first).
    /// `None` ⇒ inherit the broker's environment — which, note, is the
    /// *broker's*, not the agent's. That is the point.
    pub env_vars: Option<Vec<(String, String)>>,
    pub stdin: StdinMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WriteReq {
    pub path: PathBuf,
    pub content: Vec<u8>,
    pub mode: WriteMode,
    pub actor_label: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpReq {
    pub url: String,
    pub method: HttpMethod,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub actor_label: String,
    pub description: String,
    pub timeout_ms: Option<u64>,
    pub no_proxy: bool,
    /// Model on whose behalf the request is made, if any
    /// (EGRESS-GOVERNANCE-2026-11 §6). `default` so a broker and client on
    /// either side of this field's introduction still interoperate.
    #[serde(default)]
    pub origin_model: Option<String>,
}

/// The four verbs of §3 property 2 — plus `Ping`, which performs no effect
/// and exists so a client in shadow mode (`ZP_BROKER_REQUIRED=0`) can tell
/// whether the broker *would* have been reachable, per §7's staged rollout.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HostRequest {
    Ping,
    Spawn(SpawnReq),
    WriteFile(WriteReq),
    Http(HttpReq),
    HttpStream(HttpReq),
}

impl HostRequest {
    /// Stable short name for logs and receipts.
    pub fn verb(&self) -> &'static str {
        match self {
            HostRequest::Ping => "ping",
            HostRequest::Spawn(_) => "spawn_process",
            HostRequest::WriteFile(_) => "write_file",
            HostRequest::Http(_) => "http_request",
            HostRequest::HttpStream(_) => "http_request_streaming",
        }
    }
}

/// What the client sends. §4's envelope, with two Phase-2 honesties:
///
/// - `grant` is opaque bytes and optional. §5 (grants replace self-asserted
///   tiers) is Phase 3 work; the slot is here so the wire does not change
///   when it lands. A broker in Phase 2 ignores it and evaluates at the same
///   tier `SystemHostContext` does today.
/// - `conversation_id` is a string, optional, and carried through to the
///   receipt when present — §6's "carry the real `ConversationId`".
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub version: u32,
    pub nonce: [u8; 16],
    pub conversation_id: Option<String>,
    pub grant: Option<Vec<u8>>,
    pub request: HostRequest,
}

// ── Responses ────────────────────────────────────────────────────────────────

/// Why the broker could not take a position on the request. §7: never means
/// "proceed". Every variant resolves, on the client, to *no effect*.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnavailableReason {
    /// The audit chain could not record the gate decision (lock poisoned,
    /// append rejected, disk full). The effect was not attempted.
    ChainUnwritable { detail: String },
    /// The envelope's `version` is not [`PROTOCOL_VERSION`].
    ProtocolMismatch { got: u32, want: u32 },
    /// The frame was malformed or exceeded [`MAX_FRAME_BYTES`].
    MalformedFrame { detail: String },
    /// The broker is shutting down and will not start new work.
    ShuttingDown,
}

impl std::fmt::Display for UnavailableReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UnavailableReason::ChainUnwritable { detail } => {
                write!(f, "chain unwritable: {detail}")
            }
            UnavailableReason::ProtocolMismatch { got, want } => {
                write!(f, "protocol mismatch: got v{got}, broker speaks v{want}")
            }
            UnavailableReason::MalformedFrame { detail } => {
                write!(f, "malformed frame: {detail}")
            }
            UnavailableReason::ShuttingDown => write!(f, "broker shutting down"),
        }
    }
}

/// The effect was authorized, sealed, and attempted, and the attempt failed
/// at the OS or network — not at the gate. The pre-entry exists on the chain
/// (§6 step 3), which is what distinguishes this from `Unavailable`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FailureKind {
    /// `std::io::Error` on spawn or write. `raw_os_error` when present.
    Io { os_code: Option<i32> },
    /// `reqwest::Error`, classified by `zp_host::http_failure_kind`.
    Http { kind: String },
    /// Reachable host, no answer within the request's ceiling.
    HttpTimedOut { ceiling_ms: u64 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum EffectResult {
    Pong,
    /// Relay follows on this connection: [`SpawnEvent`] frames out,
    /// [`SpawnControl`] frames in.
    Spawned {
        pid: Option<u32>,
    },
    Written {
        bytes_written: usize,
    },
    Http {
        status: u16,
        body: Vec<u8>,
    },
    /// Relay follows on this connection: [`StreamEvent`] frames out.
    HttpStreamStarted {
        status: u16,
        headers: Vec<(String, String)>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HostResponse {
    Completed {
        gate_receipt_hash: String,
        result: EffectResult,
    },
    Denied {
        /// §4: non-optional, on denials too. The denial is on-chain before
        /// the client hears about it.
        gate_receipt_hash: String,
        reason: String,
    },
    Failed {
        gate_receipt_hash: String,
        kind: FailureKind,
        message: String,
    },
    Unavailable {
        reason: UnavailableReason,
    },
}

// ── Relay frames ─────────────────────────────────────────────────────────────

/// Broker → client, after `Completed { Spawned }`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SpawnEvent {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    /// Terminal. `code` is `None` when the child was signalled; `signal`
    /// carries the number on Unix.
    Exited {
        code: Option<i32>,
        signal: Option<i32>,
    },
    /// Terminal. The relay itself failed (pipe error, broker fault).
    RelayError(String),
}

/// Client → broker, after `Completed { Spawned }`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SpawnControl {
    Stdin(Vec<u8>),
    CloseStdin,
    Kill,
}

/// Broker → client, after `Completed { HttpStreamStarted }`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum StreamEvent {
    Chunk(Vec<u8>),
    /// Terminal, clean.
    End,
    /// Terminal. The upstream body errored mid-stream.
    Error(String),
}

// ── Framing ──────────────────────────────────────────────────────────────────

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("frame of {len} bytes exceeds the {max}-byte ceiling")]
    TooLarge { len: usize, max: usize },
    #[error("peer closed the connection")]
    Closed,
    #[error("i/o: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

/// Write one length-prefixed JSON frame.
pub async fn write_frame<W, T>(w: &mut W, msg: &T) -> Result<(), FrameError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let body = serde_json::to_vec(msg)?;
    if body.len() > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge {
            len: body.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let len = (body.len() as u32).to_be_bytes();
    w.write_all(&len).await?;
    w.write_all(&body).await?;
    w.flush().await?;
    Ok(())
}

/// Read one length-prefixed JSON frame. Returns [`FrameError::Closed`] on a
/// clean EOF *before* a length prefix — which is how a relay's peer signals
/// it has nothing more to say. EOF *inside* a frame is an `Io` error.
pub async fn read_frame<R, T>(r: &mut R) -> Result<T, FrameError>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(FrameError::Closed),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(FrameError::TooLarge {
            len,
            max: MAX_FRAME_BYTES,
        });
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok(serde_json::from_slice(&body)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_frame_round_trips() {
        let env = Envelope {
            version: PROTOCOL_VERSION,
            nonce: [7u8; 16],
            conversation_id: Some("conv-1".into()),
            grant: None,
            request: HostRequest::WriteFile(WriteReq {
                path: "/tmp/x".into(),
                content: b"hello".to_vec(),
                mode: WriteMode::Create,
                actor_label: "test".into(),
                description: "unit".into(),
            }),
        };
        let (mut a, mut b) = tokio::io::duplex(4096);
        write_frame(&mut a, &env).await.unwrap();
        let got: Envelope = read_frame(&mut b).await.unwrap();
        assert_eq!(got.version, PROTOCOL_VERSION);
        assert_eq!(got.nonce, [7u8; 16]);
        assert_eq!(got.request.verb(), "write_file");
    }

    #[tokio::test]
    async fn an_oversize_length_prefix_is_refused_before_allocation() {
        let (mut a, mut b) = tokio::io::duplex(64);
        let bogus = ((MAX_FRAME_BYTES as u32) + 1).to_be_bytes();
        a.write_all(&bogus).await.unwrap();
        let r: Result<HostResponse, _> = read_frame(&mut b).await;
        match r {
            Err(FrameError::TooLarge { len, .. }) => assert_eq!(len, MAX_FRAME_BYTES + 1),
            other => panic!("expected TooLarge, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn clean_eof_before_a_prefix_is_closed_not_io() {
        let (a, mut b) = tokio::io::duplex(64);
        drop(a);
        let r: Result<SpawnEvent, _> = read_frame(&mut b).await;
        assert!(matches!(r, Err(FrameError::Closed)));
    }

    #[tokio::test]
    async fn eof_inside_a_frame_is_an_io_error() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&10u32.to_be_bytes()).await.unwrap();
        a.write_all(b"abc").await.unwrap();
        drop(a);
        let r: Result<SpawnEvent, _> = read_frame(&mut b).await;
        assert!(matches!(r, Err(FrameError::Io(_))));
    }
}
