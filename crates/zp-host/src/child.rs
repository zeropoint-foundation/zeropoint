//! `HostChild` — the spawned-process handle `HostContext::spawn_process`
//! returns, whether the child lives in this process or in the broker.
//!
//! Before the broker, `SpawnResult.child` was a bare `tokio::process::Child`.
//! A `Child` cannot cross a socket: the broker is the parent, the broker
//! reaps it, and the broker holds the pipes. So the handle becomes a small
//! abstraction with the same surface callers already use —
//! `stdout.take()`, `stderr.take()`, `stdin.take()`, `wait().await`,
//! `kill().await`, `id()` — backed either by a local `Child` or by a relay
//! over the broker connection.
//!
//! The two existing callers (`execution-engine/src/executor.rs`,
//! `zp-server/src/exec_ws.rs`) use exactly that surface and nothing else.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Exit status with the two things callers read: `code()` and `success()`.
/// `signal()` is populated on Unix when the child was killed by a signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostExitStatus {
    code: Option<i32>,
    signal: Option<i32>,
}

impl HostExitStatus {
    pub fn new(code: Option<i32>, signal: Option<i32>) -> Self {
        Self { code, signal }
    }
    pub fn code(&self) -> Option<i32> {
        self.code
    }
    pub fn signal(&self) -> Option<i32> {
        self.signal
    }
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }
}

impl From<std::process::ExitStatus> for HostExitStatus {
    fn from(s: std::process::ExitStatus) -> Self {
        #[cfg(unix)]
        let signal = {
            use std::os::unix::process::ExitStatusExt;
            s.signal()
        };
        #[cfg(not(unix))]
        let signal = None;
        Self {
            code: s.code(),
            signal,
        }
    }
}

/// Boxed async reader for a child's stdout or stderr.
pub struct HostPipeReader(Pin<Box<dyn AsyncRead + Send>>);

impl HostPipeReader {
    pub fn new<R: AsyncRead + Send + 'static>(r: R) -> Self {
        Self(Box::pin(r))
    }
}

impl AsyncRead for HostPipeReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.0.as_mut().poll_read(cx, buf)
    }
}

/// Boxed async writer for a child's stdin.
pub struct HostPipeWriter(Pin<Box<dyn AsyncWrite + Send>>);

impl HostPipeWriter {
    pub fn new<W: AsyncWrite + Send + 'static>(w: W) -> Self {
        Self(Box::pin(w))
    }
}

impl AsyncWrite for HostPipeWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.as_mut().poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.as_mut().poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.as_mut().poll_shutdown(cx)
    }
}

/// The lifecycle half of a child: wait and kill. Implemented by the local
/// `tokio::process::Child` wrapper and by the broker relay.
#[async_trait::async_trait]
pub trait ChildControl: Send {
    fn id(&self) -> Option<u32>;
    async fn wait(&mut self) -> io::Result<HostExitStatus>;
    async fn kill(&mut self) -> io::Result<()>;
}

/// The handle. Field names match `tokio::process::Child` so call sites that
/// `take()` the pipes read unchanged.
pub struct HostChild {
    pub stdin: Option<HostPipeWriter>,
    pub stdout: Option<HostPipeReader>,
    pub stderr: Option<HostPipeReader>,
    control: Box<dyn ChildControl>,
}

impl HostChild {
    pub fn new(
        stdin: Option<HostPipeWriter>,
        stdout: Option<HostPipeReader>,
        stderr: Option<HostPipeReader>,
        control: Box<dyn ChildControl>,
    ) -> Self {
        Self {
            stdin,
            stdout,
            stderr,
            control,
        }
    }

    /// Wrap a locally spawned child. Takes the pipes off the `Child` so the
    /// handle owns them; `wait`/`kill` go to the `Child` itself.
    pub fn from_local(mut child: tokio::process::Child) -> Self {
        let stdin = child.stdin.take().map(HostPipeWriter::new);
        let stdout = child.stdout.take().map(HostPipeReader::new);
        let stderr = child.stderr.take().map(HostPipeReader::new);
        Self::new(stdin, stdout, stderr, Box::new(LocalChild(child)))
    }

    pub fn id(&self) -> Option<u32> {
        self.control.id()
    }

    pub async fn wait(&mut self) -> io::Result<HostExitStatus> {
        self.control.wait().await
    }

    pub async fn kill(&mut self) -> io::Result<()> {
        self.control.kill().await
    }
}

struct LocalChild(tokio::process::Child);

#[async_trait::async_trait]
impl ChildControl for LocalChild {
    fn id(&self) -> Option<u32> {
        self.0.id()
    }
    async fn wait(&mut self) -> io::Result<HostExitStatus> {
        self.0.wait().await.map(HostExitStatus::from)
    }
    async fn kill(&mut self) -> io::Result<()> {
        self.0.kill().await
    }
}
