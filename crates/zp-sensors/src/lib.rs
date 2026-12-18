//! Event-driven sensor layer for ZeroPoint governance.
//!
//! Three sensor mechanisms, all unprivileged:
//!
//! - **kqueue `EVFILT_VNODE`** — file change notifications for governance files
//!   (`tool-ports.json`, `.zp-configure.toml`).
//! - **kqueue `EVFILT_PROC`** — process lifecycle events (exit, fork, exec) for
//!   known tool PIDs.
//! - **`listeners` crate** — periodic port scan (~1ms) for discovering new
//!   unregistered processes.
//!
//! The sensor layer emits [`SensorEvent`]s through a tokio broadcast channel.
//! Forge subscribes and activates only when an event fires — immune system
//! model, not cardiac.
//!
//! # Platform scope — read before trusting an event stream
//!
//! Two of the three mechanisms above are **kqueue**, which exists on macOS and
//! FreeBSD and nowhere else. On any other platform `kqueue` is not compiled
//! (see the `#[cfg]` on the module below) and
//! [`layer::SensorLayerHandle`]'s `watch_file`, `unwatch_file`, `watch_pid`
//! and `unwatch_pid` have **empty bodies**. They return, having registered
//! nothing.
//!
//! That is the dangerous shape: a caller cannot distinguish "watched, and
//! nothing happened" from "never watched". Only the periodic `listeners` port
//! scan survives off kqueue platforms, and it detects new processes — not file
//! changes and not process exits.
//!
//! Since 2026-09-16 each such call logs at `debug` naming the absent backend,
//! so the gap is at least visible in an operator's logs. It is still a gap.
//! `docs/design/TOOL-GOVERNANCE-LIFECYCLE-2026-07.md` §6 carries it with an
//! exit condition.

pub mod discovery;
pub mod event;
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub mod kqueue;
pub mod layer;
pub mod process;
pub mod storage;

pub use discovery::{DiscoveryConfig, KnownBinding};
pub use event::{ProcessEventKind, SensorEvent};
pub use layer::{SensorLayer, SensorLayerConfig, SensorLayerHandle};
pub use process::{gather_process_context, ProcessContext};
