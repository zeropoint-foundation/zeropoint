//! When did this process last forward a *real* inference?
//!
//! One process-wide fact, one place that holds it. The proxy — the choke
//! point every inference passes through, the Regent's and the officers' and
//! the tools' — notes each inference-path forward. The Regent's background
//! monitor reads it to decide whether the backend is quiet enough to start
//! a model-evaluation sweep.
//!
//! # Why this exists
//!
//! Until 2026-09-10 the monitor's notion of "idle" was `last_operator_input`:
//! seconds since the operator typed. Nothing else fed it. So the evaluation
//! sweep — which loads every model Ollama has, eleven on ALPHA, four of them
//! 24–27B — started whenever the operator was quiet, which is most of the
//! day, and ran three full cycles on 2026-09-09 while the Regent's own timer
//! wakes and the officers kept the backend busy the entire time. The working
//! model was evicted to make room for a self-assessment of `mistral-small3.2`
//! and reloaded when the Regent next needed it, ~15GB a swap. The heartbeat's
//! 17.7-second single-token probes were landing mid-swap.
//!
//! "Idle" now means what it says: no real inference has been forwarded for a
//! while. The operator being quiet is necessary, not sufficient.
//!
//! # What counts as real
//!
//! The sweep's own completions go through the same proxy and would note
//! themselves. So the sweep also records when it *ended*, and idleness is
//! measured from whichever is later: the last inference, or the end of the
//! last sweep. During a sweep the question is never asked (the monitor
//! refuses to start a second one), so a sweep's traffic cannot keep the
//! backend "busy" against its own successor.
//!
//! Process-wide statics have precedent here — `ollama_base_url()`,
//! `tool_lifecycle_conv_id()` — for facts that are genuinely one-per-process.
//! Threading a timestamp through `spawn_regent`'s nine arguments to reach a
//! monitor that already holds an `Arc<InferenceBackend>` would be more
//! plumbing for less clarity (P8).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Epoch milliseconds of the most recent inference-path forward. Zero until
/// the first one — which is a fact ("never inferred"), not a default.
static LAST_INFERENCE_MS: AtomicU64 = AtomicU64::new(0);

/// The model named by the most recent inference-path forward.
///
/// Added 2026-09-10, when the Regent answered "what model are you running"
/// with `qwen3:8b` and the heartbeat had been probing `gemma4:26b-mlx` once
/// a minute — the pipeline's model, not the Regent's. `ZpConfig` carries two
/// model authorities (`llm.*` for the pipeline's provider pool, `regent.*`
/// for cognition), both legitimate, and everything built the previous day
/// had aimed at the wrong one. Worse, the probe was loading a 15GB model the
/// brain did not use, every sixty seconds, and each load could evict the one
/// it did: the liveness instrument was part of the thrash it measured.
///
/// The Regent can also reconfigure itself at runtime, so even the right
/// config key is a declaration. This is the derived answer: whatever was
/// actually asked for last.
static LAST_INFERENCE_MODEL: OnceLock<Mutex<Option<String>>> = OnceLock::new();

fn model_slot() -> &'static Mutex<Option<String>> {
    LAST_INFERENCE_MODEL.get_or_init(|| Mutex::new(None))
}

/// Epoch milliseconds at which the most recent evaluation sweep finished.
static LAST_EVALUATION_ENDED_MS: AtomicU64 = AtomicU64::new(0);

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// The proxy calls this on every inference-path forward, before sending.
/// A request that then fails still counted as demand. `model` is whatever
/// the request body named; `None` if it named nothing.
pub fn note_inference(model: Option<&str>) {
    LAST_INFERENCE_MS.store(now_ms(), Ordering::Relaxed);
    if let Some(m) = model.map(str::trim).filter(|m| !m.is_empty()) {
        if let Ok(mut slot) = model_slot().lock() {
            *slot = Some(m.to_string());
        }
    }
}

/// The model most recently asked for through the proxy, if any has been.
/// `None` on a cold process — and that is the answer, not a default.
pub fn last_inference_model() -> Option<String> {
    model_slot().lock().ok().and_then(|s| s.clone())
}

/// Epoch milliseconds of the most recent inference forward that came back
/// with a success status, and the model it named.
///
/// Distinct from [`note_inference`], which counts *demand* and fires before
/// the send. The heartbeat needs the other fact: a completion the backend
/// actually produced is proof that inference works, and with that proof in
/// hand a probe adds load and no information (2026-11-15; see
/// `zp-server/src/heartbeat.rs` "Evidence before probing").
static LAST_SUCCESS_MS: AtomicU64 = AtomicU64::new(0);
static LAST_SUCCESS_MODEL: OnceLock<Mutex<Option<String>>> = OnceLock::new();

fn success_model_slot() -> &'static Mutex<Option<String>> {
    LAST_SUCCESS_MODEL.get_or_init(|| Mutex::new(None))
}

/// The proxy calls this when an inference-path forward returns 2xx.
pub fn note_inference_succeeded(model: Option<&str>) {
    note_inference_succeeded_at(now_ms(), model);
}

/// [`note_inference_succeeded`] at an explicit time, for tests.
pub fn note_inference_succeeded_at(at_ms: u64, model: Option<&str>) {
    LAST_SUCCESS_MS.store(at_ms, Ordering::Relaxed);
    if let Ok(mut slot) = success_model_slot().lock() {
        *slot = model
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .map(str::to_string);
    }
}

/// A real completion observed within the last `window_secs`: its age in
/// seconds and the model it named (`None` if the request named none).
/// `None` overall when nothing has succeeded that recently — including on a
/// cold process, where the answer is "no evidence", never "healthy".
pub fn last_success_within(window_secs: u64) -> Option<(u64, Option<String>)> {
    last_success_within_at(now_ms(), window_secs)
}

/// [`last_success_within`] against an explicit clock, for tests.
pub fn last_success_within_at(now: u64, window_secs: u64) -> Option<(u64, Option<String>)> {
    let at = LAST_SUCCESS_MS.load(Ordering::Relaxed);
    if at == 0 || at > now {
        return None;
    }
    let age_s = (now - at) / 1000;
    if age_s >= window_secs {
        return None;
    }
    let model = success_model_slot().lock().ok().and_then(|m| m.clone());
    Some((age_s, model))
}

/// The evaluation sweep calls this when it returns, cancelled or complete.
pub fn note_evaluation_ended() {
    LAST_EVALUATION_ENDED_MS.store(now_ms(), Ordering::Relaxed);
}

/// Seconds the backend has been free of real inference.
///
/// `None` means no inference has ever been forwarded by this process — a
/// cold start. Callers decide what that means; it is not silently zero and
/// not silently infinite.
pub fn backend_idle_secs() -> Option<u64> {
    backend_idle_secs_at(now_ms())
}

/// [`backend_idle_secs`] against an explicit clock, for tests.
pub fn backend_idle_secs_at(now: u64) -> Option<u64> {
    let last_inf = LAST_INFERENCE_MS.load(Ordering::Relaxed);
    let last_eval = LAST_EVALUATION_ENDED_MS.load(Ordering::Relaxed);
    if last_inf == 0 && last_eval == 0 {
        return None;
    }
    // Whichever is later marks the end of the last thing the backend did.
    // Inference after the sweep ended is real work; inference before it was
    // the sweep's own.
    let quiet_since = last_inf.max(last_eval);
    Some(now.saturating_sub(quiet_since) / 1000)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The statics are process-global, so these tests set them explicitly and
    // run against an explicit `now` rather than the wall clock.
    fn set(inf: u64, eval: u64) {
        LAST_INFERENCE_MS.store(inf, Ordering::Relaxed);
        LAST_EVALUATION_ENDED_MS.store(eval, Ordering::Relaxed);
    }

    #[test]
    fn a_cold_process_says_so_rather_than_claiming_idle_forever() {
        set(0, 0);
        assert_eq!(backend_idle_secs_at(1_000_000), None);
    }

    #[test]
    fn real_work_after_a_sweep_is_what_counts() {
        // Sweep ended at t=100s, then real inference at t=400s, asked at 430s.
        set(400_000, 100_000);
        assert_eq!(backend_idle_secs_at(430_000), Some(30));
    }

    #[test]
    fn a_sweeps_own_traffic_does_not_keep_the_backend_busy_against_its_successor() {
        // Inference at t=390s was the sweep's own; the sweep ended at t=400s.
        // Asked at 700s: idle since the sweep ended, not since its last call.
        set(390_000, 400_000);
        assert_eq!(backend_idle_secs_at(700_000), Some(300));
    }

    #[test]
    fn the_last_model_asked_for_is_remembered_and_blank_is_not_a_model() {
        note_inference(Some("qwen3:8b"));
        assert_eq!(last_inference_model().as_deref(), Some("qwen3:8b"));
        // A body with no model, or an empty one, does not erase what we knew.
        note_inference(None);
        note_inference(Some("   "));
        assert_eq!(last_inference_model().as_deref(), Some("qwen3:8b"));
        note_inference(Some("gemma4:26b-mlx"));
        assert_eq!(last_inference_model().as_deref(), Some("gemma4:26b-mlx"));
    }

    #[test]
    fn success_is_evidence_only_while_it_is_fresh() {
        // One test, sequential steps: the statics are process-global, and
        // no other test in this crate writes the success slot.
        LAST_SUCCESS_MS.store(0, Ordering::Relaxed);
        assert_eq!(
            last_success_within_at(1_000_000, 60),
            None,
            "cold: no evidence"
        );

        note_inference_succeeded_at(1_000_000, Some("qwen3:8b"));
        assert_eq!(
            last_success_within_at(1_030_000, 60),
            Some((30, Some("qwen3:8b".to_string())))
        );
        assert_eq!(
            last_success_within_at(1_060_000, 60),
            None,
            "stale at the window"
        );

        // A request that named no model is still evidence; it just says less.
        note_inference_succeeded_at(2_000_000, None);
        assert_eq!(last_success_within_at(2_001_000, 60), Some((1, None)));

        // A timestamp from the future (clock step) is not evidence.
        note_inference_succeeded_at(5_000_000, Some("m"));
        assert_eq!(last_success_within_at(4_000_000, 60), None);
    }

    #[test]
    fn inference_with_no_sweep_ever_is_measured_from_the_inference() {
        set(50_000, 0);
        assert_eq!(backend_idle_secs_at(65_000), Some(15));
    }
}
