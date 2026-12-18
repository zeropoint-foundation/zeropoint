//! HARNESS-SEAM-2026-08 §4 boot-time sensors (W7).
//!
//! Small, pure decision logic pulled out of `AppState::init`'s boot sequence
//! so each sensor's classification can be unit-tested without a live
//! backend, a running process, or a `std::process::exit` side effect.
//! `lib.rs` performs the actual I/O (HTTP probes, config reads) and the
//! actual boot-fatal action (`eprintln!` + `std::process::exit`); this
//! module only decides what a given observation *means*.
//!
//! See `docs/design/HARNESS-SEAM-2026-08.md` §4 for the sensor catalog and
//! §6 for the "boot-failing in production, no warn-only tier" ratification.

/// S2 ("model installed") classification.
///
/// `model_available()` (`zp-regent::inference::InferenceBackend`, the
/// W5-3c-extended probe) can answer three different things, and conflating
/// any two of them is exactly the kind of ambiguity a sensor exists to
/// remove:
///
/// - The model is confirmed present → [`S2Outcome::Verified`].
/// - The backend answered and the model is confirmed absent →
///   [`S2Outcome::Violated`] (boot-fatal per §6 — the operator configured a
///   model that does not exist).
/// - The backend could not be asked at all (network error, backend down) →
///   [`S2Outcome::Skipped`]. This is a reachability problem, not a "model
///   does not exist" finding, and treating it as either Verified (false
///   green) or Violated (false alarm on the wrong invariant) would make the
///   sensor lie about what it actually observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum S2Outcome {
    Verified,
    Violated,
    Skipped,
}

/// Classify a single `model_available()` probe result.
///
/// `Err` is carried as its rendered message rather than the original error
/// type so this stays a plain, dependency-free function — the caller in
/// `lib.rs` already has the real error for logging; this function only
/// needs to know "did the probe itself fail".
pub fn classify_model_probe(result: &Result<bool, String>) -> S2Outcome {
    match result {
        Ok(true) => S2Outcome::Verified,
        Ok(false) => S2Outcome::Violated,
        Err(_) => S2Outcome::Skipped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// HARNESS-SEAM-2026-08 S2 ("model installed"), W7. Prove the sensor is
    /// not lying: a synthetic "model absent" result must classify as
    /// Violated, and "fixing" it (the model now present) must classify
    /// clean, in the same test. The probe-failure case is checked
    /// separately since it is a distinct outcome, not a pass/fail toggle of
    /// the same condition.
    #[test]
    fn s2_classify_catches_synthetic_violation_and_clears_on_fix() {
        // Synthetic violation: backend answered, model is not in its list.
        assert_eq!(
            classify_model_probe(&Ok(false)),
            S2Outcome::Violated,
            "S2 must flag a confirmed-absent model"
        );

        // "Fix": the model is now present. Same predicate, clean result.
        assert_eq!(
            classify_model_probe(&Ok(true)),
            S2Outcome::Verified,
            "S2 must pass clean once the model is confirmed present"
        );
    }

    /// Serve one canned `/api/tags` body on an ephemeral loopback port and
    /// return the base URL. The listener comes from `zp_net::bind_loopback`,
    /// the URL from `zp_net::peer_url` — the sanctioned paths, so this test
    /// does not itself become a peer-URL pin violation.
    async fn fake_backend(models: &[&str]) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = zp_net::bind_loopback(0).await.expect("ephemeral loopback");
        let port = listener.v4.local_addr().unwrap().port();
        let body = serde_json::json!({
            "models": models.iter().map(|m| serde_json::json!({ "name": m })).collect::<Vec<_>>()
        })
        .to_string();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.v4.accept().await else {
                    break;
                };
                let body = body.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        zp_net::peer_url("127.0.0.1", port)
    }

    /// The test above proves the *classifier* handles `Ok(false)`. It passed
    /// for nine days while `Violated` was unreachable in production, because
    /// the transport failed before the classifier ever saw a backend answer.
    /// A guard whose failure path has only been fed synthetic values is a
    /// guard whose failure path is unverified — and this is the one that
    /// refuses to boot.
    ///
    /// So: the real transport (`proxy::backend_model_names_at`), a backend
    /// that genuinely answers, and the real classifier, end to end. Only the
    /// boot sequence itself is absent.
    #[tokio::test]
    async fn s2_violated_is_reachable_through_the_real_transport() {
        use crate::proxy::backend_model_names_at;
        let t = std::time::Duration::from_secs(5);
        let matches = |names: &[String], model: &str| names.iter().any(|n| n.starts_with(model));

        // Backend is up and does NOT have the configured model.
        let base = fake_backend(&["something-else:7b"]).await;
        let names = backend_model_names_at(&base, t)
            .await
            .expect("backend answered");
        let r: Result<bool, String> = Ok(matches(&names, "gemma4:26b-mlx"));
        assert_eq!(
            classify_model_probe(&r),
            S2Outcome::Violated,
            "a backend that answers without the model must reach Violated — \
             before 2026-09-09 nothing could"
        );

        // Same backend, model present.
        let base = fake_backend(&["gemma4:26b-mlx", "qwen3.6:35b-a3b"]).await;
        let names = backend_model_names_at(&base, t)
            .await
            .expect("backend answered");
        let r: Result<bool, String> = Ok(matches(&names, "gemma4:26b-mlx"));
        assert_eq!(classify_model_probe(&r), S2Outcome::Verified);

        // Nothing listening: the transport fails and that is Skipped, not
        // Violated — the distinction the old wiring could never make because
        // it was *always* this case.
        let dead = zp_net::peer_url("127.0.0.1", 1);
        let r: Result<bool, String> = backend_model_names_at(&dead, t)
            .await
            .map(|ns| matches(&ns, "gemma4:26b-mlx"));
        assert_eq!(classify_model_probe(&r), S2Outcome::Skipped);
    }

    /// A probe that never got an answer is neither a pass nor a violation —
    /// collapsing it into either would make the sensor report something it
    /// did not actually observe.
    #[test]
    fn s2_classify_distinguishes_unreachable_from_violated() {
        let outcome = classify_model_probe(&Err("connection refused".to_string()));
        assert_eq!(outcome, S2Outcome::Skipped);
        assert_ne!(
            outcome,
            S2Outcome::Violated,
            "an unreachable backend must not be reported as a confirmed-absent model"
        );
    }
}
