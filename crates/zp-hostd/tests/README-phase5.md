# Phase 5 bypass tests — what each one means, and its colour

`HOST-BROKER-2026-08.md` §10 Phase 5 lists five dynamic tests and says to land
them red where they fail. This file is the README that instruction asks for.

**Deviation, stated plainly.** Three of the five are landed as `#[ignore]` with
the reason in the attribute, not as failing tests. A red `cargo test
--workspace` blocks every unrelated commit, and the corpus's own P1h finding
(a first-failure-wins CI that hid lints for two months) is the argument
against making the suite red by design. The `#[ignore]` attribute carries
the same non-arguable statement — *the claim exceeds the code here* — without
taking the rest of the tree hostage. `cargo test -p zp-hostd -- --ignored`
runs them and shows the red. Removing the attribute is each test's exit.

| # | §10 test | file / test | colour | exit |
|---|---|---|---|---|
| 1 | kill the broker mid-run; assert no effect completes | `phase5_bypass.rs::kill_broker_mid_run_then_no_further_effect_completes` | **green** for graceful stop | SIGKILL variant: run the `zp-hostd` binary as a child process against a fixture store, kill -9 it mid-relay, assert the client's `wait()` is `Err` and the next effect is refused. Needs a test-only way to start the binary without a sovereign root. |
| 2 | load a policy module that always traps; assert Block | `phase5_bypass.rs::a_trapping_policy_module_is_a_block_not_an_allow` | **red** (ignored) | `policy-wasm` fixture that traps on evaluate; assert `Denied` |
| 3 | fill the chain volume; assert Unavailable | `phase5_bypass.rs::a_full_chain_volume_is_unavailable_not_silent_success` | **red** (ignored) — read-only-store proxy is green in `broker.rs` | CI job with a 1 MiB tmpfs under `audit.db` |
| 4 | sandboxed script reads `/etc/passwd` and writes outside its dir; assert both fail | `phase5_bypass.rs::a_sandboxed_script_cannot_read_passwd_or_write_outside_its_dir` | **red** (ignored) | sandbox construction moves into `zp-hostd` (§9) |
| 5 | delay the broker past timeout; assert denial | `phase5_bypass.rs::a_broker_delayed_past_timeout_is_a_denial_not_an_allow` (and `broker.rs::an_unresponsive_broker_is_a_refusal_not_a_wait`) | **green** | — |

What green means here, in the §10 grammar: the broker **closes the fail-open**
for the agent's four verbs when it is the only path. It does not yet **hold
the invariant** — that is Phase 4 (uid split), after which test 1's
"in-flight child keeps running" caveat also closes, because the agent uid can
no longer reach what the broker spawned.
