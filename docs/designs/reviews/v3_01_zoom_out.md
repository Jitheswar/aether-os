# AetherOS v3.0 Zoom-Out & TRIZ Review (`v3_01`)

*   **Reviewer:** `gf-zoom` (`zoom_out` + `inventive_catalyst` lenses, fresh context)
*   **Date:** 2026-12-31
*   **Reviewed Draft:** [aether-os-v3.md](../aether-os-v3.md) (pre-freeze L1–430)

## Blockers

1.  **`VcmCompact` violates the 7-state FSM and introduces an unlocked inference race** (`aether-os-v3.md:172-186`; `crates/aether-kernel/src/sched.rs:19-40, 422-436`):
    *   Allowing `VcmCompact` in `{Ready, Paused, Interrupted}` without `TurnGate` or `Inferring`, then transitioning to `Preempted` on budget exhaustion, fails `is_legal_transition` (which allows `Preempted` only from `Inferring`) and races concurrent `Ask`/trigger turns.
    *   *TRIZ Resolution*: Restrict `VcmCompact` to `Ready` agents and execute under `TurnGate` + `Ready -> Inferring -> Ready` (or `Inferring -> Preempted`) via `TurnGuard`.

## Majors

2.  **`AgentFork` couples "Independent Fork" to `parent_id = Some(source)` fate-sharing + dead `path_bounds` + `BoardAccess` gap** (`aether-os-v3.md:72, 162-168, 319`; `sched.rs:11, 450-530`; `cap.rs:640-680`; `lib.rs:256-277`):
    *   Setting `parent_id = Some(source)` causes `KillAgent(source)` to cascade-kill the fork, ties caps to `source` revocation, hits `MAX_DELEGATION_DEPTH = 4`, and leaves `path_bounds` dead for Elephant children.
    *   *Resolution*: Spawn forks as root Elephants (`parent_id = None`, lineage in audit/event metadata), drop dead `path_bounds`, and explicitly reject `BoardAccess` in `initial_scopes`.
3.  **Duplicate `TriggerManager` RAM mirror & `ApprovalManager` async waiters inside pure `Kernel`** (`aether-os-v3.md:148, 249, 258, 360-365`):
    *   Duplicating `<= 64` triggers in RAM adds dual-write drift; embedding `oneshot::Sender` channels inside pure `Kernel` mixes async RPC wakeups into the pure state machine.
    *   *Resolution*: Make `state.db` authoritative for `agent_triggers` (pure validation helpers only in `aether-kernel`), and place `ApprovalWaiters` on `DaemonCtx` beside `TurnGate` and `trigger_wake`.
4.  **`InferenceRequest::compaction_mode` leaks test-double mechanics into `InferenceProvider`** (`aether-os-v3.md:54, 179-180, 344-345`; `infer.rs:42-48, 120`):
    *   `OpenAiCompatProvider` ignores `compaction_mode`; mutating `InferenceRequest` pollutes the shared contract and cassette hashing.
    *   *Resolution*: Leave `InferenceRequest` unchanged; detect compaction in `DeterministicProvider` via `tools.is_empty()` + fixed `COMPACTION_SYSTEM_PROMPT` sentinel.
5.  **Contradictory `prepare_spawn_agent` `require_approval` attenuation rule** (`aether-os-v3.md:31, 198, 366`):
    *   Parenthetical `AttenuationViolation` on explicit `false` contradicts silent OR-upgrade because `#[serde(default)] bool` cannot distinguish omitted v1–v3 fields from explicit `false`.
    *   *Resolution*: Fail closed on `CapAttenuate` (`parent && !child`); OR-inherit on `SpawnAgent` (`req.require_approval || any_covering_parent.require_approval`).

## Nits

6.  `Scheduler::set_current_turn` already exists at `crates/aether-kernel/src/sched.rs:439-444` (only `Kernel` facade wrapper is new).
7.  `crates/aetherd/src/migrations.rs:199` (`check_existing_user_version_ro`) also calls `if !path.exists()` before `symlink_metadata(path)`.
8.  Vacuous `args_sha256` self-check on HITL resume (compare against persisted `pending_approvals` row / clarify audit digest).
9.  `OneShot { fire_at_ms: i64 }` invites client-vs-daemon clock skew; accept `delay_ms` resolved against `ctx.clock.now_ms()` in `aetherd`.
10. Remove low-level code snippets from `Technical Architecture` that duplicate `Detailed Implementation Plan`.
