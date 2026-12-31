# AetherOS v3.0 Concepts Brief

*   **Author:** Jitheswar
*   **Date:** 2026-12-31
*   **Status:** Finalized (Frozen into [aether-os-v3.md](./aether-os-v3.md) — see [v3_04_resolution.md](./reviews/v3_04_resolution.md))
*   **Target Spec:** [aether-os-v3.md](./aether-os-v3.md)

--------------------------------------------------------------------------------

## Overview

AetherOS v3.0 extends the v2.0 cooperative multi-agent daemon into a recoverable, operator-governed, event-driven agent runtime across the existing five acyclic Rust crates (`aether-proto`, `aether-sandbox`, `aether-kernel`, `aetherd`, `aether-cli`). It bumps workspace crate versions from `2.0.0` to `3.0.0`, introduces zero new external Cargo dependencies, preserves backward compatibility with v0.1 (`protocol_version = 1`), v1.0 (`2`), and v2.0 (`3`) clients and `state.db` schemas (`user_version = 0..=2 -> 3`), and keeps all verification offline.

The v3.0 milestone groups four cohesive pillars:

1.  **Reversible Execution & Deterministic VCM Compaction**: Zero-copy point-in-time agent checkpoints, linear rewind, independent root-Elephant forks, operator-invoked tool-group-aligned Zone 1 compaction executed under `TurnGate` with lossless raw archival, and persisted per-agent token calibration (`chars_per_token_milli`).
2.  **Human-in-the-Loop (HITL) Capability Approval Gates**: Per-capability `require_approval` gating with fail-closed attenuation monotonicity, turn-generation-guarded suspend-release-reacquire `TurnPermit` handling, dual-cap revocation tracking, SHA-256 canonical argument binding, strict secret redaction, and `SubscribeEvents`-driven approval workflows.
3.  **Bounded Autonomous Triggers**: Durable `Interval`, `OneShot` (`delay_ms`), and `SwarmMention` triggers persisted authoritatively in `state.db` and executed by a single in-daemon scheduler (`trigger_wake: Arc<Notify>`) through existing `TurnGate` priorities, capabilities, token budgets, and HITL approval gates.
4.  **Internal `aetherd` Modularization, Protocol v4, `state.db` v3, Telemetry & CLI**: Splitting the 6,133-LOC `crates/aetherd/src/daemon.rs` monolith into focused internal submodules with a thin `protocol.rs` router before feature work, bumping to `PROTOCOL_VERSION = 4` and `STATE_SCHEMA_VERSION = 3`, fixing symlink-check inconsistencies (`daemon.rs:480`, `lib.rs:227`, `migrations.rs:199`), adding 10 split Prometheus metrics (39 total), and shipping full `aether` CLI coverage.

--------------------------------------------------------------------------------

## Starting Point (v2.0 Baseline)

AetherOS v2.0 (`28,561` `src/*.rs` LOC; `33,279` total workspace LOC; 132 passing tests; 0 warnings) ships:

*   Hardened Linux x86_64 confinement (`openat2`, `bwrap --unshare-all --unshare-user --disable-userns --cap-drop ALL`, 53-instruction cBPF seccomp filter denying 45 syscalls, `systemd-run --user --scope` cgroup v2 quotas, composed startup probe).
*   Protocol v3 (`1..=3` via two-phase `RawRequestHeader`), 9 `CapabilityScope` variants (`FsRead`, `FsWrite`, `Exec`, `SemFsQuery`, `Infer`, `Net` with opt-in mutating methods, `SemFsWrite`, `Delegate` with `[Goldfish, Elephant]`, `BoardAccess`), 41 `SyscallRequest` and 37 `ResponsePayload` variants.
*   Cooperative multi-agent execution: metadata-only `SwarmManager` + `state.db` v2 Swarm Board IPC with `Notify` long-poll, parallel `DelegateSwarm` (`1..=8` Goldfish workers in a drop-safe `JoinSet` supervisor), cancel-safe priority-weighted starvation-free `TurnGate` (`AGING_THRESHOLD = 4`), and bounded delegation depth (`MAX_DELEGATION_DEPTH = 4`).
*   3-zone VCM paging with two-phase N8 persistence, `semfs.db` FTS5 + 256-dim hashed-ngram hybrid search, SSRF-proof HTTP egress, `VACUUM INTO` backups with FD-pinned verification and two-phase atomic restore, RFC 2104 HMAC-SHA256 audit checkpoints, and 29 Prometheus metrics.

Five concrete gaps limit long-horizon operation, safety governance, and maintainability in v2.0:

1.  **Irreversible Zone 1 history and silent eviction amnesia (`crates/aether-kernel/src/vcm.rs`)**: Zone 1 is strictly append-only. Operators cannot checkpoint an Elephant before a risky sequence, rewind a bad trajectory, or fork a second branch from a known prefix. When Zone 0 + Zone 1 approaches `effective_limit`, `evict_lowest_zone1_group` drops old pages without summarizing them, and `chars_per_token_milli` calibration is RAM-only and resets to `4000` on every restart.
2.  **Binary capability authorization (`crates/aether-kernel/src/cap.rs`, `daemon.rs`)**: A granted capability either executes immediately or is denied. There is no kernel-enforced human approval gate for high-impact actions during autonomous `Ask` turns (`Exec`, `FsWrite`, mutating `Net`, `DelegateSwarm`) that suspends execution and resumes only after explicit operator approval.
3.  **Purely reactive execution model (`crates/aetherd/src/daemon.rs`, `sched.rs`)**: Agents only execute when an external UDS client invokes `Ask` or `Delegate*`. Agents cannot wake on durable timers or Swarm Board `@mentions` without an external polling loop.
4.  **Monolithic daemon file (`crates/aetherd/src/daemon.rs`)**: At 6,133 LOC (21.5% of `src/*.rs`), `daemon.rs` combines boot wiring, `MonotonicClock`, UDS framing, a 1,210-LOC `dispatch_syscall`, a 650-LOC `handle_ask_inner`, a 659-LOC `run_ask_tool`, swarm/delegation supervisors, and backup RPCs. Adding v3.0 features directly to this file would push it past 8,000 LOC.
5.  **Minor hardening and documentation drift**: `daemon.rs:480`, `lib.rs:227`, and `migrations.rs:199` call `.exists()` (which follows symlinks, unlike `backup.rs` which uses `symlink_metadata().is_ok()`), `state.rs:497` omits the terminal-state guard in `update_agent_turn_budget_and_state`, `insert_*_row` uses `INSERT OR REPLACE` (which performs `DELETE` + `INSERT` under `foreign_keys = ON`), and `README.md` retains stale v1.0 crate summaries in its lower sections.

--------------------------------------------------------------------------------

## Design Lens

*   **Preserve the strictly acyclic 5-crate DAG**:
    *   `aether-proto` -> *(none)*
    *   `aether-sandbox` -> *(none)*
    *   `aether-kernel` -> `aether-proto` (zero filesystem/network I/O)
    *   `aetherd` -> `aether-proto`, `aether-sandbox`, `aether-kernel`
    *   `aether-cli` -> `aether-proto`, `aether-sandbox` *(dev-dep only: `aetherd`)*
*   **Zero new external Cargo dependencies**: Bump workspace crate versions `2.0.0 -> 3.0.0` only. `git diff Cargo.lock` must show only the five workspace crate version changes. Reuse `tokio::sync::{Notify, oneshot}`, `tokio::time`, `tokio::task::JoinSet`, `sha2::Sha256`, `rusqlite`, `serde`, `serde_json`, `uuid`, and `clap`.
*   **Single source of truth & explicit lock hierarchy**: `state.db` is authoritative for checkpoints, pending approvals, and triggers (no duplicate `TriggerManager` RAM mirror in `Kernel`; `ApprovalWaiters` lives on `DaemonCtx` beside `TurnGate`). Lock hierarchy: `ctx.mutation_lock` (async) -> short `std::sync::Mutex<Kernel>` -> `spawn_blocking` SQLite / `audit` -> short `std::sync::Mutex<Kernel>` commit. `std::sync::Mutex<Kernel>` is never held across `.await` or `spawn_blocking`; `ctx.mutation_lock` is never held across inference, `bwrap`, HTTP egress, `TurnGate::acquire`, or HITL approval waits.
*   **UDS-only control plane & Goldfish isolation**: Keep the `0600` UDS + `SO_PEERCRED` trust boundary. Goldfish agents remain barred from `FsWrite`, `Exec`, `SemFsWrite`, `Delegate`, mutating `Net`, checkpoint/rewind/fork operations, `VcmCompact`, and autonomous triggers. Goldfish capabilities derived from a `require_approval = true` parent preserve `require_approval = true` and fail closed inside nested delegation rather than deadlocking `TurnGate`.
*   **Backward compatibility & fail-closed defaults**: `PROTOCOL_VERSION = 4` (`1..=4` accepted), `STATE_SCHEMA_VERSION = 3` (`0/1/2 -> 3` transactional with frozen v1 `STATE_SCHEMA` and `PRAGMA table_info`-guarded `ALTER TABLE`s), `#[serde(default)]` on all new wire fields (`AgentInfo` unchanged).
*   **Offline testability**: Every v3.0 primitive is exercised end-to-end under `cargo test --workspace` using `DeterministicProvider` (detecting compaction via `tools.is_empty()` + `COMPACTION_SYSTEM_PROMPT` sentinel without altering `InferenceRequest`) and in-process harnesses.

--------------------------------------------------------------------------------

## Analysis (Inventive Transforms & Trade-Offs)

1.  **Rewind vs. Repeated VCM Compaction (`order_key` & `semfs.db` Consistency)**: Keep `vcm_pages.seq` strictly monotonic, add nullable `summary_covers_until_seq INTEGER`, compute `last_source_seq = max(p.order_key().0)` across compacted pages (preventing double-compaction chronology inversion), and use uniform `VcmPage::order_key() = (summary_covers_until_seq.unwrap_or(seq), seq)` across `assemble_messages`, `evict_lowest_zone1_group`, `inspect`, and `restore_agent_pages`. Add `SemFsStore::delete_vcm_pages` to purge both deleted (`seq > cutoff_seq`) and un-evicted (`1 -> 0`) pages on rewind.
2.  **`VcmCompact` FSM Integrity & Independent `AgentFork`**: Restrict `VcmCompact` to `Ready` `Elephant` agents executed under `TurnGate` + `Ready -> Inferring -> Ready` (or `Inferring -> Preempted`) via `TurnGuard`, honoring the existing 7-state FSM without unlocked inference races. Spawn `AgentFork` as an independent root `Elephant` (`parent_id = None`, lineage in audit/event metadata, no fate-sharing on `KillAgent(source)`), drop dead `path_bounds`, reject `BoardAccess`, copy Zone 0 + Zone 1 prefix with fresh `PageId`s, and index copied evicted pages into `semfs.db`.
3.  **HITL `TurnPermit` Deadlock, `turn_gen` Ownership & `PauseAgent` Tool-Group Closure**: Keep `AgentState::WaitingTool` (no multi-FK SQLite table rebuild). Thread `&mut Option<TurnPermit>` into `run_ask_tool` and fail closed if a nested Goldfish (`permit.is_none()`) hits `require_approval = true`. Stamp turns, `TurnGuard`, and `pending_approvals` with monotonic `turn_gen: u64`; close any open `tool_group_id` and cancel `Pending` approvals atomically inside `PauseAgent` (`persist_pause_agent`), and guard all `handle_ask_inner` cancel paths and async `TurnGuard` DB cleanup by `turn_gen`.
4.  **Fail-Closed Dual-Cap Aggregation, Canonical Hashing & Redaction**: Store `require_approval` on `CapabilityRecord` (`CapAttenuate` fails closed on `parent && !child`; `SpawnAgent` OR-inherits for v1–v3 compat). Aggregate `require_approval` as logical OR across all matching/required caps (`FsRead` + `SemFs*`, `Infer`, `recall_query`), watch all participating cap tokens, and re-run `resolve_tool_cap_with_approval` + verify persisted `pending_approvals` row on resume. Compute `args_sha256` post-canonicalization with an explicit secret-redaction allowlist (`<= 512` B), drop redundant `ApprovalWait`, and enforce atomic single-use `ApprovalDecide`.
5.  **Autonomous Trigger Wakeups, Coalescing & Shutdown Drain**: Single `trigger_wake: Arc<Notify>` nudged on `commit_swarm_post`, trigger CRUD, trigger task exit, and every transition back to `Ready`; track `in_flight_agents: HashSet<AgentId>` to prevent duplicate dispatch; include `SwarmMention` cooldown and failure-backoff deadlines in `earliest_deadline`; use `OneShot { delay_ms }` resolved on daemon `MonotonicClock`; re-verify active membership + `BoardAccess(can_read=true)` at fire time; drain `TriggerScheduler` and trigger tasks in `start_daemon`'s accept task before `save_last_seen_ms` and `audit.shutdown()`.
6.  **Storage Integrity & Stage 0 Modularization**: Convert `insert_*_row` to `ON CONFLICT(...) DO UPDATE`, fix `.exists()` symlink checks in `daemon.rs:480`, `lib.rs:227`, and `migrations.rs:199`, add terminal-state guard in `state.rs:497`, and split `daemon.rs` upfront into domain submodules with a thin `protocol.rs` router.

--------------------------------------------------------------------------------

## Goals vs. Non-Goals

See [AetherOS v3.0 Specification — Goals & Non-Goals](./aether-os-v3.md#goals--non-goals) for the frozen scope boundary.

--------------------------------------------------------------------------------

## Alternatives Weighed

All rejected alternatives (Landlock LSM, cross-agent CoW `vcm_pages`, per-scope `require_approval`, `AgentState::WaitingApproval`, `ApprovalWait` RPC + `vcm_compact` LLM tool, nested Goldfish HITL suspension, `InferenceRequest::compaction_mode`, `parent_id = Some(source)` fate-sharing forks, duplicate `TriggerManager` RAM mirror + `ApprovalManager` inside pure `Kernel`, external cron/systemd timers, and keeping `daemon.rs` monolithic) are documented inline in [AetherOS v3.0 Specification — Alternatives Considered](./aether-os-v3.md#alternatives-considered).

--------------------------------------------------------------------------------

## Key Decisions & Staging

All architectural decisions are frozen in [aether-os-v3.md](./aether-os-v3.md) and traced across [v3_04_resolution.md](./reviews/v3_04_resolution.md). Implementation proceeds sequentially through Stage 0 (mechanical `daemon/` split + hardening fixes) followed by Waves 1–4 (`proto+kernel`, `daemon`, `cli`, offline E2E verification).
