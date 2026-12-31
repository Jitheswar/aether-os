# aether-kernel

## Overview

`aether-kernel` (v3.0.0) contains the pure in-process kernel logic for AetherOS v3.0, depending only on `aether-proto` within the workspace. It performs no direct filesystem, SQLite, or HTTP I/O; persistence and live inference are abstracted behind `ContextSwapStore`, `CassetteStore`, and `InferenceProvider`. All in-memory kernel state is owned by the `Kernel` facade. `state.db` remains the single source of truth for checkpoints, pending approvals, triggers, and swarm posts.

## File Map

| File | Responsibility |
| :--- | :--- |
| `src/lib.rs` | `Kernel` facade, `KernelError` (+ `to_error_code()`), `SpawnAgentParams` (with `require_approval`), `PreparedSpawn`, `KillAgentResult`, protected-path overlap checks, two-phase `prepare_*`/`commit_*` methods (with `prepare_attenuate_cap` rejecting `Terminated \| Preempted` and `prepare_spawn_agent` OR-inheriting `require_approval`), `resolve_tool_cap_with_approval`, `resolve_infer_cap_with_approval`, `start_turn` / `current_turn_gen` / `set_current_turn`, VCM checkpoint/rewind/fork/compaction facade methods, `restore_state` (taking `agent_calibrations`), and `event_notify`. |
| `src/cap.rs` | `CapabilityTable`, `DerivedCapability` (with `require_approval`), `ResolvedToolCap { cap_id, watched_cap_ids, require_approval }`, `validate_net_host`, `MAX_NET_RESPONSE_BYTES`, `MAX_DELEGATE_CHILDREN = 32`, `BoardAccess`, `Net.allowed_methods`, `Delegate.allow_roles`, monotonic `scope_is_subset`, `attenuate_goldfish_readonly` (OR-merges `require_approval` and clamps TTL to `min(existing_exp, parent_exp)` when switching to a gated parent), TTL validation (`1..=2_592_000` s), cascading BFS revocation, per-`CapId` `CancellationToken`s, `resolve_tool_cap`, `resolve_tool_cap_with_approval` (`"semfs_query" \| "recall_query"` dual-cap OR logic + lexical `normalize_abs_no_parent` for combined `root.join(rel_path)` targets), and `resolve_infer_cap_with_approval`. |
| `src/vcm.rs` | 3-zone `VcmManager`, `VcmPage` (with `#[serde(default)] summary_covers_until_seq: Option<u64>` and `order_key() -> (u64, u64)`), adaptive persisted `chars_per_token_milli` EMA calibration (`[1000, 8000]`), `PreparedVcmAppend`, atomic tool-group eviction keyed by `(priority, order_key())`, `verify_tool_groups_complete`, `missing_tool_call_ids_for_open_group`, `snapshot_checkpoint_data`, `apply_rewind_pages`, `snapshot_fork_pages`, `prepare_compaction_prefix`, `prepare_commit_compaction`, `commit_compaction`, and Zone 2 fault-in. |
| `src/sched.rs` | Cooperative `Scheduler`, 7-state `is_legal_transition`, `MAX_AGENTS = 128`, `MAX_DELEGATION_DEPTH = 4` with cycle-safe `delegation_depth`, per-agent monotonic `turn_gen: u64` (`start_turn -> (CancellationToken, u64)`, `current_turn_gen`), `set_current_turn`, surviving-ancestor refund walk in `kill_cascade`, and cancel-safe priority-ordered starvation-free `TurnGate` (`AGING_THRESHOLD = 4`, `DEFAULT_TURN_PRIORITY = 128`, `MAX_TURN_WAITERS = 128`). |
| `src/trigger.rs` | Pure trigger bounds/constants and creation validation (zero in-memory trigger mirror): `MAX_TRIGGERS = 64`, `MAX_TRIGGERS_PER_AGENT = 16`, `DEFAULT_MIN_TRIGGER_INTERVAL_MS = 1_000`, `DEFAULT_MIN_TRIGGER_COOLDOWN_MS = 1_000`, `DEFAULT_TRIGGER_MAX_FIRES = 100`, `MAX_TRIGGER_MAX_FIRES = 10_000`, `DEFAULT_TRIGGER_MAX_STEPS = 4`, `MAX_TRIGGER_MAX_STEPS = 8`, `MAX_CONSECUTIVE_TRIGGER_FAILURES = 3`, `MAX_TRIGGER_PROMPT_BYTES = 4_096`, `MAX_TRIGGER_NAME_LEN = 128`, `MAX_TRIGGER_MENTION_TAG_LEN = 64`, `ValidatedTriggerCreate`, `validate_mention_tag`, `compute_initial_next_fire_ms`, and `validate_trigger_create`. |
| `src/swarm.rs` | Metadata-only `SwarmManager` (`MAX_SWARMS = 64`, `MAX_SWARM_MEMBERS = 32`, `MAX_SWARM_POSTS = 10_000`, `MAX_SWARM_POST_BYTES = 16_384`), per-swarm `Arc<Notify>`, `merge_and_extract_mentions`, write-ahead `prepare_*`/`commit_*`/`restore_active`, and `remove_agents_from_all_swarms`. Post bodies live exclusively in `state.db`. |
| `src/ipc.rs` | Bounded `KernelEventBus` ring buffer (`DEFAULT_EVENT_CAPACITY = 256`) with `dropped_before_seq` tracking and `Arc<tokio::sync::Notify>`. |
| `src/infer.rs` | `InferenceProvider` / `CassetteStore` traits, `COMPACTION_SYSTEM_PROMPT`, `SWARM_MENTION_BEGIN` / `SWARM_MENTION_END`, `strip_untrusted_swarm_blocks`, `DeterministicProvider`, `CassetteProvider`, and `InMemoryCassetteStore`. |

## Key v3.0 Semantics

- **HITL Capability Resolution & Attenuation (`src/cap.rs`, `src/lib.rs`)**:
  - `prepare_attenuate_cap` rejects `AgentState::Terminated | AgentState::Preempted` targets and fails closed with `AttenuationViolation` if `parent.require_approval && !require_approval`.
  - `prepare_spawn_agent` OR-inherits `require_approval` from covering parent caps (preferring a gated `parent_cap_id`).
  - `attenuate_goldfish_readonly` OR-merges `require_approval` when deduplicating identical scopes and clamps `expires_at_ms = existing_exp.min(parent_exp)` when switching `parent_cap_id` to a gated parent so TTLs remain monotonic.
  - `resolve_tool_cap_with_approval` returns `ResolvedToolCap { cap_id, watched_cap_ids, require_approval }` OR-aggregating all matching/dual caps (including `"semfs_query" | "recall_query"` dual `FsRead` + `SemFsQuery` logic and lexically normalized `root.join(rel_path)` paths for `FsRead`/`FsWrite` multi-cap checks).
  - `resolve_infer_cap_with_approval` picks the active `Infer` cap with highest `max_tokens_per_turn` (breaking ties by `require_approval = true`, then `cap_id` asc) and OR-aggregates `require_approval` across all active `Infer` caps.
- **Uniform VCM Ordering & Compaction (`src/vcm.rs`)**:
  - `VcmPage::order_key()` returns `(self.summary_covers_until_seq.unwrap_or(self.seq), self.seq)`. `zone1` stays sorted by `order_key()` across `restore_agent_pages`, `assemble_messages`, `inspect`, and eviction (`(priority, order_key())`).
  - Constants: `DEFAULT_COMPACT_PRESERVE_PAGES = 4`, `MIN_COMPACT_SOURCE_PAGES = 2`, `MIN_COMPACT_SUMMARY_TOKENS = 16`.
  - `verify_tool_groups_complete` guards checkpoint/uncheckpointed fork/compaction boundaries; `missing_tool_call_ids_for_open_group` supports atomic `PauseAgent` open tool-group closure.
- **Turn Ownership (`src/sched.rs`)**:
  - `Scheduler::start_turn` increments a per-agent `turn_gen: u64` on every `Ready -> Inferring` start so stale cancellation handlers and `TurnGuard` drops never mutate a subsequent turn.
- **Prompt-Injection-Safe Inference (`src/infer.rs`)**:
  - `strip_untrusted_swarm_blocks` strips all `SWARM_MENTION_BEGIN`..`SWARM_MENTION_END` blocks (and fails closed by stripping unclosed blocks to EOF) before `DeterministicProvider` directive parsing and response echoing.
  - `DeterministicProvider` detects `req.tools.is_empty()` + `req.messages[0].content == COMPACTION_SYSTEM_PROMPT` and emits `"compacted:vcm:pages=<count>:sha256=<first16hex>"` (clamped to `req.max_tokens`).
- **Pure Trigger Validation (`src/trigger.rs`)**:
  - Validates `[A-Za-z0-9_-]{1,64}` mention tags, `OneShot { delay_ms > 0, max_fires == 1 }`, prompt byte caps, step/fire bounds, and monotonic `compute_initial_next_fire_ms` without holding any daemon state.

## Invariants

- Pure crate: zero filesystem, SQLite, or network I/O; no async approval channels or trigger mirrors live inside `Kernel`.
- Goldfish agents remain barred from `FsWrite`, `Exec`, `SemFsWrite`, `Delegate`, and mutating `Net` methods.
- `require_approval` is strictly monotonic across attenuation and lineage.
- `turn_gen` strictly increases per `Ready -> Inferring` start; `order_key()` preserves chronological Zone 1 ordering across repeated compactions.

## Side Effects

- Mutates only in-memory `Kernel` structs (`CapabilityTable`, `VcmManager`, `Scheduler`, `SwarmManager`, `KernelEventBus`) and notifies Tokio `Notify` / `CancellationToken` handles.

## Dependencies

- Workspace: `aether-proto`.
- External: `serde`, `serde_json`, `thiserror`, `uuid`, `sha2`, `hex`, `tokio` (`sync`, `time`), `tokio-util`, `tracing`.

## Verification

- Run: `cargo test -p aether-kernel` (47 passed)
