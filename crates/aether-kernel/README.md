# aether-kernel

## Overview

`aether-kernel` contains the pure in-process kernel logic for AetherOS v0.1, depending only on `aether-proto` within the workspace. It performs no direct filesystem, SQLite, or HTTP I/O; persistence and live inference are abstracted behind `ContextSwapStore`, `CassetteStore`, and `InferenceProvider`. All in-memory kernel state is owned by the `Kernel` facade.

## File Map

| File | Responsibility |
| :--- | :--- |
| `src/lib.rs` | `Kernel` facade, `KernelError` (+ `to_error_code()`), `SpawnAgentParams`, `PreparedSpawn`, `KillAgentResult`, protected-path overlap checks, and two-phase `prepare_*`/`commit_*` methods for write-ahead persistence. |
| `src/cap.rs` | `CapabilityTable`, monotonic subset checking (`scope_is_subset`), `attenuate_goldfish_readonly`, TTL validation (`1..=2_592_000` s), cascading BFS revocation (`revoke_cascade`), per-`CapId` `CancellationToken`s, and LLM-facing `resolve_tool_cap`. |
| `src/vcm.rs` | 3-zone `VcmManager`, `estimate_tokens`, `effective_limit`, `truncate_to_tokens`, `ContextSwapStore` trait, `InMemorySwapStore`, atomic tool-group eviction, and Zone 2 fault-in. |
| `src/sched.rs` | Cooperative `Scheduler`, 7-state `is_legal_transition`, `MAX_AGENTS = 128`, child token-budget escrow and refunds, cascading `kill_cascade`, and FIFO `TurnGate` semaphore. |
| `src/ipc.rs` | Bounded `KernelEventBus` ring buffer (`DEFAULT_EVENT_CAPACITY = 256`) tracking `dropped_before_seq` on overflow. |
| `src/infer.rs` | `InferenceProvider` and `CassetteStore` traits, `DeterministicProvider` (`[[sleep_ms:...]]`, `[[tokens:...]]`, `[[tool:name:{...}]]`), `CassetteProvider` (`Record`/`Replay`), and `InMemoryCassetteStore`. |

## `Kernel` Facade

`Kernel::new(protected_paths)` wraps `CapabilityTable`, `VcmManager`, `Scheduler`, `KernelEventBus`, and the canonicalized `protected_paths` denylist with no internal locks (`aetherd` guards it with a short-lived `Arc<std::sync::Mutex<Kernel>>`).

Write-ahead mutations (`prepare_spawn_agent`/`commit_spawn_agent`, `prepare_grant_cap`/`commit_cap`, `prepare_attenuate_cap`/`commit_cap`) validate all invariants without mutating state so `aetherd` can persist to `state.db` and flush `audit.db` before committing in memory.

`validate_protected_path` rejects any path that equals, descends from, or is an ancestor of a protected daemon path (`path.starts_with(prot) || prot.starts_with(path)`), returning `KernelError::SandboxDenied`. For `CapabilityScope::Exec`, `validate_scope_structure` also rejects any `allowed_bin` inside `rw_binds` and requires `workdir` to start with at least one path in `ro_binds` or `rw_binds`.

## Elephant vs. Goldfish Isolation

`AgentRole` is enforced directly inside `Kernel::prepare_spawn_agent`, `prepare_grant_cap`, `prepare_attenuate_cap`, and `Scheduler::check_spawn_eligibility`:

- **`AgentRole::Elephant`**: Persistent agent with Zone 1 history across turns and restarts. Root Elephants (`parent_id = None`) receive validated `initial_scopes`. Child Elephants (`parent_id = Some(pid)`) require an `Elephant` parent (a `Goldfish` cannot spawn an `Elephant`), must satisfy `scope_is_subset` against active parent capabilities, and escrow `token_budget` from the parent's remaining budget.
- **`AgentRole::Goldfish`**: Fresh-context read-only child. Must specify `parent_id`.
  - Starts with strictly empty Zone 1 (`AppendOnlyHistory`, `0` pages) and no access to the parent's history.
  - Only `FsRead`, `SemFsQuery`, and `Infer` are permitted (`is_goldfish_allowed_scope`). `FsWrite` and `Exec` are rejected with `KernelError::AttenuationViolation` both on spawn and on post-spawn `CapGrant` / `CapAttenuate`.
  - With empty `initial_scopes`, `attenuate_goldfish_readonly` derives active read-only capabilities from the parent, strips `FsWrite`/`Exec`, skips revoked/expired entries, narrows path scopes to optional `path_bounds`, clamps expiration to `min(parent.expires_at_ms, now_ms + ttl_ms)`, and deduplicates identical scopes.
  - With non-empty `initial_scopes`, each scope must satisfy `is_goldfish_allowed_scope`, match `path_bounds` (if set), and satisfy `scope_is_subset` against an active parent capability.
- **Revocation and budget**: `CapId` tokens are children of the owning agent's `cap_root_token`. `revoke_cap` cascades BFS across `parent_cap_id -> child_cap_id` and cancels each derived token. `kill_agent` terminates descendants, revokes their capabilities, cancels tokens, and refunds unused escrowed budget to a surviving parent outside the killed subtree.
- **No `CapId` in prompts**: `resolve_tool_cap` maps LLM tool calls (`fs_read`, `fs_write`, `exec`, `semfs_query`) to an authorizing active `CapId` internally.

## 3-Zone KV-Cache-Friendly VCM

Prompt assembly order is `[Zone 0 | Zone 1 | Zone 2]`:

- **Zone 0 (`PinnedSystem`)**: Created once on spawn (`seq = 0`, `priority = 255`, `role = System`), persisted via `ContextSwapStore`, never evicted. Rejected with `SystemPromptTooLarge` if it exceeds `effective_limit`.
- **Zone 1 (`AppendOnlyHistory`)**: Monotonic per-agent `seq` (resuming at `max(seq) + 1` across resident and evicted rows on restart), persisted via `ContextSwapStore`. Default priorities: `User = 100`, `Assistant = 100`, `Tool = 80`.
- **Zone 2 (`EphemeralRecall`)**: Strictly in-memory (never persisted, cleared after each turn and empty on restart). Assembled with `role = System` (`PRIORITY_FAULTED_IN = 90`, `PRIORITY_SEMFS_RECALL = 50`).
- **Estimator and headroom**: `estimate_tokens(text)` computes `ceil(chars / 4)` (`div_ceil(4)`); `effective_limit(max_context_tokens)` reserves 12% safety headroom (`max_context_tokens * 88 / 100`).
- **Tool-group eviction**: Assistant `tool_calls` pages and their `Tool` responses share a `tool_group_id`. Eviction selects the lowest `(priority, seq)` group and evicts all pages in that group together while excluding the incoming page's own `protected_group` so an active `Assistant` `tool_calls` page is never self-evicted out from under its `Tool` reply. `Tool` outputs are truncated to at most 50% of `(effective_limit - zone0_tokens)`.
- **Fault-in**: `fault_in` / `insert_faulted_copy` inserts a fresh `PageId` copy of an evicted Zone 1 page into Zone 2 and updates `last_accessed_turn`, leaving the evicted Zone 1 row intact.

## Interface

- `Kernel` (`src/lib.rs`), `KernelError`, `SpawnAgentParams`, `PreparedSpawn`, `KillAgentResult`.
- `cap`: `CapabilityTable`, `DerivedCapability`, `DEFAULT_TTL_SECS`, `MAX_TTL_SECS`, `is_goldfish_allowed_scope`, `validate_ttl_secs`, `validate_abs_path`, `scope_dir_paths`, `validate_scope_structure`, `scope_is_subset`, `scope_matches_path_bounds`, `attenuate_goldfish_readonly`.
- `vcm`: `VcmManager`, `VcmPage`, `HistoryPageOptions`, `ContextSwapStore`, `InMemorySwapStore`, `estimate_tokens`, `estimate_page_tokens`, `effective_limit`, `default_priority_for_role`, `truncate_to_tokens`.
- `sched`: `Scheduler`, `TurnGate`, `KillCascadeResult`, `MAX_AGENTS`, `is_legal_transition`.
- `ipc`: `KernelEventBus`, `DEFAULT_EVENT_CAPACITY`.
- `infer`: `InferenceProvider`, `CassetteStore`, `CassetteMode`, `CassetteProvider`, `DeterministicProvider`, `InMemoryCassetteStore`, `InferenceRequest`, `InferenceResponse`, `InferenceMessage`, `ToolDefinition`, `ToolCallRequest`, `FinishReason`, `compute_cassette_hash`.

## Invariants

- All capability containment checks use component-boundary `Path::starts_with` on absolute paths without `..` components.
- `ttl_secs` must lie in `1..=2_592_000`; `child.expires_at_ms <= parent.expires_at_ms`.
- Only transitions accepted by `is_legal_transition` are allowed (`Preempted` only transitions to `Terminated`; `Terminated` is terminal).
- `InferenceProvider::complete` uses boxed pinned futures (`Pin<Box<dyn Future<...> + Send + 'a>>`) with no `async-trait` dependency.
- `Zone 2` pages are never passed to `ContextSwapStore::save_page` (and `InMemorySwapStore` rejects them).

## Side Effects

- Pure in-memory state mutations and `CancellationToken` cancellations inside `Kernel`.
- `DeterministicProvider` awaits `tokio::time::sleep` when `[[sleep_ms:<u64>]]` is present.
- `CassetteProvider` invokes caller-provided `CassetteStore` and inner `InferenceProvider`.
- Emits `tracing::debug!` events on cascading revocations and kills; performs no disk or network I/O directly.

## Verification

- Run: `cargo test -p aether-kernel`
