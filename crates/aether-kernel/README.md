# aether-kernel

## Overview

`aether-kernel` contains the pure in-process kernel logic for AetherOS v1.0, depending only on `aether-proto` within the workspace. It performs no direct filesystem, SQLite, or HTTP I/O; persistence and live inference are abstracted behind `ContextSwapStore`, `CassetteStore`, and `InferenceProvider`. All in-memory kernel state is owned by the `Kernel` facade.

## File Map

| File | Responsibility |
| :--- | :--- |
| `src/lib.rs` | `Kernel` facade, `KernelError` (+ `to_error_code()`), `SpawnAgentParams`, `PreparedSpawn`, `KillAgentResult`, protected-path overlap checks, two-phase `prepare_*`/`commit_*` methods (including `prepare_append_history`/`commit_append_history`), `record_token_calibration`, and `event_notify`. |
| `src/cap.rs` | `CapabilityTable`, `validate_net_host`, `MAX_NET_RESPONSE_BYTES`, monotonic subset checking (`scope_is_subset`), `attenuate_goldfish_readonly`, TTL validation (`1..=2_592_000` s), cascading BFS revocation (`revoke_cascade`), per-`CapId` `CancellationToken`s, and LLM-facing `resolve_tool_cap` (`fs_read`, `fs_write`, `exec`, `http_fetch`, `semfs_query`, `semfs_index`, `delegate_goldfish`). |
| `src/vcm.rs` | 3-zone `VcmManager`, adaptive `chars_per_token_milli` EMA calibration (`[1000, 8000]`), `estimate_tokens*`, `effective_limit`, `truncate_to_tokens*`, `PreparedVcmAppend` two-phase append, `ContextSwapStore`, `InMemorySwapStore`, atomic tool-group eviction, and Zone 2 fault-in. |
| `src/sched.rs` | Cooperative `Scheduler`, 7-state `is_legal_transition`, `MAX_AGENTS = 128`, `active_children_count`, child token-budget escrow, surviving-ancestor refund walk in `kill_cascade`, and FIFO `TurnGate` semaphore. |
| `src/ipc.rs` | Bounded `KernelEventBus` ring buffer (`DEFAULT_EVENT_CAPACITY = 256`) with `dropped_before_seq` tracking and `Arc<tokio::sync::Notify>` (`notify_handle()`) woken on every `publish`. |
| `src/infer.rs` | `InferenceProvider` (including `is_circuit_open() -> bool`) and `CassetteStore` traits, `DeterministicProvider` (`[[sleep_ms:...]]`, `[[tokens:...]]`, `[[tool:name:{...}]]`), `CassetteProvider` (`Record`/`Replay`, forwarding `is_circuit_open()`), and `InMemoryCassetteStore`. |

## Key v1.0 Semantics

### Capability Scopes & Elephant vs. Goldfish Isolation (`src/cap.rs`, `src/lib.rs`)

- **`AgentRole::Elephant`**: Stateful agent with persistent Zone 1 history. May hold all 8 `CapabilityScope` variants (`FsRead`, `FsWrite`, `Exec`, `SemFsQuery`, `Infer`, `Net`, `SemFsWrite`, `Delegate`).
- **`AgentRole::Goldfish`**: Fresh-context read-only child (requires `parent_id`, starts with empty Zone 1).
  - `is_goldfish_allowed_scope` permits only `FsRead`, `SemFsQuery`, `Infer`, and `Net`. `FsWrite`, `Exec`, `SemFsWrite`, and `Delegate` return `AttenuationViolation` on spawn and on post-spawn `CapGrant` / `CapAttenuate`.
  - Empty `initial_scopes` calls `attenuate_goldfish_readonly`, which strips disallowed scopes, skips revoked/expired caps, narrows `FsRead`/`SemFsQuery` to `path_bounds`, clamps expiration to `min(parent.expires_at_ms, now_ms + ttl_ms)`, and deduplicates identical scopes.
- **New v1.0 scope validation**:
  - `Net { allowed_hosts, allowed_ports, allow_http, max_response_bytes }`: non-empty hosts/ports (ports `> 0`), `max_response_bytes` in `1..=524_288` (`MAX_NET_RESPONSE_BYTES`). `validate_net_host` accepts only canonical `IpAddr` strings or strict RFC 1123 ASCII hostnames (rejecting wildcards, brackets, trailing dots, and non-canonical numeric/octal/hex/shorthand IPv4 aliases). Subset checks require case-insensitive host containment, port subset, `!child.allow_http || parent.allow_http`, and `child.max_response_bytes <= parent.max_response_bytes`.
  - `SemFsWrite { root }`: Elephant-only absolute path checked against `protected_paths`. `resolve_tool_cap("semfs_index")` requires both an active `FsRead` and an active `SemFsWrite` covering `root_path`.
  - `Delegate { max_children, max_child_budget, allow_roles }`: Elephant-only; `max_children > 0`, `max_child_budget > 0`, and `allow_roles` must be non-empty and contain only `AgentRole::Goldfish`.
- **`exec.workdir` validation (N7)**: `resolve_tool_cap("exec")` validates optional `args.workdir` with `validate_abs_path` before checking prefix containment.
- **`protected_paths`**: `validate_protected_path` rejects any path equal to, descending from, or an ancestor of a protected daemon path with `KernelError::SandboxDenied`.

### Two-Phase VCM & Adaptive Token Calibration (`src/vcm.rs`)

- Prompt order is `[Zone 0 (PinnedSystem) | Zone 1 (AppendOnlyHistory) | Zone 2 (EphemeralRecall)]`. Zone 2 is strictly in-memory and never persisted.
- `effective_limit(max_context_tokens)` reserves 12% safety headroom (`max_context_tokens * 88 / 100`).
- **Two-phase Zone 1 append (N8)**: `prepare_append_history` clones only the target agent's `AgentVcm`, runs tool truncation/eviction/append on the clone, and returns `PreparedVcmAppend { agent_id, expected_next_seq, updated_vcm, page, evicted }` without mutating `VcmManager`. `commit_append_history` swaps the updated state in only if `expected_next_seq` still matches, so SQLite failures leave Zone 1 untouched.
- **In-memory adaptive calibration**: Each `AgentVcm` tracks `chars_per_token_milli: u32` (default `4000`, clamped `[1000, 8000]`, exposed on `VcmInspectInfo`). `record_token_calibration` updates it via EMA (`(old * 3 + observed) / 4`, alpha = `0.25`) only when `prompt_chars >= 200` (`MIN_CALIBRATION_PROMPT_CHARS`) and `actual_prompt_tokens > 0`. Existing committed page counts remain immutable.
- **Atomic tool-group eviction**: Assistant `tool_calls` and matching `Tool` replies share `tool_group_id`. Eviction removes the lowest `(priority, seq)` group together while excluding `protected_group` so an active group is never self-evicted.

### Surviving-Ancestor Budget Refund (`src/sched.rs`)

- `kill_cascade` (N4) terminates the target subtree, cancels `cap_root_token` and `turn_token`, and walks upward along `parent_id` chains to refund unused escrowed tokens to the nearest surviving ancestor outside the killed subtree whose state is neither `Terminated` nor `Preempted`, aggregating refunds per ancestor.

## Interface

- `Kernel`, `KernelError`, `SpawnAgentParams`, `PreparedSpawn`, `KillAgentResult` (`src/lib.rs`).
- `cap`: `CapabilityTable`, `DerivedCapability`, `DEFAULT_TTL_SECS`, `MAX_TTL_SECS`, `MAX_NET_RESPONSE_BYTES`, `is_goldfish_allowed_scope`, `validate_net_host`, `validate_ttl_secs`, `validate_abs_path`, `scope_dir_paths`, `validate_scope_structure`, `scope_is_subset`, `scope_matches_path_bounds`, `attenuate_goldfish_readonly`.
- `vcm`: `VcmManager`, `VcmPage`, `HistoryPageOptions`, `PreparedVcmAppend`, `ContextSwapStore`, `InMemorySwapStore`, `DEFAULT_CHARS_PER_TOKEN_MILLI`, `MIN_CHARS_PER_TOKEN_MILLI`, `MAX_CHARS_PER_TOKEN_MILLI`, `MIN_CALIBRATION_PROMPT_CHARS`, `estimate_tokens`, `estimate_tokens_with_milli`, `estimate_page_tokens`, `estimate_page_tokens_with_milli`, `effective_limit`, `default_priority_for_role`, `truncate_to_tokens`, `truncate_to_tokens_with_milli`.
- `sched`: `Scheduler`, `TurnGate`, `KillCascadeResult`, `MAX_AGENTS`, `is_legal_transition`.
- `ipc`: `KernelEventBus`, `DEFAULT_EVENT_CAPACITY`.
- `infer`: `InferenceProvider`, `CassetteStore`, `CassetteMode`, `CassetteProvider`, `DeterministicProvider`, `InMemoryCassetteStore`, `InferenceRequest`, `InferenceResponse`, `InferenceMessage`, `ToolDefinition`, `ToolCallRequest`, `FinishReason`, `compute_cassette_hash`.

## Dependencies

- Workspace: `aether-proto`.
- External: `serde`, `serde_json`, `thiserror`, `uuid`, `sha2`, `hex`, `tokio` (`sync`, `time`), `tokio-util`, `tracing`.

## Invariants

- All path containment checks use component-boundary `Path::starts_with` on absolute paths without `..` components.
- `ttl_secs` lies in `1..=2_592_000`; `child.expires_at_ms <= parent.expires_at_ms`.
- Only transitions accepted by `is_legal_transition` are allowed (`Preempted -> Terminated` only; `Terminated` is terminal).
- `InferenceProvider::complete` uses boxed pinned futures with no `async-trait` dependency.
- Zone 2 pages are never passed to `ContextSwapStore::save_page` (and `InMemorySwapStore` rejects them).
- `Kernel` holds no internal locks; callers guard it externally without holding the mutex across `.await` or `spawn_blocking`.

## Side Effects

- Pure in-memory state mutations, `CancellationToken` cancellations, and `Notify::notify_waiters()` wakeups inside `Kernel`.
- `DeterministicProvider` awaits `tokio::time::sleep` for `[[sleep_ms:<u64>]]`.
- `CassetteProvider` invokes caller-supplied `CassetteStore` and inner `InferenceProvider`.
- Emits `tracing::debug!` logs on cascading revocations and kills; performs no disk or network I/O directly.

## Verification

- Run: `cargo test -p aether-kernel`
