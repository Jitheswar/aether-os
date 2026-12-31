# aether-kernel

## Overview

`aether-kernel` contains the pure in-process kernel logic for AetherOS v2.0, depending only on `aether-proto` within the workspace. It performs no direct filesystem, SQLite, or HTTP I/O; persistence and live inference are abstracted behind `ContextSwapStore`, `CassetteStore`, and `InferenceProvider`. All in-memory kernel state is owned by the `Kernel` facade.

## File Map

| File | Responsibility |
| :--- | :--- |
| `src/lib.rs` | `Kernel` facade, `KernelError` (+ `to_error_code()`), `SpawnAgentParams`, `PreparedSpawn`, `KillAgentResult`, protected-path overlap checks, two-phase `prepare_*`/`commit_*` methods (including Swarm Board facade and `restore_swarms`), `record_token_calibration`, and `event_notify`. |
| `src/cap.rs` | `CapabilityTable`, `validate_net_host`, `MAX_NET_RESPONSE_BYTES`, `MAX_DELEGATE_CHILDREN = 32`, `BoardAccess`, `Net.allowed_methods`, `Delegate.allow_roles` (`Goldfish` and/or `Elephant`), monotonic subset checking (`scope_is_subset`), `attenuate_goldfish_readonly`, TTL validation (`1..=2_592_000` s), cascading BFS revocation, per-`CapId` `CancellationToken`s, and LLM-facing `resolve_tool_cap` (`fs_read`, `fs_write`, `exec`, `http_fetch`, `semfs_query`, `semfs_index`, `delegate_goldfish`, `delegate_swarm`, `board_post`, `board_read`). |
| `src/swarm.rs` | Metadata-only `SwarmManager` (`MAX_SWARMS = 64`, `MAX_SWARM_MEMBERS = 32`, `MAX_SWARM_POSTS = 10_000`, `MAX_SWARM_POST_BYTES = 16_384`), per-swarm `Arc<Notify>` (`notify_waiters()`), `merge_and_extract_mentions`, write-ahead `prepare_*`/`commit_*`/`restore_active`, and `remove_agents_from_all_swarms`. Post bodies live exclusively in `state.db`. |
| `src/vcm.rs` | 3-zone `VcmManager`, adaptive `chars_per_token_milli` EMA calibration (`[1000, 8000]`), `PreparedVcmAppend` two-phase append, atomic tool-group eviction, and Zone 2 fault-in. |
| `src/sched.rs` | Cooperative `Scheduler`, 7-state `is_legal_transition`, `MAX_AGENTS = 128`, `MAX_DELEGATION_DEPTH = 4` with cycle-safe `delegation_depth`, surviving-ancestor refund walk in `kill_cascade`, and cancel-safe priority-ordered starvation-free `TurnGate` (`AGING_THRESHOLD = 4`, `DEFAULT_TURN_PRIORITY = 128`, `MAX_TURN_WAITERS = 128`). |
| `src/ipc.rs` | Bounded `KernelEventBus` ring buffer (`DEFAULT_EVENT_CAPACITY = 256`) with `dropped_before_seq` tracking and `Arc<tokio::sync::Notify>`. |
| `src/infer.rs` | `InferenceProvider` / `CassetteStore` traits, `DeterministicProvider`, `CassetteProvider`, and `InMemoryCassetteStore`. |

## Key v2.0 Semantics

- **Goldfish isolation (`src/cap.rs`)**: `is_goldfish_allowed_scope` allows `FsRead`, `SemFsQuery`, `Infer`, `BoardAccess`, and non-mutating `Net` (`Get`/`Head` only). `FsWrite`, `Exec`, `SemFsWrite`, `Delegate`, and mutating `Net` (`Post`/`Put`/`Patch`/`Delete`) are forbidden. `attenuate_goldfish_readonly` filters mutating HTTP methods and **omits** `BoardAccess` by default so unrelated `DelegateGoldfish` spawns never inherit board access silently.
- **Cancel-safe priority `TurnGate` (`src/sched.rs`)**: Uses `Arc<Mutex<TurnGateState>>` (poison-safe) and RAII `TurnPermit` / `WaiterGuard` with `granted: Arc<AtomicBool>` so dropped waiter futures never leak permits or leave ghost entries. When a live waiter is dispatched, every earlier-arrived waiter (`w.seq < waiter.seq`) increments `skipped`; once `skipped >= AGING_THRESHOLD` (`4`), it promotes ahead of un-promoted waiters with FIFO tie-breaking. `close()` rejects queued and future waiters cleanly.
- **Delegation depth & roles (`src/sched.rs`, `src/cap.rs`)**: `MAX_DELEGATION_DEPTH = 4` with cycle-safe `HashSet` traversal protects `check_spawn_eligibility`. `Delegate.allow_roles` accepts any non-empty subset of `[Goldfish, Elephant]` with `max_children` in `1..=32`.
- **Metadata-only `SwarmManager` (`src/swarm.rs`)**: Tracks active swarm metadata, active member sets, `post_count` (`== last_seq`), and per-swarm `Arc<Notify>`. `kill_agent` marks terminated agents inactive across all active swarms.
- **Tool cap resolution**: `resolve_tool_cap("http_fetch")` checks pre-normalized `_method` against `allowed_methods`. `delegate_goldfish` and `delegate_swarm` distinguish `CapabilityDenied` (no active `Delegate` cap) from `AttenuationViolation` (limits exceeded).

## Dependencies

- Workspace: `aether-proto`.
- External: `serde`, `serde_json`, `thiserror`, `uuid`, `sha2`, `hex`, `tokio` (`sync`, `time`), `tokio-util`, `tracing`.

## Verification

- Run: `cargo test -p aether-kernel`
