# aether-kernel

## Overview

`aether-kernel` (v6.0.0) contains the pure in-process kernel logic for AetherOS v6.0, depending only on `aether-proto` within the workspace and containing zero `unsafe` blocks. It performs no direct filesystem, SQLite, or HTTP I/O; persistence and live inference are abstracted behind `ContextSwapStore`, `CassetteStore`, and `InferenceProvider`. All in-memory kernel state is owned by the `Kernel` facade. `state.db` remains the single source of truth for secrets, checkpoints, pending approvals, triggers, and swarm posts.

## File Map

| File | Responsibility |
| :--- | :--- |
| `src/lib.rs` | `Kernel` facade, `KernelError` (+ `to_error_code()` incl. `SecretNotFound`, `MaxSecretsReached`, `RateLimited`, `InferenceUnavailable`), `SpawnAgentParams` (`approval_scopes`, `require_approval`, `model`, `effort`, `max_calls_per_minute`), `PreparedSpawn`, `KillAgentResult`, `ProtectedPaths` with its overlap check, `protect_login_dirs`, `write_protect`, two-phase `prepare_*`/`commit_*` methods, `resolve_secret_use_caps`, `resolve_infer_cap_for_model`, `check_and_record_rate_limits`, `prepare_set_model`/`commit_set_model`, `top_up_budget`, `prune_agents`, `start_turn` / `current_turn_gen`, VCM checkpoint/rewind/fork/compaction facade methods, `restore_state`, and `event_notify`. |
| `src/secret.rs` | Pure brokered-secret validation and scrubbing: `MAX_SECRETS = 64`, `MIN_SECRET_VALUE_BYTES = 8`, `MAX_SECRET_VALUE_BYTES = 8_192`, `MAX_SECRET_NAME_LEN = 64`, `MAX_SECRET_HEADER_NAME_LEN = 64`, `MAX_SECRET_SCHEME_PREFIX_LEN = 32`, `REDACTED_SECRET_PLACEHOLDER = "[REDACTED_SECRET]"`, `DISALLOWED_SECRET_HEADERS`, `validate_secret_name`, `validate_secret_value`, `validate_secret_header_name`, `validate_secret_scheme_prefix`, `max_scrub_needle_len`, `scrub_secret_text`, and ASCII case-insensitive `scrub_secret_header_name`. |
| `src/cap.rs` | `CapabilityTable`, `DerivedCapability`, `ResolvedToolCap`, `ResolvedSecretUse`, `validate_net_host`, `MAX_ALLOWED_MODELS = 32`, `MAX_MODEL_NAME_LEN = 128`, `validate_model_name`, `RATE_LIMIT_WINDOW_MS = 60_000`, `MAX_CALLS_PER_MINUTE = 10_000`, `validate_rate_limit`, `tightest_rate_limit`, `rate_limit_is_subset`, `SecretUse` + `Infer.allowed_models` monotonic `scope_is_subset`, Goldfish isolation (`attenuate_goldfish_readonly`), `scope_writable_dirs`, `resolve_secret_use_caps`, `resolve_infer_cap_for_model`, `resolve_tool_cap_with_approval` (dual `Net` + `SecretUse` for `http_fetch` with `_auth_secret`, dual `FsRead` + `SemFsQuery` for `semfs_query`/`recall_query`), in-memory `rate_windows` + atomic `check_and_record_rate_limits`, cascading BFS `revoke_cascade` (clearing `rate_windows`), and `remove_caps_for_agents`. |
| `src/vcm.rs` | 3-zone `VcmManager`, `VcmPage` (`summary_covers_until_seq`, `order_key() -> (u64, u64)`), adaptive persisted `chars_per_token_milli` EMA calibration (`[1000, 8000]`), atomic tool-group eviction, `verify_tool_groups_complete`, `missing_tool_call_ids_for_open_group`, checkpoint/rewind/fork/compaction snapshots, and `remove_agents` (for `AgentPrune`). |
| `src/sched.rs` | Cooperative `Scheduler`, 7-state `is_legal_transition`, `MAX_AGENTS = 128`, `MAX_DELEGATION_DEPTH = 4`, per-agent monotonic `turn_gen: u64`, `is_quiescent`, `set_model`, `top_up_budget` (quiescent root `Elephant`, checked `i64` arithmetic, optional `Preempted -> Ready` with refreshed `turn_token`), `remove_terminated_agents` (clears `agents`, `turn_gens`, `children` keys, and surviving parents' `children` vectors), surviving-ancestor refund walk in `kill_cascade`, and cancel-safe priority-ordered starvation-free `TurnGate` (`AGING_THRESHOLD = 4`, `DEFAULT_TURN_PRIORITY = 128`, `MAX_TURN_WAITERS = 128`). |
| `src/trigger.rs` | Pure trigger bounds/constants and creation validation (no RAM mirror): `MAX_TRIGGERS = 64`, `MAX_TRIGGERS_PER_AGENT = 16`, `DEFAULT_MIN_TRIGGER_INTERVAL_MS = 1_000`, `DEFAULT_MIN_TRIGGER_COOLDOWN_MS = 1_000`, `DEFAULT_TRIGGER_MAX_FIRES = 100`, `MAX_TRIGGER_MAX_FIRES = 10_000`, `DEFAULT_TRIGGER_MAX_STEPS = 4`, `MAX_TRIGGER_MAX_STEPS = 8`, `MAX_CONSECUTIVE_TRIGGER_FAILURES = 3`, `MAX_TRIGGER_PROMPT_BYTES = 4_096`, `validate_mention_tag`, `compute_initial_next_fire_ms`, and `validate_trigger_create`. |
| `src/swarm.rs` | Metadata-only `SwarmManager` (`MAX_SWARMS = 64`, `MAX_SWARM_MEMBERS = 32`, `MAX_SWARM_POSTS = 10_000`, `MAX_SWARM_POST_BYTES = 16_384`), per-swarm `Arc<Notify>`, `merge_and_extract_mentions`, write-ahead `prepare_*`/`commit_*`/`restore_active`, `remove_agents_from_all_swarms`, and `prune_agents` (recomputing `member_count`). |
| `src/ipc.rs` | Bounded `KernelEventBus` ring buffer (`DEFAULT_EVENT_CAPACITY = 256`) with `dropped_before_seq` tracking and `Arc<tokio::sync::Notify>`. |
| `src/infer.rs` | `InferenceProvider` / `CassetteStore` traits, `ModelChoice`, `COMPACTION_SYSTEM_PROMPT`, `SWARM_MENTION_BEGIN` / `SWARM_MENTION_END`, `strip_untrusted_swarm_blocks`, `DeterministicProvider`, `CassetteProvider`, and `InMemoryCassetteStore`. |

## Key v5.0 & v4.0 Semantics

- **Model and Effort (`src/infer.rs`)** (v5.0):
  - `ModelChoice` holds what a question, an agent or a task asks for. `or` fills in what it leaves open from whoever it inherits from. A choice that names a model inherits no effort, because an effort belongs to the model it was chosen for.
  - `InferenceResponse::ran_out_before_answer` tells when a model used up its token limit, for example by thinking, before it answered.
  - `prepare_set_model` accepts any agent in a quiescent state (`{Ready, Paused, Interrupted, Preempted}`). Which models and levels exist is for the daemon to check.
- **Secret Validation & Multi-Form Scrubbing (`src/secret.rs`)**:
  - `validate_secret_value` requires `8..=8_192` printable ASCII bytes (`0x20..=0x7E`) and `value.trim().len() >= 8`.
  - Shared needle collector gathers distinct forms (`>= 8` bytes): raw, trimmed, JSON-escaped, and RFC 3986 percent-encoded (upper/lower `%XX`/`%xx`). `max_scrub_needle_len` returns the longest needle length (up to `3 * raw.len()`) for boundary-split-safe HTTP read-ahead; `scrub_secret_text` performs descending-length replacement; `scrub_secret_header_name` performs ASCII case-insensitive replacement.
- **`SecretUse` & `Infer.allowed_models` (`src/cap.rs`)**:
  - `SecretUse` keeps `secret_name`, `header_name` (case-insensitive), and `scheme_prefix` immutable across `CapAttenuate`, restricts `allowed_hosts` to subsets, and is denied to `Goldfish`.
  - `resolve_tool_cap_with_approval("http_fetch")` pins `Net` as primary cap; when internal `"_auth_secret"` is present, it also resolves `SecretUse`, OR-aggregates `require_approval`, and puts both `Net` and `SecretUse` `CapId`s into `watched_cap_ids`.
  - `Infer.allowed_models`: empty means unrestricted; non-empty restricts `resolve_infer_cap_for_model` and enforces monotonic subset attenuation.
  - `validate_model_name` also refuses a leading `-` since v5.0, because a vendor CLI gets the name as an argument.
- **Sliding-Window Rate Quotas (`src/cap.rs`)**:
  - `tightest_rate_limit(a, b)` treats `None` as unbounded (`+∞`). `CapAttenuate` rejects weakening; `SpawnAgent` inherits `tightest_rate_limit` when `None`.
  - `check_and_record_rate_limits` deduplicates `cap_ids`, prunes timestamps `<= now_ms - 60_000`, validates all caps before recording any timestamp (atomic multi-cap check), and fails with `KernelError::RateLimited`.
- **Budget Top-Up & Prune (`src/sched.rs`, `src/cap.rs`, `src/vcm.rs`, `src/swarm.rs`)**:
  - `top_up_budget` enforces quiescent root `Elephant` (`{Ready, Paused, Interrupted, Preempted}`), checked `i64` overflow, and `Preempted -> Ready` + refreshed `turn_token` when `resumed = true`. `is_legal_transition(Preempted, Ready)` stays `false`.
  - `prune_agents` clears terminated agent/cap/page/swarm references across all four in-memory managers including surviving parents' `children` vectors and `rate_windows`.

## Invariants

- Pure crate: zero filesystem, SQLite, or network I/O; zero `unsafe` blocks.
- Goldfish agents remain barred from `FsWrite`, `Exec`, `SemFsWrite`, `Delegate`, mutating `Net`, checkpoint/rewind/fork, `VcmCompact`, autonomous triggers, `AgentTopUpBudget`, and `SecretUse`.
- No capability may overlap a protected path or the login directory of a CLI profile (v5.0). Nor may one allow writing to a directory that contains a write-protected file: the daemon's config file, or a program that the daemon runs outside the agents' sandbox. `validate_scope` checks both on every grant, and `verify_agent_cap` and the `resolve_tool_cap*` methods on every use, because a capability can be older than the profile.
- `require_approval`, `Infer.allowed_models`, `SecretUse`, and `max_calls_per_minute` are strictly monotonic across attenuation and lineage.
- `turn_gen` strictly increases per `Ready -> Inferring` start; `order_key()` preserves chronological Zone 1 ordering across repeated compactions.

## Side Effects

- Mutates only in-memory `Kernel` structs (`CapabilityTable`, `VcmManager`, `Scheduler`, `SwarmManager`, `KernelEventBus`) and notifies Tokio `Notify` / `CancellationToken` handles.

## Dependencies

- Workspace: `aether-proto`.
- External: `serde`, `serde_json`, `thiserror`, `uuid`, `sha2`, `hex`, `tokio` (`sync`, `time`), `tokio-util`, `tracing`.

## Verification

- Run: `cargo test -p aether-kernel` (64 passed)
