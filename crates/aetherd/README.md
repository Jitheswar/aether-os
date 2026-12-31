# aetherd

## Overview

`aetherd` (v3.0.0) is the single local daemon binary and library adapter for AetherOS v3.0. It integrates `aether-proto`, `aether-sandbox`, and `aether-kernel` behind a `0600` Unix Domain Socket (UDS) control plane (protocol v4, `1..=4` compatible), exclusive `flock` locking, `MonotonicClock`, three migrated SQLite WAL databases (`audit.db`, `state.db` v3, `semfs.db`), online `VACUUM INTO` backups, FD-pinned backup verification and two-phase atomic restore (`backup.rs`), reversible Elephant checkpoints/rewinds/independent root forks, operator-only `VcmCompact`, HITL capability approval gates with `ApprovalWaiters`, bounded in-daemon `TriggerScheduler`, capability-gated Swarm Board IPC, drop-safe supervisor tasks for `DelegateGoldfish` and `DelegateSwarm`, priority starvation-free `TurnGate` scheduling, opt-in mutating SSRF-proof HTTP egress (`net.rs`), `OpenAiCompatProvider` retry/circuit-breaker resilience, `Notify`-driven event and board long-polling, `0o600` JSON config files, and zero-dep JSON logging.

## File Map

| File | Responsibility |
| :--- | :--- |
| `src/lib.rs` | Exports `backup`, `ProviderConfig`, `DaemonConfig` (v3.0 adds `approval_timeout_ms`, `min_trigger_interval_ms`, `min_trigger_cooldown_ms`), `FileCassetteStore`, symlink/TOCTOU-hardened `open_sqlite_0600` & `enforce_sqlite_sidecar_0600` (`O_NOFOLLOW \| O_NONBLOCK \| O_CLOEXEC`, `is_file()`, `fchmod`), `now_ms`, and re-exports `start_daemon`, `DaemonError`, `DaemonHandle`. |
| `src/main.rs` | `clap` CLI entrypoint (`AetherOS v3.0 kernel daemon`), `umask(0o077)`, offline `--verify-backup` / `--restore-from [--force]` modes, `--config` (`0o600`), `CLI > env > config > default`, `pretty`/`json` logging, and `SIGTERM`/`SIGINT` handling. |
| `src/migrations.rs` | `STATE_SCHEMA_VERSION = 3`, `AUDIT_SCHEMA_VERSION = 1`, `SEMFS_SCHEMA_VERSION = 1`; v1-frozen `STATE_SCHEMA`, `STATE_SCHEMA_V2`, `STATE_SCHEMA_V3` (`agent_checkpoints`, `pending_approvals`, `agent_triggers`), `AUDIT_SCHEMA`, `SEMFS_SCHEMA`; `check_existing_user_version_ro` (`O_RDONLY \| O_NOFOLLOW \| O_NONBLOCK \| O_CLOEXEC`, `is_file()`, `/proc/self/fd/<fd>`); `verify_quick_check`; transactional `migrate_state_db` (`0/1/2 -> 3` with `PRAGMA table_info`-guarded `ALTER TABLE`s and base-column verification), plus `BEGIN IMMEDIATE ... COMMIT` in `migrate_audit_db` and `migrate_semfs_db`. |
| `src/state.rs` | `StateStore` with `ON CONFLICT ... DO UPDATE` writes (preserving FK children), terminal-state guards (`NOT IN ('Terminated', 'Preempted')`, preserving `chars_per_token_milli`), bounds (`MAX_CHECKPOINTS_PER_AGENT = 32`, `MAX_PENDING_APPROVALS = 64`, `MAX_APPROVAL_LIST_LIMIT = 256`, `MAX_TERMINAL_APPROVAL_ROWS = 512` pruning), `reconcile_on_startup` (expires pending approvals), `persist_pause_agent` (atomic `Paused` + approval cancel + open tool-group closure), `persist_preempt_agent` (saturates budget + `Preempted` + disables triggers), `persist_checkpoint`/`list`/`load`/`delete`/`count_checkpoints`, `persist_rewind`, `persist_fork`, `persist_vcm_compact`, approval CRUD/CAS methods, trigger CRUD/disable methods, `persist_spawn_with_swarm_join`, `persist_kill_cascade`, and `last_seen_ms`. |
| `src/semfs.rs` | Decoupled SQLite FTS5 + 256-dim hashed-ngram store (`EMBEDDER_ID = "hashed-ngram-v1"`), bounded `index_directory` (`MAX_INDEX_FILES = 10_000`, `MAX_INDEX_DEPTH = 32`), `index_vcm_page`, `delete_vcm_for_agent`, and batched `delete_vcm_pages`. |
| `src/metrics.rs` | Lock-free `Metrics` backing 35 `MetricsSnapshot` fields / **39 Prometheus `aether_*` series**, adding 8 atomic counters (`checkpoints_total` hydrated from `state.count_checkpoints()` at boot, `vcm_compactions_total`, `approvals_approved_total`, `approvals_denied_total`, `approvals_expired_total`, `trigger_fires_total`, `trigger_skips_total`, `trigger_auto_pauses_total`) and 2 gauges (`approvals_pending`, `triggers_active`). |
| `src/backup.rs` | `BACKUP_DB_FILES`, `RESTORE_MARKER_FILE`, `verify_backup_dir` (`O_NOFOLLOW \| O_NONBLOCK`, `fdopendir`/`fstatat`, `open_dir_path_nosymlink`, `/proc/self/fd` `immutable=1` `quick_check` + `user_version` + `verify_chain_on_conn`), and `restore_backup_dir` (`InstanceLock`, staged `0o600` copies, `restore.in_progress` marker, reversible `.bak.<uuid>` swap). |
| `src/audit.rs` | Dedicated `aetherd-audit` thread, SHA-256 chain, RFC 2104 HMAC-SHA256 checkpoints, `verify_chain_on_conn`, `backup_to`, and bounded `export_jsonl`. |
| `src/net.rs` | Shared SSRF-safe `reqwest::Client` (`.no_proxy()`, `.redirect(Policy::none())`, `SsrfSafeResolver`, `SsrfDeniedError`), `HttpMethod::{Get, Head, Post, Put, Patch, Delete}`, `MAX_NET_REQUEST_BODY_BYTES = 256 KiB`, forbidden/hop-by-hop header stripping, and fail-closed `3xx` rejection on mutating methods. |
| `src/config.rs`, `src/lock.rs`, `src/openai.rs` | Private `0o600` config/key loader & JSON logger, `InstanceLock`, and OpenAI retry/circuit-breaker provider. |
| `tests/e2e_os.rs` | Offline E2E suite (23 integration tests) covering CUJs 1–20 and Phase 4 audit regressions. |

### `src/daemon/` Module Layout

The former `src/daemon.rs` monolith is split into 10 focused submodules:

| Module | Responsibility |
| :--- | :--- |
| `src/daemon/mod.rs` | `start_daemon`, `DaemonHandle`, `DaemonError`, `MonotonicClock`, `DaemonCtx` (with `approval_waiters` and `trigger_wake: Arc<Notify>`), `TurnGuard` (with `turn_gen`), `ensure_dir_0700`, `build_provider`, `ActiveConnGuard`, `ActiveTurnGuard`, and shutdown drain (dedicated abort-on-timeout window for `TriggerScheduler` before `save_last_seen_ms` and `audit.shutdown()`). |
| `src/daemon/protocol.rs` | `handle_connection`, two-phase protocol v4 decode (`1..=4`), thin `dispatch_syscall` router, error/audit helpers, scope canonicalizers (`canonicalize_dir_nosymlink`, `canonicalize_exec_bin`), `PauseAgent` (rejects `Interrupted \| Paused \| Terminated \| Preempted` before DB writes; closes open `tool_group_id` via `prepare_append_history`), `CapRevoke` (`drop_approval_waiters_for_caps`), and `DaemonVerifyBackup` (`open_dir_path_nosymlink` + canonical protected-path check). |
| `src/daemon/ask.rs` | `handle_ask_inner` (`turn_gen` + `!combined_cancel.is_cancelled()` + legal transition checks before every `state.db` write; persists `chars_per_token_milli` under `mutation_lock` before committing in `Kernel`), `append_and_persist_history`, `handle_preempt` (atomic `persist_preempt_agent`), and `measure_prompt_chars`. |
| `src/daemon/tools.rs` | `ask_tool_definitions` (10 LLM tools), `run_ask_tool` (`&mut Option<TurnPermit>`, pre-HITL validation of `normalize_ask_fs_rel_path` / required args), `execute_fs_read`/`write`, `execute_bwrap_exec`, `execute_semfs_query`, `execute_http_fetch_audited` (hashes body SHA-256 only), and `format_tool_error`. |
| `src/daemon/delegate.rs` | Drop-safe detached supervisor tasks for both `handle_delegate_goldfish` (`Pin<Box<dyn Future + Send>>`) and `handle_delegate_swarm` (`JoinSet`), `cleanup_spawned_child_locked` (called under `ctx.mutation_lock` on partial spawn rollback to avoid reentrant deadlock), and fail-closed `board_require_approval` pre-flight check regardless of `nested`. |
| `src/daemon/swarm.rs` | `dispatch_swarm_syscall`, `execute_swarm_post` (nudges `trigger_wake`), and `execute_swarm_read`. |
| `src/daemon/backup_rpc.rs` | `validate_or_create_backup_dir`, `handle_backup`, and `handle_verify_backup`. |
| `src/daemon/vcm_rpc.rs` | `handle_agent_checkpoint` (`MAX_CHECKPOINT_LABEL_LEN = 128`, increments `checkpoints_total`), `handle_agent_checkpoint_list`, `handle_agent_checkpoint_delete`, `handle_agent_rewind` (logs inner `SemFsError` on purge), `handle_agent_fork` (independent root `Elephant`), and `handle_vcm_compact` (re-verifies `Ready` under `mutation_lock`, preflight budget check + clamp, rejects empty/whitespace summaries, adds closing delimiters, serializes `tool_calls`, atomic preemption). |
| `src/daemon/approval.rs` | `ApprovalWaiter` (with `watched_cap_ids`), `ApprovalWaiterDropGuard`, `canonical_args_sha256` (full post-normalization `canonical_args`), `format_redacted_summary` (`MAX_ACTION_SUMMARY_BYTES = 512` strict allowlist), `drop_approval_waiters*`, `request_and_wait_approval` (releases `TurnPermit`, checks DB status on timeout CAS race, verifies `req.resolved.cap_id` + dual caps on resume), `handle_approval_list`, and `handle_approval_decide` (`MAX_DECISION_NOTE_BYTES = 512`). |
| `src/daemon/trigger.rs` | `run_trigger_scheduler` (`in_flight_agents`, `JoinSet` `Id -> (TriggerId, AgentId)` panic cleanup, `trigger_wake`, `BoardAccess(can_read=true, require_approval=true)` auto-pause, `trigger_prompt` placed before escaped `SWARM_MENTION_BEGIN`/`END` block, `!prev_alnum` leading tag boundary, auto-disable on missing/`Terminated`/`Preempted` agents, `TriggerAutoPaused` audit log), `handle_trigger_create` (`mutation_lock` held across validation+persist), `handle_trigger_list`, `handle_trigger_set_state`, and `handle_trigger_delete`. |

## Key v3.0 Runtime Invariants

- **Persist-before-commit & lock ordering**: `ctx.mutation_lock` -> short `std::sync::Mutex<Kernel>` -> `spawn_blocking` -> short `std::sync::Mutex<Kernel>` commit. `mutation_lock` is never held across LLM calls, `bwrap`, HTTP egress, `TurnGate` waits, or HITL waits.
- **Symlink & TOCTOU safety**: SQLite opens/sidecars use `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, `is_file()`, and `fchmod`; `check_existing_user_version_ro` reads via `/proc/self/fd/<fd>`; backup verification rejects intermediate symlinks with `open_dir_path_nosymlink`.
- **Single source of truth & bounds**: `state.db` v3 is authoritative for `agent_checkpoints` (`<= 32`/agent), `pending_approvals` (`<= 64` pending, `LIMIT 256` list, keep newest `512` terminal rows), `agent_triggers` (`<= 64` total, `<= 16`/agent), and `swarm_posts`.
- **Direct operator vs. autonomous trust boundary**: `SO_PEERCRED`-authenticated direct operator UDS syscalls execute synchronously; HITL gates apply to autonomous `Ask` turns (`Infer`, `recall_query`, and all 10 LLM tools) and triggers.

## Side Effects

- Sets `umask(0o077)`, creates `0700` dirs and `0600` files/sockets/SQLite WAL stores, spawns `aetherd-audit` OS thread, `TriggerScheduler` task, supervisor tasks, and `bwrap`/`systemd-run` subprocesses, and executes outbound HTTP(S) requests only when configured/authorized.

## Verification

- Run: `cargo test -p aetherd` (63 passed: 40 lib + 23 `e2e_os`)
