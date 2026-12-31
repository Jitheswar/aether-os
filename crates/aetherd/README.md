# aetherd

## Overview

`aetherd` is the single local daemon binary and library adapter for AetherOS v2.0. It integrates `aether-proto`, `aether-sandbox`, and `aether-kernel` with a `0600` Unix Domain Socket (UDS) control plane, exclusive `flock` locking, `MonotonicClock`, three migrated SQLite WAL databases (`audit.db`, `state.db` v2, `semfs.db`), online `VACUUM INTO` backups, FD-pinned backup verification and two-phase atomic restore (`backup.rs`), capability-gated Swarm Board IPC, drop-safe detached-supervisor `DelegateSwarm` fan-out (`JoinSet`), priority starvation-free `TurnGate` scheduling, opt-in mutating SSRF-proof HTTP egress (`net.rs`), `OpenAiCompatProvider` retry/circuit-breaker resilience, `Notify`-driven event and board long-polling, `0o600` JSON config files, and zero-dep JSON logging.

## File Map

| File | Responsibility |
| :--- | :--- |
| `src/lib.rs` | Exports `backup`, `ProviderConfig`, `DaemonConfig`, `FileCassetteStore`, `open_sqlite_0600`, `enforce_sqlite_sidecar_0600`, `now_ms`, and re-exports `start_daemon`, `DaemonError`, `DaemonHandle`. |
| `src/main.rs` | `clap` CLI entrypoint (`AetherOS v2.0 kernel daemon`), `umask(0o077)`, offline `--verify-backup` / `--restore-from [--force]` modes (run before provider/socket init, reject empty HMAC keys), `--config` (`0o600`), `CLI > env > config > default`, `pretty`/`json` logging, and `SIGTERM`/`SIGINT` handling. |
| `src/backup.rs` | `BACKUP_DB_FILES`, `RESTORE_MARKER_FILE`, `verify_backup_dir` (`O_NOFOLLOW \| O_NONBLOCK`, `fdopendir` + `fstatat`, `0o600` manifest check, reject extra/sidecar/0-byte files, `/proc/self/fd` `immutable=1` `quick_check` + `user_version` + `verify_chain_on_conn`), and `restore_backup_dir` (`fstat` distinct-dir check, `InstanceLock`, single-pass staged `0o600` copies, `restore.in_progress` marker, reversible `.bak.<uuid>` swap). |
| `src/migrations.rs` | Single-source DDL (`STATE_SCHEMA`, `STATE_SCHEMA_V2`, `AUDIT_SCHEMA`, `SEMFS_SCHEMA`), read-only `check_existing_user_version_ro`, `verify_quick_check`, and transactional `migrate_state_db` (`0 -> 1 -> 2` and `1 -> 2` inside `BEGIN IMMEDIATE ... COMMIT`). |
| `src/state.rs` | `StateStore` (`agents`, `capabilities`, `vcm_pages`, `daemon_meta`, `swarms`, `swarm_members`, `swarm_posts`), terminal-state guard on `update_agent_state*`, atomic `persist_spawn_with_swarm_join`, `persist_kill_cascade` swarm auto-leave, and `last_seen_ms` updates inside `with_tx`. |
| `src/audit.rs` | Dedicated `aetherd-audit` thread, SHA-256 chain, RFC 2104 HMAC-SHA256 checkpoints, `pub(crate) verify_chain_on_conn` (fails closed if `audit_checkpoints` missing under HMAC key), `backup_to`, and bounded `export_jsonl`. |
| `src/net.rs` | Shared SSRF-safe `reqwest::Client` (`.no_proxy()`, `.redirect(Policy::none())`, `SsrfSafeResolver`, `SsrfDeniedError`), `HttpMethod::{Get, Head, Post, Put, Patch, Delete}`, `MAX_NET_REQUEST_BODY_BYTES = 256 KiB`, case-insensitive forbidden/hop-by-hop header stripping, and fail-closed `3xx` rejection on mutating methods. |
| `src/daemon.rs` | `start_daemon` (refuses boot on `restore.in_progress`, restores active swarms, closes `TurnGate` on shutdown), `MonotonicClock`, two-phase protocol v3 decode, `Swarm*` handlers, detached-supervisor `handle_delegate_swarm`, `handle_delegate_goldfish`, `DaemonVerifyBackup`, `handle_backup`, `execute_http_fetch_audited` (hashes body SHA-256 only), and 10 LLM tools (`fs_read`, `fs_write`, `exec`, `semfs_query`, `semfs_index`, `http_fetch`, `delegate_goldfish`, `board_post`, `board_read`, `delegate_swarm`). |
| `src/metrics.rs` | Lock-free `Metrics` including `swarm_posts_total`, `parallel_delegations_total`, `swarms_active`, and `turn_queue_depth`. |
| `src/config.rs`, `src/lock.rs`, `src/openai.rs`, `src/semfs.rs` | Private config/key loader & JSON logger, `InstanceLock`, OpenAI retry/circuit-breaker provider, and SemFS FTS5+vector store. |
| `tests/e2e_os.rs` | Offline E2E tests covering v0.1 CUJs 1–5, v1.0 CUJs 6–10, and v2.0 CUJs 11–15 plus regression tests. |

## Key v2.0 Runtime Guarantees

- **`DelegateSwarm` safety**: Spawns `1..=8` `Goldfish` workers with `initial_scopes: Vec::new()` (preserving `Infer`/`FsRead`/`SemFsQuery`/read-only `Net`) and atomically attaches attenuated `BoardAccess` + `swarm_members` row via `persist_spawn_with_swarm_join`. `workers_can_read` defaults to `false` (write-only independent Goldfish). Runs `JoinSet` + abort/drain + best-effort cleanup inside a detached `tokio::spawn` supervisor sharing `delegate_cap_token`, `board_cap_token`, and `parent_turn_token`. Top-level calls acquire one `TurnPermit`; nested tool calls reuse the parent's permit.
- **Terminal-state guard**: `update_agent_state` and `update_agent_budget_and_state` filter `AND state NOT IN ('Terminated', 'Preempted')` so detached `TurnGuard::drop` writes cannot resurrect killed workers.
- **Mutating HTTP & audit redaction**: Requires explicit `Net.allowed_methods` membership (never granted to Goldfish), caps UTF-8 request body at `256 KiB`, rejects any `3xx` redirect on mutating methods with `SandboxDenied`, and records `req_body_bytes` + `req_body_sha256` (never raw body) in `audit.db`.
- **Atomic restore**: Refuses boot when `restore.in_progress` exists; restores stage and `fsync` all three `.restore.<uuid>.tmp` files, verify integrity and HMAC audit chain, perform reversible `.bak.<uuid>` swaps under `InstanceLock`, and keep `restore.in_progress` if rollback fails.

## Verification

- Run: `cargo test -p aetherd`
