# aetherd

## Overview

`aetherd` is the single local daemon binary and library adapter for AetherOS v1.0. It combines `aether-proto`, `aether-sandbox`, and `aether-kernel` with a `0600` Unix Domain Socket (UDS) control plane, exclusive `flock` single-instance locking, lock-free monotonic clock-rollback protection (`MonotonicClock`), three migrated SQLite WAL databases (`audit.db`, `state.db`, `semfs.db`), online `VACUUM INTO` backups, RFC 2104 HMAC-SHA256 audit checkpoints and JSONL export, SSRF-proof brokered HTTP egress (`net.rs`), atomic Goldfish delegation, `OpenAiCompatProvider` retry/circuit-breaker resilience, `Notify`-driven event long-polling, `0o600` JSON config files, zero-dep JSON logging, and health/metrics RPCs.

## File Map

| File | Responsibility |
| :--- | :--- |
| `src/lib.rs` | Exports `ProviderConfig` (redacts `api_key` in `Debug`), `DaemonConfig`, `FileCassetteStore`, `open_sqlite_0600`, `enforce_sqlite_sidecar_0600`, `now_ms`, and re-exports `start_daemon`, `DaemonError`, `DaemonHandle`. |
| `src/main.rs` | `clap` CLI entrypoint, sets `umask(0o077)`, loads optional `--config` / `AETHER_CONFIG` (`0o600`), enforces `CLI > env > config > default` precedence, initializes `pretty` or `json` logging, starts daemon, and handles `SIGTERM`/`SIGINT`. |
| `src/config.rs` | `LogFormat`, `FileConfig` (`#[serde(deny_unknown_fields)]`, omits `llm_api_key` and `allow_loopback_net_for_tests`), `ResourceLimitsFile`, `read_private_file_0600` (`O_RDONLY \| O_NOFOLLOW \| O_CLOEXEC` + unconditional `fstat` `S_ISREG`/`uid == euid`/`0o600`), `load_config_file`, zero-dep `JsonLogFormatter`, and `init_logging`. |
| `src/lock.rs` | `InstanceLock` backed by `flock(LOCK_EX \| LOCK_NB)` on a `0o600` `O_CLOEXEC` file; writes PID and never unlinks on `Drop`. |
| `src/migrations.rs` | Single-source DDL (`STATE_SCHEMA`, `AUDIT_SCHEMA`, `SEMFS_SCHEMA`), `check_existing_user_version_ro` (rejects `< 0` or `> 1` before WAL open), `verify_quick_check`, and `migrate_{state,audit,semfs}_db` (`user_version = 1`). |
| `src/audit.rs` | Dedicated `aetherd-audit` MPSC writer thread (`AUDIT_CHANNEL_CAPACITY = 1024`), SHA-256 chain, pure-Rust RFC 2104 HMAC-SHA256 checkpoints (`audit_checkpoints`), constant-time compare, `ValueRef`-guarded `verify_chain_with_tip`, `backup_to` (`VACUUM INTO ?1`), and bounded `export_jsonl`. |
| `src/state.rs` | `StateStore` managing `state.db` (`agents`, `capabilities`, `vcm_pages`, `daemon_meta`), `ContextSwapStore` impl, monotonic `last_seen_ms` updates committed atomically inside `with_tx(now_ms, ...)`, `backup_to`, and crash-recovery reconciliation. |
| `src/semfs.rs` | `SemFsStore` managing `semfs.db` (separate write and read-only connections), SHA-256 delta indexing with `files_skipped <= files_scanned` (N6), `hashed-ngram-v1` 256-dim embeddings, `backup_to`, and pre-ranking capability-filtered FTS5 + cosine RRF search. |
| `src/net.rs` | Shared SSRF-safe `reqwest::Client` (`.no_proxy()`, `.redirect(Policy::none())`, no compression), `SsrfSafeResolver` (`5s` DNS timeout, dual-stack fallback), `SsrfDeniedError` marker + `source()` chain walk, `is_blocked_ip`, `normalize_url_for_cap`, and `execute_http_fetch` (manual redirects `<= 5`, `https -> http` denial, cross-origin `Authorization`/`Cookie` stripping). |
| `src/openai.rs` | `OpenAiCompatProvider` over `/chat/completions` with retries (`429`/`502`/`503`/`504` + connect/timeout, capped `Retry-After` / UUID-jittered exponential backoff) and `CircuitBreaker` (`failure_threshold = 5`, `cooldown = 30s`, `HalfOpen` RAII `ProbeGuard`). |
| `src/metrics.rs` | Lock-free `Metrics` (`AtomicU64` counters + `LatencyRecorder` for `inference_latency` and `exec_latency`) and `db_file_size_bytes` (including `-wal`/`-shm`). |
| `src/daemon.rs` | `start_daemon`, `MonotonicClock`, `DaemonCtx`, two-phase `RawRequestHeader` decode, `SO_PEERCRED` auth, composed startup sandbox probe, `mutation_lock`, `TurnGuard`, `handle_backup`, `handle_delegate_goldfish`, syscall dispatch, and multi-step `Ask` loop with 7 tools (`fs_read`, `fs_write`, `exec`, `semfs_query`, `semfs_index`, `http_fetch`, `delegate_goldfish`). |
| `tests/e2e_os.rs` | Offline E2E tests covering v0.1 CUJs 1–5 and v1.0 CUJs 6–10 plus regression tests. |

## Runtime Guarantees & Subsystems

### Control Plane, Auth & Concurrency (`src/daemon.rs`)

- **Directory and socket hardening (N2)**: `ensure_dir_0700` validates directories via `symlink_metadata` + `open_dir_path_nosymlink` + `fstat` (ownership + mode `0o700`). `socket_parent` is canonicalized before checking `sun_path <= 107` (`MAX_SUN_PATH_BYTES`), and `socket_path` is set to `0o600`.
- **Single-instance locking**: Acquires `<state_dir>/aetherd.lock` (plus `<socket_path>.lock` if separate) before removing any stale socket. Lock files are never unlinked.
- **Two-phase protocol v2 decode**: Reads `RawRequestHeader` first and runs `check_version()`, returning `ErrorCode::UnsupportedProtocolVersion` and closing the connection if `protocol_version == 0 || > 2`.
- **Peer auth & limits**: Enforces `stream.peer_cred()?.uid() == geteuid()` (audits `AuthRejected` on mismatch). `MAX_CONNECTIONS = 64`, `FRAME_IO_TIMEOUT = 30s`, `HEAVY_OP_PERMITS = 4`, `NET_OP_PERMITS = 8`, `TurnGate` default `4`, `DEFAULT_MAX_STEPS = 8`, `MAX_DELEGATE_STEPS = 16`, `MAX_SUBSCRIBE_WAIT_MS = 25_000`.
- **Lock ordering**: `std::sync::Mutex<Kernel>` is never held across `.await` or `spawn_blocking`. `mutation_lock` (`tokio::sync::Mutex<()>`) serializes multi-step validate -> `state.db` -> critical `audit.db` -> `Kernel` commit flows.
- **Composed startup probe**: Runs `probe_sandbox_capabilities` once inside `spawn_blocking`. `CgroupMode::Auto` resolves once at startup (`Required` if probe succeeded, else `Disabled`). `execute_bwrap_exec` fails closed with `ErrorCode::SandboxUnavailable` if required `seccomp` or `cgroup_v2` failed the probe.
- **Cancellation (N5/M4)**: `execute_bwrap_exec` combines `cap_token`, daemon shutdown, agent `turn_token`, and any parent tokens. When cancelled mid-batch, `handle_ask_inner` persists synthetic cancelled `MessageRole::Tool` replies for the cancelled and remaining calls sharing `tool_group_id`, preventing orphaned `Assistant(tool_calls)` pages in Zone 1.

### `MonotonicClock` (`src/daemon.rs`, `src/state.rs`)

- Anchored at boot on `boot_instant` and `boot_effective_ms = max(boot_wall_ms, persisted_last_seen_ms)` loaded from `state.db` `daemon_meta` (failing closed on corrupt/negative values).
- Runtime reads compute `max(wall_ms, boot_effective_ms + elapsed_ms, watermark_ms)` using lock-free atomics.
- `in_rollback` starts `false` so boot-time rollback (`boot_wall_ms + 1000 < persisted_last_seen_ms`) latches on startup and emits a critical `ClockRollbackDetected` audit entry once per episode.
- `StateStore::with_tx(now_ms, ...)` atomically advances `daemon_meta['last_seen_ms']` monotonically on every write transaction, plus startup and shutdown.

### Three SQLite WAL Databases (`src/migrations.rs`, `src/audit.rs`, `src/state.rs`, `src/semfs.rs`)

All three DBs open with `open_sqlite_0600` (`WAL`, `busy_timeout = 5000`, `foreign_keys = ON`, `wal_autocheckpoint = 1000`, mode `0o600` on `.db`/`-wal`/`-shm`). Existing DBs run `check_existing_user_version_ro` *before* opening WAL mode and `PRAGMA quick_check` on boot (fail-closed for `state.db` and `audit.db`; warning for disposable `semfs.db`).

| Database | Sync Mode | Schema (`user_version = 1`) & Key Behavior |
| :--- | :--- | :--- |
| `audit.db` | `FULL` | `audit_events`, `audit_checkpoints`. Dedicated writer thread (`aetherd-audit`). Length-prefixed SHA-256 chain from 64 `'0'`s. Optional `--audit-hmac-key` (`0o600`, max `4096` B) creates `hmac-sha256` checkpoints (else `sha256`). `verify_chain_with_tip` validates every column of both tables via dynamic `ValueRef` (N3), fails closed on `hmac-sha256` without a loaded key or `'sha256'` downgrade when a key is loaded, and checks exact head equality against `expected_tip` if supplied. `export_jsonl` caps at `5000` rows / `768 KiB` (records separated by `\n`, no trailing `\n`). |
| `state.db` | `FULL` | `agents`, `capabilities`, `vcm_pages`, `daemon_meta`. Persists Zone 0/1 only (rejects Zone 2). `reconcile_on_startup` moves `Inferring`/`WaitingTool` -> `Interrupted` and logs `CrashRecovered`. |
| `semfs.db` | `NORMAL` | `semfs_docs`, `semfs_chunks`, `semfs_fts` (FTS5 `unicode61`), `semfs_vectors` (`hashed-ngram-v1`, 256d). Separate write and read-only connections. Pre-filters authorized `doc_id`s before top-50 FTS5 and cosine RRF (`k = 60`). |

### Online Backup (`handle_backup`)

- Rejects relative paths, `..`, paths overlapping `protected_paths`, symlinks, non-directories, non-empty directories (including dangling symlinks), and wrong UIDs (`ErrorCode::SandboxDenied`).
- Tightens permissions to `0o700` after verifying `(dev, ino)` match between the `openat2`-validated fd and reopened `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` fd (defeating TOCTOU swaps).
- Holds `mutation_lock` + `audit.flush()` across parameterized `VACUUM INTO ?1` for `state.db` and `audit.db`, then acquires `heavy_ops` for `semfs.db`. Sets `0o600` on each copy, writes atomic `manifest.json` with SHA-256 digests, and cleans up partial files on any error.

### SSRF-Proof `HttpFetch` (`src/net.rs`)

- Strictly `GET` / `HEAD`, bounded by 8-permit `net_ops` semaphore and response cap `min(cap.max_response_bytes, 512 KiB)`.
- Single shared `reqwest::Client` on `DaemonCtx` with `.no_proxy()`, `.redirect(Policy::none())`, no compression features, `10s` connect timeout, and `SsrfSafeResolver` (`5s` DNS timeout, validates every resolved IP, preserves dual-stack fallback).
- Blocks non-global IPv4 CIDRs (`0/8`, `10/8`, `100.64/10`, `127/8` unless test flag, `169.254/16`, `172.16/12`, `192.0.0/24`, `192.0.2/24`, `192.88.99/24`, `192.168/16`, `198.18/15`, `198.51.100/24`, `203.0.113/24`, `224/4`, `240/4`) and uses a strict IPv6 `2000::/3` allowlist (excluding `2001::/32`, `2001:db8::/32`, `2002::/16`, `3fff::/20`, plus explicit checks for `::`, `::1`, `::ffff:0:0/96`, `::/96`, `64:ff9b::/96`).
- DNS/resolver rejections return `SsrfDeniedError`; `execute_http_fetch` walks `std::error::Error::source()` via `find_ssrf_denied` so they return `ErrorCode::SandboxDenied` and log critical `SandboxDenied`.
- Manual redirects up to `5` hops: rejects URL userinfo, strips `Host` overrides, re-validates allowlist/IPs, denies `https -> http` downgrades, and strips `Authorization`/`Cookie` on cross-origin `(scheme, host, port)` changes.
- `DaemonConfig.allow_loopback_net_for_tests` defaults to `false`, is hardcoded `false` in `main.rs`, and is never exposed via CLI flags, env vars, or `--config`.

### Native EGM Delegation & Event Streaming (`src/daemon.rs`)

- `handle_delegate_goldfish` admits under `mutation_lock`: verifies parent `Elephant` (`Ready` top-level / `WaitingTool` nested), active `Delegate` cap, `token_budget <= max_child_budget`, and `active_children_count < max_children`; spawns read-only Goldfish child with escrowed budget and `attenuate_goldfish_readonly`; audits `AgentSpawned` and critical `GoldfishDelegated`.
- Runs `handle_ask_inner` with `acquire_turn_gate = !nested` (avoiding single-permit deadlock when nested), propagates `delegate_cap_token` (+ parent `turn_token` when nested), clamps `max_steps` to `1..=16`, and unconditionally terminates the child, revokes caps, purges `vcm:<child_id>/*`, and refunds unused budget idempotently.
- `SubscribeEvents` caps `wait_ms` at `25_000 ms`, pins and enables `Notify::notified()` before checking `events_after`, and `handle_ask_inner` publishes `TurnStarted`, `StepCompleted`, `ToolStarted`, `ToolCompleted`, and `TurnCompleted`.

### `OpenAiCompatProvider` Resilience & Token Calibration (`src/openai.rs`, `src/daemon.rs`)

- Retries HTTP `429`/`502`/`503`/`504` and connect/timeout errors up to `3` times with integer `Retry-After` (capped at `30s`) or exponential backoff (`250ms * 2^attempt` + up to 25% UUID-seeded jitter).
- `CircuitBreaker` (`failure_threshold = 5`, `cooldown = 30s`) ignores non-429 `4xx`, tracks mid-body read/oversized errors as upstream failures, uses `HalfOpen { probe_in_flight }` with an RAII `ProbeGuard`, and exposes `is_circuit_open()`.
- Updates per-agent `chars_per_token_milli` only when `provider.name() == "openai"`, `resp.prompt_tokens > 0`, and `prompt_chars >= 200` (including serialized `req.tools` JSON). `DeterministicProvider` and `CassetteProvider` stay pinned at `4000`.

## CLI Flags & Environment (`aetherd`)

Precedence: CLI flags > environment variables > `--config` JSON > built-in defaults.

- `--config` (env: `AETHER_CONFIG`): exact `0o600` JSON file (`deny_unknown_fields`).
- `--state-dir` (env: `AETHER_STATE_DIR`, default: `$XDG_STATE_HOME/aetheros` -> `$HOME/.local/state/aetheros` -> `/tmp/aetheros`).
- `--socket` (env: `AETHER_SOCKET`, default: `<state_dir>/aetherd.sock`).
- `--provider {auto|deterministic|openai|cassette}` (`auto` uses `openai` when `llm_base_url` / `AETHER_LLM_BASE_URL` is non-empty).
- `--cassette-dir` (default: `<state_dir>/cassettes`), `--cassette-mode {record|replay}` (default: `replay`).
- `--max-concurrent-turns` (default: `4`).
- `--bwrap-bin` (default: `/usr/bin/bwrap`), `--systemd-run-bin` (default: `/usr/bin/systemd-run`).
- `--seccomp-mode {required|disabled}` (default: `required`), `--cgroup-mode {required|auto|disabled}` (default: `auto`).
- `--max-pids` (default: `64`), `--memory-max-bytes` (default: `268435456`), `--cpu-quota-percent` (default: `100`).
- `--audit-hmac-key`: exact `0o600` key file (max `4096` bytes) for `hmac-sha256` audit checkpoints.
- `--log-format {pretty|json}` (env: `AETHER_LOG_FORMAT`, default: `pretty`).
- OpenAI env vars: `AETHER_LLM_BASE_URL`, `AETHER_LLM_API_KEY` (never accepted in `--config`), `AETHER_LLM_MODEL` (default: `gpt-4o-mini`).

## Interface

- `start_daemon(config: DaemonConfig) -> Result<DaemonHandle, DaemonError>`
- `DaemonConfig`, `DaemonHandle`, `DaemonError`, `ProviderConfig`, `FileCassetteStore`, `open_sqlite_0600`, `enforce_sqlite_sidecar_0600`, `now_ms`.
- `config::{LogFormat, ResourceLimitsFile, FileConfig, ConfigError, MAX_CONFIG_FILE_BYTES, read_private_file_0600, load_config_file, JsonLogFormatter, init_logging}`.
- `migrations::{STATE_SCHEMA_VERSION, AUDIT_SCHEMA_VERSION, SEMFS_SCHEMA_VERSION, STATE_SCHEMA, AUDIT_SCHEMA, SEMFS_SCHEMA, MigrationError, check_existing_user_version_ro, verify_quick_check, migrate_state_db, migrate_audit_db, migrate_semfs_db}`.
- `audit::{AuditActor, AuditEntry, AuditError, GENESIS_HASH, AUDIT_CHANNEL_CAPACITY, MAX_AUDIT_EXPORT_LIMIT, MAX_AUDIT_EXPORT_BYTES, MAX_HMAC_KEY_BYTES, compute_entry_hash, hmac_sha256_bytes, hmac_sha256_hex}`.
- `lock::{InstanceLock, LockError}`.
- `state::StateStore`.
- `semfs::{SemFsStore, SemFsError, SemFsIndexStats, EMBEDDER_ID, EMBED_DIMS, chunk_text, embed_hashed_ngram}`.
- `net::{NET_OP_PERMITS, MAX_REDIRECTS, MAX_NET_RESPONSE_BYTES, DEFAULT_NET_TIMEOUT_MS, MAX_NET_TIMEOUT_MS, NetFetchOutput, SsrfDeniedError, SsrfSafeResolver, is_blocked_ip, build_net_client, normalize_url_for_cap, execute_http_fetch}`.
- `openai::{OpenAiCompatProvider, MAX_RESPONSE_BYTES, DEFAULT_MAX_RETRIES, DEFAULT_BASE_BACKOFF, MAX_RETRY_AFTER, DEFAULT_FAILURE_THRESHOLD, DEFAULT_CIRCUIT_COOLDOWN, normalize_endpoint, build_request_body, parse_chat_completion_response}`.
- `metrics::{LatencyRecorder, Metrics, db_file_size_bytes}`.
- `daemon::{MonotonicClock, MAX_CONNECTIONS, MAX_SUN_PATH_BYTES, FRAME_IO_TIMEOUT, HEAVY_OP_PERMITS, DEFAULT_EXEC_TIMEOUT_MS, DEFAULT_MAX_STEPS, MAX_DELEGATE_STEPS, DEFAULT_RECALL_K, DEFAULT_SEMFS_TOP_K, DEFAULT_MAX_CONTEXT_TOKENS, DEFAULT_PRIORITY, DEFAULT_TTL_SECS, MAX_SUBSCRIBE_WAIT_MS}`.

## Dependencies

- Workspace: `aether-proto`, `aether-sandbox`, `aether-kernel`.
- External: `tokio`, `tokio-util`, `serde`, `serde_json`, `thiserror`, `uuid`, `sha2`, `hex`, `rusqlite`, `clap`, `tracing`, `tracing-subscriber`, `reqwest`, `libc`.

## Invariants

- All SQLite calls run inside `spawn_blocking` or the dedicated `aetherd-audit` OS thread.
- `audit.db` advances `(last_seq, last_hash)` only after SQLite `COMMIT` succeeds.
- `canonicalize_exec_bin` resolves symlinks on `Exec.allowed_bins` and rejects binaries inside `rw_binds`.
- `TurnGuard` clears Zone 2 on drop and restores `Ready` only from `Inferring` or `WaitingTool`.
- `read_private_file_0600` rejects symlinks, non-regular files, wrong UID, and any mode other than exact `0o600` (even as root).
- `DaemonHealth.healthy` checks DB connectivity, circuit breaker, and required sandbox capabilities; `clock_rollback_detected` is surfaced without flipping `healthy` to `false`.

## Side Effects

- Sets process `umask(0o077)` in `main.rs`.
- Creates/maintains `0o700` state/socket/backup directories and `0o600` lock files, UDS socket, SQLite WAL files/sidecars, backup DBs, and `manifest.json`.
- Spawns `aetherd-audit` OS thread, `bwrap` / `systemd-run` child processes (via `aether-sandbox`), and outbound HTTP(S) requests for `OpenAiCompatProvider` or authorized `HttpFetch`.

## Verification

- Run: `cargo test -p aetherd`
