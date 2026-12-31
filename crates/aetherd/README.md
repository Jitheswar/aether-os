# aetherd

## Overview

`aetherd` is the single local daemon binary and library adapter for AetherOS v0.1. It combines `aether-proto`, `aether-sandbox`, and `aether-kernel` with a `0600` Unix Domain Socket (UDS) control plane, exclusive `flock` single-instance locking, three decoupled SQLite WAL databases (`audit.db`, `state.db`, `semfs.db`), filesystem-backed cassette storage (`FileCassetteStore`), and `OpenAiCompatProvider`.

## File Map

| File | Responsibility |
| :--- | :--- |
| `src/lib.rs` | Declares modules, exports `ProviderConfig`, `DaemonConfig`, `FileCassetteStore`, `open_sqlite_0600`, `enforce_sqlite_sidecar_0600`, `now_ms`, and re-exports `start_daemon`, `DaemonError`, `DaemonHandle`. |
| `src/main.rs` | CLI entrypoint (`clap`), sets `umask(0o077)`, resolves `state_dir`/`socket`/`provider` flags and env vars, runs `start_daemon`, and races `SIGTERM`/`SIGINT` against `handle.wait()` so `DaemonShutdown` exits cleanly. |
| `src/lock.rs` | `InstanceLock` backed by `flock(LOCK_EX | LOCK_NB)` on a `0600` `O_CLOEXEC` file; writes PID and never unlinks on `Drop`. |
| `src/audit.rs` | `AuditActor` dedicated MPSC writer thread (`AUDIT_CHANNEL_CAPACITY = 1024`) managing `audit.db` with SHA-256 length-prefixed hash chaining, `log_critical`, `log_normal`, `tail`, and `verify_chain`. |
| `src/state.rs` | `StateStore` managing `state.db` (`agents`, `capabilities`, `vcm_pages`), implementing `ContextSwapStore` and startup crash-recovery reconciliation. |
| `src/semfs.rs` | `SemFsStore` managing `semfs.db` (separate write and read-only connections), SHA-256 delta indexing, `hashed-ngram-v1` 256-dim embeddings, and pre-ranking capability-filtered hybrid FTS5 + cosine RRF search. |
| `src/openai.rs` | `OpenAiCompatProvider` implementing `InferenceProvider` over HTTP(S) `/chat/completions` using `reqwest`. |
| `src/daemon.rs` | `start_daemon`, `DaemonHandle`, `DaemonCtx`, UDS accept loop, `SO_PEERCRED` verification, `mutation_lock` serialization, `TurnGuard`, `canonicalize_exec_bin`/`canonicalize_scope`, syscall dispatch, and multi-step `Ask` loop. |
| `tests/e2e_os.rs` | Offline black-box E2E tests covering CUJ 1–5 plus regression tests for cancel/pause/kill state handling, `DaemonShutdown` exit, `Ask` recall/path handling, and symlinked `exec` binaries. |

## UDS Control Plane

- **Permissions and paths**: `aetherd` sets `umask(0o077)` in `main.rs`, creates or checks `state_dir` (and the socket parent directory if separate) is owned by EUID with mode `0o700`, enforces `socket_path` byte length `<= 107` (`MAX_SUN_PATH_BYTES`), binds the socket, and sets mode `0o600`.
- **Single-instance locking**: Acquires `<state_dir>/aetherd.lock` (plus `<socket_path>.lock` when the socket is outside `state_dir`) via `InstanceLock::acquire` *before* removing any stale socket file. Lock files are released only by closing the fd, never unlinked.
- **Peer authentication**: Verifies `stream.peer_cred()?.uid() == geteuid()` on every connection. Mismatches flush a critical `AuthRejected` audit record and close the socket.
- **Concurrency and limits**: `MAX_CONNECTIONS = 64`, `FRAME_IO_TIMEOUT = 30s`, `HEAVY_OP_PERMITS = 4` (for `Exec` and `SemFsIndex`), `TurnGate` (`max_concurrent_turns`, default `4`), `DEFAULT_MAX_STEPS = 8`, `DEFAULT_EXEC_TIMEOUT_MS = 30_000`.
- **Lock ordering**: `Kernel` is guarded by `Arc<std::sync::Mutex<Kernel>>` (never held across `.await` or `spawn_blocking`). An async `mutation_lock: Arc<tokio::sync::Mutex<()>>` serializes multi-step validate -> `state.db` write -> `audit.db` critical flush -> `Kernel` commit sequences across `SpawnAgent`, `CapGrant`, `CapAttenuate`, `CapRevoke`, and `KillAgent`.
- **Shutdown**: Triggered by `SIGTERM`, `SIGINT`, or `SyscallRequest::DaemonShutdown`. Cancels all agent tokens, drains active connections (up to 2 s), logs `DaemonShutdown`, flushes and shuts down `AuditActor`, unlinks `aetherd.sock`, and drops `InstanceLock` fds.

## Three Decoupled SQLite WAL Databases

All three DBs live in `state_dir`, are opened via `open_sqlite_0600` (`journal_mode = WAL`, `busy_timeout = 5000`, `foreign_keys = ON`, `wal_autocheckpoint = 1000`), and enforce `0o600` on `.db`, `-wal`, and `-shm`.

| Database | Sync Mode | Concurrency | Tables & Key Behavior |
| :--- | :--- | :--- | :--- |
| `audit.db` | `FULL` | Dedicated OS thread (`aetherd-audit`), MPSC capacity `1024` | `audit_events`. Length-prefixed SHA-256 chain (`prev_hash\|seq\|timestamp_ms\|agent_id\|actor_uid\|event_type\|len:payload_json`) starting at 64 `'0'`s. `tail` and `verify_chain` flush the writer first and read in `BEGIN DEFERRED`. |
| `state.db` | `FULL` | `Arc<Mutex<Connection>>` via `spawn_blocking` | `agents`, `capabilities`, `vcm_pages` (+ `idx_vcm_pages_agent_zone_seq`). Persists Zone 0 and Zone 1 only (rejects Zone 2). `reconcile_on_startup` transitions `Inferring`/`WaitingTool` -> `Interrupted` on boot and logs `CrashRecovered`. |
| `semfs.db` | `NORMAL` | Separate write (`Arc<Mutex<Connection>>`) and read-only connections via `spawn_blocking` | `semfs_docs`, `semfs_chunks`, `semfs_fts` (FTS5 `unicode61` with insert/delete/update triggers), `semfs_vectors` (`embedder_id = 'hashed-ngram-v1'`, `dims = 256`). Skips `.git`/`target`/`node_modules`, symlinks, files `> 4 MiB`, and NUL binary files. |

### SemFS Hybrid Search

- Chunks UTF-8 text into `1024`-char windows with `128`-char overlap (`CHUNK_STEP_CHARS = 896`).
- Embeds lowercase word (`w:<word>`) and 3-char sliding window (`c:<tri>`) features via signed SHA-256 hashing into L2-normalized `[f32; 256]` vectors.
- `SemFsStore::query` pre-filters authorized `doc_id`s before top-50 FTS5 (`bm25(semfs_fts) ASC`) and top-50 cosine dot-product scans: a `vcm:` row is visible only to its owning `agent_id`, and an `fs` row is visible only if it matches both an active `FsRead` root and an active `SemFsQuery` prefix.
- Fuses FTS5 and vector ranks via Reciprocal Rank Fusion (`RRF_K = 60.0`), ordered by `(rrf_score DESC, chunk_id ASC)`.
- `KillAgent` deletes `vcm:<agent_id>/%` from `semfs.db` (cascading to chunks, vectors, and FTS5).

## `OpenAiCompatProvider` (`src/openai.rs`)

- Configured via `AETHER_LLM_BASE_URL`, optional `AETHER_LLM_API_KEY` (omits `Authorization` header when unset/empty), and `AETHER_LLM_MODEL` (default `"gpt-4o-mini"`).
- Normalizes `{base_url}/chat/completions`, trimming trailing slashes.
- Rejects non-loopback `http://` base URLs when an API key is set (permits `localhost`, `127.0.0.1`, `::1`).
- Uses `reqwest::Client` with `10s` connect timeout, `120s` request timeout, and `MAX_RESPONSE_BYTES = 4 MiB`.
- Encodes/decodes OpenAI `tool_calls` including stringified `function.arguments` JSON. Never logs `api_key`.

## CLI Flags & Environment (`aetherd`)

- `--state-dir` (env: `AETHER_STATE_DIR`, default: `$XDG_STATE_HOME/aetheros` -> `$HOME/.local/state/aetheros` -> `/tmp/aetheros`)
- `--socket` (env: `AETHER_SOCKET`, default: `<state_dir>/aetherd.sock`)
- `--provider {auto|deterministic|openai|cassette}` (`auto` selects `openai` if `AETHER_LLM_BASE_URL` is non-empty, else `deterministic`)
- `--cassette-dir` (default: `<state_dir>/cassettes`), `--cassette-mode {record|replay}`
- `--max-concurrent-turns` (default: `4`), `--bwrap-bin` (default: `/usr/bin/bwrap`)

## Interface

- `start_daemon(config: DaemonConfig) -> Result<DaemonHandle, DaemonError>`
- `DaemonConfig`, `DaemonHandle`, `DaemonError`, `ProviderConfig`, `FileCassetteStore`
- `open_sqlite_0600`, `enforce_sqlite_sidecar_0600`, `now_ms`
- `audit::{AuditActor, AuditEntry, AuditError, GENESIS_HASH, AUDIT_CHANNEL_CAPACITY, compute_entry_hash}`
- `lock::{InstanceLock, LockError}`
- `state::StateStore`
- `semfs::{SemFsStore, SemFsError, SemFsIndexStats, EMBEDDER_ID, EMBED_DIMS, chunk_text, embed_hashed_ngram}`
- `openai::{OpenAiCompatProvider, MAX_RESPONSE_BYTES, normalize_endpoint, build_request_body, parse_chat_completion_response}`

## Invariants

- All SQLite operations execute inside `spawn_blocking` or the dedicated `aetherd-audit` OS thread, never on Tokio async worker threads.
- `audit.db` advances its cached `(last_seq, last_hash)` only after SQLite `COMMIT` succeeds.
- `canonicalize_exec_bin` resolves symlinks on `Exec.allowed_bins` and rejects any binary whose canonical path falls inside `rw_binds`.
- `TurnGuard` clears Zone 2 on drop and restores `Ready` only if the agent is still in `Inferring` or `WaitingTool` (preventing cancelled turns from undoing `PauseAgent` or resurrecting `Terminated` agents).
- `Ask` Step 2 (`recall_query`) requires both active `SemFsQuery` and active `FsRead` capabilities.
- `Ask` `fs_read`/`fs_write` tool execution normalizes optional `args.root` and absolute `args.rel_path` relative to the matched `cap.scope.root`.

## Side Effects

- Sets process `umask(0o077)` in `main.rs`.
- Creates/updates `0o700` directories, `0o600` lock files, `0o600` UDS socket, and `0o600` SQLite WAL files and sidecars.
- Spawns the `aetherd-audit` OS thread, `bwrap` child processes (via `aether-sandbox`), and outbound HTTP(S) requests only when `OpenAiCompatProvider` is selected.

## Verification

- Run: `cargo test -p aetherd`
