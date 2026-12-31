# EGM Resolution Report — AetherOS v0.1

*   **Author:** `elephant-drafter`
*   **Date:** 2026-12-31
*   **Resolved Design Document:** [aether-os.md](../aether-os.md) (`Status: Approved`)
*   **Input Review Reports:**
    *   [01_zoom_out.md](./01_zoom_out.md) (2 Blockers, 6 Majors, 2 Nits)
    *   [02_comprehension.md](./02_comprehension.md) (2 Blockers, 10 Majors, 8 Nits)
    *   [03_design_critic.md](./03_design_critic.md) (7 Blockers, 10 Majors, 5 Nits)
    *   [04_readiness.md](./04_readiness.md) (10 Blockers, 12 Majors, 5 Nits)

--------------------------------------------------------------------------------

## Resolution Summary

Every Blocker and Major across all four fresh-context Goldfish reviews is classified below as **FIX** or **CONTEST** with concrete technical rationale. All accepted `FIX` items (plus high-value Nits) have been applied directly to [aether-os.md](../aether-os.md) and aligned in [concepts_brief.md](../../../concepts_brief.md).

--------------------------------------------------------------------------------

## 1. Zoom-Out Review (`01_zoom_out.md`)

| ID | Severity | Decision | Technical Rationale & Applied Change |
| :--- | :---: | :---: | :--- |
| **ZO-B1** | Blocker | **FIX** | Dropped dead `CapabilityScope::Net` and unexercised `CapabilityScope::SemFsWrite` (deferred to v0.2; JSON-tagged `scope_json` makes future additions non-breaking). Replaced speculative agent-to-agent `IpcPublish`/`IpcPoll` pub/sub with a lean `KernelEventBus` in `aether-kernel/src/ipc.rs` strictly tied to kernel lifecycle/audit events + operator `SubscribeEvents` syscall. |
| **ZO-B2** | Blocker | **FIX** | Added a cohesive synchronous `Kernel` facade in `aether-kernel/src/lib.rs` owning `CapabilityTable`, `VcmManager`, `Scheduler`, and `KernelEventBus` so Elephant/Goldfish invariants live and unit-test inside `aether-kernel` while `daemon.rs` stays a thin I/O adapter. Extracted a pure `CassetteStore` trait in `aether-kernel/src/infer.rs` (zero disk I/O in `aether-kernel`), placing `FileCassetteStore` in `aetherd`. |
| **ZO-M1** | Major | **CONTEST** (mitigated) | Kept the dedicated single MPSC writer actor for `audit.db` to isolate hash-chained append commits from concurrent syscall handlers and preserve `log_async` vs `log_critical` backpressure isolation. Eliminated the read-after-write race by requiring an explicit MPSC `Flush` barrier before `tail()` and `verify_chain()`, and upgraded `audit.db` to `PRAGMA synchronous = FULL`. |
| **ZO-M2** | Major | **FIX** | Kept Zone 2 (`EphemeralRecall`) strictly in memory (removed `'EphemeralRecall'` from `vcm_pages.zone` and removed `clear_ephemeral` from `ContextSwapStore`). Deleted redundant `vcm_snapshots` table and moved `current_turn` onto the `agents` table. |
| **ZO-M3** | Major | **CONTEST** (partial **FIX**) | Kept offline 256-dim `hashed-ngram-v1` + RRF (`k = 60`) in `semfs.db` because hybrid lexical+vector ranking with versioned `(embedder_id, dims)` storage is an explicit v0.1 deliverable (CUJ 4). Applied **FIX** to both security defects: made `SemFsQuery` capability strictly mandatory (fail-closed) and pushed capability-prefix filtering into SQL/pre-ranking before top-50 truncation. |
| **ZO-M4** | Major | **FIX** | Removed contradictory priority-queue prose and standardized `TurnGate` on FIFO `Arc<tokio::sync::Semaphore>`. Trimmed unreachable `AgentState::{Created, Completed}` variants (7 reachable states remain). Reconciled `SpawnAgent.path_bounds` with `attenuate_goldfish_readonly` and unified `ContextSwapStore`. |
| **ZO-M5** | Major | **FIX** | Eliminated recursive `cargo build` inside `e2e_os.rs`. Placed CUJ 5 CLI binary tests in `crates/aether-cli/tests/e2e_cli.rs` (using `env!("CARGO_BIN_EXE_aether")` with `aetherd` in `aether-cli`'s `[dev-dependencies]`, preserving the acyclic DAG) and `aetherd` `SIGTERM` tests in `e2e_os.rs` using `env!("CARGO_BIN_EXE_aetherd")`. |
| **ZO-M6** | Major | **CONTEST** (partial **FIX**) | Retained exact Cargo workspace versions, public struct/enum definitions, and explicit file boundaries because the EGM Implementation Readiness Standard (`Zero-Decision Rule`, enforced in `04_readiness.md`) requires zero implementer guesswork. Applied **FIX** to eliminate cross-section duplication by stating each schema/type once as a single source of truth. |

--------------------------------------------------------------------------------

## 2. Comprehension Review (`02_comprehension.md`)

| ID | Severity | Decision | Technical Rationale & Applied Change |
| :--- | :---: | :---: | :--- |
| **CO-B1** | Blocker | **FIX** | Explicitly defined LLM tool-to-capability resolution: raw `CapId` handles are never serialized into prompts or LLM tool arguments. `Kernel::resolve_tool_cap()` matches each LLM tool call (`fs_read`, `fs_write`, `exec`, `semfs_query`) against the caller agent's active capabilities in deterministic longest-prefix order and fails closed if none authorizes the target. |
| **CO-B2** | Blocker | **FIX** | Added `path_bounds: Option<Vec<PathBuf>>` to `SyscallRequest::SpawnAgent` and defined the complete `(role, parent_id, initial_scopes, path_bounds)` derivation matrix (rejecting orphan `Goldfish` with `parent_id = None`, rejecting `Goldfish -> Elephant` escalation, defining empty vs non-empty `initial_scopes`, and failing closed with `AttenuationViolation` on any over-broad request). |
| **CO-M1** | Major | **FIX** | Unified `ContextSwapStore` to one authoritative trait (`save_page`, `mark_evicted`, `touch_evicted`, `load_evicted_page`, `update_agent_turn`), with `aetherd` indexing evicted pages returned by `VcmManager::append_history` into `semfs.db`. |
| **CO-M2** | Major | **FIX** | Removed the fail-open parenthetical on `SemFsQuery`. Both `SyscallRequest::SemFsQuery` and `Ask.recall_query` / `semfs_query` tool require an active `SemFsQuery` capability (`ErrorCode::CapabilityDenied` when absent) AND intersect `fs` hits with active `FsRead` roots. |
| **CO-M3** | Major | **FIX** | Added an explicit **Trust Boundary & Syscall Authority** table distinguishing privileged local-operator syscalls (authenticated by `SO_PEERCRED` UID match) from agent-scoped syscalls, and applied the forbidden-path denylist to `SemFsIndex`. |
| **CO-M4** | Major | **FIX** | Removed dead `Created`/`Completed` states, added the full `AgentState` legal-transition table (including `WaitingTool -> Inferring`), defined `AskOutcome { Completed, Preempted, Cancelled, MaxStepsReached }`, and specified exact Zone 1 commit timing for `Ask.prompt`. |
| **CO-M5** | Major | **FIX** | Clarified Zone 1 eviction ordering `(priority ASC, seq ASC)` for resident pages (explaining the trade-off vs strict oldest-first prefix dropping and reserving `last_accessed_turn` updates for `fault_in`), with explicit default priority constants per message type. |
| **CO-M6** | Major | **FIX** | Removed redundant `CapabilityRecord.token_budget`, keeping budget strictly on `AgentInfo` with child-spawn escrow from `parent.remaining_budget()` plus pre-flight token estimation and `max_tokens` clamping before `InferenceProvider::complete()`. |
| **CO-M7** | Major | **FIX** | Clarified `VcmFaultIn` as an operator/daemon paging primitive placing a freshly-minted ephemeral Zone 2 copy in memory (appending alongside `recall_query` hits up to remaining headroom and returning `KernelError::PageTooLarge` if an individual faulted page cannot fit even an empty Zone 2). |
| **CO-M8** | Major | **FIX** | Defined exact `--provider auto` resolution (`OpenAi` when `AETHER_LLM_BASE_URL` is non-empty, else `Deterministic`), optional `AETHER_LLM_API_KEY` for local servers, and `ProviderConfig::Cassette { dir, mode, inner: Box<ProviderConfig> }`. |
| **CO-M9** | Major | **FIX** | Specified canonical absolute path matching for `allowed_bins`, clarified non-zero exit inside `bwrap` returns `Ok(ExecResult { exit_code != 0 })` with `ToolExec` audit (while denied bin/path returns `Err(SandboxDenied)` with `SandboxDenied` audit), and added the exhaustive `KernelError`/`SandboxError` -> `ErrorCode` table. |
| **CO-M10** | Major | **FIX** | Replaced agent pub/sub with the lean ephemeral `KernelEventBus` (`SubscribeEvents { after_seq, limit }`), explicitly documenting in-memory volatility and ring-buffer wrap behavior (`dropped_before_seq` indicator). |

--------------------------------------------------------------------------------

## 3. Design Critic Review (`03_design_critic.md`)

| ID | Severity | Decision | Technical Rationale & Applied Change |
| :--- | :---: | :---: | :--- |
| **DC-B1** | Blocker | **FIX** | Added a kernel-enforced forbidden-path denylist (`protected_paths = [state_dir, socket_path, socket_parent_if_custom]`) rejecting any `FsRead`, `FsWrite`, `Exec` (`ro_binds`/`rw_binds`/`workdir`), or `SemFsIndex` path that equals, is a descendant of, or is an ancestor of any protected path (`ErrorCode::SandboxDenied`). Blocks `bwrap` UDS `SO_PEERCRED` escape and direct DB tampering. |
| **DC-B2** | Blocker | **FIX** | Required existing canonical directories at grant time; `openat2.rs` now opens `root` itself via `openat2(AT_FDCWD, canonical_root, O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW, RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS)` on every call; `bwrap.rs` validates every bind path and `workdir` with `openat2(O_PATH|O_DIRECTORY|O_CLOEXEC, RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS)` before spawn. |
| **DC-B3** | Blocker | **FIX** | Added `O_NONBLOCK` to all `openat2` leaf opens before `fstat` (`S_ISREG`) + `Read::take(max_bytes + 1)` on reads; switched `write_confined_file` to atomic temp-file (`O_CREAT|O_EXCL|O_NONBLOCK`, `0o600`) + `sync_data()` + `renameat` + `fsync(parent_fd)` with `OpenHow.mode = 0` on non-`O_CREAT` calls and explicit `EINVAL` mapping. |
| **DC-B4** | Blocker | **FIX** | Made `SemFsQuery` strictly mandatory (fail-closed), enforced `is_goldfish_allowed_scope()` in `CapGrant` and `CapAttenuate` post-spawn, rejected `SpawnAgent { role: Goldfish, parent_id: None }`, and enforced `!parent.revoked && now_ms < parent.expires_at_ms` in `CapAttenuate`. |
| **DC-B5** | Blocker | **FIX** | Pushed capability filtering into SQL (`semfs_docs` join on `vcm:<agent_id>/%` and authorized `fs` prefixes) plus exact Rust `Path::starts_with` verification **before** top-50 FTS5 and top-50 vector scoring/ranking. Eliminates zero-recall starvation and rank side-channel leakage. |
| **DC-B6** | Blocker | **FIX** | Mandated `tokio::task::spawn_blocking` for all SQLite (`state.db`, `semfs.db`, `audit.db` reads) and `openat2` disk I/O; consolidated kernel tables behind one short-lived `Arc<Mutex<Kernel>>` never held across `.await`; mandated write-ahead order (`state.db` -> `audit.db` critical flush -> in-memory `Kernel`). |
| **DC-B7** | Blocker | **FIX** | Added `tool_calls_json`, `tool_call_id`, and `tool_group_id` to `VcmPage` and `vcm_pages`, atomic tool-group eviction, `FsRead`/`FsWrite` UDS cap of `768 KiB` (below `1 MiB` frame limit), tool-output truncation to <=50% of available Zone 1 headroom, and `KernelError::PageTooLarge` on oversized single prompts. |
| **DC-M1** | Major | **FIX** | Added `max_connections = 64`, per-frame read/write timeout (`30s`), bounded `Exec`/`SemFsIndex` concurrency semaphore (`4`), `0o700` socket parent dir enforcement, and socket-colocated lock derivation when `--socket` overrides default. |
| **DC-M2** | Major | **FIX** | Added `--size 67108864 --tmpfs /tmp` (64 MiB), `--cap-drop ALL`, `pre_exec` rlimits (`RLIMIT_NPROC=64`, `RLIMIT_FSIZE=64MiB`, `RLIMIT_NOFILE=256`), concurrent stdout/stderr draining (`tokio::join!`) with `truncated` flags, explicit `child.kill().await; child.wait().await`, canonical absolute `allowed_bins` outside `rw_binds`, and `workdir ∈ ro_binds ∪ rw_binds`. |
| **DC-M3** | Major | **FIX** | Removed dead `capabilities.token_budget`, added child budget escrow from `parent.remaining_budget()` (refunded on child termination), and added pre-flight prompt token check + `InferenceRequest.max_tokens` clamping before provider calls. |
| **DC-M4** | Major | **FIX** | Removed `IpcSubscribe` capability (eliminating Goldfish pre-spawn IPC leak), defined deterministic kernel-side tool-to-`CapId` resolution without exposing `CapId`s to prompts, and explicitly required `WHERE page_id = ?1 AND agent_id = ?2 AND evicted = 1` in `load_evicted_page`. |
| **DC-M5** | Major | **FIX** | Switched `audit.db` hash input to length-prefixed canonical bytes over exact stored DB columns (no JSON re-serialization drift), added contiguous `seq` check inside a `BEGIN DEFERRED` transaction, upgraded `audit.db`/`state.db` to `PRAGMA synchronous = FULL`, updated `(last_seq, last_hash)` only post-commit, and documented same-UID tail-truncation limit in Threat Model. |
| **DC-M6** | Major | **FIX** | Moved `Ready -> Inferring` transition before SemFS recall, added RAII `TurnGuard` clearing Zone 2 and restoring `Ready` on error/disconnect, resolved `TurnGate` to FIFO `Semaphore`, and added per-`CapId` child `CancellationToken` so `CapRevoke` kills in-flight `bwrap` subprocesses immediately. |
| **DC-M7** | Major | **FIX** | Separated `SemFsStore` read-only connection from write connection (revising latency note to realistic single-core ~50 ms at 10k chunks), purged `vcm:<agent_id>/*` on `KillAgent`, enforced canonical `Path::starts_with` deletion pruning, and added `umask(0o077)` + `open_sqlite_0600()` for `0o600` DB/WAL/SHM files. |
| **DC-M8** | Major | **FIX** | Replaced unbounded multi-topic `IpcBus` with bounded single-ring `KernelEventBus` (`MAX_EVENTS = 256`, typed `KernelEvent` variants) — completely eliminating topic-map and payload OOM vectors. |
| **DC-M9** | Major | **FIX** | Configured `OpenAiCompatProvider` with `10s` connect timeout, `120s` total timeout, `4 MiB` response body cap, and non-loopback `http://` rejection when `api_key` is non-empty; `FileCassetteStore` uses `<hash>.<uuid>.tmp` with mode `0o600`. |
| **DC-M10** | Major | **FIX** | Added a dedicated **Threat Model, Risks & Limits** section detailing trusted operator vs untrusted LLM/sandboxed child boundaries, same-UID limits, `SemFsIndex` denylist, and global `max_agents = 128` / WAL auto-checkpoint limits. |

--------------------------------------------------------------------------------

## 4. Implementation Readiness Review (`04_readiness.md`)

| ID | Severity | Decision | Technical Rationale & Applied Change |
| :--- | :---: | :---: | :--- |
| **IR-B1** | Blocker | **FIX** | Added `"macros"` to `aether-sandbox`'s `[dependencies]` `tokio` features and explicitly specified `#[tokio::main(flavor = "current_thread")]` in `aether-cli/src/main.rs`. |
| **IR-B2** | Blocker | **FIX** | Wrote complete typed Rust definitions for every struct and enum in `aether-proto/src/types.rs` (including `AskOutcome`), omitted `Eq` on `SemFsHit` and JSON-value structs, and derived `Copy, Hash, PartialOrd, Ord` on `AgentId`, `CapId`, `PageId`. |
| **IR-B3** | Blocker | **FIX** | Wrote complete typed Rust definitions and defaults for all `SyscallRequest` and `ResponsePayload` variants, specified serde default externally-tagged PascalCase format, and added the complete 1-to-1 `SyscallRequest -> ResponsePayload` table. |
| **IR-B4** | Blocker | **FIX** | Defined exact JSON parameter schemas for all 4 active `Ask` tools (`fs_read`, `fs_write`, `exec`, `semfs_query`), defined tool-failure handling (structured error tool result appended to Zone 1 + audit log), wrote complete `infer.rs` struct definitions, and added `tool_calls_json`/`tool_call_id`/`tool_group_id` to `VcmPage`/`vcm_pages`. |
| **IR-B5** | Blocker | **FIX** | Kept Zone 2 strictly in memory (eliminating `vcm_pages` PK collision and eviction data loss on `VcmFaultIn`), specified `MessageRole::System` for `push_ephemeral`, defined per-role priority constants, per-agent monotonic `seq`, and explicit `current_turn` increment on every `Ask` completion. |
| **IR-B6** | Blocker | **FIX** | Reconciled `SpawnAgent.path_bounds` with `attenuate_goldfish_readonly`, defined the exhaustive `(role, parent_id, initial_scopes, path_bounds)` derivation matrix, and enforced Goldfish read-only checks in `CapGrant`/`CapAttenuate`. |
| **IR-B7** | Blocker | **FIX** | Standardized `TurnGate` on FIFO `Arc<tokio::sync::Semaphore>` across both Architecture §6 and Detailed Plan §15. |
| **IR-B8** | Blocker | **FIX** | Removed `SandboxError::TimedOut`; timeouts kill+wait the child and return `Ok(BwrapOutput { exit_code: -1, stdout, stderr, timed_out: true, stdout_truncated, stderr_truncated })` (signal termination sets `exit_code = 128 + sig`, or `-1` on timeout). |
| **IR-B9** | Blocker | **FIX** | Made `SemFsQuery` capability strictly mandatory, dropped unused `CapabilityScope::SemFsWrite`, and pushed capability filtering before top-50 FTS5 and top-50 vector ranking. |
| **IR-B10** | Blocker | **FIX** | Added the complete `aether` CLI specification table (exact subcommands, positionals, flags, defaults, `#[arg(long, global = true)]` on `--socket`/`--state-dir`/`--json`, `--scope-json` + convenience flags), exhaustive `ErrorCode -> exit code` table, stdout/stderr routing, and exact column headers for every formatted table. |
| **IR-M1** | Major | **FIX** | Enumerated all `KernelError`, `SandboxError`, and `DaemonError` variants with an exhaustive mapping table to `ErrorCode` and audit event types. |
| **IR-M2** | Major | **FIX** | Added the complete 7-state `AgentState` transition table and explicit `Ask.prompt` Zone 1 commit/rollback semantics on preemption and cancellation. |
| **IR-M3** | Major | **FIX** | Added `inner: Box<ProviderConfig>` to `ProviderConfig::Cassette`, documented exact `--provider auto` env-var rules, and added `--bwrap-bin` (default `/usr/bin/bwrap`). |
| **IR-M4** | Major | **FIX** | Specified deterministic column-based canonical hashing, enumerated all `AuditEventType` variants, added MPSC `Flush` before `tail`/`verify_chain`, verified contiguous `seq` (starting at 1), and defined `tail` order (`seq DESC` limited then reversed to chronological `seq ASC`). |
| **IR-M5** | Major | **FIX** | Mandated single `Arc<std::sync::Mutex<Kernel>>` dropped before every `.await` / `spawn_blocking`, cloning `CancellationToken` beforehand, and rejecting concurrent `Ask` on non-`Ready` agents with `ErrorCode::AgentNotReady`. |
| **IR-M6** | Major | **FIX** | Specified `umask(0o077)` at startup plus shared `open_sqlite_0600(path)` helper enforcing `0o600` on `.db`, `-wal`, and `-shm` files. |
| **IR-M7** | Major | **FIX** | Removed redundant `CapabilityRecord.token_budget`, required existing directories for path capabilities at grant time, and required skipping revoked/expired parent caps and deduplicating results in `attenuate_goldfish_readonly`. |
| **IR-M8** | Major | **FIX** | Specified exact `embed_hashed_ngram` tokenization (`"w:"`/`"c:"` prefixes, zero-norm guard), FTS5 sanitization & empty-query handling, `ORDER BY bm25(semfs_fts) ASC`, `1024/128` (`step = 896`) chunking, canonical `Path::starts_with` deletion pruning, and `SemFsIndexStats` struct fields. |
| **IR-M9** | Major | **FIX** | Specified `OpenHow.mode = 0` on non-`O_CREAT` calls, `EISDIR`/`ENOTDIR`/`EINVAL` mappings, `Read::take(max_bytes + 1)`, and concurrent pipe draining with `String::from_utf8_lossy` in `bwrap.rs`. |
| **IR-M10** | Major | **FIX** | Specified `OpenAiCompatProvider` timeouts (`10s` connect / `120s` total), `4 MiB` response cap, trailing-slash URL normalization, optional `Authorization` header when `api_key` is empty, stringified `function.arguments` JSON parsing, and `KernelError` mappings. |
| **IR-M11** | Major | **FIX** | Defined `KernelError::PageTooLarge` for oversized direct prompts, tool-output truncation to <=50% headroom, and restart restoration of `evicted_count` and `next_seq = max(seq) + 1` across all persisted Zone 0/1 rows (`evicted IN (0, 1)`). |
| **IR-M12** | Major | **FIX** | Replaced `IpcPoll` with `SubscribeEvents` on ephemeral `KernelEventBus` (sorted `seq ASC`, starting at `1`) and mandated flushing `ResponsePayload::Ack` before triggering daemon shutdown on `DaemonShutdown`. |

--------------------------------------------------------------------------------

## 5. High-Value Nits Applied

*   Conditional `--ro-bind` check for `/bin`, `/lib`, `/lib64` if `Path::exists()` (`ZO-N1`).
*   `OwnedFd` wrapping and `EEXIST` retry in `openat2` directory walk (`ZO-N2`).
*   Clarified greenfield status, expanded acronyms (`EGM`, `RRF`, `SemFS`), clarified Arch/Omarchy `bwrap` baseline, and documented `--tmpfs /tmp` mountpoint creation (`CO-N1`..`CO-N6`).
*   Explicit `sun_path <= 107` bytes validation (`IR-N1`), balanced-brace directive parsing in `DeterministicProvider` (`IR-N2`), real `aetherd` binary `SIGTERM` test (`IR-N3`), unified `VcmPageInfo` mapping (`IR-N4`), `Copy, Hash, PartialOrd, Ord` on ID newtypes (`IR-N5`), `aetherd.lock` never unlinked on shutdown (`DC-N4`), and `ErrorCode::InvalidRequest` for non-UTF-8 `FsRead` (`DC-N3`).
