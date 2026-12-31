# Implementation Readiness Review: AetherOS v0.1

- **Reviewer**: Goldfish Implementation Readiness Reviewer (`egm-implementation-readiness`)
- **Target Document**: [aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md) (lines 1–913)
- **Standard**: Implementation Readiness Standard (**Zero-Decision Rule**)
- **Verdict**: **FAIL — Not Ready for Implementation** (10 Blockers, 12 Majors, 5 Nits)

## Executive Summary

The architecture, workspace DAG, file allowlist (30 target files), phasing checkpoints, and SQLite DDLs are well-structured. However, the `## Detailed Implementation Plan` and cross-referenced contracts fail the **Zero-Decision Rule** in several critical places: two Cargo/Tokio feature mismatches will fail to compile as written, core RPC and inference structs lack field/type definitions (and prescribe impossible `Eq` derives on floats/`serde_json::Value`), the 5 agent tool JSON schemas are completely absent, `VcmFaultIn` has a SQLite `PRIMARY KEY` collision/data-loss defect, and `aether` CLI arguments and `CapabilityScope` parsing syntax are wholly unspecified.

| Severity | Count | IDs |
| :--- | :---: | :--- |
| **Blocker** | 10 | B1–B10 |
| **Major** | 12 | M1–M12 |
| **Nit** | 5 | N1–N5 |

---

## Blockers

### B1 — Missing `tokio` `"macros"` Feature in `aether-sandbox` & Missing Runtime Flavor in `aether-cli` (Compile Breaks)

- **Affected Scope**: Item 7 (`crates/aether-sandbox/Cargo.toml`, [L658-L661](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L658-L661)), Item 10 (`crates/aether-sandbox/src/bwrap.rs`, [L680-L690](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L680-L690)), Architecture §4 ([L259](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L259)), Item 28 (`crates/aether-cli/Cargo.toml`, [L876-L879](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L876-L879)), Item 29 (`crates/aether-cli/src/main.rs`, [L881-L886](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L881-L886)).
- **Discrepancy**:
  1. `bwrap.rs` uses `tokio::select!` (L259) in library code, but `crates/aether-sandbox/Cargo.toml` (L661) enables only `["process", "time", "io-util"]` in `[dependencies]` and places `"macros"` only in `[dev-dependencies]`. `aether-sandbox` will fail to compile.
  2. `crates/aether-cli/Cargo.toml` (L879) enables `tokio` features `["rt", "macros", "net", "io-util"]` without `"rt-multi-thread"`. Plain `#[tokio::main]` requires `"rt-multi-thread"` and fails to compile unless `#[tokio::main(flavor = "current_thread")]` is explicitly specified.
- **Recommendation**: Add `"macros"` to `aether-sandbox`'s `[dependencies]` `tokio` feature list, and explicitly specify `#[tokio::main(flavor = "current_thread")]` in Item 29 (or add `"rt-multi-thread"` to `aether-cli`).

### B2 — Unspecified Record Struct Fields, Missing `AskOutcome` Enum, and Uncompilable `Eq` Derives in `aether-proto/src/types.rs`

- **Affected Scope**: Item 4 (`crates/aether-proto/src/types.rs`, [L595-L608](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L595-L608)), Item 5 ([L642](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L642)), Architecture §6 ([L295-L297](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L295-L297)).
- **Discrepancy**:
  1. `AgentInfo`, `CapabilityRecord`, `VcmPageInfo`, `VcmInspectInfo`, `AuditEntryView`, and `AuditVerifyResult` have **no Rust field definitions or types** in Item 4. `SemFsHit`, `IpcMessage`, and `DaemonStatus` list field names without concrete Rust types (`u32` vs `usize` vs `i64`, `f64` vs `f32`, `Option<usize>` for `fts_rank`/`vec_rank`, `String` vs enum for `namespace`).
  2. `AskOutcome` (used by `AskResult { outcome, ... }` and referenced as `AskOutcome::Preempted` / `AskOutcome::Completed`) is never defined in `types.rs` or `syscall.rs`. Variants for `max_steps` exhaustion (e.g., `MaxStepsReached`) and cancellation (e.g., `Cancelled`) are unspecified.
  3. Item 4 prescribes `#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]` across all types (L598). Neither `f32`/`f64` (`SemFsHit.rrf_score`) nor `serde_json::Value` (`IpcMessage.payload`, `SyscallRequest::IpcPublish.payload`) implements `Eq`, causing a compile error.
- **Recommendation**: Write out complete Rust `struct`/`enum` definitions (field names, concrete types, `Option<T>` markers, serde tagging/casing attributes), define the complete `AskOutcome` enum, and omit `Eq` from `SemFsHit`, `IpcMessage`, and enums containing them.

### B3 — Unspecified Field Types, Defaults, and Request-to-Response Mappings in `aether-proto/src/syscall.rs`

- **Affected Scope**: Item 5 (`crates/aether-proto/src/syscall.rs`, [L610-L643](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L610-L643)).
- **Discrepancy**:
  1. Almost all fields across the 24 `SyscallRequest` variants and 20 `ResponsePayload` variants omit Rust types, `Option<T>` optionality, and default values (e.g., `SpawnAgent.parent_id`, `SpawnAgent.ttl_secs`, `Ask.max_steps`/`recall_query`/`recall_k`, `CapGrant.ttl_secs`/`token_budget`, `AskResult.answer` (`Option<String>` vs `String`), `AuditTail.limit`, `SemFsQuery.top_k`, `FsRead`/`FsWrite` `rel_path` (`String` vs `PathBuf`)).
  2. The 1-to-1 `SyscallRequest -> ResponsePayload` mapping is omitted for several syscalls (`PauseAgent`, `ResumeAgent`, `KillAgent`, `DaemonShutdown`, `CapAttenuate`). For example, it is unspecified whether `KillAgent` returns `Ack` or a structured list of terminated `AgentId`s / revoked `CapId`s.
  3. Serde enum tagging/casing conventions (default externally-tagged PascalCase vs internally-tagged) are unspecified even though `aether ... --json` exposes `ResponsePayload` directly to operators and `state.db` `CHECK` constraints require exact PascalCase strings.
- **Recommendation**: Provide complete typed Rust definitions for `SyscallRequest` and `ResponsePayload`, specify exact defaults for every optional field, specify serde representation explicitly, and add a complete `SyscallRequest -> ResponsePayload` table.

### B4 — Undefined Agent Tool JSON Schemas, Tool-Failure Semantics, and Missing `infer.rs` Struct Definitions

- **Affected Scope**: Architecture §6 ([L296](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L296)), Architecture §8 ([L459-L463](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L459-L463)), Item 17 (`crates/aether-kernel/src/infer.rs`, [L773-L781](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L773-L781)), Item 26 (`crates/aetherd/src/daemon.rs`, [L861](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L861)), CUJ 4 ([L99](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L99)).
- **Discrepancy**:
  1. The 5 agent tools (`fs_read`, `fs_write`, `exec`, `semfs_query`, `ipc_publish`) invoked during `Ask` and via `[[tool:<name>:<json_object>]]` have **no JSON argument schemas** defined anywhere (exact property names, required vs optional `cap_id`, whether omitted `cap_id` auto-selects a matching active capability).
  2. Tool-execution error handling inside `Ask` is unspecified: when a tool fails (`SandboxDenied`, `CapabilityDenied`, `NotFound`), does `Ask` abort with `SyscallResponse::Err`, or append an error tool result to Zone 1 and continue to the next inference step?
  3. `InferenceMessage`, `ToolDefinition`, `ToolCallRequest`, `InferenceRequest`, and `InferenceResponse` in Item 17 have **no field definitions**. Furthermore, `vcm_pages` ([L360-L375](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L360-L375)) has no `tool_call_id` or `tool_calls` columns, leaving unspecified how assistant tool-call turns and tool-result turns are stored in Zone 1 and reconstructed into valid OpenAI Chat Completions messages (`tool_call_id` is required by OpenAI's API for `role: "tool"`).
- **Recommendation**: Define the exact JSON parameter schema for all 5 tools, specify `Ask` tool-failure behavior, write exact Rust definitions for all 5 `infer.rs` structs, and specify how `tool_call_id`/`tool_calls` are represented in `VcmPage`/`vcm_pages` (either additional nullable columns or a defined JSON envelope).

### B5 — `vcm_pages` Primary Key Collision / Data-Loss Defect in `VcmFaultIn` & Missing Zone 2 Role/Turn Contracts

- **Affected Scope**: Architecture §5 ([L275-L285](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L275-L285)), Architecture §7 `vcm_pages` DDL ([L360-L375](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L360-L375)), Item 14 (`crates/aether-kernel/src/vcm.rs`, [L720-L743](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L720-L743)), Item 23 ([L822-L830](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L822-L830)).
- **Discrepancy**:
  1. `vcm_pages` declares `page_id TEXT PRIMARY KEY` (L361). `fault_in(agent_id, page_id)` loads an evicted Zone 1 row (`evicted = 1`) and "inserts a copy into Zone 2 (`EphemeralRecall`)" (L284). Persisting that copy via `save_page` with the same `page_id` either fails with `UNIQUE constraint failed` or overwrites the evicted Zone 1 row with `zone = 'EphemeralRecall'`, which `clear_ephemeral` (`DELETE FROM vcm_pages WHERE zone = 'EphemeralRecall'`) then **permanently destroys**.
  2. `push_ephemeral(&mut self, agent_id, content, priority, now_ms, swap)` (L734) omits `role: MessageRole`, while `vcm_pages` enforces `role TEXT NOT NULL CHECK(role IN ('System', 'User', 'Assistant', 'Tool'))`.
  3. `VcmManager` has no `advance_turn` method; it is unspecified when `current_turn` increments, whether `fault_in` increments `last_accessed_turn` by 1 or sets it to `current_turn`, what `priority: u8` values `daemon.rs` passes for User/Assistant/Tool/Recall/Faulted pages, and whether `seq` is monotonic per-agent or per-(agent, zone).
- **Recommendation**: Specify that `fault_in` mints a fresh `PageId` for the ephemeral Zone 2 copy (keeping the original evicted Zone 1 row untouched in `state.db`, optionally updating its `last_accessed_turn` via a dedicated `ContextSwapStore` method) OR keeps Zone 2 copies in memory only; specify the `MessageRole` for `push_ephemeral` (e.g., `MessageRole::System`), default `priority` constants per message type, exact `seq` scope, and explicit turn advancement rules.

### B6 — Contradiction Between `SpawnAgent.initial_scopes` and `attenuate_goldfish_readonly(path_bounds)`

- **Affected Scope**: Architecture §3 ([L223-L228](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L223-L228)), Item 5 (`SpawnAgent`, [L621](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L621)), Item 13 (`cap.rs`, [L706-L707](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L706-L707)), Item 26 (`daemon.rs`, [L860](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L860)).
- **Discrepancy**: `attenuate_goldfish_readonly` accepts `path_bounds: Option<&[PathBuf]>` (L223, L706), yet `SyscallRequest::SpawnAgent` (L621) has no `path_bounds` field—only `initial_scopes`. The plan leaves five security-critical decisions open:
  1. What happens when `role == Goldfish` and `parent_id == None` (must fail closed, with which `ErrorCode`)?
  2. When `role == Goldfish` and `initial_scopes` is empty, does the child inherit all attenuated parent read-only caps automatically? When non-empty, are requested `FsRead`/`SemFsQuery` paths passed as `path_bounds` or strictly checked for subset containment (`AttenuationViolation` on non-subset vs silent drop)?
  3. If `role == Elephant` with `parent_id == Some(pid)`, are `initial_scopes` attenuated against parent caps or granted directly?
  4. Must subsequent `CapGrant` / `CapAttenuate` calls targeting an existing `Goldfish` reject `FsWrite`/`Exec`/`Net`/`IpcPublish`/`SemFsWrite` with `ErrorCode::AttenuationViolation`?
  5. What if `ttl_secs == 0` or `parent` has no active `Infer` capability?
- **Recommendation**: Specify the exact `SpawnAgent` capability derivation matrix for all `(role, parent_id, initial_scopes)` combinations, reconcile `path_bounds` with `SpawnAgent`, and enforce the Goldfish read-only invariant in `CapGrant` and `CapAttenuate` as well.

### B7 — Direct Contradiction: Priority-Aware Admission Queue vs FIFO `tokio::sync::Semaphore`

- **Affected Scope**: Architecture §6 ([L290](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L290)), Item 15 (`crates/aether-kernel/src/sched.rs`, [L759](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L759)).
- **Discrepancy**: Architecture §6 specifies a "priority-aware admission queue (`max_concurrent_turns`, default `4`, ordered by `(priority DESC, enqueue_seq ASC)`)", whereas Item 15 specifies "`pub struct TurnGate` wrapping `Arc<tokio::sync::Semaphore>` (`max_concurrent_turns = 4`)". `tokio::sync::Semaphore` is strictly FIFO and does not order waiters by `priority`.
- **Recommendation**: Either specify a `BinaryHeap`-backed priority `TurnGate` (keyed by `(priority, Reverse(enqueue_seq))`, returning an RAII `TurnPermit` that wakes the highest-priority waiter on drop and handles waiter cancellation cleanly), or update Architecture §6 to specify FIFO `Semaphore` admission.

### B8 — Direct Contradiction on `bwrap` Timeout Return Value (`SandboxError::TimedOut` vs `BwrapOutput.timed_out`)

- **Affected Scope**: Item 5 (`ExecResult`, [L642](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L642)), Item 8 (`SandboxError`, [L666](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L666)), Item 10 (`BwrapOutput` / `run_sandboxed`, [L684-L689](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L684-L689)).
- **Discrepancy**: Item 8 defines `SandboxError::TimedOut { timeout_ms: u64 }`, whereas Item 10 defines `BwrapOutput { exit_code: i32, stdout: String, stderr: String, timed_out: bool }` and Item 5 defines `ResponsePayload::ExecResult { exit_code, stdout, stderr, timed_out }`. It is contradictory whether timeout returns `Ok(BwrapOutput { timed_out: true, exit_code: ???, ... })` or `Err(SandboxError::TimedOut)`.
- **Recommendation**: Choose one contract and eliminate the conflict: e.g., kill the child on timeout and return `Ok(BwrapOutput { exit_code: -1, stdout, stderr, timed_out: true })` (removing `SandboxError::TimedOut`) so callers receive partial output, and specify `exit_code` when terminated by signal (e.g., `128 + sig` or `-1`).

### B9 — Ambiguous `SemFsQuery` Authorization Rule, Orphaned `SemFsWrite` Scope, and Capability-After-Top-50 Crowding Bug

- **Affected Scope**: Architecture §3 ([L195](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L195)), Architecture §6 ([L293](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L293)), Architecture §7 ([L439-L448](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L439-L448)), Item 5 ([L634-L635](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L634-L635)), Item 24 ([L840-L844](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L840-L844)).
- **Discrepancy**:
  1. Architecture §7 (L445) states: keep `fs` hit only if caller holds `FsRead { root }` "AND (if the caller has `SemFsQuery { path_prefix }`) `Path::new(&hit.path).starts_with(path_prefix)`." It is ambiguous whether `SyscallRequest::SemFsQuery` (and the `semfs_query` tool) **requires** an active `SemFsQuery` capability (denying with `CapabilityDenied` if absent) or allows querying whenever `FsRead` is held.
  2. `CapabilityScope::SemFsWrite { path_prefix }` (L195) is never checked by any syscall or tool (`SemFsIndex { root_path }` accepts no `agent_id` or `cap_id`).
  3. Architecture §7 (L439–L447) retrieves global top-50 FTS hits and global top-50 vector hits **before** capability filtering. If >50 unauthorized chunks (e.g., in `private/` or other agents' `vcm:` pages) outrank authorized chunks, the caller receives **0 hits** even though authorized matching chunks exist.
- **Recommendation**: Explicitly define whether `SemFsQuery` requires an active `SemFsQuery` cap (and whether `Ask.recall_query` uses the same rule), explicitly document `SemFsIndex` as operator-only (authenticated by `SO_PEERCRED`, noting `SemFsWrite` is reserved for post-v0.1 agent-triggered indexing like `Net`), and mandate capability-filtering candidates **before** taking top-50 FTS and top-50 vector hits.

### B10 — Unspecified `aether` CLI Subcommand Flags, `CapabilityScope` CLI Syntax, Exit-Code Mapping, and Table Layout

- **Affected Scope**: Item 29 (`crates/aether-cli/src/main.rs`, [L881-L886](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L881-L886)), Item 30 (`crates/aether-cli/src/format.rs`, [L888-L894](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L888-L894)), CUJ 5 ([L107-L116](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L107-L116)).
- **Discrepancy**:
  1. Item 29 enumerates 24 subcommands with **zero** flag names, positional argument orders, or default values. Most critically, it never defines how operators pass structured `CapabilityScope` values (especially `Exec { allowed_bins, workdir, ro_binds, rw_binds }`) to `agent spawn`, `cap grant`, and `cap attenuate`.
  2. CUJ 5 invokes `aether agent list --json` (placing `--json` after the subcommand), which requires `#[arg(long, global = true)]` in `clap` (unstated).
  3. Exit codes (`0`, `1`, `2`, `3`, `4`) lack an exact `ErrorCode -> exit code` table (e.g., `SandboxUnavailable`, `BudgetPreempted`, `AgentNotReady`), do not specify whether `AuditVerify { valid: false }` or non-zero `ExecResult.exit_code` alters CLI exit status, and do not specify `stdout` vs `stderr` routing for `--json` errors.
  4. Item 30 does not define the exact column headers/fields for any of the 5 human tables (`AgentList`, `CapList`, `SemFsQueryResult`, `AuditEntries`, `VcmInspected`).
- **Recommendation**: Add a CLI specification table covering every subcommand's exact positionals/flags/defaults, specify `--scope-json <JSON>` (plus optional convenience flags) for `CapabilityScope`, require `global = true` on `--socket`/`--state-dir`/`--json`, provide the exhaustive `ErrorCode -> exit code` mapping, and list exact columns for each formatted table.

---

## Majors

### M1 — Missing `KernelError`, `DaemonError`, and `SandboxError -> ErrorCode` Mapping Tables

- **Affected Scope**: Item 8 ([L663-L666](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L663-L666)), Item 12 ([L697-L700](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L697-L700)), Item 19 ([L795](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L795)), Item 26 ([L854-L864](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L854-L864)).
- **Discrepancy**: `KernelError` and `DaemonError` variants are never enumerated (only `SystemPromptTooLarge` and `CassetteMiss` are mentioned in passing), and mappings from `KernelError` / `SandboxError` / wrong-variant capability usage / non-UTF-8 `FsRead` files to `ErrorCode` are omitted.
- **Recommendation**: Enumerate every `KernelError` and `DaemonError` variant and provide an exhaustive mapping table to `ErrorCode` (including which errors emit immediate-flush `SandboxDenied` audit entries and how non-UTF-8 files on `FsRead` are handled).

### M2 — Missing `AgentState` Transition Matrix and Unspecified User-Prompt Commit Timing on Preemption

- **Affected Scope**: Architecture §6 ([L291-L297](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L291-L297)), Item 15 (`crates/aether-kernel/src/sched.rs`, [L751-L758](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L751-L758)), CUJ 2 ([L81](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L81)).
- **Discrepancy**:
  1. `Scheduler::transition` validates legal state transitions (L752), but no transition matrix is defined (e.g., whether `SpawnAgent` transitions `Created -> Ready` immediately, whether `Preempted` can resume, when `Completed` is ever used, whether `KillAgent` on `Terminated` is idempotent, and which states permit `PauseAgent`).
  2. Architecture §6 never states **when** the incoming `Ask.prompt` is appended to Zone 1, nor whether a `Preempted` or `Cancelled` turn retains or omits that user message in Zone 1 (CUJ 2 requires "without corrupting Zone 1").
- **Recommendation**: Add an explicit legal-transition table for all 9 `AgentState` variants and explicitly state when `Ask.prompt` is appended to Zone 1 and its exact retention/rollback behavior on preemption or cancellation.

### M3 — `ProviderConfig::Cassette` Missing Inner Provider & Undefined `--provider auto` / `--bwrap-bin` Rules in `aetherd`

- **Affected Scope**: Architecture §8 ([L465-L467](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L465-L467)), Item 19 ([L793-L794](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L793-L794)), Item 20 ([L798-L801](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L798-L801)).
- **Discrepancy**:
  1. `CassetteProvider` wraps an inner `Arc<dyn InferenceProvider>` (L465), but `ProviderConfig::Cassette { dir, mode }` (L793) omits any inner provider config, making `Record` mode unimplementable without guessing.
  2. `--provider auto` resolution rules (which env vars select `OpenAi` vs `Deterministic`, whether `AETHER_LLM_API_KEY` is optional for local servers), defaults for `--provider`, `--cassette-mode`, `--max-concurrent-turns`, and the CLI flag/default for `DaemonConfig.bwrap_bin` are unspecified.
- **Recommendation**: Add `inner: Box<ProviderConfig>` to `ProviderConfig::Cassette` (or specify exact `Record`/`Replay` inner construction), document exact `--provider auto` env-var selection rules, and add `--bwrap-bin` with default `/usr/bin/bwrap` (plus `PATH` lookup behavior if relative).

### M4 — Audit Hash-Chain `canonical_json` Ambiguity, Incomplete Event Taxonomy, and `tail`/`verify_chain` Flush Ordering

- **Affected Scope**: Architecture §7 ([L308-L331](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L308-L331)), Item 22 (`crates/aetherd/src/audit.rs`, [L812-L820](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L812-L820)).
- **Discrepancy**:
  1. `canonical_json` includes `"payload": p` (L326) while `audit_events` stores `payload_json TEXT NOT NULL` (L319). It is ambiguous whether `p` is serialized as a nested canonical JSON value or as a string, and how `verify_chain` handles invalid JSON in a tampered `payload_json` cell (must report `valid: false, first_corrupt_seq: Some(seq)`, not return `Err`).
  2. Only security-critical event types + `CrashRecovered` are named; normal event names and all event payload schemas are unspecified.
  3. `tail()` and `verify_chain()` read `audit.db` directly without specifying an MPSC `Flush` barrier first, creating a race with queued async events. `tail()` sort order (`seq ASC` vs `DESC`) and `verify_chain()` behavior on empty tables or `seq` gaps (deleted rows) are also unspecified.
- **Recommendation**: Specify a single shared canonicalization function embedding canonical JSON value `payload` (with malformed stored JSON counted as corruption in `verify_chain`), enumerate all `AuditEventType` variants (critical vs async), require a `Flush` command before `tail`/`verify_chain`, check contiguous `seq == expected_seq`, and specify `tail` ordering.

### M5 — Unspecified `DaemonState` Synchronization & Lock Discipline (Deadlock / Broken Preemption Risk)

- **Affected Scope**: Item 26 (`crates/aetherd/src/daemon.rs`, [L854-L864](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L854-L864)), Architecture §6 ([L288-L297](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L288-L297)).
- **Discrepancy**: `DaemonState` shares mutable `CapabilityTable`, `VcmManager`, `Scheduler`, and `IpcBus` across concurrent UDS connections and `Ask` tasks, without specifying lock primitives or lock boundaries. Holding a mutex across `.await` (`InferenceProvider::complete`, `bwrap::run_sandboxed`, `AuditLogger::log_critical`) either fails `Send` checks (`std::sync::Mutex`) or blocks `PauseAgent`/`KillAgent` from cancelling an in-flight turn (`tokio::sync::Mutex`).
- **Recommendation**: Mandate grouping `CapabilityTable`, `VcmManager`, `Scheduler`, and `IpcBus` into one `Arc<std::sync::Mutex<KernelState>>` acquired only for synchronous transitions and dropped before every `.await` (cloning `CancellationToken` beforehand), and explicitly state that a second concurrent `Ask` for an `Inferring`/`WaitingTool` agent returns `ErrorCode::AgentNotReady`.

### M6 — SQLite File Permissions (`0o600`) Not Specified in Storage Initializers

- **Affected Scope**: NFR Security & Privacy ([L513](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L513)), Items 22–24 (`audit.rs`, `state.rs`, `semfs.rs`, [L812-L844](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L812-L844)).
- **Discrepancy**: NFR L513 mandates `0o600` permissions on all SQLite files, but `rusqlite::Connection::open` creates `.db`, `-wal`, and `-shm` files under the ambient umask (typically `0o644`), and Items 22–24 include no permission-enforcement step.
- **Recommendation**: Specify a shared `open_sqlite_0600(path)` helper that pre-creates the `.db` file with `mode(0o600)` and applies `chmod(0o600)` to the `.db` (and any created `-wal`/`-shm` sidecars after `PRAGMA journal_mode = WAL`).

### M7 — Ambiguous `CapabilityRecord.token_budget` Runtime Semantics & Path Canonicalization on Non-Existent Paths

- **Affected Scope**: Architecture §3 ([L206-L228](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L206-L228)), Architecture §6 ([L294](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L294)), Item 13 (`cap.rs`, [L702-L718](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L702-L718)).
- **Discrepancy**:
  1. `CapabilityRecord` includes `token_budget: u64`, yet Architecture §6 only tracks `AgentInfo.token_budget_used`/`token_budget_total`, and `state.db`'s `capabilities` table has no `token_budget_used` column. Implementers must guess whether `cap.token_budget` is enforced at runtime or only on attenuation.
  2. L208 mandates canonicalizing roots for path comparisons without defining behavior when a path does not yet exist on disk (`std::fs::canonicalize` fails with `ENOENT`).
  3. `attenuate_goldfish_readonly` does not explicitly require skipping revoked/expired parent capabilities or deduplicating overlapping `path_bounds` matches.
- **Recommendation**: Clarify `cap.token_budget` enforcement rules, specify exact canonicalization fallback or existence requirements for each scope variant, and explicitly require skipping revoked/expired parent caps in `attenuate_goldfish_readonly`.

### M8 — Underspecified `SemFS` Tokenization, Chunking, FTS5 `bm25` Direction, Pruning, and Missing `SemFsIndexStats`

- **Affected Scope**: Architecture §7 ([L437-L448](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L437-L448)), Item 24 (`crates/aetherd/src/semfs.rs`, [L832-L844](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L832-L844)).
- **Discrepancy**:
  1. `embed_hashed_ngram` omits word tokenization rules, per-word vs full-text trigram extraction, feature namespace prefixing (`"w:"` vs `"c:"`), and zero-norm guard (`0.0 / 0.0 -> NaN`).
  2. FTS5 query sanitization omits empty/punctuation-only query handling (empty `MATCH` throws a SQLite error), quote escaping, and the fact that SQLite `bm25(semfs_fts)` is **negative** (must sort `ORDER BY bm25(semfs_fts) ASC`, not `DESC`).
  3. Chunking (`1024` chars, `128` overlap) does not specify `step = 896` chars on UTF-8 `char_indices()` or empty-file handling (0 chunks, doc row retained).
  4. Deleted-file pruning under `root` does not specify canonical `Path::starts_with` matching in Rust (avoiding SQL `LIKE` prefix/wildcard bugs).
  5. `SemFsIndexStats` (L839) is referenced without a struct definition.
- **Recommendation**: Specify all five details explicitly in Item 24 and Architecture §7.

### M9 — `openat2` `how.mode` Constraint (`EINVAL`), Read Growth TOCTOU, and `bwrap` Pipe-Drain Behavior

- **Affected Scope**: Architecture §4 ([L235-L259](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L235-L259)), Item 9 (`openat2.rs`, [L668-L678](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L668-L678)), Item 10 (`bwrap.rs`, [L680-L690](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L680-L690)).
- **Discrepancy**:
  1. Linux `openat2` rejects non-zero `how.mode` with `EINVAL` whenever `O_CREAT`/`O_TMPFILE` is absent from `how.flags`; Item 9 does not state `mode = 0` for non-creating calls, nor how `EISDIR`/`ENOTDIR`/`EINVAL` map to `SandboxError`.
  2. `read_confined_file` checks `metadata().len() <= max_bytes` without capping the stream via `Read::take((max_bytes as u64) + 1)` against concurrent file growth.
  3. `bwrap.rs` caps stdout/stderr at 256 KiB without stating whether excess bytes are drained-and-discarded (preventing child pipe deadlock) and whether non-UTF-8 output uses `String::from_utf8_lossy`.
- **Recommendation**: Document `how.mode = 0` for read/dir opens, `EISDIR`/`ENOTDIR` mappings, `take(max_bytes + 1)` read enforcement, and concurrent drain-with-cap + `from_utf8_lossy` decoding for `bwrap` pipes.

### M10 — Unspecified `OpenAiCompatProvider` Wire Mapping, Timeout, and Error Rules

- **Affected Scope**: Architecture §8 ([L467](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L467)), Item 25 (`crates/aetherd/src/openai.rs`, [L846-L852](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L846-L852)).
- **Discrepancy**: Item 25 omits HTTP timeout configuration, `base_url` trailing-slash normalization, optional `Authorization: Bearer` header when `api_key` is empty, `serde_json::from_str` parsing of OpenAI's stringified `tool_calls[].function.arguments` field, and HTTP 4xx/5xx/network error mapping into `KernelError`.
- **Recommendation**: Specify concrete client timeout (e.g., 60s), URL join rule, empty-key header omission, stringified `function.arguments` JSON parsing, and exact `KernelError` mapping.

### M11 — Oversized Single Zone 1 Page & Restart Restoration Edge Cases in `VcmManager`

- **Affected Scope**: Architecture §5 ([L275-L285](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L275-L285)), Item 14 (`vcm.rs`, [L720-L743](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L720-L743)), Item 23 (`state.rs`, [L822-L830](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L822-L830)).
- **Discrepancy**:
  1. If a single newly appended Zone 1 page satisfies `tokens(Zone 0) + page.token_count > effective_limit`, evicting all prior Zone 1 pages still exceeds `effective_limit`; behavior (error vs truncate vs immediate self-eviction) is undefined.
  2. On restart (`restore_agent`), it is unspecified whether `load_all_vcm_pages` passes evicted rows (`evicted = 1`) so `evicted_count` and `next_seq = max(seq) + 1` do not collide with previously evicted pages, and whether missing `vcm_snapshots` rows default `current_turn` to `0`.
- **Recommendation**: Define exact oversized single-page behavior (e.g., truncate tool results or return `KernelError::PageTooLarge`) and specify restoring `evicted_count` and `next_seq` across all Zone 0/1 rows (resident + evicted) with `current_turn = 0` default.

### M12 — `IpcPoll` Capability-Prefix Containment, Cross-Topic Sorting, and `DaemonShutdown` Ack Ordering

- **Affected Scope**: Item 5 (`IpcPoll`, [L639](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L639)), Item 16 (`ipc.rs`, [L763-L771](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L763-L771)), Item 26 (`daemon.rs`, [L854-L864](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L854-L864)).
- **Discrepancy**:
  1. `IpcPoll` does not state that `req.topic_prefix` must be contained within the caller's `IpcSubscribe { topic_prefix }` cap (failing with `CapabilityDenied` if broader), that merged multi-topic poll results sort by `seq ASC`, that `seq` starts at `1`, that empty `topic` on `IpcPublish` is rejected, or that `IpcBus` is intentionally ephemeral (in-memory only).
  2. `DaemonShutdown` does not specify writing and flushing `ResponsePayload::Ack` **before** cancelling tasks and closing the listener so the caller exits `0` rather than encountering EOF.
- **Recommendation**: Document all `IpcBus`/`IpcPoll` invariants and mandate replying `Ack` before triggering shutdown in `daemon.rs`.

---

## Nits

### N1 — Linux `sun_path` Length Limit Off-by-One (`108` vs `107` Bytes)

- **Affected Scope**: NFR Security & Privacy ([L516](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L516)), Item 27 ([L869](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L869)).
- **Discrepancy**: `sockaddr_un.sun_path` on Linux is 108 bytes **including** the NUL terminator, so the maximum usable path length is `107` bytes (`bytes.len() < 108`).
- **Recommendation**: State `<= 107` bytes (`< 108`) explicitly for validation in `aetherd` and `aether-cli`.

### N2 — `DeterministicProvider` Multi-Directive and Nested-Bracket Parsing Rules

- **Affected Scope**: Architecture §8 ([L459-L463](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L459-L463)), Item 17 ([L779](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L779)).
- **Discrepancy**: Naive `find("]]")` fails if `<json_object>` contains nested arrays ending in `]]`, and combining multiple directives in one prompt (e.g., `[[sleep_ms:50]] [[tokens:60]]`) is unstated.
- **Recommendation**: Specify parsing each directive independently and locating the end of `[[tool:<name>:<json_object>]]` using balanced JSON brace matching (`{...}`) followed by `]]`.

### N3 — `test_cuj5` Should Exercise Real `aetherd` Binary `SIGTERM` Handler

- **Affected Scope**: CUJ 5 ([L111](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L111), [L115](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L115)), Item 27 (`e2e_os.rs`, [L874](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L874)).
- **Discrepancy**: CUJ 5 specifies sending `SIGTERM` to a running `aetherd` process, whereas `test_cuj5` only mentions graceful shutdown (which `DaemonHandle::shutdown()` would satisfy without exercising `aetherd/src/main.rs`'s `SIGTERM` handler).
- **Recommendation**: Explicitly require `test_cuj5` to spawn the compiled `aetherd` binary and send `SIGTERM` (`libc::kill(pid, libc::SIGTERM)`), asserting exit code `0` and socket removal.

### N4 — `VcmPage` vs `VcmPageInfo` Relationship & Serde Format Clarity

- **Affected Scope**: Item 4 ([L605](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L605)), Item 14 ([L725](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L725)).
- **Discrepancy**: Both `VcmPageInfo` (in `aether-proto`) and `VcmPage` (in `aether-kernel`) exist without stating whether they differ (e.g., truncated preview vs full content) or defining `From<&VcmPage> for VcmPageInfo`.
- **Recommendation**: Define `VcmPageInfo`'s exact fields and `From<&VcmPage> for VcmPageInfo` (or unify on one `aether-proto` struct).

### N5 — Missing `Copy, Hash, PartialOrd, Ord` Derives on ID Newtypes

- **Affected Scope**: Item 4 (`crates/aether-proto/src/types.rs`, [L598-L599](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L598-L599)).
- **Discrepancy**: `AgentId`, `CapId`, and `PageId` are used as `HashMap` keys across `aether-kernel`, but Item 4 omits `Copy, Hash, PartialOrd, Ord` from their derives.
- **Recommendation**: Explicitly derive `Copy, Hash, PartialOrd, Ord` on `AgentId`, `CapId`, and `PageId`.
