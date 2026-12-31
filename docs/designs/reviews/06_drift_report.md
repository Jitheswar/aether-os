# AetherOS v0.1 Drift & Technical Quality Audit Report

*   **Auditor:** `goldfish-drift` (fresh-context Goldfish auditor — EGM `egm-drift-report` + `egm-codebase-details`)
*   **Date:** 2026-12-31
*   **Authoritative Spec:** `docs/designs/aether-os.md`
*   **Audited Scope:** All 31 files across `Cargo.toml` and all 5 workspace crates (`aether-proto`, `aether-sandbox`, `aether-kernel`, `aetherd`, `aether-cli`, including `crates/aetherd/tests/e2e_os.rs` and `crates/aether-cli/tests/e2e_cli.rs`)

## Summary

| Severity | Count |
| :--- | :---: |
| **Blocker** | **3** |
| **Major** | **7** |
| **Nit** | **8** |

---

## `docs/designs/aether-os.md`

### Blockers

#### [B1] Blocker — `Ask` Cancellation Un-Pauses `Paused` Agents and Resurrects `Terminated` Agents in `state.db`
*   **Affected Scope:** `crates/aetherd/src/daemon.rs` (`handle_ask`, lines 2003–2025)
*   **Discrepancy Description & Rationale:**
    When `combined_cancel.0.cancelled()` triggers during `ctx.provider.complete(req)` — which happens whenever an operator issues `PauseAgent`, `KillAgent`, or daemon shutdown while an `Ask` turn is in flight — the cancel arm executes:
    ```rust
    let _ = k.transition_agent(agent_id, AgentState::Ready, now);
    ...
    st.update_agent_state(agent_id, AgentState::Ready, now)
    ```
    1.  **`PauseAgent` undone:** `PauseAgent` transitions `Inferring -> Paused` and cancels `turn_token`. Because `Paused -> Ready` is a legal transition in `is_legal_transition`, `handle_ask` immediately transitions the paused agent back to `Ready` in both `Kernel` and `state.db`.
    2.  **`KillAgent` resurrected across restart:** `KillAgent` transitions `Inferring -> Terminated` and cancels `cap_root_token` (which cancels `turn_token`). `k.transition_agent(Terminated -> Ready)` returns `Err(InvalidTransition)` which is silently ignored by `let _ = ...`, and `daemon.rs` then **unconditionally writes `state = 'Ready'` to `state.db`**. After daemon restart, the killed agent loads as `Ready`, violating terminal-state immutability.
*   **Required Fix:** Mirror `TurnGuard::drop` (`crates/aetherd/src/daemon.rs`, lines 149–165): only call `transition_agent(..., AgentState::Ready, now)` if the agent's current state is `Inferring` or `WaitingTool`, and only update `state.db` when that transition actually occurred.

#### [B2] Blocker — `VcmManager::append_history` Self-Evicts the Active `tool_group_id`, Creating Orphaned `Tool` Pages
*   **Affected Scope:** `crates/aether-kernel/src/vcm.rs` (`evict_lowest_zone1_group`, lines 277–311; `append_history`, lines 441–473)
*   **Discrepancy Description & Rationale:**
    Spec §5 mandates: *"An assistant message emitting `tool_calls` and all corresponding `MessageRole::Tool` replies share a `tool_group_id: Option<Uuid>`. Evicting any member of a group evicts all members of that group atomically so `OpenAiCompatProvider` never sees orphaned `tool` messages or unanswered `tool_calls`."*
    In `append_history`, the eviction loop calls `state.evict_lowest_zone1_group()`, which picks `min_by_key(|(_, p)| (p.priority, p.seq))` across **all** resident Zone 1 pages — including pages sharing `opts.tool_group_id` with the `MessageRole::Tool` page currently being appended:
    1.  **Multi-tool turn corruption:** After appending `Assistant(G, priority=100)` and `Tool1(G, priority=80)`, appending `Tool2(G, priority=80)` triggers eviction when tight on headroom. Because `Tool1(G)` has lower priority (`80`) than `User`/`Assistant` (`100`), `Tool1(G)` is chosen as victim; `evict_lowest_zone1_group()` evicts both `Tool1(G)` and `Assistant(G)`, and then `append_history` pushes `Tool2(G)` into `zone1` — leaving an orphaned `MessageRole::Tool` page whose `Assistant` `tool_calls` page was just evicted.
    2.  **Single-tool turn corruption:** If older Zone 1 pages are already evicted and `Zone0 + Assistant(G) + Tool1(G) > effective_limit`, `Assistant(G)` is evicted and `Tool1(G)` is pushed orphaned.
    This breaks OpenAI `/chat/completions` message sequencing (HTTP 400).
*   **Required Fix:** Exclude `opts.tool_group_id` from eviction victims in `evict_lowest_zone1_group` (e.g., pass `protected_group: Option<Uuid>`). If excluding the active group still leaves insufficient room for the incoming `Tool` page, either truncate the `Tool` page to fit the remaining headroom after evicting all other Zone 1 pages or fail closed (`KernelError::PageTooLarge`) without evicting the active group's `Assistant` page.

#### [B3] Blocker — `aetherd` Binary Hangs Forever on `aether daemon shutdown` (`SyscallRequest::DaemonShutdown`)
*   **Affected Scope:** `crates/aetherd/src/main.rs` (lines 204–210)
*   **Discrepancy Description & Rationale:**
    Spec §Non-Functional Requirements (Crash Safety & Recovery) requires clean exit on `SIGTERM`, `SIGINT`, or `DaemonShutdown`. In `crates/aetherd/src/main.rs`, `main()` awaits `wait_for_shutdown_signal().await` sequentially *before* calling `handle.wait().await`. When a client sends `SyscallRequest::DaemonShutdown`, `handle_connection` flushes `Ack` and cancels `ctx.shutdown`, causing the daemon accept task to exit, flush `audit.db`, unlink `aetherd.sock`, and drop `InstanceLock` — yet `main()` remains blocked indefinitely in `wait_for_shutdown_signal()` until externally sent `SIGTERM`/`SIGINT`.
*   **Required Fix:** Race `wait_for_shutdown_signal()` against `handle.wait()` using `tokio::select!`; if the signal fires first, call `handle.shutdown()` then await `handle.wait()`; if `handle.wait()` finishes first via `DaemonShutdown`, exit immediately with its result.

---

### Majors

#### [M1] Major — Control-Plane Mutation TOCTOU Race Across `Kernel` Lock Drops
*   **Affected Scope:** `crates/aetherd/src/daemon.rs` (`SpawnAgent` lines 1120–1174, `KillAgent` lines 1230–1275, `CapGrant` lines 1308–1340, `CapAttenuate` lines 1352–1397, `CapRevoke` lines 1403–1430)
*   **Discrepancy Description & Rationale:**
    While `std::sync::Mutex<Kernel>` is never held across `.await` (verified across all lock sites), dropping `Kernel` between Step 1 (validate/preview), Step 2 (`state.db` write), Step 3 (`audit.db` flush), and Step 4 (`Kernel` commit) without an async control-plane mutation serializer introduces security-relevant TOCTOU races under concurrent UDS connections:
    1.  **Escrow double-spend & `MAX_AGENTS` bypass:** Two concurrent `SpawnAgent` calls from the same parent can both pass `prepare_spawn_agent` against the same remaining budget, write identical `updated_parent.token_budget_total` values to `state.db`, and double-allocate tokens (or exceed `MAX_AGENTS = 128`).
    2.  **Unrevoked child cap under revoked parent:** A `CapRevoke(parent_cap)` running between `CapAttenuate`'s Step 1 and Step 4 revokes `parent_cap` before the child exists in `Kernel`; Step 4 then commits an active, unrevoked child capability pointing to an already-revoked `parent_cap_id`.
    3.  **`KillAgent` DB/memory divergence:** A concurrent `SpawnAgent` or `CapGrant` racing `KillAgent` between `preview_kill_cascade` and `k.kill_agent` can commit a live child or unrevoked capability onto a `Terminated` agent and leave `state.db` out of sync with in-memory `Kernel`.
*   **Required Fix:** Add an async `mutation_lock: tokio::sync::Mutex<()>` on `DaemonCtx` acquired for the duration of the validate->persist->audit->commit sequence in `SpawnAgent`, `CapGrant`, `CapAttenuate`, `CapRevoke`, and `KillAgent` (keeping `std::sync::Mutex<Kernel>` strictly short-lived inside sync blocks).

#### [M2] Major — `Ask` `fs_read` / `fs_write` Tool Execution Ignores `args.root` and Fails on Absolute `rel_path`
*   **Affected Scope:** `crates/aetherd/src/daemon.rs` (`run_ask_tool`, lines 2284–2314) vs `crates/aether-kernel/src/cap.rs` (`resolve_tool_cap`, lines 409–440)
*   **Discrepancy Description & Rationale:**
    Spec §3 specifies that `resolve_tool_cap` supports both an optional `root` argument matching a granted root and an absolute `path`/`rel_path` within a granted root. `CapabilityTable::resolve_tool_cap` implements both rules, but `run_ask_tool` discards `args["root"]` and passes the raw `args["rel_path"]` directly to `execute_fs_read`/`execute_fs_write`:
    1.  Passing `{"root": "/tmp/ws/sub", "rel_path": "doc.txt"}` when the agent holds `FsRead { root: "/tmp/ws" }` silently reads `/tmp/ws/doc.txt` instead of `/tmp/ws/sub/doc.txt`.
    2.  Passing an absolute `{"rel_path": "/tmp/ws/sub/doc.txt"}` passes `resolve_tool_cap` and then fails inside `openat2::validate_rel_path` with `SandboxDenied` (`absolute path not allowed`).
*   **Required Fix:** In `run_ask_tool`, derive the effective path relative to `cap.scope.root` (stripping `cap.scope.root` when `rel_path` is absolute, or joining the relative suffix of `args["root"]` under `cap.scope.root` with `rel_path` after rejecting `..` components).

#### [M3] Major — `Ask` Step 2 (`recall_query`) Omits Mandatory `FsRead` Capability Check
*   **Affected Scope:** `crates/aetherd/src/daemon.rs` (`execute_semfs_query`, lines 994–1021; `handle_ask`, lines 1906–1907)
*   **Discrepancy Description & Rationale:**
    Spec §6 Step 2 states: *"If `recall_query` is `Some(q)`, verify active `SemFsQuery` + `FsRead` caps (fail closed with `CapabilityDenied` if absent)"*. `handle_ask` delegates directly to `execute_semfs_query`, which only rejects when `query_prefixes.is_empty()` and allows `fs_roots.is_empty()` (returning `vcm:` hits). By contrast, `resolve_tool_cap("semfs_query")` in `crates/aether-kernel/src/cap.rs` (lines 473–488) enforces both `FsRead` and `SemFsQuery`.
*   **Required Fix:** Check for both an active `SemFsQuery` and an active `FsRead` capability in `handle_ask` Step 2 (auditing `SandboxDenied` on denial), or update Spec §6 Step 2 if VCM-only recall without `FsRead` is desired.

#### [M4] Major — Critical Audit Blind Spots Violating the Exhaustive Error Mapping Table
*   **Affected Scope:** `crates/aetherd/src/daemon.rs` (lines 1087, 1095, 1127, 1306, 1350, 1868–1885, 1969)
*   **Discrepancy Description & Rationale:**
    The Exhaustive Error Mapping Table in `docs/designs/aether-os.md` requires a critical `SandboxDenied` audit entry for `SandboxDenied` / `CapabilityDenied` errors and a critical `BudgetPreempted` audit entry for `BudgetPreempted` errors. Six rejection paths skip critical auditing:
    1.  `SpawnAgent` (lines 1087, 1095), `CapGrant` (line 1306), and `CapAttenuate` (line 1350) return `canonicalize_scope_blocking` / `canonicalize_dir_nosymlink` errors via `?` without calling `audit_if_sandbox_denied`, leaving symlink escape rejections (`SandboxError::PathEscape` -> `ErrorCode::SandboxDenied`) unaudited.
    2.  `handle_ask` (line 1969) returns `Err(ErrorCode::CapabilityDenied)` directly via `?` when an agent's `Infer` capability is revoked or expires mid-turn, skipping `audit_if_sandbox_denied`.
    3.  `handle_ask` admission when `remaining == 0` (lines 1868–1885) and `SpawnAgent` child-escrow budget failure (line 1127) return `ErrorCode::BudgetPreempted` without flushing a critical `BudgetPreempted` audit entry (`is_sandbox_audit_code` does not cover `BudgetPreempted`).
*   **Required Fix:** Route canonicalization failures and mid-turn `Infer` denials through `audit_if_sandbox_denied`, and flush a critical `BudgetPreempted` audit entry whenever `ErrorCode::BudgetPreempted` is returned.

#### [M5] Major — `Exec.allowed_bins` Is Not Canonicalized, Allowing Symlinks Into `rw_binds` to Bypass Writable-Binary Check
*   **Affected Scope:** `crates/aetherd/src/daemon.rs` (`canonicalize_scope`, lines 651–674); `crates/aether-kernel/src/cap.rs` (`validate_scope_structure`, lines 121–128)
*   **Discrepancy Description & Rationale:**
    Spec §3 requires: *"For `Exec`: every entry in `allowed_bins` MUST be a canonical absolute path (`bin.is_absolute()`, no `..`) that does NOT start with any path in `rw_binds` (preventing an agent from overwriting an allowed binary)"*. `canonicalize_scope` canonicalizes `workdir`, `ro_binds`, and `rw_binds`, but leaves `allowed_bins` verbatim. A symlink outside `rw_binds` (e.g., in an `ro_bind`) pointing to a file inside `rw_binds` passes `bin.starts_with(rw) == false`, permitting an agent to overwrite the target file and execute modified code inside `bwrap`.
*   **Required Fix:** Check `fs::canonicalize(bin)` against `rw_binds` (and `protected_paths`) during scope validation in `aetherd` before granting/attenuating `Exec` (while still permitting host symlink aliases like `/bin/cat -> /usr/bin/cat` that resolve outside `rw_binds` and `protected_paths`).

#### [M6] Major (Intentional Linux 7.3 Spec Drift) — `RLIMIT_NPROC = 64` Omitted From `bwrap` `pre_exec`
*   **Affected Scope:** `crates/aether-sandbox/src/bwrap.rs` (lines 184–199) vs `docs/designs/aether-os.md` (§4, NFR Threat Model)
*   **Discrepancy Description & Rationale:**
    The design doc states `pre_exec` sets `RLIMIT_NPROC = 64` and claims fork-bomb protection via `RLIMIT_NPROC` in the Threat Model. On Linux `7.3.11-2-omarchy`, `RLIMIT_NPROC` counts *all* host processes/threads owned by the real UID across namespaces; setting `RLIMIT_NPROC = 64` causes `bwrap`'s `clone()` namespace creation to fail with `EAGAIN` on desktop hosts with >64 UID threads. The code intentionally omits `RLIMIT_NPROC` and enforces only `RLIMIT_FSIZE = 67_108_864` and `RLIMIT_NOFILE = 256`.
*   **Required Fix:** Update `docs/designs/aether-os.md` §4 and NFR Threat Model to remove the false `RLIMIT_NPROC = 64` claim, document the Linux per-UID `RLIMIT_NPROC` behavior, and note that per-sandbox process limits are deferred to cgroup v2 `pids.max` (v0.2).

#### [M7] Major (Intentional Linux 7.3 Spec Drift) — `O_NOFOLLOW` Omitted With `O_DIRECTORY` in `openat2`
*   **Affected Scope:** `crates/aether-sandbox/src/openat2.rs` (`open_confined_dir` lines 78–83; `write_confined_file` lines 231–237) vs `docs/designs/aether-os.md` (§4)
*   **Discrepancy Description & Rationale:**
    Spec §4 specifies `flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW` for both `open_confined_dir` and parent-directory traversal in `write_confined_file`. On Linux 7.3, combining `O_NOFOLLOW` with `O_DIRECTORY` causes the kernel to return `ENOTDIR` (mapped to `SandboxError::NonRegularFile`) on a symlinked directory instead of `ELOOP` (mapped to `SandboxError::PathEscape`). The implementation intentionally omits redundant `O_NOFOLLOW` and relies on `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, which rejects symlinks at every component with `ELOOP` -> `SandboxError::PathEscape`. Security is preserved, but the spec text contradicts the code.
*   **Required Fix:** Update `docs/designs/aether-os.md` §4 to specify `O_RDONLY | O_DIRECTORY | O_CLOEXEC` with `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS` and document why `O_NOFOLLOW` is omitted.

---

### Nits

#### [N1] Nit — Unused Cargo Dependencies in `aether-sandbox`, `aetherd`, and `aether-cli`
*   **Affected Scope:** `crates/aether-sandbox/Cargo.toml`, `crates/aetherd/Cargo.toml`, `crates/aether-cli/Cargo.toml`
*   **Discrepancy Description & Rationale:**
    *   `crates/aether-sandbox/Cargo.toml`: `tracing` is listed in `[dependencies]` but unused across `crates/aether-sandbox/src/`.
    *   `crates/aetherd/Cargo.toml`: `serde` is listed in `[dependencies]` but unused across `crates/aetherd/src/` (only `serde_json` is used).
    *   `crates/aether-cli/Cargo.toml`: `serde` and `thiserror` are listed in `[dependencies]` but unused across `crates/aether-cli/src/`.

#### [N2] Nit — `start_daemon` Validates `sun_path <= 107` Before Canonicalization and Follows Symlinks in `ensure_dir_0700`
*   **Affected Scope:** `crates/aetherd/src/daemon.rs` (lines 169–195, 226–259, 324–325)
*   **Discrepancy Description & Rationale:**
    `MAX_SUN_PATH_BYTES` is checked against raw `config.socket_path` prior to `fs::canonicalize(&socket_parent)`; a short symlink expanding past 107 bytes fails in `UnixListener::bind` with `DaemonError::Io` rather than `DaemonError::InvalidSocketPath`. Additionally, `ensure_dir_0700` uses `fs::metadata` (follows symlinks) instead of `symlink_metadata`/`open_dir_path_nosymlink`, and `umask(0o077)` is only set in `main.rs` (leaving a brief window before `set_permissions(0o600)` when `start_daemon` is invoked in-process, though mitigated by the `0o700` parent directory).

#### [N3] Nit — `AuditActor::verify_chain` Returns `Err(Internal)` Instead of `AuditVerifyResult { valid: false }` on SQLite Dynamic-Type Tampering
*   **Affected Scope:** `crates/aetherd/src/audit.rs` (`verify_chain_sync`, lines 368–378)
*   **Discrepancy Description & Rationale:**
    Spec §7 states `verify_chain()` must return `AuditVerifyResult { valid: false, first_corrupt_seq: Some(seq), .. }` on tamper (never `Err`). If a tamper writes a negative integer or string into `actor_uid`, `timestamp_ms`, or `seq` via SQLite dynamic typing, `row.get::<_, u32>(3)?` fails with `AuditError::Sqlite` -> `ErrorCode::Internal` instead of returning `valid: false`.

#### [N4] Nit — `Scheduler::kill_cascade` Drops Unused Grandchild Budget Instead of Refunding to Surviving Ancestor
*   **Affected Scope:** `crates/aether-kernel/src/sched.rs` (lines 372–388); `crates/aetherd/src/daemon.rs` (`preview_kill_cascade`, lines 1730–1746)
*   **Discrepancy Description & Rationale:**
    When killing an intermediate child `G` that has escrowed budget to a grandchild `GC`, `GC`'s unused tokens are discarded because `GC`'s immediate `parent_id` (`G`) is inside the killed subtree, rather than walking up to `G`'s surviving parent `E`.

#### [N5] Nit — `PauseAgent` Does Not Cancel an In-Flight `bwrap` Subprocess During `Ask` (`WaitingTool`)
*   **Affected Scope:** `crates/aetherd/src/daemon.rs` (`execute_bwrap_exec`, line 956; `handle_ask`, lines 2113–2139)
*   **Discrepancy Description & Rationale:**
    `execute_bwrap_exec` combines `cap_token` and `ctx.shutdown`, but not the agent's `turn_token`. Calling `PauseAgent` while `Ask` is in `WaitingTool` executing `bwrap` allows the subprocess to run until completion/timeout, after which line 2134 (`k.transition_agent(agent_id, AgentState::Inferring, rnow)`) fails with `AgentNotReady` (`InvalidTransition { from: Paused, to: Inferring }`) instead of returning `AskOutcome::Cancelled`.

#### [N6] Nit — `SemFsStore::index_directory` Increments `files_skipped` Without `files_scanned` for Symlinks and Non-Regular Entries
*   **Affected Scope:** `crates/aetherd/src/semfs.rs` (lines 373–400)
*   **Discrepancy Description & Rationale:**
    Symlinks, unreadable directory entries, and non-regular files increment `stats.files_skipped` before `stats.files_scanned += 1` (line 399), allowing `files_skipped` to exceed `files_scanned`.

#### [N7] Nit — `CapabilityTable::resolve_tool_cap("exec")` Uses Unnormalized `Path::starts_with` on Optional `args.workdir`
*   **Affected Scope:** `crates/aether-kernel/src/cap.rs` (lines 456–469)
*   **Discrepancy Description & Rationale:**
    `workdir_arg.is_none_or(|w| w.starts_with(workdir))` does not reject `..` traversal components (in Rust, `Path::new("/tmp/ws/../../etc").starts_with("/tmp/ws")` is `true`). Currently non-exploitable because `run_ask_tool` (`crates/aetherd/src/daemon.rs`, lines 2315–2353) ignores `args["workdir"]` and always uses `cap.scope.workdir`, but `resolve_tool_cap` should validate `workdir_arg` via `validate_abs_path` for defense-in-depth.

#### [N8] Nit — `Ask` Mutates In-Memory VCM Before `state.db` Persistence
*   **Affected Scope:** `crates/aetherd/src/daemon.rs` (lines 2063–2074, 2095–2109, 2115–2129, 2153–2162)
*   **Discrepancy Description & Rationale:**
    In `handle_ask`, `k.append_history(...)` mutates `Kernel`'s in-memory `VcmManager` before `persist_and_index_history` commits the page and eviction flags to `state.db`. If SQLite fails to commit, in-memory Zone 1 diverges from `state.db` until restart.

---

## Verified Clean Areas (Audit Checklist Confirmation)

*   **`Mutex<Kernel>` across `.await`:** Clean — all `lock_kernel` and `.lock()` guards in `aetherd` are strictly scoped inside synchronous blocks and never held across `.await` or `spawn_blocking` (also statically enforced by `tokio::spawn`'s `Send` bound).
*   **Goldfish post-spawn escalation & cross-agent `CapId` replay:** Clean — `prepare_grant_cap`, `prepare_attenuate_cap`, `prepare_spawn_agent`, `check_spawn_eligibility`, and `verify_agent_cap` enforce read-only Goldfish scopes, block `Goldfish -> Elephant` spawning, and verify `record.owner_agent_id == agent_id`.
*   **`openat2` symlink/traversal/FIFO confinement & `bwrap` bind isolation:** Clean — `openat2` enforces `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, `O_NONBLOCK` + `S_ISREG` before reading, atomic temp-file writes, and `bwrap` validates binds via `openat2` with `--unshare-all --cap-drop ALL --clearenv --size 67108864 --tmpfs /tmp`.
*   **Pre-ranking SemFS capability filter:** Clean — `SemFsStore::query` pre-filters `authorized_doc_ids` via component-boundary `Path::starts_with` against `FsRead ∩ SemFsQuery` before top-50 FTS5 (`bm25 ASC`) and 256-dim vector scans (with >50-chunk crowd-out verified in `e2e_os.rs`).
*   **`aether` CLI flags, subcommands, tables, and exit codes (`0`, `1`, `2`, `3`, `4`):** Clean — all 22 subcommands, global flags (`--socket`, `--state-dir`, `--json`), env vars, human table headers, JSON stdout/stderr split, and exit codes match `docs/designs/aether-os.md`.
*   **31-file target allowlist:** Clean — all 31 files exist, including both E2E test suites (`crates/aetherd/tests/e2e_os.rs` and `crates/aether-cli/tests/e2e_cli.rs`).
