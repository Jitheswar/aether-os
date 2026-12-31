# AetherOS v0.1 — Design Critic Review (`egm-design`)

*   **Target Document**: `/home/jitheswar/Projects/OS/docs/designs/aether-os.md`
*   **Standard Evaluated**: `feature-spec-standard.md` + Adversarial Systems/Security Audit (`egm-design`, `Mode: REVIEW`)
*   **Review Verdict**: **FAIL — Revisions Required** (7 Blockers, 10 Majors, 5 Nits)

| Severity | Count | Summary |
| :--- | :---: | :--- |
| **Blocker** | **7** | Sandbox escape via `state_dir`/UDS bind + `SO_PEERCRED` UID translation; `openat2`/`bwrap` symlink TOCTOU; FIFO hang DoS in `openat2`; fail-open `SemFsQuery` + post-spawn `Goldfish` cap escalation; SemFS post-top-K recall starvation & side-channel; blocking SQLite/FS behind `std::sync::Mutex` in Tokio + undefined lock ordering/split-brain; broken OpenAI multi-step tool loop (`VcmPage` missing `tool_calls`/`tool_call_id`) + 4 MiB/1 MiB/VCM size mismatch. |
| **Major** | **10** | UDS DoS & `--socket` lock bypass; `bwrap` RAM/PID exhaustion & pipe deadlock; token budget amplification & post-call overrun; Goldfish pre-spawn IPC leak & tool-cap resolution gap; audit tail truncation / `synchronous=NORMAL` / canonical hash ambiguity; scheduler races & `TurnGate` FIFO contradiction; single-mutex SQLite bottleneck & `SemFsIndex` deletion prefix bug; `IpcBus` topic-map OOM; `OpenAiCompatProvider` timeout/cap gaps & cassette race; missing Threat Model & cost ceilings (`feature-spec-standard.md`). |
| **Nit** | **5** | Wall-clock rollback cap resurrection; CJK/code token underestimation; undefined non-UTF-8 `FsRead` error; `aetherd.lock` unlink hazard; `e2e_os.rs` nested `cargo build` lock contention. |

---

## Blockers

### B1. Sandbox Escape & DB Tampering via Unblocked `state_dir`/`socket_path` in `bwrap` Binds + `SO_PEERCRED` UserNS Translation

*   **Severity**: Blocker
*   **Affected Scope**: `docs/designs/aether-os.md` L167–170, L183–201, L249–256, L513–514, L685–687 (`aether-kernel/src/cap.rs`, `aether-sandbox/src/bwrap.rs`, `aetherd/src/daemon.rs`)
*   **Discrepancy / Flaw**:
    No policy prevents `FsRead`, `FsWrite`, `Exec` (`ro_binds`, `rw_binds`, `workdir`), or `SemFsIndex` from referencing or overlapping `state_dir` or `socket_path` (for example, granting `ro_binds: [$HOME]` or `rw_binds: [/tmp]` when `state_dir` lives under `$HOME/.local/state/aetheros` or `/tmp/...`). On Linux, **filesystem-backed Unix Domain Sockets bind-mounted into `bwrap --unshare-all` remain connectable across network namespaces** (VFS path resolution bypasses netns isolation), and the kernel translates the mapped user-namespace UID back to the host UID in `SO_PEERCRED` — which matches `aetherd`'s EUID. A confined `Exec` child with any ancestor of `state_dir`/`socket_path` bound in can:
    1.  Connect directly to `aetherd.sock`, pass `SO_PEERCRED`, and call `CapGrant` (`FsRead { root: "/" }`, `Exec`), `SpawnAgent`, or `DaemonShutdown` — achieving complete sandbox escape.
    2.  Directly read or overwrite `state.db`, `audit.db`, and `semfs.db` (stealing other agents' evicted VCM pages or rewriting the audit chain).
*   **Recommendation**:
    1.  Add a kernel-enforced **forbidden-path denylist** evaluated on canonicalized paths at capability grant, attenuation, `SemFsIndex`, and `bwrap` launch: reject any `FsRead`, `FsWrite`, `Exec` (`ro_binds`/`rw_binds`/`workdir`), or `SemFsIndex` path that equals, is a descendant of, or is an **ancestor** of `state_dir` or `socket_path` (fail closed with `ErrorCode::SandboxDenied` / `CapabilityDenied`).
    2.  As defense-in-depth inside `bwrap`, if an allowed bind could ever contain sensitive daemon paths (if ancestor binds were ever permitted), explicitly mask them with `--tmpfs <state_dir>` — though rejecting ancestor binds outright is cleaner and safer.

---

### B2. Symlink TOCTOU Confinement Escape on `root` Directory in `openat2` and `bwrap` Bind Paths

*   **Severity**: Blocker
*   **Affected Scope**: `docs/designs/aether-os.md` L208, L239–242, L252–255, L674–677 (`aether-sandbox/src/openat2.rs`, `aether-sandbox/src/bwrap.rs`, `aether-kernel/src/cap.rs`)
*   **Discrepancy / Flaw**:
    1.  **`openat2` `root` symlink bypass (L240)**: `openat2.rs` states `root` is opened with `O_RDONLY | O_DIRECTORY | O_CLOEXEC`. Standard `open()` **follows symlinks**; `RESOLVE_NO_SYMLINKS` only applies to `rel_path` *after* `root` is opened as `dirfd`. If an agent holds `Exec` with `rw_binds: [/tmp/ws]` (allowing `ln -s /etc /tmp/ws/sub`), and another capability grants `FsRead { root: /tmp/ws/sub }`, opening `/tmp/ws/sub` resolves to `/etc` and `openat2(dirfd, "passwd", RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` **succeeds**, leaking `/etc/passwd`.
    2.  **`bwrap` bind-mount symlink TOCTOU (L252–255)**: `bwrap --ro-bind <p> <p>` / `--bind <p> <p>` resolves symlinks on the host when `bwrap` starts. A prior `Exec` with `rw_binds: [ws]` can replace `ws/sub` with a symlink to `~/.ssh`, causing a subsequent `bwrap` invocation with `ro_binds: [ws/sub]` to bind-mount `~/.ssh` into the container.
    3.  **`canonicalize()` failure on non-existent roots (L208)**: Attenuation canonicalizes roots via `std::fs::canonicalize`, which fails with `ENOENT` for not-yet-created subdirectories (e.g., `FsWrite { root: ws/output }`). Any naive lexical fallback reintroduces symlink escapes.
*   **Recommendation**:
    1.  Canonicalize `root` at capability grant time (requiring the root directory to already exist, or walking existing ancestors via `openat2(..., RESOLVE_NO_SYMLINKS)`), and **open `root` itself using `openat2(AT_FDCWD, canonical_root, RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`** on every `read_confined_file`/`write_confined_file` call (or pin a capability-lifetime `OwnedFd` for `root`). Because `canonical_root` contains no symlinks at grant time, any subsequent symlink substitution anywhere along `root` fails closed with `ELOOP` -> `SandboxError::PathEscape`.
    2.  Before spawning `bwrap`, open every `ro_binds`, `rw_binds`, and `workdir` path via `openat2(AT_FDCWD, canonical_path, O_PATH | O_DIRECTORY | O_CLOEXEC, RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` and verify the canonical path has not changed, or pass `/proc/self/fd/<N>` (or fail closed if any component became a symlink). Explicitly document that capability `root`/`ro_binds`/`rw_binds` must refer to existing directories at grant time.

---

### B3. FIFO Blocking DoS / Permanent Thread Hang in `openat2` Read and Write Paths

*   **Severity**: Blocker
*   **Affected Scope**: `docs/designs/aether-os.md` L241–243, L675–676 (`aether-sandbox/src/openat2.rs`)
*   **Discrepancy / Flaw**:
    1.  `read_confined_file` opens the file via `openat2(O_RDONLY | O_CLOEXEC)` and *then* calls `fstat` to reject FIFOs/devices (L241). On Linux, opening a named pipe (FIFO — trivially created via `mkfifo` inside any `Exec` `rw_binds` workspace) with `O_RDONLY` **blocks indefinitely inside `openat2()` waiting for a writer before `fstat()` ever executes**. This hangs the calling thread permanently, wedging `aetherd` and holding any active locks/turn slots.
    2.  `write_confined_file` opens the leaf via `openat2(O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode = 0o600)` (L242): (a) opening a FIFO with `O_WRONLY` without `O_NONBLOCK` likewise blocks indefinitely; (b) `O_TRUNC` executes *before* any `S_ISREG` check; (c) truncating in-place corrupts files on mid-write crash/`ENOSPC`; and (d) Linux `openat2` returns `EINVAL` if `OpenHow.mode != 0` when `O_CREAT`/`O_TMPFILE` is NOT set (e.g., on the directory-walk `openat2` calls), and `EINVAL` is unmapped in L243.
*   **Recommendation**:
    1.  Always pass `O_NONBLOCK` to `openat2` in `read_confined_file` (`O_RDONLY | O_CLOEXEC | O_NONBLOCK`), verify `fstat().is_file()` immediately, and read with `std::io::Read::take(max_bytes as u64 + 1)` (catching files that grow between `fstat` and `read`).
    2.  In `write_confined_file`, write atomically to a unique temp file inside the validated parent `dirfd` (`openat2(parent_fd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NONBLOCK, 0o600)`), write + `sync_data()`, then `renameat(parent_fd, tmp_name, parent_fd, leaf_name)` (refusing if target is a directory/non-regular file, or checking via `fstatat(..., AT_SYMLINK_NOFOLLOW)` first) and `fsync(parent_fd)`.
    3.  Set `OpenHow.mode = 0` for all non-`O_CREAT` `openat2` calls and map `EINVAL` explicitly.

---

### B4. Fail-Open `SemFsQuery` Capability Check & Post-Spawn `Goldfish` Privilege Escalation

*   **Severity**: Blocker
*   **Affected Scope**: `docs/designs/aether-os.md` L221–228, L446–447, L626–628, L708–711 (`aether-kernel/src/cap.rs`, `aetherd/src/semfs.rs`, `aetherd/src/daemon.rs`)
*   **Discrepancy / Flaw**:
    1.  **Optional `SemFsQuery` capability (L446)**: *"For `namespace == 'fs'`: keep hit only if the caller holds an active `FsRead { root }` ... AND **(if the caller has `SemFsQuery { path_prefix }`)** `Path::new(&hit.path).starts_with(path_prefix)`."* Making `SemFsQuery` conditional is **fail-open**: an agent granted `FsRead` with **zero** `SemFsQuery` capabilities bypasses the `SemFsQuery` restriction entirely and queries all `FsRead` paths (and its own `vcm:` namespace). Likewise, `Ask { recall_query }` (L291) does not verify an active `SemFsQuery` cap.
    2.  **Post-spawn `Goldfish` capability escalation (L227, L626–628, L709–710)**: `attenuate_goldfish_readonly()` is enforced only on `SpawnAgent`. Neither `CapGrant` nor `CapAttenuate` checks whether `agent.role == AgentRole::Goldfish`, allowing write/exec/net/publish capabilities to be granted to an existing `Goldfish` post-spawn, violating the kernel-enforced read-only Goldfish invariant.
    3.  **Revoked/expired parent attenuation & orphan Goldfish**: `CapabilityTable::attenuate()` (L219, L710) does not explicitly verify `!parent.revoked && now_ms < parent.expires_at_ms`; deriving from a revoked parent resurrects access. `SpawnAgent` with `role = Goldfish, parent_id = None` is also unspecified.
*   **Recommendation**:
    1.  Make `SemFsQuery` **strictly mandatory** (fail-closed): both `SyscallRequest::SemFsQuery` and `Ask.recall_query` must return `ErrorCode::CapabilityDenied` if the caller has zero active `SemFsQuery` capabilities. Intersect every `"fs"` hit against *both* an active `FsRead` root AND an active `SemFsQuery` prefix.
    2.  Enforce `is_goldfish_allowed_scope(&scope)` inside `CapabilityTable::grant()` and `CapabilityTable::attenuate()` whenever target agent role is `Goldfish` (returning `ErrorCode::AttenuationViolation`), and reject `SpawnAgent { role: Goldfish, parent_id: None }` with `ErrorCode::InvalidRequest`.
    3.  Require `!parent.revoked && now_ms < parent.expires_at_ms` inside `CapabilityTable::attenuate()`.

---

### B5. SemFS Post-Top-K Capability Filtering Causes Zero-Recall Starvation and Cross-Agent Side-Channel Leakage

*   **Severity**: Blocker
*   **Affected Scope**: `docs/designs/aether-os.md` L439–448, L843–844 (`aetherd/src/semfs.rs`)
*   **Discrepancy / Flaw**:
    Hybrid RRF search retrieves the **global** top-50 FTS5 hits (L440) and **global** top-50 vector hits (L441) across every indexed host file and every agent's `vcm:` pages, computes RRF ranks globally (L442), and only *then* filters by the caller's `FsRead` roots and `vcm:<caller_agent_id>/` (L445–447). This creates two critical defects:
    1.  **Zero-Recall Starvation**: If 50+ chunks in unauthorized paths (e.g., `private/` or another agent's `vcm:` history) score higher than authorized chunks in `public/`, post-filtering strips all 50 candidates and returns **zero hits**, even though matching authorized chunks exist.
    2.  **Rank/Score Information-Leakage Side Channel**: `SemFsHit` exposes `fts_rank`, `vec_rank`, and `rrf_score` (L606) computed over the *global* corpus. An agent (including a `Goldfish`) can infer the existence, document count, and term relevance of unauthorized `private/` files or its parent `Elephant`'s evicted VCM pages by observing shifted ranks (`fts_rank = 42` for its #1 authorized hit).
*   **Recommendation**:
    Push capability authorization **before** scoring and top-K truncation:
    1.  Restrict both the FTS5 query and vector query via a join to `semfs_docs` filtering on authorized paths (`namespace = 'vcm' AND path LIKE 'vcm:<agent_id>/%'` OR `namespace = 'fs'` matching coarse SQL `LIKE` prefixes of `fs_read_roots ∩ query_prefixes`), followed by exact Rust `Path::starts_with` verification **before** assigning `rank_fts`, `rank_vec`, or selecting the top-50 candidates.
    2.  Ensure unauthorized chunks never enter the rank denominator or candidate lists.

---

### B6. Blocking SQLite/File I/O Behind `std::sync::Mutex` on Tokio Workers, Undefined Lock Ordering, and Memory/DB Split-Brain

*   **Severity**: Blocker
*   **Affected Scope**: `docs/designs/aether-os.md` L290–295, L310, L819, L826–844, L857–863 (`aetherd/src/state.rs`, `aetherd/src/semfs.rs`, `aetherd/src/audit.rs`, `aetherd/src/daemon.rs`)
*   **Discrepancy / Flaw**:
    1.  **Tokio executor starvation / deadlock**: `StateStore` (`Arc<std::sync::Mutex<Connection>>`), `SemFsStore` (`Arc<std::sync::Mutex<Connection>>`), `AuditLogger::{tail, verify_chain}`, and `openat2::{read,write}_confined_file` are all synchronous blocking operations. Executing `SemFsIndex` (recursive disk reads, SHA-256, chunking, embedding, FTS5 inserts) or `SemFsQuery` (linear scan of 50k vector blobs) directly on Tokio async worker threads while holding `std::sync::Mutex` stalls the runtime, blocking `Ping`, `CapRevoke`, `KillAgent`, and `SIGTERM` handling.
    2.  **Undefined lock hierarchy across 8 subsystems in `DaemonState` (L858)**: `DaemonState` holds `CapabilityTable`, `VcmManager`, `Scheduler`, `IpcBus`, `TurnGate`, `StateStore`, `SemFsStore`, and `AuditLogger` with no specified lock types or lock-acquisition order. Because `AuditLogger::log_critical().await` and `InferenceProvider::complete().await` are async, holding any lock across `.await` — or acquiring locks in inconsistent orders across `Ask`, `KillAgent`, `CapRevoke`, and `SpawnAgent` — causes deadlocks or stalls.
    3.  **Memory vs. `state.db` split-brain**: State is mutated in both in-memory structs and `state.db` without a defined write-ahead ordering. If `CapRevoke` or `KillAgent` mutates memory and fails/crashes before `state.db` commits, revoked capabilities resurrect on restart; if `state.db` commits before `audit.db` fails, un-audited state mutations persist.
*   **Recommendation**:
    1.  Run **all** `StateStore`, `SemFsStore`, `AuditLogger::{tail, verify_chain}`, and `openat2` disk operations inside `tokio::task::spawn_blocking` (or dedicated blocking actor threads), never blocking Tokio async workers.
    2.  Consolidate the fast in-memory kernel tables (`CapabilityTable`, `VcmManager`, `Scheduler`, `IpcBus`) behind a single short-lived `parking_lot`/std `Mutex<KernelState>` (eliminating multi-lock deadlocks completely) that is **NEVER held across any `.await` or `spawn_blocking` call**.
    3.  Mandate strict **write-ahead persistence order**: for destructive/security mutations (`CapRevoke`, `KillAgent`, `CapGrant`), commit to `state.db` -> flush `audit.db` (`log_critical`) -> commit in-memory `KernelState` (or rollback/abort on failure), and for `ToolExec`, flush the pre-execution `ToolExec` intent or post-result audit according to a documented commit order.

---

### B7. Broken `OpenAiCompatProvider` Multi-Step Tool Loop (`VcmPage` Lacks Tool Metadata) & 4 MiB `FsRead` vs. 1 MiB UDS / VCM Mismatch

*   **Severity**: Blocker
*   **Affected Scope**: `docs/designs/aether-os.md` L172, L241, L278–280, L295, L360–371, L726–740, L846–852 (`aether-kernel/src/vcm.rs`, `aetherd/src/state.rs`, `aetherd/src/openai.rs`, `aetherd/src/daemon.rs`)
*   **Discrepancy / Flaw**:
    1.  **OpenAI API HTTP 400 on every tool call**: `VcmPage` (L726) and `vcm_pages` (L360–371) only store `role` and `content: String` — there are **no `tool_calls` or `tool_call_id` fields**. Furthermore, `Ask` Step 5 (L295) appends only the tool result (`MessageRole::Tool`) to Zone 1 and never records the `Assistant` message containing `resp.tool_calls`. Every OpenAI-compatible `/chat/completions` endpoint strictly rejects a `role: "tool"` message that lacks `tool_call_id` or is not preceded by an `assistant` message declaring the matching `tool_calls`. Additionally, VCM eviction ordered by `(priority, last_accessed_turn, seq)` can evict an `assistant` `tool_calls` page while leaving its `tool` response page resident (or vice versa), breaking subsequent inference requests with HTTP 400.
    2.  **`FsRead` 4 MiB vs. UDS 1 MiB frame limit mismatch**: `DEFAULT_MAX_FILE_BYTES` is `4 MiB` (L241, L672), but UDS `MAX_FRAME_BYTES` is `1 MiB` (L172, L649). Reading any legitimate file between ~1 MiB and 4 MiB via `SyscallRequest::FsRead` succeeds in `aether-sandbox` and then **fails wire framing** with `CodecError::FrameTooLarge` (and JSON escaping can expand raw bytes up to 6×, failing even smaller files).
    3.  **Oversized single page in Zone 1 breaks eviction loop (L278–280)**: If an `FsRead` tool call inside `Ask` returns up to 4 MiB (~1,048,576 tokens) — or any single user/tool message exceeds `effective_limit - tokens(Zone 0)` — evicting all prior Zone 1 pages still leaves `tokens(Zone 0) + tokens(Zone 1) > effective_limit`, either causing an **infinite eviction loop** or immediately evicting the just-appended message so the LLM never sees its own tool output.
*   **Recommendation**:
    1.  Add nullable `tool_calls_json TEXT` and `tool_call_id TEXT` (and optional `tool_group_id`) columns to `vcm_pages` and fields to `VcmPage`/`InferenceMessage`. In `Ask` Step 5, append the `Assistant` tool-call message followed by each `Tool` result with matching `tool_call_id`. Enforce **atomic tool-group eviction**: evicting any page in a `(assistant tool_calls + tool responses)` turn evicts the entire group together.
    2.  Align caps explicitly: cap `FsRead` UDS syscall responses to a safe bound below `MAX_FRAME_BYTES` (e.g., `512 KiB` UTF-8) or add explicit `offset`/`limit` pagination, and cap tool results appended to VCM Zone 1 (e.g., deterministic truncation with `... [truncated N bytes]` marker) so no single Zone 1 page can exceed a bounded fraction (e.g., 50%) of `effective_limit - tokens(Zone 0)`. Handle single-page overflow explicitly in `VcmManager::append_history` (reject or truncate, never infinite-loop or silently drop the active turn's input).

---

## Majors

### M1. UDS Denial-of-Service Vectors & `--socket` Lock Bypass / Permission Race

*   **Severity**: Major
*   **Affected Scope**: `docs/designs/aether-os.md` L167–177, L513, L649–656, L808, L858 (`aetherd/src/lock.rs`, `aetherd/src/daemon.rs`, `aether-proto/src/codec.rs`)
*   **Discrepancy / Flaw**:
    1.  **No connection cap or read/write timeouts**: `daemon.rs` spawns an unbounded task per accepted UDS connection (L858) with no `max_connections` cap and no idle/frame timeout. A faulty script can exhaust FDs or perform a Slowloris attack (sending a 4-byte length header of `1_048_576` and stalling), pinning 1 MiB heap allocations per connection.
    2.  **Unbounded concurrent heavy syscalls**: `TurnGate` only limits `Ask` (default 4). Concurrent `Exec`, `SemFsIndex`, `SemFsQuery`, and `AuditVerify` syscalls are uncapped, enabling CPU/process/disk exhaustion.
    3.  **`--socket` decouples socket from `aetherd.lock` + `bind()`-to-`chmod()` race**: Overriding `--socket` outside `state_dir` allows two daemons with different `--state-dir` values to bypass `flock` on `<state_dir>/aetherd.lock` and unlink each other's active socket. Setting `0o600` *after* `UnixListener::bind` (L167) also leaves a brief `umask`-dependent permission race if `--socket` is in a shared directory like `/tmp`.
*   **Recommendation**:
    1.  Enforce `max_connections` (e.g., `64`), per-frame read/write timeouts (e.g., `30s`, with a separate configurable timeout for long `Ask`/`Exec` responses), and a bounded semaphore for `Exec` and `SemFsIndex`.
    2.  Require the parent directory of `socket_path` to be owned by EUID with mode `0o700` (or bind inside `state_dir` only), lock a lockfile colocated with `socket_path` (or derive lock from canonical socket path), and verify/set `0o600` safely (e.g., bind under a `0o700` directory so no other UID can traverse to it during the bind-to-chmod window).

---

### M2. `bwrap` Sandbox Missing Resource Limits (`--tmpfs` RAM Exhaustion, Fork Bomb), Pipe Buffer Deadlock, and Unnormalized `allowed_bins`

*   **Severity**: Major
*   **Affected Scope**: `docs/designs/aether-os.md` L212, L250–258, L685–690 (`aether-sandbox/src/bwrap.rs`, `aether-kernel/src/cap.rs`)
*   **Discrepancy / Flaw**:
    1.  **Unbounded `--tmpfs /tmp` (L250)**: Without `--size`, Linux tmpfs defaults to 50% of host RAM (7.5 GiB on the 15 GiB host). A sandboxed command writing to `/tmp` can trigger the host OOM killer and kill `aetherd`.
    2.  **No process/memory rlimits or capability drop**: `bwrap` does not pass `--cap-drop ALL`, `--disable-userns` (preventing nested userns kernel attack surface), or `setrlimit` (`RLIMIT_NPROC`, `RLIMIT_AS`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`) via `pre_exec`.
    3.  **Stdout/stderr pipe deadlock on >256 KiB output (L258, L689)**: If `run_sandboxed` reads stdout and stderr sequentially, or stops reading a pipe after `MAX_OUTPUT_BYTES` (256 KiB) without draining/discarding remaining bytes (or closing the pipe), the child blocks forever on a full 64 KiB kernel pipe buffer until the 30s timeout kills it and reports a false timeout. Also, `kill_on_drop(true)` alone does not explicitly `child.kill().await` + `child.wait().await` on timeout/cancel.
    4.  **`allowed_bins` & `workdir` validation gaps (L212, L257)**: `allowed_bins` checks raw string equality without rejecting relative paths (`./foo`) or `..` components, and `Exec` attenuation checks `cw.starts_with(pw)` without verifying `cw` is inside `cro ∪ crw`.
*   **Recommendation**:
    1.  Pass `--size 67108864 --tmpfs /tmp` (64 MiB cap), `--cap-drop ALL`, and apply `RLIMIT_NPROC`/`RLIMIT_FSIZE`/`RLIMIT_NOFILE` (and optional `RLIMIT_AS`) in `pre_exec` (or cgroup v2 if available). Verify `--disable-userns` support on host `bwrap` and enable if supported.
    2.  Read stdout and stderr **concurrently** (`tokio::join!`), capturing up to `MAX_OUTPUT_BYTES` and continuing to drain/discard excess bytes until EOF (setting a `truncated: bool` flag), and explicitly call `child.kill().await; let _ = child.wait().await;` on timeout or cancellation.
    3.  Require every entry in `allowed_bins` to be a canonical absolute path (e.g., under `/usr/bin` or `/bin`, never under `rw_binds`), and require `workdir` to start with at least one path in `ro_binds ∪ rw_binds`.

---

### M3. Token Budget Amplification via Child Fan-Out, Unenforced `CapabilityRecord.token_budget`, and Post-Call Only Accounting

*   **Severity**: Major
*   **Affected Scope**: `docs/designs/aether-os.md` L219, L227, L291–294, L339–355, L755 (`aether-kernel/src/cap.rs`, `aether-kernel/src/sched.rs`, `aetherd/src/daemon.rs`)
*   **Discrepancy / Flaw**:
    1.  **Dead field `capabilities.token_budget` (L355)**: `CapabilityRecord` stores and attenuates `token_budget`, but §6 (L290–295) only checks and charges `agent.token_budget_used` against `agent.token_budget_total`. `capabilities.token_budget` is never enforced or decremented.
    2.  **N× budget amplification**: Spawning `N` `Goldfish` children allows each child to receive `child.token_budget <= parent.token_budget` (parent's *total* budget, not remaining, with zero deduction from parent), enabling `N × parent.token_budget` consumption.
    3.  **Post-call only budget overrun (L291–294)**: Step 1 only checks `token_budget_used < token_budget_total`. An agent with `1` token remaining can fire an un-clamped `OpenAiCompatProvider` request consuming 100k+ real API tokens before Step 4 preempts it.
*   **Recommendation**:
    1.  Remove the redundant `capabilities.token_budget` field (keeping budget strictly on `AgentInfo` / `Scheduler`) OR explicitly define its enforcement semantics against `Infer` usage.
    2.  On child spawn, cap `child.token_budget_total <= parent.remaining_budget()` and **escrow/debit** `child.token_budget_total` from the parent's remaining budget (refunding unused tokens when the child terminates).
    3.  In `Ask` Step 1–3, perform pre-flight estimation (`estimated_prompt = sum(estimate_tokens(messages))`), preempt *before* calling `provider.complete()` if `used + estimated_prompt > total`, and clamp `InferenceRequest.max_tokens = min(infer_cap.max_tokens_per_turn, remaining - estimated_prompt)` while keeping Step 4 post-call accounting (preserving CUJ 2's `[[tokens:60]]` test).

---

### M4. Goldfish Context Leakage via Pre-Spawn `IpcSubscribe` Messages & Ambiguous `Ask` Tool-Cap Resolution

*   **Severity**: Major
*   **Affected Scope**: `docs/designs/aether-os.md` L224, L295, L737, L765–770 (`aether-kernel/src/cap.rs`, `aether-kernel/src/ipc.rs`, `aetherd/src/daemon.rs`)
*   **Discrepancy / Flaw**:
    1.  **Historical IPC leakage into Goldfish (L224)**: `attenuate_goldfish_readonly()` retains `IpcSubscribe`. Calling `IpcPoll { after_seq: 0 }` lets a newly spawned `Goldfish` read messages published by its `Elephant` parent *prior* to the Goldfish's creation, leaking parent history across the fresh-context isolation boundary.
    2.  **Undefined tool-to-`CapId` resolution in `Ask` (L295)**: Step 5 states *"for each tool call (`fs_read`, `fs_write`, `exec`, `semfs_query`, `ipc_publish`), validate caller's matching `CapId`"*, but does not specify whether the LLM provides a `cap_id` (which would leak opaque handles into prompts and contradict Alternative D) or whether `aetherd` auto-selects an active capability (and how it resolves ambiguity when an agent holds multiple `FsRead`/`FsWrite`/`Exec` caps with different roots).
    3.  **`VcmFaultIn` SQL ownership guard**: `ContextSwapStore::load_page(agent_id, page_id)` must explicitly filter `WHERE page_id = ?1 AND agent_id = ?2 AND evicted = 1`; otherwise a Goldfish knowing/guessing a parent `PageId` could fault in parent pages.
*   **Recommendation**:
    1.  Either strip `IpcSubscribe` from `attenuate_goldfish_readonly()` by default, or attach a `min_seq` watermark (the `IpcBus` head sequence at spawn time) to Goldfish `IpcSubscribe` scopes so pre-spawn messages are invisible.
    2.  Specify that LLM tool schemas never expose raw `CapId`s; instead, `aetherd` matches the requested path/bin/topic against the caller's active capabilities in deterministic order (longest matching root prefix, or requiring explicit root/bin selection) and fails closed if none authorizes the target.
    3.  Explicitly specify `WHERE page_id = ?1 AND agent_id = ?2 AND evicted = 1` in `StateStore::load_page`.

---

### M5. Audit Chain Integrity & Durability Gaps (Tail Truncation, `synchronous = NORMAL`, Canonical Hash Ambiguity, Error Handling)

*   **Severity**: Major
*   **Affected Scope**: `docs/designs/aether-os.md` L303, L310–330, L815–820 (`aetherd/src/audit.rs`)
*   **Discrepancy / Flaw**:
    1.  **Missing `seq` contiguity check & undetected tail truncation (L330)**: `verify_chain()` does not verify `row.seq == expected_seq` (1, 2, 3, ...), and cannot detect deletion of trailing rows or wiping the entire `audit_events` table (returning `valid = true` on an empty table).
    2.  **Canonical JSON serialization divergence (L328)**: Hashing a JSON object that embeds `payload` risks key-ordering/float-formatting mismatches between insert (Rust struct field order) and `verify_chain()` (re-parsing `payload_json` from SQLite into `serde_json::Value`), causing either false-positive corruption or undetected whitespace/key tampering in `payload_json`.
    3.  **`PRAGMA synchronous = NORMAL` breaks "flushed" security durability (L303, L310)**: In SQLite WAL mode, `synchronous = NORMAL` skips `fsync()` on `COMMIT`. Power loss can roll back "flushed" `ToolExec`/`CapRevoked` audit rows after the daemon already executed the tool or acknowledged revocation.
    4.  **Writer failure & read snapshot races**: If a SQLite write fails (`SQLITE_FULL`), advancing in-memory `last_seq`/`last_hash` permanently corrupts the chain; if `verify_chain()` runs on a separate connection without `BEGIN DEFERRED`, concurrent writes can cause inconsistent reads. Also, what happens if the MPSC channel is full (`1024`) or the writer thread exits is unspecified.
*   **Recommendation**:
    1.  Hash **length-prefixed canonical bytes** directly over the exact stored DB columns (including raw `payload_json` bytes) rather than re-serializing parsed JSON, and verify `row.seq == expected_seq` (starting at 1) inside a single read transaction.
    2.  Use `PRAGMA synchronous = FULL` for `audit.db` (and `state.db`), or explicitly document in Risks & Limits that `NORMAL` protects against process crash (`SIGKILL`) only, not power loss — and explicitly document that local same-UID tail truncation is out of scope without an external anchor.
    3.  Update in-memory `last_seq`/`last_hash` **only after** `COMMIT` succeeds; fail closed on security-critical operations (`ToolExec`, `CapRevoke`, `CapGrant`) if `log_critical` fails or the audit channel is closed.

---

### M6. Scheduler Concurrency Races, Stuck Agent States, FIFO `TurnGate` Contradiction, and Mid-`Exec` Revocation Gap

*   **Severity**: Major
*   **Affected Scope**: `docs/designs/aether-os.md` L289–295, L745–762 (`aether-kernel/src/sched.rs`, `aetherd/src/daemon.rs`)
*   **Discrepancy / Flaw**:
    1.  **Concurrent `Ask` race on same `agent_id` (L291–293)**: Step 2 writes SemFS hits into Zone 2 *before* Step 3 transitions `Ready -> Inferring`. Two concurrent `Ask` requests for the same agent both observe `Ready`, race on Zone 2, and interleave Zone 1 pages.
    2.  **Stuck `Inferring` / `WaitingTool` state on errors**: There is no RAII turn guard or transition contract for `InferenceProvider::complete()` errors, tool errors, or UDS client disconnects. A transient HTTP error leaves the agent stuck in `Inferring` forever, rejecting all future `Ask` calls with `AgentNotReady`.
    3.  **Direct contradiction on priority scheduling (L289 vs. L760)**: Architecture §6 specifies *"a priority-aware admission queue (`max_concurrent_turns`, default `4`, ordered by `(priority DESC, enqueue_seq ASC)`)"*, whereas `sched.rs` specifies `TurnGate` wrapping `tokio::sync::Semaphore` — which is strictly **FIFO** and ignores priority.
    4.  **Mid-`Exec` capability revocation gap**: Because `CancellationToken` is per-agent rather than per-capability, calling `CapRevoke` on an `Exec` capability while a 30s `bwrap` subprocess is running does **not** terminate the in-flight subprocess.
*   **Recommendation**:
    1.  Atomically transition `Ready -> Inferring` **before** Step 2 (SemFS recall / Zone 2 writes), and wrap every `Ask` execution in an RAII `TurnGuard` that unconditionally clears Zone 2 and transitions non-terminal active states (`Inferring`/`WaitingTool`) back to `Ready` (or `Paused`/`Terminated` if cancelled) on drop/error.
    2.  Either implement a true priority admission queue (`Mutex<BinaryHeap<Waiter>>` with per-waiter `oneshot` and cancellation cleanup on drop) or update §6 to specify FIFO admission.
    3.  Maintain a per-`CapId` child `CancellationToken` (derived from the agent's token) passed into `run_sandboxed` so `CapRevoke` immediately kills in-flight `bwrap` processes authorized by the revoked capability.

---

### M7. SQLite Bottlenecks: Single-Connection Mutex Defeats WAL, Unbounded DB Growth, Prefix Deletion Bug, and `0o600` File Permission Gap

*   **Severity**: Major
*   **Affected Scope**: `docs/designs/aether-os.md` L358–382, L435–448, L513, L521–522, L826–844 (`aetherd/src/state.rs`, `aetherd/src/semfs.rs`)
*   **Discrepancy / Flaw**:
    1.  **Single `Mutex<Connection>` nullifies WAL concurrency (L826, L838)**: Wrapping one SQLite connection in `std::sync::Mutex` serializes all readers and writers. Worse, the claim at L522 (*"~50,000 chunks (<25 ms on 16 vCPU)"*) is unsubstantiated: a single mutex-locked `rusqlite` connection runs on **1 core**, reads >51 MB of blobs per query, and blocks all concurrent `SemFsQuery`, `SemFsIndex`, and VCM evictions (`index_vcm_page`).
    2.  **Unbounded DB growth / orphaned `vcm:` rows**: `KillAgent` never purges `vcm:<agent_id>/*` rows from `semfs.db` (permanently inflating linear vector scan cost) and never prunes terminated agent pages from `state.db`.
    3.  **`SemFsIndex` deletion prefix bug & path canonicalization (L437)**: Deleting missing files "under `root`" via SQL `LIKE '/tmp/ws%'` will falsely delete indexed files under sibling directory `/tmp/ws2/`. Indexing non-canonicalized paths (`/tmp/ws/` vs `/tmp/ws`) also creates duplicates.
    4.  **SQLite file permissions contradict L513**: `rusqlite::Connection::open` creates `.db`, `.db-wal`, and `.db-shm` with the process `umask` (typically `0o644`), violating L513 (*"SQLite files ... are `0o600`"*).
*   **Recommendation**:
    1.  Separate read and write connections (one write connection + small pool of read-only `SQLITE_OPEN_READ_ONLY` connections) or cache active vector blobs in memory if keeping linear scan; revise the L522 latency claim to match measured single-core throughput or parallelize cosine scoring over an in-memory buffer.
    2.  Purge `semfs_docs` where `namespace = 'vcm' AND path LIKE 'vcm:<agent_id>/%'` when an agent is killed/terminated, and document retention/cleanup limits for `state.db` and `audit.db`.
    3.  Canonicalize `root` before indexing and filter deletion candidates using exact Rust `Path::starts_with(&canonical_root)` (component boundary).
    4.  Set process `umask(0o077)` at `aetherd` startup (or `chmod(0o600)` DB/WAL/SHM files) so SQLite files actually honor L513.

---

### M8. `IpcBus` Unbounded Topic Map & Payload Size Memory DoS

*   **Severity**: Major
*   **Affected Scope**: `docs/designs/aether-os.md` L638–639, L763–772 (`aether-kernel/src/ipc.rs`)
*   **Discrepancy / Flaw**:
    `IpcBus` bounds messages *per topic* (`MAX_MESSAGES_PER_TOPIC = 256`), but places **no limit on the number of distinct topics** and **no limit on individual `payload: serde_json::Value` size** (other than the 1 MiB UDS frame limit). An agent holding `IpcPublish { topic_prefix: "work" }` can publish to unlimited unique subtopics (`work.1`, `work.2`, ...) with ~900 KiB payloads, bypassing the per-topic ring buffer and OOM-killing `aetherd`.
*   **Recommendation**:
    Enforce `MAX_IPC_TOPICS` (e.g., `256` with LRU topic eviction or rejection), `MAX_IPC_PAYLOAD_BYTES` (e.g., `64 KiB`), and `MAX_TOPIC_LEN` (e.g., `128` ASCII bytes, rejecting control chars/empty segments).

---

### M9. `OpenAiCompatProvider` Missing HTTP Timeouts & Response Size Caps; `CassetteProvider` Temp-File Collision & Permissions

*   **Severity**: Major
*   **Affected Scope**: `docs/designs/aether-os.md` L469–472, L780, L846–852 (`aetherd/src/openai.rs`, `aether-kernel/src/infer.rs`)
*   **Discrepancy / Flaw**:
    1.  `OpenAiCompatProvider` constructs `reqwest::Client` without connect timeout, request timeout, or response body byte limit. A stalled upstream LLM endpoint holds a `TurnGate` slot indefinitely; a malformed or hostile server returning a multi-gigabyte body OOMs `aetherd`. Sending `api_key` over plaintext `http://` to non-loopback hosts is also unguarded.
    2.  `CassetteProvider` in `Record` mode writes via temp-file + atomic rename (L469) without specifying a unique temp suffix (concurrent identical requests racing on `<hash>.tmp` corrupt the cassette) and without `0o600` permissions (cassettes contain full workspace prompts/tool outputs).
*   **Recommendation**:
    1.  Configure `reqwest::Client` with explicit connect timeout (e.g., `10s`), total request timeout (e.g., `120s`), and bounded streaming body read (e.g., `MAX_LLM_RESPONSE_BYTES = 4 MiB`); warn or refuse non-loopback `http://` URLs when `api_key` is non-empty.
    2.  Use `<hash>.<uuid>.tmp` with mode `0o600` in `CassetteProvider::Record`.

---

### M10. Feature Spec Standard Compliance Gap: Missing Threat Model, Unauthenticated `SemFsIndex`, and Global Cost/Quota Ceilings

*   **Severity**: Major
*   **Affected Scope**: `docs/designs/aether-os.md` L508–543, L633 (`Non-Functional Requirements`, `SyscallRequest::SemFsIndex`)
*   **Discrepancy / Flaw**:
    Per `feature-spec-standard.md` (*Risks & Limits*), the spec must explicitly state its own security/scalability constraints and mitigations:
    1.  **Missing Threat Model & Trust Boundary section**: The spec does not explicitly state what `aetherd` defends against (untrusted prompt-injected LLM tool calls and confined `bwrap` subprocesses) versus what it **cannot** defend against (a malicious host process running as the same Linux UID, which inherently passes `SO_PEERCRED` and can read/truncate `audit.db`/`state.db`).
    2.  **Unrestricted `SemFsIndex { root_path }` (L633)**: Unlike `FsRead`/`FsWrite`/`Exec`, `SemFsIndex` takes no capability or allowlist, allowing arbitrary host directories (e.g., `~/.ssh`, `/etc`) to be duplicated into plaintext `semfs_chunks`/`semfs_fts` inside `semfs.db`.
    3.  **Missing daemon-wide LLM quota & storage lifecycle limits**: No global token/request ceiling caps spend across multiple agents under `OpenAiCompatProvider`, and no SQLite WAL checkpoint / retention policy limits disk growth for `audit.db` and `state.db`.
*   **Recommendation**:
    Add a dedicated **Threat Model, Risks & Limits** subsection covering: (a) trusted local operator vs. untrusted LLM/sandboxed child boundary (and same-UID limitations), (b) audit tail-truncation limit, (c) explicit denylist/opt-in root policy for `SemFsIndex`, and (d) optional daemon-wide `max_total_tokens` / `max_agents` / WAL checkpoint thresholds.

---

## Nits

### N1. Wall-Clock Rollback Resurrects Expired Capabilities

*   **Severity**: Nit
*   **Affected Scope**: `docs/designs/aether-os.md` L181, L219, L354 (`aether-kernel/src/cap.rs`, `aetherd/src/state.rs`)
*   **Discrepancy / Flaw**: Capability expiration compares Unix epoch wall-clock `now_ms < cap.expires_at_ms`. An NTP step or manual clock rollback can temporarily un-expire expired capabilities.
*   **Recommendation**: Track a monotonic high-water mark `effective_now_ms = max(system_now_ms, last_seen_ms)` (persisted periodically or on state writes) or explicitly document wall-clock dependency as a v0.1 limit.

### N2. `(chars + 3) / 4` Token Estimator Underestimates CJK/Code/JSON & Ambiguous `last_accessed_turn` Updates

*   **Severity**: Nit
*   **Affected Scope**: `docs/designs/aether-os.md` L273–284 (`aether-kernel/src/vcm.rs`)
*   **Discrepancy / Flaw**: For CJK text, emojis, or dense code/JSON punctuation, real BPE tokenizers emit 1–2.5 tokens per character (4–10× above `chars / 4`), easily exceeding the 12% safety headroom on live LLMs. Additionally, `last_accessed_turn` is only described as updating on `fault_in` (L284), leaving resident Zone 1 LRU semantics identical to FIFO unless clarified.
*   **Recommendation**: Document this as a v0.1 trade-off, handle upstream HTTP 400 context-length errors cleanly in `OpenAiCompatProvider` (or trigger emergency Zone 1 eviction), and state explicitly that Zone 1 eviction is `(priority ASC, seq ASC)` for resident pages while `last_accessed_turn` governs recalled pages.

### N3. Non-UTF-8 File Handling in `FsRead` Is Unspecified

*   **Severity**: Nit
*   **Affected Scope**: `docs/designs/aether-os.md` L630, L642, L675 (`aether-proto/src/syscall.rs`, `aetherd/src/daemon.rs`)
*   **Discrepancy / Flaw**: `read_confined_file` returns `Vec<u8>`, whereas `FsReadResult` returns `content_utf8: String`. The error code returned when reading a valid binary (non-UTF-8) file inside an authorized root is not specified.
*   **Recommendation**: Specify returning `ErrorCode::InvalidRequest` with a descriptive message when `String::from_utf8` fails (rather than lossy replacement or `Internal`).

### N4. `aetherd.lock` Shutdown Must Close FD Without Unlinking File

*   **Severity**: Nit
*   **Affected Scope**: `docs/designs/aether-os.md` L117, L526, L809 (`aetherd/src/lock.rs`)
*   **Discrepancy / Flaw**: L117/L526 say *"releases `aetherd.lock`"* and L809 says *"`Drop` unlocks via closing `File`"*. Unlinking a `flock` file on shutdown is a well-known POSIX race (process B locks old inode while process C creates and locks a new inode).
*   **Recommendation**: Explicitly state in `lock.rs` that `aetherd.lock` must **never** be unlinked on shutdown — only closed on `Drop`.

### N5. `e2e_os.rs` Running Nested `cargo build` Inside `cargo test` Risks Build-Lock Contention & Binary Path Breakage

*   **Severity**: Nit
*   **Affected Scope**: `docs/designs/aether-os.md` L869 (`crates/aetherd/tests/e2e_os.rs`)
*   **Discrepancy / Flaw**: Spawning `cargo build -p aether-cli --bin aether` inside a `OnceLock` during `cargo test --workspace` contends on Cargo's global target directory lock and relies on `current_exe()` parent directory heuristics that break under custom target triples or `CARGO_TARGET_DIR`.
*   **Recommendation**: Place the CLI E2E test in `aether-cli/tests/` (where Cargo automatically provides `env!("CARGO_BIN_EXE_aether")`) or pass `CARGO_TARGET_DIR` / inspect `current_exe()` carefully while ensuring `aether` is built prior to running tests.
