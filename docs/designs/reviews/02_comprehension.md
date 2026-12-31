# Goldfish Comprehension Review — AetherOS v0.1

**Reviewer Role:** `egm-comprehension` (strictly self-contained read of `docs/designs/aether-os.md` only; no other repo files read)
**Target Document:** [aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md) (913 lines)
**Severity Summary:** **2 Blockers · 10 Majors · 8 Nits**

---

## What this proposes

AetherOS v0.1 proposes a user-space AI-agent control plane written in Rust for Linux x86_64, consisting of a single local daemon (`aetherd`) and a thin CLI (`aether`) communicating over a `0600` Unix Domain Socket (UDS) authenticated by `SO_PEERCRED` UID equality. The daemon organizes five acyclic crates (`aether-proto`, `aether-sandbox`, `aether-kernel`, `aetherd`, `aether-cli`) to mediate agent lifecycle, kernel-held capabilities, fail-closed file confinement via `openat2` and subprocess confinement via `bubblewrap` (`bwrap`), a 3-zone Virtual Context Memory (VCM) prompt layout backed by swap storage, cooperative token-budgeted scheduling, an in-memory pub/sub IPC bus, and a narrow `InferenceProvider` trait with offline deterministic and cassette modes alongside an OpenAI-compatible HTTP client. It enforces "Elephant vs. Goldfish isolation," where long-lived `Elephant` agents keep persistent history and granted capabilities while `Goldfish` children start with an empty history zone and monotonically attenuated read-only capabilities tied to their parent's cascading revocation tree. Persistence is split across three decoupled SQLite WAL databases (`audit.db` hash chain, `state.db` agent/capability/VCM state with crash recovery, and `semfs.db` FTS5 + 256-dim hashed-ngram hybrid search sidecar).

## How the existing system works, per this document

The document does not describe an existing AetherOS codebase—all 30 target files and the root `Cargo.toml` are marked `(Create)`, which implies a greenfield repository, though this is never stated outright. What currently exists, per the document, is a verified local Linux x86_64 host baseline (kernel `7.3.11-2-omarchy`, Arch/Omarchy, 16 vCPU, 15 GiB RAM, RTX 3050, Rust `1.100.1`, working unprivileged `bwrap`) and two unsummarized external reference files (`../../README.md` and `../../concepts_brief.md`). The "problem" section characterizes current AI agent frameworks generally as ordinary user-space scripts inheriting ambient host privileges, lacking syscall-level filesystem/network containment, KV-cache-friendly context management, enforced sub-agent read-only isolation/revocation, and deterministic offline testability.

---

## Findings

### Blocker 1 — Unclear how LLM tool calls obtain and reference kernel `CapId` handles
1. **Severity:** Blocker
2. **Affected Scope:** Technical Plan §6 Step 5 ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L295)), CUJ 4 ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L100)), Alternative D ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L494-L498)), Technical Plan §8 `DeterministicProvider` ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L465))
3. **Discrepancy Description & Rationale:** Step 5 of the `Ask` loop states that for each LLM-emitted tool call (`fs_read`, `fs_write`, `exec`, `semfs_query`, `ipc_publish`), the daemon must "validate caller's matching `CapId`, execute through `aether-sandbox` / `semfs` / `ipc`." However, the document never explains *how* a `CapId` enters the tool call: does the daemon serialize `CapId`s into the prompt/system message, expose them in `ToolDefinition` (whose fields are never defined), auto-select a matching capability owned by the agent, or require the LLM to emit a `cap_id` JSON argument? Serializing `CapId`s into prompts would also directly tension with Alternative D's rationale against leaking capability handles via prompt injection. A fresh reader cannot trace the end-to-end `Ask` tool-execution flow (or construct a valid `[[tool:fs_read:...]]` test directive from CUJ 4).

### Blocker 2 — Undefined `SpawnAgent` role hierarchy, `initial_scopes`, and missing `path_bounds` wiring
1. **Severity:** Blocker
2. **Affected Scope:** Technical Plan §3 Goldfish Attenuation ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L221-L231)), File 5 `SyscallRequest::SpawnAgent` ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L621)), File 13 `attenuate_goldfish_readonly` ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L707)), File 26 `daemon.rs` ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L857))
3. **Discrepancy Description & Rationale:** Several core Elephant/Goldfish spawn rules contradict or omit how the syscall connects to the kernel helper:
   - `attenuate_goldfish_readonly` takes `path_bounds: Option<&[PathBuf]>`, yet `SyscallRequest::SpawnAgent` has no `path_bounds` field. It is unstated how `path_bounds` is derived from `initial_scopes` (or if it is unreachable via RPC).
   - It is never stated whether a `Goldfish` can spawn child agents (especially `Goldfish -> Elephant` role escalation), whether `Goldfish` with `parent_id = None` is rejected, or whether an `Elephant` with `parent_id = Some(...)` must attenuate from its parent or can receive arbitrary `initial_scopes`.
   - When spawning a `Goldfish` with empty `initial_scopes`, it is unclear whether it inherits all attenuated parent read-only caps automatically or receives none.
   - When a `Goldfish` requests an over-broad *read-only* scope (e.g., `Infer { max_tokens_per_turn: 9999 }` > parent's `512` or `FsRead` outside parent root), the spec does not say whether it clamps silently or fails with `ErrorCode::AttenuationViolation` (only write/exec/net/publish rejections are specified).

### Major 1 — `ContextSwapStore` contract contradicts itself between §5 and File 14
1. **Severity:** Major
2. **Affected Scope:** Technical Plan §5 Eviction & swap ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L282)), File 14 `vcm.rs` ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L727-L738))
3. **Discrepancy Description & Rationale:** §5 states that each evicted page is written to `ContextSwapStore::save_evicted(&VcmPage)`, which both persists to `state.db` (`evicted = 1`) and indexes into `semfs.db`. File 14 defines no `save_evicted` method—its trait has `save_page`, `mark_evicted`, `load_page`, `clear_ephemeral`, and `save_snapshot`—and moves `semfs.db` indexing out of `ContextSwapStore` to the daemon via the `Vec<VcmPage>` returned by `append_history`. A reader cannot tell which interface is authoritative.

### Major 2 — `SemFsQuery` parenthetical bypasses requiring a `SemFsQuery` capability
1. **Severity:** Major
2. **Affected Scope:** Technical Plan §7 Database 3 Hybrid RRF Search item 4 ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L446-L448)), CUJ 2 ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L79)), CUJ 4 ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L97-L103))
3. **Discrepancy Description & Rationale:** Line 446 specifies keeping `namespace == "fs"` hits if the caller holds an active `FsRead { root }` **AND "(if the caller has `SemFsQuery { path_prefix }`) `Path::new(&hit.path).starts_with(path_prefix)`."** That parenthetical implies an agent with *no* `SemFsQuery` capability can still query `semfs.db` across all of its `FsRead` roots and its own `vcm:<caller_agent_id>/` pages—contradicting the capability-gated design in §3 and CUJ 2/4 where `SemFsQuery` is treated as a distinct, attenuated capability.

### Major 3 — Operator vs. agent trust boundary is unstated across `SyscallRequest`
1. **Severity:** Major
2. **Affected Scope:** Technical Plan §2 ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L169-L171)), File 5 `SyscallRequest` ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L618-L642)), File 24 `SemFsStore::index_directory` ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L841))
3. **Discrepancy Description & Rationale:** Some syscalls take `agent_id` and `cap_id` (`FsRead`, `FsWrite`, `Exec`, `IpcPublish`, `IpcPoll`), while others take neither (`CapGrant`, `CapAttenuate`, `CapRevoke`, `CapList`, `PauseAgent`, `ResumeAgent`, `KillAgent`, `SemFsIndex`, `VcmInspect`, `VcmFaultIn`, `AuditTail`, `AuditVerify`, `DaemonShutdown`). The document never explicitly distinguishes privileged operator control-plane syscalls from agent-scoped syscalls, never states that any local process under the same UID effectively holds full admin authority over all capabilities and agents via `SO_PEERCRED`, and never explains whether `SemFsIndex { root_path }` is permitted to index arbitrary host paths (since it takes no capability).

### Major 4 — Incomplete and contradictory `Ask` / `AgentState` state machine
1. **Severity:** Major
2. **Affected Scope:** Technical Plan §6 Cooperative Scheduler ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L288-L296)), File 4 `AgentState` ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L602)), File 15 `Scheduler::transition` ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L747-L757))
3. **Discrepancy Description & Rationale:** A reader cannot reconstruct the legal `AgentState` transitions or the `Ask` loop control flow:
   - `AgentState` includes `Created` and `Completed`, but the spec never states whether a newly spawned agent starts in `Created` or `Ready` (there is no `StartAgent` syscall, only `ResumeAgent`), nor when `AgentState::Completed` is ever entered (Step 6 transitions `Inferring -> Ready`).
   - Step 5 transitions `Inferring -> WaitingTool` and loops back to Step 1, which requires state `Ready`, with no documented `WaitingTool -> Ready` or `WaitingTool -> Inferring` transition.
   - Steps 1–6 never explicitly state when the caller's `prompt` is appended to Zone 1, or whether it stays appended if Step 4 preempts the turn.
   - `AskOutcome` is referenced with variants `Preempted` and `Completed` only in prose; its full definition and what happens when `max_steps` is exhausted are never stated.

### Major 5 — Zone 1 eviction rule conflicts with KV-cache prefix stability and leaves `last_accessed_turn` ambiguous
1. **Severity:** Major
2. **Affected Scope:** Technical Plan §5 ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L270-L284)), §7 `vcm_pages` DDL ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L369))
3. **Discrepancy Description & Rationale:** §5 emphasizes keeping Zone 1 byte-stable across turns for KV-cache prefix hits, yet eviction removes Zone 1 pages ordered by `(priority ASC, last_accessed_turn ASC, seq ASC)`. Removing an arbitrary lower-priority or older page from Zone 1 shifts the prefix and invalidates the KV-cache for every subsequent page, and the spec never explains this trade-off or why priority eviction was chosen over oldest-first prefix dropping. In addition, `last_accessed_turn` is only described as being updated on `fault_in`, not on normal turns—leaving it unclear whether eviction behaves as LRU, FIFO, or priority-then-FIFO (since resident Zone 1 pages are all included in every prompt).

### Major 6 — Unexplained dual `token_budget` semantics and post-hoc budget enforcement
1. **Severity:** Major
2. **Affected Scope:** CUJ 2 ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L71-L76)), Technical Plan §3 ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L219)), §6 Step 4 ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L294)), §7 `state.db` DDL ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L346-L358))
3. **Discrepancy Description & Rationale:** `token_budget` exists both on each agent (`agents.token_budget_total` / `token_budget_used`) and on each capability (`capabilities.token_budget`), yet nothing explains whether `capabilities.token_budget` is decremented during turns or acts purely as a static ceiling checked during attenuation. Additionally, Step 4 checks budget *after* `InferenceProvider::complete` returns; the spec does not state whether `req.max_tokens` sent to an external provider (e.g., `OpenAiCompatProvider`) is capped by the agent's remaining budget to prevent large single-turn overruns.

### Major 7 — VCM `fault_in` lifecycle and lack of agent-initiated paging
1. **Severity:** Major
2. **Affected Scope:** CUJ 3 ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L87-L93)), Technical Plan §5 ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L279-L284)), §6 Step 5 ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L295))
3. **Discrepancy Description & Rationale:** `VcmFaultIn` places an evicted page into Zone 2 (`EphemeralRecall`), which is cleared at the end of every turn and on daemon restart. However, `vcm_fault_in` is absent from Step 5's list of agent tool calls, leaving unstated whether only an external operator can fault pages in. It is also unclear whether `VcmFaultIn` writes the ephemeral Zone 2 row to `state.db`, whether a subsequent `Ask` with `recall_query` appends to or overwrites a previously faulted Zone 2 page, and what happens if a single faulted-in page is larger than `effective_limit - tokens(Zone 0) - tokens(Zone 1)` when Zone 2 is already empty.

### Major 8 — Undefined `--provider auto` behavior and `CassetteProvider` inner provider
1. **Severity:** Major
2. **Affected Scope:** Technical Plan §8 ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L469-L470)), File 19 `ProviderConfig` ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L790)), File 20 `aetherd/src/main.rs` ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L801))
3. **Discrepancy Description & Rationale:** `aetherd` exposes `--provider <auto|deterministic|openai|cassette>`, `--cassette-dir`, and `--cassette-mode`, but never defines how `auto` chooses a provider (e.g., probing `AETHER_LLM_BASE_URL` and falling back to `deterministic`, or failing closed), what the default flag values are, whether `AETHER_LLM_API_KEY` is optional for local OpenAI-compatible servers, or which inner `InferenceProvider` `CassetteProvider` wraps in `Record` mode.

### Major 9 — Ambiguity around `Exec` `allowed_bins` matching and non-zero exit vs. `SandboxDenied`
1. **Severity:** Major
2. **Affected Scope:** CUJ 1 ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L62-L66)), Technical Plan §4 `bwrap` ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L248-L258)), NFR Security ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L512))
3. **Discrepancy Description & Rationale:** CUJ 1 grants `allowed_bins: ["/usr/bin/cat", "/bin/cat"]` and describes running `cat /tmp/.../secret.txt`, stating it "exits non-zero with no secret bytes in stdout, and records `ToolExec` / `SandboxDenied` events in `audit.db`." Two behaviors are ambiguous: (a) whether `allowed_bins` validates exact string equality against `Exec.bin` or resolves via `PATH`/symlinks (`/bin/cat -> /usr/bin/cat`), and (b) whether a sandboxed process exiting non-zero because a file is absent inside `bwrap` returns `Ok(ExecResult { exit_code != 0 })` with `ToolExec` or `Err(SandboxDenied)` with `SandboxDenied`. (Similarly, how `KernelError::CassetteMiss`, `SystemPromptTooLarge`, `SandboxError::TimedOut`, and `SizeLimitExceeded` map to `ErrorCode` is unspecified.)

### Major 10 — Unspecified `IpcBus` volatility, subscription mapping, and ring-buffer overflow
1. **Severity:** Major
2. **Affected Scope:** Technical Plan §3 ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L195-L196)), §7 `state.db` DDL ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L333-L381)), File 5 `IpcPoll` ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L640)), File 16 `ipc.rs` ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L763-L769))
3. **Discrepancy Description & Rationale:** `state.db` has no table for IPC messages, implying `IpcBus` is volatile and loses all messages on daemon restart, but this is never stated. It is also left implicit that `IpcSubscribe` authorizes `IpcPoll` (only `IpcPublish` appears in the Step 5 tool list, not `IpcPoll`), and there is no stated behavior or gap indicator when a consumer's `after_seq` lags past the 256-message per-topic ring buffer eviction window.

---

### Nit 1 — Undefined `Arch/Omarchy` context for `bwrap` flags
1. **Severity:** Nit
2. **Affected Scope:** Host Baseline ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L30)), File 10 `bwrap.rs` ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L688))
3. **Discrepancy Description & Rationale:** "Omarchy" is referenced as a distro/kernel label and `bwrap` args are called "exact verified Arch/Omarchy flags," without explaining to an unfamiliar reader what Omarchy is or whether any flag differs from standard Arch/Linux `bwrap` invocations (e.g., merged-`/usr` symlinks or user-namespace settings).

### Nit 2 — Acronyms and project terms used before expansion or never expanded
1. **Severity:** Nit
2. **Affected Scope:** Goals ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L41)), Overview/Non-Goals ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L48)), Footer ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L913))
3. **Discrepancy Description & Rationale:** `RRF` appears in Goals (line 41) before being expanded as "Reciprocal Rank Fusion" in §7 (line 444); `SemFS` is never explicitly spelled out as "Semantic Filesystem"; and `EGM` in `*Drafted with EGM*` (line 913) is undefined.

### Nit 3 — Unsummarized external references and unstated greenfield status
1. **Severity:** Nit
2. **Affected Scope:** Additional Resources ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L531-L534)), Target Files to Create/Modify ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L578))
3. **Discrepancy Description & Rationale:** Links to `../../README.md` and `../../concepts_brief.md` lack brief descriptions or whether this spec supersedes them. Explicitly stating that the repository starts with no existing Rust code (rather than letting readers infer it from 30 `(Create)` labels) would improve self-containment.

### Nit 4 — Inconsistent `[[tokens:60]]` wording vs. directive definition
1. **Severity:** Nit
2. **Affected Scope:** CUJ 2 ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L76)), Technical Plan §8 `DeterministicProvider` ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L467))
3. **Discrepancy Description & Rationale:** CUJ 2 describes `[[tokens:60]]` as "consuming `60` tokens," whereas §8 says `[[tokens:<u32>]]` sets only `completion_tokens` (so total `step_tokens` is `prompt_tokens + 60`). Whether multiple directives (`[[sleep_ms:...]]` + `[[tokens:...]]`) can coexist in one user message is also unspecified.

### Nit 5 — Implicit DB file locations, `audit.db` canonicalization/event taxonomy, and `semfs_docs.path` format
1. **Severity:** Nit
2. **Affected Scope:** Technical Plan §7 ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L298-L448))
3. **Discrepancy Description & Rationale:** The document implies without stating directly that `audit.db`, `state.db`, and `semfs.db` live directly under `<state_dir>/`. It also leaves implicit whether nested keys inside `audit_events.payload_json` are recursively sorted for `canonical_json`, whether `agent_id: None` hashes as JSON `null`, the complete enum of `event_type` strings, and whether `semfs_docs.path` stores canonicalized absolute paths for `namespace == "fs"`.

### Nit 6 — `bwrap` bind-mounts inside `--tmpfs /tmp` and `workdir` inclusion
1. **Severity:** Nit
2. **Affected Scope:** CUJ 1 ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L62-L66)), Technical Plan §4 `bwrap` ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L250-L257))
3. **Discrepancy Description & Rationale:** `bwrap` mounts `--tmpfs /tmp` before applying `--ro-bind`/`--bind`, yet CUJ 1 places the workspace at `/tmp/.../ws`. Clarifying that `bwrap` creates parent mountpoint directories on the tmpfs (and whether `workdir` must appear in `ro_binds ∪ rw_binds`) prevents reader confusion.

### Nit 7 — Unstated `ttl_secs` boundary rules, symlinked `root`, and nonexistent-path canonicalization
1. **Severity:** Nit
2. **Affected Scope:** Technical Plan §3 ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L206)), §4 `openat2` ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L239)), File 5 ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L621))
3. **Discrepancy Description & Rationale:** The spec does not clarify whether `ttl_secs = 0` is invalid or non-expiring (nor default/max TTL), how `openat2` behaves when `root` itself contains a symlink (only `rel_path` uses `RESOLVE_NO_SYMLINKS`), or how path canonicalization in §3 handles directories that do not yet exist when `FsWrite` or `rw_binds` capabilities are granted.

### Nit 8 — Unstated UDS framing-error response and `audit.db` channel-full behavior
1. **Severity:** Nit
2. **Affected Scope:** Technical Plan §2 ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L173-L177)), §7 Database 1 ([aether-os.md](file:///home/jitheswar/Projects/OS/docs/designs/aether-os.md#L310))
3. **Discrepancy Description & Rationale:** The spec does not state whether malformed, empty, or oversized frames elicit an `ErrorCode::InvalidRequest` envelope or immediately close the socket, nor whether `audit.db`'s bounded `mpsc::channel(1024)` applies async backpressure or drops normal events when full.
