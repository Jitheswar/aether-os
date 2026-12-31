# Zoom-Out Architecture Review — AetherOS v0.1

*   **Reviewer:** `goldfish-zoom-out` (`egm-zoom-out`)
*   **Target Document:** `docs/designs/aether-os.md` (Draft, 2026-12-31)
*   **Reference Context:** `concepts_brief.md`, `README.md`, workspace filesystem inspection (greenfield repo; no existing Rust sources)
*   **Standard Applied:** Zoom Out Standard (`zoom-out-standard.md`)
*   **Verdict:** **Changes Requested** (2 Blockers, 6 Majors, 2 Nits)

---

## Executive Summary

| Severity | Count | Key Themes |
| :--- | :---: | :--- |
| **Blocker** | 2 | Unexercised YAGNI scope (`Net`, `SemFsWrite`, entire `IpcBus` subsystem); inverted layer boundaries (`aether-kernel` invariants leaked into `aetherd/src/daemon.rs` while disk-I/O `CassetteProvider` leaks into pure `aether-kernel`) |
| **Major** | 6 | Premature MPSC actor thread for `audit.db`; transient Zone 2 & redundant `vcm_snapshots` SQLite persistence; speculative lexical-hashed "vector" engine + broken `SemFsQuery` cap boundary; internal spec drift & unused scheduler states; recursive `cargo build` test anti-pattern; severe altitude drop (weeds) & duplication |
| **Nit** | 2 | Hardcoded Arch/Omarchy `bwrap` base mounts; hand-rolled `unsafe` recursive `mkdirat` + `openat2` path walk |

### Prerequisite & Alignment Checks

*   **Context Sufficiency (§0)**: **Pass.** The objective, root problems, host baseline, non-goals, and five CUJs are clearly stated and align with `README.md` and `concepts_brief.md`.
*   **Macro Architecture Strengths**: Collapsing the workspace to 5 acyclic crates, rejecting FUSE/HTTP/TUI/bare-metal, using `SO_PEERCRED` over UDS, and using kernel-held `CapId` handles over bearer tokens are strong Zoom-Out decisions that should be preserved.
*   **Codebase Reuse Check (§4)**: Confirmed workspace contains only documentation (`README.md`, `concepts_brief.md`, `docs/designs/`); reuse checks therefore target standard Rust/Linux/SQLite platform primitives (`FTS5`, `CARGO_BIN_EXE_*`, `Arc<Mutex<Connection>>`, `rustix`/`cap-std`).

---

## Findings

### Blockers

#### [Blocker-1] Dead / Speculative YAGNI Surface: `CapabilityScope::Net`, `CapabilityScope::SemFsWrite`, and the Entire Orphaned `IpcBus` Subsystem

*   **Standard Violated:** §1 Root Problem Focus, §2 YAGNI & Minimalist Data Flow
*   **Affected Scope:**
    *   CUJ 2 (lines 71, 79)
    *   Architecture §3 Capability Grammar, Attenuation, Goldfish Attenuation (lines 195–199, 204, 213–217, 224–225)
    *   Future Improvements (line 541)
    *   Detailed Implementation Plan §4, §5, §13, §16, §26, §29 (lines 605–607, 635, 639–640, 643, 707, 763–771, 858, 862, 885)
*   **Concrete Discrepancy & Simplicity Rationale:**
    1.  **`CapabilityScope::Net` is explicitly dead code**: Line 204 admits v0.1 runs all subprocesses under `bwrap --unshare-all` and exposes zero network syscalls, keeping `Net` solely to avoid future "schema churn" (line 541 defers egress to Future Improvements). Because `scope_json` is a JSON-tagged enum in `state.db`, adding `Net` in v0.2 is strictly additive with zero migration cost. Accepting and persisting an unenforced `Net` capability in `CapGrant` is also a misleading security surface.
    2.  **`CapabilityScope::SemFsWrite` has zero enforcement sites**: `SyscallRequest::SemFsIndex { root_path }` (line 635) takes neither `agent_id` nor `cap_id`, and `Ask` exposes no `semfs_write` tool (line 862). `SemFsWrite` is defined, attenuated, and stripped on Goldfish spawn, yet never checked by any syscall.
    3.  **The entire `IpcBus` subsystem is orphaned from all goals and CUJs**: `aether-kernel/src/ipc.rs` (lines 763–771), `IpcPublish` / `IpcSubscribe` scopes, `IpcPublish` / `IpcPoll` syscalls, `IpcMessage` proto records, `ipc {publish,poll}` CLI commands, and the `Ask` `ipc_publish` tool are absent from `The Problem` (lines 15–24), `Goals` (lines 36–43), all 5 CUJs (lines 60–118), and all 5 E2E tests (lines 866–875, 902–907). Its only appearance in CUJ 2 (line 71) is as a dummy capability on the Elephant so Goldfish can strip it.
*   **Recommendation:** Remove `CapabilityScope::Net`, `CapabilityScope::SemFsWrite`, `crates/aether-kernel/src/ipc.rs`, `IpcPublish`/`IpcSubscribe` scopes, `IpcPublish`/`IpcPoll` syscalls, `IpcMessage`, and `aether ipc` CLI commands from v0.1. Introduce them when an actual CUJ exercises brokered egress or multi-agent messaging.

---

#### [Blocker-2] Inverted Layer Placement Between `aether-kernel` and `aetherd` (God-Module `daemon.rs` + Disk-I/O `CassetteProvider` in Pure Kernel)

*   **Standard Violated:** §3 Right Placement (Architectural Fit), §2 YAGNI & No Architectural Dead-Ends
*   **Affected Scope:**
    *   Architecture §1 (lines 135–163), §8 (line 469)
    *   Detailed Implementation Plan §11–15, §17, §26 (lines 692–701, 773–781, 854–865)
*   **Concrete Discrepancy & Simplicity Rationale:**
    Two architectural boundaries are inverted across the `aether-kernel` / `aetherd` split:
    1.  **Kernel invariants leak into the UDS transport daemon (`daemon.rs`)**: `Overview` (line 11), `Goals` (line 39), and `concepts_brief.md` state that Elephant vs. Goldfish isolation, cascading revocation, and turn budgeting are kernel-enforced primitives in `aether-kernel`. Yet `aether-kernel` exports no unified `Kernel` coordinator—only raw mutable `CapabilityTable`, `VcmManager`, and `Scheduler` structs—pushing cross-subsystem enforcement (`Goldfish` spawn empty Zone 1 + attenuation, cascading kill across scheduler + cap table, multi-step `Ask` orchestration) into `aetherd/src/daemon.rs` (lines 858–864). This makes `daemon.rs` a monolithic god-module mixing UDS framing, `SO_PEERCRED`, SQLite persistence, and OS policy; prevents unit-testing coupled kernel invariants inside `aether-kernel`; and creates lock-ordering / torn-state hazards when `DaemonState` holds multiple mutable kernel tables across `.await` points.
    2.  **Disk-I/O `CassetteProvider` leaks into pure `aether-kernel`**: `aether-kernel` explicitly abstracts disk persistence behind `ContextSwapStore` (line 727) and places HTTP I/O (`OpenAiCompatProvider`) in `aetherd/src/openai.rs` (line 846) so `aether-kernel` stays pure and I/O-free. Yet `CassetteProvider` (lines 469, 780) lives inside `crates/aether-kernel/src/infer.rs`, performs direct host filesystem reads and atomic temp-file renames, and forces `sha2`, `hex`, and `tempfile` into `crates/aether-kernel/Cargo.toml` (line 695)—dependencies nothing else in `aether-kernel` uses. Additionally, `CassetteProvider` is never exercised by any CUJ or E2E test (all 5 CUJs run on `DeterministicProvider`), making it a strong YAGNI candidate for v0.1.
*   **Recommendation:**
    1.  Add a cohesive synchronous `Kernel` struct in `aether-kernel` owning `CapabilityTable`, `VcmManager`, and `Scheduler` with atomic state-transition methods (`spawn_agent`, `kill_agent`, `begin_turn_step`, `commit_turn_step`). Keep `aetherd/src/daemon.rs` as a thin I/O adapter (UDS + SQLite + sandbox + HTTP) that never holds kernel locks across `.await`.
    2.  Defer `CassetteProvider` (and `--cassette-dir`/`--cassette-mode` CLI flags) to post-v0.1—or if required now, move it to `crates/aetherd/src/cassette.rs` alongside `openai.rs`, removing `sha2`, `hex`, and `tempfile` from `aether-kernel`.

---

### Majors

#### [Major-1] Premature Optimization & Read-After-Write Race: Dedicated MPSC Writer Thread for `audit.db`

*   **Standard Violated:** §2 Premature Optimization & Minimalist Data Flow, §4 Pattern Consistency
*   **Affected Scope:** Goals (line 41), Architecture §7 Database 1 (lines 308–331), Detailed Plan §22 (lines 812–821)
*   **Concrete Discrepancy & Simplicity Rationale:**
    `StateStore` (line 826) and `SemFsStore` (line 838) both use a simple `Arc<Mutex<rusqlite::Connection>>` on SQLite WAL. In contrast, `AuditLogger` introduces a dedicated OS thread (`std::thread::JoinHandle`), a 1024-slot `tokio::sync::mpsc` channel, per-message `oneshot::Sender` ack channels, split `log_async` / `log_critical` paths, and separate read connections (`read_path`) for `tail()` and `verify_chain()`. On a single-user local workstation capped at 4 concurrent turns, SQLite WAL commits take tens of microseconds, and nearly every meaningful audit event (`CapGranted`, `CapAttenuated`, `CapRevoked`, `AgentRevoked`, `SandboxDenied`, `AuthRejected`, `BudgetPreempted`, `ToolExec`) already uses `log_critical` and blocks on the commit anyway. Worse, reading directly via `read_path` while `log_async` events sit queued in the MPSC channel introduces a read-after-write race where `AuditTail` / `AuditVerify` can miss recent entries.
*   **Recommendation:** Replace the background MPSC actor thread with a single `Arc<Mutex<AuditWriter>>` owning the WAL `rusqlite::Connection` plus cached `(last_seq, last_hash)`, matching `StateStore` and `SemFsStore`. This preserves strict hash-chain serialization, eliminates thread shutdown/draining complexity, and guarantees read-after-write consistency.

---

#### [Major-2] Pointless Disk Persistence of Transient Zone 2 (`EphemeralRecall`) & Redundant `vcm_snapshots` Table in `state.db`

*   **Standard Violated:** §2 Simplicity & Minimalist Data Flow
*   **Affected Scope:** Architecture §5 (lines 279–285), §7 Database 2 (lines 360–390), Detailed Plan §14 & §23 (lines 727–742, 822–831)
*   **Concrete Discrepancy & Simplicity Rationale:**
    1.  **Persisting ephemeral data to SQLite**: Zone 2 (`EphemeralRecall`) is strictly turn-scoped—cleared at the end of every turn (line 279) and unconditionally deleted on daemon startup (line 388: `DELETE FROM vcm_pages WHERE zone = 'EphemeralRecall'`). Writing Zone 2 pages to `state.db` via `ContextSwapStore::save_page` only to delete them milliseconds later (and again on crash recovery) adds pointless write amplification and unnecessary `clear_ephemeral` plumbing on `ContextSwapStore`. If Zone 2 lives purely in memory inside `VcmManager`, it vanishes automatically on crash with zero SQLite churn.
    2.  **Redundant aggregate table `vcm_snapshots`**: Lines 376–382 store `resident_tokens` and `evicted_count` in a separate `vcm_snapshots` table, yet both are strictly derived aggregates of `vcm_pages` (`SUM(token_count) WHERE evicted = 0`, `COUNT(*) WHERE evicted = 1`). Persisting derived counters separately risks crash drift and requires extra trait/store methods (`save_snapshot`, `load_all_vcm_snapshots`).
*   **Recommendation:** Keep Zone 2 in memory only (remove `'EphemeralRecall'` from `vcm_pages.zone`, drop `clear_ephemeral` from `ContextSwapStore`, and remove the startup `DELETE`), and move `current_turn` onto the `agents` table so `vcm_snapshots` can be deleted completely.

---

#### [Major-3] Speculative Hashed-Ngram "Vector" Sidecar & Inconsistent `SemFsQuery` Capability Boundary

*   **Standard Violated:** §2 YAGNI & No Architectural Dead-Ends, §4 Leverage Existing & Pattern Consistency
*   **Affected Scope:** Goals (line 41), Architecture §7 Database 3 (lines 391–449), Future Improvements (line 538), Detailed Plan §5 & §24 (lines 635–636, 832–845)
*   **Concrete Discrepancy & Simplicity Rationale:**
    1.  **Lexical n-gram hashing masquerading as vectors**: `semfs_vectors` builds a custom SHA-256 word-unigram + char-3-gram `[f32; 256]` feature hasher, stores 1 KiB float blobs per chunk, performs a full-table linear scan on every query, and fuses results via RRF (`k = 60`)—solely as a schema placeholder for a future neural embedder (line 538). Hashed word/character n-grams provide zero semantic recall beyond lexical/substring matching, which bundled SQLite **FTS5** already provides natively via indexed `unicode61` and `trigram` tokenizers without linear table scans or custom binary vector blobs.
    2.  **Inconsistent & leaky capability gate**: Unlike `FsRead`, `FsWrite`, and `Exec`, `SyscallRequest::SemFsQuery { agent_id, query, top_k }` (line 636) omits `cap_id`, and line 446 specifies *"keep hit only if the caller holds an active `FsRead { root }` ... AND (if the caller has `SemFsQuery { path_prefix }`) ..."*—meaning an agent with `FsRead` and **no** `SemFsQuery` capability is still allowed to query.
    3.  **Pre-filter truncation dead-end**: Lines 441–448 take global top-50 FTS5 hits and global top-50 vector hits *before* intersecting with the caller's `FsRead` roots. In any repo where 50+ unauthorized chunks score higher than authorized workspace chunks, the agent receives zero results despite matching files inside its allowed root.
*   **Recommendation:**
    1.  Simplify v0.1 `semfs.db` to indexed SQLite FTS5 (`unicode61`, plus optional FTS5 `trigram` if substring matching is needed) and add `semfs_vectors` + RRF only when a real embedding model is integrated. If hybrid RRF is retained as a v0.1 demonstrator, push path-prefix filtering into SQL *before* applying candidate `LIMIT`s so unauthorized files cannot crowd out authorized hits.
    2.  Resolve the capability ambiguity: either remove the redundant `SemFsQuery` capability variant and gate semantic search strictly on active `FsRead` roots (simplest), or require an explicit `cap_id` on `SyscallRequest::SemFsQuery` and fail closed when absent.

---

#### [Major-4] Internal Spec Contradictions & Unused Scheduler / State-Machine Surface

*   **Standard Violated:** §2 YAGNI & Simplicity
*   **Affected Scope:** Architecture §3 (lines 223–228), §5 (line 282), §6 (line 289), Detailed Plan §4, §5, §13–15 (lines 602, 621, 707, 727–732, 745–762)
*   **Concrete Discrepancy & Simplicity Rationale:**
    Over-specifying both high-level architecture and low-level APIs introduced unmotivated complexity and direct contradictions inside the document:
    1.  **Priority queue vs. FIFO `Semaphore`**: Architecture §6 (line 289) mandates a *"priority-aware admission queue (`max_concurrent_turns`, default `4`, ordered by `(priority DESC, enqueue_seq ASC)`)"*, whereas Detailed Plan §15 (line 760) implements `TurnGate` as `Arc<tokio::sync::Semaphore>`, which is strictly FIFO and ignores `priority`. Furthermore, agent `priority` is never exercised in any CUJ or E2E test.
    2.  **Dead `AgentState` variants**: Line 602 defines 9 states (`Created, Ready, Inferring, WaitingTool, Paused, Preempted, Interrupted, Completed, Terminated`), yet `Created` and `Completed` have zero transitions anywhere in the spec (spawned agents start `Ready`, `Ask` ends in `Ready`, `KillAgent` sets `Terminated`), and `PauseAgent` has no CUJ coverage.
    3.  **API contract drift**: Architecture §3 (line 226) and `cap.rs` (line 707) specify `attenuate_goldfish_readonly(..., path_bounds, ...)`, while `SyscallRequest::SpawnAgent` (line 621) takes `initial_scopes` with no `path_bounds` field. Similarly, Architecture §5 (line 282) calls `ContextSwapStore::save_evicted(&VcmPage)`, while Detailed Plan §14 (lines 728–729) splits it into `save_page` + `mark_evicted`.
*   **Recommendation:** Drop speculative `priority` scheduling and standardize on a simple FIFO `Semaphore` (`TurnGate`), trim unreachable `AgentState` variants (`Created`, `Completed`), and reconcile the `SpawnAgent` / `attenuate_goldfish_readonly` and `ContextSwapStore` contracts into a single source of truth.

---

#### [Major-5] Anti-Pattern / Fragile Workaround: Recursive `cargo build` Inside `aetherd/tests/e2e_os.rs`

*   **Standard Violated:** §3 Workarounds vs. Structural Fixes & Right Placement, §4 Platform Standards & Identify Anti-Patterns
*   **Affected Scope:** Detailed Plan §27 (line 869)
*   **Concrete Discrepancy & Simplicity Rationale:**
    `crates/aetherd/tests/e2e_os.rs` plans to run `Command::new(env!("CARGO")).args(["build", "--quiet", "-p", "aether-cli", "--bin", "aether"])` inside a `OnceLock` and locate the binary via `std::env::current_exe()` parent directory heuristics. Invoking `cargo` recursively inside `cargo test` contends on Cargo's target directory lock, breaks under custom `--target-dir`, `--release`, `--offline`, or `cargo-nextest`, and couples `aetherd`'s tests to building a sibling crate.
*   **Recommendation:** Move CUJ 5's CLI E2E test to `crates/aether-cli/tests/e2e_cli.rs` with `aetherd` in `aether-cli`'s `[dev-dependencies]` (preserving the strictly acyclic workspace DAG, since `aetherd` does not depend on `aether-cli`), and use Cargo's built-in `env!("CARGO_BIN_EXE_aether")`.

---

#### [Major-6] Severe Altitude Drop (Weeds) & Cross-Section Duplication

*   **Standard Violated:** §3 Anti-Weeds (Premature Detail)
*   **Affected Scope:** Architecture §4, §7, §8 (lines 237–244, 326–329, 435, 452–462) and Detailed Implementation Plan (lines 545–896)
*   **Concrete Discrepancy & Simplicity Rationale:**
    Over 350 lines (~40% of the document) drop into code-level weeds: private struct fields (`file: std::fs::File`, `shutdown_tx: oneshot::Sender<()>`, `conn: Arc<Mutex<Connection>>`), raw C ABI struct layouts and hex bitmask arithmetic (`0x08 | 0x04 | 0x02 = 0x0E`), byte-slice indices (`h[0..4]`, `h[4] & 1`), `Pin<Box<dyn Future + 'a>>` lifetime syntax, per-crate `Cargo.toml` feature lists for all 30 files, and exact `x.y.z` patch-version pins paired with a blanket ban (*"No dependencies outside this table may be added"*, line 569). Restating identical constants, schemas, and rules across both `Technical Plan` and `Detailed Implementation Plan` inflated the spec to 913 lines and directly caused the contract drift flagged in Major-4.
*   **Recommendation:** Trim the design doc to architecture, crate boundaries, public wire/trait contracts, data flows, SQL schemas, and invariants—with each contract stated once. Specify dependency policy by crate family and major/minor bounds rather than hard-pinning patch versions in prose (leave exact patch resolution to `Cargo.lock`), and condense the 30-file breakdown into concise crate-level module responsibilities.

---

### Nits

#### [Nit-1] Hardcoded Arch/Omarchy `bwrap` Base Mount List

*   **Standard Violated:** §2 No Architectural Dead-Ends
*   **Affected Scope:** Architecture §4 (lines 249–250), Detailed Plan §10 (line 687)
*   **Concrete Discrepancy & Simplicity Rationale:**
    Hardcoding `--ro-bind /usr /usr --ro-bind /bin /bin --ro-bind /lib /lib --ro-bind /lib64 /lib64` assumes the verified host's filesystem layout and fails immediately on Linux distributions where `/lib64` is absent.
*   **Recommendation:** Check `Path::exists()` for optional system directories (`/bin`, `/lib`, `/lib64`) before appending their `--ro-bind` flags (~3 lines, zero extra complexity, preserves identical behavior on Arch/Omarchy).

---

#### [Nit-2] Hand-Rolled `unsafe` Multi-Segment `openat2` + `mkdirat` Walk in `openat2.rs`

*   **Standard Violated:** §4 Leverage Existing (Platform Standards)
*   **Affected Scope:** Architecture §4 (lines 237–242), Detailed Plan §9 (lines 673–678)
*   **Concrete Discrepancy & Simplicity Rationale:**
    Hand-writing raw `libc::syscall(SYS_openat2, ...)` with a custom `#[repr(C)] struct OpenHow` plus a manual loop of `openat2` + `mkdirat` for nested directory creation carries subtle `EEXIST` race and file-descriptor ownership edge cases.
*   **Recommendation:** Ensure every intermediate directory descriptor in the walk is immediately wrapped in `std::os::fd::OwnedFd` and handles `EEXIST` retry via `openat2`, or consider `rustix::fs::openat2` (which provides typed Linux `openat2` / `ResolveFlags` without hand-written `#[repr(C)]` FFI boilerplate) if the `unsafe` surface grows.
