# AetherOS v0.1

*   **Author:** Jitheswar
*   **Status:** Implemented (v0.1 — see [05_resolution.md](./reviews/05_resolution.md) & [06_drift_report.md](./reviews/06_drift_report.md))
*   **Date:** 2026-12-31

--------------------------------------------------------------------------------

## Overview

AetherOS v0.1 is a greenfield user-space AI-first operating system layer written in Rust for Linux x86_64. A single local daemon (`aetherd`) mediates all agent lifecycle operations, capability checks, confined filesystem and subprocess tool execution, Virtual Context Memory (VCM) paging, cooperative token-budgeted scheduling, capability-gated Semantic Filesystem (SemFS) indexing/querying, kernel lifecycle events, and tamper-evident auditing over a Unix Domain Socket (UDS). Operators and scripts control the daemon through a thin CLI (`aether`).

AetherOS embeds **Elephant vs. Goldfish isolation** (the Elephant-Goldfish Model, EGM) as a kernel-enforced OS primitive inside `aether-kernel`: long-lived `Elephant` agents retain persistent history and granted capabilities across turns and restarts, while `Goldfish` children are created with an empty history zone and monotonically attenuated read-only capabilities tied to their parent's cascading revocation tree.

## The Problem

Current AI agent frameworks run as ordinary user-space scripts that inherit the host user's ambient privileges. This creates four structural engineering problems:

1.  **Unconfined tool execution**: A prompt-injected agent can read sensitive host files outside its workspace, follow symlinks across directory boundaries (TOCTOU races), hang host threads on named pipes (FIFOs), or open unexpected network connections.
2.  **Uncontrolled context and compute growth**: Naive prompt concatenation hits context limits unpredictably, mutating earlier prompt prefixes destroys LLM KV-cache reuse, and runaway loops consume unbounded tokens without cooperative preemption or child budget escrow.
3.  **Unenforced sub-agent isolation and revocation**: Delegating a review or verification task to a fresh-context sub-agent relies on prompt convention rather than kernel enforcement. There is no mechanical guarantee of an empty history, read-only permissions, or cascading revocation when a parent fails or is terminated.
4.  **Non-deterministic verification**: Tying control-plane behavior to live external LLM APIs makes automated offline testing of security boundaries, memory paging, and crash recovery flaky or impossible.

AetherOS solves these problems by inserting a small, verifiable Rust kernel daemon (`aetherd`) between LLM inference and Linux host resources, using Linux `openat2`, `bubblewrap` (`bwrap`), `SO_PEERCRED`, Tokio `CancellationToken`s, and three decoupled SQLite WAL databases.

### Host Baseline

This repository starts greenfield (no existing Rust source files). All implementation and verification targets the verified local Linux host:

*   **OS / Kernel**: Linux x86_64 (`7.3.11-2-omarchy`, Omarchy — an Arch Linux desktop distribution with merged `/usr` directories and unprivileged user namespaces enabled)
*   **Hardware**: 16 vCPU, 15 GiB RAM, NVIDIA RTX 3050 6 GiB Laptop GPU
*   **Toolchain**: Rust `1.100.1`, Cargo `1.100.1` (`edition = "2021"`, `resolver = "2"`)
*   **Confinement runtime**: Unprivileged `bwrap` verified working with:
    `bwrap --ro-bind /usr /usr --ro-bind /bin /bin --ro-bind /lib /lib --ro-bind /lib64 /lib64 --proc /proc --dev /dev --size 67108864 --tmpfs /tmp --unshare-all --cap-drop ALL --die-with-parent --new-session`

## Goals

*   **Fail-closed confinement**: Confine every file read/write through Linux `openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, `O_NONBLOCK` before `fstat`) and every subprocess through `bwrap --unshare-all --cap-drop ALL`, denying any bind or path overlapping daemon state/socket directories, with zero silent downgrade.
*   **Kernel-enforced Elephant vs. Goldfish isolation**: Enforce empty Zone 1 history, read-only `Goldfish` capabilities on spawn and post-spawn (`CapGrant`/`CapAttenuate`), child token-budget escrow, and immediate cascading parent-to-child revocation inside `aether-kernel`.
*   **KV-cache-friendly VCM paging**: Maintain a 3-zone prompt layout (`[PinnedSystem | AppendOnlyHistory | EphemeralRecall]`) with 12% safety headroom, deterministic token estimation `(chars + 3) / 4`, atomic tool-group eviction to `state.db`, in-memory Zone 2 fault-in, and byte-stable Zone 0/1 restoration across daemon restarts.
*   **Decoupled crash-safe persistence**: Separate `audit.db` (MPSC single-writer SHA-256 hash chain, `synchronous = FULL`), `state.db` (agents, capabilities, Zone 0/1 VCM pages, startup crash reconciliation, `synchronous = FULL`), and `semfs.db` (FTS5 + 256-dim hashed-ngram Reciprocal Rank Fusion (RRF) sidecar with pre-ranking `FsRead` ∩ `SemFsQuery` capability filtering).
*   **Offline-verifiable inference**: Provide a narrow `InferenceProvider` trait with `DeterministicProvider`, pure `CassetteProvider` (backed by a `CassetteStore` trait), and `OpenAiCompatProvider` so all OS invariants pass offline via `cargo test --workspace`.
*   **Composable UDS-only CLI**: Provide `aether` over a `0600` UDS socket verified via `SO_PEERCRED` UID matching, supporting both human-readable tables and `--json`.

## Non-Goals

*   **Bare-metal OS kernel**: No ring-0 kernel, bootloader, custom page tables, or device drivers.
*   **FUSE virtual filesystem mount**: `semfs` is a daemon-side SQLite index queried via UDS syscalls, not a FUSE mount.
*   **HTTP / REST / gRPC control plane**: `aetherd` does not bind any TCP or HTTP listener for control traffic.
*   **Interactive TUI or custom REPL shell**: Operator interaction is strictly CLI subcommands (`aether`) with human tables and `--json`.
*   **Embedded GPU model runtime**: No integrated CUDA/GGUF/llama.cpp inference engine; real LLM inference delegates to an OpenAI-compatible HTTP endpoint via `OpenAiCompatProvider`.
*   **Network egress syscalls & agent-triggered SemFS indexing (`Net`, `SemFsWrite`)**: Deferred to v0.2; all v0.1 subprocesses run with `--unshare-all` and `SemFsIndex` is operator-only.
*   **Multi-user or multi-node clustering**: v0.1 targets a single Linux user on a single workstation (`SO_PEERCRED` UID equality).

## Open Questions

None for v0.1. All design, security, protocol, schema, CLI, and testing decisions are frozen below (review resolutions recorded in [reviews/05_resolution.md](./reviews/05_resolution.md)).

## Critical User Journeys (CUJs)

### CUJ 1: Kernel-Enforced Isolation (`bwrap` + `openat2`)

*   **Given**: `aetherd` is running with a temporary workspace directory `<tmp>/ws`, a host secret file `<tmp>/secret.txt` outside `ws`, and a symlink `<tmp>/ws/escape_link -> <tmp>/secret.txt`. An `Elephant` agent holds `FsRead { root: ws }` and `Exec { allowed_bins: ["/usr/bin/cat", "/bin/cat"], workdir: ws, ro_binds: [ws], rw_binds: [] }`.
*   **When**: The agent attempts (a) `FsRead` on `../secret.txt`, (b) `FsRead` on `escape_link`, (c) `Exec` running `/usr/bin/cat <tmp>/secret.txt` (and `/etc/shadow`), and (d) `CapGrant` attempting to bind `state_dir` or an ancestor of `state_dir`.
*   **Then**:
    *   (a) and (b) are denied by `openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`) with `ErrorCode::SandboxDenied`, returning zero bytes of `secret.txt` and logging `SandboxDenied` in `audit.db`.
    *   (c) runs inside `bwrap --unshare-all --cap-drop ALL` without binding `<tmp>/secret.txt` or `/etc/shadow`, returns `Ok(ExecResult { exit_code != 0 })` with zero secret bytes in stdout, and records `ToolExec` in `audit.db`.
    *   (d) is rejected with `ErrorCode::SandboxDenied` by the kernel forbidden-path denylist.
    *   Reading `<tmp>/ws/hello.txt` through the same `FsRead` capability succeeds.

### CUJ 2: Elephant Spawns Fresh-Context Read-Only Goldfish Child, Cascading Revocation, and Budget Preemption

*   **Given**: An `Elephant` agent holds `FsRead { root: ws }`, `FsWrite { root: ws }`, `Exec { ... }`, `SemFsQuery { path_prefix: ws }`, `Infer { max_tokens_per_turn: 512 }`, a `token_budget` of `200`, and 2 prior turns in its VCM `AppendOnlyHistory`.
*   **When**:
    1.  The `Elephant` spawns a `Goldfish` child with `parent_id = Some(elephant.id)` and `token_budget = 80`.
    2.  The `Goldfish` inspects its VCM, attempts cross-agent replay of the parent's `FsWrite` `CapId`, and an operator attempts `CapGrant` of `FsWrite` to the `Goldfish`.
    3.  The `Elephant`'s `FsRead` capability is revoked via `CapRevoke`.
    4.  A separate agent with `token_budget = 50` runs an `Ask` turn whose `DeterministicProvider` response consumes `60` completion tokens (`[[tokens:60]]`).
*   **Then**:
    1.  The `Goldfish` starts with `0` pages in Zone 1 (`AppendOnlyHistory`), escrows `80` tokens from the parent's remaining budget, and receives only attenuated read-only capabilities (`FsRead`, `SemFsQuery`, `Infer`) with `child.expires_at_ms <= parent.expires_at_ms` and zero `FsWrite`/`Exec` capabilities.
    2.  Cross-agent replay of the parent's `CapId` fails with `ErrorCode::CapabilityDenied`; post-spawn `CapGrant` of `FsWrite` to the `Goldfish` fails with `ErrorCode::AttenuationViolation`.
    3.  Revoking the parent's `FsRead` capability immediately marks the `Goldfish`'s derived `FsRead` capability revoked; subsequent `FsRead` calls by the `Goldfish` fail with `ErrorCode::CapabilityRevoked`.
    4.  The over-budget turn transitions the agent to `AgentState::Preempted`, flushes a `BudgetPreempted` audit entry, and returns `AskOutcome::Preempted` without committing partial output to Zone 1.

### CUJ 3: KV-Cache-Friendly VCM Paging Across Eviction and Daemon Restart With Crash Recovery

*   **Given**: An `Elephant` agent is created with `max_context_tokens = 256` (effective limit = `225` tokens after 12% safety headroom) and a pinned system prompt in Zone 0.
*   **When**:
    1.  Multiple turns append pages to Zone 1 (`AppendOnlyHistory`) until total tokens exceed `225`, evicting lower-priority/oldest Zone 1 pages in `state.db` (`vcm_pages.evicted = 1`) and indexing them in `semfs.db` (`vcm:<agent_id>/<page_id>`).
    2.  `VcmFaultIn` brings an evicted page back into Zone 2 (`EphemeralRecall`).
    3.  Another agent is left in `AgentState::Inferring` in `state.db` (simulating an unclean crash), and `aetherd` is stopped and restarted against the same `state_dir`.
*   **Then**:
    1.  Zone 0 (`PinnedSystem`) is never evicted; evicted Zone 1 pages remain persisted in `state.db` and searchable under `vcm:<agent_id>/`.
    2.  `VcmFaultIn` inserts a fresh in-memory Zone 2 copy after Zone 1 without modifying Zone 0/1 prefix order or overwriting the evicted Zone 1 row in `state.db`.
    3.  On daemon restart, the `Elephant`'s Zone 0 + resident Zone 1 pages reload in exact `(zone, seq)` order (with `role`, `tool_calls`, `tool_call_id` intact), Zone 2 is empty, and the crashed agent is reconciled from `Inferring` to `AgentState::Interrupted` with a `CrashRecovered` audit entry.

### CUJ 4: Capability-Gated SemFS Indexing/Querying, End-to-End `Ask` Loop, and Audit Chain Tamper Detection

*   **Given**: A directory tree contains `public/doc.txt`, `private/secret.txt`, `.git/config`, and `target/build.log`. An agent holds `FsRead { root: public }`, `SemFsQuery { path_prefix: ws }`, and `Infer { max_tokens_per_turn: 512 }`.
*   **When**:
    1.  `SemFsIndex` indexes the directory tree twice (the second time after editing only `public/doc.txt`).
    2.  The agent executes `SemFsQuery` for terms appearing in both `public/doc.txt` and `private/secret.txt` (including when >50 chunks exist in `private/`), and runs an `Ask` loop with `DeterministicProvider` issuing `[[tool:fs_read:{"rel_path":"doc.txt"}]]` and producing a final answer.
    3.  `AuditVerify` runs, then a test modifies one `payload_json` cell directly in `audit.db` and calls `AuditVerify` again.
*   **Then**:
    1.  `.git` and `target` are skipped; the second index skips unchanged files via SHA-256 delta detection and re-indexes only `public/doc.txt`.
    2.  `SemFsQuery` filters authorized paths *before* top-50 FTS5/vector ranking, returning hits from `public/doc.txt` only with zero leakage from `private/secret.txt`. The `Ask` loop resolves the agent's `FsRead` capability internally (no `CapId` in prompt), appends both the assistant tool-call page and tool-result page with matching `tool_call_id` to Zone 1, and returns the final answer.
    3.  `AuditVerify` returns `valid = true` before tampering and `valid = false` with the exact `first_corrupt_seq` after tampering.

### CUJ 5: Composable `aether` CLI (`--json` + Human Tables) Over UDS With `SIGTERM` Shutdown

*   **Given**: The compiled `aetherd` binary is running and listening on `<state_dir>/aetherd.sock` (`0600` permissions) holding `<state_dir>/aetherd.lock`.
*   **When**:
    1.  The `aether` CLI binary executes `aether ping`, `aether agent list`, and `aether agent list --json` against the socket.
    2.  A second `aetherd` instance attempts to start on the same `state_dir`.
    3.  `SIGTERM` is sent to the running `aetherd` PID.
*   **Then**:
    1.  Human commands print aligned ASCII tables; `--json` commands print valid JSON to stdout with exit code `0`.
    2.  The second `aetherd` instance fails immediately on `flock(LOCK_EX | LOCK_NB)` without touching the active socket.
    3.  On `SIGTERM`, `aetherd` cancels active turns, flushes the `audit.db` MPSC writer, removes `aetherd.sock`, closes (without unlinking) `aetherd.lock`, and exits `0`.

--------------------------------------------------------------------------------

## Technical Plan (Architecture)

### 1. Five-Crate Acyclic Architecture

```text
                       +---------------------+
                       |     aether-cli      |
                       | (thin CLI: table /  |
                       |  --json over UDS)   |
                       +----------+----------+
                                  |
                         UDS 0600 + SO_PEERCRED
                       4B BE len + UTF-8 JSON (<=1MiB)
                                  |
                                  v
+-----------------------------------------------------------------------+
|                               aetherd                                 |
|  lock.rs (flock) | daemon.rs (thin UDS + spawn_blocking adapter)      |
|  openai.rs (reqwest) | FileCassetteStore                              |
|                                                                       |
|  +------------------+   +------------------+   +-------------------+  |
|  |   aether-kernel  |   |  aether-sandbox  |   |   3 SQLite WAL    |  |
|  | Kernel facade:   |   |  openat2 (root + |   |   Databases:      |  |
|  |  cap / vcm /     |   |  leaf no-symlink |   | - audit.db (MPSC, |  |
|  |  sched / ipc /   |   |  + O_NONBLOCK) + |   |   sync=FULL)      |  |
|  |  infer (pure)    |   |  bwrap (unshare) |   | - state.db (FULL) |  |
|  +--------+---------+   +------------------+   | - semfs.db (FTS5  |  |
|           |                                    |   + 256d vectors) |  |
+-----------|------------------------------------+-------------------+--+
            |
            v
   +-----------------+
   |  aether-proto   |   (Leaf crate: IDs, CapabilityScope, Syscall RPC,
   |  (no workspace  |    ErrorCode, 4-byte length-prefixed JSON codec)
   |   dependencies) |
   +-----------------+
```

Workspace dependency DAG (strictly acyclic):

*   `aether-proto` -> *(none)*
*   `aether-sandbox` -> *(none)*
*   `aether-kernel` -> `aether-proto`
*   `aetherd` -> `aether-proto`, `aether-sandbox`, `aether-kernel`
*   `aether-cli` -> `aether-proto` *(dev-dep only: `aetherd` for `tests/e2e_cli.rs`)*

### 2. UDS Control Plane, Wire Framing, Lock Discipline & Trust Boundary

*   **Process umask & permissions**: `aetherd` sets `umask(0o077)` on startup. `state_dir` resolves from `--state-dir` -> `AETHER_STATE_DIR` -> `$XDG_STATE_HOME/aetheros` -> `$HOME/.local/state/aetheros` and is created with mode `0o700`. `socket_path` defaults to `<state_dir>/aetherd.sock` (overrideable via `--socket` / `AETHER_SOCKET`); its parent directory must be owned by EUID with mode `0o700`. `socket_path` byte length MUST be `<= 107` bytes (Linux `sockaddr_un.sun_path` is 108 bytes including NUL). Socket mode `0o600` is verified immediately after `UnixListener::bind`.
*   **Single-instance lock (`aetherd/src/lock.rs`)**: `aetherd` opens `<state_dir>/aetherd.lock` (plus a lockfile colocated with `socket_path` as `<socket_path>.lock` whenever `--socket` lies outside `state_dir`) with `O_CREAT | O_RDWR | O_CLOEXEC`, mode `0o600`, acquires `libc::flock(fd, LOCK_EX | LOCK_NB)`, writes its PID, and ONLY then unlinks any stale `socket_path`. Lock files are **never unlinked on shutdown**—they are released solely by closing the file descriptor on `Drop`, avoiding POSIX inode-unlink lock races.
*   **`SO_PEERCRED` & connection limits**: On every accepted `UnixStream`, `aetherd` enforces `max_connections = 64` (via connection semaphore) and verifies `stream.peer_cred()?.uid() == unsafe { libc::geteuid() }`. Mismatches flush `AuditEventType::AuthRejected` and close immediately. Each frame read/write enforces a `30s` I/O timeout (while `Ask`/`Exec` execution waits on its own step/exec timeout). Heavy `Exec` and `SemFsIndex` calls are additionally bounded by a `4`-permit concurrency semaphore.
*   **Wire framing (`aether-proto/src/codec.rs`)**: 4-byte big-endian `u32` payload length + UTF-8 JSON bytes. `MAX_FRAME_BYTES: usize = 1_048_576` (1 MiB). Length `0` (`CodecError::EmptyFrame`), length `> MAX_FRAME_BYTES` (`CodecError::FrameTooLarge`, rejected before allocation), or malformed JSON causes the server to close the connection immediately (no partial recovery on corrupt framing).
*   **Trust Boundary & Syscall Authority**:
    *   **Privileged Operator Control Plane** (authenticated by `SO_PEERCRED` UID match; local user has admin authority over their daemon): `Ping`, `DaemonShutdown`, `SpawnAgent`, `ListAgents`, `InspectAgent`, `PauseAgent`, `ResumeAgent`, `KillAgent`, `CapGrant`, `CapAttenuate`, `CapRevoke`, `CapList`, `SemFsIndex` (subject to forbidden-path denylist), `VcmInspect`, `VcmFaultIn`, `SubscribeEvents`, `AuditTail`, `AuditVerify`.
    *   **Agent-Scoped Syscalls** (require `agent_id` + capability check; also invoked internally by the `Ask` loop on behalf of the LLM): `Ask`, `FsRead`, `FsWrite`, `Exec`, `SemFsQuery`.

### 3. Capability Model, `Kernel` Facade & Elephant/Goldfish Isolation

All in-memory kernel state (`CapabilityTable`, `VcmManager`, `Scheduler`, `KernelEventBus`, and `protected_paths`) is encapsulated inside `pub struct Kernel` in `aether-kernel/src/lib.rs`, guarded in `aetherd` by a single `Arc<std::sync::Mutex<Kernel>>` that is **never held across any `.await` or `spawn_blocking` call**.

#### Capability Grammar (v0.1 — 5 Active Enforced Scopes)

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapabilityScope {
    FsRead { root: PathBuf },
    FsWrite { root: PathBuf },
    Exec {
        allowed_bins: Vec<PathBuf>,
        workdir: PathBuf,
        ro_binds: Vec<PathBuf>,
        rw_binds: Vec<PathBuf>,
    },
    SemFsQuery { path_prefix: PathBuf },
    Infer { max_tokens_per_turn: u32 },
}
```

#### Protected-Path Denylist & Canonicalization

*   `Kernel` stores canonicalized `protected_paths` (`state_dir`, `socket_path`, and `socket_path.parent()` if outside `state_dir`).
*   Every path in `FsRead.root`, `FsWrite.root`, `Exec.{workdir, ro_binds, rw_binds}`, `SemFsQuery.path_prefix`, and `SemFsIndex.root_path` MUST refer to an existing directory at grant/index time, is canonicalized via `openat2(AT_FDCWD, path, O_PATH|O_DIRECTORY|O_CLOEXEC, RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS)` + `std::fs::canonicalize`, and is **rejected with `ErrorCode::SandboxDenied`** if for any `prot ∈ protected_paths`, `path.starts_with(prot) || prot.starts_with(path)` (blocking equal, descendant, AND ancestor binds so `bwrap` can never mount `aetherd.sock` or SQLite files).
*   For `Exec`: every entry in `allowed_bins` MUST be a canonical absolute path (`bin.is_absolute()`, no `..`) that does NOT start with any path in `rw_binds` (preventing an agent from overwriting an allowed binary), and `workdir` MUST start with at least one path in `ro_binds ∪ rw_binds`.

#### Attenuation Rules (`child ⊆ parent`)

All path containment checks use canonicalized `Path::starts_with` (component-boundary matching, preventing `/tmp/a` from matching `/tmp/ab`):

*   `FsRead { root: c } ⊆ FsRead { root: p }` iff `c.starts_with(p)`.
*   `FsWrite { root: c } ⊆ FsWrite { root: p }` iff `c.starts_with(p)`.
*   `Exec { allowed_bins: cb, workdir: cw, ro_binds: cro, rw_binds: crw } ⊆ Exec { allowed_bins: pb, workdir: pw, ro_binds: pro, rw_binds: prw }` iff `cb ⊆ pb`, `cw.starts_with(pw)`, every `r ∈ cro` starts with some path in `pro ∪ prw`, and every `w ∈ crw` starts with some path in `prw`.
*   `SemFsQuery { path_prefix: c } ⊆ SemFsQuery { path_prefix: p }` iff `c.starts_with(p)`.
*   `Infer { max_tokens_per_turn: c } ⊆ Infer { max_tokens_per_turn: p }` iff `c <= p`.
*   **Temporal monotonicity**: `child.expires_at_ms <= parent.expires_at_ms`. `ttl_secs == 0` is rejected (`ErrorCode::InvalidRequest`); default when omitted is `3600` seconds; maximum is `2_592_000` (30 days).
*   **Active parent requirement**: `CapAttenuate` and parented `SpawnAgent` strictly require `!parent.revoked && now_ms < parent.expires_at_ms` (failing closed with `CapabilityRevoked` or `CapabilityDenied`).

#### `SpawnAgent` Role Hierarchy & Goldfish Derivation Matrix

`is_goldfish_allowed_scope(scope)` returns `true` ONLY for `FsRead`, `SemFsQuery`, and `Infer` (returns `false` for `FsWrite` and `Exec`).

| Requested `role` | `parent_id` | `initial_scopes` | Kernel Behavior |
| :--- | :--- | :--- | :--- |
| `Elephant` | `None` | Any valid scopes | Grants all `initial_scopes` directly (after protected-path & canonical checks). |
| `Elephant` | `Some(pid)` | Any valid scopes | Reject if parent is `Goldfish` (`AttenuationViolation` — no role escalation) or inactive. Every requested scope MUST satisfy `scope_is_subset` against an active parent cap (`AttenuationViolation` otherwise). Escrows `token_budget` from `parent.remaining_budget()`. |
| `Goldfish` | `None` | Any | Rejected (`ErrorCode::InvalidRequest` — a `Goldfish` MUST have a parent). |
| `Goldfish` | `Some(pid)` | Empty (`[]`) | Zone 1 starts strictly empty (`0` pages). Escrows `token_budget` from `parent.remaining_budget()`. Automatically inherits all active parent capabilities transformed by `attenuate_goldfish_readonly(parent_caps, path_bounds, ttl_ms, now_ms)` (strips `FsWrite`/`Exec`, skips revoked/expired caps, narrows `FsRead`/`SemFsQuery` to `path_bounds` if provided, deduplicates). |
| `Goldfish` | `Some(pid)` | Non-empty | Zone 1 starts strictly empty (`0` pages). Escrows `token_budget` from `parent.remaining_budget()`. Every requested scope MUST satisfy `is_goldfish_allowed_scope(&s)`, match `path_bounds` (if provided), AND satisfy `scope_is_subset` against an active parent cap; otherwise fails closed with `ErrorCode::AttenuationViolation`. |

*   **Post-spawn Goldfish invariant**: `CapGrant` and `CapAttenuate` targeting an existing `Goldfish` agent reject any scope where `!is_goldfish_allowed_scope(&scope)` with `ErrorCode::AttenuationViolation`.
*   **Cascading revocation & per-`CapId` cancellation**: Each active `CapId` owns a child `CancellationToken` derived from its owner agent's `CancellationToken`. `CapRevoke(cap_id)` BFS-traverses `parent_cap_id -> child_cap_id`, revokes all descendants, and cancels every revoked `CapId`'s token (immediately terminating any in-flight `bwrap` subprocess authorized by that capability). `KillAgent(agent_id)` recursively kills all descendants, revokes all their capabilities, cancels all their tokens, refunds unused escrowed budget to any surviving parent, and purges `vcm:<agent_id>/*` from `semfs.db`.

#### LLM Tool-to-`CapId` Resolution

LLM prompts and tool JSON schemas **never contain raw `CapId` UUIDs** (preventing prompt-injection exfiltration). During `Ask`, when the model emits a `ToolCallRequest`, `Kernel::resolve_tool_cap(agent_id, tool_name, args, now_ms)` selects the agent's authorizing active capability deterministically:
*   `fs_read` / `fs_write`: validates relative path against all active `FsRead`/`FsWrite` caps; if `root` argument is omitted and the agent holds exactly one matching cap (or a single cap whose root is the longest canonical prefix when `path` is absolute within a granted root), selects it; if `root` is supplied, matches the longest canonical root containing it; fails closed with `CapabilityDenied` if zero active caps authorize the target.
*   `exec`: selects the first active `Exec` cap (ordered by `created_at_ms ASC`) where `allowed_bins` contains the canonicalized `bin` and `workdir` matches; fails closed otherwise.
*   `semfs_query`: requires at least one active `SemFsQuery` cap AND at least one active `FsRead` cap; fails closed with `CapabilityDenied` otherwise.

### 4. Confinement Primitives (`aether-sandbox`)

#### `openat2` Confined File I/O (`aether-sandbox/src/openat2.rs`)

*   `#[repr(C)] struct OpenHow { flags: u64, mode: u64, resolve: u64 }` with `RESOLVE_NO_MAGICLINKS = 0x02`, `RESOLVE_NO_SYMLINKS = 0x04`, `RESOLVE_BENEATH = 0x08`.
*   **Root directory open (blocks root symlink TOCTOU)**: Opens `canonical_root` via `openat2(AT_FDCWD, root, OpenHow { flags: (O_RDONLY | O_DIRECTORY | O_CLOEXEC) as u64, mode: 0, resolve: RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS })`, immediately wrapped in `OwnedFd`. (`O_NOFOLLOW` is intentionally omitted with `O_DIRECTORY` on Linux 7.3 because combining them reports `ENOTDIR` instead of `ELOOP` on a leaf symlink; `RESOLVE_NO_SYMLINKS` rejects symlinks at every path component with `ELOOP` -> `SandboxError::PathEscape`.)
*   **Pre-flight validation**: `validate_rel_path` rejects empty paths, absolute paths, `..` components, `.` alone, or NUL bytes with `SandboxError::PathEscape`.
*   **`read_confined_file(root, rel_path, max_bytes)`**:
    *   Opens leaf via `openat2(dirfd, rel_path, OpenHow { flags: (O_RDONLY | O_CLOEXEC | O_NONBLOCK) as u64, mode: 0, resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS })`. `O_NONBLOCK` prevents indefinite thread hangs on FIFOs before `fstat`.
    *   Verifies `file.metadata()?.is_file()` (`S_ISREG`), returning `SandboxError::NonRegularFile` for FIFOs, sockets, devices, or directories.
    *   Reads via `file.take((max_bytes as u64) + 1)`; if read length exceeds `max_bytes`, returns `SandboxError::SizeLimitExceeded { limit: max_bytes }`.
*   **`write_confined_file(root, rel_path, data, max_bytes)`**:
    *   Rejects `data.len() > max_bytes` upfront.
    *   Walks parent directory components under `dirfd`, creating missing directories via `mkdirat(parent_fd, comp, 0o700)` and descending via `openat2(parent_fd, comp, O_RDONLY | O_DIRECTORY | O_CLOEXEC, mode: 0, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` (retrying `openat2` on `EEXIST`, wrapping every fd in `OwnedFd`; `O_NOFOLLOW` is omitted so `RESOLVE_NO_SYMLINKS` consistently maps symlink components to `ELOOP` -> `PathEscape`).
    *   Inspects existing target via `fstatat(parent_fd, leaf, AT_SYMLINK_NOFOLLOW)`: if it exists and is not `S_ISREG` (e.g., symlink, FIFO, or directory), returns `SandboxError::PathEscape` (for symlink) or `SandboxError::NonRegularFile`.
    *   Opens unique temp file `.aether-tmp-<uuid>` inside `parent_fd` via `openat2(..., O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NONBLOCK, mode: 0o600, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`, writes all bytes, calls `sync_data()`, atomically renames via `renameat(parent_fd, tmp, parent_fd, leaf)`, and calls `fsync(parent_fd)` (unlinking `tmp` via `unlinkat` on any error).
*   **Size caps**: UDS `FsRead`/`FsWrite` syscalls enforce `UDS_MAX_FILE_BYTES = 786_432` (768 KiB — comfortably under `1_048_576` `MAX_FRAME_BYTES` including JSON encoding); internal `SemFsIndex` uses `SEMFS_MAX_FILE_BYTES = 4_194_304` (4 MiB).
*   **Errno mapping**: `EXDEV`/`ELOOP` -> `PathEscape`; `ENOENT` -> `NotFound`; `EACCES`/`EPERM` -> `PermissionDenied`; `ENOSYS` -> `KernelUnsupported`; `EISDIR`/`ENOTDIR` -> `NonRegularFile`; `EINVAL` -> `Io` (fail closed; never falls back to `std::fs`).

#### `bwrap` Ephemeral Subprocess Runner (`aether-sandbox/src/bwrap.rs`)

*   Verifies `bwrap_bin` exists and is executable (`SandboxError::Unavailable` if missing) and `bin` is in `allowed_bins` (`SandboxError::BinNotAllowed` otherwise).
*   Validates every path in `ro_binds`, `rw_binds`, and `workdir` via `openat2(AT_FDCWD, p, O_PATH | O_DIRECTORY | O_CLOEXEC, mode: 0, RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` before spawning `bwrap` (blocking host symlink substitution TOCTOU).
*   Argument order:
    1.  `--ro-bind /usr /usr`, plus `--ro-bind <d> <d>` for each `d` in `["/bin", "/lib", "/lib64"]` where `Path::new(d).exists()` (matches the exact verified Arch/Omarchy baseline flags while remaining portable).
    2.  `--proc /proc --dev /dev --size 67108864 --tmpfs /tmp --unshare-all --cap-drop ALL --die-with-parent --new-session --clearenv` (64 MiB tmpfs cap; `bwrap` creates parent mountpoint directories on `/tmp` automatically for workspace binds located under `/tmp`).
    3.  `--setenv PATH /usr/bin:/bin --setenv HOME /tmp --setenv LC_ALL C.UTF-8`.
    4.  `--ro-bind <p> <p>` for each `p ∈ ro_binds`; `--bind <p> <p>` for each `p ∈ rw_binds`; `--chdir <workdir>`.
    5.  `-- <bin> <args...>`.
*   In `pre_exec` (unsafe block limited strictly to `libc::setrlimit`): sets `RLIMIT_FSIZE = 67_108_864` (64 MiB) and `RLIMIT_NOFILE = 256`. (`RLIMIT_NPROC` is intentionally omitted on Linux 7.3 because `RLIMIT_NPROC` counts all host processes/threads owned by the real UID across namespaces and breaks `bwrap`'s `clone()` on desktop hosts; per-sandbox PID limits require cgroup v2 `pids.max` in v0.2.)
*   Spawns via `tokio::process::Command` (`kill_on_drop(true)`, stdin null, stdout/stderr piped). Reads stdout and stderr **concurrently** (`tokio::join!`) capturing up to `MAX_OUTPUT_BYTES = 262_144` (256 KiB) per stream while continuing to drain remaining bytes to EOF (setting `stdout_truncated`/`stderr_truncated`, preventing pipe deadlock), decoded with `String::from_utf8_lossy`.
*   Races process wait against `tokio::time::sleep(timeout)` and `cancel.cancelled()` via `tokio::select!`:
    *   On **timeout**: calls `child.kill().await; let _ = child.wait().await;` and returns `Ok(BwrapOutput { exit_code: -1, stdout, stderr, timed_out: true, stdout_truncated, stderr_truncated })`.
    *   On **cancellation**: calls `child.kill().await; let _ = child.wait().await;` and returns `Err(SandboxError::Cancelled)`.
    *   On **normal exit**: `exit_code = status.code().unwrap_or_else(|| status.signal().map(|s| 128 + s).unwrap_or(-1))`.

### 5. KV-Cache-Friendly 3-Zone VCM (`aether-kernel/src/vcm.rs`)

```text
Prompt Assembly Order (Byte-Stable Prefix -> Ephemeral Tail):
+------------------------+-----------------------------+------------------------+
| Zone 0: PinnedSystem   | Zone 1: AppendOnlyHistory   | Zone 2: EphemeralRecall|
| (persisted, immutable, | (persisted, append-only by  | (IN-MEMORY ONLY; SemFS |
|  never evicted)        |  seq; atomic tool groups)   |  & faulted swap copies;|
|                        |                             |  cleared after turn)   |
+------------------------+-----------------------------+------------------------+
|<--------- KV-cache stable prefix across turns ------>|<-- rebuilt per turn -->|
```

*   **Token estimator**: `pub fn estimate_tokens(text: &str) -> u32 { ((text.chars().count() as u64 + 3) / 4) as u32 }` (for assistant pages with `tool_calls`, also adds `estimate_tokens(&serde_json::to_string(tc))`).
*   **Effective limit**: `effective_limit = (max_context_tokens as u64 * 88 / 100) as u32` (12% safety headroom).
*   **Zone & persistence rules**:
    *   **Zone 0 (`PinnedSystem`)**: Created once on agent spawn (`priority = 255`, `seq = 0`, `role = System`). Rejected with `KernelError::SystemPromptTooLarge` if `token_count > effective_limit`. Persisted to `state.db`, never evicted.
    *   **Zone 1 (`AppendOnlyHistory`)**: Strictly empty on `Goldfish` spawn. Monotonic per-agent `seq` (starting at `1`, restored as `max(seq) + 1` across all resident and evicted rows). Persisted to `state.db`. Default priorities: `User = 100`, `Assistant = 100`, `Tool = 80`.
    *   **Zone 2 (`EphemeralRecall`)**: **In-memory only** (never persisted to `state.db`, vanishing automatically on crash and cleared at the end of every turn). Always assembled with `role = MessageRole::System` (`priority = 50` for SemFS recall, `90` for faulted-in pages).
*   **Atomic tool-group eviction & oversized page rules**:
    *   An assistant message emitting `tool_calls` and all corresponding `MessageRole::Tool` replies share a `tool_group_id: Option<Uuid>`. Evicting any member of a group evicts all members of that group atomically so `OpenAiCompatProvider` never sees orphaned `tool` messages or unanswered `tool_calls`.
    *   Resident Zone 1 eviction orders candidates by `(priority ASC, seq ASC)` (oldest-first within equal priority; removing evicted prefix pages resets the KV-cache only when eviction occurs rather than on every turn; `last_accessed_turn` is updated when an evicted page is faulted in).
    *   Tool results appended to Zone 1 are deterministically truncated to at most `50%` of `(effective_limit - tokens(Zone 0))` (at char boundary `max_tokens * 4`, appending `"\n... [truncated]"`). If a direct user `Ask.prompt` alone exceeds `effective_limit - tokens(Zone 0)`, `append_history` fails with `KernelError::PageTooLarge` without mutating Zone 1.
    *   `fault_in(agent_id, page_id, swap)`: loads the evicted Zone 1 page via `ContextSwapStore::load_evicted_page(agent_id, page_id)` (SQL `WHERE page_id = ?1 AND agent_id = ?2 AND evicted = 1`), updates its `last_accessed_turn = current_turn` via `touch_evicted`, and inserts a **freshly-minted in-memory `PageId` copy** into Zone 2 (preserving the evicted Zone 1 row in `state.db` untouched). If the faulted page alone exceeds `effective_limit - tokens(Zone 0) - tokens(Zone 1)`, returns `KernelError::PageTooLarge`.
*   **Unified `ContextSwapStore` trait**:
    *   `fn save_page(&self, page: &VcmPage) -> Result<(), KernelError>` (Zone 0 & Zone 1 only)
    *   `fn mark_evicted(&self, page_id: PageId) -> Result<(), KernelError>`
    *   `fn touch_evicted(&self, page_id: PageId, turn: u64) -> Result<(), KernelError>`
    *   `fn load_evicted_page(&self, agent_id: AgentId, page_id: PageId) -> Result<Option<VcmPage>, KernelError>`
    *   `fn update_agent_turn(&self, agent_id: AgentId, current_turn: u64, now_ms: i64) -> Result<(), KernelError>`

### 6. Cooperative Scheduler, State Machine & Turn Execution

#### Legal `AgentState` Transition Table (7 Reachable States)

Spawned agents enter `Ready` immediately.

| From State | Allowed Next States | Trigger |
| :--- | :--- | :--- |
| `Ready` | `Inferring`, `Paused`, `Terminated` | `Ask` start / `PauseAgent` / `KillAgent` |
| `Inferring` | `WaitingTool`, `Ready`, `Preempted`, `Paused`, `Interrupted`, `Terminated` | Tool call / Turn end or error / Budget hit / Pause / Crash recovery / Kill |
| `WaitingTool` | `Inferring`, `Ready`, `Paused`, `Interrupted`, `Terminated` | Tool done / Error / Pause / Crash recovery / Kill |
| `Paused` | `Ready`, `Terminated` | `ResumeAgent` / `KillAgent` |
| `Preempted` | `Terminated` | `KillAgent` (budget exhausted; cannot resume) |
| `Interrupted` | `Ready`, `Terminated` | `ResumeAgent` / `KillAgent` |
| `Terminated` | *(terminal; `KillAgent` is idempotent no-op returning empty list)* | — |

#### Turn Execution Flow (`Ask`)

*   Concurrency is bounded by `TurnGate` wrapping `Arc<tokio::sync::Semaphore>` (FIFO admission, default `max_concurrent_turns = 4`).
*   An `Ask` call executes up to `max_steps` (default `8`):
    1.  **Atomic admission**: Acquire `TurnGate` permit; under short-lived `Kernel` lock verify agent is `Ready`, verify active `Infer` capability, verify `token_budget_used < token_budget_total`, clone agent's `CancellationToken`, and transition `Ready -> Inferring` (persisted to `state.db`). Reject concurrent `Ask` on non-`Ready` agents with `ErrorCode::AgentNotReady`. Create an RAII `TurnGuard` that unconditionally clears Zone 2 and restores `Ready` (if still `Inferring`/`WaitingTool`) on early error or drop.
    2.  **Optional SemFS recall**: If `recall_query` is `Some(q)`, verify active `SemFsQuery` + `FsRead` caps (fail closed with `CapabilityDenied` if absent), run `SemFsStore::query` via `spawn_blocking`, and push hits into Zone 2 (`push_ephemeral`, dropping lowest-priority Zone 2 entries if headroom is tight).
    3.  **Pre-flight budget & prompt assembly**: Assemble `[Zone 0 | Zone 1 | Zone 2]` plus staged user `prompt` (not yet committed to Zone 1 on step 0). Compute `est_prompt = sum(estimate_tokens(messages))`. If `token_budget_used + est_prompt > token_budget_total`, transition `Inferring -> Preempted`, flush `BudgetPreempted` audit, clear Zone 2, and return `AskOutcome::Preempted` with Zone 1 untouched. Otherwise clamp `req.max_tokens = min(infer_cap.max_tokens_per_turn, (token_budget_total - token_budget_used).max(1) as u32)`.
    4.  **Infer step**: Yield (`tokio::task::yield_now().await`) and run `InferenceProvider::complete(req)` inside `tokio::select!` racing `cancel_token.cancelled()`. On cancel, clear Zone 2 and return `AskOutcome::Cancelled` without modifying Zone 1.
    5.  **Post-call budget accounting**: `step_tokens = resp.prompt_tokens as u64 + resp.completion_tokens as u64`. If `token_budget_used + step_tokens > token_budget_total`, set `token_budget_used = token_budget_total`, persist `Preempted` to `state.db`, flush `BudgetPreempted` audit, clear Zone 2, and return `AskOutcome::Preempted` without committing partial assistant output to Zone 1. Otherwise charge `step_tokens` and commit staged user `prompt` (on step 0) to Zone 1.
    6.  **Tool calls (if `resp.tool_calls` non-empty)**: Transition `Inferring -> WaitingTool` (persisted); commit `Assistant` page carrying `tool_calls` with a fresh `tool_group_id`. For each tool call, resolve capability via `Kernel::resolve_tool_cap()`, obtain the per-`CapId` child `CancellationToken`, execute confined tool via `spawn_blocking` / `bwrap`, flush `ToolExec` (or `SandboxDenied`) audit, and append `MessageRole::Tool` page (matching `tool_call_id` and `tool_group_id`, truncated to <=50% headroom). If a tool fails (`SandboxDenied`, `CapabilityDenied`, `NotFound`), append a structured JSON error `{"error": {"code": ..., "message": ...}}` as the `MessageRole::Tool` result so the model can recover cleanly. Transition `WaitingTool -> Inferring` and loop; if `max_steps` is exhausted without a final text reply, clear Zone 2, transition `Ready`, and return `AskOutcome::MaxStepsReached`.
    7.  **Final completion**: Commit final `Assistant` reply to Zone 1 (indexing any newly evicted pages returned by `append_history` into `semfs.db` under `vcm:<agent_id>/<page_id>`), increment `current_turn`, clear Zone 2, persist `Ready` + updated budget/turn to `state.db`, disarm `TurnGuard`, and return `AskOutcome::Completed`.

#### `Ask` Tool JSON Parameter Schemas

| Tool Name | JSON Parameter Schema (passed to `InferenceProvider.tools`) | Failure Behavior in `Ask` |
| :--- | :--- | :--- |
| `fs_read` | `{"type":"object","required":["rel_path"],"properties":{"rel_path":{"type":"string"},"root":{"type":"string"}}}` | Appends `{"error":{"code":...,"message":...}}` as `Tool` result; audits `SandboxDenied`/`ToolExec`. |
| `fs_write` | `{"type":"object","required":["rel_path","content_utf8"],"properties":{"rel_path":{"type":"string"},"content_utf8":{"type":"string"},"root":{"type":"string"}}}` | Same as above. |
| `exec` | `{"type":"object","required":["bin"],"properties":{"bin":{"type":"string"},"args":{"type":"array","items":{"type":"string"}},"timeout_ms":{"type":"integer"}}}` | Denied bin/sandbox returns `Tool` error JSON + `SandboxDenied` audit; non-zero exit returns `{"exit_code":...,"stdout":...,"stderr":...,"timed_out":...}` + `ToolExec` audit. |
| `semfs_query` | `{"type":"object","required":["query"],"properties":{"query":{"type":"string"},"top_k":{"type":"integer"}}}` | Denied cap returns `Tool` error JSON + `SandboxDenied` audit. |

### 7. Three Decoupled SQLite WAL Databases

All three database files live directly under `<state_dir>/` (`audit.db`, `state.db`, `semfs.db`) and are initialized via a shared `open_sqlite_0600(path)` helper (pre-creating with mode `0o600` under process `umask(0o077)` and enforcing `chmod(0o600)` on `.db`, `-wal`, `-shm`). All three set `PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON; PRAGMA wal_autocheckpoint = 1000;`. `audit.db` and `state.db` set `PRAGMA synchronous = FULL;` (durability across power loss); `semfs.db` sets `PRAGMA synchronous = NORMAL;` (derived rebuildable index).

All SQLite calls run inside `tokio::task::spawn_blocking` (or the dedicated `audit.db` writer thread), never blocking Tokio async workers.

#### Write-Ahead Persistence Order

For every security-relevant state mutation that grants authority (`SpawnAgent`, `CapGrant`, `CapAttenuate`):
1.  Validate against `Kernel` (short lock, drop lock).
2.  Persist row(s) to `state.db` (`spawn_blocking`).
3.  Flush critical audit entry to `audit.db` (`log_critical().await`).
4.  Commit mutation to in-memory `Kernel` and publish `KernelEvent` to `KernelEventBus` (short lock, drop lock). If step 2 or 3 fails, the syscall fails closed without mutating `Kernel`.

`CapRevoke` and `KillAgent` take authority away, so no failed write may leave the capability or agent live. They run step 4 first, then steps 2 and 3. If one of those writes fails, for example because the disk is full, the syscall returns the error but the change stays in force. The daemon keeps the failed write and retries it before any later write to the same database, every 5 s, and at shutdown. If the daemon stops before a retry succeeds, the next start undoes the change.

#### Database 1: `audit.db` (`aetherd/src/audit.rs`)

Dedicated single MPSC writer thread (`mpsc::channel(1024)`) owns the sole write connection and cached `(last_seq, last_hash)`. Supports three commands: `Append { entry, ack: Option<oneshot::Sender<Result<i64, AuditError>>> }`, `Flush(oneshot::Sender<()>)`, and `Shutdown(oneshot::Sender<()>)`.
*   **Critical events (await `ack` before syscall returns)**: `CapGranted`, `CapAttenuated`, `CapRevoked`, `AgentRevoked`, `SandboxDenied`, `AuthRejected`, `BudgetPreempted`, `ToolExec`.
*   **Normal events (async enqueue, backpressure on full channel)**: `DaemonStarted`, `DaemonShutdown`, `AgentSpawned`, `AgentPaused`, `AgentResumed`, `CrashRecovered`, `SemFsIndexed`, `SemFsQueried`, `VcmFaultedIn`.
*   **Schema**:
```sql
CREATE TABLE IF NOT EXISTS audit_events (
    seq           INTEGER PRIMARY KEY,
    timestamp_ms  INTEGER NOT NULL,
    agent_id      TEXT,
    actor_uid     INTEGER NOT NULL,
    event_type    TEXT NOT NULL,
    payload_json  TEXT NOT NULL,
    prev_hash     TEXT NOT NULL,
    entry_hash    TEXT NOT NULL
);
```
*   **Deterministic length-prefixed column hashing**:
    *   Genesis `prev_hash`: `"0000000000000000000000000000000000000000000000000000000000000000"` (64 `'0'` chars).
    *   Inside `BEGIN IMMEDIATE`, compute `seq = last_seq + 1` (starting at `1`), compute `entry_hash = hex(SHA256(prev_hash || "|" || seq || "|" || timestamp_ms || "|" || agent_id_or_empty || "|" || actor_uid || "|" || event_type || "|" || payload_json.len() || ":" || payload_json))`, `INSERT`, `COMMIT`, and ONLY after `COMMIT` succeeds advance `(last_seq, last_hash)`.
    *   `tail(limit)` and `verify_chain()` send `Flush` and await completion before opening a `BEGIN DEFERRED` read snapshot. `tail(limit)` queries `ORDER BY seq DESC LIMIT ?1` then reverses to chronological `seq ASC`. `verify_chain()` checks contiguous `row.seq == expected_seq` (1, 2, ...), valid JSON in `payload_json`, `row.prev_hash == expected_prev_hash`, and `row.entry_hash == computed_hash`, returning `AuditVerifyResult { valid: false, first_corrupt_seq: Some(seq), ... }` on any mismatch or malformed JSON (never returning `Err` on tamper).

#### Database 2: `state.db` (`aetherd/src/state.rs`)

```sql
CREATE TABLE IF NOT EXISTS agents (
    agent_id           TEXT PRIMARY KEY,
    name               TEXT NOT NULL,
    role               TEXT NOT NULL CHECK(role IN ('Elephant', 'Goldfish')),
    parent_id          TEXT REFERENCES agents(agent_id),
    state              TEXT NOT NULL CHECK(state IN ('Ready','Inferring','WaitingTool','Paused','Preempted','Interrupted','Terminated')),
    priority           INTEGER NOT NULL,
    token_budget_total INTEGER NOT NULL,
    token_budget_used  INTEGER NOT NULL,
    max_context_tokens INTEGER NOT NULL,
    current_turn       INTEGER NOT NULL DEFAULT 0,
    created_at_ms      INTEGER NOT NULL,
    updated_at_ms      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS capabilities (
    cap_id         TEXT PRIMARY KEY,
    owner_agent_id TEXT NOT NULL REFERENCES agents(agent_id),
    parent_cap_id  TEXT REFERENCES capabilities(cap_id),
    scope_json     TEXT NOT NULL,
    expires_at_ms  INTEGER NOT NULL,
    revoked        INTEGER NOT NULL DEFAULT 0,
    created_at_ms  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS vcm_pages (
    page_id            TEXT PRIMARY KEY,
    agent_id           TEXT NOT NULL REFERENCES agents(agent_id),
    zone               TEXT NOT NULL CHECK(zone IN ('PinnedSystem', 'AppendOnlyHistory')),
    seq                INTEGER NOT NULL,
    role               TEXT NOT NULL CHECK(role IN ('System', 'User', 'Assistant', 'Tool')),
    content            TEXT NOT NULL,
    tool_calls_json    TEXT,
    tool_call_id       TEXT,
    tool_group_id      TEXT,
    token_count        INTEGER NOT NULL,
    priority           INTEGER NOT NULL,
    last_accessed_turn INTEGER NOT NULL,
    evicted            INTEGER NOT NULL DEFAULT 0,
    created_at_ms      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vcm_pages_agent_zone_seq
    ON vcm_pages(agent_id, zone, seq);
```

*   **Startup crash-recovery reconciliation**: Before binding UDS, `StateStore::reconcile_on_startup(now_ms)` runs in one transaction selecting all `agent_id`s where `state IN ('Inferring', 'WaitingTool')` and updating them to `state = 'Interrupted', updated_at_ms = now_ms`. `aetherd` logs `CrashRecovered` for each reconciled agent and loads all agents, capabilities, and Zone 0/1 pages into `Kernel` (restoring `next_seq = max(seq) + 1` across both resident and evicted rows).

#### Database 3: `semfs.db` (`aetherd/src/semfs.rs`)

Uses separate write connection (`Arc<Mutex<Connection>>`) and read-only connection (`SQLITE_OPEN_READ_ONLY`) so queries do not serialize behind indexing under SQLite WAL.

```sql
CREATE TABLE IF NOT EXISTS semfs_docs (
    doc_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    path           TEXT NOT NULL UNIQUE,
    namespace      TEXT NOT NULL CHECK(namespace IN ('fs', 'vcm')),
    content_sha256 TEXT NOT NULL,
    size_bytes     INTEGER NOT NULL,
    mtime_ms       INTEGER NOT NULL,
    indexed_at_ms  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS semfs_chunks (
    chunk_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    doc_id      INTEGER NOT NULL REFERENCES semfs_docs(doc_id) ON DELETE CASCADE,
    chunk_index INTEGER NOT NULL,
    text        TEXT NOT NULL,
    byte_start  INTEGER NOT NULL,
    byte_end    INTEGER NOT NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS semfs_fts USING fts5(
    text,
    content='semfs_chunks',
    content_rowid='chunk_id',
    tokenize='unicode61'
);

CREATE TRIGGER IF NOT EXISTS semfs_chunks_ai AFTER INSERT ON semfs_chunks BEGIN
    INSERT INTO semfs_fts(rowid, text) VALUES (new.chunk_id, new.text);
END;
CREATE TRIGGER IF NOT EXISTS semfs_chunks_ad AFTER DELETE ON semfs_chunks BEGIN
    INSERT INTO semfs_fts(semfs_fts, rowid, text) VALUES ('delete', old.chunk_id, old.text);
END;
CREATE TRIGGER IF NOT EXISTS semfs_chunks_au AFTER UPDATE ON semfs_chunks BEGIN
    INSERT INTO semfs_fts(semfs_fts, rowid, text) VALUES ('delete', old.chunk_id, old.text);
    INSERT INTO semfs_fts(rowid, text) VALUES (new.chunk_id, new.text);
END;

CREATE TABLE IF NOT EXISTS semfs_vectors (
    chunk_id    INTEGER PRIMARY KEY REFERENCES semfs_chunks(chunk_id) ON DELETE CASCADE,
    embedder_id TEXT NOT NULL,
    dims        INTEGER NOT NULL,
    vector_blob BLOB NOT NULL
);
```

*   **Indexing (`index_directory`)**: Canonicalizes `root` (rejected if overlapping `protected_paths`), skips directory basenames `.git`, `target`, `node_modules`, skips symlinks, skips files > `4 MiB` or containing NUL bytes in first 4096 bytes, reads via `aether_sandbox::openat2::read_confined_file`, hashes bytes with SHA-256, skips unchanged `(path, content_sha256)`, and prunes deleted files by filtering existing `namespace = 'fs'` docs in Rust using exact `Path::new(&doc_path).starts_with(&canonical_root)` (avoiding SQL `LIKE` prefix collisions). Chunks UTF-8 text into `1024`-char windows with `128`-char overlap (`step = 896` over `char_indices()`; empty files create doc row with 0 chunks).
*   **Embedder (`hashed-ngram-v1`, `dims = 256`)**: Lowercases text; splits words on non-alphanumeric chars (excluding `_`); for each non-empty word emits feature `"w:<word>"` and every 3-char sliding window `"c:<tri>"` (if `word.chars().count() >= 3`); hashes each feature with SHA-256 (`bucket = u32::from_le_bytes(h[0..4]) % 256`, `sign = if h[4] & 1 == 0 { 1.0 } else { -1.0 }`), accumulates into `[f32; 256]`, and L2-normalizes (returning `[0.0; 256]` when norm == `0.0`).
*   **Pre-ranking capability-gated hybrid RRF search**:
    1.  Caller MUST hold at least one active `SemFsQuery { path_prefix }` capability (fail-closed `CapabilityDenied` otherwise).
    2.  Sanitize query into lowercase alphanumeric/`_` tokens; if empty, return `Ok(vec![])`. Quote each token for FTS5 joined by ` OR `.
    3.  **Pre-filter authorized `doc_id`s FIRST**: Query `semfs_docs` selecting `doc_id, path, namespace` matching either `(namespace = 'vcm' AND path LIKE 'vcm:' || ?agent_id || '/%')` OR `(namespace = 'fs')` filtered in Rust to rows where `Path::new(&path).starts_with(fs_root)` for some active `FsRead` root AND `Path::new(&path).starts_with(query_prefix)` for some active `SemFsQuery` prefix. If authorized `doc_id` set is empty, return `Ok(vec![])`.
    4.  Run FTS5 (`ORDER BY bm25(semfs_fts) ASC`, because SQLite `bm25` is negative—more negative = better match) restricted to authorized `doc_id`s, taking top `50` and assigning 1-based `rank_fts`.
    5.  Run cosine dot-product scan over `semfs_vectors` (`embedder_id = 'hashed-ngram-v1' AND dims = 256`) restricted to authorized `doc_id`s, taking top `50` and assigning 1-based `rank_vec`.
    6.  Fuse via RRF (`k = 60.0`): `rrf_score = fts_rank.map(|r| 1.0 / (60.0 + r as f64)).unwrap_or(0.0) + vec_rank.map(|r| 1.0 / (60.0 + r as f64)).unwrap_or(0.0)`, sort by `(rrf_score DESC, chunk_id ASC)`, and truncate to `top_k`.
*   **Cleanup**: `KillAgent` deletes `semfs_docs` where `namespace = 'vcm' AND path LIKE 'vcm:<agent_id>/%'` (cascading to chunks/vectors/FTS5).

### 8. `InferenceProvider` Trait & Implementations

Located in `crates/aether-kernel/src/infer.rs` (pure — zero filesystem or network I/O):

```rust
pub trait InferenceProvider: Send + Sync {
    fn name(&self) -> &'static str;
    fn complete<'a>(
        &'a self,
        req: InferenceRequest,
    ) -> Pin<Box<dyn Future<Output = Result<InferenceResponse, KernelError>> + Send + 'a>>;
}

pub trait CassetteStore: Send + Sync {
    fn load(&self, hash: &str) -> Result<Option<InferenceResponse>, KernelError>;
    fn save(&self, hash: &str, resp: &InferenceResponse) -> Result<(), KernelError>;
}
```

*   **`DeterministicProvider`** (`aether-kernel/src/infer.rs`): Offline engine parsing directives independently in the latest `MessageRole::User` message:
    *   `[[sleep_ms:<u64>]]`: awaits `tokio::time::sleep` before replying.
    *   `[[tokens:<u32>]]`: sets `completion_tokens` to `<u32>`.
    *   `[[tool:<name>:<json_object>]]`: located via balanced JSON brace matching (`{...}`) followed by `]]`; if no `MessageRole::Tool` message follows that user message, emits `ToolCallRequest { call_id: "det-call-1", name, arguments }`.
    *   Default reply: echoes deterministic summary of latest user/tool message with `prompt_tokens` summed via `estimate_tokens`.
*   **`CassetteProvider`** (`aether-kernel/src/infer.rs`): Wraps `inner: Arc<dyn InferenceProvider>` and `store: Arc<dyn CassetteStore>` with `CassetteMode::{Record, Replay}`. Computes SHA-256 over canonical `(model, messages, tools, max_tokens)`. `Replay` fails closed with `KernelError::CassetteMiss { hash }` on miss; `Record` invokes `inner` and persists via `store.save(&hash, &resp)`. `aetherd` implements `FileCassetteStore` writing `<dir>/<hash>.<uuid>.tmp` with mode `0o600` + atomic rename.
*   **`OpenAiCompatProvider`** (`aetherd/src/openai.rs`): Configured from `AETHER_LLM_BASE_URL`, `AETHER_LLM_API_KEY` (optional — omits `Authorization` header when empty), and `AETHER_LLM_MODEL` (default `"gpt-4o-mini"`). Uses `reqwest::Client` with `connect_timeout(10s)`, `timeout(120s)`, response body limit `4 MiB`, trailing-slash URL normalization (`{base}/chat/completions`), rejects non-loopback `http://` when `api_key` is non-empty, parses OpenAI's stringified `tool_calls[].function.arguments` via `serde_json::from_str`, maps HTTP/network errors to `KernelError::InferenceFailed`, and never logs `api_key`.

--------------------------------------------------------------------------------

## Alternatives Considered

### Alternative A: 10-Crate Workspace Split

*   **Pros**: Fine-grained crate boundaries for every subsystem.
*   **Cons**: Doubles Cargo manifest boilerplate, forces cross-crate error/type conversion wrappers for coupled kernel invariants, and slows workspace rebuilds with no independent deployment boundary.
*   **Reason for Rejection**: Rejected by author: 5 acyclic crates (`aether-proto`, `aether-sandbox`, `aether-kernel`, `aetherd`, `aether-cli`) maintain clean separation without unnecessary glue.

### Alternative B: FUSE Virtual Filesystem for SemFS

*   **Pros**: Agents could query semantic results through POSIX file reads under a mount point.
*   **Cons**: Requires FUSE kernel lifecycle management, creates re-entrant deadlock risks when `aetherd` indexes files, and cannot securely map POSIX PIDs to per-agent kernel `CapId` handles.
*   **Reason for Rejection**: Rejected by author: a daemon-side SQLite FTS5 + vector sidecar queried over UDS enforces `FsRead ∩ SemFsQuery` capability intersection directly and keeps host files standard POSIX files.

### Alternative C: Dual HTTP + UDS Control Plane

*   **Pros**: Enables browser clients or remote hosts to call the daemon over HTTP/JSON.
*   **Cons**: Opens a local TCP listener exposed to SSRF and DNS rebinding, requires token/TLS auth complexity, and exceeds the single-workstation scope.
*   **Reason for Rejection**: Rejected by author: UDS-only (`0600` permissions + `SO_PEERCRED` UID check) leverages Linux kernel peer authentication with zero TCP attack surface.

### Alternative D: Signed Bearer Tokens Passed to Agents

*   **Pros**: Stateless verification without a daemon-side lookup table.
*   **Cons**: Any bearer token serialized into an agent prompt can be exfiltrated via prompt injection and replayed by another agent, and instant cascading revocation requires a revocation table anyway.
*   **Reason for Rejection**: Rejected by author: kernel-held `CapId` handles bound to `owner_agent_id` (and resolved internally by `Kernel` during `Ask` tool calls so handles never enter prompts) prevent cross-agent replay and make cascading revocation atomic.

### Alternative E: Bare-Metal x86_64 Kernel

*   **Pros**: Total control over hardware page tables and syscalls without Linux dependency.
*   **Cons**: Requires writing hardware drivers, storage filesystems, networking, and schedulers before any AI-OS capability, VCM, or EGM isolation primitive can execute.
*   **Reason for Rejection**: Rejected by author: leveraging Linux `openat2`, `bwrap` namespaces, and SQLite WAL delivers verifiable agent containment immediately on the target workstation.

--------------------------------------------------------------------------------

## Non-Functional Requirements

### Threat Model, Risks & Limits

*   **What AetherOS defends against**:
    *   Untrusted prompt-injected LLM tool calls attempting path traversal, symlink TOCTOU escape, FIFO thread-hang DoS, unauthorized file/SemFS access, cross-agent `CapId` replay, Goldfish write/exec escalation, or unbounded token consumption.
    *   Confined `bwrap` subprocesses attempting to read unbound host secrets, connect to `aetherd.sock`, overwrite SQLite DBs, exhaust `/tmp` RAM, exceed file-size/fd limits (`RLIMIT_FSIZE`/`RLIMIT_NOFILE`; per-sandbox PID limits via cgroup v2 `pids.max` are deferred to v0.2 because Linux `RLIMIT_NPROC` is per-UID across host threads), or deadlock parent pipes.
*   **Explicit trust boundary & known v0.1 limits**:
    *   **Same-UID host processes**: Because `SO_PEERCRED` authenticates by Linux EUID equality, any unsandboxed process already running as the same Linux user outside `bwrap` is treated as the trusted local operator (it could already inspect `state_dir` directly). Preventing same-UID tail truncation of `audit.db` requires an external remote anchor and is out of scope for v0.1.
    *   **Wall-clock TTL dependency**: Capability expiration compares Unix epoch `now_ms < expires_at_ms`; an operator manual clock rollback could temporarily extend an expired TTL.
    *   **Token estimation variance**: `(chars + 3) / 4` with 12% headroom is exact for deterministic offline verification and English prose, but dense code/CJK text can tokenize higher under live BPE tokenizers (mitigated by clean HTTP 400 error handling in `OpenAiCompatProvider`).
    *   **SemFS scale**: Linear cosine scan over 256-dim `f32` blobs on a single read connection targets workstation workspaces (~10k chunks in ~50 ms); corpora >50k chunks require an ANN index (v0.2).
    *   **Global resource limits**: `MAX_AGENTS = 128`, `MAX_CONNECTIONS = 64`, `MAX_CONCURRENT_TURNS = 4`, `MAX_FRAME_BYTES = 1 MiB`, `UDS_MAX_FILE_BYTES = 768 KiB`, `MAX_OUTPUT_BYTES = 256 KiB/stream`, `bwrap --tmpfs /tmp` = `64 MiB`.

### Crash Safety & Recovery

*   Clean shutdown (`SIGTERM`, `SIGINT`, or `DaemonShutdown` after flushing `Ack`) cancels all agent tokens, flushes the `audit.db` MPSC writer, unlinks `aetherd.sock`, and closes (never unlinks) `aetherd.lock`.
*   Unclean crashes (`SIGKILL` / power loss) preserve `state.db` and `audit.db` via SQLite WAL + `synchronous = FULL`; next boot reclaims `aetherd.lock`, unlinks stale socket, reconciles `Inferring`/`WaitingTool` -> `Interrupted`, and restores all surviving agents, capabilities, and Zone 0/1 VCM pages.

--------------------------------------------------------------------------------

### Additional Resources

*   Project root overview (greenfield status & project mission): [../../README.md](../../README.md)
*   Brainstorm concepts brief (aligned predecessor summary; this design doc is authoritative): [./aether-os-brief.md](./aether-os-brief.md)
*   Goldfish review resolution ledger: [./reviews/05_resolution.md](./reviews/05_resolution.md)

### Future Improvements

*   **Local neural embedder plugin**: Plug an ONNX/Ollama embedder into `semfs_vectors` using the existing `(embedder_id, dims)` columns.
*   **Approximate nearest-neighbor index**: Add HNSW/IVF indexing if indexed corpora exceed 50,000 chunks.
*   **Brokered egress & agent indexing**: Add `CapabilityScope::Net` HTTP proxy and `CapabilityScope::SemFsWrite` when a v0.2 CUJ requires them.
*   **Multi-user policy daemon**: Map `SO_PEERCRED` UIDs to per-user policy profiles for shared servers.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

### Workspace Dependencies (Verified)

Root `Cargo.toml`: `resolver = "2"`, `[workspace.package] version = "0.1.0", edition = "2021"`, and `[workspace.dependencies]`:

| Crate | Version | Features / Scope |
| :--- | :--- | :--- |
| `tokio` | `1.55.1` | Per-crate feature selection below |
| `tokio-util` | `0.7.20` | `CancellationToken` |
| `serde` | `1.0.230` | `features = ["derive"]` |
| `serde_json` | `1.0.158` | Default |
| `thiserror` | `2.0.28` | Default |
| `uuid` | `1.30.1` | `features = ["v4", "serde"]` |
| `sha2` | `0.10` | Default |
| `hex` | `0.4.3` | Default |
| `rusqlite` | `0.44.0` | `features = ["bundled"]` |
| `clap` | `4.6.10` | `features = ["derive"]` |
| `tracing` | `0.1.45` | Default |
| `tracing-subscriber` | `0.3.24` | `features = ["env-filter"]` |
| `reqwest` | `0.13.6` | `default-features = false`, `features = ["json", "rustls"]` |
| `libc` | `0.2.192` | Default |
| `tempfile` | `3.27.0` | `[dev-dependencies]` only |

No crates outside this table may be added.

### Authoritative Protocol Contracts (`aether-proto`)

All enums use Serde's default externally-tagged PascalCase representation (matching SQLite `CHECK` constraints).

#### Core Types (`crates/aether-proto/src/types.rs`)

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AgentId(pub Uuid);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CapId(pub Uuid);
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PageId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentRole { Elephant, Goldfish }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentState { Ready, Inferring, WaitingTool, Paused, Preempted, Interrupted, Terminated }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VcmZone { PinnedSystem, AppendOnlyHistory, EphemeralRecall }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MessageRole { System, User, Assistant, Tool }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AskOutcome { Completed, Preempted, Cancelled, MaxStepsReached }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    InvalidRequest,
    NotFound,
    PermissionDenied,
    CapabilityDenied,
    CapabilityRevoked,
    AttenuationViolation,
    SandboxDenied,
    SandboxUnavailable,
    BudgetPreempted,
    AgentNotReady,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInfo {
    pub agent_id: AgentId,
    pub name: String,
    pub role: AgentRole,
    pub parent_id: Option<AgentId>,
    pub state: AgentState,
    pub priority: u8,
    pub token_budget_total: u64,
    pub token_budget_used: u64,
    pub max_context_tokens: u32,
    pub current_turn: u64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityRecord {
    pub cap_id: CapId,
    pub owner_agent_id: AgentId,
    pub parent_cap_id: Option<CapId>,
    pub scope: CapabilityScope,
    pub expires_at_ms: i64,
    pub revoked: bool,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcmPageInfo {
    pub page_id: PageId,
    pub zone: VcmZone,
    pub seq: u64,
    pub role: MessageRole,
    pub token_count: u32,
    pub priority: u8,
    pub last_accessed_turn: u64,
    pub evicted: bool,
    pub content_preview: String, // first 120 chars of content
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcmInspectInfo {
    pub agent_id: AgentId,
    pub max_context_tokens: u32,
    pub effective_limit: u32,
    pub current_turn: u64,
    pub zone0_tokens: u32,
    pub zone1_tokens: u32,
    pub zone2_tokens: u32,
    pub evicted_count: u64,
    pub resident_pages: Vec<VcmPageInfo>,
    pub evicted_pages: Vec<VcmPageInfo>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)] // NO Eq (f64)
pub struct SemFsHit {
    pub path: String,
    pub namespace: String, // "fs" or "vcm"
    pub chunk_index: u32,
    pub text: String,
    pub rrf_score: f64,
    pub fts_rank: Option<u32>,
    pub vec_rank: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)] // NO Eq (serde_json::Value)
pub struct KernelEvent {
    pub seq: u64,
    pub timestamp_ms: i64,
    pub kind: String,
    pub agent_id: Option<AgentId>,
    pub detail: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)] // NO Eq (serde_json::Value)
pub struct AuditEntryView {
    pub seq: i64,
    pub timestamp_ms: i64,
    pub agent_id: Option<AgentId>,
    pub actor_uid: u32,
    pub event_type: String,
    pub payload: serde_json::Value,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerifyResult {
    pub valid: bool,
    pub checked_entries: u64,
    pub first_corrupt_seq: Option<i64>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub version: String,
    pub pid: u32,
    pub provider: String,
    pub uptime_ms: u64,
    pub agent_count: u64,
}
```

#### Syscall RPC & 1-to-1 Response Mapping (`crates/aether-proto/src/syscall.rs`)

```rust
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestEnvelope { pub request_id: Uuid, pub syscall: SyscallRequest }

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResponseEnvelope { pub request_id: Uuid, pub result: SyscallResponse }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolError { pub code: ErrorCode, pub message: String }

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SyscallResponse { Ok(ResponsePayload), Err(ProtocolError) }
```

| `SyscallRequest` Variant (Typed Fields & Defaults) | `ResponsePayload` Variant (Typed Fields) |
| :--- | :--- |
| `Ping` | `Pong(DaemonStatus)` |
| `DaemonShutdown` | `Ack` *(flushed before closing listener)* |
| `SpawnAgent { name: String, role: AgentRole, parent_id: Option<AgentId>, system_prompt: String, token_budget: u64, max_context_tokens: Option<u32> /*8192*/, priority: Option<u8> /*100*/, initial_scopes: Vec<CapabilityScope>, path_bounds: Option<Vec<PathBuf>>, ttl_secs: Option<u64> /*3600*/ }` | `AgentSpawned { agent: AgentInfo, capabilities: Vec<CapabilityRecord> }` |
| `ListAgents` | `AgentList(Vec<AgentInfo>)` |
| `InspectAgent { agent_id: AgentId }` | `AgentInspected { agent: AgentInfo, capabilities: Vec<CapabilityRecord>, vcm: VcmInspectInfo }` |
| `PauseAgent { agent_id: AgentId }` | `AgentUpdated(AgentInfo)` |
| `ResumeAgent { agent_id: AgentId }` | `AgentUpdated(AgentInfo)` |
| `KillAgent { agent_id: AgentId }` | `AgentsKilled { terminated_agents: Vec<AgentId>, revoked_caps: Vec<CapId> }` |
| `Ask { agent_id: AgentId, prompt: String, max_steps: Option<u32> /*8*/, recall_query: Option<String>, recall_k: Option<usize> /*5*/ }` | `AskResult { outcome: AskOutcome, answer: Option<String>, steps_taken: u32, tokens_used: u64, budget_remaining: u64 }` |
| `CapGrant { agent_id: AgentId, scope: CapabilityScope, ttl_secs: Option<u64> /*3600*/ }` | `CapGranted(CapabilityRecord)` |
| `CapAttenuate { parent_cap_id: CapId, target_agent_id: AgentId, scope: CapabilityScope, ttl_secs: Option<u64> /*3600*/ }` | `CapGranted(CapabilityRecord)` |
| `CapRevoke { cap_id: CapId }` | `CapRevoked { revoked_ids: Vec<CapId> }` |
| `CapList { agent_id: Option<AgentId> }` | `CapList(Vec<CapabilityRecord>)` |
| `FsRead { agent_id: AgentId, cap_id: CapId, rel_path: String }` | `FsReadResult { content_utf8: String, bytes: usize }` |
| `FsWrite { agent_id: AgentId, cap_id: CapId, rel_path: String, content_utf8: String }` | `FsWriteResult { bytes: usize }` |
| `Exec { agent_id: AgentId, cap_id: CapId, bin: String, args: Vec<String>, timeout_ms: Option<u64> /*30_000*/ }` | `ExecResult { exit_code: i32, stdout: String, stderr: String, timed_out: bool, stdout_truncated: bool, stderr_truncated: bool }` |
| `SemFsIndex { root_path: PathBuf }` | `SemFsIndexed { files_scanned: u64, files_updated: u64, files_skipped: u64, files_removed: u64 }` |
| `SemFsQuery { agent_id: AgentId, query: String, top_k: Option<usize> /*10*/ }` | `SemFsQueryResult { hits: Vec<SemFsHit> }` |
| `VcmInspect { agent_id: AgentId }` | `VcmInspected(VcmInspectInfo)` |
| `VcmFaultIn { agent_id: AgentId, page_id: PageId }` | `VcmFaultedIn { page: VcmPageInfo }` |
| `SubscribeEvents { after_seq: u64, limit: Option<usize> /*50*/ }` | `Events { events: Vec<KernelEvent>, dropped_before_seq: Option<u64> }` |
| `AuditTail { limit: Option<usize> /*50*/ }` | `AuditEntries(Vec<AuditEntryView>)` |
| `AuditVerify` | `AuditVerified(AuditVerifyResult)` |

#### Inference Structs (`crates/aether-kernel/src/infer.rs`)

```rust
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolDefinition { pub name: String, pub description: String, pub parameters_schema: serde_json::Value }

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCallRequest { pub call_id: String, pub name: String, pub arguments: serde_json::Value }

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InferenceMessage {
    pub role: MessageRole,
    pub content: String,
    pub tool_calls: Option<Vec<ToolCallRequest>>,
    pub tool_call_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FinishReason { Stop, ToolCalls, Length }

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InferenceRequest {
    pub model: String,
    pub messages: Vec<InferenceMessage>,
    pub tools: Vec<ToolDefinition>,
    pub max_tokens: u32,
    pub temperature: f32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InferenceResponse {
    pub content: Option<String>,
    pub tool_calls: Vec<ToolCallRequest>,
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
    pub finish_reason: FinishReason,
}
```

#### Exhaustive Error Mapping Table

| Source Error | `ErrorCode` | Critical Audit? | CLI Exit Code |
| :--- | :--- | :---: | :---: |
| `KernelError::InvalidInput` / `SystemPromptTooLarge` / `PageTooLarge` / non-UTF-8 `FsRead` | `InvalidRequest` | No | `1` |
| `KernelError::AgentNotFound` / `CapNotFound` / `PageNotFound` / `SandboxError::NotFound` | `NotFound` | No | `1` |
| `SandboxError::PermissionDenied` | `PermissionDenied` | `SandboxDenied` | `3` |
| `KernelError::CapabilityDenied` / `CapabilityExpired` / wrong cap owner or scope variant | `CapabilityDenied` | `SandboxDenied` | `3` |
| `KernelError::CapabilityRevoked` | `CapabilityRevoked` | `SandboxDenied` | `3` |
| `KernelError::AttenuationViolation` / Goldfish write/exec/escalation | `AttenuationViolation` | `SandboxDenied` | `3` |
| `SandboxError::PathEscape` / `BinNotAllowed` / `NonRegularFile` / `SizeLimitExceeded` / protected path | `SandboxDenied` | `SandboxDenied` | `3` |
| `SandboxError::Unavailable` / `KernelUnsupported` | `SandboxUnavailable` | `SandboxDenied` | `3` |
| `KernelError::BudgetPreempted` | `BudgetPreempted` | `BudgetPreempted` | `1` |
| `KernelError::AgentNotReady` / `InvalidTransition` / `MaxAgentsReached` | `AgentNotReady` | No | `1` |
| `KernelError::InferenceFailed` / `CassetteMiss` / `Storage` / `SandboxError::Cancelled` / `Io` | `Internal` | No | `1` |
| CLI usage/parse error (Clap) | — | — | `2` |
| Daemon UDS connect failure / socket missing | — | — | `4` |

`AuditVerify { valid: false }` returns exit code `1` (while still printing the formatted report/JSON); non-zero `ExecResult.exit_code` prints the result and exits `0` (the syscall itself succeeded). Errors with `--json` print `ProtocolError` JSON to **stderr**; success prints `ResponsePayload` JSON to **stdout**.

#### `aether` CLI Subcommand & Table Specification (`crates/aether-cli`)

Global flags (`#[arg(long, global = true)]`): `--socket <PATH>` (env `AETHER_SOCKET`), `--state-dir <PATH>` (env `AETHER_STATE_DIR`), `--json`.

| Subcommand | Exact Arguments & Flags | Human Output Format |
| :--- | :--- | :--- |
| `ping` | *(none)* | Key-value lines (`VERSION`, `PID`, `PROVIDER`, `UPTIME_MS`, `AGENTS`) |
| `agent spawn` | `--name <STR> --role <elephant\|goldfish> [--parent <UUID>] [--system-prompt <STR> (default "")] [--token-budget <U64> (default 4096)] [--max-context <U32> (default 8192)] [--priority <U8> (default 100)] [--ttl-secs <U64> (default 3600)] [--fs-read <PATH>]... [--fs-write <PATH>]... [--semfs-query <PATH>]... [--infer-max-tokens <U32>] [--scope-json <JSON>]... [--path-bound <PATH>]...` | Key-value summary (`AGENT_ID`, `NAME`, `ROLE`, `STATE`, `CAPS`) |
| `agent list` | *(none)* | Table: `ID \| NAME \| ROLE \| PARENT \| STATE \| BUDGET \| PRIORITY` |
| `agent inspect` | `<AGENT_ID>` | Agent summary + Cap table + VCM stats |
| `agent pause` / `resume` / `kill` | `<AGENT_ID>` | Updated state or terminated/revoked counts |
| `ask` | `<AGENT_ID> <PROMPT> [--max-steps <U32>] [--recall-query <STR>] [--recall-k <USIZE>]` | Outcome header + answer text + token usage footer |
| `cap grant` | `<AGENT_ID> --scope-json <JSON> [--ttl-secs <U64>]` (also accepts convenience flags `--fs-read <PATH>`, `--fs-write <PATH>`, `--semfs-query <PATH>`, `--infer-max-tokens <U32>`) | Key-value (`CAP_ID`, `OWNER`, `SCOPE`, `EXPIRES_AT_MS`) |
| `cap attenuate` | `<PARENT_CAP_ID> --to <AGENT_ID> --scope-json <JSON> [--ttl-secs <U64>]` | Key-value (`CAP_ID`, `PARENT`, `OWNER`, `SCOPE`, `EXPIRES_AT_MS`) |
| `cap revoke` | `<CAP_ID>` | `REVOKED_COUNT` + revoked IDs |
| `cap list` | `[--agent <AGENT_ID>]` | Table: `CAP_ID \| OWNER \| PARENT \| SCOPE \| REVOKED \| EXPIRES_AT_MS` |
| `fs read` | `<AGENT_ID> --cap <CAP_ID> <REL_PATH>` | Raw UTF-8 content to stdout |
| `fs write` | `<AGENT_ID> --cap <CAP_ID> <REL_PATH> (--content <STR> \| --stdin)` | `WROTE <BYTES> bytes` |
| `exec` | `<AGENT_ID> --cap <CAP_ID> [--timeout-ms <U64>] -- <BIN> [ARGS...]` | Exit code header + stdout/stderr blocks |
| `semfs index` | `<ROOT_PATH>` | `SCANNED`, `UPDATED`, `SKIPPED`, `REMOVED` |
| `semfs query` | `<AGENT_ID> <QUERY> [--top-k <USIZE> (default 10)]` | Table: `SCORE \| NS \| PATH \| CHUNK \| SNIPPET` |
| `vcm inspect` | `<AGENT_ID>` | Zone token summary + Table: `PAGE_ID \| ZONE \| SEQ \| ROLE \| TOKENS \| EVICTED \| PREVIEW` |
| `vcm fault-in` | `<AGENT_ID> <PAGE_ID>` | Faulted page summary |
| `events` | `[--after-seq <U64> (default 0)] [--limit <USIZE> (default 50)]` | Table: `SEQ \| TIMESTAMP_MS \| KIND \| AGENT_ID \| DETAIL` |
| `audit tail` | `[--limit <USIZE> (default 50)]` | Table: `SEQ \| TIMESTAMP_MS \| TYPE \| AGENT_ID \| UID \| HASH_PREFIX` |
| `audit verify` | *(none)* | `VALID`, `CHECKED`, `FIRST_CORRUPT_SEQ`, `REASON` |
| `daemon shutdown` | *(none)* | `Daemon shutdown acknowledged` |

### Implementation Phasing & Checkpoints

*   **Phase 1**: Workspace `Cargo.toml` + `aether-proto` + `aether-sandbox`. Checkpoint: `cargo test -p aether-proto -p aether-sandbox`.
*   **Phase 2**: `aether-kernel`. Checkpoint: `cargo test -p aether-kernel`.
*   **Phase 3**: `aetherd` (lib + binary + unit tests). Checkpoint: `cargo test -p aetherd --lib`.
*   **Phase 4**: `aether-cli` + `crates/aetherd/tests/e2e_os.rs` + `crates/aether-cli/tests/e2e_cli.rs`. Checkpoint: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`.

### Target Files to Create/Modify (Exact 31-File Allowlist)

1.  **`Cargo.toml`** *(Create)* — Workspace root (`resolver = "2"`, `edition = "2021"`, 5 member crates, verified `[workspace.dependencies]`).
2.  **`crates/aether-proto/Cargo.toml`** *(Create)* — Deps: `serde`, `serde_json`, `thiserror`, `uuid`, `tokio` (`io-util`). Dev-deps: `tokio` (`macros`, `rt`).
3.  **`crates/aether-proto/src/lib.rs`** *(Create)* — Exports `codec`, `syscall`, `types`, and `MAX_FRAME_BYTES`.
4.  **`crates/aether-proto/src/types.rs`** *(Create)* — Exact domain structs/enums above + serde round-trip unit tests.
5.  **`crates/aether-proto/src/syscall.rs`** *(Create)* — Exact `RequestEnvelope`, `ResponseEnvelope`, `SyscallRequest`, `ResponsePayload`, `ProtocolError`.
6.  **`crates/aether-proto/src/codec.rs`** *(Create)* — `MAX_FRAME_BYTES = 1_048_576`, `CodecError`, `encode_frame`, `decode_frame`, async `read_frame`/`write_frame` + unit tests (empty frame, oversized reject before alloc, clean EOF vs truncated EOF).
7.  **`crates/aether-sandbox/Cargo.toml`** *(Create)* — Deps: `thiserror`, `libc`, `tracing`, `tokio` (`macros`, `process`, `time`, `io-util`), `tokio-util`, `uuid`. Dev-deps: `tempfile`, `tokio` (`rt-multi-thread`).
8.  **`crates/aether-sandbox/src/lib.rs`** *(Create)* — Exports `bwrap`, `openat2`, and `SandboxError { PathEscape, NotFound, PermissionDenied, SizeLimitExceeded, NonRegularFile, KernelUnsupported, Unavailable, BinNotAllowed, Cancelled, Io }`.
9.  **`crates/aether-sandbox/src/openat2.rs`** *(Create)* — `open_confined_dir`, `validate_rel_path`, `read_confined_file` (`O_NONBLOCK` + `S_ISREG` + `take(max + 1)`), `write_confined_file` (atomic tmp+`renameat`+`fsync`), `mode = 0` on non-`O_CREAT` + unit tests (traversal, root symlink, leaf symlink, FIFO non-blocking rejection, size cap, nested write).
10. **`crates/aether-sandbox/src/bwrap.rs`** *(Create)* — `BwrapSpec`, `BwrapOutput { exit_code, stdout, stderr, timed_out, stdout_truncated, stderr_truncated }`, `build_bwrap_args`, `run_sandboxed` (`openat2` bind validation, `--size 67108864 --tmpfs /tmp`, `--cap-drop ALL`, `pre_exec` rlimits, concurrent stdout/stderr drain, kill+wait on timeout/cancel) + unit tests.
11. **`crates/aether-kernel/Cargo.toml`** *(Create)* — Deps: `aether-proto`, `serde`, `serde_json`, `thiserror`, `uuid`, `sha2`, `hex`, `tokio` (`sync`, `time`), `tokio-util`, `tracing`. Dev-deps: `tokio` (`macros`, `rt-multi-thread`). Zero filesystem I/O deps.
12. **`crates/aether-kernel/src/lib.rs`** *(Create)* — Exports `cap`, `infer`, `ipc`, `sched`, `vcm`, `KernelError`, and cohesive `Kernel` facade enforcing protected-path denylist, Goldfish spawn/post-spawn invariants, child budget escrow/refund, cascading kill/revoke, and `resolve_tool_cap()` + coupled invariant unit tests.
13. **`crates/aether-kernel/src/cap.rs`** *(Create)* — `CapabilityTable`, `scope_is_subset`, `is_goldfish_allowed_scope`, `attenuate_goldfish_readonly`, per-`CapId` child `CancellationToken`, cascading `revoke_cascade` + unit tests.
14. **`crates/aether-kernel/src/vcm.rs`** *(Create)* — `estimate_tokens`, `VcmPage` (with `tool_calls`, `tool_call_id`, `tool_group_id`), `ContextSwapStore` trait, `InMemorySwapStore`, `VcmManager` (3-zone layout, Zone 2 in-memory only, atomic tool-group eviction, `fault_in` fresh Zone 2 `PageId`, `PageTooLarge` guard) + unit tests.
15. **`crates/aether-kernel/src/sched.rs`** *(Create)* — `Scheduler` (7-state transition validator, child budget escrow/refund, `pause`/`resume`/`kill_cascade`) and FIFO `TurnGate` (`Arc<Semaphore>`) + unit tests.
16. **`crates/aether-kernel/src/ipc.rs`** *(Create)* — Lean ephemeral `KernelEventBus` (bounded `VecDeque<KernelEvent>` of `256` entries + `seq` starting at `1` + `dropped_before_seq` tracking) + unit tests.
17. **`crates/aether-kernel/src/infer.rs`** *(Create)* — `InferenceProvider` trait, `CassetteStore` trait, `InMemoryCassetteStore`, `DeterministicProvider` (balanced-brace directive parser), `CassetteProvider` (canonical SHA-256 hash) + unit tests.
18. **`crates/aetherd/Cargo.toml`** *(Create)* — Deps: `aether-proto`, `aether-sandbox`, `aether-kernel`, `tokio` (`rt-multi-thread`, `macros`, `net`, `io-util`, `sync`, `time`, `signal`, `process`), `tokio-util`, `serde`, `serde_json`, `thiserror`, `uuid`, `sha2`, `hex`, `rusqlite` (`bundled`), `clap` (`derive`), `tracing`, `tracing-subscriber` (`env-filter`), `reqwest` (`default-features = false`, `json`, `rustls`), `libc`. Dev-deps: `tempfile`.
19. **`crates/aetherd/src/lib.rs`** *(Create)* — Exports `audit`, `daemon`, `lock`, `openai`, `semfs`, `state`, `ProviderConfig` (`Deterministic`, `Cassette { dir, mode, inner: Box<ProviderConfig> }`, `OpenAi { base_url, api_key, model }`), `FileCassetteStore`, `DaemonConfig`, `DaemonHandle`, `open_sqlite_0600`, and `pub async fn start_daemon(config: DaemonConfig) -> Result<DaemonHandle, daemon::DaemonError>`.
20. **`crates/aetherd/src/main.rs`** *(Create)* — CLI args (`--state-dir`, `--socket`, `--provider <auto|deterministic|openai|cassette>` default `auto`, `--cassette-dir`, `--cassette-mode` default `replay`, `--max-concurrent-turns` default `4`, `--bwrap-bin` default `/usr/bin/bwrap`), sets `umask(0o077)`, resolves `auto` (`OpenAi` if `AETHER_LLM_BASE_URL` non-empty else `Deterministic`), runs `start_daemon`, handles `SIGTERM`/`SIGINT`.
21. **`crates/aetherd/src/lock.rs`** *(Create)* — `InstanceLock` (`flock(LOCK_EX | LOCK_NB)`, `0o600`, writes PID, never unlinks on `Drop`) + unit tests.
22. **`crates/aetherd/src/audit.rs`** *(Create)* — Dedicated MPSC writer thread (`synchronous = FULL`, `Flush` barrier before `tail`/`verify_chain`, deterministic length-prefixed column hashing, contiguous `seq` check, post-commit state advance) + unit tests.
23. **`crates/aetherd/src/state.rs`** *(Create)* — `StateStore` (`synchronous = FULL`, `agents`/`capabilities`/`vcm_pages` DDL, `ContextSwapStore` impl, `reconcile_on_startup`) + unit tests.
24. **`crates/aetherd/src/semfs.rs`** *(Create)* — `SemFsStore` (separate read/write WAL connections, `SemFsIndexStats`, ignore filter, SHA-256 delta, `1024/128` chunking, `hashed-ngram-v1` 256-dim embedder, pre-ranking capability-filtered FTS5 `bm25 ASC` + cosine RRF, `vcm:` cleanup on kill) + unit tests.
25. **`crates/aetherd/src/openai.rs`** *(Create)* — `OpenAiCompatProvider` (`10s` connect / `120s` total timeout, `4 MiB` body cap, non-loopback `http://` guard, optional Bearer header, stringified `tool_calls` JSON parse) + unit tests.
26. **`crates/aetherd/src/daemon.rs`** *(Create)* — Thin UDS accept loop (`max_connections = 64`, `SO_PEERCRED` EUID check, `30s` frame I/O timeout, `sun_path <= 107` check), `Arc<Mutex<Kernel>>` (never held across `.await`), `spawn_blocking` wrappers for SQLite/`openat2`, RAII `TurnGuard`, write-ahead persistence order, `DaemonShutdown` `Ack`-before-stop.
27. **`crates/aetherd/tests/e2e_os.rs`** *(Create)* — Offline black-box E2E tests covering CUJs 1–4 plus `aetherd` binary `SIGTERM` + single-instance lock test using `env!("CARGO_BIN_EXE_aetherd")`.
28. **`crates/aether-cli/Cargo.toml`** *(Create)* — `[[bin]] name = "aether"`. Deps: `aether-proto`, `clap` (`derive`), `serde`, `serde_json`, `thiserror`, `uuid`, `tokio` (`rt`, `macros`, `net`, `io-util`). Dev-deps: `aetherd`, `tempfile`, `tokio` (`rt-multi-thread`).
29. **`crates/aether-cli/src/main.rs`** *(Create)* — `#[tokio::main(flavor = "current_thread")]`, Clap CLI matching table above, UDS client (`sun_path <= 107`), exact exit codes (`0`, `1`, `2`, `3`, `4`).
30. **`crates/aether-cli/src/format.rs`** *(Create)* — `format_response`, `format_error`, exact ASCII column tables + `--json` formatter + unit tests.
31. **`crates/aether-cli/tests/e2e_cli.rs`** *(Create)* — CUJ 5 black-box CLI E2E test spawning `aetherd::start_daemon` in-process and executing `env!("CARGO_BIN_EXE_aether")` (`ping`, `agent spawn`, `agent list`, `agent list --json`, exit codes).

### Verification Plan

All commands run offline with zero network access:

*   **Formatting**: `cargo fmt --all -- --check`
*   **Static Analysis & Linting**: `cargo clippy --workspace --all-targets -- -D warnings`
*   **Unit + E2E Test Suite**: `cargo test --workspace`
*   **Five Offline E2E Invariants (`e2e_os.rs` + `e2e_cli.rs`)**:
    1.  `openat2` root/leaf symlink & traversal denial, FIFO non-blocking denial, `bwrap` host secret isolation, and protected-path denylist (CUJ 1).
    2.  `Elephant` -> `Goldfish` empty-history read-only spawn with budget escrow, post-spawn Goldfish escalation denial, cross-agent `CapId` replay rejection, cascading revocation, and token-budget preemption (CUJ 2).
    3.  3-zone VCM atomic tool-group eviction, in-memory Zone 2 fault-in preserving Zone 0+1 prefix, and daemon restart persistence + `Inferring`/`WaitingTool` -> `Interrupted` crash recovery (CUJ 3).
    4.  `SemFS` ignore filter, SHA-256 delta indexing, pre-ranking `FsRead ∩ SemFsQuery` capability filtering (even with >50 unauthorized chunks), end-to-end `Ask` tool-call loop without `CapId`s in prompts, and SHA-256 `audit.db` tamper detection (CUJ 4).
    5.  `aether` CLI human tables + `--json` over UDS (`e2e_cli.rs`), `flock` single-instance lock enforcement, and compiled `aetherd` binary `SIGTERM` clean shutdown (`e2e_os.rs`) (CUJ 5).

--------------------------------------------------------------------------------

*Drafted with EGM*
