# AetherOS v0.1 — Concepts Brief

*   **Author:** Jitheswar
*   **Date:** 2026-12-31
*   **Status:** Finalized (Frozen into [docs/designs/aether-os.md](./docs/designs/aether-os.md) — see [05_resolution.md](./docs/designs/reviews/05_resolution.md))

--------------------------------------------------------------------------------

## Overview & Root Problem

AI agents today run as ad-hoc scripts directly on top of general-purpose operating systems. Those operating systems isolate human users and traditional UNIX processes, not autonomous model-driven agents. As a result, current agent runtimes suffer from four structural failures:

1.  **Ambient host privilege**: Any script invoking a tool inherits the invoking user's full filesystem, network, and process permissions. A prompt injection or buggy tool call can read SSH keys, traverse symlinks out of a workspace, hang host threads on named pipes, or exfiltrate credentials.
2.  **Unbounded memory and compute consumption**: Agents accumulate context without paging discipline, rewrite earlier prompt prefixes (destroying LLM KV-cache reuse), and run unbounded inference loops without token budgets, child budget escrow, or cooperative preemption.
3.  **No kernel-enforced delegation or revocation**: Spawning a sub-agent (for example, an independent reviewer) relies on convention rather than OS enforcement. There is no guarantee that a child starts with an empty conversation history or strictly narrower read-only rights, and revoking a parent does not cascade to its children.
4.  **No deterministic offline verification**: Coupling agent orchestration tightly to live remote LLM APIs prevents repeatable CI verification of isolation, memory paging, scheduling, and audit integrity.

AetherOS v0.1 addresses these root causes as a user-space AI-first OS layer in Rust on Linux x86_64. It puts a single local daemon (`aetherd`) in charge of capability enforcement, process and filesystem confinement, virtual context memory (VCM), cooperative token-budgeted scheduling, capability-gated semantic indexing, and tamper-evident auditing.

--------------------------------------------------------------------------------

## Analysis From the Three-Lens EGM Brainstorm

### 1. Design Lens (`egm-design`)

*   **Kernel-held capability handles instead of bearer tokens**: Signed bearer tokens passed into prompts can be exfiltrated by prompt injection and replayed by another agent. Instead, `aether-kernel`'s `Kernel` facade holds the authoritative `CapabilityTable` in memory (persisted to `state.db`), resolves LLM tool calls internally against the caller's active capabilities (so raw `CapId`s never enter prompts), enforces a protected-path denylist blocking binds overlapping `state_dir`/`socket_path`, and authenticates local UDS callers using Linux kernel `SO_PEERCRED` UID verification.
*   **Fail-closed confinement (`bwrap` + `openat2`)**: String-based path checks before `std::fs::open` are vulnerable to TOCTOU symlink races, and blocking opens on FIFOs can hang the daemon. All confined file reads and writes open both `root` and leaf via Linux `openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS` + `O_NONBLOCK` before `fstat` regular-file verification, and all subprocess execution runs inside `bubblewrap` (`bwrap`) with `--unshare-all --cap-drop ALL --size 67108864 --tmpfs /tmp --die-with-parent --new-session`. If `bwrap` or `openat2` is unavailable, the call fails closed rather than downgrading to unsandboxed host execution.
*   **Three decoupled SQLite WAL databases**: Putting high-frequency audit writes, mutable agent/capability state, and semantic full-text/vector indexing into one SQLite file causes single-writer lock contention. Splitting into `audit.db` (single MPSC writer actor with `synchronous = FULL` and SHA-256 hash chaining), `state.db` (`synchronous = FULL`; agent lifecycle, capability tree, Zone 0/1 VCM pages, startup crash reconciliation), and `semfs.db` (FTS5 + hashed-ngram vector sidecar with pre-ranking capability filtering) isolates write traffic and failure domains.
*   **Three-zone KV-cache-friendly VCM layout**: Inserting retrieved snippets at the top of a prompt or mutating earlier turns invalidates LLM KV-cache prefixes. VCM enforces a strict `[PinnedSystem | AppendOnlyHistory | EphemeralRecall]` layout (with Zone 2 strictly in memory) with 12% safety headroom and atomic tool-group eviction to `state.db` so system and history prefixes stay byte-stable across turns and daemon restarts.
*   **Locked-down execution model**: The daemon drives multi-step agent turns over Tokio using per-agent and per-`CapId` `CancellationToken`s over a Unix Domain Socket (UDS) control plane only, offloading all SQLite and `openat2` I/O to `spawn_blocking`.

### 2. Zoom-Out Lens (`egm-zoom-out`)

*   **Workspace collapsed from 10 crates to 5 acyclic crates**: Early sketches split every subsystem into separate crates with heavy glue code. Zooming out collapsed them into 5 acyclic crates:
    1.  `aether-proto` — wire types, capability grammar, syscall RPC envelopes, and 4-byte length-prefixed JSON framing.
    2.  `aether-sandbox` — Linux `openat2` confined file I/O and fail-closed `bwrap` subprocess runner.
    3.  `aether-kernel` — cohesive `Kernel` facade owning pure in-process kernel subsystems (capability table & attenuation, 3-zone VCM, cooperative scheduler, lean lifecycle `KernelEventBus`, and pure `InferenceProvider` / `CassetteStore` traits).
    4.  `aetherd` — thin daemon adapter (UDS server with `SO_PEERCRED`, PID/flock lock, 3 SQLite WAL stores `audit.db`/`state.db`/`semfs.db`, `FileCassetteStore`, and `OpenAiCompatProvider`).
    5.  `aether-cli` — thin `aether` CLI binary outputting human-readable tables or `--json`.
*   **Dropped FUSE mount**: Implementing a kernel FUSE filesystem for semantic search adds mount lifecycle failures, deadlocks, and root/fusermount setup friction without solving the capability-gating problem. `semfs` is instead a daemon-owned SQLite FTS5 + vector sidecar.
*   **Dropped HTTP control plane**: Exposing an HTTP server widens the attack surface to localhost SSRF and DNS rebinding. UDS-only (`0600` permissions + `SO_PEERCRED`) gives kernel-verified caller identity with zero TCP listeners.
*   **Dropped interactive TUI/REPL shell**: A bespoke terminal UI adds rendering complexity and hurts automation. A composable `aether` CLI with human tables and `--json` works directly for both operators and scripts.
*   **Trimmed unexercised v0.1 YAGNI scopes**: Deferred unused `CapabilityScope::Net`, `CapabilityScope::SemFsWrite`, and agent-to-agent pub/sub to v0.2, keeping `ipc.rs` strictly as a bounded `KernelEventBus` for kernel lifecycle/audit events (`SubscribeEvents`), and kept `InferenceProvider` pure inside `aether-kernel` (extracting disk I/O behind `CassetteStore`).

### 3. Inventive Catalyst Lens (`egm-inventive-catalyst` / TRIZ)

Four engineering contradictions were resolved structurally rather than by compromise:

1.  **Security vs. Utility** -> *Capability-brokered ephemeral sandbox*: `bwrap` provides per-command namespace and mount isolation while `openat2` provides race-free file access strictly inside kernel-checked `CapId` roots. Agents get useful local tools without ambient host access.
2.  **Preemption vs. KV-Cache Atomicity** -> *Split control and inference planes with step-boundary yielding*: Cooperative turn steps yield at explicit boundaries and observe `CancellationToken` during in-flight inference or tool execution. Unfinished turns are discarded cleanly on cancellation or preemption so Zone 1 (`AppendOnlyHistory`) is never partially mutated.
3.  **Offline Verifiability vs. Real LLM Intelligence** -> *Narrow `InferenceProvider` trait + `DeterministicProvider` + SHA-256 `CassetteProvider`*: All OS invariants (sandboxing, capability attenuation, VCM eviction, budget preemption, SemFS filtering, audit chaining) are verified offline with zero network calls, while real models plug in through `OpenAiCompatProvider` or recorded cassettes.
4.  **POSIX Compatibility vs. Semantic Storage** -> *Sidecar semantic index pre-filtered by `FsRead ∩ SemFsQuery` capabilities*: Files stay untouched standard POSIX files on disk; `semfs.db` indexes chunks out-of-band and filters authorized `FsRead ∩ SemFsQuery` paths before lexical/vector ranking.

--------------------------------------------------------------------------------

## Goals vs. Non-Goals

### Goals

*   Enforce fail-closed process and filesystem confinement via `bwrap` and `openat2` with zero silent downgrade and protected-path denylist enforcement.
*   Make **Elephant vs. Goldfish isolation** a first-class OS primitive enforced by `aether-kernel` on spawn and post-spawn capability operations.
*   Enforce monotonic capability attenuation (`child ⊆ parent`, bounded TTL, escrowed child token budget) and immediate cascading parent-to-child revocation.
*   Provide KV-cache-friendly 3-zone VCM paging with atomic tool-group eviction, in-memory Zone 2 fault-in, and persistence across daemon restarts with startup crash recovery.
*   Provide fail-closed, capability-gated hybrid lexical + vector semantic search (`semfs.db`) over POSIX files and evicted `vcm:` pages.
*   Record every security-relevant syscall in a SHA-256 hash-chained `audit.db` (`synchronous = FULL`) with tamper verification.
*   Ship a single-binary daemon (`aetherd`) and composable CLI (`aether`) communicating strictly over UDS with `SO_PEERCRED` verification, verified end-to-end offline.

### Non-Goals

*   **Bare-metal kernel**: AetherOS v0.1 is a Linux x86_64 user-space OS layer, not a custom bootloader or ring-0 kernel.
*   **FUSE virtual filesystem mount**: No FUSE kernel driver or mounted semantic directory tree.
*   **HTTP / REST / gRPC control API**: No TCP or HTTP listener for daemon control; UDS only.
*   **Interactive TUI or custom REPL shell**: CLI subcommands with table and `--json` output only.
*   **Custom GPU model runtime**: No embedded CUDA/GGUF/llama.cpp inference engine; external OpenAI-compatible endpoints are accessed via `OpenAiCompatProvider`.
*   **Brokered egress (`Net`), agent-triggered SemFS indexing (`SemFsWrite`), and multi-tenant user isolation**: Deferred to v0.2; v0.1 targets a single Linux user workstation (`SO_PEERCRED` UID match).

--------------------------------------------------------------------------------

## Alternatives Weighed

*   **10-crate microservice-style workspace** — *Rejected by author*: Splitting every subsystem into separate crates creates repetitive type conversions, slow incremental builds, and unnecessary trait boilerplate with no independent deployment boundary. Collapsing to 5 acyclic crates keeps clear boundaries while minimizing glue.
*   **FUSE VFS for SemFS** — *Rejected by author*: Requires `fusermount`/kernel FUSE lifecycle management, introduces re-entrant deadlock risks when the daemon reads indexed files, and cannot natively map POSIX PIDs to per-agent `CapId` handles. A SQLite sidecar queried over UDS enforces capability checks directly.
*   **Dual HTTP + UDS control plane** — *Rejected by author*: Adds an HTTP server dependency, port management, CORS/CSRF/SSRF exposure, and token auth complexity for no local-workstation benefit. UDS with `0600` file permissions and `SO_PEERCRED` delegates caller authentication to the Linux kernel.
*   **Signed bearer tokens for capabilities** — *Rejected by author*: Any secret string visible to an agent can be leaked via prompt injection or tool stdout and replayed by another context. Kernel-held `CapId` handles bound to `owner_agent_id` (and resolved internally during LLM tool calls) prevent cross-agent replay.
*   **Bare-metal x86_64 kernel** — *Rejected by author*: Building hardware drivers, filesystems, networking, and GPU stacks from scratch would delay the actual AI-OS primitives indefinitely. Leveraging Linux namespaces, `openat2`, and SQLite WAL delivers verifiable containment immediately.

--------------------------------------------------------------------------------

## Key Decisions & Staging

### First-Class Primitive: Elephant vs. Goldfish Isolation

AetherOS embeds the Elephant-Goldfish Model (EGM) directly into `aether-kernel`'s `Kernel` facade via `AgentRole`:

*   **`AgentRole::Elephant`**: Stateful coordinator or long-lived worker. Retains persistent Zone 1 (`AppendOnlyHistory`) pages across turns and daemon restarts, may hold write/exec capabilities, and may spawn child agents.
*   **`AgentRole::Goldfish`**: Stateless fresh-context verifier or isolated sub-task worker (must have a parent). The kernel enforces two hard invariants on spawn AND post-spawn (`CapGrant`/`CapAttenuate`):
    1.  **Strictly empty history zone**: Zone 1 (`AppendOnlyHistory`) starts empty with zero inherited conversation history and zero access to the parent's `vcm:` swap namespace.
    2.  **Monotonically attenuated read-only capabilities**: Derived through `attenuate_goldfish_readonly()`, which strips `FsWrite` and `Exec`, bounds `FsRead` and `SemFsQuery` paths to subsets of the parent's paths (narrowed by optional `path_bounds`), enforces `child.expires_at_ms <= parent.expires_at_ms`, and escrows `child.token_budget_total` from `parent.remaining_budget()`.

### Implementation Staging

1.  **Stage 1 (`aether-proto` + `aether-sandbox`)**: Wire types, length-prefixed JSON codec, `openat2` confined file I/O (root + leaf no-symlink, `O_NONBLOCK` FIFO rejection, atomic writes), and fail-closed `bwrap` execution with rlimits.
2.  **Stage 2 (`aether-kernel`)**: Cohesive `Kernel` facade owning capability table (attenuation, protected-path denylist, cascading revocation), 3-zone VCM (in-memory Zone 2, atomic tool-group eviction), FIFO cooperative scheduler with budget escrow, lean `KernelEventBus`, and pure `InferenceProvider` / `CassetteStore` traits.
3.  **Stage 3 (`aetherd`)**: Single-instance PID/flock lock, `audit.db` MPSC hash-chained writer (`synchronous = FULL`), `state.db` persistence + startup crash recovery, `semfs.db` pre-ranking capability-filtered FTS5 + hashed-ngram RRF sidecar, `FileCassetteStore`, `OpenAiCompatProvider`, UDS server with `SO_PEERCRED` + `spawn_blocking`, and `start_daemon`.
4.  **Stage 4 (`aether-cli` + E2E Verification)**: Composable `aether` CLI with human tables and `--json`, plus black-box E2E tests in `crates/aetherd/tests/e2e_os.rs` and `crates/aether-cli/tests/e2e_cli.rs` covering all five Critical User Journeys offline.
