# AetherOS v2.0 Concepts Brief

*   **Author:** Jitheswar
*   **Date:** 2026-12-31
*   **Status:** Finalized (Frozen into [aether-os-v2.md](./aether-os-v2.md) — see [v2_04_resolution.md](./reviews/v2_04_resolution.md))
*   **Target Spec:** [aether-os-v2.md](./aether-os-v2.md)

--------------------------------------------------------------------------------

## 1. Starting Point (v1.0 Baseline)

AetherOS v1.0 delivered a hardened single-workstation AI-OS daemon across five acyclic Rust crates (`aether-proto`, `aether-sandbox`, `aether-kernel`, `aetherd`, `aether-cli`) with zero new external Cargo dependencies:

*   Kernel-grade subprocess confinement (`openat2`, `bwrap --unshare-all --unshare-user --disable-userns --cap-drop ALL`, 53-instruction x86_64 cBPF seccomp filter, `systemd-run --user --scope` cgroup v2 limits, composed startup probe).
*   Protocol v2 with two-phase `RawRequestHeader` version checking, `Net` (GET/HEAD only), `SemFsWrite`, and `Delegate` (Goldfish-only) capability scopes.
*   SSRF-proof brokered HTTP egress (`SsrfSafeResolver`, manual redirect re-validation, `512 KiB` body cap).
*   Single-child `DelegateGoldfish` orchestration, lock-free `MonotonicClock`, adaptive in-memory BPE token calibration, `OpenAiCompatProvider` retry/circuit-breaker, and `Notify`-driven `SubscribeEvents`.
*   SQLite `user_version = 1` migrations, online `VACUUM INTO` backups, RFC 2104 HMAC-SHA256 audit checkpoints, `0o600` JSON config, JSON logs, `doctor`, and a `systemd --user` unit.

Four gaps block multi-agent coordination and full day-2 operability:

1.  **No multi-agent coordination primitive or parallel fan-out**: Elephants can only invoke one synchronous `DelegateGoldfish` child at a time (`handle_delegate_goldfish`). There is no capability-gated shared message board for coordinating multiple agents, no `@mention` routing, no reactive long-poll board read, and no parallel fan-out (`DelegateSwarm`) with shared cancellation and atomic cleanup.
2.  **FIFO turn scheduling and Goldfish-only delegation**: `TurnGate` uses a plain FIFO Tokio semaphore, so high-priority interactive turns sit behind low-priority background turns (and a naive priority queue would starve low-priority agents). `Delegate.allow_roles` is restricted to `[Goldfish]`, blocking bounded hierarchical Elephant-to-Elephant delegation with depth limits.
3.  **Read-only HTTP egress only**: `CapabilityScope::Net` only allows `GET`/`HEAD`, so Elephants cannot call allowlisted webhook/API endpoints (`POST`/`PUT`/`PATCH`/`DELETE`) through the SSRF-proof broker.
4.  **Backup creation without verification or restore**: `aetherd` creates `VACUUM INTO` backups with SHA-256 manifests (`DaemonBackup`), but operators have no built-in way to verify manifest checksums, SQLite integrity, and audit chain/HMAC anchoring—online or offline—or restore a backup safely into a state directory.

--------------------------------------------------------------------------------

## 2. Design Lens

*   **Preserve the 5-crate acyclic architecture**: Keep `aether-proto` and `aether-sandbox` dependency-free leaf crates, `aether-kernel` pure (zero filesystem/network I/O), `aetherd` as the async/IO adapter with `std::sync::Mutex<Kernel>` never held across `.await` or `spawn_blocking`, and `aether-cli` as a thin UDS client (no `aetherd`/`rusqlite` runtime deps).
*   **Zero new external Cargo dependencies**: Bump workspace crate versions `1.0.0 -> 2.0.0` only. Reuse `tokio::sync::{Notify, oneshot, Mutex}`, `tokio::task::JoinSet`, `sha2::Sha256`, `rusqlite`, `reqwest`, `serde`, `serde_json`, `uuid`, and `clap`.
*   **Fail closed everywhere**:
    *   Mutating HTTP methods (`POST`/`PUT`/`PATCH`/`DELETE`) are opt-in via `Net.allowed_methods` (default `[Get, Head]`), forbidden for Goldfish, capped at `256 KiB` request bodies, and reject any `3xx` redirect with `ErrorCode::SandboxDenied`.
    *   Swarm boards enforce explicit `CapabilityScope::BoardAccess { swarm_id, can_read, can_post }`, member/post/byte caps, and write-ahead SQLite persistence.
    *   Elephant-to-Elephant delegation enforces `MAX_DELEGATION_DEPTH = 4` with cycle-safe parent traversal.
    *   `verify_backup_dir` fails closed on symlinks, missing/extra manifest files, SHA-256/byte mismatches, failed `PRAGMA quick_check`, unsupported schema versions, and broken audit chains/HMACs. `restore_backup_dir` acquires `DaemonLock` before writing and refuses to overwrite existing DBs without `--force`.
*   **Backward compatibility with v0.1 and v1.0**:
    *   Wire `PROTOCOL_VERSION = 3`, accepting `1..=3` via two-phase `RawRequestHeader` (rejecting `0` or `> 3`).
    *   Existing v1.0 `CapabilityScope::Net` JSON without `allowed_methods` deserializes as `[Get, Head]`.
    *   Existing `MetricsSnapshot` JSON without v2.0 fields deserializes with `0` defaults.
    *   `state.db` migrates losslessly `user_version = 0 -> 1 -> 2` and `1 -> 2`; versions `< 0` or `> 2` fail closed read-only before WAL open.

--------------------------------------------------------------------------------

## 3. Analysis (Inventive Transforms & Trade-Offs)

1.  **Cancel-Safe Priority `TurnGate` Without Starvation**
    *   *Trade-off*: Priority scheduling risks starving low-priority agents during bursts of high-priority turns; using a raw Tokio `Notify` + `Mutex` queue risks losing permits when an awaiting `Future` is dropped on cancellation or timeout.
    *   *Resolution*: Guard queue state with a `std::sync::Mutex` (never held across `.await`). Each queued waiter registers a `tokio::sync::oneshot::Sender<()>` with `(base_priority, enqueued_seq, dispatched_ahead)`. On every release, the gate bumps effective priority by `+1` for every `AGING_THRESHOLD = 4` dispatches served ahead of a waiter (clamped at `255`), pops the highest effective priority, and tries `tx.send(())`. If the waiter future was already dropped (`Err`), the loop discards it and immediately tries the next waiter—zero permit leaks. When `TurnPermit` is dropped, it releases the slot immediately (or decrements `in_flight` if the queue is empty).
2.  **Nested `DelegateSwarm` Without `TurnGate` Deadlock**
    *   *Trade-off*: A top-level `DelegateSwarm` running `N` concurrent Goldfish workers must respect `max_concurrent_turns`, yet a `delegate_swarm` tool called inside an active `Ask` turn already holds one `TurnPermit`; acquiring `N` permits would deadlock when `max_concurrent_turns < N + 1`.
    *   *Resolution*: Top-level `DelegateSwarm` acquires exactly one `TurnPermit` at `parent.priority`; nested `delegate_swarm` reuses the parent's permit (`acquire_turn_gate = false` for workers). All spawned workers execute concurrently inside a `tokio::task::JoinSet` (bounded to `1..=8` tasks per call) sharing `delegate_cap_token` and `parent_turn_token`. Every spawned worker is unconditionally terminated, revoked, purged from VCM, marked inactive in any joined swarm, and refunded to parent on success, error, or cancellation.
3.  **Swarm Board IPC via Existing `Kernel` Write-Ahead Pattern**
    *   *Trade-off*: A separate message broker or database file adds locking and backup complexity.
    *   *Resolution*: Store `swarms`, `swarm_members`, and `swarm_posts` inside `state.db` (`user_version = 2`), so existing `VACUUM INTO` backups capture swarm state atomically alongside agents and capabilities. Mirror active swarms in pure `aether-kernel::swarm::SwarmManager` with per-swarm `Arc<Notify>` woken on every `commit_post` and `close_swarm`.
4.  **Mutating HTTP Without Blind Replay Risk**
    *   *Trade-off*: Allowing `POST`/`PUT`/`PATCH`/`DELETE` through `SsrfSafeResolver` unlocks API/webhook integrations, but HTTP `301`/`302`/`307`/`308` redirects could replay mutating bodies to unintended targets or downgrade methods.
    *   *Resolution*: Keep all SSRF checks (DNS resolution pinning, non-global IPv4/IPv6 blocklists, header stripping, body caps), require explicit `Net.allowed_methods` membership (never granted to Goldfish), cap request bodies at `256 KiB`, and reject any `3xx` response on mutating methods with `ErrorCode::SandboxDenied`.

--------------------------------------------------------------------------------

## 4. Goals vs. Non-Goals

### In-Scope Goals (v2.0)
*   Native capability-gated Swarm Board IPC (`SwarmId`, `CapabilityScope::BoardAccess`, `SwarmCreate/Join/Leave/Post/Read/List/Inspect/Close`, `KillAgent` auto-leave, `Notify` long-poll reads, `board_post`/`board_read` tools).
*   Concurrent fan-out `DelegateSwarm` (`1..=8` fresh-context Goldfish workers via `JoinSet`, optional board auto-join/post, shared cancellation, unconditional cleanup & refund, `delegate_swarm` tool).
*   Cancel-safe priority-weighted, starvation-free `TurnGate` (`AGING_THRESHOLD = 4`) and bounded Elephant-to-Elephant delegation (`MAX_DELEGATION_DEPTH = 4`).
*   Protocol v3 (`PROTOCOL_VERSION = 3`, backward-compatible `1..=3`), opt-in capability-gated HTTP mutations (`POST`/`PUT`/`PATCH`/`DELETE`, `<= 256 KiB`, Goldfish barred, fail-closed `3xx`), and online/offline backup verification & restore (`DaemonVerifyBackup`, `aetherd --verify-backup`, `aetherd --restore-from`).
*   `state.db` `user_version = 2` migration (`0 -> 1 -> 2`, `1 -> 2`), 4 new Prometheus metrics, full `aether` CLI surface, and offline E2E verification.

### Out-of-Scope Non-Goals (Deferred Post-v2.0)
*   TCP/HTTP/gRPC control-plane listener (control plane remains UDS-only + `SO_PEERCRED`).
*   WebSockets, Server-Sent Events, or raw TCP/UDP sockets for agents.
*   Multi-user shared-host policy profiles or multi-node daemon clustering.
*   ANN vector index (HNSW/IVF) or local GPU model runtime embedded in `aetherd`.
*   Non-x86_64 seccomp filters (Linux x86_64 remains the target platform).

--------------------------------------------------------------------------------

## 5. Alternatives Weighed & Key Decisions

| Topic | Decision | Rejected Alternative & Why |
| :--- | :--- | :--- |
| Swarm Board storage | Tables inside `state.db` (`user_version = 2`) | Separate `swarm.db` (adds a 4th WAL file, extra lock ordering, and cross-DB backup skew) or in-memory only (loses board history across daemon restarts). |
| Parallel worker concurrency | `tokio::task::JoinSet` inside a single `TurnPermit` | Sequential loop (defeats parallel fan-out) or one `TurnPermit` per worker (deadlocks when `max_concurrent_turns < tasks.len()`). |
| Starvation prevention | Aging bump `+1` per `AGING_THRESHOLD = 4` dispatches served ahead | Strict static priority queue (starves low-priority agents indefinitely) or plain FIFO semaphore (ignores `AgentInfo.priority`). |
| Mutating HTTP redirects | Reject any `3xx` response with `SandboxDenied` | Following redirects with the original body/method (risks cross-origin replay and double-mutation). |
| Backup restore safety | Refuse running daemon via `DaemonLock`, verify before write, require `--force` to overwrite | Overwriting live WAL files (corrupts active daemon state) or restoring unverified tarballs. |
| Elephant-to-Elephant delegation | Explicit `allow_roles: [Elephant]` + `MAX_DELEGATION_DEPTH = 4` | Unlimited recursion (fork-bomb and budget fragmentation) or keeping Goldfish-only (blocks coordinator sub-teams). |
