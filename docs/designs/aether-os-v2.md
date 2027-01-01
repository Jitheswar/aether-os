# AetherOS v2.0 Specification: Cooperative Multi-Agent Swarm OS

*   **Author:** Jitheswar
*   **Status:** Implemented (v2.0 — see [v2_04_resolution.md](./reviews/v2_04_resolution.md) & [v2_05_drift_report.md](./reviews/v2_05_drift_report.md))
*   **Date:** 2026-12-31
*   **Predecessor:** [AetherOS v1.0](./aether-os-v1.md) (workspace `1.0.0`, 129 passing tests, 0 warnings)
*   **Concepts Brief:** [AetherOS v2.0 Concepts Brief](./aether-os-v2-brief.md)

--------------------------------------------------------------------------------

## Overview

AetherOS v2.0 extends the hardened v1.0 single-workstation AI-OS layer into a cooperative multi-agent runtime across the existing five acyclic Rust crates (`aether-proto`, `aether-sandbox`, `aether-kernel`, `aetherd`, `aether-cli`). It bumps workspace crate versions from `1.0.0` to `2.0.0`, maintains wire and SQLite compatibility with v0.1 (`protocol_version = 1`, `user_version = 0`) and v1.0 (`protocol_version = 2`, `user_version = 1`), and introduces **zero new external Cargo dependencies**.

### v2.0 Core Invariants

1.  **Zero new external dependencies**: Only crates already locked in `Cargo.lock` may be referenced. `git diff Cargo.lock` must show only the 5 workspace package version bumps (`1.0.0 -> 2.0.0`).
2.  **Strictly acyclic 5-crate DAG**:
    *   `aether-proto` -> *(none)*
    *   `aether-sandbox` -> *(none)*
    *   `aether-kernel` -> `aether-proto`
    *   `aetherd` -> `aether-proto`, `aether-sandbox`, `aether-kernel`
    *   `aether-cli` -> `aether-proto`, `aether-sandbox` *(dev-dep only: `aetherd`)*
3.  **Short-lived kernel lock**: `std::sync::Mutex<Kernel>` is never held across `.await` or `spawn_blocking`.
4.  **Backward compatibility**:
    *   `PROTOCOL_VERSION = 3` (`v0.1 = 1`, `v1.0 = 2`, `v2.0 = 3`). Two-phase `RawRequestHeader` accepts `1..=3` and rejects `0` or `> 3` with `UnsupportedProtocolVersion`; server responses carry `protocol_version = 3`.
    *   v1.0 `CapabilityScope::Net` JSON without `allowed_methods` defaults to `[HttpMethod::Get, HttpMethod::Head]`.
    *   v1.0 `MetricsSnapshot` JSON without v2.0 fields defaults them to `0`.
    *   `state.db` migrates losslessly in `BEGIN IMMEDIATE ... COMMIT` transactions: `0 -> 1 -> 2` and `1 -> 2`. Versions `< 0` or `> 2` fail closed read-only before WAL open.
5.  **Goldfish isolation invariant**: Goldfish agents remain barred from `FsWrite`, `Exec`, `SemFsWrite`, `Delegate`, and mutating HTTP methods (`Post`, `Put`, `Patch`, `Delete`). Goldfish may hold `BoardAccess` when explicitly granted or attenuated. `attenuate_goldfish_readonly` **omits** `BoardAccess` by default so unrelated `DelegateGoldfish` spawns never inherit board access silently.
6.  **Trust boundary**: UDS RPCs are authenticated to the local operator UID via `SO_PEERCRED`. In-daemon LLM tools (`board_post`, `board_read`, `delegate_swarm`, `http_fetch`) pin `agent_id` from the executing turn context and always enforce kernel-held capabilities.

--------------------------------------------------------------------------------

## Problem Statement

1.  **No shared Swarm Board IPC or parallel worker fan-out**: Agents cannot coordinate on a bounded, audited, reactive message board, and Elephants cannot dispatch multiple fresh-context Goldfish workers concurrently with unified cancellation and unconditional cleanup.
2.  **FIFO scheduling and unbounded spawn depth**: A FIFO `TurnGate` cannot prioritize urgent turns without starving background work, and `Scheduler::check_spawn_eligibility` has no delegation depth cap or cycle guard; `Delegate.allow_roles` also disallows `Elephant`.
3.  **Read-only HTTP egress only**: Allowlisted outbound `POST`/`PUT`/`PATCH`/`DELETE` requests cannot be brokered for Elephants.
4.  **No backup verification or restore tooling**: Operators can create `VACUUM INTO` backups with SHA-256 manifests, but cannot verify integrity/audit chains or atomically restore into a state directory through `aetherd`/`aether`.

--------------------------------------------------------------------------------

## Goals & Non-Goals

### Goals
*   Ship capability-gated Swarm Board IPC (`BoardAccess`, `swarms`/`swarm_members`/`swarm_posts` in `state.db`, `Notify` long-poll `SwarmRead`, `KillAgent` auto-leave, `board_post`/`board_read` tools).
*   Ship concurrent `DelegateSwarm` fan-out (`1..=8` Goldfish workers via `tokio::task::JoinSet` inside a drop-safe detached supervisor task, optional board auto-join with write-only default `workers_can_read = false`, shared cancellation including `board_cap_token`, unconditional cleanup & budget refund, `delegate_swarm` tool).
*   Replace FIFO `TurnGate` with a cancel-safe priority-ordered queue with per-waiter starvation ceiling (`AGING_THRESHOLD = 4`) and enforce `MAX_DELEGATION_DEPTH = 4` (with cycle-safe traversal) while allowing `Elephant` in `Delegate.allow_roles` (`MAX_DELEGATE_CHILDREN = 32`).
*   Bump wire protocol to `PROTOCOL_VERSION = 3`, add opt-in capability-gated HTTP mutations (`POST`/`PUT`/`PATCH`/`DELETE`, `<= 256 KiB` UTF-8 bytes, Goldfish barred, fail-closed `3xx`, zero retries), and add online/offline backup verify & two-phase atomic restore.
*   Migrate `state.db` to `user_version = 2`, expose 4 new Prometheus metrics, ship full `aether` CLI coverage, and verify everything offline via `cargo test --workspace`.

### Non-Goals
*   TCP/HTTP/gRPC control-plane listeners (control plane remains UDS-only + `SO_PEERCRED`).
*   WebSockets, SSE, or raw sockets for agents.
*   Multi-user shared-host policy profiles or multi-node daemon clustering.
*   ANN vector index or embedded GPU runtime.
*   Non-x86_64 seccomp filters.

--------------------------------------------------------------------------------

## Critical User Journeys (v2.0 Additions)

### CUJ 11: Multi-Agent Swarm Board Coordination
*   **Given**: An active `Elephant` coordinator calls `SwarmCreate` (auto-granting itself `BoardAccess { swarm_id, can_read: true, can_post: true }` and joining as `"coordinator"` in one SQLite transaction). The operator joins a worker (`can_read: true, can_post: true`) and an observer (`can_read: true, can_post: false`).
*   **When**: The worker calls `SwarmPost` (or `board_post` tool) while the observer blocks on `SwarmRead` with `wait_ms`.
*   **Then**: `SwarmRead` wakes immediately via `Notify::notify_waiters()` and returns the new post; the observer attempting to post fails with `ErrorCode::CapabilityDenied`; killing a member marks it `active = 0` in `swarm_members` in the same kill transaction.

### CUJ 12: Parallel `DelegateSwarm` Fan-Out & Unconditional Cleanup
*   **Given**: An `Elephant` holds `Delegate { max_children: 4, max_child_budget: 200, allow_roles: [Goldfish] }` and (when `swarm_id` is passed) `BoardAccess` on an active swarm (even with `max_concurrent_turns = 1`).
*   **When**: It calls `DelegateSwarm` (or `delegate_swarm` tool) with 3 independent `SwarmTaskSpec` items (`workers_can_read: false` by default).
*   **Then**: All 3 Goldfish children spawn with `initial_scopes: Vec::new()` (inheriting read-only `Infer`/`FsRead`/`SemFsQuery`/`Net` via `attenuate_goldfish_readonly`) plus separately attached attenuated `BoardAccess`, execute concurrently inside a detached supervisor `JoinSet`, share `delegate_cap_token`, `board_cap_token` (if any), and `parent_turn_token`, and collect per-task results sorted by `task_index` (one worker failure records `error` without aborting siblings). On completion, error, cancellation, or dropped RPC future, the supervisor aborts & drains all tasks before unconditionally terminating every child, revoking caps, purging `vcm:<child_id>/*`, deactivating swarm membership, and refunding unused budget (skipping refund cleanly if parent is already terminated).

### CUJ 13: Priority Starvation-Free Scheduling & Bounded Delegation Depth
*   **Given**: `max_concurrent_turns = 1` with a queued low-priority agent (`priority = 10`) and repeated high-priority arrivals (`priority = 200`).
*   **When**: High-priority turns finish repeatedly.
*   **Then**: High-priority runs ahead of low-priority initially; after `AGING_THRESHOLD = 4` dispatches served while the low-priority waiter stays queued, its `skipped` counter hits `4` and promotes it ahead of all un-promoted waiters regardless of priority gap. Dropping a queued future leaks zero permits and leaves zero ghost waiters. Spawning beyond `MAX_DELEGATION_DEPTH = 4` (or any parent cycle) fails closed with `AttenuationViolation`.

### CUJ 14: Brokered Mutating HTTP & Fail-Closed Redirects
*   **Given**: An `Elephant` holds `Net { allowed_hosts, allowed_ports, allow_http, max_response_bytes, allowed_methods: [Get, Head, Post] }`.
*   **When**: It executes `HttpFetch` with `method: Post` and `body_utf8` `<= 256 KiB` against an allowlisted host.
*   **Then**: Request executes through `SsrfSafeResolver` with `Policy::none()`, zero retries, and case-insensitive stripping of `host`, `content-length`, `transfer-encoding`, and hop-by-hop headers. Audit logs record `(method, url, status, body_len, body_sha256)` — never raw body. Any `3xx` redirect (including `303`) on a mutating method fails closed with `ErrorCode::SandboxDenied`. Granting/attenuating mutating `Net` to a Goldfish fails with `AttenuationViolation`; invoking mutating `HttpFetch` without method permission fails with `CapabilityDenied`.

### CUJ 15: Online & Offline Backup Verification and Atomic Restore
*   **Given**: A backup created by `DaemonBackup` in `<BACKUP_DIR>` (optionally HMAC-anchored).
*   **When**: The operator runs `aether daemon verify-backup <BACKUP_DIR>`, `aetherd --verify-backup <BACKUP_DIR> [--audit-hmac-key <FILE>]`, or `aetherd --restore-from <BACKUP_DIR> --state-dir <TARGET> [--force] [--audit-hmac-key <FILE>]`.
*   **Then**: Every file is opened with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `fstat(S_ISREG)`; unexpected extra files (including stray `*-wal`/`*-shm`/`*-journal`) and 0-byte DBs fail closed; manifest byte sizes, SHA-256 digests, `schema_version == state.db user_version`, read-only `PRAGMA quick_check`, and `audit.db` hash/HMAC chain are verified. Restore rejects `backup_dir == state_dir`, acquires `InstanceLock::acquire(state_dir.join("aetherd.lock"))`, requires `--force` to overwrite existing DBs, stages & `fsync`s all 3 `.restore.<uuid>.tmp` files before writing a `restore.in_progress` marker and performing a reversible `.bak.<uuid>` swap, then removes backups/marker after `sync_all(state_dir)`.

--------------------------------------------------------------------------------

## Technical Architecture & Exact Contracts

### Pillar 1: Swarm Board IPC & `DelegateSwarm`
*   **Memory model (single source of truth)**: `state.db` (`swarm_posts` indexed by `(swarm_id, seq)`) is the authoritative store for post reads. `aether-kernel::swarm::SwarmManager` stores **only** `Active` swarm metadata, active member sets, `post_count` (`== last_seq`), and per-swarm `Arc<Notify>` (zero post bodies in RAM -> `< 1 MiB` worst case). At boot, only `Active` swarms are hydrated into `SwarmManager`; closed swarms remain queryable in `state.db` via read helpers.
*   **Bounds**: `MAX_SWARMS = 64` (active), `DEFAULT_MAX_SWARM_MEMBERS = 16` (`1..=32`), `DEFAULT_MAX_SWARM_POSTS = 1000` (`1..=10_000`), `MAX_SWARM_POST_BYTES = 16_384`, `MAX_SWARM_NAME_LEN = 128`, `MAX_SWARM_ROLE_LABEL_LEN = 64`, `DEFAULT_SWARM_READ_LIMIT = 50`, `MAX_SWARM_READ_LIMIT = 200`, `DEFAULT_RECENT_POSTS = 20`, `MAX_SWARM_MENTIONS = 32`, `MAX_SWARM_MENTION_LEN = 64`.
*   **Mentions**: Passive bounded metadata only. `extract_mentions(body)` scans `@<token>` where `<token>` matches `[A-Za-z0-9_-]{1,64}` and is not immediately preceded by `[A-Za-z0-9]` (skips emails). Merged and deduplicated (case-preserved, first-seen order) with optional explicit `mentions`, capped at `32` unique entries; any explicit mention empty or `> 64` bytes returns `InvalidRequest`.
*   **Access control & semantics**:
    *   `SwarmCreate`: operator RPC targeting an active `Elephant`. Validates `name` (non-empty, `<= 128` bytes), bounds (`max_members`, `max_posts`), `ttl_secs` (default `3600`). Commits `swarms` row, `swarm_members` `"coordinator"` row, and auto-granted coordinator `BoardAccess { swarm_id, can_read: true, can_post: true }` cap in **one** SQLite transaction.
    *   `SwarmJoin`: operator UDS syscall. Requires `Active` swarm, non-terminated agent. If already inactive (`active = 0`), upserts back to `active = 1` with updated `role_label`/`joined_at_ms`; if already active, idempotently updates `role_label` without consuming a new member slot. New active members must satisfy `member_count < max_members`. Does **not** auto-grant `BoardAccess`.
    *   `SwarmLeave`: operator UDS syscall. Idempotently sets `active = 0` on existing member rows (coordinator may leave while retaining `SwarmClose` permission via `coordinator_id`).
    *   `SwarmPost`: requires `Active` swarm, active membership for `agent_id`, active `BoardAccess { swarm_id, can_post: true }` (via `cap_id` or `resolve_tool_cap("board_post")`), non-empty body `<= 16_384` bytes, and `post_count < max_posts` (else `InvalidRequest`). Runs under `ctx.mutation_lock`, allocating `seq = post_count + 1` monotonically, updating `swarms.post_count` and `daemon_meta['last_seen_ms']` in one tx, then committing in `SwarmManager` and calling `notify.notify_waiters()`.
    *   `SwarmRead`: when `agent_id` is `Some`, verifies active `BoardAccess { swarm_id, can_read: true }` (via `cap_id` or `resolve_tool_cap("board_read")`). (`agent_id: None, cap_id: Some(_)` is `InvalidRequest`; `agent_id: None, cap_id: None` is privileged operator read.) Default `limit = 50`, max `200` (clamp `0` -> `0`, `> 200` -> `200`). `wait_ms` clamped to `<= MAX_SUBSCRIBE_WAIT_MS` (`25_000`). If swarm is `Closed` and unread posts exist, returns them immediately with `closed: true`. When waiting, pins & enables `Notify::notified()` **before** querying `posts_after`, and selects on `notified`, `ctx.shutdown.cancelled()`, `cap_token.cancelled()` (if agent-scoped), and `timeout`. On wake, re-verifies cap validity before returning posts. `handle_connection` extends `write_timeout` for `SwarmRead { wait_ms: Some(w), .. }`.
    *   `SwarmClose`: idempotent (`Active -> Closed`, waking all `notify_waiters()`). When `agent_id` is `Some(aid)`, requires `aid == swarm.coordinator_id` (else `PermissionDenied`); `agent_id: None` allows operator close (including when coordinator was killed).
    *   `KillAgent`: `persist_kill_cascade` runs `UPDATE swarm_members SET active = 0 WHERE agent_id = ?1 AND active = 1` for every terminated agent inside the same SQLite tx; `SwarmManager::remove_agent_from_all_swarms` commits in memory right after.
*   **Parallel fan-out (`DelegateSwarm`)**:
    *   `tasks.len()` must be in `1..=8` (else `InvalidRequest`). Spawns `Goldfish` workers **only**.
    *   `nested` is an internal Rust flag (never on the wire). Top-level requires `parent.state == Ready` and acquires **one** `TurnPermit` at `parent.priority`; nested (from `delegate_swarm` LLM tool) requires `WaitingTool` and reuses parent's permit (`acquire_turn_gate = false` for all workers).
    *   Validates `parent` is `Elephant`, active `Delegate` cap allowing `Goldfish`, `active_children + tasks.len() <= max_children`, per-task `token_budget` in `1..=max_child_budget`, and `checked_sum(budgets) <= parent remaining`.
    *   If `swarm_id` is `Some`: verifies `Active` swarm, parent holds active `BoardAccess` with `can_post: true` (and `can_read: true` if `workers_can_read == true`), and `member_count + tasks.len() <= max_members`.
    *   Spawns each child with `initial_scopes: Vec::new()` (so `attenuate_goldfish_readonly` grants `Infer`/`FsRead`/`SemFsQuery`/read-only `Net`!), then separately attaches an attenuated `BoardAccess { swarm_id, can_read: workers_can_read, can_post: true }` cap and joins the child to the swarm inside the spawn transaction. (Rolls back/cleans up already-spawned children if any child fails to spawn before starting `JoinSet`.)
    *   Runs `JoinSet` + teardown inside a **detached `tokio::spawn` supervisor task** holding `cancel: CancellationToken` + `oneshot` reply channel. If the RPC future is dropped, the token cancels while the supervisor calls `abort_all()`, drains all `JoinSet` handles, then acquires `ctx.mutation_lock` and unconditionally runs best-effort per-child cleanup (kill cascade, cap revoke, `semfs.delete_vcm_for_agent`, `mark_agents_left_swarms`, refund unused budget — skipping refund cleanly if parent is already terminated).
    *   Collect-all partial failure: one worker error records `error: Some(err_string)` in its `SwarmWorkerResult` without aborting siblings. Workers do **not** auto-post answers; they use `board_post` (and `board_read` when `workers_can_read == true`) LLM tools.
    *   `delegations_total` increments per spawned child; `parallel_delegations_total` increments once per `DelegateSwarm` call.
    *   Shares the single-child execution helper with `handle_delegate_goldfish` to avoid duplication.
*   **LLM tools**:
    *   `board_post`: `{ "swarm_id": "<uuid>", "body": "<string>", "mentions"?: ["<str>"] }`
    *   `board_read`: `{ "swarm_id": "<uuid>", "after_seq"?: <u64>, "limit"?: <usize>, "wait_ms"?: <u64> }` (inside a turn, `wait_ms` is capped at `5_000 ms` to avoid long `TurnPermit` stalls).
    *   `delegate_swarm`: `{ "swarm_id"?: "<uuid>", "workers_can_read"?: <bool>, "tasks": [{ "name"?: "<str>", "system_prompt": "<str>", "prompt": "<str>", "token_budget": <u64>, "max_steps"?: <u32> }] }`
    *   `http_fetch`: existing schema extended with `"method"?: "GET"|"HEAD"|"POST"|"PUT"|"PATCH"|"DELETE"` and `"body_utf8"?: "<string>"`.

### Pillar 2: Cancel-Safe Priority `TurnGate` & Delegation Depth
*   **`TurnGate` (`crates/aether-kernel/src/sched.rs`)**:
    *   `#[derive(Clone)] pub struct TurnGate { inner: Arc<std::sync::Mutex<TurnGateState>> }`.
    *   Constants: `pub const DEFAULT_TURN_PRIORITY: u8 = 128;`, `pub const AGING_THRESHOLD: u64 = 4;`, `pub const MAX_TURN_WAITERS: usize = 128;`.
    *   Lock poisoning handled non-panicking via `.unwrap_or_else(|e| e.into_inner())`.
    *   `TurnGateState`: `{ in_flight: usize, max_concurrent: usize, closed: bool, next_seq: u64, waiters: Vec<Waiter> }`.
    *   `Waiter`: `{ seq: u64, base_priority: u8, skipped: u64, granted: Arc<AtomicBool>, tx: oneshot::Sender<Result<(), KernelError>> }`.
    *   Selection key on `release_locked`: `(waiter.skipped >= AGING_THRESHOLD, if promoted { 255 } else { waiter.base_priority }, Reverse(waiter.seq))` — starvation-promoted waiters beat all un-promoted waiters regardless of priority gap, with FIFO tie-breaking. When a live waiter is successfully dispatched (`tx.send(Ok(()))`), every remaining earlier-arrived waiter (`w.seq < waiter.seq`) increments `skipped = skipped.saturating_add(1)`. Dead/dropped receivers are removed and discarded without incrementing `skipped`. If no live waiter exists, `in_flight = in_flight.saturating_sub(1)`.
    *   **Exact `WaiterGuard::drop` protocol**: locks `inner`; if `self.disarmed`, returns. Otherwise attempts to remove `self.seq` from `state.waiters`. If found and removed (still queued, never dispatched), returns without touching `in_flight`. If absent and `self.granted.load(Ordering::Acquire)` is `true` (dispatched right before future drop, before disarming into `TurnPermit`), calls `release_locked(&mut state)`. If absent and `granted` is `false` (drained by `close()`), returns without touching `in_flight`.
    *   `close(&self)`: sets `closed = true`, drains `waiters` leaving `granted = false`, and sends `Err(InvalidInput("turn gate closed"))` to each.
    *   `acquire(&self)` delegates to `acquire_with_priority(DEFAULT_TURN_PRIORITY)`. `queue_depth(&self)` returns `state.waiters.len()`.
    *   `handle_ask_inner` reads `agent.priority` under a short kernel lock before calling `ctx.turn_gate.acquire_with_priority(priority)`.
*   **Delegation depth & Elephant-to-Elephant `Delegate`**:
    *   `pub const MAX_DELEGATION_DEPTH: usize = 4;`
    *   `Scheduler::delegation_depth(&self, agent_id: AgentId) -> Result<usize, KernelError>`: walks `parent_id` with a `HashSet<AgentId>`, returning `Err(AttenuationViolation("delegation cycle detected"))` on cycle. `check_spawn_eligibility` rejects `parent_depth >= MAX_DELEGATION_DEPTH` with `Err(AttenuationViolation(...))`.
    *   Operator `SpawnAgent` keeps v1.0 behavior (does not require a `Delegate` cap to spawn a child Elephant, preserving `full_elephant_goldfish_spawn_matrix` and `preview_kill_cascade_refunds_surviving_grandparent_n4`), now protected by `MAX_DELEGATION_DEPTH = 4`.
    *   `CapabilityScope::Delegate`: `allow_roles` accepts any non-empty subset of `[Goldfish, Elephant]` (deduplicated during validation); `max_children` must be in `1..=32` (`MAX_DELEGATE_CHILDREN = 32`); `scope_is_subset` checks `child.allow_roles` subset of `parent.allow_roles`.

### Pillar 3: Protocol v3, HTTP Mutations & Backup Verify/Restore
*   **Protocol v3**: `PROTOCOL_VERSION = 3`; accepts `1..=3`; responses return `protocol_version = 3`.
*   **HTTP Mutations (`crates/aetherd/src/net.rs`)**:
    *   `pub const MAX_NET_REQUEST_BODY_BYTES: usize = 256 * 1024;`
    *   `HttpMethod::{Get, Head, Post, Put, Patch, Delete}` with `is_mutating(self)`.
    *   `CapabilityScope::Net.allowed_methods` with `#[serde(default = "default_net_allowed_methods")]` (`[Get, Head]`); empty list rejected in `validate_scope_structure`; `scope_is_subset` requires subset membership.
    *   Goldfish `Net` caps strictly require `allowed_methods.iter().all(|m| !m.is_mutating())`; `attenuate_goldfish_readonly` filters out mutating methods (omitting the cap if empty).
    *   `body_utf8`: checked by `.len()` UTF-8 bytes (`<= 256 KiB`). `Some("")` on `Get`/`Head` normalizes to `None`; non-empty body on `Get`/`Head` returns `InvalidRequest`. `Delete` allows optional body.
    *   `build_header_map` strips (case-insensitive) `host`, `content-length`, `transfer-encoding`, `connection`, `keep-alive`, `proxy-authenticate`, `proxy-authorization`, `te`, `trailer`, and `upgrade`.
    *   Uses existing shared `reqwest::Client` (`.no_proxy()`, `.redirect(Policy::none())`, `SsrfSafeResolver`). Zero retries on mutating methods. Any `3xx` status (including `303`) when `method.is_mutating()` returns `ErrorCode::SandboxDenied`.
    *   `audit` records `(method, url, status, body_len, body_sha256)` — never raw `body_utf8`.
    *   `resolve_tool_cap("http_fetch")` checks pre-normalized `_method` (default `"GET"`).
*   **Backup Verify & Restore (`crates/aetherd/src/backup.rs`)**:
    *   Reuses `InstanceLock::acquire(state_dir.join("aetherd.lock"))`, `pub(crate) ensure_dir_0700(path, euid)`, `config::read_private_file_0600` (`MAX_MANIFEST_BYTES = 1 MiB`), `migrations::verify_quick_check`, and `pub(crate) audit::verify_chain_sync` + `AuditActor::verify_external_file`.
    *   Shared constant `pub const BACKUP_DB_FILES: [&str; 3] = ["state.db", "audit.db", "semfs.db"];`.
    *   **Trust boundary**: `manifest.json` is plain unsigned JSON (`0o600`), protecting against accidental corruption and partial backups; `audit.db` additionally enforces SHA-256 hash chain + fail-closed RFC 2104 HMAC-SHA256 verification when checkpoints use `hmac-sha256` or an HMAC key is supplied.
    *   `verify_backup_dir(backup_dir, hmac_key)`:
        1. Opens `backup_dir` with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`, reads directory entries, rejects any file other than `manifest.json` + `BACKUP_DB_FILES` (rejecting stray `*-wal`/`*-shm`/`*-journal` and symlinks/subdirs).
        2. Reads `manifest.json` via `openat(dir_fd, "manifest.json", O_RDONLY | O_NOFOLLOW | O_NONBLOCK)` + `fstat(S_ISREG)`, parses `BackupManifest`, verifies exact set of 3 names with no duplicates or path separators.
        3. For each DB file, opens via `openat(dir_fd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)` + `fstat(S_ISREG)`, rejects 0-byte files, stream-hashes SHA-256 + byte size comparing against manifest.
        4. Opens each verified fd read-only via `file:/proc/self/fd/<fd>?mode=ro&immutable=1`, checks `PRAGMA quick_check;` (`"ok"`), checks `PRAGMA user_version` in supported range, verifies `manifest.schema_version == state_db_user_version`.
        5. Calls `verify_chain_sync` on `audit.db` fd/URI with `hmac_key` (fail-closed on missing key for `hmac-sha256` checkpoints and on downgrade when key is provided).
    *   `restore_backup_dir(backup_dir, state_dir, hmac_key, force)`:
        1. Rejects `backup_dir == state_dir` (comparing `(st_dev, st_ino)`).
        2. Calls `ensure_dir_0700(state_dir, euid)` and acquires `InstanceLock::acquire(state_dir.join("aetherd.lock"))`.
        3. Rejects if any of `BACKUP_DB_FILES` exist in `state_dir` and `!force`.
        4. Single-pass stages all 3 verified `O_NOFOLLOW | O_NONBLOCK` fds from `backup_dir` into `0o600` `<name>.restore.<uuid>.tmp` files in `state_dir` while computing SHA-256 & byte size, checks manifest/extra-files/0-byte/`quick_check`/`user_version`/`verify_chain_sync` on the private staged copies, and `sync_all()`s all 3 temp files.
        5. Writes & `fsync`s `restore.in_progress` marker (`start_daemon` refuses boot if present).
        6. Renames existing live DBs (+ `-wal`/`-shm`/`-journal`) to `*.bak.<uuid>`, renames all 3 staged `.tmp` files into place (rolling back `.bak.<uuid>` on any failure), `sync_all(state_dir)`, removes `.bak.<uuid>` files, and removes `restore.in_progress`.
    *   Online `DaemonVerifyBackup { target_dir }` runs inside `spawn_blocking` under `ctx.heavy_ops` calling `ctx.audit.verify_external_file(...)`.
    *   Offline `aetherd --verify-backup <DIR>` and `aetherd --restore-from <DIR> [--force]` run **before** provider/socket initialization, accept `--audit-hmac-key <FILE>`, print JSON `BackupVerifyResult`, and exit `0` (valid) or `1` (error/invalid). `--force` without `--restore-from` fails with exit code `2`.

### Pillar 4: Storage Migration `user_version = 2`, Telemetry & CLI Surface
*   `state.db`: `STATE_SCHEMA_VERSION = 2`. `migrate_state_db` executes `0 -> 1 -> 2` and `1 -> 2` inside `BEGIN IMMEDIATE ... COMMIT` (rollback on error). `swarms`, `swarm_members` (`CHECK(active IN (0, 1))`), `swarm_posts` + `idx_swarm_posts_swarm_seq`. Foreign keys stay consistent (`agents` rows are soft-deleted `Terminated`, never `DELETE`d).
*   4 new `MetricsSnapshot` fields (`#[serde(default)]`) and Prometheus series: `aether_swarms_active` (gauge), `aether_swarm_posts_total` (counter, in-memory), `aether_parallel_delegations_total` (counter, in-memory), `aether_turn_queue_depth` (gauge).

--------------------------------------------------------------------------------

## Detailed Implementation Plan

### 1. Exact New `aether-proto` Definitions (`Cargo.toml`, `crates/aether-proto`)
*   `Cargo.toml`: `version = "2.0.0"`.
*   `crates/aether-proto/src/types.rs`:
    *   `PROTOCOL_VERSION: u16 = 3`.
    *   `SwarmId(pub Uuid)` (`new`, `Default`, `Display`, `Copy`, `Clone`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Serialize`, `Deserialize`).
    *   `SwarmState { Active, Closed }`.
    *   `SwarmInfo { swarm_id: SwarmId, name: String, coordinator_id: AgentId, state: SwarmState, max_members: u32, max_posts: u32, post_count: u64, member_count: u32, created_at_ms: i64, updated_at_ms: i64 }`.
    *   `SwarmMemberInfo { swarm_id: SwarmId, agent_id: AgentId, role_label: String, active: bool, joined_at_ms: i64 }`.
    *   `SwarmPostView { seq: u64, swarm_id: SwarmId, agent_id: AgentId, body: String, mentions: Vec<String>, created_at_ms: i64 }`.
    *   `SwarmTaskSpec { name: Option<String>, system_prompt: String, prompt: String, token_budget: u64, max_steps: Option<u32>, path_bounds: Option<Vec<PathBuf>>, recall_query: Option<String>, recall_k: Option<usize> }`.
    *   `SwarmWorkerResult { task_index: usize, child_agent_id: Option<AgentId>, name: String, outcome: Option<AskOutcome>, answer: Option<String>, error: Option<String>, steps_taken: u32, tokens_used: u64, budget_refunded: u64 }`.
    *   `BackupVerifyResult { valid: bool, aether_version: String, schema_version: i32, files_verified: usize, audit_events_verified: u64, audit_checkpoints_verified: u64, detail: String }`.
    *   `HttpMethod::{Get, Head, Post, Put, Patch, Delete}` + `is_mutating(self)` + `default_net_allowed_methods()`.
    *   `CapabilityScope::Net` adds `#[serde(default = "default_net_allowed_methods")] allowed_methods: Vec<HttpMethod>`.
    *   `CapabilityScope::BoardAccess { swarm_id: SwarmId, can_read: bool, can_post: bool }`.
    *   `MetricsSnapshot` adds `#[serde(default)]` `swarms_active: u64`, `swarm_posts_total: u64`, `parallel_delegations_total: u64`, `turn_queue_depth: u64`.
*   `crates/aether-proto/src/syscall.rs`:
    *   `HttpFetch` adds `#[serde(default)] body_utf8: Option<String>`.
    *   `SyscallRequest`: `SwarmCreate`, `SwarmJoin`, `SwarmLeave`, `SwarmPost`, `SwarmRead`, `SwarmList`, `SwarmInspect`, `SwarmClose`, `DelegateSwarm { parent_agent_id, cap_id, swarm_id, #[serde(default)] workers_can_read: bool, tasks, ttl_secs }`, `DaemonVerifyBackup { target_dir }`.
    *   `ResponsePayload`: `SwarmCreated { swarm, coordinator_cap }`, `SwarmJoined(SwarmMemberInfo)`, `SwarmUpdated(SwarmInfo)`, `SwarmPosted(SwarmPostView)`, `SwarmPosts { posts, closed }`, `SwarmList(Vec<SwarmInfo>)`, `SwarmInspected { swarm, members, recent_posts }`, `DelegatedSwarmResult { results }`, `BackupVerified(BackupVerifyResult)`.
*   `crates/aether-proto/src/lib.rs`: re-export all new types.
*   Update `roundtrip_v1_structs_and_legacy_defaults` (`PROTOCOL_VERSION == 3`, `!is_supported_protocol_version(4)`).

### 2. Pure Kernel (`crates/aether-kernel`)
*   `src/cap.rs`: `MAX_DELEGATE_CHILDREN = 32`, `is_goldfish_allowed_scope`, `validate_scope_structure`, `scope_is_subset`, `scope_matches_path_bounds`, `attenuate_goldfish_readonly`, `scope_dir_paths`, `resolve_tool_cap` (`_method`, `board_post`, `board_read`, `delegate_swarm`).
*   `src/sched.rs`: `MAX_DELEGATION_DEPTH = 4`, cycle-safe `delegation_depth`, cancel-safe priority `TurnGate` (`Arc<Mutex<TurnGateState>>`, `AGING_THRESHOLD = 4`, `MAX_TURN_WAITERS = 128`, `DEFAULT_TURN_PRIORITY = 128`, `TurnPermit`, `WaiterGuard`, `acquire_with_priority`, `queue_depth`, `close`).
*   `src/swarm.rs` (new): lightweight metadata-only `SwarmManager` + per-swarm `Arc<Notify>` (`notify_waiters()`) + `extract_mentions` + write-ahead `prepare_*`/`commit_*`/`restore_*` + `remove_agent_from_all_swarms`.
*   `src/lib.rs`: embed `swarm: SwarmManager`, add swarm facade + separate `restore_swarms(...)`, update 3 Goldfish error strings, wire `kill_agent` to `remove_agent_from_all_swarms`, add `KernelError` variants (`SwarmNotFound`, `SwarmClosed`, `MaxSwarmsReached`, `MaxSwarmMembersReached`, `MaxSwarmPostsReached`) mapped cleanly in `to_error_code()`.

### 3. Daemon, Storage, Egress & Backup (`crates/aetherd`)
*   `src/lib.rs`: export `pub mod backup;`.
*   `src/migrations.rs`: `STATE_SCHEMA_VERSION = 2`, `STATE_SCHEMA_V2`, transactional `migrate_state_db` (`0 -> 1 -> 2` and `1 -> 2`).
*   `src/state.rs`: `persist_swarm_create_with_cap`, `persist_swarm_join` (upsert), `persist_swarm_leave`, `persist_swarm_post`, `persist_swarm_close`, `load_active_swarms`, `load_swarm_by_id`, `load_all_swarms`, `load_swarm_posts`, `mark_agents_left_swarms` inside `persist_kill_cascade` tx; every write updates `daemon_meta['last_seen_ms']`.
*   `src/audit.rs`: widen `verify_chain_sync` to `pub(crate)`; add `verify_audit_db_ro` and `AuditActor::verify_external_file`.
*   `src/net.rs`: `MAX_NET_REQUEST_BODY_BYTES = 256 * 1024`, `Post`/`Put`/`Patch`/`Delete` + `body_utf8`, case-insensitive forbidden/hop-by-hop header strip, `allowed_methods` check, fail-closed `3xx` for mutating methods.
*   `src/backup.rs` (new): `BACKUP_DB_FILES`, `verify_backup_dir`, `restore_backup_dir` reusing `InstanceLock`, `ensure_dir_0700`, `read_private_file_0600`, `verify_quick_check`, `verify_chain_sync`.
*   `src/metrics.rs`: `swarm_posts_total`, `parallel_delegations_total`, updated `snapshot` signature.
*   `src/daemon.rs`: refuse boot if `restore.in_progress` exists; restore active swarms; widen `ensure_dir_0700` to `pub(crate)`; extend `handle_connection` `write_timeout` for `SwarmRead`; update `canonicalize_scope`; switch `handle_ask_inner` to `acquire_with_priority`; share single-child helper between `handle_delegate_goldfish` and detached-supervisor `handle_delegate_swarm`; implement all `Swarm*`, `DelegateSwarm`, and `DaemonVerifyBackup` handlers + audit events (`SwarmCreated`, `SwarmJoined`, `SwarmLeft`, `SwarmPosted`, `SwarmClosed`, `DelegateSwarm`, `BackupVerified`); add `board_post`, `board_read`, `delegate_swarm` and updated `http_fetch` LLM tools.
*   `src/main.rs`: update banner to v2.0; handle `--verify-backup`, `--restore-from`, `--force` before provider/socket initialization.

### 4. CLI & E2E Tests (`crates/aether-cli`, `crates/aetherd/tests/e2e_os.rs`, `crates/aether-cli/tests/e2e_cli.rs`)
*   `crates/aether-cli/src/main.rs`:
    *   `aether swarm create --name <N> --coordinator <ID> [--max-members <N>] [--max-posts <N>] [--ttl-secs <N>]`
    *   `aether swarm join --swarm <ID> --agent <ID> [--role-label <L>]`
    *   `aether swarm leave --swarm <ID> --agent <ID>`
    *   `aether swarm list`
    *   `aether swarm inspect <SWARM_ID>`
    *   `aether swarm post --swarm <ID> --agent <ID> --body <TEXT> [--cap <ID>] [--mention <M>...]`
    *   `aether swarm read --swarm <ID> [--agent <ID>] [--cap <ID>] [--after-seq <N>] [--limit <N>] [--wait-ms <MS>] [--follow]`
    *   `aether swarm close <SWARM_ID> [--agent <ID>]`
    *   `aether agent delegate-swarm --parent <ID> [--swarm <ID>] [--workers-can-read] [--cap <ID>] [--ttl-secs <N>] (--tasks-file <PATH> | --task-json <JSON>...)`
    *   `aether cap grant` (and `cap attenuate`) `--board <SWARM_ID>[:r|w|rw]`, `--net-methods <get,head,post,put,patch,delete>`, `--delegate-roles <goldfish,elephant>`
    *   `aether net fetch` `--method <get|head|post|put|patch|delete>`, `--body <UTF8>`
    *   `aether daemon verify-backup <DIR>`
*   `crates/aether-cli/src/format.rs`: `format_scope_short` exhaustive match, swarm/delegation/backup formatters, 4 new Prometheus series.
*   E2E tests covering CUJs 11–15, protocol v1/v2/v3 compat & v4 reject, `user_version = 0/1 -> 2` migrations & `99` reject, `TurnGate` priority/aging/cancel-safety, `MAX_DELEGATION_DEPTH = 4`, `DelegateSwarm` disconnect/cleanup & `max_concurrent_turns = 1`, HTTP mutations & `3xx` block & header stripping, backup verify/tamper/extra-file/restore.

### 5. Offline Verification Matrix
*   `cargo fmt --all -- --check`
*   `cargo clippy --workspace --all-targets -- -D warnings`
*   `cargo test --workspace`
*   `cargo build --workspace --release`
*   `git diff Cargo.lock` shows only the 5 workspace package version bumps (`1.0.0 -> 2.0.0`).
