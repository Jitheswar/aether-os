# AetherOS v1.0 Production Specification

*   **Author:** Jitheswar (`elephant-architect`)
*   **Status:** Implemented (v1.0 — see [v1_04_resolution.md](./reviews/v1_04_resolution.md) & [v1_05_drift_report.md](./reviews/v1_05_drift_report.md))
*   **Date:** 2026-12-31
*   **Predecessor:** [AetherOS v0.1](./aether-os.md) (87 passing tests, 0 warnings)
*   **Concepts Brief:** [AetherOS v1.0 Concepts Brief](./aether-os-v1-brief.md)
*   **Review Resolution Ledger:** [v1_04_resolution.md](./reviews/v1_04_resolution.md)

--------------------------------------------------------------------------------

## Overview

AetherOS v1.0 hardens the v0.1 user-space AI operating system layer (`aether-proto`, `aether-sandbox`, `aether-kernel`, `aetherd`, `aether-cli`) for daily production operation on a single Linux x86_64 workstation. It preserves the five-crate acyclic workspace, bumps the workspace version to `1.0.0`, adds a hardened `[profile.release]`, maintains backward compatibility with v0.1 wire envelopes and SQLite databases, and introduces **zero new external Cargo dependencies**.

### v0.1 Carry-Over Glossary

Readers unfamiliar with [AetherOS v0.1](./aether-os.md) need six core terms referenced below:

*   **EGM (Elephant-Goldfish Model)**: Kernel-enforced isolation between long-lived `Elephant` agents (persistent history, full capabilities) and ephemeral `Goldfish` children (empty Zone 1 history on spawn, monotonically attenuated read-only capabilities, escrowed token budget, cascading revocation).
*   **VCM (Virtual Context Memory)**: Three-zone prompt store per agent — Zone 0 (`PinnedSystem`, never evicted), Zone 1 (`AppendOnlyHistory`, persisted to `state.db`, atomic tool-group eviction), and Zone 2 (`EphemeralRecall`, in-memory only, cleared after each turn).
*   **`TurnGate`**: FIFO Tokio semaphore bounding concurrent `Ask` inference turns across agents (default `4`).
*   **`protected_paths`**: Canonicalized daemon paths (`state_dir`, `socket_path`, and `socket_path.parent()` if distinct) that no capability scope, bind mount, index root, or backup target may equal, descend from, or contain.
*   **`GENESIS_HASH`**: The 64-zero-character root `prev_hash` of `audit.db`'s SHA-256 hash chain.
*   **`DeterministicProvider` directives**: Offline test syntax (`[[sleep_ms:N]]`, `[[tokens:N]]`, `[[tool:<name>:<json>]]`) interpreted in the latest user message so all OS invariants run offline.

*(Note: All v0.1 Blockers `B1`–`B3`, Majors `M1`–`M7`, and Nit `N1` from [reviews/06_drift_report.md](./reviews/06_drift_report.md) were already resolved in the v0.1 baseline. v1.0 Pillar 1 closes the remaining seven nits `N2`–`N8`.)*

### Verified Host Baseline

All host assumptions were verified directly on the target machine before freezing this specification:

*   **OS / Kernel**: Linux x86_64 (`7.3.11-2-omarchy`), `openat2` enabled, unprivileged user namespaces enabled, `cgroup2fs` mounted.
*   **Toolchain**: Rust `1.100.1`, Cargo `1.100.1` (`edition = "2021"`, `resolver = "2"`).
*   **Confinement runtimes**:
    *   `bubblewrap 0.13.1` (`/usr/bin/bwrap`) supports `--seccomp FD` and `--unshare-all --unshare-user --disable-userns`.
    *   `systemd-run --user --scope --quiet --collect -p TasksMax=32 -p MemoryMax=64M -p MemorySwapMax=0 -p CPUQuota=50% -- ...` works for unprivileged user scopes.
    *   `systemd-run --user --scope` rejects `-p LimitNOFILE=` / `-p LimitFSIZE=` (`Unknown assignment`, because `Limit*` are service-unit properties, not scope properties). Passing an arbitrary non-`CLOEXEC` pipe FD dynamically via `--seccomp <fd>` and setting `RLIMIT_NOFILE = 256` and `RLIMIT_FSIZE = 67_108_864` in `Command::pre_exec` works cleanly across `systemd-run --user --scope -- bwrap`: `ptrace` fails with `EPERM` (`errno = 1`) and `ulimit -n` / `ulimit -f` match inside the sandbox.
*   **Baseline tests**: 87 passing (`cargo test --workspace`), 0 warnings.
*   **Hard Dependency Constraint**: Zero new external Cargo dependencies. Only crates already declared in `[workspace.dependencies]` and locked in `Cargo.lock` may be referenced (`tokio`, `tokio-util`, `serde`, `serde_json`, `thiserror`, `uuid`, `sha2`, `hex`, `rusqlite`, `clap`, `tracing`, `tracing-subscriber`, `reqwest`, `libc`, `tempfile`). `hmac`, `seccompiler`, and `tracing-serde` are not in `Cargo.lock` (and `rand`/`url` are transitive only and not direct workspace dependencies) and must not be added.

--------------------------------------------------------------------------------

## Problem Statement

While v0.1 proved the core AI-OS architecture offline, seven operational and security gaps prevent deploying it as a daily production workstation daemon:

1.  **Unresolved v0.1 quality nits (`N2`–`N8`)**: Pre-canonicalization socket path checks, symlink-following directory setup, SQLite dynamic-type crashes in `AuditVerify`, dropped grandchild token refunds on cascading kill, uncancelled `bwrap` subprocesses on `PauseAgent`, `SemFsIndex` counter skew, unvalidated `args.workdir` in `resolve_tool_cap("exec")`, and in-memory VCM mutations preceding `state.db` persistence.
2.  **Kernel attack surface & fork-bomb exposure in `bwrap`**: Subprocesses retain access to high-risk syscalls (`io_uring`, `bpf`, `ptrace`, `userfaultfd`, `keyctl`, new mount API, x32 ABI, nested user namespaces) and have no per-sandbox PID, memory, or CPU quotas (`RLIMIT_NPROC` cannot be used on Linux because it counts threads per real UID across the host).
3.  **Protocol, time, and live-tokenizer fragility**: Wire envelopes lack protocol versioning, wall-clock rollbacks can revive expired capabilities, and fixed `(chars + 3) / 4` estimates drift under live BPE models.
4.  **No safe outbound read-only network access or atomic delegation**: Agents cannot fetch documentation/APIs without disabling `--unshare-all`, and Elephants lack a single atomic kernel primitive to spawn, query, and clean up a fresh-context read-only Goldfish child.
5.  **Fragile live inference & polling-only events**: Transient `429`/`5xx` upstream errors abort turns immediately without retry or circuit breaking, and clients watching kernel events must busy-poll.
6.  **Missing day-2 operations**: SQLite databases lack `PRAGMA user_version` migrations and startup integrity checks, online backups, tamper-evident audit checkpoints/exports, validated config files, structured JSON logs, and health/metrics RPCs.
7.  **Missing diagnostics & service unit**: Operators lack a single `doctor` pre-flight tool and a valid `systemd --user` service unit.

--------------------------------------------------------------------------------

## Goals & Non-Goals

### Goals
*   Close all remaining drift items `N2`–`N8` with regression unit and E2E tests.
*   Add kernel-enforced x86_64 cBPF seccomp (blocking non-x86_64/x32 ABI and 45 dangerous syscalls) and cgroup v2 (`TasksMax`, `MemoryMax`, `MemorySwapMax=0`, `CPUQuota`) confinement, verified by a composed startup probe.
*   Add backward-compatible `PROTOCOL_VERSION = 2` framing, `Net`/`SemFsWrite`/`Delegate` capability scopes, lock-free monotonic clock-rollback protection, and in-memory live-provider token calibration.
*   Add SSRF-proof daemon-brokered `HttpFetch` (`GET`/`HEAD` only) and atomic `DelegateGoldfish` orchestration.
*   Add `OpenAiCompatProvider` retry/backoff/circuit-breaker resilience and `Notify`-driven `SubscribeEvents` long-polling with structured turn lifecycle events.
*   Add `PRAGMA user_version` migrations, causally consistent `VACUUM INTO` backups, fail-closed audit checkpoints and JSONL export, `0o600` JSON config files, zero-dep JSON logs, and health/metrics RPCs.
*   Ship production CLI subcommands (`doctor`, `daemon health|metrics|backup`, `net fetch`, `agent delegate`, `audit checkpoint|export`, `events --follow`), new capability flags, and a hardened `systemd --user` unit (`deploy/aetherd.service`).
*   Keep `std::sync::Mutex<Kernel>` strictly short-lived (never held across `.await` or `spawn_blocking`) and verify everything offline via `cargo test --workspace`.

### Non-Goals
*   TCP/HTTP/gRPC control-plane listeners (control plane remains UDS-only + `SO_PEERCRED`).
*   Mutating outbound HTTP methods (`POST`/`PUT`/`PATCH`/`DELETE`), WebSockets, or raw TCP sockets for agents.
*   Elephant-to-Elephant delegation (v1.0 `Delegate` restricts `allow_roles` to `Goldfish`).
*   Multi-user shared-host policy profiles or multi-node daemon clustering.
*   Non-x86_64 seccomp filters (non-x86_64 fails closed with `SandboxError::KernelUnsupported` when `SeccompMode::Required`).

--------------------------------------------------------------------------------

## Critical User Journeys (v1.0 Additions)

Existing v0.1 CUJs 1–5 remain mandatory. v1.0 adds CUJs 6–10:

### CUJ 6: Seccomp & Cgroup v2 Subprocess Confinement
*   **Given**: `aetherd` starts with default `SeccompMode::Required` and `CgroupMode::Auto` and runs the composed startup sandbox probe.
*   **When**: An agent runs a sandboxed command attempting `ptrace` (101) or `io_uring_setup` (425), and another attempts to exceed `max_pids`.
*   **Then**: `ptrace` and `io_uring_setup` return `EPERM` inside the sandbox while normal binaries (`/usr/bin/cat`, `/usr/bin/echo`) exit `0`; `TasksMax` bounds fork-bomb growth inside the transient user scope; `DaemonStatus.sandbox` reports `seccomp_available: true` and `cgroup_v2_available: true`.

### CUJ 7: Brokered SSRF-Proof `HttpFetch`, Agent `semfs_index`, & Native `DelegateGoldfish`
*   **Given**: An `Elephant` holds `Net`, `FsRead`, `FsWrite`, `SemFsWrite`, `Infer`, and `Delegate { max_children: 2, max_child_budget: 200, allow_roles: [Goldfish] }`.
*   **When**:
    1.  Under default `allow_loopback_net_for_tests = false`, the agent calls `HttpFetch` targeting `127.0.0.1`, `169.254.169.254`, `[::ffff:127.0.0.1]`, or a redirect escaping the allowlist.
    2.  Under test-only `allow_loopback_net_for_tests = true`, an allowed `GET` to a local mock server succeeds, cross-origin redirects strip `Authorization`/`Cookie`, and redirects to blocked IPs or unlisted hosts fail closed.
    3.  The `Elephant` runs `semfs_index` via `Ask` on an authorized workspace subdirectory (covered by both `FsRead` and `SemFsWrite`) and invokes `DelegateGoldfish` (both top-level and nested inside `Ask` with `max_concurrent_turns = 1`) with `token_budget = 100`.
*   **Then**:
    1.  All SSRF/private/loopback/redirect-escape requests fail closed with `ErrorCode::SandboxDenied` and log a critical `SandboxDenied` audit entry.
    2.  Allowed `GET` returns status/body and logs a critical `NetRequest` audit entry.
    3.  `semfs_index` indexes only the canonicalized authorized path; `DelegateGoldfish` spawns a fresh-context read-only `Goldfish` child without deadlocking `TurnGate`, terminates it unconditionally on completion/error/cancel, revokes its caps, and refunds unused budget to the `Elephant`.

### CUJ 8: Inference Resilience & Live Event Streaming
*   **Given**: `OpenAiCompatProvider` points to a local mock HTTP server returning `429` with `Retry-After: 0` then `200`, and later returning `503` repeatedly; a client subscribes with `SubscribeEvents { after_seq, wait_ms: Some(2000) }`.
*   **When**: The client runs `Ask` against the flaky mock and concurrently waits on `SubscribeEvents`.
*   **Then**: Transient `429` retries and succeeds; 5 consecutive upstream failures trip the circuit breaker (failing fast until cooldown, then recovering via a single `HalfOpen` probe); `SubscribeEvents` wakes immediately via `Notify` and delivers `TurnStarted`, `StepCompleted`, `ToolStarted`, `ToolCompleted`, and `TurnCompleted` in sequence order.

### CUJ 9: Online Backup, Database Migration & Audit Checkpointing
*   **Given**: A v0.1 `state_dir` (`PRAGMA user_version = 0`) containing existing agents, capabilities, VCM pages, and audit entries.
*   **When**: `aetherd` v1.0 starts against that `state_dir`, an operator runs `aether audit checkpoint`, `aether audit export`, `aether daemon backup <dir>`, and `aether audit verify`.
*   **Then**: All three DBs migrate cleanly to `user_version = 1` with existing data intact; `audit checkpoint` records an anchor verified by `audit verify` (failing closed if HMAC key is missing for an `hmac-sha256` checkpoint); `audit export` emits valid JSONL; `daemon backup` creates an empty-checked `0o700` directory with `0o600` `VACUUM INTO` DB copies and a SHA-256 `manifest.json`.

### CUJ 10: Operator Diagnostics, Health, Metrics & Config Security
*   **Given**: `aetherd` starts with `--config <path>` and `--log-format json`.
*   **When**: An operator passes a `0o644` config file, then switches to `0o600` and runs `aether doctor`, `aether daemon health`, and `aether daemon metrics --prometheus`.
*   **Then**: The `0o644` config file is rejected at startup (even under root); with `0o600`, logs emit single-line JSON, `doctor` reports all host sandbox probes + daemon health/audit status, `daemon health` returns `healthy: true`, and `daemon metrics --prometheus` outputs valid Prometheus exposition lines.

--------------------------------------------------------------------------------

## Technical Architecture

### Workspace Layout & Release Profile

The 5-crate workspace stays strictly acyclic (with `aether-cli` reusing the dependency-free leaf crate `aether-sandbox` for `aether doctor`, eliminating duplicate `unsafe` probing in the CLI):

*   `aether-proto` -> *(none)*
*   `aether-sandbox` -> *(none)*
*   `aether-kernel` -> `aether-proto`
*   `aetherd` -> `aether-proto`, `aether-sandbox`, `aether-kernel`
*   `aether-cli` -> `aether-proto`, `aether-sandbox` *(dev-dep: `aetherd`)*

Root `Cargo.toml` bumps `[workspace.package] version = "1.0.0"` and adds `[profile.release]` (`lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`). `crates/aetherd/Cargo.toml` re-enables `serde.workspace = true` (previously removed in `N1`) for JSON config deserialization; `crates/aether-cli/Cargo.toml` adds `aether-sandbox.workspace = true` and `tokio` features `signal` and `time` (already locked in `Cargo.lock`).

### Pillar 1: Closure of v0.1 Drift Findings (`N2`–`N8`)

*   **N2 (`daemon.rs`)**: `ensure_dir_0700` validates directories via `openat2` (`open_dir_path_nosymlink`) + `fstat` ownership/mode checks rather than symlink-following `fs::metadata`; `socket_parent` is canonicalized *before* validating `sun_path <= 107` bytes; `socket_path` is strictly `0o600` inside the `0o700` parent even when `start_daemon` is called as a library.
*   **N3 (`audit.rs`)**: `verify_chain_sync` reads every column of both `audit_events` and `audit_checkpoints` via SQLite dynamic `ValueRef` inspection, returning `AuditVerifyResult { valid: false, .. }` on any storage-type tamper instead of `Err(Internal)`.
*   **N4 (`sched.rs`, `daemon.rs`)**: `kill_cascade` and `preview_kill_cascade` walk upward through `parent_id` chains to refund unused tokens from killed descendants to the nearest surviving ancestor outside the killed subtree whose state is neither `Terminated` nor `Preempted`, aggregating refunds deterministically per ancestor.
*   **N5 (`daemon.rs`)**: `execute_bwrap_exec` accepts the agent's `turn_token` alongside `cap_token` and daemon shutdown, so `PauseAgent` immediately kills in-flight `bwrap` subprocesses during `Ask` (`WaitingTool`) and returns `AskOutcome::Cancelled`.
*   **N6 (`semfs.rs`)**: `index_directory` increments `files_scanned` before `files_skipped` for symlinks, unreadable entries, and non-regular files (excluded directory names `.git`, `target`, `node_modules` remain skipped without counting as files), preserving `files_skipped <= files_scanned`.
*   **N7 (`cap.rs`)**: `resolve_tool_cap("exec")` validates optional `args.workdir` via `validate_abs_path` (blocking relative paths, `..`, and NULs) before checking prefix containment.
*   **N8 (`vcm.rs`, `lib.rs`, `daemon.rs`)**: Two-phase VCM append (`prepare_append_history` clones that single agent's `AgentVcm` and computes the updated state/page/evictions without mutating `Kernel` -> `state.db` atomic persistence -> `commit_append_history` swaps the updated state in on success). `Mutex<Kernel>` is never held across `.await` or `spawn_blocking`, and SQLite failures leave in-memory Zone 1 untouched.

### Pillar 2: Kernel-Grade Subprocess Confinement (`aether-sandbox`)

*   **Pure-Rust x86_64 cBPF Seccomp (`seccomp.rs`)**: Generates a 53-instruction (424-byte) cBPF filter that kills any non-x86_64 architecture (`AUDIT_ARCH_X86_64`) and any x32 ABI syscall (`nr >= 0x4000_0000`) with `SECCOMP_RET_KILL_PROCESS`, denies 45 dangerous syscalls (process debugging, cross-process memory, legacy & modern mount APIs, kernel modules, kexec, eBPF, perf, userfaultfd, `io_uring`, keyring, namespace escape, file-handle escape, `pidfd_getfd`, `kcmp`, legacy I/O privilege) with `SECCOMP_RET_ERRNO | EPERM`, and allows remaining syscalls (including `openat2`). Delivered over an `O_CLOEXEC` pipe whose kernel-assigned raw FD is cleared of `FD_CLOEXEC` in `pre_exec` (never hardcoding `dup2(..., 3)`, avoiding any collision with Rust's internal exec-error pipe) and passed dynamically to `bwrap --seccomp <fd>`.
*   **Nested User Namespace Hardening**: `build_bwrap_args` passes `--unshare-all --unshare-user --disable-userns --cap-drop ALL` (verified on `bubblewrap 0.13.1`), preventing sandboxed code from creating nested user namespaces via `clone`/`clone3`.
*   **Per-Sandbox Cgroup v2 Limits (`cgroup.rs`)**: Wraps `bwrap` with `systemd-run --user --scope --quiet --collect --unit aether-sbx-<uuid> -p TasksMax=<max_pids> -p MemoryMax=<memory_max_bytes> -p MemorySwapMax=0 [-p CPUQuota=<pct>%] -- <bwrap> ...`. Defaults: `max_pids = 64` (min `4`), `memory_max_bytes = 256 MiB` (min `16 MiB`), `cpu_quota_percent = Some(100)` (min `1`), `CgroupMode::Auto`, `SeccompMode::Required`. `RLIMIT_NOFILE = 256` and `RLIMIT_FSIZE = 64 MiB` are applied in `pre_exec` after clearing `FD_CLOEXEC` on the seccomp pipe (verified empirically because `systemd-run --scope` rejects `Limit*` service properties).
*   **Composed Startup Probe**: `probe_sandbox_capabilities` runs once at startup inside `spawn_blocking`, testing `openat2`, `bwrap`, `bwrap --seccomp`, and the **composed** `systemd-run --user --scope -- bwrap --seccomp <fd>` invocation end-to-end. `CgroupMode::Auto` resolves once at startup (zero per-`Exec` probe overhead). If an enforced mode is unavailable, `aetherd` stays up reporting `healthy: false` in `DaemonHealth` while `Exec` fails closed with `ErrorCode::SandboxUnavailable`.

### Pillar 3: Protocol Versioning, New Capabilities, Clock Guard & Token Calibration

*   **Protocol Versioning (`PROTOCOL_VERSION = 2`)**: Envelopes carry `protocol_version` (defaulting to `1` when omitted for v0.1 wire compatibility). The daemon decodes a lightweight header (`protocol_version`, `request_id`, raw JSON `syscall`) *before* deserializing `SyscallRequest`, rejecting `0` or `> 2` with `ErrorCode::UnsupportedProtocolVersion` and closing the connection. v0.1 clients safely ignore v1.0's additive response fields because v0.1 response structs omit `deny_unknown_fields`.
*   **New `CapabilityScope` Variants**:
    *   `Net { allowed_hosts, allowed_ports, allow_http, max_response_bytes }`: Read-only `GET`/`HEAD` egress, admissible for `Goldfish` when attenuated (and auto-inherited in `attenuate_goldfish_readonly`). Hosts must be canonical `IpAddr`s or strict RFC 1123 ASCII hostnames (no wildcards, trailing dots, or non-canonical numeric/octal/hex IPv4 aliases).
    *   `SemFsWrite { root }`: Elephant-only (`open_dir_path_nosymlink` canonicalized on grant, checked against `protected_paths`). Authorizes the `semfs_index` LLM tool when paired with an active `FsRead` covering the target path (`SyscallRequest::SemFsIndex` remains operator-only).
    *   `Delegate { max_children, max_child_budget, allow_roles }`: Elephant-only. In v1.0, `allow_roles` must be non-empty and contain only `AgentRole::Goldfish` (rejecting `Elephant` with `InvalidRequest`).
*   **Lock-Free Monotonic Clock-Rollback Guard (`MonotonicClock`)**: Anchored once at daemon boot on `boot_instant: Instant` and `boot_effective_ms = max(boot_wall_ms, persisted_last_seen_ms)` (from `state.db`'s `daemon_meta` table, failing closed if stored value is corrupt). Runtime reads compute `max(wall_ms, boot_effective_ms + elapsed)` via lock-free atomics (zero `Mutex<Kernel>` locking): expired capabilities never revive on rollback, active short-lived capabilities still expire at 1x real elapsed time during rollback, and S3 suspend/resume forward jumps advance the watermark. Emits `ClockRollbackDetected` once per rollback episode (`wall_ms + 1000 < watermark`) using a latch.
*   **In-Memory Adaptive Token Calibration**: Each `AgentVcm` tracks an in-memory `chars_per_token_milli: u32` (default `4000`, clamped `[1000, 8000]`, exposed on `VcmInspectInfo`). Updated via EMA (`alpha = 0.25`) *only* when `ctx.provider.name() == "openai"`, `resp.prompt_tokens > 0`, and `prompt_chars >= 200` (where `prompt_chars` includes both message text/tool_calls AND serialized `req.tools` JSON to prevent tool-schema distortion). Previously committed Zone 0/1 page token counts stay immutable; new pages, truncation bounds, and pre-flight checks use the agent's ratio. `DeterministicProvider` and `CassetteProvider` stay pinned at `4000`.

### Pillar 4: Brokered SSRF-Proof Network Egress & Native EGM Delegation

*   **Brokered `HttpFetch` (`aetherd/src/net.rs`)**:
    *   Strictly `GET` and `HEAD`; bounded by an 8-permit `net_ops` semaphore.
    *   Uses **one** shared `reqwest::Client` on `DaemonCtx` configured with `.no_proxy()` (blocking ambient proxy SSRF bypass), `.redirect(Policy::none())`, no compression features (blocking decompression bombs), and `.dns_resolver(Arc::new(SsrfSafeResolver))` (resolving via `tokio::net::lookup_host` with a `5s` timeout, validating *every* returned IP against `is_blocked_ip`, and returning all validated `SocketAddr`s for dual-stack fallback).
    *   Comprehensive `is_blocked_ip`: blocks all non-global IPv4 ranges (`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8` unless test loopback flag, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`) and uses a strict IPv6 global-unicast allowlist (`2000::/3` excluding `2001::/32`, `2001:db8::/32`, `2002::/16`, `3fff::/20`), explicitly applying IPv4 checks to `::ffff:0:0/96` IPv4-mapped and `::/96` IPv4-compatible addresses and `::1` via loopback check. Literal IP URLs (`Host::Ipv4`/`Host::Ipv6`) are checked directly before `client.execute(...)`.
    *   Manual redirects up to `5` hops: every hop rejects URL userinfo, re-validates scheme/host/port allowlist, rejects `https -> http` downgrade and missing/invalid `Location` (`SandboxDenied`), strips `Authorization` and `Cookie` on cross-origin `(scheme, host, port)` changes, and caps body reads at `min(cap.max_response_bytes, 512 KiB)`.
    *   `DaemonConfig.allow_loopback_net_for_tests: bool` defaults to `false` and is never exposed via CLI flags, env vars, or `--config` JSON.
*   **Native EGM Delegation (`DelegateGoldfish` + `delegate_goldfish` tool)**:
    *   Requires parent `Elephant` in `Ready` (top-level) or `WaitingTool` (nested inside `Ask`).
    *   Inside `ctx.mutation_lock`: verifies active `Delegate` cap, `token_budget <= max_child_budget`, and `active_children_count < max_children`; spawns read-only `Goldfish` child (`max_context_tokens = parent.max_context_tokens`, escrowed budget, `attenuate_goldfish_readonly` with `path_bounds`), persists to `state.db`, audits `AgentSpawned` + critical `GoldfishDelegated`, and commits.
    *   Executes `handle_ask_inner` with `acquire_turn_gate = true` (top-level) or `false` (nested, reusing parent's `TurnGate` permit to avoid single-permit deadlock) and propagates `delegate_cap_token` (+ parent `turn_token` when nested) as `extra_cancel`. Tool `max_steps` is clamped to `1..=16`.
    *   Unconditionally terminates the child under `mutation_lock` (idempotent if already killed by parent termination, returning `budget_refunded = 0`), revokes child caps, purges `vcm:<child_id>/*`, and refunds unused budget to the parent.

### Pillar 5: Inference Resilience & Streaming Event Long-Poll

*   **`OpenAiCompatProvider` (`openai.rs`)**: Retries HTTP `429`/`502`/`503`/`504` and connect/timeout errors up to `3` times with integer `Retry-After` (capped at `30s`; HTTP-date falls back to backoff) or exponential backoff (`250ms * 2^attempt` + up to 25% UUID-seeded jitter), immediately cancelled when `handle_ask` drops the future on `tokio::select!`. Includes a `CircuitBreaker` (`failure_threshold = 5`, `cooldown = 30s`) that counts only upstream/transient failures (never `400`/`401`/`403`/`404`/`422`), uses `HalfOpen { probe_in_flight: bool }` with an RAII `ProbeGuard` that resets to `Open` if cancelled mid-probe, and exposes `InferenceProvider::is_circuit_open(&self) -> bool { false }` (forwarded by `CassetteProvider`).
*   **`SubscribeEvents` Long-Poll & Lifecycle Events**: `KernelEventBus` triggers an `Arc<tokio::sync::Notify>` on every `publish`. `SubscribeEvents.wait_ms` (capped at `25_000 ms`, leaving a 5s margin under the 30s UDS I/O timeout) pins and enables `notified()` *before* checking `events_after` to prevent lost wakeups. `handle_ask` publishes structured `TurnStarted`, `StepCompleted`, `ToolStarted`, `ToolCompleted`, and `TurnCompleted` events.

### Pillar 6: Storage Migrations, Backup, Audit Anchoring, Config & Telemetry

*   **Migrations (`migrations.rs`)**: Single source of truth for `STATE_SCHEMA`, `AUDIT_SCHEMA`, and `SEMFS_SCHEMA`. On existing DBs, checks `PRAGMA user_version` read-only *before* opening WAL mode, rejecting `version < 0 || version > 1` untouched. Runs `PRAGMA quick_check` on boot (fail-closed for `state.db` and `audit.db`; warning + rebuild hint for disposable `semfs.db`). Upgrades v0.1 (`user_version = 0`) cleanly to `1` (`daemon_meta` in `state.db`; `audit_checkpoints` in `audit.db`; verified schema in `semfs.db`).
*   **Online Backup (`DaemonBackup`)**: Validates absolute non-overlapping `target_dir`, creates `0o700` dir validated via `open_dir_path_nosymlink`, verifies directory is completely empty via `fs::read_dir` (blocking pre-existing files and dangling symlinks), holds `ctx.mutation_lock` + `audit.flush()` across `state.db` and `audit.db` parameterized `VACUUM INTO ?1` for causal consistency, then acquires `ctx.heavy_ops` for `semfs.db` `VACUUM INTO ?1`, sets `0o600`, writes atomic `manifest.json` with SHA-256 digests, and cleans up partial files on any failure.
*   **Audit Checkpointing & JSONL Export (`audit.rs`)**: Pure-Rust RFC 2104 HMAC-SHA256 using `sha2::Sha256`. `AuditCheckpoint` records `(last_seq, tip_hash, anchor_alg, anchor_hex)` in `audit_checkpoints` (`hmac-sha256` if `--audit-hmac-key` loaded via `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` + unconditional `fstat` `0o600`/owner check, else `sha256`). `AuditVerify` checks `audit_checkpoints` via `ValueRef`, fails closed if any `hmac-sha256` row exists without a loaded key or if a `'sha256'` downgrade occurs while an HMAC key is loaded, and supports optional `expected_tip: Option<(i64, String)>` for out-of-band anchor checks. `AuditExport` streams bounded JSONL (`limit` `1..=5000`, capped at `768 KiB` per frame).
*   **Config File & Structured Logging (`config.rs`)**: `--config <PATH>` (`#[serde(deny_unknown_fields)]`, no `llm_api_key`, no `allow_loopback_net_for_tests`, nested optional `resource_limits`) opened via `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` with unconditional `fstat` `S_ISREG`/`uid == euid`/`0o600` check (including under root). Precedence: CLI > env > config > defaults. `--log-format <pretty|json>` uses a custom zero-dep `FormatEvent` JSON formatter; secrets are redacted from `Debug` and logs.
*   **Health & Metrics (`metrics.rs`)**: Lock-free `AtomicU64` counters and latency stats (`count`, `sum_ms`, `max_ms`) plus live DB sizes and active counts. `DaemonHealth` checks DB connectivity, circuit breaker, and sandbox capabilities (`clock_rollback_detected` is surfaced as a warning field without flipping `healthy` to `false` because `MonotonicClock` keeps capability enforcement safe).

### Pillar 7: Production CLI, Diagnostics & Systemd Deployment

*   **CLI Command Groups (`aether-cli`)**:
    *   Operations: `aether daemon health`, `aether daemon metrics [--prometheus]`, `aether daemon backup <DIR>`, `aether doctor` (reusing `aether-sandbox::probe_sandbox_capabilities` + optional live daemon check).
    *   Egress & Delegation: `aether net fetch <AGENT_ID> --cap <CAP_ID> [--method get|head] [--header K:V]... [--timeout-ms N] <URL>`, `aether agent delegate <PARENT_ID> ... <PROMPT>`.
    *   Audit & Streaming: `aether audit checkpoint`, `aether audit verify [--expected-tip SEQ:HASH]`, `aether audit export [--after-seq N] [--limit N]`, `aether events [--after-seq N] [--limit N] [--wait-ms N] [--follow]`.
    *   Capability flags on `agent spawn`, `cap grant`, `cap attenuate`: `--net-host`, `--net-port`, `--net-allow-http`, `--net-max-bytes`, `--semfs-write`, `--delegate-max-children`, `--delegate-max-budget`.
*   **Deployment (`deploy/aetherd.service`)**: Hardened `systemd --user` unit (`~/.config/systemd/user/aetherd.service`, `WantedBy=default.target`) with `UMask=0077`, `Restart=on-failure`, `RestartSec=3`, `TimeoutStopSec=15`, `KillSignal=SIGTERM`, `LimitNOFILE=4096`, `MemoryMax=512M`, and `EnvironmentFile=-%h/.config/aetheros/env`.

--------------------------------------------------------------------------------

## Alternatives Considered

1.  **Pure-Rust cBPF vs. External `seccompiler`/`libseccomp`**: External crates violate the zero-new-dependency constraint and add C/FFI surface. A 53-instruction pure-Rust `SockFilter` array is auditable in ~120 lines and verified directly against `/usr/include/asm/unistd_64.h`.
2.  **Denylist vs. Allowlist Seccomp Policy**: An allowlist breaks arbitrary user-allowed binaries (`/usr/bin/python3`, compilers, coreutils) across glibc upgrades. Combining `--unshare-all --unshare-user --disable-userns --cap-drop ALL` with a 45-syscall denylist + x32/i386 kill blocks kernel-exploit and namespace-escape surfaces while keeping standard tools functional.
3.  **`systemd-run --user --scope` vs. Direct `/sys/fs/cgroup` Writes**: Unprivileged workstation processes lack write permissions to `/sys/fs/cgroup` outside a systemd-delegated user slice; `systemd-run --user --scope` works out of the box without root or custom PAM setup.
4.  **Daemon-Brokered `HttpFetch` (`SsrfSafeResolver`) vs. `bwrap --share-net`**: Sharing the network namespace lets sandboxed binaries bypass host allowlists, hit `127.0.0.1`/IMDS, or open raw sockets. A single shared `reqwest::Client` with `.no_proxy()` and `SsrfSafeResolver` eliminates DNS rebinding, preserves dual-stack fallback, and keeps subprocesses 100% network-isolated.
5.  **In-Memory vs. Persisted `chars_per_token_milli`**: Persisting per-agent token ratios adds an `ALTER TABLE` migration and per-step DB writes for an approximate heuristic; keeping the EMA in memory gives live BPE adaptation with zero schema bloat.
6.  **`VACUUM INTO ?1` vs. Raw WAL File Copy**: Copying `.db`/`-wal`/`-shm` risks torn snapshots during concurrent writes. Parameterized `VACUUM INTO ?1` produces clean, compacted, standalone SQLite files online.
7.  **`aether-cli -> aether-sandbox` vs. Duplicating `unsafe` Probes in `aether-cli`**: Reusing leaf crate `aether-sandbox` preserves the strictly acyclic 5-crate DAG and avoids duplicating cBPF/`openat2` FFI code inside the CLI.

--------------------------------------------------------------------------------

## Risks, Limits & Threat Model

*   **Same-UID Adversary & Local Audit Truncation**: `SO_PEERCRED` trusts the local Linux UID as operator. A malicious unsandboxed same-UID process could still overwrite `audit.db`; operators requiring external tamper-resistance must archive checkpoint receipts (`seq:tip_hash`) off-host and pass `--expected-tip` to `aether audit verify`.
*   **`systemd-run --scope` FD Inheritance**: Passing the seccomp pipe FD through `systemd-run --user --scope` into `bwrap` is empirically verified on Linux `7.3.11-2-omarchy`, not a POSIX guarantee. The mandatory composed startup probe detects any future systemd regression immediately and fails closed under `CgroupMode::Required`.
*   **`CgroupMode::Auto` Fallback**: On hosts without a running `systemd --user` session, `CgroupMode::Auto` falls back to direct `bwrap` (still enforcing seccomp, namespaces, `RLIMIT_NOFILE`, and `RLIMIT_FSIZE`, but without per-sandbox PID/RAM/CPU caps). Production deployments requiring hard PID/RAM bounds should set `cgroup_mode = "required"`.
*   **Fileless Execution Inside `/tmp`**: `bwrap` mounts `/tmp` as a 64 MiB tmpfs without `noexec` and allows `memfd_create`/`execveat` so standard compilers/interpreters can operate; confinement relies on namespace isolation, capability drops, seccomp, and cgroup limits rather than preventing execution inside the sandbox.
*   **Clock-Rollback Unclean Crash Window & Future-RTC Poisoning**: `last_seen_ms` is persisted on startup, state transactions, and shutdown; a `SIGKILL` followed by a wall-clock rollback during an idle window can miss the idle delta. If a host ever boots with a bogus far-future RTC clock (e.g., +10 years), `MonotonicClock` prevents active TTL freezing, and operators can inspect/reset `daemon_meta['last_seen_ms']` offline via `sqlite3` while `aetherd` is stopped.
*   **`PRAGMA quick_check` Scope**: Verifies B-tree and `UNIQUE` integrity rapidly at boot without running a full `PRAGMA foreign_key_check` table scan.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

### 1. Workspace & Crate Dependency Plan (Zero New External Crates)

| File | Exact Changes |
| :--- | :--- |
| `Cargo.toml` | Bump `[workspace.package] version = "1.0.0"`; add `[profile.release]` (`lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`). Zero changes to `[workspace.dependencies]`. |
| `crates/aether-proto/Cargo.toml` | Unchanged (`serde`, `serde_json`, `thiserror`, `uuid`, `tokio` `io-util`). |
| `crates/aether-sandbox/Cargo.toml` | Unchanged (`thiserror`, `libc`, `tokio` `macros/process/time/io-util`, `tokio-util`, `uuid`). |
| `crates/aether-kernel/Cargo.toml` | Unchanged (`aether-proto`, `serde`, `serde_json`, `thiserror`, `uuid`, `sha2`, `hex`, `tokio` `sync/time`, `tokio-util`, `tracing`). |
| `crates/aetherd/Cargo.toml` | Re-enable `serde.workspace = true` (already locked in `Cargo.lock`) for `config.rs`. |
| `crates/aether-cli/Cargo.toml` | Add `aether-sandbox.workspace = true` (leaf crate; acyclic DAG preserved) and enable `"signal"`, `"time"` on `tokio` (already locked in `Cargo.lock`). |

### 2. Authoritative Protocol Contracts (`crates/aether-proto`)

#### Core Constants, Enums & Structs (`crates/aether-proto/src/types.rs`)

```rust
pub const PROTOCOL_VERSION: u16 = 2;
pub fn default_legacy_protocol_version() -> u16 { 1 }
pub fn default_chars_per_token_milli() -> u32 { 4000 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    InvalidRequest,
    UnsupportedProtocolVersion,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HttpMethod {
    Get,
    Head,
}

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
    Net {
        allowed_hosts: Vec<String>,
        allowed_ports: Vec<u16>,
        allow_http: bool,
        max_response_bytes: usize,
    },
    SemFsWrite { root: PathBuf },
    Delegate {
        max_children: u32,
        max_child_budget: u64,
        allow_roles: Vec<AgentRole>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SandboxCapabilities {
    pub openat2_available: bool,
    pub bwrap_available: bool,
    pub bwrap_version: Option<String>,
    pub seccomp_available: bool,
    pub seccomp_enforced: bool,
    pub cgroup_v2_available: bool,
    pub cgroup_v2_enforced: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupFileEntry {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub aether_version: String,
    pub schema_version: i32,
    pub created_at_ms: i64,
    pub target_dir: PathBuf,
    pub files: Vec<BackupFileEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCheckpointRecord {
    pub checkpoint_id: i64,
    pub created_at_ms: i64,
    pub last_seq: i64,
    pub tip_hash: String,
    pub anchor_alg: String,
    pub anchor_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    pub healthy: bool,
    pub version: String,
    pub uptime_ms: u64,
    pub state_db_ok: bool,
    pub audit_db_ok: bool,
    pub semfs_db_ok: bool,
    pub clock_rollback_detected: bool,
    pub inference_circuit_open: bool,
    pub sandbox: SandboxCapabilities,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LatencyStats {
    pub count: u64,
    pub sum_ms: u64,
    pub max_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    pub uptime_ms: u64,
    pub agent_count: u64,
    pub active_agent_count: u64,
    pub syscalls_total: u64,
    pub syscall_errors_total: u64,
    pub active_connections: u64,
    pub active_turns: u64,
    pub turns_completed: u64,
    pub turns_preempted: u64,
    pub turns_cancelled: u64,
    pub tools_executed: u64,
    pub sandbox_denials: u64,
    pub net_requests_total: u64,
    pub net_denials_total: u64,
    pub delegations_total: u64,
    pub inference_retries_total: u64,
    pub inference_latency: LatencyStats,
    pub exec_latency: LatencyStats,
    pub state_db_bytes: u64,
    pub audit_db_bytes: u64,
    pub semfs_db_bytes: u64,
}
```

*   `DaemonStatus` adds `#[serde(default)] pub sandbox: SandboxCapabilities`.
*   `VcmInspectInfo` adds `#[serde(default = "default_chars_per_token_milli")] pub chars_per_token_milli: u32`.

#### Envelopes & Syscalls (`crates/aether-proto/src/syscall.rs`)

```rust
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestEnvelope {
    #[serde(default = "default_legacy_protocol_version")]
    pub protocol_version: u16,
    pub request_id: Uuid,
    pub syscall: SyscallRequest,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    #[serde(default = "default_legacy_protocol_version")]
    pub protocol_version: u16,
    pub request_id: Uuid,
    pub result: SyscallResponse,
}

/// Two-phase server decode header so unknown future syscalls still return UnsupportedProtocolVersion.
#[derive(Debug, Clone, Deserialize)]
pub struct RawRequestHeader {
    #[serde(default = "default_legacy_protocol_version")]
    pub protocol_version: u16,
    pub request_id: Uuid,
    pub syscall: serde_json::Value,
}
```
Provide `RequestEnvelope::new(syscall)` (stamping `PROTOCOL_VERSION` and `Uuid::new_v4()`) and `ResponseEnvelope::new(request_id, result)` (stamping `PROTOCOL_VERSION`).

| `SyscallRequest` Variant (v1.0 Additions / Updates) | `ResponsePayload` Variant |
| :--- | :--- |
| `SubscribeEvents { after_seq: u64, limit: Option<usize>, #[serde(default)] wait_ms: Option<u64> }` | `Events { events: Vec<KernelEvent>, dropped_before_seq: Option<u64> }` |
| `AuditVerify { #[serde(default)] expected_tip: Option<(i64, String)> }` *(note: unit variant `AuditVerify` in v0.1! Wait: to preserve 100% wire compatibility with v0.1 `"AuditVerify"` JSON AND v0.1 Rust matches, keep `AuditVerify` as a unit variant and add `AuditVerifyTip { expected_seq: i64, expected_hash: String }`!)* | `AuditVerified(AuditVerifyResult)` |
| `HttpFetch { agent_id: AgentId, cap_id: CapId, method: HttpMethod, url: String, #[serde(default)] headers: Vec<(String, String)>, timeout_ms: Option<u64> }` | `HttpFetchResult { status: u16, final_url: String, headers: Vec<(String, String)>, body_utf8: String, bytes: usize, truncated: bool }` |
| `DelegateGoldfish { parent_agent_id: AgentId, cap_id: Option<CapId>, name: Option<String>, system_prompt: String, prompt: String, token_budget: u64, max_steps: Option<u32>, path_bounds: Option<Vec<PathBuf>>, recall_query: Option<String>, recall_k: Option<usize>, ttl_secs: Option<u64> }` | `DelegatedGoldfishResult { child_agent_id: AgentId, outcome: AskOutcome, answer: Option<String>, steps_taken: u32, tokens_used: u64, budget_refunded: u64 }` |
| `DaemonHealth` | `Health(HealthReport)` |
| `DaemonMetrics` | `Metrics(MetricsSnapshot)` |
| `DaemonBackup { target_dir: PathBuf }` | `BackupCompleted(BackupManifest)` |
| `AuditCheckpoint` | `AuditCheckpointed(AuditCheckpointRecord)` |
| `AuditExport { after_seq: Option<i64>, limit: Option<usize> }` | `AuditExported { jsonl: String, count: u64, last_seq: Option<i64>, truncated: bool }` |

*(Keeping `SyscallRequest::AuditVerify` as a unit variant and adding `SyscallRequest::AuditVerifyTip { expected_seq: i64, expected_hash: String }` preserves 100% v0.1 wire and source compatibility with zero breakage in `e2e_os.rs` and `aether-proto` tests!)*

#### v1.0 Error Mapping & New Audit Events

| Condition | Exact `ErrorCode` | Critical Audit Event | CLI Exit Code |
| :--- | :--- | :---: | :---: |
| `protocol_version == 0 \|\| > 2` | `UnsupportedProtocolVersion` | No | `1` |
| `HttpFetch` host/port/scheme not covered by `Net` cap | `CapabilityDenied` | `SandboxDenied` | `3` |
| `HttpFetch` blocked IP / DNS empty / userinfo / `https->http` downgrade / redirect `> 5` / invalid `Location` | `SandboxDenied` | `SandboxDenied` | `3` |
| `HttpFetch` success | *(Ok)* | `NetRequest` (critical) | `0` |
| `DelegateGoldfish` missing `Delegate` cap or `active_children >= max_children` | `CapabilityDenied` | `SandboxDenied` | `3` |
| `DelegateGoldfish` `token_budget > max_child_budget` or disallowed role | `AttenuationViolation` | `SandboxDenied` | `3` |
| `DelegateGoldfish` parent not `Ready` (top-level) / `WaitingTool` (nested) | `AgentNotReady` | No | `1` |
| `DelegateGoldfish` child spawned | *(Ok)* | `GoldfishDelegated` (critical) | `0` |
| `DaemonBackup` overlapping protected path / symlink / non-empty dir | `SandboxDenied` | `SandboxDenied` | `3` |
| `DaemonBackup` success | *(Ok)* | `DaemonBackup` (normal) | `0` |
| `AuditCheckpoint` success | *(Ok)* | `AuditCheckpointed` (normal) | `0` |
| `MonotonicClock` rollback detected (`wall_ms + 1000 < watermark`) | *(monotonic floor)* | `ClockRollbackDetected` (critical, once per episode) | — |
| `SeccompMode::Required` / `CgroupMode::Required` unavailable | `SandboxUnavailable` | `SandboxDenied` | `3` |

### 3. Exact cBPF Seccomp & Cgroup v2 Specification (`crates/aether-sandbox`)

*   `SandboxError::KernelUnsupported` display string updated to `"kernel does not support required sandbox feature: {0}"`.
*   **Exact cBPF Constants (`crates/aether-sandbox/src/seccomp.rs`)**:
    *   `#[repr(C)] pub struct SockFilter { pub code: u16, pub jt: u8, pub jf: u8, pub k: u32 }`
    *   `AUDIT_ARCH_X86_64: u32 = 0xC000_003E`
    *   `X32_SYSCALL_BIT: u32 = 0x4000_0000`
    *   `SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000`
    *   `SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0001`
    *   `SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000`
    *   `BPF_LD_W_ABS: u16 = 0x20`, `BPF_JMP_JEQ_K: u16 = 0x15`, `BPF_JMP_JGE_K: u16 = 0x35`, `BPF_RET_K: u16 = 0x06`
    *   `OFFSET_NR: u32 = 0`, `OFFSET_ARCH: u32 = 4`
*   **Exact 45 Denied Linux x86_64 `__NR_*` Syscalls (all verified from `/usr/include/asm/unistd_64.h`)**:
    `101` (`ptrace`), `103` (`syslog`), `134` (`uselib`), `135` (`personality`), `154` (`modify_ldt`), `155` (`pivot_root`), `161` (`chroot`), `163` (`acct`), `165` (`mount`), `166` (`umount2`), `167` (`swapon`), `168` (`swapoff`), `169` (`reboot`), `172` (`iopl`), `173` (`ioperm`), `175` (`init_module`), `176` (`delete_module`), `179` (`quotactl`), `246` (`kexec_load`), `248` (`add_key`), `249` (`request_key`), `250` (`keyctl`), `272` (`unshare`), `298` (`perf_event_open`), `303` (`name_to_handle_at`), `304` (`open_by_handle_at`), `308` (`setns`), `310` (`process_vm_readv`), `311` (`process_vm_writev`), `312` (`kcmp`), `313` (`finit_module`), `320` (`kexec_file_load`), `321` (`bpf`), `323` (`userfaultfd`), `425` (`io_uring_setup`), `426` (`io_uring_enter`), `427` (`io_uring_register`), `428` (`open_tree`), `429` (`move_mount`), `430` (`fsopen`), `431` (`fsconfig`), `432` (`fsmount`), `433` (`fspick`), `438` (`pidfd_getfd`), `442` (`mount_setattr`).
*   **Exact 53-Instruction Program Layout (424 bytes, `N = 45`)**:
    *   `[0]`: `LD [4]` (`OFFSET_ARCH`)
    *   `[1]`: `JEQ AUDIT_ARCH_X86_64, jt=1, jf=0`
    *   `[2]`: `RET SECCOMP_RET_KILL_PROCESS` *(blocks i386 / non-x86_64 ABI)*
    *   `[3]`: `LD [0]` (`OFFSET_NR`)
    *   `[4]`: `JGE X32_SYSCALL_BIT, jt=0, jf=1` *(blocks x32 ABI and high-bit `nr`)*
    *   `[5]`: `RET SECCOMP_RET_KILL_PROCESS`
    *   `[6 + i]` for `i in 0..45`: `JEQ DENIED_SYSCALLS[i], jt=(45 - i) as u8, jf=0` *(match -> `[52]`, mismatch -> `[6 + i + 1]`)*
    *   `[51]`: `RET SECCOMP_RET_ALLOW`
    *   `[52]`: `RET SECCOMP_RET_ERRNO_EPERM`
*   **FD Delivery**: `create_seccomp_pipe()` creates an `O_CLOEXEC` pipe via `libc::pipe2`, writes all 424 little-endian bytes to the write end, closes the write end, and returns the read end as `OwnedFd`. `build_bwrap_args(spec: &BwrapSpec, seccomp_fd: Option<RawFd>)` appends `--unshare-all --unshare-user --disable-userns` and (when `Some(fd)`) `--seccomp <fd>`. In `pre_exec`: `libc::fcntl(fd, libc::F_SETFD, 0)` clears `FD_CLOEXEC` on that exact FD, then `setrlimit(RLIMIT_FSIZE, 67_108_864)` and `setrlimit(RLIMIT_NOFILE, 256)` run. Keep `OwnedFd` alive until after `cmd.spawn()`.
*   **Cgroup Types & Probing (`cgroup.rs`, `lib.rs`)**:
    *   `SeccompMode::{Required, Disabled}` (default `Required`), `CgroupMode::{Required, Auto, Disabled}` (default `Auto`), `ResourceLimits { max_pids: u32 = 64, memory_max_bytes: u64 = 268_435_456, cpu_quota_percent: Option<u32> = Some(100) }` with `ResourceLimits::validate()` (`max_pids >= 4`, `memory_max_bytes >= 16 MiB`, `cpu_quota_percent.map_or(true, |p| p >= 1)`).
    *   `build_systemd_scope_args(unit_name, limits, bwrap_bin, bwrap_args)` emits `--user --scope --quiet --collect --unit <unit_name> -p TasksMax=<max_pids> -p MemoryMax=<memory_max_bytes> -p MemorySwapMax=0 [-p CPUQuota=<pct>%] -- <bwrap_bin> <bwrap_args...>`.
    *   `BwrapSpec` adds `seccomp_mode: SeccompMode`, `cgroup_mode: CgroupMode`, `resource_limits: ResourceLimits`, `systemd_run_bin: PathBuf` (with `Default` helper fields).
    *   `pub fn probe_cgroup_v2(systemd_run_bin: &Path) -> bool` and `pub fn probe_sandbox_capabilities(bwrap_bin: &Path, systemd_run_bin: &Path) -> SandboxProbe` are **synchronous** (bounded by 5s wait polling) and invoked inside `tokio::task::spawn_blocking` at daemon startup (and directly in `aether doctor`). When both `seccomp` and `systemd-run` are present, `probe_sandbox_capabilities` verifies the **composed** `systemd-run --user --scope ... -- bwrap ... --seccomp <fd> -- /usr/bin/true` invocation.

### 4. Exact Kernel Contracts (`crates/aether-kernel`)

*   **Exhaustive `CapabilityScope` handling (`cap.rs`, `lib.rs`)**:
    *   `scope_dir_paths`: `SemFsWrite { root } => vec![root.as_path()]`, `Net | Delegate => vec![]`.
    *   `scope_matches_path_bounds`: `SemFsWrite { root } => path_bounds.iter().any(|b| root.starts_with(b))`, `Net | Delegate => true`.
    *   `is_goldfish_allowed_scope`: `true` for `FsRead | SemFsQuery | Infer | Net`; `false` for `FsWrite | Exec | SemFsWrite | Delegate`. Update Goldfish error messages in `lib.rs` to include `Net`.
    *   `validate_scope_structure`: `Net` validates non-empty hosts (canonical `IpAddr` or strict RFC 1123 ASCII hostname without wildcards/trailing dots/numeric-octal-hex aliases), non-empty ports `> 0`, `1 <= max_response_bytes <= 524_288`; `SemFsWrite` calls `validate_abs_path`; `Delegate` validates `max_children >= 1`, `max_child_budget >= 1`, `allow_roles == [AgentRole::Goldfish]` (non-empty, Goldfish-only in v1.0).
    *   `resolve_tool_cap`:
        *   `"exec"` (N7): validates optional `args["workdir"]` via `validate_abs_path`.
        *   `"http_fetch"`: reads pre-normalized `_scheme` (`"http"`/`"https"`), `_host` (lowercased canonical host/IP without brackets), `_port` (`u16`) populated by `aetherd::run_ask_tool` via `reqwest::Url::parse`; matches active `Net` cap.
        *   `"semfs_index"`: reads pre-canonicalized `root_path` populated by `aetherd::run_ask_tool` via `open_dir_path_nosymlink`, validates `validate_abs_path`, requires BOTH an active `FsRead` covering `root_path` AND an active `SemFsWrite` covering `root_path` (returning the most-specific `SemFsWrite` `CapId`).
        *   `"delegate_goldfish"`: requires `args["token_budget"].as_u64() >= 1`, matches active `Delegate` cap where `allow_roles.contains(&AgentRole::Goldfish)` and `token_budget <= max_child_budget`.
*   **N4 Ancestor Refund (`sched.rs`)**: In `Scheduler::kill_cascade` (and mirrored identically in `daemon.rs::preview_kill_cascade`), walk upward via `parent_id` until finding the nearest ancestor not in `visited` whose state is not `Terminated | Preempted`, aggregating refunds in deterministic first-seen order (`Vec<(AgentId, u64)>`). Update existing unit test `sched::tests::escrow_refund_and_cascading_kill` to assert `vec![(ele_id, 70)]` and `ele.token_budget_total == 190`. Add `Scheduler::active_children_count(&self, parent_id: AgentId) -> u32`.
*   **N8 Two-Phase VCM & In-Memory Calibration (`vcm.rs`, `lib.rs`)**:
    *   Derive `Clone` on `AgentVcm`. Add `PreparedVcmAppend { agent_id, expected_next_seq, updated_vcm, page, evicted }`.
    *   `prepare_append_history(&self, ...)` clones that single agent's `AgentVcm`, runs the existing eviction + append logic on the clone, and returns `PreparedVcmAppend`. `commit_append_history(&mut self, prepared)` verifies `expected_next_seq` and replaces the agent's `AgentVcm`. Keep `append_history` as a thin wrapper calling prepare + commit.
    *   Add `chars_per_token_milli: u32` (default `4000`, clamped `[1000, 8000]`) on `AgentVcm`, plus `estimate_tokens_with_milli`, `estimate_page_tokens_with_milli`, `truncate_to_tokens_with_milli`, and `record_token_calibration(agent_id, prompt_chars, actual_prompt_tokens)` (EMA `((old * 3 + observed) / 4).clamp(1000, 8000)` when `prompt_chars >= 200 && actual_prompt_tokens > 0`). Wire `AgentVcm.chars_per_token_milli` into `prepare_append_history`, `push_ephemeral`, `insert_faulted_copy`, and expose `Kernel::estimate_agent_message_tokens(agent_id, &messages)` for `handle_ask` preflight.
*   **`InferenceProvider` (`infer.rs`)**: Add defaulted `fn is_circuit_open(&self) -> bool { false }` to `InferenceProvider` and forward it in `CassetteProvider`.
*   **`KernelEventBus` (`ipc.rs`)**: Add `notify: Arc<tokio::sync::Notify>`, invoke `notify.notify_waiters()` in `publish`, expose `notify_handle(&self) -> Arc<tokio::sync::Notify>` and `Kernel::event_notify(&self)`.

### 5. Exact Daemon & Storage Contracts (`crates/aetherd`)

#### `DaemonConfig` (`crates/aetherd/src/lib.rs`)
```rust
#[derive(Clone)]
pub struct DaemonConfig {
    pub state_dir: PathBuf,
    pub socket_path: PathBuf,
    pub provider: ProviderConfig,
    pub max_concurrent_turns: usize,           // default: 4
    pub bwrap_bin: PathBuf,                    // default: /usr/bin/bwrap
    pub systemd_run_bin: PathBuf,              // default: /usr/bin/systemd-run
    pub seccomp_mode: SeccompMode,             // default: SeccompMode::Required
    pub cgroup_mode: CgroupMode,               // default: CgroupMode::Auto
    pub resource_limits: ResourceLimits,       // default: 64 pids, 256 MiB, 100% CPU
    pub audit_hmac_key_path: Option<PathBuf>,  // default: None
    pub allow_loopback_net_for_tests: bool,    // default: false (NEVER exposed on CLI/env/config)
}
```
Implement `Default` for `DaemonConfig` and custom `Debug` redacting `ProviderConfig::OpenAi { api_key, .. }`.

#### SQLite Migration DDL (`crates/aetherd/src/migrations.rs`)
Single source of truth for all three DB schemas (`STATE_SCHEMA_VERSION = 1`, `AUDIT_SCHEMA_VERSION = 1`, `SEMFS_SCHEMA_VERSION = 1`):
1.  `check_existing_user_version_ro(path, max_version)`: if `path.exists()`, opens `SQLITE_OPEN_READ_ONLY`, reads `PRAGMA user_version`, rejects `v < 0 || v > max_version` without modifying the file.
2.  `verify_quick_check(conn, db_name)`: runs `PRAGMA quick_check;` and requires `"ok"`.
3.  `migrate_state_db(conn)`: if `user_version == 0`, runs v0.1 `agents`/`capabilities`/`vcm_pages` DDL plus:
    ```sql
    CREATE TABLE IF NOT EXISTS daemon_meta (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
    ```
    and sets `PRAGMA user_version = 1;`.
4.  `migrate_audit_db(conn)`: if `user_version == 0`, runs v0.1 `audit_events` DDL plus:
    ```sql
    CREATE TABLE IF NOT EXISTS audit_checkpoints (
        checkpoint_id INTEGER PRIMARY KEY AUTOINCREMENT,
        created_at_ms INTEGER NOT NULL,
        last_seq      INTEGER NOT NULL,
        tip_hash      TEXT NOT NULL,
        anchor_alg    TEXT NOT NULL CHECK(anchor_alg IN ('sha256', 'hmac-sha256')),
        anchor_hex    TEXT NOT NULL
    );
    ```
    and sets `PRAGMA user_version = 1;`.
5.  `migrate_semfs_db(conn)`: if `user_version == 0`, runs v0.1 `semfs_docs`/`semfs_chunks`/`semfs_fts`/triggers/`semfs_vectors` DDL and sets `PRAGMA user_version = 1;`.

#### `MonotonicClock`, `AuditActor`, `OpenAiCompatProvider`, `DaemonBackup`, `Ask` Tools & `main.rs`
*   **`MonotonicClock`**: Loaded in `start_daemon` from `state.load_last_seen_ms()` (failing closed on corrupt non-integer/negative value) **before** `reconcile_on_startup(boot_ms)`. Uses `AtomicI64` watermark + `boot_instant: Instant` + `AtomicBool` `in_rollback` + `AtomicBool` `ever_rolled_back`. Persists `last_seen_ms` on startup, inside `StateStore::with_tx`, and on shutdown.
*   **`AuditActor` (`audit.rs`)**: Keep `AuditActor::open(db_path)` delegating to `open_with_hmac_key(db_path, None)`. Add `health_check() -> bool`, `checkpoint(created_at_ms) -> Result<AuditCheckpointRecord, AuditError>`, `export_jsonl(after_seq, limit) -> Result<(String, u64, Option<i64>, bool), AuditError>` (`limit` clamped `1..=5000`, `0` -> empty with `last_seq: None`, byte cap `768 KiB`), `backup_to(dest: PathBuf) -> Result<(), AuditError>` (`VACUUM INTO ?1`), and `verify_chain_with_tip(expected_tip: Option<(i64, String)>)`. `verify_chain_sync` maps `seq -> entry_hash` while scanning `audit_events` (via `ValueRef`), then verifies every `audit_checkpoints` row via `ValueRef` (failing closed on missing HMAC key for `hmac-sha256`, on `'sha256'` downgrade when HMAC key is loaded, or on `expected_tip` mismatch, setting `first_corrupt_seq = Some(last_seq)`).
*   **`DaemonBackup`**: Exact 4 output files: `state.db`, `audit.db`, `semfs.db`, `manifest.json`. Holds `ctx.mutation_lock` across `state.db` + `audit.db` `VACUUM INTO ?1`, then `ctx.heavy_ops` for `semfs.db` `VACUUM INTO ?1`; cleans up partial files on any error.
*   **`OpenAiCompatProvider` (`openai.rs`)**: Add `with_retries_counter(self, counter: Arc<AtomicU64>) -> Self` and `with_resilience_config(...)` for fast unit tests. Implement `is_circuit_open(&self) -> bool`.
*   **`Ask` tool defaults & JSON outputs (`daemon.rs`)**:
    *   `http_fetch`: default `method = GET`, `headers = []`, `timeout_ms = 15_000` (max `60_000`); returns `{"status", "final_url", "bytes", "truncated", "body_utf8"}`.
    *   `semfs_index`: acquires `ctx.heavy_ops`, audits critical `ToolExec`; returns `{"files_scanned", "files_updated", "files_skipped", "files_removed"}`.
    *   `delegate_goldfish`: defaults `system_prompt = ""`, `max_steps = 8` (clamped `1..=16`), `recall_k = 5`, `ttl_secs = 3600`; propagates child `Err(pe)` after unconditional cleanup; returns `{"child_agent_id", "outcome", "answer", "steps_taken", "tokens_used", "budget_refunded"}`.
*   **`aetherd/src/main.rs` Config Precedence**: Convert all CLI options (`--provider`, `--cassette-mode`, `--max-concurrent-turns`, `--bwrap-bin`, plus new `--config`, `--log-format`, `--seccomp-mode`, `--cgroup-mode`, `--max-pids`, `--memory-max-bytes`, `--cpu-quota-percent`, `--systemd-run-bin`, `--audit-hmac-key`) to `Option<T>` (no Clap defaults) so `CLI > env > config > builtin_default` holds strictly. Supported env vars: `AETHER_CONFIG`, `AETHER_STATE_DIR`, `AETHER_SOCKET`, `AETHER_LOG_FORMAT`, `AETHER_LLM_BASE_URL`, `AETHER_LLM_API_KEY`, `AETHER_LLM_MODEL`. Initialize logging (`init_logging(resolved_log_format)`) *after* `Cli::parse()` and `load_config_file(...)`.

### 6. Exact CLI & Prometheus Contracts (`crates/aether-cli`)

*   **`SingleScopeArgs` Clap Group**: Use `#[command(group(ArgGroup::new("scope").required(true).multiple(false)))]` with `group = "scope"` ONLY on primary selectors (`scope_json`, `fs_read`, `fs_write`, `semfs_query`, `semfs_write`, `infer_max_tokens`, `net_host`, `delegate_max_children`). Modifiers sit outside `"scope"` with `requires`: `net_port`, `net_allow_http`, `net_max_bytes` require `net_host`; `delegate_max_budget` requires `delegate_max_children` and `delegate_max_children` requires `delegate_max_budget` (default `allow_roles: vec![AgentRole::Goldfish]`). Preserves `clap_rejects_invalid_usage`.
*   **`DoctorReport` (`aether doctor [--json]`)**: Calls `aether_sandbox::probe_sandbox_capabilities` and optionally connects to daemon (`DaemonHealth` + `AuditVerify`). JSON schema: `{ openat2_available, bwrap_available, bwrap_version, seccomp_available, cgroup_v2_available, socket_path, state_dir, daemon_reachable, daemon_healthy, audit_valid, ok }`.
*   **Prometheus Exposition (`daemon metrics --prometheus`)**: Series names `aether_<field_name>` (`aether_inference_latency_{count,sum_ms,max_ms}`, `aether_exec_latency_{count,sum_ms,max_ms}`): `# TYPE gauge` for `uptime_ms`, `agent_count`, `active_agent_count`, `active_connections`, `active_turns`, `*_max_ms`, `*_db_bytes`; `# TYPE counter` for all monotonic totals/counts/sums.
*   **Raw/Streaming Stdout**: `audit export` (non-JSON) prints raw JSONL without trailing extra newline (`print!`); `events --follow` prints one line per event (or one compact JSON line per event under `--json`), looping `SubscribeEvents { wait_ms: Some(5000) }` until `Ctrl-C`/`SIGTERM`.

### 7. Disjoint File-by-File Ownership & 4-Wave Phased Execution

#### Disjoint Ownership (6 Non-Overlapping Groups)
1.  **Workspace & Deploy**: `Cargo.toml`, `deploy/aetherd.service`.
2.  **`impl-proto`**: `crates/aether-proto/src/{lib.rs, types.rs, syscall.rs, codec.rs}`.
3.  **`impl-sandbox`**: `crates/aether-sandbox/src/{lib.rs, seccomp.rs, cgroup.rs, bwrap.rs}`.
4.  **`impl-kernel`**: `crates/aether-kernel/src/{lib.rs, cap.rs, sched.rs, vcm.rs, ipc.rs, infer.rs}`.
5.  **`impl-daemon`**: `crates/aetherd/Cargo.toml`, `crates/aetherd/src/{lib.rs, main.rs, config.rs, migrations.rs, metrics.rs, net.rs, audit.rs, state.rs, semfs.rs, openai.rs, daemon.rs}`, `crates/aetherd/tests/e2e_os.rs`.
6.  **`impl-cli`**: `crates/aether-cli/Cargo.toml`, `crates/aether-cli/src/{main.rs, format.rs}`, `crates/aether-cli/tests/e2e_cli.rs`.

*(Known cross-crate struct-literal update sites: `crates/aether-sandbox/src/bwrap.rs` tests, `crates/aetherd/tests/e2e_os.rs`, `crates/aether-cli/src/format.rs` tests, and `crates/aether-cli/tests/e2e_cli.rs` — each owned cleanly by its crate implementer using `..DaemonConfig::default()` / `RequestEnvelope::new(...)`.)*

#### 4-Wave Build & Checkpoint Schedule
*   **Wave 1 (Parallel)**: Workspace/Deploy + `impl-proto` (`cargo test -p aether-proto`) + `impl-sandbox` (`cargo test -p aether-sandbox`).
*   **Wave 2**: `impl-kernel` (`cargo test -p aether-kernel`, including updated `sched::tests::escrow_refund_and_cascading_kill`).
*   **Wave 3**: `impl-daemon` (`cargo test -p aetherd`).
*   **Wave 4**: `impl-cli` (`cargo test -p aether-cli`) -> Final workspace gates.

### 8. Offline Verification Matrix

| Gate | Command / Scope | Pass Criteria |
| :--- | :--- | :--- |
| Formatting & Lints | `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings` | Exit `0`, zero warnings |
| Release Build | `cargo build --release --workspace` | Exit `0` with `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"` |
| Zero New External Deps | `git diff Cargo.lock` | Zero new external crates added |
| Full Workspace Tests | `cargo test --workspace` | All 87 v0.1 tests (with N4 updated assertion) + all new v1.0 unit & E2E tests pass |
| Pillar 1 (N2–N8) | Unit + `e2e_os.rs` | Symlink `sun_path > 107` -> `InvalidSocketPath`; SQLite type tamper in `audit_events` & `audit_checkpoints` -> `valid: false`; 3-level kill refunds grandchild budget (`70` / `190`); `PauseAgent` cancels in-flight `bwrap` cleanly; `files_skipped <= files_scanned`; `exec.workdir` `..` rejected; VCM DB failure leaves Zone 1 unchanged |
| Pillar 2 (Sandbox) | `aether-sandbox` + `e2e_os.rs` | 53-insn cBPF blocks `ptrace`/`io_uring_setup` (`EPERM`) and x32 `nr >= 0x4000_0000` (`KILL_PROCESS`); `--unshare-user --disable-userns`; dynamic `--seccomp <fd>` + `systemd-run --user --scope` (`MemorySwapMax=0`, `TasksMax`, `MemoryMax`) + `RLIMIT_NOFILE`/`RLIMIT_FSIZE`; composed startup probe succeeds |
| Pillar 3 (Proto/Cap/Clock/VCM) | `aether-proto` + `aether-kernel` + `e2e_os.rs` | v1 omitted `protocol_version` accepted; v99 with unknown future syscall returns `UnsupportedProtocolVersion`; `Net`/`SemFsWrite`/`Delegate` attenuation & Goldfish rules; `MonotonicClock` advances during rollback & blocks revival; in-memory EMA calibrates on `openai` only (`DeterministicProvider` pinned at `4000`) |
| Pillar 4 (Net/Delegate) | `aetherd::net` + `e2e_os.rs` | All non-global IPv4/IPv6/IPv4-mapped/IPv4-compatible/NAT64/proxy/redirect-downgrade/escape cases denied + audited; cross-origin redirects strip `Authorization`/`Cookie`; loopback mock works only with `allow_loopback_net_for_tests = true`; `semfs_index` requires `FsRead` + `SemFsWrite`; `DelegateGoldfish` works top-level and nested (`max_concurrent_turns = 1`), propagates parent cancel/cap revoke, refunds unused budget |
| Pillar 5 (Resilience/Events) | `aetherd::openai` + `ipc` + `e2e_os.rs` | `429`/`503` retry with `Retry-After`; 5 upstream failures open circuit breaker (4xx does not), cancelled `HalfOpen` probe resets cleanly via `ProbeGuard`; `SubscribeEvents` `wait_ms` wakes on `Notify` delivering all 5 turn lifecycle events |
| Pillar 6 (Ops/Storage) | `aetherd::migrations/audit/config/metrics` + `e2e_os.rs` | v0.1 (`user_version = 0`) migrates cleanly to `1`; negative/future version fails closed untouched; `VACUUM INTO` backup holds `mutation_lock` for `state.db`+`audit.db`, rejects non-empty/dangling-symlink dir, writes `0o600` files + SHA-256 `manifest.json`; HMAC-SHA256 matches RFC 4231 vectors and fails closed without key / on downgrade / on `--expected-tip` mismatch; `0o644` config rejected; JSON logs parse as valid JSON; `DaemonHealth` and `DaemonMetrics` accurate |
| Pillar 7 (CLI/Deploy) | `aether-cli` + `e2e_cli.rs` | `doctor`, `daemon health`, `daemon metrics --prometheus`, `daemon backup`, `audit checkpoint`, `audit verify --expected-tip`, `audit export`, `events --follow`/`--wait-ms`, `net fetch`, `agent delegate`, and multi-flag cap args verified; `deploy/aetherd.service` is a valid `systemd --user` unit with `UMask=0077` |

--------------------------------------------------------------------------------

*Authoritative AetherOS v1.0 Production Specification — Frozen for Implementation*
