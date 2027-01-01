# AetherOS v1.0 Concepts Brief

*   **Author:** Jitheswar (`elephant-architect`)
*   **Date:** 2026-12-31
*   **Status:** Finalized (Frozen into [aether-os-v1.md](./aether-os-v1.md) — see [v1_04_resolution.md](./reviews/v1_04_resolution.md))
*   **Target Spec:** [aether-os-v1.md](./aether-os-v1.md)

--------------------------------------------------------------------------------

## 1. Starting Point (v0.1 Baseline)

AetherOS v0.1 proved the core user-space AI-OS design across five acyclic Rust crates (`aether-proto`, `aether-sandbox`, `aether-kernel`, `aetherd`, `aether-cli`), with 87 passing offline tests and zero compiler warnings. It delivers `openat2` file confinement, `bwrap` namespace isolation, kernel-held capability attenuation, Elephant vs. Goldfish lifecycle separation, 3-zone KV-cache-friendly VCM paging, and three decoupled SQLite WAL databases (`audit.db`, `state.db`, `semfs.db`).

Moving from a working v0.1 prototype to a production v1.0 local daemon exposes seven concrete gaps:

1.  **Remaining v0.1 audit nits (`N2`–`N8`)**: Pre-canonicalization `sun_path` validation, symlink-following directory setup, SQLite dynamic-type crashes in `AuditVerify`, lost grandchild token refunds on cascading kill, uncancelled in-flight `bwrap` subprocesses on `PauseAgent`, `SemFsIndex` counter skew, unvalidated `args.workdir` in `resolve_tool_cap("exec")`, and in-memory VCM mutation preceding `state.db` persistence.
2.  **Incomplete subprocess containment**: `bwrap` isolates namespaces and drops capabilities, but leaves dangerous kernel interfaces (`io_uring`, `bpf`, `ptrace`, `userfaultfd`, `keyctl`, `unshare`) reachable and has no per-sandbox PID, memory, or CPU limits (`RLIMIT_NPROC` cannot be used because Linux counts it per UID across the host).
3.  **Protocol, time, and tokenizer brittleness**: Envelopes carry no protocol version, wall-clock rollbacks can temporarily re-activate expired capabilities, and fixed `(chars + 3) / 4` token estimates drift on code or non-English prompts under live LLM endpoints.
4.  **Missing safe egress and native delegation**: Agents have no safe way to fetch documentation/APIs without disabling `--unshare-all`, and Elephants cannot invoke an ephemeral fresh-context Goldfish verifier as a single atomic kernel operation.
5.  **Fragile live inference and polling-only events**: Transient HTTP `429`/`5xx` responses fail turns immediately with no retry or circuit breaker, and clients watching events must busy-poll `SubscribeEvents`.
6.  **Missing operational tooling**: Databases have no schema migration version (`PRAGMA user_version`), no online backup path, no audit chain anchor checkpoints or JSONL export, no config file or structured JSON logs, and no health/metrics endpoints.
7.  **Deployment and diagnostics**: Operators have no `doctor` check for host sandbox support (`openat2`, `bwrap --seccomp`, `systemd-run --user --scope`) and no hardened `systemd` unit file.

--------------------------------------------------------------------------------

## 2. Design Lens

*   **Preserve the 5-crate acyclic architecture**: Keep `aether-proto` and `aether-sandbox` as dependency-free leaf crates, `aether-kernel` pure (zero filesystem/network I/O), `aetherd` as the thin async/IO adapter with `std::sync::Mutex<Kernel>` never held across `.await` or `spawn_blocking`, and `aether-cli` as a thin UDS client.
*   **Zero new external Cargo dependencies**: Every v1.0 feature builds exclusively on crates already locked in `Cargo.lock` (`tokio`, `tokio-util`, `serde`, `serde_json`, `thiserror`, `uuid`, `sha2`, `hex`, `rusqlite`, `clap`, `tracing`, `tracing-subscriber`, `reqwest`, `libc`, `tempfile`).
    *   *cBPF seccomp filter*: Pure-Rust 37-instruction `SockFilter` array (296 bytes) using `libc` constants rather than adding a seccomp crate.
    *   *Audit HMAC-SHA256 checkpoints*: 20-line RFC 2104 HMAC over `sha2::Sha256` rather than adding an `hmac` crate.
    *   *Structured JSON logs*: Compact `tracing_subscriber::fmt::FormatEvent` formatter backed by `serde_json` rather than pulling in `tracing-serde`.
    *   *URL parsing & jitter*: `reqwest::Url` and `Uuid::new_v4()` entropy rather than adding `url` or `rand`.
*   **Fail closed everywhere**: Unsupported protocol versions, missing required seccomp/cgroup features, DNS resolution to private/link-local/loopback/IPv4-mapped IPv6 addresses, redirect hops leaving the allowlist, future SQLite schema versions, world-readable config/key files, and clock rollbacks all fail closed or hold a safe monotonic floor.
*   **Backward compatibility with v0.1**: Wire envelopes default omitted `protocol_version` to `1` and accept both `1` and `2`. SQLite `PRAGMA user_version` migrations upgrade existing v0.1 databases in place. All 87 v0.1 behaviors remain valid under `DeterministicProvider`.

--------------------------------------------------------------------------------

## 3. Zoom-Out Lens (Operational Lifecycle)

A production single-workstation daemon lives across four phases beyond "handle an RPC":

1.  **Pre-flight & Diagnostics (`aether doctor`)**: Before starting or debugging `aetherd`, an operator needs a single offline check confirming Linux `openat2`, `bwrap`, `bwrap --seccomp`, user cgroup v2 scopes, socket path length/permissions, and (if running) daemon health and audit chain integrity.
2.  **Startup & Upgrade**: `aetherd` loads `--config` (verifying `0o600` permissions when non-root), runs `PRAGMA quick_check` and idempotent `user_version` migrations on `audit.db`, `state.db`, and `semfs.db`, restores the monotonic `last_seen_ms` clock floor, probes sandbox capabilities, and reconciles crashed agents before binding the `0o600` UDS socket.
3.  **Steady-State Runtime**: Operators watch live structured turn events via `aether events --follow`, monitor `daemon health` and `daemon metrics --prometheus`, allow bounded read-only HTTPS egress (`HttpFetch`) without giving subprocesses raw network sockets, and let Elephants delegate isolated verification tasks to ephemeral Goldfish children (`DelegateGoldfish`).
4.  **Backup & Audit Anchoring**: Operators run `aether daemon backup <DIR>` using online SQLite `VACUUM INTO` (no daemon downtime, SHA-256 manifest) and `aether audit checkpoint` / `audit export` to anchor and archive the SHA-256 audit chain.

--------------------------------------------------------------------------------

## 4. Inventive Catalyst / TRIZ Lens

Three real systems contradictions appeared during host verification and were resolved structurally rather than by compromise:

1.  **Contradiction: Cgroup v2 PID/Memory/CPU limits vs. `RLIMIT_NOFILE`/`RLIMIT_FSIZE` + `bwrap --seccomp FD`**
    *   *Observed host fact*: `systemd-run --user --scope` rejects `-p LimitNOFILE=256` and `-p LimitFSIZE=...` (`Unknown assignment`, because `Limit*` are service properties, not scope properties). Yet `bwrap` still needs a seccomp pipe FD (`--seccomp <fd>`) plus `RLIMIT_NOFILE` and `RLIMIT_FSIZE`, and hardcoding `dup2(fd, 3)` risks clobbering Rust's internal `Command::spawn` exec-error pipe.
    *   *Resolution*: Write the 424-byte (53-instruction, including x32 ABI kill + 45 verified x86_64 syscalls) cBPF filter into a `pipe2(O_CLOEXEC)` buffer, close the write end, pass its kernel-assigned FD dynamically as `--seccomp <fd>`, and inside `Command::pre_exec` clear `FD_CLOEXEC` via `fcntl(fd, F_SETFD, 0)` and then apply `setrlimit(RLIMIT_NOFILE, 256)` and `setrlimit(RLIMIT_FSIZE, 67_108_864)` before `exec`ing `systemd-run --user --scope --quiet --collect -p TasksMax=... -p MemoryMax=... -p MemorySwapMax=0 ... -- /usr/bin/bwrap --unshare-all --unshare-user --disable-userns ... --seccomp <fd>`. Verified live on Linux `7.3.11-2-omarchy`: `systemd-run` inherits the dynamic FD and both rlimits intact into `bwrap`, `ptrace` fails with `EPERM`, and `ulimit -n` / `ulimit -f` match inside the sandbox.
2.  **Contradiction: Nested `DelegateGoldfish` inside `Ask` vs. bounded `TurnGate` permits**
    *   *Conflict*: If `max_concurrent_turns = 1`, an Elephant holding a `TurnGate` permit during `Ask` would deadlock if its `delegate_goldfish` tool call tried to acquire a second `TurnGate` permit.
    *   *Resolution*: Top-level `SyscallRequest::DelegateGoldfish` acquires a `TurnGate` permit, while a `delegate_goldfish` tool invoked inside an active `Ask` turn reuses the parent's existing `TurnGate` slot (`acquire_turn_gate = false`), propagates parent cancellation + `Delegate` cap revocation, and enforces `Delegate.max_children` and `Delegate.max_child_budget` inside `mutation_lock`.
3.  **Contradiction: Adaptive BPE token calibration vs. deterministic offline test suite & schema minimalism**
    *   *Conflict*: Adapting `chars_per_token` improves context budgeting for live LLMs, but persisting it adds DB churn/migrations and mutating it during `DeterministicProvider` or `CassetteProvider` runs breaks offline determinism.
    *   *Resolution*: Store per-agent `chars_per_token_milli: u32` strictly in-memory on `AgentVcm` (default `4000`, keeping `VcmInspectInfo: Eq` and zero schema migration), include serialized `req.tools` characters in `prompt_chars` (`>= 200`), and update the EMA only when `provider.name() == "openai"`.

--------------------------------------------------------------------------------

## 5. Goals vs. Non-Goals

### Goals (v1.0)
*   Close all remaining v0.1 drift items (`N2`–`N8`) cleanly.
*   Add kernel-enforced x86_64 cBPF seccomp denylist (31 syscalls) and cgroup v2 (`TasksMax`, `MemoryMax`, `CPUQuota`) confinement to `aether-sandbox`.
*   Add backward-compatible protocol versioning (`PROTOCOL_VERSION = 2`), `Net` / `SemFsWrite` / `Delegate` capability scopes, monotonic clock-rollback guard, and adaptive token calibration.
*   Add SSRF-proof brokered `HttpFetch` egress (GET/HEAD only, DNS-pinned, manual redirect re-validation) and atomic `DelegateGoldfish` orchestration.
*   Add `OpenAiCompatProvider` retry/backoff/circuit-breaker resilience and `tokio::sync::Notify` long-poll `SubscribeEvents` with structured turn lifecycle events.
*   Add `PRAGMA user_version` migrations, `VACUUM INTO` online backups, HMAC/SHA-256 audit checkpoints + JSONL export, JSON config file + JSON logging, and health/metrics endpoints.
*   Ship production CLI commands (`doctor`, `daemon health|metrics|backup`, `net fetch`, `audit checkpoint|export`, `events --follow`), hardened `deploy/aetherd.service`, and hardened `[profile.release]`.

### Non-Goals (Deferred Post-v1.0)
*   TCP/HTTP/gRPC control-plane listener (control plane remains UDS-only + `SO_PEERCRED`).
*   Arbitrary outbound HTTP `POST`/`PUT`/`DELETE`, WebSockets, or raw TCP sockets for agents.
*   Multi-user shared-host policy profiles or multi-node clustering.
*   ANN vector index (HNSW/IVF) or local GPU model runtime embedded in `aetherd`.
*   Non-Linux / non-x86_64 seccomp filter architectures (v1.0 targets Linux x86_64; non-x86_64 fails closed when `SeccompMode::Required`).

--------------------------------------------------------------------------------

## 6. Alternatives Weighed & Key Decisions

| Topic | Decision | Rejected Alternative & Why |
| :--- | :--- | :--- |
| Seccomp filter generation | Pure-Rust x86_64 cBPF `SockFilter` array (53 insns: i386/x32 kill + 45 syscalls) passed via dynamic `--seccomp <fd>` | External `seccompiler`/`libseccomp` crate (violates zero-new-dependency constraint) or hardcoded `dup2(..., 3)` (risks clobbering Rust's exec-error pipe). |
| Per-sandbox PID/RAM/CPU limits | `systemd-run --user --scope --quiet --collect` (`MemorySwapMax=0`, composed startup probe, `CgroupMode::Auto` resolved once) | Direct `/sys/fs/cgroup` writes (unprivileged users lack delegated subtree write perms) or per-`Exec` probing (doubles D-Bus latency). |
| Brokered network egress | One shared `reqwest::Client` with `.no_proxy()`, `redirect(Policy::none())`, and `SsrfSafeResolver` + literal IP check | Giving `bwrap` `--share-net` (bypasses allowlists/SSRF checks) or per-hop `Client::builder()` (reloads TLS roots and breaks dual-stack). |
| Clock-rollback guard | Lock-free `Instant`-anchored `MonotonicClock` with persisted `last_seen_ms` watermark | Freezing `effective_now_ms` at `last_seen_ms` inside `Mutex<Kernel>` (freezes active TTL expiration during rollbacks and adds lock contention). |
| Structured JSON logging | Custom `FormatEvent` using `serde_json` + `tracing-subscriber` | Enabling `tracing-subscriber/json` (pulls `tracing-serde`, not in `Cargo.lock`). |
| Audit checkpoint MAC | Pure-Rust RFC 2104 HMAC-SHA256 using `sha2::Sha256`, fail-closed on missing key/downgrade, plus `--expected-tip` | Adding the `hmac` crate (not in `Cargo.lock`) or silently skipping `hmac-sha256` verification without a key. |
| Online backup | SQLite parameterized `VACUUM INTO ?1` holding `mutation_lock` across `state.db` + `audit.db` | Raw file copy of `.db`/`-wal`/`-shm` (torn snapshots) or unlocked sequential backups (cross-DB skew). |
| N8 VCM persistence atomicity | Two-phase `prepare_append_history` (cloning single `AgentVcm`) -> `state.db` write -> `commit_append_history` | Holding `Mutex<Kernel>` across SQLite writes (violates non-await invariant) or duplicating eviction logic. |
| `aether doctor` host probing | `aether-cli` depends on leaf crate `aether-sandbox` (`probe_sandbox_capabilities`) | Duplicating `unsafe` `openat2`/cBPF probing inside `aether-cli`. |
