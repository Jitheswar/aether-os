# AetherOS v2.0

## System Overview

AetherOS v2.0 is a user-space cooperative multi-agent AI operating system layer written in Rust on Linux x86_64. A single local daemon (`aetherd`) mediates agent lifecycles, kernel-held capabilities, `openat2` + `bubblewrap` + x86_64 cBPF seccomp + cgroup v2 confinement, capability-gated Swarm Board IPC (`Notify`-driven), parallel `DelegateSwarm` Goldfish fan-out (`JoinSet` inside a drop-safe supervisor), priority-weighted starvation-free `TurnGate` scheduling, bounded Elephant-to-Elephant delegation (`MAX_DELEGATION_DEPTH = 4`), SSRF-proof brokered HTTP(S) egress (with opt-in mutating methods), 3-zone Virtual Context Memory (VCM) paging with adaptive live token calibration, capability-gated semantic search (`semfs.db`), `Notify`-driven event streaming, FD-pinned backup verification and two-phase atomic restore, and tamper-evident auditing over a `0600` Unix Domain Socket (UDS). Operators and scripts interact with `aetherd` through the `aether` CLI.

The workspace is bumped to version `2.0.0`, keeps the hardened `[profile.release]` (`lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`), preserves v0.1/v1.0 wire (`protocol_version = 1..=3`) and SQLite (`user_version = 0 -> 1 -> 2` and `1 -> 2`) compatibility, and introduces **zero new external Cargo dependencies**.

### Architecture

```text
                       +-----------------------+
                       |      aether-cli       |
                       | (table/--json/Prom 29 |
                       |  + swarm + doctor)    |
                       +-----+-----------+-----+
                             |           |
           UDS 0600 + SO_PEERCRED        | host probe
         proto v3 (v1/v2 compat), <=1MiB |
                             |           v
+----------------------------|-----------------------+
|                            v    aetherd            |
|  config.rs (0600 JSON + JSON logs) | lock.rs       |
|  metrics.rs | migrations.rs (v2) | backup.rs       |
|  net.rs (SSRF + opt-in mutations) | openai.rs      |
|                                                    |
|  +-----------------+ +----------------+ +--------+ |
|  |  aether-kernel  | | aether-sandbox | | SQLite | |
|  | Kernel facade:  | | openat2 +      | |  WAL   | |
|  |  cap / vcm /    | | bwrap +        | | audit  | |
|  |  sched (prio) / | | 53-insn cBPF   | | state  | |
|  |  swarm / ipc /  | | + cgroup v2    | | semfs  | |
|  |  infer (pure)   | |                | |        | |
|  +--------+--------+ +----------------+ +--------+ |
+-----------|----------------------------------------+
            |
            v
   +-----------------+
   |  aether-proto   |   (Leaf crate: IDs incl. SwarmId,
   |  (no workspace  |    9 CapabilityScopes, proto v3,
   |   dependencies) |    4-byte length-prefixed JSON)
   +-----------------+
```

Workspace dependency DAG (strictly acyclic):

- `aether-proto` -> *(none)*
- `aether-sandbox` -> *(none)*
- `aether-kernel` -> `aether-proto`
- `aetherd` -> `aether-proto`, `aether-sandbox`, `aether-kernel`
- `aether-cli` -> `aether-proto`, `aether-sandbox` *(dev-dep only: `aetherd` for `tests/e2e_cli.rs`)*

## Key v2.0 Capabilities (on top of v1.0)

- **Native Multi-Agent Swarm Board IPC (`aether-kernel::swarm`, `aetherd`)**:
  - `SwarmId`, `SwarmState::{Active, Closed}`, `CapabilityScope::BoardAccess { swarm_id, can_read, can_post }`.
  - Metadata-only in-memory `SwarmManager` (`state.db` v2 `swarms`, `swarm_members`, `swarm_posts` indexed by `(swarm_id, seq)` is the single source of truth for posts), per-swarm `Arc<Notify>` (`notify_waiters()`), `KillAgent` auto-leave, and `board_post` / `board_read` LLM tools.
- **Parallel `DelegateSwarm` Fan-Out**:
  - Spawns `1..=8` fresh-context read-only `Goldfish` workers concurrently inside a detached `tokio::spawn` supervisor `JoinSet`, sharing `delegate_cap_token`, `board_cap_token`, and `parent_turn_token`.
  - Atomic `persist_spawn_with_swarm_join` attaches `BoardAccess` (write-only by default: `workers_can_read: false`) separately from `initial_scopes: Vec::new()`. Collect-all partial failure semantics; unconditional abort/drain/cleanup/refund on completion, cancellation, or dropped RPC future.
- **Priority Starvation-Free `TurnGate` & Bounded Delegation Depth**:
  - Cancel-safe `TurnGate` (`Arc<Mutex<TurnGateState>>`, `WaiterGuard` + `granted: Arc<AtomicBool>`) with per-waiter `skipped` starvation ceiling (`AGING_THRESHOLD = 4` promotes waited turns ahead of un-promoted higher-priority arrivals).
  - `MAX_DELEGATION_DEPTH = 4` with cycle-safe traversal and `Delegate.allow_roles` supporting `[Goldfish, Elephant]` (`MAX_DELEGATE_CHILDREN = 32`).
- **Protocol v3, Opt-In HTTP Mutations & Backup Verify/Restore**:
  - `PROTOCOL_VERSION = 3` (`1..=3` accepted via two-phase `RawRequestHeader`).
  - `CapabilityScope::Net.allowed_methods` (default `[Get, Head]`); opt-in `POST`/`PUT`/`PATCH`/`DELETE` for Elephants (`<= 256 KiB` UTF-8 body, case-insensitive forbidden/hop-by-hop header stripping, fail-closed `3xx` rejection on mutating methods, body SHA-256 audit redaction).
  - Online `aether daemon verify-backup <DIR>` and offline `aetherd --verify-backup <DIR>` / `aetherd --restore-from <DIR> --state-dir <TARGET> [--force] [--audit-hmac-key <FILE>]` with `O_NOFOLLOW | O_NONBLOCK`, `fdopendir`/`fstatat`, `immutable=1` `quick_check` + HMAC chain verification, `InstanceLock`, `restore.in_progress` marker, and reversible `.bak.<uuid>` swaps.
- **29 Prometheus Metrics & Transactional `state.db` v2**:
  - Adds `aether_swarms_active`, `aether_swarm_posts_total`, `aether_parallel_delegations_total`, and `aether_turn_queue_depth`; `migrate_state_db` runs `0 -> 1 -> 2` and `1 -> 2` inside `BEGIN IMMEDIATE ... COMMIT`.

## Key v1.0 Capabilities

- **Kernel-grade confinement (`aether-sandbox`)**:
  - `openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, `O_NONBLOCK` prior to `fstat`) for confined reads and atomic writes.
  - `bwrap` with `--unshare-all --unshare-user --disable-userns --cap-drop ALL --clearenv`, preventing nested user namespaces.
  - Pure-Rust 53-instruction (424-byte) x86_64 cBPF seccomp filter delivered over an `O_CLOEXEC` pipe (`FD_CLOEXEC` cleared on its exact FD in `pre_exec`, passed to `--seccomp <fd>`): kills non-x86_64 and x32 ABI syscalls with `SECCOMP_RET_KILL_PROCESS` and denies 45 dangerous syscalls (`ptrace`, `io_uring_*`, `bpf`, `mount*`, `keyctl`, `userfaultfd`, `unshare`, `setns`, etc.) with `EPERM`.
  - Per-sandbox cgroup v2 quotas via `systemd-run --user --scope --quiet --collect -p TasksMax=<n> -p MemoryMax=<bytes> -p MemorySwapMax=0 [-p CPUQuota=<pct>%] -- <bwrap> ...` (`RLIMIT_NOFILE = 256` and `RLIMIT_FSIZE = 64 MiB` applied in `pre_exec`). Verified end-to-end by a composed startup probe (`probe_sandbox_capabilities`). `Exec` fails closed with `SandboxUnavailable` if a required mode failed the probe.
- **Protocol v2 & new capability scopes (`aether-proto`, `aether-kernel`)**:
  - `PROTOCOL_VERSION = 2` with two-phase `RawRequestHeader` version checking (`1..=2`), rejecting `0` or `> 2` with `UnsupportedProtocolVersion` before deserializing `SyscallRequest`. Omitted `protocol_version` defaults to `1` for v0.1 clients.
  - New scopes: `Net` (canonical IP or RFC 1123 host allowlist, `GET`/`HEAD` only, Goldfish-allowed when attenuated), `SemFsWrite` (Elephant-only, required alongside `FsRead` for the `semfs_index` LLM tool), and `Delegate` (Elephant-only, v1.0 restricts `allow_roles` to `[Goldfish]`).
- **SSRF-proof brokered egress (`aetherd/src/net.rs`)**:
  - Single shared `reqwest::Client` configured with `.no_proxy()`, `.redirect(Policy::none())`, no compression features, and `SsrfSafeResolver` (`5s` DNS timeout, validates every returned IP, dual-stack fallback).
  - Blocks non-global IPv4 ranges and enforces an IPv6 global-unicast (`2000::/3`) allowlist with embedded-IPv4 inspection (`::ffff:0:0/96`, `::/96`, `64:ff9b::/96`). `SsrfDeniedError` is matched across `std::error::Error::source()` so DNS blocks return `SandboxDenied` and log critical `SandboxDenied` audit entries.
  - Manual redirects up to 5 hops: rejects URL userinfo, ignores caller `Host` overrides, denies `https -> http` downgrades, strips `Authorization`/`Cookie` on cross-origin changes, and caps bodies at `min(cap.max_response_bytes, 512 KiB)`.
- **Native EGM delegation (`DelegateGoldfish` / `delegate_goldfish`)**:
  - Atomically spawns a fresh-context read-only `Goldfish` child with escrowed budget, executes `handle_ask_inner` (reusing the parent's `TurnGate` permit when nested), propagates `delegate_cap_token` (+ parent `turn_token`), unconditionally terminates the child, revokes caps, purges `vcm:<child_id>/*`, and refunds unused budget.
- **Time safety & adaptive token calibration**:
  - Lock-free `MonotonicClock` anchored on `boot_instant` and `state.db`'s persisted `daemon_meta['last_seen_ms']` prevents wall-clock rollbacks from reviving expired caps, advances active TTLs at 1x real elapsed time, and emits critical `ClockRollbackDetected` once per rollback episode (including boot-time rollbacks).
  - In-memory per-agent `chars_per_token_milli` EMA (default `4000`, clamped `[1000, 8000]`) adapts only on live `openai` usage with `prompt_chars >= 200` (including serialized tool schemas).
- **Inference resilience & event streaming**:
  - `OpenAiCompatProvider` retries `429`/`502`/`503`/`504` and connect/timeout errors up to 3x with capped `Retry-After` or UUID-jittered exponential backoff, guarded by a `CircuitBreaker` (`failure_threshold = 5`, `cooldown = 30s`, `HalfOpen` RAII `ProbeGuard`).
  - `SubscribeEvents` uses `tokio::sync::Notify` long-polling (`wait_ms` capped at `25_000 ms`) with `TurnStarted`, `StepCompleted`, `ToolStarted`, `ToolCompleted`, and `TurnCompleted` lifecycle events.
- **Day-2 storage, config, audit & observability**:
  - `PRAGMA user_version` migrations (`user_version = 1`, read-only version check before opening WAL) and boot-time `PRAGMA quick_check` (`migrations.rs`).
  - Online `VACUUM INTO ?1` backups (`daemon backup <DIR>`) into an empty `0o700` dir with `0o600` DB copies and SHA-256 `manifest.json`.
  - Pure-Rust RFC 2104 HMAC-SHA256 audit checkpoints (`--audit-hmac-key`, `0o600`), dynamic `ValueRef` verification across `audit_events` and `audit_checkpoints`, exact-tip verification (`--expected-tip SEQ:HASH`), and bounded JSONL export (`audit export`).
  - `config.rs` (`--config` exact `0o600`, `deny_unknown_fields`, no `llm_api_key`, precedence `CLI > env > config > default`) and zero-dep `--log-format json`.
  - `daemon health`, `daemon metrics --prometheus` (25 `aether_*` series), and local+live `doctor` diagnostics.
- **v0.1 drift closures (N2–N8) & follow-up hardening**:
  - No-symlink `ensure_dir_0700` and canonical `sun_path <= 107` (N2), dynamic `ValueRef` audit verification (N3), surviving-ancestor refund walk in `kill_cascade` (N4), `turn_token` cancellation of in-flight `bwrap` subprocesses with synthetic cancelled `Tool` replies preventing orphaned tool groups (N5), `files_skipped <= files_scanned` in SemFS indexing (N6), `exec.workdir` validation (N7), and two-phase VCM Zone 1 append (`prepare_append_history` -> `state.db` -> `commit_append_history`, N8).

## Quickstart

### Build

```bash
cargo build --workspace --release
```

### Start `aetherd`

Offline mode (`DeterministicProvider` when `AETHER_LLM_BASE_URL` / config `llm_base_url` is unset):

```bash
mkdir -m 0700 -p /tmp/aether-state
./target/release/aetherd --state-dir /tmp/aether-state --log-format json
```

With a `0o600` config file and optional HMAC audit key:

```bash
chmod 0600 ~/.config/aetheros/config.json ~/.config/aetheros/audit.key
./target/release/aetherd --config ~/.config/aetheros/config.json --audit-hmac-key ~/.config/aetheros/audit.key
```

### Verify Host & Daemon Health

```bash
export AETHER_STATE_DIR=/tmp/aether-state
./target/release/aether doctor
./target/release/aether daemon health
./target/release/aether daemon metrics --prometheus
```

### Spawn Elephant, Delegate Goldfish, Checkpoint & Back Up

```bash
mkdir -p /tmp/aether-ws
echo "AetherOS v1.0 notes" > /tmp/aether-ws/notes.txt

ELE_ID=$(./target/release/aether --json agent spawn \
  --name ele \
  --role elephant \
  --token-budget 2048 \
  --fs-read /tmp/aether-ws \
  --semfs-query /tmp/aether-ws \
  --semfs-write /tmp/aether-ws \
  --infer-max-tokens 512 \
  --delegate-max-children 2 \
  --delegate-max-budget 512 | jq -r '.AgentSpawned.agent.agent_id')

./target/release/aether semfs index /tmp/aether-ws
./target/release/aether agent delegate "$ELE_ID" --token-budget 256 \
  '[[tool:fs_read:{"rel_path":"notes.txt"}]]'

./target/release/aether audit checkpoint
./target/release/aether audit verify
./target/release/aether audit export --limit 50 > /tmp/audit.jsonl
./target/release/aether daemon backup /tmp/aether-backup
./target/release/aether daemon shutdown
```

## Systemd User Service Installation

Install the hardened user unit [`deploy/aetherd.service`](./deploy/aetherd.service) (`UMask=0077`, `Restart=on-failure`, `RestartSec=3`, `TimeoutStopSec=15`, `KillSignal=SIGTERM`, `LimitNOFILE=4096`, `MemoryMax=512M`, `NoNewPrivileges=no` so `bwrap` user namespaces work):

```bash
install -Dm755 target/release/aetherd ~/.local/bin/aetherd
install -Dm755 target/release/aether ~/.local/bin/aether
mkdir -p ~/.config/systemd/user ~/.config/aetheros
cp deploy/aetherd.service ~/.config/systemd/user/aetherd.service
# Optional OpenAI env file (must stay 0600):
#   install -m 0600 /dev/null ~/.config/aetheros/env
systemctl --user daemon-reload
systemctl --user enable --now aetherd.service
```

## Subdirectories & System Boundaries

- [`crates/aether-proto`](./crates/aether-proto/README.md) - Leaf wire-protocol crate: IDs, 8 `CapabilityScope` variants, protocol v2 `RawRequestHeader`, 31 `SyscallRequest` / 28 `ResponsePayload` variants, 12 `ErrorCode`s, and 4-byte length-prefixed JSON codec (`MAX_FRAME_BYTES = 1_048_576`).
- [`crates/aether-sandbox`](./crates/aether-sandbox/README.md) - Leaf Linux confinement crate: `openat2` file I/O, 53-instruction x86_64 cBPF seccomp denylist (45 syscalls + x32/non-x86_64 kill), `systemd-run --user --scope` cgroup v2 quotas, `bwrap` runner, and composed `probe_sandbox_capabilities`.
- [`crates/aether-kernel`](./crates/aether-kernel/README.md) - Pure in-process `Kernel` facade: capability attenuation (`Net`, `SemFsWrite`, `Delegate`) and cascading revocation, Elephant vs. Goldfish isolation, two-phase 3-zone VCM with adaptive token calibration, cooperative scheduler with surviving-ancestor refunds, `Notify`-backed `KernelEventBus`, and `InferenceProvider`/`CassetteStore` traits.
- [`crates/aetherd`](./crates/aetherd/README.md) - Daemon binary and library adapter: `0o600` config and JSON logging, `flock` locking, `0600` UDS server with `SO_PEERCRED` and protocol v2 check, `MonotonicClock`, migrated `audit.db`/`state.db`/`semfs.db` stores, `VACUUM INTO` backups, RFC 2104 HMAC-SHA256 checkpoints, SSRF-proof `net.rs`, `OpenAiCompatProvider` retry/circuit breaker, and `DelegateGoldfish`.
- [`crates/aether-cli`](./crates/aether-cli/README.md) - Thin `aether` CLI binary reusing `aether-sandbox` for `doctor`; supports tables, `--json`, Prometheus metrics, streaming `events --follow`, and exit codes (`0`/`1`/`2`/`3`/`4`).

## Global Invariants

- Control plane is UDS-only (`0600` socket inside `0700` directory) authenticated via `SO_PEERCRED` EUID equality; no TCP control listener exists.
- Paths overlapping `state_dir`, `socket_path`, or a separate socket parent directory (equal, descendant, or ancestor) are denied with `SandboxDenied`.
- `std::sync::Mutex<Kernel>` is never held across `.await` or `spawn_blocking`; async `mutation_lock` serializes multi-step state/audit/kernel commits.
- `audit.db` and `state.db` run SQLite WAL with `synchronous = FULL`; `semfs.db` runs WAL with `synchronous = NORMAL` and pre-filters authorized `FsRead ∩ SemFsQuery` `doc_id`s before ranking.
- `allow_loopback_net_for_tests` defaults to `false`, is hardcoded `false` in `aetherd`, and is never exposed via CLI flags, env vars, or `--config`.
- Zero new external Cargo dependencies beyond `Cargo.lock`; `[workspace.package] version = "1.0.0"`.

## Global Side Effects

- Sets `umask(0o077)` in `aetherd`, creating `0700` state/socket/backup directories and `0600` lock files (never unlinked), UDS socket, SQLite WAL files/sidecars, backup DBs, and `manifest.json`.
- Spawns `aetherd-audit` OS thread and isolated `bwrap` / `systemd-run --user --scope` subprocesses.
- Makes outbound HTTP(S) requests only via `OpenAiCompatProvider` (when configured) or capability-authorized brokered `HttpFetch`.

## Specifications & Reviews

- Design sitemap: [`docs/designs/SITEMAP.md`](./docs/designs/SITEMAP.md)
- AetherOS v1.0 specification: [`docs/designs/aether-os-v1.md`](./docs/designs/aether-os-v1.md)
- AetherOS v1.0 concepts brief: [`docs/designs/aether-os-v1-brief.md`](./docs/designs/aether-os-v1-brief.md)
- AetherOS v1.0 review logs:
  - [`docs/designs/reviews/v1_01_zoom_out.md`](./docs/designs/reviews/v1_01_zoom_out.md)
  - [`docs/designs/reviews/v1_02_critic_comprehension.md`](./docs/designs/reviews/v1_02_critic_comprehension.md)
  - [`docs/designs/reviews/v1_03_readiness.md`](./docs/designs/reviews/v1_03_readiness.md)
  - [`docs/designs/reviews/v1_04_resolution.md`](./docs/designs/reviews/v1_04_resolution.md)
  - [`docs/designs/reviews/v1_05_drift_report.md`](./docs/designs/reviews/v1_05_drift_report.md)
- AetherOS v0.1 specification: [`docs/designs/aether-os.md`](./docs/designs/aether-os.md)
- AetherOS v0.1 review logs:
  - [`docs/designs/reviews/01_zoom_out.md`](./docs/designs/reviews/01_zoom_out.md)
  - [`docs/designs/reviews/02_comprehension.md`](./docs/designs/reviews/02_comprehension.md)
  - [`docs/designs/reviews/03_design_critic.md`](./docs/designs/reviews/03_design_critic.md)
  - [`docs/designs/reviews/04_readiness.md`](./docs/designs/reviews/04_readiness.md)
  - [`docs/designs/reviews/05_resolution.md`](./docs/designs/reviews/05_resolution.md)
  - [`docs/designs/reviews/06_drift_report.md`](./docs/designs/reviews/06_drift_report.md)

## System Verification

Verified offline on Linux x86_64 (`7.3.11-2-omarchy`, Rust `1.100.1`):

- `cargo fmt --all -- --check` — passed
- `cargo clippy --workspace --all-targets -- -D warnings` — passed
- `cargo test --workspace` — **132 passed, 0 failed**
- `cargo build --workspace --release` — passed
