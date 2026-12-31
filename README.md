# AetherOS v3.0

## System Overview

AetherOS v3.0 is a user-space recoverable, operator-governed, event-driven multi-agent AI operating system layer written in Rust on Linux x86_64. A single local daemon (`aetherd`) mediates agent lifecycles, kernel-held capabilities with optional human-in-the-loop (HITL) approval gates, `openat2` + `bubblewrap` + x86_64 cBPF seccomp + cgroup v2 confinement, reversible Elephant checkpoints/rewinds/independent root forks, operator-only `VcmCompact` summarization with persisted `chars_per_token_milli`, bounded autonomous triggers (`Interval`, `OneShot`, `SwarmMention`) driven by an in-daemon `TriggerScheduler`, capability-gated Swarm Board IPC (`Notify`-driven), parallel `DelegateSwarm` Goldfish fan-out (`JoinSet` inside a drop-safe supervisor), priority-weighted starvation-free `TurnGate` scheduling, bounded Elephant-to-Elephant delegation (`MAX_DELEGATION_DEPTH = 4`), SSRF-proof brokered HTTP(S) egress (with opt-in mutating methods), 3-zone Virtual Context Memory (VCM) paging, capability-gated semantic search (`semfs.db`), `Notify`-driven event streaming, FD-pinned backup verification and two-phase atomic restore, and tamper-evident auditing over a `0600` Unix Domain Socket (UDS). Operators and scripts interact with `aetherd` through the `aether` CLI.

The workspace is at version `3.0.0`, keeps the hardened `[profile.release]` (`lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`), preserves v0.1/v1.0/v2.0 wire compatibility (`protocol_version = 1..=4`) and lossless SQLite migrations (`user_version = 0/1/2 -> 3`), modularizes `aetherd` into `src/daemon/`, exposes **39 Prometheus `aether_*` series**, and introduces **zero new external Cargo dependencies**.

### Architecture

```text
                       +-----------------------+
                       |      aether-cli       |
                       | (table/--json/Prom 39 |
                       |  + checkpoint/compact |
                       |  + approval/trigger   |
                       |  + swarm + doctor)    |
                       +-----+-----------+-----+
                             |           |
           UDS 0600 + SO_PEERCRED        | host probe
         proto v4 (v1-v3 compat), <=1MiB |
                             |           v
+----------------------------|-----------------------+
|                            v    aetherd            |
|  src/daemon/{mod,protocol,ask,tools,delegate,      |
|              swarm,backup_rpc,vcm_rpc,approval,    |
|              trigger}.rs                           |
|  config.rs (0600 JSON + JSON logs) | lock.rs       |
|  metrics.rs (39 Prom series) | migrations.rs (v3)  |
|  backup.rs | net.rs (SSRF + opt-in) | openai.rs    |
|                                                    |
|  +-----------------+ +----------------+ +--------+ |
|  |  aether-kernel  | | aether-sandbox | | SQLite | |
|  | Kernel facade:  | | openat2 +      | |  WAL   | |
|  |  cap / vcm /    | | bwrap +        | | audit  | |
|  |  sched (prio +  | | 53-insn cBPF   | | state  | |
|  |  turn_gen) /    | | + cgroup v2    | |  (v3)  | |
|  |  swarm / ipc /  | |                | | semfs  | |
|  |  trigger /      | |                | |        | |
|  |  infer (pure)   | |                | |        | |
|  +--------+--------+ +----------------+ +--------+ |
+-----------|----------------------------------------+
            |
            v
   +-----------------+
   |  aether-proto   |   (Leaf crate: IDs incl. SwarmId,
   |  (no workspace  |    CheckpointId, ApprovalId,
   |   dependencies) |    TriggerId; 9 CapabilityScopes;
   +-----------------+    53 req / 49 resp; proto v4)
```

Workspace dependency DAG (strictly acyclic):

- `aether-proto` -> *(none)*
- `aether-sandbox` -> *(none)*
- `aether-kernel` -> `aether-proto` *(pure; zero filesystem/network I/O)*
- `aetherd` -> `aether-proto`, `aether-sandbox`, `aether-kernel`
- `aether-cli` -> `aether-proto`, `aether-sandbox` *(dev-dep only: `aetherd` for `tests/e2e_cli.rs`)*

## Key v3.0 Capabilities (on top of v2.0 & v1.0)

- **Modular `aetherd::daemon/` & Hardening Prerequisite**:
  - Split the former `src/daemon.rs` monolith into focused internal modules: `src/daemon/{mod,protocol,ask,tools,delegate,swarm,backup_rpc,vcm_rpc,approval,trigger}.rs`.
  - Symlink/TOCTOU hardening across `open_sqlite_0600` and `enforce_sqlite_sidecar_0600` (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, `is_file()`, `fchmod`), `check_existing_user_version_ro` (`/proc/self/fd/<fd>`), `DaemonVerifyBackup`/`backup.rs` (`open_dir_path_nosymlink` + canonical protected-path check), and `semfs.rs` (`MAX_INDEX_FILES = 10_000`, `MAX_INDEX_DEPTH = 32`).
  - Converted `insert_agent_row`/`insert_cap_row`/`insert_page_row` to `ON CONFLICT ... DO UPDATE` (preserving FK children), added terminal-state guards (`NOT IN ('Terminated', 'Preempted')`) while preserving `chars_per_token_milli`, and enforced persist-before-commit under `ctx.mutation_lock`.
- **Reversible Execution & Deterministic `VcmCompact`**:
  - Same-agent checkpoints (`AgentCheckpoint`, `AgentCheckpointList`, `AgentCheckpointDelete`, `MAX_CHECKPOINTS_PER_AGENT = 32`, `MAX_CHECKPOINT_LABEL_LEN = 128`), linear rewind (`AgentRewind`), and independent root-Elephant forks (`AgentFork` with `parent_id = None` and fresh `PageId`s so `KillAgent(source)` never kills the fork).
  - Operator-only `VcmCompact` under `TurnGate` and `AgentState::Inferring` using uniform `VcmPage::order_key()` (`(summary_covers_until_seq.unwrap_or(seq), seq)`), `SemFsStore::delete_vcm_pages` on rewind, `COMPACTION_SYSTEM_PROMPT` sentinel-based offline compaction in `DeterministicProvider` (rejecting empty/whitespace summaries and non-shrinking results), and persisted `agents.chars_per_token_milli` (`1000..=8000`).
- **Human-in-the-Loop (HITL) Capability Approval Gates**:
  - `CapabilityRecord.require_approval` (`#[serde(default)]`) with monotonic attenuation (`CapAttenuate` rejects weakening), fail-closed OR aggregation across matching and dual caps (`resolve_tool_cap_with_approval`, covering `"semfs_query" | "recall_query"` and normalized `root.join(rel_path)` targets), and `resolve_infer_cap_with_approval`.
  - Deadlock-free suspend-release-reacquire on `TurnPermit`: releases the permit while awaiting `ApprovalDecide`, re-acquires and re-verifies `turn_gen`, `!turn_token.is_cancelled()`, state, active caps (`req.resolved.cap_id` + dual caps), and canonical `args_sha256`. Nested Goldfish and `DelegateSwarm` workers with gated caps fail closed without blocking `TurnGate`.
  - `PauseAgent` atomically cancels pending approvals and closes open `tool_group_id`s with synthetic cancelled `Tool` replies; `ApprovalWaiterDropGuard`, `watched_cap_ids` cancellation on `CapRevoke`, and `LIMIT 256` / terminal pruning (`MAX_TERMINAL_APPROVAL_ROWS = 512`) prevent leaks and unbounded growth.
  - Strict secret redaction allowlist in `action_summary` (`<= 512` B), while hashing full post-normalization `canonical_args` in `args_sha256`.
  - Direct `SO_PEERCRED`-authenticated operator UDS syscalls execute synchronously by design; HITL gates autonomous `Ask` turns and triggers.
- **Bounded Autonomous Triggers (`TriggerScheduler`)**:
  - `TriggerKind::{Interval { interval_ms }, OneShot { delay_ms }, SwarmMention { swarm_id, mention_tag }}` backed solely by `state.db` (`agent_triggers`, no RAM mirror in `aether-kernel`).
  - Pure bounds/validation in `aether-kernel::trigger` (`MAX_TRIGGERS = 64`, `MAX_TRIGGERS_PER_AGENT = 16`, `DEFAULT_MIN_TRIGGER_INTERVAL_MS = 1_000`, `DEFAULT_MIN_TRIGGER_COOLDOWN_MS = 1_000`, `DEFAULT_TRIGGER_MAX_FIRES = 100`, `MAX_TRIGGER_MAX_FIRES = 10_000`, `DEFAULT_TRIGGER_MAX_STEPS = 4`, `MAX_TRIGGER_MAX_STEPS = 8`, `MAX_CONSECUTIVE_TRIGGER_FAILURES = 3`, `MAX_TRIGGER_PROMPT_BYTES = 4_096`).
  - In-daemon `TriggerScheduler` with `trigger_wake: Arc<Notify>`, `in_flight_agents` deduplication, `JoinSet` panic cleanup, `SwarmMention` coalescing framed inside `SWARM_MENTION_BEGIN`/`SWARM_MENTION_END` (`trigger_prompt` first, markers/newlines escaped, stripped in `DeterministicProvider`), leading/trailing tag boundary checks, self-mention exclusion, fail-closed `BoardAccess(can_read=true, require_approval=true)` handling, 3-strike auto-pause with audit logging, lifecycle auto-disable on kill/preempt/swarm close, and dedicated shutdown drain.
- **Protocol v4, `state.db` v3 & 39 Prometheus Series**:
  - `PROTOCOL_VERSION = 4` (`1..=4` accepted; `0` and `>= 5` rejected with `UnsupportedProtocolVersion`).
  - `STATE_SCHEMA_VERSION = 3` (`0/1/2 -> 3` inside `BEGIN IMMEDIATE ... COMMIT` with `PRAGMA table_info`-guarded `ALTER TABLE` statements and `agent_checkpoints`, `pending_approvals`, `agent_triggers` tables).
  - Adds **10 new `#[serde(default)]` `MetricsSnapshot` fields / Prometheus series** (39 total): 8 monotonic counters (`aether_checkpoints_total`, `aether_vcm_compactions_total`, `aether_approvals_approved_total`, `aether_approvals_denied_total`, `aether_approvals_expired_total`, `aether_trigger_fires_total`, `aether_trigger_skips_total`, `aether_trigger_auto_pauses_total`) and 2 gauges (`aether_approvals_pending`, `aether_triggers_active`).

## Baseline v2.0 & v1.0 Capabilities

- **Swarm Board IPC & `DelegateSwarm` (v2.0)**: `SwarmId`, `SwarmState::{Active, Closed}`, `CapabilityScope::BoardAccess { swarm_id, can_read, can_post }`, metadata-only `SwarmManager` (`state.db` v2 `swarms`, `swarm_members`, `swarm_posts` is authoritative), `board_post`/`board_read` tools, and concurrent `1..=8` Goldfish `DelegateSwarm` fan-out inside a drop-safe detached supervisor `JoinSet`.
- **Priority Starvation-Free `TurnGate` & Bounded Delegation (v2.0)**: Cancel-safe `TurnGate` (`AGING_THRESHOLD = 4`, `DEFAULT_TURN_PRIORITY = 128`, `MAX_TURN_WAITERS = 128`), `MAX_DELEGATION_DEPTH = 4` with cycle-safe traversal, and `Delegate.allow_roles` (`[Goldfish, Elephant]`, `MAX_DELEGATE_CHILDREN = 32`).
- **Opt-In HTTP Mutations & Backup Verify/Restore (v2.0)**: `CapabilityScope::Net.allowed_methods` (default `[Get, Head]`; opt-in `POST`/`PUT`/`PATCH`/`DELETE` for Elephants, `<= 256 KiB` body, `3xx` rejected on mutating methods, body SHA-256 audit redaction) plus online `daemon verify-backup` and offline `--verify-backup` / `--restore-from` with `restore.in_progress` marker and reversible `.bak.<uuid>` swaps.
- **Confinement, SSRF-Proof Egress, Time Safety & Day-2 Ops (v1.0)**:
  - `openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`), `bwrap` (`--unshare-all --unshare-user --disable-userns --cap-drop ALL --clearenv`), 53-instruction x86_64 cBPF seccomp denylist (45 syscalls + x32/non-x86_64 kill), and `systemd-run --user --scope` cgroup v2 quotas (`RLIMIT_NOFILE = 256`, `RLIMIT_FSIZE = 64 MiB`).
  - `reqwest::Client` with `.no_proxy()`, `.redirect(Policy::none())`, `SsrfSafeResolver`, IPv6 global-unicast allowlist, and manual redirects up to 5 hops (`<= 512 KiB` response cap).
  - `MonotonicClock` anchored on `daemon_meta['last_seen_ms']`, adaptive `chars_per_token_milli` EMA (`[1000, 8000]`), `OpenAiCompatProvider` retries + `CircuitBreaker`, `Notify`-backed `SubscribeEvents` (`wait_ms <= 25_000`), `VACUUM INTO` backups, RFC 2104 HMAC-SHA256 audit checkpoints, `0o600` JSON config & JSON logging, `daemon health`/`metrics`, and `aether doctor`.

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

### Verify Host, Health & Metrics (39 Prometheus Series)

```bash
export AETHER_STATE_DIR=/tmp/aether-state
./target/release/aether doctor
./target/release/aether daemon health
./target/release/aether daemon metrics --prometheus
```

### Reversible VCM, HITL Approvals, Autonomous Triggers & Backup

```bash
mkdir -p /tmp/aether-ws
echo "AetherOS v3.0 notes" > /tmp/aether-ws/notes.txt

# Spawn an Elephant with gated FsWrite (--require-approval) and Infer
ELE_ID=$(./target/release/aether --json agent spawn \
  --name ele \
  --role elephant \
  --token-budget 4096 \
  --fs-read /tmp/aether-ws \
  --fs-write /tmp/aether-ws \
  --semfs-query /tmp/aether-ws \
  --semfs-write /tmp/aether-ws \
  --infer-max-tokens 512 \
  --delegate-max-children 2 \
  --delegate-max-budget 512 \
  --require-approval | jq -r '.AgentSpawned.agent.agent_id')

# Checkpoint, inspect, compact, and fork an independent root Elephant
CP_ID=$(./target/release/aether --json agent checkpoint "$ELE_ID" --label baseline \
  | jq -r '.CheckpointCreated.checkpoint_id')
./target/release/aether agent checkpoints "$ELE_ID"
./target/release/aether vcm inspect "$ELE_ID"
./target/release/aether vcm compact "$ELE_ID" --preserve-recent 4
./target/release/aether agent fork "$ELE_ID" --checkpoint "$CP_ID" \
  --name ele-fork --token-budget 2048 --fs-read /tmp/aether-ws --infer-max-tokens 256

# HITL approvals: list pending approvals and approve or deny
./target/release/aether approval list --status pending
# ./target/release/aether approval approve <APPROVAL_ID> --note "verified"
# ./target/release/aether approval deny <APPROVAL_ID> --note "rejected"

# Bounded autonomous triggers (interval, one-shot, or swarm mention)
TRIG_ID=$(./target/release/aether --json trigger create \
  --agent "$ELE_ID" --name heartbeat --interval-ms 60000 \
  --prompt "Summarize pending workspace state" --max-fires 5 --max-steps 4 \
  | jq -r '.TriggerCreated.trigger_id')
./target/release/aether trigger list --agent "$ELE_ID"
./target/release/aether trigger pause "$TRIG_ID"
./target/release/aether trigger resume "$TRIG_ID"
./target/release/aether trigger delete "$TRIG_ID"

# Rewind, audit, backup verify, and clean shutdown
./target/release/aether agent rewind "$ELE_ID" "$CP_ID"
./target/release/aether audit checkpoint
./target/release/aether audit verify
./target/release/aether daemon backup /tmp/aether-backup
./target/release/aether daemon verify-backup /tmp/aether-backup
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

- [`crates/aether-proto`](./crates/aether-proto/README.md) - Leaf wire-protocol crate: IDs (incl. `SwarmId`, `CheckpointId`, `ApprovalId`, `TriggerId`), 9 `CapabilityScope` variants, protocol v4 `RawRequestHeader` (`1..=4`), 53 `SyscallRequest` / 49 `ResponsePayload` variants, 12 `ErrorCode`s, 35 `MetricsSnapshot` fields (39 Prometheus series), and 4-byte length-prefixed JSON codec (`MAX_FRAME_BYTES = 1_048_576`).
- [`crates/aether-sandbox`](./crates/aether-sandbox/README.md) - Leaf Linux confinement crate: `openat2` file I/O, 53-instruction x86_64 cBPF seccomp denylist (45 syscalls + x32/non-x86_64 kill), `systemd-run --user --scope` cgroup v2 quotas, `bwrap` runner, and composed `probe_sandbox_capabilities`.
- [`crates/aether-kernel`](./crates/aether-kernel/README.md) - Pure in-process `Kernel` facade: capability attenuation (with monotonic `require_approval`, `resolve_tool_cap_with_approval`, `resolve_infer_cap_with_approval`, TTL clamp on `attenuate_goldfish_readonly`), Elephant vs. Goldfish isolation, 3-zone VCM with `order_key()` / compaction / checkpoint-rewind-fork snapshots / persisted `chars_per_token_milli`, cooperative scheduler with `turn_gen` and `TurnGate`, `SwarmManager`, pure `trigger.rs` validation, `KernelEventBus`, and `InferenceProvider` (`COMPACTION_SYSTEM_PROMPT`, `SWARM_MENTION_BEGIN`/`END`).
- [`crates/aetherd`](./crates/aetherd/README.md) - Daemon binary and library adapter (`src/daemon/` modularized into 10 files): `0o600` config and JSON logging, `flock` locking, `0600` UDS server with `SO_PEERCRED` and protocol v4 check, `MonotonicClock`, symlink/TOCTOU-hardened `audit.db`/`state.db` (v3)/`semfs.db` stores, `VACUUM INTO` backups and FD-pinned verify/restore, HITL `ApprovalWaiters`, `TriggerScheduler`, SSRF-proof `net.rs`, `OpenAiCompatProvider` retry/circuit breaker, `DelegateGoldfish`, and `DelegateSwarm`.
- [`crates/aether-cli`](./crates/aether-cli/README.md) - Thin `aether` CLI binary reusing `aether-sandbox` for `doctor`; adds checkpoint/rewind/fork, `vcm compact`, `approval`, `trigger`, `--require-approval`, `[approval]` tags, `COVERS` column, tables, `--json`, 39 Prometheus metrics (`aether_checkpoints_total` as `counter`), streaming `events --follow` / `swarm read --follow`, and exit codes (`0`/`1`/`2`/`3`/`4`).

## Global Invariants

- Control plane is UDS-only (`0600` socket inside `0700` directory) authenticated via `SO_PEERCRED` EUID equality; no TCP control listener exists.
- Paths overlapping `state_dir`, `socket_path`, or a separate socket parent directory (equal, descendant, or ancestor) are denied with `SandboxDenied`.
- Lock hierarchy: `ctx.mutation_lock` (async) -> short `std::sync::Mutex<Kernel>` -> `spawn_blocking` SQLite / `AuditActor` -> short `std::sync::Mutex<Kernel>` commit. `std::sync::Mutex<Kernel>` is never held across `.await` or `spawn_blocking`; `ctx.mutation_lock` is never held across inference, `bwrap`, HTTP egress, `TurnGate` waits, or HITL approval waits.
- `state.db` is authoritative for `agent_checkpoints`, `pending_approvals`, `agent_triggers`, and `swarm_posts` (no duplicate trigger RAM mirror in `aether-kernel`).
- `audit.db` and `state.db` (`user_version = 3`) run SQLite WAL with `synchronous = FULL`; `semfs.db` runs WAL with `synchronous = NORMAL` and pre-filters authorized `FsRead ∩ SemFsQuery` `doc_id`s before ranking.
- `allow_loopback_net_for_tests` defaults to `false`, is hardcoded `false` in `aetherd`, and is never exposed via CLI flags, env vars, or `--config`.
- Zero new external Cargo dependencies beyond `Cargo.lock`; `[workspace.package] version = "3.0.0"`.

## Global Side Effects

- Sets `umask(0o077)` in `aetherd`, creating `0700` state/socket/backup directories and `0600` lock files (never unlinked), UDS socket, SQLite WAL files/sidecars (`fchmod` after `O_NOFOLLOW` open), backup DBs, and `manifest.json`.
- Spawns `aetherd-audit` OS thread, in-daemon `TriggerScheduler` Tokio task, drop-safe supervisor tasks for `DelegateGoldfish`/`DelegateSwarm`, and isolated `bwrap` / `systemd-run --user --scope` subprocesses.
- Makes outbound HTTP(S) requests only via `OpenAiCompatProvider` (when configured) or capability-authorized brokered `HttpFetch`.

## Specifications & Reviews

- Design sitemap: [`docs/designs/SITEMAP.md`](./docs/designs/SITEMAP.md)
- AetherOS v3.0 specification: [`docs/designs/aether-os-v3.md`](./docs/designs/aether-os-v3.md)
- AetherOS v3.0 concepts brief: [`docs/designs/aether-os-v3-brief.md`](./docs/designs/aether-os-v3-brief.md)
- AetherOS v3.0 review logs:
  - [`docs/designs/reviews/v3_01_zoom_out.md`](./docs/designs/reviews/v3_01_zoom_out.md)
  - [`docs/designs/reviews/v3_02_critic_comprehension.md`](./docs/designs/reviews/v3_02_critic_comprehension.md)
  - [`docs/designs/reviews/v3_03_readiness.md`](./docs/designs/reviews/v3_03_readiness.md)
  - [`docs/designs/reviews/v3_04_resolution.md`](./docs/designs/reviews/v3_04_resolution.md)
  - [`docs/designs/reviews/v3_05_drift_report.md`](./docs/designs/reviews/v3_05_drift_report.md)
- AetherOS v2.0 specification: [`docs/designs/aether-os-v2.md`](./docs/designs/aether-os-v2.md)
- AetherOS v2.0 concepts brief: [`docs/designs/aether-os-v2-brief.md`](./docs/designs/aether-os-v2-brief.md)
- AetherOS v2.0 review logs:
  - [`docs/designs/reviews/v2_01_zoom_out.md`](./docs/designs/reviews/v2_01_zoom_out.md)
  - [`docs/designs/reviews/v2_02_critic_comprehension.md`](./docs/designs/reviews/v2_02_critic_comprehension.md)
  - [`docs/designs/reviews/v2_03_readiness.md`](./docs/designs/reviews/v2_03_readiness.md)
  - [`docs/designs/reviews/v2_04_resolution.md`](./docs/designs/reviews/v2_04_resolution.md)
  - [`docs/designs/reviews/v2_05_drift_report.md`](./docs/designs/reviews/v2_05_drift_report.md)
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
- `cargo clippy --workspace --all-targets -- -D warnings` — passed (0 warnings)
- `cargo test --workspace` — **171 passed, 0 failed, 0 ignored**
  - `aether-proto`: 15 passed
  - `aether-sandbox`: 29 passed
  - `aether-kernel`: 47 passed
  - `aetherd`: 63 passed (40 lib + 23 `e2e_os`)
  - `aether-cli`: 17 passed (13 bin + 4 `e2e_cli`)
- `cargo build --workspace --release` — passed
- `Cargo.lock` contains only the 5 workspace crate version bumps (`2.0.0 -> 3.0.0`); zero external dependency changes.
