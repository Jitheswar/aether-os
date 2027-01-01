# AetherOS v4.0

[![CI](https://github.com/Jitheswar/aether-os/actions/workflows/ci.yml/badge.svg)](https://github.com/Jitheswar/aether-os/actions/workflows/ci.yml)

## System Overview

AetherOS v4.0 is a user-space recoverable, operator-governed, event-driven multi-agent AI operating system layer written in Rust on Linux x86_64. A single local daemon (`aetherd`) mediates agent lifecycles, kernel-held capabilities with optional human-in-the-loop (HITL) approval gates and sliding-window rate quotas, daemon-brokered outbound HTTP secrets (`SecretUse`), multi-provider/multi-model routing (`ProviderRegistry` + `Infer.allowed_models`), `openat2` + `bubblewrap` + x86_64 cBPF seccomp + cgroup v2 confinement, reversible Elephant checkpoints/rewinds/independent root forks, operator-only `VcmCompact` summarization with persisted `chars_per_token_milli`, budget top-up revival (`AgentTopUpBudget`), bounded autonomous triggers (`Interval`, `OneShot`, `SwarmMention`) driven by an in-daemon `TriggerScheduler`, capability-gated Swarm Board IPC (`Notify`-driven), parallel `DelegateSwarm` Goldfish fan-out (`JoinSet` inside a drop-safe supervisor), priority-weighted starvation-free `TurnGate` scheduling, bounded Elephant-to-Elephant delegation (`MAX_DELEGATION_DEPTH = 4`), SSRF-proof brokered HTTP(S) egress (with opt-in mutating methods), 3-zone Virtual Context Memory (VCM) paging, capability-gated semantic search (`semfs.db`), `Notify`-driven event streaming, FD-pinned backup verification and two-phase atomic restore, read-only filtered `AuditQuery`, FK-safe `AgentPrune`, and tamper-evident auditing over a `0600` Unix Domain Socket (UDS). Operators and scripts interact with `aetherd` through the `aether` CLI.

The workspace is at version `4.0.0`, keeps the hardened `[profile.release]` (`lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`), preserves v0.1/v1.0/v2.0/v3.0 wire compatibility (`protocol_version = 1..=5`) and lossless SQLite migrations (`user_version = 0/1/2/3 -> 4`), keeps `BACKUP_DB_FILES = ["state.db", "audit.db", "semfs.db"]` unchanged, exposes **46 Prometheus `aether_*` series**, and introduces **zero new external Cargo dependencies**.

### Architecture

```text
                       +-------------------------+
                       |       aether-cli        |
                       | (table/--json/Prom 46   |
                       |  + secret/provider      |
                       |  + top-up/prune/audit   |
                       |  + checkpoint/compact   |
                       |  + approval/trigger     |
                       |  + swarm + doctor)      |
                       +-----+-------------+-----+
                             |             |
           UDS 0600 + SO_PEERCRED          | host probe
         proto v5 (v1-v4 compat), <=1MiB   |
                             |             v
+----------------------------|-------------------------+
|                            v    aetherd              |
|  src/daemon/{mod,protocol,ask,tools,delegate,        |
|              swarm,backup_rpc,vcm_rpc,approval,      |
|              trigger,secret_rpc,ops_rpc}.rs          |
|  providers.rs (ProviderRegistry + fallback)          |
|  config.rs (0600 JSON + JSON logs) | lock.rs         |
|  metrics.rs (46 Prom series) | migrations.rs (v4)    |
|  backup.rs | net.rs (SSRF + SecretUse) | openai.rs   |
|                                                      |
|  +-----------------+ +----------------+ +----------+ |
|  |  aether-kernel  | | aether-sandbox | |  SQLite  | |
|  | Kernel facade:  | | openat2 +      | |   WAL    | |
|  |  cap (rpm +     | | bwrap +        | |  audit   | |
|  |  allowed_models)| | 53-insn cBPF   | |  state   | |
|  |  secret / vcm / | | + cgroup v2    | |   (v4)   | |
|  |  sched (prio +  | |                | |  semfs   | |
|  |  turn_gen) /    | |                | |          | |
|  |  swarm / ipc /  | |                | |          | |
|  |  trigger /      | |                | |          | |
|  |  infer (pure)   | |                | |          | |
|  +--------+--------+ +----------------+ +----------+ |
+-----------|------------------------------------------+
            |
            v
   +-----------------+
   |  aether-proto   |   (Leaf crate: IDs incl. SwarmId,
   |  (no workspace  |    CheckpointId, ApprovalId,
   |   dependencies) |    TriggerId; SecretString;
   +-----------------+    10 CapabilityScopes; 13 ErrorCodes;
                          60 req / 56 resp; proto v5)
```

Workspace dependency DAG (strictly acyclic):

- `aether-proto` -> *(none)*
- `aether-sandbox` -> *(none)*
- `aether-kernel` -> `aether-proto` *(pure; zero filesystem/network I/O)*
- `aetherd` -> `aether-proto`, `aether-sandbox`, `aether-kernel`
- `aether-cli` -> `aether-proto`, `aether-sandbox` *(dev-dep only: `aetherd` for `tests/e2e_cli.rs`)*

## Key v4.0 Capabilities (on top of v3.0, v2.0 & v1.0)

- **Agent-Isolated Brokered Secrets (`secrets` table / `CapabilityScope::SecretUse`)**:
  - Write-only credentials stored in `state.db` v4 (`0600` inside `0700` `state_dir`), wrapped in safe-Rust `SecretString` (`Debug` outputs `"[REDACTED]"`, no `Display`, buffer cleared on `Drop`). `SecretList` returns metadata only (`name`, `sha256_fingerprint`, `byte_len`, `created_at_ms`, `updated_at_ms`); raw secret bytes are never returned over UDS or written to `audit.db`, `KernelEvent`, `pending_approvals.action_summary`, prompts, or VCM pages.
  - Pure validators and scrubbers in `aether-kernel/src/secret.rs` (`MAX_SECRETS = 64`, `MIN_SECRET_VALUE_BYTES = 8`, `MAX_SECRET_VALUE_BYTES = 8_192`, `DISALLOWED_SECRET_HEADERS`, `scrub_secret_text`, case-insensitive `scrub_secret_header_name`, and `max_scrub_needle_len`).
  - Dual-cap `Net` + `SecretUse` resolution on `http_fetch` / `HttpFetch`: pins `Net` as primary cap, OR-aggregates `require_approval`, combines all `SecretUse` `CancellationToken`s, enforces HTTPS-only (unless `allow_loopback_net_for_tests && target_is_loopback`), fails closed with `SandboxDenied` on any `3xx` redirect, scrubs raw/trimmed/JSON-escaped/percent-encoded reflections with boundary-split read-ahead (`cap_max_bytes + max_scrub_needle_len - 1`), and truncates unconditionally on a UTF-8 char boundary to `<= cap_max_bytes`.
  - Goldfish agents are barred from `SecretUse`; `CapAttenuate` treats `secret_name`, `header_name` (case-insensitive), and `scheme_prefix` as immutable and enforces `allowed_hosts` subsets.
- **Multi-Provider / Multi-Model Routing (`providers.rs` & `Infer.allowed_models`)**:
  - `ProviderRegistry` in `crates/aetherd/src/providers.rs` manages `1..=16` named provider profiles (`deterministic`, `openai`, `cassette`) configured via `FileConfig` (`api_key_env` references only, failing closed at startup if unset) with per-profile `CircuitBreaker` state and capability-checked single-hop outage fallback (`complete_routed`). `ProviderRegistry` intentionally does not implement `InferenceProvider` so fallback authorization cannot be bypassed.
  - `CapabilityScope::Infer.allowed_models` (`#[serde(default)]`, deduplicated by `canonicalize_scope` preserving first-seen order) enforces monotonic subset attenuation (`[]` = unrestricted). `resolve_infer_cap_for_model` gates `Ask` (including per-step loop and HITL `"infer"` binding), `VcmCompact`, and `TriggerScheduler`.
  - `ProviderList` exposes profile metadata without API keys; `HealthReport.provider_circuits` reports per-profile circuit state while `is_default_serving_degraded()` keeps `healthy = true` when a fallback path remains healthy.
- **Budget Top-Up Revival & Sliding-Window Rate Quotas**:
  - `AgentTopUpBudget` monotonically increases `agents.token_budget_total` (checked `i64` arithmetic) for quiescent root `Elephant` agents (`Ready`, `Paused`, `Interrupted`, `Preempted`), optionally reviving `Preempted -> Ready` with a refreshed `turn_token` and `trigger_wake` nudge while keeping `ResumeAgent` unable to revive `Preempted` agents.
  - Optional `CapabilityRecord.max_calls_per_minute` (`1..=10_000`, `None` = unbounded) persisted on `capabilities` and enforced in pure `aether-kernel::cap::CapabilityTable` over a monotonic `60_000` ms sliding window (`tightest_rate_limit` on derivation/Goldfish dedup, atomic multi-cap `check_and_record_rate_limits` returning `ErrorCode::RateLimited`). Enforced across direct syscalls (incl. `DelegateGoldfish`, `DelegateSwarm`, `VcmCompact` after `TurnGate` admission), `Ask` per-step `Infer` + `recall_query` + all 10 LLM tools (`board_post`, `board_read`, `delegate_goldfish`, etc.), and `TriggerScheduler` (non-fatal skip).
- **Filtered `AuditQuery` & FK-Safe `AgentPrune`**:
  - Read-only `AuditQuery` (`audit.db` `BEGIN DEFERRED`, zero hash-chain mutation) filters by `agent_id`, `event_type`, `since_ms`, `until_ms`, and `after_seq` (`DEFAULT_AUDIT_QUERY_LIMIT = 100`, `MAX_AUDIT_QUERY_LIMIT = 1_000`, `MAX_AUDIT_EXPORT_BYTES = 768 KiB` with single-row stall guard).
  - `AgentPrune` (`dry_run` + atomic commit) uses a fixed-point foreign-key exclusion pass (`swarms.coordinator_id`, `swarm_posts.agent_id`, non-pruned child agents, non-pruned child caps, non-pruned approvals) and a transaction-scoped `_prune_ids` temp table executing 9 reverse-FK statements on `state.db`, followed by complete `Kernel::prune_agents` RAM cleanup (`Scheduler`, `CapabilityTable`, `VcmManager`, `SwarmManager`) and best-effort `semfs.delete_vcm_for_agent` purge while leaving `audit.db` untouched.
- **Protocol v5, `state.db` v4, `src/daemon/` (12 Modules) & 46 Prometheus Series**:
  - `PROTOCOL_VERSION = 5` (`1..=5` accepted; `0` and `>= 6` rejected with `UnsupportedProtocolVersion`); 10 `CapabilityScope` variants, 13 `ErrorCode` variants, 60 `SyscallRequest` / 56 `ResponsePayload` variants.
  - `STATE_SCHEMA_VERSION = 4` (`0/1/2/3 -> 4` inside `BEGIN IMMEDIATE ... COMMIT`, adding `agents.model`, `capabilities.max_calls_per_minute`, and `secrets`).
  - Added `src/daemon/secret_rpc.rs` and `src/daemon/ops_rpc.rs`, bringing `src/daemon/` to 12 modules.
  - Adds **7 new `#[serde(default)]` `MetricsSnapshot` fields / Prometheus series** (42 fields -> **46 series**): `aether_secrets_stored` (gauge, live `state.count_secrets()`), `aether_secret_injections_total`, `aether_secret_denials_total`, `aether_rate_limit_denials_total`, `aether_provider_fallbacks_total`, `aether_budget_topups_total`, and `aether_agents_pruned_total` (counters).

## Baseline v3.0, v2.0 & v1.0 Capabilities

- **Reversible VCM, HITL & Autonomous Triggers (v3.0)**: Same-agent checkpoints (`MAX_CHECKPOINTS_PER_AGENT = 32`), linear rewind, independent root-Elephant forks, operator-only `VcmCompact` with uniform `VcmPage::order_key()` and persisted `agents.chars_per_token_milli`, monotonic `CapabilityRecord.require_approval` with suspend-release-reacquire on `TurnPermit`, and in-daemon `TriggerScheduler` (`Interval`, `OneShot`, `SwarmMention`, 3-strike auto-pause, `SWARM_MENTION_BEGIN`/`END` framing).
- **Swarm Board IPC, Priority `TurnGate` & Backup Verify/Restore (v2.0)**: `BoardAccess`, metadata-only `SwarmManager` (`swarms`, `swarm_members`, `swarm_posts` in `state.db`), parallel `DelegateSwarm` (`JoinSet`), starvation-free `TurnGate` (`AGING_THRESHOLD = 4`), `MAX_DELEGATION_DEPTH = 4`, opt-in mutating `Net.allowed_methods`, and FD-pinned backup verify/restore.
- **Confinement, SSRF-Proof Egress & Day-2 Ops (v1.0)**: `openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`), `bwrap` (`--unshare-all --unshare-user --disable-userns --cap-drop ALL --clearenv`), 53-instruction x86_64 cBPF seccomp denylist, `systemd-run --user --scope` cgroup v2 quotas, `reqwest` + `SsrfSafeResolver`, `MonotonicClock`, `OpenAiCompatProvider` retry/circuit breaker, `VACUUM INTO` backups, RFC 2104 HMAC-SHA256 audit checkpoints, `0o600` JSON config/logging, and `aether doctor`.

## Quickstart

### Prerequisites

- Linux x86_64, stable Rust, and a C compiler (for the bundled SQLite and `aws-lc` sources)
- `bubblewrap` 0.8 or newer at `/usr/bin/bwrap`, with unprivileged user namespaces enabled. Ubuntu restricts them through AppArmor; [`ci.yml`](./.github/workflows/ci.yml) shows the setup.
- A systemd user session for cgroup v2 limits. `aetherd` runs without one in its default `auto` mode, but the tests need it.

`aether doctor` reports what the host supports. `cargo test` also needs `/usr/bin/python3`, and fails rather than skips when one of these is missing.

### Build

```bash
cargo build --workspace --release
```

### Start `aetherd`

Offline mode (`DeterministicProvider` when no `--provider` / `AETHER_LLM_BASE_URL` / config profiles are set):

```bash
mkdir -m 0700 -p /tmp/aether-state
./target/release/aetherd --state-dir /tmp/aether-state --log-format json
```

With a `0o600` config file (supporting `default_provider` and `providers` profiles with `api_key_env` only—never raw API keys) and optional HMAC audit key:

```json
{
  "default_provider": "primary",
  "providers": {
    "primary": {
      "kind": "openai",
      "base_url": "https://api.example.com/v1",
      "api_key_env": "OPENAI_API_KEY",
      "default_model": "gpt-4o-mini",
      "models": ["gpt-4o-mini"],
      "fallback_provider": "offline",
      "fallback_model": "deterministic"
    },
    "offline": {
      "kind": "deterministic",
      "default_model": "deterministic"
    }
  }
}
```

```bash
chmod 0600 ~/.config/aetheros/config.json ~/.config/aetheros/audit.key
./target/release/aetherd --config ~/.config/aetheros/config.json --audit-hmac-key ~/.config/aetheros/audit.key
```

### Verify Host, Providers, Health & Metrics (46 Prometheus Series)

```bash
export AETHER_STATE_DIR=/tmp/aether-state
./target/release/aether doctor
./target/release/aether provider list
./target/release/aether daemon health
./target/release/aether daemon metrics --prometheus
```

### Brokered Secrets, Model Allowlists, Rate Quotas, Budget Top-Up, Audit Query & Prune

```bash
mkdir -p /tmp/aether-ws
echo "AetherOS v4.0 notes" > /tmp/aether-ws/notes.txt

# 1. Store a write-only secret via stdin or env var (never argv)
printf '%s\n' 'sk_live_0123456789abcdef' | ./target/release/aether secret set api_tok --stdin
./target/release/aether secret list

# 2. Spawn an Elephant pinned to a model, with Infer.allowed_models, rate quota, and SecretUse
SPAWN_JSON=$(./target/release/aether --json agent spawn \
  --name ele \
  --role elephant \
  --token-budget 4096 \
  --model deterministic \
  --fs-read /tmp/aether-ws \
  --infer-max-tokens 512 \
  --infer-model deterministic \
  --max-calls-per-minute 60 \
  --net-host api.example.com \
  --net-port 443 \
  --secret-name api_tok \
  --secret-host api.example.com \
  --secret-header Authorization \
  --secret-scheme Bearer)
ELE_ID=$(printf '%s' "$SPAWN_JSON" | jq -r '.AgentSpawned.agent.agent_id')
NET_CAP=$(printf '%s' "$SPAWN_JSON" | jq -r '.AgentSpawned.capabilities[] | select(.scope.Net != null) | .cap_id')

# 3. Call an authenticated HTTPS endpoint via daemon-brokered header injection
./target/release/aether net fetch "$ELE_ID" https://api.example.com/v1/status --cap "$NET_CAP" --auth-secret api_tok

# 4. Top up budget (optionally reviving a Preempted root Elephant)
./target/release/aether agent top-up "$ELE_ID" --add-tokens 2048 --resume-if-preempted

# 5. Filtered read-only audit query
./target/release/aether audit query --agent "$ELE_ID" --event-type SecretUsed --limit 25

# 6. Dry-run and commit FK-safe pruning of Terminated agents (audit.db untouched)
./target/release/aether agent prune --dry-run
./target/release/aether agent prune --older-than-ms 0

# 7. Clean up secret, verify audit chain, back up, and shut down
./target/release/aether secret delete api_tok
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
# Optional env file (must stay 0600):
#   Can supply AETHER_CONFIG and api_key_env vars for config.json profiles,
#   or legacy single-provider AETHER_LLM_* vars.
#   install -m 0600 /dev/null ~/.config/aetheros/env
systemctl --user daemon-reload
systemctl --user enable --now aetherd.service
```

## Subdirectories & System Boundaries

- [`crates/aether-proto`](./crates/aether-proto/README.md) - Leaf wire-protocol crate: IDs, safe-Rust `SecretString`, 10 `CapabilityScope` variants (incl. `SecretUse`, `Infer.allowed_models`), protocol v5 `RawRequestHeader` (`1..=5`), 60 `SyscallRequest` / 56 `ResponsePayload` variants, 13 `ErrorCode`s (incl. `RateLimited`), 42 `MetricsSnapshot` fields (46 Prometheus series), and 4-byte length-prefixed JSON codec (`MAX_FRAME_BYTES = 1_048_576`).
- [`crates/aether-sandbox`](./crates/aether-sandbox/README.md) - Leaf Linux confinement crate (version bump `4.0.0`, no behavioral change from v3.0): `openat2` file I/O, 53-instruction x86_64 cBPF seccomp denylist, `systemd-run --user --scope` cgroup v2 quotas, `bwrap` runner, and `probe_sandbox_capabilities`.
- [`crates/aether-kernel`](./crates/aether-kernel/README.md) - Pure in-process `Kernel` facade: `secret.rs` validators/multi-form scrubbers, `Infer.allowed_models` + `SecretUse` + sliding-window `max_calls_per_minute` rate quotas in `cap.rs`, `top_up_budget` + `prune_agents` across `sched`/`cap`/`vcm`/`swarm`, 3-zone VCM, `TurnGate`, `SwarmManager`, `trigger.rs`, `KernelEventBus`, and `InferenceProvider`.
- [`crates/aetherd`](./crates/aetherd/README.md) - Daemon binary and library adapter (`src/daemon/` 12 modules, `providers.rs`): `state.db` v4 (`secrets`, `agents.model`, `capabilities.max_calls_per_minute`), `Secret*` CRUD, dual-cap HTTPS-only no-redirect scrubbed `net.rs`, `ProviderRegistry` with capability-checked single-hop fallback, `AgentTopUpBudget`, read-only `AuditQuery`, FK-safe `AgentPrune`, `TriggerScheduler`, HITL `ApprovalWaiters`, and backup verify/restore.
- [`crates/aether-cli`](./crates/aether-cli/README.md) - Thin `aether` CLI binary reusing `aether-sandbox` for `doctor`; adds `secret`, `provider`, `agent top-up`, `agent prune`, `audit query`, `--model`, `--infer-model`, `--secret-*`, `--max-calls-per-minute`, `--auth-secret`, tables, `--json`, **46 Prometheus metrics**, streaming `events --follow` / `swarm read --follow`, and exit codes (`0`/`1`/`2`/`3`/`4`).

## Global Invariants

- Control plane is UDS-only (`0600` socket inside `0700` directory) authenticated via `SO_PEERCRED` EUID equality; no TCP control listener exists.
- Paths overlapping `state_dir`, `socket_path`, or a separate socket parent directory (equal, descendant, or ancestor) are denied with `SandboxDenied`.
- Lock hierarchy: `ctx.mutation_lock` (async) -> short `std::sync::Mutex<Kernel>` -> `spawn_blocking` SQLite / `AuditActor` -> short `std::sync::Mutex<Kernel>` commit. `std::sync::Mutex<Kernel>` is never held across `.await` or `spawn_blocking`; `ctx.mutation_lock` is never held across inference, `bwrap`, HTTP egress, `TurnGate` waits, HITL approval waits, or post-prune `semfs.db` cleanup.
- Raw brokered secret values never cross UDS responses, `audit.db`, `KernelEvent`, `tracing`, `pending_approvals.action_summary`, `Debug` output, prompts, or VCM pages; secret-authenticated `HttpFetch` requires HTTPS (outside loopback test flag) and rejects `3xx` redirects.
- Goldfish agents remain barred from `FsWrite`, `Exec`, `SemFsWrite`, `Delegate`, mutating `Net`, checkpoint/rewind/fork, `VcmCompact`, autonomous triggers, `AgentTopUpBudget`, and `SecretUse`.
- `audit.db` and `state.db` (`user_version = 4`) run SQLite WAL with `synchronous = FULL`; `semfs.db` runs WAL with `synchronous = NORMAL`. `AgentPrune` never modifies `audit.db`.
- `BACKUP_DB_FILES = ["state.db", "audit.db", "semfs.db"]` is unchanged.
- `allow_loopback_net_for_tests` defaults to `false`, is hardcoded `false` in `aetherd`, and is never exposed via CLI flags, env vars, or `--config`.
- Zero new external Cargo dependencies beyond `Cargo.lock`; `[workspace.package] version = "4.0.0"`; zero `unsafe` in `aether-proto` and `aether-kernel`.

## Global Side Effects

- Sets `umask(0o077)` in `aetherd`, creating `0700` state/socket/backup directories and `0600` lock files (never unlinked), UDS socket, SQLite WAL files/sidecars (`fchmod` after `O_NOFOLLOW` open), backup DBs, and `manifest.json`.
- Spawns `aetherd-audit` OS thread, in-daemon `TriggerScheduler` Tokio task, drop-safe supervisor tasks for `DelegateGoldfish`/`DelegateSwarm`, and isolated `bwrap` / `systemd-run --user --scope` subprocesses.
- Makes outbound HTTP(S) requests only via configured `ProviderRegistry` `openai`/`cassette` profiles or capability-authorized brokered `HttpFetch`.

## Specifications & Reviews

- Design sitemap: [`docs/designs/SITEMAP.md`](./docs/designs/SITEMAP.md)
- AetherOS v4.0 specification: [`docs/designs/aether-os-v4.md`](./docs/designs/aether-os-v4.md)
- AetherOS v4.0 concepts brief: [`docs/designs/aether-os-v4-brief.md`](./docs/designs/aether-os-v4-brief.md)
- AetherOS v4.0 review logs:
  - [`docs/designs/reviews/v4_01_zoom_out.md`](./docs/designs/reviews/v4_01_zoom_out.md)
  - [`docs/designs/reviews/v4_02_critic_comprehension.md`](./docs/designs/reviews/v4_02_critic_comprehension.md)
  - [`docs/designs/reviews/v4_03_readiness.md`](./docs/designs/reviews/v4_03_readiness.md)
  - [`docs/designs/reviews/v4_04_resolution.md`](./docs/designs/reviews/v4_04_resolution.md)
  - [`docs/designs/reviews/v4_05_drift_report.md`](./docs/designs/reviews/v4_05_drift_report.md)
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
- AetherOS v0.1 concepts brief: [`docs/designs/aether-os-brief.md`](./docs/designs/aether-os-brief.md)
- AetherOS v0.1 review logs:
  - [`docs/designs/reviews/01_zoom_out.md`](./docs/designs/reviews/01_zoom_out.md)
  - [`docs/designs/reviews/02_comprehension.md`](./docs/designs/reviews/02_comprehension.md)
  - [`docs/designs/reviews/03_design_critic.md`](./docs/designs/reviews/03_design_critic.md)
  - [`docs/designs/reviews/04_readiness.md`](./docs/designs/reviews/04_readiness.md)
  - [`docs/designs/reviews/05_resolution.md`](./docs/designs/reviews/05_resolution.md)
  - [`docs/designs/reviews/06_drift_report.md`](./docs/designs/reviews/06_drift_report.md)

## System Verification

[CI](./.github/workflows/ci.yml) runs the format, lint, rustdoc, and test checks on every push.

Verified offline on Linux x86_64 (`7.3.11-2-omarchy`, Rust `1.100.1`):

- `cargo fmt --all -- --check` — passed
- `cargo clippy --workspace --all-targets -- -D warnings` — passed (0 warnings)
- `cargo test --workspace` — **228 passed, 0 failed, 0 ignored**
  - `aether-proto`: 16 passed
  - `aether-sandbox`: 29 passed
  - `aether-kernel`: 58 passed
  - `aetherd`: 103 passed (74 lib + 29 `e2e_os`)
  - `aether-cli`: 22 passed (17 bin + 5 `e2e_cli`)
- `Cargo.lock` contains only the 5 workspace crate version bumps (`3.0.0 -> 4.0.0`); zero external dependency changes.
