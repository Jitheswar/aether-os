# AetherOS v5.0 architecture

How AetherOS works inside, for people who work on it. The [README](../README.md) and the [guide](./GUIDE.md) explain how to use it.

## System Overview

AetherOS v5.0 is a user-space recoverable, operator-governed, event-driven multi-agent AI operating system layer written in Rust on Linux x86_64. A single local daemon (`aetherd`) mediates agent lifecycles, kernel-held capabilities with optional human-in-the-loop (HITL) approval gates and sliding-window rate quotas, daemon-brokered outbound HTTP secrets (`SecretUse`), multi-provider/multi-model routing (`ProviderRegistry` + `Infer.allowed_models`) to HTTP APIs or to the vendors' own sandboxed CLIs (`claude`, `codex`, `agy`), a choice of model and effort level for each agent and each question, `openat2` + `bubblewrap` + x86_64 cBPF seccomp + cgroup v2 confinement, reversible Elephant checkpoints/rewinds/independent root forks, operator-only `VcmCompact` summarization with persisted `chars_per_token_milli`, budget top-up revival (`AgentTopUpBudget`), bounded autonomous triggers (`Interval`, `OneShot`, `SwarmMention`) driven by an in-daemon `TriggerScheduler`, capability-gated Swarm Board IPC (`Notify`-driven), parallel `DelegateSwarm` Goldfish fan-out (`JoinSet` inside a drop-safe supervisor), priority-weighted starvation-free `TurnGate` scheduling, bounded Elephant-to-Elephant delegation (`MAX_DELEGATION_DEPTH = 4`), SSRF-proof brokered HTTP(S) egress (with opt-in mutating methods), 3-zone Virtual Context Memory (VCM) paging, capability-gated semantic search (`semfs.db`), `Notify`-driven event streaming, FD-pinned backup verification and two-phase atomic restore, read-only filtered `AuditQuery`, FK-safe `AgentPrune`, and tamper-evident auditing over a `0600` Unix Domain Socket (UDS). Operators and scripts interact with `aetherd` through the `aether` CLI.

The workspace is at version `5.0.0`, keeps the hardened `[profile.release]` (`lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`), preserves v0.1/v1.0/v2.0/v3.0/v4.0 wire compatibility (`protocol_version = 1..=6`) and lossless SQLite migrations (`user_version = 0/1/2/3/4 -> 5`), keeps `BACKUP_DB_FILES = ["state.db", "audit.db", "semfs.db"]` unchanged, exposes **50 Prometheus `aether_*` series**, and introduces **zero new external Cargo dependencies**.

### Architecture

```text
                       +-------------------------+
                       |       aether-cli        |
                       | (table/--json/Prom 50   |
                       |  + secret/provider      |
                       |  + top-up/prune/audit   |
                       |  + checkpoint/compact   |
                       |  + approval/trigger     |
                       |  + swarm + doctor)      |
                       +-----+-------------+-----+
                             |             |
           UDS 0600 + SO_PEERCRED          | host probe
         proto v6 (v1-v5 compat), <=1MiB   |
                             |             v
+----------------------------|-------------------------+
|                            v    aetherd              |
|  src/daemon/{mod,protocol,ask,tools,delegate,        |
|              swarm,backup_rpc,vcm_rpc,approval,      |
|              trigger,secret_rpc,ops_rpc}.rs          |
|  providers.rs (ProviderRegistry + fallback)          |
|  cli_provider.rs (vendor CLIs) | breaker.rs          |
|  config.rs (0600 JSON + JSON logs) | lock.rs         |
|  metrics.rs (50 Prom series) | migrations.rs (v5)    |
|  backup.rs | net.rs (SSRF + SecretUse) | openai.rs   |
|                                                      |
|  +-----------------+ +----------------+ +----------+ |
|  |  aether-kernel  | | aether-sandbox | |  SQLite  | |
|  | Kernel facade:  | | openat2 +      | |   WAL    | |
|  |  cap (rpm +     | | bwrap +        | |  audit   | |
|  |  allowed_models)| | 53-insn cBPF   | |  state   | |
|  |  secret / vcm / | | + cgroup v2    | |   (v5)   | |
|  |  sched (prio +  | | vendor CLIs:   | |  semfs   | |
|  |  turn_gen) /    | | + net, 60-insn | |          | |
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
                          61 req / 56 resp; proto v6)
```

Workspace dependency DAG (strictly acyclic):

- `aether-proto` -> *(none)*
- `aether-sandbox` -> *(none)*
- `aether-kernel` -> `aether-proto` *(pure; zero filesystem/network I/O)*
- `aetherd` -> `aether-proto`, `aether-sandbox`, `aether-kernel`
- `aether-cli` -> `aether-proto`, `aether-sandbox` *(dev-dep only: `aetherd` for `tests/e2e_cli.rs`)*

## Key v5.0 Capabilities (on top of v4.0, v3.0, v2.0 & v1.0)

- **Inference on a Subscription (`kind: "cli"`, `cli_provider.rs`)**:
  - A provider profile can run a vendor's own CLI instead of calling an HTTP API, so agents can use a Claude, ChatGPT or Gemini subscription ([setup](../README.md#2-connect-an-ai-model)). Presets cover `claude`, `codex` and `agy`. `custom` runs any program that speaks the `aether-cli-v1` JSON format.
  - The CLI only answers one inference step at a time. It reads the history and the tool definitions on stdin, and replies with text or tool calls in a fixed JSON format. `aetherd` checks the reply and runs the tools itself, under the agent's capabilities, approvals and budget.
  - A step charges at least the daemon's own token estimate, even if the CLI reports less. Cached prompt tokens count too, and a run that fails after it got the prompt charges the prompt.
  - `model_aliases`, for every kind of profile, gives an upstream model other local names, so that two accounts can offer the same model and back each other up.
- **Model and Effort Level**:
  - Every agent and every question can have its own model, and its own effort level, which is how much the model thinks before it answers ([how to choose](./GUIDE.md#choose-a-model-and-an-effort-level)). Both work the same on an API key and on a subscription, and `aether agent set-model` changes them for an agent that exists.
  - An effort level belongs to the model it was chosen for. Another model starts with its own default, and so does a fallback.
  - `aetherd` refuses a level that the profile doesn't know before it asks for an approval, charges a rate limit or starts a CLI. `claude` would ignore it without a word.
- **A Separate Sandbox for Vendor CLIs (`cli_bwrap.rs`)**:
  - It has the network, which an agent's `Exec` still never gets. Of your files, the CLI sees only its login directory (`auth_home`). Its home and its working directory are otherwise empty. A 60-instruction seccomp filter refuses Unix sockets, which could otherwise reach D-Bus or X11 on the host. The one exception is a connected `SOCK_STREAM` pair, which `codex` needs to start.
  - Only one CLI at a time uses a login, because two that renew it at once can lose it. The next run starts only when every process of the last one is gone, also after a turn was paused or killed.
- **Errors and Fallback**:
  - What a CLI prints on stderr is never shown, logged or stored. A failure is reported as one of ten classes, such as `quota_limited`, `auth_expired` or `model_rejected`. `aether provider list` shows the last one, and a `CliInference` audit entry records every run with its sizes, times and exit code.
  - A used-up quota, an expired login and a timeout fall back to the profile's `fallback_provider`. An expired login also opens the circuit breaker at once.
- **Goldfish Gate**: Only `claude` has one option that switches off all of its built-in tools, even those that a later version brings. Every other preset runs with `allow_unverified_tool_isolation: true`, and Goldfish agents can't use such a profile, not even as a fallback. For `codex` that is the default. With `agy` and `custom`, `aetherd` doesn't start until you set it yourself.
- **`aether provider discover`**: Finds installed vendor CLIs and login directories, and prints a config to start from. It opens no credentials, changes nothing and doesn't need the daemon.
- **Protocol v6 & 50 Prometheus Series**:
  - `PROTOCOL_VERSION = 6` (`1..=6` accepted; `0` and `>= 7` rejected with `UnsupportedProtocolVersion`). `AgentSetModel` is the 61st `SyscallRequest`. The 10 `CapabilityScope`, 13 `ErrorCode` and 56 `ResponsePayload` variants are unchanged.
  - `state.db` moves to v5, which adds the effort level of each agent. A v4.0 `aetherd` can't open it any more, so make a backup before you upgrade if you might go back.
  - Adds **4 counters** to `MetricsSnapshot` (46 fields -> **50 series**): `aether_cli_spawns_total`, `aether_cli_failures_total`, `aether_cli_output_truncations_total` and `aether_cli_auth_lock_wait_ms_total`.

## Baseline v4.0, v3.0, v2.0 & v1.0 Capabilities

- **Brokered Secrets, Model Routing, Quotas & Audit Queries (v4.0)**: Write-only `secrets` in `state.db` v4, used through `CapabilityScope::SecretUse` (HTTPS only, no redirects, scrubbed from responses, never returned), `ProviderRegistry` with a `CircuitBreaker` per profile and capability-checked single-hop fallback, `Infer.allowed_models`, `AgentTopUpBudget` (`Preempted -> Ready` revival), `max_calls_per_minute` sliding-window quotas (`ErrorCode::RateLimited`), read-only filtered `AuditQuery`, and FK-safe `AgentPrune` (`dry_run`).
- **Reversible VCM, HITL & Autonomous Triggers (v3.0)**: Same-agent checkpoints (`MAX_CHECKPOINTS_PER_AGENT = 32`), linear rewind, independent root-Elephant forks, operator-only `VcmCompact` with uniform `VcmPage::order_key()` and persisted `agents.chars_per_token_milli`, monotonic `CapabilityRecord.require_approval` with suspend-release-reacquire on `TurnPermit`, and in-daemon `TriggerScheduler` (`Interval`, `OneShot`, `SwarmMention`, 3-strike auto-pause, `SWARM_MENTION_BEGIN`/`END` framing).
- **Swarm Board IPC, Priority `TurnGate` & Backup Verify/Restore (v2.0)**: `BoardAccess`, metadata-only `SwarmManager` (`swarms`, `swarm_members`, `swarm_posts` in `state.db`), parallel `DelegateSwarm` (`JoinSet`), starvation-free `TurnGate` (`AGING_THRESHOLD = 4`), `MAX_DELEGATION_DEPTH = 4`, opt-in mutating `Net.allowed_methods`, and FD-pinned backup verify/restore.
- **Confinement, SSRF-Proof Egress & Day-2 Ops (v1.0)**: `openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`), `bwrap` (`--unshare-all --unshare-user --disable-userns --cap-drop ALL --clearenv`), 53-instruction x86_64 cBPF seccomp denylist, `systemd-run --user --scope` cgroup v2 quotas, `reqwest` + `SsrfSafeResolver`, `MonotonicClock`, `OpenAiCompatProvider` retry/circuit breaker, `VACUUM INTO` backups, RFC 2104 HMAC-SHA256 audit checkpoints, `0o600` JSON config/logging, and `aether doctor`.

## Systemd User Service

[`deploy/aetherd.service`](../deploy/aetherd.service) is a hardened user unit (`UMask=0077`, `Restart=on-failure`, `RestartSec=3`, `TimeoutStopSec=15`, `KillSignal=SIGTERM`, `LimitNOFILE=4096`, `MemoryMax=512M`, `NoNewPrivileges=no` so `bwrap` user namespaces work). Its optional environment file, `~/.config/aetheros/env`, must be `0600`. It can supply `AETHER_CONFIG` and the `api_key_env` variables of the config file, or the single-provider `AETHER_LLM_*` variables.

## Subdirectories & System Boundaries

- [`crates/aether-proto`](../crates/aether-proto/README.md) - Leaf wire-protocol crate: IDs, safe-Rust `SecretString`, 10 `CapabilityScope` variants (incl. `SecretUse`, `Infer.allowed_models`), protocol v6 `RawRequestHeader` (`1..=6`), 61 `SyscallRequest` / 56 `ResponsePayload` variants, 13 `ErrorCode`s (incl. `RateLimited`), 46 `MetricsSnapshot` fields (50 Prometheus series), and 4-byte length-prefixed JSON codec (`MAX_FRAME_BYTES = 1_048_576`).
- [`crates/aether-sandbox`](../crates/aether-sandbox/README.md) - Leaf Linux confinement crate: `openat2` file I/O, `systemd-run --user --scope` cgroup v2 quotas, `probe_sandbox_capabilities`, and two `bwrap` runners. `bwrap.rs` runs what agents `Exec`, without a network and behind a 53-instruction x86_64 cBPF seccomp denylist. `cli_bwrap.rs` runs vendor CLIs, with the host's network and a 60-instruction filter that also refuses Unix sockets.
- [`crates/aether-kernel`](../crates/aether-kernel/README.md) - Pure in-process `Kernel` facade: `secret.rs` validators/multi-form scrubbers, `Infer.allowed_models` + `SecretUse` + sliding-window `max_calls_per_minute` rate quotas in `cap.rs`, `top_up_budget` + `prune_agents` across `sched`/`cap`/`vcm`/`swarm`, 3-zone VCM, `TurnGate`, `SwarmManager`, `trigger.rs`, `KernelEventBus`, and `InferenceProvider`.
- [`crates/aetherd`](../crates/aetherd/README.md) - Daemon binary and library adapter (`src/daemon/` 12 modules, `providers.rs`, `cli_provider.rs`): `state.db` v5 (`secrets`, `agents.model`, `agents.effort`, `capabilities.max_calls_per_minute`), `Secret*` CRUD, dual-cap HTTPS-only no-redirect scrubbed `net.rs`, `ProviderRegistry` with capability-checked single-hop fallback, `cli` profiles that run a vendor CLI on the user's subscription, `AgentTopUpBudget`, read-only `AuditQuery`, FK-safe `AgentPrune`, `TriggerScheduler`, HITL `ApprovalWaiters`, and backup verify/restore.
- [`crates/aether-cli`](../crates/aether-cli/README.md) - Thin `aether` CLI binary reusing `aether-sandbox` for `doctor` and `provider discover`; adds `secret`, `provider`, `agent top-up`, `agent set-model`, `agent prune`, `audit query`, `--model`, `--effort`, `--infer-model`, `--secret-*`, `--max-calls-per-minute`, `--auth-secret`, tables, `--json`, **50 Prometheus metrics**, streaming `events --follow` / `swarm read --follow`, and exit codes (`0`/`1`/`2`/`3`/`4`).

## Global Invariants

- Control plane is UDS-only (`0600` socket inside `0700` directory) authenticated via `SO_PEERCRED` EUID equality; no TCP control listener exists.
- Paths overlapping `state_dir`, `socket_path`, a separate socket parent directory, or the login directory of a `cli` profile (equal, descendant, or ancestor) are denied with `SandboxDenied`, both when a capability is granted and each time it is used. So is write access to a directory that contains the config file or a program that `aetherd` runs outside the agents' sandbox. The targets of `SemFsIndex` and `DaemonBackup` are checked against the same paths.
- Lock hierarchy: `ctx.mutation_lock` (async) -> short `std::sync::Mutex<Kernel>` -> `spawn_blocking` SQLite / `AuditActor` -> short `std::sync::Mutex<Kernel>` commit. `std::sync::Mutex<Kernel>` is never held across `.await` or `spawn_blocking`; `ctx.mutation_lock` is never held across inference, `bwrap`, HTTP egress, `TurnGate` waits, HITL approval waits, or post-prune `semfs.db` cleanup.
- Raw brokered secret values never cross UDS responses, `audit.db`, `KernelEvent`, `tracing`, `pending_approvals.action_summary`, `Debug` output, prompts, or VCM pages; secret-authenticated `HttpFetch` requires HTTPS (outside loopback test flag) and rejects `3xx` redirects.
- Goldfish agents remain barred from `FsWrite`, `Exec`, `SemFsWrite`, `Delegate`, mutating `Net`, checkpoint/rewind/fork, `VcmCompact`, autonomous triggers, `AgentTopUpBudget`, `SecretUse`, and vendor CLI profiles with `allow_unverified_tool_isolation: true`.
- An agent's `Exec` never has a network. Only vendor CLIs run with `--share-net`, through a runner of their own that no syscall or tool can reach directly.
- A sandboxed run ends only when none of its processes is left, also after a timeout or a cancellation.
- The tokens of a finished step stay spent. `state.db` gets them right after the model has answered, so an agent doesn't get them back when its turn is cancelled or fails, or when `aetherd` restarts.
- No sandboxed program can read the environment that `aetherd` was started with, apart from the two variables that `systemd-run --user` needs.
- The stderr and raw stdout of a vendor CLI never reach an error, `audit.db`, a `KernelEvent`, a log line, `ProviderList` or VCM pages.
- `audit.db` and `state.db` (`user_version = 5`) run SQLite WAL with `synchronous = FULL`; `semfs.db` runs WAL with `synchronous = NORMAL`. `AgentPrune` never modifies `audit.db`.
- `BACKUP_DB_FILES = ["state.db", "audit.db", "semfs.db"]` is unchanged.
- `allow_loopback_net_for_tests` defaults to `false`, is hardcoded `false` in `aetherd`, and is never exposed via CLI flags, env vars, or `--config`.
- Zero new external Cargo dependencies beyond `Cargo.lock`; `[workspace.package] version = "5.0.0"`; zero `unsafe` in `aether-proto` and `aether-kernel`.

## Global Side Effects

- Sets `umask(0o077)` in `aetherd`, creating `0700` state/socket/backup directories and `0600` lock files (never unlinked), UDS socket, SQLite WAL files/sidecars (`fchmod` after `O_NOFOLLOW` open), backup DBs, and `manifest.json`.
- Spawns `aetherd-audit` OS thread, in-daemon `TriggerScheduler` Tokio task, drop-safe supervisor tasks for `DelegateGoldfish`/`DelegateSwarm` and for vendor CLI runs, and isolated `bwrap` / `systemd-run --user --scope` subprocesses.
- Makes outbound HTTP(S) requests only via configured `ProviderRegistry` `openai`/`cassette` profiles or capability-authorized brokered `HttpFetch`.
- With a `cli` profile, runs a vendor CLI that makes its own connections, which the SSRF checks don't cover, and that writes to its `auth_home`.
- At startup, deletes from `semfs.db` what it holds of the login directories.

## Specifications & Reviews

- Design sitemap: [`docs/designs/SITEMAP.md`](./designs/SITEMAP.md)
- AetherOS v5.0 specification: [`docs/designs/aether-os-v5.md`](./designs/aether-os-v5.md)
- AetherOS v5.0 concepts brief: [`docs/designs/aether-os-v5-brief.md`](./designs/aether-os-v5-brief.md)
- AetherOS v5.0 review logs:
  - [`docs/designs/reviews/v5_01_zoom_out.md`](./designs/reviews/v5_01_zoom_out.md)
  - [`docs/designs/reviews/v5_02_critic_comprehension.md`](./designs/reviews/v5_02_critic_comprehension.md)
  - [`docs/designs/reviews/v5_03_readiness.md`](./designs/reviews/v5_03_readiness.md)
  - [`docs/designs/reviews/v5_04_resolution.md`](./designs/reviews/v5_04_resolution.md)
  - [`docs/designs/reviews/v5_05_drift_report.md`](./designs/reviews/v5_05_drift_report.md)
- AetherOS v4.0 specification: [`docs/designs/aether-os-v4.md`](./designs/aether-os-v4.md)
- AetherOS v4.0 concepts brief: [`docs/designs/aether-os-v4-brief.md`](./designs/aether-os-v4-brief.md)
- AetherOS v4.0 review logs:
  - [`docs/designs/reviews/v4_01_zoom_out.md`](./designs/reviews/v4_01_zoom_out.md)
  - [`docs/designs/reviews/v4_02_critic_comprehension.md`](./designs/reviews/v4_02_critic_comprehension.md)
  - [`docs/designs/reviews/v4_03_readiness.md`](./designs/reviews/v4_03_readiness.md)
  - [`docs/designs/reviews/v4_04_resolution.md`](./designs/reviews/v4_04_resolution.md)
  - [`docs/designs/reviews/v4_05_drift_report.md`](./designs/reviews/v4_05_drift_report.md)
- AetherOS v3.0 specification: [`docs/designs/aether-os-v3.md`](./designs/aether-os-v3.md)
- AetherOS v3.0 concepts brief: [`docs/designs/aether-os-v3-brief.md`](./designs/aether-os-v3-brief.md)
- AetherOS v3.0 review logs:
  - [`docs/designs/reviews/v3_01_zoom_out.md`](./designs/reviews/v3_01_zoom_out.md)
  - [`docs/designs/reviews/v3_02_critic_comprehension.md`](./designs/reviews/v3_02_critic_comprehension.md)
  - [`docs/designs/reviews/v3_03_readiness.md`](./designs/reviews/v3_03_readiness.md)
  - [`docs/designs/reviews/v3_04_resolution.md`](./designs/reviews/v3_04_resolution.md)
  - [`docs/designs/reviews/v3_05_drift_report.md`](./designs/reviews/v3_05_drift_report.md)
- AetherOS v2.0 specification: [`docs/designs/aether-os-v2.md`](./designs/aether-os-v2.md)
- AetherOS v2.0 concepts brief: [`docs/designs/aether-os-v2-brief.md`](./designs/aether-os-v2-brief.md)
- AetherOS v2.0 review logs:
  - [`docs/designs/reviews/v2_01_zoom_out.md`](./designs/reviews/v2_01_zoom_out.md)
  - [`docs/designs/reviews/v2_02_critic_comprehension.md`](./designs/reviews/v2_02_critic_comprehension.md)
  - [`docs/designs/reviews/v2_03_readiness.md`](./designs/reviews/v2_03_readiness.md)
  - [`docs/designs/reviews/v2_04_resolution.md`](./designs/reviews/v2_04_resolution.md)
  - [`docs/designs/reviews/v2_05_drift_report.md`](./designs/reviews/v2_05_drift_report.md)
- AetherOS v1.0 specification: [`docs/designs/aether-os-v1.md`](./designs/aether-os-v1.md)
- AetherOS v1.0 concepts brief: [`docs/designs/aether-os-v1-brief.md`](./designs/aether-os-v1-brief.md)
- AetherOS v1.0 review logs:
  - [`docs/designs/reviews/v1_01_zoom_out.md`](./designs/reviews/v1_01_zoom_out.md)
  - [`docs/designs/reviews/v1_02_critic_comprehension.md`](./designs/reviews/v1_02_critic_comprehension.md)
  - [`docs/designs/reviews/v1_03_readiness.md`](./designs/reviews/v1_03_readiness.md)
  - [`docs/designs/reviews/v1_04_resolution.md`](./designs/reviews/v1_04_resolution.md)
  - [`docs/designs/reviews/v1_05_drift_report.md`](./designs/reviews/v1_05_drift_report.md)
- AetherOS v0.1 specification: [`docs/designs/aether-os.md`](./designs/aether-os.md)
- AetherOS v0.1 concepts brief: [`docs/designs/aether-os-brief.md`](./designs/aether-os-brief.md)
- AetherOS v0.1 review logs:
  - [`docs/designs/reviews/01_zoom_out.md`](./designs/reviews/01_zoom_out.md)
  - [`docs/designs/reviews/02_comprehension.md`](./designs/reviews/02_comprehension.md)
  - [`docs/designs/reviews/03_design_critic.md`](./designs/reviews/03_design_critic.md)
  - [`docs/designs/reviews/04_readiness.md`](./designs/reviews/04_readiness.md)
  - [`docs/designs/reviews/05_resolution.md`](./designs/reviews/05_resolution.md)
  - [`docs/designs/reviews/06_drift_report.md`](./designs/reviews/06_drift_report.md)

## System Verification

[CI](../.github/workflows/ci.yml) runs the format, lint, rustdoc, and test checks on every push.

Verified offline on Linux x86_64 (`7.3.11-2-omarchy`, Rust `1.100.1`):

- `cargo fmt --all -- --check` — passed
- `cargo clippy --workspace --all-targets -- -D warnings` — passed (0 warnings)
- `cargo test --workspace` — **312 passed, 0 failed, 0 ignored**
  - `aether-proto`: 17 passed
  - `aether-sandbox`: 58 passed
  - `aether-kernel`: 63 passed
  - `aetherd`: 145 passed (97 lib + 48 `e2e_os`)
  - `aether-cli`: 29 passed (22 bin + 7 `e2e_cli`)
- `Cargo.lock` contains only the 5 workspace crate version bumps (`4.0.0 -> 5.0.0`); zero external dependency changes.
