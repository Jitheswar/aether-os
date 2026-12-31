# AetherOS v4.0 Concepts Brief

*   **Author:** Jitheswar
*   **Date:** 2026-12-31
*   **Status:** Finalized (Frozen into [aether-os-v4.md](./aether-os-v4.md) — see [v4_04_resolution.md](./reviews/v4_04_resolution.md))
*   **Target Spec:** [aether-os-v4.md](./aether-os-v4.md)

--------------------------------------------------------------------------------

## Overview

AetherOS v4.0 extends the v3.0 agent runtime with four capabilities across the existing five acyclic Rust crates (`aether-proto`, `aether-sandbox`, `aether-kernel`, `aetherd`, `aether-cli`): daemon-brokered outbound HTTP secrets, multi-provider/multi-model routing with per-capability model allowlists, budget top-up and sliding-window rate quotas, and filtered audit queries with FK-safe terminated-agent pruning. It bumps workspace crate versions from `3.0.0` to `4.0.0`, introduces zero new external Cargo dependencies, preserves backward compatibility with v0.1 (`protocol_version = 1`), v1.0 (`2`), v2.0 (`3`), and v3.0 (`4`) clients and `state.db` schemas (`user_version = 0..=3 -> 4`), keeps `BACKUP_DB_FILES = ["state.db", "audit.db", "semfs.db"]` unchanged, and verifies all features offline.

The v4.0 milestone groups four cohesive pillars:

1.  **Agent-Isolated Brokered Secrets**: Write-only secret vault (`secrets` table in `state.db` v4) managed via `SecretSet`, `SecretList` (metadata only), and `SecretDelete`; new `CapabilityScope::SecretUse` bound to secret name, allowed hosts, header name, and optional scheme prefix (barred for Goldfish); daemon-side header injection in `HttpFetch`/`http_fetch` with HTTPS-only enforcement, fail-closed zero-redirect policy, dual-cap HITL OR-aggregation and cancellation, and boundary-split-safe raw/trimmed/JSON/URL-escaped response scrubbing.
2.  **Multi-Model / Multi-Provider Routing & `Infer.allowed_models`**: Extending `CapabilityScope::Infer` with `#[serde(default)] allowed_models: Vec<String>` (empty = unrestricted; non-empty = monotonic subset attenuation), adding per-agent/per-request `#[serde(default)] model: Option<String>`, and introducing `ProviderRegistry` (`aetherd/src/providers.rs`) with named profiles, per-profile `CircuitBreaker`, `ProviderList` RPC, `HealthReport.provider_circuits`, and fail-closed single-hop fallback enforcing the fallback cap's `allowed_models`, `max_tokens_per_turn`, `max_calls_per_minute`, and HITL gates.
3.  **Budget Top-Up, Sliding-Window Rate Quotas & Operational Lifecycle**: Monotonic `AgentTopUpBudget` for quiescent root `Elephant`s (with optional `Preempted -> Ready` revival), per-capability sliding 60-second rate limits (`CapabilityRecord.max_calls_per_minute`, explicit `tightest_rate_limit`, `ErrorCode::RateLimited`), read-only filtered `AuditQuery` (`limit <= 1000`, byte-capped with single-row stall prevention, zero hash-chain mutation), and FK-safe `AgentPrune` (`dry_run` + atomic deletion across `state.db`, `semfs.db`, and `Kernel` RAM including `SwarmManager`, without touching `audit.db`).
4.  **Protocol v5, `state.db` v4, Telemetry & CLI**: Bumping to `PROTOCOL_VERSION = 5` (`1..=5` accepted) and `STATE_SCHEMA_VERSION = 4` (`0/1/2/3 -> 4`), adding 7 Prometheus metrics (46 total series), and shipping `aether` CLI coverage and offline E2E verification.

--------------------------------------------------------------------------------

## Starting Point

AetherOS v3.0.0 (commit `529053e`, 171 passing tests, 0 warnings) ships:

*   Hardened Linux x86_64 confinement (`openat2`, `bwrap --unshare-all --unshare-user --disable-userns --cap-drop ALL`, 53-instruction cBPF seccomp filter denying 45 syscalls, `systemd-run --user --scope` cgroup v2 quotas, composed startup probe).
*   Modularized `aetherd::daemon/` (`mod`, `protocol`, `ask`, `tools`, `delegate`, `swarm`, `backup_rpc`, `vcm_rpc`, `approval`, `trigger`), protocol v4 (`1..=4`), 9 `CapabilityScope` variants, 53 `SyscallRequest` and 49 `ResponsePayload` variants, 12 `ErrorCode`s, and 39 Prometheus series.
*   Reversible Elephant execution (`AgentCheckpoint`, `AgentRewind`, independent root `AgentFork`, operator-only `VcmCompact` with `VcmPage::order_key()`, persisted `chars_per_token_milli`), HITL `require_approval` gates with suspend-release-reacquire `TurnPermit` and `turn_gen` ownership, bounded in-daemon `TriggerScheduler`, Swarm Board IPC, parallel `DelegateSwarm`, SSRF-proof `HttpFetch`, `VACUUM INTO` backups with FD-pinned verification and two-phase atomic restore, and HMAC-SHA256 audit checkpoints.

Four concrete gaps limit production security, model governance, and long-running operations in v3.0:

1.  **Agent credential exposure on authenticated HTTP calls (`crates/aetherd/src/net.rs`, `daemon/tools.rs`)**: To call an authenticated external API via `http_fetch`, the agent or its prompt must possess raw bearer tokens or API keys and pass them in `headers`. Those credentials enter Zone 1 VCM history, prompts, and potentially LLM completions or error payloads.
2.  **Single-provider / single-model bottleneck (`crates/aetherd/src/daemon/mod.rs`, `openai.rs`)**: `DaemonCtx` holds one `Arc<dyn InferenceProvider>` and one `provider_model`. Operators cannot route low-cost Goldfish workers to a small model while reserving a frontier model for Elephants, restrict which models an agent may invoke via `CapabilityScope::Infer`, or configure per-provider circuit breakers with safe fallback.
3.  **Irreversible budget preemption and unbounded call rates (`crates/aether-kernel/src/{cap,sched}.rs`)**: Once an agent hits `AgentState::Preempted`, there is no operator mechanism to allocate additional token budget and revive it without losing identity or forking. Likewise, capabilities have TTLs and HITL gates, but no per-capability call-rate quota to bound tight autonomous tool or HTTP loops.
4.  **Unfiltered audit inspection and unbounded terminated-agent accumulation (`crates/aetherd/src/{audit,state}.rs`)**: Operators can only tail or export the full audit log without server-side filtering by agent, event type, or time window. Terminated ephemeral Goldfish workers and retired Elephants remain indefinitely in `state.db` and `Kernel` RAM, growing tables and memory until manual intervention.

--------------------------------------------------------------------------------

## Design Lens

*   **Preserve the acyclic 5-crate DAG**:
    *   `aether-proto` -> *(none)*
    *   `aether-sandbox` -> *(none)*
    *   `aether-kernel` -> `aether-proto` *(pure; zero filesystem/network I/O)*
    *   `aetherd` -> `aether-proto`, `aether-sandbox`, `aether-kernel`
    *   `aether-cli` -> `aether-proto`, `aether-sandbox` *(dev-dep only: `aetherd`)*
*   **Zero new external Cargo dependencies & safe leaf crates**: Bump `[workspace.package] version` from `3.0.0` to `4.0.0` only (`git diff Cargo.lock` shows only the 5 workspace crate bumps), and keep both `aether-proto` and `aether-kernel` safe Rust (zero `unsafe` blocks).
*   **Agent-isolated secret boundary**: Raw secret values live in `0o600` `state.db` and transient daemon buffers during HTTP request construction; they are never returned over UDS, printed in `Debug` (`SecretString` prints `"[REDACTED]"`), or written to `audit.db`, `KernelEvent`, `tracing`, `pending_approvals.action_summary`, prompts, or VCM pages.
*   **Single source of truth & explicit lock hierarchy**: `state.db` is authoritative for `secrets`, `agents`, `capabilities`, `vcm_pages`, `agent_checkpoints`, `pending_approvals`, `agent_triggers`, and `swarms`. Lock hierarchy remains `ctx.mutation_lock` -> short `std::sync::Mutex<Kernel>` -> `spawn_blocking` SQLite / `AuditActor` -> short `std::sync::Mutex<Kernel>` commit. `audit.db` remains append-only and untouched by `AgentPrune` and `AuditQuery`.
*   **Fail-closed monotonic attenuation & backward compatibility**: `PROTOCOL_VERSION = 5` (`1..=5` accepted), `STATE_SCHEMA_VERSION = 4` (`0/1/2/3 -> 4` transactional with frozen `STATE_SCHEMA`/`V2`/`V3` and `PRAGMA table_info`-guarded `ALTER TABLE`s), `#[serde(default)]` on every new field in existing structs/enums, and monotonic attenuation on `SecretUse`, `Infer.allowed_models`, `max_calls_per_minute`, and `require_approval`.
*   **Offline testability**: Every v4.0 primitive is verified offline under `cargo test --workspace`.

--------------------------------------------------------------------------------

## Analysis

1.  **Brokered Secrets Without a Fourth Database**: Placing the write-only `secrets` table inside `state.db` v4 keeps `BACKUP_DB_FILES = ["state.db", "audit.db", "semfs.db"]` intact and inherits `0o600` `O_NOFOLLOW`/`fchmod`, `synchronous = FULL`, and `VACUUM INTO` backups. Pinning `ResolvedToolCap.cap_id` to `Net` while resolving `SecretUse` via `Kernel::resolve_secret_use_caps` combines both caps' `CancellationToken`s, OR-aggregates HITL approval, enforces loopback-scoped HTTPS and `3xx -> SandboxDenied`, validates `value.trim().len() >= 8`, and runs boundary-split-safe multi-form (raw, trimmed, JSON-escaped, percent-encoded) scrubbing.
2.  **`ProviderRegistry` Without Trait Bypass or False Health Degradation**: Omitting `InferenceProvider` on `ProviderRegistry` prevents unauthorized `complete()` calls; `DaemonHealth.inference_circuit_open` degrades `healthy` only when the default serving path has no healthy route (keeping `healthy = true` during clean failover while reporting per-profile state in `provider_circuits`). `complete_routed` enforces fallback `allowed_models`, HITL compatibility, `max_calls_per_minute`, and `max_tokens_per_turn` clamping.
3.  **Quiescent Root-Only `AgentTopUpBudget` & Atomic Rate Quotas**: Restricting `AgentTopUpBudget` to quiescent root `Elephant`s (`{Ready, Paused, Interrupted, Preempted}`) eliminates races with in-flight `handle_preempt` and preserves parent-child escrow conservation. Pure `CapabilityTable` 60-second sliding windows define explicit `tightest_rate_limit` (`None` = unbounded), enforce per-step `Infer` quotas and atomic multi-cap checks across `watched_cap_ids`, and clean up `rate_windows` on `CapRevoke` and `AgentPrune`.
4.  **FK-Safe `AgentPrune` & Stall-Free `AuditQuery`**: `AgentPrune` runs fixed-point FK exclusion in a read-only `BEGIN DEFERRED` snapshot for `dry_run`, stages pruned IDs in a transaction-local `TEMP TABLE _prune_ids` to avoid `SQLITE_MAX_VARIABLE_NUMBER` limits, executes 9 reverse-FK SQL statements, cleans all four `Kernel` subsystems (`Scheduler`, `CapabilityTable`, `VcmManager`, `SwarmManager`), and runs `semfs.db` cleanup after releasing `ctx.mutation_lock`. `AuditQuery` validates inputs in `ops_rpc.rs` before calling `AuditActor` and prevents single-row byte-cap cursor stalls.

--------------------------------------------------------------------------------

## Goals vs. Non-Goals

See [AetherOS v4.0 Specification — Goals & Non-Goals](./aether-os-v4.md#goals--non-goals) for the frozen scope boundary.

--------------------------------------------------------------------------------

## Alternatives Weighed

All rejected alternatives (separate `secrets.db` / OS keyring, injecting secrets into `Exec` env vars, allowing same-origin `3xx` redirects on secret-authenticated `HttpFetch`, persisting sliding-window timestamps in SQLite, letting `ResumeAgent` revive `Preempted` agents or topping up active/child agents, storing raw provider API keys in `FileConfig` / implementing `InferenceProvider` on `ProviderRegistry`, and cascading `AgentPrune` into `swarms`/`swarm_posts` or `audit.db`) are documented inline in [AetherOS v4.0 Specification — Alternatives Considered](./aether-os-v4.md#alternatives-considered).

--------------------------------------------------------------------------------

## Key Decisions & Staging

All architectural decisions are frozen in [aether-os-v4.md](./aether-os-v4.md) and traced in [v4_04_resolution.md](./reviews/v4_04_resolution.md). Implementation proceeds through three disjoint-ownership builder waves (`Wave 1: proto-kernel`, `Wave 2: daemon`, `Wave 3: cli`) followed by `Wave 4` offline E2E verification.
