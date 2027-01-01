# AetherOS v4.0 Specification: Agent-Isolated Brokered Secrets, Multi-Model Routing, Rate Quotas & Operational Lifecycle

*   **Author:** Jitheswar
*   **Status:** Implemented (v4.0 — see [v4_04_resolution.md](./reviews/v4_04_resolution.md) & [v4_05_drift_report.md](./reviews/v4_05_drift_report.md))
*   **Date:** 2026-12-31
*   **Predecessor:** [AetherOS v3.0](./aether-os-v3.md) (workspace `3.0.0`, commit `529053e`, 171 passing tests, 0 warnings)
*   **Concepts Brief:** [AetherOS v4.0 Concepts Brief](./aether-os-v4-brief.md)

--------------------------------------------------------------------------------

## Overview

AetherOS v4.0 adds four capabilities across the existing five acyclic Rust crates (`aether-proto`, `aether-sandbox`, `aether-kernel`, `aetherd`, `aether-cli`): daemon-brokered outbound HTTP secrets, multi-provider/multi-model routing with per-capability model allowlists, budget top-up and per-capability sliding-window rate quotas, and filtered audit queries with foreign-key-safe terminated-agent pruning. It bumps workspace crate versions from `3.0.0` to `4.0.0`, preserves wire compatibility with v0.1 (`protocol_version = 1`), v1.0 (`2`), v2.0 (`3`), and v3.0 (`4`) clients, migrates `state.db` losslessly from `user_version = 0..=3` to `4`, keeps `BACKUP_DB_FILES = ["state.db", "audit.db", "semfs.db"]` unchanged, introduces zero new external Cargo dependencies, and verifies all features offline.

### Terminology Glossary

*   **Brokered Secret (`secrets` table / `SecretUse`)**: A write-only credential stored in `state.db` v4 (`0600` file inside `0700` dir) that agents reference by name via `CapabilityScope::SecretUse` for daemon-injected outbound HTTPS headers without reading raw secret bytes via RPC, prompts, or VCM.
*   **`SecretString`**: A `#[serde(transparent)]` safe-Rust string wrapper in `aether-proto` whose `Debug` implementation formats `"[REDACTED]"` (no `Display` implementation) and whose `Drop` clears its buffer.
*   **`ProviderRegistry`**: Multi-profile inference router in `crates/aetherd/src/providers.rs` managing named provider profiles (`deterministic`, `openai`, `cassette`), per-profile `CircuitBreaker` state, model-to-profile dispatch, and capability-checked single-hop fallback.
*   **`Infer.allowed_models`**: Optional model allowlist on `CapabilityScope::Infer` (`#[serde(default)]`). Empty means unrestricted (v1–v4 compatibility); non-empty restricts model invocation and enforces monotonic subset attenuation.
*   **Sliding-Window Rate Quota (`max_calls_per_minute`)**: Optional per-capability call cap (`Option<u32>`, `None` = unbounded) persisted on `capabilities` and enforced in pure `aether-kernel::cap::CapabilityTable` over a monotonic `60_000` ms window, rejecting excess calls with `ErrorCode::RateLimited`.
*   **Budget Top-Up (`AgentTopUpBudget`)**: Monotonic operator syscall increasing `agents.token_budget_total` for quiescent root `Elephant` agents with signed 64-bit overflow checks and optional `Preempted -> Ready` revival.
*   **FK-Safe `AgentPrune`**: Operator garbage collection of eligible `Terminated` agents across `state.db`, `semfs.db`, and `Kernel` RAM using fixed-point foreign-key exclusion and reverse-FK deletion order while leaving `audit.db` untouched.
*   **`AuditQuery`**: Read-only filtered query on `audit.db` (`agent_id`, `event_type`, `since_ms`, `until_ms`, `after_seq`, `limit <= 1000`) byte-capped below `MAX_FRAME_BYTES` (`1_048_576` B / `1 MiB`) with zero hash-chain mutation.
*   **Inherited v3.0 Concepts**:
    *   **`Elephant` / `Goldfish`**: Agent roles (`AgentRole`). `Elephant` agents hold persistent history and full granted capabilities; `Goldfish` agents are short-lived, read-only delegated workers barred from mutating/privileged capabilities.
    *   **VCM (Virtual Context Memory)**: Per-agent 3-zone context manager in `aether-kernel::vcm`. Zone 0 (`PinnedSystem`) holds the system prompt; Zone 1 (`AppendOnlyHistory`) holds persisted conversation/tool pages; Zone 2 (`EphemeralRecall`) holds in-memory-only recalled snippets.
    *   **SemFS (`semfs.db`)**: Decoupled SQLite FTS5 + 256-dim vector search index storing workspace files (`fs:*`) and evicted VCM pages (`vcm:<agent_id>/<page_id>`).
    *   **`TurnGate` / HITL (human-in-the-loop)**: `TurnGate` bounds concurrent active LLM turns; HITL capability approval (`require_approval`) suspends autonomous `Ask` actions in `pending_approvals` and releases `TurnPermit` until operator `ApprovalDecide`.
    *   **`AuditActor` / `DeterministicProvider` / `CassetteProvider`**: `AuditActor` appends SHA-256/HMAC-chained records to `audit.db`; `DeterministicProvider` and `CassetteProvider` provide offline directive-based and record/replay inference.
    *   **`turn_token` / `cap_root_token` / `trigger_wake` / token calibration**: `CancellationToken`s cancel active turns on pause/kill (`turn_token`) and derived capabilities permanently on kill (`cap_root_token`); `trigger_wake: Arc<Notify>` wakes the in-daemon `TriggerScheduler`; `chars_per_token_milli` calibrates per-agent token estimation from live `openai`/`cassette` prompt usage.
    *   **Prometheus series expansion**: `MetricsSnapshot` has 42 fields (`35` v3.0 + `7` v4.0), expanding to 46 Prometheus series (`39 + 7`) because `inference_latency` and `exec_latency` (`LatencyStats`) each emit 3 series (`count`, `sum_ms`, `max_ms`).

### v4.0 Core Invariants

1.  **Zero new external Cargo dependencies**: Only crates locked in `Cargo.lock` may be referenced. `Cargo.toml` bumps `[workspace.package] version` from `"3.0.0"` to `"4.0.0"` only; `git diff Cargo.lock` must show only the 5 workspace crate version bumps. Both `aether-proto` and `aether-kernel` remain safe Rust (zero `unsafe` blocks).
2.  **Acyclic 5-crate DAG**:
    *   `aether-proto` -> *(none)*
    *   `aether-sandbox` -> *(none)*
    *   `aether-kernel` -> `aether-proto` *(pure; zero filesystem/network I/O)*
    *   `aetherd` -> `aether-proto`, `aether-sandbox`, `aether-kernel`
    *   `aether-cli` -> `aether-proto`, `aether-sandbox` *(dev-dep only: `aetherd`)*
3.  **Wire & schema backward compatibility**:
    *   `PROTOCOL_VERSION = 5` (`v0.1 = 1`, `v1.0 = 2`, `v2.0 = 3`, `v3.0 = 4`, `v4.0 = 5`). `RawRequestHeader` accepts `1..=5` and rejects `0` and `>= 6` with `ErrorCode::UnsupportedProtocolVersion`; server responses carry `protocol_version = 5`.
    *   `STATE_SCHEMA_VERSION = 4`. `STATE_SCHEMA`, `STATE_SCHEMA_V2`, and `STATE_SCHEMA_V3` stay frozen. `migrate_state_db` migrates `0/1/2/3 -> 4` losslessly inside `BEGIN IMMEDIATE ... COMMIT` with `PRAGMA table_info`-guarded `ALTER TABLE` statements (`agents.model`, `capabilities.max_calls_per_minute`) plus `STATE_SCHEMA_V4` (`secrets`). Versions `< 0` or `> 4` fail closed read-only before WAL open via `check_existing_user_version_ro`.
    *   `BACKUP_DB_FILES = ["state.db", "audit.db", "semfs.db"]` is unchanged.
    *   Every new field on existing structs/enums carries `#[serde(default)]`.
4.  **Explicit lock hierarchy & persist-before-commit**:
    *   `ctx.mutation_lock` (async `tokio::sync::Mutex`) -> short `std::sync::Mutex<Kernel>` -> `spawn_blocking` SQLite / `AuditActor` -> short `std::sync::Mutex<Kernel>` commit.
    *   `std::sync::Mutex<Kernel>` is never held across `.await` or `spawn_blocking`.
    *   `ctx.mutation_lock` is never held across inference, `bwrap` execution, HTTP egress, `TurnGate` waits, HITL approval waits, or post-prune `semfs.db` cleanup.
    *   Exception: `CapRevoke` and `KillAgent` commit in `Kernel` before they persist, so that a failed write can't keep authority alive ([Write-Ahead Persistence Order](./aether-os.md#write-ahead-persistence-order)).
    *   All SQLite upserts use `ON CONFLICT(...) DO UPDATE` (never `INSERT OR REPLACE`); file opens preserve `O_NOFOLLOW` + `fchmod` `0o600` discipline.
5.  **Agent-isolated secret boundary**:
    *   Raw secret values are never returned over UDS (`SecretList` returns metadata only) and never written into `audit.db`, `KernelEvent`, `tracing`, `pending_approvals.action_summary`, `Debug` output, prompts, or VCM pages.
    *   Secret-authenticated `HttpFetch` requires HTTPS (unless `allow_loopback_net_for_tests == true` AND target host is loopback), fails closed with `SandboxDenied` on any `3xx` redirect, requires both active `Net` and `SecretUse` covering the target host, combines both caps' `CancellationToken`s, and scrubs exact, trimmed (`>= 8` bytes), JSON-escaped, and percent-encoded occurrences from returned `body_utf8` and response `headers`.
6.  **Goldfish isolation invariant**:
    *   Goldfish agents remain barred from `FsWrite`, `Exec`, `SemFsWrite`, `Delegate`, mutating `Net`, checkpoint/rewind/fork, `VcmCompact`, autonomous triggers, `AgentTopUpBudget`, and `CapabilityScope::SecretUse`.
    *   Derived Goldfish capabilities preserve `Infer.allowed_models`, OR-merge `require_approval`, and tighten `max_calls_per_minute` via `tightest_rate_limit` (`None` = unbounded).
7.  **Offline testability**: All v4.0 features are verified offline under `cargo test --workspace` with loopback mocks, `DeterministicProvider`, and `CassetteProvider`.

--------------------------------------------------------------------------------

## Problem Statement

1.  **Credential leakage on outbound HTTP egress**: Agents calling authenticated APIs via `http_fetch` must handle raw bearer tokens or API keys in prompts, tool arguments, and VCM Zone 1 history, exposing credentials to prompt injection, log inspection, and redirect replay.
2.  **Single-provider, unrestricted-model inference**: `aetherd` binds one `InferenceProvider` and default model with no per-capability model restrictions (`Infer.allowed_models`), no multi-profile routing, no per-provider circuit visibility, and no capability-checked outage fallback.
3.  **Irreversible budget preemption and missing per-capability rate quotas**: Preempted agents cannot receive additional token budget and resume to `Ready` with a refreshed `turn_token`, and granted capabilities lack sliding-window call-rate caps to contain rapid autonomous loops.
4.  **Unfiltered audit inspection and unbounded terminated-agent growth**: Operators lack server-side filtered queries on `audit.db` and have no FK-safe garbage-collection primitive to prune retired `Terminated` agents from `state.db`, `semfs.db`, and `Kernel` RAM without disturbing `audit.db` or active foreign keys.

--------------------------------------------------------------------------------

## Goals & Non-Goals

### Goals
*   Ship Pillar 1 (Agent-Isolated Brokered Secrets): `secrets` table in `state.db` v4, safe-Rust `SecretString`, `SecretSet`/`SecretList`/`SecretDelete`, `CapabilityScope::SecretUse`, HTTPS-only + zero-redirect + dual-cap HITL/cancellation + response-scrubbed `HttpFetch`/`http_fetch`.
*   Ship Pillar 2 (Multi-Model / Multi-Provider Routing): `CapabilityScope::Infer.allowed_models` with monotonic subset attenuation, `model: Option<String>` on `AgentInfo` (`agents.model`) and inference/spawn/fork/delegation RPCs, `ProviderRegistry` in `crates/aetherd/src/providers.rs`, `FileConfig` multi-provider profiles (env-var key references only, never raw keys), per-profile `CircuitBreaker`, capability/quota/token-cap-checked single-hop fallback, `ProviderList` RPC, and `HealthReport.provider_circuits`.
*   Ship Pillar 3 (Budget Top-Up, Sliding-Window Rate Quotas & Operational Lifecycle): `AgentTopUpBudget` for quiescent root `Elephant`s with optional `Preempted -> Ready` revival, `CapabilityRecord.max_calls_per_minute` with pure `aether-kernel` 60-second sliding windows and `ErrorCode::RateLimited`, read-only filtered byte-capped `AuditQuery`, and fixed-point FK-safe `AgentPrune` (`dry_run` + atomic commit).
*   Ship Pillar 4 (Protocol v5, `state.db` v4, 46 Prometheus Metrics & CLI): bump workspace to `4.0.0`, `PROTOCOL_VERSION = 5`, `STATE_SCHEMA_VERSION = 4`, add 7 Prometheus series (46 total), ship `aether` CLI commands/flags/formatters, update root and crate READMEs, and verify offline via `cargo test --workspace`.

### Non-Goals
*   Separate `secrets.db` file or external KMS/HSM/OS-keyring integration (keeps `BACKUP_DB_FILES` unchanged and offline/zero-dep).
*   Injecting secrets into `Exec` subprocess environment variables, files, or prompts (secret brokering is scoped to HTTPS egress headers via `SecretUse`).
*   Persisting per-capability sliding-window timestamps across daemon restarts (in-memory monotonic `60_000` ms windows reset on restart).
*   Deleting or mutating `audit.db` rows during `AgentPrune` or adding audit log rotation/truncation.
*   Streaming SSE/WebSocket inference, TCP control-plane listeners, or new external Cargo dependencies.

--------------------------------------------------------------------------------

## Critical User Journeys (v4.0 Additions)

### CUJ 21: Agent-Isolated Secret Brokering, No-Redirect & Response Scrubbing
*   **Given**: Operator stores secret `api_tok` (`value = "  sk_live_0123456789abcdef  "`, trimmed length `>= 8`) via `SecretSet` (CLI `--stdin` or `--value-env`, never argv) and grants Elephant `A` both `Net { allowed_hosts: ["127.0.0.1"], allowed_ports: [port], allow_http: true, .. }` and `SecretUse { secret_name: "api_tok", allowed_hosts: ["127.0.0.1"], header_name: "Authorization", scheme_prefix: Some("Bearer") }` (with `require_approval = true` on `SecretUse`, `require_approval = false` on `Net`).
*   **When**: (a) `SecretList` is queried; (b) `A` runs `Ask` calling `http_fetch` with `auth_secret = "api_tok"` against a loopback server that echoes the received `Authorization` value in both a response header and a JSON body; (c) `A` calls `http_fetch` with `auth_secret = "api_tok"` against a `302 Found` redirect endpoint and against a non-loopback `http://` URL; (d) a Goldfish spawn or `CapAttenuate` attempts to obtain `SecretUse` or mutate `header_name`/`scheme_prefix`/`secret_name`.
*   **Then**:
    *   (a) `SecretList` returns only `{ name, sha256_fingerprint, byte_len, created_at_ms, updated_at_ms }`; neither `SecretList`, `audit.db`, `KernelEvent`, `pending_approvals.action_summary`, nor `Debug` output contains `"sk_live_0123456789abcdef"`.
    *   (b) Dual-cap OR-aggregation triggers HITL approval (`primary` remains the `Net` cap while `watched_cap_ids` includes both `Net` and `SecretUse`); on approval, the loopback server receives the injected `Authorization` header with `Bearer` prefix and raw token, and both raw and trimmed/JSON-escaped occurrences are replaced with `"[REDACTED_SECRET]"` in returned `body_utf8`, response `headers`, and VCM Zone 1.
    *   (c) Both the `302` redirect and non-loopback `http://` request fail closed with `ErrorCode::SandboxDenied`, increment `aether_secret_denials_total`, and issue no follow-up request.
    *   (d) Goldfish `SecretUse` and `CapAttenuate` mutating `secret_name`/`header_name`/`scheme_prefix` or widening `allowed_hosts` fail with `ErrorCode::AttenuationViolation`.

### CUJ 22: Multi-Provider Routing, `Infer.allowed_models` & Fail-Closed Fallback
*   **Given**: `aetherd` boots with `ProviderRegistry` containing three profiles: `fast` (`deterministic`, `models: ["fast-1"]`, `default_model: "fast-1"`, `is_default: true`), `primary_http` (`openai` against loopback server 1 with low test failure threshold, `models: ["smart-1"]`, `fallback_provider: Some("backup_det")`, `fallback_model: Some("backup-1")`), and `backup_det` (`deterministic`, `models: ["backup-1"]`). Elephant `E1` holds `Infer { max_tokens_per_turn: 256, allowed_models: ["smart-1"] }` and `Infer { max_tokens_per_turn: 64, allowed_models: ["backup-1"] }`; Elephant `E2` holds only `Infer { max_tokens_per_turn: 256, allowed_models: ["smart-1"] }`.
*   **When**: (a) `ProviderList` and `DaemonHealth` are queried; (b) `E1` invokes `Ask` with `model = Some("fast-1")`; (c) `CapAttenuate` attempts to widen `E2`'s `Infer` to `allowed_models: []` or `["smart-1", "fast-1"]`; (d) loopback server 1 returns `503` (tripping `primary_http`'s `CircuitBreaker`), then `E1` and `E2` each run `Ask` with `model = Some("smart-1")`.
*   **Then**:
    *   (a) `ProviderList` returns metadata for all 3 profiles (zero API keys); `DaemonHealth` reports `healthy: true` and `provider_circuits` for all 3 profiles.
    *   (b) `E1` requesting `"fast-1"` fails closed with `ErrorCode::CapabilityDenied`.
    *   (c) Both widening attenuations fail with `ErrorCode::AttenuationViolation`.
    *   (d) When `primary_http` fails/opens circuit, `E1` falls back to `backup_det` (`"backup-1"`) with `max_tokens` clamped to `64` (the fallback cap's `max_tokens_per_turn`), incrementing `aether_provider_fallbacks_total` and recording `ProviderFallback` in audit/events; `E2` fails closed with `ErrorCode::CapabilityDenied` because `"backup-1"` is not in `E2`'s `Infer.allowed_models`. `DaemonHealth` remains `healthy: true` (default serving path healthy) while `provider_circuits` reports `primary_http: circuit_open = true` and `backup_det: circuit_open = false`.

### CUJ 23: Budget Top-Up Revival & Sliding-Window Rate Quotas
*   **Given**: Root Elephant `A` has `token_budget = 20`, enters `AgentState::Preempted` on turn 1, and holds `FsRead` with `max_calls_per_minute = Some(2)`.
*   **When**: (a) `ResumeAgent(A)` is called while `Preempted`; (b) `AgentTopUpBudget { agent_id: A, add_tokens: 500, resume_if_preempted: true }` is called (and calling `AgentTopUpBudget` on an `Inferring` agent or `Goldfish`/child agent is tested); (c) `CapAttenuate` attempts `max_calls_per_minute = None` or `Some(5)` from `FsRead(rpm=2)`; (d) `A` calls `FsRead` 3 times within 60 seconds, then calls again after the 60-second monotonic window elapses.
*   **Then**:
    *   (a) `ResumeAgent(A)` fails with `AgentNotReady` (`InvalidTransition`).
    *   (b) `AgentTopUpBudget` atomically persists `token_budget_total = 520` and `state = Ready`, refreshes `turn_token`, nudges `trigger_wake`, audits `AgentBudgetToppedUp`, increments `aether_budget_topups_total`, and a subsequent `Ask(A)` succeeds. `AgentTopUpBudget` on `Inferring`/`WaitingTool`/`Terminated` returns `AgentNotReady`; on `Goldfish` or child agents (`parent_id.is_some()`) returns `InvalidRequest`.
    *   (c) Both weakening attenuations fail with `ErrorCode::AttenuationViolation`.
    *   (d) Calls 1 and 2 succeed; call 3 fails with `ErrorCode::RateLimited`, increments `aether_rate_limit_denials_total`, and audits `RateLimitDenied`; after 60 seconds, the next call succeeds.

### CUJ 24: Filtered `AuditQuery` & FK-Safe `AgentPrune`
*   **Given**: `aetherd` has recorded mixed audit events across agents `A`, `B`, and `C`. `A` is `Terminated`, joined Swarm `S` without posting, and has no surviving children; `B` is `Terminated` and authored a post in Swarm `S`; `C` is `Terminated` and is the parent of a still-`Ready` child `D` (with attenuated child cap `c_child` referencing `C`'s cap `c_parent`).
*   **When**: (a) Operator calls `AuditQuery` filtering by `agent_id = Some(B)`, `event_type = Some("SwarmPosted")`, and `since_ms`/`until_ms`; (b) Operator runs `AgentPrune { older_than_ms: None, dry_run: true }`, then `AgentPrune { older_than_ms: None, dry_run: false }`, followed by `SwarmInspect(S)`, `AuditVerify`, and daemon restart.
*   **Then**:
    *   (a) `AuditQuery` returns only matching entries in ascending `seq` order, enforces `limit <= 1000` and byte caps, and does not mutate `audit.db`.
    *   (b) `dry_run: true` runs in a read-only `BEGIN DEFERRED` snapshot reporting `pruned_agents = [A]` and `skipped_agents = [B (swarm_posts FK), C (retained child/cap FK)]` without writing to `state.db`. `dry_run: false` deletes `A` and its caps/pages/checkpoints/approvals/triggers/swarm_members from `state.db`, `semfs.db`, and `Kernel` RAM (`Scheduler`, `CapabilityTable`, `VcmManager`, `SwarmManager`), leaves `B`, `C`, `D` intact, increments `aether_agents_pruned_total`, keeps `SwarmInspect(S)` in sync between RAM and DB, keeps `AuditVerify` `valid = true`, and reloads `state.db` on restart without orphaned references.

### CUJ 25: Backward Compatibility (`protocol_version = 1..=5`, `state.db` `0/1/2/3 -> 4`) & 46 Prometheus Series
*   **Given**: Legacy `state.db` files at `user_version = 0, 1, 2, 3`, a future `user_version = 99` file, and wire requests at `protocol_version = 0, 1, 2, 3, 4, 5, 6` omitting v4.0 fields.
*   **When**: `aetherd` v4.0 boots against each DB, serves v1–v5 requests, rejects v0 and v6, and serves `aether daemon metrics --prometheus`.
*   **Then**: `0/1/2/3 -> 4` migrations succeed losslessly inside `BEGIN IMMEDIATE ... COMMIT` (`agents.model = NULL`, `capabilities.max_calls_per_minute = NULL`, `secrets` empty); `user_version = 99` fails closed read-only without modifying file bytes; v1–v5 requests succeed with `protocol_version = 5` responses; v0 and v6 fail with `UnsupportedProtocolVersion`; Prometheus output emits 46 `aether_*` series.

--------------------------------------------------------------------------------

## Technical Architecture & Exact Contracts

### 1. Wire Protocol v5 (`crates/aether-proto/src/{types,syscall}.rs`)

*   **Protocol Version**: `pub const PROTOCOL_VERSION: u16 = 5;` (`is_supported_protocol_version` accepts `1..=5`; `0` and `>= 6` return `ErrorCode::UnsupportedProtocolVersion`).
*   **`SecretString` Contract (`crates/aether-proto/src/types.rs`)**:
    *   `#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)] #[serde(transparent)] pub struct SecretString(String);`
    *   Exposes `new(impl Into<String>) -> Self`, `as_str(&self) -> &str`, `len(&self) -> usize`, `is_empty(&self) -> bool`.
    *   Manual `Debug` outputs `"[REDACTED]"`; `Display` is intentionally unimplemented; `Drop` calls `self.0.clear()` (safe Rust — zero `unsafe` in `aether-proto`).
    *   `SecretString` is used only in `SyscallRequest::SecretSet.value` and daemon-internal secret loading; it must never appear in response, `KernelEvent`, or `AuditEntry` DTOs.
*   **`ErrorCode` (13 variants)**: Add `ErrorCode::RateLimited`.
*   **`CapabilityScope` (10 variants)**:
    *   Extend `Infer`: `Infer { max_tokens_per_turn: u32, #[serde(default)] allowed_models: Vec<String> }`.
    *   Add `SecretUse`: `SecretUse { secret_name: String, allowed_hosts: Vec<String>, header_name: String, #[serde(default)] scheme_prefix: Option<String> }`.
*   **`#[serde(default)]` Additions on Existing DTOs**:
    *   `AgentInfo`: `#[serde(default)] pub model: Option<String>`.
    *   `CapabilityRecord`: `#[serde(default)] pub max_calls_per_minute: Option<u32>`.
    *   `SwarmTaskSpec`: `#[serde(default)] pub model: Option<String>`.
    *   `HealthReport`: `#[serde(default)] pub provider_circuits: Vec<ProviderHealth>`.
    *   `MetricsSnapshot`: 7 new `#[serde(default)]` `u64` fields (42 fields -> 46 Prometheus series): `secrets_stored`, `secret_injections_total`, `secret_denials_total`, `rate_limit_denials_total`, `provider_fallbacks_total`, `budget_topups_total`, `agents_pruned_total`.
*   **New DTOs (`crates/aether-proto/src/types.rs`)**:
    *   `SecretMetadata { name: String, sha256_fingerprint: String, byte_len: usize, created_at_ms: i64, updated_at_ms: i64 }`
    *   `ProviderProfileInfo { name: String, kind: String, default_model: String, models: Vec<String>, is_default: bool, circuit_open: bool, fallback_provider: Option<String>, fallback_model: Option<String> }` (`kind` is canonical lowercase `"deterministic" | "openai" | "cassette"`).
    *   `ProviderHealth { name: String, kind: String, circuit_open: bool }`
    *   `PruneSkippedAgent { agent_id: AgentId, reason: String }`
    *   `AgentPruneResult { dry_run: bool, pruned_agents: Vec<AgentId>, skipped_agents: Vec<PruneSkippedAgent>, deleted_caps: usize, deleted_pages: usize, deleted_checkpoints: usize, deleted_approvals: usize, deleted_triggers: usize, #[serde(default)] deleted_swarm_members: usize }`
*   **`SyscallRequest` Changes (`crates/aether-proto/src/syscall.rs`, 53 -> 60 variants)**:
    *   Existing variants extended with `#[serde(default)]`:
        *   `SpawnAgent`: `model: Option<String>`, `max_calls_per_minute: Option<u32>`
        *   `AgentFork`: `model: Option<String>`, `max_calls_per_minute: Option<u32>`
        *   `Ask`: `model: Option<String>`
        *   `VcmCompact`: `model: Option<String>`
        *   `DelegateGoldfish`: `model: Option<String>`
        *   `CapGrant`: `max_calls_per_minute: Option<u32>`
        *   `CapAttenuate`: `max_calls_per_minute: Option<u32>`
        *   `HttpFetch`: `auth_secret: Option<String>`
    *   7 new variants:
        *   `SecretSet { name: String, value: SecretString }`
        *   `SecretList`
        *   `SecretDelete { name: String }`
        *   `ProviderList`
        *   `AgentTopUpBudget { agent_id: AgentId, add_tokens: u64, #[serde(default)] resume_if_preempted: bool }`
        *   `AuditQuery { agent_id: Option<AgentId>, event_type: Option<String>, since_ms: Option<i64>, until_ms: Option<i64>, after_seq: Option<i64>, limit: Option<usize> }`
        *   `AgentPrune { older_than_ms: Option<i64>, #[serde(default)] dry_run: bool }`
*   **`ResponsePayload` Changes (49 -> 56 variants)**:
    *   7 new variants:
        *   `SecretStored(SecretMetadata)`
        *   `SecretList(Vec<SecretMetadata>)`
        *   `SecretDeleted { name: String }`
        *   `ProviderList(Vec<ProviderProfileInfo>)`
        *   `AgentBudgetToppedUp { agent: AgentInfo, added_tokens: u64, resumed: bool }`
        *   `AuditQueryResult { entries: Vec<AuditEntryView>, truncated: bool, last_seq: Option<i64> }`
        *   `AgentsPruned(AgentPruneResult)`

### 2. SQLite Schema v4 (`crates/aetherd/src/migrations.rs`)

*   `pub const STATE_SCHEMA_VERSION: i32 = 4;` (`AUDIT_SCHEMA_VERSION = 1`, `SEMFS_SCHEMA_VERSION = 1` unchanged).
*   `STATE_SCHEMA`, `STATE_SCHEMA_V2`, and `STATE_SCHEMA_V3` remain frozen verbatim.
*   Inside `migrate_state_db` (`BEGIN IMMEDIATE ... COMMIT`), when `version <= 3`:
    ```sql
    -- Guarded by !column_exists(conn, "agents", "model"):
    ALTER TABLE agents ADD COLUMN model TEXT;

    -- Guarded by !column_exists(conn, "capabilities", "max_calls_per_minute"):
    ALTER TABLE capabilities ADD COLUMN max_calls_per_minute INTEGER
        CHECK(max_calls_per_minute IS NULL OR max_calls_per_minute >= 1);
    ```
    Followed by `STATE_SCHEMA_V4`:
    ```sql
    CREATE TABLE IF NOT EXISTS secrets (
        name               TEXT PRIMARY KEY,
        value              TEXT NOT NULL,
        sha256_fingerprint TEXT NOT NULL,
        byte_len           INTEGER NOT NULL CHECK(byte_len >= 8),
        created_at_ms      INTEGER NOT NULL,
        updated_at_ms      INTEGER NOT NULL
    );
    ```
*   Upserts on `secrets` use `ON CONFLICT(name) DO UPDATE SET value = excluded.value, sha256_fingerprint = excluded.sha256_fingerprint, byte_len = excluded.byte_len, updated_at_ms = excluded.updated_at_ms` (preserving `created_at_ms`).
*   `insert_agent_row` includes `model = excluded.model` in its `ON CONFLICT(agent_id) DO UPDATE SET` clause; `insert_cap_row` includes `max_calls_per_minute = excluded.max_calls_per_minute` in its `ON CONFLICT(cap_id) DO UPDATE SET` clause. `load_all` validates `max_calls_per_minute` `Option<i64> -> Option<u32>` (`>= 1`).
*   `check_existing_user_version_ro` continues rejecting `user_version < 0` or `> 4`, symlinks, and non-regular files read-only before WAL open.

### 3. Pillar 1: Agent-Isolated Brokered Secrets

#### 3A. Pure Validation & Scrubbing (`crates/aether-kernel/src/secret.rs`)
*   Constants: `MAX_SECRETS = 64`, `MIN_SECRET_VALUE_BYTES = 8`, `MAX_SECRET_VALUE_BYTES = 8_192`, `MAX_SECRET_NAME_LEN = 64`, `MAX_SECRET_HEADER_NAME_LEN = 64`, `MAX_SECRET_SCHEME_PREFIX_LEN = 32`, `REDACTED_SECRET_PLACEHOLDER = "[REDACTED_SECRET]"`.
*   `DISALLOWED_SECRET_HEADERS`: `&["host", "content-length", "transfer-encoding", "connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailer", "upgrade", "forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "via", "content-type", "content-encoding", "origin", "referer", "cookie", "set-cookie"]` (superset of hop-by-hop headers in `net.rs:351–365`).
*   `validate_secret_name(name: &str)`: `1..=64` bytes, `[A-Za-z0-9._-]`.
*   `validate_secret_value(value: &str)`: `8..=8_192` bytes, `value.trim().len() >= MIN_SECRET_VALUE_BYTES` (blocks OWS-trimmed `< 8`-byte secrets), and every byte in printable ASCII `0x20..=0x7E` (forbids `\r`, `\n`, `\0`, CTLs, and non-ASCII bytes).
*   `validate_secret_header_name(header: &str)`: `1..=64` bytes, `[A-Za-z0-9-]`, starts and ends with ASCII alphanumeric, case-insensitively not in `DISALLOWED_SECRET_HEADERS`.
*   `validate_secret_scheme_prefix(prefix: &str)`: `1..=32` bytes, every byte in `0x21..=0x7E`.
*   `scrub_secret_text(input: &str, raw_secret: &str) -> String`: collects distinct needles (`len >= MIN_SECRET_VALUE_BYTES`): (1) `raw_secret`, (2) `raw_secret.trim()` if distinct, (3) JSON-escaped string content of each (`serde_json::to_string(s)` minus outer quotes, catching `\"` and `\\`), and (4) RFC 3986 percent-encoded forms (uppercase `%XX` and lowercase `%xx`, catching URL-escaped reflections); sorts needles by descending byte length and replaces every occurrence with `REDACTED_SECRET_PLACEHOLDER`.

#### 3B. Secret CRUD RPCs (`crates/aetherd/src/daemon/secret_rpc.rs`, `crates/aetherd/src/state.rs`)
*   `SecretSet { name, value }`: validates name & value, computes `sha256_fingerprint = hex(Sha256(value.as_bytes()))`, acquires `ctx.mutation_lock`, upserts via `StateStore::upsert_secret` (enforcing `MAX_SECRETS = 64` only on new-name insert; rotating an existing name succeeds at 64), emits `KernelEvent { kind: "SecretStored", agent_id: None, detail: json!({ "name", "sha256_fingerprint", "byte_len" }) }`, audits `SecretStored` (critical, metadata only — never `SecretString`).
*   `SecretList`: queries `StateStore::list_secret_metadata` returning `Vec<SecretMetadata>` sorted by `name ASC` (SQL never selects `value`).
*   `SecretDelete { name }`: validates name, acquires `ctx.mutation_lock`, calls `StateStore::delete_secret(&name, now_ms) -> Result<bool, KernelError>` (`NotFound` when `false`), emits `SecretDeleted`, audits `SecretDeleted` (critical). Existing `SecretUse` caps referencing `name` are not auto-revoked and fail closed at invocation time if the secret is absent.

#### 3C. Dual-Cap `SecretUse` + `HttpFetch` Injection (`crates/aether-kernel/src/{cap,lib}.rs`, `crates/aetherd/src/{net.rs, daemon/{protocol,tools,approval}.rs}`)
*   **Scope Validation (`cap.rs::validate_scope_structure`, `protocol.rs::canonicalize_scope`)**:
    *   `SecretUse.allowed_hosts` must be non-empty with every entry passing `validate_net_host`; `secret_name`, `header_name`, and `scheme_prefix` pass `secret::validate_*`. `CapGrant`/`SpawnAgent` does not require the secret to exist in `state.db` yet. `canonicalize_scope` passes `SecretUse` through unchanged.
*   **Pure Kernel Resolution (`crates/aether-kernel/src/{cap,lib}.rs`)**:
    *   Add `pub struct ResolvedSecretUse { pub cap_ids: Vec<CapId>, pub header_name: String, pub scheme_prefix: Option<String>, pub require_approval: bool }`.
    *   Add `Kernel::resolve_secret_use_caps(&self, agent_id: AgentId, secret_name: &str, host: &str, now_ms: i64) -> Result<(ResolvedSecretUse, Vec<CancellationToken>), KernelError>`: filters active `SecretUse` caps matching `secret_name` (exact) and `host` (case-insensitive); fails closed (`CapabilityDenied`) if empty or if matching caps disagree on `(header_name.to_ascii_lowercase(), scheme_prefix)`; returns all matching `cap_ids` (sorted by `(created_at_ms, cap_id)`) and their `CancellationToken`s.
    *   In `CapabilityTable::resolve_tool_cap_with_approval("http_fetch")`:
        *   Always pin `ResolvedToolCap.cap_id` (`primary`) to the authorizing `Net` cap (so `execute_http_fetch` always receives a `CapabilityScope::Net` record).
        *   When internal `"_auth_secret"` is present in `normalized_args`: also resolve `SecretUse` via `resolve_secret_use_caps`, OR-aggregate `require_approval = net_req || secret_req`, and include **all** participating `Net` AND `SecretUse` `CapId`s in `watched_cap_ids`.
*   **LLM Tool & Direct Syscall Execution (`tools.rs`, `protocol.rs`, `approval.rs`, `net.rs`)**:
    *   `ask_tool_definitions()` adds `"auth_secret": { "type": "string" }` to `"http_fetch"`.
    *   In `run_ask_tool("http_fetch")`, unconditionally strip any LLM-supplied `"_auth_secret"` from `normalized_args`; if `"auth_secret"` is present, require a string passing `validate_secret_name` (`InvalidRequest` otherwise) and insert `"_auth_secret"`.
    *   HITL: include `"auth_secret": secret_name` in `canonical_args` (hashed into `args_sha256`); in `format_redacted_summary("http_fetch", ...)`, append ` auth_secret=<name>` (never value or headers).
    *   After HITL approval (or immediately on direct `SyscallRequest::HttpFetch`), resolve both `Net` and `SecretUse` (`resolve_secret_use_caps`), combine **all** `SecretUse` `CancellationToken`s into `extra_cancel` passed to `execute_http_fetch_audited`, and call `check_and_record_rate_limits` atomically across all participating `Net` + `SecretUse` `CapId`s.
    *   Enforce HTTPS-only: require `scheme == "https" || (ctx.allow_loopback_net_for_tests && target_is_loopback)` where `target_is_loopback` holds only for loopback literal IPs (`127.0.0.0/8`, `::1`, IPv4-mapped loopback) or `localhost`. Reject non-loopback `http://` with `SandboxDenied`.
    *   Load `SecretString` via `StateStore::load_secret_value(&secret_name)` in `spawn_blocking` right before sending (never cached in `Kernel`). If absent -> increment `secret_denials_total`, audit `SecretDenied`, return `CapabilityDenied`.
    *   In `execute_http_fetch(..., injected_secret: Option<InjectedSecret<'_>>)`:
        *   Strip any caller-supplied header matching `header_name` (case-insensitive) and insert the brokered `HeaderValue` built from `format!("{prefix} {raw}")` or `raw` **without** `.trim()` on `raw`.
        *   On any `status.is_redirection()` (`300..=399`): immediately fail closed with `ErrorCode::SandboxDenied` (no follow-up request).
        *   **Boundary-split-safe scrubbing**: when `injected_secret.is_some()` and `cap_max_bytes > 0`, read up to `cap_max_bytes.saturating_add(raw.len().saturating_sub(1))` bytes (hard-capped at `MAX_NET_RESPONSE_BYTES + MAX_SECRET_VALUE_BYTES`), decode UTF-8 lossily, scrub `body_utf8` and every response `(k, v)` header with `scrub_secret_text`, then if original raw length exceeded `cap_max_bytes`, set `truncated = true` and truncate `body_utf8` on a UTF-8 char boundary to `<= cap_max_bytes`. Set `out.bytes = out.body_utf8.len()`.
    *   Metrics & Audit: increment `secret_injections_total` on dispatch and audit `SecretUsed` (`{ secret_name, header_name, host, status }`); on secret-authenticated failures (`CapabilityDenied`, `CapabilityRevoked`, `SandboxDenied`, `RateLimited`), increment `secret_denials_total` (with `net_denials_total` also incrementing when `execute_http_fetch_audited` rejects at the `Net` layer) and audit `SecretDenied` (critical, metadata only).

### 4. Pillar 2: Multi-Model / Multi-Provider Routing & `Infer.allowed_models`

#### 4A. Model Validation & `Infer` Resolution (`crates/aether-kernel/src/{cap,lib}.rs`)
*   Constants: `MAX_ALLOWED_MODELS = 32`, `MAX_MODEL_NAME_LEN = 128`.
*   `validate_model_name(model: &str)`: `1..=128` bytes, `[A-Za-z0-9._:/-]`. Enforced on every `Some(m)` entry point (`SpawnAgent`, `AgentFork`, `Ask`, `VcmCompact`, `DelegateGoldfish`, `SwarmTaskSpec`, and LLM `delegate_goldfish`/`delegate_swarm` tools) before consulting `ProviderRegistry`. `canonicalize_scope` deduplicates `Infer.allowed_models` preserving first-seen order.
*   `Kernel::resolve_infer_cap_for_model(&self, agent_id: AgentId, requested_model: &str, now_ms: i64) -> Result<(ResolvedToolCap, CapabilityRecord, Vec<CancellationToken>), KernelError>`:
    *   Matches all active `Infer` caps for `agent_id` where `allowed_models.is_empty() || allowed_models.iter().any(|m| m == requested_model)`.
    *   Fails closed with `CapabilityDenied` if none match.
    *   Primary cap = highest `max_tokens_per_turn` (ties broken by `require_approval = true`, then `cap_id` ascending); `require_approval` = OR across all matching caps; `watched_cap_ids` = all matching `CapId`s.
*   Effective model precedence:
    *   `Ask` / `VcmCompact`: `req.model` -> `agent.model` -> `registry.default_model()`
    *   `TriggerScheduler`: `agent.model` -> `registry.default_model()`
    *   `DelegateGoldfish` / `DelegateSwarm`: `req/task.model` -> `parent.model` -> `registry.default_model()` (persisted onto spawned child `AgentInfo.model` via `SpawnAgentParams.model`)
    *   `AgentFork`: `req.model` -> `source.model`
*   All `Infer` resolution sites updated to `resolve_infer_cap_for_model`:
    *   `ask.rs` pre-turn admission AND per-step `for step in 0..max_steps` (`ask.rs:530–544`, replacing unfiltered `.max()` across all `Infer` caps).
    *   `ask.rs` HITL `"infer"` approval (`ask.rs:344`): passes `"model": effective_model` in `canonical_args` and `resolve_args`; `approval.rs:285` formats `"infer model=<m> turn=<t> max_tokens=<n>"`; `approval.rs:820` re-verifies via `resolve_infer_cap_for_model(req.agent_id, model, now_resume)`.
    *   `vcm_rpc.rs` (`VcmCompact`) and `trigger.rs:761` (`handle_trigger_create`).

#### 4B. `ProviderRegistry` & Fail-Closed Fallback (`crates/aetherd/src/{providers.rs, openai.rs, config.rs, lib.rs, main.rs}`)
*   `ProviderRegistry` does **not** implement `InferenceProvider` (eliminating any unauthorized `complete(req)` bypass). It exposes:
    *   `default_provider_kind(&self) -> &'static str` (delegates to default profile's `provider.name()`, preserving `"deterministic"` for `Ping` / `e2e_cli.rs:78,86`).
    *   `default_model(&self) -> &str`
    *   `list_profiles(&self) -> Vec<ProviderProfileInfo>` (sorted by `name ASC`)
    *   `health_circuits(&self) -> Vec<ProviderHealth>` (sorted by `name ASC`)
    *   `is_default_serving_degraded(&self) -> bool`: returns `true` only when the default profile's circuit is open AND (it has no `fallback_provider` OR its fallback profile's circuit is also open), OR when every configured profile's circuit is open. `HealthReport.inference_circuit_open` uses this value so a healthy fallback keeps `DaemonHealth.healthy = true` while `provider_circuits` reports per-profile circuit state.
    *   `complete_routed<F>(&self, req: InferenceRequest, authorize_fallback: F) -> Result<(InferenceResponse, RoutedMeta), KernelError>`:
        *   `RoutedMeta { pub provider_name: String, pub provider_kind: &'static str, pub model: String, pub used_fallback: bool }`.
        *   `FallbackAuth { pub max_tokens_per_turn: u32 }`.
        *   `OpenAiCompatProvider` returns `KernelError::InferenceUnavailable(String)` on circuit-open, connect/timeout, and exhausted `429`/`5xx`; non-429 `4xx` remains `KernelError::InferenceFailed(String)`.
        *   Routing: `model_to_profile.get(&req.model)` else `default_provider`.
        *   If primary circuit is closed, call `P.provider.complete(req)`. Non-outage errors (`!matches!(err, KernelError::InferenceUnavailable(_))`) return immediately without fallback.
        *   If primary circuit is open OR primary returned `KernelError::InferenceUnavailable`: if `P.fallback_provider` is `Some(fb_name)`, compute `fb_model = P.fallback_model.unwrap_or(F.default_model)` and invoke `authorize_fallback(&fb_model)`:
            1.  Calls `Kernel::resolve_infer_cap_for_model(agent_id, &fb_model, now_ms)`.
            2.  For `Ask` turns (skipped for operator `VcmCompact`): if `fb_resolved.require_approval == true`, fails closed with `CapabilityDenied` (an approval for the primary model never silently authorizes a distinct gated fallback cap/model).
            3.  Calls `Kernel::check_and_record_rate_limits(&fb_resolved.watched_cap_ids, now_ms)` -> fails closed with `RateLimited` if fallback quota is exhausted.
            4.  Returns `Ok(FallbackAuth { max_tokens_per_turn: fb_cap_max })`.
        *   Clamps `fallback_req.max_tokens = fallback_req.max_tokens.min(auth.max_tokens_per_turn)` and executes `F.provider.complete(fallback_req)` (1 fallback hop max). On success, caller increments `provider_fallbacks_total` and records `ProviderFallback` event/audit.
        *   Adaptive token calibration in `ask.rs` checks `matches!(meta.provider_kind, "openai" | "cassette")`.
*   **Exact Rust Config & Spec Contracts**:
    *   `FileConfig` (`crates/aetherd/src/config.rs`) adds `default_provider: Option<String>` and `providers: Option<BTreeMap<String, ProviderProfileConfig>>`:
        ```rust
        #[derive(Debug, Clone, Deserialize)]
        #[serde(deny_unknown_fields)]
        pub struct ProviderProfileConfig {
            pub kind: String, // "deterministic" | "openai" | "cassette"
            pub base_url: Option<String>,
            pub api_key_env: Option<String>,
            pub default_model: String,
            #[serde(default)]
            pub models: Vec<String>,
            pub cassette_dir: Option<PathBuf>,
            pub cassette_mode: Option<String>, // "record" | "replay"
            pub fallback_provider: Option<String>,
            pub fallback_model: Option<String>,
        }
        ```
    *   `DaemonConfig` (`crates/aetherd/src/lib.rs`) retains `pub provider: ProviderConfig` (default `Deterministic`, preserving existing test literals) and adds `pub provider_registry: Option<ProviderRegistryConfig>` (default `None`; when `None`, `start_daemon` wraps `config.provider` into a single `"default"` profile).
    *   `ProviderRegistryConfig { pub default_provider: String, pub profiles: BTreeMap<String, ProviderProfileSpec> }`, where `ProviderProfileSpec` carries `{ provider: ProviderConfig, default_model: String, models: Vec<String>, fallback_provider: Option<String>, fallback_model: Option<String>, resilience: Option<ProviderResilienceConfig> }` and `ProviderResilienceConfig { max_retries: u32, base_backoff_ms: u64, failure_threshold: u32, circuit_cooldown_ms: u64 }` (wired to `OpenAiCompatProvider::with_resilience_config` for fast offline circuit-breaker testing).
    *   Startup validation (`DaemonError::InvalidConfig`): `1..=MAX_PROVIDERS (16)` profiles, profile name `[A-Za-z0-9._-]{1,64}`, `default_model` validated and auto-registered in `model_to_profile`, duplicate model claims across profiles rejected, `kind == "deterministic"` forbids `base_url`/`api_key_env`/`cassette_*`, `kind == "openai"` requires `base_url` and forbids `cassette_*`, `kind == "cassette"` defaults `cassette_dir = <state_dir>/cassettes` & `cassette_mode = "replay"` with inner `OpenAi` (when `base_url.is_some()`) else `Deterministic`, `api_key_env` matches `[A-Z_][A-Z0-9_]{0,63}` and **fails closed at startup** if unset/empty (preventing silent bypass of `openai.rs`'s non-loopback `http://` guard), `fallback_model` requires `fallback_provider`, `fallback_provider` must exist and `!= profile_name`, and if `fallback_model` is `Some(m)`, `m` must not be claimed by a profile other than `fallback_provider`.
    *   Precedence in `aetherd/src/main.rs`: explicit CLI `--provider` uses single-provider mode (`CLI > env > config`); otherwise if `file_cfg.providers` is `Some` and non-empty, build `ProviderRegistryConfig` (requiring `default_provider` when `len >= 2`, defaulting to the sole key when `len == 1`); otherwise use v3 single-provider resolution.

### 5. Pillar 3: Budget Top-Up, Sliding-Window Rate Quotas & Operational Lifecycle

#### 5A. `AgentTopUpBudget` (`crates/aether-kernel/src/{sched,lib}.rs`, `crates/aetherd/src/{state.rs, daemon/ops_rpc.rs}`)
*   Rejects `add_tokens == 0` with `InvalidRequest`.
*   Rejects `AgentRole::Goldfish` and child agents (`agent.parent_id.is_some()`) with `InvalidRequest` (preserving parent-child escrow conservation and preventing `i64` refund overflow on `KillAgent`).
*   Permits only quiescent states `AgentState::{Ready, Paused, Interrupted, Preempted}`; rejects `Inferring`, `WaitingTool`, and `Terminated` with `ErrorCode::AgentNotReady` (eliminating the race with in-flight `ask.rs` `handle_preempt`).
*   Under `ctx.mutation_lock`:
    1.  Verify agent exists (`AgentNotFound`), role/root/state checks pass, and `new_total = agent.token_budget_total.checked_add(add_tokens)` fits in `i64` (`InvalidRequest` on overflow).
    2.  `resumed = resume_if_preempted && agent.state == AgentState::Preempted`.
    3.  Persist-before-commit via dedicated `StateStore::persist_budget_top_up(agent_id, add_tokens, resumed, now_ms)` inside `BEGIN IMMEDIATE ... COMMIT` using `WHERE agent_id = ? AND state IN ('Ready', 'Paused', 'Interrupted', 'Preempted')` (never `insert_agent_row`), verifying `changed == 1`.
    4.  Commit in `Kernel::top_up_budget`: delegates to `Scheduler::top_up_budget` (updating `token_budget_total`, transitioning `Preempted -> Ready` and refreshing `turn_token = cap_root_token.child_token()` when `resumed`), then emits `KernelEvent { kind: "AgentBudgetToppedUp", .. }` from `Kernel`.
    5.  Increment `ctx.metrics.budget_topups_total`. If `resumed`, call `ctx.trigger_wake.notify_one()` (triggers previously marked `Disabled` on preemption remain permanently `Disabled`; operators create new triggers as needed).
    6.  Audit `AgentBudgetToppedUp` (critical).
*   `is_legal_transition(AgentState::Preempted, AgentState::Ready)` remains `false`, keeping `ResumeAgent` unable to revive `Preempted` agents.

#### 5B. Per-Capability Sliding-Window Rate Quotas (`crates/aether-kernel/src/{cap,lib}.rs`, `crates/aetherd/src/daemon/{protocol,ask,tools,swarm,delegate,vcm_rpc}.rs`)
*   Constants (`cap.rs`): `RATE_LIMIT_WINDOW_MS: i64 = 60_000`, `MAX_CALLS_PER_MINUTE: u32 = 10_000`.
*   Validation: `validate_rate_limit(rpm: Option<u32>)` rejects `Some(0)` or `Some(n)` where `n > MAX_CALLS_PER_MINUTE` with `InvalidInput`.
*   Explicit tightening helper (`None` = unbounded `+∞`, avoiding Rust's `Option::min` where `None < Some`):
    ```rust
    pub fn tightest_rate_limit(a: Option<u32>, b: Option<u32>) -> Option<u32> {
        match (a, b) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (Some(x), None) | (None, Some(x)) => Some(x),
            (None, None) => None,
        }
    }
    ```
*   Pure enforcement in `CapabilityTable`:
    *   `rate_windows: HashMap<CapId, VecDeque<i64>>` (evicts `ts <= now_ms.saturating_sub(RATE_LIMIT_WINDOW_MS)`).
    *   `CapabilityTable::revoke_cascade` removes `current_id` from `self.rate_windows`.
    *   `check_and_record_rate_limits(&mut self, cap_ids: &[CapId], now_ms: i64) -> Result<(), KernelError>` deduplicates `cap_ids`, prunes expired timestamps, verifies every cap has `len < limit` before pushing `now_ms` onto any rate-limited cap (atomic multi-cap check), and returns `Err(KernelError::RateLimited { cap_id, limit, window_ms: 60_000 })` on violation.
*   Exact enforcement call sites (charged only when authorized to execute, after HITL approval if gated):
    *   **Direct syscalls**: `FsRead`, `FsWrite`, `Exec`, `HttpFetch` (atomic `[net_cap_id, ...secret_cap_ids]`), `SemFsQuery` (all active `SemFsQuery` caps), `SwarmPost`, `SwarmRead` (once on initial admission when `agent_id.is_some()`; never re-charged on long-poll wakeup; skipped when `agent_id.is_none()`), `DelegateGoldfish`, `DelegateSwarm` (also propagates `tightest_rate_limit` onto derived worker `BoardAccess` caps in `delegate.rs:730–742`), `VcmCompact` (active matching `Infer` caps).
    *   **`Ask` turns**: `Infer` charged **once per inference step** inside `for step in 0..max_steps` before `complete_routed` (`RateLimited` aborts `Ask` with `ErrorCode::RateLimited`, `TurnGuard` restores `Ready`); `recall_query` charges active `SemFsQuery` + `FsRead` caps; every LLM tool in `run_ask_tool` (`fs_read`, `fs_write`, `exec`, `http_fetch` + `auth_secret`, `semfs_query`, `semfs_index`, `board_post`, `board_read`, `delegate_goldfish`, `delegate_swarm`) charges all participating `watched_cap_ids` atomically and on `RateLimited` returns `format_tool_error(&pe)` to the LLM without aborting the turn.
    *   **Centralized denial helper (`protocol.rs`)**: increments `rate_limit_denials_total`, emits `KernelEvent { kind: "RateLimitDenied", .. }`, and writes critical `RateLimitDenied` audit entry.
    *   **`TriggerScheduler`**: treats `ErrorCode::RateLimited` as a non-fatal skip (`trigger_skips_total++` + `cooldown_ms` backoff without incrementing `consecutive_failures`).

#### 5C. Filtered `AuditQuery` (`crates/aetherd/src/{audit.rs, daemon/ops_rpc.rs}`)
*   Constants: `DEFAULT_AUDIT_QUERY_LIMIT = 100`, `MAX_AUDIT_QUERY_LIMIT = 1_000`, reusing `MAX_AUDIT_EXPORT_BYTES = 768 * 1024` and a shared `row_to_audit_entry_view` helper across `read_tail_sync`, `export_jsonl_sync`, and `query_events_sync`.
*   Input validation runs in `handle_audit_query` (`ops_rpc.rs`) BEFORE calling `AuditActor` (avoiding `AuditError -> Internal`): rejects `limit > 1_000`, negative `after_seq`/`since_ms`/`until_ms`, `since_ms > until_ms`, or `event_type` empty/whitespace or `> 128` bytes with `ErrorCode::InvalidRequest`. `limit == Some(0)` returns `Ok(AuditQueryResult { entries: vec![], truncated: false, last_seq: None })`.
*   Calls `audit.flush().await?`, then queries `audit.db` read-only (`open_read_only` + `BEGIN DEFERRED`) with dynamic parameterized predicates (`agent_id = ?`, `event_type = ?`, `timestamp_ms >= ?`, `timestamp_ms <= ?`, `seq > ?`), `ORDER BY seq ASC LIMIT (limit + 1)`.
*   Byte-cap stall prevention: stops before serialized JSON exceeds `MAX_AUDIT_EXPORT_BYTES` (`truncated = true`), except when `entries.is_empty()` and the single first matching row fits within `MAX_FRAME_BYTES - 4096` (`1_044_480` B) — admitting that single row with `truncated = true` so `last_seq` advances. If a single row exceeds `MAX_FRAME_BYTES - 4096`, fails with `ErrorCode::Internal`. Zero writes to `audit.db`.

#### 5D. FK-Safe `AgentPrune` (`crates/aetherd/src/{state.rs, daemon/ops_rpc.rs}`, `crates/aether-kernel/src/{sched,cap,vcm,swarm,lib}.rs`)
*   Validates `older_than_ms.is_none_or(|ms| ms >= 0)` (`InvalidRequest` on negative values). Cutoff: `cutoff_ms = older_than_ms.map(|age| now_ms.saturating_sub(age))`.
*   Initial candidate set `S`: all rows in `agents` where `state = 'Terminated'` AND (`cutoff_ms.is_none()` OR `updated_at_ms <= cutoff_ms`).
*   **Fixed-Point FK Exclusion Pass** (repeated until convergence):
    1.  Exclude `A ∈ S` if `swarms.coordinator_id = A` (`"referenced by swarms.coordinator_id"`).
    2.  Exclude `A ∈ S` if `swarm_posts.agent_id = A` (`"referenced by swarm_posts.agent_id"`).
    3.  Exclude `A ∈ S` if any agent `child ∉ S` has `child.parent_id = A` (`"parent of non-pruned agent"`).
    4.  Exclude `A ∈ S` if any capability `c_child` owned by an agent `∉ S` has `c_child.parent_cap_id` pointing to a capability owned by `A` (`"capability parent of non-pruned agent"`).
    5.  Exclude `A ∈ S` if any `pending_approvals` row for an agent `∉ S` references a `cap_id` owned by `A` (`"capability referenced by non-pruned approval"`).
*   `pruned_agents` and `skipped_agents` are sorted deterministically by `AgentId` ascending.
*   **`dry_run: true`**: executes inside a single read-only `BEGIN DEFERRED` transaction (never `with_tx`; zero DB/RAM/metric/audit mutations).
*   **`dry_run: false`**:
    *   Under `ctx.mutation_lock`: runs `StateStore::prune_terminated_agents(older_than_ms, false, now_ms)` inside `with_tx` (`BEGIN IMMEDIATE ... COMMIT`), staging `P` into a transaction-scoped `CREATE TEMP TABLE IF NOT EXISTS _prune_ids (agent_id TEXT PRIMARY KEY); DELETE FROM _prune_ids;` (immune to `SQLITE_MAX_VARIABLE_NUMBER`) and executing the 9 reverse-FK statements:
        1.  `DELETE FROM pending_approvals WHERE agent_id IN (SELECT agent_id FROM _prune_ids);`
        2.  `DELETE FROM agent_triggers WHERE agent_id IN (SELECT agent_id FROM _prune_ids);`
        3.  `DELETE FROM agent_checkpoints WHERE agent_id IN (SELECT agent_id FROM _prune_ids);`
        4.  `DELETE FROM swarm_members WHERE agent_id IN (SELECT agent_id FROM _prune_ids);`
        5.  `DELETE FROM vcm_pages WHERE agent_id IN (SELECT agent_id FROM _prune_ids);`
        6.  `UPDATE capabilities SET parent_cap_id = NULL WHERE owner_agent_id IN (SELECT agent_id FROM _prune_ids);`
        7.  `DELETE FROM capabilities WHERE owner_agent_id IN (SELECT agent_id FROM _prune_ids);`
        8.  `UPDATE agents SET parent_id = NULL WHERE agent_id IN (SELECT agent_id FROM _prune_ids);`
        9.  `DELETE FROM agents WHERE agent_id IN (SELECT agent_id FROM _prune_ids);`
    *   Commits complete RAM cleanup via `Kernel::prune_agents(&pruned_agents)`:
        *   `Scheduler::remove_terminated_agents`: deletes from `agents`, `turn_gens`, `children` keys, and strips pruned IDs from surviving parents' `children` vectors.
        *   `CapabilityTable::remove_caps_for_agents`: deletes from `caps`, `tokens`, `rate_windows`, `children` keys, and strips removed `CapId`s from surviving parents' `children` vectors.
        *   `VcmManager::remove_agents`: deletes from `agents`.
        *   `SwarmManager::prune_agents`: removes pruned IDs from every active `SwarmEntry.members` and recomputes `member_count`.
        *   Emits `AgentsPruned` `KernelEvent` (when `!pruned_agents.is_empty()`).
    *   Increments `ctx.metrics.agents_pruned_total` (does **not** decrement monotonic `checkpoints_total`).
    *   Releases `ctx.mutation_lock`, then runs best-effort `semfs.delete_vcm_for_agent(aid)` in `spawn_blocking` (logging warnings with `agent_id` on error) and writes critical `AgentsPruned` audit entry. `audit.db` is never modified.

### 6. Attenuation & Isolation Matrix

| Dimension | `CapAttenuate` | `SpawnAgent` (child) | `attenuate_goldfish_readonly` | Goldfish Allowed? |
| :--- | :--- | :--- | :--- | :--- |
| `SecretUse` | `secret_name`, `header_name` (ci), `scheme_prefix` immutable; `allowed_hosts` subset | Same subset check against active parent `SecretUse` | Stripped | **No** (`AttenuationViolation`) |
| `Infer.allowed_models` | Parent `[]` -> any child; parent non-empty -> child non-empty subset | Same subset check against active parent `Infer` | Preserved verbatim per cap | Yes (read-only) |
| `max_calls_per_minute` | `parent = None` -> any; `parent = Some(p)` -> `child = Some(c)` with `c <= p` (dropping fails closed) | `None` inherits `tightest_rate_limit` across covering parents; `Some(c)` fails closed if `c > parent_tightest` | `tightest_rate_limit` merged on scope dedup | Yes |
| `require_approval` | `parent && !child` -> `AttenuationViolation` | OR-inherits from covering parents | OR-merged on scope dedup | Yes (fails closed in nested delegation) |

### 7. Error Code Mapping Additions

| `KernelError` | `ErrorCode` | CLI Exit Code |
| :--- | :--- | :--- |
| `SecretNotFound(String)` | `NotFound` | `1` |
| `MaxSecretsReached(usize)` | `InvalidRequest` | `1` |
| `RateLimited { cap_id, limit, window_ms }` | `RateLimited` | `1` |
| `InferenceUnavailable(String)` | `Internal` | `1` |

### 8. Prometheus Telemetry (39 -> 46 Series)

7 new `#[serde(default)]` series added in `Metrics`, `MetricsSnapshot`, and `format_metrics_prometheus`:

1.  `aether_secrets_stored` (`gauge`, queried from `state.db` `COUNT(*) FROM secrets`)
2.  `aether_secret_injections_total` (`counter`)
3.  `aether_secret_denials_total` (`counter`)
4.  `aether_rate_limit_denials_total` (`counter`)
5.  `aether_provider_fallbacks_total` (`counter`)
6.  `aether_budget_topups_total` (`counter`)
7.  `aether_agents_pruned_total` (`counter`)

### 9. CLI Surface Contract (`crates/aether-cli/src/{main,format}.rs`)

*   **New Subcommands**:
    *   `aether secret set <NAME> (--stdin | --value-env <ENV_VAR>)` — mutually exclusive required `ArgGroup`; raw `--value` CLI argv flag is intentionally absent so secrets never appear in `/proc/<pid>/cmdline`. `--stdin` strips a single trailing `\r\n`/`\n` (preserving leading/trailing spaces); unset `--value-env` fails locally with `InvalidRequest` (exit code `1`).
    *   `aether secret list` / `aether secret delete <NAME>`
    *   `aether provider list`
    *   `aether agent top-up <AGENT_ID> --add-tokens <N> [--resume-if-preempted]`
    *   `aether agent prune [--older-than-ms <MS>] [--dry-run]`
    *   `aether audit query [--agent <ID>] [--event-type <TYPE>] [--since-ms <MS>] [--until-ms <MS>] [--after-seq <SEQ>] [--limit <N>]`
*   **New Flags on Existing Commands**:
    *   `--model <MODEL>` on `agent spawn`, `agent fork`, `ask`, `vcm compact`, `agent delegate`.
    *   `--max-calls-per-minute <N>` on `cap grant`, `cap attenuate`, `agent spawn`, `agent fork`.
    *   `--infer-model <MODEL>` (repeatable, `requires = "infer_max_tokens"`) on `ScopeFlags` and `SingleScopeArgs`.
    *   `--secret-name <NAME>` (in `group = "scope"` on `SingleScopeArgs`, `requires = "secret_host"`), `--secret-host <HOST>` (repeatable, `requires = "secret_name"`), `--secret-header <HEADER>` (default `"Authorization"`, `requires = "secret_name"`), `--secret-scheme <PREFIX>` (optional, `requires = "secret_name"`). Multiple `SecretUse` scopes on `agent spawn`/`agent fork` use `--scope-json`.
    *   `--auth-secret <NAME>` on `net fetch`.
*   **Formatter Contracts (`format.rs`)**:
    *   `SecretStored`: key-value (`NAME`, `SHA256_FINGERPRINT`, `BYTE_LEN`, `CREATED_AT_MS`, `UPDATED_AT_MS`); `SecretList`: table (`NAME`, `FINGERPRINT`, `BYTES`, `UPDATED_AT_MS`); `SecretDeleted`: `DELETED_SECRET: <name>`.
    *   `ProviderList`: table (`NAME`, `KIND`, `DEFAULT_MODEL`, `MODELS`, `DEFAULT`, `CIRCUIT_OPEN`, `FALLBACK`).
    *   `AgentBudgetToppedUp`: key-value (`AGENT_ID`, `NAME`, `STATE`, `ADDED_TOKENS`, `BUDGET`, `RESUMED`).
    *   `AuditQueryResult`: table matching `AuditEntries` plus `TRUNCATED: true` / `LAST_SEQ: <n>` footer when truncated.
    *   `AgentsPruned`: key-value (`DRY_RUN`, `PRUNED_COUNT`, `SKIPPED_COUNT`, `DELETED_CAPS`, `DELETED_PAGES`, `DELETED_CHECKPOINTS`, `DELETED_APPROVALS`, `DELETED_TRIGGERS`, `DELETED_SWARM_MEMBERS`) plus skipped table when non-empty.
    *   `format_agent_table`: retains all 7 existing columns (`ID`, `NAME`, `ROLE`, `PARENT`, `STATE`, `BUDGET`, `PRIORITY`) and appends `MODEL` as column 8 (`-` when `None`); `AgentInspected` adds `MODEL:`.
    *   `format_cap_table` & `CapGranted`: append `[rpm=<N>]` when `max_calls_per_minute` is `Some`; `format_scope_short` prints `Infer(max=<n>, models=[...])` when non-empty and `SecretUse(secret=<n>, hosts=[...], header=<h>, scheme=<s>)`.
    *   `Health`: appends `PROVIDER_CIRCUITS: <name>(<kind>)=<ok|open>, ...` when non-empty; `Metrics`: prints all 46 Prometheus series and matching human lines.

--------------------------------------------------------------------------------

## Risks & Mitigations

| Risk / Limit | Impact | Mitigation |
| :--- | :--- | :--- |
| Plaintext secrets in `state.db` and transient JSON/HTTP heap buffers | Local disk compromise or process memory dump exposes secrets | `state.db` and WAL/SHM sidecars enforce `O_NOFOLLOW` + `fchmod 0o600` inside `0o700` `state_dir`; backups preserve `0o600`; `SecretString` redacts `Debug` and prevents accidental log/audit serialization. Zero external crypto/keyring deps kept by design. |
| Encoded or boundary-split secret reflection in HTTP responses | Upstream echoing a secret in base64/custom encoding bypasses substring scrubbing | Read `cap_max_bytes + raw_secret.len() - 1` bytes before scrubbing to prevent boundary splits; scrub raw, trimmed (`>= 8` B), JSON-escaped, and percent-encoded forms; enforce HTTPS-only, zero `3xx` redirects, and explicit `SecretUse.allowed_hosts`. |
| Secret-name reuse after `SecretDelete` | Recreating a deleted secret name grants existing unexpired `SecretUse` caps access to the new value | Documented operational contract; operators should revoke old `SecretUse` caps or rotate under versioned names (e.g. `api_tok_v2`). |
| Child-delegation rate-limit amplification | `Delegate(max_children=8)` spawns fresh child `CapId`s with fresh 60s windows | Child caps still inherit `tightest_rate_limit` and `Delegate.max_children` + parent token budget bound total fan-out. |
| Unindexed `AuditQuery` scan on large `audit.db` | Latency grows linearly with total `audit_events` rows (`AUDIT_SCHEMA_VERSION = 1` frozen) | Enforce `limit <= 1000`, `after_seq` cursor pagination, and `MAX_AUDIT_EXPORT_BYTES` (`768 KiB`) cap (with single-row stall guard). |
| Post-commit `semfs.db` purge failure during `AgentPrune` | Orphaned `vcm:<agent_id>/*` rows remain in `semfs.db` after agent deletion from `state.db` | Log structured warning with pruned `agent_id`s; `VcmFaultIn` verifies `evicted = 1` in `state.db`, so orphaned SemFS rows cannot be faulted in or leak across agents. |
| Single secondary/fallen-over provider circuit open while `healthy == true` | Operators monitoring only `HealthReport.healthy` miss degraded fallback state | Expose per-profile state in `HealthReport.provider_circuits` and increment `aether_provider_fallbacks_total` on every fallback. |

--------------------------------------------------------------------------------

## Alternatives Considered

### Alternative A: Separate `secrets.db` or OS Keyring Integration
*   **Pros**: Separates secret rows from operational state; delegates at-rest protection to `libsecret`/keyutils.
*   **Cons**: Breaks `BACKUP_DB_FILES = ["state.db", "audit.db", "semfs.db"]`, complicates atomic backup/restore, requires new FFI or Cargo dependencies, and fails in headless/offline CI environments.
*   **Reason for Rejection**: Storing the write-only `secrets` table inside `0o600` `state.db` v4 keeps backup/restore unchanged, zero-dependency, and offline-testable.

### Alternative B: Injecting Brokered Secrets into `Exec` Environment Variables
*   **Pros**: Lets sandboxed CLI tools authenticate directly using env vars.
*   **Cons**: Subprocess stdout/stderr, crash dumps, `/proc/self/environ`, and files written into `rw_binds` expose raw secret bytes directly back to the agent and VCM history.
*   **Reason for Rejection**: Scoping `SecretUse` to daemon-brokered HTTPS egress headers with response scrubbing keeps raw credentials out of agent-visible execution contexts.

### Alternative C: Allowing Same-Origin `3xx` Redirects on Secret-Authenticated `HttpFetch`
*   **Pros**: Handles endpoints that redirect `/resource` to `/resource/`.
*   **Cons**: Even same-host redirects can traverse path-based proxies or open-redirect endpoints and replay injected credentials unexpectedly.
*   **Reason for Rejection**: Failing closed with `SandboxDenied` on any `3xx` status when `auth_secret` is set is deterministic and prevents automatic secret replay across `3xx` redirects.

### Alternative D: Persisting Sliding-Window Rate-Limit Timestamps in `state.db`
*   **Pros**: Rate-limit counters survive daemon restarts.
*   **Cons**: Adds a SQLite write transaction (`synchronous = FULL`) on every read-only syscall (`FsRead`, `SemFsQuery`, `SwarmRead`), hurting latency and breaking `aether-kernel`'s pure check path.
*   **Reason for Rejection**: A 60-second sliding window is short-lived operational throttling; keeping `VecDeque<i64>` in `CapabilityTable` keeps rate checks lock-short, zero-I/O, and pure.

### Alternative E: Letting `ResumeAgent` Revive `Preempted` Agents or Allowing `AgentTopUpBudget` on Active/Child Agents
*   **Pros**: Fewer syscalls and broader top-up eligibility.
*   **Cons**: `Preempted` agents have `token_budget_used == token_budget_total`; topping up `Inferring` agents races with `handle_preempt` (`token_budget_used = token_budget_total`); topping up child/Goldfish agents mints unescrowed tokens into parent refunds.
*   **Reason for Rejection**: Restricting `AgentTopUpBudget` to quiescent root `Elephant`s (`{Ready, Paused, Interrupted, Preempted}`) guarantees positive budget on revival, race freedom, and escrow conservation.

### Alternative F: Storing Raw Provider API Keys in `FileConfig` or Implementing `InferenceProvider` on `ProviderRegistry`
*   **Pros**: Single JSON file for keys; trait uniformity.
*   **Cons**: Violates the invariant rejecting raw LLM API keys in JSON config files; implementing `InferenceProvider::complete` on `ProviderRegistry` exposes an unauthorized call path lacking `authorize_fallback`.
*   **Reason for Rejection**: `api_key_env` (fail-closed if unset) keeps credentials in `0600` environment files, and explicit `complete_routed` methods make fallback authorization mandatory.

### Alternative G: Cascading `AgentPrune` into `swarms`/`swarm_posts` or `audit.db`
*   **Pros**: Reclaims more rows in a single call.
*   **Cons**: Deleting `swarm_posts` destroys multi-agent collaboration history; touching `audit.db` breaks the tamper-evident SHA-256/HMAC hash chain.
*   **Reason for Rejection**: Fixed-point FK exclusion preserves swarm history and retained lineages, and `audit.db` stays immutable.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

Implementation proceeds sequentially through three disjoint-ownership builder waves (`Wave 1: proto-kernel`, `Wave 2: daemon`, `Wave 3: cli`) followed by `Wave 4` offline E2E verification. All contracts, fields, SQL DDL, and validation rules are authoritative in `## Technical Architecture & Exact Contracts` above.

### Wave 1: Workspace Bump, `aether-proto` v5 & Pure `aether-kernel` (`proto-kernel` owner)
*   **File Allowlist**:
    *   `Modify` `Cargo.toml`
    *   `Modify` `Cargo.lock`
    *   `Modify` `crates/aether-proto/src/types.rs`
    *   `Modify` `crates/aether-proto/src/syscall.rs`
    *   `Create` `crates/aether-kernel/src/secret.rs`
    *   `Modify` `crates/aether-kernel/src/cap.rs`
    *   `Modify` `crates/aether-kernel/src/sched.rs`
    *   `Modify` `crates/aether-kernel/src/vcm.rs`
    *   `Modify` `crates/aether-kernel/src/swarm.rs`
    *   `Modify` `crates/aether-kernel/src/lib.rs`
*   **Tasks**:
    1.  Bump `[workspace.package] version = "4.0.0"` in `Cargo.toml` (zero new external dependencies; verify `git diff Cargo.lock` updates only the 5 workspace crate versions).
    2.  Implement Section 1 wire protocol v5 (`PROTOCOL_VERSION = 5`, safe-Rust `SecretString`, `ErrorCode::RateLimited`, `CapabilityScope::SecretUse`, `Infer.allowed_models`, `#[serde(default)]` additions, 5 new DTOs, 7 new `SyscallRequest` & `ResponsePayload` variants). Update `types.rs:800` protocol version assertion and add v1–v5 compat + `SecretString` `Debug` redaction unit tests.
    3.  Create `crates/aether-kernel/src/secret.rs` implementing Section 3A constants, validators (`value.trim().len() >= 8`), and multi-form `scrub_secret_text`.
    4.  Update `cap.rs` (Section 3C, 4A, 5B, 6): `validate_model_name`, `validate_rate_limit`, `tightest_rate_limit`, `rate_limit_is_subset`, `SecretUse` + `Infer.allowed_models` validation/attenuation/Goldfish denial, `ResolvedSecretUse`, `resolve_secret_use_caps`, `resolve_infer_cap_for_model`, `resolve_tool_cap_with_approval("http_fetch")` (`Net` primary + `_auth_secret` dual-cap OR-aggregation), `rate_windows` + `check_and_record_rate_limits`, `revoke_cascade` `rate_windows` cleanup, and `remove_caps_for_agents` (including surviving parents' `children` cleanup).
    5.  Update `sched.rs` (`top_up_budget`, `remove_terminated_agents` incl. `turn_gens` and surviving parents' `children` cleanup), `vcm.rs` (`remove_agents`), `swarm.rs` (`prune_agents` removing from `SwarmEntry.members` and recomputing `member_count`), and `lib.rs` (export `pub mod secret;`, 4 new `KernelError` variants, `SpawnAgentParams` `model`/`max_calls_per_minute`, facade wrappers).
*   **Wave 1 Checkpoint**: `cargo test -p aether-proto -p aether-kernel`

### Wave 2: `aetherd` Storage, Secrets, `ProviderRegistry`, Rate Limits, `AuditQuery`, `AgentPrune` & Daemon RPCs (`daemon` owner)
*   **File Allowlist**:
    *   `Modify` `crates/aetherd/src/migrations.rs`
    *   `Modify` `crates/aetherd/src/state.rs`
    *   `Modify` `crates/aetherd/src/audit.rs`
    *   `Modify` `crates/aetherd/src/openai.rs`
    *   `Modify` `crates/aetherd/src/config.rs`
    *   `Modify` `crates/aetherd/src/lib.rs`
    *   `Modify` `crates/aetherd/src/main.rs`
    *   `Create` `crates/aetherd/src/providers.rs`
    *   `Modify` `crates/aetherd/src/net.rs`
    *   `Modify` `crates/aetherd/src/metrics.rs`
    *   `Modify` `crates/aetherd/src/daemon/mod.rs`
    *   `Create` `crates/aetherd/src/daemon/secret_rpc.rs`
    *   `Create` `crates/aetherd/src/daemon/ops_rpc.rs`
    *   `Modify` `crates/aetherd/src/daemon/protocol.rs`
    *   `Modify` `crates/aetherd/src/daemon/ask.rs`
    *   `Modify` `crates/aetherd/src/daemon/tools.rs`
    *   `Modify` `crates/aetherd/src/daemon/approval.rs`
    *   `Modify` `crates/aetherd/src/daemon/vcm_rpc.rs`
    *   `Modify` `crates/aetherd/src/daemon/delegate.rs`
    *   `Modify` `crates/aetherd/src/daemon/swarm.rs`
    *   `Modify` `crates/aetherd/src/daemon/trigger.rs`
*   **Tasks**:
    1.  `migrations.rs`: bump `STATE_SCHEMA_VERSION = 4`, implement Section 2 `0/1/2/3 -> 4` migration + `STATE_SCHEMA_V4` (`secrets`), update `migrations.rs:647` assertion, add `0/1/2/3 -> 4` and `99` tests.
    2.  `state.rs`: persist/load `agents.model` and `capabilities.max_calls_per_minute` (updating `ON CONFLICT` clauses), add `upsert_secret`/`list_secret_metadata`/`load_secret_value`/`delete_secret -> Result<bool, KernelError>`/`count_secrets`, `persist_budget_top_up` (dedicated `UPDATE` allowing quiescent states including `Preempted`), and `prune_terminated_agents` (`BEGIN DEFERRED` for `dry_run`, `_prune_ids` temp table + 9 reverse-FK statements for commit).
    3.  `audit.rs`: extract `row_to_audit_entry_view` and implement `AuditActor::query_events` per Section 5C.
    4.  `openai.rs`, `config.rs`, `lib.rs`, `main.rs`, `providers.rs`: implement Section 4B (`InferenceUnavailable`, `ProviderProfileConfig`, `ProviderRegistryConfig`/`ProviderProfileSpec`/`ProviderResilienceConfig`, `ProviderRegistry` without `InferenceProvider` impl, fail-closed `api_key_env`, v4.0 banner).
    5.  `net.rs`: implement `InjectedSecret` header injection (without `.trim()`), loopback-scoped HTTPS exception, `3xx` -> `SandboxDenied`, and boundary-split-safe scrubbing per Section 3C.
    6.  `metrics.rs`: add 6 atomic counters + `secrets_stored` gauge in `snapshot(...)`.
    7.  `daemon/`: wire `provider_registry: Arc<ProviderRegistry>` in `mod.rs`; implement `secret_rpc.rs` (`Secret*`) and `ops_rpc.rs` (`ProviderList`, `AgentTopUpBudget`, `AuditQuery`, `AgentPrune`); update `protocol.rs` (`canonicalize_scope`, `DaemonHealth.provider_circuits`, `DaemonMetrics.secrets_stored`, centralized rate-limit denial helper, 7 new syscalls); update `ask.rs`, `tools.rs` (`ask_tool_definitions`, `_auth_secret` strip, dual-cap `SecretUse` tokens & rate limits), `approval.rs` (`"infer"` model binding & `format_redacted_summary` for `"infer"` + `"http_fetch"`), `vcm_rpc.rs`, `delegate.rs` (child model persistence + `DelegateSwarm` `BoardAccess` `tightest_rate_limit`), `swarm.rs` (single-charge `SwarmRead`), and `trigger.rs` (`resolve_infer_cap_for_model` + non-fatal `RateLimited` skip). Ensure `SecretString` is never serialized into `AuditEntry.payload` or `KernelEvent.detail`.
*   **Wave 2 Checkpoint**: `cargo test -p aetherd --lib --bins`

### Wave 3: `aether-cli` Commands, Formatters & Documentation (`cli` owner)
*   **File Allowlist**:
    *   `Modify` `crates/aether-cli/src/main.rs`
    *   `Modify` `crates/aether-cli/src/format.rs`
    *   `Modify` `README.md`
    *   `Modify` `crates/aether-proto/README.md`
    *   `Modify` `crates/aether-kernel/README.md`
    *   `Modify` `crates/aetherd/README.md`
    *   `Modify` `crates/aether-cli/README.md`
*   **Tasks**:
    1.  Implement all CLI subcommands, clap flag groups (`--stdin` single trailing newline strip / `--value-env` local validation), `--model`, `--max-calls-per-minute`, `--infer-model`, `--secret-*`, `--auth-secret`, and `ErrorCode::RateLimited => 1` per Section 9.
    2.  Update `format.rs` for all 7 new `ResponsePayload` variants, `MODEL`, `[rpm=<N>]`, `SecretUse`/`Infer(models=...)`, `PROVIDER_CIRCUITS`, and all 46 Prometheus series (update `format.rs:1703` `39 * 2` -> `46 * 2`).
    3.  Update root `README.md` and the 4 crate READMEs (`4.0.0`, protocol v5, `state.db` v4, 10 `CapabilityScope`s, 60 req / 56 resp, 13 `ErrorCode`s, 46 Prometheus series).
*   **Wave 3 Checkpoint**: `cargo test -p aether-cli --bins`

### Wave 4: Offline Unit & E2E Verification (`tests` owner)
*   **File Allowlist**:
    *   `Modify` `crates/aetherd/tests/e2e_os.rs`
    *   `Modify` `crates/aether-cli/tests/e2e_cli.rs`
*   **Tasks**:
    1.  Update existing struct/enum literals in `e2e_os.rs` (`CapabilityScope::Infer`, `SyscallRequest::*`) and update `e2e_cli.rs:1300` (`series_count == 46`). Reuse shared helpers (`e2e_os.rs`: `short_tempdir`, `boot_daemon`, `send_syscall`, `call_ok`, `call_err`; `e2e_cli.rs`: `run_aether`).
    2.  Add offline E2E tests covering CUJs 21–25: protocol `1..=5` + `0`/`6` reject, `state.db` `0/1/2/3 -> 4` + `99` reject, `SecretSet`/`List`/`Delete` bounds, `SecretUse` attenuation & Goldfish denial, dual-cap HITL + `SecretUse` revocation cancellation, loopback secret injection + `3xx`/non-loopback `http://` `SandboxDenied` + raw/trimmed/JSON/URL/boundary-split scrubbing + zero leak across `SecretList`/`audit.db`/`KernelEvent`/`VCM`/`action_summary`, `Infer.allowed_models` attenuation & multi-profile `ProviderRegistry` routing/fallback (`max_tokens` clamp, unauthorized fallback denial, `DaemonHealth.healthy` with fallback), `AgentTopUpBudget` revival + quiescent/root-only guards, sliding-window rate limits + multi-step `Ask` + dual-cap + `RateLimited` tool response + window recovery, `AuditQuery` filters + oversized-row pagination safety + zero chain mutation, `AgentPrune` `dry_run` + commit + `SwarmManager`/RAM parity + fixed-point FK exclusions + intra-set parent/child cleanup + restart reload, and full CLI E2E + 46 Prometheus series verification.

### Offline Verification Matrix
*   `cargo fmt --all -- --check`
*   `cargo clippy --workspace --all-targets -- -D warnings`
*   `cargo test --workspace`
*   `cargo build --workspace --release`
*   `git diff Cargo.lock` shows only the 5 workspace package version bumps (`3.0.0 -> 4.0.0`).
