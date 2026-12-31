# AetherOS v4.0 Zoom-Out & Inventive-Catalyst (TRIZ) Review (`v4_01`)

*   **Reviewer:** `gf-zoom` (`zoom_out` + `inventive_catalyst` lenses, fresh context)
*   **Date:** 2026-12-31
*   **Reviewed Spec:** [aether-os-v4.md](../aether-os-v4.md) (L1–626)
*   **Summary Counts:** **3 Blockers**, **5 Majors**, **5 Nits**
*   **Prerequisite Context Check (`zoom-out-standard.md` §0–§1):** Pass. Objective, invariants, CUJs 21–25, and alignment with [README.md](../../../README.md) (zero new deps, 5-crate acyclic DAG, offline verification, `BACKUP_DB_FILES` preservation) are clear.

--------------------------------------------------------------------------------

## Blockers

### 1. [Blocker] Dual-Cap `http_fetch` + `SecretUse` Resolution Contradicts `ResolvedToolCap` / `tools.rs` Contract & Drops `SecretUse` Cancellation Token
*   **Affected Scope:** `aether-os-v4.md:84, 318-328, 554, 589`; cross-checked against `crates/aether-kernel/src/cap.rs:20-26, 750-758, 1060-1080, 1347-1352`, `crates/aetherd/src/daemon/tools.rs:150-165, 885-895, 1105-1113, 1277-1350`, `crates/aetherd/src/daemon/approval.rs:804-832`, `crates/aetherd/src/net.rs:384-406`.
*   **Architectural Contradiction:**
    *   The spec extends `resolve_tool_cap_with_approval("http_fetch")` to OR-aggregate `require_approval` across both `Net` and `SecretUse` caps (`L323, L554`).
    *   In existing dual-cap tools (`semfs_index` at `cap.rs:1060-1076`, `semfs_query` at `cap.rs:1347-1352`), `ResolvedToolCap.cap_id` (`primary`) is set to whichever cap has `require_approval = true`.
    *   In CUJ 21 (`L84`), `SecretUse` has `require_approval = true` while `Net` has `require_approval = false`. Following the existing pattern sets `primary` to the `SecretUse` `CapId` — which causes `tools.rs:1105-1113` (`k.resolve_tool_cap(...)` -> `execute_http_fetch_audited`) to pass a `CapabilityScope::SecretUse` record into `execute_http_fetch`, immediately failing at `net.rs:402` (`"capability is not Net"`).
    *   Conversely, even if `primary` is pinned to `Net`, `resolve_tool_cap` returns only a single `(CapabilityRecord, CancellationToken)`, so `tools.rs` never combines the `SecretUse` cap's `CancellationToken` into `extra_cancel` (`tools.rs:483-487`). Revoking `SecretUse` mid-flight will not cancel an in-flight `HttpFetch`.
    *   Additionally, Wave 2 (`L589`) omits adding `auth_secret` to `ask_tool_definitions()` (`tools.rs:150-165`) and `model` to `delegate_goldfish`/`delegate_swarm` tool schemas (`tools.rs:166-227`).
*   **Resolution:**
    *   Specify that `resolve_tool_cap_with_approval("http_fetch")` always sets `primary` to the authorizing `Net` cap while placing *all* matching `Net` and `SecretUse` `CapId`s into `watched_cap_ids`.
    *   In both `protocol.rs` (`HttpFetch`) and `tools.rs` (`http_fetch`), resolve `SecretUse` via `Kernel::resolve_secret_use_caps` after HITL approval, combine all `SecretUse` `CancellationToken`s into `extra_cancel`, and pass all participating `Net` + `SecretUse` `CapId`s to `check_and_record_rate_limits`.
    *   Update `ask_tool_definitions()` in `tools.rs` to declare `http_fetch.auth_secret`, `delegate_goldfish.model`, and `delegate_swarm.tasks[].model`.

### 2. [Blocker] `complete_routed` Fallback Bypasses Fallback Cap's `max_tokens_per_turn` & Rate Limit; `approval.rs` / `ask.rs` / `trigger.rs` Bypass `Infer.allowed_models`
*   **Affected Scope:** `aether-os-v4.md:336-363, 415, 484, 589`; cross-checked against `crates/aetherd/src/daemon/ask.rs:344-354, 475-491`, `crates/aetherd/src/daemon/approval.rs:820-831`, `crates/aetherd/src/daemon/trigger.rs:733`.
*   **Architectural Contradiction:**
    *   **Fallback quota & token-cap bypass:** In `complete_routed` (`L357-361`), `fallback_req` reuses `req.max_tokens` computed from the primary `Infer` cap. If an agent holds `Infer { max_tokens_per_turn: 1024, allowed_models: ["smart-1"] }` and `Infer { max_tokens_per_turn: 128, allowed_models: ["backup-1"], max_calls_per_minute: Some(1) }`, `authorize_fallback(&fb_model)` checks only model allowlist and `require_approval`, allowing fallback execution at `max_tokens = 1024` (8× over cap) while skipping `check_and_record_rate_limits` on the fallback cap.
    *   **HITL resume & multi-step gap:** `approval.rs:820` re-validates `"infer"` via `k.resolve_infer_cap_with_approval(req.agent_id, now_resume)` with no model argument; `ask.rs:344-354` omits `model` from `canonical_args`, `action_summary`, and `resolve_args`; `ask.rs:475-491` computes `infer_max` on every step across *all* `Infer` caps regardless of `allowed_models`; and `trigger.rs:733` checks `resolve_infer_cap_with_approval` without the agent's effective model. Revoking the `smart-1` cap during an HITL wait while an unrelated `cheap-1` cap remains active will erroneously resume `"smart-1"`.
*   **Resolution:**
    *   Have `authorize_fallback(&fb_model)` check `resolve_infer_cap_for_model`, verify HITL gate compatibility, enforce `check_and_record_rate_limits` on the fallback cap(s), and return `Result<u32, KernelError>` (`fb_max_tokens`) so `complete_routed` clamps `fallback_req.max_tokens = fallback_req.max_tokens.min(fb_max_tokens)`.
    *   Pass `"model": effective_model` in `ask.rs`'s `canonical_args`, `resolve_args`, and `format_redacted_summary("infer", ...)`; update `approval.rs:820`, `ask.rs:475-491`, and `trigger.rs:733` to resolve via `resolve_infer_cap_for_model`.

### 3. [Blocker] `ProviderRegistry` Implementing `InferenceProvider` Creates an Unauthorized Bypass & Flips `DaemonHealth.healthy = false` When Any Single Profile Degrades *(Zoom-Out + TRIZ)*
*   **Affected Scope:** `aether-os-v4.md:93-99, 362, 586`; cross-checked against `crates/aetherd/src/daemon/protocol.rs:536, 547-566`.
*   **Simplicity Rationale & False Compromise:**
    *   `L362` makes `ProviderRegistry` implement `InferenceProvider` solely for default-model health/name queries, returning `profiles.values().any(|p| p.provider.is_circuit_open())` for `is_circuit_open()`.
    *   **TRIZ Contradiction (Multi-Provider Redundancy vs. Daemon Availability):** `protocol.rs:547-560` computes `healthy = ... && !inference_circuit_open`. Under `any()`, adding a redundant fallback or optional secondary profile *degrades* reported daemon health: in CUJ 22 (`L93-99`), when `primary_http` trips its circuit breaker and `E1` successfully fails over to healthy `backup_det`, `DaemonHealth` flips `healthy: false` (and `aether doctor` fails) even though inference is actively succeeding.
    *   **YAGNI / Safety Hole:** `DaemonCtx` replaces `provider: Arc<dyn InferenceProvider>` with `provider_registry: Arc<ProviderRegistry>` (`L586`). Implementing `InferenceProvider` on `ProviderRegistry` is unused trait boilerplate that introduces an un-authorized `complete(req)` method lacking the `authorize_fallback` closure.
*   **Proposed Resolution (TRIZ: Segmentation + Beforehand Cushioning):**
    *   Do **not** implement `InferenceProvider` on `ProviderRegistry`; expose explicit methods (`default_provider_kind()`, `default_model()`, `health_circuits()`, `complete_routed(...)`).
    *   Compute `DaemonHealth.inference_circuit_open` as `true` (failing `healthy`) only when the default serving path has no healthy route (default profile open AND either no fallback or fallback also open — or all profiles open), while surfacing per-profile degradation in `HealthReport.provider_circuits` (matching `clock_rollback_detected` at `protocol.rs:565`, which warns without failing `healthy`).
*   **Secondary Liabilities:** Operators alerting solely on the top-level `healthy` boolean will not be paged when a single non-default or fallen-over profile opens its circuit unless they also alert on `provider_circuits` or `aether_provider_fallbacks_total`.

--------------------------------------------------------------------------------

## Majors

### 4. [Major] Sliding-Window Rate-Limit Semantics Underspecified for Multi-Step `Ask`, Dual/Multi-Cap Tools, `SemFsQuery`, and Blocking `SwarmRead`
*   **Affected Scope:** `aether-os-v4.md:59, 324, 407-416, 588-589`; cross-checked against `crates/aetherd/src/daemon/ask.rs:451`, `crates/aetherd/src/daemon/tools.rs:416-468, 885-895, 1105-1113`, `crates/aetherd/src/daemon/swarm.rs:182, 212-248`, `crates/aetherd/src/daemon/protocol.rs:307-331, 1414`.
*   **Simplicity & Correctness Rationale:**
    *   **Multi-step `Ask` ambiguity:** `L415` does not state whether `Infer.max_calls_per_minute` is charged once per `Ask` turn or once per `for step in 0..max_steps` LLM call (`ask.rs:451`). Charging once per turn allows `max_steps` (up to 8) inference calls per quota slot, undermining loop containment (`L59`). Specify **once per inference step** (inside the step loop before `complete_routed`).
    *   **Dual/multi-cap bypass:** `tools.rs:1105` calls `resolve_tool_cap` (returning only one `CapId`) after HITL approval, discarding `watched_cap_ids`. Checking only `primary.cap_id` skips rate-limit enforcement on the second cap of dual-cap tools (`semfs_index`, `semfs_query`, `http_fetch + auth_secret`) and lets a second un-throttled overlapping cap bypass a throttled cap. Pass all participating `watched_cap_ids` to `check_and_record_rate_limits`.
    *   **`SemFsQuery` direct syscall:** `SyscallRequest::SemFsQuery` carries no `cap_id` (`protocol.rs:1414`), and `execute_semfs_query` (`tools.rs:416-441`) scans all active `SemFsQuery`/`FsRead` caps without calling `resolve_tool_cap`. Explicitly specify rate-limiting all active `SemFsQuery` caps (plus active `FsRead` caps when `require_fs_read == true`).
    *   **Blocking `SwarmRead` double-charge:** `execute_swarm_read` (`swarm.rs:212, 248`) calls `check_cap` twice when `wait_ms > 0` (before sleep and on wake). Rate-limit admission must run **once** on initial admission (and skip when `agent_id.is_none()`).
    *   **Codebase Reuse:** Extend `audit_if_sandbox_denied` (`protocol.rs:307-331`, or add a sibling helper) to centrally increment `rate_limit_denials_total`, emit `RateLimitDenied`, and write the critical audit entry instead of duplicating it across 12+ call sites.

### 5. [Major] `AgentPrune` Causes `SwarmManager` / Parent-Children RAM Drift, Hits SQLite `IN` Variable Limits at Scale, and Holds `mutation_lock` Across SemFS Purge
*   **Affected Scope:** `aether-os-v4.md:60, 422-444, 555-563, 572`; cross-checked against `crates/aether-kernel/src/swarm.rs:329-348`, `crates/aether-kernel/src/sched.rs:186-189`, `crates/aether-kernel/src/cap.rs:581-585`, `crates/aetherd/src/semfs.rs:24`, `crates/aetherd/src/daemon/ask.rs:101-118`.
*   **Simplicity & Isolation Rationale:**
    *   **`SwarmManager` RAM/DB drift:** `KillAgent` marks swarm members `active = false` in `SwarmManager::active[S].members` without removing them (`swarm.rs:329-348`). `AgentPrune` deletes `swarm_members` in SQLite (`L437`), but `Kernel::prune_agents` (`L443`) omits `SwarmManager`, leaving ghost `SwarmMemberInfo` entries in RAM until restart. Add `SwarmManager::purge_members(&pruned_agents)`.
    *   **Orphaned `children` index vectors:** `Scheduler::remove_terminated_agents` and `CapabilityTable::remove_caps_for_agents` must also strip pruned IDs from surviving parents' `children` vectors (`sched.rs:187`, `cap.rs:583`) and clean `turn_gens`/`tokens`, preventing slow RAM leaks on long-lived parent Elephants.
    *   **SQLite parameter limit on large prune sets:** `AgentPrune` targets "unbounded terminated-agent growth" (`L60`, e.g., thousands of completed Goldfish delegations), yet `L434-442` writes `WHERE agent_id IN P`. `semfs.rs:24` already hits SQLite's bind-parameter cap (`SQL_IN_BATCH_SIZE = 900`). Populate a transaction-local `CREATE TEMP TABLE IF NOT EXISTS _prune_ids (agent_id TEXT PRIMARY KEY)` (cleared on entry) inside `BEGIN IMMEDIATE` so all 9 reverse-FK statements execute atomically for arbitrarily large `P`.
    *   **Lock scope:** Execute `semfs.delete_vcm_for_agent` *after* releasing `ctx.mutation_lock` (mirroring `ask.rs:101-118`) so FTS5 deletes for hundreds of pruned agents do not block concurrent state mutations.

### 6. [Major] `AgentTopUpBudget` Allows Unescrowed Budget Minting on Child / Goldfish Agents & Risks `i64` Overflow on `KillAgent` Refund
*   **Affected Scope:** `aether-os-v4.md:396-405`; cross-checked against `crates/aether-kernel/src/sched.rs:265-272, 470-520`, `crates/aetherd/src/state.rs:170, 777`.
*   **Architectural Contradiction:**
    *   Child agents (`parent_id.is_some()`) escrow budget from their parent at spawn (`sched.rs:265-272`) and refund unused `token_budget_total - token_budget_used` to the nearest surviving ancestor on `KillAgent` (`sched.rs:475-520`; `state.rs:777`: `token_budget_total = token_budget_total + ?1`).
    *   `AgentTopUpBudget` (`L399`) only rejects `Terminated`, allowing top-ups on ephemeral `Goldfish` agents (inconsistent with `AgentCheckpoint`, `AgentRewind`, `AgentFork`, `VcmCompact`, and `TriggerCreate`, which all reject `Goldfish`) and on child Elephants. Topping up a child mints unescrowed tokens that flow back into the parent on `KillAgent` — and can overflow signed `i64` in SQLite at `state.rs:777` if the child was topped up near `i64::MAX`.
*   **Resolution:** Reject `AgentRole::Goldfish` (`InvalidRequest`), and either restrict `AgentTopUpBudget` to root Elephants (`parent_id.is_none()`) or cap/saturate ancestor refunds in `kill_cascade` and `persist_kill_cascade` against `i64::MAX`. Confirm `persist_budget_top_up` uses a dedicated `UPDATE` (never `insert_agent_row`, whose `WHERE state NOT IN ('Terminated', 'Preempted')` guard at `state.rs:170` would silently skip `Preempted` rows).

### 7. [Major] Provider Config & Routing Contradictions: Dead `ProviderNotFound`, Duplicate Config Types (YAGNI), and Underspecified `"cassette"` / `api_key_env` / Legacy Precedence
*   **Affected Scope:** `aether-os-v4.md:19, 347-393, 462, 561, 577-580`; cross-checked against `crates/aetherd/src/lib.rs:28-40, 68-86`, `crates/aetherd/src/config.rs:51-68`, `crates/aetherd/src/main.rs:150-217`, `crates/aetherd/src/openai.rs:51`.
*   **Simplicity & Contradiction Rationale:**
    *   **Unreachable `ProviderNotFound` (`L462, L561`):** `L351` routes any model absent from `model_to_profile` to `default_provider`, and `L392` rejects unknown `default_provider`/`fallback_provider` at startup — making `KernelError::ProviderNotFound` dead code at runtime. Either remove the dead variant or explicitly specify when unknown models fail closed with `ProviderNotFound`.
    *   **Parallel config hierarchies (YAGNI):** Keeping both `ProviderConfig` (`lib.rs:28-40`) and new `ProviderRegistryConfig`/`ProviderProfileSpec` (`L578`) on `DaemonConfig` creates two parallel provider configuration paths. Replace/wrap `ProviderConfig` cleanly with `ProviderRegistryConfig::single(...)` so `start_daemon` has one construction path.
    *   **Missing config contracts:** `L19` lists `"cassette"` profiles, but `L365-392` never defines cassette profile fields (`cassette_dir`, `cassette_mode`, inner backend), never defines conflict precedence when both legacy `--provider`/`AETHER_LLM_BASE_URL` and `file_cfg.providers` are set, and never specifies whether a named `api_key_env` that is unset/empty at boot fails closed (silently treating it as `None` would disable `openai.rs:51`'s non-loopback `http://` guard).

### 8. [Major] `SecretString` Introduces the First `unsafe` Block in `aether-proto` Despite Un-Zeroized UDS / `serde_json::Value` Intermediates *(Zoom-Out Anti-Weeds & False Assurance)*
*   **Affected Scope:** `aether-os-v4.md:18, 129-161, 539`; cross-checked against `crates/aether-proto/src/syscall.rs:60-90`, `crates/aether-proto/src/codec.rs`, `crates/aetherd/src/net.rs:344-370`.
*   **Simplicity Rationale:**
    *   Both `aether-proto` and `aether-kernel` currently contain **zero `unsafe` code**.
    *   `L130-160` drops 30 lines of verbatim `unsafe` Rust implementation into the high-level architecture section (violating `zoom-out-standard.md` §3 Anti-Weeds) to volatile-zero `SecretString` on `Drop`.
    *   In practice, `RawRequestHeader` (`syscall.rs:64`) buffers every UDS frame in a plain `Vec<u8>` and parses `syscall` into an un-zeroized `serde_json::Value::String` before constructing `SecretString`, and `net.rs` copies the secret into a formatted `String` and `reqwest::header::HeaderValue` before transmission.
*   **Resolution:** Keep `SecretString` for its real compile-time win (opaque `Debug -> "[REDACTED]"`, no `Display`, preventing accidental log/audit/format leaks), replace the 30-line code listing with a 3-line interface contract, and either omit the `unsafe` `Drop` (preserving zero-`unsafe` in `aether-proto`) or document volatile zeroization honestly as best-effort hygiene that does not cover `RawRequestHeader`/`HeaderValue` intermediates.

--------------------------------------------------------------------------------

## Nits

### 9. [Nit] Junk-Drawer Module Placement (`secret_rpc.rs`)
*   **Affected Scope:** `aether-os-v4.md:587`; `crates/aetherd/src/daemon/mod.rs:33-42`.
*   **Simplicity Rationale:** `secret_rpc.rs` bundles 4 unrelated operational handlers (`handle_provider_list`, `handle_agent_top_up_budget`, `handle_audit_query`, `handle_agent_prune`) alongside secret CRUD. Keep `secret_rpc.rs` scoped to `Secret*` RPCs and place operational/lifecycle RPCs in `protocol.rs` (alongside `AuditTail`/`AuditExport`/`KillAgent`) or a dedicated `ops_rpc.rs`. Avoid copy-pasting the legacy `#[allow(unused_imports)]` preamble used in older daemon submodules.

### 10. [Nit] Codebase Reuse & Consistency in `audit.rs` and `net.rs`
*   **Affected Scope:** `aether-os-v4.md:308, 327, 418-420`; `crates/aetherd/src/audit.rs:451-566`, `crates/aetherd/src/net.rs:344-366, 584-592`.
*   **Simplicity Rationale:**
    *   Extract a shared `row_to_audit_entry_view` helper in `audit.rs` across `read_tail_sync`, `export_jsonl_sync`, and `query_events_sync`, reuse `MAX_AUDIT_EXPORT_BYTES` (`768 * 1024`) instead of defining a duplicate `MAX_AUDIT_QUERY_BYTES`, and specify `limit == Some(0)` validation plus oversized single-row handling (preventing a `truncated: true, last_seq: None` pagination stall).
    *   Reuse/align `aether_kernel::secret::DISALLOWED_SECRET_HEADERS` with the hop-by-hop header list already in `net.rs:351-365`.
    *   After `scrub_secret_text` runs on `out.body_utf8` (`L327`), update `out.bytes = out.body_utf8.len()` so `bytes` stays consistent with `body_utf8`.

### 11. [Nit] Scope Loopback Test Bypass for Secret-Authenticated `HttpFetch` to Loopback Literal IPs
*   **Affected Scope:** `aether-os-v4.md:47, 321, 614`; `crates/aetherd/src/net.rs:285-336`.
*   **Simplicity Rationale:** Narrowing the test-only `http://` exception from `allow_loopback == true` to `allow_loopback && literal_ip.is_some_and(|ip| ip.is_loopback())` keeps non-loopback `http://` targets fail-closed even inside loopback test daemons, allowing CUJ 21 to verify HTTPS-only rejection without spawning a second daemon.

### 12. [Nit] `Ping` `provider` Backward Compatibility & Offline Circuit-Breaker Test Ergonomics
*   **Affected Scope:** `aether-os-v4.md:94, 99, 586`; `crates/aetherd/src/daemon/protocol.rs:536`, `crates/aetherd/src/openai.rs:22, 513`.
*   **Simplicity Rationale:**
    *   Document that `DaemonStatus.provider` in `Ping` continues reporting the default profile's `kind` (`"deterministic"` / `"openai"` / `"cassette"`) so v1–v3 clients/tests checking `"deterministic"` do not regress.
    *   `OpenAiCompatProvider::new` hardcodes `DEFAULT_FAILURE_THRESHOLD = 5` and `DEFAULT_MAX_RETRIES = 3` (`250ms` base backoff); expose optional resilience parameters on `ProviderProfileSpec` (or test builder) so CUJ 22 can trip `primary_http`'s circuit breaker deterministically in milliseconds offline.

### 13. [Nit] Remove Architecture vs. Implementation Plan Duplication
*   **Affected Scope:** `aether-os-v4.md:126-475, 534-608`.
*   **Simplicity Rationale:** `Wave 1`–`Wave 3` (`L534-608`) repeat nearly every struct field, constant, and signature already defined in `Technical Architecture`. Keeping `Technical Architecture` as the single source of truth and trimming `Detailed Implementation Plan` to wave file-ownership + sequencing checklists reduces spec drift.
