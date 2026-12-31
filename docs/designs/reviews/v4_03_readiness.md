# AetherOS v4.0 — Goldfish Implementation Readiness & Codebase Details Audit

*   **Target Document:** [`docs/designs/aether-os-v4.md`](../aether-os-v4.md) (`DetailedRange`: lines 530–626; cross-checked against contracts in lines 1–529 and live Rust codebase in `crates/`)
*   **Auditor Role:** Fresh-context Implementation Readiness & Codebase Details Goldfish (`Mode: REVIEW`)
*   **Standard:** Implementation Readiness Standard (Zero-Decision Rule, Phasing & Checkpoints, Target Scope & File Boundary, Actionable Steps, Test Plan) + Codebase Details Compliance
*   **Baseline Verified:** Workspace `3.0.0`, predecessor commit `529053e`, `PROTOCOL_VERSION = 4`, `STATE_SCHEMA_VERSION = 3`, 35 `MetricsSnapshot` fields / 39 Prometheus series, `SemFsStore::delete_vcm_for_agent` already present.

## Summary

| Severity | Count | Status |
| :--- | :---: | :--- |
| 🔴 **Blocker** | **5** | Must resolve before implementation starts |
| 🟡 **Major** | **7** | Should resolve to eliminate implementer guesswork & drift |
| 🔵 **Nit** | **4** | Minor signature/validation clarifications |

---

## 🔴 Blockers

### B1. `AgentPrune` RAM cleanup omits `SwarmManager` (`crates/aether-kernel/src/swarm.rs`) and secondary map pruning in `Scheduler` / `CapabilityTable`
*   **Affected Scope:** `docs/designs/aether-os-v4.md` L438, L444, L535, L554–563; `crates/aether-kernel/src/{swarm.rs,sched.rs,cap.rs,lib.rs}`.
*   **Finding & Guidance:**
    *   In `state.db`, `AgentPrune` step 4 executes `DELETE FROM swarm_members WHERE agent_id IN P;` (L438), while RAM cleanup (L444, L554–563) only updates `Scheduler`, `CapabilityTable`, and `VcmManager`. `crates/aether-kernel/src/swarm.rs` is missing from Wave 1's file list (L535).
    *   In the live codebase, `SwarmManager::remove_agents_from_all_swarms` (`crates/aether-kernel/src/swarm.rs:363–381`) only sets `m.active = false` — it does **not** remove the agent's entry from `SwarmEntry.members: HashMap<AgentId, SwarmMemberInfo>`. If a `Terminated` agent joined an active swarm without posting (and is not `coordinator_id`), `AgentPrune` deletes its `swarm_members` and `agents` rows in `state.db` while leaving a ghost inactive member in `SwarmManager` RAM until daemon restart (RAM/DB divergence between `Kernel::swarm_members` and `SwarmInspect` from `state.db`).
    *   **Fix:** Add `crates/aether-kernel/src/swarm.rs` (`Modify`) to Wave 1 with `SwarmManager::prune_agents(&mut self, agent_ids: &[AgentId])` removing pruned IDs from every active `SwarmEntry.members` and recomputing `member_count`. Also explicitly require:
        *   `Scheduler::remove_terminated_agents` removes pruned IDs from `self.agents`, `self.turn_gens`, `self.children` keys, **and** strips pruned IDs from surviving parents' `self.children` vectors.
        *   `CapabilityTable::remove_caps_for_agents` removes every cap owned by pruned agents from `self.caps`, `self.tokens`, `self.rate_windows`, `self.children` keys, **and** strips removed `CapId`s from surviving parents' `self.children` vectors.

### B2. Dual-cap `http_fetch` (`Net` + `SecretUse`) breaks `run_ask_tool` execution path and omits `auth_secret` from `ask_tool_definitions()`
*   **Affected Scope:** `docs/designs/aether-os-v4.md` L318–329, L554, L563, L589; `crates/aether-kernel/src/cap.rs` L982–1034; `crates/aetherd/src/daemon/tools.rs` L161–177, L815–845, L1138–1160, L1326–1379; `crates/aetherd/src/net.rs` L463.
*   **Finding & Guidance:**
    *   In `crates/aetherd/src/daemon/tools.rs:1138–1157`, after HITL approval returns `Approved`, `run_ask_tool` calls `k.resolve_tool_cap(...)` which returns a **single** `(CapabilityRecord, CancellationToken)` (`cap`), then passes `&cap.scope` into `execute_http_fetch_audited` -> `execute_http_fetch` (`net.rs:463`), which matches `CapabilityScope::Net { .. }` and returns `CapabilityDenied("capability is not Net")` for any other variant.
    *   If `resolve_tool_cap_with_approval` picks a gated `SecretUse` cap as `ResolvedToolCap.cap_id` (mirroring `semfs_index` in `cap.rs:1084`), `run_ask_tool` will pass `CapabilityScope::SecretUse` into `execute_http_fetch` and fail on every gated secret request. Conversely, if `cap_id` is always `Net`, `run_ask_tool` loses the resolved `SecretUse` cap's `CapId`, `header_name`, `scheme_prefix`, and `CancellationToken` (needed for `check_and_record_rate_limits` and `combine_cancel`).
    *   Neither `ResolvedToolCap.cap_id` selection for dual `Net` + `SecretUse` nor the exact signature/return struct of `Kernel::resolve_secret_use_caps` (L563) is specified.
    *   Additionally, `ask_tool_definitions()` (`tools.rs:161–177`) does not declare `"auth_secret": { "type": "string" }` in `"http_fetch"`'s `parameters_schema`.
    *   **Fix:**
        1.  Specify that for `"http_fetch"` with `_auth_secret`, `ResolvedToolCap.cap_id` is always the primary `Net` cap (or define `ResolvedSecretUse { cap_ids: Vec<CapId>, header_name: String, scheme_prefix: Option<String>, tokens: Vec<CancellationToken> }` returned by `Kernel::resolve_secret_use_caps(agent_id, secret_name, host, now_ms)`), and that `run_ask_tool` resolves both `Net` and `SecretUse`, passes all participating `CapId`s to `check_and_record_rate_limits`, and includes all `SecretUse` tokens in `extra_cancel`.
        2.  Add `"auth_secret": { "type": "string" }` to `"http_fetch"` in `ask_tool_definitions()` (`tools.rs:161–177`), and validate `args.get("auth_secret")` in `run_ask_tool` (rejecting non-string or invalid `validate_secret_name` with `InvalidRequest`).

### B3. `Infer.allowed_models` / `model` has unaddressed enforcement and security gaps in `ask.rs`, `approval.rs`, `trigger.rs`, `vcm_rpc.rs`, and fallback `max_tokens`
*   **Affected Scope:** `docs/designs/aether-os-v4.md` L336–361, L589; `crates/aetherd/src/daemon/{ask.rs,approval.rs,trigger.rs,vcm_rpc.rs}`.
*   **Finding & Guidance:**
    *   **Per-step `infer_max` bypass (`crates/aetherd/src/daemon/ask.rs:530–544`):** Inside the `for step in 0..max_steps` loop, `ask.rs` computes `infer_max` by taking `.max()` across **all** active `CapabilityScope::Infer` caps without filtering by `allowed_models`. An agent with `Infer { max_tokens_per_turn: 4096, allowed_models: ["cheap"] }` and `Infer { max_tokens_per_turn: 128, allowed_models: ["expensive"] }` would get `max_tokens = 4096` for `"expensive"` unless this loop is updated to call `resolve_infer_cap_for_model(agent_id, &effective_model, now)`.
    *   **Post-approval re-verification (`crates/aetherd/src/daemon/approval.rs:815–827`):** `request_and_wait_approval` hardcodes `if req.tool_name == "infer" { k.resolve_infer_cap_with_approval(req.agent_id, now_resume) }` without passing the requested `model`, and `ask.rs:344` / `approval.rs:285` omit `"model"` from `"infer"` `canonical_args` (hashed into `args_sha256`) and `format_redacted_summary`.
    *   **Fallback `max_tokens` & rate-limit enforcement (`docs/designs/aether-os-v4.md` L356–359):** `authorize_fallback(&fb_model)` checks `resolve_infer_cap_for_model` and `require_approval`, but does **not** clamp `fallback_req.max_tokens` to the fallback `Infer` cap's `max_tokens_per_turn` (allowing a fallback cap with a smaller `max_tokens_per_turn` to be exceeded), nor does it state whether fallback charges `check_and_record_rate_limits` on the fallback cap or how `VcmCompact` (which intentionally bypasses `Infer.require_approval` per `vcm_rpc.rs:510`) wires `authorize_fallback` and `complete_routed`.
    *   **Trigger creation check (`crates/aetherd/src/daemon/trigger.rs:761`):** `handle_trigger_create` currently calls `k.resolve_infer_cap_with_approval(agent_id, now_ms)`; it must check `resolve_infer_cap_for_model(agent_id, &effective_model, now_ms)` using `agent.model.as_deref().unwrap_or(ctx.provider_registry.default_model())`.
    *   **Fix:** Document exact updates for `ask.rs:530–544`, `approval.rs:815–827` (pass `"model"` in `resolve_args` and `canonical_args`, format `model=<m>` in `format_redacted_summary("infer", ...)`), `trigger.rs:761`, `vcm_rpc.rs:530,692,715`, and `authorize_fallback` returning `Result<u32, KernelError>` (the fallback cap's `max_tokens_per_turn`) so `complete_routed` clamps `fallback_req.max_tokens = fallback_req.max_tokens.min(fb_max_tokens)`.

### B4. Missing exact Rust contracts for `ProviderProfileConfig` / `ProviderRegistryConfig` / `DaemonConfig` and unspecified `ProviderRegistry::name()` breaking `e2e_cli.rs`
*   **Affected Scope:** `docs/designs/aether-os-v4.md` L19, L347–388, L577–580, L586; `crates/aetherd/src/{lib.rs,config.rs,main.rs,openai.rs,daemon/mod.rs,daemon/protocol.rs}`; `crates/aether-cli/tests/e2e_cli.rs` L78, L86.
*   **Finding & Guidance:**
    *   Lines 578–579 reference `ProviderProfileConfig`, `ProviderRegistryConfig`, `ProviderProfileSpec`, and `RoutedMeta`, but none of their Rust struct/enum definitions or field types appear anywhere in the spec:
        *   **Backward compatibility of `DaemonConfig`:** Existing tests across `e2e_os.rs` and `e2e_cli.rs` construct `DaemonConfig { provider: ProviderConfig::Deterministic, ..DaemonConfig::default() }`. The plan does not state whether `DaemonConfig.provider: ProviderConfig` is kept (converted to a single-profile `ProviderRegistry` when `provider_registry: None`) or removed/replaced.
        *   **`"cassette"` profile schema:** L19 states `ProviderRegistry` supports `"deterministic"`, `"openai"`, and `"cassette"`, but the `FileConfig` JSON schema (L364–386) omits `"cassette"` fields (`cassette_dir`, `cassette_mode`, inner `base_url`/`api_key_env`).
        *   **Validation & precedence:** Missing rules for profile name regex/length, `models` empty vs. `default_model` auto-registration in `model_to_profile`, required/forbidden fields per `kind`, and `CLI > env > config` precedence in `aetherd/src/main.rs` when `FileConfig.providers` coexists with `--provider` or `AETHER_LLM_BASE_URL`.
        *   **Circuit-breaker testability:** `OpenAiCompatProvider::new()` hardcodes `DEFAULT_FAILURE_THRESHOLD = 5`, `DEFAULT_MAX_RETRIES = 3`, `DEFAULT_BASE_BACKOFF = 250ms`, `DEFAULT_CIRCUIT_COOLDOWN = 30s` (`openai.rs:384–396`). CUJ 22 / Wave 4 requires tripping a profile's circuit breaker against a loopback `503` server without multi-second backoff waits; the plan must specify whether `ProviderProfileSpec` carries optional resilience overrides (`max_retries`, `base_backoff_ms`, `failure_threshold`, `circuit_cooldown_ms`) wired to `OpenAiCompatProvider::with_resilience_config`.
        *   **`DaemonStatus.provider` compatibility break:** `crates/aether-cli/tests/e2e_cli.rs:78,86` asserts `PROVIDER: deterministic` and `st.provider == "deterministic"` on `Ping`. The plan does not specify what `ProviderRegistry::name(&self) -> &'static str` returns — it must delegate to the default profile's `provider.name()` (not a new literal like `"registry"`).

### B5. `tightest_rate_limit` `Option::min` trap, `DelegateSwarm` `BoardAccess` attenuation gap, and ambiguous rate-limit enforcement points
*   **Affected Scope:** `docs/designs/aether-os-v4.md` L50, L412–419, L452, L483, L552–554, L588–589; `crates/aether-kernel/src/{cap.rs,lib.rs}`; `crates/aetherd/src/daemon/{delegate.rs,ask.rs,tools.rs,protocol.rs}`.
*   **Finding & Guidance:**
    *   **Rust `Option::min` footgun:** In Rust, `Option::<u32>::None < Some(x)`, so calling `.min()` on `Option<u32>` returns `None` (unlimited) instead of `Some(x)`! L50 and L452 say *"tighten `max_calls_per_minute` (`min`)"* without specifying `None = +∞`. Explicitly define:
        ```rust
        pub fn tightest_rate_limit(a: Option<u32>, b: Option<u32>) -> Option<u32> {
            match (a, b) {
                (Some(x), Some(y)) => Some(x.min(y)),
                (Some(x), None) | (None, Some(x)) => Some(x),
                (None, None) => None,
            }
        }
        ```
    *   **`DelegateSwarm` attenuation bypass (`crates/aetherd/src/daemon/delegate.rs:730–742`):** Worker `BoardAccess` capabilities are constructed directly outside `attenuate_goldfish_readonly`; Wave 2 must explicitly copy `max_calls_per_minute: parent_board_cap.max_calls_per_minute` (and tighten across `matching_board_caps` via `tightest_rate_limit`, mirroring `require_approval` OR-aggregation at `delegate.rs:682`).
    *   **Unspecified rate-limit call sites & error handling (L417):**
        1.  In multi-step `Ask`, state whether `Infer` rate limit is charged **once per `Ask` turn** or **once per inference step** (and confirm `Infer` `RateLimited` returns `Err(ProtocolError { code: RateLimited, .. })` cleanly without leaving the agent stuck in `Inferring`).
        2.  In direct `SyscallRequest::SemFsQuery` (`protocol.rs:1330` -> `tools.rs:514`, which has no `cap_id`), specify which `CapId`s are passed to `check_and_record_rate_limits` (e.g., all active `SemFsQuery` caps, or primary `SemFsQuery` + `FsRead` via `resolve_tool_cap_with_approval`), and confirm operator `SwarmRead { agent_id: None, .. }` skips rate limiting.
        3.  Include LLM tool `semfs_index` (dual `FsRead` + `SemFsWrite`) in L417's enforcement list.
        4.  Specify that when an LLM tool call inside `run_ask_tool` (`tools.rs`) hits `RateLimited`, it increments `rate_limit_denials_total`, audits `RateLimitDenied`, and returns `format_tool_error(&pe)` (consistent with `CapabilityDenied`) rather than aborting the turn.
    *   **Missing `revoke_cascade` cleanup & underflow guard:** Risk table L483 requires clearing `rate_windows` on `CapRevoke`, but Wave 1 (L554) omits updating `CapabilityTable::revoke_cascade` (`cap.rs:693`) to call `self.rate_windows.remove(&current_id)`. Also specify `now_ms.saturating_sub(RATE_LIMIT_WINDOW_MS)` for window eviction so small synthetic unit-test timestamps (`now_ms = 1_000`) do not underflow.

---

## 🟡 Majors

### M1. Wave file lists omit explicit `Create` / `Modify` / `Delete` markers, use brace globs, and omit `Cargo.lock` and 4 crate-level `README.md` files
*   **Affected Scope:** `docs/designs/aether-os-v4.md` L535, L566, L592, L610, L625; `Cargo.lock`; `crates/{aether-proto,aether-kernel,aetherd,aether-cli}/README.md`.
*   **Finding & Guidance:**
    *   Per the Target Scope & File Boundary requirement and Codebase Details rule, every file in each wave's write allowlist should be listed as an explicit repository-relative path tagged `Create`, `Modify`, or `Delete` (rather than brace-globs like `src/{types,syscall}.rs` with inline `*(new)*` notes).
    *   **Missing allowlist touchpoints:**
        *   `Cargo.lock` (`Modify`) is missing from Wave 1 (L535) even though L625 verifies `git diff Cargo.lock` contains the 5 workspace version bumps (`3.0.0 -> 4.0.0`).
        *   `crates/aether-proto/README.md`, `crates/aether-kernel/README.md`, `crates/aetherd/README.md`, and `crates/aether-cli/README.md` all currently hardcode `v3.0.0`, `PROTOCOL_VERSION = 4`, `STATE_SCHEMA_VERSION = 3`, and `39` Prometheus series (maintained in lockstep with root `README.md` in commit `529053e`). Either add these 4 files (`Modify`) to Wave 3 or explicitly mark them out of scope.

### M2. Cross-wave breaking struct/enum changes lack per-wave verification checkpoints and omit existing test assertions & shared E2E helpers
*   **Affected Scope:** `docs/designs/aether-os-v4.md` L532–620; `crates/aether-proto/src/types.rs:800`; `crates/aetherd/src/migrations.rs:647`; `crates/aether-cli/src/format.rs:1703`; `crates/aetherd/tests/e2e_os.rs`; `crates/aether-cli/tests/e2e_cli.rs:1300`.
*   **Finding & Guidance:**
    *   Wave 1 adds required fields to existing public structs/enums (`CapabilityScope::Infer.allowed_models`, `AgentInfo.model`, `CapabilityRecord.max_calls_per_minute`, `SwarmTaskSpec.model`, `HealthReport.provider_circuits`, 7 `MetricsSnapshot` fields, and `SyscallRequest` fields). This immediately breaks compilation of `aetherd`, `aether-cli`, and `tests/e2e_*.rs` until Waves 2–4 complete.
    *   In particular, `crates/aetherd/tests/e2e_os.rs` (~25 `CapabilityScope::Infer` and dozens of `SyscallRequest` literals) and `crates/aether-cli/tests/e2e_cli.rs:1300` (`assert_eq!(series_count, 39, ...)`) are owned by Wave 4, so Waves 2 and 3 cannot run `--all-targets` until Wave 4 lands.
    *   **Fix:** Add explicit per-wave checkpoint commands (Wave 1: `cargo test -p aether-proto -p aether-kernel`; Wave 2: `cargo test -p aetherd --lib --bins`; Wave 3: `cargo test -p aether-cli --bins`; Wave 4: `cargo test --workspace --all-targets`), list the existing hardcoded assertions that must be updated (`types.rs:800` `PROTOCOL_VERSION == 4`, `migrations.rs:647` `user_version == 3`, `format.rs:1703` `39 * 2`, `e2e_cli.rs:1300` `series_count == 39`), and document the existing shared E2E helpers reused in Wave 4 (`e2e_os.rs`: `short_tempdir`, `boot_daemon`, `send_syscall`, `call_ok`, `call_err`; `e2e_cli.rs`: `run_aether`).

### M3. Missing `protocol.rs::canonicalize_scope` touchpoint and underspecified `SecretUse` / `HttpFetch` validation, header preservation, and denial metrics
*   **Affected Scope:** `docs/designs/aether-os-v4.md` L79–87, L307–329, L553, L582, L588; `crates/aetherd/src/daemon/protocol.rs:428–430`; `crates/aetherd/src/net.rs:423,587–603`; `crates/aetherd/src/daemon/tools.rs:629`.
*   **Finding & Guidance:**
    *   `crates/aetherd/src/daemon/protocol.rs:428–430` (`canonicalize_scope`) matches exhaustively on `CapabilityScope` and must include `CapabilityScope::SecretUse { .. }` (and decide whether `Infer.allowed_models` is deduplicated there).
    *   In `validate_scope_structure` (`cap.rs`), explicitly state: `SecretUse.allowed_hosts` must be non-empty with every entry passing `validate_net_host`; `secret_name`, `header_name`, and `scheme_prefix` pass `secret::validate_*`; `Infer.allowed_models.len() <= MAX_ALLOWED_MODELS` with every entry passing `validate_model_name`; and `CapGrant`/`SpawnAgent` does **not** require the secret to already exist in `state.db`.
    *   For direct `SyscallRequest::HttpFetch { cap_id, auth_secret: Some(name), .. }`, specify deterministic selection when multiple active `SecretUse` caps match `(name, host)` with identical `(header_name, scheme_prefix)` (which `CapId`s are rate-limited and added to `extra_cancel`).
    *   In `crates/aetherd/src/net.rs`, explicitly warn **not** to `.trim()` `raw_value` when building the injected `HeaderValue` (unlike `build_header_map` at `net.rs:423`, which calls `v.trim()` and would break CUJ 21's leading/trailing spaces `"  sk_live_0123456789abcdef  "`), and specify whether `NetFetchOutput.bytes` reflects post-scrub or raw response byte length.
    *   Clarify metric counters on secret-authenticated `HttpFetch` failures (e.g., `3xx` redirect, `http://` rejection, missing secret/cap): `execute_http_fetch_audited` (`tools.rs:629`) currently increments `net_denials_total` on any `SandboxDenied`/`CapabilityDenied`/`CapabilityRevoked` — state explicitly whether both `secret_denials_total` and `net_denials_total` increment or only `secret_denials_total`.

### M4. `AgentTopUpBudget` SQLite terminal-state guard pitfall and trigger state semantics
*   **Affected Scope:** `docs/designs/aether-os-v4.md` L396–405, L572; `crates/aetherd/src/state.rs:205,513,581`.
*   **Finding & Guidance:**
    *   All existing agent update statements in `state.rs` (including `insert_agent_row`, `update_agent_state`, `update_agent_budget_and_state`, `persist_preempt_agent`) guard `WHERE state NOT IN ('Terminated', 'Preempted')`. `StateStore::persist_budget_top_up` must explicitly use `WHERE agent_id = ? AND state != 'Terminated'`, check `i64` overflow before SQL execution, verify `changed == 1`, and only set `state = 'Ready'` when `resumed == true && state = 'Preempted'` (preserving `Preempted` when `resume_if_preempted == false`).
    *   Because `persist_preempt_agent` (`state.rs:581`) atomically disables all triggers of a preempted agent (`state = 'Disabled'`), explicitly state that `AgentTopUpBudget` does **not** re-enable previously disabled triggers (operator must recreate or manage triggers explicitly).
    *   Clarify that `Kernel::top_up_budget` (which owns `self.ipc`) emits `AgentBudgetToppedUp`, not `Scheduler::top_up_budget`.

### M5. `AuditQuery` validation layer (`AuditError` -> `Internal` trap) and query edge cases
*   **Affected Scope:** `docs/designs/aether-os-v4.md` L421–423, L573–574, L587; `crates/aetherd/src/audit.rs:23–36,420–433,545–560`.
*   **Finding & Guidance:**
    *   `AuditError` (`audit.rs:23–36`) has no `InvalidInput` variant, and `protocol.rs` maps all `AuditError` values to `ErrorCode::Internal`. Specify explicitly that `handle_audit_query` (`secret_rpc.rs`) performs all input validation before calling `ctx.audit.query_events(...)` so invalid arguments return `ErrorCode::InvalidRequest`.
    *   Pre-decide and document these edge cases:
        1.  `limit: Some(0)` — reject with `InvalidRequest` or return empty `entries: vec![]` (like `AuditExport` at `audit.rs:424`)?
        2.  `event_type: Some("")` (empty/whitespace) and `after_seq < 0` / `since_ms < 0` / `until_ms < 0` — accept or reject with `InvalidRequest`?
        3.  Single entry larger than `MAX_AUDIT_QUERY_BYTES` — mirror `export_jsonl_sync` (`audit.rs:549`) returning `truncated: true` or always admit at least 1 entry (if `< MAX_FRAME_BYTES`) so pagination via `last_seq` cannot stall?

### M6. `AgentPrune` `dry_run` read-only transaction mode, `IN (...)` batching, and deterministic output ordering
*   **Affected Scope:** `docs/designs/aether-os-v4.md` L425–445, L572, L587; `crates/aetherd/src/state.rs:397`; `crates/aetherd/src/semfs.rs:24`.
*   **Finding & Guidance:**
    *   `StateStore::with_tx` (`state.rs:397`) executes `BEGIN IMMEDIATE` and writes `daemon_meta['last_seen_ms']`. `prune_terminated_agents(..., dry_run = true, ...)` must **not** use `with_tx`; it must run in a read-only `BEGIN DEFERRED` transaction so `dry_run` performs zero writes to `state.db`.
    *   Because `Terminated` agents are unbounded over time, the 9-step deletion should use a temporary table or chunked `IN (...)` batches (matching `SQL_IN_BATCH_SIZE = 900` in `semfs.rs:24`) so pruning >900 agents never hits SQLite parameter limits.
    *   Specify deterministic sort order for `AgentPruneResult.pruned_agents` and `skipped_agents` (e.g., `AgentId` ascending) and confirm `metrics.checkpoints_total` is **not** decremented on prune (consistent with its monotonic `counter` type in `format.rs:117`).

### M7. `aether-cli` flag grammar (`--stdin` newline handling, `ScopeFlags`/`SingleScopeArgs` clap rules), child model persistence on delegation, and formatter specs
*   **Affected Scope:** `docs/designs/aether-os-v4.md` L342–345, L592–606; `crates/aether-cli/src/{main.rs,format.rs}`; `crates/aetherd/src/daemon/delegate.rs`.
*   **Finding & Guidance:**
    *   **`aether secret set <NAME> --stdin` newline handling:** `validate_secret_value` (L309) forbids `\r` and `\n`, whereas `FsCommand::Write --stdin` (`main.rs:1291`) reads stdin verbatim. Explicitly decide whether `--stdin` strips a single trailing `\r\n`/`\n` (allowing `echo` while preserving CUJ 21's leading/trailing spaces `"  sk_live_...  "`) or reads verbatim (requiring `printf`), and confirm unset `--value-env` fails locally with `InvalidRequest` (exit code `1`).
    *   **`ScopeFlags` (`main.rs:285`) & `SingleScopeArgs` (`main.rs:403`) clap rules:** Specify `--infer-model` (`Vec<String>`, `requires = "infer_max_tokens"`), `--secret-host` (`Vec<String>`, repeatable), `--secret-name` (only flag in `group = "scope"` on `SingleScopeArgs`; `requires_all = ["secret_host", "secret_header"]`), and `--secret-host`/`--secret-header`/`--secret-scheme` (`requires = "secret_name"`). Note that multiple `SecretUse` scopes on `agent spawn`/`agent fork` require `--scope-json`.
    *   **`delegate.rs` child model persistence:** Clarify that `DelegateGoldfish` and `DelegateSwarm` persist the resolved model (`req.model.or(parent.model)` / `task.model.or(parent.model)`) into the spawned Goldfish's `SpawnAgentParams.model` (`AgentInfo.model`) in addition to passing it to `handle_ask_inner`, and clarify whether LLM `delegate_goldfish`/`delegate_swarm` tool schemas in `tools.rs` expose optional `"model"` (or remain parent-inherited).
    *   **`format.rs` human-readable output:** Specify exact headers/fields for all 7 new `ResponsePayload` variants, `HealthReport.provider_circuits` formatting, and whether `format_agent_table` (`format.rs:880`) adds a `MODEL` column while preserving the 7 columns asserted by `e2e_cli.rs:163`.

---

## 🔵 Nits

### N1. Enforce `validate_model_name` on all `Option<String>` `model` entry points
*   **Affected Scope:** `docs/designs/aether-os-v4.md` L336–345, L562, L588–589.
*   **Guidance:** Explicitly note that every `Some(m)` model override (`SpawnAgent`, `AgentFork`, `Ask`, `VcmCompact`, `DelegateGoldfish`, `SwarmTaskSpec`) is validated via `validate_model_name` (rejecting `Some("")` or disallowed characters with `ErrorCode::InvalidRequest` before consulting `ProviderRegistry`).

### N2. `insert_agent_row` `ON CONFLICT` clause & `load_all` column mapping
*   **Affected Scope:** `docs/designs/aether-os-v4.md` L570; `crates/aetherd/src/state.rs:176–210,851–950`.
*   **Guidance:** Ensure `insert_agent_row` includes `model = excluded.model` in its `ON CONFLICT(agent_id) DO UPDATE SET` clause (and `insert_cap_row` includes `max_calls_per_minute = excluded.max_calls_per_minute`), and validate `max_calls_per_minute` `Option<i64> -> Option<u32>` bounds on `load_all`.

### N3. Canonical `ProviderProfileInfo.kind` / `ProviderHealth.kind` strings and `StateStore::delete_secret` return type
*   **Affected Scope:** `docs/designs/aether-os-v4.md` L217, L226, L317, L571; `crates/aetherd/src/state.rs:1699`.
*   **Guidance:** State canonical lowercase `.kind` values (`"deterministic"`, `"openai"`, `"cassette"`) matching `InferenceProvider::name()`, and pick a single signature for `StateStore::delete_secret` — either `Result<(), KernelError>` returning `KernelError::SecretNotFound` directly or `Result<bool, KernelError>` matching `delete_checkpoint` (`state.rs:1699`).

### N4. `SecretString` serialization discipline
*   **Affected Scope:** `docs/designs/aether-os-v4.md` L131–160, L315.
*   **Guidance:** `SecretString` derives `Serialize` so `aether-cli` can send `SyscallRequest::SecretSet` over UDS. Add an explicit caution in Wave 2 that `SecretString` must never be passed into `serde_json::json!` for `AuditEntry.payload` or `KernelEvent.detail` (only `SecretMetadata` fields may be serialized into audit/events).
