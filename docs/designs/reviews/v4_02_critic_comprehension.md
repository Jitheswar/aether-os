## What this proposes

AetherOS v4.0 extends the five-crate Rust runtime with four pillars while bumping crate versions from `3.0.0` to `4.0.0`, advancing the UDS wire protocol to `PROTOCOL_VERSION = 5` (accepting `1..=5`), and migrating `state.db` to `user_version = 4` with zero new external Cargo dependencies. First, it introduces daemon-brokered write-only secrets (`secrets` table, `SecretString`, `SecretSet`/`SecretList`/`SecretDelete`, and `CapabilityScope::SecretUse`) injected into HTTPS `HttpFetch`/`http_fetch` headers with `3xx` redirect blocking and exact/trimmed response scrubbing. Second, it adds multi-provider inference routing via `ProviderRegistry` (`deterministic`, `openai`, `cassette` profiles with per-profile `CircuitBreaker` and capability-checked single-hop fallback), `CapabilityScope::Infer.allowed_models`, per-agent/per-request `model` selection, `ProviderList`, and `HealthReport.provider_circuits`. Third, it adds monotonic `AgentTopUpBudget` (with optional `Preempted -> Ready` revival), pure in-memory 60-second sliding-window per-capability rate quotas (`max_calls_per_minute`, `ErrorCode::RateLimited`), read-only filtered `AuditQuery`, fixed-point FK-safe `AgentPrune`, 7 new Prometheus metrics (46 series total), and matching CLI commands.

## How the existing system works, per this document

Per this document, AetherOS v3.0 is an acyclic five-crate Rust workspace (`aether-proto`, `aether-sandbox`, `aether-kernel`, `aetherd`, `aether-cli`) backed by three SQLite databases (`state.db` at `user_version = 3`, `audit.db`, and `semfs.db`, tracked in `BACKUP_DB_FILES`) and a UDS control plane (`RawRequestHeader`, 53 `SyscallRequest` / 49 `ResponsePayload` variants, 12 `ErrorCode`s, 9 `CapabilityScope`s, 39 Prometheus series). `aether-kernel` is pure in-memory state (scheduler, capability table with monotonic attenuation, VCM, and Goldfish read-only isolation) guarded in `aetherd` by a strict lock hierarchy (`ctx.mutation_lock` -> short `std::sync::Mutex<Kernel>` -> `spawn_blocking` SQLite / `AuditActor` -> short `Kernel` commit) with persist-before-commit discipline and `0o600` `O_NOFOLLOW` file handling. Agents run turns under a single bound `InferenceProvider` with optional HITL approval (`pending_approvals`) and `TurnGate` scheduling, execute outbound HTTP via `execute_http_fetch` under `CapabilityScope::Net`, and enter an irreversible `Preempted` state when `token_budget_used == token_budget_total`. Terminated agents remain in `state.db` and `Kernel` RAM, while `audit.db` stores an immutable hash-chained log verified by `AuditVerify`.

---

# AetherOS v4.0 Design Critic, Comprehension, Structural & Style Review

*   **Target:** `docs/designs/aether-os-v4.md` (lines 1–529)
*   **Rubrics:** `egm-design`, `egm-comprehension`, `egm-structural`, `egm-style`, `feature-spec-standard.md`
*   **Summary Counts:** **4 Blockers**, **11 Majors**, **6 Nits**

---

## Blockers

### B1. `[Design/Security]` `AgentPrune` deletes `swarm_members` from `state.db` without removing them from `Kernel::SwarmManager` in RAM
*   **Affected Scope:** `docs/designs/aether-os-v4.md` lines 422–443 (Section 5D); verified against `crates/aether-kernel/src/swarm.rs:27`.
*   **Finding & Recommendation:** Step 4 of the reverse-FK deletion order runs `DELETE FROM swarm_members WHERE agent_id IN P;` in `state.db`, yet the RAM commit step (line 443) only updates `Scheduler`, `CapabilityTable` (including `rate_windows`), and `VcmManager`. `Kernel` also owns `SwarmManager`, whose `SwarmEntry` holds `members: HashMap<AgentId, SwarmMemberInfo>` in RAM. Pruning any terminated agent that joined a swarm (without posting) will leave ghost memberships in RAM, desynchronizing `SwarmInspect`, `SwarmList.member_count`, and `max_members` admission checks from `state.db` until daemon restart.
    *   **Fix:** Add `SwarmManager::remove_agents(&mut self, agent_ids: &[AgentId])` (removing entries from `SwarmEntry.members` and recomputing active `member_count`), and invoke it inside `Kernel::prune_agents`.

### B2. `[Design/Security]` `ProviderRegistry` fallback can escalate `max_tokens_per_turn`, bypass `max_calls_per_minute`, and blur HITL approval scope
*   **Affected Scope:** `docs/designs/aether-os-v4.md` lines 354–364 (Section 4); verified against `crates/aetherd/src/daemon/ask.rs:390–400, 536–556` and `crates/aetherd/src/daemon/approval.rs:294–302`.
*   **Finding & Recommendation:** `complete_routed` delegates fallback authorization to `authorize_fallback(&fb_model)` with three concrete security gaps:
    1.  **`max_tokens` privilege escalation:** `req.max_tokens` is computed from the primary `Infer` cap (`C_primary`). If `C_primary` permits `256` tokens on `"smart-1"` while fallback cap `C_backup` permits only `64` tokens on `"backup-1"`, `fallback_req` inherits `max_tokens = 256` and violates `C_backup`'s ceiling.
    2.  **Rate-limit bypass on fallback cap:** `authorize_fallback` checks `resolve_infer_cap_for_model` and `require_approval`, but never invokes `check_and_record_rate_limits` on the fallback `Infer` cap(s), allowing outage fallback to exceed `C_backup.max_calls_per_minute`.
    3.  **Ambiguous HITL approval reuse:** Currently, `"infer"` HITL approval hashes `{ turn, max_tokens }` and displays `infer turn=T max_tokens=M` without `model`. Line 359 (*"if the primary turn was not HITL-approved for a gated fallback cap"*) does not define what constitutes approval for a fallback cap; an operator approving `"smart-1"` on a local provider has not approved falling back to a distinct gated `"backup-1"` cap on a third-party provider.
    *   **Fix:** Return the resolved fallback `Infer` cap from `authorize_fallback`, clamp `fallback_req.max_tokens` to `min(fallback_cap.max_tokens_per_turn, remaining_budget)`, enforce `check_and_record_rate_limits` on the fallback cap(s) before dispatch, include `model` in `"infer"` `canonical_args`/`format_redacted_summary`, and fail closed (`CapabilityDenied`) whenever the fallback cap has `require_approval == true` unless that exact `(cap_id, fb_model)` was already approved for the turn.

### B3. `[Design/Security]` `AgentTopUpBudget` races with in-flight `Ask` preemption and can silently destroy newly added tokens
*   **Affected Scope:** `docs/designs/aether-os-v4.md` lines 396–405 (Section 5A); verified against `crates/aetherd/src/daemon/ask.rs:146–198, 529–576` and `crates/aetherd/src/state.rs:638–650`.
*   **Finding & Recommendation:** `AgentTopUpBudget` permits topping up any non-`Terminated` agent, including agents currently `Inferring` or `WaitingTool`. In `ask.rs`, preflight budget exhaustion (`est_prompt > remaining`) is computed under the short `Kernel` lock without holding `ctx.mutation_lock`, after which `handle_preempt` acquires `ctx.mutation_lock` and executes `persist_preempt_agent` (`UPDATE agents SET token_budget_used = token_budget_total, state = 'Preempted'`). If `AgentTopUpBudget` acquires `ctx.mutation_lock` in that window and adds `+1000` tokens, `handle_preempt` immediately sets `token_budget_used = new_total` and transitions the agent to `Preempted`, silently wiping out the operator's top-up.
    *   **Fix:** Reject `AgentTopUpBudget` with `ErrorCode::AgentNotReady` when `agent.state` is `Inferring | WaitingTool` (allowing only quiescent states `Ready | Paused | Interrupted | Preempted`), matching `AgentCheckpoint`/`AgentRewind`/`AgentFork` safety. (Alternatively, also re-verify budget exhaustion inside `handle_preempt` under `ctx.mutation_lock`.)

### B4. `[Design/Security]` Secret response scrubbing is bypassed by OWS-trimmed secrets `< 8` bytes, JSON/URL-escaped reflections, and `max_response_bytes` boundary splits
*   **Affected Scope:** `docs/designs/aether-os-v4.md` lines 84–90 (CUJ 21), 300–313 & 326–327 (Section 3), 482 (Risks & Mitigations).
*   **Finding & Recommendation:** Three concrete bypasses break the secret scrubbing contract:
    1.  **Whitespace-trimmed length bypass:** `validate_secret_value` checks `value.len() >= 8` and `!value.trim().is_empty()`, but NOT `value.trim().len() >= 8`. A secret `"  1234567  "` (11 bytes, trimmed 7 bytes) passes validation, fails `trimmed.len() >= MIN_SECRET_VALUE_BYTES` in `scrub_secret_text`, and leaks verbatim whenever an RFC 9110 server strips header OWS and echoes `"1234567"`.
    2.  **Encoded/escaped reflection bypass:** `validate_secret_value` accepts printable ASCII `0x20..=0x7E`, including `"`, `\`, `%`, `+`, `/`, `&`. When an endpoint reflects the header inside a JSON response body (as in CUJ 21), `"` and `\` become `\"` and `\\`, which do not match raw substring replacement and leak unscrubbed. URL-encoded (`%2B`, `%2F`, `%3D`) and HTML-escaped forms similarly bypass raw substring scrubbing.
    3.  **Unmitigated truncation boundary split:** Line 482 flags *"Tail truncation could split a reflected secret"* at `max_response_bytes`, but the Mitigation column lists measures (`MIN_SECRET_VALUE_BYTES = 8`, exact+trimmed scrubbing, HTTPS-only, zero redirects, host allowlist) that do **not** prevent a reflected secret straddling `max_response_bytes` from leaking its truncated prefix unscrubbed.
    *   **Fix:** Reject leading/trailing whitespace in `validate_secret_value` (or require `value.trim().len() >= MIN_SECRET_VALUE_BYTES`); extend `scrub_secret_text` to also replace JSON-escaped string content (and percent-encoded forms) when they differ from raw; when `truncated == true` on a secret-authenticated fetch, read up to `cap_max_bytes + raw_secret.len().saturating_sub(1)` bytes before scrubbing and then truncate back to `cap_max_bytes` (or trim the trailing `raw_secret.len().saturating_sub(1)` bytes).

---

## Majors

### M1. `[Design/Security]` `max_calls_per_minute` attenuation `min` over `Option<u32>` is undefined and invites a Rust `Option::min` rate-limit drop
*   **Affected Scope:** `docs/designs/aether-os-v4.md` lines 50 (Invariant 6) and 451 (Section 6 Attenuation Matrix).
*   **Finding & Recommendation:** The matrix states that `SpawnAgent (child)` with `None` *"inherits `min` of covering parents"* and `attenuate_goldfish_readonly` performs *"`min` merged on scope dedup"*. In Rust, `Option<u32>` orders `None < Some(_)`, so calling `.min()` on `Option<u32>` yields `None.min(Some(5)) == None` — silently dropping the rate limit instead of selecting the tighter finite bound.
    *   **Fix:** Explicitly define `tightest_rate_limit(a: Option<u32>, b: Option<u32>) -> Option<u32>` in Section 5B / Section 6 with `None` treated as `+∞` (`(Some(x), Some(y)) => Some(x.min(y))`, `(Some(x), None) | (None, Some(x)) => Some(x)`, `(None, None) => None`).

### M2. `[Design/Security]` Ambiguous multi-cap rate-limit targeting, `Ask` multi-step charging, and child-delegation amplification
*   **Affected Scope:** `docs/designs/aether-os-v4.md` lines 321–324 (Section 3), 407–416 (Section 5B), 478–488 (Risks & Mitigations); verified against `crates/aetherd/src/daemon/ask.rs:536` and `tools.rs:483–526`.
*   **Finding & Recommendation:** Four behavioral ambiguities affect rate-limit enforcement:
    1.  **Single primary cap vs. all `watched_cap_ids`:** Section 3 step 5 refers to *"the resolved `Net` cap and `SecretUse` cap"* (singular) while Section 5B accepts `cap_ids: &[CapId]`. If an agent holds two matching caps (`C1: rpm=2` and `C2: rpm=None`), checking only a single primary cap allows `C2` to shadow `C1` (and primary tie-breaking among multiple agreeing `SecretUse` caps is unspecified). Passing all participating `watched_cap_ids` is fail-closed and consistent with OR-aggregated `require_approval`.
    2.  **`Ask` multi-step charging & per-step `allowed_models`:** Section 5B does not specify whether `Infer` consumes 1 rate-limit token per `Ask` syscall or 1 per inference step inside `0..max_steps` (and whether step `1..N` in `ask.rs:536` re-filters `Infer` caps by `effective_model`). Charging only once per `Ask` allows `max_steps` LLM calls under `rpm=1`.
    3.  **Direct `SemFsQuery` & operator `SwarmRead`:** `execute_semfs_query` iterates all active `FsRead`/`SemFsQuery` caps without a single `cap_id`, and `SwarmRead` allows `agent_id: None`; the spec does not specify which `CapId`s are rate-limited in these cases.
    4.  **Delegation rate-limit amplification:** `DelegateGoldfish`/`DelegateSwarm` mint fresh child `CapId`s with empty `rate_windows`, allowing a parent with `Delegate(max_children=8)` and `FsRead(rpm=2)` to execute up to `16` reads/minute across children.
    *   **Fix:** Specify passing all participating `watched_cap_ids` (or explicit `SecretUse` primary tie-breaking), specify per-step `Infer` charging + per-step `allowed_models` re-verification in `Ask`, specify `SemFsQuery`/`SwarmRead` cap targeting, and document child-cap rate-limit amplification in `## Risks & Mitigations`.

### M3. `[Design/Security]` Five contract omissions in `SecretUse` / `HttpFetch` execution and validation
*   **Affected Scope:** `docs/designs/aether-os-v4.md` lines 300–328 (Section 3); verified against `crates/aetherd/src/daemon/tools.rs:163–180, 560–575, 834–850` and `crates/aetherd/src/openai.rs:51`.
*   **Finding & Recommendation:**
    1.  **Missing `SecretUse` cancellation token propagation:** `execute_http_fetch_audited` combines `Net`'s `cap_token` with `shutdown`/`turn_cancel`, but the spec never specifies combining the participating `SecretUse` cap `CancellationToken`(s). Revoking a `SecretUse` cap mid-flight will not abort an in-progress HTTP fetch.
    2.  **Over-broad `allow_loopback_net_for_tests` HTTPS bypass:** Line 320 permits `http://` whenever `ctx.allow_loopback_net_for_tests == true` without checking that the target host is actually loopback (`127.0.0.1`, `::1`, `localhost`), unnecessarily relaxing HTTPS for external hosts under tests.
    3.  **Prompt-injection sanitization of internal `_auth_secret` key:** In `tools.rs:run_ask_tool`, `normalized_args` clones raw LLM `args`. If `_auth_secret` is used internally for `resolve_tool_cap_with_approval`, any LLM-supplied `"_auth_secret"` field must be unconditionally stripped when `"auth_secret"` is absent and overwritten when present.
    4.  **Missing `SecretUse.allowed_hosts` validation & LLM tool schema:** Section 3 never states that `validate_scope_structure` requires `SecretUse.allowed_hosts` to be non-empty and validated with `validate_net_host`, nor does it specify adding `"auth_secret": { "type": "string" }` to `ask_tool_definitions()` for `"http_fetch"`.
    5.  **Secret-name reuse after `SecretDelete`:** Deleting secret `"api_tok"` does not revoke existing `SecretUse` caps referencing `"api_tok"`. If an operator later calls `SecretSet("api_tok", new_value)`, old non-expired `SecretUse` caps silently regain access to the new secret.
    *   **Fix:** Propagate `SecretUse` `CancellationToken`(s) into `execute_http_fetch_audited`; require `scheme == "https" || (allow_loopback_net_for_tests && is_loopback_host(host))`; explicitly strip/overwrite `_auth_secret` in `run_ask_tool`; specify `SecretUse.allowed_hosts` validation and `ask_tool_definitions()` update; document (or revoke on delete) secret-name reuse semantics in `## Risks & Mitigations`.

### M4. `[Design/Security]` `ProviderRegistry` & `FileConfig` contract gaps (`ProviderNotFound`, `HealthReport.healthy`, `cassette` profiles, `api_key_env` startup failure)
*   **Affected Scope:** `docs/designs/aether-os-v4.md` lines 330–392 (Section 4), 461 (Section 7); verified against `crates/aetherd/src/daemon/protocol.rs:505–515`.
*   **Finding & Recommendation:**
    1.  **Dead `ProviderNotFound` error mapping:** Line 352 routes unknown models to `default_provider`, yet line 461 defines `KernelError::ProviderNotFound(String) -> ErrorCode::NotFound` with no reachable path specified.
    2.  **Unintended `HealthReport.healthy = false` blast radius:** Line 364 sets `ProviderRegistry::is_circuit_open()` to `profiles.values().any(...)`. Because `protocol.rs:510` computes `healthy = ... && !inference_circuit_open`, an outage on one optional/secondary profile (or a primary profile cleanly failing over to a healthy fallback) flips daemon-wide `healthy` to `false`.
    3.  **Incomplete `ProviderProfileConfig` schema (`#[serde(deny_unknown_fields)]`):** Omits `cassette_dir`/`cassette_mode` needed for `"cassette"` profiles; does not specify whether `default_model` must be listed in `models` (or is auto-registered), whether unset/empty `api_key_env` fails closed on startup or silently omits the key, whether `fallback_model` without `fallback_provider` or outside `F.models` is rejected, or precedence when both legacy `provider`/`llm_*` and `providers` are configured.
    *   **Fix:** Either specify when `ProviderNotFound` is raised or remove the dead variant; define `HealthReport.healthy` explicitly under multi-profile circuits; complete `ProviderProfileConfig` validation rules (including `cassette` fields, `api_key_env` resolution failure mode, `default_model`/`fallback_model` validation, and legacy config precedence).

### M5. `[Design/Security]` `AgentTopUpBudget` revival conflicts with permanent trigger disabling on preemption and child-agent escrow refunds
*   **Affected Scope:** `docs/designs/aether-os-v4.md` lines 101–107 (CUJ 23), 396–405 (Section 5A); verified against `crates/aetherd/src/state.rs:648`, `crates/aetherd/src/daemon/trigger.rs:875–880`, and `crates/aether-kernel/src/sched.rs:601–636`.
*   **Finding & Recommendation:**
    1.  **Disabled triggers cannot resume:** `persist_preempt_agent` sets all triggers of a preempted agent to `TriggerState::Disabled`, and `handle_trigger_set_state` permanently forbids modifying `Disabled` triggers. Consequently, `AgentTopUpBudget` calling `ctx.trigger_wake.notify_one()` on `Preempted -> Ready` revival will not wake any prior trigger.
    2.  **Child-agent budget minting breaks escrow conservation:** Topping up a child Elephant or Goldfish adds non-escrowed tokens that `kill_cascade` will later refund to the surviving parent's `token_budget_total`.
    *   **Fix:** State explicitly whether pre-existing preemption-disabled triggers remain permanently `Disabled` after revival (requiring new triggers) or change preemption to `Paused`; restrict `AgentTopUpBudget` to root Elephants (`parent_id.is_none()`) or explicitly document that topping up a child increases refundable budget on kill.

### M6. `[Design/Scalability]` `AgentPrune` SQLite `IN` variable limit, `dry_run` snapshot consistency, and `semfs.db` orphan risk
*   **Affected Scope:** `docs/designs/aether-os-v4.md` lines 422–443 (Section 5D); verified against `crates/aether-kernel/src/sched.rs:219`.
*   **Finding & Recommendation:**
    1.  **`SQLITE_MAX_VARIABLE_NUMBER` failure:** `MAX_AGENTS = 128` only caps non-`Terminated` agents, so an unbounded number of `Terminated` agents can accumulate in `state.db`. Constructing `WHERE agent_id IN (?1, ...)` for steps 1–9 risks exceeding SQLite's bind-parameter ceiling.
    2.  **`dry_run: true` consistency:** Line 430 does not specify running `dry_run` under a single `BEGIN DEFERRED` read snapshot (or `ctx.mutation_lock`), risking inconsistent `pruned_agents`/`deleted_*` counts under concurrent mutations.
    3.  **Unrecoverable `semfs.db` orphans:** `semfs.db` purge runs after `state.db` commits; if it fails, the agent no longer exists in `state.db` so subsequent `AgentPrune` runs cannot discover or retry purging `vcm:<agent_id>/*`.
    *   **Fix:** Stage pruned IDs into a transaction-scoped `TEMP TABLE _prune_ids(agent_id TEXT PRIMARY KEY)` inside `BEGIN IMMEDIATE` (eliminating bind-variable limits); run `dry_run: true` inside a single `BEGIN DEFERRED` snapshot; explicitly document `semfs.db` purge as best-effort with structured warning logs and add the orphan risk to `## Risks & Mitigations`.

### M7. `[Design/Scalability]` `AuditQuery` pagination stall on oversized row, missing boundary validations, and unindexed full-table scan
*   **Affected Scope:** `docs/designs/aether-os-v4.md` lines 418–420 (Section 5C), 487 (Risks & Mitigations); verified against `crates/aetherd/src/migrations.rs:173–183`.
*   **Finding & Recommendation:**
    1.  **Cursor stall:** If the first matching row alone exceeds `MAX_AUDIT_QUERY_BYTES` (`768 KiB`), stopping before including it returns `entries: [], truncated: true, last_seq: None`, causing any client paginating via `after_seq = last_seq` to stall or loop indefinitely.
    2.  **Unspecified boundary inputs:** Behavior for `limit == Some(0)`, negative `after_seq`, and empty or oversized `event_type` is unspecified.
    3.  **Unindexed full-table scan:** `audit_events` has no secondary indexes on `agent_id`, `event_type`, or `timestamp_ms` and `AUDIT_SCHEMA_VERSION = 1` stays frozen, so every filtered `AuditQuery` scans the entire `audit_events` table.
    *   **Fix:** Define behavior when a single row exceeds `MAX_AUDIT_QUERY_BYTES` (e.g., always admit the first row if `< MAX_FRAME_BYTES - overhead`, or fail with `Internal` rather than returning `truncated: true, last_seq: None`); specify `limit == Some(0)` (`InvalidRequest` or empty result), `after_seq >= 0`, and `event_type` length bounds; document the unindexed full-table scan scalability limit in `## Risks & Mitigations`.

### M8. `[Design/Security]` `SecretString` zeroization claim ignores unzeroized UDS frame and `RawRequestHeader` (`serde_json::Value`) heap copies
*   **Affected Scope:** `docs/designs/aether-os-v4.md` lines 18 (Glossary), 128–156 (Section 1), 478–488 (Risks & Mitigations); verified against `crates/aether-proto/src/syscall.rs:65–95` and `crates/aether-proto/src/codec.rs:94`.
*   **Finding & Recommendation:** `SecretString::drop` volatile-zeroes `self.0`, but `aetherd` decodes UDS requests via `read_frame` (`Vec<u8>`) -> `RawRequestHeader` (`syscall: serde_json::Value`) -> `serde_json::from_value`. Both the raw frame buffer and the intermediate `serde_json::Value::String` hold plaintext copies of the secret that are NOT zeroized on drop. Additionally, deriving `Serialize` on `SecretString` means any accidental serialization of a struct embedding `SecretString` emits plaintext JSON.
    *   **Fix:** Document heap-copy retention during JSON frame decoding in `## Risks & Mitigations` (or explicitly zeroize the raw frame buffer / `SecretSet` JSON value on drop in `aetherd`), and note that `SecretString` must never appear in response, event, or audit DTOs.

### M9. `[Comprehension]` Project-specific terms and inherited v3.0 concepts are used throughout without inline definitions
*   **Affected Scope:** `docs/designs/aether-os-v4.md` lines 13–529 (notably lines 24, 41, 43, 46, 48–50, 57, 84–88, 365, 398, 443, 515).
*   **Finding & Recommendation:** A fresh reader unfamiliar with AetherOS v1–v3 cannot understand key mechanics without reading external docs because the following project-specific terms are undefined anywhere in `docs/designs/aether-os-v4.md` (including lines 530–626):
    *   `Elephant` vs. `Goldfish` agent roles (lines 48–50, 84–90, 93)
    *   `VCM` and `VCM Zone 1` (lines 46, 57, 88)
    *   `TurnGate`, `HITL` (unexpanded acronym), `AuditActor`, `SemFs` / `semfs.db` (`vcm:<agent_id>/*`), `CassetteProvider`, `DeterministicProvider` (lines 13, 19, 41, 43, 51, 443)
    *   Internal primitives `turn_token`, `cap_root_token`, `trigger_wake` (lines 105, 402–403)
    *   `MAX_FRAME_BYTES` value (`1_048_576` / `1 MiB`, referenced on line 24 before `> 1 MiB` appears on line 487)
    *   `Token calibration` in `ask.rs` (line 365 — mechanism and purpose completely unstated)
    *   Why `MetricsSnapshot` having `42 fields total` produces `46 Prometheus series` (lines 201, 464 — caused by `inference_latency` and `exec_latency` each expanding to 3 series)
    *   **Fix:** Add a brief "Inherited v3.0 Concepts" subsection or expand `### Terminology Glossary` with 1-sentence definitions for these terms, expand `HITL` ("human-in-the-loop") on first use, state `MAX_FRAME_BYTES = 1 MiB`, and note the 2 `LatencyStats` -> 6 series expansion.

### M10. `[Structural]` Pillar 4 CLI surface contracts are missing from `## Technical Architecture & Exact Contracts`
*   **Affected Scope:** `docs/designs/aether-os-v4.md` lines 70 (Goals), 84 & 119 (CUJs 21 & 25), 124–475 (Technical Architecture & Exact Contracts).
*   **Finding & Recommendation:** `Goals` (line 70) commits to Pillar 4's full `aether` CLI commands, flags, and formatters, and CUJ 21 (line 84) relies on the security invariant that `SecretSet` CLI accepts secrets only via stdin or env var (never argv). However, `## Technical Architecture & Exact Contracts` covers Wire Protocol, Schema, Pillars 1–3, Attenuation, Error Mapping, and Prometheus Telemetry while omitting the CLI interface contract entirely (deferring it to the Wave 3 implementation checklist outside the feature spec range).
    *   **Fix:** Add a `### 9. CLI Surface Contract` subsection under `## Technical Architecture & Exact Contracts` specifying the new `aether` subcommands, flags, and the mutually exclusive `--stdin` / `--value-env` (never argv) security rule.

### M11. `[Style]` Overclaimed `"Zero-Exposure"` / `"zero-exposure guarantee"` and `"eliminates redirect-based secret exfiltration"` (`CALIBRATE`)
*   **Affected Scope:** `docs/designs/aether-os-v4.md` lines 1, 45, 67, 83, 298, 501, 506.
*   **Style Rationale:** Calling the mechanism `"Zero-Exposure"` and claiming it `"upholds the zero-exposure guarantee"` (line 501) outruns the design's own documented limits (plaintext `state.db` on local disk, unzeroized JSON decode buffers, boundary truncation splits, and encoded reflections). Similarly, line 506 (`"simple, deterministic, and eliminates redirect-based secret exfiltration"`) mixes subjective fluff (`"simple"`) with an uncalibrated absolute claim (`"eliminates"`).
    *   **Action (`CALIBRATE`):** Rename to `"Agent-Isolated Brokered Secrets"` (stating concretely that agents cannot read raw values via RPC or prompts and responses undergo best-effort scrubbing); revise line 506 to `"deterministic and prevents automatic secret replay across 3xx redirects"`.

---

## Nits

### N1. `[Structural/Style]` Premature `Approved (Frozen for v4.0 Implementation)` status header (`CALIBRATE`)
*   **Affected Scope:** `docs/designs/aether-os-v4.md` line 4.
*   **Rationale:** Marking the specification `Approved (Frozen for v4.0 Implementation)` before review completion conflicts with unresolved architectural blockers (B1–B4).
    *   **Action (`CALIBRATE`):** Set Status to `In Review` until findings are resolved and signed off.

### N2. `[Structural]` Asymmetric heading levels and file-path annotations in `## Technical Architecture & Exact Contracts`
*   **Affected Scope:** `docs/designs/aether-os-v4.md` lines 298–443.
*   **Rationale:** `### 3. Pillar 1` and `### 4. Pillar 2` structure subcomponents with flat bold bullets, whereas `### 5. Pillar 3` introduces `#### 5A`–`5D` H4 headings. Within Section 5, `5C` and `5D` include source file paths in the heading while `5A` and `5B` omit them. Normalize to consistent H4 subheadings and file-path annotations.

### N3. `[Style]` Brochure-style opener, filler adverbs (`"cleanly"`, `"100%"`, repetitive `"strictly"`), and exclamation mark (`DROP` / `CALIBRATE`)
*   **Affected Scope:** `docs/designs/aether-os-v4.md` lines 13, 24, 50, 51, 59, 73, 115, 360, 496, 501, 526.
*   **Style Rationale:**
    *   Line 13 chains seven adjectives (*"recoverable, operator-governed, event-driven runtime into a credential-isolated, multi-model, quota-enforced operational AI-OS"*). Replace with a plain statement of the four v4.0 additions (`CALIBRATE`).
    *   Lines 51, 73, 496: `"100% offline"` -> `"offline"` (`DROP` hyperbolic `"100%"`).
    *   Lines 59, 115: `"cleanly"` is vague — state the concrete postcondition (`"resume to Ready with a refreshed turn_token"`, `"reloads state.db without orphaned references"`).
    *   Line 360: Remove informal exclamation mark in `"(never bypass Infer.allowed_models or HITL!)"`.
    *   Lines 24, 50, 501, 526: Trim repetitive `"strictly"` intensifier where it adds no technical meaning (`DROP`).

### N4. `[Design/Comprehension]` `AgentPruneResult` omits `deleted_swarm_members` count
*   **Affected Scope:** `docs/designs/aether-os-v4.md` lines 242–252 (Section 1), 435 (Section 5D).
*   **Rationale:** `AgentPrune` Step 4 deletes rows from `swarm_members`, yet `AgentPruneResult` counts deleted caps, pages, checkpoints, approvals, and triggers without reporting `deleted_swarm_members`. Add `#[serde(default)] pub deleted_swarm_members: usize` (or explicitly note why omitted).

### N5. `[Design/Comprehension]` Unspecified edge behaviors for `SpawnAgent.model`, `CapGrant(SecretUse)`, and `TriggerScheduler` rate-limit failures
*   **Affected Scope:** `docs/designs/aether-os-v4.md` lines 257–258, 315, 343–352, 412–416.
*   **Rationale:** Clarify (a) whether `SpawnAgent.model`/`AgentFork.model` is validated with `validate_model_name` at spawn/fork time, (b) whether `CapGrant(SecretUse)` is permitted before `SecretSet` (pure kernel) or requires the secret to exist in `state.db`, and (c) whether `TriggerScheduler` counts `ErrorCode::RateLimited` toward `consecutive_failures` auto-pause or treats it as a non-fatal skip.

### N6. `[Comprehension]` CUJ 21 expects HTTP header trailing-OWS preservation that conflicts with RFC 9110 §5.5
*   **Affected Scope:** `docs/designs/aether-os-v4.md` lines 84, 88 (CUJ 21).
*   **Rationale:** CUJ 21 sets `value = "  sk_live_0123456789abcdef  "` and asserts the server receives `Authorization: Bearer   sk_live_0123456789abcdef  `. Per RFC 9110 §5.5, leading/trailing OWS in HTTP header field values is stripped by compliant parsers/proxies, and resolving B4 by rejecting leading/trailing whitespace in `validate_secret_value` (or documenting trimmed header delivery) makes CUJ 21 deterministic.
