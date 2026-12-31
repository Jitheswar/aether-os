# AetherOS v4.0.0 Phase 4 Drift & Security Audit Resolution Report

- **Date:** 2027-01-01
- **Audited Range:** `2990a5f..d2b5a58` (`audit-drift`) / `529053e..d2b5a58` (`audit-security`)
- **Auditors:** `audit-drift` (`#27`), `audit-security` (`#28`)
- **Remediated By:** `proto-kernel` (`#30`), `daemon` (`#32`)

## Summary of Findings & Verified Fixes

### Blockers

1. **Case-sensitive response header-name scrubbing leaked uppercase/mixed-case secrets** (`#28` #1)
   - *Fix:* `aether-kernel/src/secret.rs` (`#30`) extracted shared `collect_scrub_needles` and exported `scrub_secret_header_name` performing ASCII case-insensitive replacement across all needle forms (raw, trimmed, JSON-escaped, percent-encoded upper/lower). `aetherd/src/net.rs` (`#32`) applies `scrub_secret_header_name` to lowercased response header names while keeping `scrub_secret_text` case-sensitive for values, `body_utf8`, and `final_url`.
   - *Regression Tests:* `secret::tests::scrub_secret_header_name_ascii_case_insensitive`, `net::tests::injected_secret_header_name_case_insensitive_and_encoded_boundary_and_expansion`.

2. **Insufficient boundary read-ahead leaked percent-encoded / JSON-escaped secrets straddling `max_response_bytes`** (`#28` #2)
   - *Fix:* `aether-kernel/src/secret.rs` (`#30`) exported `max_scrub_needle_len(raw_secret)` (exact longest needle length, up to `3 * raw.len()`). `aetherd/src/net.rs` (`#32`) sizes read-ahead as `cap_max_bytes.saturating_add(max_scrub_needle_len(inj.raw).saturating_sub(1)).min(MAX_NET_RESPONSE_BYTES + 3 * MAX_SECRET_VALUE_BYTES)`.
   - *Regression Tests:* `secret::tests::max_scrub_needle_len_tracks_percent_and_json_expansion`, `net::tests::injected_secret_header_name_case_insensitive_and_encoded_boundary_and_expansion`.

### Majors

3. **Scrubbing expansion could violate `Net.max_response_bytes` and `MAX_FRAME_BYTES` when `truncated == false`** (`#28` #6)
   - *Fix:* `aetherd/src/net.rs` (`#32`) truncates `body_utf8` unconditionally on a UTF-8 char boundary whenever `body_utf8.len() > cap_max_bytes`, setting `truncated = true` and `out.bytes = out.body_utf8.len()`.
   - *Regression Test:* `net::tests::injected_secret_header_name_case_insensitive_and_encoded_boundary_and_expansion`.

4. **Direct `SyscallRequest::DelegateSwarm` omitted sliding-window rate-limit enforcement** (`#27` #1, `#28` #3)
   - *Fix:* `aetherd/src/daemon/delegate.rs` (`#32`) validates role/state/allow_roles/budget/max_children first, then charges `check_and_record_rate_limits` on `del_cap` (or all matching `watched_cap_ids` when `cap_id: None`) when `!nested`, routing `RateLimited` through `audit_if_sandbox_denied`.
   - *Regression Test:* `e2e_os::v4_audit_remediation_rate_limits_vcm_compact_prune_and_legacy_migrations`.

5. **Multi-cap rate-limit bypass on `board_post`, `board_read`, `delegate_goldfish`** (`#27` #5, `#28` #4)
   - *Fix:* `aetherd/src/daemon/{tools,swarm,delegate}.rs` (`#32`) charge all `res_after.watched_cap_ids` atomically in `run_ask_tool` with an `already_rate_charged` flag to prevent double-charging in executors; direct `DelegateGoldfish { cap_id: None }` resolves and charges all matching `Delegate` caps after target/budget validation.
   - *Regression Test:* `e2e_os::v4_audit_remediation_rate_limits_vcm_compact_prune_and_legacy_migrations`.

6. **`VcmCompact` TOCTOU and rate-limit ordering/telemetry** (`#27` #3, `#28` #5)
   - *Fix:* `aetherd/src/daemon/vcm_rpc.rs` (`#32`) re-verifies `resolve_infer_cap_for_model` and charges `check_and_record_rate_limits` *after* acquiring `TurnGate` and confirming `remaining > 0`, `prefix_opt.is_some()`, and `max_tokens >= MIN_COMPACT_SUMMARY_TOKENS`, routes `RateLimited` through `audit_if_sandbox_denied`, and combines `Infer` cap `CancellationToken`s with `turn_token`/`shutdown` around `complete_routed`.
   - *Regression Test:* `e2e_os::v4_audit_remediation_rate_limits_vcm_compact_prune_and_legacy_migrations`.

7. **`canonicalize_scope` did not deduplicate `Infer.allowed_models`** (`#27` #2)
   - *Fix:* `aetherd/src/daemon/protocol.rs` (`#32`) deduplicates `Infer.allowed_models` preserving first-seen order (matching `Delegate.allow_roles`).
   - *Regression Test:* `daemon::tests::canonicalize_scope_deduplicates_infer_allowed_models`.

8. **`run_ask_tool("http_fetch")` pre-HITL failure with `_auth_secret` omitted `secret_denials_total` and `SecretDenied` audit** (`#27` #4, `#28` #7)
   - *Fix:* `aetherd/src/daemon/tools.rs` (`#32`) increments `secret_denials_total` and emits critical `SecretDenied` audit on pre-HITL `CapabilityDenied`/`CapabilityRevoked`/`SandboxDenied`/`RateLimited` when `_auth_secret` is present.

9. **CUJ 22–25 E2E coverage gaps** (`#27` #6)
   - *Fix:* Added `e2e_os::v4_audit_remediation_rate_limits_vcm_compact_prune_and_legacy_migrations` covering `ProviderFallback` audit/event, `AgentTopUpBudget` rejections (child/Goldfish/Terminated), `Infer` multi-step rate limiting, no-op `VcmCompact` quota preservation, `AgentPrune` skipping `Terminated` parent with surviving child, and `start_daemon` booting synthetic legacy `state.db` `user_version = 0, 1, 2, 3 -> 4`.

### Nits

10. **`aether_secrets_stored` live query** (`#27` Nit #1): `DaemonMetrics` (`protocol.rs`) now queries `state.count_secrets()` live alongside `approvals_pending` and `triggers_active` and updates `metrics.secrets_stored`.
11. **Direct `HttpFetch` bad `auth_secret` syntax accounting** (`#27` Nit #2): `protocol.rs` no longer increments `secret_denials_total` on `InvalidRequest`.
12. **Direct syscall validation-before-charge** (`#28` Nit #8): Fixed in `delegate.rs` (validates target/role/state/budget/max_children before charging).

### Verified Clean & Deferred

- Zero new external Cargo dependencies (`Cargo.lock` contains only the 5 workspace crate version bumps `3.0.0 -> 4.0.0`); zero `unsafe` in `aether-proto`/`aether-kernel`; zero `INSERT OR REPLACE`; `O_NOFOLLOW`/`fchmod` invariants intact; lock hierarchy clean.
- Root and crate `README.md` refresh deferred to Phase 5 `egm-bootstrap`.

## Post-Remediation Verification

- `cargo fmt --all -- --check` — passed
- `cargo clippy --workspace --all-targets -- -D warnings` — passed (0 warnings)
- `cargo test --workspace` — **227 passed, 0 failed, 0 ignored**
  - `aether-proto`: 16 unit
  - `aether-sandbox`: 29 unit
  - `aether-kernel`: 58 unit
  - `aetherd`: 73 lib + 0 bin + 29 `e2e_os`
  - `aether-cli`: 17 unit + 5 `e2e_cli`
