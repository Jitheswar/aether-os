# AetherOS v2.0 Drift & Security Audit Report (`v2_05`)

*   **Auditors:** `egm-codebase-details` & `egm-design` (fresh contexts)
*   **Date:** 2026-12-31
*   **Authoritative Spec:** [aether-os-v2.md](../aether-os-v2.md)
*   **Status:** All Blockers, Majors, and actionable Nits resolved in code and regression tests.

## Summary of Findings & Resolutions

### Blockers (Fixed)
1. **`TurnGuard::drop` resurrection race on aborted `DelegateSwarm` workers** (both auditors): Guarded `StateStore::update_agent_state` and `update_agent_budget_and_state` with `AND state NOT IN ('Terminated', 'Preempted')` so detached `TurnGuard` writes cannot resurrect terminated workers in `state.db`.
2. **Non-atomic `DelegateSwarm` spawn + swarm join with swallowed error** (both auditors): Added transactional `StateStore::persist_spawn_with_swarm_join` committing agent, caps (incl. `BoardAccess`), Zone 0 page, and `swarm_members` in one SQLite transaction, propagating errors into batch rollback.
3. **`backup.rs` TOCTOU & empty HMAC key bypass** (`egm-design` B3, `egm-codebase-details` M4/M5/N12): Enumerated backup directory entries directly via `fdopendir(F_DUPFD_CLOEXEC)` + `fstatat(AT_SYMLINK_NOFOLLOW)`, switched `same_fd_identity` to `fstat` on pinned fds, enforced owner UID + `0o600` (`mode & 0o077 == 0`) on `manifest.json`, and updated `aetherd/src/main.rs` to use `MAX_HMAC_KEY_BYTES` and reject 0-byte HMAC key files.

### Majors (Fixed)
4. **`backup.rs` restore marker / rollback / symlink / immutable check**: Propagated `marker.write_all` errors, tracked `rollback_ok` (leaving `restore.in_progress` intact if any rollback rename fails), replaced `.exists()` with `fs::symlink_metadata().is_ok()`, switched staged DB validation to `open_ro_immutable_fd`, and used `dst.set_permissions(...)` (`fchmod`).
5. **`SwarmCreate` / `SwarmClose` RAM/DB divergence on `audit_critical` error**: Moved `commit_swarm_create` / `commit_swarm_close` immediately after `state.db` tx success before `audit_critical(...).await?`.
6. **`DelegateSwarm` audit, rollback & `JoinError` handling**: Emitted `CapAttenuated` + `AgentSpawned` per worker, reused `cleanup_spawned_child` on rollback (while holding `top_permit`), logged `persist_kill_cascade` failures explicitly, audited denied rollbacks, and reported `JoinError::is_panic()` distinctly from `AskOutcome::Cancelled`.
7. **`TurnGate::close()` on daemon shutdown & aging spec sync**: Called `task_ctx.turn_gate.close()` immediately on shutdown alongside `cancel_all_agents`, and updated `aether-os-v2.md` to match the `w.seq < waiter.seq` bypass-only aging rule (prevents newly arrived waiters from aging artificially).
8. **`DaemonVerifyBackup` path/audit validation**: Added absolute/no-`..` and `validate_protected_path` checks plus `audit_if_sandbox_denied`.
9. **Swarm denial audits**: Added `audit_if_sandbox_denied` on `execute_swarm_post` and `execute_swarm_read` denial paths.
10. **CLI `ArgGroup` & human-readable `Metrics`**: Added mutually-exclusive required `ArgGroup("tasks_input")` for `--tasks-file` / `--task-json` on `agent delegate-swarm`; added all 4 v2.0 metrics to `ResponsePayload::Metrics` text formatting and `mentions` to `run_swarm_follow` plain output.
11. **Audit checkpoint table missing under HMAC key**: `verify_chain_on_conn` now fails closed when `hmac_key.is_some()` and `audit_checkpoints` table is absent.

### Nits (Fixed)
12. Deduplicated `Delegate.allow_roles` in `canonicalize_scope`.
13. Rejected `Preempted` (in addition to `Terminated`) in `prepare_swarm_create` and `prepare_swarm_join`.
14. Gated `SwarmLeft` IPC event on actual `active: true -> false` transition.
15. Rejected trailing dots in `normalize_url_for_cap` to match `parse_canonical_host`.
16. Normalized empty `body_utf8` on `GET`/`HEAD` before audit hashing and gated `net_denials_total` on denial error codes.
17. Added regression tests covering `restore.in_progress` boot refusal, `backup_dir == state_dir` rejection, `aetherd --force` exit code `2`, legacy v1 `MetricsSnapshot` JSON default, and terminal-state guard in `state.rs`.
