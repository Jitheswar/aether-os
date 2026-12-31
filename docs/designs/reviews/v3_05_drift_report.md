# AetherOS v3.0.0 Phase 4 Drift & Security Audit Resolution Report

- **Date:** 2026-12-31
- **Audited Commit:** `e10ecea` (`bdae43f..HEAD`)
- **Auditors:** `audit-drift` (`#38`), `audit-security` (`#39`)
- **Remediated By:** `proto-kernel` (`#41`), `daemon` (`#42`), `cli` (`#43`)

## Summary of Findings & Verified Fixes

### Blockers

1. **Approved `Ask` `recall_query` failed unconditionally on HITL resume** (`#38` #1, `#39` #2)
   - *Fix:* `aether-kernel/src/cap.rs` (`#41`) accepts `"semfs_query" | "recall_query"` in `resolve_tool_cap_with_approval`, reusing dual-cap `FsRead` + `SemFsQuery` OR logic. `aetherd/src/daemon/approval.rs` also verifies `req.resolved.cap_id` remains active on resume.
   - *Regression Test:* `v3_phase4_audit_regressions` (approves `infer` then `recall_query` and asserts `AskOutcome::Completed`).

2. **Persist-before-commit state corruption & stale-turn races in `PauseAgent`, `VcmCompact`, `Ask`, and `handle_preempt`** (`#38` #2/#8, `#39` #3)
   - *Fix:*
     - `protocol.rs` `PauseAgent` now rejects `Interrupted | Paused | Terminated | Preempted` strictly before writing `state.db`, and builds synthetic cancelled `Tool` replies sequentially through `VcmManager::prepare_append_history` (preserving eviction limits and distinct `seq`s).
     - `vcm_rpc.rs` `VcmCompact` re-verifies `agent.state == Ready` under `mutation_lock` before persisting `Inferring`, guards early-return `Ready` transitions by `turn_gen`, and executes preemption atomically via `StateStore::persist_preempt_agent` while holding `mutation_lock`.
     - `ask.rs` checks `current_turn_gen(agent_id) == Some(turn_gen)`, `!combined_cancel.is_cancelled()`, and legal transition state before every `state.db` update (`WaitingTool`, `Inferring`, `Completed`, `MaxStepsReached`).
     - `state.rs::persist_preempt_agent` atomically saturates `token_budget_used = token_budget_total`, sets `state = 'Preempted'`, and disables triggers in one transaction.
   - *Regression Test:* `v3_phase4_audit_regressions` (PauseAgent on `Interrupted` returns `InvalidRequest` and leaves `state.db` at `'Interrupted'`).

3. **Reentrant `ctx.mutation_lock` self-deadlock on partial `DelegateSwarm` rollback** (`#38` #3, `#39` #1)
   - *Fix:* Split `cleanup_spawned_child_locked` in `aetherd/src/daemon/delegate.rs` and call it during rollback inside `handle_delegate_swarm` while `ctx.mutation_lock` is already held.
   - *Regression Test:* `v3_phase4_audit_regressions` (spawns worker 0, fails worker 1, asserts immediate `PauseAgent`/`ResumeAgent` succeeds without deadlock).

4. **`SwarmMention` untrusted board posts injected `DeterministicProvider` tool directives & broke prompt framing** (`#39` #4)
   - *Fix:* `aether-kernel/src/infer.rs` (`#41`) exports `SWARM_MENTION_BEGIN`, `SWARM_MENTION_END`, and `strip_untrusted_swarm_blocks` (strips delimited and unclosed blocks before `parse_directives` and response echoing). `aetherd/src/daemon/trigger.rs` places `trigger_prompt` before the untrusted block, frames posts inside `SWARM_MENTION_BEGIN`/`SWARM_MENTION_END`, and escapes embedded markers and newlines.
   - *Regression Test:* `daemon::trigger::tests::format_coalesced_mentions_places_prompt_first_and_escapes_markers`, `v3_phase4_audit_regressions` (posts `[[tool:fs_write:...]]` via `@ops`, asserts `pwned.txt` is never created), and `aether-kernel` unit test `swarm_mention_untrusted_blocks_strip_directives_and_echo`.

### Majors

5. **`aether_checkpoints_total` gauge vs. monotonic counter** (`#38` #4)
   - *Fix:* Converted `Metrics::checkpoints_total` to an `AtomicU64` counter hydrated from `state.count_checkpoints()` at boot and incremented on `AgentCheckpoint` (restoring the spec's 8 atomic counters + 2 gauges: `approvals_pending`, `triggers_active`). `aether-cli` updated in `#43` to emit `# TYPE aether_checkpoints_total counter`.

6. **Multi-cap `FsRead`/`FsWrite` HITL bypass via `root` arg** (`#39` #5a)
   - *Fix:* `aether-kernel/src/cap.rs` (`#41`) normalizes `root.join(rel_path)` lexically (rejecting NUL/`..`/`Prefix`) and resolves covering capabilities against the combined target path.

7. **Top-level `DelegateSwarm` skipped pre-flight gated `BoardAccess` check** (`#38` #5)
   - *Fix:* `daemon/delegate.rs` fails closed when `board_require_approval` is true regardless of `nested` (all `DelegateSwarm` workers run with `turn_permit = None`).

8. **`SwarmMention` ignored `BoardAccess.require_approval`** (`#39` #5b)
   - *Fix:* `daemon/trigger.rs` rejects `TriggerCreate` and auto-pauses active triggers when any matching active `BoardAccess(can_read=true)` has `require_approval = true`.

9. **Direct UDS capability syscalls ignore `cap.require_approval`** (`#39` #5c)
   - *Disposition:* **By design** per `docs/designs/aether-os-v3.md` Trust Boundary (`SO_PEERCRED`-authenticated local operator calls execute synchronously; HITL gates autonomous `Ask` turns and triggers).

10. **`attenuate_goldfish_readonly` TTL/lineage monotonicity** (`#39` #6)
    - *Fix:* `aether-kernel/src/cap.rs` (`#41`) clamps derived `expires_at_ms` to `min(existing_exp, parent_exp)` when switching to a gated `parent_cap_id`.

11. **`VcmCompact` empty summary, preflight budget, framing, and `tool_calls`** (`#38` #6, `#39` #12)
    - *Fix:* `daemon/vcm_rpc.rs` rejects empty/whitespace replies (returning `compacted: false`), clamps `max_tokens` to `budget_remaining`, performs a preflight budget check before calling the LLM provider, adds closing `[/vcm_transcript]` and `[/vcm_summary]` delimiters, and serializes `p.tool_calls` in transcripts.

12. **`run_ask_tool` pre-HITL validation & canonical `args_sha256`** (`#38` #7, `#38` #14)
    - *Fix:* `daemon/tools.rs` propagates `normalize_ask_fs_rel_path` / missing-arg errors strictly before inserting `pending_approvals` rows, and hashes full post-normalization `canonical_args` (incl. `content_utf8`, `args`, `body`, `query`) while keeping `action_summary` strictly redacted.

13. **Symlink & TOCTOU hardening** (`#38` #9, `#39` #7)
    - *Fix:*
      - `aetherd/src/lib.rs`: `open_sqlite_0600` and `enforce_sqlite_sidecar_0600` open with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, verify `is_file()`, and apply permissions via `fchmod` (`File::set_permissions`).
      - `aetherd/src/migrations.rs`: `check_existing_user_version_ro` opens with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, requires `is_file()`, opens SQLite via `/proc/self/fd/<fd>`; `migrate_state_db` validates required base columns before setting `user_version`; `migrate_audit_db` & `migrate_semfs_db` run inside `BEGIN IMMEDIATE ... COMMIT`.
      - `aetherd/src/daemon/protocol.rs` (`DaemonVerifyBackup`) & `aetherd/src/backup.rs`: validate no intermediate symlinks via `open_dir_path_nosymlink` (`openat2 RESOLVE_NO_SYMLINKS`) and check `validate_protected_path` against canonical path.
      - `aetherd/src/semfs.rs`: bounded `index_directory` with `MAX_INDEX_FILES = 10_000` and `MAX_INDEX_DEPTH = 32`. `vcm_rpc.rs` now logs inner `SemFsError` as well as `JoinError` on rewind purge.

14. **`TriggerScheduler` shutdown drain, panic recovery, `TriggerCreate` TOCTOU, and `OneShot` wake** (`#39` #8, `#38` #12/#15)
    - *Fix:* Dedicated abort-on-timeout drain window for `trigger_task` in `daemon/mod.rs`; `JoinSet` `Id -> (TriggerId, AgentId)` map clears `in_flight_agents` on panic/abort; `mutation_lock` held across `TriggerCreate` validation+persist (rejecting `Preempted`); auto-disable triggers for missing/`Terminated`/`Preempted` agents; eliminated 200ms `OneShot` busy-loop; skipped counting `trigger_skips_total` on busy `SwarmMention` before matching non-self posts; emitted `TriggerAutoPaused` audit entry on execution-failure auto-pause.

15. **HITL approval races, waiter leak, and `pending_approvals` bounds** (`#39` #9/#10)
    - *Fix:* Added `ApprovalWaiterDropGuard` to clean `approval_waiters` and cancel `Pending` rows on drop/abort; tracked `watched_cap_ids` on `ApprovalWaiter` with `drop_approval_waiters_for_caps` called from `CapRevoke`; checked DB status when timeout CAS returns `false` so committed `Approved` rows are never overwritten with `Expired`; bounded `list_pending_approvals` (`LIMIT 256`) and pruned old terminal rows (keeping newest `512`). Existing RAM pagination for `AgentVcm.evicted` / `Scheduler::agents` / `CapabilityTable` is noted as pre-existing / deferred outside v3.0 scope.

16. **`DelegateGoldfish` drop-safe supervisor** (`#39` #13)
    - *Fix:* Wrapped `handle_delegate_goldfish` execution + cleanup in a detached supervisor task matching `handle_delegate_swarm` (returning `Pin<Box<dyn Future + Send>>` to avoid mutual-recursion `Send` cycles).

17. **`save_agent` terminal-state guard & calibration persistence ordering** (`#39` #11, `#38` #13)
    - *Fix:* Added `WHERE agents.state NOT IN ('Terminated', 'Preempted')` and preserved `chars_per_token_milli` in `insert_agent_row`'s `ON CONFLICT DO UPDATE`; persisted `chars_per_token_milli` under `mutation_lock` before committing in `Kernel`.

### Nits

18. **`post_matches_tag` leading boundary check** (`#39` #14): Fixed in `daemon/trigger.rs` (`!prev_alnum`, rejecting `user@triage.com`).
19. **`prepare_attenuate_cap` `Preempted` target** (`#39` #15): Fixed in `aether-kernel/src/lib.rs` (`#41`).

### Remaining Deferred Note

- **`README.md` refresh** (`#38` #10): Handled by Wave 4 docs pass outside `crates/aetherd/**` ownership.
