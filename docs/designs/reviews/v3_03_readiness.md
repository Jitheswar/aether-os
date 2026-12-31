# AetherOS v3.0 Implementation Readiness Review (`v3_03`)

*   **Reviewer:** `gf-ready` (`implementation_readiness` + `codebase_details` lenses, fresh context)
*   **Date:** 2026-12-31
*   **Reviewed Draft:** [aether-os-v3.md](../aether-os-v3.md) (`DetailedRange` L290–430 + contracts L1–289)

## Blockers

1.  **Non-existent `CapabilityTable` methods & omitted `require_approval` struct fields** (`aether-os-v3.md:201, 336` vs `cap.rs`, `lib.rs`):
    *   `CapabilityTable::{grant, prepare_grant, attenuate, prepare_attenuate}` do not exist; actual methods are `Kernel::{prepare_grant_cap, prepare_attenuate_cap, grant_cap, attenuate_cap}` (`crates/aether-kernel/src/lib.rs:414-530`).
    *   Omitted struct updates: `SpawnAgentParams` (`lib.rs:116`), `DerivedCapability` (`cap.rs:12`), `Kernel::prepare_swarm_create` (`lib.rs:938`), and `DelegateSwarm` (`daemon.rs:4111`).
2.  **`VcmCompact` second-compaction ordering corruption** (`aether-os-v3.md:156, 167`): Must compute `last_source_seq = source_pages.iter().map(|p| p.order_key().0).max()`.
3.  **`VcmCompact` Phase 3 preemption fails `Scheduler::is_legal_transition`** (`aether-os-v3.md:151, 163` vs `sched.rs:17-43, 463, 582`): `Preempted` is legal only from `Inferring`.
4.  **Missing `turn_gen` guard on `handle_ask_inner` cancellation paths & orphaned `Assistant(tool_calls)` race** (`aether-os-v3.md:72, 209-210, 229` vs `daemon.rs:4796-4842, 4932, 4948-4996, 5044-5105`): All 3 `combined_cancel` branches must check `turn_gen`, and `PauseAgent` must close any open `tool_group_id` atomically before Turn 2 can start.
5.  **`SwarmMention` busy-agent coalescing starves indefinitely** (`aether-os-v3.md:79, 249-250`): Must notify `ctx.trigger_wake` on every transition back to `Ready` (`handle_ask_inner` exit, `TurnGuard`, `ResumeAgent`) and include `SwarmMention` cooldown deadlines in `earliest_deadline`.

## Majors

6.  **Dual-cap `semfs_index`/`semfs_query`/`Ask recall_query` & `Ask Infer` HITL contract gaps** (`daemon.rs:4697-4778, 5475-5660`): Specify `pending_approvals.cap_id` selection, `action_summary` format, `Inferring` resume state for `recall_query`/`Infer`, re-running `resolve_tool_cap_with_approval` on resume, and `format_tool_error` vs `Ask` abort on `Denied`/`Expired`.
7.  **Incomplete `mutation_lock` coverage & non-atomic `PauseAgent` cleanup** (`daemon.rs:2594, 4618, 4916, 5123, 5155, 5205`): Guard `handle_ask_inner` state transitions under `ctx.mutation_lock`, combine `PauseAgent` state + approval cancel + open tool-group close into one `persist_pause_agent` tx, and make `expire_or_cancel_pending_approval` idempotent (return `bool`).
8.  **Omitted `StateStore` / `Kernel` signatures & SQL touchpoints** (`state.rs:106, 187, 584, 699, 766, 1169`; `lib.rs:1058`): Update `insert_agent_row`, `load_all`, `Kernel::restore_state` for `chars_per_token_milli`; update `row_to_page`, `load_all`, `load_evicted_page` for `summary_covers_until_seq`; switch `persist_swarm_create_with_cap` (`state.rs:766`) to `insert_cap_row`.
9.  **Unlisted compile-breaking / scope-boundary files** (`aetherd/src/main.rs:416`, `aetherd/src/openai.rs:631`, `README.md`): `main.rs` constructs `DaemonConfig` literally (add defaults/fields); dropping `InferenceRequest::compaction_mode` eliminates `openai.rs` churn; include `README.md` in file list.
10. **Zero-Decision edge-case gaps**: URL path formatting via `reqwest::Url` (stripping query/fragment, bracketing IPv6); run HITL gate after `normalize_ask_fs_rel_path`; lock `AgentFork` `max_context_tokens`/`current_turn`/`restore_agent_pages`/error codes/CLI flags; resolve `prepare_spawn_agent` contradiction and OR-aggregate `DelegateSwarm` `BoardAccess`; check existence in `ApprovalDecide` for `ApprovalNotFound` and bound `decision_note <= 512` B; specify trigger defaults, `Interval` initial `next_fire_ms`, `OneShot` validation, cursor advancement, multi-mention format, and `Ok(Preempted | Cancelled)` handling.

## Nits

11. `Scheduler::set_current_turn` already exists (`sched.rs:479`); add `Kernel` facade wrappers (`set_current_turn`, `start_turn`, `current_turn_gen`).
12. `aether-proto` version tests live in `types.rs:649-656` and `syscall.rs:845`, not `lib.rs`.
13. Align `DeterministicProvider` compaction summary format and account for wrapper token overhead.
14. Specify exact `ALTER TABLE` SQL for `capabilities.require_approval` and `vcm_pages.summary_covers_until_seq`.
15. Add `[approval]` formatting to `CapGranted` (`aether-cli/src/format.rs:237`) as well as `format_cap_table`.
16. Note shutdown drain lives in `start_daemon`'s accept task (`daemon.rs:682-720`), awaited by `DaemonHandle::wait`.
17. Group `Detailed Implementation Plan` into Stage 0 + incremental Waves (`proto+kernel`, `daemon`, `cli`, `tests`).
