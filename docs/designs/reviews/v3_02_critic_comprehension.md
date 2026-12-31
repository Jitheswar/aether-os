# AetherOS v3.0 Critic & Comprehension Review (`v3_02`)

*   **Reviewers:** `gf-comp` (Stage 6 Comprehension Test, spec-only) & `gf-critic` (Stage 7 Critic Review, `design_critic` + `structural` + `style`)
*   **Date:** 2026-12-31
*   **Reviewed Draft:** [aether-os-v3.md](../aether-os-v3.md) (pre-freeze `FeatureRange` L1–289, `DetailedRange` L290–430)

--------------------------------------------------------------------------------

## Part A: Comprehension Test (`gf-comp`, Spec-Only Naive Reader)

### What this proposes
AetherOS v3.0 modularizes the monolithic `aetherd` daemon (`daemon.rs` -> `daemon/` submodules) with minor SQLite/symlink hardening fixes, then adds three runtime capabilities without introducing any new external Cargo dependencies. First, it adds reversible execution for Elephant agents (checkpoints, linear rewind, independent forking), operator-only LLM history compaction (`VcmCompact`) with unified page/summary ordering, and persisted token-rate calibration (`chars_per_token_milli`). Second, it adds fail-closed Human-in-the-Loop (HITL) approval gates (`require_approval`) on capabilities that suspend autonomous `Ask` turns while releasing `TurnGate` permits to avoid deadlocks and re-verify turn generation and capability validity on resume. Third, it introduces an in-daemon `TriggerScheduler` for bounded `Interval`, `OneShot`, and `SwarmMention` triggers, along with wire protocol v4, lossless `state.db` v3 migrations, 10 new Prometheus metrics, and CLI/offline test coverage.

### How the existing system works, per this document
Per this document, AetherOS v2.0 is a 5-crate acyclic Rust cooperative multi-agent runtime (`aether-proto`, `aether-sandbox`, pure `aether-kernel`, `aetherd` daemon, `aether-cli`) communicating over a UID-authenticated (`SO_PEERCRED`) Unix domain socket using a versioned wire protocol (`v0.1=1`..`v2.0=3`) and persisting state in SQLite (`state.db` `user_version=0..=2`) plus an auxiliary index (`semfs.db`). Agents exist as full `Elephant` agents or restricted read-only `Goldfish` agents, with capability checks controlling tool access, `TurnGate` bounding concurrent turns, and a VCM subsystem storing append-only "Zone 1" history that evicts pages without summarization. Execution is purely reactive (driven by operator `Ask` turns or direct UDS syscalls), capabilities execute immediately or fail, and a 6,133-LOC `daemon.rs` coordinates RPCs, persistence, and auditing under a `mutation_lock -> Mutex<Kernel> -> spawn_blocking SQLite/AuditActor` lock hierarchy.

### Comprehension Findings
1.  **[Blocker] Second `VcmCompact` inverts chronology** (L141–143, L177, L183, L186): `max(p.seq in source_pages)` yields `15` (not `10`) when a second compaction includes an earlier summary (`seq = 15, summary_covers_until_seq = Some(6)`), sorting the new summary after `seq 11..=14`. Must use `max(p.order_key().0)` and actual `first_source_seq..=last_source_seq` rather than hardcoded `1..=`.
2.  **[Major] `DeterministicProvider` compaction format contradiction** (L180 vs L345): `pages=<count>:sha256=<first16hex>` vs `sha256=<prefix>`; hashed input bytes and `parse_directives` behavior unspecified.
3.  **[Major] `prepare_spawn_agent` `require_approval` contradiction** (L31, L198, L313): Parenthetical error contradicts OR-upgrade on `#[serde(default)] bool`.
4.  **[Major] Dual-cap HITL single `cap_id` vs dual-cap revocation** (L203, L225, L229, L307, L361): Unspecified which `cap_id` is stored and how revoking the second required cap cancels or blocks execution.
5.  **[Major] `args_sha256` wakeup verification target** (L211, L229, L232, L322): Unclear what second hash value is compared on `Approved` resume.
6.  **[Major] `SwarmMention` coalescing & pre-dispatch failure spin** (L252–255): Singular template vs multi-mention coalescing; missing backoff when `BoardAccess` is revoked.
7.  **[Major] `OneShot` clock/defaults & `TriggerList` store authority** (L239–249, L364, L411): Epoch/past-timestamp/CLI conversion, omitted `cooldown_ms` default, `OneShot` vs `max_fires`, and `Disabled` trigger authority unspecified.
8.  **[Major] Undefined project-specific terminology**: Core AetherOS terms (`Elephant`/`Goldfish`, `VCM`, `Zone 0/1/2`, `VcmFaultIn`, `SemFS`, `TurnGate`/`TurnPermit`, `Swarm Board`, `AgentState`, `AuditActor`, `MonotonicClock`, `chars_per_token_milli`, etc.) lack inline definitions or glossary.
9.  **[Nit] Minor parity gaps**: Clarify `VcmCompact` HITL exemption, `Cancelled` approval events/audits, `AgentFork` `chars_per_token_milli` source on checkpoint fork, omitted trigger constants in Detailed Plan, and broken-symlink rationale for `symlink_metadata`.

--------------------------------------------------------------------------------

## Part B: Critic Review (`gf-critic`, `design_critic` + `structural` + `style`)

### Blockers
1.  **Missing `Risks & Mitigations` section and pointer-only `Alternatives Considered`** (L285–287; `feature-spec-standard.md`): Spec lacks a `Risks & Mitigations` inventory and delegates `Alternatives Considered` to a link; brief entries used unlinked `"Rejected by author:"` attributions.
2.  **Second `VcmCompact` inverts Zone 1 chronology** (L163): Same as Comprehension #1 (`max(p.order_key().0)` required).
3.  **Orphaned `tool_group_id` and detached `TurnGuard::drop` SQLite race on `PauseAgent -> ResumeAgent -> Turn 2 Ask`** (L22–25, L79–89, L197–218; `daemon.rs:274-296, 2594-2625, 4917, 5042-5059`):
    *   `Assistant(tool_calls)` is persisted before `run_ask_tool` suspends; skipping Turn 1 cancelled `Tool` replies leaves an orphaned `Assistant(tool_calls)` page permanently, while writing them interleaves into Turn 2.
    *   Detached `spawn_blocking` inside `TurnGuard::drop` without `ctx.mutation_lock` can overwrite `Paused -> Ready` in `state.db`.
    *   *Recommendation*: Close any open `tool_group_id` atomically inside `PauseAgent` under `ctx.mutation_lock` and run `TurnGuard` DB cleanup inside an async task that acquires `ctx.mutation_lock` and re-checks `turn_gen`.
4.  **`VcmCompact` illegal state transition (`Ready/Paused/Interrupted -> Preempted`) and missing `TurnGate` / serialization** (L155–174; `sched.rs:19-44`): `is_legal_transition` permits `Preempted` only from `Inferring`; unlocked Phase 2 bypasses `max_concurrent_turns` and races `Ask`/`KillAgent`.

### Majors
5.  **HITL dual-cap/multi-cap revocation gap & underspecified `Infer`/`recall_query` gates** (L34, L193–196, L205–218; `daemon.rs:4697, 4747-4760`): Must watch all participating cap tokens, re-run `resolve_tool_cap_with_approval` + verify persisted `pending_approvals` row on resume, and define deterministic `Infer` `CapId`, per-turn cadence, and `Inferring` resume state for `Infer`/`recall_query`.
6.  **`TriggerScheduler` duplicate-dispatch race, `SwarmMention` cooldown starvation, and cursor ambiguity** (L238–249): Track `in_flight_agents: HashSet<AgentId>`, include `SwarmMention` cooldown deadlines in `earliest_deadline`, advance `last_seen_seq` past non-matching posts, and define multi-mention coalescing.
7.  **Contradictory `require_approval` spawn rule & `AgentFork` contract gaps** (L147–153, L182; `lib.rs:251-277`): Remove contradictory parenthetical, drop dead `path_bounds`, reject `BoardAccess`, and specify inherited `max_context_tokens`/Zone 0.
8.  **Persist-before-commit & `mutation_lock` gaps in existing lifecycle mutations** (L20–25, L223, L251; `daemon.rs:2594-2625, 4525-4549, 4627-5222`): Flip `PauseAgent`/`ResumeAgent`/`handle_preempt` to persist-before-commit and acquire `mutation_lock` on `handle_ask_inner` state transitions.

### Nits
9.  Missed `.exists()` symlink check in `crates/aetherd/src/migrations.rs:199`.
10. Account for summary wrapper token overhead vs `MIN_COMPACT_SUMMARY_TOKENS = 16` at `chars_per_token_milli = 1000`.
11. Remove exclamation marks, replace `"100% offline"` with `"offline"`, calibrate `"zero deadlock"`/`"zero stale entries"` to behavioral assertions, specify exact cancel return error, and align status label.
