# AetherOS v2.0 Spec Review — Implementation Readiness & Codebase Details (`v2_03`)

*   **Reviewers:** `egm-implementation-readiness` (fresh context) & `egm-codebase-details` (fresh context)
*   **Date:** 2026-12-31
*   **Target:** `docs/designs/aether-os-v2.md`

## Key Findings Summary

### Blockers
1. **Non-existent `DaemonLock::acquire(state_dir)`** (both B1): Use `InstanceLock::acquire(state_dir.join("aetherd.lock"))` (`crates/aetherd/src/lock.rs:23`) and widen `ensure_dir_0700(path: &Path, euid: u32)` (`crates/aetherd/src/daemon.rs:297`) to `pub(crate)`.
2. **Elephant-to-Elephant `Delegate` vs existing v1.0 tests** (`egm-codebase-details` B2): `SpawnAgent` does not require a `Delegate` cap (existing tests `full_elephant_goldfish_spawn_matrix` and `preview_kill_cascade_refunds_surviving_grandparent_n4` spawn sub-Elephants without one). Keep `SpawnAgent` compatible and enforce `MAX_DELEGATION_DEPTH = 4` + cycle-safe walk in `Scheduler::check_spawn_eligibility`.
3. **`DelegateSwarm` `initial_scopes` starvation hazard** (`egm-codebase-details` B3): Passing `BoardAccess` in `initial_scopes` skips `attenuate_goldfish_readonly` (`crates/aether-kernel/src/lib.rs:256`), stripping `Infer`/`FsRead`/`SemFsQuery`/`Net`! Always spawn workers with `initial_scopes: Vec::new()` and separately attach the attenuated `BoardAccess` cap.
4. **Missing `aether-proto` DTO definitions, `TurnGate` `Arc<Mutex<...>>` / `WaiterGuard` protocol, `DelegateSwarm` partial-failure & teardown order, `BoardAccess` attenuation, `KernelError` mappings, and CLI flag syntax** (`egm-implementation-readiness` B2–B8, `egm-codebase-details` B4).

### Majors
5. **Missed exhaustive match & call sites**:
   - `crates/aether-kernel/src/cap.rs`: `scope_matches_path_bounds`, `scope_is_subset`, `attenuate_goldfish_readonly`, `is_goldfish_allowed_scope`, `validate_scope_structure` (`MAX_DELEGATE_CHILDREN = 32`), `resolve_tool_cap` (`_method`, `board_post`, `board_read`, `delegate_swarm`).
   - `crates/aether-kernel/src/lib.rs`: 3 hardcoded Goldfish error messages; separate `restore_swarms(...)` method.
   - `crates/aetherd/src/daemon.rs`: `canonicalize_scope`, `handle_connection` `write_timeout` (extend for `SwarmRead`), `ask_tool_definitions`, `run_ask_tool`, `execute_http_fetch_audited`.
   - `crates/aetherd/src/net.rs`: `build_header_map` (strip `CONTENT_LENGTH`, `TRANSFER_ENCODING`, hop-by-hop), `execute_http_fetch` (`body_utf8`), mutating `3xx` reject.
   - `crates/aetherd/src/audit.rs`: widen `verify_chain_sync` to `pub(crate)` and add `AuditActor::verify_external_file(&self, path: &Path)`.
   - `crates/aetherd/src/migrations.rs`: wrap `migrate_state_db` in `BEGIN IMMEDIATE ... COMMIT` + `CHECK(active IN (0, 1))`.
   - `crates/aetherd/src/main.rs`: run offline `--verify-backup` / `--restore-from` BEFORE provider/socket initialization.
   - `crates/aetherd/src/metrics.rs`: `Metrics::snapshot` parameters (`swarms_active`, `turn_queue_depth`).
   - `crates/aether-cli/src/format.rs`: `format_scope_short` exhaustive match + 4 new Prometheus series.
   - `crates/aether-cli/src/main.rs`: `HttpMethodArg` extended with `Post|Put|Patch|Delete`, `SingleScopeArgs` extended with `--board`/`--net-methods`/`--delegate-roles`, `AgentSpawnArgs` parity, `swarm` subcommands, `agent delegate-swarm`, `daemon verify-backup`.
   - `crates/aether-proto/src/types.rs`: update `roundtrip_v1_structs_and_legacy_defaults` (`PROTOCOL_VERSION == 3`, `!is_supported_protocol_version(4)`).

### Nits
6. Update stale v1.0 banners/strings (`aetherd/src/main.rs`, `aether-cli/src/main.rs`, `daemon.rs`), confirm `version.workspace = true` in all 5 crates, specify `SwarmRead` shutdown select & default limits (`limit = 50`, `recent_posts = 20`), note `mark_agents_left_swarms` inside `persist_kill_cascade`.
