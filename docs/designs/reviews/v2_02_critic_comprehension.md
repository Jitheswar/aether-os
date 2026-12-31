# AetherOS v2.0 Spec Review — Design Critic & Comprehension (`v2_02`)

*   **Reviewers:** `egm-design` (fresh context) & `egm-comprehension` (fresh context)
*   **Date:** 2026-12-31
*   **Target:** `docs/designs/aether-os-v2.md`

## Key Findings Summary

### Blockers
1. **`SwarmJoin` authorization mismatch** (`egm-comprehension` B1): Wire struct has no caller/cap field; explicitly specify UDS operator-UID auth (matching `SpawnAgent`/`CapGrant`).
2. **`TurnGate` aging formula math & `u8` overflow** (`egm-design` B1): Replace linear `+ skipped/4` formula with per-waiter `skipped >= AGING_THRESHOLD` starvation-ceiling promotion using overflow-safe types.
3. **`TurnGate` `WaiterGuard::drop` race protocol** (`egm-comprehension` B2, `egm-design` B2): Specify lock-protected removal + `granted: Arc<AtomicBool>` check so pre-dispatch cancel never decrements `in_flight`, post-dispatch cancel always re-dispatches/decrements, and `close()` never underflows.
4. **`DelegateSwarm` unconditional cleanup on cancel/disconnect** (`egm-design` B3): Move `JoinSet` execution, abort, drain, and best-effort per-child cleanup into a detached `tokio::spawn` supervisor task.
5. **Nested `DelegateSwarm` + `board_read` deadlock** (`egm-design` B4): Document/cap blocking wait behavior and make `workers_can_read` default `false` (write-only independent Goldfish workers) while propagating `board_cap_token` in shared cancellation.
6. **Backup verify/restore TOCTOU, FIFO hang, extra sidecars & non-atomic swap** (`egm-design` B5, B6): Use `openat` + `O_NOFOLLOW | O_NONBLOCK` + `fstat(S_ISREG)`, reject unexpected extra files, verify against fd / private temp copy, reject 0-byte DBs, stage all 3 `.tmp` files before reversible `.bak` swap + `restore.in_progress` marker.

### Majors
7. **Complete DTO schemas** (`egm-comprehension` M4, `egm-design` M14): Define every field of `SwarmState`, `SwarmInfo`, `SwarmMemberInfo`, `SwarmPostView`, `SwarmTaskSpec`, `SwarmWorkerResult`, and `BackupVerifyResult`.
8. **Swarm RPC edge cases & caps** (`egm-comprehension` M5, `egm-design` M7, M8, M9, M11): `SwarmPost` auth/cap/body/mention/max_posts rules, `SwarmRead` `limit <= 200` / `wait_ms <= 25_000` / `closed: true` / `cap_token` cancel / `notify_waiters()`, `SwarmJoin` upsert rejoin, coordinator-death operator close, `MAX_CLOSED_SWARMS` retention note.
9. **HTTP mutation security controls** (`egm-comprehension` M6, `egm-design` M12): Case-insensitive forbidden/hop-by-hop headers, `Delete` body policy, `Some("")` on `GET`/`HEAD`, byte `.len()` check, `Policy::none()`, zero retries, all `3xx` rejected, body SHA-256 audit only, explicit Goldfish error codes.
10. **Backup manifest authenticity & HMAC downgrade** (`egm-comprehension` M7, `egm-design` M13): Document manifest trust boundary (unsigned JSON unless anchored; `audit.db` HMAC-verified fail-closed), reject `backup_dir == state_dir`, check `manifest.schema_version == state.db user_version`.
11. **Protocol version mapping & standalone definitions** (`egm-comprehension` M8, M10): State `v0.1 = 1`, `v1.0 = 2`, `v2.0 = 3`, response header version `3`, and define core carry-over terms briefly.

### Nits
12. Foreign keys & soft-deleted agents, counter reset semantics on restart, `--verify-backup` HMAC key support, `extract_mentions` grammar, `Mutex<TurnGateState>` poison handling, `aether` CLI flag syntax.
