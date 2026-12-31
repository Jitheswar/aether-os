# AetherOS v2.0 Spec Review — Zoom-Out & Inventive Catalyst (`v2_01`)

*   **Reviewers:** `egm-zoom-out` (fresh context) & `egm-inventive-catalyst` (fresh context)
*   **Date:** 2026-12-31
*   **Target:** `docs/designs/aether-os-v2.md` (with `docs/designs/aether-os-v2-brief.md`)

## Key Findings Summary

### Blockers
1. **In-memory `SwarmManager` post duplication (~10.5 GiB worst case)** (`egm-zoom-out` B1, `egm-inventive-catalyst` M5): `state.db` (`swarm_posts` indexed by `(swarm_id, seq)`) must be the single source of truth for post reads; `SwarmManager` stores only active swarm metadata, active member sets, `post_count`/`next_seq`, and `Arc<Notify>`.
2. **`TurnGate` aging formula contradicts CUJ 13** (`egm-inventive-catalyst` B1): `10 + (4 / 4) = 11`, not `>= 200`. Replace with a per-waiter `skipped` counter and explicit starvation ceiling (`skipped >= AGING_THRESHOLD` promotes to head guaranteed).
3. **`DelegateSwarm` drop-unsafe `JoinSet` cleanup** (`egm-inventive-catalyst` B2): Dropping the RPC future drops `JoinSet` and skips async cleanup. Run supervision, abort/drain, and unconditional cleanup in a detached `tokio::spawn` task controlled by a `CancellationToken`.

### Majors
4. **Reuse existing helpers instead of reinventing** (`egm-zoom-out` M2): `InstanceLock::acquire(state_dir.join("aetherd.lock"))`, `ensure_dir_0700(path, euid)`, `read_private_file_0600`, `open_dir_path_nosymlink`, `verify_quick_check`, `pub(crate) verify_chain_sync`.
5. **Unimplementable `SwarmJoin`/`SwarmClose` caller auth** (`egm-zoom-out` M4, `egm-inventive-catalyst` M6): Align with single-user UDS `SO_PEERCRED` model; commit `SwarmCreate` + coordinator `BoardAccess` in one transaction.
6. **`TurnGate` cancel-safety race & ghost waiters** (`egm-zoom-out` M6, `egm-inventive-catalyst` M3): Remove draft hesitation; specify exact `WaiterGuard::drop` state machine using `granted: Arc<AtomicBool>`.
7. **Single `TurnPermit` + nested/batch races in `DelegateSwarm`** (`egm-inventive-catalyst` M4, `egm-zoom-out` M5): Keep `nested` strictly internal, reserve batch atomically, reuse single-child helper from `handle_delegate_goldfish`.
8. **Backup verify/restore TOCTOU & multi-DB atomicity** (`egm-inventive-catalyst` M7, `egm-zoom-out` M7): `O_NOFOLLOW | O_NONBLOCK` fds, reject unexpected extra files, stage & `fsync` all 3 `.tmp` files before reversible `.bak` swap, guard `DaemonVerifyBackup` with `spawn_blocking` + `ctx.heavy_ops`.
9. **Mutating HTTP headers/retries/redaction** (`egm-inventive-catalyst` M8): Case-insensitive deny/strip list for `host`, `content-length`, `transfer-encoding`, and hop-by-hop headers; zero retries on mutating methods; audit body SHA-256 only (never raw body).
10. **`Delegate.allow_roles: [Elephant]` usage & scope phasing** (`egm-zoom-out` M3, M8): Clarify operator `SpawnAgent` compatibility vs capability attenuation and keep vertical implementation waves cleanly checkpointed.

### Nits
11. Cap `SwarmInspect.recent_posts` (default `20`), reuse pre-normalized `_method` key in `resolve_tool_cap("http_fetch")`, update `canonicalize_scope` and protocol v3 unit test, clarify `delegations_total` vs `parallel_delegations_total`, clarify `notify_waiters()`, align Brief `@mention` wording with bounded passive metadata extraction, and specify `post_count == last_seq` and `PRAGMA foreign_keys`.
