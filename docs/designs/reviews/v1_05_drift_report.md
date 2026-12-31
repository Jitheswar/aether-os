# AetherOS v1.0 Drift & Technical Quality Audit Report

*   **Auditor:** `goldfish-drift` (fresh-context Goldfish auditor — EGM `egm-drift-report` + `egm-codebase-details`)
*   **Date:** 2026-12-31
*   **Authoritative Spec:** `docs/designs/aether-os-v1.md` (with `docs/designs/reviews/v1_04_resolution.md`)
*   **Audited Scope:** `Cargo.toml`, `Cargo.lock` (`git diff Cargo.lock` = 0 changes), `deploy/aetherd.service`, and all 5 workspace crates (`aether-proto`, `aether-sandbox`, `aether-kernel`, `aetherd`, `aether-cli`, including `crates/aetherd/tests/e2e_os.rs` and `crates/aether-cli/tests/e2e_cli.rs`).
*   **Verification Baseline Observed:** `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` all exit `0` (129 passing tests across all 5 crates, 0 warnings).

## Summary

| Severity | Count |
| :--- | :---: |
| **Blocker** | **2** |
| **Major** | **4** |
| **Nit** | **8** |

---

## `docs/designs/aether-os-v1.md`

### Blockers

#### [B1] Blocker — `SsrfSafeResolver` DNS Blocks Are Misclassified as `ErrorCode::Internal` and Bypass Critical `SandboxDenied` Auditing
*   **Affected Scope:** `crates/aetherd/src/net.rs:425-445` (`execute_http_fetch`)
*   **Discrepancy Description & Rationale:**
    In `execute_http_fetch`, when `req.send()` fails after `SsrfSafeResolver` rejects a DNS-resolved blocked IP or empty DNS result, `net.rs` classifies the error via `e.to_string()`:
    ```rust
    let msg = e.to_string();
    if msg.contains("blocked target IP")
        || msg.contains("resolved to blocked IP")
        || msg.contains("DNS resolution returned no addresses")
    {
        return Err(ProtocolError {
            code: ErrorCode::SandboxDenied,
            message: msg,
        });
    }
    ```
    In locked `reqwest 0.13.6` (`reqwest-0.13.6/src/error.rs:268-314`), `fmt::Display for reqwest::Error` formats **only** `"error sending request for url (<url>)"` and **never** formats `self.inner.source`. The `std::io::Error` returned by `SsrfSafeResolver` is accessible only via `std::error::Error::source()`.

    Consequently, for **every** non-literal hostname whose DNS resolves to a private/loopback/IMDS IP (e.g., `localhost` -> `127.0.0.1`, DNS rebinding to `169.254.169.254`, or empty DNS):
    1.  `execute_http_fetch` returns `ErrorCode::Internal` instead of `ErrorCode::SandboxDenied`, violating CUJ 7 and the v1.0 Error Mapping Table (`ErrorCode::SandboxDenied`, CLI exit code `3`).
    2.  Because `is_sandbox_audit_code(ErrorCode::Internal)` is `false` (`crates/aetherd/src/daemon.rs:911-921`), `audit_if_sandbox_denied` logs **zero** critical `SandboxDenied` audit entries and `metrics.sandbox_denials` is not incremented.
    3.  Existing tests (`crates/aetherd/tests/e2e_os.rs:2383-2398`) missed this because they only tested literal IP URLs (`127.0.0.1`, `169.254.169.254`, `[::ffff:127.0.0.1]`), which fail earlier in `check_url_against_net_cap` before `SsrfSafeResolver` runs.
*   **Required Fix:** Walk the full `std::error::Error::source()` chain on `reqwest::Error` (e.g., collect `source.to_string()` across all nested sources, or downcast to `std::io::Error` / check a dedicated marker error type) before classifying as `ErrorCode::SandboxDenied`. Add a regression test in `crates/aetherd/src/net.rs` and `crates/aetherd/tests/e2e_os.rs` granting `allowed_hosts: ["localhost"]` with `allow_loopback_net_for_tests = false` and asserting `ErrorCode::SandboxDenied` plus a critical `SandboxDenied` audit entry.

#### [B2] Blocker — Boot-Time `MonotonicClock` Rollback Never Emits the Critical `ClockRollbackDetected` Audit Event
*   **Affected Scope:** `crates/aetherd/src/daemon.rs:78-109` (`MonotonicClock::new`, `MonotonicClock::now_with_wall`) and `crates/aetherd/src/daemon.rs:506-527` (`start_daemon`)
*   **Discrepancy Description & Rationale:**
    `MonotonicClock::new(boot_wall, persisted_last_seen)` (`daemon.rs:78-89`) pre-initializes `in_rollback` to `AtomicBool::new(rolled_back_at_boot)` (`true` whenever `boot_wall + 1000 < persisted`). On the very next line (`daemon.rs:508`), `start_daemon` calls:
    ```rust
    let (boot_ms, boot_rollback) = clock.now_with_wall(boot_wall);
    ```
    Inside `now_with_wall` (`daemon.rs:101-104`), `let was = self.in_rollback.swap(true, Ordering::Relaxed);` returns `was == true`, so `!was` is **always `false`**. As a result:
    1.  `if boot_rollback { audit.log_critical(... "ClockRollbackDetected" ...) }` (`daemon.rs:513-527`) is **unreachable dead code**.
    2.  Because `in_rollback` stays `true`, subsequent runtime `read_now_ms` calls during the rollback episode also see `entered_rollback == false` and skip auditing.
    3.  A wall-clock rollback across daemon restart — the primary capability-revival attack scenario — records **zero** `ClockRollbackDetected` entries in `audit.db` (violating the v1.0 Error/Audit Table; `e2e_os.rs:2291-2299` only checked `HealthReport.clock_rollback_detected` and never checked `AuditTail`).
*   **Required Fix:** In `start_daemon` (`daemon.rs:508-513`), trigger the boot-time `ClockRollbackDetected` critical audit log on `clock.clock_rollback_detected()` (or initialize `in_rollback` to `false` in `MonotonicClock::new` so the initial `clock.now_with_wall(boot_wall)` latches the episode and returns `boot_rollback = true`), and assert a `ClockRollbackDetected` entry exists in `AuditTail` inside `v1_pillar3_protocol_versioning_and_clock_rollback`.

---

### Majors

#### [M1] Major — `DaemonBackup` Does Not Reject Existing `target_dir` Owned by Another UID or Failing `0o700` Enforcement
*   **Affected Scope:** `crates/aetherd/src/daemon.rs:1660-1666` (`handle_backup`)
*   **Discrepancy Description & Rationale:**
    After validating `prep_dir` via `open_dir_path_nosymlink`, `handle_backup` checks ownership and permissions as follows:
    ```rust
    let meta = dir_file.metadata()...?;
    if meta.uid() != euid || (meta.mode() & 0o077) != 0 {
        let _ = fs::set_permissions(&prep_dir, fs::Permissions::from_mode(0o700));
    }
    ```
    Unlike `ensure_dir_0700` (`daemon.rs:336-348`), this silently ignores both `meta.uid() != euid` and any error returned by `fs::set_permissions`. If an empty pre-existing `target_dir` is owned by another user or resides on a filesystem where `chmod` fails, `DaemonBackup` proceeds to write `state.db`, `audit.db`, `semfs.db`, and `manifest.json` into an untrusted or group/world-accessible directory. Additionally, `fs::set_permissions(&prep_dir, ...)` acts on the path string rather than via `fchmod` on a validated directory fd.
*   **Required Fix:** Reject `meta.uid() != euid` immediately with `ErrorCode::SandboxDenied` (audited as `SandboxDenied`), tighten `(meta.mode() & 0o077) != 0` to `0o700` while propagating any `chmod` error, and re-verify `(mode & 0o077) == 0` before writing any backup files.

#### [M2] Major — `execute_bwrap_exec` Does Not Fail Closed With `ErrorCode::SandboxUnavailable` When Startup Probe Found Required `seccomp` or `cgroup_v2` Unavailable
*   **Affected Scope:** `crates/aetherd/src/daemon.rs:1388-1460` (`execute_bwrap_exec`)
*   **Discrepancy Description & Rationale:**
    Spec Pillar 2 and the v1.0 Error Mapping Table mandate: *"If an enforced mode is unavailable, `aetherd` stays up reporting `healthy: false` in `DaemonHealth` while `Exec` fails closed with `ErrorCode::SandboxUnavailable`"* (and logs critical `SandboxDenied` audit, CLI exit code `3`).
    `DaemonHealth` (`daemon.rs:2208-2211`) correctly checks `ctx.sandbox_caps.seccomp_available` and `ctx.sandbox_caps.cgroup_v2_available`, but `execute_bwrap_exec` never checks them before invoking `run_sandboxed`.
    *   If `cgroup_mode == CgroupMode::Required` and `/usr/bin/systemd-run` + `/sys/fs/cgroup/cgroup.controllers` exist on disk but `systemd --user` is unavailable (so the startup probe set `cgroup_v2_available = false`), `run_sandboxed` (`bwrap.rs:425-441`) still spawns `systemd-run --user --scope`, which exits with code `1` (`Failed to connect to bus`) and returns `Ok(ExecResult { exit_code: 1, .. })` instead of `Err(ErrorCode::SandboxUnavailable)`.
    *   Similarly, if `seccomp_mode == SeccompMode::Required` on x86_64 and `bwrap --seccomp` failed the startup probe (`seccomp_available = false`), `create_seccomp_pipe()` still succeeds and `bwrap` exits non-zero as `Ok(ExecResult)` instead of failing closed with `ErrorCode::SandboxUnavailable`.
*   **Required Fix:** At the start of `execute_bwrap_exec`, fail closed with `ErrorCode::SandboxUnavailable` (and call `audit_if_sandbox_denied`) whenever `(ctx.seccomp_mode == SeccompMode::Required && !ctx.sandbox_caps.seccomp_available)` or `(ctx.effective_cgroup_mode == CgroupMode::Required && !ctx.sandbox_caps.cgroup_v2_available)`.

#### [M3] Major — `last_seen_ms` Is Not Persisted Inside `StateStore::with_tx` and Is Omitted on Capability Mutations and VCM Appends
*   **Affected Scope:** `crates/aetherd/src/state.rs:308-323` (`with_tx`, `save_cap`, `mark_caps_revoked`, `persist_history_append`); `crates/aetherd/src/daemon.rs:233-240, 1203-1248, 2546-2696`
*   **Discrepancy Description & Rationale:**
    Spec §5 (`MonotonicClock`) requires: *"Persists `last_seen_ms` on startup, inside `StateStore::with_tx`, and on shutdown."*
    In the current implementation, `StateStore::with_tx` never calls `Self::upsert_last_seen_ms`. Instead, `daemon.rs` spawns detached background tasks via `persist_clock_bg(ctx, now)` on some syscalls (`SpawnAgent`, `PauseAgent`, `ResumeAgent`, `KillAgent`, `DelegateGoldfish`, `Ask` completion/preemption), while completely omitting `CapGrant` (`daemon.rs:2546`), `CapAttenuate` (`daemon.rs:2601`), `CapRevoke` (`daemon.rs:2665`), and `append_and_persist_history` (`daemon.rs:1203`).
    Because `persist_clock_bg` is asynchronous and absent from capability grants/revocations, a `SIGKILL` crash after granting a short-lived capability leaves `daemon_meta['last_seen_ms']` stale at an older timestamp, widening the clock-rollback window across restarts.
*   **Required Fix:** Thread `now_ms: i64` into `StateStore::with_tx` (and single-statement write helpers such as `save_cap`, `update_agent_state`, etc.) so `Self::upsert_last_seen_ms(&conn, now_ms)?` commits atomically in the same SQLite transaction, and remove the fire-and-forget `persist_clock_bg` helper.

#### [M4] Major — N5 Cancellation During Tool Execution Leaves an Orphaned `Assistant(tool_calls)` Page in Zone 1 Without Matching `Tool` Replies
*   **Affected Scope:** `crates/aetherd/src/daemon.rs:3615-3717` (`handle_ask_inner`)
*   **Discrepancy Description & Rationale:**
    In `handle_ask_inner`, the `MessageRole::Assistant` page carrying `tool_calls: Some(resp.tool_calls.clone())` is persisted to Zone 1 (`daemon.rs:3615-3628`) *before* iterating `for tc in resp.tool_calls`. When `PauseAgent` cancels an in-flight `bwrap` subprocess (N5), `if combined_cancel.0.is_cancelled()` (`daemon.rs:3664-3704`) returns `Ok(AskResult { outcome: AskOutcome::Cancelled, .. })` immediately *before* line `3706` appends the corresponding `MessageRole::Tool` page (or any subsequent tool calls in the same batch).
    When the operator later calls `ResumeAgent` and runs `Ask` against `OpenAiCompatProvider`, Zone 1 contains an `Assistant` message with `tool_calls` that has no following `Tool` message(s) matching its `tool_call_id`s — causing OpenAI-compatible endpoints to reject every subsequent turn with HTTP `400 Bad Request` until the orphaned page is evicted.
*   **Required Fix:** Before returning `AskOutcome::Cancelled` from inside the `for tc in resp.tool_calls` loop, persist synthetic cancelled `MessageRole::Tool` pages (sharing `tool_group_id` and each remaining `tc.call_id`, e.g., `{"error":{"code":"Internal","message":"tool execution cancelled"}}`) for the cancelled call and any unexecuted calls in `resp.tool_calls` — or buffer the `Assistant` + `Tool` group pages and persist them together once the group resolves.

---

### Nits

#### [N1] Nit — `DelegateGoldfish` With `cap_id: None` Returns `CapabilityDenied` Instead of `AttenuationViolation` on Over-Budget Requests
*   **Affected Scope:** `crates/aetherd/src/daemon.rs:1943-1972`; `crates/aether-kernel/src/cap.rs:849-872` (`resolve_tool_cap("delegate_goldfish")`)
*   **Discrepancy Description & Rationale:**
    The v1.0 Error Mapping Table maps `DelegateGoldfish token_budget > max_child_budget` to `ErrorCode::AttenuationViolation`. When `cap_id: Some(cid)` is provided, `daemon.rs:1966-1972` returns `ErrorCode::AttenuationViolation`. When `cap_id: None` (including via the `delegate_goldfish` LLM tool or `aether agent delegate` without `--cap`), `resolve_tool_cap` filters by `budget <= *max_child_budget` and returns `KernelError::CapabilityDenied` -> `ErrorCode::CapabilityDenied`.
*   **Required Fix:** Distinguish "agent holds no active `Delegate` cap" (`CapabilityDenied`) from "agent holds an active `Delegate` cap whose `max_child_budget < token_budget`" (`AttenuationViolation`).

#### [N2] Nit — `AuditVerifyTip` (`--expected-tip`) Rejects Archived Checkpoint Anchors Once Any Newer Event Is Appended
*   **Affected Scope:** `crates/aetherd/src/audit.rs:960-971` (`verify_chain_sync`)
*   **Discrepancy Description & Rationale:**
    `verify_chain_sync` checks `if tip_seq != *exp_seq || tip_hash != *exp_hash` rather than verifying that `(exp_seq, exp_hash)` exists at `seq_hashes.get(exp_seq)` (or `exp_seq == 0 && exp_hash == GENESIS_HASH`). Because `aether-os-v1.md` recommends archiving checkpoint receipts (`seq:tip_hash`) off-host and passing them to `aether audit verify --expected-tip` to detect local truncation/rewrites, requiring exact equality with the *current* tip means any legitimate event logged after the checkpoint causes verification against the archived receipt to fail.
*   **Required Fix:** Verify `(exp_seq, exp_hash)` against `seq_hashes` (failing if `exp_seq > tip_seq` or hash differs) if `--expected-tip` is intended for historical off-host anchors, or document explicitly in CLI help/spec that `--expected-tip` asserts exact head equality.

#### [N3] Nit — `OpenAiCompatProvider` Does Not Record Upstream Circuit-Breaker Failures on Mid-Body Stream Errors or Oversized Bodies When `Closed`
*   **Affected Scope:** `crates/aetherd/src/openai.rs:461-489` (`OpenAiCompatProvider::complete`)
*   **Discrepancy Description & Rationale:**
    When `resp.chunk().await` returns an I/O error (`openai.rs:475`) or `Content-Length` / streamed bytes exceed `MAX_RESPONSE_BYTES` (`openai.rs:462, 479`) while `probe` is `None` (`BreakerState::Closed`), `self.breaker.record_upstream_failure()` is not invoked (inconsistent with the `HalfOpen` branch, which calls `p.fail()`).
*   **Required Fix:** Call `self.breaker.record_upstream_failure()` on those error paths when `probe` is `None` (matching the rest of `complete`).

#### [N4] Nit — Standalone `run_sandboxed` `CgroupMode::Auto` Uses Env Heuristic and `probe_bwrap_version` Lacks a Timeout
*   **Affected Scope:** `crates/aether-sandbox/src/bwrap.rs:182-200, 442`
*   **Discrepancy Description & Rationale:**
    `probe_bwrap_version` (`bwrap.rs:182-200`) calls `cmd.output()` without bounding wait time by `PROBE_TIMEOUT` (unlike `run_probe_command_sync`). Additionally, direct library callers invoking `run_sandboxed` with `CgroupMode::Auto` hit `cgroup_env_plausible` (`bwrap.rs:442`), which returns `true` whenever `XDG_RUNTIME_DIR` is set and `systemd-run` exists even if no `systemd --user` bus is active (`aetherd` avoids this by resolving `Auto` at startup via `probe_sandbox_capabilities`).
*   **Required Fix:** Guard `probe_bwrap_version` with a timeout (or `run_probe_command_sync`), and document on `BwrapSpec::cgroup_mode` that callers should resolve `CgroupMode::Auto` via `probe_sandbox_capabilities` before calling `run_sandboxed`.

#### [N5] Nit — `AuditExport` Raw JSONL Output Omits Trailing Newline
*   **Affected Scope:** `crates/aetherd/src/audit.rs:696-705`; `crates/aether-cli/src/main.rs:1054-1060`
*   **Discrepancy Description & Rationale:**
    `export_jsonl_sync` separates records with `'\n'` without appending a final `'\n'`, and `aether-cli` outputs it via `print!("{output}")`. While this avoids a trailing blank line (`\n\n`), standard POSIX JSONL streams terminate the final record with `\n` so `wc -l` matches `count` and interactive terminals do not print the next prompt on the same line.
*   **Required Fix:** Append a trailing `'\n'` to each non-empty line inside `export_jsonl_sync` (counting the trailing newline in the `MAX_AUDIT_EXPORT_BYTES` check) while keeping `print!("{output}")` in `aether-cli`.

#### [N6] Nit — `aether events --follow` Off-by-One on `dropped_before_seq` When `events` Is Empty
*   **Affected Scope:** `crates/aether-cli/src/main.rs:988-996` (`run_events_follow`)
*   **Discrepancy Description & Rationale:**
    `KernelEventBus::events_after` (`crates/aether-kernel/src/ipc.rs:64`) returns `dropped_before_seq = Some(dropped_up_to_seq)` whenever `after_seq < dropped_up_to_seq`. `run_events_follow` updates `after_seq = after_seq.max(dropped.saturating_sub(1))`; if `events` is empty (e.g., `--limit 0`), `after_seq` stays `< dropped`, causing `SubscribeEvents` (`daemon.rs:2979`) to return immediately on every iteration in a tight busy-loop without long-poll waiting.
*   **Required Fix:** Update `after_seq = after_seq.max(dropped);`.

#### [N7] Nit — Hardcoded Developer Machine Path in `deploy/aetherd.service`
*   **Affected Scope:** `deploy/aetherd.service:14`
*   **Discrepancy Description & Rationale:**
    `Documentation=file:///home/jitheswar/Projects/OS/README.md` embeds an absolute workstation-specific path into a portable `systemd --user` unit template.
*   **Required Fix:** Replace with a portable documentation reference or remove the machine-specific `file://` path.

#### [N8] Nit — Config File Cannot Explicitly Disable `cpu_quota_percent` (`null` Falls Back to `Some(100)`)
*   **Affected Scope:** `crates/aetherd/src/config.rs:41`; `crates/aetherd/src/main.rs:346-350`
*   **Discrepancy Description & Rationale:**
    `ResourceLimitsFile.cpu_quota_percent` is typed as `Option<u32>`, so `"cpu_quota_percent": null` in JSON config deserializes to `None` and falls back to `defaults.cpu_quota_percent` (`Some(100)`). Operators cannot disable CPU quota via config file.
*   **Required Fix:** Use a double-option (`Option<Option<u32>>` with custom deserialize or explicit `0` sentinel if disabling CPU quota from config is desired).

---

## Verified Clean Areas

The following specification invariants and production security properties were audited line-by-line and verified compliant with zero drift:

1.  **Zero New External Dependencies & Acyclic 5-Crate DAG (`Cargo.toml`, `Cargo.lock`, `crates/*/Cargo.toml`)**:
    *   Workspace version bumped to `1.0.0`, `[profile.release]` configured with `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`.
    *   `git diff Cargo.lock` is empty; `aetherd` re-enabled locked `serde`, `aether-cli` added leaf crate `aether-sandbox` (preserving the strictly acyclic DAG) plus locked `tokio` features `signal`/`time`.
2.  **`std::sync::Mutex<Kernel>` Never Held Across `.await` or `spawn_blocking` (`crates/aetherd/src/daemon.rs`)**:
    *   All 52 `lock_kernel` / `kernel.lock()` acquisition sites were individually audited; every guard is scoped inside synchronous blocks or dropped before any `.await` or `spawn_blocking`.
3.  **x86_64 cBPF Seccomp Program & Subprocess Confinement (`crates/aether-sandbox/src/{seccomp.rs, cgroup.rs, bwrap.rs}`)**:
    *   Exact 53-instruction (424-byte) cBPF filter verified: `AUDIT_ARCH_X86_64 = 0xC000_003E`, `X32_SYSCALL_BIT = 0x4000_0000` (`SECCOMP_RET_KILL_PROCESS`), exact jump offsets (`[1]` `jt=1, jf=0`; `[4]` `jt=0, jf=1`; `[6+i]` `jt=(45-i) as u8, jf=0`), and all 45 denied syscall numbers verified 45/45 against host `/usr/include/asm/unistd_64.h` with 0 mismatches.
    *   Dynamic `pipe2(O_CLOEXEC)` -> `--seccomp <raw_fd>` + `libc::fcntl(fd, F_SETFD, 0)` in `pre_exec` (no hardcoded `dup2(..., 3)`), `OwnedFd` kept alive strictly past `cmd.spawn()`.
    *   `--unshare-all --unshare-user --disable-userns --cap-drop ALL`, `RLIMIT_NOFILE = 256`, `RLIMIT_FSIZE = 67_108_864`, and `systemd-run --user --scope --quiet --collect --unit aether-sbx-<uuid> -p TasksMax=... -p MemoryMax=... -p MemorySwapMax=0 [-p CPUQuota=...%] -- ...` all exact.
    *   Composed startup probe (`probe_sandbox_capabilities`) verifies `openat2`, `bwrap`, `bwrap --seccomp`, and composed `systemd-run --user --scope ... -- bwrap ... --seccomp <fd>` inside `spawn_blocking` at daemon boot.
4.  **SSRF Defenses (Except `B1` Error Classification) (`crates/aetherd/src/net.rs`, `crates/aether-kernel/src/cap.rs`)**:
    *   Single shared `reqwest::Client` built with `.no_proxy()`, `.redirect(Policy::none())`, no compression features (`Cargo.toml`), and `SsrfSafeResolver` (`5s` DNS timeout, validates every resolved IP, preserves dual-stack fallback).
    *   All 15 IPv4 non-global CIDRs and strict IPv6 `2000::/3` global-unicast allowlist (excluding `2001::/32`, `2001:db8::/32`, `2002::/16`, `3fff::/20`, plus explicit checks for `::1`, `::`, `::ffff:0:0/96`, `::/96`, `64:ff9b::/96`) verified.
    *   Literal IP check runs before `client.execute`; URL userinfo and `Host` header overrides rejected; manual redirects capped at `5` hops, reject `https -> http` downgrades and missing/invalid `Location`, and strip `Authorization`/`Cookie` on cross-origin `(scheme, host, port)` changes; `net_ops` bounded to `8` permits; body capped at `min(cap.max_response_bytes, 512 KiB)`.
    *   `allow_loopback_net_for_tests` defaults to `false`, is hardcoded `false` in `aetherd/src/main.rs:371`, and is never exposed via CLI flags, env vars, or `FileConfig` (`#[serde(deny_unknown_fields)]`).
    *   `validate_net_host` rejects wildcards, trailing dots, brackets, and non-canonical decimal/octal/hex/shorthand IPv4 aliases.
5.  **Protocol Versioning (`crates/aether-proto`, `crates/aetherd/src/daemon.rs:753-795`)**:
    *   `PROTOCOL_VERSION = 2`, legacy default `1`, two-phase `RawRequestHeader` version check before deserializing `SyscallRequest` (rejecting `0` or `> 2` with `UnsupportedProtocolVersion` and closing the connection), unit `AuditVerify` preserved alongside `AuditVerifyTip`.
6.  **`DelegateGoldfish` & `SemFsWrite` (`crates/aether-kernel`, `crates/aetherd/src/daemon.rs`)**:
    *   Goldfish read-only invariant (`FsRead | SemFsQuery | Infer | Net` only; `FsWrite | Exec | SemFsWrite | Delegate` rejected), `Delegate.allow_roles` restricted to non-empty `[Goldfish]`.
    *   `DelegateGoldfish` checks parent `Ready`/`WaitingTool` state, `Delegate` cap, and `active_children_count < max_children` inside `ctx.mutation_lock`; reuses parent's `TurnGate` permit when nested (`acquire_turn_gate = !nested`); propagates `delegate_cap_token` + parent `turn_token`; clamps tool `max_steps` to `1..=16`; unconditionally terminates child, revokes caps, purges `vcm:<child>/*`, and refunds unused budget idempotently.
    *   `SemFsWrite` canonicalized via `open_dir_path_nosymlink` and checked against `protected_paths`; `semfs_index` requires both active `FsRead` and `SemFsWrite` and acquires `ctx.heavy_ops`.
7.  **SQLite Migrations & Audit Cryptography (`crates/aetherd/src/{migrations.rs, audit.rs}`)**:
    *   Single-source DDL in `migrations.rs`; read-only `check_existing_user_version_ro` rejects `< 0 || > 1` before opening WAL; `PRAGMA quick_check` fails closed on `state.db`/`audit.db` and warns on `semfs.db`; v0.1 (`user_version = 0`) migrates cleanly to `1`.
    *   Pure-Rust RFC 2104 HMAC-SHA256 verified against RFC 4231 test vectors (including >64-byte key); constant-time comparison; `verify_chain_sync` uses N3 `ValueRef` guards on every column of both `audit_events` and `audit_checkpoints`, fails closed on `hmac-sha256` without key and on `'sha256'` downgrade when key is loaded.
8.  **Config Security, Logging, Resilience & Event Streaming (`config.rs`, `main.rs`, `openai.rs`, `ipc.rs`, `vcm.rs`)**:
    *   `read_private_file_0600` opens with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` and unconditionally checks `fstat` (`is_file`, `uid == euid`, exact `0o600`), enforced for both `--config` and `--audit-hmac-key`.
    *   Strict `CLI > env > config > default` precedence in `aetherd/src/main.rs` with `Option<T>` Clap fields and logging initialized post-config; zero-dep single-line JSON formatter; `api_key` redacted in `ProviderConfig::Debug`.
    *   `OpenAiCompatProvider` retries `429`/`502`/`503`/`504` + connect/timeout up to 3x with capped integer `Retry-After` / jittered exponential backoff; `CircuitBreaker` (`5` failures, `30s` cooldown) ignores non-429 `4xx`, uses RAII `ProbeGuard` on `HalfOpen`, and exposes `is_circuit_open()` (forwarded by `CassetteProvider`).
    *   `SubscribeEvents` caps `wait_ms` at `25_000 ms`, pins and enables `Notify::notified()` before checking `events_after`, and `handle_ask_inner` publishes all 5 turn lifecycle events (`TurnStarted`, `StepCompleted`, `ToolStarted`, `ToolCompleted`, `TurnCompleted`).
    *   In-memory token calibration (`chars_per_token_milli`, `[1000, 8000]`, EMA `alpha = 0.25`) includes serialized `req.tools` in `prompt_chars >= 200`, runs only on `provider.name() == "openai"`, and leaves `DeterministicProvider`/`CassetteProvider` pinned at `4000`.
9.  **v0.1 Drift Closures (`N2`, `N3`, `N4`, `N6`, `N7`, `N8`)**:
    *   `N2` (`ensure_dir_0700` via `open_dir_path_nosymlink`, canonical `sun_path <= 107`, `0o600` socket), `N3` (`ValueRef` on `audit_events` + `audit_checkpoints`), `N4` (surviving ancestor refund walk in `sched.rs` + `daemon.rs`), `N6` (`files_skipped <= files_scanned` in `semfs.rs`), `N7` (`exec.workdir` `validate_abs_path` in `cap.rs`), and `N8` (two-phase `prepare_append_history` -> SQLite -> `commit_append_history`) are cleanly closed. (`N5` cancels `bwrap` promptly, with follow-up finding `M4` for Zone 1 tool-group completeness.)
10. **CLI, Prometheus, `doctor` & Systemd Unit (`crates/aether-cli`, `deploy/aetherd.service`)**:
    *   All v1.0 subcommands, `SingleScopeArgs` Clap group/modifier rules, exit codes (`0`/`1`/`2`/`3`/`4`), `DoctorReport` JSON schema (reusing `aether-sandbox::probe_sandbox_capabilities`), and all 25 `aether_*` Prometheus series names and `# TYPE`s match the spec verbatim.
    *   `deploy/aetherd.service` is a valid `systemd --user` unit (`UMask=0077`, `Restart=on-failure`, `RestartSec=3`, `TimeoutStopSec=15`, `KillSignal=SIGTERM`, `LimitNOFILE=4096`, `MemoryMax=512M`, `EnvironmentFile=-%h/.config/aetheros/env`, `WantedBy=default.target`).
