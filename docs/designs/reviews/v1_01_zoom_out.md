# AetherOS v1.0 Zoom-Out & Inventive Catalyst (TRIZ) Review

*   **Reviewer:** `goldfish-zoom` (fresh-context Goldfish reviewer — EGM `egm-zoom-out` + `egm-inventive-catalyst`)
*   **Date:** 2026-12-31
*   **Reviewed Documents:**
    *   `docs/designs/aether-os-v1.md`
    *   `docs/designs/aether-os-v1-brief.md`
*   **Codebase Baseline Verified:** `Cargo.toml`, `Cargo.lock`, `README.md`, `crates/aether-proto`, `crates/aether-sandbox`, `crates/aether-kernel`, `crates/aetherd`, `crates/aether-cli`, `docs/designs/reviews/06_drift_report.md`

---

## Executive Summary

**Context Sufficiency (Zoom-Out Standard §0):** **PASS.** Both `aether-os-v1-brief.md` and `aether-os-v1.md` clearly define the v0.1 baseline, host-verified assumptions, seven production pillars, CUJs 6–10, and the zero-new-external-dependency constraint.

**High-Altitude Verdict:** **NEEDS REVISION BEFORE IMPLEMENTATION.** The foundational direction (closing `N2`–`N8`, adding cBPF seccomp + cgroup v2, brokered read-only `HttpFetch`, atomic `DelegateGoldfish`, and inference resilience while preserving the 5-crate workspace and `Mutex<Kernel>` discipline) is sound. However, the specification currently contains **3 Blockers** (a monotonic clock-rollback guard that freezes active capability expiration, fail-open/bypassable audit checkpoints, and a `systemd` unit that contradicts `systemd-run --user --scope`), **7 Majors** (including `aether-cli` duplicating `aether-sandbox` probing with `unsafe`/`libc`, brittle per-hop `reqwest::Client` rebuilds despite `reqwest 0.13.6` supporting `ClientBuilder::dns_resolver`, unprobed `systemd-run` + FD-3 tunneling, speculative YAGNI scopes/calibration, nested cancellation/circuit-breaker wedging bugs, and inconsistent backups), and **4 Nits** (altitude drops into code-level weeds, avoidable VCM prepare/commit duplication, UDS-only Prometheus YAGNI, and config secret hygiene).

| Severity | Count |
| :--- | :---: |
| **Blocker** | **3** |
| **Major** | **7** |
| **Nit** | **4** |

---

## Blockers

### [B1] Blocker — Monotonic Clock-Rollback Guard Freezes Active Capability Expiration for the Entire Rollback Window
*   **Lens:** Inventive Catalyst (TRIZ Contradiction) + Zoom-Out (Unnecessary Lock Coupling)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 3 (*Monotonic Clock-Rollback Guard*, lines 328–333); `docs/designs/aether-os-v1-brief.md` §1.3 & §2
*   **False Compromise / Contradiction:**
    *   *Contradiction*: Preventing already-expired capabilities from reviving on wall-clock rollback vs. ensuring currently active short-lived capabilities still expire on schedule.
    *   The spec clamps `effective_now_ms = max(wall_ms, self.last_seen_ms)` inside `Kernel::effective_now_ms(&mut self, wall_ms)`. If the host wall clock steps backward by 2 hours from `T` to `T - 7_200_000`, `effective_now_ms` returns the **frozen constant `T` for two full hours** until the wall clock catches back up. Any active capability granted with a 60-second TTL (`expires_at_ms = T + 30_000`) will satisfy `T < T + 30_000` and **never expire for two hours**.
    *   Secondary coupling: Requiring `Kernel::effective_now_ms(&mut self)` turns every read-only timestamp lookup in `aetherd` into a mutable `Mutex<Kernel>` lock acquisition and couples `StateStore::save_last_seen_ms` into every state-mutating write path.
    *   Additionally, any minor 1 ms NTP backward step permanently latches `clock_rollback_detected = true` with no skew tolerance.
*   **Proposed Resolution (TRIZ *Extraction* + *Dynamics*):**
    *   Extract a small lock-free `MonotonicClock` anchored once at startup using the `start_instant: std::time::Instant` already present on `DaemonCtx` (`crates/aetherd/src/daemon.rs:122`):
        1. At boot, set `boot_effective_ms = max(boot_wall_ms, persisted_last_seen_ms)`.
        2. At runtime, compute `monotonic_ms = boot_effective_ms + start_instant.elapsed().as_millis() as i64` and advance an `AtomicI64` watermark with `max(wall_ms, monotonic_ms)` (updating the monotonic offset whenever `wall_ms` jumps forward, e.g., across laptop suspend/resume).
        3. Trigger `ClockRollbackDetected` only when `wall_ms + ROLLBACK_SKEW_TOLERANCE_MS < watermark` (e.g., `1000 ms`) so sub-second NTP adjustments do not false-trigger.
    *   Result: Expired capabilities cannot revive across restarts or rollbacks, active short-lived capabilities still expire at real 1 s/s elapsed time during a rollback, and time reads require zero `Mutex<Kernel>` locking. Persist `last_seen_ms` only on startup, inside `StateStore::with_tx` (piggybacked on existing transactions), and on shutdown.
*   **Secondary Liabilities:** `std::time::Instant` uses `CLOCK_MONOTONIC` on Linux (does not advance during S3 suspend), which is handled cleanly because `wall_ms` jumps forward on resume and advances the watermark via `max(wall_ms, monotonic_ms)`.

---

### [B2] Blocker — Audit Checkpoints Fail Open Without `--audit-hmac-key` and Are Vulnerable to Same-DB Deletion/Downgrade
*   **Lens:** Inventive Catalyst (TRIZ Security Contradiction) + Zoom-Out §2 (YAGNI / Security Honesty)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 6 (*Audit Checkpointing & JSONL Export*, lines 486–497); CUJ 9 (lines 82–85); `docs/designs/aether-os-v1-brief.md` §2
*   **False Compromise / Contradiction:**
    *   *Contradiction*: Making `AuditCheckpoint` work out-of-the-box without key setup vs. guaranteeing fail-closed cryptographic tamper anchoring.
    *   The spec stores `audit_checkpoints` inside the **same `audit.db` SQLite file** as `audit_events` and specifies (line 497): *"verifies `anchor_hex` (`sha256` always; `hmac-sha256` whenever `hmac_key` is loaded)."*
    *   This creates three concrete fail-open holes that contradict `aether-os-v1-brief.md` §2 (*"Fail closed everywhere"*):
        1. **Silent HMAC skip:** Restarting `aetherd` without `--audit-hmac-key` skips verifying existing `hmac-sha256` checkpoints and returns `AuditVerifyResult { valid: true }`.
        2. **Algorithm downgrade:** An attacker with write access to `audit.db` can rewrite `audit_events`, update `audit_checkpoints` to `anchor_alg = 'sha256'` with a recomputed unkeyed SHA-256 digest, and pass `verify_chain_sync` even when `hmac_key` IS loaded.
        3. **Silent checkpoint deletion:** Deleting all rows from `audit_checkpoints` yields `valid: true`; unkeyed `'sha256'` checkpoints stored inside `audit.db` provide zero security beyond the existing `audit_events` SHA-256 chain.
*   **Proposed Resolution (TRIZ *Beforehand Cushioning* / Clean Boundary):**
    1. **Fail closed on missing key:** If `audit_checkpoints` contains any `'hmac-sha256'` row while `hmac_key` is `None`, `verify_chain_sync` MUST return `AuditVerifyResult { valid: false, reason: Some("hmac key required to verify hmac-sha256 checkpoints"), .. }`.
    2. **Prevent downgrade:** When `hmac_key` is configured, reject any `'sha256'` checkpoint downgrade (or simplify v1.0 by requiring `--audit-hmac-key` for `AuditCheckpoint` and dropping unkeyed same-DB `'sha256'` checkpoints altogether).
    3. **Out-of-band anchor verification:** Support optional `expected_tip: Option<(i64, String)>` on `AuditVerify` (CLI: `aether audit verify --expected-tip <seq>:<hash>`) so an operator who archives a checkpoint receipt outside `audit.db` can detect full chain rewrites and `DELETE FROM audit_checkpoints`.
*   **Secondary Liabilities:** Requiring `--audit-hmac-key` to verify HMAC-anchored databases means operators must preserve the key file across daemon restarts (which is inherently required for any MAC-based tamper anchor).

---

### [B3] Blocker — `deploy/aetherd.service` Hardening Directives Contradict `systemd-run --user --scope`
*   **Lens:** Inventive Catalyst (TRIZ System Contradiction)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 2 (lines 215–230) vs. Pillar 7 (*Production CLI, Diagnostics & Systemd Deployment*, line 521)
*   **False Compromise / Contradiction:**
    *   *Contradiction*: System-service mount-namespace hardening vs. unprivileged `systemd-run --user --scope` cgroup v2 delegation.
    *   Pillar 2 spawns sandbox scopes via `systemd-run --user --scope`, which requires running inside a `systemd --user` session with `DBUS_SESSION_BUS_ADDRESS` and `XDG_RUNTIME_DIR`.
    *   Pillar 7 (line 521) specifies `deploy/aetherd.service` with `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=no`, and `PrivateDevices=no`, without clarifying whether it is a system unit or a user unit:
        *   If installed as a **system unit** (`/etc/systemd/system/aetherd.service`), there is no user D-Bus session and `systemd-run --user --scope` fails (silently disabling cgroup limits under `CgroupMode::Auto` or failing boot under `CgroupMode::Required`).
        *   If installed as a **`systemd --user` unit** (`~/.config/systemd/user/aetherd.service`), `ProtectKernelTunables=yes` and `ProtectKernelModules=yes` require `CAP_SYS_ADMIN` to construct read-only mount namespaces and either fail unit startup (`status=226/NAMESPACE`) or do not apply to unprivileged user managers.
*   **Proposed Resolution:**
    *   Explicitly target `deploy/aetherd.service` as a **`systemd --user` unit** (`~/.config/systemd/user/aetherd.service`, `[Install] WantedBy=default.target`), matching the workstation single-user scope and `systemd-run --user --scope`.
    *   Retain only user-unit-supported hardening and resource directives (`UMask=0077`, `Restart=on-failure`, `RestartSec=3`, `TimeoutStopSec=15`, `KillSignal=SIGTERM`, `LimitNOFILE=4096`, `MemoryMax=512M`) and remove `CAP_SYS_ADMIN`-only system directives (`ProtectKernelTunables`, `ProtectKernelModules`, `ProtectControlGroups`, `PrivateDevices`). Verify with `systemd-analyze --user verify deploy/aetherd.service`.
*   **Secondary Liabilities:** The daemon process itself relies on unprivileged UID isolation + `UMask=0077` rather than systemd mount-namespace directives, while untrusted agent code remains isolated inside `bwrap --unshare-all --seccomp 3` + transient user cgroup scopes.

---

## Majors

### [M1] Major — `aether doctor` Reinvents Sandbox Probing With `unsafe`/`libc` in `aether-cli` Instead of Reusing `aether-sandbox`
*   **Lens:** Zoom-Out Standard §4 (*Leverage Existing / Codebase Reuse*)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — §Workspace Layout (line 117), §Workspace & Crate Dependency Plan (line 536), §Updated CLI Subcommands (`doctor`, line 673)
*   **Simplicity & Reuse Rationale:**
    *   To avoid adding `aether-sandbox` to `crates/aether-cli/Cargo.toml`, the spec adds `libc.workspace = true` to `aether-cli` and re-implements `SYS_openat2`, `bwrap`, `seccomp`, and `systemd-run` probes inside `aether-cli`.
    *   This introduces `unsafe` syscall FFI into what `README.md` designates as a thin CLI binary, AND creates an impossible duplication trap: line 673 requires `aether doctor` to run a local `SECCOMP` host check, which cannot genuinely test `bwrap --seccomp 3` without duplicating the 37-instruction cBPF `SockFilter`, `pipe2(O_CLOEXEC)`, and `pre_exec` `dup2(fd, 3)` code from `crates/aether-sandbox/src/seccomp.rs`!
    *   Meanwhile, `aether-sandbox` is already a leaf crate with **zero workspace dependencies** (`aether-sandbox -> (none)`). Adding `aether-sandbox.workspace = true` to `aether-cli` preserves a strictly acyclic 5-crate DAG (`aether-cli -> aether-proto, aether-sandbox`) and adds zero external crates.
*   **Concrete Fix:** Replace `libc.workspace = true` in `crates/aether-cli/Cargo.toml` with `aether-sandbox.workspace = true`. Have `aether doctor` directly call `aether_sandbox::probe_sandbox_capabilities(...)` so `doctor` and `aetherd` share a single source of truth with zero `unsafe` code in `aether-cli`.

---

### [M2] Major — `HttpFetch` Uses Brittle Per-Hop `reqwest::Client` Rebuilds, Breaks Dual-Stack Hosts, Contradicts Itself on IPv6 Allowlists, Leaks Headers Across Redirects, and Embeds a Test Bypass in Production `DaemonConfig`
*   **Lens:** Inventive Catalyst (TRIZ *Intermediary* + *Preliminary Action*) + Zoom-Out §4 (*Identify Anti-Patterns*)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 3 (line 316), Pillar 4 (*Brokered SSRF-Proof `HttpFetch`*, lines 344–382), CUJ 7 (lines 67–70)
*   **False Compromises & Defects:**
    1. **Per-hop `Client::builder().build()` (line 376):** Rebuilding a brand new `reqwest::Client` on every hop of every request reloads TLS root certificates and destroys connection/TLS session pooling solely to call `.resolve(host, pinned_addr)`. Inspection of the locked `reqwest 0.13.6` crate (`Cargo.lock`) confirms it exposes **both** `ClientBuilder::dns_resolver(Arc<dyn reqwest::dns::Resolve>)` and `ClientBuilder::resolve_to_addrs(domain, &[SocketAddr])`.
    2. **Single-IP pinning breaks dual-stack connectivity (line 376):** Selecting only the *first* `SocketAddr` fails on dual-stack hosts when DNS returns an unreachable AAAA record before a reachable A record (standard RFC 6724 order on IPv4-only networks).
    3. **IPv6 allowlist self-contradiction (line 316):** `validate_scope_structure` states *"ASCII hostname/IP without wildcards (`*`), whitespace, `/`, `:`, or NUL"* — banning `:` makes IPv6 literals impossible despite claiming to support IPs.
    4. **Cross-origin redirect header leakage (lines 374 & 378):** Looping redirects back to step 1 without stripping sensitive custom headers (`authorization`, `cookie`) leaks credentials across origins whenever both hosts appear in `allowed_hosts`.
    5. **Test-only security bypass in production `DaemonConfig` (line 382):** Adding `pub allow_loopback_net_for_tests: bool` to production `DaemonConfig` and threading `allow_loopback: bool` through `is_blocked_ip` ships a live SSRF-bypass toggle in production library code.
*   **Proposed Resolution (TRIZ *Intermediary* + *Preliminary Action*):**
    *   Construct **one** shared `reqwest::Client` on `DaemonCtx` at startup with `.redirect(Policy::none()).dns_resolver(Arc::new(SsrfSafeResolver))` (`SsrfSafeResolver` resolves via `tokio::net::lookup_host`, rejects if **any** IP matches `is_blocked_ip`, and returns **all** validated `SocketAddr`s to preserve dual-stack fallback). Pre-check literal IP URLs (`Host::Ipv4` / `Host::Ipv6`) against `is_blocked_ip` before calling `reqwest` (since `reqwest` skips `dns_resolver` for literal IPs), and read the actual connected peer IP for audit logging from `resp.remote_addr()`.
    *   Strip `authorization` and `cookie` headers whenever a redirect changes `(scheme, host, port)`.
    *   Clarify line 316 explicitly: either DNS hostnames + IPv4 literals only (removing the misleading "IP" implication for IPv6), or accept bracketed/canonical IPv6 literals normalized consistently with `reqwest::Url::host_str()`.
    *   Gate loopback-net test mode behind a Cargo feature (`test-loopback-net`, enabled only in `[dev-dependencies]`) so release binaries cannot even compile the SSRF bypass.
*   **Secondary Liabilities:** Implementing `reqwest::dns::Resolve` adds ~35 lines of trait boilerplate in `net.rs`, and literal IP URLs must be explicitly checked before `client.execute(...)`.

---

### [M3] Major — Per-Exec `probe_cgroup_v2` Overhead and Unprobed `systemd-run --scope` + `bwrap --seccomp 3` Composition
*   **Lens:** Inventive Catalyst (TRIZ *Preliminary Action*) + Zoom-Out (Performance & Fragility)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — §Verified Host Baseline (line 34), Pillar 2 (lines 193–230); `docs/designs/aether-os-v1-brief.md` §4.1
*   **False Compromise / Contradiction:**
    1. **Per-exec re-probing (lines 223–224):** Specifying that `CgroupMode::Required` and `CgroupMode::Auto` check `probe_cgroup_v2(&spec.systemd_run_bin)` inside `run_sandboxed` spawns an extra `systemd-run --user --scope --quiet --collect -p TasksMax=16 -- /usr/bin/true` probe subprocess (with D-Bus roundtrip and 5 s timeout) on **every single `Exec` invocation**.
    2. **Split startup probes miss the actual brittle seam (lines 226–230):** `probe_sandbox_capabilities` tests `bwrap --seccomp 3` *without* `systemd-run` and tests `systemd-run` *without* `bwrap --seccomp 3`. Yet the core fragility in §4.1 of the Concepts Brief is tunneling pipe FD 3 (`FD_CLOEXEC` cleared) and `RLIMIT_NOFILE`/`RLIMIT_FSIZE` *through* `systemd-run --user --scope` into `bwrap` — an undocumented internal behavior of `systemd-run`. If a future systemd update closes non-stdio FDs in scope mode, both split probes pass while every real `Exec` fails with `EBADF`.
    3. **Orphan scope risk on early cancel:** Killing only the direct child PID on timeout/cancel does not explicitly stop the transient scope unit if cancelled mid-setup.
*   **Proposed Resolution (TRIZ *Preliminary Action*):**
    *   Resolve `CgroupMode::Auto` **once at daemon startup** via `probe_sandbox_capabilities` and pass the resolved mode (`use_cgroup: bool` or `Required`/`Disabled`) in `BwrapSpec` — never run `probe_cgroup_v2` per `Exec`.
    *   When both seccomp and cgroup v2 are probed at startup, probe the **actual composed invocation** (`systemd-run --user --scope ... -- bwrap ... --seccomp 3 -- /usr/bin/true` with `pre_exec` FD-3 `dup2` + `setrlimit`) so FD-3 inheritance and rlimit survival are verified end-to-end before accepting traffic.
    *   Explicitly record the secondary liability in the spec: FD-3 inheritance across `systemd-run --scope` is an empirically verified systemd behavior, not a POSIX/systemd ABI guarantee, which is why the composed startup probe is mandatory.
*   **Secondary Liabilities:** If `systemd --user` stops or starts *after* `aetherd` boots, `CgroupMode::Auto` will keep the startup-resolved state until daemon restart (acceptable and far safer than silent mid-flight downgrade or per-exec probe latency).

---

### [M4] Major — Speculative YAGNI Scope Bloat: `CapabilityScope::SemFsWrite`, Ungated `semfs_index` Tool, and Dead `Delegate.allow_roles`
*   **Lens:** Zoom-Out Standard §2 (*YAGNI*) & §3 (*Right Placement*)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 3 (lines 306–326), Pillar 4 (lines 387–388, 403–404), Pillar 7 (line 679), Offline Verification Matrix (lines 724–741)
*   **Simplicity & YAGNI Rationale:**
    1. **`CapabilityScope::SemFsWrite` & `semfs_index` tool:** Neither appears in **any** CUJ (CUJs 6–10) nor in **any** Offline Verification Matrix gate (lines 724–741). `SyscallRequest::SemFsIndex` remains an operator-only syscall (no `agent_id`/`cap_id`). Adding a new `CapabilityScope` variant, CLI flag (`--semfs-write`), and LLM tool (`semfs_index`) solely so an agent can trigger a synchronous full-directory crawl introduces:
        *   An authorization asymmetry: `semfs_index` reads files on disk without requiring `FsRead { root }`!
        *   A DoS vector: `SemFsStore::index_directory` (`crates/aetherd/src/daemon.rs:1663`) does not acquire `heavy_ops` and is not cancellable, so an agent calling `semfs_index` on a large tree stalls `Ask` and cannot be preempted by `PauseAgent`.
    2. **`Delegate.allow_roles: Vec<AgentRole>`:** Pure speculative dead schema. The only delegation syscall/tool in v1.0 is `DelegateGoldfish` (hardcoded to `AgentRole::Goldfish`), `SpawnAgent` does not consult `Delegate`, and the CLI (`--delegate-max-children`, `--delegate-max-budget`, line 679) does not even expose an `allow_roles` flag. Granting `Delegate { allow_roles: [Elephant], .. }` passes validation yet authorizes nothing.
*   **Concrete Fix:**
    *   **Remove `CapabilityScope::SemFsWrite`, `--semfs-write`, and the `semfs_index` LLM tool from v1.0.** Operators already run `aether semfs index` (and if live workspace updates are ever desired later, incremental single-file re-indexing on `FsWrite` is cleaner than a new capability scope).
    *   **Simplify `CapabilityScope::Delegate`** to `Delegate { max_children: u32, max_child_budget: u64 }` (explicitly Goldfish-only in v1.0). Add role lists only if Elephant-to-Elephant delegation is actually designed and wired in a future version.

---

### [M5] Major — Nested `DelegateGoldfish` Ignores Parent `PauseAgent` Cancellation, `CircuitBreaker::HalfOpen` Can Permanently Wedge on Cancellation, and `InferenceProvider` Lacks a Circuit-Status Hook
*   **Lens:** Inventive Catalyst (TRIZ *Unhandled Failure Potential* & *Beforehand Cushioning*)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 4 (lines 390–395), Pillar 5 (lines 414–422), Pillar 6 (line 516)
*   **False Compromises & Unhandled Failure Modes:**
    1. **Parent cancellation dropped across nested `delegate_goldfish` (lines 391–393):** When an Elephant runs `delegate_goldfish` inside `Ask`, `PauseAgent(elephant_id)` cancels the Elephant's `turn_token` — not the child Goldfish's `turn_token` or `cap_root_token`. The child Goldfish continues running inference and burning escrowed tokens while its parent is `Paused` (recreating the exact `N5` bug class one abstraction layer higher).
    2. **`CircuitBreaker::HalfOpen` permanent wedging on future drop (lines 414 & 420–421):** Line 414 relies on `tokio::select!` dropping `ctx.provider.complete(req)` to cancel in-flight retries. If the single allowed `HalfOpen` probe future is cancelled mid-flight by `PauseAgent`/`KillAgent`/shutdown, without an RAII drop guard resetting the `HalfOpen` probe flag back to `Open`, the circuit breaker remains **permanently stuck rejecting all concurrent and future requests across every agent**.
    3. **`DaemonHealth` vs. `Arc<dyn InferenceProvider>` gap (lines 422 & 516):** `DaemonCtx` holds `provider: Arc<dyn InferenceProvider>` (which can be wrapped in `CassetteProvider`), yet `is_circuit_open(&self) -> bool` is only placed on `OpenAiCompatProvider`, with no trait method on `InferenceProvider` for `DaemonHealth` to query cleanly.
*   **Proposed Resolution:**
    *   Pass `parent_cancel: Option<&CancellationToken>` into `handle_ask_inner` (combined with the child's `turn_token` and `ctx.shutdown`) so `PauseAgent`/`KillAgent` on the parent Elephant immediately cancels and cleans up the delegated Goldfish. (Note: mutual async recursion `handle_ask_inner -> run_ask_tool -> handle_ask_inner` will also require `Box::pin`).
    *   Track `HalfOpen { probe_in_flight: bool }` with a ~15-line RAII `ProbeGuard` whose `Drop` transitions `HalfOpen` back to `Open` (or clears `probe_in_flight`) if the probe future is dropped before completing.
    *   Add a defaulted `fn is_circuit_open(&self) -> bool { false }` to `InferenceProvider` (forwarded by `CassetteProvider`), avoiding downcasting or duplicate provider references on `DaemonCtx`.
*   **Secondary Liabilities:** Minor RAII guard complexity in `openai.rs`; `Box::pin` heap allocation on nested `delegate_goldfish` calls (negligible compared to LLM network latency).

---

### [M6] Major — Persisted Per-Agent Adaptive Token Calibration (`chars_per_token_milli`) Is Premature YAGNI Bloat and Mathematically Biased by Tool-Schema Overhead
*   **Lens:** Zoom-Out Standard §2 (*YAGNI / Premature Optimization*) + Technical Accuracy
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 3 (*Per-Agent Adaptive Token-Estimation Calibration*, lines 335–340), Pillar 6 (lines 455–457), §Authoritative v1.0 Protocol Additions (line 650); `docs/designs/aether-os-v1-brief.md` §4.3
*   **Simplicity & Technical Rationale:**
    *   `VcmManager` already reserves a 12% safety margin (`effective_limit = 88%`, `crates/aether-kernel/src/vcm.rs:38`), and post-call accounting already charges exact LLM-reported `prompt_tokens + completion_tokens` (`crates/aetherd/src/daemon.rs:2199`).
    *   **Mathematical distortion:** Line 339 computes `observed = (prompt_chars * 1000) / actual_prompt_tokens`. However, OpenAI's `usage.prompt_tokens` includes all 7 JSON tool definitions (`ask_tool_definitions()`, ~400+ tokens) and chat-template framing sent on every call. On a short 40-char user prompt, `prompt_chars / actual_prompt_tokens` drops to `~0.1`, clamping `observed` to `1000` (`1.0 char/token` — 4× pessimistic) and driving premature Zone 1 evictions and false pre-flight budget preemptions!
    *   Yet this unproven heuristic is the **only** reason `migrate_state_db` executes `ALTER TABLE agents ADD COLUMN chars_per_token_milli`, adds a field to `VcmInspectInfo`, and writes extra SQLite updates per inference step.
*   **Concrete Fix:**
    *   **Recommended (YAGNI cut):** Remove per-agent persisted `chars_per_token_milli` from v1.0 (keep `ceil(chars / 4)` + 12% headroom; if needed later, expose a single static daemon config value). This eliminates the `ALTER TABLE agents` migration, keeps `VcmInspectInfo` unchanged, and removes per-step DB writes.
    *   **Alternative (if retained):** Keep `chars_per_token_milli` strictly in-memory on `AgentVcm` (zero schema migration, zero protocol change, zero DB writes) and include serialized `tools` JSON characters in `prompt_chars` (or calibrate only when `prompt_chars >= 2000` to amortize fixed tool-schema overhead).

---

### [M7] Major — `DaemonBackup` Lacks Cross-DB Snapshot Consistency, Blocks Synchronously on Rebuildable `semfs.db`, and `migrations.rs` Duplicates Canonical DDL
*   **Lens:** Inventive Catalyst (TRIZ *Cheap Dispensables* + Consistency) + Zoom-Out §4 (*Single Source of Truth*)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 6 (*SQLite Migrations & Integrity Checks*, lines 441–485)
*   **False Compromises & Structural Issues:**
    1. **Cross-DB snapshot skew (lines 478–485):** `DaemonBackup` runs `VACUUM INTO ?1` sequentially across `state.db`, `audit.db`, and `semfs.db` without holding `ctx.mutation_lock`. Any `SpawnAgent`/`KillAgent`/`CapRevoke` committing between `state.db` and `audit.db` snapshots produces an inconsistent backup where `audit.db` records mutations absent from `state.db`.
    2. **Treating rebuildable `semfs.db` as critical synchronous state:** Running `PRAGMA quick_check` on `semfs.db` on every boot (line 445) and synchronous `VACUUM INTO` on `semfs.db` inside `DaemonBackup` (without acquiring `heavy_ops`) blocks startup and UDS requests linearly with workspace corpus size, even though `semfs.db` is a disposable/rebuildable index (TRIZ *Cheap Dispensables*).
    3. **Future-version mutation ordering & DDL duplication:** `open_sqlite_0600` (`crates/aetherd/src/lib.rs:133`) mutates `PRAGMA journal_mode = WAL` and file permissions *before* `migrate_*_db` checks `PRAGMA user_version > CURRENT`. Additionally, keeping base `CREATE TABLE` DDL in both `migrations.rs` and `state.rs`/`audit.rs`/`semfs.rs` invites schema drift.
*   **Proposed Resolution:**
    *   Acquire `ctx.mutation_lock` (and flush `audit`) around the `state.db` + `audit.db` `VACUUM INTO` pair for a causally consistent control-plane cut, and acquire `heavy_ops` before snapshotting `semfs.db` (or make `semfs.db` backup opt-in since it can be regenerated cleanly via `aether semfs index`).
    *   Check `PRAGMA user_version` in read-only mode (or before `PRAGMA journal_mode = WAL`) on existing DB files so v1.0 never mutates a future v2.0 DB before rejecting it.
    *   Move all canonical DDL (`STATE_SCHEMA`, `AUDIT_SCHEMA`, `SEMFS_SCHEMA`) into `migrations.rs` as the single source of truth, and treat `semfs.db` `quick_check` failure as recoverable (warn + recommend rebuild) rather than bricking daemon startup.
*   **Secondary Liabilities:** Holding `mutation_lock` during `state.db` + `audit.db` `VACUUM INTO` briefly pauses control-plane mutations for the duration of those two small snapshots (typically milliseconds on a workstation).

---

## Nits

### [N1] Nit — Technical Architecture Leaks Low-Level Implementation Weeds (Zoom-Out Standard §3 Violation)
*   **Lens:** Zoom-Out Standard §3 (*Anti-Weeds / Altitude Control*)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 1 (line 125), Pillar 2 (lines 133–191), Pillar 3 (lines 338–339), Pillar 4 (lines 355–370), Pillar 5 (lines 413, 429), Pillar 6 (lines 488–491)
*   **Simplicity Rationale:** High-altitude Technical Architecture sections drop repeatedly into line-by-line code implementation details that belong in source files/tests rather than an architectural specification:
    *   Raw cBPF instruction indices `[0]..[36]`, hex opcodes (`0x20`, `0x15`, `0x06`), and jump offset expressions `jt: (N - i) as u8` (lines 148–186).
    *   Inline Rust snippets: `while let Some(pid) = anc { ... }` (line 125), IPv4/IPv6 bitmask arithmetic `(o[1] & 0xC0) == 64` / `(seg[0] & 0xFE00) == 0xFC00` (lines 355–370), `Uuid::new_v4().as_bytes()[0] * (base / 4) / 255` (line 413), `tokio::pin!(notified); notified.as_mut().enable();` (line 429), and RFC 2104 XOR padding pseudocode (line 491).
*   **Concrete Fix:** Replace inline code expressions with crisp architectural invariants (e.g., CIDR notation `100.64.0.0/10`, `fc00::/7`, "RFC 2104 HMAC-SHA256 verified against RFC 4231 vectors", "x86_64 cBPF denylist returning `EPERM` for the 31 syscalls and `SECCOMP_RET_KILL_PROCESS` on non-x86_64 arch", "register `Notify` waiter before reading event ring").

---

### [N2] Nit — `N8` Two-Phase `prepare_append_history` / `commit_append_history` Risks Duplicating Multi-Group Eviction Logic
*   **Lens:** Zoom-Out Standard §2 & §3 (*Minimalist Implementation*)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 1 (`N8`, line 129)
*   **Simplicity Rationale:** `VcmManager::append_history` (`crates/aether-kernel/src/vcm.rs:409–457`) iteratively evicts whole `tool_group_id` groups via `evict_lowest_zone1_group`. Implementing a non-mutating `prepare_append_history(&self, ...)` from scratch requires duplicating that iterative eviction simulation over a shadow set, risking subtle divergence between `prepare` and `commit`.
*   **Concrete Fix:** Because `AgentVcm` holds only ~10–50 pages in memory per agent, derive `Clone` on `AgentVcm` and have `prepare_append_history` clone that single agent's `AgentVcm`, run the **single existing** eviction + append logic on the clone, and return `PreparedVcmAppend { agent_id, expected_next_seq, updated_vcm, page, evicted }`. `commit_append_history` simply verifies `expected_next_seq` and swaps `updated_vcm` in — zero duplicated eviction logic, guaranteed parity.

---

### [N3] Nit — Prometheus Text Formatter (`--prometheus`) and Duplicated Fields Across Three Status/Health/Metrics RPCs
*   **Lens:** Zoom-Out Standard §2 (*YAGNI*)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — §Non-Goals (line 49), Pillar 3 (lines 260–283), Pillar 6 (lines 512–516), Pillar 7 (lines 660–661, 670–671)
*   **Simplicity Rationale:** AetherOS is explicitly a UDS-only single-workstation daemon with no HTTP/TCP listener (Non-Goal line 49), so no Prometheus scraper can connect to it. Writing and testing a bespoke Prometheus exposition text serializer (`format_metrics_prometheus` with `# HELP`/`# TYPE` across 20+ series) when `aether --json daemon metrics` already provides full machine-readable output is speculative YAGNI. Separately, `DaemonStatus` (`Ping`), `HealthReport` (`DaemonHealth`), and `MetricsSnapshot` (`DaemonMetrics`) duplicate `version`, `uptime_ms`, `agent_count`, and `sandbox: SandboxCapabilities` across three endpoints.
*   **Concrete Fix:** Drop `--prometheus` / `format_metrics_prometheus` from v1.0 (rely on `--json` until an actual exporter exists), and have `HealthReport` embed `status: DaemonStatus` (or keep `sandbox` on `DaemonHealth` only) to avoid repeating identical fields across RPCs.

---

### [N4] Nit — `DaemonFileConfig` Permits Plaintext `llm_api_key` on Disk and Uses 18 Flat Unstructured Fields
*   **Lens:** Zoom-Out Standard §2 (*Simplicity*) & §4 (*Security Hygiene*)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 6 (*Config File & Structured Logging*, lines 502–506)
*   **Simplicity Rationale:** Accepting `llm_api_key` in a plain JSON config file encourages storing API secrets on disk (even with `0o600` checks) alongside the existing `AETHER_LLM_API_KEY` environment variable, and flattening all 18 options (`max_pids`, `memory_max_bytes`, `cpu_quota_percent`, etc.) into one struct adds tedious merge boilerplate in `main.rs` instead of mirroring `ResourceLimits`.
*   **Concrete Fix:** Keep `llm_api_key` environment-variable-only (consistent with v0.1's `AETHER_LLM_API_KEY` and `systemd` `EnvironmentFile=`) or read it from a dedicated key file, and group sandbox limits cleanly under a nested optional `resource_limits` block matching `aether-sandbox::ResourceLimits`.

---

## Summary of Recommended High-Leverage Simplifications

If the spec author applies just the top fixes before implementation, v1.0 becomes **both significantly simpler and strictly safer**:

1.  **Fix the 3 Blockers:** Use `Instant`-anchored lock-free `MonotonicClock` (`B1`), fail closed on missing HMAC keys / prevent checkpoint downgrade (`B2`), and make `deploy/aetherd.service` a valid `systemd --user` unit (`B3`).
2.  **Eliminate unnecessary reinvention & compromises:** Depend on `aether-sandbox` from `aether-cli` for `doctor` (`M1`), use one shared `reqwest::Client` with `ClientBuilder::dns_resolver(SsrfSafeResolver)` + dev-feature-gated loopback testing (`M2`), probe composed `systemd-run + bwrap --seccomp 3` once at startup (`M3`), and thread parent cancellation into nested `DelegateGoldfish` + add a `Drop` guard on `CircuitBreaker::HalfOpen` (`M5`).
3.  **Trim v1.0 YAGNI bloat:** Cut `SemFsWrite`/`semfs_index` and `Delegate.allow_roles` (`M4`), defer persisted `chars_per_token_milli` calibration (`M6`), make `DaemonBackup` consistent across `state.db` + `audit.db` while decoupling rebuildable `semfs.db` (`M7`), and drop `--prometheus` (`N3`).
