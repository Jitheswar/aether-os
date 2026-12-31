# AetherOS v1.0 Feature Range Audit — Design Critic, Comprehension & Structural Review

*   **Reviewer:** `goldfish-critic` (fresh-context Goldfish reviewer — EGM `egm-design` + `egm-comprehension` + `egm-structural`)
*   **Date:** 2026-12-31
*   **Target Document:** `docs/designs/aether-os-v1.md` (Feature Range: lines 1–524, prior to `## Detailed Implementation Plan`)
*   **Standards Applied:** `feature-spec-standard.md`, `design_critic.md`, `comprehension.md`, `structural.md`
*   **Baseline Reference:** `docs/designs/aether-os.md` (v0.1), `docs/designs/reviews/06_drift_report.md`

## Summary

| Severity | Count | Key Themes |
| :--- | :---: | :--- |
| **Blocker** | **5** | Missing mandatory Feature Spec sections (`Alternatives Considered`, `Risks & Limits`, `Problem Statement`); seccomp x32 ABI bypass & missing mount-API syscalls; `HttpFetch` ambient proxy SSRF bypass, incomplete IPv6/IPv4 blocklist, IPv6/host canonicalization bugs, and unbounded DNS timeout; `RequestEnvelope` inability to return `UnsupportedProtocolVersion` on future syscalls; `pre_exec` hardcoded `dup2(..., 3)` clobbering Rust's exec-error pipe |
| **Major** | **10** | Cross-origin redirect credential leakage & unbounded `HttpFetch` concurrency; clock-rollback guard freezing TTL expiration (and permanent poisoning on future RTC jump); `AuditVerify` fail-open skip of `hmac-sha256` checkpoints & N3 recurrence; `DaemonBackup` inter-DB skew & dangling-symlink risk; `SemFsWrite` canonicalization/TOCTOU boundary gap; `DelegateGoldfish` parent-state/TOCTOU/revocation/limit gaps; cgroup `MemorySwapMax=0`, unvalidated limits, probe caching, and `aetherd.service` user/system contradiction; circuit-breaker `HalfOpen` cancel wedge & 4xx poisoning + tool-schema token-calibration skew; `SubscribeEvents` 30s timeout collision & root `0o600` exemption; comprehension/error-code/audit-event/doctor-probe gaps |
| **Nit** | **4** | Negative `PRAGMA user_version` bypass; premature `Status: Approved` & `serde` dep note; `N4` refund to `Preempted` ancestor + `AuditExport`/`Retry-After` edge cases; Pillar 7 forward-reference & duplicated Rust structs |

---

## 1. Naive-Reader Comprehension Paraphrase

### What this proposes
AetherOS v1.0 hardens an existing v0.1 single-workstation Linux x86_64 user-space AI daemon (`aetherd`) and CLI (`aether`) for daily production use without adding any new external Cargo dependencies. It closes seven v0.1 audit nits (`N2`–`N8`), strengthens `bubblewrap` (`bwrap`) subprocess confinement with a pure-Rust x86_64 cBPF seccomp denylist and per-sandbox `systemd-run --user --scope` cgroup v2 limits, and introduces backward-compatible `PROTOCOL_VERSION = 2` wire envelopes alongside three new capability scopes (`Net`, `SemFsWrite`, `Delegate`). It adds daemon-brokered read-only `HttpFetch` egress with SSRF protections, atomic `DelegateGoldfish` ephemeral sub-agent execution, retry/circuit-breaker resilience for `OpenAiCompatProvider`, `Notify`-driven long-polling on `SubscribeEvents`, persisted monotonic clock-rollback protection, and live-provider token-estimation calibration. Finally, it adds SQLite `PRAGMA user_version` migrations, online `VACUUM INTO` backups, HMAC/SHA-256 audit checkpoints and JSONL export, `0o600`-checked JSON config files, zero-dep JSON structured logging, health/metrics endpoints, `aether doctor`, and a hardened `systemd` unit.

### How the existing system works, per this document
Per `docs/designs/aether-os-v1.md` (lines 1–524), the existing v0.1 system is a 5-crate acyclic Rust workspace (`aether-proto`, `aether-sandbox`, `aether-kernel`, `aetherd`, `aether-cli`) with 87 passing offline tests targeting Linux x86_64 with `openat2` and `bwrap`. `aetherd` exposes a UDS-only control plane guarded by `SO_PEERCRED`, holds an in-memory `Kernel` inside a `std::sync::Mutex<Kernel>` that is never held across `.await` or `spawn_blocking`, executes LLM turns (`Ask`) via `DeterministicProvider` or `OpenAiCompatProvider` with tool schemas (`fs_read`, `fs_write`, `exec`, `semfs_query`), and persists state across three SQLite databases (`state.db`, `audit.db` via an MPSC writer actor, and `semfs.db`). Agents have roles (`Elephant` and read-only `Goldfish`), hierarchical capabilities with attenuation and cascading revocation, token budgets, and a 3-zone VCM history backed by `state.db` and `semfs.db`.

> **Comprehension Note:** A fresh reader can reconstruct the broad system boundaries above, **only partially** from lines 1–524 alone: key domain concepts (`EGM`, `Elephant` vs. `Goldfish`, `VCM`, `Zone 0/1/2`, `TurnGate`, `protected_paths`, `GENESIS_HASH`, `DeterministicProvider` directives) and internal Rust symbols (`combined_cancel.0`, `combine_cancel_many`, `AuditActor`, `AuditEntryView`) are used without inline definitions or direct links to the relevant v0.1 sections. See finding **[M10]**.

---

## 2. Adversarial Security & Failure-Mode Stress-Test Matrix

| Vector Audited | Spec Reference | Verdict | Summary |
| :--- | :--- | :---: | :--- |
| **SSRF — DNS rebinding** | Lines 375–376 | **Conditionally Mitigated (Blocked by proxy bug)** | `lookup_host` checks all returned IPs and pins `pinned_addr` via `ClientBuilder::resolve`, **but** omitting `.no_proxy()` lets `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` bypass pinning completely (**[B3]**). |
| **SSRF — IPv6 / IPv4-mapped / special ranges** | Lines 354–370 | **Bypassable** | `::ffff:0:0/96` is handled via `to_ipv4_mapped()`, but IPv4-compatible `::/96` (`::127.0.0.1`), NAT64 `64:ff9b::/96`, `64:ff9b:1::/48`, `::ffff:0:0:0/96`, `2002::/16`, `2001::/32`, `fec0::/10`, and IPv4 `198.18.0.0/15` are unblocked (**[B3]**). |
| **SSRF — Decimal/octal/hex hosts & IPv6 literals** | Lines 316, 372–375 | **Broken / Inconsistent** | `allowed_hosts` bans `:` (blocking IPv6 literals) yet accepts `2130706433`/`0177.0.0.1`; bracketed `url.host_str()` breaks `lookup_host` for IPv6 (**[B3]**). |
| **SSRF — Redirects** | Lines 378 | **Partially Mitigated** | Re-validates scheme, allowlist, DNS, and IP per hop (`<= 5`), **but** leaks `Authorization`/`Cookie` across cross-origin/downgrade redirects and leaves missing `Location` unspecified (**[M1]**). |
| **SSRF — URL userinfo** | Line 372 | **Mitigated** | Explicitly rejects URLs containing username or password on every hop (including redirect targets). |
| **Seccomp — 32-bit x86 compat vs. x32 ABI** | Lines 180–186 | **Bypassable (x32 ABI)** | `AUDIT_ARCH_X86_64` blocks i386 (`AUDIT_ARCH_I386`), **but** x32 ABI uses `AUDIT_ARCH_X86_64` with `nr \| 0x4000_0000`, bypassing all 31 checks and hitting `SECCOMP_RET_ALLOW` (**[B2]**). |
| **Seccomp — `openat2`, `execveat`, new mount API** | Lines 160–177 | **Partial Gap** | `openat2` (437) correctly remains allowed; `execveat`/`memfd_create` are unaddressed in Threat Model; new mount API (`428`–`433`, `442`), `pidfd_getfd` (438), `kcmp` (312), and nested userns (`--disable-userns`) are missing (**[B2]**). |
| **Seccomp — FD 3 delivery (`pre_exec`)** | Lines 187–191 | **Race / Clobber Bug** | Hardcoded `dup2(seccomp_raw_fd, 3)` can overwrite Rust `Command::spawn`'s internal exec-error pipe under multi-threading (**[B5]**). |
| **Cgroup v2 failure modes** | Lines 193–231, 521 | **Multiple Gaps** | Missing `MemorySwapMax=0`, unvalidated `ResourceLimits`, unstated `probe_cgroup_v2` caching, `systemd-run` failure vs. command exit ambiguity, and user-vs-system contradiction in `deploy/aetherd.service` (**[M7]**). |
| **`Delegate` recursion / budget / revocation** | Lines 307–326, 384–395 | **Multiple Gaps** | Goldfish recursion is blocked; **but** `Paused`/`Interrupted` parents allowed, `max_children` TOCTOU outside `mutation_lock`, revoking `Delegate` cap doesn't cancel running child, unbounded `max_steps`/missing `max_context_tokens` (**[M6]**). |
| **`SemFsWrite` path escapes** | Lines 306, 317, 403 | **Gap** | Missing `open_dir_path_nosymlink` canonicalization on grant and pre-`resolve_tool_cap` canonicalization boundary between `aetherd` and pure `aether-kernel` (**[M5]**). |
| **Clock-rollback edge cases** | Lines 328–333 | **Broken TTL Semantics** | Freezing time at `last_seen_ms` prevents newly granted caps from expiring during rollback (and permanently bricks TTLs after a bogus future RTC jump); crash lag window undocumented (**[M2]**). |
| **Audit checkpoint & backup races** | Lines 478–500 | **Fail-Open & Race** | `verify_chain_sync` skips `hmac-sha256` verification if no key loaded (fail-open); `audit_checkpoints` lacks N3 `ValueRef` guard; `DaemonBackup` lacks `mutation_lock` (cross-DB skew) and dangling-symlink check (**[M3]**, **[M4]**). |
| **v0.1 Backward compatibility** | Lines 234–283, 441–476 | **Protocol Flaw** | DB migrations preserve v0.1 data (except negative `user_version` **[N1]**); **but** `RequestEnvelope` deserializes `syscall` before checking `protocol_version`, breaking `UnsupportedProtocolVersion` for future syscalls (**[B4]**). |

---

## 3. Structural & v0.1 Consistency Audit

### Parsed Heading Hierarchy (Feature Range, Lines 1–524)
*   `# AetherOS v1.0 Production Specification` (L1)
    *   `## Overview` (L11)
        *   `### Verified Host Baseline` (L25)
    *   `## Goals & Non-Goals` (L40)
        *   `### Goals` (L42)
        *   `### Non-Goals` (L49)
    *   `## Critical User Journeys (v1.0 Additions)` (L57)
        *   `### CUJ 6` .. `### CUJ 10` (L61–L87)
    *   `## Technical Architecture` (L94)
        *   `### Workspace Layout & Release Profile` (L96)
        *   `### Pillar 1` .. `### Pillar 7` (L119–L518)
            *   `####` subsections under Pillars 2–6 (L133–L512)
    *   `## Detailed Implementation Plan` (L525 — out of Feature Range)

### Compliance With `feature-spec-standard.md`
| Standard Requirement | Status | Notes |
| :--- | :---: | :--- |
| Heading hierarchy sequential (no skipped levels) | **PASS** | Strictly `#` -> `##` -> `###` -> `####`; Markdown tables and code fences are well-formed. |
| **Problem Statement** | **FAIL** | Missing (**[B1]**). |
| **Goals & Non-Goals** | **PASS** | Present (L40–L54). |
| **Proposed Architecture** | **PASS (with gaps)** | Present across Pillars 1–7, though Pillar 7 defers its content into `Detailed Implementation Plan` (**[N4]**). |
| **Alternatives Considered (Mandatory)** | **FAIL** | Completely absent in `aether-os-v1.md` (**[B1]**). |
| **Risks & Limits (Mandatory)** | **FAIL** | Completely absent in `aether-os-v1.md` (**[B1]**). |
| Consistency with v0.1 (`docs/designs/aether-os.md`) | **PARTIAL** | Preserves 5-crate DAG, `Mutex<Kernel>` discipline, SQLite WAL split, and `DeterministicProvider` compatibility, **but** conflicts with v0.1's 30s UDS timeout (**[M9]**), omits v0.1's Exhaustive Error Mapping Table (**[M10]**), omits `open_dir_path_nosymlink` canonicalization on `SemFsWrite` (**[M5]**), and relaxes v0.1's `AgentState` guard for `DelegateGoldfish` (**[M6]**). |

---

## 4. Detailed Findings

### Blockers

#### [B1] Blocker — Missing Mandatory Feature Spec Sections (`Alternatives Considered`, `Risks & Limits`, `Problem Statement`)
*   **Lens:** Design Critic + Structural (`feature-spec-standard.md`)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` (lines 1–524, entire Feature Range)
*   **Finding & Rationale:**
    `feature-spec-standard.md` establishes two explicit pass/fail gates for feature specifications:
    1.  **The Alternatives Rule**: *"The specification must include a mandatory evaluation of alternatives. It fails this standard if it proposes a single path without proving that other viable designs were considered and rejected for specific, documented reasons."*
    2.  **Risks & Limits**: *"The specification must explicitly call out its own constraints. It must identify potential failure modes, security implications, scalability limits, and how they will be mitigated."*
    It also requires a **Problem Statement** explaining the business/user motivation. `docs/designs/aether-os-v1.md` contains none of these three sections (unlike v0.1 `docs/designs/aether-os.md`, which had `## The Problem`, `## Alternatives Considered`, and `## Non-Functional Requirements` -> `### Threat Model, Risks & Limits`). Linking `aether-os-v1-brief.md` in metadata line 7 does not satisfy self-contained Feature Spec compliance.
*   **Concrete Fix:**
    Add three top-level sections to the Feature Range (before `## Detailed Implementation Plan`):
    1.  `## Problem Statement`: Concisely state the 7 operational/security gaps separating v0.1 from production daily use.
    2.  `## Alternatives Considered`: Evaluate concrete rejected options with trade-offs — pure-Rust cBPF vs. `seccompiler`/`libseccomp`; `systemd-run --user --scope` vs. direct `/sys/fs/cgroup` writes; daemon-brokered `HttpFetch` vs. `bwrap --share-net`; `VACUUM INTO` vs. raw WAL copy; custom `FormatEvent` / RFC 2104 HMAC vs. external crates; two-phase VCM vs. holding `Mutex<Kernel>` across SQLite writes; denylist vs. allowlist seccomp policy.
    3.  `## Risks, Limits & Threat Model`: Document residual threats (same-UID truncation of local `audit_checkpoints` unless externally anchored, `CgroupMode::Auto` fallback removing PID/RAM caps when systemd user scopes are absent, `HttpFetch` egress/rate limits, clock-rollback unclean-crash window, `/tmp` executable tmpfs + `execveat` boundary, seccomp x86_64-only scope).

#### [B2] Blocker — Seccomp Filter Fails to Block x32 ABI Syscall Bypass (And Omits Modern Mount-API & Nested-Userns Surface)
*   **Lens:** Design Critic (Security)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 2, `Pure-Rust x86_64 cBPF Seccomp Filter` (lines 158–186, specifically line 182)
*   **Finding & Rationale:**
    1.  **x32 ABI Bypass (Critical):** Line 182 claims `[1]`/`[2]` (`OFFSET_ARCH == AUDIT_ARCH_X86_64` else `SECCOMP_RET_KILL_PROCESS`) *"blocks 32-bit/x32 ABI bypass"*. On Linux x86_64, 32-bit i386 compat uses `AUDIT_ARCH_I386` (`0x4000_0003`) and IS killed, **but x32 ABI syscalls pass `seccomp_data.arch == AUDIT_ARCH_X86_64` (`0xC000_003E`) with bit 30 (`__X32_SYSCALL_BIT = 0x4000_0000`) set in `seccomp_data.nr`!** A sandboxed process invoking `syscall(0x4000_0000 | 425)` (`io_uring_setup`), `syscall(0x4000_0000 | 321)` (`bpf`), or `syscall(0x4000_0000 | 521)` (x32 `ptrace`) passes `[1]`, matches none of the 31 64-bit syscall numbers in `[4..34]`, and falls through to `[35]` **`SECCOMP_RET_ALLOW`**.
    2.  **New Mount API & Nested Userns Surface:** The denylist blocks `unshare` (272), `setns` (308), `mount` (165), and `umount2` (166), yet leaves the modern Linux mount API (`open_tree` 428, `move_mount` 429, `fsopen` 430, `fsconfig` 431, `fsmount` 432, `fspick` 433, `mount_setattr` 442), `pidfd_getfd` (438), `kcmp` (312), `iopl` (172), `ioperm` (173), `modify_ldt` (154), `uselib` (134), and `personality` (135) allowed. Furthermore, without `bwrap --disable-userns` (supported by host `bubblewrap 0.13.1`), a sandboxed process can call `clone(CLONE_NEWUSER | ...)` or `clone3` to create a nested user namespace with full `CAP_SYS_ADMIN` inside it, unlocking kernel attack surface including the unblocked new mount syscalls.
    3.  **`execveat` / `memfd_create`:** Not evaluated; while `openat2` (437) should stay allowed (safe confinement primitive), `execveat` (322) + `memfd_create` (319) allow fileless execution and should either be denied or explicitly noted as a Threat Model limit alongside non-`noexec` `/tmp`.
*   **Concrete Fix:**
    1.  Immediately after `[3]` (`BPF_LD_W_ABS OFFSET_NR`), insert an x32 ABI check:
        *   `[4]`: `SockFilter { code: BPF_JMP | BPF_JGE | BPF_K /* 0x35 */, jt: 0, jf: 1, k: 0x4000_0000 }`
        *   `[5]`: `SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_KILL_PROCESS }`
        Update the denylist loop start index (`6 + i`), total instruction count, and byte length accordingly, and add a unit test verifying `nr | 0x4000_0000` evaluates to `SECCOMP_RET_KILL_PROCESS`.
    2.  Add `open_tree` (428), `move_mount` (429), `fsopen` (430), `fsconfig` (431), `fsmount` (432), `fspick` (433), `mount_setattr` (442), `pidfd_getfd` (438), `kcmp` (312), `iopl` (172), `ioperm` (173), `modify_ldt` (154), `uselib` (134), and `personality` (135) to `DENIED_SYSCALLS`, and add `--disable-userns` to `build_bwrap_args` (verified against `bubblewrap 0.13.1`).
    3.  Explicitly document `openat2` (allowed) and `execveat`/`memfd_create` (either denied or documented in Threat Model).

#### [B3] Blocker — `HttpFetch` SSRF Bypasses: Ambient Proxy Bypass, Incomplete IP Blocklist, IPv6/Host Validation Contradiction, and Unbounded DNS Lookup
*   **Lens:** Design Critic (Security)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 3 `New CapabilityScope Variants` (line 316) and Pillar 4 `Brokered SSRF-Proof HttpFetch` (lines 354–382)
*   **Finding & Rationale:**
    1.  **Ambient Proxy SSRF Bypass:** Step 5 (line 376) builds `reqwest::Client::builder()...resolve(host, pinned_addr)` **without `.no_proxy()`**. By default, `reqwest` honors `HTTP_PROXY`, `HTTPS_PROXY`, and `ALL_PROXY` environment variables. If any proxy env var is present in the daemon's environment, `reqwest` routes traffic to the proxy and ignores `.resolve(host, pinned_addr)`, completely defeating DNS pinning and `is_blocked_ip`.
    2.  **Incomplete IPv6 & IPv4 Blocklist (Lines 355–370):** `is_blocked_ip` omits multiple SSRF-reachable non-global address families:
        *   **IPv4-compatible IPv6 `::/96`** (e.g., `::127.0.0.1`, `::169.254.169.254`): `Ipv6Addr::to_ipv4_mapped()` returns `None` for these!
        *   **NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`** (RFC 6052 / RFC 8215 — e.g., `64:ff9b::169.254.169.254` translates directly to private IPv4 on NAT64 networks).
        *   **IPv4-translated `::ffff:0:0:0/96`** (SIIT), **6to4 `2002::/16`** (embeds arbitrary IPv4), **Teredo `2001:0000::/32`**, **deprecated site-local `fec0::/10`** (`fe80::/10` only covers `fe80..febf`), **discard `100::/64`**, **documentation `2001:db8::/32`**.
        *   **IPv4 special-use ranges:** `198.18.0.0/15` (benchmarking, RFC 2544 — frequently used in internal container/cloud fabrics), `192.0.0.0/24`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `192.88.99.0/24`.
    3.  **IPv6 Literal & Decimal/Octal/Hex Host Contradiction:** Line 316 forbids `:` in `allowed_hosts`, making valid IPv6 literals impossible to allowlist while accepting non-canonical IPv4 aliases like `2130706433` or `0177.0.0.1` (no `:`, `/`, `*`, whitespace). Meanwhile, `reqwest::Url::parse` canonicalizes decimal/octal/hex IPv4 hosts into dotted-quad `Host::Ipv4` and returns bracketed `"[::1]"` from `url.host_str()`, which causes `tokio::net::lookup_host(("[::1]", port))` in Step 4 to fail!
    4.  **Unbounded DNS Lookup:** Step 4 (`tokio::net::lookup_host`) is not bounded by `remaining_budget` or raced against `combined_cancel`, allowing a stalled/malicious DNS server to hang the handler indefinitely past `timeout_ms`.
*   **Concrete Fix:**
    1.  Mandate `.no_proxy()` on `reqwest::Client::builder()` in Step 5.
    2.  Tighten `is_blocked_ip`: for IPv6, switch from an incomplete denylist to a strict global-unicast allowlist (block everything except `2000::/3` minus `2001::/32`, `2001:db8::/32`, `2002::/16`, `3fff::/20`; explicitly handle `::1` via `allow_loopback` and re-check `to_ipv4_mapped()` AND `::/96` IPv4-compatible addresses via IPv4 rules); add `198.18.0.0/15`, `192.0.0.0/24`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `192.88.99.0/24` to the IPv4 blocklist.
    3.  Validate `allowed_hosts` entries as either a canonical `std::net::IpAddr` (normalized to canonical string, permitting bracketless IPv6) or a strict RFC 1123 ASCII hostname (rejecting trailing dots, wildcards, and all-numeric/octal/hex IPv4 aliases). In `execute_http_fetch`, dispatch on `url.host()`: for `Host::Ipv4(ip)` / `Host::Ipv6(ip)`, check `is_blocked_ip` and allowlist directly without calling `lookup_host` or `.resolve()`; for `Host::Domain(d)`, reject trailing-dot mismatch, resolve via `lookup_host`, verify every returned IP, and pin via `.resolve(d, pinned_addr)`.
    4.  Race `tokio::net::lookup_host` against `remaining_budget` and cancellation via `tokio::select!`.

#### [B4] Blocker — Protocol Versioning Cannot Return `UnsupportedProtocolVersion` for Unknown Future Syscalls
*   **Lens:** Design Critic (Protocol & Backward Compatibility)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 3 `Protocol Versioning` (lines 234–258)
*   **Finding & Rationale:**
    `RequestEnvelope` (lines 241–246) deserializes `protocol_version: u16` and `syscall: SyscallRequest` in a single `serde_json::from_slice` call. When a future v3 client sends a valid v3 frame containing a new syscall variant (`{"protocol_version": 3, "request_id": "...", "syscall": {"FutureSyscall": {}}}`), serde fails deserializing `SyscallRequest` (`CodecError::Json`) *before* `aetherd` can inspect `protocol_version`, causing `aetherd` to drop the connection with no response instead of returning `ErrorCode::UnsupportedProtocolVersion`. Additionally:
    *   Line 257 is ambiguous: *"before continuing/closing"* does not specify whether `aetherd` closes the UDS connection or keeps it open after sending `UnsupportedProtocolVersion`.
    *   Line 257 does not verify whether a v0.1 client deserializing v1.0's `ResponseEnvelope` (containing `protocol_version: 2`, `DaemonStatus.sandbox`, `VcmInspectInfo.chars_per_token_milli`) tolerates unknown JSON fields (i.e., lacks `#[serde(deny_unknown_fields)]`), nor whether `aetherd` echoes `req.protocol_version` or always responds with `PROTOCOL_VERSION = 2`.
*   **Concrete Fix:**
    1.  Perform two-phase frame decoding on the server: first deserialize a lightweight header `{ #[serde(default = "default_legacy_protocol_version")] protocol_version: u16, request_id: Uuid, syscall: serde_json::Value }`. If `protocol_version == 0 || protocol_version > PROTOCOL_VERSION`, immediately flush `ResponseEnvelope::new(request_id, SyscallResponse::Err { code: ErrorCode::UnsupportedProtocolVersion, ... })` and **close the connection** (deterministic rule). Only deserialize `SyscallRequest` after the version check passes.
    2.  Explicitly document that v0.1 `ResponseEnvelope`/`DaemonStatus`/`VcmInspectInfo` omit `deny_unknown_fields` and therefore safely ignore v1.0's additive fields when `aetherd` responds with `protocol_version: 2`.

#### [B5] Blocker — Hardcoded `dup2(seccomp_raw_fd, 3)` in `pre_exec` Can Clobber Rust's Internal `Command::spawn` Exec-Error Pipe
*   **Lens:** Design Critic (Systems & Concurrency Safety)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Verified Host Baseline (line 34) and Pillar 2 `FD delivery` (lines 187–191)
*   **Finding & Rationale:**
    Rust's `std::process::Command::spawn` allocates internal `O_CLOEXEC` pipes (including its child-to-parent exec-error reporting pipe) before calling `pre_exec`. In multi-threaded `aetherd`, if another thread closes FD 3 in the window between `create_seccomp_pipe()` and `Command::spawn()`, Rust's internal exec-error pipe can land on FD 3. Executing `libc::dup2(seccomp_raw_fd, 3)` in `pre_exec` silently closes whatever FD was on 3 — if that was Rust's exec-error pipe, an `execvp` failure in the child writes `errno` to the read end of the seccomp pipe (`EBADF`), causing the parent to see EOF and falsely believe `exec` succeeded (or misparse bytes).
*   **Concrete Fix:**
    Do not hardcode FD `3` or call `dup2(..., 3)`. Keep `seccomp_raw_fd` on its kernel-assigned descriptor, pass `--seccomp <seccomp_raw_fd>` dynamically in `build_bwrap_args`, and inside `pre_exec` solely clear `FD_CLOEXEC` via `libc::fcntl(seccomp_raw_fd, libc::F_SETFD, 0)` (before `setrlimit`). `systemd-run --user --scope` inherits non-CLOEXEC FDs intact across `execvp` into `bwrap`, eliminating FD collision completely.

---

### Majors

#### [M1] Major — `HttpFetch` Cross-Origin Redirect Credential Leakage, Missing `Location` Spec, and Unbounded Concurrency
*   **Lens:** Design Critic (Security & Scalability)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 4 `Brokered SSRF-Proof HttpFetch` (lines 371–381)
*   **Finding & Rationale:**
    1.  **Header Leakage Across Redirects:** Step 3 (line 374) permits `Authorization` and `Cookie` in custom request headers, and Step 7 (line 378) re-sends the same headers on `301`/`302`/`303`/`307`/`308` redirects even if `Location` points to a different allowed host, port, or downgrades `https://` to `http://` (when `allow_http == true`).
    2.  **Missing/Invalid `Location`:** Step 7 does not specify behavior when a `3xx` response omits `Location` or supplies non-UTF8 / unparseable bytes.
    3.  **Unbounded Concurrency & Per-Hop TLS Init:** Unlike `Exec` and `SemFsIndex` (bounded by a 4-permit semaphore in v0.1), `HttpFetch` has no concurrency cap, allowing up to 64 concurrent UDS connections to construct fresh `reqwest::Client` instances per hop (each loading TLS root stores) and buffer `64 * 512 KiB = 32 MiB` concurrently.
*   **Concrete Fix:**
    1.  Strip `Authorization` and `Cookie` headers on any redirect whose `(scheme, host, port)` differs from the prior hop, and reject `https -> http` redirect downgrades (`ErrorCode::SandboxDenied`).
    2.  Specify that a `301/302/303/307/308` with a missing or invalid `Location` header fails closed with `ErrorCode::SandboxDenied`.
    3.  Gate `HttpFetch` with a dedicated concurrency semaphore (e.g., `8` permits) and explicitly note that `reqwest` has no `gzip`/`deflate`/`brotli` features enabled (preventing decompression bombs from bypassing `max_response_bytes`).

#### [M2] Major — Clock-Rollback Guard Freezes Capability Expiration During Rollback (And Permanently Bricks TTLs After a Future RTC Glitch)
*   **Lens:** Design Critic (Security & Failure Modes)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 3 `Monotonic Clock-Rollback Guard` (lines 328–333) and Pillar 6 `Health & Metrics` (line 516)
*   **Finding & Rationale:**
    1.  **Frozen Clock Extends New TTLs:** When `wall_ms < self.last_seen_ms`, `effective_now_ms` returns the constant `self.last_seen_ms`. Although previously expired capabilities stay expired, time stops advancing! During a 5-minute NTP backward step, any newly granted 10-second capability gets `expires_at_ms = last_seen_ms + 10_000` and will not expire for 5 minutes and 10 seconds. Worse, if the host ever boots with a bogus future RTC clock (e.g., year 2035) before NTP syncs back to 2026, `daemon_meta['last_seen_ms']` is permanently poisoned to 2035 and **no newly granted capability will expire for 9 years**.
    2.  **Unclean-Crash Lag Window:** Persisting `last_seen_ms` only on startup, state-mutating writes, and clean shutdown leaves a revival window equal to the idle/read-only uptime preceding a `SIGKILL` + reboot clock rollback.
    3.  **Corrupt Value & Throttle Latch Unspecified:** Line 329 defaults missing `daemon_meta['last_seen_ms']` to `0`, without specifying fail-closed behavior if the stored string is corrupt/non-integer/negative. Line 333's *"throttled to once per rollback drop"* is imprecise (if `wall_ms` ticks `500 -> 501` while `< 1000`, is that one drop or two?).
*   **Concrete Fix:**
    1.  Anchor a process-local `std::time::Instant` whenever `last_seen_ms` advances (or at startup): compute `monotonic_floor = anchor_ms + anchor_instant.elapsed().as_millis() as i64`, and return `effective_now = wall_ms.max(monotonic_floor)`. Time continues advancing monotonically at 1x during rollbacks so newly granted TTLs still expire on schedule.
    2.  Fail closed at startup if `daemon_meta['last_seen_ms']` exists but is not a valid non-negative `i64`.
    3.  Use an explicit `in_rollback: bool` latch: log `ClockRollbackDetected` once when transitioning `false -> true` (`wall_ms < monotonic_floor`) and reset `in_rollback = false` once `wall_ms >= monotonic_floor`.
    4.  Document the unclean-crash lag window and an explicit operator recovery procedure (e.g., offline DB inspection/reset) for future-RTC poisoning in `Risks & Limits`.

#### [M3] Major — `AuditVerify` Silently Skips `hmac-sha256` Checkpoints Without Key (Fail-Open) and Omits N3 `ValueRef` Protection on `audit_checkpoints`
*   **Lens:** Design Critic (Security & Data Integrity)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 6 `Audit Checkpointing & JSONL Export` (lines 486–497)
*   **Finding & Rationale:**
    1.  **Fail-Open Downgrade:** Line 497 specifies verifying `anchor_hex` for *"`hmac-sha256` whenever `hmac_key` is loaded"*. If `aetherd` is restarted without `--audit-hmac-key` (accidental config omission or local tampering), `verify_chain_sync` skips every `hmac-sha256` checkpoint MAC and reports `AuditVerifyResult { valid: true }`.
    2.  **N3 Recurrence:** Pillar 1 `N3` carefully switches `audit_events` scanning to `rusqlite::types::ValueRef` so SQLite dynamic-type tampering returns `valid: false` instead of `Err(Internal)`. Pillar 6 does not require `ValueRef` when scanning `audit_checkpoints`; tampering a column type in `audit_checkpoints` will crash `verify_chain_sync` with `AuditError::Sqlite` -> `ErrorCode::Internal`.
    3.  **Key File Permission Bypass Under Root & TOCTOU:** Line 495 only checks `0o600` "when non-root" (allowing world-readable key files under `euid == 0`) and doesn't specify `O_NOFOLLOW` + `fstat(fd)` to prevent stat-to-open TOCTOU.
*   **Concrete Fix:**
    1.  If `audit_checkpoints` contains any row with `anchor_alg = 'hmac-sha256'` and `hmac_key` is `None`, return `Ok(AuditVerifyResult { valid: false, ..., reason: Some("hmac-sha256 checkpoint requires --audit-hmac-key") })` (fail closed).
    2.  Mandate strict `ValueRef` column extraction for `audit_checkpoints` matching `N3`.
    3.  Load `audit_hmac_key_path` via `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` + `fstat(fd)`, enforcing `S_ISREG`, `uid == euid`, and `(mode & 0o077) == 0` unconditionally (including when `euid == 0`).

#### [M4] Major — `DaemonBackup` Inter-Database Snapshot Skew, Dangling-Symlink Overwrite Risk, and Partial-Backup Cleanup
*   **Lens:** Design Critic (Data Integrity & Failure Modes)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 6 `Online Backup (DaemonBackup)` (lines 478–485)
*   **Finding & Rationale:**
    1.  **Cross-Database Inconsistency:** Line 482 runs `VACUUM INTO` sequentially on `state.db`, `audit.db`, and `semfs.db` without holding `ctx.mutation_lock`. Concurrent control-plane mutations (`SpawnAgent`, `CapRevoke`, `KillAgent`) can commit between the `state.db` and `audit.db` snapshots, producing an inconsistent backup pair.
    2.  **Dangling-Symlink & `manifest.json` Risk:** Line 481 checks only whether *"any target `.db` file already exists"*. It overlooks pre-existing `manifest.json`, and if implemented via `Path::exists()` (which returns `false` for a dangling symlink!), a dangling symlink `target_dir/state.db -> /arbitrary/file` could be followed and overwritten by SQLite `VACUUM INTO`.
    3.  **Partial Failure Leftovers:** If `VACUUM INTO` fails on `audit.db` or `semfs.db` (e.g., `ENOSPC`), no cleanup of already-written backup `.db` files is specified.
*   **Concrete Fix:**
    1.  Hold `ctx.mutation_lock` across the `state.db` + `audit.db` `VACUUM INTO` steps (or document the explicit snapshot-skew limit if avoiding mutation pauses is intentional).
    2.  Verify `target_dir` is completely empty via `fs::read_dir` (rejecting any existing entry, including `manifest.json` and dangling symlinks) before running `VACUUM INTO`.
    3.  On any error prior to `manifest.json` rename, remove any created `.db`/temp files before returning the error.

#### [M5] Major — `SemFsWrite` / `semfs_index` Path Canonicalization Boundary & Symlink Escape Ambiguity
*   **Lens:** Design Critic + Comprehension (Security & Architecture Boundary)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 3 (lines 306, 317) and Pillar 4 `Updated Ask Tool Schemas` (line 403)
*   **Finding & Rationale:**
    1.  **Pure-Kernel vs. Filesystem Canonicalization Gap:** Line 403 states `semfs_index` requires an active `SemFsWrite` cap covering *"canonicalized `root_path`"*, while `aether-kernel` (`cap.rs::resolve_tool_cap`) is strictly pure with zero filesystem I/O. If `daemon.rs` passes raw LLM `args["root_path"]` to `resolve_tool_cap`, a symlink `/ws/link -> /etc` passes `validate_abs_path` and `starts_with("/ws")` in `cap.rs` and could then be followed inside `SemFsStore::index_directory` if canonicalization happens after authorization!
    2.  **Missing Grant-Time `open_dir_path_nosymlink` Check:** Line 317 only specifies `validate_abs_path` + `protected_paths` for `SemFsWrite.root`, omitting v0.1's mandatory `open_dir_path_nosymlink` + `fs::canonicalize` existing-directory check in `aetherd::daemon::canonicalize_scope`.
    3.  **Unclear `SyscallRequest::SemFsIndex` Boundary & Concurrency:** The spec never states whether direct `SyscallRequest::SemFsIndex` remains operator-only (unchanged from v0.1) while `SemFsWrite` exclusively authorizes the `Ask` tool `semfs_index`, nor whether `semfs_index` inside `Ask` acquires v0.1's 4-permit heavy-tool semaphore.
*   **Concrete Fix:**
    1.  Mandate `open_dir_path_nosymlink` + `fs::canonicalize` on `SemFsWrite.root` inside `aetherd::daemon::canonicalize_scope` at grant/attenuate time (matching `FsRead`/`FsWrite`).
    2.  In `run_ask_tool("semfs_index")`, validate `args["root_path"]` via `open_dir_path_nosymlink` (rejecting symlinks with `ErrorCode::SandboxDenied`) + `fs::canonicalize` **before** passing the canonical path to `Kernel::resolve_tool_cap("semfs_index", ...)` and `SemFsStore::index_directory`.
    3.  Require `semfs_index` inside `Ask` to acquire the 4-permit heavy-tool semaphore, and explicitly state that `SyscallRequest::SemFsIndex` remains operator-only.

#### [M6] Major — `DelegateGoldfish` Abuse Vectors: Parent State Check, `max_children` TOCTOU, Revocation Non-Cancellation, and Unspecified Child Bounds
*   **Lens:** Design Critic + Comprehension (Security & Correctness)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 3 (lines 307–311, 318, 325) and Pillar 4 `Native EGM Delegation` (lines 384–395, 404)
*   **Finding & Rationale:**
    1.  **Paused/Interrupted Parent Permitted:** Line 386 only checks that `parent_agent_id` is not `Terminated` or `Preempted`. This allows `DelegateGoldfish` to spend budget and run turns under an explicitly `Paused` or crash-`Interrupted` Elephant (or run concurrently while a top-level `Inferring` turn is modifying parent budget).
    2.  **`max_children` TOCTOU:** Lines 387–388 validate the `Delegate` cap and `active_children_count < max_children` outside Step 1's `ctx.mutation_lock` (line 390), allowing concurrent `DelegateGoldfish` calls to bypass `max_children`.
    3.  **Revoking `Delegate` Cap or Pausing Parent Does Not Cancel Running Child:** Child execution links only to the child's token (derived from parent's agent kill token), not `delegate_cap`'s `CancellationToken` or parent's `turn_token`. Revoking the `Delegate` capability mid-turn leaves the delegated Goldfish running uninterrupted.
    4.  **Unspecified Child Bounds & Cleanup Race:** `max_context_tokens` for the spawned Goldfish and `max_steps` / `ttl_secs` bounds for the LLM `delegate_goldfish` tool (line 404) are unspecified (a prompt-injected LLM can pass `max_steps: 1_000_000`). Step 3 cleanup (line 394) does not specify how it handles `child_id` already being `Terminated` by a concurrent `KillAgent(parent)` (should treat as idempotent with `budget_refunded = 0`).
    5.  **Dead `allow_roles: [Elephant]` Surface:** `validate_scope_structure` accepts `allow_roles: [AgentRole::Elephant]` even though no syscall can delegate an `Elephant`.
*   **Concrete Fix:**
    1.  Require parent state `Ready` for top-level `SyscallRequest::DelegateGoldfish`, and `WaitingTool` for nested `delegate_goldfish` tool calls (rejecting `Paused`, `Interrupted`, `Terminated`, `Preempted`, and concurrent top-level `Inferring` with `ErrorCode::AgentNotReady`).
    2.  Perform `Delegate` cap validation and `active_children_count < max_children` **inside** `ctx.mutation_lock`.
    3.  Combine `delegate_cap`'s `CancellationToken` (and parent's `turn_token` when nested) into the child's cancellation token for `handle_ask_inner`.
    4.  Specify `child.max_context_tokens = parent.max_context_tokens`, clamp tool `max_steps` to `1..=16` (default `8`), default tool `ttl_secs` to `3600` clamped to parent caps, handle already-terminated `child_id` gracefully in Step 3 (`budget_refunded = 0`), and reject `allow_roles` containing `Elephant` in v1.0 (or explicitly document it as reserved).

#### [M7] Major — Cgroup v2 Failure Modes: Missing `MemorySwapMax=0`, Unvalidated Limits, Probe Caching Ambiguity, and `aetherd.service` Unit-Type Contradiction
*   **Lens:** Design Critic (Reliability & Deployment)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 2 `Per-Sandbox Cgroup v2 Limits` (lines 193–231) and Pillar 7 `deploy/aetherd.service` (line 521)
*   **Finding & Rationale:**
    1.  **Swap Thrashing Escape:** Line 217 passes `-p MemoryMax=<memory_max_bytes>` without `-p MemorySwapMax=0`, allowing a confined process to allocate gigabytes of swap and DoS the host workstation while staying under `MemoryMax`.
    2.  **Unvalidated `ResourceLimits`:** No minimum bounds are enforced on `max_pids`, `memory_max_bytes`, or `cpu_quota_percent`. Values like `max_pids = 0..=2` (remember `bwrap` + PID-1 reaper + child all consume tasks in the scope!), `memory_max_bytes = 0`, or `cpu_quota_percent = Some(0)` cause immediate `systemd-run` / `bwrap` failures.
    3.  **Per-Call vs. Startup `probe_cgroup_v2` & Exit-Code Masking:** Lines 223–224 do not clarify whether `probe_cgroup_v2` runs once at startup (cached in `SandboxProbe`) or on every `Exec` call (doubling D-Bus/scope overhead!). Nor do they specify how `run_bwrap` distinguishes a `systemd-run` scope-creation failure (exit `1` + stderr message) from a sandboxed command exiting `1`.
    4.  **`deploy/aetherd.service` User vs. System Contradiction (Line 521):** `ProtectKernelTunables=yes` and `ProtectKernelModules=yes` are privileged system-unit directives (ignored/failing in unprivileged `systemd --user` units), yet `systemd-run --user --scope` requires an unprivileged user systemd D-Bus session (`XDG_RUNTIME_DIR`) that system units do not have!
*   **Concrete Fix:**
    1.  Add `-p MemorySwapMax=0` to `build_systemd_scope_args`.
    2.  Validate `max_pids >= 4`, `memory_max_bytes >= 16 * 1024 * 1024` (16 MiB), and `cpu_quota_percent.map_or(true, |p| p >= 1)` at config/CLI parse time.
    3.  Cache `cgroup_v2_available` from startup `probe_sandbox_capabilities` in `DaemonCtx` (avoiding per-exec probing), and document `systemd-run` startup failure handling under `CgroupMode::Required`.
    4.  Make `deploy/aetherd.service` explicitly a **systemd user unit** (`~/.config/systemd/user/aetherd.service`, `WantedBy=default.target`), removing system-only `ProtectKernelTunables`/`ProtectKernelModules` directives and keeping user-compatible hardening (`UMask=0077`, `Restart=on-failure`, `TimeoutStopSec=15`, `KillSignal=SIGTERM`, `LimitNOFILE=4096`, `MemoryMax=512M`).

#### [M8] Major — `OpenAiCompatProvider` Circuit-Breaker `HalfOpen` Wedge & 4xx Poisoning; Adaptive Calibration Skew From Tool Schemas
*   **Lens:** Design Critic (Reliability & Correctness)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 3 `Adaptive Token-Estimation Calibration` (lines 335–340) and Pillar 5 `OpenAiCompatProvider Resilience` (lines 408–422)
*   **Finding & Rationale:**
    1.  **`HalfOpen` Concurrency Race & Cancellation Wedge:** Lines 420–421 allow one probe request in `HalfOpen`, but specify neither rejecting concurrent callers while the probe is in flight nor an RAII drop guard if `handle_ask` cancels/drops the probe future via `tokio::select!` (line 414). Without a drop guard, cancelling a `HalfOpen` probe leaves `probe_in_flight = true` forever, permanently wedging inference!
    2.  **Global Breaker Poisoned by 4xx Client Errors:** Line 419 increments `consecutive_failures` on any *"terminal failure"*. Five HTTP `400`/`422` errors from one misconfigured agent will trip the global circuit breaker and reject inference for all other healthy agents.
    3.  **Tool-Schema Distortion in Adaptive Token Calibration:** Line 339 computes `observed = (prompt_chars * 1000) / actual_prompt_tokens`, but OpenAI's `prompt_tokens` includes all 7 JSON tool schemas (~300–500 tokens per request). On a short prompt (e.g., 40 chars), `observed` collapses to the lower clamp (`1000` = 1 char/token, a 4x overestimate), causing premature Zone 1 eviction and false `BudgetPreempted` on live LLMs. Also unstated: whether updating `chars_per_token_milli` mutates existing Zone 0/1 `page.token_count` or tool truncation bounds.
*   **Concrete Fix:**
    1.  In `CircuitBreaker`, store `HalfOpen { probe_in_flight: bool }`, reject concurrent requests while `probe_in_flight == true`, and wrap the probe slot in a `Drop` guard that resets the state to `Open { opened_at: Instant::now() }` (or clears `probe_in_flight`) if dropped without recording a result.
    2.  Increment `consecutive_failures` only for upstream/transient failures (`429`, `5xx`, connect/timeout) — not client `400`/`404`/`422` responses.
    3.  Include serialized `req.tools` JSON char count in `prompt_chars` (or require `prompt_chars >= 200` and subtract estimated tool-schema overhead) before updating the EMA, and explicitly state that previously committed Zone 0/1 `page.token_count` values remain immutable (only new pages, truncation bounds, and pre-flight estimates use the updated ratio).

#### [M9] Major — `SubscribeEvents` 30s Long-Poll Collides With v0.1's 30s UDS Frame Timeout; Root `0o600` Exemption & TOCTOU on Config File
*   **Lens:** Design Critic (Protocol & Security)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 5 `SubscribeEvents Long-Poll` (lines 426–431) and Pillar 6 `Config File & Structured Logging` (lines 502–510)
*   **Finding & Rationale:**
    1.  **30s Timeout Collision:** v0.1 (`aether-os.md` §2) enforces a `30s` frame I/O timeout on UDS sockets. Allowing `SubscribeEvents.wait_ms` up to `30_000 ms` (line 426) causes legitimate max-duration long-polls to race directly against the 30s client/server I/O timeout.
    2.  **Root `0o600` Exemption & Stat-to-Open TOCTOU:** Line 506 skips `(meta.mode() & 0o077) == 0` when `euid == 0`, allowing a world-readable `0o644` config file containing plaintext `llm_api_key` to be accepted under root. Using `fs::symlink_metadata` followed by a separate file open also introduces a stat-to-open TOCTOU.
    3.  **Unstated Secret Redaction in `JsonLogFormatter`:** Line 510 serializes all tracing fields to JSON without explicitly stating that `llm_api_key` and `audit_hmac_key` are redacted from `Debug` implementations and tracing spans.
*   **Concrete Fix:**
    1.  Cap `SubscribeEvents.wait_ms` at `25_000 ms` (leaving a 5s margin under the 30s UDS frame timeout, or explicitly extend client read timeout to `wait_ms + 10s`).
    2.  Open `--config` via `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` and validate `fstat(fd)` (`S_ISREG`, `uid == euid`, `(mode & 0o077) == 0`) unconditionally, including when `euid == 0`.
    3.  Add an explicit redaction invariant: `DaemonConfig` / `DaemonFileConfig` custom `Debug` (or redaction) must never emit `llm_api_key` or `audit_hmac_key` bytes into `Pretty` or `Json` logs.

#### [M10] Major — Comprehension & Spec Consistency Gaps: Undefined Terms, Ambiguous Error Codes, Unexplained `doctor` Seccomp Probe, and Unenumerated Audit Events
*   **Lens:** Comprehension + Structural
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Lines 17, 71, 73, 75, 117, 126, 257, 333, 373, 381, 388, 390, 482, 493, 497, 499
*   **Finding & Rationale:**
    1.  **Undefined Project & Internal Terms:** The Feature Range uses `EGM` (L20, L384), `Elephant`/`Goldfish`/`Zone 1`/`VCM` (L67, L75, L129), `TurnGate` (L75, L391–393), `protected_paths` (L317, L480), `GENESIS_HASH` (L497), `DeterministicProvider` directives (`[[tool:...]]`, L71), and raw internal Rust symbols (`combined_cancel.0`, `combine_cancel_many`, `AuditActor`, `AuditCommand`, `AuditEntryView`) without inline definitions or targeted v0.1 section links.
    2.  **Ambiguous Error Codes:** Line 373 (`ErrorCode::CapabilityDenied / SandboxDenied`) and line 388 (`ErrorCode::CapabilityDenied / AttenuationViolation`) leave exact error-code selection ambiguous and inconsistent with CUJ 7 line 73 (`ErrorCode::SandboxDenied`). Unlike v0.1, there is no v1.0 Exhaustive Error Mapping Table.
    3.  **Scratch-Note Phrasing & Missing `doctor` Seccomp Mechanism (Line 117):** Line 117 reads as internal drafting dialogue (*"add `aether-sandbox.workspace = true`? **No** — ... or ..."*) and only lists `bwrap`, `systemd-run`, and `SYS_openat2` for `aether doctor`, never explaining how `aether-cli` probes `SECCOMP` (CUJ 10 L90) without depending on `aether-sandbox`.
    4.  **Unenumerated `AuditEventType` Additions:** Pillars 3–4 reference `ClockRollbackDetected` (L333), `NetRequest` (L381), and `GoldfishDelegated` (L390), but these new enum variants (and whether `AuditCheckpointed` / `BackupCompleted` are audited) are omitted from the protocol types specification.
    5.  **Unexplained `N1` / `B1`–`M7` Omission:** Line 17 claims to close *"every remaining technical finding from `reviews/06_drift_report.md`"* while enumerating only `N2`–`N8`, without noting that `B1`–`B3`, `M1`–`M7`, and `N1` were already closed in v0.1.
*   **Concrete Fix:**
    1.  Add a concise **v0.1 Carry-Over Glossary** in `Overview` (1-line definitions + v0.1 section links for `EGM`, `Elephant`/`Goldfish`, `VCM`/`Zone 0-2`, `TurnGate`, `protected_paths`, `GENESIS_HASH`, and a note that `B1`–`B3`/`M1`–`M7`/`N1` were closed in v0.1); replace internal Rust identifiers (`combined_cancel.0`) with behavioral descriptions.
    2.  Add a **v1.0 Error Code & Audit Event Table** pinning exact `ErrorCode`s (e.g., `HttpFetch` unlisted host/port/scheme -> `CapabilityDenied` vs. private IP/userinfo/redirect-limit/SSRF -> `SandboxDenied`; `DelegateGoldfish` missing cap -> `CapabilityDenied` vs. `budget > max_child_budget` or disallowed role -> `AttenuationViolation`) and explicitly listing every new `AuditEventType` variant (`NetRequest`, `GoldfishDelegated`, `ClockRollbackDetected`, and whether critical or normal).
    3.  Rewrite line 117 cleanly and specify `aether doctor`'s seccomp probe (e.g., piping a minimal 1-instruction `SECCOMP_RET_ALLOW` `SockFilter` or `ptrace`-deny test into `bwrap --seccomp <fd> -- /usr/bin/true`).

---

### Nits

#### [N1] Nit — Negative `PRAGMA user_version` Not Rejected by Migration Guard
*   **Lens:** Design Critic (Data Integrity)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 6 `SQLite Migrations & Integrity Checks` (lines 446–476)
*   **Finding & Rationale:** SQLite's `PRAGMA user_version` is a signed 32-bit integer. Checking only `> *_SCHEMA_VERSION` and `== 0` lets a corrupted/tampered negative value (`-1`) slip past both branches without migrating or failing closed. Additionally, note that `PRAGMA quick_check` validates B-tree and `UNIQUE` integrity but does not run `PRAGMA foreign_key_check`.
*   **Concrete Fix:** Reject `version < 0 || version > *_SCHEMA_VERSION` with `MigrationError::UnsupportedSchemaVersion`.

#### [N2] Nit — Premature `Status: Approved` Metadata and `aetherd` `serde` Dependency Note
*   **Lens:** Structural + Comprehension
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Header metadata (line 4) and `Workspace Layout` (line 116)
*   **Finding & Rationale:** Line 4 marks the spec `Status: Approved` while EGM Goldfish review is still open. Line 116 says *"add `serde.workspace = true`"* to `crates/aetherd/Cargo.toml`, which looks contradictory against `06_drift_report.md` (`N1`, which flagged `serde` as already present and unused) unless the spec notes `N1` removed it in v0.1 and v1.0 re-adds it for `config.rs`.
*   **Concrete Fix:** Set line 4 to `In Review` until review findings are resolved; add a brief parenthetical on line 116 noting `serde` was removed under `N1` and is re-enabled for `DaemonFileConfig`.

#### [N3] Nit — Minor Edge Cases in `N4` (`Preempted` Ancestor Refund), `AuditExport` Bounds, and `Retry-After` HTTP-Date
*   **Lens:** Design Critic (Edge Cases)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 1 `N4` (line 125), Pillar 5 `OpenAiCompatProvider` (line 413), Pillar 6 `AuditExport` (lines 498–500)
*   **Finding & Rationale:**
    1.  In `N4`, refunding unused tokens to a surviving ancestor whose state is `AgentState::Preempted` strands those tokens because v0.1's state machine forbids `Preempted -> Ready` transitions. Clarify whether `Preempted` ancestors are skipped (walking further up) or retained for accounting.
    2.  In `AuditExport`, specify a hard upper cap on `limit` (e.g., `1..=5000`, treating `0` as empty or `InvalidRequest`) and confirm `last_seq: None` when `count == 0`.
    3.  In `OpenAiCompatProvider`, explicitly note that non-integer HTTP-date `Retry-After` headers fall back to exponential backoff rather than failing.
*   **Concrete Fix:** Add one clarifying sentence at each of the three locations.

#### [N4] Nit — Pillar 7 Feature-Range Deferral, `DaemonHealth` Formula Rationale, and Struct Duplication
*   **Lens:** Structural
*   **Affected Scope:** `docs/designs/aether-os-v1.md` — Pillar 2 (L196–L215), Pillar 3 (L262–L282), Pillar 4 (L347–L351), Pillar 6 (L516), Pillar 7 (L518–L522)
*   **Finding & Rationale:**
    1.  Pillar 7 defers its entire CLI specification to `## Detailed Implementation Plan` (line 520), leaving the Feature Range incomplete for a reader reviewing lines 1–524.
    2.  Line 516 omits `clock_rollback_detected` from the `HealthReport.healthy` boolean expression without explaining whether `healthy: true` during/after a clock rollback is intentional.
    3.  `SandboxCapabilities`, `HttpMethod`, and other structs are defined verbatim in both the Feature Range and `## Detailed Implementation Plan` (lines 561–576), creating a maintenance/drift risk.
*   **Concrete Fix:** Summarize the Pillar 7 CLI command groups directly in lines 518–522; add a 1-sentence rationale for `clock_rollback_detected` in `HealthReport.healthy`; keep exact Rust struct definitions single-sourced in one section.

---

## 5. Verified Sound Areas

*   **31 x86_64 Syscall Numbers (Lines 160–177):** All 31 `__NR_*` numbers were cross-checked directly against `/usr/include/asm/unistd_64.h` and are 100% accurate; cBPF jump offsets in `[1]` and `[4 + i]` are arithmetically exact (subject to re-indexing once the **[B2]** x32 check is inserted).
*   **URL Userinfo Rejection & Per-Hop Redirect Re-Validation (Lines 372–378):** Rejecting URL username/password on every hop and manually looping redirects via `Policy::none()` with `MAX_REDIRECTS = 5` is structurally sound once **[B3]** and **[M1]** are fixed.
*   **Goldfish Recursion Prevention (Lines 321, 326, 386):** Denying `Delegate` in `is_goldfish_allowed_scope`, stripping it in `attenuate_goldfish_readonly`, and requiring `AgentRole::Elephant` cleanly prevents Goldfish-to-Goldfish recursive delegation.
*   **Two-Phase VCM Persistence (`N8`, Line 129) & `Notify` Registration Order (Line 429):** Splitting `prepare_append_history` / `commit_append_history` cleanly preserves the `Mutex<Kernel>` non-await invariant, and pinning + calling `notified.as_mut().enable()` before `events_after` eliminates lost-wakeup races on `SubscribeEvents`.
*   **Drift Fixes `N2`, `N3`, `N5`, `N6`, `N7` (Lines 123–128):** Root fixes directly address the corresponding `06_drift_report.md` findings (with `N3` needing extension to `audit_checkpoints` per **[M3]**).
*   **`allow_loopback_net_for_tests` Isolation (Lines 382, 505):** Keeping the loopback override strictly Rust-config-only and excluded from CLI flags, env vars, and `#[serde(deny_unknown_fields)]` `DaemonFileConfig` is strong defense-in-depth.
*   **Heading Hierarchy & Markdown Syntax:** Zero skipped heading levels and zero malformed tables or code blocks across the Feature Range.
