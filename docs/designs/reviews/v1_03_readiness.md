# AetherOS v1.0 Implementation Readiness & Codebase Details Review

*   **Reviewer:** `goldfish-readiness` (fresh-context Goldfish reviewer — EGM `egm-implementation-readiness` + `egm-codebase-details`)
*   **Date:** 2026-12-31
*   **Target Spec:** `docs/designs/aether-os-v1.md` (specifically `## Detailed Implementation Plan` and cross-referenced architecture/DDL/API sections)
*   **Verified Host Baseline:** Linux x86_64 `7.3.11-2-omarchy`, `bubblewrap 0.13.1`, `/usr/include/asm/unistd_64.h`, `/usr/include/asm/unistd_x32.h`, `/usr/include/linux/{audit,seccomp,bpf_common}.h`, SQLite `3.55.0` (`rusqlite 0.44.0` bundled), `reqwest 0.13.6`, `tracing-subscriber 0.3.24`

## Summary

| Severity | Count |
| :--- | :---: |
| **Blocker** | **5** |
| **Major** | **9** |
| **Nit** | **4** |

---

## Verified Clean Areas

*   **Zero New External Cargo Dependencies:** Verified against `Cargo.toml`, all 5 crate `Cargo.toml` files, and `Cargo.lock`:
    *   `serde` (for `aetherd`) and `libc` + `tokio` `signal`/`time` (for `aether-cli`) are already locked in `Cargo.lock` and declared in `[workspace.dependencies]`.
    *   `reqwest 0.13.6` (`default-features = false, features = ["json", "rustls"]`) exposes `Url::parse`, `ClientBuilder::resolve`, `ClientBuilder::no_proxy`, and `redirect::Policy::none`.
    *   `rusqlite 0.44.0` bundles SQLite `3.55.0`, which supports parameterized `VACUUM INTO ?1` and `PRAGMA quick_check` / `PRAGMA user_version`.
    *   `tracing-subscriber 0.3.24` (default features + `env-filter`) exposes `fmt::FormatEvent<S, N>` for the custom zero-dep `JsonLogFormatter`.
    *   `tokio` in `aether-kernel` already has `sync` (`tokio::sync::Notify`) and `aetherd` already has `net` (`tokio::net::lookup_host`).
*   **All 31 Linux x86_64 `__NR_*` Syscall Numbers & Constants:** Verified every single syscall number (`ptrace=101` through `io_uring_register=427`) against `/usr/include/asm/unistd_64.h`, plus `AUDIT_ARCH_X86_64 = 0xC000_003E`, `SECCOMP_RET_KILL_PROCESS = 0x8000_0000`, `SECCOMP_RET_ERRNO_EPERM = 0x0005_0001`, `SECCOMP_RET_ALLOW = 0x7FFF_0000`, `BPF_LD_W_ABS = 0x20`, `BPF_JMP_JEQ_K = 0x15`, and `BPF_RET_K = 0x06`. *(See `[B1]` for the missing x32 ABI check.)*
*   **Concurrency & Deadlock Freedom (`Mutex<Kernel>`, `TurnGate`, `mutation_lock`, `audit.db` MPSC):**
    *   `std::sync::Mutex<Kernel>` is never held across `.await` or `spawn_blocking` (including N8's two-phase `prepare_append_history` -> `state.db` -> `commit_append_history` and `SubscribeEvents` `Notify` pin-and-enable-before-check pattern).
    *   Nested `delegate_goldfish` inside `Ask` cleanly avoids `TurnGate` single-permit deadlock (`acquire_turn_gate = false`) and does not nest `mutation_lock` (`handle_ask` does not hold `mutation_lock`).
    *   `AuditCommand::Checkpoint` and `AuditCommand::Backup` execute sequentially on the dedicated `AuditActor` writer thread without circular waits.
*   **Disjoint File Ownership Matrix:** All 6 groups in `docs/designs/aether-os-v1.md` (lines 528–577) have zero overlapping file paths. *(See `[M4]` for required DAG wave staging and cross-crate struct-literal updates.)*

---

## Blockers

### [B1] Blocker — cBPF Seccomp Program Fails to Block Linux x32 ABI Syscalls
*   **Affected Scope:** `docs/designs/aether-os-v1.md` lines 163–169 (`crates/aether-sandbox/src/seccomp.rs`)
*   **Discrepancy & Technical Rationale:**
    The spec claims instruction `[1]` (`arch == AUDIT_ARCH_X86_64`) + `[2]` (`SECCOMP_RET_KILL_PROCESS`) *"blocks 32-bit/x32 ABI bypass"*. That is **false on Linux x86_64**. Verified directly in `/usr/include/asm/unistd.h` and `/usr/include/asm/unistd_x32.h`:
    *   32-bit i386 compat syscalls use `AUDIT_ARCH_I386`, which `[1]` blocks.
    *   **x32 ABI syscalls also report `seccomp_data.arch == AUDIT_ARCH_X86_64` (`0xC000_003E`)** and set bit 30 (`__X32_SYSCALL_BIT = 0x4000_0000`) in `seccomp_data.nr` (e.g., x32 `io_uring_setup` is `0x4000_0000 + 425`, x32 `bpf` is `0x4000_0000 + 321`, x32 `process_vm_readv` is `0x4000_0000 + 539`).
    *   Because `[4..34]` only check exact `nr == DENIED_SYSCALLS[i]`, every x32 syscall passes `[1]`, misses all 31 `JEQ` comparisons, and falls through to `[35]` `SECCOMP_RET_ALLOW`.
*   **Unambiguous Fix:**
    Add `const BPF_JMP_JGE_K: u16 = 0x35;` (`BPF_JMP | BPF_JGE | BPF_K`, verified against `/usr/include/linux/bpf_common.h`: `0x05 | 0x30 | 0x00`) and `const X32_SYSCALL_BIT: u32 = 0x4000_0000;`. Update the program to **39 instructions (312 bytes)** (`312 < PIPE_BUF = 4096`):
    *   `[0]`: `SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: OFFSET_ARCH }`
    *   `[1]`: `SockFilter { code: BPF_JMP_JEQ_K, jt: 1, jf: 0, k: AUDIT_ARCH_X86_64 }`
    *   `[2]`: `SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_KILL_PROCESS }` *(blocks i386 / non-x86_64 ABI)*
    *   `[3]`: `SockFilter { code: BPF_LD_W_ABS, jt: 0, jf: 0, k: OFFSET_NR }`
    *   `[4]`: `SockFilter { code: BPF_JMP_JGE_K, jt: 0, jf: 1, k: X32_SYSCALL_BIT }` *(if `nr >= 0x4000_0000`, jump to `[5]`; else `[6]`)*
    *   `[5]`: `SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_KILL_PROCESS }` *(blocks x32 ABI and high-bit `nr`)*
    *   `[6 + i]` for `i in 0..31`: `SockFilter { code: BPF_JMP_JEQ_K, jt: (31 - i) as u8, jf: 0, k: DENIED_SYSCALLS[i] }` *(on match PC = `6 + i + 1 + (31 - i) = 38`; on mismatch PC = `6 + i + 1`)*
    *   `[37]`: `SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW }`
    *   `[38]`: `SockFilter { code: BPF_RET_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO_EPERM }`

### [B2] Blocker — `resolve_tool_cap("http_fetch")` Cannot Safely Parse URLs Inside `aether-kernel` (Missing Dependency & URL-Parser Differential Risk)
*   **Affected Scope:** `docs/designs/aether-os-v1.md` lines 330–332, 552; `crates/aether-kernel/Cargo.toml`; `crates/aether-kernel/src/cap.rs`; `crates/aetherd/src/daemon.rs` (`run_ask_tool`)
*   **Discrepancy & Technical Rationale:**
    `crates/aether-kernel/Cargo.toml` does **not** depend on `reqwest` or `url` (and must remain lean with zero new dependencies). Yet the plan instructs `impl-kernel` to add a `resolve_tool_cap` arm for `"http_fetch"` matching *"parsed host, port, and scheme"* without defining how `args` are parsed or pre-normalized.
    If `impl-kernel` writes an ad-hoc string parser for `args["url"]` in `cap.rs` while `aetherd/src/net.rs` parses with `reqwest::Url::parse`, subtle URL differences (userinfo `@`, backslashes, IPv6 brackets, decimal/octal/hex IPv4, default ports) create a classic URL-parser-differential SSRF vulnerability. Similarly, `"semfs_index"` requires canonicalized `root_path` (filesystem I/O cannot happen inside `aether-kernel` under the `Kernel` mutex), and `"delegate_goldfish"`'s exact argument matching contract is unspecified.
*   **Unambiguous Fix:**
    Mirror `run_ask_tool`'s existing `"exec"` pre-normalization pattern (`crates/aetherd/src/daemon.rs:2471–2499`) and specify the exact `args` contract for all three new arms:
    1.  **`"http_fetch"`**: Before locking `Kernel`, `run_ask_tool` parses `args["url"]` with `reqwest::Url::parse`, rejects non-`http`/`https`, userinfo (`!url.username().is_empty() || url.password().is_some()`), and missing host/port, then overwrites `normalized_args["_scheme"]` (`"http"`/`"https"`), `normalized_args["_host"]` (lowercased host with IPv6 brackets stripped), and `normalized_args["_port"]` (`u16`). `CapabilityTable::resolve_tool_cap("http_fetch", ...)` reads `_scheme`, `_host`, `_port` (failing closed with `CapabilityDenied` if absent) and selects an active `CapabilityScope::Net` where `allowed_hosts` matches `_host` case-insensitively, `allowed_ports` contains `_port`, and `(_scheme == "https" || allow_http)`.
    2.  **`"semfs_index"`**: Before locking `Kernel`, `run_ask_tool` canonicalizes `args["root_path"]` via `canonicalize_dir_nosymlink` inside `spawn_blocking` and overwrites `normalized_args["root_path"]`. `resolve_tool_cap("semfs_index", ...)` validates `validate_abs_path` and selects the most-specific active `CapabilityScope::SemFsWrite { root }` where `target.starts_with(root)`.
    3.  **`"delegate_goldfish"`**: `resolve_tool_cap("delegate_goldfish", ...)` requires `args["token_budget"].as_u64()` (`>= 1`) and selects an active `CapabilityScope::Delegate { max_child_budget, allow_roles, .. }` where `allow_roles.contains(&AgentRole::Goldfish)` and `token_budget <= max_child_budget`.

### [B3] Blocker — N4 Directly Breaks Existing v0.1 Test `sched::tests::escrow_refund_and_cascading_kill`
*   **Affected Scope:** `crates/aether-kernel/src/sched.rs:485–496` vs `docs/designs/aether-os-v1.md` lines 134, 591
*   **Discrepancy & Technical Rationale:**
    `crates/aether-kernel/src/sched.rs` lines 485–496 explicitly test the old v0.1 behavior that N4 fixes:
    ```rust
    // Kill gf cascades to gc; refunds only gf's unused (40) to surviving Elephant
    // (gc's parent is gf which is in the killed subtree, so gc's unused is dropped).
    let kill = sched.kill_cascade(gf_id, 10).unwrap();
    ...
    assert_eq!(kill.parent_refunds, vec![(ele_id, 40)]);
    assert_eq!(sched.get(ele_id).unwrap().token_budget_total, 160);
    ```
    Under N4 (walking upward to nearest surviving ancestor outside `visited`), `gc`'s unused `30` is refunded to `ele_id` along with `gf`'s `40`, producing `kill.parent_refunds == vec![(ele_id, 70)]` and `ele.token_budget_total == 190`. The spec states *"All 87 v0.1 tests + all new v1.0 unit & E2E tests pass"* without flagging that this existing test must be updated.
*   **Unambiguous Fix:**
    Explicitly specify in `crates/aether-kernel/src/sched.rs` (File Ownership Matrix & Verification Matrix) that `sched::tests::escrow_refund_and_cascading_kill` is updated to assert `kill.parent_refunds == vec![(ele_id, 70)]` and `sched.get(ele_id).unwrap().token_budget_total == 190`, and mandate identical deterministic ancestor-refund aggregation (e.g., accumulating into a `Vec<(AgentId, u64)>` keyed by first-seen surviving ancestor) in both `Scheduler::kill_cascade` and `daemon.rs::preview_kill_cascade`.

### [B4] Blocker — `SingleScopeArgs` Clap Group Conflicts with Multi-Flag `Net`/`Delegate` Options and Existing Test `clap_rejects_invalid_usage`
*   **Affected Scope:** `crates/aether-cli/src/main.rs:155–167, 1049–1055` vs `docs/designs/aether-os-v1.md` line 522
*   **Discrepancy & Technical Rationale:**
    `SingleScopeArgs` in `crates/aether-cli/src/main.rs:156` has `#[group(required = true, multiple = false)]`.
    1.  Adding `--net-host`, `--net-port`, `--net-allow-http`, `--net-max-bytes`, `--delegate-max-children`, and `--delegate-max-budget` into `SingleScopeArgs` causes Clap to **reject** valid multi-flag commands like `aether cap grant <ID> --net-host example.com --net-port 443 --net-allow-http` or `aether cap grant <ID> --delegate-max-children 2 --delegate-max-budget 500` as argument conflicts!
    2.  Conversely, simply removing `#[group(required = true, multiple = false)]` breaks the existing v0.1 unit test `clap_rejects_invalid_usage` (`crates/aether-cli/src/main.rs:1049–1053`), which asserts `Cli::try_parse_from(["aether", "cap", "grant", &uuid])` fails with `ErrorKind::MissingRequiredArgument` (exit code `2`).
    3.  Furthermore, `CapabilityScope::Delegate` requires `allow_roles: Vec<AgentRole>`, which has neither a CLI flag nor a documented default when using `--delegate-max-children`/`--delegate-max-budget`.
*   **Unambiguous Fix:**
    1.  Use a Clap `ArgGroup` (`#[command(group(ArgGroup::new("scope").required(true).multiple(false)))]` or `#[arg(long, group = "scope")]`) on **only** the primary selector fields: `scope_json`, `fs_read`, `fs_write`, `semfs_query`, `semfs_write`, `infer_max_tokens`, `net_host` (`Vec<String>`), and `delegate_max_children` (`Option<u32>`).
    2.  Place modifier fields **outside** the `"scope"` group with explicit `requires` attributes:
        *   `net_port: Vec<u16>`, `net_allow_http: bool`, `net_max_bytes: Option<usize>` -> `#[arg(long, requires = "net_host")]`
        *   `delegate_max_budget: Option<u64>` -> `#[arg(long, requires = "delegate_max_children")]`, and add `requires = "delegate_max_budget"` to `delegate_max_children`
        *   Optional repeatable `delegate_allow_role: Vec<RoleArg>` -> `#[arg(long = "delegate-role", requires = "delegate_max_children")]`, defaulting to `vec![AgentRole::Goldfish]` when omitted.
    3.  This preserves `ErrorKind::MissingRequiredArgument` (exit `2`) when no scope is passed, rejects mixing scope families, and allows all multi-flag `Net`/`Delegate` combinations cleanly.

### [B5] Blocker — Adaptive Token Calibration (`chars_per_token_milli`) Is Not Restored on Restart, Is Overwritten by `insert_agent_row`, and Is Not Wired Into Estimation Paths
*   **Affected Scope:** `docs/designs/aether-os-v1.md` lines 267–273, 554, 564, 570 vs `crates/aether-kernel/src/{lib.rs,vcm.rs}`, `crates/aetherd/src/{state.rs,daemon.rs}`
*   **Discrepancy & Technical Rationale:**
    1.  **Missing startup restoration:** `AgentInfo` does not carry `chars_per_token_milli`, `StateStore::load_all()` (`state.rs:423`) returns only `(Vec<AgentInfo>, Vec<CapabilityRecord>, HashMap<AgentId, Vec<VcmPage>>)`, and neither `Kernel::restore_state()` (`aether-kernel/src/lib.rs:816`) nor `VcmManager::restore_agent_pages()` (`vcm.rs:703`) accepts `chars_per_token_milli`. Persisted calibrations are lost across every daemon restart.
    2.  **Silent reset on `save_agent`:** `StateStore::insert_agent_row()` (`state.rs:150`) uses `INSERT OR REPLACE INTO agents (agent_id, ..., updated_at_ms)` without `chars_per_token_milli`, resetting the column to `DEFAULT 4000` whenever `save_agent` is called.
    3.  **Calibration unused in VCM & preflight budget checks:** `VcmManager::prepare_append_history` / `append_history` / `push_ephemeral` / `insert_faulted_copy` (`vcm.rs`) and `handle_ask` preflight `est_prompt` (`daemon.rs:1951`) currently invoke free functions `estimate_tokens`/`estimate_page_tokens`/`truncate_to_tokens` hardcoded to `/ 4`. The spec never states whether these paths switch to per-agent `chars_per_token_milli`, leaving calibration dead code if not wired.
    4.  **`CassetteProvider` provider-name pitfall:** `CassetteProvider::name()` (`infer.rs:146`) returns `"cassette"`. Gating calibration on `ctx.provider.name() != "deterministic"` will calibrate during `CassetteProvider(DeterministicProvider)` runs unless gated on `ctx.provider.name() == "openai"` (or explicitly documented).
    5.  **`req` moved into `complete(req)`:** In `daemon.rs:2017`, `req` is moved into `ctx.provider.complete(req)`, so `prompt_chars` must be computed from `req.messages` *before* calling `complete(req)`.
*   **Unambiguous Fix:**
    1.  Add `StateStore::load_agent_calibrations(&self) -> Result<HashMap<AgentId, u32>, KernelError>` and `StateStore::update_agent_chars_per_token_milli(&self, agent_id: AgentId, milli: u32, now_ms: i64) -> Result<(), KernelError>`. Update `insert_agent_row` to use `INSERT INTO agents (...) VALUES (...) ON CONFLICT(agent_id) DO UPDATE SET ...` (preserving `chars_per_token_milli`).
    2.  Add `VcmManager::set_chars_per_token_milli(&mut self, agent_id: AgentId, milli: u32)` and `Kernel::set_agent_chars_per_token_milli(...)`, called in `start_daemon` right after `kernel.restore_state(...)`.
    3.  Add `estimate_tokens_with_milli(text, milli)`, `estimate_page_tokens_with_milli(content, tool_calls, milli)`, and `truncate_to_tokens_with_milli(text, max_tokens, milli)` in `vcm.rs`, and wire `AgentVcm.chars_per_token_milli` into `prepare_append_history`, `push_ephemeral`, `insert_faulted_copy`, and `handle_ask` preflight `est_prompt` (identical to `/ 4` when `milli == 4000`).
    4.  Compute `prompt_chars` before `ctx.provider.complete(req)` (summing `m.content.chars().count()` + serialized `tool_calls` char count) and gate calibration on `ctx.provider.name() == "openai" && resp.prompt_tokens > 0`.

---

## Majors

### [M1] Major — `pre_exec` `dup2(seccomp_raw_fd, 3)` Risks Clobbering Rust's Internal `Command` Exec-Error Pipe FD 3
*   **Affected Scope:** `docs/designs/aether-os-v1.md` lines 173–175 (`crates/aether-sandbox/src/bwrap.rs`, `crates/aether-sandbox/src/seccomp.rs`)
*   **Finding & Guidance:**
    Hardcoding `--seccomp 3` and calling `libc::dup2(seccomp_raw_fd, 3)` in `pre_exec` is unsafe if Rust's `std::process::Command` internal `O_CLOEXEC` exec-error pipe (allocated inside `Command::spawn` *after* `create_seccomp_pipe`) happens to receive FD `3`. Overwriting FD `3` strips its `O_CLOEXEC` flag and breaks `spawn()`'s error-reporting pipe (risking a hang or spurious `EBADF`).
    Live host verification confirms `systemd-run --user --scope` inherits arbitrary non-`CLOEXEC` FDs (verified with FD `12` and FD `3`).
*   **Unambiguous Fix:**
    Do not `dup2` onto FD `3`. Keep the `OwnedFd` returned by `create_seccomp_pipe()` (created with `O_CLOEXEC`, so it cannot collide with Rust's subsequently opened exec-error pipe), pass `Some(seccomp_fd.as_raw_fd())` into `build_bwrap_args(spec: &BwrapSpec, seccomp_fd: Option<RawFd>)` emitting `--seccomp <raw_fd>`, and in `pre_exec` simply clear `FD_CLOEXEC` on that exact FD via `libc::fcntl(seccomp_raw_fd, libc::F_SETFD, 0)` before `setrlimit`.

### [M2] Major — `probe_cgroup_v2` / `probe_sandbox_capabilities` Signatures, Per-`Exec` Probe Overhead, and Startup Degradation Semantics Unspecified
*   **Affected Scope:** `docs/designs/aether-os-v1.md` lines 199–208, 429, 546–548 (`crates/aether-sandbox/src/{lib,cgroup,bwrap}.rs`, `crates/aetherd/src/daemon.rs`)
*   **Finding & Guidance:**
    1.  The spec does not declare whether `probe_cgroup_v2` and `probe_sandbox_capabilities` are synchronous (`std::process::Command`) or `async` (`tokio::process::Command`). Calling a synchronous probe inside `async fn start_daemon` or `run_sandboxed` blocks a Tokio worker thread for up to 5 seconds.
    2.  Spec lines 199–201 imply `run_sandboxed` calls `probe_cgroup_v2(&spec.systemd_run_bin)` on every `CgroupMode::Auto` / `CgroupMode::Required` invocation, doubling D-Bus scope spawns per `Exec`.
    3.  Startup behavior when `SeccompMode::Required` or `CgroupMode::Required` is configured but the startup probe reports unavailable is ambiguous: `HealthReport.healthy` (line 429) checks `(!sandbox.seccomp_enforced || sandbox.seccomp_available) && (!sandbox.cgroup_v2_enforced || sandbox.cgroup_v2_available)`, implying `start_daemon` still starts and reports `healthy: false` while `Exec` fails closed with `SandboxUnavailable`, whereas an implementer might instead fail `start_daemon`.
*   **Unambiguous Fix:**
    1.  Define `probe_cgroup_v2(systemd_run_bin: &Path) -> bool` and `probe_sandbox_capabilities(bwrap_bin: &Path, systemd_run_bin: &Path) -> SandboxProbe` as synchronous functions (with a 5s wait loop or `wait_timeout` poll), invoked inside `tokio::task::spawn_blocking` during `start_daemon`.
    2.  In `aetherd`, resolve `CgroupMode::Auto` **once** at startup from `sandbox.cgroup_v2_available` (`true -> CgroupMode::Required`, `false -> CgroupMode::Disabled`) so `run_sandboxed` never re-probes on every `Exec` (in `aether-sandbox`, `CgroupMode::Auto` can check a `OnceLock`/cached probe or pass `systemd-run` directly when `CgroupMode::Required`).
    3.  Explicitly confirm that `start_daemon` records `SandboxCapabilities` and stays up (reporting `healthy: false` in `DaemonHealth` if an enforced feature is unavailable), while `Exec` fails closed with `ErrorCode::SandboxUnavailable`.

### [M3] Major — `HttpFetch` Missing `.no_proxy()`, Bracketed IPv6 Literal Handling, and Exhaustive `CapabilityScope` Match Sites
*   **Affected Scope:** `docs/designs/aether-os-v1.md` lines 255–258, 294–312, 552, 570; `crates/aether-kernel/src/{cap.rs,lib.rs}`; `crates/aetherd/src/{net.rs,daemon.rs}`
*   **Finding & Guidance:**
    1.  **Proxy bypass of SSRF IP pinning:** `reqwest::Client::builder()` enables environment proxy detection (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`) by default. If a proxy env var is set, `reqwest` bypasses `ClientBuilder::resolve(host, pinned_addr)` and forwards the request through the proxy.
    2.  **IPv6 literal host handling:** `reqwest::Url::parse("http://[::ffff:127.0.0.1]/")` returns `url.host_str() == Some("[::ffff:7f00:1]")` (with brackets). Passing `(host_str, port)` directly to `tokio::net::lookup_host` fails `getaddrinfo` instead of checking `is_blocked_ip(IpAddr::V6(v6), allow_loopback)`.
    3.  **Exhaustive match omissions:** The spec omits explicit behavior for the 3 new `CapabilityScope` variants in:
        *   `crates/aether-kernel/src/cap.rs:68` (`scope_dir_paths`): `SemFsWrite { root } => vec![root.as_path()]`, `Net | Delegate => vec![]`.
        *   `crates/aether-kernel/src/cap.rs:192` (`scope_matches_path_bounds`): `SemFsWrite { root } => path_bounds.iter().any(|b| root.starts_with(b))`, `Net | Delegate => true`.
        *   `crates/aether-kernel/src/lib.rs:293, 410, 449`: error strings currently hardcode `"FsRead, SemFsQuery, or Infer"` and must add `Net`.
        *   `crates/aetherd/src/daemon.rs:687` (`canonicalize_scope`): `SemFsWrite { root }` must call `canonicalize_dir_nosymlink(&root)?`; `Net` must trim, lowercase, and deduplicate `allowed_hosts`; `Delegate` passes through.
*   **Unambiguous Fix:**
    1.  Mandate `.no_proxy()` on the per-hop `reqwest::Client::builder()` in `crates/aetherd/src/net.rs`.
    2.  Inspect `url.host()` (`Host::Ipv4(v4)`, `Host::Ipv6(v6)`, `Host::Domain(dom)`) first: for IP literals, check `is_blocked_ip(ip, allow_loopback)` directly without calling `lookup_host`; only call `lookup_host((dom, port))` and `ClientBuilder::resolve(dom, pinned_addr)` for `Host::Domain`.
    3.  Document the exact `scope_dir_paths`, `scope_matches_path_bounds`, `canonicalize_scope`, and error-message updates above.

### [M4] Major — Missing Exact `DaemonConfig` Definition, Cross-Crate Struct-Literal Updates, and Build Phasing Checkpoints
*   **Affected Scope:** `docs/designs/aether-os-v1.md` lines 528–577; `crates/aetherd/src/lib.rs:39`; `crates/aetherd/tests/e2e_os.rs:34, 50, 1356, 1657`; `crates/aether-cli/tests/e2e_cli.rs:49`; `crates/aether-cli/src/format.rs:509, 545`; `crates/aether-sandbox/src/bwrap.rs:324`
*   **Finding & Guidance:**
    1.  The spec adds fields to `DaemonConfig` (`crates/aetherd/src/lib.rs:39`), `BwrapSpec` (`bwrap.rs:21`), `RequestEnvelope`/`ResponseEnvelope` (`syscall.rs:11,17`), `DaemonStatus` (`types.rs:240`), `VcmInspectInfo` (`types.rs:186`), and `SyscallRequest::SubscribeEvents` (`syscall.rs:120`), without listing the exact `DaemonConfig` struct definition and `Default` values or noting that `crates/aether-cli/tests/e2e_cli.rs:49` (`impl-cli`), `crates/aether-cli/src/format.rs:509,545` (`impl-cli`), and `crates/aetherd/tests/e2e_os.rs:34,50,1356,1657` (`impl-daemon`) construct these structs with exhaustive literals.
    2.  Per `implementation-readiness-standard.md` (*Phasing & Checkpoints*), the plan must partition work into ordered, buildable, testable phases. Because of the 5-crate DAG, running all 5 crate implementers without wave ordering breaks downstream compilation until upstream types freeze.
*   **Unambiguous Fix:**
    1.  Freeze the exact `DaemonConfig` struct (with `impl Default` using `SeccompMode::Required`, `CgroupMode::Auto`, `ResourceLimits::default()`, `systemd_run_bin: PathBuf::from("/usr/bin/systemd-run")`, `audit_hmac_key_path: None`, `allow_loopback_net_for_tests: false`, `max_concurrent_turns: 4`, `bwrap_bin: PathBuf::from("/usr/bin/bwrap")`, `provider: ProviderConfig::Deterministic`) so `e2e_os.rs` and `e2e_cli.rs` can use `..DaemonConfig::default()`.
    2.  Add an explicit 4-wave execution schedule with per-wave `cargo test -p <crate>` checkpoints:
        *   **Wave 1 (parallel):** `Cargo.toml` + `deploy/aetherd.service`, `impl-proto` (`cargo test -p aether-proto`), `impl-sandbox` (`cargo test -p aether-sandbox`).
        *   **Wave 2:** `impl-kernel` (`cargo test -p aether-kernel`).
        *   **Wave 3:** `impl-daemon` (`cargo test -p aetherd`).
        *   **Wave 4:** `impl-cli` (`cargo test -p aether-cli`) -> Final workspace gates (`cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `cargo build --release --workspace`).

### [M5] Major — `aetherd/src/main.rs` Clap `default_value_t` Defeats `CLI > env > config > default` Precedence & Logging Starts Before `Cli::parse()`
*   **Affected Scope:** `crates/aetherd/src/main.rs:25–48, 146–153` vs `docs/designs/aether-os-v1.md` lines 416–420, 569
*   **Finding & Guidance:**
    1.  In `crates/aetherd/src/main.rs`, `provider`, `cassette_mode`, `max_concurrent_turns`, and `bwrap_bin` are non-`Option` fields with Clap `default_value_t` / `default_value`. Clap populates defaults even when the user omits the flag, making it impossible to distinguish an omitted CLI flag from an explicit one — so Clap defaults would override `--config` JSON values!
    2.  `tracing_subscriber::fmt().init()` currently executes at line 146 *before* `Cli::parse()`, so `--log-format json` or `config.log_format` cannot select the subscriber.
    3.  The spec does not enumerate which environment variables map to the new v1.0 config fields (or confirm only `AETHER_STATE_DIR`, `AETHER_SOCKET`, `AETHER_LLM_BASE_URL`, `AETHER_LLM_API_KEY`, `AETHER_LLM_MODEL`, and optionally `AETHER_CONFIG` / `AETHER_LOG_FORMAT` are supported).
*   **Unambiguous Fix:**
    1.  Convert `provider`, `cassette_mode`, `max_concurrent_turns`, `bwrap_bin`, and all new v1.0 CLI flags in `crates/aetherd/src/main.rs` to `Option<T>` with no Clap default values; apply `cli.x.or(env_x).or(file_cfg.x).unwrap_or(builtin_default)` after loading `--config`.
    2.  Move `init_logging(resolved_log_format)` to run *after* `Cli::parse()` and `load_config_file(...)` (emitting config-load errors to `stderr` via `eprintln!` and exiting `1`).
    3.  Explicitly list the supported env vars (`AETHER_CONFIG`, `AETHER_STATE_DIR`, `AETHER_SOCKET`, `AETHER_LOG_FORMAT`, `AETHER_LLM_BASE_URL`, `AETHER_LLM_API_KEY`, `AETHER_LLM_MODEL`).

### [M6] Major — `OpenAiCompatProvider` Circuit Breaker & Retry Counter Wiring Through `Arc<dyn InferenceProvider>` Unspecified
*   **Affected Scope:** `docs/designs/aether-os-v1.md` lines 346–354, 429, 567, 570; `crates/aether-kernel/src/infer.rs:58`; `crates/aetherd/src/daemon.rs:111, 200`
*   **Finding & Guidance:**
    `DaemonCtx` holds `provider: Arc<dyn InferenceProvider>`. `InferenceProvider` (`crates/aether-kernel/src/infer.rs:58`) does not have `is_circuit_open()`, and `infer.rs` is not in the file ownership plan. Meanwhile, `OpenAiCompatProvider` may also be wrapped inside `CassetteProvider`. The spec does not specify how `DaemonHealth` queries `is_circuit_open()` or how `MetricsRegistry.inference_retries_total` is passed into `OpenAiCompatProvider`.
*   **Unambiguous Fix:**
    Keep `crates/aether-kernel/src/infer.rs` unchanged. Add `OpenAiCompatProvider::with_hooks(self, retries_counter: Arc<AtomicU64>) -> Self` and expose `pub fn circuit_open_probe(&self) -> Arc<dyn Fn() -> bool + Send + Sync>` (or `Arc<Mutex<BreakerState>>` helper). Update `build_provider(cfg, retries_counter: Arc<AtomicU64>)` in `daemon.rs` to return `(Arc<dyn InferenceProvider>, String, Option<Arc<dyn Fn() -> bool + Send + Sync>>)` (forwarding the probe from `inner` in `ProviderConfig::Cassette`), stored on `DaemonCtx` for `DaemonHealth`.

### [M7] Major — `DelegateGoldfish` Parent Cancellation Propagation, Error Semantics, and v1.0 `Ask` Tool Response Schemas Unspecified
*   **Affected Scope:** `docs/designs/aether-os-v1.md` lines 314–333; `crates/aetherd/src/daemon.rs` (`handle_ask`, `run_ask_tool`)
*   **Finding & Guidance:**
    1.  When an `Elephant` invokes `delegate_goldfish` inside `Ask`, `PauseAgent(parent)` cancels `parent`'s `turn_token` and `CapRevoke(delegate_cap)` cancels the `Delegate` `cap_token`, but neither cancels the child `Goldfish`'s `turn_token`. Without propagating an extra cancellation token into `handle_ask_inner`, pausing the parent or revoking its `Delegate` cap will not abort an in-flight delegated Goldfish turn.
    2.  The spec does not specify what `DelegateGoldfish` returns when the child's `handle_ask_inner` returns `Err(pe)` (after unconditional child termination and budget refund).
    3.  The spec omits exact tool-output JSON schemas and omitted-parameter defaults for `http_fetch`, `semfs_index`, and `delegate_goldfish` inside `run_ask_tool`, as well as acquiring `ctx.heavy_ops` for the `semfs_index` tool.
*   **Unambiguous Fix:**
    1.  Give `handle_ask_inner` an `extra_cancel: Option<&CancellationToken>` parameter (combined with `child_turn_token` and `ctx.shutdown` via `combine_cancel_many`). Top-level `DelegateGoldfish` passes `Some(&delegate_cap_token)`; nested `delegate_goldfish` passes a combined `parent_turn_token + delegate_cap_token`.
    2.  If child `handle_ask_inner` returns `Err(pe)`, run the unconditional child-kill cleanup and propagate `Err(pe)` from `DelegateGoldfish` (which `run_ask_tool` encodes via `format_tool_error(&pe)`).
    3.  Specify exact tool defaults and JSON result shapes:
        *   `http_fetch`: default `method = GET`, `headers = []`, `timeout_ms = DEFAULT_NET_TIMEOUT_MS (15_000)` clamped to `MAX_NET_TIMEOUT_MS (60_000)`; returns `{"status": u16, "final_url": String, "bytes": usize, "truncated": bool, "body_utf8": String}`.
        *   `semfs_index`: acquires `ctx.heavy_ops`, audits critical `ToolExec`, returns `{"files_scanned": u64, "files_updated": u64, "files_skipped": u64, "files_removed": u64}`.
        *   `delegate_goldfish`: defaults `system_prompt = ""`, `max_steps = DEFAULT_MAX_STEPS`, `recall_k = DEFAULT_RECALL_K`, `ttl_secs = DEFAULT_TTL_SECS`; returns `{"child_agent_id": String, "outcome": AskOutcome, "answer": Option<String>, "steps_taken": u32, "tokens_used": u64, "budget_refunded": u64}`.

### [M8] Major — `AuditActor` Checkpoints/Health/Backup APIs and `DaemonBackup` Atomicity Gaps
*   **Affected Scope:** `docs/designs/aether-os-v1.md` lines 384–408, 429, 563; `crates/aetherd/src/{audit.rs,daemon.rs}`
*   **Finding & Guidance:**
    1.  Existing tests in `crates/aetherd/src/audit.rs` call `AuditActor::open(&db)`. Adding `hmac_key: Option<Vec<u8>>` must preserve `AuditActor::open(db_path)` (delegating to `AuditActor::open_with_hmac_key(db_path, None)`).
    2.  `DaemonHealth` requires `audit_db_ok: bool`, but `AuditActor::health_check(&self) -> bool` (e.g., via `AuditCommand::HealthCheck(oneshot::Sender<bool>)` running `SELECT 1`) is missing from the `audit.rs` plan.
    3.  In `verify_chain_sync`, historical rows in `audit_checkpoints` may reference any prior `last_seq`, and their columns can also be dynamic-type tampered in SQLite. The spec does not specify: (a) recording `seq -> entry_hash` during the `audit_events` scan to validate historical checkpoints, (b) inspecting `audit_checkpoints` via `ValueRef` (consistent with N3), (c) what `first_corrupt_seq` is set to on checkpoint tamper (specify `Some(last_seq)`), or (d) exact behavior when an `hmac-sha256` checkpoint exists while `hmac_key` is `None` (specify: still verify `(last_seq, tip_hash)` against the chain, and only verify `anchor_hex` when `hmac_key.is_some()`, matching line 402).
    4.  `DaemonBackup` does not state the exact 4 filenames (`state.db`, `audit.db`, `semfs.db`, `manifest.json`), whether `manifest.json` collision is also rejected, whether `ctx.heavy_ops` is acquired, or partial-file cleanup if `audit.db`/`semfs.db` backup fails after `state.db` succeeds.
*   **Unambiguous Fix:**
    Document `AuditActor::open_with_hmac_key`, `AuditActor::health_check`, `ValueRef` checkpoint verification + `seq -> entry_hash` map + `first_corrupt_seq = Some(last_seq)`, and `DaemonBackup` exact filenames (`state.db`, `audit.db`, `semfs.db`, `manifest.json`), pre-flight existence check for all 4 files, `ctx.heavy_ops` permit, and cleanup of newly created `.db` files on mid-backup error.

### [M9] Major — `aether doctor` Seccomp Probe/JSON Schema, Clock-Rollback Throttle State Machine, and Prometheus Metric Naming Unspecified
*   **Affected Scope:** `docs/designs/aether-os-v1.md` lines 124, 260–265, 429, 514, 516; `crates/aether-cli/src/{main.rs,format.rs}`; `crates/aetherd/src/daemon.rs`
*   **Finding & Guidance:**
    1.  **`aether doctor`:** `aether-cli` cannot depend on `aether-sandbox`, yet `doctor` must locally probe `SECCOMP` and support `--json`. Neither the local seccomp probe mechanism nor the `doctor --json` schema is specified.
    2.  **Clock-rollback guard:** *"throttled to once per rollback drop"* and `HealthReport.clock_rollback_detected` stickiness are underspecified, and `start_daemon` startup ordering (`load_last_seen_ms` *before* `reconcile_on_startup(boot_ms)`) is omitted.
    3.  **Prometheus metrics & DB byte sizes:** Exact `aether_*` series names and `# TYPE` (`counter` vs `gauge`) for `format_metrics_prometheus` are omitted, and `DaemonCtx` currently does not store `state_dir: PathBuf` needed by `DaemonMetrics` to stat `state.db`, `audit.db`, and `semfs.db`.
*   **Unambiguous Fix:**
    1.  For `aether doctor`, probe `SECCOMP` with a minimal 1-instruction 8-byte `SECCOMP_RET_ALLOW` cBPF filter (`[0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x7F]`) over `pipe2` + `fcntl(fd, F_SETFD, 0)` passed to `bwrap --ro-bind /usr /usr ... --seccomp <fd> -- /usr/bin/true`. Freeze `DoctorReport` JSON fields (`openat2_available`, `bwrap_available`, `bwrap_version`, `seccomp_available`, `cgroup_v2_available`, `socket_path`, `state_dir`, `daemon_reachable`, `daemon_healthy`, `audit_valid`, `ok`).
    2.  In `Kernel`, store `last_seen_ms: i64`, `clock_rollback_detected: bool` (sticky `true` for daemon lifetime once triggered), and `rollback_episode_active: bool` (set `true` on first `wall_ms < last_seen_ms`, cleared when `wall_ms >= last_seen_ms`; `effective_now_ms` returns `(effective_ms, newly_entered_rollback)` to emit `ClockRollbackDetected` once per drop). In `start_daemon`, call `load_last_seen_ms()` and clamp `boot_ms = boot_ms.max(persisted_ms)` *before* `reconcile_on_startup(boot_ms)`.
    3.  Store `state_dir: PathBuf` on `DaemonCtx` (statting main `.db` file sizes in `spawn_blocking` for `DaemonMetrics`), and freeze the exact Prometheus series naming convention: `aether_<field_name>` (with `aether_inference_latency_{count,sum_ms,max_ms}` and `aether_exec_latency_{count,sum_ms,max_ms}`), `# TYPE gauge` for `uptime_ms`, `agent_count`, `active_agent_count`, `active_connections`, `active_turns`, `*_max_ms`, `*_db_bytes`, and `# TYPE counter` for all monotonic totals/counts/sums.

---

## Nits

### [N1] Nit — Inaccurate `Cargo.lock` Claim for `rand` and `url`
*   **Affected Scope:** `docs/designs/aether-os-v1.md` line 54
*   **Finding & Guidance:** Line 54 states `hmac`, `url`, `rand`, `seccompiler`, and `tracing-serde` are *"not in `Cargo.lock`"*. In fact, `rand 0.10.5` (`Cargo.lock:1025`) and `url 2.5.9` (`Cargo.lock:1711`) are already present as transitive dependencies (only `hmac`, `seccompiler`, and `tracing-serde` are absent). Avoiding them as direct dependencies in `Cargo.toml` is still preferable; update the sentence to say *"are not direct dependencies in `[workspace.dependencies]` and must not be added"*.

### [N2] Nit — Misleading `SandboxError::KernelUnsupported` Display Text
*   **Affected Scope:** `crates/aether-sandbox/src/lib.rs:15` vs `docs/designs/aether-os-v1.md` line 141
*   **Finding & Guidance:** `SandboxError::KernelUnsupported` currently formats as `#[error("kernel does not support openat2: {0}")]`, which will read awkwardly when returned for non-x86_64 seccomp (`"kernel does not support openat2: seccomp x86_64 filter unsupported..."`). Update the format string to `"kernel does not support required sandbox feature: {0}"`.

### [N3] Nit — `Net.allowed_hosts` Wording vs IPv6 & Additional Special-Use CIDRs
*   **Affected Scope:** `docs/designs/aether-os-v1.md` lines 255, 282–293
*   **Finding & Guidance:** Line 255 forbids `:` in `allowed_hosts` while saying *"ASCII hostname/IP"* — clarify *"ASCII hostname or IPv4 address"*. In `is_blocked_ip`, consider also blocking RFC 2544 benchmarking `198.18.0.0/15`, IPv6 NAT64 `64:ff9b::/96`, and discard `100::/64` for completeness.

### [N4] Nit — Raw stdout Formatting for `audit export` and `events --follow`
*   **Affected Scope:** `docs/designs/aether-cli/src/main.rs:640`; `docs/designs/aether-os-v1.md` lines 520–521
*   **Finding & Guidance:** For `audit export` (non-JSON), use `print!` (matching `FsReadResult`) when `jsonl` is empty or already ends with `\n` so piped JSONL consumers (`jq`) do not receive spurious empty lines. For `events --follow`, emit one event line per received event (or one compact JSON line per event under `--json`) rather than re-printing the table header on every 5-second poll.
