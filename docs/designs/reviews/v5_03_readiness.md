# AetherOS v5.0 Goldfish Review — Stage 3: Implementation Readiness & Codebase Details

*   **Reviewer:** `spec-gf-readiness` (EGM `implementation_readiness` + `codebase_details`, REVIEW mode)
*   **Target:** [aether-os-v5.md](../aether-os-v5.md)
*   **Date:** 2027-01-01
*   **Summary:** 5 🔴 Blocker, 7 🟡 Major, 3 🟢 Nit

> **Legend:** 🔴 Blocker (fails compilation, fails at runtime, contradicts the codebase, or leaves an unresolvable design gap) · 🟡 Major (forces implementer guesswork, omits required edit sites, or creates cross-section contradiction) · 🟢 Nit (precision / wording / minor robustness polish).

--------------------------------------------------------------------------------

## Verified Accurate (Checked Against Source)

*   **Enum variant counts**: `SyscallRequest` = 60, `ResponsePayload` = 56, `CapabilityScope` = 10, `ErrorCode` = 13.
*   **Versions & schemas**: `PROTOCOL_VERSION = 5`, `STATE_SCHEMA_VERSION = 4`, `AUDIT_SCHEMA_VERSION = 1`, `SEMFS_SCHEMA_VERSION = 1`. Both `aether-proto/src/lib.rs:1` and `aether-kernel/src/lib.rs:1` carry `#![forbid(unsafe_code)]`.
*   **Metrics counts & exact line references**: `MetricsSnapshot` has 42 fields (`42 -> 46`); `format_metrics_prometheus` emits 46 series (`46 -> 50`). `crates/aether-cli/src/format.rs:1896` (`46 * 2`), `crates/aether-cli/tests/e2e_cli.rs:1300` and `:1839` (`46`), and `crates/aether-cli/src/format.rs:1989` (`obj.len() == 11`) all match exact lines.
*   **56-instruction cBPF jump math (§2A)**: `DENIED_SYSCALLS` has 45 entries. Layout `[0..=5]` (6) + `[6..=50]` (45) + `[51..=55]` (5) = 56 instructions (448 bytes). For every `i` in `0..45`, `pc = 6 + i`, `jt = 55 - (pc + 1) = 48 - i` lands exactly on `[55]` (`SECCOMP_RET_ERRNO_EPERM`); `[51]` `jt=0 -> [52]`, `jf=2 -> [54]`; `[53]` `jt=1 -> [55]`, `jf=0 -> [54]`.
*   **`claude` and `codex` CLI flags (§4D)**: Verified against `/usr/lib/claude-code/claude --help` and `/usr/lib/openai-codex/bin/codex exec --help` on this host — every listed flag exists. (`agy` stdin behavior is flagged in Blocker #5 below.)
*   **Crate DAG**: `aether-cli/Cargo.toml` matches (`aether-proto`, `aether-sandbox`; dev-dep `aetherd`). `uuid` is already in `aetherd/Cargo.toml`.

--------------------------------------------------------------------------------

## 🔴 Blockers

### B1. `open_dir_path_nosymlink` returns `O_PATH` fds — `flock()` fails with `EBADF`
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (§3A, §3C step 4) vs `crates/aether-sandbox/src/openat2.rs:70-103` and `crates/aetherd/src/lock.rs:76-83`
*   **Finding & Guidance:** The spec calls `open_dir_path_nosymlink(path)` and then `flock(fd, LOCK_EX | LOCK_NB)` on the returned descriptor. `open_dir_path_nosymlink` opens with `libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC`. On Linux, `flock(2)` on an `O_PATH` fd fails immediately with `EBADF`.
*   **Fix:** Use `open_confined_dir(path)` (`openat2.rs:70-86`, which opens with `O_RDONLY | O_DIRECTORY | O_CLOEXEC` and `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`) for `auth_home` locking. Also explicitly call `libc::flock(fd, libc::LOCK_UN)` in the lock guard's `Drop` (matching `InstanceLock` at `lock.rs:76-83`) so a concurrent fork before `exec` cannot keep the lock held past drop. Reuse `ensure_dir_0700` (`daemon/mod.rs:327`) where applicable rather than duplicating ownership/mode checks.

### B2. `cassette` + `cli` wrapping erases `CliInferenceProvider` behind `CassetteProvider`
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (§4B, §4C) vs `crates/aetherd/src/providers.rs:106-114, 120-255`
*   **Finding & Guidance:** §4C proposes passing `CancellationToken` to `CliInferenceProvider` "via a concrete downcast or `Arc<CliInferenceProvider>` field on `ProviderProfile` instead of modifying `aether-kernel::infer::InferenceProvider`". That breaks for `kind: "cassette"` with `cli: Some(_)`: `build_provider` returns `Arc<CassetteProvider>` wrapping `Arc<dyn InferenceProvider>`, so downcasting `profile.provider` yields `CassetteProvider`, not `CliInferenceProvider`, and even if `ProviderProfile` stores a side-channel `Option<Arc<CliInferenceProvider>>`, calling `CassetteProvider::complete(req)` on a `Record` miss still has no way to forward the `CancellationToken` to the inner `CliInferenceProvider`.
*   **Fix:** Choose and specify one concrete mechanism:
    1. Keep `aether-kernel::infer::InferenceProvider` unchanged, scope a `tokio::task_local!` `CLI_CANCEL_TOKEN: CancellationToken` around `complete_routed`'s provider call so `CliInferenceProvider::complete` reads it transparently even through `CassetteProvider` on `Record` misses (while `Replay` hits skip the CLI entirely and never lock or spawn).
    2. Also return `(Arc<dyn InferenceProvider>, String, Option<Arc<CliInferenceProvider>>)` from `build_provider` (propagated through the `Cassette` arm) if `ProviderProfile` needs direct read access to `unverified_tool_isolation` / `last_error_class`.
    3. Update the signatures documented in §4C for **all three** functions: `build_provider`, `ProviderRegistry::build`, and `ProviderRegistry::from_single` (`providers.rs:78, 120, 238`), plus call sites at `providers.rs:109, 168, 242` and `daemon/mod.rs:617, 620`.

### B3. Goldfish isolation gate & `ProviderProfile` state left unactionable (missing `agent.role`, audit ownership, `last_error_class` storage)
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (§4C, CUJ 31) vs `crates/aetherd/src/providers.rs:41-48, 367-420`, `crates/aetherd/src/daemon/ask.rs:212-260, 564-572`, `crates/aetherd/src/daemon/vcm_rpc.rs:897-905`, `crates/aetherd/src/daemon/protocol.rs:177-187, 273-301`
*   **Finding & Guidance:**
    1. `ProviderRegistry::complete_routed` takes no `DaemonCtx`, `actor_uid`, or `agent_id`, so it **cannot** write an audit record itself as §4C states ("returning `CapabilityDenied` and auditing the denial"). Both callers (`ask.rs:570`, `vcm_rpc.rs:902`) already pass `map_kernel_err(e)` to `audit_if_sandbox_denied`, which logs event type `"SandboxDenied"` via `audit_critical` because `ErrorCode::CapabilityDenied` satisfies `is_sandbox_audit_code`.
    2. `handle_ask_inner` (`ask.rs:212-260`) does not currently read or return `agent.role` from its preflight lock block.
    3. `ProviderProfile` (`providers.rs:41-48`) does not have `unverified_tool_isolation`, `model_aliases`, or `last_error_class`, and the spec never specifies how `last_error_class` is stored/shared between `CliInferenceProvider` and `ProviderRegistry::list_profiles` (`providers.rs:326`).
*   **Fix:** State explicitly:
    *   `ProviderRegistry::complete_routed` only returns `Err(KernelError::CapabilityDenied(...))`; callers audit via the existing `audit_if_sandbox_denied` path (and confirm `"SandboxDenied"` is the expected critical audit `event_type` for CUJ 31).
    *   `ask.rs` preflight extracts `agent.role` and passes `is_goldfish = agent_role == AgentRole::Goldfish` to `complete_routed`; `vcm_rpc.rs:897` passes `false`.
    *   Pin exact new `ProviderProfile` fields (`model_aliases: BTreeMap<String, String>`, `unverified_tool_isolation: bool`, `cli_meta: Option<Arc<CliProviderHandle>>`) and `last_error_class` backing type (e.g., `AtomicU8` mapped to fixed `&'static str`, matching the lock-free `Metrics` style).

### B4. Draft monologue, dangling `#13` reference, and `agy` mount destroying synthetic `$HOME`
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (§3A, §3B, §4B, CUJ 26)
*   **Finding & Guidance:**
    1. §3A contains unresolved draft text (`allow_tmp_auth_home_for_tests? No — never add test-only bypasses... wait: unit/E2E tests put temp dirs under /tmp, so let's check this carefully!`).
    2. §3B references a dangling `#13` message (not present in the spec or repo) and leaves `agy`'s mount as inline Q&A (`wait: check if agy honors HOME only...`).
    3. §3B then chooses to mount `agy`'s `auth_home` directly at `/home/aether`, overwriting the synthetic `tmpfs /home/aether`. That lets `agy` write arbitrary caches/logs/temp files into host `auth_home` and contradicts CUJ 26's synthetic `tmpfs /home/aether` invariant.
    4. §4B contains unresolved draft text (`Wait: if a profile defines model_aliases...`).
*   **Fix:** Remove all draft monologue and `#13` references; state the verified layout inline as final decisions. For `agy`, either mount `auth_home` at a verified subdirectory under synthetic `tmpfs /home/aether`, or explicitly amend CUJ 26 / §2B to document that `agy` omits `tmpfs /home/aether` and mounts `auth_home` directly at `/home/aether`.

### B5. `cli_bwrap.rs` execution gaps: `pre_exec` rlimits/fd rules, `bwrap` base-arg reuse, schema temp-file location, and unverified `agy -p` stdin
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (§2B, §4D) vs `crates/aether-sandbox/src/bwrap.rs:96-148, 370-405`
*   **Finding & Guidance:**
    1. **Outer env & `pre_exec`**: §2B omits that `cli_bwrap.rs` must keep the parent env on the outer `Command` so `systemd-run --user` inherits `DBUS_SESSION_BUS_ADDRESS` / `XDG_RUNTIME_DIR` (matching `bwrap.rs:372-375`), must clear `FD_CLOEXEC` on `raw_seccomp_fd` inside `pre_exec` (`bwrap.rs:384-389`), must call `setrlimit` for `RLIMIT_NOFILE` and `RLIMIT_FSIZE` in `pre_exec` (using `spec.rlimit_nofile` and `spec.rlimit_fsize`), and must **not** set `RLIMIT_NPROC` (`AGENTS.md` / `bwrap.rs:391`).
    2. **`push_bwrap_base_args` mismatch**: `bwrap.rs:96-148` is private, omits `--share-net`, and hardcodes `--setenv HOME /tmp`. §2B does not state whether to parameterize `push_bwrap_base_args` or keep a separate builder in `cli_bwrap.rs`.
    3. **Schema temp-file path vs `forbidden_roots`**: §4D binds a per-invocation `0o600` schema file at `/tmp/aether-schema.json`, but does not specify where on the host it is created. If created under `state_dir`, it fails §2B step 2 (`m.src` disjoint from `forbidden_roots`). Specify `tempfile::TempDir::new()` (outside `state_dir`, `0o700` dir, `0o600` file, dropped strictly after reaping).
    4. **`agy -p` stdin unverified**: §4D passes `-p --no-server --disable-slash-commands --output-format json --json-schema <schema_json> --model <model>` with no positional prompt argument and asserts `agy` reads stdin. On this host, `agy --help` documents `-p` as "Run a single prompt non-interactively", and only `--input-format stream-json` documents reading stdin. The spec must verify `agy -p` stdin behavior before implementation or adjust the `agy` adapter invocation.

--------------------------------------------------------------------------------

## 🟡 Majors

### M1. CUJ 30 contradicts §4B's unique `model_to_profile` rule
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (CUJ 30 vs §4B) and `crates/aetherd/src/providers.rs:463-474`
*   **Finding & Guidance:** CUJ 30 configures both `acct-a` and `acct-b` with `model_aliases: { "sonnet-main": "claude-sonnet-4-6" }`, which §4B and `claim_model` (`providers.rs:463-474`) reject as a duplicate claim.
*   **Fix:** Give `acct-a` and `acct-b` distinct local alias keys (e.g., `"sonnet-a": "claude-sonnet-4-6"` and `"sonnet-b": "claude-sonnet-4-6"`, with `acct-a` falling back to `acct-b` / `"sonnet-b"`).

### M2. Token-budget floor (Invariant 9) omits `VcmCompact` (`vcm_rpc.rs:914-916`)
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (Invariant 9, §5D) vs `crates/aetherd/src/daemon/vcm_rpc.rs:897, 914-916` and `crates/aether-kernel/src/vcm.rs:45-65`
*   **Finding & Guidance:** §5D only edits `daemon/ask.rs`. `VcmCompact` in `vcm_rpc.rs:914-916` charges `u64::from(resp.prompt_tokens) + u64::from(resp.completion_tokens)` with zero floor for CLI providers. Also, `vcm::estimate_page_tokens(content, tool_calls)` takes message content and `Option<&[ToolCallRequest]>`, not `InferenceRequest` or `ToolDefinition`, and `ask.rs:146-162` already has `measure_prompt_chars`.
*   **Fix:** Extract one shared helper (e.g., `pub(crate) fn compute_step_tokens(kind: &str, req: &InferenceRequest, resp: &InferenceResponse) -> u64`) reusing `measure_prompt_chars` + `estimate_tokens_with_milli` (explicitly specifying how response content/tool_calls and `req.tools` are counted and the minimum `1` rule), and call it from **both** `ask.rs` and `vcm_rpc.rs`.

### M3. Missing edit sites in Target Files list & struct/test updates
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (§6A, Detailed Implementation Plan)
*   **Finding & Guidance:** The plan omits several existing files/lines that will fail to compile or fail tests after the proposed changes:
    *   `crates/aether-proto/src/syscall.rs:968` (`MetricsSnapshot` literal) and `:1267` (`ProviderProfileInfo` literal).
    *   `crates/aether-proto/src/types.rs:923-930` (`assert_eq!(PROTOCOL_VERSION, 5)` and `!is_supported_protocol_version(6)`), `:1058` (`MetricsSnapshot` literal), `:1417` (`ProviderProfileInfo` literal).
    *   `crates/aetherd/src/lib.rs` (missing `pub mod breaker;` and `pub mod cli_provider;` declarations, and `CliProviderConfig` struct definition itself is omitted from §4B!).
    *   `crates/aetherd/src/providers.rs:326` (`ProviderProfileInfo` literal) and `providers.rs:644-1235` (all `from_single`, `from_test_profiles`, `build`, and `complete_routed` test call sites).
    *   `crates/aetherd/src/daemon/mod.rs:617, 620` (`ProviderRegistry::build` / `from_single` call sites; note `mod.rs:441-470` is the sandbox probe block).
    *   `crates/aetherd/tests/e2e_os.rs:5144-5160` (`protocol_version 1..=5` accepted / `0, 6` rejected) and `:7985` (`assert_eq!(pv.protocol_version, 5)`).
    *   `crates/aether-cli/src/main.rs:1` (`mod discover;`), `:1763` (`ProviderCommand::Discover` arm in `build_request`), `:2002` (local dispatch in `run`).
    *   `crates/aether-cli/src/format.rs:1435` (`MetricsSnapshot` literal), `:2195, 2205` (`ProviderProfileInfo` literals), and `:2218-2231` (`ProviderList` column header assertions).
    *   `AGENTS.md` (if counts/rules change).
*   **Fix:** Add every file and line range above to the Target Files list and explicitly define `pub struct CliProviderConfig` in §4B.

### M4. Ambiguous audit `event_type`, private `AuditActor::append`, and missing `MonotonicClock` / actor context
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (§4C, §6B) vs `crates/aetherd/src/audit.rs:404-427` and `crates/aetherd/src/daemon/mod.rs:213-228`
*   **Finding & Guidance:**
    1. §6B says `"ToolExec" (or "CliInference", using existing AuditActor::append)`. `AuditActor::append` is **private** (`audit.rs:414`); callers must use `log_critical` or `log_normal`.
    2. Leaving `event_type` as `"ToolExec"` vs `"CliInference"` forces an implementer choice, and reusing `"ToolExec"` collides with agent tool audit assertions (e.g., `e2e_os.rs:330`).
    3. `CliInferenceProvider` has no `MonotonicClock`, `actor_uid`, or `agent_id` — and `AGENTS.md` forbids `SystemTime` for timestamps.
*   **Fix:** Pick `"CliInference"` with `log_critical` (or `log_normal` — decide explicitly), and pass `clock: Arc<MonotonicClock>` in `SandboxRuntime` plus `actor_uid`/`agent_id` via the task-local context (or return safe `CliAttemptMeta` so `ask.rs`/`vcm_rpc.rs` emit the audit entry using `read_now_ms`).

### M5. Drop-safe reaping implementation contradicts `tokio::process::Child` API in `Drop`
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (§2B step 6, §3C step 7)
*   **Finding & Guidance:** §2B says `ChildScopeGuard` invokes `systemctl --user stop <unit>` and `wait()` / `waitpid` "on normal completion, timeout, cancellation, or synchronous `Drop`". Running blocking `systemctl` inside synchronous `Drop` on a Tokio worker thread risks stalling the runtime, and `tokio::process::Child` has no synchronous `wait()`.
*   **Fix:** Pin the exact supervisor design: the `tokio::spawn` supervisor task owns `OwnedMutexGuard<()>`, the `flock` `OwnedFd`, the `Child`, and the `scope_unit`. On timeout or `cancel_token.cancelled()`, the supervisor runs `child.kill().await`, bounded `tokio::time::timeout(5s, systemctl --user stop <unit>)`, and `child.wait().await` **before** dropping the lock guards. Synchronous `Drop` of `ChildScopeGuard` only calls `child.start_kill()` and spawns a detached stop for `<unit>` as a panic fallback.

### M6. `model_aliases` edge cases & `config.rs` validation boundary unspecified
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (§4B, §4C) vs `crates/aetherd/src/config.rs:147-270` and `crates/aetherd/src/providers.rs:43-48, 367-420`
*   **Finding & Guidance:**
    1. Spec does not state whether `default_model` may be an alias key, whether `ProviderProfileInfo.models` includes alias keys, or whether `RoutedMeta.model` (recorded in `record_provider_fallback` and `StepCompleted`) reports the **local alias** or the **upstream model**.
    2. Spec does not state whether `auth_home` / binary validation runs inside `file_config_to_registry_config` (`config.rs:147`), `ProviderRegistry::build` (`providers.rs:120`), or both, nor how `real_home` is injected for offline unit tests.
*   **Fix:** Pin all four decisions explicitly (recommended: `default_model` may be an alias; `ProviderProfileInfo.models` includes alias keys deduplicated; `RoutedMeta.model` keeps the local alias name; `file_config_to_registry_config` validates structural schema only, while `ProviderRegistry::build` and every spawn run live filesystem validation via `validate_auth_home` / `validate_cli_binary`).

### M7. `aether-cli/src/discover.rs` lacks `libc` dependency and Omarchy registry JSON schema
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (§6C) vs `crates/aether-cli/Cargo.toml`
*   **Finding & Guidance:**
    1. `aether-cli/Cargo.toml` does **not** depend on `libc`. Calling `open(..., O_RDONLY | O_NOFOLLOW | O_CLOEXEC)` and `fstat` in `discover.rs` requires either adding `libc.workspace = true` to `crates/aether-cli/Cargo.toml` (already in `Cargo.lock`, zero new external deps, but missing from Target Files!) or exporting a helper from `aether-sandbox` (preferred).
    2. §6C specifies parsing `${XDG_STATE_HOME}/omarchy/agents/accounts/<provider>.json` referencing `account.login`, `id`, `seated`, `primary`, `account.home`, and `accounts_root`, without defining the actual JSON structure (object vs array, key names, types). A fresh implementer with no Omarchy context cannot implement `discover.rs` without guessing.
*   **Fix:** Add a small `open_regular_file_nosymlink_capped` helper in `aether-sandbox` (or list `crates/aether-cli/Cargo.toml` under Target Files), and embed an exact example JSON schema for `accounts/<provider>.json` in §6C (marking unknown/missing fields as soft-skip).

--------------------------------------------------------------------------------

## 🟢 Nits

### N1. `aetherd/src/main.rs:47` is clap `about`, not a startup banner
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (Detailed Implementation Plan item 9) vs `crates/aetherd/src/main.rs:47`, `crates/aether-cli/src/format.rs:2321`
*   **Finding & Guidance:** There is no runtime `v4.0` startup banner string in `aetherd/src/main.rs`; line 47 is `#[command(name = "aetherd", version, about = "AetherOS v4.0 kernel daemon")]`. Update that attribute (and test fixture `format.rs:2321`, plus stale `v4.0` doc comments in `aetherd/src/lib.rs:91` and `config.rs:49`).

### N2. Exact `ProviderList` table formatting unspecified
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (Detailed Implementation Plan item 11) vs `crates/aether-cli/src/format.rs:913-948, 2218-2231`
*   **Finding & Guidance:** `ProviderList` currently renders 7 columns (`NAME`, `KIND`, `DEFAULT_MODEL`, `MODELS`, `DEFAULT`, `CIRCUIT_OPEN`, `FALLBACK`). Specify the exact 2 appended headers (`UNVERIFIED`, `LAST_ERR`) and formatting (`p.unverified_tool_isolation.to_string()`, `p.last_error_class.as_deref().unwrap_or("-")`).

### N3. `"auth"` stderr marker in `CliFailureClass::AuthExpired` is overly broad
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (§5C)
*   **Finding & Guidance:** Matching bare substring `"auth"` classifies unrelated crash messages (e.g., `"author"`, `"authorization header parsed"`) as `AuthExpired`, causing unnecessary circuit-breaker trips and fallback hops. Use narrower phrases (`"401"`, `"unauthorized"`, `"not logged in"`, `"not authenticated"`, `"authentication failed"`, `"auth expired"`, `"token expired"`, `"invalid api key"`).
