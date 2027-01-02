# AetherOS v6.0 Implementation Readiness & Codebase Details Review

* **Reviewer:** `goldfish-ready` (independent fresh-context Goldfish review)
* **Target Scope:** `docs/designs/aether-os-v6.md` (`## Detailed Implementation Plan`, lines `485..626`; with lines `1..484` as read-only feature context)
* **Standards Applied:** `implementation_readiness.md`, `codebase_details.md`, `implementation-readiness-standard.md`, `AGENTS.md`
* **Summary:** **6 Blockers**, **8 Majors**, **4 Nits** — **Not Ready for Implementation until Blockers B1–B6 are resolved in the plan.**

---

## Blockers

### B1. Non-Existent Syscall Variant `CheckpointList` Referenced Instead of `AgentCheckpointList`
* **Severity:** Blocker
* **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 560–564, Wave 2 #11 `resolve.rs`; context line 358, §4B)
* **Spec Quote:**
  > Else query `CheckpointList { agent_id }`, check exact label match (`cp.label == raw`) first, then `raw.len() >= 4` UUID prefix... (line 358)
* **Codebase Reality:**
  * `crates/aether-proto/src/syscall.rs:333`: the request variant is `SyscallRequest::AgentCheckpointList { agent_id: AgentId }`.
  * `crates/aether-proto/src/syscall.rs:550`: `CheckpointList(Vec<CheckpointInfo>)` is the *response* variant (`ResponsePayload::CheckpointList`), not a `SyscallRequest`.
  * `crates/aether-cli/src/main.rs:1347`: `AgentCommand::Checkpoints { agent_id } => SyscallRequest::AgentCheckpointList { agent_id: AgentId(agent_id) }`.
* **Required Fix:** Update the plan (`Wave 2 #11` and `§4B`) to specify `SyscallRequest::AgentCheckpointList { agent_id }` returning `ResponsePayload::CheckpointList(Vec<CheckpointInfo>)`.

---

### B2. Human-Mode Error Hints Break Existing Unit Test `formats_doctor_report_and_error_types`, and `Connect` Is Not Handled by `format_error`
* **Severity:** Blocker
* **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 582–588, Wave 2 #14 `main.rs` & `format.rs`; context line 378, §4D)
* **Spec Quote:**
  > `format_error(err, json)` keeps `--json` output strictly `{"code":"...","message":"..."}` and leaves exit codes (`0`/`1`/`2`/`3`/`4`) unchanged. In human mode (`json == false`), appends a single `Hint: ...` line for `Connect`, `BudgetPreempted`, `CapabilityDenied`, `CapabilityRevoked`, `SandboxDenied`, `SandboxUnavailable`, `AgentNotReady`, `RateLimited`, and `NotFound`... (line 378)
  > Update `format.rs`: add `format_error_hint` appended only in human mode (`json == false`), preserving exact `--json` error format, exit codes, 50 Prometheus series, and 11 `DoctorReport` JSON keys; update `"5.0.0"` fixture in `format.rs:2387` to `"6.0.0"`. (line 587)
* **Codebase Reality:**
  1. **Existing test breakage:** `crates/aether-cli/src/format.rs:2036-2043` asserts **exact** string equality for `ErrorCode::CapabilityRevoked` in human mode:
     ```rust
     let err = ProtocolError {
         code: ErrorCode::CapabilityRevoked,
         message: "revoked by parent".into(),
     };
     assert_eq!(
         format_error(&err, false),
         "error (CapabilityRevoked): revoked by parent"
     );
     ```
     Appending `\nHint: ...` in `format_error(&err, false)` (`crates/aether-cli/src/format.rs:1046-1052`) causes `formats_doctor_report_and_error_types` to fail immediately, and Wave 2 #14 does not list updating this test.
  2. **Wrong target function for `Connect`:** `Connect` is **not** a variant of `aether_proto::ErrorCode` (`crates/aether-proto/src/types.rs:163-177`). Connection failures are represented by `CliError::Connect(String)` in `crates/aether-cli/src/main.rs:1070`, and `CliError::format` (`crates/aether-cli/src/main.rs:1081-1095`) bypasses `format::format_error` when `json == false` (`format!("connection error: {msg}")`). Putting a `Connect` hint inside `format_error(err: &ProtocolError, json: bool)` is impossible.
* **Required Fix:**
  1. Add `format::format_connect_error(msg: &str, json: bool) -> String` (or append the `Hint:` inside `CliError::format` at `crates/aether-cli/src/main.rs:1084-1094` when `!json`, keeping `json == true` as `ErrorCode::Internal` JSON).
  2. Update Wave 2 #14 to explicitly update `crates/aether-cli/src/format.rs:2036-2043` (and keep `UnsupportedProtocolVersion` at `format.rs:2048-2055` without a hint, or assert its exact expected output).

---

### B3. Contradictory `auth_home` Disjointness Rule Rejects the Default Login Root and All `/tmp` Tests
* **Severity:** Blocker
* **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 550–554, Wave 2 #9 `provider_ctl.rs` & `discover.rs`; context lines 24 and 325)
* **Spec Quote:**
  > Default Dedicated Login Root: `${XDG_DATA_HOME:-$HOME/.local/share}/aetheros/logins/<profile>` (for `agy`, `<root>/<profile>/.gemini`), guaranteed disjoint from `$HOME`, `state_dir` (`~/.local/state/aetheros`), `~/.config/aetheros`, and system roots. (line 24)
  > Validates `binary` (regular executable, `mode & 0o022 == 0`, non-shim) and `auth_home` (absolute, disjoint from `$HOME`, `state_dir`, `/`, `/etc`, `/var`, `/usr`, `/tmp`, symlinks). (line 325)
* **Codebase Reality:**
  * In `crates/aether-sandbox/src/cli_bwrap.rs:163-165`, path disjointness (`paths_overlap`) is defined as `a.starts_with(b) || b.starts_with(a)`.
  * The default login root `$HOME/.local/share/aetheros/logins/<profile>` is a **subdirectory of `$HOME`**, so `auth_home.starts_with($HOME)` is `true`. Likewise, every unit and E2E test (`crates/aether-cli/tests/e2e_cli.rs:36-39`, `tempfile::TempDir`) creates temporary paths under `/tmp/...`, where `auth_home.starts_with("/tmp")` is `true`.
  * By contrast, `crates/aether-cli/src/discover.rs:289-294` checks exact equality (`path == Path::new("/")` and `path == h`) for `/` and `$HOME`, NOT prefix overlap.
* **Required Fix:** Explicitly distinguish the two classes of forbidden paths in `Wave 2 #6` / `Wave 2 #9`:
  1. **Exact-path bans (`path == forbidden`):** `/`, `$HOME`, `/tmp`.
  2. **Prefix-overlap bans (`paths_overlap(path, forbidden)` in either direction):** `state_dir`, default/active `config_dir` (e.g., `~/.config/aetheros`), `/etc`, `/var`, `/usr`, `/bin`, `/lib`, `/lib64`, `/proc`, `/sys`, `/dev`, and every other CLI profile's `auth_home`.

---

### B4. `crates/aether-cli/Cargo.toml` Lacks `serde.workspace = true` Needed to Mirror `aetherd::config::FileConfig`
* **Severity:** Blocker
* **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 489–491, Wave 1 #1; lines 531–536, Wave 2 #6 `config_edit.rs`)
* **Spec Quote:**
  > Add `"sync"` to `tokio` features in `crates/aether-cli/Cargo.toml` (already enabled in `Cargo.lock`; zero lockfile dependency changes). (line 491)
  > Strict `FileConfig` JSON validator mirroring `aetherd/src/config.rs` (unknown fields rejected, per-kind rules, `default_provider`, model uniqueness, `fallback_provider` referential integrity, `api_key_env` charset, `auth_home` disjointness, `default_effort` validity) + atomic read/write helpers. (line 535)
* **Codebase Reality:**
  * `crates/aether-cli/Cargo.toml:13-19` declares `aether-proto`, `aether-sandbox`, `clap`, `serde_json`, `uuid`, and `tokio`, and does **not** depend on `serde` (confirmed: `rg 'serde::|Deserialize|Serialize' crates/aether-cli/src/` returns 0 matches).
  * `crates/aetherd/src/config.rs:42-135` enforces unknown-field rejection via `#[derive(Deserialize)]` + `#[serde(deny_unknown_fields)]` across `FileConfig` (18 fields), `ProviderProfileConfig` (12 fields), `CliProfileConfig` (10 fields), `ResourceLimitsFile` (3 fields), and `LogFormat`.
  * `Cargo.toml:30` already defines `serde = { version = "1.0.230", features = ["derive"] }` in `[workspace.dependencies]` (and `Cargo.lock` already includes it for `aether-proto`, `aether-kernel`, and `aetherd`).
  * Furthermore, `crates/aether-cli/Cargo.toml` is listed under Wave 1 #1 (`impl-core` scope), not Wave 2 (`impl-cli` scope), so `impl-cli` cannot add `serde.workspace = true` without crossing wave boundaries unless pre-authorized in Wave 1 #1.
* **Required Fix:** In Wave 1 #1, explicitly list `crates/aether-cli/Cargo.toml (Modify)` and add **both** `serde.workspace = true` and `"sync"` to `tokio` features (still zero `Cargo.lock` dependency additions) so `config_edit.rs`, `status.rs`, `init.rs`, and `provider_ctl.rs` can use `#[derive(Serialize, Deserialize)]` + `#[serde(deny_unknown_fields)]`.

---

### B5. `run_ask_tool` Refactor Leaves Early-Return `ToolStarted`/`ToolFinished` Coverage and `audit_if_sandbox_denied` Unspecified
* **Severity:** Blocker
* **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 520–526, Wave 1 #5 `tools.rs` & `ask.rs`; context lines 384–391, §5A)
* **Spec Quote:**
  > Extract `build_canon_summary_args` in `tools.rs` so both HITL approval and tool progress events share the exact same canonicalization and `approval::format_redacted_summary` allowlist.
  > Move `"ToolStarted"` emission into `run_ask_tool` with detail `{ "tool", "call_id", "summary" }`.
  > Emit `"ToolFinished"` from `run_ask_tool` on every completion path with `{ "tool", "call_id", "summary", "ok", "error_code", "bytes", "duration_ms" }`, capturing `ok` and `error_code` directly before `format_tool_error`. (lines 522–525)
* **Codebase Reality:**
  * `crates/aetherd/src/daemon/tools.rs:781-1974` currently returns `String` (not `Result<String, ProtocolError>`) and contains **~45 early `return format_tool_error(...)` exit sites**:
    * ~10 early returns *before* `resolve_tool_cap_with_approval` (`tools.rs:799-929`: `exec` bin canonicalization, `http_fetch` URL/secret validation, `delegate_swarm` tasks validation, `semfs_index` root canonicalization, kernel lock).
    * Cap resolution failure at `tools.rs:974`.
    * Inside the existing `canon_summary_args` block (`tools.rs:983-1166`), `fs_read` (`tools.rs:1006`) and `fs_write` (`tools.rs:1034`) call `audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), tool_name, &pe).await` directly on `normalize_ask_fs_rel_path` failure before returning, and line 982 moves `cap_for_summary` into `Some(cap_for_summary)`.
    * ~35 more returns across HITL approval outcomes (`tools.rs:1187-1200`), post-approval re-resolution/rate-limit checks (`tools.rs:1203-1297`), and the 10 tool execution arms (`tools.rs:1299-1973`).
  * Moving `"ToolStarted"` out of `ask.rs:927-933` to *after* cap resolution in `run_ask_tool` without wrapping early returns means any pre-cap failure (e.g., invalid `http_fetch` URL or missing `fs_write` arg) will skip `"ToolStarted"` and/or `"ToolFinished"`.
  * Extracting `build_canon_summary_args(...) -> Result<Value, ProtocolError>` as a synchronous pure helper strips the inline `audit_if_sandbox_denied(...).await` at `tools.rs:1006, 1034`; if the caller omits `audit_if_sandbox_denied` on `Err(pe)`, it violates `AGENTS.md` ("Audit every refusal. Pass the error to `audit_if_sandbox_denied(…)` before you return it").
* **Required Fix:** Specify the exact structure in Wave 1 #5:
  1. `fn build_canon_summary_args(tool_name: &str, args: &Value, normalized_args: &Value, cap: &CapabilityRecord) -> Result<Value, ProtocolError>` borrows `&CapabilityRecord` (does not consume `cap_for_summary`).
  2. Call `audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), tool_name, &pe).await` whenever `build_canon_summary_args` returns `Err(pe)` before propagating the error.
  3. Split `run_ask_tool` into an outer wrapper that records `t0 = Instant::now()`, tracks `started: bool` and `summary: String` (defaulting to `tool_name.to_string()`), delegates to `run_ask_tool_inner(...) -> Result<String, ProtocolError>`, and at its **single exit point** ensures `"ToolStarted"` was emitted (emitting it with fallback `summary` on early pre-cap failures), converts `Err(pe)` via `format_tool_error(&pe)` while retaining `(ok = false, error_code = Some(pe.code))`, and emits `"ToolFinished"` with `{ "tool", "call_id", "summary", "ok", "error_code", "bytes", "duration_ms" }`.

---

### B6. `e2e_cli.rs` Cannot Assume `aetherd` Binary Is Built When Running `cargo test -p aether-cli --test e2e_cli`
* **Severity:** Blocker
* **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 606–608, Wave 4 #17 `e2e_cli.rs`; context line 138, CUJ 36)
* **Spec Quote:**
  > Given: Built `aether` and `aetherd` binaries in the same directory... (line 138)
  > Add black-box tests executing the real `aether` and `aetherd` binaries covering `v6_cuj35_...`, `v6_cuj36_daemon_lifecycle_and_auto_discovery`, ... (line 607)
* **Codebase Reality:**
  * `crates/aether-cli/Cargo.toml:21-24` includes `aetherd.workspace = true` only as a library dev-dependency; Cargo only defines `CARGO_BIN_EXE_aether` (`crates/aether-cli/tests/e2e_cli.rs:19`), **not** `CARGO_BIN_EXE_aetherd`.
  * Running `cargo test -p aether-cli --test e2e_cli` (an explicit workflow command in `AGENTS.md`) does **not** compile the `aetherd` binary (`target/debug/aetherd`). Even under `cargo test --workspace --locked`, Cargo may execute `e2e_cli` before `aetherd`'s `[[bin]]` finishes linking on a clean build.
* **Required Fix:** Decide and document the test harness placement/binary strategy in Wave 4 #16–#17:
  * Put real-binary `aetherd` default-config auto-discovery tests in `crates/aetherd/tests/e2e_os.rs` where `env!("CARGO_BIN_EXE_aetherd")` is guaranteed by Cargo.
  * For `v6_cuj36_daemon_lifecycle_and_auto_discovery` in `crates/aether-cli/tests/e2e_cli.rs`, either (a) ensure `aetherd` binary availability explicitly via a documented helper (e.g., check sibling of `CARGO_BIN_EXE_aether`, or invoke `aether daemon start --aetherd-bin <path>` with a documented pre-build/helper), or (b) run the `aether daemon start/stop/status/restart` test in a crate/integration test where both binaries are guaranteed (note: avoid invoking `cargo build` concurrently inside a `cargo test --workspace` child process due to target-dir lock contention).

---

## Majors

### M1. `aether-sandbox` New Helper Signatures, Private `process` Module, and `write_private_file_0600_atomic` Contract Gaps
* **Severity:** Major
* **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 501–508, Wave 1 #3; context lines 217–226, §2A)
* **Discrepancy & Rationale:**
  1. `crates/aether-sandbox/src/lib.rs:5` declares `mod process;` as **private** (unlike `pub mod openat2;`). Wave 1 #3 correctly says to re-export at crate root; verify callers always import `aether_sandbox::{LockProbeStatus, spawn_detached_daemon, probe_lock_file, signal_verified_daemon}` (not `aether_sandbox::process::*`).
  2. `crates/aether-sandbox/src/process.rs:14` imports `tokio::process::{Child, Command}`, whereas §2A #3 (line 221) specifies `spawn_detached_daemon(...) -> Result<std::process::Child, SandboxError>`. Wave 1 #3 must explicitly note using `std::process::{Command, Child}` and `std::os::unix::process::CommandExt::pre_exec` (NOT the file's `tokio::process::Command`) so `aether-cli` can call `child.try_wait()` without adding `tokio/process`.
  3. `crates/aether-sandbox/src/openat2.rs:351-356` defines `write_confined_file(root: &Path, rel_path: &str, data: &[u8], max_bytes: usize)`, which requires a UTF-8 `rel_path: &str` and an *existing* symlink-free `root` (via `open_confined_dir(root)`). Spec line 217 does not state whether `write_private_file_0600_atomic` fails with `SandboxError::NotFound` if the parent directory does not yet exist (requiring callers to call `ensure_private_dir_0700(parent)` first) or maps non-UTF-8 `file_name` to `SandboxError::PathEscape`. Specify both explicitly.

---

### M2. Changing Target IDs to `String` and `AgentSpawnArgs.role` to `Option` Impacts `build_request`, `run_swarm_follow`, and 7 CLI Unit Tests
* **Severity:** Major
* **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 582–588, Wave 2 #14 `main.rs`; context lines 349, 359)
* **Discrepancy & Rationale:**
  1. `crates/aether-cli/src/main.rs:2261-3915` contains 7 synchronous unit tests calling `build_request(parse(&[...]).command)` directly with UUID strings. Once target fields change from `Uuid` to `String`, `build_request` (`main.rs:1254-1820`) must parse each `String` via `Uuid::parse_str` (returning `CliError::Protocol(InvalidRequest)` on non-UUID), while `run()` runs an async `resolve_command_targets(&socket_path, &mut cli.command).await?` pass *before* both `run_swarm_follow` and `build_request`.
  2. `crates/aether-cli/src/main.rs:2081-2099` handles `SwarmCommand::Read { follow: true, agent, .. }` **before** `build_request`! Changing `SwarmCommand::Read.agent` to `Option<String>` requires resolving it prior to calling `run_swarm_follow`, which Wave 2 #14 does not mention.
  3. Making `AgentSpawnArgs.role` (`main.rs:461`) `Option<RoleArg>` without `#[arg(long, value_enum, required_unless_present = "preset")]` changes missing-`--role` exit code from clap usage `2` to `1`. Making `token_budget` / `max_context` (`main.rs:463-466`) `Option<u64>` / `Option<u32>` requires `.unwrap_or(4096)` / `.unwrap_or(8192)` in `build_request` when `preset.is_none()` so `main.rs:2341-2342` keeps passing.
  4. Wave 2 #14 says `"agent_id, parent, approval_id, checkpoint_id, etc."` without enumerating the exact fields converted to `String`. Explicitly confirm that ONLY `<AGENT>` (`agent_id`, `parent`, `parent_id`, `source_agent_id`, `to`, `coordinator`, `agent`), `<APPROVAL>` (`approval_id`), and `<CHECKPOINT>` (`checkpoint_id`, `checkpoint`) become `String`, while `cap`, `parent_cap_id`, `cap_id`, `swarm`, `swarm_id`, `page_id`, and `trigger_id` remain `Uuid`.

---

### M3. `daemon_ctl.rs` `state_dir` / `socket_path` Resolution Precedence vs. `FileConfig` and Dual Lock Files
* **Severity:** Major
* **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 540–544, Wave 2 #7 `daemon_ctl.rs`; context lines 285–315, §2D)
* **Discrepancy & Rationale:**
  * `crates/aetherd/src/main.rs:319-368` resolves `state_dir` and `socket_path` with precedence `CLI > env > FileConfig > default`. `crates/aether-cli/src/main.rs:1203-1214` (`resolve_state_dir_with`) does not consult `FileConfig` and returns `Option<PathBuf>`.
  * If an operator runs `aether daemon start --config /path/to/cfg.json` where `cfg.json` sets `state_dir` or `socket_path` (without CLI `--state-dir`/`--socket`), `daemon_ctl.rs` will poll the wrong socket and create the wrong `state_dir` unless it reads `state_dir`/`socket_path` from the active config file too.
  * Additionally, `crates/aetherd/src/daemon/mod.rs:495-500` acquires a second lock `<socket_path>.lock` whenever `socket_path.parent() != state_dir`. Clarify that `daemon stop` probes `<state_dir>/aetherd.lock` (and `<socket_path>.lock` if `socket_parent != state_dir`) and specifies the fallback when `resolve_state_dir_with` returns `None` (matching `run_doctor` at `main.rs:1886`).

---

### M4. Omitted `FileConfig` / `ProviderRegistry` Validation Rules in `config_edit.rs` & `provider_ctl.rs`
* **Severity:** Major
* **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 531–536, Wave 2 #6; lines 550–554, Wave 2 #9; context lines 269, 322)
* **Discrepancy & Rationale:**
  Because `aether-cli` cannot depend on `aetherd` in `[dependencies]`, `config_edit.rs` must mirror `aetherd`'s validation rules identically or configs written by `aether init` / `aether provider add` will fail `aetherd` boot. Seven rules enforced by `aetherd` are currently omitted from the plan:
  1. `MAX_PROVIDERS = 16` (`crates/aetherd/src/providers.rs:311`) and `validate_provider_name`: `[A-Za-z0-9._-]{1,64}` (`providers.rs:190-206`).
  2. `validate_model_name` (`crates/aether-kernel/src/cap.rs:19`: non-empty, `<= 128` bytes, no leading `-`, no whitespace/control chars) applied to `default_model`, `models`, `model_aliases` keys & values, and `fallback_model`.
  3. `fallback_model` requires `fallback_provider`, and if `fallback_model` is claimed by another profile, its owner must equal `fallback_provider` (`providers.rs:395-413`).
  4. `CliProviderConfig` numeric bounds (`crates/aetherd/src/cli_provider.rs:219-235`: `timeout_ms`/`lock_timeout_ms` `1..=600_000`, `max_output_bytes` `1..=16_777_216`, `memory_max_bytes` `256 MiB..=16 GiB`, `tasks_max` `16..=2048`) and `custom` `args` rules (only standalone `{model}` and `{effort}` placeholders, no `{schema_file}`, no NUL bytes, `cli_provider.rs:193-204`).
  5. Per-preset valid `Effort` sets (`cli_provider.rs:174-182`): `claude` = `[low, medium, high, xhigh, max]` (no `none`/`minimal`), `codex` = `Effort::ALL`, `agy` = `[none, low, medium, high, xhigh, max]` (no `minimal`), `custom` = `Effort::ALL` iff `args` contains `"{effort}"` else `[]`, non-CLI = `Effort::ALL`.
  6. `codex` `allow_unverified_tool_isolation` default: `crates/aetherd/src/config.rs:356-359` defaults `codex` to `true` (and rejects explicit `false` at `cli_provider.rs:214-218`), whereas `agy`/`custom` require explicit `true` and `claude` defaults to `false`. Clarify whether `init`/`provider add` for `codex` writes `allow_unverified_tool_isolation: true` automatically (matching `discover.rs:536`).
  7. `--api-key-prompt` appears in `§3` (`provider add`, line 322) without defining its clap conflict group (`conflicts_with_all = ["api_key_stdin", "api_key_from_env"]`, requires TTY via `read_secret_line_tty`).
  * **Recommendation:** Also add an `e2e_cli.rs` parity assertion validating generated configs through `aetherd::config::file_config_to_registry_config` (not just `load_config_file`) so client/daemon validation drift is caught by CI.

---

### M5. `provider login` Should Reuse `aether_sandbox::validate_cli_executable` and Fail Closed on Non-`.gemini` `agy` `auth_home`
* **Severity:** Major
* **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 550–554, Wave 2 #9 `provider_ctl.rs` & `discover.rs`; context line 325, §3)
* **Discrepancy & Rationale:**
  1. `aether_sandbox::validate_cli_executable(bin, forbidden_roots)` already exists and is publicly re-exported at `crates/aether-sandbox/src/lib.rs:11` (implementation at `crates/aether-sandbox/src/cli_bwrap.rs:239-292`). It already verifies absolute path, symlink resolution, `forbidden_roots` disjointness, `O_NOFOLLOW` `S_ISREG`, `mode & 0o111 != 0`, `access(X_OK)`, `uid == 0 || uid == euid`, and `mode & 0o022 == 0`. Wave 2 #9 should instruct `provider_ctl.rs` to call `aether_sandbox::validate_cli_executable` directly (plus `discover.rs`'s Omarchy shim check) instead of re-implementing binary permission checks.
  2. For `agy`, `discover.rs:39` expects credentials at `<auth_home>/antigravity-cli/antigravity-oauth-token` where `<auth_home>` ends in `/.gemini`, and `§3` runs `HOME=<parent> <bin> login`. If a user manually configures an `agy` `auth_home` whose leaf directory is NOT `.gemini`, `agy login` will write to `<parent>/.gemini` instead of `<auth_home>`. Specify failing closed in `run_provider_login` when `preset == "agy"` and `auth_home.file_name() != Some(OsStr::new(".gemini"))` (and ensuring `<parent>` exists as `0700`).

---

### M6. Seven of the 19 `aether chat` Slash Commands Lack Exact Syscall & Parameter Mappings
* **Severity:** Major
* **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 571–576, Wave 2 #13 `chat.rs`; context line 415, §5B #5)
* **Discrepancy & Rationale:**
  Inspecting `crates/aether-proto/src/syscall.rs`, several of the 19 slash commands leave design choices to `impl-cli`:
  1. `/history`: No `History` syscall exists in `SyscallRequest`. Must map to `SyscallRequest::VcmInspect { agent_id }` (`ResponsePayload::VcmInspected(VcmInspectInfo)`, `types.rs:815-840`), and the plan must state whether it renders `resident_pages` only or both `resident_pages` and `evicted_pages`.
  2. `/topup <n>`: `SyscallRequest::AgentTopUpBudget` requires `resume_if_preempted: bool` — plan must specify `resume_if_preempted: true` so `/topup` revives a preempted chat agent in one step.
  3. `/audit [n]`: Unspecified whether this calls `SyscallRequest::AuditQuery { agent_id: Some(active_agent_id), limit: Some(n.unwrap_or(10)), .. }` (agent-scoped) or `SyscallRequest::AuditTail { limit: Some(n.unwrap_or(10)) }` (daemon-wide), and what default `n` is.
  4. `/approvals`: Unspecified whether `ApprovalList` filters `agent_id: Some(active_agent_id)` or `None`, and `status: Some(ApprovalStatus::Pending)` or `None`.
  5. `/effort <e>`: Confirm mapping to `SyscallRequest::AgentSetModel { agent_id, model: None, effort: Some(e) }` (supported by daemon; verified in `crates/aether-cli/tests/e2e_cli.rs:2056`).
  6. `/clear`: Confirm this clears only the terminal viewport (`\x1b[2J\x1b[H` in `Ansi`, blank line/no-op in `Plain`) and does NOT alter agent VCM context.
  7. `/switch <agent>`: Confirm it refuses `Terminated` agents, updates `active_agent_id`, refreshes `InspectAgent`, and advances `after_seq` to the current event head.

---

### M7. `aether chat` `SIGINT` Handling Needs Persistent `SignalKind::interrupt()` Stream and Inline-Approval Cleanup Sequencing
* **Severity:** Major
* **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 571–576, Wave 2 #13 `chat.rs`; context lines 409–413, §5B #4)
* **Discrepancy & Rationale:**
  * `§5B #4` references `tokio::signal::ctrl_c()` inside the turn loop. Calling `tokio::signal::ctrl_c()` per turn instead of registering a single persistent `tokio::signal::unix::signal(SignalKind::interrupt())` at `chat.rs` startup (the pattern already used for `SIGTERM` at `crates/aether-cli/src/main.rs:1933`) leaves windows between turns or during `PauseAgent`/`ResumeAgent` where a second `SIGINT` can terminate the process instead of staying in the shell.
  * When `SIGINT` arrives while an inline HITL approval card is active:
    * In `Ansi` TTY mode, the `SIGINT` branch MUST set `cancel_flag.store(true, Ordering::Release)` and await the `spawn_blocking(read_single_key_tty)` handle so `TermiosGuard` restores cooked terminal mode *before* printing `"Turn cancelled. Agent is ready."` and re-prompting.
    * In `Plain` mode, the `SIGINT` branch MUST exit the approval wait immediately without consuming the next buffered line from the persistent `stdin_rx` channel (since `PauseAgent` at `crates/aetherd/src/daemon/protocol.rs:977` already cancels pending approvals via `drop_approval_waiters`).

---

### M8. Undocumented `--json` Output Schemas and `presets.rs` Flag-Interaction Edge Cases
* **Severity:** Major
* **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 540–544, Wave 2 #7; lines 550–569, Wave 2 #9–#10, #12; context lines 281, 314, 326, 345, 374)
* **Discrepancy & Rationale:**
  1. **`daemon status --json`** (line 314) and **`provider test --json`** (line 326) specify `"supports --json"` without defining their JSON keys or field types. Define exact schemas (e.g., `daemon status --json`: `{ "state": "running"|"stopped"|"stuck", "socket_path", "state_dir", "pid", "healthy", "version", "uptime_ms", "provider" }`; `provider test --json`: `{ "ok", "config_path", "live", "profiles": [{ "name", "kind", "ok", "loaded", "circuit_open", "last_error_class", "issues": [...] }] }`).
  2. **`aether status --json`** (line 374): confirm the nested fields (`status`, `health`, `providers`, `agents`, `pending_approvals`, `swarms`, `triggers`) serialize the inner `aether-proto` DTOs (`DaemonStatus`, `HealthReport`, `Vec<ProviderProfileInfo>`, etc.), not `ResponsePayload` enum wrappers, and confirm `init --json`'s `env_path` is `Option<PathBuf>` (`null` when no env file is written).
  3. **`presets.rs` edge cases:**
     * `AgentSpawnArgs` flattens `ScopeFlags` (`crates/aether-cli/src/main.rs:475`). Clarify that extra `ScopeFlags` passed alongside `--preset` are merged (with `--net-host` handled once for `researcher`, never duplicated) and `reviewer` rejects non-empty extra scopes since its capabilities derive via `attenuate_goldfish_readonly`.
     * Clarify `--preset coder --require-approval` sends all 5 scopes in a single `SpawnAgent(..., require_approval: true)` call (no follow-up `CapGrant` needed).
     * Clarify `--preset coder --json` merges follow-up `CapGranted` records into `ResponsePayload::AgentSpawned { agent, capabilities }` before formatting so `--json` returns a single valid `ResponsePayload::AgentSpawned`.
     * Clarify behavior if none of the 14 `CODER_DEFAULT_BINS` exist on host (e.g., omit `Exec` with a warning vs. fail closed — note `crates/aether-kernel/src/cap.rs:400-430` accepts empty `allowed_bins` in `validate_scope`, which would silently grant an unusable `Exec` capability unless guarded).

---

## Nits

### N1. Incomplete Inventory of Hard-Coded Prometheus 50-Series and `DoctorReport` 11-Field Assertions
* **Severity:** Nit
* **Affected Scope:** `docs/designs/aether-os-v6.md` (line 608, Wave 4 #17)
* **Discrepancy & Rationale:** Wave 4 #17 cites only 2 of the 3 hard-coded 50-series Prometheus assertions (`e2e_cli.rs:1300`, `e2e_cli.rs:1847`) and omits the unit-test assertions in `crates/aether-cli/src/format.rs:1938` (`assert_eq!(prom.lines().count(), 50 * 2);`) and `crates/aether-cli/src/format.rs:1998-2034` (`assert_eq!(obj.len(), 11);` verifying all 11 `DoctorReport` JSON keys).

### N2. Glob Pattern & Bundled Path in Detailed Implementation Plan File List
* **Severity:** Nit
* **Affected Scope:** `docs/designs/aether-os-v6.md` (line 489, Wave 1 #1; line 593, Wave 3 #15)
* **Discrepancy & Rationale:** Per `implementation-readiness-standard.md` ("Explicit list of exact repository-relative file paths... Use a directory glob only for generated output"):
  * List `crates/aether-cli/Cargo.toml (Modify)` explicitly in Wave 1 #1's heading instead of burying it in the `Cargo.toml & Cargo.lock` paragraph.
  * Expand `crates/*/README.md` in Wave 3 #15 to the 5 explicit paths: `crates/aether-proto/README.md`, `crates/aether-sandbox/README.md`, `crates/aether-kernel/README.md`, `crates/aetherd/README.md`, `crates/aether-cli/README.md`.

### N3. Minor Line-Number Offset in `tools.rs` Reference
* **Severity:** Nit
* **Affected Scope:** `docs/designs/aether-os-v6.md` (line 384, §5A; line 522, Wave 1 #5)
* **Discrepancy & Rationale:** `§5A` cites `tools.rs:979-1166`; in `crates/aetherd/src/daemon/tools.rs`, the `if resolved_approval.require_approval` block starts at line `981` and `let canon_summary_args = match tool_name {` spans lines `983-1166`. (Similarly `ask.rs:927-928` for `ToolStarted`.)

### N4. Exact Test-Count & Historical `v5.0` String Audit for Wave 3 Doc Sync
* **Severity:** Nit
* **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 593–596, Wave 3 #15)
* **Discrepancy & Rationale:** Per `AGENTS.md` ("Keeping the docs true"), note the exact test-count lines that must be refreshed after Wave 4 (`README.md`, `crates/aether-proto/README.md:74`, `crates/aether-sandbox/README.md`, `crates/aether-kernel/README.md:61`, `crates/aetherd/README.md`, `crates/aether-cli/README.md:14,63`). Also confirm that historical `"forbids cli wrapping in v5.0"` error strings in `crates/aetherd/src/config.rs:262` and `crates/aetherd/src/providers.rs:256,263,768` are intentionally left unchanged so existing tests are not churned.

---

## Verified Cross-Check Matrix (Confirmed Accurate)

| Check | Codebase Evidence | Status |
| :--- | :--- | :--- |
| Workspace version bump (`5.0.0 -> 6.0.0`) | `Cargo.toml:12` (`version = "5.0.0"`) | Verified |
| `PROTOCOL_VERSION` (`6 -> 7`) & proto unit tests | `crates/aether-proto/src/types.rs:5, 1005-1013`; `crates/aether-proto/src/syscall.rs:1436-1455` | Verified |
| `e2e_os.rs` protocol version assertions | `crates/aetherd/tests/e2e_os.rs:5294-5319`, `8210` | Verified |
| `e2e_os.rs` `ToolStarted`/`ToolCompleted` lifecycle check | `crates/aetherd/tests/e2e_os.rs:3394-3395` | Verified (preserved) |
| `DoctorReport` 11 JSON fields | `crates/aether-cli/src/format.rs:9-40, 1998-2034` (`assert_eq!(obj.len(), 11)`) | Verified |
| 3 hard-coded 50-series Prometheus assertions | `crates/aether-cli/src/format.rs:1938`, `crates/aether-cli/tests/e2e_cli.rs:1300, 1847` | Verified (see N1) |
| `format.rs` `"5.0.0"` fixture | `crates/aether-cli/src/format.rs:2387` | Verified |
| `aetherd` clap `about` string | `crates/aetherd/src/main.rs:48` (`"AetherOS v5.0 kernel daemon"`) | Verified |
| `deploy/aetherd.service` `v5.0` strings | `deploy/aetherd.service:1, 8, 20` | Verified |
| `error_exit_code` & `roundtrip_all_request_variants` | `crates/aether-cli/src/main.rs:2170-2186`; `crates/aether-proto/src/syscall.rs:766+` (no new variants) | Verified |
| `InstanceLock` writes decimal PID & never unlinks | `crates/aetherd/src/lock.rs:59-79` | Verified |
| `aether-kernel` already enables `tokio/sync` | `crates/aether-kernel/Cargo.toml:17`; `crates/aetherd/Cargo.toml:12` | Verified |
| `guarded_paths` protects `DaemonConfig.config_path` | `crates/aetherd/src/daemon/mod.rs:425-430` | Verified |
