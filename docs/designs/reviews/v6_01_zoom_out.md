# AetherOS v6.0 Goldfish Review — Stage 1: Zoom Out & Inventive Catalyst

- **Target:** `docs/designs/aether-os-v6.md`
- **Reviewers / Personas:** `egm-zoom-out` (`Mode: REVIEW`, `zoom-out-standard.md`) + `egm-inventive-catalyst` (`Mode: REVIEW`)
- **Findings:** 2 Blocker, 8 Major (5 Zoom Out, 3 Inventive Catalyst), 3 Nit

## Overall Verdict

**Needs Revision.** The specification satisfies Context Sufficiency (§0): the four pillars, CUJs, and invariants state the objectives clearly, and the zero-new-external-crate constraint holds for `tokio/sync` in `crates/aether-cli/Cargo.toml` (already resolved in `Cargo.lock` by `aether-kernel` and `aetherd` with zero additional external crates). However, the design introduces two blockers—a duplicated `FileConfig` validator in `aether-cli` that relies on an undeclared `serde` dependency and a plaintext API-key `env` file left outside `protected_paths` and unread by `aetherd`—alongside unrefactored helper duplication in `aether-sandbox`, redundant dual tool-completion events, YAGNI surface bloat, and three resolvable architectural false compromises.

---

## Part 1: Zoom Out Audit (`egm-zoom-out`, `Mode: REVIEW`)

### Blocker

#### 1. `config_edit.rs` duplicates `aetherd`'s `FileConfig` / `ProviderRegistry` / `CliProviderConfig` validation and omits `serde` from `aether-cli/Cargo.toml`
- **Severity:** Blocker
- **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 34, 273, 317, 491, 532; `### v6.0 Core Invariants`, `#### 2C. aether init`, `### 3. Pillar 2`, `#### 1. Cargo.toml & Cargo.lock`, `#### 6. crates/aether-cli/src/config_edit.rs`)
- **Spec Quotes:**
  - Line 34: *"`aether-cli` adds only `"sync"` to its existing `tokio` feature list"*
  - Line 273: *"Validates the assembled JSON against full `FileConfig` schema rules (matching `aetherd/src/config.rs`) before touching disk."*
  - Line 532: *"Strict `FileConfig` JSON validator mirroring `aetherd/src/config.rs` (unknown fields rejected, per-kind rules, `default_provider`, model uniqueness, `fallback_provider` referential integrity, `api_key_env` charset, `auth_home` disjointness, `default_effort` validity)"*
- **Simplicity Rationale:**
  - `crates/aetherd/src/config.rs` (lines 47–310), `crates/aetherd/src/providers.rs` (`validate_provider_name`, `MAX_PROVIDERS`, `model_to_profile`, `fallback_provider`), and `crates/aetherd/src/cli_provider.rs` (`CliPreset`, `CliProviderConfig::validate`, `CliProviderConfig::efforts`) already own ~400 lines of config schema types and validation rules, using `#[serde(deny_unknown_fields)]`.
  - `crates/aether-cli/Cargo.toml` does not depend on `serde` (only `serde_json`), contradicting lines 34 and 491 unless `config_edit.rs` re-implements `deny_unknown_fields` and every schema rule manually over untyped `serde_json::Value`.
  - Either way—manual `Value` validation or adding `serde` to `aether-cli` and copying the structs—mirroring `aetherd`'s config validator in a second crate violates single-source-of-truth reuse. Any future addition to `FileConfig`, `Effort` (`AGENTS.md` explicitly flags `CliProviderConfig::efforts`), or `ProviderRegistry` will silently drift between `aether-cli` and `aetherd`.
- **Simpler Alternative:** Move the pure, zero-I/O `FileConfig` structs and structural validation helpers (`validate_api_key_env_name`, `validate_provider_name`, `CliPreset::efforts`, structural schema check) into `aether-proto` (which already depends on `serde` and `serde_json`, owns `Effort`, forbids `unsafe`, and is imported by both `aetherd` and `aether-cli`), or add an offline `aetherd --validate-config <PATH>` mode mirroring `--verify-backup` in `crates/aetherd/src/main.rs:84`.

#### 2. Plaintext API-key `env` file (`~/.config/aetheros/env` / `--env-file`) is outside `protected_paths` and unread by `aetherd` itself
- **Severity:** Blocker
- **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 25, 45–51, 202–233, 288–291, 421–426; `### Terminology Glossary`, `### v6.0 Core Invariants`, `#### 2B`, `#### 2D`, `### 6. Security Boundary Analysis & Risks`)
- **Spec Quotes:**
  - Line 25: *"Default Env File Path: Sibling `env` file next to the default config (`$XDG_CONFIG_HOME/aetheros/env` or `$HOME/.config/aetheros/env`)"*
  - Line 51: *"Auto-discovered `config.json` paths remain write-protected in `guarded_paths`."*
  - Line 289: *"Default env file (`$XDG_CONFIG_HOME/aetheros/env` or `$HOME/.config/aetheros/env`): auto-loaded ONLY when `--env-file`, `--no-config`, `--state-dir`, `AETHER_STATE_DIR`, `--socket`, and `AETHER_SOCKET` are all unset AND the file exists."*
- **Simplicity & Containment Rationale:**
  - In `crates/aether-kernel/src/lib.rs:265-309` and `crates/aetherd/src/daemon/mod.rs:456, 489, 714`, `guarded_paths` (`Kernel::write_protect`) blocks **writes only** (*"They may read them"*), whereas `protected_paths` blocks reads, writes, `SemFsIndex`, and `DaemonBackup`—and covers only `state_dir`, `socket_path`, and CLI `login_dirs`.
  - Creating a plaintext `0600` secret file at `~/.config/aetheros/env` outside `protected_paths` allows any agent granted `FsRead` on `~/.config` or `$HOME` (or `SemFsIndex` on those paths) to read and exfiltrate every cloud API key. Worse, an arbitrary `--env-file <PATH>` outside `config.json`'s parent directory is not even in `guarded_paths`, so an agent with `FsWrite` there can overwrite it to inject arbitrary environment variables (`LD_PRELOAD`, `PATH`, `AETHER_*`) into the next `aether daemon start`.
  - Independently, §2B auto-discovers `config.json` in `aetherd`, while §2D loads `env` only in `aether daemon start`. Running `aether init --mode cloud --no-start` followed by `aetherd` directly or `deploy/aetherd.service` fails closed because `api_key_env` is unset.
- **Simpler Alternative:** Have `aetherd` load its sibling `0600` `env` file (or `--env-file`) directly into the `env_lookup` closure already accepted by `file_config_to_registry_config` (`crates/aetherd/src/config.rs:199`) without placing keys into `aetherd`'s OS process environment, and add the `env` path (or place the default env file inside `state_dir`) to `protected_paths` so reads, writes, `SemFsIndex`, and `DaemonBackup` are all refused.

---

### Major

#### 3. `aether-sandbox` additions duplicate `aetherd`/`openat2`/`cli_bwrap` helpers without refactoring them and mix TTY/daemon-control code into the confinement crate
- **Severity:** Major
- **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 37, 178–200, 320, 499–505, 550; `### v6.0 Core Invariants`, `#### 2A`, `### 3. Pillar 2`, Wave 1 item 3, Wave 2 item 9)
- **Spec Quotes:**
  - Line 37: *"`aether-sandbox` -> *(none)* (owns all `libc` syscalls: `openat2`, `bwrap`, `cli_bwrap`, `seccomp`, `cgroup`, `tty`, detached daemon spawn, lock/PID probe)"*
  - Lines 192–194: *"`ensure_private_dir_0700`... `read_owned_private_file`... `write_private_file_0600_atomic`: validates `path` has a regular file name and a symlink-free parent directory via `open_confined_dir`, then delegates to `write_confined_file`"*
  - Line 550: *"Expose `pub(crate)` binary/auth_home validation helpers in `discover.rs` for reuse by `provider_ctl.rs` and `init.rs`."*
- **Simplicity & Reuse Rationale:**
  - **Unrefactored duplicates:** `ensure_private_dir_0700` duplicates `crates/aetherd/src/daemon/mod.rs:344-374` (`ensure_dir_0700`), and `read_owned_private_file` duplicates `crates/aetherd/src/config.rs:342-399` (`read_private_file_0600`), yet the spec never updates `aetherd` to call the new `aether-sandbox` functions—leaving two parallel implementations of each. (Unifying `config.rs` onto `read_owned_private_file` would also add `O_NONBLOCK` FIFO safety currently missing at `config.rs:348`.)
  - **Redundant double-open:** `crates/aether-sandbox/src/openat2.rs:341` (`write_confined_file`) already calls `open_confined_dir(root)`. Calling `open_confined_dir` in `write_private_file_0600_atomic` before delegating to `write_confined_file` opens the parent directory twice with an unnecessary TOCTOU window.
  - **Split lock protocol:** `probe_lock_file` encodes `aetherd.lock`'s `flock` + decimal PID file format inside `aether-sandbox/src/process.rs`, splitting lock writer (`crates/aetherd/src/lock.rs`) and lock reader across two crates.
  - **Missed reuse of `validate_cli_executable`:** §3 (`provider login`, line 320) checks binary permissions (`mode & 0o022 == 0`) via new helpers exposed from `discover.rs`. `crates/aether-sandbox/src/cli_bwrap.rs:219` already exports `aether_sandbox::validate_cli_executable(bin, forbidden_roots)` at the crate root, enforcing `S_ISREG`, `X_OK`, `uid == 0 || uid == euid`, `mode & 0o022 == 0`, and `forbidden_roots` (checks `discover.rs::probe_candidate_binary` does not perform).
  - **Crate boundary creep:** `crates/aether-sandbox/src/process.rs` is private confinement code (`SandboxProcess` for `bwrap` + systemd scopes). Placing `setsid` daemon spawning, `/proc/<pid>/comm` daemon killing, and interactive `termios`/`TIOCGWINSZ` TUI input (`tty.rs`) inside `aether-sandbox` conflates confinement primitives with CLI UX and daemon management solely to keep `aether-cli` free of `unsafe` blocks, even though `AGENTS.md` forbids `unsafe` only in `aether-proto` and `aether-kernel`.
  - **Dependency verification (`tokio/sync`):** Adding `"sync"` to `tokio` in `crates/aether-cli/Cargo.toml` pulls zero new external crates (already enabled by `aether-kernel` and `aetherd` in `Cargo.lock`) and complies with the zero-new-deps invariant.
- **Recommendation:** Refactor `aetherd/src/daemon/mod.rs` and `aetherd/src/config.rs` to call the shared `openat2.rs` helpers; reuse `aether_sandbox::validate_cli_executable` in `provider_ctl.rs` / `init.rs`; keep `aether-sandbox/src/process.rs` strictly for `SandboxProcess` (put daemon-control helpers in a separate module or keep `InstanceLock` + probe together if shared); and decide explicitly whether `tty.rs` belongs in `aether-sandbox` or as a tiny isolated `unsafe` syscall module in `aether-cli`.

#### 4. `ToolFinished` duplicates existing `ToolCompleted`, burning three `KernelEventBus` slots per tool call
- **Severity:** Major
- **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 17, 54, 382–392, 516–523; `## Overview`, `### v6.0 Core Invariants`, `#### 5A`, Wave 1 item 5)
- **Spec Quotes:**
  - Line 387: *"Record `KernelEvent` `"ToolStarted"` with detail `{ "tool": tool_name, "call_id": call_id, "summary": summary }` (replacing the bare `ask.rs:927` emission)"*
  - Lines 389–390: *"Record `KernelEvent` `"ToolFinished"` with detail `{ "tool": tool_name, "call_id": call_id, "summary": summary, "ok": ok, "error_code": error_code, "bytes": output.len(), "duration_ms": duration_ms }`. Keep `ask.rs`'s existing `"ToolCompleted"` event (`{ "tool", "call_id", "bytes" }`) for 100% backward compatibility"*
- **Simplicity Rationale:**
  - `crates/aetherd/src/daemon/ask.rs:951` already emits `"ToolCompleted"` (`{ "tool", "call_id", "bytes" }`), and the only test checking it (`crates/aetherd/tests/e2e_os.rs:3395`) checks the event kind string. `KernelEvent.detail` is an open JSON object (`serde_json::Value`).
  - The spec already enriches `"ToolStarted"` in place by adding `"summary"`, yet introduces a redundant second completion event `"ToolFinished"` immediately before `"ToolCompleted"`. Because `KernelEventBus` has `DEFAULT_EVENT_CAPACITY = 256` (`crates/aether-kernel/src/ipc.rs:6`), emitting 3 events per tool call instead of 2 wastes a third of ring-buffer capacity and causes `aether events --follow` to print duplicate completion lines for every tool execution.
  - Furthermore, `run_ask_tool` (`crates/aetherd/src/daemon/tools.rs`) has ~35 early `return format_tool_error(&pe)` exits. Returning a small structured outcome (`{ output, summary, ok, error_code, duration_ms }`) from `run_ask_tool` and emitting the enriched `"ToolCompleted"` in one place in `ask.rs` guarantees no early-return path drops its completion event and removes `"ToolFinished"` completely.

#### 5. `PROTOCOL_VERSION` bump (`6 -> 7`) with zero wire changes contradicts the seamless `aetherd` rollback claim
- **Severity:** Major
- **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 19, 41, 169–174, 468, 493–497; `## Overview`, `### v6.0 Core Invariants`, `### 1. Versioning & Protocol Compatibility`, `## Non-Functional Requirements`, Wave 1 item 2)
- **Spec Quotes:**
  - Line 41: *"`PROTOCOL_VERSION = 7` (`is_supported_protocol_version` accepts `1..=7`; `0` and `>= 8` fail with `ErrorCode::UnsupportedProtocolVersion`; responses carry `protocol_version = 7`)."*
  - Line 468: *"Because `STATE_SCHEMA_VERSION = 5` is unchanged, rolling back `aetherd` from `6.0.0` to `5.0.0` requires no database restore or config changes."*
- **Simplicity & Contradiction Rationale:**
  - Zero wire types, variants, or fields change in `aether-proto` (unless `SpawnAgent` gains an optional field per Finding 11). While `AGENTS.md` states that `PROTOCOL_VERSION` and workspace version rise together once per release, raising `PROTOCOL_VERSION` to `7` causes the v6.0 `aether` client to send `protocol_version = 7`, which a rolled-back v5.0 `aetherd` (`1..=6`) rejects with `UnsupportedProtocolVersion`.
  - Rollback of `aetherd` from `6.0.0` to `5.0.0` therefore breaks the installed `6.0.0` CLI unless both binaries are downgraded together. Either explicitly state that rollback requires downgrading both binaries, or—if zero wire fields change—keep `PROTOCOL_VERSION = 6` and note the exception in `AGENTS.md`.

#### 6. YAGNI surface bloat across `--preset researcher`, duplicated `init`/`provider add` flags, and `aether chat`'s 19 slash commands + dual stdin paths
- **Severity:** Major
- **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 239–256, 317, 329–341, 406–417; `#### 2C`, `### 3. Pillar 2`, `#### 4A`, `#### 5B`)
- **Spec Quotes:**
  - Line 332: *"`researcher` | `Elephant` | Optional | `100_000` | `16_384` | `Infer(4096)` (`false`), plus `FsRead(ws)` + `SemFsQuery(ws)` (`false`) if `--workspace` set, plus `Net(GET/HEAD, ports=[443], allow_http=false)` (`false`) for any `--net-host` flags supplied"*
  - Line 417: *"Slash commands (all 19): `/help`, `/status`, `/caps`, `/model <m> [e]`, `/effort <e>`, `/providers`, `/topup <n>`, `/checkpoint <label>`, `/checkpoints`, `/rewind <ref>`, `/compact`, `/approvals`, `/approve [id] [note]`, `/deny [id] [note]`, `/history`, `/audit [n]`, `/switch <agent>`, `/clear`, `/quit`"*
- **Simplicity Rationale:**
  - **`researcher` preset is a no-op alias:** `ScopeFlags` (`crates/aether-cli/src/main.rs:520-539`, `build_net_scope`) already defaults `--net-host` to `ports=[443]`, `allow_http=false`, and `methods=[Get, Head]`. Without `--net-host`, `--preset researcher` expands identically to `chat` (no `--workspace`) or `reader` (with `--workspace`). Four presets (`chat`, `reader`, `coder`, `reviewer`) plus composable `--net-host` cover the exact same behavior without a redundant 5th preset.
  - **`init` vs `provider add` flag duplication:** `aether init` defines 16 provider-setup flags (lines 239–256) that mirror `aether provider add`'s flags (line 317). Without sharing a flattened `clap` `Args` struct or delegating `init` into `provider_ctl::run_provider_add`, `main.rs` duplicates argument parsing, conflicts, and defaults in two places.
  - **19 slash commands and split stdin loops:** Only 11 of the 19 slash commands are exercised in CUJ 41 (line 127). Commands like `/effort` (redundant with `/model <m> [e]`) and `/approvals`+`/approve`+`/deny` (redundant with inline approval cards during active turns) grow a custom hand-written REPL parser alongside existing CLI subcommands. Similarly, maintaining two completely separate stdin input paths (persistent `BufReader` thread + `mpsc` in `Plain` mode vs direct cooked reads + `spawn_blocking(read_single_key_tty)` in `Ansi` mode, lines 406–409) means black-box E2E tests (`--plain`) never exercise the interactive `Ansi` input loop.

#### 7. `aetherd` auto-discovery omits `--verify-backup`/`--restore-from` offline modes, and `resolve_agent` collides with `Terminated` agents
- **Severity:** Major
- **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 206–224, 345–352; `#### 2B`, `#### 4B`)
- **Spec Quotes:**
  - Lines 215–218: *"If `no_config` OR `has_state_dir_override` OR `has_socket_override` OR `has_provider_override` -> return `None`"*
  - Line 348: *"Exact name match (`agent.name == raw`): 1 match -> return; `> 1` matches -> fail closed (`InvalidRequest`) listing each matching candidate"*
- **Root Problem Rationale:**
  - In `crates/aetherd/src/main.rs:265-330`, `config_path` is resolved and loaded **before** checking `cli.verify_backup` or `cli.restore_from`. Under §2B's rule, running `aetherd --verify-backup /tmp/bak` without `--state-dir` or `--no-config` silently auto-discovers host `~/.config/aetheros/config.json` (pulling in its `audit_hmac_key_path` or failing on unrelated host config errors). Offline backup flags must suppress auto-discovery.
  - `SyscallRequest::ListAgents` (`crates/aether-kernel/src/lib.rs:1213`) returns all agents, including `Terminated` ones, until `aether agent prune` runs. Killing an agent named `coder` and spawning a new `coder` causes `resolve_agent("coder")` to fail closed as ambiguous against the dead `Terminated` record on every subsequent CLI command. Define whether non-`Terminated` exact-name matches take precedence (or scope ambiguity to active agents except for read-only inspection commands).

---

### Nit

#### 8. Hardcoded source line numbers in spec (altitude drop / drift hazard)
- **Severity:** Nit
- **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 384, 387, 587, 601, 609; `#### 5A`, Wave 2 item 14, Wave 4 items 16–17)
- **Spec Quotes:** `tools.rs:979-1166`, `ask.rs:927`, `format.rs:2387`, `e2e_os.rs:5294-5319, :8210`, `e2e_cli.rs:1300, :1847`.
- **Simplicity Rationale:** Hardcoded line numbers break on the first unrelated edit and clutter architectural sections with implementation weeds (Zoom-Out Standard §3 Anti-Weeds). Reference function and test names instead.

#### 9. Inconsistent stopped-daemon exit codes between `aether daemon status` (`1`) and `aether status` (`4`)
- **Severity:** Nit
- **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 103, 308, 366; `CUJ 36`, `#### 2D`, `#### 4C`)
- **Spec Quotes:**
  - Line 308 (`daemon status`): *"probes `aetherd.lock` to report `STOPPED` / `STUCK` (exit `1`)"*
  - Line 366 (`status`): *"When daemon is stopped ... Exits with code `4`."*
- **Simplicity Rationale:** Two status commands inspecting the exact same stopped daemon return different exit codes (`1` vs `4`). Document the rationale explicitly (e.g., `status` is a daemon-RPC command returning connect error `4`, whereas `daemon status` is a local lifecycle probe) or align them.

#### 10. Hardcoded volatile cloud model names in `config_edit.rs` vendor catalog
- **Severity:** Nit
- **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 259–266; `#### 2C. aether init`)
- **Spec Quotes:** Table hardcoding `gpt-4o-mini`, `o3-mini`, `anthropic/claude-sonnet-4`, `gemini-2.5-flash`, `llama-3.3-70b-versatile`, `meta-llama/Llama-3.3-70B-Instruct-Turbo`.
- **Simplicity Rationale:** `crates/aether-cli/src/discover.rs:341` explicitly avoids hardcoding non-Claude model lists (*"the others only know names that go out of date"*). Embedding 9 vendor model IDs in compiled Rust guarantees staleness; keep one overridable default per vendor (or empty `models: []` unless `--models` is passed) rather than curating multi-model lists in code.

---

## Part 2: Inventive Catalyst Audit (`egm-inventive-catalyst`, `Mode: REVIEW`)

#### 11. Non-atomic `coder` preset spawn (`SpawnAgent` + 2× `CapGrant` + `KillAgent`) surrenders atomicity to avoid an additive `#[serde(default)]` field
- **Severity:** Major
- **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 112–113 `CUJ 38`, lines 336–337 `#### 4A`, line 430 `### 6`, lines 441–444 `Alternative B`, line 559 Wave 2 item 10); subsystem: `aether-proto` / `aether-kernel` / `aether-cli/src/presets.rs`
- **Spec Quotes:**
  - Line 336: *"Because `SyscallRequest::SpawnAgent` applies one `require_approval` boolean to `initial_scopes`, `coder` ... sends `SpawnAgent` with `[Infer, FsRead, SemFsQuery]` (`require_approval: false`), followed by `CapGrant` for `FsWrite` (`require_approval: true`) and `CapGrant` for `Exec` (`require_approval: true`). If either `CapGrant` fails ... `aether-cli` immediately calls `KillAgent` on the newly created agent"*
  - Line 113 (`CUJ 38`): *"(e) fails closed and leaves zero orphaned agents in `ListAgents`"*
- **False Compromise:** The spec assumes that keeping `SyscallRequest = 61` variants and zero new syscalls forces non-atomic client-side orchestration with best-effort `KillAgent` rollback. That fails in two ways: (1) if a `--workspace` points at a write-protected directory (such as `~/.config/aetheros`), `SpawnAgent` succeeds on `FsRead`/`SemFsQuery`, `CapGrant` fails on `FsWrite`, and `KillAgent` transitions the agent to `Terminated`—which **still appears in `ListAgents`** (`crates/aether-kernel/src/lib.rs:1213`) and persists a dead row in `state.db` plus `SpawnAgent`/`KillAgent` entries in `audit.db`; (2) a client crash or `SIGINT` between `SpawnAgent` and `CapGrant` leaves a live partially-configured agent behind.
- **Proposed Resolution:** **Segmentation / Preliminary Action** — add one `#[serde(default)]` optional field on existing `SyscallRequest::SpawnAgent` (for example, `approval_scopes: Vec<CapabilityScope>`, or per-scope approval flags) so `Kernel::prepare_spawn_agent` validates all read-only and approval-gated scopes atomically before writing a single row to SQLite. This preserves `SyscallRequest = 61`, `ResponsePayload = 56`, `STATE_SCHEMA_VERSION = 5`, and v1–v6 client compatibility (`#[serde(default)]`), while deleting the entire multi-RPC rollback workaround in `presets.rs`.
- **Secondary Liabilities:** Adds one `#[serde(default)]` field to `SyscallRequest::SpawnAgent` (requires a legacy-JSON deserialization test in `aether-proto` and a loop in `Kernel::prepare_spawn_agent`); a v6.0 `aether` binary cannot use `--preset coder` against an older v5.0 `aetherd` without falling back (already implied if `PROTOCOL_VERSION` is bumped to 7).

#### 12. External plaintext `env` file loaded only by `aether-cli` into `aetherd`'s OS environment trades containment and direct-boot parity for avoiding a daemon-side loader
- **Severity:** Major
- **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 25, 45–51, 202–233 `#### 2B`, lines 288–291 `#### 2D`, lines 421–426 `### 6`); subsystem: `aether-cli/src/daemon_ctl.rs` / `aetherd/src/main.rs` / `aether-kernel` (`protected_paths`)
- **Spec Quotes:**
  - Line 289: *"Default env file (`$XDG_CONFIG_HOME/aetheros/env` or `$HOME/.config/aetheros/env`): auto-loaded ONLY when ... unset"* (in `aether daemon start`, §2D)
  - Line 202: *"Isolated Default Config Auto-Discovery in `aetherd`"* (auto-loads `config.json` only, §2B)
- **False Compromise:** To keep raw API keys out of `config.json` and argv without touching `aetherd`'s config loader, the spec has `aether daemon start` read `~/.config/aetheros/env` and inject raw keys into `aetherd`'s process environment. This simultaneously (a) leaves the `env` file outside `protected_paths` (see Finding 2), (b) places raw API keys into `aetherd`'s `/proc/<pid>/environ` (re-introducing ambient process-env secret exposure after v5.0's drift report Blocker #1), and (c) breaks `aetherd` when launched directly or via `systemd` after `aether init --mode cloud`.
- **Proposed Resolution:** **Inversion** — invert ownership of the `env` file from `aether-cli` to `aetherd`. `file_config_to_registry_config` (`crates/aetherd/src/config.rs:199`) already takes an `env_lookup: F` closure. Having `aetherd` read the `0600` sibling `env` file (or `--env-file`) directly into that lookup map—and register its path in `protected_paths`—keeps raw API keys out of `/proc/<pid>/environ`, protects the file from agent `FsRead`/`FsWrite`/`SemFsIndex`/`DaemonBackup`, removes env-injection plumbing from `daemon_ctl.rs`, and makes `aether daemon start`, direct `aetherd`, and `systemd` identical.
- **Secondary Liabilities:** Adds one optional `--env-file` flag and sibling-`env` auto-discovery branch to `aetherd` (gated by the same isolation rules as `config.json`), and requires sharing the small `KEY=VALUE` parser if `aether provider test` continues checking key presence offline without calling `aetherd`.

#### 13. Duplicating `FileConfig` validation in `aether-cli` surrenders single-source-of-truth to keep the CLI crate decoupled from `aetherd`
- **Severity:** Major
- **Affected Scope:** `docs/designs/aether-os-v6.md` (lines 34–38 `### v6.0 Core Invariants`, line 273 `#### 2C`, line 317 `### 3. Pillar 2`, lines 527–535 Wave 2 item 6); subsystem: `aether-cli/src/config_edit.rs` / `aetherd/src/config.rs` / `aether-proto`
- **Spec Quotes:**
  - Line 39: *"`aether-cli` -> `aether-proto`, `aether-sandbox` (zero `unsafe` blocks; `aetherd` dev-dep only)"*
  - Line 532: *"Strict `FileConfig` JSON validator mirroring `aetherd/src/config.rs`"*
- **False Compromise:** Treating `aether-cli`'s inability to depend on `aetherd` as forcing a manual second copy of `FileConfig`, `ProviderProfileConfig`, `CliProfileConfig`, and `ProviderRegistry` validation in `config_edit.rs` (see Finding 1) accepts permanent schema-drift overhead between writer (`aether-cli`) and reader (`aetherd`).
- **Proposed Resolution:** **Extraction / Taking Out** — extract the pure, zero-I/O `FileConfig` schema structs and structural validation functions out of `aetherd/src/config.rs` into the shared `#![forbid(unsafe_code)]` leaf crate `aether-proto`, which both `aetherd` and `aether-cli` already depend on and which already owns `serde`, `serde_json`, and `Effort`.
- **Secondary Liabilities:** Widens `aether-proto`'s responsibility from wire-protocol types to wire + config schema types (zero new external dependencies, zero I/O, `#![forbid(unsafe_code)]` unchanged); future `FileConfig` changes touch `aether-proto` in addition to `aetherd`.
