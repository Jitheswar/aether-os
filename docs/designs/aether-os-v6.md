# AetherOS v6.0 Specification: Operator Abstraction Layer & Interactive TUI Chat Shell

*   **Author:** Jitheswar
*   **Status:** Ready for Implementation (Resolved in [v6_04_resolution.md](./reviews/v6_04_resolution.md))
*   **Date:** 2027-01-02
*   **Predecessor:** [AetherOS v5.0](./aether-os-v5.md) (workspace `5.0.0`, `PROTOCOL_VERSION = 6`, `STATE_SCHEMA_VERSION = 5`, 50 Prometheus series)
*   **Concepts Brief:** [AetherOS v6.0 Concepts Brief](./aether-os-v6-brief.md)

--------------------------------------------------------------------------------

## Overview

AetherOS v6.0 adds an operator-facing CLI layer and interactive chat shell across all five workspace crates (`aether-proto`, `aether-sandbox`, `aether-kernel`, `aetherd`, `aether-cli`) while preserving every v5.0 containment boundary. It implements four pillars:

1.  **Zero-Config Onboarding & Daemon Lifecycle**: `aether init` (interactive wizard and `--non-interactive` flags), `aether daemon start | stop | status | restart`, a single shared `FileConfig` schema and strict `env` parser in `aether-proto::config`, and isolated default `config.json` + sibling `env` auto-discovery inside `aetherd`.
2.  **Guided Cloud & CLI Provider Setup**: `aether provider add | remove | default | login | test` (preserving `list` and `discover`), atomic `0600` config and env writes, dedicated `0700` `auth_home` login flows guarded by `AuthDirLock`, and quota-free default provider checks.
3.  **Capability Presets, Friendly Target Resolution & `aether status`**: deterministic client-side presets (`chat`, `reader`, `coder`, `researcher`, `reviewer`) backed by atomic `SpawnAgent.approval_scopes`, client-side resolution of agent, approval, and checkpoint names/prefixes, a single-glance `aether status [--json]` dashboard, and actionable human-mode error hints.
4.  **Interactive Chat & Zero-Dep ANSI TUI Shell**: `aether chat` (alias `aether shell`) built with pure Rust ANSI output and safe `termios`/`isatty`/`TIOCGWINSZ` wrappers in `aether-sandbox`, concurrent `Ask` + `SubscribeEvents` progress reporting via enriched `ToolStarted` / `ToolCompleted` events (scrubbing stored secrets before truncation), inline HITL approval cards, race-safe `Ctrl+C` turn-only cancellation, 19 slash commands, and automatic `--plain` fallback for pipes and tests.

v6.0 bumps workspace crate versions from `5.0.0` to `6.0.0` (`Cargo.lock` contains only those 5 version bumps), raises `PROTOCOL_VERSION` from `6` to `7` (`1..=7` accepted; adds `#[serde(default)] approval_scopes` on `SyscallRequest::SpawnAgent` alongside the release bump), keeps `STATE_SCHEMA_VERSION = 5` unchanged (zero database migration, `BACKUP_DB_FILES` unchanged), keeps all wire enum variant counts (`SyscallRequest = 61`, `ResponsePayload = 56`, `CapabilityScope = 10`, `ErrorCode = 13`), `MetricsSnapshot` (46 fields / 50 Prometheus series), and `DoctorReport` (11 JSON fields) unchanged, preserves `#![forbid(unsafe_code)]` in `aether-proto` and `aether-kernel`, and keeps `aether-cli` free of `unsafe` blocks.

### Terminology Glossary

*   **Default Config Path**: `$XDG_CONFIG_HOME/aetheros/config.json` when `XDG_CONFIG_HOME` is set, non-empty, and absolute; otherwise `$HOME/.config/aetheros/config.json`.
*   **Default Env File Path**: Sibling `env` file next to the active config (`$XDG_CONFIG_HOME/aetheros/env` or `$HOME/.config/aetheros/env`), enforced `<= 0o600` (`(mode & 0o177) == 0`), parsed strictly as `KEY=VALUE` without shell evaluation, loaded directly by `aetherd` into its provider `env_lookup` closure, and blocked from all agent access via `protected_paths`.
*   **Default Dedicated Login Root**: `${XDG_DATA_HOME:-$HOME/.local/share}/aetheros/logins/<profile>` (for `agy`, `<root>/<profile>/.gemini`), validated disjoint from `state_dir`, config directory, `env` file, system roots, other `auth_home`s, and not equal to `/`, `$HOME`, or `/tmp`.
*   **Capability Preset**: One of five client-side templates (`chat`, `reader`, `coder`, `researcher`, `reviewer`) in `aether-cli` that expands into explicit narrow `CapabilityScope` records, per-preset token budgets, and default HITL approval flags.
*   **Friendly Target Reference**: A CLI string accepted in place of a raw UUID for `<AGENT>` (full UUID, exact name, or `>= 4`-char hex prefix), `<APPROVAL>` (full UUID or `>= 4`-char hex prefix), or `<CHECKPOINT>` (full UUID, exact label, or `>= 4`-char hex prefix), resolved client-side to a typed UUID before sending a syscall.
*   **Plain Mode**: Non-ANSI, line-buffered chat rendering enabled automatically when stdout or stdin is not a TTY, `NO_COLOR` is non-empty, `TERM=dumb`, or `--plain` is passed.
*   **Inherited v5.0 terms** (see [AetherOS v5.0](./aether-os-v5.md) for full details):
    *   **`Elephant` / `Goldfish`** (`AgentRole`): Long-lived root or child agent vs. restricted read-only delegated child agent that always requires a parent for budget escrow and monotonic read-only capability attenuation.
    *   **`VCM`** (Virtual Context Memory): Three-zone paged prompt history (`PinnedSystem`, `AppendOnlyHistory`, `EphemeralRecall`) stored in `state.db`.
    *   **`HITL approval`** (`require_approval`): Operator sign-off gate stored in `pending_approvals` (`approval_id`, `action_summary`, `args_sha256`, `turn_gen`) required before an agent turn runs a gated capability.
    *   **`TurnGate`**: Bounded concurrency semaphore governing active LLM turns in `aether-kernel`.
    *   **`auth_home`**: Host `0700` directory holding a vendor CLI's login credentials, serialized via `AuthDirLock` and excluded from all agent capabilities via `protected_paths`.
    *   **`allow_unverified_tool_isolation`**: Opt-in flag on CLI profiles (`codex`, `agy`, `custom`) lacking a single hard zero-tool flag; `Goldfish` agents are refused from invoking any profile with this flag set to `true`.
    *   **`format_redacted_summary`**: Strict allowlist formatter in `aetherd/src/daemon/approval.rs` emitting only paths, byte counts, HTTP method + host/path, and secret names (never contents, exec args, HTTP bodies/headers/queries, or secret values).
    *   **`protected_paths` / `guarded_paths`**: Kernel path guards. `protected_paths` denies all agent reads, writes, `SemFsIndex`, and `DaemonBackup` on `state_dir`, `socket_path`, CLI `auth_home`s, and (in v6.0) `env` files. `guarded_paths` (`write_protect`) denies agent writes to directories containing `config.json` or daemon-executed binaries.
    *   **`InstanceLock` (`aetherd.lock`)**: Single-instance `flock(LOCK_EX | LOCK_NB)` file in `state_dir` (and `<socket_path>.lock` if separate) holding the daemon's decimal PID; never unlinked.
    *   **`ProviderRegistry` / `circuit_open` / `last_error_class` / `CliFailureClass`**: Multi-profile inference router tracking per-profile circuit-breaker state (`circuit_open`) and fixed diagnostic CLI failure classes (`last_error_class`, e.g., `quota_limited`, `auth_expired`, `timeout`).
    *   **`cassette`**: Offline record/replay inference provider wrapping `deterministic` or `openai`.
    *   **`dropped_before_seq`**: Field on `SubscribeEvents` responses indicating the oldest events evicted from the 256-slot `KernelEventBus` ring buffer.
    *   **`Omarchy shim`**: Wrapper script installed under `omarchy/agent-accounts/bin/` or invoking `omarchy-agent-account`; skipped during binary discovery in favor of the real canonical vendor binary.
    *   **Deterministic directives (`[[tool:...]]`, `[[sleep_ms:...]]`)**: Prompt directives parsed by `aether-kernel`'s offline `DeterministicProvider` in tests to simulate tool calls and latency.

### v6.0 Core Invariants

1.  **Zero new external Cargo dependencies**: `Cargo.lock` diffs contain only the 5 workspace crate version bumps (`5.0.0 -> 6.0.0`). `crates/aether-cli/Cargo.toml` adds only `"sync"` to its existing `tokio` feature list (already enabled in `Cargo.lock` by `aether-kernel` and `aetherd`).
2.  **Acyclic 5-crate DAG & safety boundaries unchanged**:
    *   `aether-proto` -> *(none)* (`#![forbid(unsafe_code)]`; owns wire DTOs plus pure zero-I/O `FileConfig` schema and strict `env` parser)
    *   `aether-sandbox` -> *(none)* (owns Linux syscalls: `openat2`, `bwrap`, `cli_bwrap`, `seccomp`, `cgroup`, `process`, `daemon_ctl`, `tty`)
    *   `aether-kernel` -> `aether-proto` (`#![forbid(unsafe_code)]`, pure logic, zero I/O)
    *   `aetherd` -> `aether-proto`, `aether-sandbox`, `aether-kernel`
    *   `aether-cli` -> `aether-proto`, `aether-sandbox` (zero `unsafe` blocks; `aetherd` dev-dep only)
3.  **Wire protocol v7 & zero DB migration**:
    *   `PROTOCOL_VERSION = 7` (`is_supported_protocol_version` accepts `1..=7`; `0` and `>= 8` fail with `ErrorCode::UnsupportedProtocolVersion`; responses carry `protocol_version = 7`).
    *   `SyscallRequest::SpawnAgent` gains one backward-compatible `#[serde(default)] pub approval_scopes: Vec<CapabilityScope>` field.
    *   `STATE_SCHEMA_VERSION = 5` and `BACKUP_DB_FILES = ["state.db", "audit.db", "semfs.db"]` are unchanged.
    *   `SyscallRequest` (61), `ResponsePayload` (56), `CapabilityScope` (10), `ErrorCode` (13), `MetricsSnapshot` (46 fields / 50 Prometheus series), and `DoctorReport` (11 JSON fields) counts are unchanged.
4.  **Containment invariants preserved**:
    *   Raw API keys never enter `config.json`, CLI argv, `aetherd`'s `/proc/<pid>/environ`, `KernelEvent`, `audit.db`, logs, or `--json` output.
    *   Active and sibling `0600` `env` files are registered in `aetherd`'s `protected_paths`, denying all agent `FsRead`, `FsWrite`, `SemFsIndex`, and `DaemonBackup` access.
    *   `allow_unverified_tool_isolation` is never silently enabled for `agy` or `custom` and is rejected on `claude` and non-CLI kinds.
    *   `coder` preset enables `require_approval = true` on `FsWrite` and `Exec` atomically via `SpawnAgent.approval_scopes` (opt-out only via explicit `--no-approval`) and limits default `Exec.allowed_bins` to non-interpreter inspection/diff utilities (`--exec-bin` opt-in for interpreters/build tools).
    *   `reviewer` preset spawns a read-only `Goldfish` child and requires `--parent <AGENT>`; root `Goldfish` remains forbidden.
    *   `aetherd` default `config.json` and sibling `env` auto-discovery are suppressed whenever any of 10 overrides (`--config`, `AETHER_CONFIG`, `--no-config`, `--state-dir`, `AETHER_STATE_DIR`, `--socket`, `AETHER_SOCKET`, `--provider`, `AETHER_LLM_BASE_URL`, or offline `--verify-backup`/`--restore-from`) is active.
    *   Auto-discovered `config.json` paths remain write-protected in `guarded_paths`.
    *   `aetherd.lock` (and `<socket_path>.lock`) is never deleted.
5.  **Scrub-before-truncate on all tool & approval summaries**: `ApprovalRequested`, `ToolStarted`, and `ToolCompleted` summaries are scrubbed against all stored secret values via `aether_kernel::secret::scrub_secret_text` BEFORE truncation to `512` bytes. Neither raw tool arguments, file contents, exec arguments, HTTP headers/bodies/queries, secret values, nor raw error messages enter `KernelEvent`.
6.  **Strict `--json` & exit-code compatibility**: Human-mode hints and formatting changes never alter `--json` error objects (`{"code":"...","message":"..."}`) or exit codes (`0` success, `1` runtime/protocol/invalid/rate-limited, `2` usage, `3` security/capability/sandbox denial, `4` socket/connect).

--------------------------------------------------------------------------------

## The Problem

AetherOS v5.0 enforces process, filesystem, and capability containment for AI agents, but operators encounter four practical barriers:

1.  **Manual onboarding and missing daemon lifecycle commands**: Setting up a working configuration requires running `doctor` and `provider discover`, creating `0700` directories, hand-crafting `0600` JSON, setting vendor login environment variables, and manually launching `aetherd --config`. `aether daemon` has `shutdown`, `health`, `metrics`, `backup`, and `verify-backup`, but no `start`, `stop`, `status`, or `restart`, and `aetherd` does not auto-discover default `~/.config/aetheros/config.json`.
2.  **Fragile manual provider edits**: Adding, switching, removing, logging into, or verifying cloud and CLI providers requires editing `config.json` by hand, risking broken `fallback_provider` references, loose file modes (`0644`), overlapping `auth_home` paths, or raw API keys in `config.json`.
3.  **Verbose spawns and UUID-only commands**: Spawning a coding agent requires assembling multiple capability flags and raising `--token-budget` above 4,096 so `claude`'s ~5,000-token system prompt does not preempt turn 1. Every command requires 36-character UUIDs, and there is no single-command overview of daemon health, providers, agents, budgets, and pending approvals.
4.  **Opaque turns and two-terminal HITL approvals**: `aether ask` blocks without progress output until a multi-step turn completes. When a turn hits a `require_approval` capability, the operator must switch to a second terminal to inspect and approve or deny it, and `Ctrl+C` exits the client without cancelling the in-flight daemon turn.

--------------------------------------------------------------------------------

## Goals

*   Extract pure `FileConfig` schema, validation, and strict `KEY=VALUE` `env` parsing into `aether-proto::config` shared by `aetherd` and `aether-cli`.
*   Provide `aether init` (interactive and `--non-interactive`) to probe host sandboxing, discover CLIs, create `0700` dirs and atomic `0600` `config.json` + `env` files, and optionally start `aetherd`.
*   Provide `aether daemon start | stop | status | restart` with safe binary resolution, `0600` log capture, RPC-first shutdown, `pidfd`-verified fallback signaling, and isolated default `config.json` + sibling `env` auto-discovery in `aetherd` (with `env` registered in `protected_paths`).
*   Provide `aether provider add | remove | default | login | test` with atomic `0600` config mutations, referential integrity checks, dedicated `0700` `auth_home` logins guarded by `AuthDirLock`, explicit opt-in for `allow_unverified_tool_isolation`, and quota-free default testing.
*   Provide atomic capability presets (`chat`, `reader`, `coder`, `researcher`, `reviewer` via `SpawnAgent.approval_scopes`), friendly `<AGENT>` / `<APPROVAL>` / `<CHECKPOINT>` resolution, `aether status [--json]`, and actionable human-mode error hints.
*   Provide `aether chat` / `aether shell` with zero-dep ANSI and `--plain` pipe modes, scrub-before-truncate `ToolStarted` / `ToolCompleted` progress events, per-`approval_id` inline HITL approval cards, race-safe `Ctrl+C` turn-only cancellation, and 19 slash commands.
*   Verify all Critical User Journeys (`CUJ 35`..`CUJ 42`) offline under `cargo test --workspace --locked`.

## Non-Goals

*   Adding third-party crates to `Cargo.lock` (no `ratatui`, `crossterm`, `rustyline`, or `reqwest` in `aether-cli`).
*   Changing `STATE_SCHEMA_VERSION` (`5`), `BACKUP_DB_FILES`, `MetricsSnapshot` (50 Prometheus series), `DoctorReport` (11 JSON fields), or adding new `SyscallRequest` / `ResponsePayload` / `CapabilityScope` / `ErrorCode` variants.
*   Token-by-token streaming of model text over UDS.
*   Live hot-reloading of `config.json` inside `aetherd` without restart.
*   Allowing parentless `Goldfish` agents, silent `allow_unverified_tool_isolation`, wildcard `Net` scopes, or default interpreter binaries in `coder`.
*   Building a web dashboard or listening on TCP.

## Open Questions

None. All architectural questions and review findings are resolved in [v6_04_resolution.md](./reviews/v6_04_resolution.md).

--------------------------------------------------------------------------------

## Critical User Journeys (CUJs)

### CUJ 35: Zero-Config Onboarding (`aether init`) & Strict `0600` Config/Env Creation
*   **Given**: Isolated temporary `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`, and `HOME` with no existing `config.json` or `env` file.
*   **When**: An operator runs (a) `aether init --non-interactive --mode offline --no-start`, (b) `printf 'sk-test-secret-value\n' | aether init --non-interactive --mode cloud --vendor openai --api-key-stdin --force --no-start`, (c) `aether init --non-interactive --mode cli --preset agy --binary <mock> --model agy-pro --force --no-start` without `--allow-unverified-tool-isolation`, and (d) the same with `--allow-unverified-tool-isolation`.
*   **Then**: (a) Creates `0700` config dir and `0600` `config.json` with a `deterministic` profile; (b) writes `OPENAI_API_KEY=sk-test-secret-value` only to `0600` `env`, writes `"api_key_env": "OPENAI_API_KEY"` (never the raw key) to `0600` `config.json`, and `--json` output omits the key; (c) fails closed refusing to silently enable unverified tool isolation; (d) succeeds, creates `0700` dedicated `auth_home` ending in `/.gemini` with `0700` parent, and writes valid `FileConfig` JSON accepted by `aetherd::config::load_config_file` and `file_config_to_registry_config`.

### CUJ 36: Managed Daemon Lifecycle (`aether daemon start | status | stop | restart`) & Safe Auto-Discovery
*   **Given**: (1) In `e2e_cli.rs`, the `aether` binary paired with a self-contained mock `aetherd` script (speaking 4-byte length-prefixed JSON `Ping`/`DaemonHealth`/`DaemonShutdown`, holding `flock` on `aetherd.lock`, and setting `comm` to `"aetherd"` via `prctl(PR_SET_NAME)`) plus a `0600` config file and both `0600` and `0644`/symlink `env` files; (2) in `e2e_os.rs`, the real `CARGO_BIN_EXE_aetherd` binary with a host default `$XDG_CONFIG_HOME/aetheros/config.json` + sibling `0600` `env` file.
*   **When**: (a) Operator runs `aether --state-dir <D> daemon start --aetherd-bin <BIN> --config <C> --env-file <BAD_0644>`; (b) runs with `<GOOD_0600>`, then `daemon status [--json]`, `daemon restart`, `daemon stop`, and `daemon stop --force` on a hung daemon holding `aetherd.lock`; (c) real `aetherd` boots with all 10 overrides unset vs. with `--state-dir` / `--no-config` / `--verify-backup` set, and an agent attempts `FsRead` / `FsWrite` / `SemFsIndex` on the `env` file.
*   **Then**: (a) Fails closed on `0644` and symlink `env` files before spawning; (b) starts detached daemon logging to `0600` `<D>/aetherd.log`, waits for `Ping`, `status` exits `0` (`running`), `restart` cycles to a new PID, `stop` uses `DaemonShutdown` and waits for `aetherd.lock` release without deleting `aetherd.lock`, `--force` stops a hung daemon via `pidfd`, and `status` afterwards exits `1` (`stopped`); (c) real `aetherd` auto-loads default `config.json` and sibling `env` into `env_lookup` only when all 10 overrides are unset (never leaking keys into `/proc/<pid>/environ`), skips auto-discovery when any override is set, and rejects all agent `FsRead`/`FsWrite`/`SemFsIndex` attempts targeting the `env` file with `SandboxDenied`.

### CUJ 37: Guided Provider Management (`aether provider add | remove | default | login | test`)
*   **Given**: A `0600` `config.json` and a running `aetherd` loaded with that config.
*   **When**: Operator runs (a) `aether provider add fast --vendor openrouter --api-key-stdin --fallback-provider offline`, (b) `aether provider remove offline` (referenced as fallback), (c) `aether provider default fast`, (d) `aether provider test --json`, and (e) `aether provider login` in non-TTY, with an `auth_home` overlapping `state_dir`, or with an `agy` `auth_home` not ending in `.gemini`.
*   **Then**: (a) Atomically updates `0600` `config.json` and `0600` `env`; (b) refuses removal because `fast` references `offline` as `fallback_provider`; (c) updates `default_provider` to `fast`; (d) validates config, env key presence, binaries, `auth_home`, and live daemon circuit state with zero inference calls (`cli_spawns_total == 0`, `turns_completed == 0`); (e) fails closed on non-TTY, overlapping/symlinked `auth_home`, and non-`.gemini` `agy` paths.

### CUJ 38: Capability Presets (`chat`, `reader`, `coder`, `researcher`, `reviewer`) & Containment Guarantees
*   **Given**: A running deterministic `aetherd`, a workspace `<WS>`, a directory `<CFG_DIR>` containing `aetherd`'s write-protected `config.json` (readable, not writable), and `<STATE_DIR>`.
*   **When**: Operator spawns agents with (a) `--preset chat`, (b) `--preset reader --workspace <WS>`, (c) `--preset coder --workspace <WS>`, (d) `--preset coder --workspace <WS> --no-approval`, (e) `--preset coder --workspace <CFG_DIR>` and `--preset coder --workspace <STATE_DIR>`, (f) `--preset researcher` (missing `--net-host`) vs `--preset researcher --net-host api.example.com`, (g) `--preset reviewer --workspace <WS>` without `--parent`, and (h) `--preset reviewer --parent <READER> --workspace <WS>`.
*   **Then**: (a)–(c) expand deterministically with budgets `100_000` / `200_000`; (c) atomically grants `Infer`/`FsRead`/`SemFsQuery` (`require_approval = false`) and `FsWrite`/`Exec` (`require_approval = true`, `Exec.allowed_bins` limited to non-interpreter utilities without `/usr/bin/sh` or `/usr/bin/python3`) via `SpawnAgent.approval_scopes`; (d) sets `require_approval = false` on `FsWrite`/`Exec`; (e) both fail closed inside `SpawnAgent` leaving **zero** rows (not even `Terminated`) in `ListAgents`; (f) missing `--net-host` fails with usage hint, valid call grants `Net(GET/HEAD, 443)` with `max_calls_per_minute = 30`; (g) fails locally requiring `--parent`; (h) spawns a strictly read-only `Goldfish` child bounded to `<WS>`.

### CUJ 39: Client-Side Friendly Target Resolution & `aether status [--json]`
*   **Given**: A running `aetherd` with two Elephants (`alpha` and `beta`), two active agents named `dup`, one killed (`Terminated`) agent named `reused` plus one active agent named `reused`, a checkpoint labeled `before-edit` on `alpha`, and a pending approval on `alpha`.
*   **When**: Operator runs (a) `aether agent inspect alpha`, (b) `aether agent inspect <4-char-hex-prefix>`, (c) `aether agent inspect dup`, (d) `aether ask reused hi` vs `aether agent inspect reused`, (e) `aether agent rewind alpha before-edit`, (f) `aether approval approve <4-char-approval-prefix>`, and (g) `aether status` and `aether status --json` (online and when daemon is stopped).
*   **Then**: (a), (b), (e), (f) resolve to the exact UUID and succeed; (c) fails closed (exit `1`) listing both active `dup` candidates; (d) `ask reused` resolves to the sole active `reused`, while read-only `agent inspect reused` fails closed listing both active and `Terminated` records with an `agent prune` hint; (g) prints daemon health, provider circuits, agent token-budget bars, pending approvals, swarms, and triggers (valid JSON in `--json` mode; exit `4` with start hint when daemon is stopped).

### CUJ 40: Actionable Human-Mode Error Hints & Strict `--json` / Exit-Code Preservation
*   **Given**: A running `aetherd` and a stopped socket path.
*   **When**: Operator triggers `CliError::Connect` (stopped socket), `NotFound`, `CapabilityDenied`, `CapabilityRevoked`, `SandboxDenied`, `BudgetPreempted`, and `RateLimited` both with and without `--json`.
*   **Then**: Human mode prints the error plus a single `Hint:` remediation line; `--json` mode outputs the exact legacy `{"code":"...","message":"..."}` object with no extra keys, and exit codes remain exact (`4`, `1`, `3`, `3`, `3`, `1`, `1`).

### CUJ 41: Interactive Chat Shell (`aether chat --plain`) with Redacted Tool Progress & Inline HITL Approval
*   **Given**: A running deterministic `aetherd` with a registered secret `tok_secret_value_12345678`, a workspace `<WS>`, and `aether chat --plain --preset coder --workspace <WS>` receiving scripted stdin over a pipe.
*   **When**: The user sends (a) a prompt triggering `[[tool:fs_write:{"rel_path":"tok_secret_value_12345678.txt","content_utf8":"body tok_secret_value_12345678"}]]`, responds `i` (inspect) then `a` (approve); (b) a second `fs_write` prompt and responds `d` (deny); (c) slash commands `/status`, `/caps`, `/checkpoint snap1`, `/checkpoints`, `/rewind snap1`, `/topup 5000`, `/history`, `/audit 5`, `/approvals`, `/providers`, `/quit`.
*   **Then**: (a) Real-time `ToolStarted`, `ApprovalRequested`, and enriched `ToolCompleted` events scrub `tok_secret_value_12345678` to `[REDACTED_SECRET]` BEFORE truncation (zero occurrences of the raw secret in any `KernelEvent` or chat output), `i` prints full `PendingApprovalRecord` metadata, `a` approves and writes the file; (b) `d` denies the second write without touching `<WS>`; (c) every slash command succeeds and `/quit` exits `0`.

### CUJ 42: `Ctrl+C` In-Flight Turn Cancellation in `aether chat` & Protocol v7 Compatibility
*   **Given**: A running deterministic `aetherd` and an `aether chat --plain` session attached to an Elephant.
*   **When**: (a) The user submits `slow [[sleep_ms:5000]]`, `SIGINT` is sent to `aether` mid-turn, and the user then submits `second prompt` followed by `/quit`; (b) raw framed requests with `protocol_version` `0`, `1..=7`, and `8` (plus a legacy v6 `SpawnAgent` JSON omitting `approval_scopes`) are sent to `aetherd`.
*   **Then**: (a) `SIGINT` cancels only the in-flight turn (`PauseAgent` -> await cancelled turn -> `ResumeAgent` back to `Ready`), `aether chat` stays alive, answers `second prompt`, and exits `0` on `/quit`; (b) `1..=7` succeed with `protocol_version = 7` responses, legacy v6 `SpawnAgent` defaults `approval_scopes` to empty, `0` and `8` fail with `ErrorCode::UnsupportedProtocolVersion`, `STATE_SCHEMA_VERSION == 5`, Prometheus emits 50 series, and `doctor --json` keeps 11 keys.

--------------------------------------------------------------------------------

## Technical Plan (Architecture)

```text
+-----------------------------------------------------------------------------+
| aether-cli (zero `unsafe`, zero new external deps; adds tokio/sync only)    |
|  init.rs        (interactive + --non-interactive onboarding wizard)         |
|  daemon_ctl.rs  (daemon start | stop | status | restart)                    |
|  config_edit.rs (atomic 0600 config.json & env file I/O using proto schema) |
|  provider_ctl.rs(provider add | remove | default | login | test)            |
|  presets.rs     (chat | reader | coder | researcher | reviewer expansion)   |
|  resolve.rs     (client-side UUID / union exact+prefix target resolver)     |
|  status.rs      (single-glance dashboard over read-only RPCs)               |
|  chat.rs + tui.rs (concurrent Ask + SubscribeEvents + inline HITL + 19 /cmd)|
|  format.rs      (human hints + format_connect_error; --json unchanged)      |
+--------+-----------------------------+---------------------------+----------+
         | Safe OS/TTY helpers         | Shared schema & parser    | UDS 0600
         v                             v                           | proto v7
+----------------------------+  +------------------------------+   | (1..=7)
| aether-sandbox             |  | aether-proto (#![forbid(     |   v
|  tty.rs: is_tty_*,         |  |   unsafe_code)])             |  +-----------+
|    terminal_size,          |  |  config.rs: FileConfig,      |  | aetherd   |
|    read_secret_line_tty,   |  |    ProviderProfileConfig,    |  |  main.rs: |
|    read_single_key_tty     |  |    CliProfileConfig,         |  |  --no-cfg |
|  openat2.rs:               |  |    CliPreset,                |  |  --env-fl |
|    ensure_private_dir_0700,|  |    validate_file_config_*,   |  |  auto-dsc |
|    read_owned_private_file,|  |    parse_env_file (denylist) |  |  prot env |
|    write_private_file_0600 |  |  syscall.rs: SpawnAgent      |  |  tools.rs:|
|      _atomic,              |  |    + approval_scopes         |  |  scrubbed |
|    open_log_file_0600_appd |  |  types.rs: PROTOCOL_VER = 7  |  |  Tool*    |
|  daemon_ctl.rs:            |  +------------------------------+  |  events   |
|    spawn_detached_daemon,  |                                    +-----------+
|    probe_lock_file,        |
|    signal_verified_daemon  |
+----------------------------+
```

### 1. Versioning, Shared Config Schema, & Atomic `SpawnAgent.approval_scopes` (`aether-proto`, `aether-kernel`)

*   **Workspace & protocol versions**:
    *   `Cargo.toml`: bump `[workspace.package] version = "6.0.0"`. `Cargo.lock` changes only the 5 workspace package versions (`5.0.0 -> 6.0.0`).
    *   `crates/aether-cli/Cargo.toml`: add `"sync"` to `tokio` features (already resolved in `Cargo.lock` by `aether-kernel` and `aetherd`).
    *   `crates/aether-proto/src/types.rs`: raise `PROTOCOL_VERSION` from `6` to `7` (`1..=7` accepted; `0` and `>= 8` rejected with `UnsupportedProtocolVersion`; responses carry `protocol_version = 7`).
*   **Atomic `approval_scopes` on `SyscallRequest::SpawnAgent`**:
    *   Add `#[serde(default)] pub approval_scopes: Vec<CapabilityScope>` to `SyscallRequest::SpawnAgent` (and `SpawnAgentParams` in `aether-kernel/src/lib.rs`).
    *   In `Kernel::prepare_spawn_agent`: validate every scope in both `initial_scopes` and `approval_scopes` before mutating state; assign `require_approval = params.require_approval` to `initial_scopes` and `require_approval = true` to `approval_scopes` (enforcing Goldfish read-only and parent-attenuation checks identically on both lists). Existing v1–v6 callers omitting `approval_scopes` deserialize it as `Vec::new()`.
    *   `SyscallRequest` (61), `ResponsePayload` (56), `CapabilityScope` (10), `ErrorCode` (13), `MetricsSnapshot` (46 fields / 50 series), `DoctorReport` (11 fields), and `STATE_SCHEMA_VERSION` (`5`) remain unchanged.
*   **Shared `crates/aether-proto/src/config.rs`** (`#![forbid(unsafe_code)]`, zero I/O):
    *   Holds `LogFormat`, `ResourceLimitsFile`, `CliPreset` (`Claude`, `Codex`, `Agy`, `Custom` with `parse`, `as_str`, `efforts`), `CliProfileConfig` (manual redacted `Debug` printing `"[REDACTED]"` for `auth_home`/`args`), `ProviderProfileConfig`, and `FileConfig` — all deriving `Serialize, Deserialize` with `#[serde(deny_unknown_fields)]` (omitting `llm_api_key` and `allow_loopback_net_for_tests`).
    *   Holds pure constants and validators shared by `aetherd` and `aether-cli`:
        *   `MAX_CONFIG_FILE_BYTES = 256 * 1024`, `MAX_ENV_FILE_BYTES = 64 * 1024`, `MAX_PROVIDERS = 16`, `MAX_PROVIDER_NAME_LEN = 64`.
        *   `validate_api_key_env_name` (`[A-Z_][A-Z0-9_]{0,63}`), `validate_provider_name` (`[A-Za-z0-9._-]{1,64}`), `validate_model_name` (non-empty, `<= 128` ASCII `[A-Za-z0-9._:/-]`, no leading `-`).
        *   `validate_auth_home_paths(auth_home, state_dir, config_dir, env_path, real_home, other_auth_homes)`: enforces **exact-path bans** (`path == "/"` or `path == real_home` or `path == "/tmp"`) separately from **prefix-overlap bans** (`a.starts_with(b) || b.starts_with(a)` against `state_dir`, `config_dir`, `env_path`, `/etc`, `/var`, `/usr`, `/bin`, `/lib`, `/lib64`, `/proc`, `/sys`, `/dev`, and every other profile's `auth_home`).
        *   `validate_file_config_structure(cfg: &FileConfig)`: enforces all structural rules identically across CLI and daemon — `providers.len() <= 16`, `default_provider` required when `>= 2` profiles exist (defaults to sole key when `1`), per-kind field exclusivity (`deterministic`, `openai`, `cassette` forbidding `cli`, `cli`), `model_aliases` and `models` uniqueness across profiles, `fallback_provider` existence (no self-fallback), `fallback_model` requiring `fallback_provider` and owned by it if claimed, `CliProfileConfig` numeric bounds (`timeout_ms`/`lock_timeout_ms` `1..=600_000`, `max_output_bytes` `1..=16_777_216`, `memory_max_bytes` `256 MiB..=16 GiB`, `tasks_max` `16..=2048`), `custom` `args` rules (only standalone `{model}` and `{effort}`, no NUL bytes), `codex` `allow_unverified_tool_isolation` default `true` and reject `false`, `agy`/`custom` requiring explicit `true`, and per-preset valid `Effort` sets (`claude`: `low..=max`; `codex`: all; `agy`: all except `minimal`; `custom`: all iff `"{effort}"` in `args` else none; non-CLI: all).
        *   `parse_env_file(contents: &str) -> Result<BTreeMap<String, String>, String>`: strict line parser ignoring blank lines and `#` comments, splitting on first `=`, validating key against `validate_api_key_env_name`, stripping matching outer `'...'` or `"..."` without `$` expansion or command substitution, rejecting `\0`/`\r`/`\n` in values, and rejecting dangerous loader/shell/daemon-control keys: any key starting with `LD_` or `XDG_`, plus `PATH`, `IFS`, `ENV`, `BASH_ENV`, `SHELL`, `HOME`, `USER`, `AETHER_CONFIG`, `AETHER_STATE_DIR`, `AETHER_SOCKET`, `AETHER_AUDIT_HMAC_KEY`, `AETHER_ENV_FILE`.
    *   `aetherd/src/config.rs` re-exports these types so existing daemon callers and tests keep working without duplication.

### 2. Pillar 1 — Zero-Config Onboarding & Daemon Lifecycle

#### 2A. Hardened OS, File, Daemon-Control, & TTY Helpers (`crates/aether-sandbox/`)

All Linux syscall wrappers live in `aether-sandbox` (keeping `aether-cli` zero-`unsafe` and eliminating duplicate file/dir checks in `aetherd`):

1.  **`crates/aether-sandbox/src/openat2.rs`** (re-exported at `aether_sandbox::*`; also reused by `aetherd/src/daemon/mod.rs` and `aetherd/src/config.rs`):
    *   `ensure_private_dir_0700(path: &Path) -> Result<(), SandboxError>`: validates `path` is absolute with no `..`; walks missing trailing components creating each new directory with `DirBuilderExt::mode(0o700)` (never `0o755` under default CLI umask) without traversing symlinks on created components; verifies target with `validate_dir_0700_owned(path, geteuid())` (`open_confined_dir`, `S_ISDIR`, `uid == euid`, `mode & 0o077 == 0`).
    *   `read_owned_private_file(path: &Path, max_bytes: usize, require_exact_0600: bool) -> Result<Vec<u8>, SandboxError>`: opens parent via `open_confined_dir(parent)` (`RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`), opens leaf via `openat2(parent_fd, file_name, O_RDONLY | O_CLOEXEC | O_NONBLOCK, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`, verifies `fstat` is `S_ISREG` and `uid == geteuid()`, checks mode (`mode == 0o600` if `require_exact_0600`, else `(mode & 0o177) == 0` permitting `0o600`/`0o400`), and reads up to `max_bytes + 1` bytes (`SizeLimitExceeded` if larger).
    *   `write_private_file_0600_atomic(path: &Path, bytes: &[u8], max_bytes: usize) -> Result<(), SandboxError>`: requires an existing symlink-free parent directory (callers call `ensure_private_dir_0700(parent)` first; returns `NotFound` if parent missing) and UTF-8 `file_name` (`PathEscape` otherwise), then delegates directly to `write_confined_file(parent, file_name, bytes, max_bytes)` (single `open_confined_dir`, atomic `.aether-tmp-<uuid>`, `O_CREAT | O_EXCL | O_CLOEXEC | O_NONBLOCK`, `0o600`, `sync_data`, `renameat`, parent `fsync`).
    *   `open_log_file_0600_append(path: &Path) -> Result<std::fs::File, SandboxError>`: opens parent via `open_confined_dir(parent)`, opens leaf via `openat2(parent_fd, file_name, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NONBLOCK, mode 0o600, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` (mapping `ENXIO` on a readerless FIFO to `NonRegularFile` without blocking), verifies `fstat` is `S_ISREG` and `uid == geteuid()` BEFORE calling `fchmod(fd, 0o600)`, clears `O_NONBLOCK` via `fcntl(F_SETFL)`, and returns `File`.

2.  **`crates/aether-sandbox/src/daemon_ctl.rs`** (new module, keeping `process.rs` purely for `SandboxProcess`; re-exported at `aether_sandbox::*`):
    *   `spawn_detached_daemon(bin: &Path, args: &[OsString], log_file: std::fs::File) -> Result<std::process::Child, SandboxError>`: uses `std::process::Command` (not `tokio::process::Command`), sets `stdin(Stdio::null())`, `stdout(log_file)`, `stderr(log_file.try_clone()?)`, and calls `libc::setsid()` in `CommandExt::pre_exec`.
    *   `LockProbeStatus` (`Free | Held { pid: Option<u32>, verified_aetherd: bool }`) and `probe_lock_file(lock_path: &Path) -> Result<LockProbeStatus, SandboxError>`: opens parent via `open_confined_dir` and leaf via `openat2(..., O_RDONLY | O_CLOEXEC | O_NONBLOCK, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)` (`ENOENT` -> `Free`). Calls `flock(fd, LOCK_EX | LOCK_NB)`: if acquired, immediately `flock(fd, LOCK_UN)` and returns `Free` (never unlinks `lock_path`); if `EWOULDBLOCK`, reads decimal PID and checks `/proc/<pid>/comm == "aetherd"` and `/proc/<pid>/status` effective UID == `geteuid()`.
    *   `signal_verified_daemon(pid: u32, force_kill: bool) -> Result<bool, SandboxError>`: opens a process descriptor via `SYS_pidfd_open(pid, 0)`, verifies `/proc/<pid>/comm == "aetherd"` and matching effective UID while holding the pidfd, and delivers `SIGTERM` (or `SIGKILL` if `force_kill`) via `SYS_pidfd_send_signal(pidfd, sig, null, 0)`. Eliminates PID-reuse TOCTOU races; returns `Ok(false)` on `ESRCH` or identity mismatch.

3.  **`crates/aether-sandbox/src/tty.rs`** (new module, re-exported at `aether_sandbox::*`):
    *   `is_tty_stdin() -> bool`, `is_tty_stdout() -> bool`, `terminal_size() -> Option<(u16, u16)>` (`TIOCGWINSZ`, returning `None` if non-TTY or zero dimension).
    *   `TermiosGuard`: RAII struct saving `libc::termios` via `tcgetattr` and restoring via `tcsetattr(..., TCSANOW, &orig)` unconditionally in `Drop`.
    *   `read_secret_line_tty(prompt: &str) -> Result<String, SandboxError>`: verifies `is_tty_stdin()` (else `SandboxError::Unavailable`), writes `prompt` to stderr and flushes, installs `TermiosGuard` clearing `ECHO` AND installs an async-signal-safe `SIGINT` handler (via `sigaction` without `SA_RESTART`, restored by an RAII `SigIntGuard` on drop) setting an `AtomicBool`. Reads bytes from `STDIN_FILENO` until `\n` or EOF; if `EINTR` with `SIGINT` flag set, writes `\n` to stderr, drops `TermiosGuard` (restoring `ECHO`) and `SigIntGuard`, and returns `Err(SandboxError::Cancelled)`. Strips a single trailing `\r\n` or `\n`.
    *   `read_single_key_tty(allowed: &[char], cancel: &AtomicBool) -> Result<Option<char>, SandboxError>`: installs `TermiosGuard` clearing `ICANON | ECHO` while preserving `ISIG` so `Ctrl+C` delivers `SIGINT`. Polls `STDIN_FILENO` with `100 ms` timeout checking `cancel`; returns `Ok(None)` immediately on cancel or EOF, or `Ok(Some(ch))` on matching ASCII-lowercased key.

#### 2B. Isolated Default Config & Protected `env` File Auto-Discovery in `aetherd` (`crates/aetherd/src/main.rs`, `daemon/mod.rs`)

Add two flags to `aetherd`'s `Cli` struct:
*   `--no-config` (bool, `conflicts_with = "config"`)
*   `--env-file <PATH>` (`Option<PathBuf>`, `conflicts_with = "no_config"`)
Update clap `about` to `"AetherOS v6.0 kernel daemon"`.

Pure helper `resolve_config_and_env_paths_with`:

```text
Inputs:
  cli_config, env_config (AETHER_CONFIG),
  cli_env_file, env_env_file (AETHER_ENV_FILE),
  no_config,
  has_state_dir_override (cli.state_dir || AETHER_STATE_DIR),
  has_socket_override    (cli.socket    || AETHER_SOCKET),
  has_provider_override  (cli.provider.is_some()),
  has_llm_url_override   (AETHER_LLM_BASE_URL non-empty),
  is_offline_backup_mode (cli.verify_backup.is_some() || cli.restore_from.is_some()),
  xdg_config_home, home, path_exists(p)

Rules for config_path:
  1. If cli_config is Some(p) -> Some(p)
  2. Else if env_config is Some(p) -> Some(p)
  3. Else if no_config OR has_state_dir_override OR has_socket_override
     OR has_provider_override OR has_llm_url_override OR is_offline_backup_mode -> None
  4. Else candidate = default_config_path(xdg_config_home, home);
     if candidate exists (symlink_metadata ok) -> Some(candidate) else None

Rules for env_file_path:
  1. If cli_env_file is Some(p) -> Some((p, explicit = true))
  2. Else if env_env_file is Some(p) -> Some((p, explicit = true))
  3. Else if config_path is Some(cfg_p):
       sibling = cfg_p.parent() + "/env";
       if sibling exists (symlink_metadata ok) -> Some((sibling, explicit = false)) else None
  4. Else -> None
```

Behavioral guarantees:
*   **Fail-closed loading**: If `config_path` is `Some(p)`, `load_config_file(p)` (backed by `aether_sandbox::read_owned_private_file(p, MAX_CONFIG_FILE_BYTES, true)`) must succeed or `aetherd` exits `1` with remediation (`chmod 600 <path>` or `--no-config`). If `env_file_path` is `Some((p, _))`, `read_owned_private_file(p, MAX_ENV_FILE_BYTES, false)` + `aether_proto::config::parse_env_file` must succeed or `aetherd` exits `1`.
*   **No `/proc/<pid>/environ` exposure**: Parsed `env` file entries are NOT exported into `aetherd`'s OS process environment. They are passed into `file_config_to_registry_config`'s `env_lookup` closure (`std::env::var(k).ok().or_else(|| env_map.get(k).cloned())`), giving strict `process env > env file` precedence.
*   **`protected_paths` & `guarded_paths`**: `DaemonConfig` adds `pub protected_env_paths: Vec<PathBuf>`. Whenever `config_path` is `Some(p)`, `aetherd` registers `p` in `guarded_paths` (write-protected) AND registers both `env_file_path` (if `Some`) and `p.parent().join("env")` in `protected_paths` (via `Kernel::protect_login_dirs` / `ProtectedPaths`, denying all agent `FsRead`, `FsWrite`, `SemFsIndex`, and `DaemonBackup` access). Even if the sibling `env` file is created later while `aetherd` runs, it is already protected.

#### 2C. `aether init` (`crates/aether-cli/src/init.rs`)

`FileConfig` JSON schema written by `init` and `provider` commands (validated by `aether_proto::config::validate_file_config_structure`):

```json
{
  "default_provider": "<profile_name>",
  "providers": {
    "<profile_name>": {
      "kind": "deterministic | openai | cassette | cli",
      "base_url": "https://... (openai/cassette only)",
      "api_key_env": "OPENAI_API_KEY (env var name only, never raw key)",
      "default_model": "<model>",
      "default_effort": "low | medium | high | ... (optional)",
      "models": ["<extra_model>"],
      "model_aliases": { "<local_alias>": "<upstream_model>" },
      "fallback_provider": "<other_profile> (optional)",
      "fallback_model": "<model> (optional)",
      "cli": {
        "preset": "claude | codex | agy | custom",
        "binary": "/abs/path/to/binary",
        "auth_home": "/abs/0700/path",
        "args": ["... (custom only)"],
        "allow_unverified_tool_isolation": false
      }
    }
  }
}
```

CLI surface (sharing a flattened `ProviderProfileArgs` struct with `aether provider add` to avoid duplicated clap parsing):

| Flag | Purpose |
| :--- | :--- |
| `--non-interactive` | Skip prompts; require `--mode` and validate all inputs up front |
| `--mode <cli\|cloud\|offline>` | Onboarding track (prompted interactively when omitted) |
| `--provider-name <NAME>` | Profile key (defaults: `<preset>-sub`, `<vendor>`, or `offline`) |
| `--preset <claude\|codex\|agy\|custom>` | CLI preset when `--mode cli` (`claude` defaults `--model` to `"sonnet"`) |
| `--binary <PATH>` | Override discovered CLI binary path |
| `--auth-home <PATH>` | Override dedicated `0700` `auth_home` path |
| `--args <ARG>` | Repeatable static argv entries (valid only with `--preset custom`) |
| `--allow-unverified-tool-isolation` | Explicit opt-in required for `agy`/`custom`; rejected on `claude`/non-CLI |
| `--vendor <openai\|openrouter\|gemini\|groq\|together\|custom>` | Cloud API catalog entry when `--mode cloud` |
| `--base-url <URL>` | Override vendor `base_url` (required for `--vendor custom`) |
| `--model <MODEL>` | Override default model (required for `--vendor custom` and `codex`/`agy`/`custom` CLI) |
| `--models <CSV>` | Optional comma-separated extra model names |
| `--effort <EFFORT>` | Optional `default_effort` validated against provider/preset supported levels |
| `--api-key-env <VAR>` | Env var name (`[A-Z_][A-Z0-9_]{0,63}`; defaults per vendor) |
| `--api-key-stdin` / `--api-key-from-env` | Mutually exclusive non-interactive key capture into `0600` `env` file |
| `--config <PATH>` / `--env-file <PATH>` | Target config and env paths (default `$XDG_CONFIG_HOME/aetheros/{config.json,env}`) |
| `--force` | Allow overwriting an existing `config.json` |
| `--start` / `--no-start` | Start `aetherd` after writing / skip daemon start prompt (mutually exclusive) |

Built-in Cloud Vendor Catalog (`crates/aether-cli/src/config_edit.rs`, single overridable default model per vendor; `models: []` unless `--models` passed):

| Vendor | Default `base_url` | Default `api_key_env` | Default `default_model` |
| :--- | :--- | :--- | :--- |
| `openai` | `https://api.openai.com/v1` | `OPENAI_API_KEY` | `gpt-4o-mini` |
| `openrouter` | `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` | `anthropic/claude-sonnet-4` |
| `gemini` | `https://generativelanguage.googleapis.com/v1beta/openai` | `GEMINI_API_KEY` | `gemini-2.5-flash` |
| `groq` | `https://api.groq.com/openai/v1` | `GROQ_API_KEY` | `llama-3.3-70b-versatile` |
| `together` | `https://api.together.xyz/v1` | `TOGETHER_API_KEY` | `meta-llama/Llama-3.3-70B-Instruct-Turbo` |
| `custom` | *(required `--base-url`)* | `AETHER_CUSTOM_API_KEY` | *(required `--model`)* |

Execution flow:
1.  **Host probe**: Runs `probe_sandbox_capabilities`. Fails with remediation if `openat2`, `bwrap`, or `seccomp` is unavailable; warns if `cgroup_v2` is unavailable.
2.  **CLI discovery**: Runs `discover::discover_from_env()` (skipping Omarchy shims).
3.  **Input capture**: Interactive mode prompts step-by-step; cloud keys use `tty::read_secret_line_tty` (no echo, `SIGINT`-safe). Non-TTY without `--non-interactive` exits `1`.
4.  **Policy & schema validation**:
    *   `codex` writes `allow_unverified_tool_isolation: true` and prints a Goldfish-ineligibility notice.
    *   `agy` and `custom` require explicit interactive confirmation or `--allow-unverified-tool-isolation` (printing Goldfish-ineligibility and unverified-tool warning).
    *   `agy` requires `auth_home` ending in `/.gemini` (default `${XDG_DATA_HOME:-$HOME/.local/share}/aetheros/logins/<name>/.gemini`, creating both `<parent>` and `.gemini` as `0700`).
    *   Validates assembled `FileConfig` via `aether_proto::config::validate_file_config_structure` and `validate_auth_home_paths`, and validates `env` entries via `parse_env_file` before writing.
5.  **Atomic writes**: Refuses overwrite of existing `config.json` without `--force`. Creates `0700` dirs via `ensure_private_dir_0700` and writes `0600` `config.json` and `env` via `write_private_file_0600_atomic`.
6.  **Optional login & start**: Interactive CLI mode offers to invoke `provider_ctl::run_provider_login`; `--start` (or interactive confirmation) runs `daemon_ctl::run_daemon_start`.
7.  **`init --json` schema**: `{ "config_path": "<path>", "env_path": "<path>" | null, "provider": "<name>", "mode": "cli"|"cloud"|"offline", "started": bool, "doctor_ok": bool }` (zero secret values).

#### 2D. `aether daemon start | stop | status | restart` (`crates/aether-cli/src/daemon_ctl.rs`)

New subcommands under `DaemonCommand` (preserving `health`, `metrics`, `backup`, `verify-backup`, `shutdown`):

*   `aether daemon start [--config <PATH>] [--env-file <PATH>] [--no-config] [--foreground] [--log-file <PATH>] [--timeout-ms <MS>] [--aetherd-bin <PATH>]`
*   `aether daemon stop [--timeout-ms <MS>] [--force]`
*   `aether daemon status`
*   `aether daemon restart [--config <PATH>] [--env-file <PATH>] [--no-config] [--timeout-ms <MS>] [--force] [--aetherd-bin <PATH>]`

Mechanics:
1.  **Path & config precedence**: Mirrors `aetherd/src/main.rs` (`CLI > env > active FileConfig > default`) when determining effective `state_dir`, `socket_path`, and lock paths (`<state_dir>/aetherd.lock`, plus `<socket_path>.lock` if `socket_path.parent() != state_dir`). If `--socket` is given without `--state-dir`, `stop`/`status` probe `<socket_path>.lock` only (never probing the default host `state_dir/aetherd.lock`). When `resolve_state_dir_with` returns `None`, falls back to `socket_path.parent()` or `/tmp/aetheros`.
2.  **Binary resolution (`resolve_aetherd_binary`)**: `--aetherd-bin` -> sibling `aetherd` next to canonical `std::env::current_exe()` -> `aetherd` on `PATH`. Validates regular executable file; exits `1` if missing.
3.  **Fail-closed `env` pre-check**: When `--env-file <PATH>` is passed explicitly (or when default auto-discovery applies — all 8 runtime overrides `--config`, `AETHER_CONFIG`, `--no-config`, `--state-dir`, `AETHER_STATE_DIR`, `--socket`, `AETHER_SOCKET`, `--env-file` unset and default `env` exists), `daemon start` pre-validates it via `read_owned_private_file(..., false)` + `parse_env_file` before spawning, then passes `--env-file <PATH>` (when explicit) to `aetherd` rather than injecting keys into `aetherd`'s OS environment.
4.  **Detached launch & readiness**:
    *   Pre-checks `Ping`: if already running, prints status and returns exit `0`; if `--config`, `--env-file`, or `--no-config` was passed, prints a notice that the running daemon was unchanged and suggests `aether daemon restart`.
    *   Creates `state_dir` (`0700`) via `ensure_private_dir_0700`. Forwards global `--state-dir`/`--socket` and explicit `--config`/`--env-file`/`--no-config` to `aetherd`.
    *   `--foreground`: spawns `aetherd` inheriting stdio and propagates its exit code.
    *   Detached: opens `<state_dir>/aetherd.log` (or `--log-file`) via `open_log_file_0600_append`, records its current byte offset `start_offset = file.metadata()?.len()`, launches via `spawn_detached_daemon`, and polls every `50 ms` up to `timeout_ms` (default `10_000 ms`): on `child.try_wait()` early exit, reads bytes written after `start_offset` (capped at `<= 4 KiB`), prints them, and exits `1`; on `Ping` `Pong`, prints status and exits `0`.
5.  **Safe stop**:
    *   Tries `Ping`; if reachable, sends `DaemonShutdown` and polls `probe_lock_file` on the target lock(s) every `50 ms` up to `timeout_ms` (default `10_000 ms`) until `LockProbeStatus::Free`.
    *   If unreachable (or `DaemonShutdown` timed out), probes the target lock(s): `Free` -> prints `"aetherd is not running"` and exits `0`; `Held { pid: Some(p), verified_aetherd: true }` -> if `--force` (or after `DaemonShutdown` timeout), calls `signal_verified_daemon(p, false)` (`SIGTERM` via `pidfd`) and waits up to `5 s` for lock release (if still held and `--force`, sends `SIGKILL` via `pidfd` with WAL-recovery warning); without `--force` on an unreachable socket, reports stuck PID and suggests `aether daemon stop --force` (exit `1`). Never deletes lock files.
6.  **`daemon status` & `restart`**:
    *   `daemon status` is a local service-lifecycle probe: exits `0` when `running` and healthy, `1` when `stopped`, `unhealthy`, or `stuck` (contrasted with `aether status`, which is a UDS RPC command exiting `4` on connect failure).
    *   `daemon status --json` schema: `{ "state": "running"|"stopped"|"stuck", "socket_path": "<path>", "state_dir": "<path>", "pid": u32 | null, "healthy": bool | null, "version": String | null, "uptime_ms": u64 | null, "provider": String | null }`.
    *   `daemon restart`: runs `stop` (tolerating already-stopped) followed by `start`.

### 3. Pillar 2 — Guided Cloud & CLI Provider Setup (`aether provider ...`)

Preserves existing `aether provider list` (daemon RPC) and `aether provider discover` (local read-only). Adds five subcommands in `crates/aether-cli/src/provider_ctl.rs` backed by `crates/aether-cli/src/config_edit.rs` and `aether-proto::config`:

| Subcommand | Flags & Behavior |
| :--- | :--- |
| `provider add <NAME>` | Shares `ProviderProfileArgs` with `init`, plus `--kind <cli\|openai\|deterministic\|cassette>`, `--api-key-prompt` (`conflicts_with_all = ["api_key_stdin", "api_key_from_env"]`, uses `read_secret_line_tty`), `--fallback-provider`, `--fallback-model`, `--set-default`. Validates full `FileConfig` via `aether_proto::config::validate_file_config_structure` and `validate_auth_home_paths` (and `validate_cli_executable` + shim check for CLI binaries). Rejects `--allow-unverified-tool-isolation` on `claude`/non-CLI; requires explicit opt-in on `agy`/`custom`; defaults `true` on `codex` with Goldfish-exclusion warning. Writes `0600` `config.json` (and `0600` `env` if key captured) atomically. |
| `provider remove <NAME>` | `--config`, `--new-default <OTHER>`. Refuses removal if any other profile sets `fallback_provider == <NAME>`. If `<NAME>` is `default_provider`: applies `--new-default`, auto-promotes when 1 profile remains, clears `default_provider` and `providers` (writing `{}` for single-provider `Auto` mode) when 0 remain, or fails closed listing remaining profiles when `>= 2` remain without `--new-default`. Writes `0600` `config.json` atomically. |
| `provider default <NAME>` | `--config`. Verifies `<NAME>` exists in `providers`, sets `default_provider`, validates via `validate_file_config_structure`, and writes `0600` `config.json` atomically. |
| `provider login <NAME>` | `--config`, `--no-browser`. Looks up `kind: "cli"` profile (`claude`, `codex`, `agy`). Requires foreground TTY (`is_tty_stdin()`). Validates `binary` via `aether_sandbox::validate_cli_executable(bin, &[auth_home, state_dir])` + `discover` shim check. Validates `auth_home` via `validate_auth_home_paths`; for `agy`, fails closed unless `auth_home.file_name() == Some(".gemini")` and ensures `<parent>` is also `0700` and disjoint from `$HOME` and other `auth_home`s. Creates `0700` `auth_home` via `ensure_private_dir_0700`, acquires `AuthDirLock::try_lock_path_0700` (failing closed if contended by an active `aetherd` turn), and runs foreground TTY command: `CLAUDE_CONFIG_DIR=<auth_home> <bin> auth login` (`claude`), `CODEX_HOME=<auth_home> <bin> login` (`codex`), or `DBUS_SESSION_BUS_ADDRESS=disabled: HOME=<parent> <bin> login [--no-browser]` (`agy` — `DBUS_SESSION_BUS_ADDRESS=disabled:` forces file-backed token storage instead of desktop keyring, which the sandbox cannot reach). After exit `0`, checks login file existence via `symlink_metadata` (never opening credentials). |
| `provider test [NAME]` | `--config`, `--env-file`, `--live`. Default mode spends **zero inference quota**: validates `0600` `config.json` via `aether_proto::config::validate_file_config_structure`, checks `api_key_env` in process env or `0600` `env` file (never printing values), validates CLI `binary` (`validate_cli_executable`), `auth_home` (`0700` + disjointness + `symlink_metadata` login check), and (if `aetherd` is reachable) queries `ProviderList` to report `loaded`, `circuit_open`, and `last_error_class`. Empty `{}` config reports single-provider `Auto` mode and exits `0`. Opt-in `--live` snapshots `SubscribeEvents` head, spawns a temporary probe Elephant pinned to `<NAME>`'s `default_model` (`Infer { max_tokens_per_turn: 32, allowed_models: [model] }`, budget `16_000` for CLI else `1_024`), asks `"Reply with OK."`, checks `SubscribeEvents` for `"ProviderFallback"` (failing the test if fallback masked a broken primary), and unconditionally kills the probe agent before returning. |

`provider test --json` schema:
`{ "ok": bool, "config_path": "<path>", "live": bool, "mode": "profiles"|"auto_empty", "profiles": [{ "name": String, "kind": String, "ok": bool, "loaded": bool | null, "circuit_open": bool | null, "last_error_class": String | null, "fallback_triggered": bool | null, "issues": [String] }] }`.

### 4. Pillar 3 — Capability Presets, Friendly Target Resolution, `aether status`, & Error Hints

#### 4A. Deterministic Client-Side Capability Presets (`crates/aether-cli/src/presets.rs`)

Available on `aether agent spawn` (`--preset <P>`, `--workspace <DIR>`, `--no-approval`, `--exec-bin <PATH>`) and `aether chat`.

| Preset | Role | Requirements | Default `token_budget` | Default `max_context` | Expanded Scopes |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `chat` | `Elephant` | *(none)* | `100_000` | `16_384` | `initial_scopes`: `[Infer(4096)]` |
| `reader` | `Elephant` | `--workspace <DIR>` | `100_000` | `16_384` | `initial_scopes`: `[Infer(4096), FsRead(ws), SemFsQuery(ws)]` |
| `coder` | `Elephant` | `--workspace <DIR>` | `200_000` | `32_768` | `initial_scopes`: `[Infer(8192), FsRead(ws), SemFsQuery(ws)]`; `approval_scopes`: `[FsWrite(ws), Exec(bins, workdir=ws, ro=[], rw=[ws])]` (moved to `initial_scopes` if `--no-approval`; all scopes approval-gated if `--require-approval`) |
| `researcher` | `Elephant` | At least one `--net-host` (existing `ScopeFlags` flag); `--workspace` optional | `100_000` | `16_384` | `initial_scopes`: `[Infer(4096), Net(GET/HEAD, ports=[443], allow_http=false)]` (+ `FsRead(ws)` & `SemFsQuery(ws)` if `--workspace` set), default `max_calls_per_minute = Some(30)` unless overridden |
| `reviewer` | `Goldfish` | `--workspace <DIR>` AND `--parent <AGENT>` | `25_000` | `16_384` | `initial_scopes = []`, `approval_scopes = []`, `path_bounds = Some(vec![ws])` (kernel `attenuate_goldfish_readonly` derives read-only caps bounded to `ws`) |

Preset rules:
*   **Single atomic `SpawnAgent` RPC**: Because `SyscallRequest::SpawnAgent` carries `approval_scopes`, every preset—including `coder`—executes as one atomic syscall. If `FsWrite(ws)` or `Exec` is refused (e.g., `ws` contains a write-protected `config.json` or overlaps `state_dir`), zero agent rows or `Terminated` ghosts are written to `state.db`.
*   **Conservative `coder` `Exec.allowed_bins`**: Probes and canonicalizes existing regular executable binaries from `["/usr/bin/ls", "/usr/bin/cat", "/usr/bin/head", "/usr/bin/tail", "/usr/bin/wc", "/usr/bin/diff", "/usr/bin/grep", "/usr/bin/rg"]`. Excludes shells and interpreters (`sh`, `bash`, `python3`, `make`, `cargo`, `rustc`, `git`, `find`) by default. Operators needing build/interpreter binaries opt in explicitly via repeatable `--exec-bin <PATH>` (validated executable and canonicalized on host). If zero binaries exist in the resulting list, `Exec` is omitted with a stderr warning rather than granting an empty `allowed_bins: []`.
*   **Containment & HITL visibility note**: Inside `Exec`, `bwrap` (`--unshare-all`, no network, `rw=[ws]` only, seccomp, cgroups) isolates execution from the host, while HITL `exec` approval summaries show `bin` and `argc` only (never arguments). Operators passing `--exec-bin` for an interpreter or `--no-approval` receive an explicit warning when spawning interactively.
*   **Flag precedence & backward compatibility**:
    *   `AgentSpawnArgs.role` uses `required_unless_present = "preset"` so missing `--role` without `--preset` keeps clap usage exit code `2`. Conflicting `--preset` and `--role` fails with exit `2`.
    *   Explicit `--token-budget` and `--max-context` override preset defaults; when `--preset` is omitted, they default to `4096` and `8192`.
    *   Extra `ScopeFlags` passed alongside a preset merge into `initial_scopes` (for `researcher`, `--net-host` is consumed once without duplication); `reviewer` rejects non-empty extra scopes.
    *   `--no-approval` is valid only with `--preset coder` and conflicts with `--require-approval`. `--exec-bin` is valid only with `--preset coder`.
    *   `--workspace <DIR>` rejects a symlinked leaf via `symlink_metadata` (matching `aetherd`'s symlink-refusal discipline), then resolves relative paths such as `.` via `fs::canonicalize` so relative directories expand to absolute paths without dereferencing a symlinked workspace root.

#### 4B. Client-Side Friendly Target Resolution (`crates/aether-cli/src/resolve.rs`)

All wire syscalls remain strictly UUID-typed. `run()` executes `resolve_command_targets(&socket_path, &mut cli.command).await?` before both `run_swarm_follow` and `build_request`:

1.  **`resolve_agent(socket, raw, active_preferred: bool)`**:
    *   Fast path (0 extra RPCs): `Uuid::parse_str(raw)` succeeds -> return `Ok(AgentId(u))`.
    *   Otherwise query `SyscallRequest::ListAgents`. Compute the deduplicated union of:
        *   exact name matches (`agent.name == raw`), AND
        *   hex UUID prefix matches (`raw.len() >= 4`, all ASCII hex digits or `-`, case-insensitive prefix against hyphenated or simple UUID).
    *   (Taking the union prevents an agent named with another agent's hex prefix from shadowing that UUID prefix.)
    *   If `active_preferred == true` (active-agent mutating/turn commands: `ask`, `agent pause/resume/kill/checkpoint/rewind/fork/set-model/top-up/delegate/delegate-swarm/spawn --parent`, `cap grant/attenuate`, `fs`, `net`, `exec`, `semfs`, `vcm`, `trigger create`, `swarm create/join/leave/post`, `chat`) and `union.len() > 1`, filter to non-`Terminated` entries: if exactly 1 non-`Terminated` match remains, return it; if `>= 2` remain, fail closed listing all active candidates.
    *   Otherwise (`active_preferred == false`: `agent inspect`, `agent checkpoints`, `cap list`, `approval list`, `trigger list`, `audit query`, `swarm read/close`), `union.len() > 1` fails closed (`InvalidRequest`) listing every candidate (`<8-char-id>  <name>  <role>  <state>`) and noting `aether agent prune` when `Terminated` agents are among them. `union.is_empty()` returns `NotFound`.
2.  **`resolve_approval(socket, raw, pending_only: bool)`**:
    *   Fast path: `Uuid::parse_str(raw)` -> immediate return.
    *   Otherwise require `raw.len() >= 4` hex/hyphen prefix; query `SyscallRequest::ApprovalList { agent_id: None, status: pending_only.then_some(ApprovalStatus::Pending) }` (`pending_only = true` for `approval approve` / `approval deny` so historical decided approvals never collide); fail closed on `0` (`NotFound`) or `> 1` (`InvalidRequest` listing candidates).
3.  **`resolve_checkpoint(socket, agent_id, raw)`**:
    *   Fast path: `Uuid::parse_str(raw)` -> immediate return.
    *   Otherwise query `SyscallRequest::AgentCheckpointList { agent_id }` (returning `ResponsePayload::CheckpointList(Vec<CheckpointInfo>)`); take the deduplicated union of exact label matches (`cp.label == raw`) and `>= 4`-char hex UUID prefix matches; fail closed on `0` (`NotFound`) or `> 1` (`InvalidRequest` listing candidates).

Exact CLI fields converted from `Uuid` to `String`:
*   `<AGENT>`: `agent_id`, `parent`, `parent_id`, `source_agent_id`, `to`, `coordinator`, `agent` (across `ask`, `agent`, `cap`, `fs`, `net`, `exec`, `semfs`, `vcm`, `approval`, `trigger`, `swarm`, `audit`, `chat`).
*   `<APPROVAL>`: `approval_id` (`approval approve`, `approval deny`).
*   `<CHECKPOINT>`: `checkpoint_id`, `checkpoint` (`agent checkpoint-delete`, `agent rewind`, `agent fork`).
*   Unchanged `Uuid` fields: `cap`, `parent_cap_id`, `cap_id`, `swarm`, `swarm_id`, `page_id`, `trigger_id`.

#### 4C. `aether status [--json]` (`crates/aether-cli/src/status.rs`)

Top-level subcommand `Command::Status` calling existing read-only RPCs (`Ping`, `DaemonHealth`, `ProviderList`, `ListAgents`, `ApprovalList(Pending)`, `SwarmList`, `TriggerList`).

*   **When daemon is stopped**: Human mode prints `DAEMON: stopped (socket: <path>)` + `Hint: run 'aether daemon start' to start it.`; `--json` emits `{ "daemon_running": false, "socket_path": "<path>" }`. Exits with code `4` (UDS connect error).
*   **When daemon is running**: Human mode renders 5 sections (ANSI styling only when TTY and `!NO_COLOR`): `DAEMON`, `PROVIDERS`, `AGENTS` (active agents with 8-char ID, name, role, state, model/effort, and 12-char token budget bar `[#####-------] 42% 42k/100k`, plus count of terminated agents), `PENDING APPROVALS`, and `SWARMS & TRIGGERS`.
*   **`status --json` schema**: `{ "daemon_running": true, "status": DaemonStatus, "health": HealthReport, "providers": [ProviderProfileInfo], "agents": [AgentInfo], "pending_approvals": [PendingApprovalRecord], "swarms": [SwarmInfo], "triggers": [TriggerInfo] }` (inner DTOs directly, not `ResponsePayload` wrappers).

#### 4D. Actionable Human-Mode Error Hints (`crates/aether-cli/src/format.rs`, `main.rs`)

*   `format::format_error(err: &ProtocolError, json: bool)` keeps `json == true` strictly `{"code":"...","message":"..."}`. When `json == false`, appends `\nHint: ...` for `BudgetPreempted`, `CapabilityDenied`, `CapabilityRevoked`, `SandboxDenied`, `SandboxUnavailable`, `AgentNotReady`, `RateLimited`, and `NotFound` (with a specific Goldfish hint when the message mentions unverified tool isolation; `UnsupportedProtocolVersion`, `InvalidRequest`, `PermissionDenied`, `AttenuationViolation`, `Internal` emit no default hint unless specialized).
*   `format::format_connect_error(msg: &str, json: bool)` (called by `CliError::format` for `CliError::Connect`) emits `ErrorCode::Internal` JSON unchanged when `json == true`, and appends `\nHint: daemon is not running or socket path differs. Run 'aether daemon start' or check 'aether daemon status'.` when `json == false`.
*   Exit codes (`0`/`1`/`2`/`3`/`4`) remain unchanged.

### 5. Pillar 4 — Interactive Chat & Zero-Dep ANSI TUI Shell (`aether chat` / `aether shell`)

#### 5A. Scrubbed Real-Time Tool Progress Events (`crates/aetherd/src/daemon/tools.rs`, `approval.rs`, `ask.rs`)

1.  **Scrub-before-truncate helper (`approval.rs`)**:
    *   Add `pub(crate) async fn scrub_and_clamp_summary(ctx: &DaemonCtx, raw_summary: String) -> String`:
        *   If `ctx.metrics.secrets_stored.load(Ordering::Relaxed) > 0`, loads stored secret values via `ctx.state.load_all_secret_values()` in `spawn_blocking` (outside `lock_kernel`; returns `Vec<SecretString>` cleared on drop) and scrubs `raw_summary` via `aether_kernel::secret::scrub_secret_text` for each secret value.
        *   Applies `clamp_summary` (`MAX_ACTION_SUMMARY_BYTES = 512` B on UTF-8 boundary) ONLY AFTER scrubbing completes.
    *   Used for `pending_approvals.action_summary` (`ApprovalRequested`), `"ToolStarted"`, and `"ToolCompleted"`.
2.  **Shared `build_canon_summary_args` & single-exit `run_ask_tool` wrapper (`tools.rs`, `ask.rs`)**:
    *   Extract pure `fn build_canon_summary_args(tool_name: &str, args: &Value, normalized_args: &Value, cap: &CapabilityRecord) -> Result<Value, ProtocolError>` borrowing `&CapabilityRecord`. Callers pass any `Err(pe)` to `audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), tool_name, &pe).await` before returning.
    *   Pass `call_id: &str` from `ask.rs` into `run_ask_tool`.
    *   Split `run_ask_tool` into an outer wrapper delegating to `run_ask_tool_inner(..., &mut ToolProgressState) -> Result<String, ProtocolError>`:
        *   Right after `build_canon_summary_args` succeeds, compute `summary = scrub_and_clamp_summary(ctx, format_redacted_summary_unclamped(tool_name, &canon_summary_args)).await` and record `"ToolStarted"` (`{ "tool", "call_id", "summary" }`) once (marking `progress.started = true`).
        *   If HITL approval is required, `request_and_wait_approval` emits `"ApprovalRequested"` and `"ApprovalDecided"`.
        *   Record `exec_t0 = Instant::now()` right before executing the authorized tool arm so `duration_ms` measures tool execution rather than human approval wait time (`duration_ms = 0` on pre-execution failures).
        *   At the single exit point of outer `run_ask_tool`: if `!progress.started` (early pre-cap/arg error), emit `"ToolStarted"` with fallback `summary = tool_name.to_string()`; map `Ok(out)` -> `(out, true, None)` or `Err(pe)` -> `(format_tool_error(&pe), false, Some(pe.code))`; record enriched `"ToolCompleted"` with `{ "tool": tool_name, "call_id": call_id, "summary": summary, "ok": ok, "error_code": error_code, "bytes": output.len(), "duration_ms": duration_ms }`.
    *   Remove the now-superseded bare `"ToolStarted"` and `"ToolCompleted"` emissions from `ask.rs` so each tool call consumes exactly 2 `KernelEventBus` slots (preserving full compatibility with v1–v5 `"ToolStarted"` / `"ToolCompleted"` listeners).

#### 5B. Interactive Chat Shell (`crates/aether-cli/src/chat.rs` & `crates/aether-cli/src/tui.rs`)

CLI surface: `aether chat [AGENT]` (`#[command(visible_alias = "shell")]`) accepting `--workspace <DIR>`, `--preset <P>`, `--parent <AGENT>`, `--no-approval`, `--exec-bin <PATH>`, `--model <M>`, `--effort <E>`, `--token-budget <N>`, `--name <NAME>`, `--auto-start`, `--plain`, and `--max-steps <N>`.

1.  **Rendering modes (`tui.rs`)**: `TuiMode::Plain` when `--plain`, `!is_tty_stdout()`, `!is_tty_stdin()`, non-empty `NO_COLOR`, or `TERM == "dumb"`; `TuiMode::Ansi` otherwise (SGR colors + `terminal_size()` divider clamping, no alternate-screen buffer so native scrollback/copy-paste works).
2.  **Session bootstrap**:
    *   `Ping`: if unreachable, run `daemon_ctl::run_daemon_start` when `--auto-start` is set, prompt `[Y/n]` in interactive TTY, or exit `4` in plain/non-TTY mode.
    *   Agent selection:
        *   `[AGENT]` given -> resolve via `resolve_agent(..., active_preferred = true)`, refuse `Terminated`.
        *   `--preset` or `--workspace` given -> spawn via `presets::execute_preset_spawn` (default preset: `coder` if `--workspace` set, else `chat`; default name `chat-<preset>-<4hex>`).
        *   Neither given -> inspect `ListAgents` non-`Terminated` Elephants: if `1`, attach to it; if `0`, spawn a fresh `chat` Elephant; if `>= 2` in interactive TTY, display numbered list `[1..N]` plus `[0] Spawn new chat agent` and prompt for choice; if `>= 2` in `Plain`/non-TTY mode, spawn a fresh `chat` Elephant deterministically.
    *   **True event-head snapshot**: loop `SubscribeEvents { after_seq, limit: Some(256), wait_ms: Some(0) }` advancing `after_seq = after_seq.max(dropped_before_seq).max(last_seq)` until `events.is_empty()` so stale events past 256 are never replayed.
3.  **Input & signal architecture**:
    *   Register ONE persistent `tokio::signal::unix::signal(SignalKind::interrupt())` stream at `chat.rs` startup.
    *   `Plain` / non-TTY mode: one persistent stdin reader thread owns a single `BufReader<Stdin>` and forwards lines over `tokio::sync::mpsc::channel` so piped scripts (`"prompt\na\n/quit\n"`) never lose buffered bytes across reads. (Note: in piped `--plain` scripts, if an approval expires or fails before the card renders, a queued `"a"` line is consumed as the next prompt; automated scripts testing non-approval flows should avoid speculative `"a"` lines.)
    *   `Ansi` TTY mode: idle prompts read cooked lines; when an inline HITL approval card opens, `spawn_blocking` runs `read_single_key_tty(&['a', 'd', 'i'], &approval_cancel_flag)`.
4.  **Concurrent turn loop & race-safe `Ctrl+C` state machine**:
    *   Spawns `send_request(socket, SyscallRequest::Ask { ... })` (`ask_handle`) and a `SubscribeEvents` poller task (`wait_ms: Some(1_000)`).
    *   Renders `ToolStarted` (`  -> tool <tool>: <summary>`), `ToolCompleted` (`  <- tool <tool>: ok|err(<CODE>) (<bytes> B, <duration_ms> ms)`), and `StepCompleted` progress lines.
    *   **`dropped_before_seq` recovery**: whenever `dropped_before_seq` advances during an active turn, queries `ApprovalList { agent_id: Some(active_agent_id), status: Some(Pending) }` and opens an approval card for any pending approval not yet rendered.
    *   **Per-`approval_id` inline HITL approval card**: keyed by `active_approval_id`. `[i]` fetches and prints full `PendingApprovalRecord` (`cap_id`, `args_sha256`, `turn_gen`, `expires_at_ms`, `action_summary`) and remains in the card; `[a]` sends `ApprovalDecide(Approved)`; `[d]` sends `ApprovalDecide(Denied)`. Only an `ApprovalDecided` event matching `active_approval_id` (or turn completion/cancel) closes the card.
    *   **`Ctrl+C` during an active turn**:
        1.  Set `approval_cancel_flag.store(true, Release)` and await any active `read_single_key_tty` blocking handle so `TermiosGuard` restores cooked terminal mode before printing.
        2.  Send `PauseAgent(active_agent_id)` (ignoring `InvalidRequest`/`AgentNotReady` if the turn already finished or agent became `Preempted`/`Terminated`).
        3.  Await `ask_handle` up to `15 s` while listening for a second `SIGINT` (second `SIGINT` prints a warning and exits the chat shell without calling `ResumeAgent`).
        4.  Inspect `ask_handle` outcome:
            *   `Ok(AskResult { outcome: Completed, answer, .. })`: still print the completed answer before checking `Paused` state (never drops an answer racing with `Ctrl+C`).
            *   `Ok(AskResult { outcome: Cancelled, .. })` or `Err(Protocol(AgentNotReady))`: print `"Turn cancelled."`.
            *   `15 s` timeout reached: **do NOT call `ResumeAgent`**; inspect agent state and warn that the daemon turn is still unwinding (refusing new prompts until `InspectAgent` reports `Paused`/`Ready`).
        5.  After `ask_handle` finishes, call `InspectAgent`: if `agent.state == AgentState::Paused`, call `ResumeAgent(active_agent_id)` so the agent returns to `Ready` for the next prompt.
    *   `Ctrl+C` at an idle prompt prints `(Use /quit or Ctrl+D to exit)` and keeps the shell open.
5.  **Complete Slash Commands Table (all 19)**:

| Command | Syscall / Action & Defaults |
| :--- | :--- |
| `/help` | Prints slash commands and keyboard shortcuts (local) |
| `/status` | Calls `InspectAgent` + `ProviderList` + `ApprovalList(Pending)` and prints compact agent/daemon summary |
| `/caps` | Calls `CapList { agent_id: Some(active) }` and prints formatted capability table |
| `/model <m> [e]` | Calls `AgentSetModel { agent_id: active, model: Some(m), effort: e }` (omitting `[e]` resets to model default effort) |
| `/effort <e>` | Calls `AgentSetModel { agent_id: active, model: None, effort: Some(e) }` |
| `/providers` | Calls `ProviderList` and prints profiles, models, efforts, circuits, and `last_error_class` |
| `/topup <n>` | Calls `AgentTopUpBudget { agent_id: active, add_tokens: n, resume_if_preempted: true }` |
| `/checkpoint <label>` | Calls `AgentCheckpoint { agent_id: active, label }` |
| `/checkpoints` | Calls `AgentCheckpointList { agent_id: active }` and prints checkpoint table |
| `/rewind <ref>` | Resolves `<ref>` via `resolve_checkpoint(socket, active, ref)` and calls `AgentRewind` |
| `/compact` | Calls `VcmCompact { agent_id: active, preserve_recent_pages: None, max_summary_tokens: None, model: None, effort: None }` |
| `/approvals` | Calls `ApprovalList { agent_id: Some(active), status: Some(Pending) }` |
| `/approve [id] [note]` | Resolves `[id]` (or sole pending approval for `active`; fails closed if 0 or `> 1`) and calls `ApprovalDecide(Approved)` |
| `/deny [id] [note]` | Resolves `[id]` (or sole pending approval for `active`; fails closed if 0 or `> 1`) and calls `ApprovalDecide(Denied)` |
| `/history` | Calls `VcmInspect { agent_id: active }` and prints `resident_pages` in chronological order plus evicted page count |
| `/audit [n]` | Calls `AuditQuery { agent_id: Some(active), event_type: None, since_ms: None, until_ms: None, after_seq: None, limit: Some(n.unwrap_or(20)) }` |
| `/switch <agent>` | Resolves `<agent>` via `resolve_agent(..., active_preferred = true)`, refuses `Terminated`, updates `active_agent_id`, refreshes `InspectAgent` and event head |
| `/clear` | Clears terminal viewport (`\x1b[2J\x1b[H` in `Ansi`, separator in `Plain`) and redraws status header; VCM history untouched |
| `/quit` | Exits chat shell with code `0` (`/exit` alias and EOF/`Ctrl+D` equivalent) |

### 6. Security Boundary Analysis & Risks

| Threat / Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| Agent reading or overwriting `~/.config/aetheros/env` or `--env-file` | Exfiltration of cloud API keys or injection of env vars | `aetherd` loads `env` directly into `env_lookup` (never `/proc/<pid>/environ`), registers active/sibling `env` in `protected_paths` (read+write+index+backup denied), and `parse_env_file` blocks dangerous loader/shell/control keys (`LD_*`, `PATH`, `HOME`, `XDG_*`, `AETHER_*`). |
| Symlinked parent dir or FIFO on private files / `aetherd.log` | Arbitrary file read/write or indefinite hang on FIFO open | `read_owned_private_file`, `open_log_file_0600_append`, and `probe_lock_file` all open parent via `open_confined_dir` and leaf via `openat2(..., O_NONBLOCK, RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS \| RESOLVE_NO_MAGICLINKS)`, checking `S_ISREG` and `uid == euid` before `fchmod`. |
| Host `config.json` or `env` leaking into `--state-dir` / tests / backup commands | Accidental real-model calls or host path collisions | `resolve_config_and_env_paths_with` suppresses default auto-discovery when any of 10 overrides is active (`--config`, `AETHER_CONFIG`, `--no-config`, `--state-dir`, `AETHER_STATE_DIR`, `--socket`, `AETHER_SOCKET`, `--provider`, `AETHER_LLM_BASE_URL`, `--verify-backup`/`--restore-from`). |
| PID reuse on `aether daemon stop --force` or wrong daemon on custom `--socket` | Signaling an unrelated process or host daemon | Custom `--socket` probes `<socket_path>.lock` (not default host lock); `signal_verified_daemon` uses `SYS_pidfd_open` -> `/proc` comm+UID check -> `SYS_pidfd_send_signal`. Lock files are never unlinked. |
| Registered secret values in `ToolStarted` / `ToolCompleted` / `ApprovalRequested` | Secret disclosure in events, approvals, or TUI output | `scrub_and_clamp_summary` scrubs all stored secrets via `scrub_secret_text` BEFORE `512` B truncation; verified in CUJ 41 with secret embedded in both content and path. |
| Blind HITL approval on `coder` `Exec` | Operator cannot inspect `exec` args (only `bin` and `argc` shown) | Default `coder` `Exec.allowed_bins` contains only non-interpreter read/diff utilities; interpreters/build tools require explicit `--exec-bin <PATH>`, and `bwrap` keeps `Exec` strictly networkless and bounded to `rw=[ws]`. |
| `Ctrl+C` during no-echo API-key prompt leaving `ECHO` disabled | Broken terminal after abort | `read_secret_line_tty` installs an async-signal-safe `SIGINT` handler (no `SA_RESTART`) so `TermiosGuard::drop` restores `termios` before returning `Cancelled`. |
| Unbounded `<state_dir>/aetherd.log` growth | Disk exhaustion over long uptime | Documented operational limit: `aetherd.log` is append-only without built-in rotation; operators running long-lived daemons should use `deploy/aetherd.service` (journald) or external `logrotate` (`copytruncate`). |

--------------------------------------------------------------------------------

## Alternatives Considered

### Alternative A: Full-Screen Alternate-Buffer TUI with `ratatui` + `crossterm`
*   **Pros**: Multi-pane widgets, built-in mouse and resize handling.
*   **Cons**: Adds dozens of external Cargo crates, breaks native terminal scrollback and text selection, and complicates deterministic pipe-based E2E testing.
*   **Reason for Rejection**: Rejected by author: violates the zero-new-external-dependencies invariant; pure ANSI + safe `termios` wrappers in `aether-sandbox` with `--plain` fallback cover chat UX without new crates.

### Alternative B: Duplicating `FileConfig` Validation in `aether-cli`
*   **Pros**: Leaves `aether-proto` focused purely on UDS frames.
*   **Cons**: Requires adding `serde` to `aether-cli` and maintaining two copies of `FileConfig`, `CliProfileConfig`, `Effort` sets, and `ProviderRegistry` validation rules.
*   **Reason for Rejection**: Rejected by author: creates schema drift between config writer (`aether-cli`) and reader (`aetherd`); placing pure zero-I/O config types in `aether-proto::config` keeps one source of truth with `#![forbid(unsafe_code)]`.

### Alternative C: Loading `env` Files Only in `aether daemon start` into `aetherd`'s OS Environment
*   **Pros**: Requires no `--env-file` flag or env loader in `aetherd`.
*   **Cons**: Places raw API keys in `/proc/<pid>/environ`, leaves the `env` file outside `protected_paths`, and breaks direct `aetherd` and `systemd` launches after `aether init --mode cloud`.
*   **Reason for Rejection**: Rejected by author: violates secret-isolation invariants; loading `0600` `env` directly inside `aetherd`'s `env_lookup` closure and registering it in `protected_paths` closes all three gaps.

### Alternative D: Non-Atomic `SpawnAgent` + `CapGrant` + `KillAgent` Rollback for `coder` Preset
*   **Pros**: Zero changes to `SyscallRequest::SpawnAgent`.
*   **Cons**: Leaves `Terminated` ghost agents in `ListAgents` and `state.db` when a follow-up `CapGrant` fails, and leaves live partial agents if the client crashes mid-spawn.
*   **Reason for Rejection**: Rejected by author: an additive `#[serde(default)] approval_scopes` field on `SpawnAgent` makes mixed-approval spawns atomic in one transaction while preserving v1–v6 wire compatibility.

### Alternative E: Allowing `--preset reviewer` to Spawn a Parentless Root `Goldfish`
*   **Pros**: Avoids passing `--parent` on `reviewer`.
*   **Cons**: Breaks the kernel's `Goldfish` invariant (budget escrow and monotonic read-only attenuation from a parent).
*   **Reason for Rejection**: Rejected by author: violates containment invariants (`AGENTS.md`); `--preset reviewer` requires `--parent <AGENT>`, while `--preset reader` covers standalone read-only Elephants.

### Alternative F: Adding a Separate `aetherd.pid` File for `aether daemon stop`
*   **Pros**: Conventional Unix PID file lookup.
*   **Cons**: Introduces stale-PID races on crash and duplicates state already written by `InstanceLock` into `aetherd.lock`.
*   **Reason for Rejection**: Rejected by author: probing `flock` on `aetherd.lock` (never unlinked) plus `SYS_pidfd_open` -> `/proc` comm+UID verification -> `SYS_pidfd_send_signal` avoids stale files and PID-reuse races.

--------------------------------------------------------------------------------

## Non-Functional Requirements

*   **Security & Privacy**: Zero new external crates; `aether-proto` and `aether-kernel` remain `#![forbid(unsafe_code)]`; `aether-cli` has zero `unsafe` blocks; `0600` atomic file writes and `0700` dirs via `aether-sandbox`; raw API keys excluded from `config.json`, argv, `/proc/<pid>/environ`, logs, and `KernelEvent`; `env` files registered in `protected_paths`.
*   **Storage & Resource Limits**: `MAX_CONFIG_FILE_BYTES = 256 KiB`; `MAX_ENV_FILE_BYTES = 64 KiB`; `MAX_ACTION_SUMMARY_BYTES = 512` B; `KernelEventBus` capacity `256` events (2 events per tool call: `ToolStarted` + `ToolCompleted`); early-exit daemon log tail capped at `4 KiB` from pre-spawn offset; `<state_dir>/aetherd.log` is append-only without built-in rotation.
*   **Latency**: Full-UUID CLI invocations make zero extra resolution RPCs; `aether daemon start` polls readiness every `50 ms` up to `timeout_ms` (`10_000 ms`); `aether chat` uses `SubscribeEvents` `Notify` long-polling (`wait_ms: 1_000`).
*   **Rollout & Rollback**: `PROTOCOL_VERSION = 7` accepts v1–v7 clients. Because `STATE_SCHEMA_VERSION = 5` is unchanged, downgrading to `5.0.0` requires no database restore or config migration, but both `aetherd` and `aether` binaries must be downgraded together because a v6.0 `aether` sends `protocol_version = 7` which a v5.0 `aetherd` (`1..=6`) rejects.

--------------------------------------------------------------------------------

## Additional Resources

*   [`AGENTS.md`](../../AGENTS.md) — containment rules, lock hierarchy, and CI commands.
*   [`docs/designs/aether-os-v5.md`](./aether-os-v5.md) — v5.0 CLI providers, `guarded_paths`, and effort selection.
*   [`docs/designs/reviews/v5_05_drift_report.md`](./reviews/v5_05_drift_report.md) — v5.0 post-implementation security findings.
*   [`docs/designs/reviews/v6_04_resolution.md`](./reviews/v6_04_resolution.md) — v6.0 Goldfish review resolution log.

## Future Improvements

*   **Live `SIGHUP` Config Reload**: Allow `aetherd` to reload provider profiles without restarting active turns.
*   **Interactive History & Tab Completion in `aether chat`**: Add zero-dep ANSI arrow-key command history and tab completion for slash commands and agent names.
*   **Token-by-Token Inference Streaming**: Add optional streaming response chunks over UDS once vendor CLI and HTTP adapters expose incremental deltas.
*   **Built-In Log Rotation for `aetherd.log`**: Size-bounded rotation when running detached outside systemd/journald.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

### Wave 1: Workspace, `aether-proto`, `aether-sandbox`, `aether-kernel`, & `aetherd` (`impl-core` scope)

#### 1. `Cargo.toml`, `Cargo.lock`, & `crates/aether-cli/Cargo.toml` (Modify)
*   **Type / Scope**: Workspace & Crate Manifests.
*   **Proposed Changes**:
    *   `Cargo.toml`: bump `[workspace.package] version` from `"5.0.0"` to `"6.0.0"`.
    *   `crates/aether-cli/Cargo.toml`: add `"sync"` to `tokio` features (already resolved in `Cargo.lock`; do NOT add `serde` or any external crate).
    *   `Cargo.lock`: refresh workspace crate versions only (`5.0.0 -> 6.0.0`).

#### 2. `crates/aether-proto/src/config.rs` (Create), `types.rs`, `syscall.rs`, `lib.rs` (Modify)
*   **Type / Scope**: Leaf Wire Protocol & Pure Config Schema (`#![forbid(unsafe_code)]`, zero I/O).
*   **Proposed Changes**:
    *   `types.rs`: raise `PROTOCOL_VERSION` from `6` to `7`; update `roundtrip_v1_structs_and_legacy_defaults` to assert `PROTOCOL_VERSION == 7`, `is_supported_protocol_version(7) == true`, `is_supported_protocol_version(8) == false`.
    *   `syscall.rs`: add `#[serde(default)] pub approval_scopes: Vec<CapabilityScope>` to `SyscallRequest::SpawnAgent`; update `roundtrip_all_request_variants` and `legacy_v1_envelopes_and_two_phase_version_check` (accept `7`, reject `8`, verify legacy v6 `SpawnAgent` omitting `approval_scopes` defaults to empty `Vec`).
    *   Create `config.rs` & export from `lib.rs`: move pure `LogFormat`, `ResourceLimitsFile`, `CliPreset` (`parse`, `as_str`, `efforts`), `CliProfileConfig` (redacted `Debug`), `ProviderProfileConfig`, `FileConfig` (`#[derive(Serialize, Deserialize)]`, `#[serde(deny_unknown_fields)]`), constants (`MAX_CONFIG_FILE_BYTES`, `MAX_ENV_FILE_BYTES`, `MAX_PROVIDERS`, `MAX_PROVIDER_NAME_LEN`, `CLI_*` numeric bounds), `validate_api_key_env_name`, `validate_provider_name`, `validate_model_name`, `validate_auth_home_paths` (exact-path vs prefix-overlap rules), `validate_file_config_structure` (all 7 provider/CLI/effort/fallback rules), and `parse_env_file` (with dangerous key denylist). Add unit tests covering every validator and denylist entry.

#### 3. `crates/aether-sandbox/src/tty.rs` (Create), `daemon_ctl.rs` (Create), `openat2.rs`, `lib.rs` (Modify)
*   **Type / Scope**: Safe Linux Confinement, Private File I/O, Daemon Control, & TTY Helpers.
*   **Proposed Changes**:
    *   `openat2.rs`: add `ensure_private_dir_0700` (creating missing dirs with `0o700` regardless of umask), `read_owned_private_file(path, max_bytes, require_exact_0600)` (parent `open_confined_dir` + leaf `openat2` `O_NONBLOCK | RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`), `write_private_file_0600_atomic(path, bytes, max_bytes)` (parent must exist -> `NotFound`, non-UTF-8 -> `PathEscape`, delegates directly to `write_confined_file`), and `open_log_file_0600_append(path)` (parent `open_confined_dir` + leaf `openat2` `O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NONBLOCK`, verify `S_ISREG` + `uid == euid` before `fchmod(0o600)`, clear `O_NONBLOCK`). Unit tests for symlinked parent, FIFO, `0644`, `0755`, and atomic write.
    *   Create `daemon_ctl.rs` (keeping `process.rs` purely for `SandboxProcess`): implement `LockProbeStatus`, `spawn_detached_daemon` (using `std::process::{Command, Child}` + `CommandExt::pre_exec` `setsid`), `probe_lock_file` (parent `open_confined_dir` + leaf `openat2` `O_NONBLOCK` + `flock` + `LOCK_UN` + `/proc` comm/UID check), and `signal_verified_daemon` (`SYS_pidfd_open` -> `/proc` comm/UID verify -> `SYS_pidfd_send_signal`). Unit tests for `Free`/`Held` probing and `pidfd` signaling.
    *   Create `tty.rs`: implement `is_tty_stdin`, `is_tty_stdout`, `terminal_size`, RAII `TermiosGuard`, `read_secret_line_tty(prompt)` (with RAII `sigaction` `SIGINT` handler restoring `ECHO` before returning `Cancelled`), and `read_single_key_tty(allowed, cancel)` (`ICANON | ECHO` off, `ISIG` preserved, `100 ms` `poll` loop). Unit tests for non-TTY refusal and cancel exit.
    *   `lib.rs`: declare `pub mod daemon_ctl; pub mod tty;` and re-export all new `openat2`, `daemon_ctl`, and `tty` symbols at crate root.

#### 4. `crates/aether-kernel/src/lib.rs` (Modify)
*   **Type / Scope**: Pure Kernel Policy (`#![forbid(unsafe_code)]`).
*   **Proposed Changes**:
    *   Add `pub approval_scopes: Vec<CapabilityScope>` to `SpawnAgentParams`.
    *   Update `Kernel::prepare_spawn_agent` to validate and grant both `initial_scopes` (`require_approval: params.require_approval`) and `approval_scopes` (`require_approval: true`) atomically across `(Elephant, None)`, `(Elephant, Some(_))`, and `(Goldfish, Some(_))` (applying `is_goldfish_allowed_scope`, `validate_scope`, parent attenuation, and `max_calls_per_minute` identically). Add unit tests proving atomic rejection when any `approval_scopes` entry fails `write_protect` or `protected_paths`.

#### 5. `crates/aetherd/src/config.rs`, `lib.rs`, `main.rs`, `providers.rs`, `cli_provider.rs`, `state.rs`, `daemon/mod.rs`, `daemon/protocol.rs` (Modify)
*   **Type / Scope**: Daemon Config Integration, Protected `env` Loader, & `SpawnAgent.approval_scopes`.
*   **Proposed Changes**:
    *   `config.rs`: re-export `FileConfig`, `ProviderProfileConfig`, `CliProfileConfig`, `ResourceLimitsFile`, `LogFormat`, `validate_api_key_env_name` from `aether_proto::config`; refactor `read_private_file_0600` to call `aether_sandbox::read_owned_private_file(path, max_bytes, true)`; call `aether_proto::config::validate_file_config_structure` in `file_config_to_registry_config`; preserve historical `"forbids cli wrapping in v5.0"` error strings.
    *   `lib.rs`, `providers.rs`, `cli_provider.rs`: reuse `aether_proto::config::{CliPreset, validate_provider_name}` where appropriate; add `pub protected_env_paths: Vec<PathBuf>` to `DaemonConfig` (default empty).
    *   `main.rs`: update clap `about` to `"AetherOS v6.0 kernel daemon"`; add `--no-config` (`conflicts_with = "config"`) and `--env-file` (`conflicts_with = "no_config"`); implement pure `resolve_config_and_env_paths_with` enforcing all 10 auto-discovery suppression overrides; load `env` file fail-closed via `read_owned_private_file(..., MAX_ENV_FILE_BYTES, false)` + `parse_env_file` into `env_lookup` closure (`std::env::var(k).ok().or_else(|| env_map.get(k).cloned())`, never mutating OS process env); populate `DaemonConfig.protected_env_paths` with active `env` path and `config_path.parent().join("env")`; add unit tests for all 10 override branches.
    *   `daemon/mod.rs`: refactor `ensure_dir_0700` to call `aether_sandbox::ensure_private_dir_0700`; include `config.protected_env_paths` in `guarded_paths` / `Kernel::protect_login_dirs` (`ProtectedPaths`) so all agent reads, writes, `SemFsIndex`, and `DaemonBackup` on `env` files are refused.
    *   `daemon/protocol.rs`: forward `approval_scopes` from `SyscallRequest::SpawnAgent` into `SpawnAgentParams` (canonicalizing its scopes alongside `initial_scopes`).
    *   `state.rs`: add `pub fn load_all_secret_values(&self) -> Result<Vec<SecretString>, KernelError>` (read-only query returning current stored secret values for summary scrubbing when `secrets_stored > 0`).

#### 6. `crates/aetherd/src/daemon/approval.rs`, `tools.rs`, `ask.rs` (Modify)
*   **Type / Scope**: Scrub-Before-Truncate Summaries & Enriched `ToolStarted`/`ToolCompleted` Events.
*   **Proposed Changes**:
    *   `approval.rs`: split `format_redacted_summary` into unclamped `format_redacted_summary_raw` + `pub(crate) async fn scrub_and_clamp_summary(ctx: &DaemonCtx, raw: String) -> String` (loads secrets via `state.load_all_secret_values()` only when `ctx.metrics.secrets_stored > 0`, runs `scrub_secret_text` before `clamp_summary(512)`); use it in `request_and_wait_approval`.
    *   `tools.rs`: extract `fn build_canon_summary_args(tool_name, args, normalized_args, cap: &CapabilityRecord) -> Result<Value, ProtocolError>` (callers pass `Err(pe)` to `audit_if_sandbox_denied(...).await`); accept `call_id: &str` in `run_ask_tool`; wrap `run_ask_tool_inner -> Result<String, ProtocolError>` so `"ToolStarted"` (`{ "tool", "call_id", "summary" }`) and enriched `"ToolCompleted"` (`{ "tool", "call_id", "summary", "ok", "error_code", "bytes", "duration_ms" }`) fire once on every path with `duration_ms` measured post-approval and `summary` produced by `scrub_and_clamp_summary`.
    *   `ask.rs`: pass `&tc.call_id` to `run_ask_tool` and remove the now-superseded bare `"ToolStarted"` and `"ToolCompleted"` emissions.

#### 7. `crates/aetherd/tests/e2e_os.rs` (Modify)
*   **Type / Scope**: Daemon E2E Integration Tests.
*   **Proposed Changes**:
    *   Update protocol version assertions from `6` to `7` (`1..=7` accepted, `0` and `8` rejected); keep `user_version == 5` assertions unchanged.
    *   Add daemon E2E tests covering: (a) `SpawnAgent.approval_scopes` atomic grant and atomic rollback on write-protected path (zero rows in `ListAgents`); (b) enriched `ToolStarted` + `ToolCompleted` events scrubbing a registered secret embedded in both `content_utf8` and `rel_path` BEFORE truncation; (c) real `CARGO_BIN_EXE_aetherd` default `config.json` + sibling `env` auto-discovery, all suppression overrides (`--state-dir`, `--no-config`, `--verify-backup`, etc.), `env` file protection against agent `FsRead`/`FsWrite`/`SemFsIndex`, and non-exposure in `/proc/<pid>/environ`.

---

### Wave 2: `aether-cli`, Service Unit, Docs, & CLI E2E Tests (`impl-cli` scope)

#### 8. `crates/aether-cli/src/config_edit.rs` (Create)
*   **Type / Scope**: Client-Side `0600` Config & Env File I/O.
*   **Proposed Changes**:
    *   Default path helpers (`default_config_path`, `default_env_path`, `default_auth_home`).
    *   Cloud OpenAI-compatible vendor catalog (`openai`, `openrouter`, `gemini`, `groq`, `together`, `custom` — single overridable default model per vendor).
    *   Atomic `config.json` load/validate/save using `aether_proto::config::{FileConfig, validate_file_config_structure, validate_auth_home_paths}` and `aether_sandbox::{ensure_private_dir_0700, read_owned_private_file, write_private_file_0600_atomic}`.
    *   Atomic `env` file load/upsert using `aether_proto::config::parse_env_file` and `write_private_file_0600_atomic` (preserving unrelated valid entries, rejecting dangerous keys and `\n`/`\r`/`\0`).
    *   Unit tests for atomic round-trips, vendor catalog, and env key denylist.

#### 9. `crates/aether-cli/src/daemon_ctl.rs` (Create)
*   **Type / Scope**: Managed Daemon Lifecycle (`start`, `stop`, `status`, `restart`).
*   **Proposed Changes**:
    *   Implement `resolve_aetherd_binary`, `effective_daemon_paths` (`CLI > env > FileConfig > default`, handling custom `--socket` `<socket_path>.lock`), `run_daemon_start` (pre-checks `env` file fail-closed, warns if already running with config flags, records pre-spawn log offset, spawns via `aether_sandbox::spawn_detached_daemon`, polls `Ping`), `run_daemon_stop` (`DaemonShutdown` RPC -> `probe_lock_file` wait -> `--force` `signal_verified_daemon` via `pidfd`, never deleting lock files), `run_daemon_status` (exit `0` running+healthy, `1` stopped/unhealthy/stuck, exact `--json` schema), and `run_daemon_restart`.
    *   Unit tests for binary resolution, `FileConfig` path precedence, and custom `--socket` lock selection.

#### 10. `crates/aether-cli/src/init.rs` (Create)
*   **Type / Scope**: Onboarding Wizard (`aether init`).
*   **Proposed Changes**:
    *   Implement interactive and `--non-interactive` modes (`cli`, `cloud`, `offline`) sharing `ProviderProfileArgs` with `provider_ctl.rs`; host `doctor` probe, `discover` integration, `SIGINT`-safe `tty::read_secret_line_tty`, `--api-key-stdin` / `--api-key-from-env`, explicit `allow_unverified_tool_isolation` gate (`claude` default model `"sonnet"`, `codex` Goldfish notice, `agy` `.gemini` enforcement), atomic `config.json`/`env` write, optional login & daemon start, and exact `--json` summary.
    *   Unit tests for non-interactive validation, secret exclusion from `config.json`/`--json`, and overwrite guard.

#### 11. `crates/aether-cli/src/provider_ctl.rs` (Create) & `crates/aether-cli/src/discover.rs` (Modify)
*   **Type / Scope**: Guided Provider Management (`add`, `remove`, `default`, `login`, `test`).
*   **Proposed Changes**:
    *   Expose `pub(crate)` shim-detection and login-file helpers in `discover.rs`.
    *   Create `provider_ctl.rs`: `run_provider_add` (incl. `--api-key-prompt` conflict group), `run_provider_remove` (fallback & default-provider integrity; writes `{}` when 0 remain), `run_provider_default`, `run_provider_login` (foreground TTY, `aether_sandbox::validate_cli_executable`, `AuthDirLock::try_lock_path_0700`, `agy` `.gemini` leaf + `0700` `<parent>` + `DBUS_SESSION_BUS_ADDRESS=disabled:`, `symlink_metadata` login check), and `run_provider_test` (quota-free default + opt-in `--live` probe Elephant pinned to profile's `default_model` checking `ProviderFallback` events, exact `--json` schema).
    *   Unit tests for integrity checks, login command construction, and `agy` `.gemini` enforcement.

#### 12. `crates/aether-cli/src/presets.rs` (Create)
*   **Type / Scope**: Deterministic Capability Presets.
*   **Proposed Changes**:
    *   Implement `PresetKind` (`Chat`, `Reader`, `Coder`, `Researcher`, `Reviewer`), conservative `CODER_DEFAULT_BINS` (non-interpreter utilities only) + repeatable `--exec-bin`, `expand_preset` producing `initial_scopes`, `approval_scopes`, `path_bounds`, and default budgets/rate limits (`researcher` requires `--net-host` and defaults `30` rpm; `reviewer` requires `--parent` and rejects extra scopes; `--workspace` refuses symlinked leaf before canonicalizing relative paths).
    *   Unit tests covering all 5 presets, `coder` `approval_scopes`, `--no-approval`, `--require-approval`, `--exec-bin`, empty bin warning, and `reviewer` `--parent` enforcement.

#### 13. `crates/aether-cli/src/resolve.rs` (Create)
*   **Type / Scope**: Client-Side Friendly Target Resolution.
*   **Proposed Changes**:
    *   Implement pure matchers `resolve_agent_from_list`, `resolve_approval_from_list`, `resolve_checkpoint_from_list` (UUID fast-path -> deduplicated union of exact name/label + `>= 4`-char hex prefix -> active-preferred `Terminated` filtering for active commands) and async RPC wrappers using `ListAgents`, `ApprovalList` (`status: Some(Pending)` for `approve`/`deny`), and `SyscallRequest::AgentCheckpointList`.
    *   Unit tests covering UUID fast-path, exact name, prefix, name-over-prefix spoofing refusal, `Terminated` filtering, `< 4`-char refusal, and candidate-list formatting.

#### 14. `crates/aether-cli/src/status.rs` (Create)
*   **Type / Scope**: Dashboard (`aether status [--json]`).
*   **Proposed Changes**:
    *   Implement `run_status` over `Ping`, `DaemonHealth`, `ProviderList`, `ListAgents`, `ApprovalList(Pending)`, `SwarmList`, and `TriggerList`; render token-budget progress bars and 5 sections; return exit `4` with start hint when stopped; emit exact `--json` schema using inner DTOs.
    *   Unit tests for progress-bar formatting and JSON schema.

#### 15. `crates/aether-cli/src/tui.rs` & `crates/aether-cli/src/chat.rs` (Create)
*   **Type / Scope**: Zero-Dep ANSI TUI & Interactive Chat Shell (`aether chat` / `aether shell`).
*   **Proposed Changes**:
    *   Create `tui.rs`: `TuiMode` (`Ansi | Plain`), header bar, token meter, `ToolStarted`/`ToolCompleted` progress line renderer, per-`approval_id` inline HITL approval card renderer, and plain-mode detection (`--plain`, `!isatty`, `NO_COLOR`, `TERM=dumb`).
    *   Create `chat.rs`: bootstrap (`--auto-start`, interactive multi-agent picker, preset spawn), true event-head snapshot loop, persistent `SignalKind::interrupt()` stream, persistent pipe-safe `Plain` stdin reader + `Ansi` `read_single_key_tty`, concurrent `Ask` + `SubscribeEvents` loop with `dropped_before_seq` `ApprovalList` recovery, race-safe `Ctrl+C` turn-only cancellation state machine (preserving racing completed answers, handling `AgentNotReady`, awaiting `read_single_key_tty` cleanup, never resuming on `15 s` unwind timeout), and all 19 slash commands with exact syscall mappings.
    *   Unit tests for all 19 slash-command parsers, `TuiMode` detection, and card/header rendering.

#### 16. `crates/aether-cli/src/main.rs` & `crates/aether-cli/src/format.rs` (Modify)
*   **Type / Scope**: CLI Wiring, Friendly Target Args, & Human Error Hints.
*   **Proposed Changes**:
    *   Register new modules (`chat`, `config_edit`, `daemon_ctl`, `init`, `presets`, `provider_ctl`, `resolve`, `status`, `tui`) in `main.rs`.
    *   Wire `Init`, `Status`, `Chat` (`visible_alias = "shell"`), `Daemon::{Start, Stop, Status, Restart}`, `Provider::{Add, Remove, Default, Login, Test}`, and `AgentSpawnArgs` (`--preset`, `--workspace`, `--no-approval`, `--exec-bin`, `role` with `required_unless_present = "preset"`, optional `token_budget`/`max_context` defaulting to `4096`/`8192` when no preset).
    *   Convert ONLY `<AGENT>`, `<APPROVAL>`, and `<CHECKPOINT>` args to `String` (keeping `cap`, `swarm`, `page_id`, `trigger_id` as `Uuid`); call `resolve_command_targets` in `run()` before both `run_swarm_follow` and `build_request` (keeping existing synchronous `build_request` tests passing with UUID strings).
    *   `format.rs`: add `format_error_hint` (human mode only) and `format_connect_error` (called by `CliError::format`); update `formats_doctor_report_and_error_types` for `CapabilityRevoked` human hint (keeping `UnsupportedProtocolVersion` hint-free and `--json` unchanged); update `"5.0.0"` fixture in `format.rs` to `"6.0.0"`; keep 50-series Prometheus assertion and 11-field `DoctorReport` assertion passing.

#### 17. `deploy/aetherd.service`, `README.md`, `crates/aether-proto/README.md`, `crates/aether-sandbox/README.md`, `crates/aether-kernel/README.md`, `crates/aetherd/README.md`, `crates/aether-cli/README.md`, & `docs/designs/SITEMAP.md` (Modify)
*   **Type / Scope**: Service Unit & Documentation Sync.
*   **Proposed Changes**:
    *   Update version strings (`5.0.0 -> 6.0.0`), `PROTOCOL_VERSION` (`6 -> 7`, `1..=7`), `SpawnAgent.approval_scopes`, `aether-proto/src/config.rs`, `aether-sandbox/src/{tty,daemon_ctl}.rs`, `aetherd` `--no-config`/`--env-file`/auto-discovery/`protected_paths`, scrubbed `ToolStarted`/`ToolCompleted` events, all new `aether` subcommands, and updated test counts across `README.md` and all 5 crate READMEs.
    *   Update `v5.0 -> v6.0` strings in `deploy/aetherd.service`.

#### 18. `crates/aether-cli/tests/e2e_cli.rs` (Modify)
*   **Type / Scope**: Black-Box CLI E2E Tests (`v6_cuj35`..`v6_cuj42`).
*   **Proposed Changes**:
    *   Add black-box tests executing the real `aether` binary covering `v6_cuj35`..`v6_cuj42`:
        *   `v6_cuj35`: `init --non-interactive` offline/cloud/cli, `0700`/`0600` modes, raw-key exclusion, and parity check passing generated configs through `aetherd::config::file_config_to_registry_config`.
        *   `v6_cuj36`: `daemon start|status|stop|restart` + `--force` + `0644`/symlink `--env-file` rejection using a self-contained mock Python `aetherd` (`prctl(PR_SET_NAME, "aetherd")` + real UDS framing + `flock` on `aetherd.lock`) so `cargo test -p aether-cli --test e2e_cli` passes standalone without depending on pre-built `target/debug/aetherd`.
        *   `v6_cuj37`..`v6_cuj42`: `provider add|remove|default|login|test`, presets (`chat`, `reader`, `coder`, `researcher`, `reviewer` + atomic rejection on write-protected config dir), friendly target resolution & `aether status [--json]`, human error hints & `--json`/exit-code compatibility, `aether chat --plain` with scrubbed secret in tool progress + inline HITL `[i]`/`[a]`/`[d]` + slash commands, and `SIGINT` turn-only cancellation + protocol v7 check.
    *   Confirm all 3 hard-coded Prometheus 50-series assertions (`format.rs` + 2 in `e2e_cli.rs`) and the 11-field `DoctorReport` JSON assertion (`format.rs`) pass untouched.

### Verification Plan

Run all four CI checks before committing:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps --document-private-items --locked
cargo test --workspace --locked
```

Also verify standalone CLI E2E execution (`cargo test -p aether-cli --test e2e_cli --locked`), verify `git diff Cargo.lock` contains only the 5 workspace crate version bumps (`5.0.0 -> 6.0.0`), verify zero `unsafe` blocks in `aether-proto`, `aether-kernel`, and `aether-cli`, and confirm `STATE_SCHEMA_VERSION == 5`.

--------------------------------------------------------------------------------

*Drafted with EGM*
