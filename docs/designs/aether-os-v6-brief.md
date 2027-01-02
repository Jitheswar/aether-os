# AetherOS v6.0 Concepts Brief

*   **Author:** Jitheswar
*   **Date:** 2027-01-02
*   **Status:** Finalized (Resolved in [v6_04_resolution.md](./reviews/v6_04_resolution.md))
*   **Target Spec:** [aether-os-v6.md](./aether-os-v6.md)

--------------------------------------------------------------------------------

## Overview

AetherOS v6.0 adds an operator-facing CLI layer and interactive chat shell on top of the v5.0 kernel and daemon without relaxing any containment invariant or adding any external Cargo dependency. It covers four pillars:

1.  **Zero-Config Onboarding & Daemon Lifecycle**: `aether init` (interactive wizard and `--non-interactive` flags), `aether daemon start | stop | status | restart`, isolated default `config.json` and `env` file auto-discovery inside `aetherd`, and a single shared config validator in `aether-proto::config`.
2.  **Guided Cloud & CLI Provider Setup**: `aether provider add | remove | default | login | test` (preserving `list` and `discover`), atomic `0600` config and env mutations, dedicated `0700` `auth_home` login flows with `AuthDirLock`, and quota-free provider checks.
3.  **Capability Presets, Friendly Target Resolution & `aether status`**: deterministic client-side capability presets (`chat`, `reader`, `coder`, `researcher`, `reviewer`) backed by atomic `SpawnAgent.approval_scopes`, client-side resolution of agent/approval/checkpoint names and prefixes, a single-glance `aether status [--json]` dashboard, and actionable human-mode error hints.
4.  **Interactive Chat & Zero-Dep ANSI TUI Shell**: `aether chat` (alias `aether shell`) using pure Rust ANSI output and safe `termios`/`isatty`/`TIOCGWINSZ` wrappers in `aether-sandbox`, concurrent `Ask` + `SubscribeEvents` progress reporting (enriched `ToolStarted` / `ToolCompleted` with scrub-before-truncate summaries), inline HITL approval cards, race-safe `Ctrl+C` turn-only cancellation, 19 slash commands, and automatic `--plain` fallback for pipes and tests.

v6.0 bumps workspace crate versions from `5.0.0` to `6.0.0` (`Cargo.lock` changes only those 5 workspace versions), raises `PROTOCOL_VERSION` from `6` to `7` (`1..=7` accepted; adds `#[serde(default)] approval_scopes` on `SyscallRequest::SpawnAgent`), keeps `STATE_SCHEMA_VERSION = 5` unchanged (zero database migration, `BACKUP_DB_FILES` unchanged), keeps `SyscallRequest` (61), `ResponsePayload` (56), `CapabilityScope` (10), `ErrorCode` (13), `MetricsSnapshot` (46 fields / 50 Prometheus series), and `DoctorReport` (11 JSON fields) counts unchanged, keeps `aether-proto` and `aether-kernel` `#![forbid(unsafe_code)]`, and keeps `aether-cli` free of `unsafe` blocks.

## The Problem

AetherOS v5.0 enforces strict process, filesystem, and capability containment, but day-to-day setup and operation require high manual overhead:

*   **Manual first-run setup**: Operators must manually run `aether doctor` and `aether provider discover`, create `0700` directories, hand-edit `0600` `config.json` and `env` files, run vendor-specific login commands with custom environment variables, and start `aetherd` in a separate terminal with `--config`.
*   **No daemon lifecycle commands**: `aether daemon` can shut down a running daemon, but cannot start, restart, or inspect a stopped daemon, and `aetherd` does not auto-discover `~/.config/aetheros/config.json` or its sibling `env` file on default invocations.
*   **Verbose agent spawning & UUID friction**: Spawning a coding agent requires passing multiple capability flags and raising `--token-budget` above 4,096 (which a single `claude` step exhausts). Every subsequent command requires pasting full 36-character UUIDs.
*   **Split-terminal approvals & opaque turns**: During an `aether ask` turn, tool execution is invisible until the turn finishes, and HITL approvals require switching to a second terminal to run `aether approval list` and `aether approval approve <UUID>`.

## Requirements & Design Decisions

Following codebase reconnaissance and three independent Goldfish reviews ([v6_01_zoom_out.md](./reviews/v6_01_zoom_out.md), [v6_02_critic_comprehension.md](./reviews/v6_02_critic_comprehension.md), [v6_03_readiness.md](./reviews/v6_03_readiness.md), resolved in [v6_04_resolution.md](./reviews/v6_04_resolution.md)), v6.0 locks down these constraints:

### 1. Shared Config Schema, Protected `env` File, Onboarding & Daemon Lifecycle

*   **Single config validator in `aether-proto::config`**: Pure, zero-I/O `FileConfig`, `ProviderProfileConfig`, `CliProfileConfig` (redacted `Debug`), `LogFormat`, `CliPreset`, full structural validation (`MAX_PROVIDERS = 16`, model/provider names, `fallback_model` ownership, `CliProviderConfig` bounds, per-preset `Effort` sets, `codex` default `allow_unverified_tool_isolation = true`), and strict `KEY=VALUE` `parse_env_file` (blocking dangerous loader/shell/control keys like `LD_*`, `PATH`, `HOME`, `XDG_*`, `AETHER_CONFIG`, `AETHER_STATE_DIR`, `AETHER_SOCKET`, `AETHER_AUDIT_HMAC_KEY`) live in `aether-proto`. Both `aetherd` and `aether-cli` share them with zero duplication and zero `serde` dependency in `aether-cli`.
*   **Daemon-owned `env` loading & `protected_paths`**: `aetherd` accepts `--env-file <PATH>` and auto-loads the sibling `0600` `env` file of its resolved `config_path` directly into `file_config_to_registry_config`'s `env_lookup` closure (never injecting keys into `/proc/<pid>/environ`). `aetherd` registers the active/sibling `env` path in `protected_paths`, denying all agent `FsRead`, `FsWrite`, `SemFsIndex`, and `DaemonBackup` access.
*   **Isolated auto-discovery in `aetherd`**: Auto-loads default `$XDG_CONFIG_HOME/aetheros/config.json` (else `$HOME/.config/aetheros/config.json`) and its sibling `env` file ONLY when all 10 overrides (`--config`, `AETHER_CONFIG`, `--no-config`, `--state-dir`, `AETHER_STATE_DIR`, `--socket`, `AETHER_SOCKET`, `--provider`, `AETHER_LLM_BASE_URL`, and offline `--verify-backup`/`--restore-from`) are unset AND the file exists. Auto-discovered configs remain write-protected in `guarded_paths`.
*   **`aether init` & `aether daemon start | stop | status | restart`**: `init` probes host sandbox capabilities, discovers installed CLIs, creates `0700` dirs and atomic `0600` `config.json`/`env` via `aether-sandbox` `openat2`-hardened helpers (parent `open_confined_dir` + leaf `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, `O_NONBLOCK` FIFO protection, `SIGINT`-safe `TermiosGuard` restoring `ECHO`). `daemon start` resolves sibling `aetherd` then `PATH`, spawns detached via `aether-sandbox::daemon_ctl` logging to `0600` `<state_dir>/aetherd.log` (recording pre-spawn offset for early-exit tails), and waits for `Ping`. `daemon stop` sends `DaemonShutdown` RPC and waits for `aetherd.lock` (and `<socket_path>.lock` if separate) release; `--force` signals via `SYS_pidfd_open` + `/proc` identity check + `SYS_pidfd_send_signal` and never deletes `aetherd.lock`.

### 2. Guided Cloud & CLI Provider Setup

*   **Atomic `0600` provider mutations**: `aether provider add | remove | default` validate via `aether_proto::config`, check `fallback_provider` and `default_provider` integrity, and write atomically via `write_private_file_0600_atomic`.
*   **Dedicated login runner (`aether provider login`)**: Enforces exact-path bans (`/`, `$HOME`, `/tmp`) vs prefix-overlap bans (`state_dir`, config dir, `env` file, `/etc`, `/var`, `/usr`, `/bin`, `/lib`, `/lib64`, `/proc`, `/sys`, `/dev`, other `auth_home`s), requires `.gemini` leaf + `0700` `<parent>` for `agy`, reuses `aether_sandbox::validate_cli_executable`, acquires `AuthDirLock` for the login duration, runs vendor login in foreground TTY, and verifies login file presence via `symlink_metadata` without reading credentials.
*   **Explicit opt-in & quota-free testing**: `allow_unverified_tool_isolation` is never silently enabled for `agy`/`custom` and rejected on `claude`/non-CLI. `aether provider test` validates config, env keys, binaries, `auth_home`, login presence, and live `ProviderList` circuit state with zero inference quota; opt-in `--live` runs a temporary probe Elephant pinned to the profile's `default_model` and checks for `ProviderFallback` masking.

### 3. Capability Presets, Friendly Target Resolution & `aether status`

*   **Atomic capability presets**: `--preset <chat|reader|coder|researcher|reviewer>` expands client-side into explicit scopes with `100_000` (`chat`/`reader`/`researcher`), `200_000` (`coder`), and `25_000` (`reviewer`) default token budgets. `coder` uses `SpawnAgent.approval_scopes` to grant `FsWrite` and narrow non-interpreter `Exec` (`ls`, `cat`, `head`, `tail`, `wc`, `diff`, `grep`, `rg`; interpreters/build tools opt-in via `--exec-bin <PATH>`) with `require_approval = true` atomically in one transaction (opt-out via `--no-approval`). `researcher` requires `--net-host` and defaults `max_calls_per_minute = 30`. `reviewer` spawns a read-only `Goldfish` requiring `--parent`.
*   **Friendly client-side resolution**: `<AGENT>` (UUID / deduplicated union of exact name + `>= 4`-char hex prefix, filtering `Terminated` duplicates on active-agent commands), `<APPROVAL>` (`AgentList` -> `ApprovalList(Pending)` for `approve`/`deny`), and `<CHECKPOINT>` (`SyscallRequest::AgentCheckpointList`). Wire protocol stays UUID-typed.
*   **`aether status [--json]` & human hints**: Single-glance dashboard over existing read-only RPCs (`exit 4` when stopped, contrasted with `daemon status` `exit 1`). Human-mode error hints append to `format_error` and `format_connect_error` while keeping `--json` schemas and exit codes (`0`/`1`/`2`/`3`/`4`) unchanged.

### 4. Interactive Chat & Zero-Dep ANSI TUI Shell

*   **Enriched redacted tool events (`ToolStarted` + `ToolCompleted`)**: `aetherd/src/daemon/tools.rs` splits `run_ask_tool` into an outer wrapper + inner `Result` function, scrubs `format_redacted_summary` against all stored secret values BEFORE truncating to `512` bytes (`scrub_and_clamp_summary`), emits `ToolStarted` with `summary` once, and emits enriched `ToolCompleted` (`tool`, `call_id`, `summary`, `ok`, `error_code`, `bytes`, `duration_ms`) at its single exit point (no redundant 3rd event).
*   **Concurrent `aether chat` / `aether shell`**: Zero-dep ANSI rendering with automatic `--plain` fallback (`!isatty`, `NO_COLOR`, `TERM=dumb`), true event-head snapshot loop, `dropped_before_seq` `ApprovalList` recovery, per-`approval_id` inline HITL approval cards (`[a]pprove / [d]eny / [i]nspect`), persistent `SignalKind::interrupt()` race-safe `Ctrl+C` turn-only cancellation (never dropping a completed answer or resuming an unwinding turn), and all 19 slash commands with explicit syscall mappings.

## Goals vs. Non-Goals

### In-Scope Goals

*   Shared `aether-proto::config` schema/validator, daemon-loaded & `protected_paths`-isolated `0600` `env` files, `aether init`, `aether daemon start | stop | status | restart`, and isolated `aetherd` auto-discovery (`--no-config`).
*   `aether provider add | remove | default | login | test` with atomic `0600` writes, `AuthDirLock`, `validate_cli_executable` reuse, and quota-free default checks.
*   Atomic presets (`SpawnAgent.approval_scopes`), friendly target resolution, `aether status [--json]`, and human-mode error hints.
*   `aether chat` / `aether shell` with zero-dep ANSI/`--plain` modes, scrub-before-truncate `ToolStarted`/`ToolCompleted` events, inline HITL cards, race-safe `Ctrl+C` turn cancel, and 19 slash commands.
*   Zero new external Cargo deps, `STATE_SCHEMA_VERSION = 5` unchanged, `PROTOCOL_VERSION = 7` (`1..=7`), workspace `6.0.0`, and offline verification (`v6_cuj35`..`v6_cuj42`).

### Out-of-Scope Non-Goals

*   Adding third-party TUI, readline, or HTTP crates (`ratatui`, `crossterm`, `rustyline`, `reqwest` in `aether-cli`).
*   Changing `STATE_SCHEMA_VERSION` (`5`), `BACKUP_DB_FILES`, `MetricsSnapshot` (50 series), `DoctorReport` (11 JSON fields), or adding new `SyscallRequest` / `ResponsePayload` variants.
*   Token-by-token LLM streaming over UDS or live `config.json` hot-reload without restart.
*   Allowing parentless `Goldfish` agents, silent `allow_unverified_tool_isolation`, wildcard `Net` scopes, or unapproved default interpreters in `coder`.
*   Web UI or TCP control listener.

## Alternatives Weighed

*   **Adding `ratatui` + `crossterm` for full-screen alternate-buffer TUI**: Rejected by author: violates the zero-new-external-dependencies invariant, breaks native terminal scrollback/copy-paste, and complicates deterministic pipe-based testing.
*   **Duplicating `FileConfig` validation in `aether-cli`**: Rejected by author: creates schema drift between CLI and daemon; moving pure zero-I/O config types to `aether-proto::config` keeps one source of truth without adding `serde` to `aether-cli`.
*   **Loading plaintext `env` files only inside `aether daemon start` into `aetherd`'s OS environment**: Rejected by author: exposes raw API keys in `/proc/<pid>/environ`, breaks direct `aetherd` and `systemd` launches, and leaves the `env` file outside `protected_paths`.
*   **Non-atomic `SpawnAgent` + `CapGrant` + `KillAgent` rollback for `coder` preset**: Rejected by author: leaves `Terminated` ghost agents in `ListAgents` and `state.db` on write-protected workspaces and can leave live partial agents on client crash; an additive `#[serde(default)] approval_scopes` field on `SpawnAgent` is atomic and wire-compatible.
*   **Including `python3`/`make`/`cargo`/`git`/`find` in `coder`'s default `Exec.allowed_bins`**: Rejected by author: permits arbitrary code execution over `rw=[ws]` while HITL `exec` cards intentionally show only `bin` and `argc`; keep defaults to non-interpreter inspection/diff utilities and require explicit `--exec-bin` opt-in for interpreters/build tools.
*   **Emitting a separate `"ToolFinished"` event alongside `"ToolCompleted"`**: Rejected by author: burns 3 of 256 `KernelEventBus` ring slots per tool call and duplicates completion output; enriching `"ToolCompleted"` in place preserves v1–v5 compatibility.
*   **Spawning `reviewer` preset as a parentless root `Goldfish`**: Rejected by author: violates the kernel invariant that every `Goldfish` requires a parent agent for budget escrow and monotonic read-only capability attenuation.
*   **Adding a separate `aetherd.pid` file**: Rejected by author: introduces stale-PID races and duplicates `InstanceLock`'s `aetherd.lock`; `flock` probing plus `SYS_pidfd_open` + `/proc` verification + `SYS_pidfd_send_signal` avoids stale files and PID-reuse races.

## Key Decisions Summary

| Area | Decision |
| :--- | :--- |
| Versioning | Workspace `6.0.0`, `PROTOCOL_VERSION = 7` (`1..=7`, adds `SpawnAgent.approval_scopes`), `STATE_SCHEMA_VERSION = 5` unchanged, zero new deps |
| Shared Config & `env` | `aether-proto::config` single validator + key-denylisted `parse_env_file`; `aetherd` loads `--env-file`/sibling `env` into `env_lookup` and protects it in `protected_paths` |
| Auto-Discovery | `aetherd` loads default `config.json` + sibling `env` only when all 10 overrides (incl. `--no-config`, `AETHER_LLM_BASE_URL`, offline backup flags) are unset |
| Safe OS / TTY Helpers | `aether-sandbox`: `openat2.rs` (parent `open_confined_dir` + leaf `O_NONBLOCK`, reused by `aetherd`), `daemon_ctl.rs` (`setsid`, `flock`, `pidfd`), `tty.rs` (`SIGINT`-safe `TermiosGuard`) |
| Presets | Atomic `SpawnAgent.approval_scopes`; `coder` default `Exec` limited to non-interpreter utilities (`--exec-bin` opt-in); `researcher` requires `--net-host` (30 rpm); `reviewer` requires `--parent` |
| Friendly Resolution | Client-side UUID fast-path -> deduplicated union of exact name/label + `>= 4`-char hex prefix; active vs read-only `Terminated` handling; `AgentCheckpointList`; `ApprovalList(Pending)` |
| Tool Progress Events | Enriched `ToolStarted` + `ToolCompleted` (no 3rd event); `scrub_and_clamp_summary` scrubs stored secrets BEFORE 512 B truncation |
| Interactive Chat | `aether chat` / `aether shell`, persistent `SignalKind::interrupt()` race-safe cancel, true event-head loop, `dropped_before_seq` recovery, per-`approval_id` cards, 19 slash commands, `--plain` pipe mode |
