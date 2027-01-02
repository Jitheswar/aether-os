# AetherOS v6.0 Drift & Hostile Security Audit Report

*   **Date:** 2027-01-02
*   **Spec:** [AetherOS v6.0](../aether-os-v6.md) (resolved in [v6_04_resolution.md](./v6_04_resolution.md))
*   **Checked by:** `drift-auditor` (fresh-context independent Goldfish auditor; zero prior conversation history)
*   **Scope:** Full forward/reverse drift audit across `docs/designs/aether-os-v6.md`, all 5 workspace crates (`aether-proto`, `aether-sandbox`, `aether-kernel`, `aetherd`, `aether-cli`), `deploy/aetherd.service`, `README.md`, all 5 `crates/*/README.md`, `docs/designs/SITEMAP.md`, and `AGENTS.md`, plus a hostile security & containment audit.
*   **Summary of Findings:** **3 Blockers (High)**, **9 Majors (Medium)**, **8 Minors (Low)** — 20 findings total.
*   **Post-Remediation Status:** **20 of 20 Fixed & Verified** — all 3 Blockers, 9 Majors, and 8 Minors are resolved and verified against the live codebase (`354 passed, 0 failed, 0 ignored`). See [Post-Remediation Re-Verification](#post-remediation-re-verification) below.

--------------------------------------------------------------------------------

## Executive Summary & Security Audit Matrix

| Area Audited | Post-Remediation Verdict | Original Findings (All Fixed) |
| :--- | :--- | :--- |
| **Secret isolation** (`config.json`, argv, `/proc/<pid>/environ`, `KernelEvent`, `audit.db`, `Debug`, `parse_env_file`, `scrub_and_clamp_summary`) | **PASS (remediated)** | **#2 (Blocker)**, **#5 (Major)** — fixed and verified. |
| **File/dir/symlink/FIFO/TOCTOU safety** (`openat2.rs`, `daemon_ctl.rs`, `config_edit.rs`, `provider_ctl.rs`) | **PASS (remediated)** | **#6 (Major)**, **#9 (Major)**, **#13 (Minor)**, **#15 (Minor)** — fixed and verified. |
| **Auto-config & `env` isolation** (10 suppression overrides, `protected_paths`, `SemFsIndex`, `DaemonBackup`) | **PASS (remediated)** | **#4 (Major)**, **#9 (Major)**, **#13 (Minor)** — fixed and verified. |
| **Provider login & Goldfish gate** (`allow_unverified_tool_isolation`, `agy` `.gemini`, `AuthDirLock`, `SpawnAgent.approval_scopes`) | **PASS (remediated)** | **#6 (Major)**, **#16 (Minor)** — fixed and verified. |
| **CLI / TUI / Resolution** (`chat.rs`, `tui.rs`, `resolve.rs`, `presets.rs`, `format.rs`, `daemon_ctl.rs`, `init.rs`) | **PASS (remediated)** | **#1 (Blocker)**, **#3 (Blocker)**, **#7 (Major)**, **#8 (Major)**, **#14/#17/#18 (Minor)** — fixed and verified. |
| **Hard invariants & CI** (`Cargo.lock`, `unsafe`, versions, wire counts, 354 tests) | **PASS** | All hard invariants and all 4 CI commands pass (`354 passed, 0 failed, 0 ignored`). |
| **Documentation & E2E coverage** (`README.md`, 5 crate READMEs, `SITEMAP.md`, `AGENTS.md`, CUJs 35–42) | **PASS (remediated)** | **#10 (Major)**, **#11 (Major)**, **#12 (Major)**, **#19/#20 (Minor)** — fixed and verified. |

--------------------------------------------------------------------------------

## docs/designs/aether-os-v6.md

### Blockers (High Priority)

*   **[High] Unexplained deviation**: **#1 — `aether chat` in `Ansi` (TTY) mode races `spawn_stdin_reader` against `read_single_key_tty` on `STDIN_FILENO`, breaking interactive HITL approval cards.**
    *   Design: `docs/designs/aether-os-v6.md:491-492`, `715` — `Plain`/non-TTY mode uses one persistent `BufReader<Stdin>` thread, while `Ansi` TTY mode reads cooked idle lines and runs `read_single_key_tty(&['a', 'd', 'i'], &approval_cancel_flag)` when an inline HITL approval card opens.
    *   Code: `crates/aether-cli/src/chat.rs:276-297`, `802`, `965`, `1043`, `1071` — `spawn_stdin_reader()` is launched unconditionally at `chat.rs:802` in BOTH `Plain` and `Ansi` modes. That background thread continuously holds `stdin.lock()` and stays blocked inside `read(STDIN_FILENO)` via `BufReader::read_line`. When an approval card opens during a turn in `Ansi` mode, `chat.rs:1043` / `1071` spawns `read_single_key_tty` on `STDIN_FILENO` (mutating `termios` to `~ICANON | ~ECHO` and polling fd 0) while the background thread is already queued in the kernel TTY read wait queue. When the operator presses `a`, `d`, or `i`, the background `BufReader` thread steals the byte into its line buffer (waiting for `\n`), so `read_single_key_tty` never sees the keypress, the approval card hangs until timeout, and the stolen byte corrupts the next prompt.
    *   Priority: High — interactive HITL approvals in `aether chat` on a real terminal are broken by construction.
    *   Proposed action: Code change (spawn `spawn_stdin_reader()` only in `TuiMode::Plain`; in `TuiMode::Ansi`, read idle lines on demand via `spawn_blocking` only when no turn/approval is active so `STDIN_FILENO` has strictly one reader at a time).

*   **[High] Unexplained deviation**: **#2 — `deploy/aetherd.service` still uses `EnvironmentFile=-%h/.config/aetheros/env` (exposing API keys in `/proc/<pid>/environ`) and instructs placing forbidden `AETHER_CONFIG=` inside `env` (crash-looping `aetherd` on boot).**
    *   Design: `docs/designs/aether-os-v6.md:61`, `273`, `543` (`Alternative C`), `730` — Invariant #4 and §2B forbid raw API keys in `aetherd`'s `/proc/<pid>/environ` and align `systemd`, direct `aetherd`, and `aether daemon start` by having `aetherd` load sibling `0600` `env` directly into `env_lookup` via `parse_env_file` (which rejects `AETHER_CONFIG` at `crates/aether-proto/src/config.rs:46`). Wave 2 #17 (`docs/designs/aether-os-v6.md:730`) only asked to update `v5.0 -> v6.0` strings in `deploy/aetherd.service`.
    *   Code: `deploy/aetherd.service:7-17`, `27` (and `README.md:323-326`) — Retains `EnvironmentFile=-%h/.config/aetheros/env`, causing systemd to inject all secrets from `env` into `aetherd`'s `/proc/<pid>/environ` (violating Invariant #4). Worse, lines 8–9 instruct operators to place `AETHER_CONFIG=/path/to/config.json` inside `~/.config/aetheros/env`; whenever `~/.config/aetheros/config.json` exists (or `AETHER_CONFIG` points to it), `aetherd` auto-loads sibling `~/.config/aetheros/env` through `parse_env_file`, which fails closed with `"key 'AETHER_CONFIG' is forbidden in env files"` (`crates/aether-proto/src/config.rs:46,753`) and crash-loops `aetherd.service`.
    *   Priority: High — violates the secret-isolation invariant under systemd and breaks documented systemd deployment with a startup crash-loop.
    *   Proposed action: Code change (remove `EnvironmentFile=-%h/.config/aetheros/env` from `deploy/aetherd.service`, update the comments in `deploy/aetherd.service` and `README.md:323-326` to rely on `aetherd`'s native default `config.json` + sibling `0600` `env` auto-discovery) and Design correction (note this in `docs/designs/aether-os-v6.md:730`).

*   **[High] Unexplained deviation**: **#3 — `aether chat --plain` enters a 100% CPU busy-spin livelock starving `ev_rx` when stdin hits EOF while an inline approval card is open.**
    *   Design: `docs/designs/aether-os-v6.md:491`, `494-500` — Concurrent `Ask` + `SubscribeEvents` loop must continue draining `KernelEvent`s (including external `ApprovalDecided` / expiry) in `Plain` mode without stalling.
    *   Code: `crates/aether-cli/src/chat.rs:922-1015` — Inside `tokio::select! { biased; ... }`, branch 4 is `maybe_line = stdin_rx.recv(), if mode == TuiMode::Plain && active_approval.is_some()`. If piped stdin closes (`None`) while an approval card is open, `if let (Some(input), Some(ap)) = ...` skips the body without updating state, leaving `active_approval.is_some() == true`. Because `biased;` prioritizes branch 4 over branch 5 (`maybe_ev = ev_rx.recv()`), `stdin_rx.recv()` immediately returns `None` on every loop iteration at 100% CPU and permanently starves `ev_rx` (never receiving `ApprovalDecided` or tool completion events until `ask_handle` resolves at approval timeout).
    *   Priority: High — causes deterministic CPU starvation and missed events in scripted/piped `Plain` sessions.
    *   Proposed action: Code change (track `stdin_closed: bool`, set it on `None`, and gate branch 4 on `mode == TuiMode::Plain && active_approval.is_some() && !stdin_closed`).

### Majors (Medium Priority)

*   **[Medium] Missing implementation**: **#4 — `aetherd` does not purge previously indexed `env` files from `semfs.db` on startup.**
    *   Design: `docs/designs/aether-os-v6.md:62`, `274` & `docs/designs/reviews/v5_05_drift_report.md` (Independent Review #2) — Active and sibling `env` files receive the same `protected_paths` containment as CLI `auth_home` login directories, including removal from `semfs.db` if previously indexed.
    *   Code: `crates/aetherd/src/daemon/mod.rs:475-494`, `706-722` — `protected_env_paths` are added to `Kernel::new(protected_paths)` (blocking new `FsRead`, `FsWrite`, `SemFsIndex`, `DaemonBackup`, and overlapping `SemFsQuery`), but `semfs.forget_files_in(&login_dirs)` at `daemon/mod.rs:706-722` only passes `login_dirs`, never `protected_env_paths`. Any `env` file indexed into `semfs.db` before `aetherd` loaded that config/env persists in `semfs.db` on disk.
    *   Priority: Medium — weakens containment parity with `auth_home` login directories and leaves plaintext keys in `semfs.db` if the directory was indexed earlier.
    *   Proposed action: Code change (include resolved `protected_env_paths` in the `semfs.forget_files_in(...)` call at startup in `daemon/mod.rs:706-722` and add a regression test).

*   **[Medium] Unexplained deviation**: **#5 — `scrub_and_clamp_summary` fails open (emits unscrubbed summary) if `load_all_secret_values()` returns an error.**
    *   Design: `docs/designs/aether-os-v6.md:69`, `467-470`, `651` — Stored secret values must never reach `ApprovalRequested`, `ToolStarted`, or `ToolCompleted` summaries.
    *   Code: `crates/aetherd/src/daemon/approval.rs:326-339` — When `ctx.metrics.secrets_stored.load(Ordering::Relaxed) > 0`, `if let Ok(Ok(secrets)) = tokio::task::spawn_blocking(move || st.load_all_secret_values()).await` silently swallows SQLite or join errors and falls through to `clamp_summary(raw_summary)`, emitting the unscrubbed summary (which includes `rel_path` or URL host/path).
    *   Priority: Medium — violates fail-closed secret isolation on transient DB or task failures.
    *   Proposed action: Code change (when `secrets_stored > 0` and `load_all_secret_values()` fails, return a fixed redacted placeholder instead of `raw_summary`).

*   **[Medium] Missing implementation**: **#6 — `provider_ctl.rs` discards `probe_candidate_binary` shim detection in `provider login` (omits it in `provider add`), and `provider test` skips `0700`/symlink checks on `auth_home`.**
    *   Design: `docs/designs/aether-os-v6.md:385`, `388-389`, `690` — `provider add`/`login` must run `validate_cli_executable` + `discover` shim check; `provider test` must validate CLI `auth_home` (`0700` + disjointness + `symlink_metadata` login check).
    *   Code:
        *   `crates/aether-cli/src/provider_ctl.rs:694` calls `let _ = probe_candidate_binary(&cli_cfg.binary);`, discarding the result that rejects shell shims invoking `omarchy-agent-account` outside `omarchy/agent-accounts/bin/`; `build_provider_profile` (`provider_ctl.rs:289`) only calls `is_omarchy_shim_dir`.
        *   `crates/aether-cli/src/provider_ctl.rs:815-839` (`run_provider_test`) runs string-only `validate_profile_auth_home` and `login_file_exists` (`symlink_metadata(ah.join(rel))`), never calling `aether_sandbox::validate_dir_0700_owned(ah, euid)` (or checking `agy`'s parent `0700`). A symlinked or world-readable (`0755`) `auth_home` passes `aether provider test` as `ok: true`.
    *   Priority: Medium — `provider test` reports false green on insecure/symlinked `auth_home` directories that `aetherd` will refuse, and wrapper shims outside `omarchy/agent-accounts/bin/` bypass the shim check.
    *   Proposed action: Code change (fail closed when `probe_candidate_binary` returns `None` for CLI binaries in `provider_ctl.rs`, and call `validate_dir_0700_owned` on `auth_home` — plus parent for `agy` — inside `run_provider_test`).

*   **[Medium] Unexplained deviation**: **#7 — `aether daemon restart --json` and `aether init --start --json` emit human prose to stdout before JSON (corrupting `--json`), and `daemon restart --config <PATH>` stops the wrong daemon.**
    *   Design: `docs/designs/aether-os-v6.md:351`, `374`, `677`, `684` — `init --json` emits a valid JSON object; `daemon restart` accepts `--config`/`--no-config` and honors `--json`.
    *   Code:
        *   `crates/aether-cli/src/daemon_ctl.rs:742-752`: `run_daemon_restart` calls `run_daemon_stop(..., json: false)` which prints `"aetherd stopped\n"` / `"aetherd is not running\n"` to **stdout** before `run_daemon_start(opts)` emits JSON, breaking JSON parsers on `aether daemon restart --json`. In addition, `run_daemon_stop` passes `explicit_config = None, no_config = false` to `effective_daemon_paths` (`daemon_ctl.rs:538`), so `aether daemon restart --config /custom/config.json` (when `config.json` sets a custom `state_dir`/`socket_path`) probes and stops the default daemon instead of `/custom/config.json`'s daemon.
        *   `crates/aether-cli/src/init.rs:281-294`: `run_init` invokes `run_daemon_start(DaemonStartOpts { ..., json: false })` even when `init --json` is set, writing `"aetherd started (...)\n"` to **stdout** ahead of `init`'s JSON payload.
    *   Priority: Medium — breaks `--json` automation contracts and targets the wrong daemon instance on `daemon restart --config`.
    *   Proposed action: Code change (suppress/redirect stdout in internal `run_daemon_stop`/`run_daemon_start` sub-calls when invoked from `restart` or `init --json`, and forward `opts.config` / `opts.no_config` into `run_daemon_stop`).

*   **[Medium] Unexplained deviation**: **#8 — `format_error_hint` checks `ErrorCode::NotFound` instead of `ErrorCode::CapabilityDenied` for Goldfish `unverified tool isolation` (unreachable dead branch).**
    *   Design: `docs/designs/aether-os-v6.md:455` — Human-mode error hints emit a dedicated Goldfish hint when the error message mentions unverified tool isolation.
    *   Code: `crates/aether-cli/src/format.rs:1070-1072` guards `ErrorCode::NotFound if err.message.to_ascii_lowercase().contains("unverified tool isolation")`, whereas `crates/aetherd/src/providers.rs:155-159` returns `KernelError::CapabilityDenied("Goldfish agents cannot use CLI profiles with unverified tool isolation")` -> `ErrorCode::CapabilityDenied`. Operators receive the generic `CapabilityDenied` hint (`"grant the required capability via 'aether cap grant'..."`) instead of the Goldfish profile hint.
    *   Priority: Medium — gives operators actively misleading remediation on a real v5/v6 containment refusal.
    *   Proposed action: Code change (move the `unverified tool isolation` guard to the `ErrorCode::CapabilityDenied` arm in `crates/aether-cli/src/format.rs:1052` and add a unit test).

*   **[Medium] Unexplained deviation**: **#9 — Bare relative `--config config.json` skips sibling `./env` discovery and `protected_paths` registration in `aetherd`, and relative `--state-dir` regressed.**
    *   Design: `docs/designs/aether-os-v6.md:258-262`, `274`, `642`, `645` — Sibling `env` next to active `config_path` must always be discovered and protected; refactoring `ensure_dir_0700` to `ensure_private_dir_0700` should not break relative `--state-dir`.
    *   Code:
        *   `crates/aetherd/src/main.rs:184-187`, `417-420` and `crates/aetherd/src/daemon/mod.rs:476-480` compute `cfg_path.parent().filter(|p| !p.as_os_str().is_empty())`. For a bare relative filename such as `--config config.json`, `parent()` is `Some("")`, which is filtered out—so sibling `./env` is neither auto-loaded nor added to `protected_paths`.
        *   `crates/aetherd/src/daemon/mod.rs:337-349`, `455` delegates `ensure_dir_0700(&config.state_dir, euid)` to `aether_sandbox::ensure_private_dir_0700` (`crates/aether-sandbox/src/openat2.rs:479-484`), which rejects `!path.is_absolute()`, regressing `aetherd --state-dir ./st` which succeeded in v5.0.
    *   Priority: Medium — leaves sibling `./env` unprotected for bare relative `--config` and breaks existing relative `--state-dir` invocations.
    *   Proposed action: Code change (absolutize `config_path` before deriving sibling `env` in `main.rs` and `daemon/mod.rs`, and absolutize `config.state_dir` / `socket_parent` in `daemon/mod.rs` before `ensure_dir_0700`).

*   **[Medium] Missing implementation**: **#12 — E2E tests omit several sub-cases specified in CUJs 36–40.**
    *   Design: `docs/designs/aether-os-v6.md:120-142`, `659`, `737-740`.
    *   Code:
        *   `crates/aetherd/tests/e2e_os.rs:10860-10970` (`v6_real_aetherd_auto_discovery_env_file_and_protected_paths`) tests `FsRead`/`FsWrite`/`SemFsIndex` on `cfg_dir` and `--no-config --state-dir`, but omits `DaemonBackup` refusal targeting `cfg_dir`/`env` and individual suppression checks (`--verify-backup`, `AETHER_LLM_BASE_URL`) on the real binary.
        *   `crates/aether-cli/tests/e2e_cli.rs:2705-2720` (`v6_cuj37`) only tests `provider login` non-TTY refusal on `"offline"`, omitting overlapping `auth_home` and non-`.gemini` `agy` refusal through the CLI binary.
        *   `crates/aether-cli/tests/e2e_cli.rs:2846-2860` (`v6_cuj38`) tests `coder` atomic refusal on `state_dir` only, omitting `<CFG_DIR>` (readable-but-write-protected config directory; covered at the daemon level in `e2e_os.rs:10474`, not through `aether agent spawn --preset coder`).
        *   `crates/aether-cli/tests/e2e_cli.rs:2976-3044` (`v6_cuj39`) omits `aether approval approve <4-char-prefix>` (CUJ 39f).
        *   `crates/aether-cli/tests/e2e_cli.rs:3063-3123` (`v6_cuj40`) tests `Connect`, `NotFound`, and `SandboxDenied`, omitting `CapabilityDenied`, `CapabilityRevoked`, `BudgetPreempted`, and `RateLimited`.
    *   Priority: Medium — leaves specified CUJ edge cases unverified end-to-end.
    *   Proposed action: Code change (add the missing E2E sub-cases in `e2e_os.rs` and `e2e_cli.rs`, plus regression tests for Findings #1, #2, #3, #4, #5, #6, #7, #8).

### Minors (Low Priority)

*   **[Low] Unexplained deviation**: **#13 — `daemon_ctl.rs::precheck_env_file` omits `AETHER_LLM_BASE_URL` suppression and `read_log_tail_from` uses `File::open`.**
    *   Design: `docs/designs/aether-os-v6.md:66`, `250`, `362` — Default `env` auto-discovery is suppressed when `AETHER_LLM_BASE_URL` is set; log reads should avoid symlink/FIFO traps.
    *   Code: `crates/aether-cli/src/daemon_ctl.rs:225-264` does not check `AETHER_LLM_BASE_URL` (unlike `aetherd/src/main.rs:384`), so `AETHER_LLM_BASE_URL=... aether daemon start` still pre-validates a default `env` file that `aetherd` will ignore. `read_log_tail_from` (`daemon_ctl.rs:267`) uses `File::open(path)` instead of `aether_sandbox::open_regular_file_nofollow(path)`.
    *   Priority: Low — narrow edge case on manual `AETHER_LLM_BASE_URL` overrides and post-spawn log reading.
    *   Proposed action: Code change.

*   **[Low] Unexplained deviation**: **#14 — `chat.rs` can overwrite an active `key_handle` without cancelling/joining it if a second `ApprovalRequested` event arrives.**
    *   Design: `docs/designs/aether-os-v6.md:497`, `501` — Per-`approval_id` inline approval card with clean `TermiosGuard` restoration.
    *   Code: `crates/aether-cli/src/chat.rs:1060-1076` does not check `if active_approval.is_none()` (unlike `PollerMsg::Dropped` at line 1025). If a second `ApprovalRequested` arrives before the first closes, `key_handle` is overwritten without signalling `approval_cancel` or joining the prior blocking task, overlapping two `TermiosGuard`s.
    *   Priority: Low — single-step turns normally serialize approvals, but concurrent/delegated approvals could overlap.
    *   Proposed action: Code change (gate on `active_approval.is_none()` or queue pending approvals).

*   **[Low] Unexplained deviation**: **#15 — `init.rs` uses symlink-following `config_path.exists()` and case-sensitive preset check for interactive `agy`/`custom` warning.**
    *   Design: `docs/designs/aether-os-v6.md:346-349`.
    *   Code: `crates/aether-cli/src/init.rs:123` uses `config_path.exists()` (a dangling symlink bypasses the overwrite check until `write_private_file_0600_atomic` fails later), and `init.rs:211` checks `Some("agy") | Some("custom")` case-sensitively (so `--preset AGY` skips the interactive prompt and fails closed).
    *   Priority: Low — both paths still fail closed, affecting only error clarity and UX.
    *   Proposed action: Code change (use `fs::symlink_metadata(&config_path).is_ok()` and case-insensitive preset matching).

*   **[Low] Unexplained deviation**: **#16 — `provider_ctl.rs::build_provider_profile` silently skips `--api-key-stdin`/`--api-key-from-env` when `api_key_env` is unset and creates `0700` `auth_home` before full config validation.**
    *   Design: `docs/designs/aether-os-v6.md:385` — Validate full `FileConfig` before mutating disk.
    *   Code: `crates/aether-cli/src/provider_ctl.rs:213-227` skips `capture_api_key` if `api_key_env` is `None` (e.g., `--kind openai --base-url ... --model ... --api-key-stdin` without `--vendor` or `--api-key-env`). `provider_ctl.rs:314` calls `ensure_auth_home_0700` before `run_provider_add` (`provider_ctl.rs:444`) validates `FileConfig`, leaving an empty `0700` directory on validation error.
    *   Priority: Low — minor UX/side-effect issue with no containment bypass.
    *   Proposed action: Code change.

*   **[Low] Unexplained deviation**: **#17 — `aether chat` accepts `--preset researcher` without providing a `--net-host` flag, so it always fails.**
    *   Design: `docs/designs/aether-os-v6.md:479` — Lists `ChatArgs` without `--net-host` while `§4A` requires `--net-host` for `researcher`.
    *   Code: `crates/aether-cli/src/chat.rs:37-43` accepts `PresetKind::Researcher` on `--preset`, which always fails with `"--preset researcher requires at least one --net-host"`.
    *   Priority: Low — minor CLI ergonomics mismatch originating in the spec.
    *   Proposed action: Design correction (document that `researcher` is spawned via `aether agent spawn --preset researcher --net-host ...` and attached via `aether chat <name>`, or add `--net-host` to `ChatArgs`).

*   **[Low] Unexplained deviation**: **#18 — `aether chat --auto-start` connects to `resolve_socket_path` rather than `effective_daemon_paths` when default `config.json` specifies a custom `socket_path`.**
    *   Design: `docs/designs/aether-os-v6.md:358`, `484`.
    *   Code: `crates/aether-cli/src/main.rs:2544-2546` passes `resolve_socket_path(&cli)` to `chat::run_chat`, whereas `chat.rs:824-836` invokes `daemon_ctl::run_daemon_start` (which reads `FileConfig.socket_path`). If default `config.json` sets a non-default `socket_path`, `chat --auto-start` starts `aetherd` on one socket and then fails to connect on another.
    *   Priority: Low — only triggers when default `config.json` overrides `socket_path` without `AETHER_SOCKET`.
    *   Proposed action: Accept deviation (or align `chat.rs` to use `effective_daemon_paths`).

*   **[Low] Unexplained deviation**: **#19 — `v6_real_aetherd_auto_discovery_env_file_and_protected_paths` spawns an unused mock HTTP server whose `seen_auth` state is never asserted.**
    *   Design: `docs/designs/aether-os-v6.md:659`.
    *   Code: `crates/aetherd/tests/e2e_os.rs:10796-10828` starts a loopback HTTP server recording `seen_auth`, but never sends an inference request to it (real `aetherd` hardcodes `allow_loopback_net_for_tests = false`) and never asserts `seen_auth`. `ProviderList` does prove `api_key_env` resolved from the `env` file (unset keys fail boot), so the test is not vacuous, but the dead mock server misleads readers.
    *   Priority: Low — test clarity only.
    *   Proposed action: Code change (remove the unused mock server and add a comment noting why `ProviderList` proves `env` resolution).

*   **[Low] Intentional deviation (Reverse Coverage)**: **#20 — `daemon_ctl.rs` and `provider_ctl.rs` emit structured `--json` objects for `daemon start/stop` and `provider add/remove/default` not explicitly pinned in `aether-os-v6.md`.**
    *   Design: `docs/designs/aether-os-v6.md:351`, `374`, `392`, `449` pin `--json` schemas for `init`, `daemon status`, `provider test`, and `aether status`, leaving `daemon start/stop` and `provider add/remove/default` JSON shapes unspecified.
    *   Code: `crates/aether-cli/src/daemon_ctl.rs:356-367`, `442-455`, `549-558`, `592-637` and `crates/aether-cli/src/provider_ctl.rs:451-462`, `545-555`, `587-595` emit clean JSON with zero secret values.
    *   Record: Natural extension of `--json` global flag support across all new CLI subcommands.
    *   Priority: Low — additive and consistent with the CLI `--json` contract.
    *   Proposed action: Design correction (document the emitted JSON fields in `aether-os-v6.md` if desired) or Accept deviation.

--------------------------------------------------------------------------------

## README.md, crates/*/README.md, docs/designs/SITEMAP.md, & AGENTS.md

*   **[Medium] Missing implementation**: **#10 — `README.md` retains stale v5.0 / `PROTOCOL_VERSION = 6` claims and omits v6.0 capabilities; several crate READMEs omit new v6.0 exports and side effects.**
    *   Design: `docs/designs/aether-os-v6.md:729` (Wave 2 #17) and `AGENTS.md:201` — Sync version strings, `PROTOCOL_VERSION = 7` (`1..=7`), `SpawnAgent.approval_scopes`, `aether-proto/src/config.rs`, `aether-sandbox/src/{tty,daemon_ctl}.rs`, `aetherd` `--no-config`/`--env-file`/auto-discovery/`protected_paths`, scrubbed `ToolStarted`/`ToolCompleted`, and all new `aether` subcommands across all 6 READMEs.
    *   Code:
        *   `README.md:7` still says `"AetherOS v5.0 is a user-space recoverable..."`.
        *   `README.md:25`, `58` (ASCII architecture diagram) still state `proto v6 (v1-v5 compat)` and `proto v6`, omitting v6.0 CLI commands, `aether-proto/src/config.rs`, and `aether-sandbox/src/{daemon_ctl,tty}.rs`.
        *   `README.md:70-92` still has `## Key v5.0 Capabilities` with `PROTOCOL_VERSION = 6` (`1..=6` accepted; `0` and `>= 7` rejected) and no `## Key v6.0 Capabilities` section.
        *   `README.md:332-336` still states `protocol v6 RawRequestHeader (1..=6)` for `aether-proto` and omits v6.0 modules/commands across `aether-sandbox`, `aetherd`, and `aether-cli`.
        *   `README.md:340-360` omits `env` files from `Global Invariants` (`protected_paths`) and omits scrub-before-truncate tool events.
        *   `README.md:374-376` lists only `v6_04_resolution.md` under v6.0 review logs (omitting `v6_01_zoom_out.md`, `v6_02_critic_comprehension.md`, `v6_03_readiness.md`, and this report).
        *   `crates/aether-sandbox/README.md:83-89` (`## Interface`) omits `ensure_private_dir_0700`, `read_owned_private_file`, `write_private_file_0600_atomic`, `open_log_file_0600_append`, `daemon_ctl::*`, and `tty::*`.
        *   `crates/aetherd/README.md:11,17,40` omits `DaemonConfig.protected_env_paths`, `StateStore::load_all_secret_values`, and `scrub_and_clamp_summary` / enriched `ToolStarted`/`ToolCompleted` events.
        *   `crates/aether-cli/README.md:27-63` has no v6.0 subcommands section and its `Side Effects` section omits writing `0700` dirs / `0600` `config.json`, `env`, and `aetherd.log`, spawning/signaling `aetherd`, acquiring `AuthDirLock`, and modifying TTY `termios`.
    *   Priority: Medium — readers trusting `README.md` see conflicting protocol versions (`v6` vs `v7`) and miss all v6.0 workflows and security boundaries.
    *   Proposed action: Code change (update `README.md`, `crates/aether-sandbox/README.md`, `crates/aetherd/README.md`, and `crates/aether-cli/README.md`).

*   **[Medium] Unexplained deviation**: **#11 — `AGENTS.md` has stale crate map, `protected_paths`, and tool-summary symbol names.**
    *   Design: `AGENTS.md:202` — "If a change makes something in this file untrue, fix it in the same commit."
    *   Code:
        *   `AGENTS.md:83-89`: `aether-proto` entry omits `config.rs` (`FileConfig`, validators, strict `env` parser); `aether-sandbox` entry omits `daemon_ctl.rs` and `tty.rs`.
        *   `AGENTS.md:125`: Security section omits active and sibling `env` files from `protected_paths`.
        *   `AGENTS.md:166`: Tool-authoring checklist still names `canon_summary_args` and `format_redacted_summary`; v6.0 replaced these with `build_canon_summary_args` (`daemon/tools.rs`), `format_redacted_summary_raw`, and `scrub_and_clamp_summary` (`daemon/approval.rs`).
    *   Priority: Medium — future agents reading `AGENTS.md` will look for renamed functions and miss `env` protection rules.
    *   Proposed action: Code change (update `AGENTS.md:83-89`, `125`, `166`).

*   `docs/designs/SITEMAP.md`: **No drift detected** (v6.0 row accurately summarizes all crates and invariants; link `& [drift report](./reviews/v6_05_drift_report.md)` once remediation completes).

--------------------------------------------------------------------------------

## Hard Invariants & CI Verification Results

All hard invariants and CI commands were verified directly against the current workspace:

| Invariant / Check | Expected | Observed | Status |
| :--- | :--- | :--- | :---: |
| `git diff Cargo.lock` | Only 5 workspace bumps (`5.0.0 -> 6.0.0`) | Exactly 5 workspace package version bumps; zero external dep changes | **PASS** |
| `crates/aether-cli/Cargo.toml` | Only `"sync"` added to `tokio` features | `"sync"` added; no `serde` or new crates | **PASS** |
| `unsafe` boundaries | `#![forbid(unsafe_code)]` in `proto` & `kernel`; 0 `unsafe` in `cli` | Verified via `grep -rn "unsafe"` across all 3 crates | **PASS** |
| `PROTOCOL_VERSION` | `7` (`1..=7` accepted, `0`/`>=8` rejected) | `PROTOCOL_VERSION = 7` (`crates/aether-proto/src/types.rs:5,56`) | **PASS** |
| `STATE_SCHEMA_VERSION` | `5` (unchanged; zero DB migration) | `STATE_SCHEMA_VERSION = 5` (`crates/aetherd/src/migrations.rs:7`) | **PASS** |
| Wire enum & DTO counts | `61` req / `56` resp / `10` scopes / `13` err / `46` metrics (`50` Prom) / `11` `DoctorReport` | Exact match verified via AST/source inspection & tests | **PASS** |
| `cargo fmt --all -- --check` | Exit 0 | Passed | **PASS** |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Exit 0 (0 warnings) | Passed | **PASS** |
| `RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps --document-private-items --locked` | Exit 0 | Passed | **PASS** |
| `cargo test --workspace --locked` | All pass; counts match all 6 READMEs | **354 passed, 0 failed, 0 ignored** (post-remediation): `aether-proto` 22, `aether-sandbox` 63, `aether-kernel` 64, `aetherd` 150 (98 lib + 1 bin + 51 `e2e_os`), `aether-cli` 55 (39 bin + 16 `e2e_cli`) — matches all 6 READMEs | **PASS** |

--------------------------------------------------------------------------------

## Post-Remediation Re-Verification

Re-verified directly against the live repository after `@impl-core` (#21) and `@impl-cli` (#22) remediations:

| ID | Priority | Status | Verification Evidence |
| :--- | :---: | :---: | :--- |
| **#1** | Blocker (High) | **FIXED** | `StdinSource::Ansi` (`crates/aether-cli/src/chat.rs:280-354`) stores `idle_handle: Option<tokio::task::JoinHandle<Option<String>>>` on `self`, reuses the same `JoinHandle` across idle `Ctrl+C` cancellations without detaching or spawning duplicate `stdin.lock()` readers, and clears `idle_handle = None` only after `handle.await` resolves (before any turn/`read_single_key_tty`). Verified by `chat::tests::stdin_source_avoids_ansi_dual_reader_and_marks_plain_eof_closed`. |
| **#2** | Blocker (High) | **FIXED** | `deploy/aetherd.service:7-33` removes `EnvironmentFile=` and forbidden `AETHER_CONFIG=` guidance; `README.md` updated to match. |
| **#3** | Blocker (High) | **FIXED** | `chat.rs:338-353`, `976-977` track `closed` on `StdinSource::Plain` and gate the `select!` branch on `stdin.plain_rx_open()`. Verified by `v6_cuj41_plain_eof_during_approval_does_not_spin`. |
| **#4** | Major (Medium) | **FIXED** | `crates/aetherd/src/daemon/mod.rs:480-500`, `720-740` pass `protected_env_paths_resolved` into startup `semfs.forget_files_in(...)`; regression asserted in `e2e_os.rs`. |
| **#5** | Major (Medium) | **FIXED** | `crates/aetherd/src/daemon/approval.rs:325-359` fails closed with `SUMMARY_REDACT_FALLBACK` (`"[summary redacted: secret vault read failed]"`) and logs the error without secret data. Verified by `scrub_and_clamp_fails_closed_on_secret_load_error`. |
| **#6** | Major (Medium) | **FIXED** | `crates/aether-cli/src/provider_ctl.rs:297-302`, `695-700` reject binaries where `probe_candidate_binary` returns `None`; `provider_ctl.rs:826-845` validates `auth_home` (and `agy` parent) via `validate_dir_0700_owned`; verified in `v6_cuj37`. |
| **#7** | Major (Medium) | **FIXED** | `crates/aether-cli/src/daemon_ctl.rs:336`, `555`, `778-790` and `init.rs:296-312` add `quiet` mode for embedded stop/start under `--json` and forward `opts.config`/`opts.no_config` into `run_daemon_stop_inner`; verified in `v6_cuj36`. |
| **#8** | Major (Medium) | **FIXED** | `crates/aether-cli/src/format.rs:1052-1059` matches Goldfish `unverified tool isolation` on `ErrorCode::CapabilityDenied` with unit test coverage. |
| **#9** | Major (Medium) | **FIXED** | `crates/aetherd/src/main.rs:159-174` (`absolutize_path`, `env_path_sibling`) and `daemon/mod.rs:440-480` absolutize relative `--config`, `--state-dir`, and `--socket` before `ensure_dir_0700` and sibling `env` derivation; verified in `e2e_os.rs`. |
| **#10** | Major (Medium) | **FIXED** | `README.md`, `crates/aether-sandbox/README.md`, `crates/aetherd/README.md`, and `crates/aether-cli/README.md` synced to v6.0, `PROTOCOL_VERSION = 7`, new exports/side effects, and 354 tests. |
| **#11** | Major (Medium) | **FIXED** | `AGENTS.md:76-77,123,166` updated with `config.rs`, `daemon_ctl.rs`/`tty.rs`, `env` files in `protected_paths`, and `build_canon_summary_args`/`format_redacted_summary_raw`/`scrub_and_clamp_summary`. |
| **#12** | Major (Medium) | **FIXED** | Missing CUJ 36–40 sub-cases added across `e2e_os.rs` and `e2e_cli.rs` (all 51 `e2e_os` + 16 `e2e_cli` passing). |
| **#13** | Minor (Low) | **FIXED** | `daemon_ctl.rs:244` adds `AETHER_LLM_BASE_URL` suppression in `precheck_env_file`; `daemon_ctl.rs:266-286` uses `open_regular_file_nofollow`. |
| **#14** | Minor (Low) | **FIXED** | `chat.rs:969`, `1070-1105` queue concurrent `ApprovalRequested` records in `approval_queue` and cancel/join `key_handle` cleanly on transition. |
| **#15** | Minor (Low) | **FIXED** | `init.rs:124` uses `symlink_metadata`; `init.rs:212-215` uses `eq_ignore_ascii_case`. |
| **#16** | Minor (Low) | **FIXED** | `provider_ctl.rs:236-240` rejects `--api-key-stdin`/`--api-key-from-env` without `api_key_env`; `ensure_auth_home_0700` deferred until after `validate_file_config_structure` in `init.rs:243-259` and `provider_ctl.rs`. |
| **#17** | Minor (Low) | **FIXED** | `chat.rs` adds `--net-host` to `ChatArgs` and forwards `CapabilityScope::Net` to `expand_preset`. |
| **#18** | Minor (Low) | **FIXED** | `crates/aether-cli/src/main.rs:2559-2567` resolves `Command::Chat` socket via `daemon_ctl::effective_daemon_paths`. |
| **#19** | Minor (Low) | **FIXED** | Unused mock HTTP server / `seen_auth` removed in `crates/aetherd/tests/e2e_os.rs`. |
| **#20** | Minor (Low) | **FIXED** | Additional `--json` schemas and `aether-cli` side effects documented in `crates/aether-cli/README.md`. |

--------------------------------------------------------------------------------

*Audited independently by `drift-auditor` (Goldfish)*
