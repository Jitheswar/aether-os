# AetherOS v6.0 Review: Comprehension Test & Design/Structural/Style Critic Audit

*   **Reviewer:** `goldfish-critic` (independent fresh-context Goldfish reviewer)
*   **Target:** [`docs/designs/aether-os-v6.md`](../aether-os-v6.md) (Active scope: lines `1..484`, `FeatureRange`)
*   **Date:** 2027-01-02
*   **Methodology:** Strictly two-pass review: Pass 1 (Comprehension Test with zero codebase context) completed before reading `AGENTS.md`, EGM review standards, or Rust source code; Pass 2 (Critic, Structural, and Style Audit) executed against `AGENTS.md`, `feature-spec-standard.md`, `design_critic.md`, `structural.md`, `style.md`, and codebase verification.

---

# Pass 1 — Comprehension Test (Zero Codebase Context)

## What this proposes

AetherOS v6.0 adds a user-facing CLI and interactive chat shell on top of the existing v5.0 agent-containment daemon without adding external Cargo dependencies, database migrations, or new wire protocol syscalls. It introduces four main capabilities: (1) guided onboarding (`aether init`) and managed daemon lifecycle commands (`aether daemon start | stop | status | restart`) paired with isolated default `config.json` auto-discovery in `aetherd`, (2) atomic `0600` provider management (`aether provider add | remove | default | login | test`), (3) deterministic client-side capability presets (`chat`, `reader`, `coder`, `researcher`, `reviewer`), client-side friendly name/prefix resolution, an `aether status` dashboard, and human-mode error hints, and (4) a zero-dependency ANSI/plain interactive chat shell (`aether chat` / `aether shell`) with redacted real-time tool progress events (`ToolStarted` / `ToolFinished`), inline approval cards, `Ctrl+C` turn-only cancellation, and 19 slash commands. All low-level Linux syscall wrappers for TTY handling, private file I/O, and daemon process/lock management are confined to `aether-sandbox`, while `aether-proto` bumps `PROTOCOL_VERSION` from `6` to `7`.

## How the existing system works, per this document

Per this document, AetherOS v5.0 is a 5-crate Rust workspace (`aether-proto`, `aether-sandbox`, `aether-kernel`, `aetherd`, `aether-cli`) where `aether-cli` talks to the `aetherd` daemon over a `0600` Unix domain socket using a UUID-typed wire protocol (v6, 61 `SyscallRequest` variants, 56 `ResponsePayload` variants, 10 `CapabilityScope` variants, 13 `ErrorCode` variants) backed by SQLite databases (`state.db` at schema v5, `audit.db`, `semfs.db`). Agents run under either the `Elephant` or `Goldfish` role with explicit capabilities (`Infer`, `FsRead`, `FsWrite`, `Exec`, `Net`, `SemFsQuery`, and others), token budgets, optional `require_approval` HITL gates, and Linux sandbox confinement (`openat2`, `bwrap`, `seccomp`, `cgroup_v2`, `guarded_paths`). Providers (subscription CLI profiles such as `claude`, `codex`, `agy`, OpenAI-compatible HTTP APIs, `deterministic`, or `cassette`) are configured via a `0600` `config.json` file loaded by `aetherd`, with CLI providers using dedicated `auth_home` directories and an `InstanceLock` (`aetherd.lock`) preventing concurrent daemon instances. Currently, operators must hand-craft config files, manually launch and stop `aetherd`, pass full 36-character UUIDs and verbose capability flags on every CLI command, wait silently while `aether ask` executes multi-step turns, and open a second terminal to inspect or decide HITL approvals.

---

## Pass 1 Findings — Comprehension Gaps, Undefined Terms, & Ambiguities

### Major

1.  **[Pass 1 — Major]** `docs/designs/aether-os-v6.md` (line 28, `Terminology Glossary`) — **Inherited v5.0 terms listed without definitions or direct links**
    *   **Quote**: `"Inherited v5.0 terms: Elephant / Goldfish, TurnGate, VCM, HITL approval, auth_home, allow_unverified_tool_isolation, format_redacted_summary, guarded_paths, InstanceLock (aetherd.lock), ProviderRegistry, CliFailureClass."`
    *   **Discrepancy Description & Rationale**: A fresh reader cannot tell from this document what `Elephant` vs `Goldfish`, `allow_unverified_tool_isolation`, `guarded_paths`, `format_redacted_summary`, `TurnGate`, `VCM`, `ProviderRegistry`, or `CliFailureClass` mean. Listing them without brief 1-sentence definitions or anchored links to `./aether-os-v5.md` leaves the core security invariants (lines 41–49) unintelligible in isolation. Additionally, `TurnGate` and `ProviderRegistry` are listed in the glossary but never referenced anywhere else in lines `1..484`.

2.  **[Pass 1 — Major]** `docs/designs/aether-os-v6.md` (lines 46, 211–227, 277, `v6.0 Core Invariants` / `2B` / `2D`) — **Contradiction on which overrides suppress default `env` auto-loading**
    *   **Quote**: Line 46: `"`aetherd` default config auto-discovery and `aether daemon start` default env auto-loading are suppressed whenever any isolated override (`--state-dir`, `AETHER_STATE_DIR`, `--socket`, `AETHER_SOCKET`, `--config`, `AETHER_CONFIG`, `--no-config`, `--provider`) is active."` vs. Line 277: `"Default env file ... auto-loaded ONLY when `--env-file`, `--no-config`, `--state-dir`, `AETHER_STATE_DIR`, `--socket`, and `AETHER_SOCKET` are all unset AND the file exists."`
    *   **Discrepancy Description & Rationale**: Line 46 lists 8 overrides (including `--config` and `AETHER_CONFIG`), whereas line 277 lists 6 overrides and omits `--config` and `AETHER_CONFIG`. A reader cannot tell whether `aether daemon start --config /tmp/custom.json` loads the user's host `~/.config/aetheros/env` or suppresses it.

3.  **[Pass 1 — Major]** `docs/designs/aether-os-v6.md` (lines 71, 96, 265, 312, `Goals` / `CUJ 35` / `2C` / `3`) — **`FileConfig` schema is referenced repeatedly but never specified or linked**
    *   **Quote**: `"Validates the assembled JSON against full FileConfig schema rules (matching aetherd/src/config.rs) before touching disk."`
    *   **Discrepancy Description & Rationale**: A naive reader implementing or reviewing `config_edit.rs` or `aether init` cannot verify what JSON structure `config.json` uses (top-level keys, `providers` map format, `cli` nested block, `default_provider` rule when 1 vs >=2 profiles exist) without reading Rust source code.

4.  **[Pass 1 — Major]** `docs/designs/aether-os-v6.md` (line 402, `5B. Interactive Chat Shell`) — **Unspecified behavior when `>= 2` active Elephants exist in interactive TTY**
    *   **Quote**: `"Attach to [AGENT] if given (via resolve_agent; refuse Terminated), else auto-spawn using --preset (default coder if --workspace is set, else chat) or attach to the sole active Elephant if neither --preset nor --workspace is set (spawning a fresh chat Elephant when none exist or in non-TTY multi-agent mode)."`
    *   **Discrepancy Description & Rationale**: The parenthetical covers 0 active Elephants and non-TTY multi-agent mode, leaving interactive TTY mode with `>= 2` active Elephants (and no `[AGENT]`, `--preset`, or `--workspace`) completely undefined (does it prompt to pick an agent, spawn a new one, or fail?).

5.  **[Pass 1 — Major]** `docs/designs/aether-os-v6.md` (lines 417–419, `5B. Interactive Chat Shell`) — **Slash command semantics are listed by name only**
    *   **Quote**: `"/help, /status, /caps, /model <m> [e], /effort <e>, /providers, /topup <n>, /checkpoint <label>, /checkpoints, /rewind <ref>, /compact, /approvals, /approve [id] [note], /deny [id] [note], /history, /audit [n], /switch <agent>, /clear, /quit"`
    *   **Discrepancy Description & Rationale**: Except for `/approve` and `/deny`, the specification omits what each slash command actually does, which RPC it invokes, what defaults it uses (e.g., `/history` limit, `/audit` default `n`, `/compact` strategy, `/topup` `resume_if_preempted` flag, `/switch` event-cursor behavior and `Terminated` refusal), and whether `/model` resets effort when `[e]` is omitted.

6.  **[Pass 1 — Major]** `docs/designs/aether-os-v6.md` (lines 24, 315, `Terminology Glossary` / `3. Pillar 2`) — **`agy` `<parent>/.gemini` convention is under-explained when `--auth-home` is overridden**
    *   **Quote**: Line 24: `"(for agy, <root>/<profile>/.gemini)"`; Line 315: `"DBUS_SESSION_BUS_ADDRESS=disabled: HOME=<parent> <bin> login [--no-browser] (agy, where auth_home is <parent>/.gemini)"`
    *   **Discrepancy Description & Rationale**: The spec does not state what happens if an operator passes `--auth-home /custom/dir` (not ending in `.gemini`) for `agy`, nor why `DBUS_SESSION_BUS_ADDRESS=disabled:` is required for `agy` (presumably to bypass desktop keyring storage).

### Nit

7.  **[Pass 1 — Nit]** `docs/designs/aether-os-v6.md` (lines 262, 315, `2C` / `3`) — **Undefined term: `"Omarchy shims"` / `"non-shim"`**
    *   **Quote**: `"identify installed real claude, codex, agy binaries (skipping Omarchy shims)."`
    *   **Discrepancy Description & Rationale**: Neither "Omarchy shim" nor the criteria distinguishing a shim from a real binary is defined or linked.

8.  **[Pass 1 — Nit]** `docs/designs/aether-os-v6.md` (lines 16, 38, 179, `Overview` / `Core Invariants` / `1. Versioning`) — **Rationale for raising `PROTOCOL_VERSION` from `6` to `7` is unstated**
    *   **Discrepancy Description & Rationale**: The spec emphasizes zero new syscalls, responses, scopes, or error codes, yet bumps `PROTOCOL_VERSION` to `7`. A one-sentence explanation (release-coupled protocol bump and/or `ToolStarted`/`ToolFinished` event detail evolution) would remove confusion.

9.  **[Pass 1 — Nit]** `docs/designs/aether-os-v6.md` (lines 129–130, 136, 312, `CUJ 41` / `CUJ 42` / `3`) — **Undefined `cassette` kind and `[[tool:...]]` / `[[sleep_ms:...]]` deterministic syntax**
    *   **Discrepancy Description & Rationale**: `cassette` appears on line 312 with no definition, and `[[tool:...]]` / `[[sleep_ms:5000]]` appear in CUJ 41 and CUJ 42 without noting they are test-harness directives parsed by the `deterministic` provider.

10. **[Pass 1 — Nit]** `docs/designs/aether-os-v6.md` (lines 109, 316, 327, 363, 410, 412, various sections) — **Project-specific fields and flags introduced without brief glosses**
    *   **Discrepancy Description & Rationale**: `circuit_open`, `last_error_class`, `dropped_before_seq`, `turn_gen`, `args_sha256`, and whether `--net-host` (line 327) is an existing `agent spawn` flag or a new v6.0 flag are not briefly explained for a fresh reader. Also, the differing stopped-daemon exit codes between `aether daemon status` (`1`, line 297) and `aether status` (`4`, line 360) are not explicitly contrasted.

---

# Pass 2 — Critic, Structural, & Style Review (`docs/designs/aether-os-v6.md`, lines `1..484`)

## Summary of Pass 2 Findings

| Severity | Count | Focus Areas |
| :--- | :---: | :--- |
| **Blocker** | **5** | `env` file protection & env-injection/isolation contradiction; `ToolStarted`/`ToolFinished` secret scrubbing gap; `Ctrl+C` `PauseAgent`/`ResumeAgent` turn races; `coder` `Exec` interpreter allowlist vs HITL blindness; symlink/TOCTOU/FIFO bugs in `aether-sandbox` helpers |
| **Major** | **9** | `agy` `provider login` `.gemini`/lock/binary gaps; `allow_unverified_tool_isolation` & Goldfish gating; `daemon stop` wrong-daemon signal risk & `pidfd` TOCTOU; `coder` rollback untested & flag interactions; friendly name spoofing & `Terminated`/approval prefix collisions; `aether chat` event-head truncation & approval races; `TermiosGuard` `SIGINT` terminal corruption; structural hierarchy & unbounded log; promotional style & uncalibrated claims |
| **Nit** | **5** | `claude` default model in `init`; `daemon start` silent idempotency on config change; `provider test --live` provider pinning & fallback masking; `AETHER_LLM_BASE_URL` / offline backup auto-discovery edge case; empty `providers` `{}` behavior |

---

## Blockers

### B-1: `env` file is unprotected from agent access, permits arbitrary env-var injection, and contradicts Invariant #4 on `--config` / `AETHER_CONFIG` isolation
*   **Affected Scope**: `docs/designs/aether-os-v6.md` (lines 46–47 `v6.0 Core Invariants`, lines 234 `2B`, lines 277–279 `2D`, lines 424–425 `6. Security Boundary Analysis & Risks`) — Secret handling, `guarded_paths`, and `aether daemon start`.
*   **Quotes**:
    *   Line 46–47: `"`aetherd` default config auto-discovery and `aether daemon start` default env auto-loading are suppressed whenever any isolated override (`--state-dir`, `AETHER_STATE_DIR`, `--socket`, `AETHER_SOCKET`, `--config`, `AETHER_CONFIG`, `--no-config`, `--provider`) is active. Auto-discovered `config.json` paths remain write-protected in `guarded_paths`."`
    *   Line 277: `"Default env file (`$XDG_CONFIG_HOME/aetheros/env` or `$HOME/.config/aetheros/env`): auto-loaded ONLY when `--env-file`, `--no-config`, `--state-dir`, `AETHER_STATE_DIR`, `--socket`, and `AETHER_SOCKET` are all unset AND the file exists."`
    *   Line 279: `"Strict parser: skips empty lines and `#` comments; splits on first `=`; validates key against `[A-Z_][A-Z0-9_]{0,63}`"`
*   **Finding**:
    1.  **Unprotected `env` file in `aetherd`**: `aether init` and `aether provider add` store raw cloud API keys in the sibling `env` file beside `config.json` (`~/.config/aetheros/env`). While `config.json` is write-protected in `guarded_paths`, the spec **never protects the `env` file** in `aetherd`'s `protected_paths` (read+write denial, like `login_dirs`) or `guarded_paths`. Any agent granted `FsRead` on `~/.config` or `$HOME` can read every cloud API key from `env`, and any agent granted `FsWrite` on `~/.config/aetheros` can overwrite `env` to inject arbitrary environment variables into the next `aether daemon start` (violating `AGENTS.md`: *"If the daemon runs another program outside the agents' sandbox, or reads another file that decides what it runs, add it to `guarded_paths`"* and *"A secret's value must never reach a response..."*).
    2.  **Arbitrary env-var injection**: `load_env_file_strict` accepts any `[A-Z_][A-Z0-9_]{0,63}` key and passes it straight to `spawn_detached_daemon` (`Command::env`). Nothing blocks dangerous loader or daemon-control variables such as `LD_PRELOAD`, `LD_LIBRARY_PATH`, `PATH`, `HOME`, `XDG_CONFIG_HOME`, `AETHER_CONFIG`, `AETHER_STATE_DIR`, or `AETHER_SOCKET`.
    3.  **Direct isolation contradiction**: Line 277 omits `--config` and `AETHER_CONFIG` from the default `env` auto-load suppression list (contradicting Invariant #4 on line 46). Running `aether daemon start --config /tmp/isolated.json` would silently inject the operator's host `~/.config/aetheros/env` keys into an isolated daemon.
*   **Recommendation**:
    1.  In `aetherd/src/daemon/mod.rs`, add the sibling `env` file of `config_path` (and the default `$XDG_CONFIG_HOME/aetheros/env` when `config_path` is active) to read+write protection (`protect_login_dirs` / `protected_paths`) so no agent capability can read or write it.
    2.  In `load_env_file_strict`, reject dangerous loader/control keys (`LD_*`, `PATH`, `IFS`, `ENV`, `BASH_ENV`, `HOME`, `XDG_*`, `AETHER_CONFIG`, `AETHER_STATE_DIR`, `AETHER_SOCKET`, `AETHER_AUDIT_HMAC_KEY`), or allowlist only keys referenced by `api_key_env` in the target `config.json` plus `AETHER_LLM_*`.
    3.  Align line 277 with Invariant #4 so default `env` auto-loading is ALSO suppressed whenever `--config` or `AETHER_CONFIG` is set.

### B-2: `ToolStarted` / `ToolFinished` secret-safety proof is unsound (`format_redacted_summary` does not scrub registered secrets before truncation) and event ordering vs. HITL approval is ambiguous
*   **Affected Scope**: `docs/designs/aether-os-v6.md` (line 49 `v6.0 Core Invariants`, lines 129–131 `CUJ 41`, lines 382–390 `5A. Redacted Real-Time Tool Progress Events`, line 428 `6. Security Boundary Analysis & Risks`) — Daemon tool execution & secret scrubbing.
*   **Quotes**:
    *   Line 384–385: `"After cap resolution and `build_canon_summary_args`, compute `summary = super::approval::format_redacted_summary(tool_name, &canon_summary_args)` ... Record `KernelEvent` `"ToolStarted"` with detail `{ "tool": tool_name, "call_id": call_id, "summary": summary }`"`
    *   Line 390: `"Secret safety proof: `format_redacted_summary` is an allowlist capped at `512` bytes that emits only paths, byte sizes, counts, HTTP method + host/path (no query, fragment, headers, or body), and secret names (never values). Neither raw `args`, nor `tool_output`, nor raw error messages ever enter `ToolStarted` or `ToolFinished`."`
*   **Finding**:
    1.  **Missing scrub-before-truncate**: In `crates/aetherd/src/daemon/approval.rs:141-294`, `format_redacted_summary` interpolates model-controlled strings (`rel_path` in `fs_read`/`fs_write`, `parsed.path()` in `http_fetch`, `path` in `semfs_index`, `bin` in `exec`) and truncates at `512` bytes via `clamp_summary` **without calling `scrub_secret_text` against registered secrets**. `Kernel::record_event` does not scrub either. This violates `AGENTS.md`: *"A secret's value must never reach a response, the audit log, an event, a log line, an approval summary, Debug output, a prompt or a command line. Scrub text before truncating it, or a secret cut in half gets through."* If a registered secret value appears inside a `rel_path` or URL path segment (e.g., crafted by prompt injection or copied from a redirect), it reaches `ToolStarted`, `ToolFinished`, and `ApprovalRequested` unscrubbed—and `clamp_summary(512)` can bisect it so downstream scrubbing would miss it.
    2.  **CUJ 41 does not prove registered-secret scrubbing**: CUJ 41 (line 130) registers `tok_secret_value_12345678` but only passes `"content_utf8":"secret-body-text"` (which never contains `tok_secret_value_12345678`), leaving the registered-secret path completely untested.
    3.  **Ambiguous ordering & timing around HITL approval and early failures**: Line 384 places `ToolStarted` immediately after `build_canon_summary_args`, which is **before** `request_and_wait_approval`. If emitted before approval, `duration_ms` in `ToolFinished` includes the up-to-60 s human wait time, and a denied/expired tool that never executed is still reported as `ToolStarted` -> `ToolFinished`. Furthermore, `run_ask_tool` has ~20 early `return format_tool_error(...)` exits before and during `build_canon_summary_args` and HITL wait; the spec must state whether `ToolStarted` fires only once execution is authorized (after HITL approval) or wraps early denials too.
*   **Recommendation**:
    1.  Scrub `format_redacted_summary` output against all registered secret values using `aether_kernel::secret::scrub_secret_text` **before** clamping to `512` bytes (applying the fix uniformly to `ToolStarted`, `ToolFinished`, and `ApprovalRequested`).
    2.  Strengthen CUJ 41 to embed `tok_secret_value_12345678` inside both `content_utf8` and a tool path/URL argument and assert it is absent from all `KernelEvent` records.
    3.  Specify exact event timing: emit `ToolStarted` with `summary` before HITL wait if desired for UI visibility, OR measure `t0` / emit `ToolStarted` after `request_and_wait_approval` returns `Approved` (and explicitly document the behavior for denied/expired/invalid-arg tool calls).

### B-3: `Ctrl+C` turn-only cancellation in `aether chat` (`PauseAgent` -> await -> `ResumeAgent`) has fatal concurrency and state-corruption races
*   **Affected Scope**: `docs/designs/aether-os-v6.md` (lines 134–136 `CUJ 42`, lines 413 `5B. Interactive Chat Shell`) — Interactive turn cancellation.
*   **Quote**:
    *   Line 413: `"On `Ctrl+C` (`tokio::signal::ctrl_c()`) during an active turn: sends `PauseAgent(active_agent_id)` to cancel the turn cleanly, awaits `ask_handle` (bounded `5 s`), checks agent state and calls `ResumeAgent(active_agent_id)` if `Paused`, prints `"Turn cancelled. Agent is ready."`, and returns to the chat prompt without exiting the shell."`
*   **Finding**:
    1.  **Race against normal turn completion**: If the `Ask` turn completes and transitions back to `Ready` milliseconds before `PauseAgent` reaches `aetherd`, `PauseAgent` succeeds on the now-`Ready` agent (transitioning `Ready -> Paused`). `ask_handle` then returns `Ok(AskResult { outcome: Completed, answer: Some(...) })`, yet the spec unconditionally treats the turn as cancelled—dropping the completed assistant answer and printing `"Turn cancelled. Agent is ready."`
    2.  **Race against `TurnGate`-queued turns (`AgentNotReady`)**: If `Ask` is still waiting in `TurnGate` (agent state is still `Ready`, before entering `Inferring`), `PauseAgent` transitions the agent to `Paused` before `Ask` acquires its permit. `Ask` then returns `Err(ErrorCode::AgentNotReady)`, not `Ok(AskOutcome::Cancelled)`. The spec does not handle `AgentNotReady` as an expected cancellation outcome.
    3.  **Premature `ResumeAgent` on `5 s` timeout**: A sandboxed CLI turn takes up to `2 s` grace + `SIGKILL` + pidfd wait + `systemctl` scope teardown + `PauseAgent`'s `load_all()`/`persist_pause_agent` (easily exceeding `5 s` under load or on 2-core CI). If the `5 s` await times out and `aether chat` calls `ResumeAgent` (or returns to the prompt) while the daemon's `Ask` handler is still unwinding, the agent becomes `Ready` concurrently with the previous turn's cleanup, causing the user's next prompt to collide with the unwinding turn.
    4.  **Unspecified interaction with an open inline HITL approval card**: If `Ctrl+C` fires while `read_single_key_tty` (TTY mode) or the approval sub-loop (`Plain` mode) is waiting on `ApprovalRequested`, the spec does not specify setting `cancel_flag` to exit `read_single_key_tty` before issuing `PauseAgent`, nor discarding the cancelled card.
*   **Recommendation**: Define the exact cancellation state machine in Section 5B:
    1.  On `Ctrl+C` during a turn: set `approval_cancel_flag = true`, call `PauseAgent` (tolerating `InvalidTransition` if already `Paused`/`Preempted`/`Terminated`), and await `ask_handle` with a longer bound (e.g., `15 s`) while keeping `ctrl_c` responsive for a second `Ctrl+C` force-abort.
    2.  Inspect `ask_handle`'s result: if `Ok(AskResult { outcome: Completed, .. })`, **still print the answer** before resuming from `Paused`; treat `Ok(AskOutcome::Cancelled)` and `Err(ErrorCode::AgentNotReady)` as cancelled.
    3.  If `ask_handle` times out before finishing, **do NOT call `ResumeAgent`** and do not accept another prompt until `InspectAgent` confirms the agent is no longer `Inferring` or `WaitingTool` (report the stuck state and let the operator wait or `/quit`).

### B-4: `coder` preset `Exec` allowlist permits arbitrary code/shell-equivalent execution over `rw=[ws]` while HITL summaries hide all arguments
*   **Affected Scope**: `docs/designs/aether-os-v6.md` (line 44 `v6.0 Core Invariants`, lines 110–113 `CUJ 38`, lines 326, 331 `4A. Deterministic Client-Side Capability Presets`, line 429 `6. Security Boundary Analysis & Risks`) — Capability preset containment & HITL approval visibility.
*   **Quotes**:
    *   Line 44: `"`coder` preset enables `require_approval = true` on `FsWrite` and `Exec` by default (opt-out only via explicit `--no-approval`) and excludes shell binaries from its default `Exec.allowed_bins`."`
    *   Line 331: `"Probes and canonicalizes existing regular executable binaries from `["/usr/bin/git", "/usr/bin/cargo", "/usr/bin/rustc", "/usr/bin/python3", "/usr/bin/make", "/usr/bin/grep", "/usr/bin/rg", "/usr/bin/find", "/usr/bin/ls", "/usr/bin/cat", "/usr/bin/head", "/usr/bin/tail", "/usr/bin/diff", "/usr/bin/wc"]`. Intentionally excludes `/usr/bin/sh` and `/usr/bin/bash` from the default allowlist."`
*   **Finding**:
    1.  **False security boundary**: Including `/usr/bin/python3` (`python3 -c ...`), `/usr/bin/make` (runs `/bin/sh` recipes from a workspace `Makefile`, which `coder` can write via `FsWrite`), `/usr/bin/cargo` (`build.rs`), `/usr/bin/git` (`-c core.sshCommand=...` / hooks), and `/usr/bin/find` (`-exec`) grants full arbitrary code execution inside the `bwrap` sandbox over `rw=[ws]`. Claiming shell exclusion as a security mitigation in Invariant #4 and the Risk Table (line 429) overstates the actual boundary.
    2.  **HITL approver blindness on `Exec`**: Per `approval.rs:172-186`, `format_redacted_summary("exec", ...)` renders only `exec bin=/usr/bin/python3 argc=2`—**never showing `args`**. An operator approving an inline HITL card in `aether chat` cannot distinguish `python3 -m pytest` from `python3 -c "import shutil; shutil.rmtree('.')"` or `git status` from `git reset --hard`. With `--no-approval`, a prompt-injected `coder` can execute arbitrary Python/Make code silently across the workspace.
    3.  **Non-portable hardcoded `/usr/bin/cargo` & `/usr/bin/rustc` + zero-binary edge case**: On `rustup` hosts, `cargo`/`rustc` reside in `~/.cargo/bin`, not `/usr/bin`, so probing `/usr/bin/cargo` silently omits Rust tooling; conversely, if zero binaries in the list exist on a minimal host, `Exec { allowed_bins: [] }` behavior is unspecified.
*   **Recommendation**:
    1.  State the real containment boundary accurately in Invariant #4 and Section 6: `bwrap` (PID/mount/IPC/net namespaces, no network, `rw=[ws]` only, seccomp, cgroups) contains workspace execution, while `python3`/`make`/`cargo`/`git`/`find` CAN run arbitrary code inside `ws`, and HITL `exec` cards intentionally show only `bin` and `argc` (not arguments).
    2.  Consider either splitting read-only inspection binaries (`git`, `grep`, `rg`, `ls`, `cat`, `head`, `tail`, `diff`, `wc`) from interpreter/build tools (`python3`, `make`, `cargo`, `rustc`) behind an opt-in flag, or explicitly warning operators when `--preset coder` (especially with `--no-approval`) is used.
    3.  Specify fail-closed behavior if the probed `CODER_DEFAULT_BINS` list is empty (omit `Exec` with a warning or fail with an actionable error).

### B-5: Symlink/TOCTOU and FIFO-blocking vulnerabilities in `aether-sandbox` private file helpers (`read_owned_private_file`, `open_log_file_0600_append`, `ensure_private_dir_0700`)
*   **Affected Scope**: `docs/designs/aether-os-v6.md` (lines 195–199 `2A. Safe OS, File, & TTY Primitives`, line 424 `6. Security Boundary Analysis & Risks`) — Linux confinement primitives.
*   **Quotes**:
    *   Line 196: `"`ensure_private_dir_0700(path: &Path)`: validates `path` is absolute with no `..`, ensures parent directories exist, refuses if `path` is a symlink, creates `path` with mode `0o700` if absent, and verifies ownership (`uid == geteuid()`), directory type, symlink-free resolution, and mode (`mode & 0o077 == 0`) via `validate_dir_0700_owned`."`
    *   Line 197: `"`read_owned_private_file(...)`: opens with `open_regular_file_nofollow` (`O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, `S_ISREG`), verifies `uid == geteuid()`, checks mode..."`
    *   Line 199: `"`open_log_file_0600_append(path: &Path)`: opens `path` with `O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC` mode `0o600`, verifies `fstat` is `S_ISREG` and `uid == geteuid()`, enforces `fchmod(fd, 0o600)`, and returns `File`."`
*   **Finding**:
    1.  **Parent-directory symlink traversal in `read_owned_private_file` and `open_log_file_0600_append`**: `open_regular_file_nofollow` uses `libc::open` with `O_NOFOLLOW`, which rejects a symlink ONLY on the final path component—NOT on parent directories (e.g., if `~/.config/aetheros` or `<state_dir>` is a symlink). By contrast, `write_private_file_0600_atomic` (line 198) uses `open_confined_dir` (`openat2` with `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`). Consequently, reads and log opens silently traverse symlinked parent directories that writes reject.
    2.  **FIFO hang (DoS) in `open_log_file_0600_append`**: Line 199 omits `O_NONBLOCK` from `O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC`. Opening a FIFO with `O_WRONLY` without `O_NONBLOCK` blocks indefinitely in `open(2)` before `fstat` can ever inspect `S_ISREG` (unlike `open_regular_file_nofollow`, which explicitly sets `O_NONBLOCK`).
    3.  **`0755` intermediate directories in `ensure_private_dir_0700`**: Unlike `aetherd` (which sets `umask(0o077)` at startup), `aether-cli` runs under the user's default umask (`0022`). Creating missing parent directories (e.g., `~/.config/aetheros` or `~/.local/share/aetheros/logins/<profile>` for `agy`'s `<parent>/.gemini`) with standard `create_dir_all` creates those intermediate directories with mode `0755`! For `agy`, `provider login` sets `HOME=<parent>`, so anything `agy` writes into `$HOME` outside `.gemini` lands in a world-readable `0755` directory.
*   **Recommendation**:
    1.  Have `read_owned_private_file`, `open_log_file_0600_append`, and `probe_lock_file` open the parent via `open_confined_dir(parent)` and open the leaf via `openat2(parent_fd, file_name, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS)`.
    2.  Open the log file with `O_NONBLOCK` (or `O_RDWR | O_NONBLOCK`? Wait: `O_WRONLY | O_NONBLOCK` returns `ENXIO` immediately on a readerless FIFO, which maps cleanly to `NonRegularFile` without blocking!), verify `fstat` confirms `S_ISREG` and `uid == euid` BEFORE calling `fchmod(fd, 0o600)`, and clear `O_NONBLOCK` via `fcntl(F_SETFL)` on the regular file fd before returning.
    3.  In `ensure_private_dir_0700`, create missing AetherOS-owned ancestor directories with `DirBuilderExt::mode(0o700)` (or explicitly enforce `0700` on `<parent>` for `agy`'s `.gemini`), without traversing symlinks.

---

## Majors

### M-1: `provider login` lacks `.gemini` suffix enforcement for `agy`, omits `AuthDirLock`, and weakens binary validation compared to `aetherd`
*   **Affected Scope**: `docs/designs/aether-os-v6.md` (line 24 `Terminology Glossary`, line 315 `3. Pillar 2 — Guided Cloud & CLI Provider Setup`) — CLI provider login containment.
*   **Quote**: `"Validates `binary` (regular executable, `mode & 0o022 == 0`, non-shim) and `auth_home` (absolute, disjoint from `$HOME`, `state_dir`, `/`, `/etc`, `/var`, `/usr`, `/tmp`, symlinks). Creates `0700` `auth_home` via `ensure_private_dir_0700`. Runs exact vendor command with inherited TTY: ... `DBUS_SESSION_BUS_ADDRESS=disabled: HOME=<parent> <bin> login [--no-browser]` (`agy`, where `auth_home` is `<parent>/.gemini`)."`
*   **Finding**:
    1.  If a profile's `auth_home` for `agy` does not end in `.gemini` (e.g., `/data/logins/agy-sub`), taking `auth_home.parent()` sets `HOME=/data/logins`, writing credentials to `/data/logins/.gemini` (outside `auth_home` and potentially colliding with other profiles).
    2.  `provider login` executes `<bin>` **unsandboxed** with the operator's TTY, yet its binary validation omits owner checking (`uid == 0 || uid == euid`, as `aether_sandbox::cli_bwrap::validate_cli_executable` checks) and omits verifying that `binary` is not inside `auth_home` (which `provider test` checks on line 316 and `aetherd`'s `guarded_paths` enforces, but `provider login` omits).
    3.  `provider login` does not acquire `AuthDirLock::try_lock_path_0700` on `auth_home`. Running `provider login` while `aetherd` has an active CLI turn on the same profile causes concurrent credential refresh/corruption.
*   **Recommendation**: Require `auth_home.file_name() == Some(".gemini")` for `agy` (and validate `<parent>` with `ensure_private_dir_0700` + disjointness from `$HOME` and other `auth_home`s); reuse `validate_cli_executable` and reject `binary` overlapping any `auth_home`; acquire `AuthDirLock::try_lock_path_0700` (failing closed if contended) for the duration of `provider login`.

### M-2: `allow_unverified_tool_isolation` behavior on `codex` / `claude` / `custom` and Goldfish gating are underspecified (and `--args` is missing from `aether init`)
*   **Affected Scope**: `docs/designs/aether-os-v6.md` (line 43 `v6.0 Core Invariants`, lines 244–251 `2C. aether init`, line 312 `3. Pillar 2`) — Provider isolation & Goldfish policy.
*   **Quotes**:
    *   Line 43: `"`allow_unverified_tool_isolation` is never silently enabled for `agy` or `custom`."`
    *   Line 244, 247: `"--preset <claude|codex|agy|custom>"`, `"--allow-unverified-tool-isolation | Explicit opt-in required for `agy` and `custom` in non-interactive mode"`
*   **Finding**:
    1.  In `aetherd/src/config.rs:347-349`, `codex` defaults `allow_unverified_tool_isolation` to `true`, which blocks all `Goldfish` (`--preset reviewer`) agents from using `codex` (even as a fallback). Neither `aether init` nor `aether provider add` states what value it writes for `codex` or warns the operator about the Goldfish restriction.
    2.  The CLI does not forbid passing `--allow-unverified-tool-isolation` with `--preset claude` (or non-CLI kinds), which would silently lock `Goldfish` agents out of `claude`.
    3.  `aether init` lists `--preset custom` (line 244) but omits `--args` from its flag table (lines 238–258), making `aether init --non-interactive --mode cli --preset custom` unusable unless `--args` is added or `custom` is excluded from `init`.
*   **Recommendation**: Reject `--allow-unverified-tool-isolation` on `claude` and non-CLI kinds; print a concise Goldfish-ineligibility note when configuring `codex`, `agy`, or `custom`; add `--args` to `aether init` (or restrict `init --mode cli` to `claude|codex|agy` and direct `custom` to `provider add`).

### M-3: `aether daemon start | stop | status` mishandles custom `--socket` locks, config-defined `state_dir`/`socket_path`, log-tail boundaries, and `kill(2)` PID-reuse races
*   **Affected Scope**: `docs/designs/aether-os-v6.md` (lines 204–207 `2A`, lines 275–298 `2D`, line 426 `6. Security Boundary Analysis & Risks`, line 465 `Alternative E`) — Daemon lifecycle control.
*   **Quotes**:
    *   Line 207: `"`signal_verified_daemon(pid: u32, force_kill: bool)`: re-verifies `/proc/<pid>/comm == "aetherd"` and matching effective UID immediately before calling `libc::kill(pid as i32, SIGTERM or SIGKILL)`"`
    *   Line 289–293: `"polls `probe_lock_file(<state_dir>/aetherd.lock)` ... `Held { pid: Some(p), verified_aetherd: true }` -> if `--force` ... calls `signal_verified_daemon(p, false)`"`
*   **Finding**:
    1.  **Wrong-daemon signaling with custom `--socket`**: When `--socket` resides outside `state_dir`, `aetherd` acquires both `<state_dir>/aetherd.lock` and `<socket_path>.lock` (`aetherd/src/daemon/mod.rs:475-478`). If an operator runs `aether --socket /tmp/test/a.sock daemon stop --force` without `--state-dir`, `daemon_ctl` probes the *default* `$XDG_STATE_HOME/aetheros/aetherd.lock`—which may belong to the user's real host `aetherd`—and **kills the wrong daemon**.
    2.  **Config-defined `state_dir`/`socket_path` ignored**: `FileConfig` supports `"state_dir"` and `"socket_path"` (`aetherd/src/config.rs:117-118`). If `aether daemon start --config /tmp/c.json` is run and `c.json` overrides `state_dir` or `socket_path`, `daemon_ctl` polls `Ping` on the default socket and writes `aetherd.log` into the wrong directory.
    3.  **PID-reuse TOCTOU in `signal_verified_daemon`**: Reading `/proc/<pid>/comm` and then calling `libc::kill(pid, sig)` retains a race window if `pid` exits and is recycled between the two syscalls (contradicting Alternative E's claim `"is race-free"`). `aether-sandbox/src/process.rs:351-379` already uses `SYS_pidfd_open` + `SYS_pidfd_send_signal` for race-free signaling.
    4.  **Stale log tail**: Opening `aetherd.log` with `O_APPEND` and printing the last 4 KiB on early exit can print logs from an earlier daemon run instead of the failed launch.
*   **Recommendation**:
    1.  When `--socket` is set without `--state-dir`, probe `<socket_path>.lock` (not the default `state_dir`'s `aetherd.lock`); when both are set, probe both locks.
    2.  Parse `state_dir` and `socket_path` from the resolved `config.json` (when not overridden by CLI/env) before computing readiness socket, lock path, and log path.
    3.  Implement `signal_verified_daemon` using `SYS_pidfd_open(pid, 0)` -> verify `/proc/<pid>/comm == "aetherd"` and `Uid` -> `SYS_pidfd_send_signal(pidfd, sig)` (identical to `SandboxInit` in `process.rs`).
    4.  Record the log file's byte length before spawning `aetherd` and read only bytes written after that offset (clamped to `<= 4 KiB`) on early exit.

### M-4: `coder` preset rollback is untested by CUJ 38e, and interactions with extra flags and symlinked `--workspace` are underspecified
*   **Affected Scope**: `docs/designs/aether-os-v6.md` (lines 110–113 `CUJ 38`, lines 320–334 `4A. Deterministic Client-Side Capability Presets`) — Presets & rollback.
*   **Quotes**:
    *   Line 111–112: `"(e) `--preset coder --workspace <STATE_DIR>` ... (e) fails closed and leaves zero orphaned agents in `ListAgents`"`
    *   Line 330: `"If either `CapGrant` fails (e.g., workspace overlaps a write-protected config/binary or `state_dir`), `aether-cli` immediately calls `KillAgent` on the newly created agent and returns the original error"`
    *   Line 333: `"`--workspace <DIR>` is canonicalized client-side (`fs::canonicalize`) so relative paths like `--workspace .` resolve cleanly"`
*   **Finding**:
    1.  **CUJ 38e never exercises `CapGrant` -> `KillAgent` rollback**: `SpawnAgent` for `coder` includes `FsRead(<STATE_DIR>)`, which fails inside `SpawnAgent` itself before any agent is created. To actually exercise the follow-up `CapGrant(FsWrite)` failure + `KillAgent` rollback, `<WS>` must allow `FsRead` while forbidding `FsWrite` (e.g., a directory containing `aetherd`'s write-protected `config.json` or a guarded binary).
    2.  **Unspecified flag precedence and merging**: The spec does not define whether explicit `--token-budget` / `--max-context` override preset defaults, whether additional `ScopeFlags` (`--fs-read`, `--net-host`, `--fs-write`) merge with a preset (and fail closed on `--preset reviewer`), or that `--preset coder --require-approval` puts all 5 scopes (including `Infer`, `FsRead`, `SemFsQuery`) into a single `SpawnAgent(require_approval=true)` call.
    3.  **Symlink-following `--workspace`**: `fs::canonicalize` silently resolves symlinks on the client, whereas raw `--fs-read` / `--fs-write` reject symlinks in `aetherd`. That behavioral divergence should be explicitly documented (or check `symlink_metadata` first if symlinked workspaces should be refused).
*   **Recommendation**: Update CUJ 38e to test a write-protected (readable) directory containing `config.json` so the `SpawnAgent` -> failed `CapGrant(FsWrite)` -> `KillAgent` rollback is actually covered; explicitly document `--token-budget`/`--max-context` override precedence, `ScopeFlags` merging rules, `--require-approval` behavior on `coder`, and `--workspace` symlink resolution.

### M-5: Friendly target resolution (`resolve.rs`) is vulnerable to name-over-UUID-prefix spoofing, `Terminated` agent shadowing, and historical approval prefix collisions
*   **Affected Scope**: `docs/designs/aether-os-v6.md` (lines 116–119 `CUJ 39`, lines 336–354 `4B. Client-Side Friendly Target Resolution`) — Client-side target resolution.
*   **Quotes**:
    *   Line 341–344: `"match in strict order: 1. Exact name match (`agent.name == raw`): 1 match -> return; `> 1` matches -> fail closed ... 2. Hex UUID prefix match (`raw.len() >= 4`...)"`
    *   Line 348: `"query `ApprovalList { agent_id: None, status: None }`, fail closed on 0 (`NotFound`) or `> 1` (`InvalidRequest` with candidate list)."`
*   **Finding**:
    1.  **Exact-name shadowing of UUID prefixes (spoofing)**: Because exact name match short-circuits before hex prefix matching, an agent (e.g., a delegated child with a model-chosen name) named `deadbeef` silently hijacks `aether agent kill deadbeef` even when another agent has UUID `deadbeef-...`! The same shadowing applies to `resolve_checkpoint` if a checkpoint label equals another checkpoint's 4+ hex prefix.
    2.  **Unpruned `Terminated` agents break name reuse**: `ListAgents` includes `Terminated` agents until `aether agent prune` runs. Killing `coder` and spawning a new `coder` causes every subsequent `aether ask coder ...` or `aether agent inspect coder` to fail closed as ambiguous until pruned, with no mention or guidance in the spec.
    3.  **Historical approval collisions in `resolve_approval`**: Querying `ApprovalList { status: None }` includes every historical `Approved`, `Denied`, `Expired`, and `Cancelled` approval. With 4-hex-char prefixes (`65,536` buckets), collisions become common after a few hundred approvals, breaking `aether approval approve <4-hex>`.
*   **Recommendation**:
    1.  Evaluate BOTH exact name/label matches AND `>= 4`-char hex UUID prefix matches across the list and take the deduplicated union of matched IDs; if `union.len() > 1`, fail closed as ambiguous listing all candidates (preventing name-to-prefix spoofing).
    2.  Explicitly specify `Terminated` agent handling (either include them and state in the ambiguity error that `aether agent prune` clears terminated duplicates, or document exact disambiguation rules).
    3.  For `approval approve` and `approval deny`, pass `status: Some(ApprovalStatus::Pending)` in `resolve_approval` so historical decided approvals never collide with pending approval prefixes.

### M-6: `aether chat` event-head snapshot misses events past 256, `dropped_before_seq` can silently drop HITL approval cards, and `Plain` mode approval races can misroute input as prompts
*   **Affected Scope**: `docs/designs/aether-os-v6.md` (lines 128–131 `CUJ 41`, lines 403–415 `5B. Interactive Chat Shell`) — Interactive chat event loop & inline HITL approvals.
*   **Quotes**:
    *   Line 403: `"Snapshot current event head (`SubscribeEvents { after_seq: 0, limit: Some(256), wait_ms: Some(0) }`) and set `after_seq` to the latest sequence number so pre-session events are not replayed."`
    *   Line 405: `"In `Plain` / non-TTY mode: one persistent stdin reader thread owns a single `BufReader<Stdin>` and forwards lines over a `tokio::sync::mpsc` channel. Both idle prompts and inline approval inputs read from this single channel"`
    *   Line 412: `"External resolution or expiry (`ApprovalDecided`) exits the card cleanly."`
*   **Finding**:
    1.  **Broken event-head snapshot past 256 events**: `SubscribeEvents` returns events oldest-first up to `limit` (`256`). On a daemon with `> 256` buffered events, a single `after_seq: 0, limit: 256` call stops at the 256th oldest event rather than the tail, causing `aether chat` to replay stale pre-session events (including historical `ApprovalRequested` events!) on turn 1.
    2.  **Silent approval loss on `dropped_before_seq`**: If the daemon's event ring buffer overflows during an active turn and `dropped_before_seq` skips over an `ApprovalRequested` event, `aether chat` never renders the approval card and the turn stalls silently for `60 s` until timeout.
    3.  **Multi-approval / expiry matching & `Plain` mode prompt misrouting**: The card handler must match `ApprovalDecided` strictly by `approval_id == active_approval_id` (not any `ApprovalDecided` for the agent). In `Plain` mode, if a piped script sends `"prompt\na\n/quit\n"` and the approval expires or fails before the card opens, `"a"` remains in the stdin channel and gets submitted as a user prompt to the model; the spec should note this limitation or support explicit `/approve` in scripted workflows.
*   **Recommendation**:
    1.  Loop `SubscribeEvents { after_seq, limit: Some(256), wait_ms: Some(0) }` (advancing `after_seq` by `dropped_before_seq` and `events.last().seq`) until `events.is_empty()` to reach the true event head.
    2.  Whenever `dropped_before_seq` advances during an active turn, call `ApprovalList { agent_id: Some(active_agent_id), status: Some(Pending) }` and render any unshown pending approval card.
    3.  Key active inline approval cards by `approval_id` and exit the card only when `ApprovalDecided` matches that `approval_id` (or the turn ends).

### M-7: `TermiosGuard` `Drop` does not run on `SIGINT` during `read_secret_line_tty`, leaving the operator's terminal with `ECHO` disabled
*   **Affected Scope**: `docs/designs/aether-os-v6.md` (lines 191–192 `2A. Safe OS, File, & TTY Primitives`, line 431 `6. Security Boundary Analysis & Risks`) — TTY restoration safety.
*   **Quotes**:
    *   Line 191–192: `"`TermiosGuard`: internal RAII struct saving `libc::termios` via `tcgetattr` and restoring it via `tcsetattr(..., TCSANOW, &orig)` unconditionally in `Drop`. `read_secret_line_tty`: ... installs `TermiosGuard` clearing `ECHO`, reads one line from stdin..."`
    *   Line 431: `"Terminal left in raw/no-echo mode after panic or `Ctrl+C` | Unusable user terminal | `TermiosGuard` restores saved `termios` unconditionally in `Drop`"`
*   **Finding**: On Linux, the default `SIGINT` disposition terminates the process immediately **without unwinding or running Rust `Drop` implementations**. While `aether chat` registers `tokio::signal::ctrl_c()`, `aether init` and `aether provider add --api-key-prompt` call blocking `read_secret_line_tty` without a `SIGINT` handler. Pressing `Ctrl+C` at the API-key prompt kills `aether` immediately and leaves `ECHO` permanently disabled in the user's terminal—directly falsifying Risk Table row 8.
*   **Recommendation**: Either run `read_secret_line_tty` with an active `SIGINT` handler (e.g., polling `STDIN_FILENO` with `cancel: &AtomicBool` set by `tokio::signal::ctrl_c()`—just like `read_single_key_tty`—or installing an async-signal-safe `SIGINT` flag via `sigaction` without `SA_RESTART` so `read(2)` returns `EINTR`, drops `TermiosGuard`, and exits cleanly with `130`).

### M-8: Structural standard violations (`feature-spec-standard.md` & Markdown hierarchy) and internal symbol drift
*   **Affected Scope**: `docs/designs/aether-os-v6.md` (lines 167–168 vs 204–207 `Technical Plan`, line 285 `2D`, lines 467–484 `Non-Functional Requirements` / `Additional Resources` / `Future Improvements`).
*   **Finding**:
    1.  **Heading hierarchy violation**: Line 467 is `## Non-Functional Requirements`, followed by a horizontal rule (`---`, line 473) and then `### Additional Resources` (line 475) and `### Future Improvements` (line 481). Because they use H3 instead of H2, they are structurally nested inside `Non-Functional Requirements` despite the section divider.
    2.  **Missing operational/storage limit (`Risks & Limits`)**: `aether daemon start` opens `<state_dir>/aetherd.log` with `O_APPEND` (line 285) with no log rotation, truncation, or size cap—leaving an undocumented disk-exhaustion limit (important because `AGENTS.md` treats full-disk failures as an active operational concern). Similarly, `Non-Functional Requirements` omits file-size limits (`256 KiB` config, `64 KiB` env) and event-buffer bounds.
    3.  **Internal symbol drift**: The ASCII architecture diagram (lines 167–168) lists `probe_lock_file_pid` and `signal_verified_daemon_pid`, while Section 2A (lines 204, 207) defines them as `probe_lock_file` and `signal_verified_daemon`.
*   **Recommendation**: Promote `### Additional Resources` and `### Future Improvements` to H2 (`##`), document `aetherd.log` non-rotation / size limits in `Risks` and `Non-Functional Requirements`, and align the function names in the diagram with Section 2A.

### M-9: Style & claim-calibration violations (`style.md`) — promotional adjectives, filler adverbs, and uncalibrated claims
*   **Affected Scope**: `docs/designs/aether-os-v6.md` (lines 1, 14, 24, 25, 55, 60, 102, 112, 118, 136, 333, 389, 406, 412, 413, 465, 468).
*   **Finding**:
    *   **Promotional / subjective adjectives**: `"User-Friendly Abstraction Layer"` (line 1), `"Ergonomic Presets"` (line 14), `"sensible token budgets"` (line 25), `"OS-grade containment"` (line 55), `"generous budgets"` (line 112), `"100% backward compatibility"` (line 389). Replace with objective, factual wording (e.g., `"Capability Presets"`, exact numeric budgets, `"process, filesystem, and capability containment"`, `"backward compatibility"`).
    *   **Uncalibrated claims (`CALIBRATE` / `DROP`)**:
        *   Line 465 (`Alternative E`): `"probing `flock` on `aetherd.lock` ... plus verifying `/proc/<pid>/comm` and UID is race-free"` — **CALIBRATE** (false as written; `/proc` + `kill(2)` is NOT race-free without `pidfd_open` + `pidfd_send_signal`, see M-3).
        *   Line 24 (`Terminology Glossary`): `"`${XDG_DATA_HOME:-$HOME/.local/share}/aetheros/logins/<profile>` ... guaranteed disjoint from `$HOME`, `state_dir`..."` — **CALIBRATE** (only disjoint if `XDG_DATA_HOME` itself does not point inside `state_dir` or equal `$HOME`; must say `"validated disjoint"` rather than `"guaranteed disjoint"`).
        *   Line 468 (`Non-Functional Requirements`): `"(typical startup < 300 ms)"` — **CALIBRATE / DROP** (unverified performance claim; frame as a target or remove).
    *   **Repeated filler adverb**: `"cleanly"` appears 10+ times across lines `1..484` (lines 60, 102, 118, 136, 333, 406, 412, 413) instead of stating observable postconditions.

---

## Nits

### N-1: Default model for `claude` CLI preset in `aether init --non-interactive` is unspecified
*   **Affected Scope**: `docs/designs/aether-os-v6.md` (line 250, `2C. aether init`).
*   **Quote**: `"--model <MODEL> | Override default model (required for `--vendor custom` and `codex`/`agy`/`custom` CLI)"`
*   **Finding & Recommendation**: This implies `--preset claude` has a built-in default model when `--model` is omitted, but the default model string is never stated in the spec. State the exact default model (e.g., `sonnet`) explicitly.

### N-2: `aether daemon start` silent idempotency on an already-running daemon can hide config changes
*   **Affected Scope**: `docs/designs/aether-os-v6.md` (line 282, `2D. aether daemon start | stop | status | restart`).
*   **Quote**: `"Pre-checks `Ping`: if already running, prints status and returns exit `0` (idempotent)."`
*   **Finding & Recommendation**: If the operator passes `--config new.json` or edits `config.json` and runs `aether daemon start`, returning exit `0` without noting that the existing process was left unchanged can mislead them. Print an explicit notice suggesting `aether daemon restart` when already running (especially if `--config`, `--env-file`, or `--no-config` was passed).

### N-3: `provider test <NAME> --live` does not specify how it targets `<NAME>` or detects fallback masking
*   **Affected Scope**: `docs/designs/aether-os-v6.md` (line 316, `3. Pillar 2 — Guided Cloud & CLI Provider Setup`).
*   **Quote**: `"Opt-in `--live` spawns a minimal temporary probe Elephant through `aetherd` (`Infer(max_tokens=32)`, budget `16_000` for CLI else `1_024`), sends `"Reply with OK."`, and unconditionally kills the probe agent before returning."`
*   **Finding & Recommendation**: Specify that `--live` selects `<NAME>`'s `default_model` on the probe Elephant (and handles cases where `<NAME>` is not `default_provider` or shares a model name), and checks whether a `ProviderFallback` event fired during the probe so a failing profile does not falsely report OK via its `fallback_provider`.

### N-4: `aetherd` default config auto-discovery interaction with `AETHER_LLM_BASE_URL` and offline `--verify-backup` / `--restore-from`
*   **Affected Scope**: `docs/designs/aether-os-v6.md` (lines 211–227, `2B. Isolated Default Config Auto-Discovery in aetherd`).
*   **Finding & Recommendation**: `resolve_config_path_with` does not mention `AETHER_LLM_BASE_URL` (the legacy v1–v4 single-provider env override) or offline `--verify-backup` / `--restore-from` modes. Clarify whether `AETHER_LLM_BASE_URL` suppresses default config auto-discovery and whether offline backup modes skip auto-discovery when `--state-dir` is unset.

### N-5: `provider remove` leaving `0` profiles produces `{}` (empty `config.json`); `provider test` behavior on empty config is unspecified
*   **Affected Scope**: `docs/designs/aether-os-v6.md` (lines 313, 316, `3. Pillar 2 — Guided Cloud & CLI Provider Setup`).
*   **Finding & Recommendation**: Clarify that clearing `default_provider` and `providers` leaves `{}` (which `aetherd` accepts as single-provider `Auto` mode) and specify what `aether provider test` reports and exits with when `providers` is empty.
