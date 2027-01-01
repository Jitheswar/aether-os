# AetherOS v5.0 Goldfish Review — Stage 2: Design Critic & Comprehension

*   **Reviewer:** `spec-gf-critic` (EGM Goldfish Spec Reviewer: Design Critic + Comprehension)
*   **Date:** 2027-01-01
*   **Active Scope:** [`docs/designs/aether-os-v5.md`](file:///home/jitheswar/Projects/OS/docs/designs/aether-os-v5.md) (lines 1–649)
*   **Reference Context:** [`AGENTS.md`](file:///home/jitheswar/Projects/OS/AGENTS.md), EGM `design_critic.md`, `comprehension.md`, `feature-spec-standard.md`
*   **Verdict:** **BLOCKED** — Do not implement until all 🔴 Blockers are resolved in the spec.

## Findings Summary

| Lens | 🔴 Blocker | 🟡 Major | 🟢 Nit | Total |
| :--- | :---: | :---: | :---: | :---: |
| Comprehension (`C-*`) | 2 | 3 | 0 | 5 |
| Design Critic (`D-*`, `N-*`) | 7 | 7 | 4 | 18 |
| **Total** | **9** | **10** | **4** | **23** |

---

## Part 1: Comprehension Goldfish Audit

### What this proposes

AetherOS v5.0 adds a new `kind: "cli"` inference provider to `aetherd` so agents can use consumer-subscription vendor CLIs (`claude`, `codex`, `agy`, or a `custom` executable) without proxying OAuth tokens. Each inference step spawns the vendor binary inside a new bubblewrap sandbox (`CliSandboxSpec` / `run_cli_sandboxed`) that keeps filesystem, PID, IPC, user, and environment isolation while enabling host IP networking (`--share-net`) and blocking `socket(AF_UNIX, ...)` via a 56-instruction cBPF seccomp filter. Prompts and tool definitions are sent on stdin as structured `aether-cli-v1` JSON, stdout is validated against a strict JSON envelope, `auth_home` directories are serialized with an async mutex plus `flock`, and a drop-safe supervisor task reaps the child and its systemd scope before unlocking. The release also bumps the workspace to `5.0.0`, raises `PROTOCOL_VERSION` to `6`, adds `model_aliases`, blocks Goldfish agents from unverified CLI presets, enforces a kernel-estimated token-budget floor, adds 4 CLI Prometheus metrics (`46 -> 50`), and adds a local-only `aether provider discover` command.

### How the existing system works, per this document

AetherOS is a Linux x86_64 user-space agent kernel structured as five acyclic Rust crates (`aether-proto`, `aether-sandbox`, `aether-kernel`, `aetherd`, `aether-cli`), where `aether-proto` and `aether-kernel` are safe pure Rust and `aetherd` persists state across `state.db`, `audit.db`, and `semfs.db` (currently at workspace `4.0.0`, `PROTOCOL_VERSION = 5`, `STATE_SCHEMA_VERSION = 4`). Agent tool execution (`Exec`) runs inside a strictly networkless bubblewrap sandbox (`BwrapSpec` / `run_sandboxed`) protected by a 53-instruction cBPF seccomp filter and systemd user scopes. Inference requests from agent turns (`daemon/ask.rs`) and prompt compaction (`daemon/vcm_rpc.rs`) route through `ProviderRegistry::complete_routed` to `deterministic`, `openai`, or `cassette` providers, using a per-profile `CircuitBreaker` and fallback authorization while charging agent token budgets and calibrating a `chars_per_token_milli` estimator.

---

### Comprehension Findings

#### C-1: Leaked Author Scratchpad Notes & Dangling Board Reference (`#13`)
*   **Severity:** 🔴 Blocker
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 282–283, 287, 298, 368, 528 — Sections 3A, 3B, 4B, 6B); concept terms `#13`, `allow_tmp_auth_home_for_tests`, `event_type`
*   **Discrepancy Description & Rationale:** Normative sections contain raw author thinking-out-loud prose, undecided placeholders, and dangling internal references that a fresh reader cannot resolve:
    *   Lines 282–283: `"except allow tests that pass a temp dir strictly under a configured allow_tmp_auth_home_for_tests? No — never add test-only bypasses to config; wait: unit/E2E tests put temp dirs under /tmp, so let's check this carefully!)."`
    *   Line 287: `"Per #13, Claude places .claude.json differently..."` (`#13` is an unlinked internal swarm message/issue number).
    *   Line 298: `"For agy: mount auth_home rw at /home/aether/.agy (wait: check if agy honors HOME only — mount auth_home rw at /home/aether/.gemini or /home/aether/.config/agy? We only have verified facts from #13 ... Wait: do NOT guess ...). Let's specify:"`
    *   Line 368: `"Wait: if a profile defines model_aliases: ..."`
    *   Line 528: `event_type = "ToolExec" (or "CliInference", ...)` leaves the audit event type undecided.
*   **Concrete Fix:** Remove all scratchpad monologue (`wait:`, `Let's specify:`) and `#13` citations. Replace `#13` with concrete, self-contained evidence (e.g., tested CLI version and observed file-layout rules) and commit to one explicit audit `event_type` (`"CliInference"`).

#### C-2: Missing `aether-cli-v1` Model Instructions & `<schema_json>` Definition
*   **Severity:** 🔴 Blocker
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 407–414, 419–459 — Sections 4D, 5A, 5B); concept terms `aether-cli-v1`, `<schema_json>`, `/tmp/aether-schema.json`
*   **Discrepancy Description & Rationale:** Section 5A pipes raw JSON (`{"protocol":"aether-cli-v1","mode":"tools","messages":[...],"tools":[...]}`) to the vendor CLI's stdin, and Section 4D passes `--json-schema <schema_json>` / `--output-schema /tmp/aether-schema.json`, yet the specification **never defines**:
    1.  The exact JSON Schema passed as `<schema_json>` (for `"tools"` mode vs `"text_only"` mode, or whether `tool_calls[].name` is constrained by `enum`).
    2.  How the model is instructed to interpret the `aether-cli-v1` stdin JSON (there is no `--system-prompt` / `--append-system-prompt` flag and no instruction preamble explaining that stdin is a multi-turn transcript and the model must answer ONLY via the envelope instead of replying conversationally or invoking vendor built-in tools).
    A fresh implementer cannot build a functioning adapter against real CLIs from this spec.
*   **Concrete Fix:** Specify the exact JSON Schema document(s) for both `"tools"` and `"text_only"` modes (reconciled with Structured Outputs constraints; see D-4), and define the exact system instruction block (via vendor system-prompt flag where supported and/or a normative top-level `"instructions"` field in `aether-cli-v1`).

#### C-3: Direct Self-Contradiction Between CUJ 30 and Section 4B on `model_aliases`
*   **Severity:** 🟡 Major
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (line 107, CUJ 30 vs line 368, Section 4B); concept term `model_aliases`
*   **Discrepancy Description & Rationale:** CUJ 30 (line 107) defines its test fixture as: *"Two CLI profiles (`acct-a` and `acct-b`) both declare `model_aliases: { "sonnet-main": "claude-sonnet-4-6" }` (or distinct local aliases pointing to the same upstream model), with `acct-a` falling back to `acct-b`."* However, Section 4B (line 368) mandates: *"Keys count as claimed models in `model_to_profile` (duplicate claims across profiles remain rejected)."* Under Section 4B, two profiles declaring `"sonnet-main"` fail startup with `InvalidConfig`.
*   **Concrete Fix:** Update CUJ 30 to use distinct local alias keys (e.g., `acct-a` claims `"sonnet-a": "claude-sonnet-4-6"` with `fallback_provider: "acct-b"`, `fallback_model: "sonnet-b"`, and `acct-b` claims `"sonnet-b": "claude-sonnet-4-6"`), and explicitly document that agents must authorize both local alias names (or `"*"`) in `Infer.allowed_models`.

#### C-4: Undefined Project-Specific & External-Ecosystem Terms
*   **Severity:** 🟡 Major
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 77, 107, 119, 122–124, 185, 242, 292, 368, 390, 493–494, 528, 551–556, 583, 595, 602, 606); multiple concepts
*   **Discrepancy Description & Rationale:** A fresh reader with zero institutional knowledge encounters numerous undefined, unlinked project-specific terms and ecosystem references:
    *   **Omarchy ecosystem** (`Omarchy`, `omarchy/agent-accounts/bin/`, `seat()`, `.pending/`, `accounts/<provider>.json`, lines 122–124, 292, 551–556): never defined or linked.
    *   **Daemon/kernel internals**: `TurnGate` (line 595), `cassette` / `cassette_dir` / `cassette_mode` (lines 66, 341–342, 367), `ProbeGuard` (lines 65, 324), `validate_model_name` (line 368), `open_dir_path_nosymlink` (lines 242, 274, 310), `DENIED_SYSCALLS` (45 entries referenced by count only, line 185), `AuditActor` (lines 390, 528), `chars_per_token_milli` calibration (lines 119, 493), `over_budget` preemption (line 494), `is_goldfish_allowed_scope` (line 583), `SsrfSafeResolver` (line 602), `ProviderResilienceConfig` / `FileConfig` (line 606), and `aether doctor` JSON layout `obj.len() == 11` (line 77).
*   **Concrete Fix:** Add brief inline definitions or glossary entries for each project-specific/Omarchy term, link to the predecessor spec sections where existing subsystems (`TurnGate`, `cassette`, `DENIED_SYSCALLS`, `chars_per_token_milli`) are defined, and explicitly state `validate_model_name`'s grammar and `open_dir_path_nosymlink`'s open flags.

#### C-5: Underspecified Operational Contracts
*   **Severity:** 🟡 Major
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 264, 368, 400, 413, 461–476, 480–495, 502–516 — Sections 2B, 4B, 4C, 4D, 5C, 5D, 6A)
*   **Discrepancy Description & Rationale:** Several runtime behaviors are left ambiguous:
    1.  **`CliFailureClass` precedence** (Section 5C): No priority order when multiple signals occur simultaneously (e.g., `cancelled && timed_out`, non-zero exit with `stdout_truncated == true`, or stderr matching both `"auth"` and `"429"`).
    2.  **`read_capped` on limit hit** (line 264): Unspecified whether reaching `max_output_bytes` closes the pipe (triggering `SIGPIPE`), drains-and-discards until exit, or immediately kills the child.
    3.  **`model_aliases` edge cases** (lines 368, 400, 502–516): Unspecified whether `default_model` may be an alias key, whether alias keys appear in `ProviderProfileInfo.models`, and what model name is used on fallback when `fallback_model` is `None`.
    4.  **`schema_file` host tempdir location** (line 413): Unspecified where the per-invocation `0o600` schema file is created on the host (if created under `state_dir`, `run_cli_sandboxed` rejects it as inside `forbidden_roots` per line 244!).
    5.  **`VcmCompact` (`daemon/vcm_rpc.rs`)** (lines 93, 480–495): Unspecified whether `VcmCompact` applies the token-budget floor or skips calibration.
*   **Concrete Fix:** Explicitly specify: (1) strict failure-class precedence (`Cancelled` > `Timeout` > `SpawnError` > `LockTimeout` > `OutputTruncated` > `AuthExpired` > `QuotaLimited` > `NonZeroExit` > `MalformedOutput`), (2) `read_capped` closes the pipe and kills the child on `stdout_truncated` (and drains-capped on `stderr`), (3) `default_model` may be an alias key, alias keys are included in `ProviderProfileInfo.models`, and `fallback_model: None` uses `fallback_profile.default_model`, (4) create schema tempdirs under `std::env::temp_dir()` (disjoint from `state_dir`) with `0o700` dir / `0o600` file permissions, and (5) state `vcm_rpc.rs`'s budget/calibration behavior explicitly.

---

## Part 2: Design Critic Goldfish Audit

### 🔴 Blockers

#### D-1: `socketpair(AF_UNIX, SOCK_DGRAM, 0)` Bypasses Abstract `AF_UNIX` Blocking; Denylist Leaves `AF_NETLINK` & Other Families Open
*   **Severity:** 🔴 Blocker
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 33, 171–192 — Core Invariant #4, Section 2A); subsystem: `aether-sandbox/src/seccomp.rs`
*   **Finding & Recommendation:**
    1.  **False security claim & real Linux bypass**: Line 192 claims *"Unnamed `socketpair(AF_UNIX, ...)` (syscall 53) remains allowed for internal Node/Bun/glibc IPC because it cannot address host abstract or filesystem sockets."* **This is false on Linux for `SOCK_DGRAM`.** In Linux `net/unix/af_unix.c`, `unix_dgram_sendmsg()` and `unix_dgram_connect()` permit a `SOCK_DGRAM` socket created via `socketpair(AF_UNIX, SOCK_DGRAM, 0)` to call `sendto()` or `connect()` with an explicit `sockaddr_un` targeting any host abstract namespace datagram socket (e.g., `@/org/freedesktop/systemd1/notify` or other host abstract datagram services).
    2.  **Denylist instead of allowlist on `socket()`**: Instructions `[51]..[53]` only block `AF_UNIX (1)` and allow **every other address family** (`AF_NETLINK (16)`, `AF_VSOCK (40)`, `AF_ALG (38)`, `AF_BLUETOOTH (31)`, `AF_PACKET (17)`, `AF_CAN`, etc.). In a shared host network namespace (`--share-net`), unprivileged `AF_NETLINK` sockets (`NETLINK_ROUTE`, `NETLINK_SOCK_DIAG`, `NETLINK_KOBJECT_UEVENT`) let a sandboxed CLI enumerate host interfaces, routes, neighbor tables, active host TCP/UDP connections, and hardware uevents.
    3.  **Unverified `io_uring` coverage**: The 45 `DENIED_SYSCALLS` are not listed; if `io_uring_setup` (425) were omitted, `IORING_OP_SOCKET` bypasses `SYS_SOCKET` filtering entirely.
*   **Concrete Fix:**
    *   Switch `SYS_SOCKET` filtering to an **allowlist**: permit only `AF_INET (2)` and `AF_INET6 (10)` (and `AF_NETLINK (16)` ONLY if proven strictly required by a real vendor CLI, otherwise deny with `EPERM`/`EAFNOSUPPORT`).
    *   Filter `SYS_SOCKETPAIR (53)` so `AF_UNIX` is allowed **only** for `SOCK_STREAM` (mask `args[1] & 0xF == SOCK_STREAM` — stripping `SOCK_NONBLOCK`/`SOCK_CLOEXEC`), returning `EPERM` for `SOCK_DGRAM`/`SOCK_SEQPACKET` (or non-`AF_UNIX`).
    *   Explicitly assert in `seccomp.rs` tests that `io_uring_setup`, `io_uring_enter`, and `io_uring_register` are in `DENIED_SYSCALLS`.

#### D-2: `agy` Mounting `auth_home` at `/home/aether` Destroys Ephemeral Isolation & Enables Persistent Cross-Agent Poisoning
*   **Severity:** 🔴 Blocker
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 256, 260, 298–301 — Sections 2B, 3B); subsystem: `aether-sandbox/src/cli_bwrap.rs`, `aetherd/src/cli_provider.rs`
*   **Finding & Recommendation:** Mounting `auth_home` rw directly at `/home/aether` for `agy` (line 301) **completely overmounts `--tmpfs /home/aether`** (line 256). This creates four containment failures:
    1.  **Cross-agent confidentiality leak**: `agy` writes conversation transcripts, brain artifacts, caches, and logs into `$HOME`. Mounting persistent `auth_home` as `$HOME` persists Agent A's sensitive prompts/tool outputs on disk where Agent B (or later turns) reads them, defeating AetherOS VCM isolation.
    2.  **Persistent prompt-injection poisoning**: `agy` has `allow_unverified_tool_isolation: true`. A prompt-injected turn can write malicious hooks, skills, rules, or config files into `/home/aether` (`auth_home`), permanently compromising every subsequent turn and agent sharing that profile.
    3.  **Bypass of the 64 MiB `tmpfs` disk cap**: Overmounting `/home/aether` with host storage removes the `tmpfs` size cap; a runaway/malicious CLI can exhaust host disk space by writing unlimited files up to `RLIMIT_FSIZE` (64 MiB) each.
    4.  **Mountpoint stub violation**: Any additional bind under `/home/aether/...` creates mountpoint stubs inside host `auth_home`, violating CUJ 29.
*   **Concrete Fix:** Never bind-mount `auth_home` at `/home/aether`. Keep `/home/aether` a strict bounded `tmpfs`, verify `agy`'s exact credential directory path (e.g., `/home/aether/.gemini` or `/home/aether/.config/...` via local inspection before shipping the `agy` preset), and mount only the dedicated credential subdirectory—or defer the `agy` preset until its exact credential path and zero-persistence flags are verified. Additionally, enforce a periodic/pre-spawn size cap or disk-quota check on writable `auth_home` binds for all presets.

#### D-3: Claude `.claude.json` Single-File Bind Mount Breaks Atomic `rename(2)` (`EBUSY`), Defeats Host Locking, & Exposes Personal Hooks to Goldfish
*   **Severity:** 🔴 Blocker
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 285–296, 407 — Sections 3B, 4D); subsystem: `aetherd/src/cli_provider.rs`
*   **Finding & Recommendation:**
    1.  **Linux `EBUSY` on atomic `rename(2)`**: In primary layout (line 291), `<parent>/.claude.json` is bind-mounted as a single file at `/home/aether/.claude.json`. Claude Code updates `.claude.json` atomically by writing a temp file in `$HOME` and calling `rename("/home/aether/.claude.json.tmp...", "/home/aether/.claude.json")`. On Linux, `rename(2)` onto a bind-mounted file target **unconditionally fails with `EBUSY`**. Every startup/exit metadata write by Claude Code will fail or corrupt state.
    2.  **Broken lock coordination**: In both primary (`/home/aether/.claude.json.lock`) and non-primary (`/home/aether/.claude-cfg.lock`) layouts, Claude's lock file is created on the ephemeral `/home/aether` `tmpfs`—completely invisible to a host interactive `claude` process locking `$HOME/.claude.json.lock` or `<parent>/<basename>.lock`.
    3.  **Goldfish containment hole in primary `~/.claude` layout**: Goldfish agents are permitted to run the `claude` preset (`allow_unverified_tool_isolation: false`, line 407). Mounting the operator's personal `~/.claude` rw at `/home/aether/.claude` exposes `settings.json` (`SessionStart` / `UserPromptSubmit` / `Stop` shell hooks, `apiKeyHelper` shell commands), `CLAUDE.md`, `plugins/`, and `projects/` (past host transcripts). `--tools ""` alone does **not** disable Claude Code hooks or `settings.json` user sources!
    4.  **Unspecified `mode <= 0o600` failure handling**: Line 291 does not state whether a `0o644` `~/.claude.json` (common under default `umask 022`) fails the spawn or is skipped.
*   **Concrete Fix:**
    *   **Eliminate primary `~/.claude` single-file bind mounting entirely** (or require dedicated `CLAUDE_CONFIG_DIR` `auth_home` directories for `aetherd` so `.claude.json` lives inside the directory bind `/home/aether/.claude-cfg/.claude.json`, where atomic `rename(2)` succeeds). If primary layout must be supported, copy `.claude.json` into tmpfs as read-only snapshot (never single-file rw bind) and document that primary `~/.claude` updates are ephemeral.
    *   Pass explicit settings-isolation flags for `claude` (verify exact installed flag, e.g., `--setting-sources ""` or `--settings '{"hooks":{},"disableAllHooks":true}'` plus `--mcp-config '{"mcpServers":{}}'` paired with `--strict-mcp-config`) so personal hooks, `apiKeyHelper`, MCP servers, and `CLAUDE.md` in `auth_home` cannot execute inside Goldfish or Elephant turns.

#### D-4: Structured Outputs Schema Incompatibility (`codex`) & Unverified Vendor CLI Flags
*   **Severity:** 🔴 Blocker
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 403–415, 441–459 — Sections 4D, 5B); subsystem: `aetherd/src/cli_provider.rs`
*   **Finding & Recommendation:**
    1.  **Structured Outputs breaks free-form `arguments: Value::Object`**: Section 5B (line 456) requires `tool_calls[].arguments` to be a JSON object (`Value::Object`), while Section 4D passes `--output-schema /tmp/aether-schema.json` to `codex` (and `--json-schema` to `claude`/`agy`). OpenAI's Structured Outputs strict mode (used by `codex exec --output-schema`) **rejects** schemas with unconstrained `"type": "object"` (`additionalProperties` must be `false` and all keys must be declared in `properties` and `required`). Passing a generic `{"arguments":{"type":"object"}}` schema will fail with HTTP 400 on every `codex` call; setting `additionalProperties: false` with empty `properties` makes tool arguments impossible!
    2.  **Unverified vendor CLI flags will fail in production undetected by offline CI**: Several flags in Section 4D's table look unverified or non-existent across real vendor CLIs:
        *   `claude`: `--permission-prompts none`, `--safe-mode`, and `--strict-mcp-config` without `--mcp-config`.
        *   `codex`: `--ignore-user-config`, `--ignore-rules`, `--web-search disabled`, `--no-subagents`.
        *   `agy`: `--no-server`, `--disable-slash-commands`, `--json-schema`.
        Because CUJ 26–32 test only a mock Python script, invalid flags will pass CI 100% and fail 100% against real vendor CLIs.
*   **Concrete Fix:**
    *   In `aether-cli-v1`, either encode `arguments` as a **JSON string** (`"arguments_json": "{\"rel_path\":\"hello.txt\"}"`, parsed strictly as a JSON object by `aetherd`) OR dynamically generate a strict `anyOf` schema per turn from `req.tools` with `additionalProperties: false` on every concrete tool schema. (JSON-stringified `arguments_json` is simpler, universal across Claude/Codex/Gemini Structured Outputs, and avoids dynamic schema-depth limits.)
    *   Before finalizing the spec, verify every flag in the Section 4D table against `--help` output of the installed `claude`, `codex`, and `agy` binaries and record the verified CLI versions in Section 4D.

#### D-5: `kind: "cassette"` Wrapping `cli` Bypasses Goldfish Isolation Gate, Token-Budget Floor, & Calibration Guard
*   **Severity:** 🔴 Blocker
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 367, 398–399, 480–495 — Sections 4B, 4C, 5D); subsystem: `aetherd/src/providers.rs`, `aetherd/src/daemon/ask.rs`
*   **Finding & Recommendation:** Section 4B (line 367) explicitly enables `kind: "cassette"` with `cli: Some(_)` (inner `ProviderConfig::Cli`). Three security/accounting checks break on cassette-wrapped CLI profiles:
    1.  **Goldfish isolation bypass**: Section 4C never specifies propagating `unverified_tool_isolation` from the inner `CliProfileConfig` onto the outer `cassette` `ProviderProfile`. In `record` mode, a Goldfish agent invoking a `cassette`-wrapped `codex`/`agy`/`custom` profile will spawn the unverified CLI and bypass Core Invariant #8.
    2.  **Token-budget floor bypass**: Section 5D (line 486) gates the floor on `if routed.provider_kind == "cli"`. For a cassette-wrapped CLI, `routed.provider_kind` is `"cassette"`, allowing 0-token reports to bypass Core Invariant #9.
    3.  **Calibration corruption**: Line 493 enables adaptive `chars_per_token_milli` calibration for `matches!(routed.provider_kind, "openai" | "cassette")`. Recording/replaying a CLI profile via `cassette` will feed 5k–15k hidden CLI system-prompt tokens into the adaptive estimator, corrupting VCM budgeting.
*   **Concrete Fix:** Compute and carry two explicit booleans on `ProviderProfile` and `RoutedInferenceResult`: `unverified_tool_isolation: bool` (true whenever either the profile or a `cassette`'s inner `Cli` has `allow_unverified_tool_isolation: true`) and `is_cli_backed: bool` (true for `kind == "cli"` OR `kind == "cassette"` with `cli: Some(_)`). Gate the Goldfish check on `unverified_tool_isolation`, gate the budget floor on `is_cli_backed`, and disable adaptive calibration whenever `is_cli_backed` is true. Add an E2E test covering `cassette` + `cli`.

#### D-6: Circuit-Breaker Poisoning & Misclassification via Broad `stderr`/`stdout` Substring Matching
*   **Severity:** 🔴 Blocker
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 447–451, 461–478 — Sections 5B, 5C); subsystem: `aetherd/src/cli_provider.rs`
*   **Finding & Recommendation:**
    1.  **Trivial false positives & breaker poisoning**: Line 463 scans BOTH `stderr` and `stdout` for loose substrings including `"auth"`, `"401"`, `"429"`, and `"quota"`, and lines 469–470 trip the shared `CircuitBreaker` and trigger fallback on matches.
        *   `"auth"` matches `"author"`, `"authority"`, `"oauth"`, `"/home/aether/.auth"`, `"unauthorized"`, or any code/path containing `auth`!
        *   `"401"` and `"429"` match line numbers, PIDs, port numbers (`4010`, `4290`), and byte counts!
        *   Because `stdout` is also scanned, a prompt-injected agent or untrusted file content read via `fs_read` can induce a `NonZeroExit` or emit `"429"`/`"auth"` in stdout, **deliberately tripping the shared profile's `CircuitBreaker`** (DoS against all other agents on the daemon) or forcing unauthorized/unintended fallback traffic onto a secondary account.
    2.  **Missing structured vendor error inspection**:
        *   `claude --output-format json` can emit `{"is_error": true, "subtype": "...", "result": "..."}` even on exit code 0 or 1; Section 5B (line 448) does not inspect `is_error`, misclassifying vendor API/auth/rate-limit errors as `MalformedOutput`.
        *   `codex --json` JSONL emits non-message `item.completed` events (e.g., reasoning or tool items) and `turn.failed` / `error` events; taking *"the last `item.completed` message text"* (line 449) without filtering by `item.type` and checking `turn.failed` will fail on real Codex output.
    3.  **Unclear `AuthExpired` breaker semantics**: Using a standard transient failure threshold (e.g., 5 failures, 30s half-open) on `AuthExpired` wastes spawns before tripping and keeps re-probing an expired login indefinitely; conversely, tripping on failure #1 makes false positives catastrophic.
*   **Concrete Fix:**
    *   Inspect **only `stderr`** (and structured vendor error fields like Claude's `is_error: true` / `subtype` and Codex's `turn.failed` / `error` JSONL events)—**never raw model `stdout`**.
    *   Replace loose substrings (`"auth"`, `"401"`, `"429"`) with bounded phrase/boundary patterns (e.g., `"http 429"`, `"status 429"`, `"rate limit"`, `"rate_limit_error"`, `"usage limit"`, `"quota exceeded"`, `"http 401"`, `"status 401"`, `"not logged in"`, `"authentication_error"`, `"token expired"`, `"invalid api key"`, `"re-authenticate"`).
    *   Explicitly specify whether `AuthExpired` trips the breaker immediately or after `failure_threshold`, and bound `ProbeGuard` backoff for `AuthExpired`.

#### D-7: Drop-Cancellation Reaping Race & Blocking `Drop` Hazard on OAuth Refresh-Token Lock
*   **Severity:** 🔴 Blocker
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 39, 96–100, 266, 306–318 — Core Invariant #6, CUJ 28, Sections 2B, 3C); subsystem: `aether-sandbox/src/cli_bwrap.rs`, `aetherd/src/cli_provider.rs`
*   **Finding & Recommendation:**
    1.  **Grandchild race after `waitpid(bwrap_pid)`**: When `CgroupMode` is non-enforcing OR when `systemctl --user stop <unit>` is *"bounded, best-effort"* (line 266), `SIGKILL` on the outer `bwrap` PID causes the kernel to terminate PID-namespace descendants asynchronously. `waitpid(bwrap_pid)` can return while a grandchild process inside the namespace is still mid-write on an OAuth refresh token inside `auth_home`. Releasing `OwnedMutexGuard` + `flock` immediately violates Core Invariant #6.
    2.  **Blocking `Drop` on Tokio executor**: Line 266 specifies synchronous `ChildScopeGuard::drop` calling `systemctl --user stop` and blocking `waitpid`. Running blocking subprocesses/syscalls inside `Drop` on a Tokio worker thread stalls the async runtime.
    3.  **Unwind drop-order hazard**: If the supervisor task panics, Rust drops struct fields/locals in reverse declaration order; if the lock guards drop before `ChildScopeGuard`, `auth_home` unlocks before reaping finishes.
    4.  **Orphaned supervisors on daemon shutdown**: Detached `tokio::spawn` supervisor tasks (line 266) are not tracked in a `JoinSet`/shutdown drain, so `aether daemon shutdown` can exit while a CLI scope is still active and holding `auth_home`.
*   **Concrete Fix:**
    *   In the supervisor task, perform async reaping (`child.kill().await`, `child.wait().await`, AND `tokio::process::Command::new("systemctl").args(["--user", "stop", &unit]).status().await`) **before** releasing the lock guards. When cgroup v2 is enforced, wait until the scope unit is actually inactive (up to a bounded reap deadline; if reap fails, hold/poison the lock or emit a critical audit alert instead of silently unlocking).
    *   When cgroup v2 is disabled/unavailable, create a dedicated process group (`setpgid`) or pass `--info-fd` / track child PIDs and send `SIGKILL` to `-pgid` + verify via `/proc` or open lock-holder check before releasing `auth_home`.
    *   Structure the supervisor lock bundle so `_lock_guard` and `_flock_fd` are declared **before** `ChildScopeGuard` (guaranteeing `ChildScopeGuard` drops first on unwind), keep synchronous `Drop` limited to non-blocking `kill(-pgid, SIGKILL)` + `start_kill()`, and register active supervisor handles with daemon shutdown drain.

---

### 🟡 Majors

#### D-8: Unmitigated Host Network Exposure (`127.0.0.1`, LAN, Cloud IMDS) Under `--share-net` & Distro CA Paths
*   **Severity:** 🟡 Major
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 33, 248–262, 594, 602 — Core Invariant #4, Section 2B, NFR, Future Improvements); subsystem: `aether-sandbox/src/cli_bwrap.rs`
*   **Finding & Recommendation:**
    1.  Core Invariant #4 acknowledges `--share-net` bypasses `net.rs` SSRF guards, but never evaluates the concrete blast radius: any sandboxed CLI—especially `codex`, `agy`, and `custom` whose built-in tools are not hard-disabled—can reach host loopback services (`127.0.0.1`/`::1`: local DBs, Ollama/vLLM, Docker/K8s APIs, dev servers), RFC1918 LAN hosts, cloud metadata (`169.254.169.254`), and arbitrary internet endpoints (exfiltrating full conversation prompts, `fs_read` outputs, or `auth_home` tokens).
    2.  Section 2B (line 250) mounts `/etc/ssl` and `/etc/ca-certificates` only; on Fedora/RHEL-family distros, `/etc/ssl/certs` symlinks into `/etc/pki/tls/certs`, causing TLS verification failures unless `/etc/pki` is also ro-bound when present.
*   **Concrete Fix:** Document `--share-net` loopback/LAN/IMDS/exfiltration exposure explicitly in a dedicated Risks & Mitigations section (see D-14) and in `aether provider discover` / startup warnings. Add `/etc/pki` to the optional minimal `/etc` ro-bind list when present as a directory.

#### D-9: `model` Flag Injection in `custom`/Presets, Incomplete `spec.bin` Validation, `spec.env` Override, & Out-of-`/usr` Binary Breakage
*   **Severity:** 🟡 Major
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 240–262, 368–371, 407–413 — Sections 2B, 4B, 4D); subsystem: `aether-sandbox/src/cli_bwrap.rs`, `aetherd/src/config.rs`
*   **Finding & Recommendation:**
    1.  **Leading-`-` flag injection**: `validate_model_name` is not defined; if it permits a leading `-`, a `model` or `model_aliases` target like `--dangerously-skip-permissions` injects CLI flags into `custom`'s standalone `{model}` and `--model <model>` / `-m <model>`.
    2.  **Weak `spec.bin` security checks**: Line 240 checks `mode & 0o002 == 0` (non-world-writable) but omits **group-writable** (`mode & 0o020 == 0`) and **owner verification** (`uid == 0 || uid == euid`), and does not check ancestor directories when `spec.bin` is outside `/usr`.
    3.  **Symlinked & out-of-`/usr` vendor installs break**: Requiring zero symlinks in `spec.bin` (line 240) rejects standard distro/npm installs (`/usr/bin/claude`, `/usr/bin/agy`, `/usr/local/bin/codex`), and mounting only the single file `--ro-bind <bin> <bin>` (line 261) breaks CLIs installed under `/opt` or `~/.local` that load sibling `.so`/`.js`/`.wasm` files.
    4.  **`spec.env` override risk**: Line 258 appends `spec.env` after `PATH`/`HOME`/`LC_ALL` without forbidding dangerous keys (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `HOME`, `PATH`, `NODE_OPTIONS`, or keys containing `=`/`\0`).
*   **Concrete Fix:** Require CLI model names and alias targets to match `^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$` (never starting with `-`), and pass `--model=<model>` where supported. Tighten `spec.bin` validation to require `uid == 0 || uid == euid` and `mode & 0o022 == 0` (rejecting group- and world-writable binaries). Validate `spec.env` keys against an explicit allowlist or denylist (`LD_*`, `PATH`, `HOME`, `NODE_OPTIONS`, `PYTHONPATH`). Document explicitly whether `/opt` or `~/.local` multi-file vendor installs are supported or out of scope.

#### D-10: `flock` `O_PATH` Hazard, Overlapping `auth_home` Trees, `custom` `auth_home: None`, & `TurnGate` Starvation
*   **Severity:** 🟡 Major
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 270–284, 306–318, 353, 595 — Sections 3A, 3C, 4B, NFR); subsystem: `aetherd/src/cli_provider.rs`
*   **Finding & Recommendation:**
    1.  **`flock(2)` on `O_PATH` FD returns `EBADF`**: Line 310 passes the FD from `open_dir_path_nosymlink` to `flock(fd, LOCK_EX | LOCK_NB)`. On Linux, `flock(2)` fails with `EBADF` if the FD was opened with `O_PATH`. The spec must mandate `O_RDONLY | O_DIRECTORY` (non-`O_PATH`).
    2.  **Overlapping `auth_home` across profiles**: Two profiles configuring `~/.claude` and `~/.claude/sub` get different `AuthLockTable` keys and `flock` inodes, allowing concurrent execution on overlapping credential trees.
    3.  **`auth_home: None` unhandled in Section 3C**: `custom` allows `auth_home: None` (line 353), but Section 3C assumes a canonical `auth_home` path always exists.
    4.  **`lock_timeout_ms` (30s) < `timeout_ms` (120s) + `TurnGate` starvation**: With default `lock_timeout_ms = 30s`, a single normal 35-second reasoning turn causes **every** queued agent sharing that `auth_home` to fail with `LockTimeout`—while holding global `TurnGate` slots during the 30s wait, starving unrelated `openai`/`deterministic` agents!
    5.  **Writable `auth_home` disk exhaustion**: Writable `--bind` on `auth_home` for `claude`/`codex` bypasses the 64 MiB tmpfs limit (bounded only per-file by `RLIMIT_FSIZE = 64 MiB`, unlimited file count).
*   **Concrete Fix:** Require `O_RDONLY | O_DIRECTORY` for the `flock` FD; reject overlapping `auth_home` paths across configured profiles at startup; skip `AuthLockTable`/`flock` when `auth_home.is_none()`; either raise default `lock_timeout_ms` relative to `timeout_ms` (or document queue-depth sizing and acquire `auth_home` lock with bounded wait before consuming long-held turn resources / document `TurnGate` contention limits).

#### D-11: Stderr/Path Leakage Vectors (`SpawnError`, `CliProfileConfig` `Debug`) & Audit Attribution Gap
*   **Severity:** 🟡 Major
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 348–357, 374, 395–401, 528–543 — Sections 4B, 4C, 6B); subsystem: `aetherd/src/config.rs`, `aetherd/src/providers.rs`, `aetherd/src/cli_provider.rs`
*   **Finding & Recommendation:**
    1.  **`SandboxError` leak on `SpawnError`**: If `run_cli_sandboxed` embeds `bwrap` stderr or host paths (`auth_home`, `spec.bin`) inside `SandboxError` and `CliInferenceProvider` formats `err.to_string()` into `KernelError::InferenceFailed`, raw stderr/paths leak into responses and `audit.db`, violating Core Invariant #7.
    2.  **`CliProfileConfig` derives `Debug` (line 348)**: While `ProviderConfig::Cli` gets a redacted `Debug` impl (line 374), `CliProfileConfig` still derives `Debug` and exposes `auth_home` and `custom` `args` in config debug dumps.
    3.  **Missing `agent_id` / `actor_uid` & double-audit ambiguity**: `complete_routed` (line 134, 395–400) and `CliInferenceProvider` receive no `agent_id`, `turn_id`, or `actor_uid`. Consequently, Section 6B's spawn audit payload (lines 530–541) cannot attribute CLI spawns to an agent, and Goldfish denial auditing inside `complete_routed` (lines 398–399) either lacks `agent_id` or duplicates `ask.rs`'s `audit_if_sandbox_denied` call.
    4.  **`event_type = "ToolExec"` pollutes tool audits**: Reusing `"ToolExec"` for inference spawns breaks callers/queries that filter `audit.db` for agent tool executions.
*   **Concrete Fix:** Mandate that `CliInferenceProvider` maps all `SandboxError`s to static strings (`"cli inference failed: <failure_class>"`), add a manual redacted `Debug` impl on `CliProfileConfig`, pass an `InferenceAuditContext { agent_id, actor_uid, turn_id }` (or have `ask.rs` perform the single `audit_if_sandbox_denied` for Goldfish denials while passing `agent_id` for spawn metadata), and use a dedicated `event_type = "CliInference"` (including `"agent_id"`).

#### D-12: Subscription Quota Exhaustion on Failed Calls & Single-Step Budget Overshoot
*   **Severity:** 🟡 Major
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 45, 118–119, 236, 480–495 — Core Invariant #9, CUJ 32, Sections 2B, 5D); subsystem: `aetherd/src/daemon/ask.rs`, `aetherd/src/cli_provider.rs`
*   **Finding & Recommendation:**
    1.  **Zero charge on failed CLI calls**: Core Invariant #9 charges tokens only on *completed* calls. An agent (or trigger loop / prompt injection) that repeatedly produces `MalformedOutput`, `OutputTruncated`, or `Timeout` burns real subscription tokens (potentially tens of thousands per call) while its AetherOS `token_budget` decreases by **0**, allowing unbounded subscription-quota exhaustion.
    2.  **4 MiB single-step overshoot**: Because consumer CLIs ignore `max_tokens`, an agent with `token_budget = 200` and default `max_output_bytes = 4 MiB` can generate ~1,000,000 tokens in one step before post-call `over_budget` preemption fires.
*   **Concrete Fix:** Charge at least the serialized prompt estimate (`vcm::estimate_page_tokens` of stdin, plus output bytes/4 when output was produced) on `MalformedOutput`, `OutputTruncated`, and `Timeout` failures when the CLI was actually spawned and ran—or cap failed-step retries per turn and document the residual overshoot ceiling (and lower the default `max_output_bytes` to e.g. `1 MiB` for standard inference).

#### D-13: `aether provider discover` Rejects Legitimate Symlinked/Non-ELF Binaries & Emits Unvalidated Paths
*   **Severity:** 🟡 Major
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 291, 545–560 — Sections 3B, 6C); subsystem: `aether-cli/src/discover.rs`
*   **Finding & Recommendation:**
    1.  **`O_NOFOLLOW` + `\x7fELF` breaks real installs**: Many official CLI installations expose symlinks in `PATH` (`/usr/bin/claude`, `/usr/bin/agy`, `/usr/local/bin/codex`) or ship Node.js `#!/usr/bin/env node` launcher scripts rather than ELF binaries. `open(..., O_NOFOLLOW)` fails with `ELOOP` on symlinks, and `\x7fELF` rejects non-ELF official launchers.
    2.  **Unvalidated JSON paths in config snippet**: Candidate `auth_home` paths parsed from untrusted `${XDG_STATE_HOME}/omarchy/agents/accounts/<provider>.json` (line 556) are emitted into copy-paste `config.json` snippets without checking that they are absolute, non-symlink, `<= 0o700`, and disjoint from `$HOME`/`/`.
    3.  **Missing `.claude.json` permission warning**: `discover` reminds operators to `chmod 600 <config.json>` (line 558), but omits checking/warning about `auth_home` (`0o700`) or `.claude.json` (`0o600`) permissions.
*   **Concrete Fix:** Resolve `PATH` candidates via `fs::canonicalize` (filtering out canonical paths under `omarchy/agent-accounts/bin/`), verify regular executable file (only requiring `\x7fELF` if explicitly justified per preset, otherwise rejecting shell shims via shebang/path check), validate discovered `auth_home` candidates before emitting snippets, and emit permission warnings for `auth_home` (`chmod 700`).

#### D-14: Feature Spec Standard Compliance Gap — Missing `Risks & Mitigations` Section & Unverified Runtime Limits
*   **Severity:** 🟡 Major
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 192, 232, 266, 592–598 — Sections 2A, 2B, NFR); standard: `feature-spec-standard.md`
*   **Finding & Recommendation:**
    1.  **Missing `Risks & Mitigations` section**: `feature-spec-standard.md` mandates an explicit Risks & Mitigations section detailing failure modes, security implications, scalability limits, and mitigations. Section "Non-Functional Requirements" has only three 2-line bullets and omits major operational/security risks (vendor CLI breaking flag updates, host loopback/IMDS exposure under `--share-net`, `auth_home` disk exhaustion, `TurnGate` starvation, and host-vs-daemon OAuth refresh races).
    2.  **Unverified runtime assumptions**:
        *   No proof that real `claude`, `codex`, and `agy` binaries start cleanly when `socket(AF_UNIX, ...)` returns `EPERM` (e.g., Node/Bun/Go internal IPC or Playwright/LSP init).
        *   `TasksMax = 128` (line 232) can be exceeded on 32–64+ core hosts where V8/Bun/Tokio spawn thread pools proportional to core count.
        *   `systemd-run --user --scope` without `--collect` leaks `failed` transient scope units in `systemd --user` memory on every timeout/kill.
*   **Concrete Fix:** Add a dedicated `## Risks & Mitigations` section covering security, scalability, and vendor-drift failure modes. Pass `--collect` to `systemd-run --user --scope` with unique per-invocation unit names, verify `claude`/`codex`/`agy` under `socket(AF_UNIX) -> EPERM` and `TasksMax = 128` (or make `tasks_max` configurable), and add `--unshare-net` proxy to `Alternatives Considered`.

---

### 🟢 Nits

#### N-1: Hardcoded Instruction Index `55` in `build_cli_seccomp_bpf`
*   **Severity:** 🟢 Nit
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (line 185 — Section 2A); subsystem: `aether-sandbox/src/seccomp.rs`
*   **Finding & Recommendation:** Computing `jt = (55 - (6 + i + 1)) as u8` hardcodes `DENIED_SYSCALLS.len() == 45`. Compute the `EPERM` target index dynamically from `DENIED_SYSCALLS.len()` (e.g., `let deny_idx = 6 + DENIED_SYSCALLS.len() + 4;`) with a compile/runtime bounds check so adding a denied syscall later cannot silently corrupt jump offsets.

#### N-2: Verify `uuid` Dependency Availability in `aetherd`
*   **Severity:** 🟢 Nit
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (line 457 — Section 5B); subsystem: `aetherd/src/cli_provider.rs`
*   **Finding & Recommendation:** Line 457 specifies `Uuid::new_v4().simple()` for minting `call_id`. Confirm `uuid` with the `v4` feature is already in `aetherd`'s locked dependencies (or use the daemon's existing ID generator) so Core Invariant #1 ("zero new Cargo deps") holds.

#### N-3: Tighten `aether-cli-v1` Inner Envelope Corner Cases
*   **Severity:** 🟢 Nit
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 452–459 — Section 5B); subsystem: `aetherd/src/cli_provider.rs`
*   **Finding & Recommendation:** Explicitly specify handling for: (a) both `content: null`/absent AND `tool_calls: []`/absent, (b) `tool_calls: null` (reject vs treat as empty), (c) unknown top-level keys in the inner object (reject vs ignore), and (d) empty string `""` `content` in `"text_only"` (`VcmCompact`) mode.

#### N-4: Host Username `/home/aether` Collision & Proxy Non-Goal
*   **Severity:** 🟢 Nit
*   **Affected Scope:** `docs/designs/aether-os-v5.md` (lines 71–81, 258–261 — Non-Goals, Section 2B); subsystem: `aether-sandbox/src/cli_bwrap.rs`
*   **Finding & Recommendation:** Note in Non-Goals that corporate `HTTPS_PROXY`/`HTTP_PROXY` environment forwarding is unsupported in v5.0 (due to `--clearenv`), and verify `--ro-bind <bin> <bin>` does not collide with `--tmpfs /home/aether` when the host user is literally named `aether` and `spec.bin` lives under `/home/aether/...`.
