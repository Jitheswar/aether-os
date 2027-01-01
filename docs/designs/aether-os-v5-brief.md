# AetherOS v5.0 Concepts Brief

*   **Author:** Jitheswar
*   **Date:** 2027-01-01
*   **Status:** Finalized (Resolved in [v5_04_resolution.md](./reviews/v5_04_resolution.md))
*   **Target Spec:** [aether-os-v5.md](./aether-os-v5.md)

--------------------------------------------------------------------------------

## Overview

AetherOS v5.0 adds subscription-backed CLI inference providers (`kind: "cli"`) across the existing five acyclic Rust crates (`aether-proto`, `aether-sandbox`, `aether-kernel`, `aetherd`, `aether-cli`). Instead of extracting or proxying consumer OAuth tokens (which vendor terms prohibit and block), `aetherd` drives unmodified official vendor CLI binaries (`claude`, `codex`, `agy`, or an explicit `custom` adapter) as ephemeral subprocesses inside a dedicated `bwrap --share-net` sandbox (`CliSandboxSpec` / `run_cli_sandboxed`) with a 57-instruction cBPF seccomp filter that blocks both `socket(AF_UNIX, ...)` and `socketpair(AF_UNIX, ...)`.

v5.0 bumps workspace crate versions from `4.0.0` to `5.0.0`, raises `PROTOCOL_VERSION` from `5` to `6` (`1..=6` accepted, `#[serde(default)]` on all new DTO fields), keeps `STATE_SCHEMA_VERSION = 4` unchanged (zero database migration, `BACKUP_DB_FILES` unchanged), adds zero new external Cargo dependencies, keeps `aether-proto` and `aether-kernel` safe Rust (`unsafe` forbidden), and verifies all behavior offline using a mock Python CLI inside real `bwrap`, seccomp, and cgroup v2 scopes.

## The Problem

AetherOS v4.0 supports `deterministic`, `openai` (HTTP `/chat/completions`), and `cassette` providers. Developers with consumer or pro subscriptions (Claude Pro/Max, ChatGPT Plus/Pro, Google AI Pro/Ultra) cannot use those subscriptions from `aetherd` without paying separately for API keys. Direct OAuth proxying is blocked across every surveyed vendor (ToS bans, runtime checks, Cloudflare/TLS fingerprinting, and single-use refresh-token conflicts). Running unmodified vendor CLIs directly on the host outside `aether-sandbox` is also unacceptable because CLI tools can access the host filesystem, environment, D-Bus/X11 sockets, and daemon `state_dir`. In addition, `ProviderRegistry`'s globally unique `model_to_profile` map prevents two accounts of the same vendor from claiming the same upstream model name for multi-account fallback.

## Requirements & Design Decisions

Following codebase/provider reconnaissance and three independent Goldfish spec reviews ([v5_01_zoom_out.md](./reviews/v5_01_zoom_out.md), [v5_02_critic_comprehension.md](./reviews/v5_02_critic_comprehension.md), [v5_03_readiness.md](./reviews/v5_03_readiness.md), resolved in [v5_04_resolution.md](./reviews/v5_04_resolution.md)), v5.0 locks down the following constraints:

### 1. Containment & Sandbox Separation

*   **Keep `Exec` strictly networkless**: Existing `BwrapSpec` and `run_sandboxed` remain unchanged (`--unshare-all`, no network). CLI inference uses a separate `CliSandboxSpec` and `run_cli_sandboxed` with `--unshare-all --share-net --unshare-user --disable-userns --cap-drop ALL --new-session --die-with-parent --clearenv`, sharing internal helpers (`read_capped`, `pre_exec` rlimits without `RLIMIT_NPROC`, `build_systemd_scope_args` with `--collect`, outer-env preservation, and executable validation) inside `aether-sandbox`.
*   **Block host abstract Unix sockets & datagram bypasses**: Under `--share-net`, the host network namespace exposes abstract `AF_UNIX` sockets (`@dbus`, `@/tmp/.X11-unix/X0`, ibus). A new 57-instruction cBPF filter (`build_cli_seccomp_bpf`) extends the 53-instruction base denylist (which already denies `io_uring_setup`, `io_uring_enter`, and `io_uring_register`) to return `EPERM` on both `socket(AF_UNIX, ...)` and `socketpair(AF_UNIX, ...)` using the low 32 bits of `args[0]`.
*   **Explicit SSRF trade-off**: Because `--share-net` shares the host IP network namespace, CLI egress bypasses `aetherd/src/net.rs` SSRF guards and `HttpFetch` capabilities (exposing host loopback, RFC1918 LAN, and cloud IMDS endpoints if a CLI tool executes network requests). AetherOS compensates by disabling CLI built-in tools, isolating the filesystem, gating unverified presets from Goldfish, and documenting the boundary explicitly.
*   **Minimal `/etc` and synthetic `$HOME`**: `claude`, `codex`, and `agy` are self-contained ELF binaries (glibc-only or static-pie), requiring zero Node/Python runtime mounts. Only minimal DNS/TLS paths (`/etc/resolv.conf` canonicalized, `/etc/hosts`, `/etc/nsswitch.conf`, `/etc/ssl`, `/etc/ca-certificates`, `/etc/pki` if present), a bounded `tmpfs` `/home/aether`, an empty `tmpfs` `/work`, and `src != dest` bind mounts are exposed. Host `auth_home` is never polluted with mountpoint stubs.
*   **Higher resource limits without loosening `Exec`**: CLI binaries need more memory, FDs, output buffer, and runtime than agent `Exec` defaults (`256 MiB`, `256` FDs, `256 KiB` stdout, `30 s`). `CliSandboxSpec` defaults to `2 GiB` `MemoryMax`, `TasksMax = 128` (configurable `16..=2048`), `RLIMIT_NOFILE = 1024`, `fsize = 64 MiB`, `max_output_bytes = 1 MiB` (configurable up to `16 MiB`), and `timeout = 120_000 ms`.
*   **Real canonicalized binaries only**: No `PATH` lookup, no `sh -c`, and no Omarchy wrapper shims (`~/.local/state/omarchy/agent-accounts/bin/*`). Re-validate the binary on every spawn (absolute, regular executable, `uid == 0 || uid == euid`, `mode & 0o022 == 0`, disjoint from `state_dir`).

### 2. Tool Isolation & Goldfish Gate

*   **Only `claude` has a verified zero-tool flag**: Local `--help` inspection confirmed `claude -p` exposes `--tools "" --strict-mcp-config --mcp-config '{"mcpServers":{}}' --setting-sources "" --permission-mode dontAsk --permission-prompts none --safe-mode --disable-slash-commands --no-session-persistence` (never `--bare`, which disables OAuth). `codex exec` and `agy -p` lack a hard `--tools ""` flag.
*   **Explicit opt-in & Goldfish refusal**: `codex`, `agy`, and `custom` require `allow_unverified_tool_isolation: true` in `config.json`. Goldfish agents are strictly refused from invoking any CLI profile with `allow_unverified_tool_isolation: true` (both direct and via fallback), returning `CapabilityDenied` and audited as `"SandboxDenied"` by the caller.
*   **No interactive prompts or updates**: Pass `DISABLE_UPDATES=1` and `DISABLE_INSTALLATION_CHECKS=1` to `claude`, `-c check_for_update_on_startup=false` to `codex`, and `--no-server --disable-slash-commands` to `agy` to avoid hanging in synthetic `$HOME`.
*   **No shared-data symlinking**: Do not copy Omarchy's `link_shared()` or `carry_settings()`, which inject user hooks, plugins, MCP servers, `CLAUDE.md`/`AGENTS.md`, and session history into every inference call.

### 3. `auth_home` Isolation, Cross-Process Locking & Drop-Safe Reaping

*   **Strict `auth_home` validation**: Absolute path, opened via `open_confined_dir` (`O_RDONLY | O_DIRECTORY | O_CLOEXEC`, `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, never `O_PATH`), owned by `euid`, mode `<= 0o700`, disjoint from `state_dir`, `socket_path` parent, real `$HOME` itself, exact `/tmp`, `/`, `/etc`, `/var`, `/usr`, and disjoint from every other profile's `auth_home`.
*   **Clean mount layouts**:
    *   `claude`: dedicated dirs mount rw at `/home/aether/.claude-cfg` with `CLAUDE_CONFIG_DIR=/home/aether/.claude-cfg` (atomic `rename(2)` succeeds; sibling `.lock` lands on writable `/home/aether` `tmpfs`). Primary `~/.claude` mounts `~/.claude` rw at `/home/aether/.claude` and mounts sibling `~/.claude.json` (if present, regular non-symlink, `uid == euid`, `mode <= 0o600`) read-only at `/home/aether/.claude.json` so host `~/.claude.json` is never mutated (warning operators to use a dedicated `CLAUDE_CONFIG_DIR` for writable `.claude.json` rotation).
    *   `codex`: mounts `auth_home` rw at `/home/aether/.codex` with `CODEX_HOME=/home/aether/.codex`.
    *   `agy`: keeps `--tmpfs /home/aether` and mounts `auth_home` rw at `/home/aether/.gemini` (never overmounting `/home/aether`). Passes `--input-format stream-json --output-format stream-json` for stdin NDJSON prompts per `agy --help`.
    *   `custom`: optional `auth_home` mounted rw at `/home/aether/.auth` with `AETHER_CLI_AUTH_HOME=/home/aether/.auth`.
*   **Two-layer lock with bounded cancellable wait**: Serialize concurrent turns targeting the same canonical `auth_home` with an in-process per-path async mutex plus advisory `flock(LOCK_EX | LOCK_NB)` on an `open_confined_dir` FD, explicitly calling `flock(LOCK_UN)` on drop (matching `InstanceLock`). Lock wait is bounded (`lock_timeout_ms`, default `120_000 ms`) and cancellable; subprocess `timeout_ms` starts only after acquiring the lock. Never hold `mutation_lock` during lock waits or subprocess runs.
*   **Drop-safe async reaping before unlock**: Execution runs inside a `tokio::spawn` supervisor task registered with daemon shutdown drain. `_lock_guard` and `_flock_fd` are declared before `ChildScopeGuard` so unwind always reaps first. Cancellation/timeout runs `SIGTERM -> 2 s -> SIGKILL`, bounded `systemctl --user stop <unit>` (or `kill(-pgid, SIGKILL)` without cgroup), and `child.wait().await` before dropping the lock guards. Synchronous `Drop` is strictly non-blocking.
*   **Omarchy `seat()` caveat**: Omarchy moves Claude credentials on account switch (`omarchy agent account use`), so users should keep dedicated `auth_home` directories for `aetherd` rather than sharing a live seated account. `aetherd` never copies, moves, or reads credential files directly and never scans `/proc`.

### 4. Structured Prompt/Envelope, Secret Boundary, Error Matrix & Budgets

*   **Stdin-only JSON prompt & strict JSON Schema**: Serialize `InferenceRequest` as structured JSON (`protocol: "aether-cli-v1"`) with verbatim model instructions over stdin via a concurrent writer task (never argv). Pass strict JSON Schemas with `additionalProperties: false` and `{"name": string, "arguments_json": string}` so Codex `--output-schema`, Claude `--json-schema`, and Agy `--json-schema` all accept the schema.
*   **Strict hand-rolled stdout envelope**: Zero new JSON-Schema crate; unwrap the vendor outer JSON (checking `claude` `is_error`, `codex` `turn.failed`/`error`, `agy` error events) and validate the inner envelope strictly with `serde_json::Value` (zero fuzzy brace-scraping). Accept `arguments_json` (parsed into a JSON object) and direct `arguments` (JSON object) for mock/custom CLIs. `tools.is_empty()` (`VcmCompact`) uses `"text_only"` mode and rejects any `tool_calls`. Non-empty tools caps `tool_calls.len() <= 16`, verifies every `name` is in `req.tools`, and mints `call_id` inside `aetherd`. Truncated stdout is always a hard error (`read_capped` closes pipe and kills child).
*   **Zero raw stderr/stdout leakage**: Raw CLI stderr/stdout never enters `KernelError`, `ProtocolError`, `audit.db`, `KernelEvent`, or `tracing`. Failures map to fixed `CliFailureClass` values.
*   **Shared `CircuitBreaker` & strict error matrix**: Extract `CircuitBreaker` and `ProbeGuard` from `openai.rs` into `aetherd/src/breaker.rs`. Match `QuotaLimited` and `AuthExpired` only on non-zero exit or structured vendor error fields using anchored phrases (never raw model stdout, never bare `"auth"`/`"401"`/`"429"`). `Timeout`, `QuotaLimited`, and `AuthExpired` map to `InferenceUnavailable` (breaker + fallback eligible, zero retries on quota/auth; `AuthExpired` trips immediately). `SpawnError`, `OutputTruncated`, `MalformedOutput`, `NonZeroExit`, `LockTimeout`, and `Cancelled` map to `InferenceFailed` (no breaker trip, no fallback).
*   **Token budget floor & calibration**: Apply `max(reported, kernel_estimate)` in both `ask.rs` and `vcm_rpc.rs` via a shared helper, and charge prompt estimate on failed spawns (`MalformedOutput`, `OutputTruncated`, `Timeout`) where the child actually ran. Keep `chars_per_token_milli` calibration gated to `"openai" | "cassette"` so CLI hidden system prompts do not skew estimates.

### 5. Multi-Account Routing, Config, Observability & Discovery

*   **Per-profile `model_aliases` & `ProviderBackend`**: Optional `model_aliases: BTreeMap<String, String>` maps distinct local claimed model names (no leading `-`) in `ProviderRegistry` to upstream model names sent to providers/CLIs, allowing multiple accounts of the same vendor (or multiple `openai` endpoints) to coexist and fall back cleanly. `kind: "cassette"` forbids `cli` inner in v5.0, enabling `ProviderBackend::{Standard, Cli}` inside `ProviderRegistry` for direct cancellation and Goldfish gating without touching `InferenceProvider`.
*   **Observability**: Add `unverified_tool_isolation: bool` and `last_error_class: Option<String>` (`#[serde(default)]`) to `ProviderProfileInfo` without exposing host `auth_home` or `binary` paths. Add 4 `#[serde(default)]` `MetricsSnapshot` fields (`cli_spawns_total`, `cli_failures_total`, `cli_output_truncations_total`, `cli_auth_lock_wait_ms_total`), expanding metrics from 42 fields / 46 series to 46 fields / 50 series. Audit each CLI spawn from callers as `event_type = "CliInference"` with safe metadata only (`agent_id`, `actor_uid`, profile, basename, failure class, exit code, duration, byte counts, lock wait).
*   **Client-side `aether provider discover`**: Local-only subcommand in `aether-cli` (no daemon RPC, uses `aether_sandbox::read_regular_file_nofollow`, no `libc` dep in `aether-cli`). Binary-first discovery resolves `PATH` symlinks to real binaries (skipping Omarchy shims and wrapper scripts), reads Omarchy metadata JSON best-effort (`256 KiB` cap, ignores `.pending/`, never opens credential files), validates candidate `auth_home` paths, supports `--json`, prints copy-pastable `config.json` snippets, reminds the user to `chmod 600` (`config.json`) / `chmod 700` (`auth_home`), and warns about Claude `seat()`.

## Goals vs. Non-Goals

### Goals

*   Run unmodified vendor CLIs (`claude`, `codex`, `agy`, `custom`) inside an isolated `CliSandboxSpec` with `--share-net` and `AF_UNIX`-blocking 57-insn cBPF seccomp, leaving agent `Exec` strictly networkless.
*   Prevent cross-turn and cross-daemon OAuth refresh corruption via strict `auth_home` validation, `open_confined_dir` + `flock` (`LOCK_UN` on drop) + async mutex locking, and drop-safe async reaping before unlock.
*   Enforce Goldfish refusal on unverified tool isolation, structured `aether-cli-v1` stdin JSON + strict stdout schemas (`arguments_json`), zero raw stderr/stdout leakage, and conservative token-budget charging (including `VcmCompact` and failed spawns).
*   Support multi-account CLI routing via `model_aliases`, `ProviderBackend::{Standard, Cli}`, shared `CircuitBreaker`, strict failure classification, 50 Prometheus series, `"CliInference"` spawn audits, and client-side `aether provider discover [--json]`.
*   Maintain protocol compatibility (`1..=6`), zero DB migration (`STATE_SCHEMA_VERSION = 4`), zero new Cargo dependencies, and offline CI verification using mock Python CLIs.

### Non-Goals

*   Direct OAuth token extraction, copying, refresh, or HTTP proxying against vendor subscription APIs.
*   Wrapping `kind: "cli"` inside `kind: "cassette"` (forbidden in v5.0).
*   Grok or Muse presets (deferred until binaries are installed locally and verified).
*   Stateful long-lived CLI worker pools (`stream-json` sessions, `agy acp`, `codex app-server`).
*   Replacing `--share-net` with an `--unshare-net` vendor-allowlist proxy inside v5.0 (future improvement).
*   Corporate `HTTPS_PROXY` / `HTTP_PROXY` forwarding (unsupported due to `--clearenv`).
*   Direct credential-file polling for subscription quotas.
*   Modifying `aether doctor` JSON shape (`obj.len() == 11` unchanged).
*   Fixing adjacent `openai.rs:584` HTTP error-body truncation scrubbing (future improvement).

## Key Decisions Summary

| Area | Decision |
| :--- | :--- |
| Versioning | Workspace `5.0.0`, `PROTOCOL_VERSION = 6` (`1..=6`), `STATE_SCHEMA_VERSION = 4` unchanged, zero new deps |
| CLI Sandbox | New `CliSandboxSpec` / `run_cli_sandboxed` + 57-insn cBPF (`socket`/`socketpair` `AF_UNIX` -> `EPERM`); shared internal helpers; `BwrapSpec` unchanged |
| Tool Isolation | `claude` verified zero-tool (`--setting-sources ""`, empty `--mcp-config`); `codex`/`agy`/`custom` require `allow_unverified_tool_isolation: true` and are denied to Goldfish |
| `cassette` + `cli` | Forbidden in v5.0; `ProviderBackend::{Standard, Cli}` inside `ProviderRegistry` |
| `auth_home` Lock | `open_confined_dir` (`O_RDONLY`) + `flock(LOCK_EX \| LOCK_NB)` with `LOCK_UN` on drop + async mutex; drop-safe async supervisor reap before unlock |
| Error Taxonomy | Strict phrase matching on stderr/vendor error fields only; `Timeout`/`QuotaLimited`/`AuthExpired` -> `InferenceUnavailable` (no retry on quota/auth; `AuthExpired` trips immediately) |
| Budget & Calibration | Shared `compute_step_tokens` floor in `ask.rs` + `vcm_rpc.rs` (plus prompt charge on failed spawns); calibration on `"openai" \| "cassette"` only |
| Wire & Metrics | `ProviderProfileInfo` +2 `#[serde(default)]` fields; `MetricsSnapshot` +4 fields (46 fields / 50 series); `"CliInference"` audit event |
| Discovery | Client-side `aether provider discover [--json]`, binary-first + best-effort metadata JSON via `read_regular_file_nofollow`, never touches creds |
