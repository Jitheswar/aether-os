# AetherOS v5.0 Specification: Subscription-Backed CLI Inference Providers

*   **Author:** Jitheswar
*   **Date:** 2027-01-01
*   **Status:** Implemented (v5.0 — see [v5_04_resolution.md](./reviews/v5_04_resolution.md) & [v5_05_drift_report.md](./reviews/v5_05_drift_report.md))
*   **Predecessor:** [AetherOS v4.0](./aether-os-v4.md) (workspace `4.0.0`, `PROTOCOL_VERSION = 5`, `STATE_SCHEMA_VERSION = 4`, 46 Prometheus series)
*   **Concepts Brief:** [AetherOS v5.0 Concepts Brief](./aether-os-v5-brief.md)

--------------------------------------------------------------------------------

## Overview

AetherOS v5.0 adds subscription-backed CLI inference providers (`kind: "cli"`) to `aetherd` across the existing five acyclic Rust crates (`aether-proto`, `aether-sandbox`, `aether-kernel`, `aetherd`, `aether-cli`). It executes unmodified official vendor CLI binaries (`claude`, `codex`, `agy`, or an explicit `custom` adapter) inside a dedicated bubblewrap sandbox (`CliSandboxSpec` / `run_cli_sandboxed`) that keeps filesystem, user, PID, IPC, UTS, and environment isolation while enabling IP network access (`--share-net`) and refusing Unix sockets, except connected `SOCK_STREAM` pairs, via a new 60-instruction cBPF seccomp filter.

Existing agent `Exec` sandboxing (`BwrapSpec` / `run_sandboxed`) remains strictly networkless and unchanged at its public API. v5.0 introduces zero new external Cargo dependencies, keeps `aether-proto` and `aether-kernel` safe Rust (`#![forbid(unsafe_code)]`), raises `STATE_SCHEMA_VERSION` from `4` to `5` for the one new column `agents.effort` (`BACKUP_DB_FILES` unchanged), bumps workspace crate versions from `4.0.0` to `5.0.0`, raises `PROTOCOL_VERSION` from `5` to `6` (`1..=6` accepted), adds 4 Prometheus series (`46 -> 50`), and adds client-side `aether provider discover [--json]`.

v5.0 also lets users choose the model and its effort level for an agent, for a single question and as a default of a profile, on HTTP APIs as well as on subscriptions (§7). This was added after the reviews of this specification.

### Terminology Glossary

*   **`CliSandboxSpec` / `run_cli_sandboxed`**: Separate sandbox specification and runner in `aether-sandbox/src/cli_bwrap.rs` used only by `aetherd`'s `CliInferenceProvider`. Never used by agent `Exec`.
*   **`auth_home`**: Host directory holding a vendor CLI's login credentials (e.g., `~/.claude`, `~/.codex`, or a dedicated `0o700` directory). Validated on startup and every spawn; mounted only inside synthetic `/home/aether` (never overmounting `/home/aether` itself).
*   **`allow_unverified_tool_isolation`**: Must be `true` on `codex`, `agy`, and `custom` profiles, because the vendor CLI exposes no verified hard zero-tool flag (`--tools ""`). On `agy` and `custom` it is an opt-in that the user has to write into the config. On `codex` it is the default, because `aetherd` takes away its tools one by one (§4D) and drops the answer if it used one anyway (§5B). Goldfish agents are strictly refused from invoking any profile with this flag set to `true`.
*   **`model_aliases`**: Optional `BTreeMap<String, String>` on `ProviderProfileConfig` mapping a locally claimed model name in `ProviderRegistry` to the upstream model string sent to the provider or CLI.
*   **`Effort`**: How much a model thinks before it answers: `none`, `minimal`, `low`, `medium`, `high`, `xhigh` or `max`. Vendors also call it the reasoning level.
*   **`CliFailureClass`**: Fixed enum of safe diagnostic failure categories (`SpawnError`, `Timeout`, `QuotaLimited`, `AuthExpired`, `ModelRejected`, `OutputTruncated`, `MalformedOutput`, `NonZeroExit`, `LockTimeout`, `Cancelled`). Raw CLI stderr and stdout never leave the subprocess adapter.
*   **`aether-cli-v1`**: Structured JSON prompt written on stdin and strict JSON response envelope validated on stdout by hand-rolled `serde_json::Value` checks.
*   **`ProviderBackend`**: Internal enum in `aetherd/src/providers.rs` (`Standard(Arc<dyn InferenceProvider>) | Cli(Arc<CliInferenceProvider>)`) allowing `ProviderRegistry` to pass `CancellationToken` and `caller_role` directly to CLI profiles without altering `aether-kernel::infer::InferenceProvider`.
*   **Inherited v4.0 / external terms**:
    *   **`Elephant` / `Goldfish`** (`AgentRole`): Long-lived full-capability agents vs. restricted read-only delegated workers (`is_goldfish_allowed_scope` in `aether-kernel/src/cap.rs`).
    *   **`TurnGate`**: Bounded concurrency semaphore governing active LLM turns in `aether-kernel/src/sched.rs`.
    *   **`cassette` / `CassetteProvider`**: Offline record/replay inference wrapper (`aether-kernel/src/infer.rs`, `aetherd/src/lib.rs`) using `cassette_dir` and `cassette_mode` (`"record" | "replay"`).
    *   **`CircuitBreaker` / `ProbeGuard`**: Failure-threshold/cooldown circuit breaker and RAII half-open probe guard (moved from `openai.rs` to `aetherd/src/breaker.rs`).
    *   **`open_confined_dir`**: `aether-sandbox/src/openat2.rs` helper opening a directory with `O_RDONLY | O_DIRECTORY | O_CLOEXEC` and `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS` (suitable for `fstat` and `flock`, unlike `O_PATH` `open_dir_path_nosymlink`).
    *   **`DENIED_SYSCALLS`**: The 45 Linux x86_64 syscalls denied with `EPERM` in `aether-sandbox/src/seccomp.rs` (including `io_uring_setup = 425`, `io_uring_enter = 426`, `io_uring_register = 427`).
    *   **`validate_model_name`**: Grammar validator in `aether-kernel/src/cap.rs` (v5.0 also rejects a leading `-`. Any other character of `[A-Za-z0-9._:/-]` may come first, so v4.0 configs that name a local model by its path keep working).
    *   **`AuditActor` / `MonotonicClock`**: Async hash-chained SQLite audit logger (`log_critical` / `log_normal` in `aetherd/src/audit.rs`) and non-decreasing daemon clock (`aetherd/src/daemon/mod.rs`).
    *   **`chars_per_token_milli`**: Per-agent adaptive estimator in `aether-kernel/src/vcm.rs` calibrated only from `"openai" | "cassette"` prompt usage (`aetherd/src/daemon/ask.rs`).
    *   **`over_budget`**: Post-call preemption check in `aetherd/src/daemon/ask.rs` when `token_budget_used + step_tokens > token_budget_total`.
    *   **`SsrfSafeResolver`**: DNS/IP egress guard in `aetherd/src/net.rs` applied to `HttpFetch` (bypassed by `--share-net`).
    *   **`aether doctor`**: Local host diagnostic command whose JSON output keeps `obj.len() == 11` unchanged.
    *   **Omarchy / `seat()` / `.pending/`**: Optional external Linux desktop account manager storing metadata JSON at `${XDG_STATE_HOME:-$HOME/.local/state}/omarchy/agents/accounts/<provider>.json`, wrapper shims under `omarchy/agent-accounts/bin/`, and in-flight logins under `.pending/`. For Claude, Omarchy's `seat()` moves credential files on account switch.

### v5.0 Core Invariants

1.  **Zero new external Cargo dependencies & safe leaf crates**: Only crates locked in `Cargo.lock` may be referenced. `Cargo.toml` bumps `[workspace.package] version` from `"4.0.0"` to `"5.0.0"`. `aether-proto` and `aether-kernel` retain `#![forbid(unsafe_code)]`.
2.  **Acyclic 5-crate DAG unchanged**:
    *   `aether-proto` -> *(none)*
    *   `aether-sandbox` -> *(none)*
    *   `aether-kernel` -> `aether-proto` *(pure; zero filesystem/network I/O)*
    *   `aetherd` -> `aether-proto`, `aether-sandbox`, `aether-kernel`
    *   `aether-cli` -> `aether-proto`, `aether-sandbox` *(dev-dep only: `aetherd`)*
3.  **Agent `Exec` remains strictly networkless**: `BwrapSpec`, `run_sandboxed`, and `build_seccomp_filter` (53 instructions) preserve their existing public API and networkless behavior.
4.  **Explicit `--share-net` boundary**: CLI sandboxes pass `--share-net` so official CLIs reach vendor endpoints. Because `--share-net` shares the host IP network namespace, CLI egress bypasses `aetherd/src/net.rs` (`SsrfSafeResolver`) and `HttpFetch` capabilities. Host abstract and filesystem `AF_UNIX` sockets are blocked by `build_cli_seccomp_bpf` returning `EPERM` on `socket(AF_UNIX, ...)` and on `socketpair(AF_UNIX, ...)` of every type but `SOCK_STREAM` (§2A).
5.  **Wire compatibility & lossless DB migration**:
    *   `PROTOCOL_VERSION = 6` (`is_supported_protocol_version` accepts `1..=6`; `0` and `>= 7` return `ErrorCode::UnsupportedProtocolVersion`; responses carry `protocol_version = 6`).
    *   All new DTO fields carry `#[serde(default)]`; legacy JSON tests in `aether-proto` cover `1..=6`.
    *   `STATE_SCHEMA_VERSION = 5` adds the nullable column `agents.effort`. `BACKUP_DB_FILES = ["state.db", "audit.db", "semfs.db"]` is unchanged.
    *   `SyscallRequest` grows from 60 to 61 variants (`AgentSetModel`). `ResponsePayload` (56), `CapabilityScope` (10), and `ErrorCode` (13) variant counts are unchanged.
6.  **Drop-safe async reaping before `auth_home` unlock**: No queued turn may acquire the `auth_home` lock until every process in the prior CLI's sandbox has exited.
7.  **Zero raw CLI output leakage**: Raw CLI stdout and stderr never enter `KernelError`, `ProtocolError`, `audit.db`, `KernelEvent`, `tracing`, `ProviderProfileInfo`, or VCM history.
8.  **Goldfish isolation gate**: Goldfish agents are strictly refused from invoking any CLI profile with `allow_unverified_tool_isolation: true` (both direct dispatch and fallback hops), returning `ErrorCode::CapabilityDenied` and audited once by callers via `audit_if_sandbox_denied` (`"SandboxDenied"`).
9.  **No zero-token budget bypass**: Every CLI inference step (`ask.rs` AND `vcm_rpc.rs`) charges at least `compute_step_tokens` (`max(reported, kernel_estimate)`), and failed spawns where the child ran (`MalformedOutput`, `OutputTruncated`, `NonZeroExit`, `Timeout`) charge the serialized prompt estimate at once, before any fallback starts.
10. **No `cassette` + `cli` wrapping in v5.0**: `kind: "cassette"` accepts only `deterministic` or `openai` inner providers, preventing hidden bypasses of the Goldfish gate, budget floor, calibration guard, and cancellation handle.
11. **Offline testability**: All v5.0 features are verified offline under `cargo test --workspace --locked` with a mock Python CLI inside real `bwrap --share-net`, seccomp, and cgroup v2 scopes.
12. **Login directories are out of agents' reach**: No capability may overlap an `auth_home` (equal, descendant, or ancestor), as for `state_dir`. The kernel refuses it with `SandboxDenied` when it is granted and each time it is used, because it can be older than the CLI profile. `SemFsIndex` and `DaemonBackup` refuse such a path too, and `semfs.db` forgets at startup what it holds of one. All of this also covers the profiles of a config file that `--provider` overrides.
13. **Agents can't replace what the daemon runs**: No capability may allow writing to a directory that contains the config file, `bwrap`, `systemd-run`, `systemctl`, the `binary` of a CLI profile, or a symlink that leads to one of them. `aetherd` refuses to start if one of them is inside an `auth_home`, where a CLI could replace it.
14. **Prompts can't mention files**: A vendor CLI may replace `@path` in its prompt with the content of that file, even with all its tools switched off. So the request on stdin contains no `@` (§5A).
15. **An effort belongs to the model it was chosen for**: Whoever names a model, and every fallback, gets the default effort of that model, never one that was chosen for another (§7).

--------------------------------------------------------------------------------

## Problem Statement

1.  **No subscription-backed inference path**: `aetherd` requires API keys for `openai` profiles; consumer subscriptions cannot be used via OAuth proxying due to vendor restrictions and refresh-token races.
2.  **Uncontained vendor CLIs break AetherOS boundaries**: Running `claude`, `codex`, or `agy` directly on the host exposes user files, `state_dir`, environment secrets, D-Bus/X11 sockets, and built-in shell/file/MCP tools.
3.  **Single-use OAuth refresh races under concurrency & cancellation**: Dropping `complete_routed` in `tokio::select!` without reaping the full subprocess/scope before unlocking `auth_home` corrupts single-use refresh tokens.
4.  **Unstructured CLI output & error leakage**: Consumer CLIs lack native stateless OpenAI tool-calling RPC, omit usage or include large hidden system prompts, and can echo bearer tokens or cookies on stderr.
5.  **Multi-account model-claim collision**: `ProviderRegistry`'s globally unique `model_to_profile` map prevents two profiles of the same vendor (or two `openai` endpoints) from claiming the same upstream model string during fallback. `model_aliases` lets profiles register distinct local alias names mapped to the same upstream model.

--------------------------------------------------------------------------------

## Goals & Non-Goals

### Goals

*   Add `CliSandboxSpec`, `run_cli_sandboxed`, `read_regular_file_nofollow`, shared internal sandbox helpers, and 60-instruction `build_cli_seccomp_bpf` / `create_cli_seccomp_pipe` in `aether-sandbox`.
*   Add `auth_home` validation (`open_confined_dir` + `LOCK_UN`), clean `claude`/`codex`/`agy`/`custom` mount layouts, `AuthLockTable`, and drop-safe async supervisor reaping in `aetherd/src/cli_provider.rs`.
*   Extract `CircuitBreaker` + `ProbeGuard` into `aetherd/src/breaker.rs` shared by `openai.rs` and `cli_provider.rs`.
*   Add `model_aliases`, `kind: "cli"`, `CliProfileConfig` (redacted `Debug`), `ProviderBackend::{Standard, Cli}`, and `SandboxRuntime` plumbing in `config.rs`, `lib.rs`, `providers.rs`, and `daemon/mod.rs`.
*   Embed verbatim `aether-cli-v1` stdin instructions, strict JSON Schemas (`arguments_json`), hand-rolled stdout validator, strict `CliFailureClass` classification, Goldfish gate, and shared `compute_step_tokens` floor across `ask.rs` and `vcm_rpc.rs`.
*   Add `ProviderProfileInfo` metadata fields, 4 `MetricsSnapshot` fields (46 fields / 50 Prometheus series), `"CliInference"` spawn audits, and client-side `aether provider discover [--json]`.
*   Let users choose a model and an effort level per agent, per question and per profile, for every kind of provider (`AgentSetModel`, `--effort`, `default_effort`).
*   Verify all Critical User Journeys (`v5_cuj26`..`v5_cuj34`) offline under `cargo test --workspace --locked`.

### Non-Goals

*   Extracting, storing, copying, or proxying consumer OAuth tokens over HTTP.
*   Wrapping `kind: "cli"` inside `kind: "cassette"` (forbidden in v5.0).
*   Grok (`grok`) or Muse (`muse`) presets (deferred until installed locally and verified).
*   Persistent CLI session pools (`stream-json` bidirectional loops, `agy acp`, `codex app-server`).
*   Replacing `--share-net` with an `--unshare-net` vendor-allowlist proxy (tracked under Future Improvements).
*   Corporate `HTTPS_PROXY` / `HTTP_PROXY` environment forwarding (unsupported due to `--clearenv`).
*   Modifying `aether doctor` JSON layout (`obj.len() == 11` unchanged).
*   Direct quota polling from vendor credential files.
*   Hard upstream enforcement of `max_tokens` or `temperature` on consumer CLIs.
*   Fixing adjacent `openai.rs:584` error-body truncation scrubbing (tracked under Future Improvements).

--------------------------------------------------------------------------------

## Critical User Journeys (v5.0 Additions)

### CUJ 26: Sandboxed CLI Execution, Synthetic `$HOME`, & `AF_UNIX` Blocking
*   **Given**: `aetherd` runs with a `kind: "cli"` profile pointing to a mock `#!/usr/bin/python3` executable that records `argv`, `env`, `cwd`, `ls $HOME`, attempts `socket(AF_UNIX, ...)`, attempts `socketpair(AF_UNIX, SOCK_DGRAM, 0)`, and attempts a loopback TCP connect.
*   **When**: An Elephant runs `Ask` against that profile.
*   **Then**: The mock sees `HOME=/home/aether`, empty `cwd=/work`, no host `HOME` or daemon env vars, prompt arriving only on stdin (absent from `argv`), mounted `auth_home` under `/home/aether/...` (never overmounting `/home/aether`), TCP connect succeeding under `--share-net`, and both `socket(AF_UNIX, ...)` and `socketpair(AF_UNIX, SOCK_DGRAM, 0)` returning `EPERM`. Agent `Exec` continues failing all network connects under `--unshare-all`.

### CUJ 27: Strict Stdin JSON Prompt, Tool-Call Envelope, & `VcmCompact`
*   **Given**: A mock CLI echoes a valid `{"content":null,"tool_calls":[{"name":"fs_read","arguments_json":"{\"rel_path\":\"hello.txt\"}"}]}` envelope on step 0, inspects step 1 stdin, and returns `{"content":"done","tool_calls":[]}` on step 1.
*   **When**: (a) An Elephant runs `Ask` with `FsRead`; (b) the mock returns prose containing `{...}`, an unknown tool name, `17` tool calls, invalid `arguments_json` (non-object JSON), or truncated JSON; (c) an operator runs `VcmCompact` and the mock returns non-empty `tool_calls` (or `usage: 0`).
*   **Then**: (a) Step 0 executes `fs_read`, mints a daemon `call_id` (ignoring any model-supplied ID), and step 1 stdin contains the matching `tool` message inside structured JSON; (b) all malformed/unknown/oversize/truncated envelopes fail with `InferenceFailed` without tripping the circuit breaker; (c) `VcmCompact` passes `"mode":"text_only"`, rejects any non-empty `tool_calls` with `InferenceFailed`, and charges `compute_step_tokens` (`max(reported, kernel_estimate)`).

### CUJ 28: Drop-Safe Cancellation Reaping & `auth_home` Lock Serialization
*   **Given**: A mock CLI writes periodic heartbeats to a writable test file and holds open a file inside `auth_home`.
*   **When**: (a) Turn 1 is paused (`PauseAgent`) or killed (`KillAgent`) mid-inference while Turn 2 is queued on the same `auth_home`; (b) an external process holds `flock(LOCK_EX)` on `auth_home` longer than `lock_timeout_ms`.
*   **Then**: (a) Turn 1's child and systemd scope (or process group) are killed and reaped before Turn 2 acquires the `auth_home` lock (no overlapping heartbeats, scope unit gone); (b) Turn 2 fails with `InferenceFailed` (`LockTimeout`) without tripping the circuit breaker, and cancellation while waiting on the lock returns `Cancelled` promptly.

### CUJ 29: `auth_home` & Binary Validation Refusals
*   **Given**: Misconfigured CLI profiles using: a symlinked `auth_home`, mode `0o755` `auth_home`, `auth_home` overlapping `state_dir`, equal to `$HOME`, or overlapping another profile's `auth_home`, a relative binary path, a group- or world-writable binary, a model name starting with `-`, `kind: "cassette"` with `cli`, an `agy`/`custom` profile without `allow_unverified_tool_isolation: true`, or a `codex` profile that sets it to `false`.
*   **When**: `aetherd` starts (or spawns when file permissions change after boot).
*   **Then**: Startup or spawn fails closed with `InvalidConfig` / `SpawnError` (no shell fallback, no `PATH` lookup, no partial mount, no mountpoint stub created in host `auth_home`).

### CUJ 30: Error Classification, Breaker Safety, Fallback, & `model_aliases`
*   **Given**: Two CLI profiles with distinct local alias keys pointing to the same upstream model: `acct-a` (`model_aliases: { "sonnet-primary": "claude-sonnet-4-6" }`, `default_model: "sonnet-primary"`, `fallback_provider: "acct-b"`, `fallback_model: "sonnet-backup"`) and `acct-b` (`model_aliases: { "sonnet-backup": "claude-sonnet-4-6" }`, `default_model: "sonnet-backup"`). Elephant `E` holds `Infer { max_tokens_per_turn: 256, allowed_models: ["sonnet-primary", "sonnet-backup"] }`.
*   **When**: `acct-a` returns (a) `MalformedOutput` repeatedly (including stdout containing `"auth 401 429 quota"`), (b) `Timeout`, (c) non-zero exit with stderr `"usage limit exceeded"`, (d) non-zero exit with stderr `"not logged in"`, (e) non-zero exit with stderr `"There's an issue with the selected model (…)"`.
*   **Then**: (a) `MalformedOutput` returns `InferenceFailed`, does not trip `acct-a`'s breaker, and does not fall back; (b) `Timeout` maps to `InferenceUnavailable`, trips breaker after threshold, and falls back to `acct-b` (sending upstream `"claude-sonnet-4-6"`); (c) `QuotaLimited` makes zero retries, maps to `InferenceUnavailable`, updates `last_error_class = "quota_limited"`, and falls back to `acct-b`; (d) `AuthExpired` makes zero retries, trips `acct-a`'s breaker immediately, maps to `InferenceUnavailable`, updates `last_error_class = "auth_expired"`, and falls back to `acct-b`; (e) `ModelRejected` returns `InferenceFailed`, charges nothing, does not trip the breaker, and does not fall back.

### CUJ 31: Goldfish Unverified-Tool-Isolation Gate
*   **Given**: A `codex` (or `agy`/`custom`) profile with `allow_unverified_tool_isolation: true` and a `claude` profile with `allow_unverified_tool_isolation: false`.
*   **When**: (a) A Goldfish agent invokes `Ask` targeting the unverified profile; (b) a Goldfish agent invokes `claude` whose fallback is the unverified profile and `claude` returns `InferenceUnavailable`; (c) an operator switches a Goldfish to the unverified profile with `AgentSetModel`, and it invokes `Ask`.
*   **Then**: All attempts return `ErrorCode::CapabilityDenied` and write a critical `"SandboxDenied"` audit record (emitted once by the caller via `audit_if_sandbox_denied`); the unverified CLI is never spawned.

### CUJ 32: Zero Raw Stderr Leakage, Budget Floor, Failed-Spawn Charge, & Calibration Guard
*   **Given**: An Elephant with `token_budget = 200` runs `Ask` against a mock CLI that (a) reports `usage: { input_tokens: 0, output_tokens: 0 }`, and (b) writes a registered secret plus a fake `sk-ant-api03-TESTSECRETVALUE` token to stderr and exits non-zero.
*   **When**: `Ask` completes and fails.
*   **Then**: (a) `ask.rs` charges `max(reported, kernel_estimate) > 0` tokens via `compute_step_tokens` and leaves `chars_per_token_milli` unchanged; (b) on non-zero/malformed/truncated/timeout failure after spawning, the prompt token estimate is charged, and neither the response, `audit.db` (`"CliInference"`), `KernelEvent`, `ProviderProfileInfo.last_error_class`, nor logs contain the registered secret or `sk-ant-api03-TESTSECRETVALUE`.

### CUJ 33: Wire v6 Compatibility, 50 Prometheus Series, & Client-Side `aether provider discover`
*   **Given**: A temp `XDG_STATE_HOME` with a valid Omarchy `accounts/claude.json` fixture, a `.pending/` dir, a planted FIFO named `.credentials.json` (any open would hang the test), a symlinked `accounts/codex.json`, and a v4.0 client sending `protocol_version = 5` JSON omitting new v5.0 DTO fields.
*   **When**: Operator runs `aether provider discover` (and `--json`), `aether daemon metrics --prometheus`, and sends v1–v6 requests (`0` and `7` also tested).
*   **Then**: `discover` reads only the valid non-symlink metadata JSON (`<= 256 KiB`) via `aether_sandbox::read_regular_file_nofollow`, ignores `.pending/`, never opens the FIFO, prints `config.json` snippets with `chmod 600` / `chmod 700` guidance and Claude `seat()` caveat, and makes zero daemon RPCs. Prometheus emits 50 `aether_*` series. v1–v6 succeed with `protocol_version = 6` responses; `0` and `7` fail with `UnsupportedProtocolVersion`.

### CUJ 34: Model and Effort of an Agent, a Question and a Profile
*   **Given**: Two `claude` profiles, one with a `default_effort`, whose mock CLI answers with the model and the effort it was started with, and two `openai` profiles on loopback, one the fallback of the other. The fallback refuses `max_tokens`, as OpenAI's reasoning models do.
*   **When**: (a) An operator spawns an agent with a model and an effort, asks it with and without choices of their own, and changes it with `AgentSetModel`, also while a turn runs and across a restart; (b) they fork and compact it, delegate to Goldfish agents and swarms, and let a trigger wake it; (c) they ask over HTTP, and the first API goes down; (d) a reasoning model uses up its tokens before it answers; (e) a level that the profile doesn't know is asked for anywhere; (f) `aetherd` starts without profiles, with `AETHER_LLM_EFFORT` or `llm_effort`.
*   **Then**: (a), (b) every run gets the question's choice, else the agent's, else the profile's default, and whoever names a model inherits no effort; `AgentSetModel` fails with `AgentNotReady` during the turn and is saved otherwise; (c) a request with an effort has `reasoning_effort` and no `temperature`, every request has the agent's limit in a field that the model takes, and the fallback gets its own default effort; (d) the turn fails with an error that names the limit, charges the tokens and leaves no trace in the history; (e) it is refused with `InvalidRequest` and the known levels, before an approval, a rate charge or a run; (f) agents without a choice get that effort.

--------------------------------------------------------------------------------

## Technical Architecture

```text
+-------------------------------------------------------------------------+
| aetherd                                                                 |
|  ask.rs / vcm_rpc.rs / trigger.rs                                       |
|    `-- ProviderRegistry::complete_routed(req, cancel, caller,           |
|                                          auth_fb) -> RoutedMeta         |
|          |-- checks Goldfish gate on primary AND fallback profile       |
|          |-- resolves model_aliases[req.model] -> upstream model        |
|          `-- ProviderBackend::Cli(Arc<CliInferenceProvider>)            |
|                |-- shared CircuitBreaker / ProbeGuard (breaker.rs)      |
|                |-- checks auth_home disjointness & open_confined_dir    |
|                |-- tokio::spawn supervisor (tracked for shutdown drain) |
|                |     |-- _lock_guard (async Mutex) + _flock_fd (LOCK_UN)|
|                |     |   (declared first, so they are freed last)       |
|                |     |-- run_cli_sandboxed()                            |
|                |     |     |-- systemd-run --user --scope --collect     |
|                |     |     |   (2 GiB / configurable TasksMax, def 128) |
|                |     |     |-- bwrap --unshare-all --share-net          |
|                |     |     |   --unshare-user --disable-userns          |
|                |     |     |   --cap-drop ALL --new-session             |
|                |     |     |   --die-with-parent --clearenv             |
|                |     |     |   --seccomp <60-insn fd>                   |
|                |     |     |   (no AF_UNIX except SOCK_STREAM pairs)    |
|                |     |     |-- minimal /etc ro-binds (+ /etc/pki),      |
|                |     |     |   tmpfs /home/aether, tmpfs /work,         |
|                |     |     |   src!=dest auth_home bind                 |
|                |     |     `-- concurrent stdin, stdout and stderr      |
|                |     `-- async SIGTERM->SIGKILL + wait on a pidfd       |
|                |         BEFORE unlocking _flock_fd / _lock_guard       |
|                |-- vendor outer unwrap + strict serde_json::Value check |
|                |-- anchored CliFailureClass matcher (no raw stdout!)    |
|                `-- the supervisor audits "CliInference"                 |
+-------------------------------------------------------------------------+
```

### 1. Versioning, Compatibility & Rollback

*   **Workspace version**: `[workspace.package] version = "5.0.0"` in `Cargo.toml`. `git diff Cargo.lock` must show only the 5 workspace crate version bumps.
*   **Protocol version**: `pub const PROTOCOL_VERSION: u16 = 6;` in `crates/aether-proto/src/types.rs`. `is_supported_protocol_version` accepts `1..=6`; `0` and `>= 7` return `ErrorCode::UnsupportedProtocolVersion`. Responses carry `protocol_version = 6`.
*   **Database schema**: `STATE_SCHEMA_VERSION` goes from `4` to `5`: `ALTER TABLE agents ADD COLUMN effort TEXT`, without a `CHECK`, because one can only be changed by rebuilding the table. `AUDIT_SCHEMA_VERSION = 1`, `SEMFS_SCHEMA_VERSION = 1`, and `BACKUP_DB_FILES` are unchanged.
*   **Downgrade / rollback**: An older v4.0 `aetherd` exits at startup on `kind: "cli"` ("unsupported kind") and on unknown JSON keys (`deny_unknown_fields`: `model_aliases`, `cli`, `default_effort`, `llm_effort`). It also refuses a `state.db` of v5. Operators downgrading from v5.0 to v4.0 must remove all `kind: "cli"` profiles and v5.0 keys from `config.json`, and restore a backup from before the upgrade. A v5.0 daemon accepts unmodified v4.0 configs and migrates v4.0 `state.db` files at its first start.

### 2. `aether-sandbox` CLI Sandbox & Shared Helpers

Existing `BwrapSpec`, `run_sandboxed`, and `build_seccomp_filter` (53 instructions) remain networkless and unchanged in public API. Both runners start and end their sandbox through the private `aether-sandbox/src/process.rs` (`SandboxProcess`) instead of duplicating plumbing. It owns the outer environment, which is empty apart from what `systemd-run --user` needs, `pre_exec` (`FD_CLOEXEC`, `setpgid`, and `setrlimit` honoring the no-`RLIMIT_NPROC` rule), the capped output, timeout and cancellation, and the end of every process in the sandbox (§2C, steps 7 and 8). `build_systemd_scope_args`, which already passes `--collect`, and the executable check are shared too.

#### 2A. 60-Instruction cBPF Seccomp Filter (`crates/aether-sandbox/src/seccomp.rs`)

Add constants:
*   `pub const OFFSET_ARGS0_LO: u32 = 16;` (`offsetof(struct seccomp_data, args[0])`, low 32 bits on little-endian x86_64)
*   `pub const OFFSET_ARGS1_LO: u32 = 24;` (the same for `args[1]`)
*   `pub const SYS_SOCKET: u32 = 41;`
*   `pub const SYS_SOCKETPAIR: u32 = 53;`
*   `pub const AF_UNIX: u32 = 1;`
*   `pub const SOCK_STREAM: u32 = 1;`
*   `pub const SOCK_TYPE_MASK: u32 = 0xF;` (the bits of `type` that are not `SOCK_CLOEXEC` or `SOCK_NONBLOCK`)
*   `pub const BPF_ALU_AND_K: u16 = 0x54;`

Add `pub fn build_cli_seccomp_bpf() -> Result<Vec<SockFilter>, SandboxError>` and `pub fn create_cli_seccomp_pipe() -> Result<OwnedFd, SandboxError>`:
*   Reuses the arch check (`AUDIT_ARCH_X86_64`), x32 kill (`nr >= 0x4000_0000`), and all 45 entries of `DENIED_SYSCALLS` (which already includes `io_uring_setup = 425`, `io_uring_enter = 426`, and `io_uring_register = 427`).
*   Computes jump offsets dynamically from `n = DENIED_SYSCALLS.len()` (`base = 6 + n`, `allow_pc = base + 7`, `eperm_pc = base + 8`, asserting `eperm_pc - 7 <= u8::MAX as usize`):
    *   `[0..=5]`: arch + x32 checks (6 insns).
    *   `[6..6+n]`: `JEQ DENIED_SYSCALLS[i], jt = (eperm_pc - (6 + i + 1)) as u8, jf = 0`.
    *   `[base + 0]`: `JEQ SYS_SOCKET (41), jt = 4, jf = 0` (jumps to `base + 5` else `base + 1`).
    *   `[base + 1]`: `JEQ SYS_SOCKETPAIR (53), jt = 0, jf = 5` (jumps to `base + 2` else `allow_pc`).
    *   `[base + 2]`: `LD_W_ABS OFFSET_ARGS1_LO (24)`.
    *   `[base + 3]`: `AND SOCK_TYPE_MASK (0xF)`.
    *   `[base + 4]`: `JEQ SOCK_STREAM (1), jt = 2, jf = 0` (jumps to `allow_pc` else `base + 5`).
    *   `[base + 5]`: `LD_W_ABS OFFSET_ARGS0_LO (16)` (intentionally checks low 32 bits only because Linux reads `int domain`, preventing `0x1_0000_0001` bypasses).
    *   `[base + 6]`: `JEQ AF_UNIX (1), jt = 1, jf = 0` (jumps to `eperm_pc` else `allow_pc`).
    *   `[allow_pc]`: `RET SECCOMP_RET_ALLOW`.
    *   `[eperm_pc]`: `RET SECCOMP_RET_ERRNO_EPERM`.
*   Total: `15 + 45 = 60` instructions (`480` bytes). Blocking `socket(AF_UNIX, ...)` and `socketpair(AF_UNIX, ...)` eliminates the `SOCK_DGRAM` `sendto()`/`connect()` bypass against host abstract datagram sockets.
*   **Exception**: `socketpair(AF_UNIX, SOCK_STREAM)` is allowed, because `codex` can't start without it (tokio receives signals through such a pair). Both ends stay connected to each other for as long as they live. `connect()` and `sendto()` to another address fail with `EISCONN`, and disconnecting and `listen()` with `EINVAL`, so neither end can reach a socket on the host. All that is left is to `bind()` an unused abstract name, which nobody can connect to.
*   Unit tests extend the cBPF interpreter to assert: `socket(AF_UNIX)` -> `EPERM`, `socket(AF_UNIX | 0x1_0000_0000)` -> `EPERM`, `socketpair(AF_UNIX)` -> `EPERM`, `socketpair(AF_UNIX | 0x1_0000_0000)` -> `EPERM` for every type but `SOCK_STREAM`, `socket(AF_INET)` -> `ALLOW`, `socket(AF_INET6)` -> `ALLOW`, `connect` -> `ALLOW`, all 45 `DENIED_SYSCALLS` (explicitly asserting `425`, `426`, `427`) -> `EPERM`, wrong arch -> `KILL`, x32 -> `KILL`. `stream_socket_pairs_cannot_reach_the_host` in `cli_bwrap.rs` tests the exception against the running kernel.

#### 2B. Shared File Helper (`crates/aether-sandbox/src/openat2.rs`)

Add `pub fn read_regular_file_nofollow(path: &Path, max_bytes: usize) -> Result<Vec<u8>, SandboxError>`:
*   Opens `path` with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, verifies `fstat` is `S_ISREG` (rejecting symlinks, directories, and FIFOs without blocking), and reads at most `max_bytes + 1` bytes (returning `SandboxError::SizeLimitExceeded` if larger). Reused by both `aether-cli/src/discover.rs` (zero `libc` dep needed in `aether-cli`) and `cli_bwrap.rs` / `cli_provider.rs`.
*   The same file gets `open_regular_file_nofollow`, which returns the open file and its `stat`, and `validate_dir_0700_owned` and `AuthDirLock` (§3).

#### 2C. `CliSandboxSpec` & `run_cli_sandboxed` (`crates/aether-sandbox/src/cli_bwrap.rs`)

```rust
pub enum BindKind { Dir, File }

pub struct BindMount {
    pub src: PathBuf,
    pub dst: PathBuf,
    pub writable: bool,
    pub kind: BindKind,
}

pub struct CliSandboxSpec {
    pub bwrap_bin: PathBuf,
    pub systemd_run_bin: PathBuf,
    pub bin: PathBuf,                    // absolute executable path
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,      // allowlisted env (validated against denylist)
    pub binds: Vec<BindMount>,           // src != dst supported
    pub files: Vec<(PathBuf, Vec<u8>)>,  // read-only files from memory, at most 4 KiB each
    pub tmpfs_dirs: Vec<PathBuf>,        // e.g. /home/aether, /work
    pub masked_dirs: Vec<PathBuf>,       // directories inside `binds` covered by an empty tmpfs
    pub workdir: PathBuf,                // sandbox-internal path (e.g. /work)
    pub stdin: Option<Vec<u8>>,
    pub timeout: Duration,               // default 120s
    pub max_output_bytes: usize,         // default 1 MiB (1_048_576)
    pub rlimit_nofile: u64,              // default 1024
    pub rlimit_fsize: u64,               // default 64 MiB (67_108_864)
    pub tmpfs_size_bytes: u64,           // default 64 MiB (67_108_864)
    pub seccomp_mode: SeccompMode,
    pub cgroup_mode: CgroupMode,
    pub resource_limits: ResourceLimits, // default 2 GiB, max_pids 128
    pub forbidden_roots: Vec<PathBuf>,   // e.g. state_dir
}
```
Default CLI resource limits (separate from agent `Exec` defaults):
*   `MemoryMax`: `2 GiB` (`2_147_483_648` B)
*   `TasksMax`: `128` (configurable `16..=2048` via `CliProfileConfig.tasks_max`)
*   `RLIMIT_NOFILE`: `1024`
*   `RLIMIT_FSIZE`: `64 MiB` (`67_108_864` B)
*   `max_output_bytes`: `1 MiB` (`1_048_576` B; configurable up to `16 MiB`)
*   `timeout`: `120_000 ms`

Validation on every spawn inside `cli_bwrap.rs` (single owner of filesystem/FD validation; `aetherd` adds only daemon-level disjointness checks):
1.  **Executable validation**: `spec.bin` must be absolute, canonicalized cleanly (no symlink loops; resolved path checked against `forbidden_roots`), regular file opened via `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` + `fstat`, executable, owned by `uid == 0 || uid == euid`, and neither group- nor world-writable (`mode & 0o022 == 0`).
2.  **`spec.env` validation**: reject keys containing `=` or `\0`, and reject keys overriding base isolation or dynamic linker variables (`LD_*`, `PATH`, `HOME`, `LC_ALL`, `NODE_OPTIONS`, `PYTHONPATH`).
3.  **Bind validation**:
    *   `BindKind::Dir`: validated with `open_confined_dir(&m.src)`.
    *   `BindKind::File`: validated with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` + `fstat` confirming `S_ISREG`.
    *   `m.src` must be strictly disjoint from every entry in `forbidden_roots`.
    *   `m.dst` must be absolute without `..` components.
4.  **`spec.workdir` / `spec.tmpfs_dirs` / `spec.files`**: sandbox-internal absolute paths without `..`; not opened on host.
    *   **`spec.masked_dirs`**: the same, and each must be inside a bind. After every other check, `aether-sandbox` creates the directory in the bind's source itself, one component at a time with `mkdirat` and `openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`). The CLI can write to its parent, so an earlier run may have left a symlink there, and `bwrap` still has the host's files within reach when it creates mount points.
5.  **Minimal `/etc` read-only binds**:
    *   `/etc/resolv.conf`: `fs::canonicalize` (handles `systemd-resolved` -> `/run/systemd/resolve/stub-resolv.conf`), validate regular file, mount `--ro-bind <canon> /etc/resolv.conf`.
    *   `/etc/hosts`, `/etc/nsswitch.conf`: mount `--ro-bind` if present as canonical regular files.
    *   `/etc/ssl`, `/etc/ca-certificates`, `/etc/pki`: mount `--ro-bind` if present as directories (covers Debian/Arch and Fedora/RHEL CA bundles).
    *   Never mount `/etc` wholesale, `/home`, `~/.local`, or `state_dir`.
6.  **`bwrap` argument order & outer process setup**:
    *   Read-only system binds: `/usr`, plus `/bin`, `/lib`, `/lib64` if present.
    *   `--proc /proc --dev /dev --size <tmpfs_size_bytes> --tmpfs /tmp`.
    *   Minimal `/etc` ro-binds.
    *   `--size <tmpfs_size_bytes> --tmpfs <dir>` for each `tmpfs_dir` (`/home/aether`, `/work`).
    *   `--unshare-all --share-net --unshare-user --disable-userns --cap-drop ALL --new-session --die-with-parent --clearenv`.
    *   Fixed base env: `PATH=/usr/bin:/bin`, `HOME=/home/aether`, `LC_ALL=C.UTF-8`, plus validated `spec.env`.
    *   `--seccomp <fd>` when `seccomp_mode == Required` (using `create_cli_seccomp_pipe()`).
    *   Caller `spec.binds` placed **after** `--tmpfs` so mounts land on synthetic `/home/aether` without creating host mountpoint stubs.
    *   `--size <tmpfs_size_bytes> --tmpfs <dir>` for each `masked_dir`.
    *   `--ro-bind-data <fd> <path>` for each of `spec.files`. `bwrap` reads the content from a pipe, so there is no file on the host that an agent could replace.
    *   If `spec.bin` is outside `/usr`/`/bin`/`/lib`/`/lib64` (e.g., test mock script under `/tmp`), mount `--ro-bind <bin> <bin>` (rejecting collision with `/home/aether` when a host user is literally named `aether` and `bin` resides under `/home/aether`).
    *   `--chdir <workdir> -- <bin> <args...>`.
    *   **Outer env & `pre_exec`**: Clear the environment of the outer `Command`, and pass only `XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS` to `systemd-run --user`. `--clearenv` does not cover the sandbox's PID 1, which is `bwrap` itself, and the CLI can read the environment that `bwrap` was started with in `/proc/1/environ`. In `pre_exec`, clear `FD_CLOEXEC` on the pipes that `bwrap` gets by number (`--seccomp`, `--info-fd`, `--ro-bind-data`), apply `RLIMIT_NOFILE = spec.rlimit_nofile` and `RLIMIT_FSIZE = spec.rlimit_fsize` (never set `RLIMIT_NPROC`), and call `libc::setpgid(0, 0)` so that killing the group covers a `bwrap` that is still setting up.
7.  **Concurrent stdin/stdout/stderr**:
    *   Write `spec.stdin` if it is `Some(bytes)` (ignoring `BrokenPipe` if child exits early, then dropping stdin to send EOF).
    *   Drain stdout and stderr at the same time. If `stdout` exceeds `spec.max_output_bytes`, set `stdout_truncated = true`, immediately drop the stdout pipe, and trigger child/scope termination. Drain `stderr` capped (up to `64 KiB`) and discard any excess.
8.  **Ending the sandbox** (`SandboxProcess`, for agents' `Exec` too):
    *   `run_cli_sandboxed` returns `CliSandboxOutput { exit_code, signal, stdout, stderr, timed_out, cancelled, stdout_truncated, stderr_truncated }`.
    *   `bwrap --info-fd` reports the sandbox's PID 1, which is opened as a pidfd and must be PID 1 of a nested namespace (`NSpid` in `/proc/<pid>/status`), so that no other process with a reused pid is signalled. When PID 1 exits, the kernel has already killed everything else in its namespace.
    *   On timeout, `cancel.cancelled()` or truncated stdout, send `SIGTERM` to every process below PID 1 (a signal to `bwrap` would skip the grace period) and wait up to `2 s`. An agent's `Exec` gets no grace period.
    *   Then, and also after a normal exit, send `SIGKILL` to the process group and, through the pidfd, to PID 1, and `child.wait().await`. `--die-with-parent` is not enough: PID 1 asks for that signal only after it has left the group, and lives on if `bwrap` is killed before.
    *   **Before returning**, wait up to `5 s` for the pidfd. If PID 1 is unknown or still there, run `systemctl --user kill --signal=SIGKILL <unit>.scope`, and then `stop`, which also removes a scope that `systemd-run` had not finished setting up.
    *   The run is a Tokio task of its own. Dropping its future cancels it, and it ends in the background. The synchronous `Drop` of `SandboxProcess` only sends the signals (never blocking a Tokio worker thread).

### 3. `auth_home` Validation, Mount Layouts & Cross-Process Locking (`crates/aetherd/src/cli_provider.rs`)

#### 3A. `auth_home` Validation

Extract the non-creating ownership/mode check from `daemon/mod.rs::ensure_dir_0700` into a shared `validate_dir_0700_owned(path, euid) -> Result<OwnedFd, SandboxError>` in `aether-sandbox/src/openat2.rs` backed by `open_confined_dir` (`O_RDONLY | O_DIRECTORY | O_CLOEXEC`, `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, never `O_PATH`).

`validate_auth_home(path, state_dir, socket_path, real_home) -> Result<(PathBuf, OwnedFd), ...>`:
1.  Must be absolute.
2.  Validate via `validate_dir_0700_owned(path, geteuid())` (`uid == euid`, `mode & 0o077 == 0`).
3.  Canonicalize via `fs::canonicalize` after `open_confined_dir` and reject equality or ancestor/descendant overlap with:
    *   `state_dir`
    *   `socket_path.parent()`
    *   real `$HOME` itself (exact equality rejected; subdirectories like `$HOME/.claude` are permitted)
    *   exact `/`, `/etc`, `/tmp`, `/var`, `/usr`, and any path inside `/etc`, `/var`, or `/usr`. (Dedicated `0o700` subdirectories under `/tmp` remain permitted for offline tests without adding test-only config bypass flags.)
4.  At startup in `ProviderRegistry::build`, also reject overlapping canonical `auth_home` paths (`starts_with` in either direction) across any two configured CLI profiles.

#### 3B. Preset Mount Layouts

*   **`claude` (dedicated / non-primary `auth_home`)**: Mount `auth_home` rw at `/home/aether/.claude-cfg` and set `CLAUDE_CONFIG_DIR=/home/aether/.claude-cfg`. Atomic `rename(2)` for `.claude.json` succeeds inside the directory bind, and Claude's sibling lock `/home/aether/.claude-cfg.lock` lands on writable synthetic `/home/aether` `tmpfs`.
*   **`claude` (primary `~/.claude`, when basename is `.claude` and parent equals real `$HOME`)**: Mount `auth_home` rw at `/home/aether/.claude` and leave `CLAUDE_CONFIG_DIR` unset. If sibling `<parent>/.claude.json` exists, verify via `open` (`O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`) + `fstat` that it is a regular file with `uid == euid` and `mode & 0o077 == 0` (skipping with a `tracing::warn!` if looser or absent) and mount it **read-only** (`writable: false`) at `/home/aether/.claude.json` so host `~/.claude.json` is never mutated. Emit a startup warning recommending a dedicated `CLAUDE_CONFIG_DIR` `auth_home` directory when writable `.claude.json` updates are required (atomic `rename(2)` onto a directory bind succeeds without `EBUSY`).
*   **`codex`**: Mount `auth_home` rw at `/home/aether/.codex` and set `CODEX_HOME=/home/aether/.codex`.
*   **`agy`**: Keep `--tmpfs /home/aether` intact; mount `auth_home` rw at `/home/aether/.gemini` (never overmounting `/home/aether`). `agy` saves every conversation in there, whatever its command-line options, and the next run can be another agent's. So `antigravity-cli/{brain,conversations,crashes,implicit,log,media_cas}` are `masked_dirs`. Its login, `antigravity-cli/antigravity-oauth-token`, is beside them and is kept. So is `conversation_summaries.db`, which holds the first 500 bytes of each prompt. Those never reach past the fixed `instructions` (§5A), and a unit test checks that.
*   **`custom`**: If `auth_home` is `Some(p)`, mount `p` rw at `/home/aether/.auth` and set `AETHER_CLI_AUTH_HOME=/home/aether/.auth`. If `auth_home` is `None`, skip `AuthLockTable` and `flock`.

#### 3C. Cross-Process `auth_home` Locking & Supervisor Task

Process-global `AuthLockTable` (`Mutex<HashMap<PathBuf, Arc<tokio::sync::Mutex<()>>>>`) keyed by canonical `auth_home` path (skipped when `auth_home` is `None`):
1.  Never hold `ctx.mutation_lock` while waiting for the lock or running the CLI.
2.  Start `lock_deadline = Instant::now() + Duration::from_millis(lock_timeout_ms)` (default `120_000 ms`, matching `timeout_ms` so one normal turn does not starve the next queued caller).
3.  Wait for the in-process `Arc<tokio::sync::Mutex<()>>` via `tokio::select!` against `cancel.cancelled()` and `tokio::time::sleep_until(lock_deadline)`.
4.  Open `auth_home` via `open_confined_dir` (`O_RDONLY`, re-validating ownership, mode, disjointness) and poll `flock(fd, LOCK_EX | LOCK_NB)`:
    *   `Ok(())`: wrap `OwnedFd` in `AuthDirLock` whose `Drop` calls `unsafe { libc::flock(fd, libc::LOCK_UN) }` (matching `InstanceLock`).
    *   `EWOULDBLOCK`: sleep `50 ms` via `tokio::select!` against `cancel.cancelled()` and `sleep_until(lock_deadline)`.
    *   Timeout -> `CliFailureClass::LockTimeout` (`InferenceFailed`, no breaker trip).
    *   Cancelled -> `CliFailureClass::Cancelled` (`InferenceFailed`, no breaker trip).
5.  Record elapsed lock-wait ms in `Metrics::cli_auth_lock_wait_ms_total`.
6.  Start subprocess `timeout_ms` **only after** both locks are held.
7.  Execute `lock -> spawn -> wait -> async reap -> unlock` inside a `tokio::spawn` supervisor task tracked in a daemon shutdown `JoinSet` / `ActiveSupervisors` registry. Inside the supervisor, declare `_in_proc_guard` and `_dir_lock` **before** `run_cli_sandboxed` so panic unwind always drops child/scope before releasing locks. When the caller drops its future inside `tokio::select!`, a caller drop guard cancels the supervisor's child `CancellationToken`; the supervisor finishes async reaping and **only then** unlocks `auth_home`. The supervisor also updates the breaker and the metrics and writes the `CliInference` audit entry, so that the run of a paused or killed turn is recorded too.
8.  Advisory `flock` serializes cooperating processes (`aetherd` instances) sharing `auth_home`; it does not block unmodified host interactive CLIs. Operators should dedicate separate `auth_home` directories to `aetherd`.

### 4. Shared `CircuitBreaker`, `config.rs`, `lib.rs` & `providers.rs`

#### 4A. Shared `breaker.rs` (`crates/aetherd/src/breaker.rs`)

Move `BreakerState`, `CircuitBreaker`, and `ProbeGuard` verbatim from `crates/aetherd/src/openai.rs` into `crates/aetherd/src/breaker.rs` with `pub(crate)` visibility. Update `openai.rs` to import them.

#### 4B. `config.rs` & `lib.rs` Schema

In `crates/aetherd/src/config.rs` (`#[serde(deny_unknown_fields)]`):
```rust
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderProfileConfig {
    pub kind: String, // "deterministic" | "openai" | "cassette" | "cli"
    pub base_url: Option<String>,
    pub api_key_env: Option<String>,
    pub default_model: String,
    pub default_effort: Option<Effort>, // for every model of the profile (§7)
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default)]
    pub model_aliases: BTreeMap<String, String>,
    pub cassette_dir: Option<PathBuf>,
    pub cassette_mode: Option<String>, // "record" | "replay"
    pub fallback_provider: Option<String>,
    pub fallback_model: Option<String>,
    pub cli: Option<CliProfileConfig>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CliProfileConfig {
    pub preset: String, // "claude" | "codex" | "agy" | "custom"
    pub binary: PathBuf,
    pub auth_home: Option<PathBuf>, // required for claude|codex|agy
    #[serde(default)]
    pub args: Vec<String>,          // allowed for custom only
    pub allow_unverified_tool_isolation: Option<bool>, // required true for agy|custom, default true for codex
    pub timeout_ms: Option<u64>,        // default 120_000, max 600_000
    pub lock_timeout_ms: Option<u64>,   // default 120_000, max 600_000
    pub max_output_bytes: Option<usize>, // default 1_048_576 (1 MiB), max 16 MiB
    pub memory_max_bytes: Option<u64>,   // default 2 GiB, min 256 MiB, max 16 GiB
    pub tasks_max: Option<u32>,          // default 128, min 16, max 2048
}
```
Manual `fmt::Debug` on `CliProfileConfig` prints `auth_home: "[REDACTED]"` (when `Some(_)`) and `args: "[REDACTED]"` (when non-empty), matching `ProviderConfig::OpenAi.api_key`.

In `crates/aetherd/src/lib.rs`, export `pub mod breaker; pub mod cli_provider;`, define `pub struct CliProviderConfig` (mirroring validated fields of `CliProfileConfig` with redacted `Debug` printing `auth_home: "[REDACTED]"` when `Some(_)`), add `ProviderConfig::Cli(CliProviderConfig)`, and add `#[serde(default)]` / empty-default `pub model_aliases: BTreeMap<String, String>` on `ProviderProfileSpec`.

Validation split:
*   `file_config_to_registry_config` (`config.rs`) validates structural schema only:
    *   `kind == "cli"` requires `cli: Some(_)`, forbids `base_url`, `api_key_env`, `cassette_dir`, `cassette_mode`.
    *   `kind == "cassette"` **forbids `cli: Some(_)`** in v5.0 (only `deterministic` or `openai` inner allowed).
    *   `kind != "cli"` forbids `cli: Some(_)`.
    *   `model_aliases`: supported across all profile kinds (allows multi-endpoint `openai` or multi-account `cli` fallback sharing one upstream model string). Every key and value must pass `validate_model_name` (rejecting leading `-`). `default_model` may be an alias key. Alias keys are automatically registered in `model_to_profile` (globally unique across profiles) and included deduplicated in `ProviderProfileInfo.models`. `fallback_model: None` uses `fallback_profile.default_model`.
    *   `preset == "claude"`: requires `auth_home: Some(_)`, forbids non-empty `args`, permits `allow_unverified_tool_isolation: false`.
    *   `preset == "codex" | "agy"`: requires `auth_home: Some(_)`, forbids non-empty `args`, requires `allow_unverified_tool_isolation: true`. That is the default for `codex` only.
    *   `preset == "custom"`: optional `auth_home`, requires `allow_unverified_tool_isolation: true`, allows static `args` containing only standalone `"{model}"` and `"{effort}"` placeholders (no `{schema_file}` templating).
    *   `default_effort` must be one of the levels that the provider knows (§7). `ProviderRegistry::build` checks that, and that a `custom` profile with `"{effort}"` has one, because the argument would be empty otherwise.
*   `ProviderRegistry::build` (and every spawn) runs live filesystem validation (`validate_auth_home` including cross-profile overlap checks, and `aether_sandbox::cli_bwrap` executable validation).

#### 4C. `SandboxRuntime`, `ProviderBackend`, & `ProviderRegistry` (`crates/aetherd/src/providers.rs`, `daemon/mod.rs`)

```rust
#[derive(Clone)]
pub struct SandboxRuntime {
    pub state_dir: PathBuf,
    pub socket_path: PathBuf,
    pub real_home: Option<PathBuf>,
    pub bwrap_bin: PathBuf,
    pub systemd_run_bin: PathBuf,
    pub seccomp_mode: SeccompMode,
    pub effective_cgroup_mode: CgroupMode,
    pub metrics: Arc<Metrics>,
    pub clock: Arc<MonotonicClock>,
    pub audit: AuditActor,
    pub active_supervisors: Arc<ActiveSupervisors>,
}
```
Construct `SandboxRuntime` in `daemon/mod.rs` **after** `audit` is opened and sandbox probes complete, right before `ProviderRegistry::build`. Update all three signatures:
*   `build_provider(cfg, retries_counter, resilience, sandbox: Option<&SandboxRuntime>, profile_name: &str) -> Result<(ProviderBackend, String), DaemonError>`
*   `ProviderRegistry::build(cfg, state_dir, retries_counter, sandbox: Option<&SandboxRuntime>) -> Result<Self, DaemonError>`
*   `ProviderRegistry::from_single(cfg, retries_counter) -> Result<Self, DaemonError>` refuses `ProviderConfig::Cli`, which needs a named profile with a `default_model`.

Return `InvalidConfig` if `ProviderConfig::Cli` is passed with `sandbox: None`.

`guarded_paths` in `daemon/mod.rs` collects the login directories and the files that invariants 12 and 13 are about: from the registry's configuration, and from `DaemonConfig.config_path` and `file_cli_profiles`, which `main.rs` also fills in when `--provider` overrides the profiles. `start_daemon` passes them to `Kernel::protect_login_dirs` and `Kernel::write_protect` (`aether-kernel/src/lib.rs`), which enforce these invariants.

Inside `ProviderRegistry`:
*   `enum ProviderBackend { Standard(Arc<dyn InferenceProvider>), Cli(Arc<CliInferenceProvider>) }`
*   `ProviderProfile` adds `model_aliases: BTreeMap<String, String>` and `unverified_tool_isolation: bool`.
*   `CliInferenceProvider` stores `last_error_class: AtomicU8` (mapped to fixed `&'static str` or `None`, exposed via `last_error_class(&self) -> Option<&'static str>` for `ProviderRegistry::list_profiles`).
*   `RoutedMeta` keeps `model` as the **local alias name** (for `StepCompleted`, `record_provider_fallback`, and `Infer.allowed_models`).
*   `complete_routed` keeps `ProviderRegistry` **not** implementing `InferenceProvider`, accepts `cancel: &CancellationToken` and `caller: InferenceCaller { agent_id, actor_uid, is_goldfish }`, and returns `Result<(InferenceResponse, RoutedMeta), RoutedError>` (where `RoutedError { err: KernelError, failed_cli_runs: u32 }`). `failed_cli_runs` counts the CLIs that were given the prompt and then failed, so that the caller can charge for them (§5D). If a fallback follows, its `authorize_fallback` closure gets that number instead, because the turn can end before the fallback answers.
*   **Goldfish gate**: before dispatching primary AND before dispatching fallback, if `is_goldfish && profile.unverified_tool_isolation`, immediately return `CapabilityDenied("Goldfish agents cannot use CLI profiles with unverified tool isolation")`. Callers audit the denial once via existing `audit_if_sandbox_denied` (`"SandboxDenied"`).
*   `ask.rs` preflight reads `agent.role` and passes `is_goldfish = agent_role == AgentRole::Goldfish`. `vcm_rpc.rs` passes `false`, because only an Elephant can be compacted.

#### 4D. Verified Preset Flags & Environment

| Preset | Verified zero-tool? | Opt-In Required | Exact argv (excluding binary) | Extra env |
| :--- | :--- | :--- | :--- | :--- |
| `claude` (`2.1.358`) | Yes | No | `-p --tools "" --strict-mcp-config --mcp-config '{"mcpServers":{}}' --setting-sources "" --permission-mode dontAsk --permission-prompts none --safe-mode --disable-slash-commands --no-session-persistence --output-format json --json-schema <schema_json> --model=<model> [--effort <level>]` | `DISABLE_UPDATES=1`, `DISABLE_INSTALLATION_CHECKS=1`, `CLAUDE_CODE_DISABLE_FILE_MENTIONS=1`, `CLAUDE_CODE_MAX_RETRIES=2` (+ `CLAUDE_CONFIG_DIR=/home/aether/.claude-cfg` if non-primary) |
| `codex` (`0.180.0`) | No | No (`allow_unverified_tool_isolation: true` by default) | `exec -c check_for_update_on_startup=false -c tools.experimental_request_user_input.enabled=false -c skills.include_instructions=false -c include_permissions_instructions=false -c include_environment_context=false --ephemeral --ignore-user-config --ignore-rules --skip-git-repo-check -s read-only --web-search disabled --no-subagents --disable shell_tool --disable view_image --disable apps --disable plugins --disable statsig_gates --disable image_generation --disable goals --disable sleep_tool --json -c model_catalog_json="/tmp/aether-models.json" --output-schema /tmp/aether-schema.json -m <model> -` | `CODEX_HOME=/home/aether/.codex` |
| `agy` (`1.6.6`) | No | `allow_unverified_tool_isolation: true` | `--no-server --disable-slash-commands --input-format stream-json --output-format stream-json --json-schema <schema_json> --model <model> [--effort <level>]` | *(none; `HOME=/home/aether`, `auth_home` at `/home/aether/.gemini`)* |
| `custom` | No | `allow_unverified_tool_isolation: true` | Static `args` with standalone `{model}` and `{effort}` replaced by `<model>` and `<level>` | `AETHER_CLI_AUTH_HOME=/home/aether/.auth` (if `auth_home` set) |

*   **Never pass `--bare` to `claude`** (it disables OAuth).
*   `CLAUDE_CODE_MAX_RETRIES=2` keeps `claude` from retrying a 401 or 429 for minutes while it holds the `auth_home` lock. Falling back is the daemon's decision.
*   `CLAUDE_CODE_DISABLE_FILE_MENTIONS=1` is a second safeguard beside the escaped `@` of §5A.
*   `codex` finds the schema JSON at `/tmp/aether-schema.json` and its list of models at `/tmp/aether-models.json`. Both exist only in its sandbox (`CliSandboxSpec.files`).
*   `codex` has no switch for all of its tools, only one per feature (`codex features list`). `--disable` takes away its shell, which could read its login, and the apps and plugins that the user connected to their ChatGPT account, which it offers only with a ChatGPT login. `statsig_gates` lets OpenAI switch on other features.
*   No switch takes away the tools that come with a model. In Codex's own list, most models have `exec`, which runs scripts that can use other tools. So `codex` gets a list with nothing but `<model>`: `"tool_mode": "direct"` in place of `exec`, `"shell_type": "disabled"`, no `experimental_supported_tools`, and the `instructions` of §5A in place of its own. With that, its requests offer no tools, and they are about 30 KB smaller. The list also sets `default_reasoning_level` to the effort, or to `medium` if nobody chose one, because `codex` asks for no reasoning level if the list has none. The other `-c` options leave out a tool that asks the user, and texts about skills, permissions and the working directory.
*   `codex` doesn't start if it doesn't know a name after `--disable` or an option after `-c`.
*   Emit `tracing::warn!` at daemon startup whenever any profile enables `allow_unverified_tool_isolation: true`.
*   `agy` gets no `-p`, which would take the next argument as the prompt. `--input-format stream-json` reads one event per line from stdin and requires `--output-format stream-json`. `CliInferenceProvider` sends a single `{"event":"user","message":{"role":"user","content":[{"type":"text","text":...}]}}` whose text is the serialized `aether-cli-v1` JSON.

### 5. `aether-cli-v1` Prompt, Strict JSON Schema, Error Matrix & Budget Floor

#### 5A. Verbatim Stdin Instructions & Prompt Format

```json
{
  "protocol": "aether-cli-v1",
  "instructions": "You are serving one stateless inference step for AetherOS. Do not invoke any built-in CLI tools, shell commands, web search, or file tools. Read `messages` as the conversation history and `tools` as the available AetherOS tools. Reply strictly matching the required JSON schema. In `tools` mode, emit tool calls inside `tool_calls` with `name` from `tools` and `arguments_json` as a JSON-encoded object string. In `text_only` mode, leave `tool_calls` empty and put your answer in `content`.",
  "mode": "tools",
  "max_tokens_hint": 256,
  "messages": [
    { "role": "system", "content": "..." },
    { "role": "user", "content": "..." },
    { "role": "assistant", "content": null, "tool_calls": [ { "call_id": "...", "name": "fs_read", "arguments": { "rel_path": "a.txt" } } ] },
    { "role": "tool", "tool_call_id": "...", "content": "..." }
  ],
  "tools": [
    { "name": "fs_read", "description": "...", "parameters_schema": {} }
  ]
}
```
When `req.tools.is_empty()` (`VcmCompact`), set `"mode": "text_only"` and `"tools": []`. `max_tokens_hint` is informational only (consumer CLIs ignore `temperature` and hard `max_tokens`).

Every `@` in the request is written as the JSON escape `\u0040`. `claude` replaces `@path` in its prompt with the content of that file, even with `--tools ""`, and its own login is among the files it can read. Otherwise a prompt, or text that an agent reads on a web page, could bring that login into the conversation. No untrusted text reaches a CLI any other way.

#### 5B. Verbatim `<schema_json>` & Strict Stdout Envelope Validator

`"tools"` mode schema (compatible with OpenAI/Codex strict mode, Claude `--json-schema`, and Agy `--json-schema`):
```json
{
  "type": "object",
  "additionalProperties": false,
  "required": ["content", "tool_calls"],
  "properties": {
    "content": { "type": ["string", "null"] },
    "tool_calls": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["name", "arguments_json"],
        "properties": {
          "name": { "type": "string" },
          "arguments_json": { "type": "string" }
        }
      }
    }
  }
}
```
`"text_only"` mode schema:
```json
{
  "type": "object",
  "additionalProperties": false,
  "required": ["content", "tool_calls"],
  "properties": {
    "content": { "type": "string" },
    "tool_calls": { "type": "array", "maxItems": 0, "items": { "type": "object", "additionalProperties": false } }
  }
}
```

Hand-rolled validation (`serde_json::Value`, zero new crates):
1.  If `stdout_truncated == true`: increment `cli_output_truncations_total` and return `CliFailureClass::OutputTruncated` (`InferenceFailed`).
2.  **Outer vendor unwrap**:
    *   `claude`: parse JSON object; if `is_error == true`, classify `api_error_status` and the `result`, `error` and `api_error` texts as vendor error (checked by §5C); else read `structured_output` or parse `result` string strictly as JSON object. Extract optional `usage`: `output_tokens`, and `input_tokens` plus `cache_creation_input_tokens` and `cache_read_input_tokens`, which `claude` counts separately.
    *   `codex`: parse JSONL lines; take the last `item.completed` event where `item.type == "agent_message"`, parse `item.text` strictly as JSON object; sum `turn.completed.usage.{input_tokens, output_tokens}`, which include cached tokens. A `turn.failed` or `error` event is a vendor error, unless a later `turn.completed` shows that Codex recovered from it. An `item` of any other type than `agent_message`, `reasoning`, `todo_list` or `error` shows that Codex used a tool of its own, and returns `MalformedOutput`. That includes `exec`, because not every tool that a script calls has an event of its own.
    *   `agy`: parse NDJSON `stream-json` lines; take the last `result` event. If its `status` is not `SUCCESS`, classify its `error` as vendor error, even after exit code 0; else read `structured_output` or parse `response` strictly as JSON object, with optional `usage`: `output_tokens`, and `input_tokens` plus `cache_write_tokens` and `cache_read_tokens`.
    *   `custom`: parse stdout directly as JSON object (optional `usage.{input_tokens, output_tokens}`).
    *   Any non-JSON prose preamble/trailer returns `MalformedOutput`.
3.  **Inner envelope validation**:
    *   Must be a JSON object with no unknown top-level keys (only `content` and `tool_calls` allowed).
    *   `tool_calls`: reject `tool_calls: null`; accept absent `tool_calls` as `[]` only for `custom`/mock compatibility when `content` is present.
    *   In `"text_only"` mode: `tool_calls` must be empty; `content` must be a non-empty string (`""` rejected as `MalformedOutput`).
    *   In `"tools"` mode: `tool_calls.len() <= 16`; if `content` is `null` (or absent) AND `tool_calls` is empty, reject as `MalformedOutput`. For each tool call:
        *   `name` must be a string matching an entry in `req.tools`.
        *   Accept `arguments_json` (string parsed via `serde_json::from_str` strictly into `Value::Object`) OR direct `arguments` (`Value::Object`, for mock/custom CLIs). Reject anything else.
        *   Ignore any model-supplied `call_id`; mint `call_id = format!("cli_{}", Uuid::new_v4().simple())` inside `aetherd` (`uuid` `v4` is already in `aetherd/Cargo.toml`).
    *   `finish_reason = ToolCalls` if `!tool_calls.is_empty()` else `Stop`.

#### 5C. `CliFailureClass`, Precedence & Error Matrix

Strict evaluation precedence when multiple signals occur:
`Cancelled` > `Timeout` > `SpawnError` > `LockTimeout` > `OutputTruncated` > `AuthExpired` > `QuotaLimited` > `ModelRejected` > `NonZeroExit` > `MalformedOutput`.

Lowercase phrase matchers run **only** on `stderr` and structured vendor error fields (§5B) — **never** on raw model stdout. `QUOTA_MARKERS`, `AUTH_MARKERS` and `MODEL_MARKERS` in `cli_provider.rs` hold the full lists, collected from the verified CLI versions:
*   `QuotaLimited`: for example `"status 429"`, `"rate limit"`, `"usage limit"`, `"hit your"`, `"quota exceeded"`, `"resource_exhausted"`, `"credit balance is too low"`.
*   `AuthExpired`: for example `"status 401"`, `"unauthorized"`, `"not logged in"`, `"not signed in"`, `"authentication_error"`, `"token expired"`, `"invalid api key"`.
*   `ModelRejected`: the model doesn't exist, the plan doesn't have it, or it lacks the effort level. For example `"issue with the selected model"`, `"model is not supported"`, `"invalid model selection"`, `"reasoning.effort"`.
*   A vendor error that matches none of the lists is `NonZeroExit`, or `MalformedOutput` after exit code 0.

| `CliFailureClass` | Retries | `KernelError` | Breaker | Fallback Eligible |
| :--- | :---: | :--- | :--- | :---: |
| `Cancelled` | 0 | `InferenceFailed` | No | No |
| `Timeout` | 0 | `InferenceUnavailable` | Yes (threshold) | Yes |
| `SpawnError` | 0 | `InferenceFailed` (static msg, no raw `SandboxError` text) | No | No |
| `LockTimeout` | 0 | `InferenceFailed` | No | No |
| `OutputTruncated` | 0 | `InferenceFailed` | No | No |
| `AuthExpired` | 0 | `InferenceUnavailable` | Yes (immediate open) | Yes |
| `QuotaLimited` | 0 | `InferenceUnavailable` | Yes (threshold) | Yes |
| `ModelRejected` | 0 | `InferenceFailed` | No | No |
| `NonZeroExit` | 0 | `InferenceFailed` | No | No |
| `MalformedOutput` | 0 | `InferenceFailed` | No | No |

`last_error_class` stores only the fixed lowercase name (e.g., `"quota_limited"`, `"auth_expired"`, `"timeout"`, `"malformed_output"`).

#### 5D. Shared Token-Budget Floor (`ask.rs` & `vcm_rpc.rs`)

Add one shared helper in `aetherd/src/daemon/ask.rs` (`pub(crate) fn compute_step_tokens(routed: &RoutedMeta, req: &InferenceRequest, resp: &InferenceResponse) -> u64`):
*   Reuses `measure_prompt_chars(req)` plus response `content` and serialized `tool_calls` char count, converted via `aether_kernel::vcm::estimate_tokens_with_milli(..., DEFAULT_CHARS_PER_TOKEN_MILLI)` (minimum `1` for any non-empty call).
*   If `provider_kind == "cli"`, returns `reported.max(kernel_est)`; otherwise returns `reported`.
*   Called from **both** `daemon/ask.rs` and `daemon/vcm_rpc.rs`.
*   When a CLI spawn ran and failed with `MalformedOutput`, `OutputTruncated`, `NonZeroExit`, or `Timeout`, `charge_failed_cli_runs` charges the serialized prompt estimate (`measure_prompt_chars` at `DEFAULT_CHARS_PER_TOKEN_MILLI`) against `token_budget_used` in both files, so repeated failing loops cannot burn subscription quota for zero budget cost. They call it as soon as the run has failed, in the `authorize_fallback` closure or with the `RoutedError`. The charge counts at once, and a supervisor task saves it even if the turn ends (`save_budget_used`). `ask.rs` saves the charge of every finished step the same way, so a restart doesn't give back the tokens of a turn that was cancelled or failed. A cancelled run is not charged, and neither is a `ModelRejected` one, because the vendor refused it before the model read anything.
*   Keep `chars_per_token_milli` calibration gated to `matches!(routed.provider_kind, "openai" | "cassette")` in `ask.rs` (and skipped in `vcm_rpc.rs`).

### 6. Observability, Wire DTOs, Metrics & Client-Side `aether provider discover`

#### 6A. Wire DTOs (`crates/aether-proto/src/types.rs`)

*   `ProviderProfileInfo`: append `#[serde(default)] pub unverified_tool_isolation: bool` and `#[serde(default)] pub last_error_class: Option<String>` (never expose host `auth_home` or `binary` paths). `aether-cli` `ProviderList` appends two columns: `UNVERIFIED` (`bool`) and `LAST_ERR` (`last_error_class.as_deref().unwrap_or("-")`).
*   `Effort` and the fields that hold it: see §7.
*   `MetricsSnapshot`: append 4 `#[serde(default)]` scalar `u64` fields (**42 -> 46 fields / 46 -> 50 Prometheus `aether_*` series**):
    *   `cli_spawns_total` -> `aether_cli_spawns_total` (`counter`)
    *   `cli_failures_total` -> `aether_cli_failures_total` (`counter`)
    *   `cli_output_truncations_total` -> `aether_cli_output_truncations_total` (`counter`)
    *   `cli_auth_lock_wait_ms_total` -> `aether_cli_auth_lock_wait_ms_total` (`counter`)

#### 6B. Safe Spawn Audit Records (`event_type = "CliInference"`)

The supervisor task writes one entry per run via `audit.log_critical(AuditEntry { event_type: "CliInference", timestamp_ms, agent_id: Some(caller.agent_id), actor_uid: caller.actor_uid, payload })`, whether or not the turn is still waiting for the answer. If the entry can't be written, the answer is withheld (`InferenceFailed`). A call that an open breaker refuses starts no CLI and writes none:
```json
{
  "profile": "<profile_name>",
  "preset": "claude",
  "binary_basename": "claude",
  "model": "sonnet",
  "effort": "high",
  "failure_class": null,
  "exit_code": 0,
  "duration_ms": 142,
  "stdin_bytes": 1024,
  "stdout_bytes": 384,
  "stderr_bytes": 0,
  "lock_wait_ms": 0
}
```
Never include prompts, responses, stderr, stdout, `auth_home`, or full binary paths.

#### 6C. Client-Side `aether provider discover` (`crates/aether-cli/src/discover.rs`)

Add `Discover` (with the global `--json` flag) under `ProviderCommand` in `crates/aether-cli/src/main.rs` with local-only dispatch alongside `Command::Doctor` (zero daemon RPC, zero `libc` dep in `aether-cli`).

*   Resolve `XDG_STATE_HOME` (if set, non-empty, absolute) else `$HOME/.local/state`.
*   **Binary-first discovery**: scan fixed candidate paths (`/usr/lib/claude-code/claude`, `/usr/lib/openai-codex/bin/codex`, `/usr/bin/agy`) plus `PATH` entries. Canonicalize symlinks via `fs::canonicalize`, skip any path under `omarchy/agent-accounts/bin/`, confirm regular executable file, and skip shell wrapper shims (inspect the first 512 bytes via `aether_sandbox::openat2::open_regular_file_nofollow(path)` — accept `\x7fELF` binaries and non-shim launchers; reject `#!/bin/sh` / `#!/usr/bin/env bash` wrapper scripts containing `omarchy-agent-account`).
*   **Optional best-effort Omarchy metadata parsing** (`${XDG_STATE_HOME}/omarchy/agents/accounts/<provider>.json` for `claude` and `codex`; fail soft on missing/malformed files):
    *   Read via `aether_sandbox::openat2::read_regular_file_nofollow(path, 262_144)` (`256 KiB` cap, refuses symlinks and FIFOs).
    *   Expected JSON shape (`serde_json::Value`; unknown/missing fields soft-skipped):
        ```json
        {
          "active": "main",
          "seated": "main",
          "accounts": [
            { "id": "main", "label": "Main", "home": "", "primary": true, "login": "/home/user/.claude" }
          ]
        }
        ```
    *   Ignore `.pending/` entries; never open `.credentials.json`, `auth.json`, or `.claude.json`.
    *   Check only whether the login file exists, and warn if it does not. `agy` keeps its login in the system keyring by default, which the sandbox can't reach.
    *   Validate candidate `auth_home` paths (absolute, non-symlink, `<= 0o700`, disjoint from `$HOME`/`/`) before emitting them in snippets.
    *   For Claude, resolve candidate path from `account.login` (else `~/.claude` if `id == seated`, else `<accounts_root>/claude/.primary` if `primary`, else `account.home`) and emit an explicit warning that Omarchy's `seat()` moves Claude logins on switch.
*   Output: human mode prints detected binaries, metadata-only accounts, `config.json` snippet with a `default_provider` (leaving `allow_unverified_tool_isolation: false` for `agy`, placeholders for a model or `auth_home` that only the user can choose, the names that `claude` has for its current models, and `model_aliases` when one vendor has several accounts, each with a profile name of its own), `chmod 600 <config.json>` and `chmod 700 <auth_home>` reminders, `--share-net` warning, and Claude `seat()` caveat. `--json` emits `{ "binaries": [...], "accounts": [...], "config_snippet": {...}, "warnings": [...] }`.

### 7. Model & Effort Selection

Whoever comes first in this list decides, for the model and for the effort:
1.  The question or task: `model` and `effort` of `Ask`, `VcmCompact`, `AgentFork`, `DelegateGoldfish` and `SwarmTaskSpec`.
2.  The agent: `AgentInfo.model` and `AgentInfo.effort`, from `SpawnAgent` or `AgentSetModel`. A fork and a delegated child start with those of their source or parent.
3.  The provider profile of the model: `default_model` and `default_effort`. A provider without a profile has `AETHER_LLM_MODEL` and `AETHER_LLM_EFFORT`, or `llm_model` and `llm_effort` in the config file.

*   **`Effort`** (`aether-proto/src/types.rs`) has the levels `none` (`Off`), `minimal`, `low`, `medium`, `high`, `xhigh` and `max`. `ProviderProfileInfo.default_effort` and `ProviderProfileInfo.efforts` tell a client what it can choose.
*   **`ModelChoice::or`** (`aether-kernel/src/infer.rs`) puts 1 before 2. A choice that names a model takes no effort from the agent, not even if it names the agent's own model. The agent's level may not exist for the other model, or cost more than the user expects there. It is also the way back to the default.
*   **`ProviderRegistry::resolve`** (`aetherd/src/providers.rs`) adds 3, and refuses a level that the profile doesn't know with `InvalidRequest` and a list of those it does. Every handler calls it before it asks for an approval, charges a rate limit or starts a run.
*   **A fallback** runs with the `default_effort` of its own profile, because the chosen one belongs to the other model.
*   **`AgentSetModel { agent_id, model, effort }`** needs at least one of the two. It works for both roles in the states `Ready`, `Paused`, `Interrupted` and `Preempted`, and fails with `AgentNotReady` in any other. It saves `agents.model` and `agents.effort`, answers with `AgentUpdated`, and writes the audit entry and event `AgentModelSet`. The Goldfish gate (invariant 8) is checked on every request, so a new model is no way around it.
*   **The tools of an agent** (`delegate_goldfish`, `delegate_swarm`) have no `effort` parameter. How much a model may think is for the user to decide.
*   **Approvals** name the model and the effort (`infer model=opus effort=high …`), and hold for these only.

| Provider | Levels | How a level is passed on | Without one |
| :--- | :--- | :--- | :--- |
| `openai` | All | `reasoning_effort`, and no `temperature`, which some models that think refuse | The API decides |
| `claude` | `low` to `max` | `--effort <level>`. If the model lacks it, the CLI takes the next lower one | The CLI decides |
| `codex` | All | `default_reasoning_level` in its list of models (§4D) | `medium` |
| `agy` | All but `minimal` | `--effort <level>`. If the model lacks it, the CLI refuses | The CLI decides |
| `custom` | All if `args` have `{effort}`, else none | In place of `{effort}` | Not possible with `{effort}`, which needs a `default_effort` |
| `cassette` | All | To the provider that it records. Its recordings are looked up by it too | As the recorded provider |
| `deterministic` | All | Ignored | |

On an HTTP API, `max_tokens_per_turn` goes out as `max_tokens`. OpenAI's models that think refuse that with a 400 that names `max_completion_tokens`. `OpenAiCompatProvider` then repeats the request with this field and without a `temperature`, and if that works, does so from the start for this model. No other model gets `max_completion_tokens`, because some servers document only `max_tokens`, and one that ignores the newer field would leave the agent without a limit.

Thinking counts towards `max_tokens_per_turn` on an HTTP API. If a model uses all of it up before it answers, `InferenceResponse::ran_out_before_answer` is true. The turn then charges the tokens and fails with an error that names the limit, instead of ending with an empty answer. `VcmCompact` gives the same as its `reason`.

--------------------------------------------------------------------------------

## Risks & Mitigations

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| `--share-net` exposes host loopback (`127.0.0.1`), RFC1918 LAN, cloud IMDS (`169.254.169.254`), and arbitrary internet egress | CLI tools with unverified isolation can SSRF local services or exfiltrate prompts/tokens | Separate `CliSandboxSpec`; refuse `AF_UNIX` in cBPF (§2A); require `allow_unverified_tool_isolation: true` for `agy`/`custom`; take away the tools of `codex` (§4D); bar Goldfish from unverified profiles; warn at startup and in `discover`. |
| `AF_NETLINK` / `AF_VSOCK` remain allowed on `socket()` | CLI can query host interfaces/routes/active sockets in shared netns | Deferred strict `AF_INET`/`AF_INET6`-only allowlist until tested against real glibc/Node/Go CLI startup; `AF_UNIX` is refused except for connected `SOCK_STREAM` pairs (§2A). |
| Vendor CLI updates rename or break headless isolation flags | Runtime failure or silent re-enabling of built-in tools | Pin verified versions in spec; emit startup warnings on unverified presets; run periodic manual smoke tests against updated host binaries. `codex` doesn't start with an unknown switch. |
| `codex` offers the model a shell, and the apps connected to the user's ChatGPT account | Any text an agent reads could make it read the CLI's login or the user's mail | Take away all its tools (§4D); drop the answer if its events show that it used one (§5B). |
| Out-of-`/usr` multi-file vendor installs (`/opt`, `~/.local`) | Single-file `--ro-bind <bin> <bin>` misses sibling `.so`/`.js`/`.wasm` files | Documented limitation in v5.0; officially installed ELFs under `/usr` work without extra binds. |
| Writable `auth_home` disk exhaustion | Runaway CLI writes unlimited files up to 64 MiB each (`RLIMIT_FSIZE`) | Dedicated `auth_home` directories recommended; `RLIMIT_FSIZE = 64 MiB` bounds individual files. |
| `TurnGate` contention on shared `auth_home` | Serialized turns wait up to `lock_timeout_ms` (`120 s`), delaying queued turns on unrelated providers | Bounded cancellable lock wait; separate `auth_home` accounts allow parallel throughput via `model_aliases`. |
| A CLI with its own tools changes settings or hooks in its writable `auth_home` | The user's own CLI runs them outside the sandbox if it shares the directory; later runs of other agents can read what was left there | Recommend an `auth_home` that only `aetherd` uses in `README.md`, `discover`, and the startup warning; `claude` and `codex` ignore user settings in the sandbox (`--setting-sources ""`, `--ignore-user-config`). |
| A vendor CLI replaces `@path` in its prompt with that file | Any text an agent reads could pull the CLI's login into the conversation | Escape every `@` in the request (§5A); set `CLAUDE_CODE_DISABLE_FILE_MENTIONS=1`. |
| An agent that may write where a CLI, `bwrap`, `systemd-run` or the config file is replaces it | Its code runs outside its own sandbox | Refuse such capabilities (invariant 13); pass files from memory (§2C). Files that a program loads itself, and hard links, are not covered. |
| All agents on a profile share its `auth_home` | A CLI that saves conversations there passes them from one agent to the next | `claude` and `codex` are told not to save sessions (§4D); `masked_dirs` cover what `agy` saves (§3B). What a `custom` CLI saves is up to the operator. |
| A server ignores `max_completion_tokens` | An agent has no limit per turn there | Only a model that refuses `max_tokens` and asks for it gets it (§7). |
| `claude` ignores an effort level that it doesn't know | The user pays for, or waits on, something other than what they chose | `resolve` refuses it (§7). |
| Host interactive CLI vs `aetherd` OAuth refresh race | Advisory `flock` only serializes cooperating `aetherd` instances | Recommend dedicated `auth_home` directories for `aetherd`; `AuthExpired` trips circuit immediately with zero retries. |

--------------------------------------------------------------------------------

## Alternatives Considered

*   **Direct OAuth token proxying**: Rejected — banned/throttled by vendors and conflicts with single-use refresh tokens.
*   **Adding `--share-net` to `BwrapSpec`**: Rejected — risks accidentally exposing host network access to agent `Exec`.
*   **`kind: "cassette"` wrapping `cli`**: Rejected in v5.0 — erases cancellation handle and risks bypassing Goldfish gate, budget floor, and calibration guard.
*   **Persistent CLI worker pool (`stream-json` / `acp` / `app-server`)**: Rejected for v5.0 — risks cross-agent context leaks and orphaned stateful daemons.
*   **Allowing `codex`/`agy`/`custom` for Goldfish**: Rejected — violates `is_goldfish_allowed_scope` containment guarantees.
*   **Using `jsonschema` crate**: Rejected — violates zero-new-dependencies invariant.
*   **Listing the effort levels of every model in the config**: Rejected — out of date with every new model. The vendor knows them, and its refusal is reported as `model_rejected`.
*   **`--unshare-net` vendor-allowlist proxy**: Deferred to Future Improvements (requires per-vendor domain allowlist maintenance and proxy forwarding).

--------------------------------------------------------------------------------

## Non-Functional Requirements

*   **Security & Containment**: Separate `CliSandboxSpec`; 60-insn cBPF refusing `AF_UNIX` except `SOCK_STREAM` pairs; `open_confined_dir` + `LOCK_UN`; Goldfish denied unverified isolation; zero raw stderr/stdout leakage; zero new Cargo deps; safe `aether-proto`/`aether-kernel`.
*   **Performance & Latency**: Ephemeral ~317–378 MB ELF spawns add cold-start latency per inference step and serialize per `auth_home`. `lock_timeout_ms` and `timeout_ms` both default to `120 s`.
*   **Rollout & Rollback**: Backward compatible with `protocol_version = 1..=6` and `state.db` v4, which is migrated to v5. Rollback to `4.0.0` requires a backup from before the upgrade, and removing `kind: "cli"` profiles and v5.0 keys (`model_aliases`, `cli`, `default_effort`, `llm_effort`) from `config.json`.

--------------------------------------------------------------------------------

## Future Improvements

*   **`--unshare-net` Vendor-Allowlist Egress Proxy**: Replace `--share-net` with `--unshare-net` plus a UDS-forwarded proxy reusing `SsrfSafeResolver`.
*   **`openai.rs:584` Error-Body Scrubbing**: Scrub HTTP error bodies before truncating to 512 bytes.
*   **Grok & Muse Presets**: Add verified presets once installed locally.
*   **`FileConfig` Resilience Overrides**: Expose `ProviderResilienceConfig` in `config.json`.

--------------------------------------------------------------------------------

## Detailed Implementation Plan (Target Files)

### Wave 1: Workspace Bump, `aether-proto`, `aether-sandbox`, `aether-kernel`
1.  `Cargo.toml`, `Cargo.lock` (**Modify**): Bump workspace version `4.0.0 -> 5.0.0`.
2.  `crates/aether-proto/src/types.rs` (**Modify**): `PROTOCOL_VERSION = 6`; add `#[serde(default)]` fields on `ProviderProfileInfo` (+2) and `MetricsSnapshot` (+4); update version check & literals (`types.rs:923-930, 1058, 1417`).
3.  `crates/aether-proto/src/syscall.rs` (**Modify**): Update `MetricsSnapshot` (`:968`) and `ProviderProfileInfo` (`:1267`) literals.
4.  `crates/aether-kernel/src/cap.rs`, `crates/aether-kernel/src/lib.rs` (**Modify**): Reject leading `-` in `validate_model_name`; add `ProtectedPaths`, `protect_login_dirs` and `write_protect`.
5.  `crates/aether-sandbox/src/seccomp.rs` (**Modify**): Add `OFFSET_ARGS0_LO`, `SYS_SOCKET`, `SYS_SOCKETPAIR`, `AF_UNIX`, dynamic 60-insn `build_cli_seccomp_bpf`, `create_cli_seccomp_pipe`, and interpreter tests (incl. `io_uring` 425/426/427).
6.  `crates/aether-sandbox/src/openat2.rs` (**Modify**): Add `read_regular_file_nofollow(path, max_bytes)`.
7.  `crates/aether-sandbox/src/process.rs` (**Create**), `crates/aether-sandbox/src/bwrap.rs` (**Modify**), `crates/aether-sandbox/src/cli_bwrap.rs` (**Create**), `crates/aether-sandbox/src/lib.rs` (**Modify**): Start and end both sandboxes in `SandboxProcess`; keep `BwrapSpec` networkless; add `CliSandboxSpec`, `CliSandboxOutput`, `run_cli_sandboxed`; export `pub mod cli_bwrap;`.

### Wave 2: `aetherd`
8.  `crates/aetherd/src/breaker.rs` (**Create**), `crates/aetherd/src/openai.rs` (**Modify**): Extract `BreakerState`, `CircuitBreaker`, `ProbeGuard`.
9.  `crates/aetherd/src/cli_provider.rs` (**Create**): Implement `validate_auth_home` (`open_confined_dir`), preset mount layouts, `AuthLockTable` + `AuthDirLock` (`LOCK_UN`), `ActiveSupervisors` shutdown drain, preset argv/env builders, `aether-cli-v1` stdin JSON + schemas, strict stdout validator, `CliFailureClass` matcher/precedence, `AtomicU8` `last_error_class`, and `CliInferenceProvider`.
10. `crates/aetherd/src/metrics.rs` (**Modify**): Add 4 atomic `u64` CLI counters.
11. `crates/aetherd/src/lib.rs`, `crates/aetherd/src/config.rs`, `crates/aetherd/src/main.rs` (**Modify**): Export `breaker`/`cli_provider`; define `CliProviderConfig` & `ProviderConfig::Cli` (redacted `Debug`); add `CliProfileConfig` (redacted `Debug`) & `model_aliases`; forbid `cassette`+`cli`; update `main.rs:47` clap `about` (`v5.0`) and doc comments (`lib.rs:91`, `config.rs:49`).
12. `crates/aetherd/src/providers.rs`, `crates/aetherd/src/semfs.rs`, `crates/aetherd/src/daemon/{mod,ask,vcm_rpc,tools,backup_rpc,trigger}.rs` (**Modify**): Extract `validate_dir_0700_owned` from `ensure_dir_0700`; construct `SandboxRuntime` after `audit` opens (`daemon/mod.rs:617,620`); switch `ProviderRegistry` to `ProviderBackend::{Standard, Cli}`; update `build_provider`, `build`, `from_single`, and `providers.rs:326,644-1235` literals/tests; pass `cancel` and an `InferenceCaller` from `ask.rs`/`vcm_rpc.rs`; emit `"CliInference"` audits from the supervisor via `audit.log_critical`; add shared `compute_step_tokens` floor in `ask.rs` and `vcm_rpc.rs` (plus the failed-spawn prompt charge); add `guarded_paths`, and check the search index, its queries and backups against the protected paths.

### Wave 3: `aether-cli` & Docs
13. `crates/aether-cli/src/discover.rs` (**Create**), `crates/aether-cli/src/main.rs` (**Modify**): Add `mod discover;`, `ProviderCommand::Discover`, local arm in `build_request` (`:1763`) and `run` (`:2002`).
14. `crates/aether-cli/src/format.rs` (**Modify**): Update `MetricsSnapshot` (`:1435`), `ProviderProfileInfo` (`:2195,2205`), `ProviderList` headers/assertions (`:2218-2231`), `format_metrics_prometheus` (`:1896` `46 * 2 -> 50 * 2`), and test fixture (`:2321`).
15. `README.md`, `crates/*/README.md`, `docs/designs/SITEMAP.md`, `AGENTS.md` (if counts change) (**Modify**): Update version (`5.0.0`), protocol (`6`), Prometheus series (`50`), and CLI docs.

### Wave 4: Offline Verification
16. `crates/aetherd/tests/e2e_os.rs` (**Modify**): Update protocol assertions (`:5144-5160, :7985`); add `v5_cuj26`..`v5_cuj32` using a mock Python CLI inside real `bwrap --share-net` + seccomp + cgroup v2 scopes.
17. `crates/aether-cli/tests/e2e_cli.rs` (**Modify**): Update series count assertions (`:1300, :1839` `46 -> 50`); add `v5_cuj33` (`aether provider discover [--json]`, FIFO non-read proof, symlinked registry refusal, protocol `1..=6` check).

### Wave 5: Model & Effort Selection (§7)
18. `crates/aether-proto/src/{types,syscall}.rs`, `crates/aether-kernel/src/{infer,sched,lib}.rs` (**Modify**): Add `Effort`, its fields and `AgentSetModel`; add `ModelChoice`, `set_model` and `prepare_set_model`/`commit_set_model`.
19. `crates/aetherd/src/{config,lib,main,migrations,state,openai,cli_provider,providers}.rs`, `crates/aetherd/src/daemon/*.rs` (**Modify**): Add `default_effort`, `AETHER_LLM_EFFORT`, `state.db` v5, the arguments of each provider, `ModelRejected`, `resolve` and `handle_agent_set_model`.
20. `crates/aether-cli/src/{main,format,discover}.rs` (**Modify**): Add `--effort`, `agent set-model` and the new columns.
21. `crates/aetherd/tests/e2e_os.rs`, `crates/aether-cli/tests/e2e_cli.rs` (**Modify**): Add `v5_cuj34`.

### Verification Commands

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps --document-private-items --locked
cargo test --workspace --locked
```

Verify `git diff Cargo.lock` contains only the 5 workspace package version bumps (`4.0.0 -> 5.0.0`).

--------------------------------------------------------------------------------

*Drafted with EGM*
