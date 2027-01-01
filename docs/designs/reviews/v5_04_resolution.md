# AetherOS v5.0 Goldfish Review Resolution (`egm-resolve`)

*   **Date:** 2027-01-01
*   **Author:** Jitheswar
*   **Source Reviews:**
    *   [v5_01_zoom_out.md](./v5_01_zoom_out.md) (3 🔴 Blocker, 6 🟡 Major, 3 🟢 Nit)
    *   [v5_02_critic_comprehension.md](./v5_02_critic_comprehension.md) (9 🔴 Blocker, 10 🟡 Major, 4 🟢 Nit)
    *   [v5_03_readiness.md](./v5_03_readiness.md) (5 🔴 Blocker, 7 🟡 Major, 3 🟢 Nit)
*   **Updated Documents:**
    *   [aether-os-v5.md](../aether-os-v5.md) (`Status: Ready for Implementation`)
    *   [aether-os-v5-brief.md](../aether-os-v5-brief.md)

--------------------------------------------------------------------------------

## Summary of Architectural Decisions Applied

1.  **`flock` `EBADF` & `LOCK_UN` discipline**: `auth_home` locking uses `aether_sandbox::openat2::open_confined_dir` (`O_RDONLY | O_DIRECTORY | O_CLOEXEC`, `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, never `O_PATH`) and explicitly invokes `libc::flock(fd, LOCK_UN)` on drop (matching `InstanceLock` in `crates/aetherd/src/lock.rs`). Directory ownership/mode validation extracts a non-creating helper shared with `ensure_dir_0700`.
2.  **Forbid `cassette` + `cli` wrapping in v5.0**: `kind: "cassette"` accepts only `deterministic` or `openai` inner providers (`cli` inside `cassette` is rejected as `InvalidConfig`). Inside `ProviderRegistry`, `ProviderProfile` stores `ProviderBackend::{Standard(Arc<dyn InferenceProvider>), Cli(Arc<CliInferenceProvider>)}` so `complete_routed` forwards `cancel: CancellationToken` and `caller_role: AgentRole` directly to `CliInferenceProvider` with zero `InferenceProvider` trait signature changes and zero downcasting.
3.  **57-instruction cBPF filter blocking `socket(AF_UNIX, ...)` and `socketpair(AF_UNIX, ...)`**: `build_cli_seccomp_bpf` extends the 53-instruction base denylist (`DENIED_SYSCALLS`, which already includes `io_uring_setup` = 425, `io_uring_enter` = 426, `io_uring_register` = 427) with dynamic-offset checks blocking both `SYS_SOCKET` (41) and `SYS_SOCKETPAIR` (53) when `args[0]` low 32 bits equal `AF_UNIX` (1) -> `EPERM`. `AF_NETLINK` / `AF_VSOCK` deferral and `--share-net` loopback/LAN/IMDS exposure are documented in `## Risks & Mitigations`.
4.  **Shared `aether-sandbox` helpers & zero-new-deps `aether-cli`**: `BwrapSpec` / `run_sandboxed` remain networkless and unchanged in public API; internal helpers (`read_capped`, `pre_exec` `FD_CLOEXEC`/rlimits without `RLIMIT_NPROC`, `build_systemd_scope_args` which already passes `--collect`, outer-env preservation, and `validate_exec_file`) are shared with `cli_bwrap.rs`. `aether-sandbox` exports `read_regular_file_nofollow(path, max_bytes)` so `aether-cli/src/discover.rs` needs no `libc` dependency.
5.  **Drop-safe async reaping**: `CliInferenceProvider` executes inside a `tokio::spawn` supervisor registered with daemon shutdown drain, declaring `_lock_guard` and `_flock_fd` before `ChildScopeGuard` so unwind always reaps before unlocking. Cancellation/timeout executes `SIGTERM -> bounded grace (2 s) -> SIGKILL`, `tokio::time::timeout(5 s, systemctl --user stop <unit>)` (if cgroup active) or `kill(-pgid, SIGKILL)` (if non-cgroup), `child.wait().await`, and only then unlocks `auth_home`. Sync `Drop` performs only non-blocking `start_kill()` / `kill(-pgid, SIGKILL)`.
6.  **Self-contained `agy` & `claude` mount layouts**:
    *   `agy` keeps `--tmpfs /home/aether` and mounts `auth_home` rw at `/home/aether/.gemini` (never overmounting `/home/aether`), passes `--input-format stream-json --output-format stream-json` for stdin NDJSON prompts (matching `agy --help`, which only documents stdin reading for `stream-json`), and requires `allow_unverified_tool_isolation: true` (Goldfish barred).
    *   `claude` dedicated dirs mount rw at `/home/aether/.claude-cfg` with `CLAUDE_CONFIG_DIR=/home/aether/.claude-cfg` (atomic `rename(2)` succeeds inside the dir bind; sibling `.lock` lands on writable `/home/aether` `tmpfs`). Primary `~/.claude` mounts sibling `~/.claude.json` (if present, regular non-symlink, `uid == euid`, `mode <= 0o600`) **read-only** at `/home/aether/.claude.json` (never a single-file rw bind mount and never mutating host `~/.claude.json`), warning operators to use a dedicated `CLAUDE_CONFIG_DIR` for writable `.claude.json` rotation. Adds `--setting-sources ""` and `--mcp-config '{"mcpServers":{}}'` paired with `--strict-mcp-config` to block personal hooks, `apiKeyHelper`, and MCP configs.
7.  **Verbatim `aether-cli-v1` instructions & strict JSON Schema (`arguments_json`)**: The spec embeds the exact model instruction block and exact `"tools"` and `"text_only"` JSON Schema documents using `{"name": string, "arguments_json": string}` with `additionalProperties: false` and `required: [...]` for OpenAI/Codex strict-mode compatibility. `aetherd`'s validator accepts `arguments_json` (parsed via `serde_json::from_str` into a JSON object) and also accepts direct `arguments` (JSON object) for mock/custom CLIs, caps `tool_calls.len() <= 16`, verifies every `name` in `req.tools`, rejects `tool_calls` when `req.tools.is_empty()`, and mints `call_id` inside `aetherd`.
8.  **Strict error classification & breaker-poisoning defense**: `AuthExpired` and `QuotaLimited` match only on non-zero exit OR structured vendor error envelopes (`claude` `is_error: true`, `codex` `turn.failed` / `error`, `agy` error event) using anchored phrases on stderr/vendor error messages — never raw model stdout and never bare `"auth"` / `"401"` / `"429"`. Strict failure-class precedence is pinned.
9.  **Safe audit attribution (`"CliInference"`), `MonotonicClock`, & shared token-budget floor**: `RoutedMeta` carries `cli_meta: Option<CliSpawnMeta>`. Callers (`ask.rs`, `vcm_rpc.rs`, `trigger.rs`) audit via `audit_critical` using `read_now_ms` with `event_type = "CliInference"`, `agent_id`, `actor_uid`, and metadata only. Goldfish denials return `KernelError::CapabilityDenied` and are audited once by callers via `audit_if_sandbox_denied` (`"SandboxDenied"`). Both `ask.rs` and `vcm_rpc.rs` call a shared `compute_step_tokens` helper enforcing `max(reported, kernel_estimate)`.
10. **Model names, CUJ 30, `custom` YAGNI, & `discover` binary-first**: Leading `-` is rejected on model names and alias keys/targets. CUJ 30 uses distinct claimed alias keys (`"sonnet-primary"`, `"sonnet-backup"` -> `"claude-sonnet-4-6"`). `custom` drops `{schema_file}` templating and keeps only standalone `{model}`. `aether provider discover` is binary-first (following symlinks to real ELFs/launchers while skipping Omarchy shims) with best-effort Omarchy metadata parsing (schema documented inline) and `chmod 600` / `chmod 700` / `seat()` guidance.
11. **Spec hygiene & completeness**: Removed all scratchpad notes and `#13` board citations, added `## Risks & Mitigations`, added a glossary for project-specific terms, and expanded the Target Files table to every verified edit site.

--------------------------------------------------------------------------------

## Traceability Table

### From `v5_01_zoom_out.md`

| ID | Severity | Resolution | Spec Section |
| :--- | :--- | :--- | :--- |
| 1 | 🔴 Blocker | Use `open_confined_dir` (`O_RDONLY`), explicit `LOCK_UN` on drop (`InstanceLock` pattern), extract non-creating check from `ensure_dir_0700`. | §3A, §3C |
| 2 | 🔴 Blocker | Forbid `cassette` + `cli` wrapping in v5.0; replace downcast/side-channel with `ProviderBackend::{Standard, Cli}` inside `ProviderRegistry`. | §4B, §4C |
| 3 | 🔴 Blocker | Removed `#13` and inline monologue; `agy` keeps `--tmpfs /home/aether` and mounts `auth_home` rw at `/home/aether/.gemini`. | §3A, §3B |
| 4 | 🟡 Major | Keep `BwrapSpec` / `CliSandboxSpec` public APIs separate; extract shared private helpers inside `aether-sandbox`. | §2B |
| 5 | 🟡 Major | Fixed CUJ 30 to use distinct local alias keys (`sonnet-primary`, `sonnet-backup`) and explained `model_to_profile` uniqueness in Problem Statement. | Problem Statement, CUJ 30 |
| 6 | 🟡 Major | Shared `compute_step_tokens` helper called by both `ask.rs` and `vcm_rpc.rs`, reusing `measure_prompt_chars` and `estimate_tokens_with_milli`. | §5D, Target Files |
| 7 | 🟡 Major | Framed Omarchy registry parsing explicitly as optional best-effort metadata behind binary-first discovery; fails soft on drift. | §6C, Non-Goals |
| 8 | 🟡 Major | Dropped `{schema_file}` from `custom`. Kept `timeout_ms`, `lock_timeout_ms`, `memory_max_bytes`, and `max_output_bytes` documented as per-profile CLI limits (separate from agent `Exec` `FileConfig.resource_limits`); kept filesystem/FD binary validation solely in `aether-sandbox`, daemon disjointness in `aetherd`. | §2B, §4B, §4D |
| 9 | 🟡 Major | Committed to single `event_type = "CliInference"` via `audit_critical` (`log_critical`), separate from `"ToolExec"`. | §6B |
| 10 | 🟢 Nit | Moved exact assertion line numbers to Target Files table; noted `SandboxRuntime` is constructed after `audit` is opened in `daemon/mod.rs`. | §4C, Target Files |
| 11 | 🟢 Nit | Documented why `model_aliases` applies to all `ProviderProfileConfig` kinds (multi-endpoint `openai` or multi-account `cli` fallback sharing an upstream model name). | §4B |
| 12 | 🟢 Nit | Specified `auth_home: "[REDACTED]"` unconditionally when `Some(_)`, matching `ProviderConfig::OpenAi.api_key`. | §4B |

### From `v5_02_critic_comprehension.md`

| ID | Severity | Resolution | Spec Section |
| :--- | :--- | :--- | :--- |
| C-1 | 🔴 Blocker | Removed all scratchpad notes, `#13` refs, and undecided placeholders (`event_type = "CliInference"`). | Whole doc |
| C-2 | 🔴 Blocker | Added verbatim `<schema_json>` for `"tools"` and `"text_only"` modes plus verbatim `aether-cli-v1` model instructions. | §5A, §5B |
| C-3 | 🟡 Major | Fixed CUJ 30 to use distinct local alias keys (`sonnet-primary`, `sonnet-backup`) and note `Infer.allowed_models` covers local alias names. | CUJ 30, §4B |
| C-4 | 🟡 Major | Expanded Terminology Glossary covering `Omarchy`, `seat()`, `TurnGate`, `cassette`, `ProbeGuard`, `validate_model_name`, `open_confined_dir`, `DENIED_SYSCALLS`, `AuditActor`, `chars_per_token_milli`, `over_budget`, `is_goldfish_allowed_scope`, `SsrfSafeResolver`, and `aether doctor`. | Glossary |
| C-5 | 🟡 Major | Pinned failure-class precedence, `read_capped` close+kill behavior on stdout overflow, `model_aliases` edge cases (`default_model`, `models`, `fallback_model: None`, `RoutedMeta.model`), schema tempdir under `tempfile::TempDir::new()`, and `VcmCompact` floor/calibration rules. | §2B, §4B, §4D, §5C, §5D |
| D-1 | 🔴 Blocker | Extended `build_cli_seccomp_bpf` to block both `SYS_SOCKET` (41) and `SYS_SOCKETPAIR` (53) with `args[0]` low-32-bit `== AF_UNIX` (1) -> `EPERM` (57 instructions); verified `io_uring_setup` (425), `io_uring_enter` (426), `io_uring_register` (427) in `DENIED_SYSCALLS`; documented `AF_NETLINK`/`AF_VSOCK` deferral rationale in `Risks & Mitigations`. | §2A, Risks |
| D-2 | 🔴 Blocker | `agy` keeps `--tmpfs /home/aether` and mounts `auth_home` rw at `/home/aether/.gemini` (never overmounting `/home/aether`). | §3B |
| D-3 | 🔴 Blocker | Dedicated `CLAUDE_CONFIG_DIR` dir bind avoids `EBUSY`; primary `~/.claude` mounts sibling `~/.claude.json` **read-only** at `/home/aether/.claude.json` (never single-file rw bind mount, never mutating host `~/.claude.json`, startup warning recommending dedicated `CLAUDE_CONFIG_DIR`); added `--setting-sources ""` and `--mcp-config '{"mcpServers":{}}'` for `claude`; specified `0o600` skip-with-warning handling. | §3B, §4D |
| D-4 | 🔴 Blocker | Switched schema tool-call args to `arguments_json: string` with `additionalProperties: false` and `required: [...]`; validator accepts `arguments_json` (parsed into object) and direct `arguments` object for mocks. Verified `claude`/`codex` flags against `--help` and switched `agy` to `--input-format stream-json --output-format stream-json` per `agy --help`. | §4D, §5A, §5B |
| D-5 | 🔴 Blocker | Forbade `cassette` + `cli` wrapping in v5.0 (`InvalidConfig`), eliminating all three bypasses (Goldfish gate, budget floor, calibration). | §4B, §4C, §5D |
| D-6 | 🔴 Blocker | Restricted `AuthExpired`/`QuotaLimited` matching to stderr and structured vendor error fields (`claude` `is_error`, `codex` `turn.failed`/`error`, `agy` error event) using anchored phrases (never raw model stdout, never bare `"auth"`/`"401"`/`"429"`). `QuotaLimited` counts toward the breaker threshold with zero retries; `AuthExpired` trips the breaker immediately with zero retries to avoid repeated dead-auth spawns. | §5B, §5C |
| D-7 | 🔴 Blocker | Async supervisor task registered in daemon shutdown drain; `_lock_guard` + `_flock_fd` declared before `ChildScopeGuard`; `SIGTERM -> 2s -> SIGKILL`, `systemctl --user stop <unit>` (5s timeout) or `kill(-pgid, SIGKILL)`, `child.wait().await` before unlock; sync `Drop` is strictly non-blocking. | §2B, §3C |
| D-8 | 🟡 Major | Documented `--share-net` loopback/LAN/IMDS/exfiltration blast radius in `Risks & Mitigations` and `discover` output; added `/etc/pki` to optional `/etc` ro-binds. | §2B, §6C, Risks |
| D-9 | 🟡 Major | Reject leading `-` in `validate_model_name` (and alias keys/targets); tighten `spec.bin` check to `uid == 0 \|\| uid == euid` and `mode & 0o022 == 0`; add `spec.env` denylist (`LD_*`, `PATH`, `HOME`, `NODE_OPTIONS`, `PYTHONPATH`, `=`/`\0`); note `/opt` / `~/.local` multi-file limitation in Risks. | §2B, §4B, Risks |
| D-10 | 🟡 Major | Use `open_confined_dir` (`O_RDONLY`) for `flock`; reject overlapping `auth_home` paths across profiles at startup; skip locking when `auth_home: None`; document `lock_timeout_ms` sizing (default raised to `120_000 ms` matching `timeout_ms`!) and `TurnGate` contention in Risks. | §3A, §3C, §4B, Risks |
| D-11 | 🟡 Major | Map `SandboxError` to static strings on `SpawnError`; add manual redacted `Debug` on `CliProfileConfig`; return `CliSpawnMeta` for caller-side `event_type = "CliInference"` audit including `agent_id` and `actor_uid`. | §4B, §5C, §6B |
| D-12 | 🟡 Major | Charge prompt estimate on failed CLI spawns (`MalformedOutput`, `OutputTruncated`, `Timeout`) when child actually ran; lower default `max_output_bytes` to `1 MiB` (`1_048_576`, max `16 MiB`) and document residual overshoot. | §2B, §4B, §5D |
| D-13 | 🟡 Major | `discover` resolves `PATH` symlinks via `canonicalize`, skips Omarchy shims, checks executable + rejects shell wrapper scripts (allows real ELFs and non-shim launchers), validates candidate `auth_home` paths before printing, and emits `chmod 600`/`chmod 700` warnings. | §6C |
| D-14 | 🟡 Major | Added dedicated `## Risks & Mitigations` section; noted `build_systemd_scope_args` already passes `--collect`; made `tasks_max` configurable default `128` (min `16`, max `2048`) in `CliProfileConfig`. | §2B, §4B, Risks |
| N-1 | 🟢 Nit | Compute cBPF jump offsets dynamically from `DENIED_SYSCALLS.len()` with `u8` bounds check. | §2A |
| N-2 | 🟢 Nit | Confirmed `uuid` (`v4`) is already in `aetherd/Cargo.toml`. | §5B |
| N-3 | 🟢 Nit | Pinned inner envelope corner cases (`content`/`tool_calls` both empty/null, `tool_calls: null`, unknown top-level keys, empty `content` in `text_only`). | §5B |
| N-4 | 🟢 Nit | Noted corporate `HTTPS_PROXY`/`HTTP_PROXY` forwarding as Non-Goal; noted `/home/aether` host username edge case in `cli_bwrap.rs` bind check. | Non-Goals, §2B |

### From `v5_03_readiness.md`

| ID | Severity | Resolution | Spec Section |
| :--- | :--- | :--- | :--- |
| B1 | 🔴 Blocker | Use `open_confined_dir` (`O_RDONLY`) + explicit `LOCK_UN` on drop + extract non-creating check from `ensure_dir_0700`. | §3A, §3C |
| B2 | 🔴 Blocker | Forbid `cassette` + `cli`; use `ProviderBackend::{Standard, Cli}` inside `ProviderRegistry`; updated `build_provider`, `ProviderRegistry::build`, and `ProviderRegistry::from_single` signatures. | §4B, §4C |
| B3 | 🔴 Blocker | `complete_routed` returns `Err(KernelError::CapabilityDenied(...))` and callers audit via `audit_if_sandbox_denied` (`"SandboxDenied"`); `ask.rs` extracts `agent.role`; pinned `ProviderProfile` fields and `AtomicU8` `last_error_class`. | §4C, §6A |
| B4 | 🔴 Blocker | Removed draft monologue & `#13`; `agy` mounts `auth_home` rw at `/home/aether/.gemini` under `--tmpfs /home/aether`. | §3A, §3B, §4B |
| B5 | 🔴 Blocker | Documented outer-env preservation for `systemd-run`, `pre_exec` `FD_CLOEXEC`/rlimits (no `RLIMIT_NPROC`), shared base-arg helper, schema tempdir via `tempfile::TempDir::new()`, and `agy --input-format stream-json --output-format stream-json`. | §2B, §4D |
| M1 | 🟡 Major | Fixed CUJ 30 to distinct local alias keys (`sonnet-primary`, `sonnet-backup`). | CUJ 30 |
| M2 | 🟡 Major | Shared `compute_step_tokens` helper called from both `ask.rs` and `vcm_rpc.rs`, reusing `measure_prompt_chars` and `estimate_tokens_with_milli`. | §5D |
| M3 | 🟡 Major | Added all missing edit sites (`syscall.rs:968,1267`, `types.rs:923-930,1058,1417`, `lib.rs` `pub mod` & `CliProviderConfig`, `providers.rs:326,644-1235`, `daemon/mod.rs:617,620`, `e2e_os.rs:5144-5160,7985`, `main.rs:1,1763,2002`, `format.rs:1435,2195,2205,2218-2231`, `AGENTS.md` check). | Target Files |
| M4 | 🟡 Major | Committed to `"CliInference"` via `audit.log_critical`, called from callers with `read_now_ms` using `CliSpawnMeta` returned in `RoutedMeta` on success and `RoutedError { err, cli_meta }` on error so callers audit both successful and failed CLI spawns. | §4C, §6B |
| M5 | 🟡 Major | Supervisor async reaping before unlock; sync `Drop` strictly non-blocking (`start_kill()` / `kill(-pgid, SIGKILL)`). | §2B, §3C |
| M6 | 🟡 Major | Pinned `default_model` alias allowed, `ProviderProfileInfo.models` includes deduplicated alias keys, `RoutedMeta.model` holds local alias name, structural validation in `file_config_to_registry_config`, live FS validation in `ProviderRegistry::build` + every spawn, injectable `real_home` for tests. | §4B, §4C |
| M7 | 🟡 Major | Export `read_regular_file_nofollow(path, max_bytes)` from `aether-sandbox` (no `libc` dep in `aether-cli`); included exact Omarchy `accounts/<provider>.json` JSON example in §6C. | §2B, §6C |
| N1 | 🟢 Nit | Noted `aetherd/src/main.rs:47` is clap `about`, plus `format.rs:2321` and doc comments in `lib.rs:91` / `config.rs:49`. | Target Files |
| N2 | 🟢 Nit | Pinned `ProviderList` appended columns: `UNVERIFIED` (`bool`) and `LAST_ERR` (`"-" ` when `None`). | §6A |
| N3 | 🟢 Nit | Narrowed `AuthExpired` markers to anchored phrases (never bare `"auth"`/`"401"`). | §5C |
