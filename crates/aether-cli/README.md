# aether-cli

## Overview

`aether-cli` (v6.0.0) builds the `aether` binary, a thin UDS client and interactive TUI chat shell for `aetherd` (protocol v7, compatible with v1–v7, zero `unsafe` blocks). It depends on `aether-proto` and the leaf crate `aether-sandbox` (used by `doctor`, `init`, `daemon start|stop|status|restart`, `provider add|remove|default|login|test|discover`, and `chat`/`shell` TTY helpers). `aetherd` is a dev-dependency only for `tests/e2e_cli.rs`. Commands output aligned tables (or raw bytes for `fs read` and `audit export`), structured JSON with `--json`, and Prometheus exposition lines (**50 `aether_*` series**) for `daemon metrics --prometheus`.

## File Map

| File | Responsibility |
| :--- | :--- |
| `src/main.rs` | `clap` CLI definition (`init`, `status`, `chat`/`shell`, `daemon start|stop|status|restart`, `provider add|remove|default|login|test|list|discover`, `--preset`, `--workspace`, `--no-approval`, `--exec-bin`, friendly `<AGENT>`/`<APPROVAL>`/`<CHECKPOINT>` args, plus v1–v5 commands), socket/state-dir resolution (`sun_path <= 107`), UDS framing client, `run_doctor`, `run_events_follow`, `run_swarm_follow`, `resolve_command_targets`, `error_exit_code`, and `ExitCode` handling. |
| `src/config_edit.rs` | Default config/env/`auth_home` paths, built-in cloud vendor catalog, and atomic `0700`/`0600` `config.json` & `env` I/O backed by `aether_proto::config` and `aether_sandbox`. |
| `src/init.rs` | `aether init` interactive wizard and `--non-interactive` setup (`cli`, `cloud`, `offline`) with `SIGINT`-safe no-echo API key prompts, `allow_unverified_tool_isolation` gates, and optional daemon launch. |
| `src/daemon_ctl.rs` | `aether daemon start|stop|status|restart` (sibling `aetherd` resolution, detached `setsid` spawn with `0600` `aetherd.log`, RPC-first shutdown, `pidfd`-verified `aetherd.lock` signaling without unlinking lock files). |
| `src/provider_ctl.rs` | `aether provider add|remove|default|login|test` (shared `ProviderProfileArgs`, fallback/default integrity, `AuthDirLock` + `.gemini` `agy` login flow, quota-free default test + opt-in `--live`). |
| `src/presets.rs` | Deterministic presets (`chat`, `reader`, `coder`, `researcher`, `reviewer`) backed by atomic `SpawnAgent.approval_scopes` and conservative non-interpreter default `Exec.allowed_bins`. |
| `src/resolve.rs` | Friendly client-side `<AGENT>`, `<APPROVAL>`, and `<CHECKPOINT>` resolution (UUID fast-path, deduplicated union of exact name/label + `>= 4`-char hex prefix, active-preferred `Terminated` handling, fail-closed ambiguity refusal). |
| `src/status.rs` | `aether status [--json]` 5-section operator dashboard with token-budget progress bars. |
| `src/tui.rs` | Zero-dep ANSI/plain renderer (`TuiMode`, header bar, `ToolStarted`/`ToolCompleted` lines, inline HITL approval card and detail view). |
| `src/chat.rs` | `aether chat` / `aether shell` concurrent `Ask` + `SubscribeEvents` loop, true event-head snapshot, `dropped_before_seq` approval recovery, inline HITL `[a]/[d]/[i]`, race-safe `Ctrl+C` turn-only cancel, and all 19 slash commands. |
| `src/discover.rs` | `aether provider discover`: looks for vendor CLIs in their standard places and on `PATH`, for login directories, and for Omarchy's account list, and builds a suggested `config.json`. |
| `src/format.rs` | `DoctorReport`, `format_metrics_prometheus` (**50 `aether_*` series**), `format_event_line`, `format_response` (all 56 `ResponsePayload` variants), `format_error` (human-mode `Hint:` lines, unchanged `--json`), and `format_connect_error`. |
| `tests/e2e_cli.rs` | Black-box E2E tests (16 integration tests) covering v0.1–v5.0 and v6.0 CUJs 35–42 (`init`, mock Python `aetherd` lifecycle, `provider`, presets + atomic `approval_scopes`, friendly resolution, `status`, error hints, `chat --plain` scrubbed tool events + HITL + EOF non-spin + slash commands, `SIGINT` turn cancel, and protocol v7 compatibility). |

## Key v6.0 Subcommands & Flags

- **`aether init [--non-interactive] --mode <cli|cloud|offline>`**: guided onboarding wizard probing host sandboxing, discovering CLIs, creating `0700` dirs and atomic `0600` `config.json` + `env` files (never writing raw keys into `config.json` or argv), with optional login and daemon start.
- **`aether daemon start | stop | status | restart`**: managed daemon lifecycle with sibling `aetherd` resolution, `0600` `<state_dir>/aetherd.log`, RPC-first `DaemonShutdown`, and `pidfd`-verified `aetherd.lock` fallback signaling (never unlinking lock files). `daemon start --json` emits `{state, already_running, socket_path, state_dir, [log_file], pid, version, provider}`; `daemon stop --json` emits `{state, forced, [signal], [pid], socket_path}`; `daemon status --json` emits `{state, socket_path, state_dir, pid, healthy, version, uptime_ms, provider}`.
- **`aether provider add | remove | default | login | test`**: atomic `0600` config edits, fallback/default integrity, `AuthDirLock`-guarded dedicated `0700` logins (`agy` `.gemini` + `DBUS_SESSION_BUS_ADDRESS=disabled:`), and quota-free default testing (opt-in `--live`). `provider add --json` emits `{ok, provider, default_provider, config_path, env_path}`; `provider remove --json` emits `{ok, removed, default_provider, config_path}`; `provider default --json` emits `{ok, default_provider, config_path}`.
- **`--preset <chat|reader|coder|researcher|reviewer>`** (`--workspace`, `--no-approval`, `--exec-bin`): atomic capability presets backed by `SpawnAgent.approval_scopes`.
- **Friendly target resolution**: `<AGENT>`, `<APPROVAL>`, and `<CHECKPOINT>` accept full UUIDs (0 extra RPCs), exact name/label, or unique `>= 4`-char hex prefixes.
- **`aether status [--json]`**: 5-section operator dashboard with token-budget bars (exit `4` when stopped).
- **`aether chat [AGENT]` (`aether shell`)**: zero-dep ANSI/plain interactive shell with concurrent `Ask` + `SubscribeEvents` progress, `dropped_before_seq` approval recovery, inline HITL `[a]/[d]/[i]` cards, race-safe `Ctrl+C` turn-only cancellation, and 19 slash commands.

## Key v5.0 & v4.0 Subcommands & Flags

- **`provider discover`** (v5.0): list the installed `claude`, `codex` and `agy` binaries and the accounts that Omarchy knows, and print a `config.json` to start from, with a profile for each account, the current Claude models, and warnings about what still needs doing. It runs without the daemon, changes nothing and opens no credentials. What only the user can decide stays a placeholder that `aetherd` refuses to start with. In a profile for `agy`, that includes `allow_unverified_tool_isolation: false`.

- **`secret set <NAME> (--stdin | --value-env <ENV_VAR>)`** — store or rotate a write-only secret (mutually exclusive required `ArgGroup`; no raw `--value` argv flag; `--stdin` strips a single trailing `\r\n`/`\n`; unset `--value-env` fails locally with exit code `1`)
- **`secret list`** / **`secret delete <NAME>`**
- **`provider list`**: list configured provider profiles with their models, effort levels and circuit-breaker state (no API keys). For vendor CLI profiles, `UNVERIFIED` shows whether the CLI may use its own tools, and `LAST_ERR` how it last failed.
- **`agent top-up <AGENT_ID> --add-tokens <N> [--resume-if-preempted]`** — top up a quiescent root `Elephant`'s token budget and optionally revive `Preempted -> Ready`
- **`agent prune [--older-than-ms <MS>] [--dry-run]`** — FK-safe pruning of eligible `Terminated` agents (`audit.db` untouched)
- **`audit query [--agent <ID>] [--event-type <TYPE>] [--since-ms <MS>] [--until-ms <MS>] [--after-seq <SEQ>] [--limit <N>]`** — filtered read-only query on `audit.db`
- **`agent set-model <AGENT_ID> [--model <MODEL>] [--effort <LEVEL>]`** (v5.0): change the model or the effort of an agent that isn't in a turn, from its next turn on. With `--model` alone, the agent gets the default effort of that model.
- **`--model <MODEL>`** and, since v5.0, **`--effort <LEVEL>`** (`none`, `minimal`, `low`, `medium`, `high`, `xhigh`, `max`) on `agent spawn`, `agent fork`, `ask`, `vcm compact`, `agent delegate`. The tasks of `agent delegate-swarm` have `model` and `effort` in their JSON.
- **`--max-calls-per-minute <N>`** on `cap grant`, `cap attenuate`, `agent spawn`, `agent fork`
- **`--infer-model <MODEL>`** (repeatable, requires `--infer-max-tokens`) on `ScopeFlags` and `SingleScopeArgs`
- **`--secret-name <NAME>`**, **`--secret-host <HOST>`** (repeatable), **`--secret-header <HEADER>`** (default `Authorization`), **`--secret-scheme <PREFIX>`** (optional) on `ScopeFlags` and `SingleScopeArgs`
- **`--auth-secret <NAME>`** on `net fetch`
- **`daemon metrics [--prometheus]`**: emits **50 `aether_*` series** (v4.0 added `aether_secrets_stored` (`gauge`), `aether_secret_injections_total`, `aether_secret_denials_total`, `aether_rate_limit_denials_total`, `aether_provider_fallbacks_total`, `aether_budget_topups_total`, and `aether_agents_pruned_total` (`counter`); v5.0 adds the counters `aether_cli_spawns_total`, `aether_cli_failures_total`, `aether_cli_output_truncations_total`, and `aether_cli_auth_lock_wait_ms_total`).

## Existing v3.0, v2.0, v1.0 & v0.1 Subcommands

- **v3.0**: `agent checkpoint` / `checkpoints` / `checkpoint-delete` / `rewind` / `fork`, `vcm compact`, `approval list` / `approve` / `deny`, `trigger create` / `list` / `pause` / `resume` / `delete`, `--require-approval`.
- **v2.0**: `swarm create` / `join` / `leave` / `list` / `inspect` / `post` / `read [--wait-ms <MS>] [--follow]` / `close`, `agent delegate-swarm`, `--board`, `--net-methods`, `--delegate-roles`, `net fetch --method/--body`, `daemon verify-backup <DIR>`.
- **v1.0 & v0.1**: `ping`, `doctor`, `agent spawn` / `list` / `inspect` / `pause` / `resume` / `kill` / `delegate`, `ask`, `cap grant` / `attenuate` / `list` / `revoke`, `fs read` / `write`, `net fetch`, `exec`, `semfs index` / `query`, `vcm inspect` / `fault-in`, `events [--follow]`, `audit verify` / `checkpoint` / `export`, `daemon health` / `metrics` / `backup` / `shutdown`.

## Exit Codes

`0` success, `1` runtime/protocol/unhealthy/invalid/rate-limited, `2` CLI usage error, `3` security/capability/sandbox denial, `4` socket/connect error.

## Invariants

- Strictly a thin UDS client; never opens `state.db`, `audit.db`, or `semfs.db` directly.
- `provider discover` never opens a credential file and never writes. It checks only whether a login file exists, and reads only Omarchy's account list and the first bytes of each binary.
- Never accepts raw secret values via CLI argv flags (only `--stdin` or `--value-env`).
- Emits `aether_checkpoints_total` and the 6 v4.0 and 4 v5.0 counters as `counter`, and `aether_secrets_stored` as `gauge`.
- Validates `sun_path <= 107` before connecting to the daemon socket.

## Side Effects

- Connects to the daemon UDS socket, reads optional stdin/env/local input files (`--tasks-file`, write inputs), writes stdout/stderr, runs host sandbox probes during `aether doctor` and `aether init`, looks at binaries and login directories during `aether provider discover`, creates `0700` directories and atomic `0600` `config.json` / `env` / `aetherd.log` files, spawns/signals `aetherd` via `setsid` and `pidfd`, acquires `AuthDirLock` during `provider login`, and temporarily modifies TTY `termios` (restored via RAII `TermiosGuard` on exit/`SIGINT`).

## Dependencies

- Workspace: `aether-proto`, `aether-sandbox` *(dev-dep: `aetherd`)*.
- External: `clap`, `serde_json`, `uuid`, `tokio` (`rt`, `macros`, `net`, `io-util`, `signal`, `sync`, `time`).

## Verification

- Run: `cargo test -p aether-cli` (55 passed: 39 bin + 16 `e2e_cli`)
