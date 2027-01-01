# aether-cli

## Overview

`aether-cli` (v5.0.0) builds the `aether` binary, a thin UDS client for `aetherd` (protocol v6, compatible with v1–v6). It depends on `aether-proto` and the leaf crate `aether-sandbox` (used only by `aether doctor` and `aether provider discover`, which run without the daemon). `aetherd` is a dev-dependency only for `tests/e2e_cli.rs`. Commands output aligned tables (or raw bytes for `fs read` and `audit export`), structured JSON with `--json`, and Prometheus exposition lines (**50 `aether_*` series**) for `daemon metrics --prometheus`.

## File Map

| File | Responsibility |
| :--- | :--- |
| `src/main.rs` | `clap` CLI definition (`secret`, `provider`, `agent top-up`, `agent set-model`, `agent prune`, `audit query`, `--model`, `--effort`, `--infer-model`, `--secret-*`, `--max-calls-per-minute`, `--auth-secret`, plus v1–v3 commands), socket/state-dir resolution (`sun_path <= 107`), UDS framing client, `run_doctor`, `run_events_follow`, `run_swarm_follow`, `error_exit_code` (`ErrorCode::RateLimited => 1`), and `ExitCode` handling. |
| `src/discover.rs` | `aether provider discover`: looks for vendor CLIs in their standard places and on `PATH`, for login directories, and for Omarchy's account list, and builds a suggested `config.json`. |
| `src/format.rs` | `DoctorReport`, `format_metrics_prometheus` (**50 `aether_*` series**), `format_event_line`, `format_response` (all 56 `ResponsePayload` variants, `MODEL` and `EFFORT` columns in `format_agent_table`, `[rpm=<N>]` and `[approval]` tags in `CapGranted`/`format_cap_table`, `Infer(max=<n>, models=[...])` and `SecretUse(...)`, `PROVIDER_CIRCUITS` in `Health`, `DEFAULT_EFFORT`, `EFFORTS`, `UNVERIFIED` and `LAST_ERR` in `ProviderList`), and `format_error`. |
| `tests/e2e_cli.rs` | Black-box E2E tests (7 integration tests) covering v0.1, v1.0, v2.0, v3.0, v4.0, and v5.0 CLI workflows including secrets, providers, `provider discover`, models and effort levels, top-up, prune, audit query, rate limits, and 50 Prometheus series. |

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

- Connects to the daemon UDS socket, reads optional stdin/env/local input files (`--tasks-file`, write inputs), writes stdout/stderr, runs host sandbox probes during `aether doctor`, and looks at binaries and login directories during `aether provider discover`.

## Dependencies

- Workspace: `aether-proto`, `aether-sandbox` *(dev-dep: `aetherd`)*.
- External: `clap`, `serde_json`, `uuid`, `tokio` (`rt`, `macros`, `net`, `io-util`, `signal`, `time`).

## Verification

- Run: `cargo test -p aether-cli` (29 passed: 22 bin + 7 `e2e_cli`)
