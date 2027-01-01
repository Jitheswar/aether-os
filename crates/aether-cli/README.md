# aether-cli

## Overview

`aether-cli` (v4.0.0) builds the `aether` binary, a thin UDS client for `aetherd` (protocol v5, compatible with v1–v5). It depends on `aether-proto` and the leaf crate `aether-sandbox` (used solely by `aether doctor`). `aetherd` is a dev-dependency only for `tests/e2e_cli.rs`. Commands output aligned tables (or raw bytes for `fs read` and `audit export`), structured JSON with `--json`, and Prometheus exposition lines (**46 `aether_*` series**) for `daemon metrics --prometheus`.

## File Map

| File | Responsibility |
| :--- | :--- |
| `src/main.rs` | `clap` CLI definition (`secret`, `provider`, `agent top-up`, `agent prune`, `audit query`, `--model`, `--infer-model`, `--secret-*`, `--max-calls-per-minute`, `--auth-secret`, plus v1–v3 commands), socket/state-dir resolution (`sun_path <= 107`), UDS framing client, `run_doctor`, `run_events_follow`, `run_swarm_follow`, `error_exit_code` (`ErrorCode::RateLimited => 1`), and `ExitCode` handling. |
| `src/format.rs` | `DoctorReport`, `format_metrics_prometheus` (**46 `aether_*` series**), `format_event_line`, `format_response` (all 56 `ResponsePayload` variants, `MODEL` column in `format_agent_table`, `[rpm=<N>]` and `[approval]` tags in `CapGranted`/`format_cap_table`, `Infer(max=<n>, models=[...])` and `SecretUse(...)`, `PROVIDER_CIRCUITS` in `Health`), and `format_error`. |
| `tests/e2e_cli.rs` | Black-box E2E tests (5 integration tests) covering v0.1, v1.0, v2.0, v3.0, and v4.0 CLI workflows including secrets, providers, top-up, prune, audit query, rate limits, and 46 Prometheus series. |

## Key v4.0 Subcommands & Flags

- **`secret set <NAME> (--stdin | --value-env <ENV_VAR>)`** — store or rotate a write-only secret (mutually exclusive required `ArgGroup`; no raw `--value` argv flag; `--stdin` strips a single trailing `\r\n`/`\n`; unset `--value-env` fails locally with exit code `1`)
- **`secret list`** / **`secret delete <NAME>`**
- **`provider list`** — list configured provider profiles and circuit-breaker state (no API keys)
- **`agent top-up <AGENT_ID> --add-tokens <N> [--resume-if-preempted]`** — top up a quiescent root `Elephant`'s token budget and optionally revive `Preempted -> Ready`
- **`agent prune [--older-than-ms <MS>] [--dry-run]`** — FK-safe pruning of eligible `Terminated` agents (`audit.db` untouched)
- **`audit query [--agent <ID>] [--event-type <TYPE>] [--since-ms <MS>] [--until-ms <MS>] [--after-seq <SEQ>] [--limit <N>]`** — filtered read-only query on `audit.db`
- **`--model <MODEL>`** on `agent spawn`, `agent fork`, `ask`, `vcm compact`, `agent delegate`
- **`--max-calls-per-minute <N>`** on `cap grant`, `cap attenuate`, `agent spawn`, `agent fork`
- **`--infer-model <MODEL>`** (repeatable, requires `--infer-max-tokens`) on `ScopeFlags` and `SingleScopeArgs`
- **`--secret-name <NAME>`**, **`--secret-host <HOST>`** (repeatable), **`--secret-header <HEADER>`** (default `Authorization`), **`--secret-scheme <PREFIX>`** (optional) on `ScopeFlags` and `SingleScopeArgs`
- **`--auth-secret <NAME>`** on `net fetch`
- **`daemon metrics [--prometheus]`**: emits **46 `aether_*` series** (v4.0 adds `aether_secrets_stored` (`gauge`), `aether_secret_injections_total`, `aether_secret_denials_total`, `aether_rate_limit_denials_total`, `aether_provider_fallbacks_total`, `aether_budget_topups_total`, and `aether_agents_pruned_total` (`counter`)).

## Existing v3.0, v2.0, v1.0 & v0.1 Subcommands

- **v3.0**: `agent checkpoint` / `checkpoints` / `checkpoint-delete` / `rewind` / `fork`, `vcm compact`, `approval list` / `approve` / `deny`, `trigger create` / `list` / `pause` / `resume` / `delete`, `--require-approval`.
- **v2.0**: `swarm create` / `join` / `leave` / `list` / `inspect` / `post` / `read [--wait-ms <MS>] [--follow]` / `close`, `agent delegate-swarm`, `--board`, `--net-methods`, `--delegate-roles`, `net fetch --method/--body`, `daemon verify-backup <DIR>`.
- **v1.0 & v0.1**: `ping`, `doctor`, `agent spawn` / `list` / `inspect` / `pause` / `resume` / `kill` / `delegate`, `ask`, `cap grant` / `attenuate` / `list` / `revoke`, `fs read` / `write`, `net fetch`, `exec`, `semfs index` / `query`, `vcm inspect` / `fault-in`, `events [--follow]`, `audit verify` / `checkpoint` / `export`, `daemon health` / `metrics` / `backup` / `shutdown`.

## Exit Codes

`0` success, `1` runtime/protocol/unhealthy/invalid/rate-limited, `2` CLI usage error, `3` security/capability/sandbox denial, `4` socket/connect error.

## Invariants

- Strictly a thin UDS client; never opens `state.db`, `audit.db`, or `semfs.db` directly.
- Never accepts raw secret values via CLI argv flags (only `--stdin` or `--value-env`).
- Emits `aether_checkpoints_total` and the 6 v4.0 counters as `counter`, and `aether_secrets_stored` as `gauge`.
- Validates `sun_path <= 107` before connecting to the daemon socket.

## Side Effects

- Connects to the daemon UDS socket, reads optional stdin/env/local input files (`--tasks-file`, write inputs), writes stdout/stderr, and runs host sandbox probes during `aether doctor`.

## Dependencies

- Workspace: `aether-proto`, `aether-sandbox` *(dev-dep: `aetherd`)*.
- External: `clap`, `serde_json`, `uuid`, `tokio` (`rt`, `macros`, `net`, `io-util`, `signal`, `time`).

## Verification

- Run: `cargo test -p aether-cli` (22 passed: 17 bin + 5 `e2e_cli`)
