# aether-cli

## Overview

`aether-cli` builds the `aether` binary, a thin UDS client for `aetherd` (protocol v3). It depends on `aether-proto` and the leaf crate `aether-sandbox` (used solely by `aether doctor`). `aetherd` is a dev-dependency only for `tests/e2e_cli.rs`. Commands output aligned tables (or raw bytes for `fs read` and `audit export`), structured JSON with `--json`, and Prometheus exposition lines (29 `aether_*` series) for `daemon metrics --prometheus`.

## File Map

| File | Responsibility |
| :--- | :--- |
| `src/main.rs` | `clap` CLI definition, socket/state-dir resolution (`sun_path <= 107`), UDS framing client, `run_doctor`, `run_events_follow`, `run_swarm_follow`, `error_exit_code`, and `ExitCode` handling. |
| `src/format.rs` | `DoctorReport`, `format_metrics_prometheus` (29 `aether_*` series), `format_event_line`, `format_response` (incl. Swarm, `DelegateSwarm`, and `BackupVerified`), and `format_error`. |
| `tests/e2e_cli.rs` | Black-box E2E tests covering v0.1, v1.0, and v2.0 CLI workflows. |

## Key v2.0 Subcommands & Flags

- **`swarm create --name <N> --coordinator <ID> [--max-members <N>] [--max-posts <N>] [--ttl-secs <N>]`**
- **`swarm join --swarm <ID> --agent <ID> [--role-label <L>]`** / **`swarm leave --swarm <ID> --agent <ID>`**
- **`swarm list`** / **`swarm inspect <SWARM_ID>`**
- **`swarm post --swarm <ID> --agent <ID> --body <TEXT> [--cap <ID>] [--mention <M>...]`**
- **`swarm read --swarm <ID> [--agent <ID>] [--cap <ID>] [--after-seq <N>] [--limit <N>] [--wait-ms <MS>] [--follow]`** (exits cleanly when `closed: true` and drained)
- **`swarm close <SWARM_ID> [--agent <ID>]`**
- **`agent delegate-swarm --parent <ID> [--swarm <ID>] [--workers-can-read] [--cap <ID>] [--ttl-secs <N>] (--tasks-file <PATH> | --task-json <JSON>...)`** (mutually exclusive required `ArgGroup`)
- **`cap grant` / `cap attenuate` / `agent spawn`**: added `--board <SWARM_ID>[:r|w|rw]`, `--net-methods <get,head,post,put,patch,delete>`, and `--delegate-roles <goldfish,elephant>`.
- **`net fetch`**: extended `--method` to `get|head|post|put|patch|delete` and added `--body <UTF8>`.
- **`daemon verify-backup <DIR>`**: online backup integrity and audit/HMAC chain check (exits `1` if invalid, `3` on `SandboxDenied`).
- **`daemon metrics [--prometheus]`**: adds `aether_swarms_active`, `aether_swarm_posts_total`, `aether_parallel_delegations_total`, and `aether_turn_queue_depth`.

## Exit Codes

`0` success, `1` runtime/protocol/unhealthy/invalid, `2` CLI usage error, `3` security/capability/sandbox denial, `4` socket/connect error.

## Dependencies

- Workspace: `aether-proto`, `aether-sandbox` *(dev-dep: `aetherd`)*.
- External: `clap`, `serde_json`, `uuid`, `tokio` (`rt`, `macros`, `net`, `io-util`, `signal`, `time`).

## Verification

- Run: `cargo test -p aether-cli`
