# aether-cli

## Overview

`aether-cli` (v3.0.0) builds the `aether` binary, a thin UDS client for `aetherd` (protocol v4, compatible with v1–v4). It depends on `aether-proto` and the leaf crate `aether-sandbox` (used solely by `aether doctor`). `aetherd` is a dev-dependency only for `tests/e2e_cli.rs`. Commands output aligned tables (or raw bytes for `fs read` and `audit export`), structured JSON with `--json`, and Prometheus exposition lines (**39 `aether_*` series**) for `daemon metrics --prometheus`.

## File Map

| File | Responsibility |
| :--- | :--- |
| `src/main.rs` | `clap` CLI definition (checkpoint/rewind/fork, `vcm compact`, `approval`, `trigger`, `swarm`, `delegate-swarm`, `--require-approval`, `doctor`, `daemon verify-backup`), socket/state-dir resolution (`sun_path <= 107`), UDS framing client, `run_doctor`, `run_events_follow`, `run_swarm_follow`, `error_exit_code`, and `ExitCode` handling. |
| `src/format.rs` | `DoctorReport`, `format_metrics_prometheus` (39 `aether_*` series with `aether_checkpoints_total` emitted as `counter`), `format_event_line`, `format_response` (all 49 `ResponsePayload` variants, `[approval]` tag in `CapGranted` and `format_cap_table`, `COVERS` column in `vcm inspect` and `COVERS_UNTIL_SEQ` in `vcm compact`), and `format_error`. |
| `tests/e2e_cli.rs` | Black-box E2E tests (4 integration tests) covering v0.1, v1.0, v2.0, and v3.0 CLI workflows including monotonic `aether_checkpoints_total`. |

## Key v3.0 Subcommands & Flags

- **`agent checkpoint <AGENT_ID> --label <LABEL>`** — create a checkpoint of resident VCM state
- **`agent checkpoints <AGENT_ID>`** — list checkpoints for an agent
- **`agent checkpoint-delete <AGENT_ID> <CHECKPOINT_ID>`** — delete a checkpoint
- **`agent rewind <AGENT_ID> <CHECKPOINT_ID>`** — linearly rewind an agent to a checkpoint
- **`agent fork <SOURCE_AGENT_ID> --name <NAME> --token-budget <N> [--checkpoint <ID>] [--priority <P>] [--ttl-secs <S>] [--require-approval] [scope flags...]`** — fork an independent root Elephant
- **`vcm compact <AGENT_ID> [--preserve-recent <N>] [--max-summary-tokens <N>]`** — operator-only Zone 1 compaction (`vcm inspect` displays a `COVERS` column; `vcm compact` displays `COVERS_UNTIL_SEQ`)
- **`approval list [--agent <ID>] [--status <pending|approved|denied|expired|cancelled>]`**
- **`approval approve <APPROVAL_ID> [--note <TEXT>]`** / **`approval deny <APPROVAL_ID> [--note <TEXT>]`**
- **`trigger create --agent <ID> --name <NAME> (--interval-ms <MS> | --one-shot-delay-ms <MS> | --swarm-mention <SWARM_ID>:<TAG>) --prompt <TEXT> [--cooldown-ms <MS>] [--max-fires <N>] [--max-steps <N>]`** (mutually exclusive required `trigger_kind` `ArgGroup`)
- **`trigger list [--agent <ID>]`** / **`trigger pause <TRIGGER_ID>`** / **`trigger resume <TRIGGER_ID>`** / **`trigger delete <TRIGGER_ID>`**
- **`cap grant` / `cap attenuate` / `agent spawn`**: added `--require-approval` (`[approval]` tag shown in `CapGranted` and `cap list` tables).
- **`daemon metrics [--prometheus]`**: emits **39 `aether_*` series** (v3.0 adds 8 counters — `aether_checkpoints_total` (`counter`), `aether_vcm_compactions_total`, `aether_approvals_approved_total`, `aether_approvals_denied_total`, `aether_approvals_expired_total`, `aether_trigger_fires_total`, `aether_trigger_skips_total`, `aether_trigger_auto_pauses_total` — and 2 gauges: `aether_approvals_pending`, `aether_triggers_active`).

## Existing v2.0 Subcommands & Flags

- **`swarm create` / `join` / `leave` / `list` / `inspect` / `post` / `read [--wait-ms <MS>] [--follow]` / `close`**
- **`agent delegate-swarm --parent <ID> [--swarm <ID>] [--workers-can-read] [--cap <ID>] [--ttl-secs <N>] (--tasks-file <PATH> | --task-json <JSON>...)`**
- **`cap grant` / `cap attenuate` / `agent spawn`**: `--board <SWARM_ID>[:r|w|rw]`, `--net-methods <get,head,post,put,patch,delete>`, `--delegate-roles <goldfish,elephant>`
- **`net fetch`**: `--method <get|head|post|put|patch|delete>`, `--body <UTF8>`
- **`daemon verify-backup <DIR>`**

## Exit Codes

`0` success, `1` runtime/protocol/unhealthy/invalid, `2` CLI usage error, `3` security/capability/sandbox denial, `4` socket/connect error.

## Invariants

- Strictly a thin UDS client; never opens `state.db`, `audit.db`, or `semfs.db` directly.
- Emits `aether_checkpoints_total` strictly as `# TYPE aether_checkpoints_total counter` (monotonic).
- Validates `sun_path <= 107` before connecting to the daemon socket.

## Side Effects

- Connects to the daemon UDS socket, reads optional local input files (`--tasks-file`, write inputs), writes stdout/stderr, and runs host sandbox probes during `aether doctor`.

## Dependencies

- Workspace: `aether-proto`, `aether-sandbox` *(dev-dep: `aetherd`)*.
- External: `clap`, `serde_json`, `uuid`, `tokio` (`rt`, `macros`, `net`, `io-util`, `signal`, `time`).

## Verification

- Run: `cargo test -p aether-cli` (17 passed: 13 bin + 4 `e2e_cli`)
