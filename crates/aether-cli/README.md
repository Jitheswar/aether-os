# aether-cli

## Overview

`aether-cli` builds the `aether` binary, a thin UDS client for `aetherd`. It depends on `aether-proto` and the leaf crate `aether-sandbox` (used solely by `aether doctor` to run host sandbox probes without duplicating `unsafe` FFI code). `aetherd` is a dev-dependency only for `tests/e2e_cli.rs`. Commands output aligned human-readable tables (or raw bytes for `fs read` and `audit export`) by default, structured JSON with `--json`, and Prometheus exposition lines for `daemon metrics --prometheus`.

## File Map

| File | Responsibility |
| :--- | :--- |
| `src/main.rs` | `clap` CLI definition, socket/state-dir resolution (`sun_path <= 107`), single-request UDS framing client, local `run_doctor`, streaming `run_events_follow`, `error_exit_code`, and `ExitCode` handling. |
| `src/format.rs` | `DoctorReport`, `format_metrics_prometheus` (25 `aether_*` series), `format_event_line`, `format_response`, and `format_error`. |
| `tests/e2e_cli.rs` | Black-box E2E tests covering v0.1 CLI flows and v1.0 `doctor`, `daemon health|metrics|backup`, `audit checkpoint|verify|export`, `events --follow`, `net fetch`, and `agent delegate`. |

## Global Flags & Socket Resolution

- `--socket <PATH>` (env: `AETHER_SOCKET`)
- `--state-dir <DIR>` (env: `AETHER_STATE_DIR`)
- `--json` (prints JSON to stdout; JSON `ProtocolError` to stderr)

Precedence: `--socket` -> `AETHER_SOCKET` -> `--state-dir/aetherd.sock` -> `AETHER_STATE_DIR/aetherd.sock` -> `$XDG_STATE_HOME/aetheros/aetherd.sock` -> `$HOME/.local/state/aetheros/aetherd.sock`. Paths longer than `107` bytes fail with exit code `4`.

## Subcommands

| Command | Summary |
| :--- | :--- |
| `ping` | Query daemon version, PID, provider, uptime, agent count, and `SandboxCapabilities`. |
| `doctor [--bwrap-bin <PATH>] [--systemd-run-bin <PATH>]` | Run `aether_sandbox::probe_sandbox_capabilities` locally plus optional live `DaemonHealth` and `AuditVerify` checks. Exits `0` when host probes (`openat2`, `bwrap`, `seccomp`) pass and any reachable daemon is healthy with a valid audit chain; otherwise exits `1`. |
| `agent spawn` | Spawn an `elephant` or `goldfish` agent (`--name`, `--role`, `--parent`, `--system-prompt`, `--token-budget`, `--max-context`, `--priority`, `--ttl-secs`, `--fs-read`, `--fs-write`, `--semfs-query`, `--semfs-write`, `--infer-max-tokens`, `--net-host`, `--net-port`, `--net-allow-http`, `--net-max-bytes`, `--delegate-max-children`, `--delegate-max-budget`, `--scope-json`, `--path-bound`). |
| `agent list` / `inspect` / `pause` / `resume` / `kill` | List agents, inspect agent + capabilities + VCM summary (including `chars_per_token_milli`), pause, resume, or cascadingly kill a subtree. |
| `agent delegate <parent_id> [--cap <id>] [--name <n>] [--system-prompt <s>] [--token-budget <n>] [--max-steps <n>] [--path-bound <p>]... [--recall-query <q>] [--recall-k <n>] [--ttl-secs <n>] <prompt>` | Atomically delegate a task to an ephemeral read-only Goldfish child. |
| `ask <agent_id> <prompt>` | Run a multi-step agent turn (`--max-steps`, `--recall-query`, `--recall-k`). |
| `cap grant` / `attenuate` / `revoke` / `list` | Grant, attenuate (`--to <agent_id>`), cascadingly revoke, or list capabilities. Single-scope flags include `--scope-json`, `--fs-read`, `--fs-write`, `--semfs-query`, `--semfs-write`, `--infer-max-tokens`, `--net-host` (with `--net-port`, `--net-allow-http`, `--net-max-bytes`), and `--delegate-max-children` + `--delegate-max-budget`. |
| `fs read <agent_id> --cap <cap_id> <rel_path>` | Read a confined regular file (raw UTF-8 to stdout in human mode). |
| `fs write <agent_id> --cap <cap_id> <rel_path>` | Atomically write a confined file from `--content <text>` or `--stdin`. |
| `net fetch <agent_id> --cap <cap_id> [--method get\|head] [--header K:V]... [--timeout-ms <ms>] <url>` | Perform a brokered SSRF-safe read-only HTTP(S) fetch. |
| `exec <agent_id> --cap <cap_id> [--timeout-ms <ms>] -- <bin> [args...]` | Run a binary inside an ephemeral `bwrap` sandbox (with seccomp and optional cgroup v2 limits). |
| `semfs index <root_path>` | Index UTF-8 files under `root_path` into `semfs.db`. |
| `semfs query <agent_id> <query> [--top-k <n>]` | Run capability-gated hybrid FTS5 + vector search. |
| `vcm inspect <agent_id>` | Show context limits, zone token totals, `chars_per_token_milli`, resident pages, and evicted pages. |
| `vcm fault-in <agent_id> <page_id>` | Fault an evicted Zone 1 page into in-memory Zone 2. |
| `events [--after-seq <n>] [--limit <n>] [--wait-ms <ms>] [--follow]` | Fetch or long-poll stream kernel events (`--follow` defaults to `wait_ms = 5000`, handles `SIGINT`/`SIGTERM`, advances `after_seq` on `dropped_before_seq` and delivered events). |
| `audit tail [--limit <n>]` | Print recent audit entries in chronological order. |
| `audit checkpoint` | Append an anchor checkpoint (`hmac-sha256` or `sha256`) to `audit_checkpoints`. |
| `audit verify [--expected-tip SEQ:HASH]` | Verify `audit.db` hash chain, checkpoints, and optional exact head anchor (`AuditVerifyTip`). |
| `audit export [--after-seq <n>] [--limit <n>]` | Stream bounded JSONL audit records (raw JSONL in human mode). |
| `daemon health` | Query `DaemonHealth` (`healthy`, DB checks, clock rollback, circuit breaker, sandbox capabilities). Exits `1` when `healthy == false`. |
| `daemon metrics [--prometheus]` | Show daemon counters, latencies, and DB sizes as table, `--json`, or Prometheus exposition text (25 `aether_*` series). |
| `daemon backup <target_dir>` | Create an online `VACUUM INTO` backup with SHA-256 `manifest.json`. |
| `daemon shutdown` | Request clean daemon shutdown. |

## Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Success (including `audit verify` with `valid = true`, `daemon health` with `healthy = true`, and `doctor` with `ok = true`). |
| `1` | Runtime or protocol error (`InvalidRequest`, `UnsupportedProtocolVersion`, `NotFound`, `BudgetPreempted`, `AgentNotReady`, `Internal`), or `audit verify` (`valid = false`), `daemon health` (`healthy = false`), or `doctor` (`ok = false`). |
| `2` | CLI argument or usage parse error (from `clap`). |
| `3` | Security, capability, or sandbox denial (`PermissionDenied`, `CapabilityDenied`, `CapabilityRevoked`, `AttenuationViolation`, `SandboxDenied`, `SandboxUnavailable`). |
| `4` | Socket path resolution failure, `sun_path > 107` bytes, UDS connect failure, or frame I/O error (`CliError::Connect`). |

## Interface

- Binary target: `aether` (`src/main.rs`).
- Public helper: `error_exit_code(code: ErrorCode) -> u8` (`src/main.rs`).
- Formatting helpers (`src/format.rs`): `DoctorReport`, `format_metrics_prometheus`, `format_event_line`, `format_response`, `format_error`.

## Dependencies

- Workspace: `aether-proto`, `aether-sandbox` *(dev-dep: `aetherd`)*.
- External: `clap`, `serde_json`, `uuid`, `tokio` (`rt`, `macros`, `net`, `io-util`, `signal`, `time`).

## Invariants

- Each request sends one `RequestEnvelope` stamped with `PROTOCOL_VERSION = 2` and a fresh `Uuid::new_v4()` `request_id`, verifying the response matches `request_id`.
- `fs read` and `audit export` write raw content without an appended newline in human mode; `--json` always prints a single JSON line to stdout.
- Errors are written to stderr; `--json` formats them as JSON `ProtocolError`.
- `net-host` defaults `--net-port` to `[443]` (or `[80, 443]` when `--net-allow-http` is set) and `--net-max-bytes` to `262_144` (`DEFAULT_NET_MAX_BYTES`).
- `doctor` runs `aether_sandbox::probe_sandbox_capabilities` inside `spawn_blocking` and does not require a running daemon.

## Side Effects

- Connects to `aetherd` over Unix Domain Socket and reads/writes length-prefixed JSON frames.
- `doctor` spawns short-lived `bwrap` (and optional `systemd-run --user --scope`) probe subprocesses via `aether-sandbox`.
- `fs write --stdin` reads UTF-8 content from standard input.
- `events --follow` handles `SIGINT` and `SIGTERM` and loops until interrupted.
- Writes formatted output to stdout and errors/warnings to stderr.

## Verification

- Run: `cargo test -p aether-cli`
