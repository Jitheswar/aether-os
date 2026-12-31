# aether-cli

## Overview

`aether-cli` builds the `aether` binary, a thin UDS client for `aetherd`. It depends only on `aether-proto` at runtime (`aetherd` is a dev-dependency solely for `tests/e2e_cli.rs`). Commands output aligned human-readable tables (or raw file contents for `fs read`) by default, and structured JSON with `--json`.

## File Map

| File | Responsibility |
| :--- | :--- |
| `src/main.rs` | `clap` CLI definition, socket path resolution (`sun_path <= 107`), single-request UDS framing client, `error_exit_code` mapping, and `ExitCode` handling. |
| `src/format.rs` | Human-readable table/key-value formatter and JSON serializer for every `ResponsePayload` variant and `ProtocolError`. |
| `tests/e2e_cli.rs` | Black-box E2E test verifying `ping`, `agent spawn`/`list`, `cap list`, tables, `--json`, and exit codes against a live `start_daemon` instance. |

## Global Flags & Socket Resolution

- `--socket <PATH>` (env: `AETHER_SOCKET`)
- `--state-dir <DIR>` (env: `AETHER_STATE_DIR`)
- `--json` (prints JSON `ResponsePayload` to stdout; JSON `ProtocolError` to stderr)

Precedence: `--socket` -> `AETHER_SOCKET` -> `--state-dir/aetherd.sock` -> `AETHER_STATE_DIR/aetherd.sock` -> `$XDG_STATE_HOME/aetheros/aetherd.sock` -> `$HOME/.local/state/aetheros/aetherd.sock`. Paths longer than `107` bytes fail with exit code `4`.

## Subcommands

| Command | Summary |
| :--- | :--- |
| `ping` | Query daemon version, PID, provider, uptime, and agent count. |
| `agent spawn` | Spawn an `elephant` or `goldfish` agent (`--name`, `--role`, optional `--parent`, `--system-prompt`, `--token-budget`, `--max-context`, `--priority`, `--ttl-secs`, `--fs-read`, `--fs-write`, `--semfs-query`, `--infer-max-tokens`, `--scope-json`, `--path-bound`). |
| `agent list` / `inspect` / `pause` / `resume` / `kill` | List agents, inspect an agent with capabilities and VCM summary, pause, resume, or cascadingly kill an agent subtree. |
| `ask <agent_id> <prompt>` | Run a multi-step agent turn (optional `--max-steps`, `--recall-query`, `--recall-k`). |
| `cap grant` / `attenuate` / `revoke` / `list` | Grant, attenuate (`--to <agent_id>`), cascadingly revoke, or list capabilities (scope via one of `--scope-json`, `--fs-read`, `--fs-write`, `--semfs-query`, `--infer-max-tokens`). |
| `fs read <agent_id> --cap <cap_id> <rel_path>` | Read a confined regular file (raw UTF-8 to stdout in human mode). |
| `fs write <agent_id> --cap <cap_id> <rel_path>` | Atomically write a confined file from `--content <text>` or `--stdin`. |
| `exec <agent_id> --cap <cap_id> [--timeout-ms <ms>] -- <bin> [args...]` | Run a binary inside an ephemeral `bwrap` sandbox. |
| `semfs index <root_path>` | Index UTF-8 files under `root_path` into `semfs.db`. |
| `semfs query <agent_id> <query> [--top-k <n>]` | Run capability-gated hybrid FTS5 + vector search. |
| `vcm inspect <agent_id>` | Show context limits, zone token totals, resident pages, and evicted pages. |
| `vcm fault-in <agent_id> <page_id>` | Fault an evicted Zone 1 page into in-memory Zone 2. |
| `events [--after-seq <n>] [--limit <n>]` | Read recent kernel events from `KernelEventBus` (reports `dropped_before_seq` if ring overflowed). |
| `audit tail [--limit <n>]` | Print recent audit entries in chronological order. |
| `audit verify` | Verify `audit.db` SHA-256 chain continuity and JSON payload validity. |
| `daemon shutdown` | Request clean daemon shutdown. |

## Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Success (including `audit verify` when `valid = true`). |
| `1` | Runtime or protocol error (`InvalidRequest`, `NotFound`, `BudgetPreempted`, `AgentNotReady`, `Internal`), or `audit verify` when `valid = false`. |
| `2` | CLI argument or usage parse error (from `clap`). |
| `3` | Security, capability, or sandbox denial (`PermissionDenied`, `CapabilityDenied`, `CapabilityRevoked`, `AttenuationViolation`, `SandboxDenied`, `SandboxUnavailable`). |
| `4` | Socket path resolution failure, `sun_path > 107` bytes, UDS connect failure, or frame I/O error (`CliError::Connect`). |

## Interface

- Binary target: `aether` (`src/main.rs`).
- Internal helper: `error_exit_code(code: ErrorCode) -> u8` (`src/main.rs`).
- Formatting helpers (`src/format.rs`): `format_response(&ResponsePayload, bool) -> String`, `format_error(&ProtocolError, bool) -> String`.

## Invariants

- Each CLI invocation sends one `RequestEnvelope` with a fresh `Uuid::new_v4()` `request_id` and verifies the response carries the matching `request_id`.
- `fs read` prints raw file bytes without appending an extra newline in human mode; `--json` always outputs a single JSON line to stdout.
- Errors are written to stderr; `--json` formats them as JSON `ProtocolError`.
- `audit verify` prints the `AuditVerifyResult` to stdout and exits `1` when `valid == false`.

## Side Effects

- Connects to `aetherd` over Unix Domain Socket and reads/writes length-prefixed JSON frames.
- `fs write --stdin` reads UTF-8 content from standard input.
- Writes formatted output to stdout and errors to stderr.

## Verification

- Run: `cargo test -p aether-cli`
