# AetherOS v0.1

## System Overview

AetherOS v0.1 is a user-space AI-first operating system layer written in Rust on Linux x86_64. A single local daemon (`aetherd`) mediates agent lifecycles, kernel-held capabilities, `openat2` + `bubblewrap` (`bwrap`) confinement, 3-zone Virtual Context Memory (VCM) paging, cooperative token-budgeted scheduling, capability-gated semantic search (`semfs.db`), lifecycle events, and tamper-evident auditing over a `0600` Unix Domain Socket (UDS). Operators and scripts talk to `aetherd` through the `aether` CLI.

### Architecture

```text
                       +---------------------+
                       |     aether-cli      |
                       | (thin CLI: table /  |
                       |  --json over UDS)   |
                       +----------+----------+
                                  |
                         UDS 0600 + SO_PEERCRED
                       4B BE len + UTF-8 JSON (<=1 MiB)
                                  |
                                  v
+-----------------------------------------------------------------------+
|                               aetherd                                 |
|  lock.rs (flock) | daemon.rs (UDS + spawn_blocking + mutation_lock)   |
|  openai.rs (reqwest) | FileCassetteStore                              |
|                                                                       |
|  +------------------+   +------------------+   +-------------------+  |
|  |   aether-kernel  |   |  aether-sandbox  |   |   3 SQLite WAL    |  |
|  | Kernel facade:   |   |  openat2 (root + |   |   Databases:      |  |
|  |  cap / vcm /     |   |  leaf no-symlink |   | - audit.db (MPSC, |  |
|  |  sched / ipc /   |   |  + O_NONBLOCK) + |   |   sync=FULL)      |  |
|  |  infer (pure)    |   |  bwrap (unshare) |   | - state.db (FULL) |  |
|  +--------+---------+   +------------------+   | - semfs.db (FTS5  |  |
|           |                                    |   + 256d vectors) |  |
+-----------|------------------------------------+-------------------+--+
            |
            v
   +-----------------+
   |  aether-proto   |   (Leaf crate: IDs, CapabilityScope, Syscall RPC,
   |  (no workspace  |    ErrorCode, 4-byte length-prefixed JSON codec)
   |   dependencies) |
   +-----------------+
```

Workspace dependency DAG (acyclic):

- `aether-proto` -> *(none)*
- `aether-sandbox` -> *(none)*
- `aether-kernel` -> `aether-proto`
- `aetherd` -> `aether-proto`, `aether-sandbox`, `aether-kernel`
- `aether-cli` -> `aether-proto` *(dev-dep only: `aetherd` for `tests/e2e_cli.rs`)*

## Elephant vs. Goldfish Isolation

AetherOS enforces the Elephant-Goldfish Model (EGM) inside `aether-kernel` rather than relying on prompt convention:

- **`AgentRole::Elephant`**: Stateful agent retaining persistent Zone 1 (`AppendOnlyHistory`) pages across turns and daemon restarts. May hold `FsRead`, `FsWrite`, `Exec`, `SemFsQuery`, and `Infer` capabilities and spawn child agents.
- **`AgentRole::Goldfish`**: Fresh-context read-only child (requires `parent_id`). On spawn and on post-spawn `CapGrant`/`CapAttenuate`, the kernel enforces:
  1. Zone 1 (`AppendOnlyHistory`) starts empty (`0` pages) with no inherited conversation history or parent `vcm:` access.
  2. Only `FsRead`, `SemFsQuery`, and `Infer` scopes are allowed (`FsWrite` and `Exec` return `AttenuationViolation`).
  3. Empty `initial_scopes` auto-derives active read-only capabilities via `attenuate_goldfish_readonly` (optional `--path-bound` narrowing, `child.expires_at_ms <= parent.expires_at_ms`).
  4. Child `token_budget` is escrowed from the parent's remaining budget, and revoking a parent capability cascades immediately to derived child capabilities and cancels in-flight `bwrap` executions.
- Raw `CapId` handles are never placed in LLM prompts; `Kernel::resolve_tool_cap` resolves tool calls (`fs_read`, `fs_write`, `exec`, `semfs_query`) internally against the caller's active capabilities.

## Quickstart

### Build

```bash
cargo build --workspace --release
```

### Start `aetherd`

Offline mode (default `DeterministicProvider` when `AETHER_LLM_BASE_URL` is unset):

```bash
mkdir -m 0700 -p /tmp/aether-state
./target/release/aetherd --state-dir /tmp/aether-state
```

OpenAI-compatible endpoint mode:

```bash
AETHER_LLM_BASE_URL=https://api.example.com/v1 \
AETHER_LLM_API_KEY=<key> \
AETHER_LLM_MODEL=gpt-4o-mini \
./target/release/aetherd --state-dir /tmp/aether-state --provider openai
```

### Spawn Elephant & Goldfish Agents

In a second shell pointing at the same state directory (or `--socket /tmp/aether-state/aetherd.sock`):

```bash
export AETHER_STATE_DIR=/tmp/aether-state
mkdir -p /tmp/aether-ws
echo "AetherOS design notes" > /tmp/aether-ws/notes.txt

# Spawn an Elephant root agent with read, SemFS query, and inference capabilities
ELE_ID=$(./target/release/aether --json agent spawn \
  --name ele \
  --role elephant \
  --token-budget 2048 \
  --fs-read /tmp/aether-ws \
  --semfs-query /tmp/aether-ws \
  --infer-max-tokens 512 | jq -r '.AgentSpawned.agent.agent_id')

# Spawn a Goldfish child (empty Zone 1, auto-attenuated read-only caps, escrowed budget)
GF_ID=$(./target/release/aether --json agent spawn \
  --name gf \
  --role goldfish \
  --parent "$ELE_ID" \
  --token-budget 512 | jq -r '.AgentSpawned.agent.agent_id')
```

### Index and Query SemFS

```bash
./target/release/aether semfs index /tmp/aether-ws
./target/release/aether semfs query "$GF_ID" "design notes" --top-k 5
```

### Ask, Verify Audit Chain, and Shut Down

```bash
./target/release/aether ask "$ELE_ID" "[[tool:fs_read:{\"rel_path\":\"notes.txt\"}]]"
./target/release/aether audit verify
./target/release/aether daemon shutdown
```

## Subdirectories & System Boundaries

- [`crates/aether-proto`](./crates/aether-proto/README.md) - Leaf wire-protocol crate: IDs, `CapabilityScope`, `SyscallRequest`/`ResponsePayload`, `ErrorCode`, and 4-byte length-prefixed JSON codec (`MAX_FRAME_BYTES = 1_048_576`).
- [`crates/aether-sandbox`](./crates/aether-sandbox/README.md) - Fail-closed Linux `openat2` file I/O and ephemeral `bwrap` subprocess runner (including verified Linux 7.3 `O_NOFOLLOW` and `RLIMIT_NPROC` notes).
- [`crates/aether-kernel`](./crates/aether-kernel/README.md) - Pure in-process `Kernel` facade: capability attenuation and cascading revocation, Elephant vs. Goldfish isolation, 3-zone KV-cache-friendly VCM, cooperative scheduler, `KernelEventBus`, and `InferenceProvider`/`CassetteStore` traits.
- [`crates/aetherd`](./crates/aetherd/README.md) - Daemon binary and library adapter: `flock` locking, `0600` UDS server with `SO_PEERCRED`, `audit.db`/`state.db`/`semfs.db` SQLite WAL stores, `FileCassetteStore`, and `OpenAiCompatProvider`.
- [`crates/aether-cli`](./crates/aether-cli/README.md) - Thin `aether` CLI binary with aligned human tables, `--json`, and structured exit codes (`0`/`1`/`2`/`3`/`4`).

## Global Invariants

- Control plane is UDS-only (`0600` socket inside `0700` directory) authenticated via `SO_PEERCRED` EUID equality; no TCP listener is opened for control traffic.
- Paths overlapping `state_dir`, `socket_path`, or a separate socket parent directory (equal, descendant, or ancestor) are denied with `SandboxDenied`.
- `aetherd` never holds `std::sync::Mutex<Kernel>` across `.await` or `spawn_blocking`, and serializes control-plane mutations via an async `mutation_lock`.
- `audit.db` and `state.db` run SQLite WAL with `synchronous = FULL`; `semfs.db` runs WAL with `synchronous = NORMAL` and pre-filters authorized `FsRead ∩ SemFsQuery` `doc_id`s before lexical/vector ranking.
- No silent downgrade occurs when `openat2` or `bwrap` is unavailable.

## Global Side Effects

- Creates and maintains `0700` state/socket directories, `0600` `flock` lock files (never unlinked on shutdown), `0600` UDS socket, and `0600` SQLite WAL files (`audit.db`, `state.db`, `semfs.db` plus `-wal`/`-shm`).
- Spawns isolated `bwrap` subprocesses for `Exec` syscalls and `aetherd-audit` OS thread for `audit.db` writes.
- Makes outbound HTTP(S) requests only when `OpenAiCompatProvider` is explicitly configured.

## Specifications & Reviews

- Concepts brief: [`concepts_brief.md`](./concepts_brief.md)
- Design sitemap: [`docs/designs/SITEMAP.md`](./docs/designs/SITEMAP.md)
- Authoritative specification: [`docs/designs/aether-os.md`](./docs/designs/aether-os.md)
- Review logs:
  - [`docs/designs/reviews/01_zoom_out.md`](./docs/designs/reviews/01_zoom_out.md)
  - [`docs/designs/reviews/02_comprehension.md`](./docs/designs/reviews/02_comprehension.md)
  - [`docs/designs/reviews/03_design_critic.md`](./docs/designs/reviews/03_design_critic.md)
  - [`docs/designs/reviews/04_readiness.md`](./docs/designs/reviews/04_readiness.md)
  - [`docs/designs/reviews/05_resolution.md`](./docs/designs/reviews/05_resolution.md)
  - [`docs/designs/reviews/06_drift_report.md`](./docs/designs/reviews/06_drift_report.md)

## System Verification

Verified offline on Linux x86_64 (`7.3.11-2-omarchy`, Rust `1.100.1`):

- `cargo fmt --all -- --check` — passed
- `cargo clippy --workspace --all-targets -- -D warnings` — passed
- `cargo test --workspace` — 87 passed, 0 failed
