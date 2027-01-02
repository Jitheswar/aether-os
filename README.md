# AetherOS v6.0

[![CI](https://github.com/Jitheswar/aether-os/actions/workflows/ci.yml/badge.svg)](https://github.com/Jitheswar/aether-os/actions/workflows/ci.yml)

## System Overview

AetherOS v6.0 is a user-space recoverable, operator-governed, event-driven multi-agent AI operating system layer written in Rust on Linux x86_64. A single local daemon (`aetherd`) mediates agent lifecycles, kernel-held capabilities with optional human-in-the-loop (HITL) approval gates and sliding-window rate quotas, daemon-brokered outbound HTTP secrets (`SecretUse`), multi-provider/multi-model routing (`ProviderRegistry` + `Infer.allowed_models`) to HTTP APIs or to the vendors' own sandboxed CLIs (`claude`, `codex`, `agy`), a choice of model and effort level for each agent and each question, isolated default `0600` `config.json` + sibling `0600` `env` auto-discovery (with `env` registered in `protected_paths`), `openat2` + `bubblewrap` + x86_64 cBPF seccomp + cgroup v2 confinement, reversible Elephant checkpoints/rewinds/independent root forks, operator-only `VcmCompact` summarization with persisted `chars_per_token_milli`, budget top-up revival (`AgentTopUpBudget`), bounded autonomous triggers (`Interval`, `OneShot`, `SwarmMention`) driven by an in-daemon `TriggerScheduler`, capability-gated Swarm Board IPC (`Notify`-driven), parallel `DelegateSwarm` Goldfish fan-out (`JoinSet` inside a drop-safe supervisor), priority-weighted starvation-free `TurnGate` scheduling, bounded Elephant-to-Elephant delegation (`MAX_DELEGATION_DEPTH = 4`), SSRF-proof brokered HTTP(S) egress (with opt-in mutating methods), 3-zone Virtual Context Memory (VCM) paging, capability-gated semantic search (`semfs.db`), `Notify`-driven event streaming with scrub-before-truncate `ToolStarted`/`ToolCompleted` progress, FD-pinned backup verification and two-phase atomic restore, read-only filtered `AuditQuery`, FK-safe `AgentPrune`, and tamper-evident auditing over a `0600` Unix Domain Socket (UDS). Operators and scripts interact with `aetherd` through the `aether` CLI and zero-dep ANSI/plain `aether chat` (`aether shell`).

The workspace is at version `6.0.0`, keeps the hardened `[profile.release]` (`lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`), preserves v0.1–v5.0 wire compatibility (`protocol_version = 1..=7`) and lossless SQLite migrations (`user_version = 0/1/2/3/4 -> 5`), keeps `BACKUP_DB_FILES = ["state.db", "audit.db", "semfs.db"]` unchanged, exposes **50 Prometheus `aether_*` series**, and introduces **zero new external Cargo dependencies**.

### Architecture

```text
                       +-------------------------+
                       |       aether-cli        |
                       | (init/daemon/provider/  |
                       |  presets/resolve/status |
                       |  chat+TUI/hints/--json  |
                       |  + Prom 50 + doctor)    |
                       +-----+-------------+-----+
                             |             |
           UDS 0600 + SO_PEERCRED          | host probe / tty /
         proto v7 (v1-v7 compat), <=1MiB   | daemon_ctl / 0600 I/O
                             |             v
+----------------------------|-------------------------+
|                            v    aetherd              |
|  src/daemon/{mod,protocol,ask,tools,delegate,        |
|              swarm,backup_rpc,vcm_rpc,approval,      |
|              trigger,secret_rpc,ops_rpc}.rs          |
|  providers.rs (ProviderRegistry + fallback)          |
|  cli_provider.rs (vendor CLIs) | breaker.rs          |
|  config.rs (0600 JSON + env) | lock.rs               |
|  metrics.rs (50 Prom series) | migrations.rs (v5)    |
|  backup.rs | net.rs (SSRF + SecretUse) | openai.rs   |
|                                                      |
|  +-----------------+ +----------------+ +----------+ |
|  |  aether-kernel  | | aether-sandbox | |  SQLite  | |
|  | Kernel facade:  | | openat2 +      | |   WAL    | |
|  |  cap (rpm +     | | bwrap +        | |  audit   | |
|  |  allowed_models)| | 53-insn cBPF   | |  state   | |
|  |  secret / vcm / | | + cgroup v2    | |   (v5)   | |
|  |  sched (prio +  | | vendor CLIs:   | |  semfs   | |
|  |  turn_gen) /    | | + net, 60-insn | |          | |
|  |  swarm / ipc /  | | daemon_ctl /   | |          | |
|  |  trigger /      | | tty (termios)  | |          | |
|  |  infer (pure)   | |                | |          | |
|  +--------+--------+ +----------------+ +----------+ |
+-----------|------------------------------------------+
            |
            v
   +-----------------+
   |  aether-proto   |   (Leaf crate: config.rs schema &
   |  (no workspace  |    strict env parser; IDs;
   |   dependencies) |    SecretString; 10 scopes; 13 err;
   +-----------------+    61 req / 56 resp; proto v7)
```

Workspace dependency DAG (strictly acyclic):

- `aether-proto` -> *(none)*
- `aether-sandbox` -> *(none)*
- `aether-kernel` -> `aether-proto` *(pure; zero filesystem/network I/O)*
- `aetherd` -> `aether-proto`, `aether-sandbox`, `aether-kernel`
- `aether-cli` -> `aether-proto`, `aether-sandbox` *(dev-dep only: `aetherd` for `tests/e2e_cli.rs`)*

## Key v6.0 Capabilities (on top of v5.0, v4.0, v3.0, v2.0 & v1.0)

- **Zero-Config Onboarding & Daemon Lifecycle**: `aether init` (interactive and `--non-interactive`, `cli`/`cloud`/`offline` modes, `0700` dirs + atomic `0600` `config.json`/`env`, `SIGINT`-safe no-echo key prompts), `aether daemon start | stop | status | restart` (sibling `aetherd` resolution, `0600` `aetherd.log`, RPC-first shutdown, `pidfd`-verified `aetherd.lock` fallback without unlinking locks), and isolated default `~/.config/aetheros/{config.json,env}` auto-discovery in `aetherd` (`--no-config`, `--env-file`, suppressed by any of 10 runtime overrides, `env` loaded into `env_lookup` and registered in `protected_paths`).
- **Guided Provider Management**: `aether provider add | remove | default | login | test` (preserving `list` and `discover`), atomic `0600` edits, fallback/default integrity, `AuthDirLock`-guarded dedicated `0700` logins (`agy` `.gemini` + `DBUS_SESSION_BUS_ADDRESS=disabled:`), and quota-free default checks (opt-in `--live`).
- **Atomic Capability Presets, Friendly Resolution, `aether status` & Error Hints**: `--preset <chat|reader|coder|researcher|reviewer>` backed by atomic `SpawnAgent.approval_scopes` (conservative non-interpreter default `Exec.allowed_bins` for `coder`; `Goldfish` `reviewer` requires `--parent`), friendly UUID/exact-name/label/`>=4`-char hex prefix resolution, `aether status [--json]` 5-section dashboard, and human-mode `Hint:` lines (leaving `--json` 2-key error objects and exit codes `0/1/2/3/4` unchanged).
- **Interactive Chat & Zero-Dep ANSI TUI (`aether chat` / `aether shell`)**: pure Rust ANSI + `--plain` fallback, concurrent `Ask` + `SubscribeEvents` with scrub-before-truncate `ToolStarted`/`ToolCompleted` progress (scrubbing registered secrets before `512` B clamp and failing closed on vault read errors), `dropped_before_seq` approval recovery, inline HITL `[a]/[d]/[i]` cards, race-safe `Ctrl+C` turn-only cancellation, and 19 slash commands.
- **Protocol v7 (`1..=7`), Zero DB Migration**: `PROTOCOL_VERSION = 7` (`0` and `>= 8` rejected with `UnsupportedProtocolVersion`), backward-compatible `#[serde(default)] SpawnAgent.approval_scopes`, `STATE_SCHEMA_VERSION = 5` unchanged, 61 requests / 56 responses / 10 scopes / 13 error codes / 50 Prometheus series unchanged.

## Key v5.0 Capabilities (on top of v4.0, v3.0, v2.0 & v1.0)

- **Inference on a Subscription (`kind: "cli"`, `cli_provider.rs`)**:
  - A provider profile can run a vendor's own CLI instead of calling an HTTP API, so agents can use a Claude, ChatGPT or Gemini subscription ([setup](#use-a-claude-chatgpt-or-gemini-subscription-instead-of-an-api-key-v50)). Presets cover `claude`, `codex` and `agy`. `custom` runs any program that speaks the `aether-cli-v1` JSON format.
  - The CLI only answers one inference step at a time. It reads the history and the tool definitions on stdin, and replies with text or tool calls in a fixed JSON format. `aetherd` checks the reply and runs the tools itself, under the agent's capabilities, approvals and budget.
  - A step charges at least the daemon's own token estimate, even if the CLI reports less. Cached prompt tokens count too, and a run that fails after it got the prompt charges the prompt.
  - `model_aliases`, for every kind of profile, gives an upstream model other local names, so that two accounts can offer the same model and back each other up.
- **Model and Effort Level**:
  - Every agent and every question can have its own model, and its own effort level, which is how much the model thinks before it answers ([how to choose](#choose-a-model-and-an-effort-level-v50)). Both work the same on an API key and on a subscription, and `aether agent set-model` changes them for an agent that exists.
  - An effort level belongs to the model it was chosen for. Another model starts with its own default, and so does a fallback.
  - `aetherd` refuses a level that the profile doesn't know before it asks for an approval, charges a rate limit or starts a CLI. `claude` would ignore it without a word.
- **A Separate Sandbox for Vendor CLIs (`cli_bwrap.rs`)**:
  - It has the network, which an agent's `Exec` still never gets. Of your files, the CLI sees only its login directory (`auth_home`). Its home and its working directory are otherwise empty. A 60-instruction seccomp filter refuses Unix sockets, which could otherwise reach D-Bus or X11 on the host. The one exception is a connected `SOCK_STREAM` pair, which `codex` needs to start.
  - Only one CLI at a time uses a login, because two that renew it at once can lose it. The next run starts only when every process of the last one is gone, also after a turn was paused or killed.
- **Errors and Fallback**:
  - What a CLI prints on stderr is never shown, logged or stored. A failure is reported as one of ten classes, such as `quota_limited`, `auth_expired` or `model_rejected`. `aether provider list` shows the last one, and a `CliInference` audit entry records every run with its sizes, times and exit code.
  - A used-up quota, an expired login and a timeout fall back to the profile's `fallback_provider`. An expired login also opens the circuit breaker at once.
- **Goldfish Gate**: Only `claude` has one option that switches off all of its built-in tools, even those that a later version brings. Every other preset runs with `allow_unverified_tool_isolation: true`, and Goldfish agents can't use such a profile, not even as a fallback. For `codex` that is the default. With `agy` and `custom`, `aetherd` doesn't start until you set it yourself.
- **`aether provider discover`**: Finds installed vendor CLIs and login directories, and prints a config to start from. It opens no credentials, changes nothing and doesn't need the daemon.
- **Protocol v6 & 50 Prometheus Series (superseded by v7 in v6.0)**:
  - v5.0 raised `PROTOCOL_VERSION` to `6` (`1..=6`; v6.0 raises it to `7`, accepting `1..=7`). `AgentSetModel` is the 61st `SyscallRequest`. The 10 `CapabilityScope`, 13 `ErrorCode` and 56 `ResponsePayload` variants are unchanged.
  - `state.db` moves to v5, which adds the effort level of each agent. A v4.0 `aetherd` can't open it any more, so make a backup before you upgrade if you might go back.
  - Adds **4 counters** to `MetricsSnapshot` (46 fields -> **50 series**): `aether_cli_spawns_total`, `aether_cli_failures_total`, `aether_cli_output_truncations_total` and `aether_cli_auth_lock_wait_ms_total`.

## Baseline v4.0, v3.0, v2.0 & v1.0 Capabilities

- **Brokered Secrets, Model Routing, Quotas & Audit Queries (v4.0)**: Write-only `secrets` in `state.db` v4, used through `CapabilityScope::SecretUse` (HTTPS only, no redirects, scrubbed from responses, never returned), `ProviderRegistry` with a `CircuitBreaker` per profile and capability-checked single-hop fallback, `Infer.allowed_models`, `AgentTopUpBudget` (`Preempted -> Ready` revival), `max_calls_per_minute` sliding-window quotas (`ErrorCode::RateLimited`), read-only filtered `AuditQuery`, and FK-safe `AgentPrune` (`dry_run`).
- **Reversible VCM, HITL & Autonomous Triggers (v3.0)**: Same-agent checkpoints (`MAX_CHECKPOINTS_PER_AGENT = 32`), linear rewind, independent root-Elephant forks, operator-only `VcmCompact` with uniform `VcmPage::order_key()` and persisted `agents.chars_per_token_milli`, monotonic `CapabilityRecord.require_approval` with suspend-release-reacquire on `TurnPermit`, and in-daemon `TriggerScheduler` (`Interval`, `OneShot`, `SwarmMention`, 3-strike auto-pause, `SWARM_MENTION_BEGIN`/`END` framing).
- **Swarm Board IPC, Priority `TurnGate` & Backup Verify/Restore (v2.0)**: `BoardAccess`, metadata-only `SwarmManager` (`swarms`, `swarm_members`, `swarm_posts` in `state.db`), parallel `DelegateSwarm` (`JoinSet`), starvation-free `TurnGate` (`AGING_THRESHOLD = 4`), `MAX_DELEGATION_DEPTH = 4`, opt-in mutating `Net.allowed_methods`, and FD-pinned backup verify/restore.
- **Confinement, SSRF-Proof Egress & Day-2 Ops (v1.0)**: `openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`), `bwrap` (`--unshare-all --unshare-user --disable-userns --cap-drop ALL --clearenv`), 53-instruction x86_64 cBPF seccomp denylist, `systemd-run --user --scope` cgroup v2 quotas, `reqwest` + `SsrfSafeResolver`, `MonotonicClock`, `OpenAiCompatProvider` retry/circuit breaker, `VACUUM INTO` backups, RFC 2104 HMAC-SHA256 audit checkpoints, `0o600` JSON config/logging, and `aether doctor`.

## Quickstart

### Prerequisites

- Linux x86_64, stable Rust, and a C compiler (for the bundled SQLite and `aws-lc` sources)
- `bubblewrap` 0.8 or newer at `/usr/bin/bwrap`, with unprivileged user namespaces enabled. Ubuntu restricts them through AppArmor; [`ci.yml`](./.github/workflows/ci.yml) shows the setup.
- A systemd user session for cgroup v2 limits. `aetherd` runs without one in its default `auto` mode, but the tests need it.

`aether doctor` reports what the host supports. `cargo test` also needs `/usr/bin/python3`, and fails rather than skips when one of these is missing.

### Build

```bash
cargo build --workspace --release
```

### Start `aetherd`

Offline mode (`DeterministicProvider` when no `--provider` / `AETHER_LLM_BASE_URL` / config profiles are set):

```bash
mkdir -m 0700 -p /tmp/aether-state
./target/release/aetherd --state-dir /tmp/aether-state --log-format json
```

With a `0o600` config file (supporting `default_provider` and `providers` profiles with `api_key_env` only—never raw API keys) and optional HMAC audit key:

```json
{
  "default_provider": "primary",
  "providers": {
    "primary": {
      "kind": "openai",
      "base_url": "https://api.example.com/v1",
      "api_key_env": "OPENAI_API_KEY",
      "default_model": "gpt-4o-mini",
      "models": ["gpt-4o-mini"],
      "fallback_provider": "offline",
      "fallback_model": "deterministic"
    },
    "offline": {
      "kind": "deterministic",
      "default_model": "deterministic"
    }
  }
}
```

```bash
chmod 0600 ~/.config/aetheros/config.json ~/.config/aetheros/audit.key
./target/release/aetherd --config ~/.config/aetheros/config.json --audit-hmac-key ~/.config/aetheros/audit.key
```

### Use a Claude, ChatGPT or Gemini Subscription Instead of an API Key (v5.0)

A `"kind": "cli"` profile answers each inference step by running the vendor's own CLI, logged in with your subscription. Every run gets a sandbox that holds its login directory, an empty working directory and the network. It can't see the daemon's files or environment.

1. See which CLIs are installed. This opens no credentials and changes nothing:

   ```bash
   ./target/release/aether provider discover
   ```

2. Give `aetherd` a login of its own. A CLI renews its login while it runs, so sharing one with your terminal can log you out of either. It can also change the settings in its login directory, and your own CLI would use them outside the sandbox. Use the binary paths that `discover` printed:

   ```bash
   # Claude
   mkdir -p -m 700 ~/.aether-logins/claude
   CLAUDE_CONFIG_DIR=~/.aether-logins/claude /usr/lib/claude-code/claude auth login

   # ChatGPT, through Codex
   mkdir -p -m 700 ~/.aether-logins/codex
   CODEX_HOME=~/.aether-logins/codex /usr/lib/openai-codex/bin/codex login

   # Gemini, through Antigravity. Without D-Bus, agy can't put the login in the system
   # keyring, which its sandbox can't reach. The last command must find the login file.
   mkdir -p -m 700 ~/.aether-logins/agy/.gemini
   DBUS_SESSION_BUS_ADDRESS=disabled: HOME=~/.aether-logins/agy /usr/bin/agy login --no-browser
   ls ~/.aether-logins/agy/.gemini/antigravity-cli/antigravity-oauth-token
   ```

3. Add a profile to the config file, with absolute paths. For `agy`, `auth_home` is the `.gemini` directory. `codex` and `agy` need a `default_model` that your plan offers (`/model` in the CLI lists them):

   ```json
   {
     "default_provider": "claude-sub",
     "providers": {
       "claude-sub": {
         "kind": "cli",
         "default_model": "sonnet",
         "cli": {
           "preset": "claude",
           "binary": "/usr/lib/claude-code/claude",
           "auth_home": "/home/you/.aether-logins/claude"
         }
       }
     }
   }
   ```

4. Start `aetherd` with `--config` and without `--provider`, which would override the profiles. It refuses a config file that isn't mode `0600`, a login directory that isn't `0700`, and a CLI that is installed inside a login directory, as older versions of Claude are in `~/.claude/local`.

Before you rely on it:

- With `claude`, every step also carries the CLI's own instructions, about 5,000 tokens. The default `--token-budget` of 4,096 is used up after one step, so give such an agent more, for example 40,000. With `codex`, the daemon leaves them out, and a step starts at about 1,200 tokens.
- Every inference step counts against your plan. When the plan's limit is reached, the daemon uses the profile's `fallback_provider`, if it has one and the agent's `Infer` capability allows its model.
- The sandbox shares the host's network. The CLI can reach `localhost` and your LAN, and the daemon's SSRF checks don't cover it.
- `claude` and `codex` run without their built-in tools, and `codex` also without the apps connected to your ChatGPT account, such as your mail. But a later version of `codex` could bring a tool that the daemon doesn't know. If `codex` reports that it used one, the daemon drops its answer. `agy`, `codex` and `custom` offer no guarantee like that of `claude`, so Goldfish agents can't use them. With `agy` and `custom`, the daemon switches nothing off and checks nothing, so their profiles need `"allow_unverified_tool_isolation": true` under `cli`. Whatever such a CLI leaves in its login directory is there for the next run, which can be another agent's. The exception is the conversations that `agy` saves: each run gets empty directories for them, which are thrown away afterwards.
- Agents can't reach a login directory. A capability for it, for anything in it or for a directory around it is refused, even if you granted it before you added the profile. This also holds while `--provider` overrides the profiles in the config file.
- Agents can't replace what the daemon runs. Write access to a directory is refused if the CLI of a profile, `bwrap`, `systemd-run` or the config file is anywhere in it. So keep a CLI that isn't installed system-wide out of the directories that agents work in.
- If a profile fails, look at `LAST_ERR` in `aether provider list` and at `aether audit query --event-type CliInference`.

### Choose a Model and an Effort Level (v5.0)

The effort level is how much a model thinks before it answers. Higher levels are better at hard problems, but slower, and they use up more tokens or more of your plan. `aether provider list` shows which models and levels each profile has.

```bash
# For an agent
./target/release/aether agent spawn --name coder --role elephant --token-budget 200000 \
  --infer-max-tokens 16000 --model opus --effort high

# For one question to it
./target/release/aether ask <AGENT_ID> 'What is the capital of France?' --model haiku
./target/release/aether ask <AGENT_ID> 'Find the race condition' --effort max

# For the same agent from now on
./target/release/aether agent set-model <AGENT_ID> --model sonnet --effort medium
```

`agent fork`, `agent delegate` and `vcm compact` take the same two options, and the tasks of `agent delegate-swarm` have `model` and `effort` fields. In the config file, a profile names what counts when nobody chooses, and which other models it has:

```json
"claude-sub": {
  "kind": "cli",
  "default_model": "sonnet",
  "default_effort": "medium",
  "models": ["opus", "haiku"],
  "cli": { "preset": "claude", "binary": "/usr/lib/claude-code/claude", "auth_home": "/home/you/.aether-logins/claude" }
}
```

A model that no profile lists goes to the default profile. Without profiles, `AETHER_LLM_MODEL` and `AETHER_LLM_EFFORT` set the defaults.

| Profile | Levels | If nobody chooses one |
| :--- | :--- | :--- |
| `openai` (any HTTP API) | `none`, `minimal`, `low`, `medium`, `high`, `xhigh`, `max` | The API decides |
| `claude` | `low`, `medium`, `high`, `xhigh`, `max` | Claude Code decides |
| `codex` | `none`, `minimal`, `low`, `medium`, `high`, `xhigh`, `max` | `medium` |
| `agy` | `none`, `low`, `medium`, `high`, `xhigh`, `max` | Antigravity decides |
| `custom` | All, if `{effort}` is one of the profile's `args`, or else none | With `{effort}`, the profile must have a `default_effort` |

Not every model has every level of its profile. `claude` then takes the next lower level that the model has. `codex` and `agy` refuse, and `aetherd` passes that on as an error. An API may do either, or ignore the level.

- `--model` without `--effort` means the default level of that model, even if the agent has another one. So `set-model <AGENT_ID> --model sonnet` also goes back to the default.
- Helpers that an agent starts itself get its model and effort level. If the agent names another model for one, that gets the default level.
- On an API, the thinking counts towards `--infer-max-tokens`. If that is too low for the level, the model never gets to its answer, and the turn fails with an error that says so.
- On an API, the level goes out as `reasoning_effort`, which models that don't think may refuse. `default_effort` counts for every model of a profile, so put those models into a profile of their own.
- On an API, a request without a level has a `temperature`. If a model that thinks refuses it, choose a level.

### Verify Host, Providers, Health & Metrics (50 Prometheus Series)

```bash
export AETHER_STATE_DIR=/tmp/aether-state
./target/release/aether doctor
./target/release/aether provider list
./target/release/aether daemon health
./target/release/aether daemon metrics --prometheus
```

### Brokered Secrets, Model Allowlists, Rate Quotas, Budget Top-Up, Audit Query & Prune

```bash
mkdir -p /tmp/aether-ws
echo "AetherOS v5.0 notes" > /tmp/aether-ws/notes.txt

# 1. Store a write-only secret via stdin or env var (never argv)
printf '%s\n' 'sk_live_0123456789abcdef' | ./target/release/aether secret set api_tok --stdin
./target/release/aether secret list

# 2. Spawn an Elephant pinned to a model, with Infer.allowed_models, rate quota, and SecretUse
SPAWN_JSON=$(./target/release/aether --json agent spawn \
  --name ele \
  --role elephant \
  --token-budget 4096 \
  --model deterministic \
  --fs-read /tmp/aether-ws \
  --infer-max-tokens 512 \
  --infer-model deterministic \
  --max-calls-per-minute 60 \
  --net-host api.example.com \
  --net-port 443 \
  --secret-name api_tok \
  --secret-host api.example.com \
  --secret-header Authorization \
  --secret-scheme Bearer)
ELE_ID=$(printf '%s' "$SPAWN_JSON" | jq -r '.AgentSpawned.agent.agent_id')
NET_CAP=$(printf '%s' "$SPAWN_JSON" | jq -r '.AgentSpawned.capabilities[] | select(.scope.Net != null) | .cap_id')

# 3. Call an authenticated HTTPS endpoint via daemon-brokered header injection
./target/release/aether net fetch "$ELE_ID" https://api.example.com/v1/status --cap "$NET_CAP" --auth-secret api_tok

# 4. Top up budget (optionally reviving a Preempted root Elephant)
./target/release/aether agent top-up "$ELE_ID" --add-tokens 2048 --resume-if-preempted

# 5. Filtered read-only audit query
./target/release/aether audit query --agent "$ELE_ID" --event-type SecretUsed --limit 25

# 6. Dry-run and commit FK-safe pruning of Terminated agents (audit.db untouched)
./target/release/aether agent prune --dry-run
./target/release/aether agent prune --older-than-ms 0

# 7. Clean up secret, verify audit chain, back up, and shut down
./target/release/aether secret delete api_tok
./target/release/aether audit verify
./target/release/aether daemon backup /tmp/aether-backup
./target/release/aether daemon verify-backup /tmp/aether-backup
./target/release/aether daemon shutdown
```

## Systemd User Service Installation

Install the hardened user unit [`deploy/aetherd.service`](./deploy/aetherd.service) (`UMask=0077`, `Restart=on-failure`, `RestartSec=3`, `TimeoutStopSec=15`, `KillSignal=SIGTERM`, `LimitNOFILE=4096`, `MemoryMax=512M`, `NoNewPrivileges=no` so `bwrap` user namespaces work):

```bash
install -Dm755 target/release/aetherd ~/.local/bin/aetherd
install -Dm755 target/release/aether ~/.local/bin/aether
mkdir -p ~/.config/systemd/user ~/.config/aetheros
cp deploy/aetherd.service ~/.config/systemd/user/aetherd.service
# Configuration & secrets (both must be mode 0600 inside 0700 ~/.config/aetheros):
#   aetherd auto-discovers ~/.config/aetheros/config.json and sibling env
#   directly into its provider env_lookup closure (never /proc/<pid>/environ).
#   Do NOT put AETHER_CONFIG= in env (parse_env_file forbids it).
#   Run `aether init` to generate both files safely.
systemctl --user daemon-reload
systemctl --user enable --now aetherd.service
```

## Subdirectories & System Boundaries

- [`crates/aether-proto`](./crates/aether-proto/README.md) - Leaf wire-protocol crate: shared zero-I/O `config.rs` (`FileConfig`, validators, strict `env` parser), IDs, safe-Rust `SecretString`, 10 `CapabilityScope` variants (incl. `SecretUse`, `Infer.allowed_models`), protocol v7 `RawRequestHeader` (`1..=7`), 61 `SyscallRequest` / 56 `ResponsePayload` variants (incl. `SpawnAgent.approval_scopes`), 13 `ErrorCode`s (incl. `RateLimited`), 46 `MetricsSnapshot` fields (50 Prometheus series), and 4-byte length-prefixed JSON codec (`MAX_FRAME_BYTES = 1_048_576`).
- [`crates/aether-sandbox`](./crates/aether-sandbox/README.md) - Leaf Linux confinement crate: `openat2` file I/O (incl. `0700`/`0600` private-file & log helpers), `daemon_ctl.rs` (`spawn_detached_daemon`, `probe_lock_file`, `pidfd`-verified `signal_verified_daemon`), `tty.rs` (`TermiosGuard`, `SIGINT`-safe no-echo prompts, single-key poll), `systemd-run --user --scope` cgroup v2 quotas, `probe_sandbox_capabilities`, and two `bwrap` runners (`bwrap.rs` and `cli_bwrap.rs`).
- [`crates/aether-kernel`](./crates/aether-kernel/README.md) - Pure in-process `Kernel` facade: `SpawnAgentParams.approval_scopes`, `secret.rs` validators/multi-form scrubbers, `Infer.allowed_models` + `SecretUse` + sliding-window `max_calls_per_minute` rate quotas in `cap.rs`, `top_up_budget` + `prune_agents` across `sched`/`cap`/`vcm`/`swarm`, 3-zone VCM, `TurnGate`, `SwarmManager`, `trigger.rs`, `KernelEventBus`, and `InferenceProvider`.
- [`crates/aetherd`](./crates/aetherd/README.md) - Daemon binary and library adapter (`src/daemon/` 12 modules, `providers.rs`, `cli_provider.rs`): isolated default `config.json` + sibling `0600` `env` auto-discovery (`--no-config`, `--env-file`, `env` in `protected_paths`), scrub-before-truncate `ApprovalRequested`/`ToolStarted`/`ToolCompleted` events, `state.db` v5 (`secrets`, `agents.model`, `agents.effort`, `capabilities.max_calls_per_minute`), `Secret*` CRUD, dual-cap HTTPS-only no-redirect scrubbed `net.rs`, `ProviderRegistry` with capability-checked single-hop fallback, `cli` profiles, `AgentTopUpBudget`, read-only `AuditQuery`, FK-safe `AgentPrune`, `TriggerScheduler`, HITL `ApprovalWaiters`, and backup verify/restore.
- [`crates/aether-cli`](./crates/aether-cli/README.md) - Thin `aether` CLI binary (zero `unsafe`) reusing `aether-sandbox`: `init`, `daemon start|stop|status|restart`, `provider add|remove|default|login|test|list|discover`, `--preset` atomic spawns, friendly `<AGENT>`/`<APPROVAL>`/`<CHECKPOINT>` resolution, `status [--json]`, `chat`/`shell` zero-dep ANSI/plain TUI with inline HITL & 19 slash commands, human-mode `Hint:` lines, **50 Prometheus metrics**, and exit codes (`0`/`1`/`2`/`3`/`4`).

## Global Invariants

- Control plane is UDS-only (`0600` socket inside `0700` directory) authenticated via `SO_PEERCRED` EUID equality; no TCP control listener exists.
- Paths overlapping `state_dir`, `socket_path`, a separate socket parent directory, active or sibling `0600` `env` files, or the login directory of a `cli` profile (equal, descendant, or ancestor) are denied with `SandboxDenied`, both when a capability is granted and each time it is used. So is write access to a directory that contains the config file or a program that `aetherd` runs outside the agents' sandbox. The targets of `SemFsIndex` and `DaemonBackup` are checked against the same paths.
- `ApprovalRequested`, `ToolStarted`, and `ToolCompleted` summaries are scrubbed against all stored secret values BEFORE truncation to `512` bytes, and fail closed if the secret vault cannot be read.
- Lock hierarchy: `ctx.mutation_lock` (async) -> short `std::sync::Mutex<Kernel>` -> `spawn_blocking` SQLite / `AuditActor` -> short `std::sync::Mutex<Kernel>` commit. `std::sync::Mutex<Kernel>` is never held across `.await` or `spawn_blocking`; `ctx.mutation_lock` is never held across inference, `bwrap`, HTTP egress, `TurnGate` waits, HITL approval waits, or post-prune `semfs.db` cleanup.
- Raw brokered secret values never cross UDS responses, `audit.db`, `KernelEvent`, `tracing`, `pending_approvals.action_summary`, `Debug` output, prompts, or VCM pages; secret-authenticated `HttpFetch` requires HTTPS (outside loopback test flag) and rejects `3xx` redirects.
- Goldfish agents remain barred from `FsWrite`, `Exec`, `SemFsWrite`, `Delegate`, mutating `Net`, checkpoint/rewind/fork, `VcmCompact`, autonomous triggers, `AgentTopUpBudget`, `SecretUse`, and vendor CLI profiles with `allow_unverified_tool_isolation: true`.
- An agent's `Exec` never has a network. Only vendor CLIs run with `--share-net`, through a runner of their own that no syscall or tool can reach directly.
- A sandboxed run ends only when none of its processes is left, also after a timeout or a cancellation.
- The tokens of a finished step stay spent. `state.db` gets them right after the model has answered, so an agent doesn't get them back when its turn is cancelled or fails, or when `aetherd` restarts.
- No sandboxed program can read the environment that `aetherd` was started with, apart from the two variables that `systemd-run --user` needs.
- The stderr and raw stdout of a vendor CLI never reach an error, `audit.db`, a `KernelEvent`, a log line, `ProviderList` or VCM pages.
- `audit.db` and `state.db` (`user_version = 5`) run SQLite WAL with `synchronous = FULL`; `semfs.db` runs WAL with `synchronous = NORMAL`. `AgentPrune` never modifies `audit.db`.
- `BACKUP_DB_FILES = ["state.db", "audit.db", "semfs.db"]` is unchanged.
- `allow_loopback_net_for_tests` defaults to `false`, is hardcoded `false` in `aetherd`, and is never exposed via CLI flags, env vars, or `--config`.
- Zero new external Cargo dependencies beyond `Cargo.lock`; `[workspace.package] version = "6.0.0"`; zero `unsafe` in `aether-proto`, `aether-kernel`, and `aether-cli`.

## Global Side Effects

- Sets `umask(0o077)` in `aetherd`, creating `0700` state/socket/backup directories and `0600` lock files (never unlinked), UDS socket, SQLite WAL files/sidecars (`fchmod` after `O_NOFOLLOW` open), backup DBs, and `manifest.json`.
- Spawns `aetherd-audit` OS thread, in-daemon `TriggerScheduler` Tokio task, drop-safe supervisor tasks for `DelegateGoldfish`/`DelegateSwarm` and for vendor CLI runs, and isolated `bwrap` / `systemd-run --user --scope` subprocesses.
- Makes outbound HTTP(S) requests only via configured `ProviderRegistry` `openai`/`cassette` profiles or capability-authorized brokered `HttpFetch`.
- With a `cli` profile, runs a vendor CLI that makes its own connections, which the SSRF checks don't cover, and that writes to its `auth_home`.
- At startup, deletes from `semfs.db` what it holds of the login directories.

## Specifications & Reviews

- Design sitemap: [`docs/designs/SITEMAP.md`](./docs/designs/SITEMAP.md)
- AetherOS v6.0 specification: [`docs/designs/aether-os-v6.md`](./docs/designs/aether-os-v6.md)
- AetherOS v6.0 concepts brief: [`docs/designs/aether-os-v6-brief.md`](./docs/designs/aether-os-v6-brief.md)
- AetherOS v6.0 review logs:
  - [`docs/designs/reviews/v6_01_zoom_out.md`](./docs/designs/reviews/v6_01_zoom_out.md)
  - [`docs/designs/reviews/v6_02_critic_comprehension.md`](./docs/designs/reviews/v6_02_critic_comprehension.md)
  - [`docs/designs/reviews/v6_03_readiness.md`](./docs/designs/reviews/v6_03_readiness.md)
  - [`docs/designs/reviews/v6_04_resolution.md`](./docs/designs/reviews/v6_04_resolution.md)
  - [`docs/designs/reviews/v6_05_drift_report.md`](./docs/designs/reviews/v6_05_drift_report.md)
- AetherOS v5.0 specification: [`docs/designs/aether-os-v5.md`](./docs/designs/aether-os-v5.md)
- AetherOS v5.0 concepts brief: [`docs/designs/aether-os-v5-brief.md`](./docs/designs/aether-os-v5-brief.md)
- AetherOS v5.0 review logs:
  - [`docs/designs/reviews/v5_01_zoom_out.md`](./docs/designs/reviews/v5_01_zoom_out.md)
  - [`docs/designs/reviews/v5_02_critic_comprehension.md`](./docs/designs/reviews/v5_02_critic_comprehension.md)
  - [`docs/designs/reviews/v5_03_readiness.md`](./docs/designs/reviews/v5_03_readiness.md)
  - [`docs/designs/reviews/v5_04_resolution.md`](./docs/designs/reviews/v5_04_resolution.md)
  - [`docs/designs/reviews/v5_05_drift_report.md`](./docs/designs/reviews/v5_05_drift_report.md)
- AetherOS v4.0 specification: [`docs/designs/aether-os-v4.md`](./docs/designs/aether-os-v4.md)
- AetherOS v4.0 concepts brief: [`docs/designs/aether-os-v4-brief.md`](./docs/designs/aether-os-v4-brief.md)
- AetherOS v4.0 review logs:
  - [`docs/designs/reviews/v4_01_zoom_out.md`](./docs/designs/reviews/v4_01_zoom_out.md)
  - [`docs/designs/reviews/v4_02_critic_comprehension.md`](./docs/designs/reviews/v4_02_critic_comprehension.md)
  - [`docs/designs/reviews/v4_03_readiness.md`](./docs/designs/reviews/v4_03_readiness.md)
  - [`docs/designs/reviews/v4_04_resolution.md`](./docs/designs/reviews/v4_04_resolution.md)
  - [`docs/designs/reviews/v4_05_drift_report.md`](./docs/designs/reviews/v4_05_drift_report.md)
- AetherOS v3.0 specification: [`docs/designs/aether-os-v3.md`](./docs/designs/aether-os-v3.md)
- AetherOS v3.0 concepts brief: [`docs/designs/aether-os-v3-brief.md`](./docs/designs/aether-os-v3-brief.md)
- AetherOS v3.0 review logs:
  - [`docs/designs/reviews/v3_01_zoom_out.md`](./docs/designs/reviews/v3_01_zoom_out.md)
  - [`docs/designs/reviews/v3_02_critic_comprehension.md`](./docs/designs/reviews/v3_02_critic_comprehension.md)
  - [`docs/designs/reviews/v3_03_readiness.md`](./docs/designs/reviews/v3_03_readiness.md)
  - [`docs/designs/reviews/v3_04_resolution.md`](./docs/designs/reviews/v3_04_resolution.md)
  - [`docs/designs/reviews/v3_05_drift_report.md`](./docs/designs/reviews/v3_05_drift_report.md)
- AetherOS v2.0 specification: [`docs/designs/aether-os-v2.md`](./docs/designs/aether-os-v2.md)
- AetherOS v2.0 concepts brief: [`docs/designs/aether-os-v2-brief.md`](./docs/designs/aether-os-v2-brief.md)
- AetherOS v2.0 review logs:
  - [`docs/designs/reviews/v2_01_zoom_out.md`](./docs/designs/reviews/v2_01_zoom_out.md)
  - [`docs/designs/reviews/v2_02_critic_comprehension.md`](./docs/designs/reviews/v2_02_critic_comprehension.md)
  - [`docs/designs/reviews/v2_03_readiness.md`](./docs/designs/reviews/v2_03_readiness.md)
  - [`docs/designs/reviews/v2_04_resolution.md`](./docs/designs/reviews/v2_04_resolution.md)
  - [`docs/designs/reviews/v2_05_drift_report.md`](./docs/designs/reviews/v2_05_drift_report.md)
- AetherOS v1.0 specification: [`docs/designs/aether-os-v1.md`](./docs/designs/aether-os-v1.md)
- AetherOS v1.0 concepts brief: [`docs/designs/aether-os-v1-brief.md`](./docs/designs/aether-os-v1-brief.md)
- AetherOS v1.0 review logs:
  - [`docs/designs/reviews/v1_01_zoom_out.md`](./docs/designs/reviews/v1_01_zoom_out.md)
  - [`docs/designs/reviews/v1_02_critic_comprehension.md`](./docs/designs/reviews/v1_02_critic_comprehension.md)
  - [`docs/designs/reviews/v1_03_readiness.md`](./docs/designs/reviews/v1_03_readiness.md)
  - [`docs/designs/reviews/v1_04_resolution.md`](./docs/designs/reviews/v1_04_resolution.md)
  - [`docs/designs/reviews/v1_05_drift_report.md`](./docs/designs/reviews/v1_05_drift_report.md)
- AetherOS v0.1 specification: [`docs/designs/aether-os.md`](./docs/designs/aether-os.md)
- AetherOS v0.1 concepts brief: [`docs/designs/aether-os-brief.md`](./docs/designs/aether-os-brief.md)
- AetherOS v0.1 review logs:
  - [`docs/designs/reviews/01_zoom_out.md`](./docs/designs/reviews/01_zoom_out.md)
  - [`docs/designs/reviews/02_comprehension.md`](./docs/designs/reviews/02_comprehension.md)
  - [`docs/designs/reviews/03_design_critic.md`](./docs/designs/reviews/03_design_critic.md)
  - [`docs/designs/reviews/04_readiness.md`](./docs/designs/reviews/04_readiness.md)
  - [`docs/designs/reviews/05_resolution.md`](./docs/designs/reviews/05_resolution.md)
  - [`docs/designs/reviews/06_drift_report.md`](./docs/designs/reviews/06_drift_report.md)

## System Verification

[CI](./.github/workflows/ci.yml) runs the format, lint, rustdoc, and test checks on every push.

Verified offline on Linux x86_64 (`7.3.11-2-omarchy`, Rust `1.100.1`):

- `cargo fmt --all -- --check` — passed
- `cargo clippy --workspace --all-targets -- -D warnings` — passed (0 warnings)
- `cargo test --workspace` — **354 passed, 0 failed, 0 ignored**
  - `aether-proto`: 22 passed
  - `aether-sandbox`: 63 passed
  - `aether-kernel`: 64 passed
  - `aetherd`: 150 passed (98 lib + 1 bin + 51 `e2e_os`)
  - `aether-cli`: 55 passed (39 bin + 16 `e2e_cli`)
- `Cargo.lock` contains only the 5 workspace crate version bumps (`5.0.0 -> 6.0.0`); zero external dependency changes.
