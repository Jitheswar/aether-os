# AGENTS.md

AetherOS runs AI agents in user space, under rules modelled on an operating system kernel. A daemon, `aetherd`, holds each agent's capabilities, token budget and memory, and runs its tools in a sandbox. A CLI, `aether`, talks to the daemon over a Unix socket. Linux x86_64 only.

The point of the project is to contain agents. Don't trade containment for convenience: if a task seems to need a check loosened, stop and ask.

This file covers what the code and the compiler won't tell you. For the rest, read:

- `docs/ARCHITECTURE.md` for how the parts fit together, the features of each version and the global invariants
- `crates/<crate>/README.md` for what each source file does
- `README.md` and `docs/GUIDE.md` for how people use AetherOS
- `docs/designs/SITEMAP.md` for the spec and reviews behind each version

## Terms

| Term | Meaning |
|---|---|
| Elephant, Goldfish | The two kinds of agent (`AgentRole`). An Elephant is long-lived. A Goldfish is a restricted, read-only child that starts with a fresh context |
| Turn | One run of the inference and tool loop in `daemon/ask.rs`, started by an `Ask` syscall, a trigger or a delegation |
| Capability, scope | A revocable grant (`CapabilityRecord`) and what it permits (`CapabilityScope`) |
| Attenuation | Deriving one capability from another. The result can only be narrower |
| Effort | How much a model thinks before it answers. An `Effort` belongs to the model that it was chosen for |
| CLI profile | A model provider that runs a vendor's own CLI (`claude`, `codex`, `agy`) on the user's subscription, in a sandbox apart from the agents' |
| HITL approval | A person's sign-off, needed each time a turn uses a capability marked `require_approval` |
| VCM | Virtual Context Memory: an agent's prompt history, stored as pages |
| SemFS | The search index over files and past prompt pages, in `semfs.db` |
| Swarm, board | A group of agents and the message board they share |
| CUJ | A numbered critical user journey from the specs. Tests are named after them: `v4_cuj21_…` |

## Commands

CI runs these four. Run them before you commit:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps --document-private-items --locked
cargo test --workspace --locked
```

While working, run only what you need:

```bash
cargo test -p aether-kernel cap::                # unit tests of one module
cargo test -p aetherd --lib migrations::
cargo test -p aetherd --test e2e_os v4_cuj21     # one end-to-end test of the daemon
cargo test -p aether-cli --test e2e_cli v4_cli   # the same, through the real `aether` binary
```

The tests start real sandboxes. They need `/usr/bin/bwrap` 0.8 or newer, unprivileged user namespaces, `/usr/bin/python3` and a systemd user session, and they fail rather than skip without them. `cargo run -p aether-cli -- doctor` checks the host and needs no daemon. Don't pipe a test run into a command that can exit early, such as `grep -q` or `head`: that kills it halfway and leaves sandboxes behind.

### Trying things on a real daemon

```bash
cargo build
D=$(mktemp -d /tmp/ae.XXXXXX); mkdir "$D/ws"; echo hello > "$D/ws/hello.txt"
./target/debug/aetherd --state-dir "$D/st" --provider deterministic &
aether() { ./target/debug/aether --state-dir "$D/st" "$@"; }
until aether ping >/dev/null 2>&1; do sleep 0.1; done

aether agent spawn --name probe --role elephant --token-budget 4096 --fs-read "$D/ws" --infer-max-tokens 256
aether ask <AGENT_ID> 'read it [[tool:fs_read:{"rel_path":"hello.txt"}]]'
aether daemon shutdown
```

- Always pass `--state-dir`. The default is where the user's own daemon keeps its data.
- Always pass `--provider deterministic`. The default, `auto`, calls a real model when `AETHER_LLM_BASE_URL` is set.
- To try the provider profiles of a config file, pass `--config` instead: `--provider` overrides them. Never give a CLI profile a real login, because every step spends the user's subscription. Use a mock CLI, as `v5_cuj26` does.
- Keep the path short, because a socket path can't exceed 107 bytes. Keep the workspace beside the state directory: a capability that overlaps it is refused.
- `[[tool:NAME:{json}]]`, `[[tokens:N]]` and `[[sleep_ms:N]]` in a prompt control the deterministic provider.
- `ask` reports `Completed` and exits 0 even when the tool call was refused. Look at the answer or `aether audit query`, not the exit code.

## Where code goes

| Crate | Contains | Uses |
|---|---|---|
| `aether-proto` | Wire types, framing, protocol version | |
| `aether-sandbox` | `openat2` file access, bubblewrap, seccomp, cgroups | |
| `aether-kernel` | Policy: capabilities, budgets, scheduling, VCM, swarms, triggers, secret scrubbing | `aether-proto` |
| `aetherd` | The daemon: socket, SQLite, model providers, HTTP, running sandboxes | the three above |
| `aether-cli` | The `aether` binary | `aether-proto`, `aether-sandbox` |

Decide in the kernel, act in the daemon. The kernel does no file, database or network I/O and takes the current time as an argument, which is what makes its rules testable on their own.

In `crates/aetherd/src/daemon/`, `protocol.rs` dispatches every syscall and still implements many older ones inline. Put new handlers in the other modules, as `ops_rpc.rs` does. Import names explicitly there instead of copying the `use super::protocol::*` found in older modules.

## Rules the code depends on

### Changing state

A syscall that changes state takes these steps, in this order. Copy `handle_agent_top_up_budget` in `daemon/ops_rpc.rs`.

1. Validate the input.
2. Take `ctx.mutation_lock`, then read the time once with `read_now_ms(ctx, actor_uid)`. Don't use `SystemTime`: the daemon's clock never goes backwards, even when the system's does.
3. Check the request against the kernel's state in a short `lock_kernel` block.
4. Write to SQLite in `spawn_blocking`.
5. Apply the change to the kernel in a second short `lock_kernel` block.
6. Update metrics. Call `ctx.trigger_wake.notify_one()` if an agent became runnable.
7. Record it with `audit_critical(…).await?`.

Apply before you audit. In the other order, a failed audit write returns early and leaves the change in SQLite but not in the running daemon. Some older handlers, such as `SpawnAgent` and `CapGrant`, still audit first. Don't copy them.

`CapRevoke`, `KillAgent` and the tokens that a turn has used are the exception: they apply first, then write, because a full disk must not keep a capability or an agent alive, or make a step free. `with_tx_or_retry_later` and `audit_critical_or_retry_later` keep what they can't write and retry it. `StateStore::with_tx` saves those changes before its own, so make every new write to `state.db` through it.

### Locks

- Never hold the kernel mutex (`lock_kernel`) across I/O. The compiler rejects holding it across an `.await`, but not around a blocking call.
- Never hold `mutation_lock` while waiting for inference, a sandbox, HTTP, a turn slot or an approval.
- `mutation_lock` is not reentrant. These helpers take it themselves, so they deadlock if you already hold it: `append_and_persist_history`, `handle_preempt`, `request_and_wait_approval`, `execute_swarm_post`, `persist_trig_update`, and `cleanup_spawned_child` (use `cleanup_spawned_child_locked`).

### Turns

- An agent can be paused, killed or rewound at any `.await` in its turn. Before writing its state afterwards, check that `current_turn_gen` hasn't changed, the turn isn't cancelled, and the agent is still `Inferring` or `WaitingTool`. Without that check, a killed agent comes back to life.
- Get the model and effort of a request from `ProviderRegistry::resolve`, and let `ModelChoice::or` fill in what the question leaves to its agent. Otherwise an effort can end up with a model that it wasn't chosen for.
- Every tool call the model makes needs a tool reply in the history, even if the call was cancelled.
- Charge a step as soon as the model has answered, and call `save_budget_used` right after it. A turn that is cancelled or fails never reaches its end, so a charge that is only saved there is gone after a restart.
- When a vendor CLI fails and a fallback takes over, `complete_routed` tells your `authorize_fallback` closure how many runs to charge for. Charge them there with `charge_failed_cli_runs`, not after the fallback has answered, because the turn can end before that.
- A vendor CLI keeps its `auth_home` locked until every process in its sandbox is gone. Whatever has to happen after a run belongs in `CliInferenceProvider::supervise`, which finishes even if the turn is dropped.

### Security

- Audit every refusal. Pass the error to `audit_if_sandbox_denied(…)` before you return it, including errors from path canonicalization. A bare `?` skips the audit. The function can lock the kernel, so don't call it while holding that lock.
- A secret's value must never reach a response, the audit log, an event, a log line, an approval summary, `Debug` output, a prompt or a command line. Scrub text before truncating it, or a secret cut in half gets through.
- No capability may overlap the state directory or the `auth_home` of a CLI profile, or allow writing to a directory that contains the daemon's config file or a program that it runs itself. Besides the grant, `verify_agent_cap` and `resolve_tool_cap_with_approval` check that on every use, so get a capability through one of them before you act on its paths. A path that comes without a capability, as in `SemFsIndex` and `DaemonBackup`, goes through `protected_paths().check(…)`.
- If the daemon runs another program outside the agents' sandbox, or reads another file that decides what it runs, add it to `guarded_paths` in `daemon/mod.rs`. Otherwise an agent that may write there can replace it. For the same reason, pass a file to a CLI sandbox with `CliSandboxSpec::files`, not through `/tmp`.
- A vendor CLI may replace `@path` in its prompt with that file, even its own login and even with its tools switched off. `encode_stdin` escapes every `@`, so untrusted text must reach a CLI only through it.
- The tools of `codex` are on by default. `CODEX_ARGS` and the list of models from `codex_models` leave it none. Before you support a newer version, compare `codex features list`, and check with a mock backend that its requests offer no tools. Use a made-up ChatGPT login for that: with an API key, it never offers the apps of a ChatGPT account.
- The stderr and raw stdout of a vendor CLI can contain tokens, so they must not leave `cli_provider.rs`. Report a `CliFailureClass` instead.
- All agents on a CLI profile share its `auth_home`, so the CLI must not save conversations there. Switch that off with an option, or cover the directories as `AGY_CONVERSATION_DIRS` does.
- A Goldfish can't hold a capability to write files, run programs, delegate, send mutating HTTP requests or use secrets (`is_goldfish_allowed_scope`). Nor can it use a provider profile with `allow_unverified_tool_isolation`, even as a fallback. Keep it that way when you add a scope, a syscall or a provider.
- Board posts are untrusted. Before one goes into a prompt, wrap it in `SWARM_MENTION_BEGIN` and `SWARM_MENTION_END`, and escape those markers inside it.
- Validate a request completely before charging its rate limits, then charge all its capabilities in one `check_and_record_rate_limits` call.

### Compatibility

- Clients back to protocol version 1 must keep working. A new field on an existing wire type needs `#[serde(default)]` and a case in the legacy JSON tests in `aether-proto`.
- `PROTOCOL_VERSION` and the workspace version go up together, once per release rather than once per change.
- Never edit a schema constant that has shipped (`STATE_SCHEMA`, `STATE_SCHEMA_V2` and so on). Add a new one.
- Upsert with `ON CONFLICT … DO UPDATE`. `INSERT OR REPLACE` deletes the existing row first.

### Dependencies and `unsafe`

- No version since the first has added an external crate. Ask before you add one.
- `unsafe` is for system calls only. `aether-proto` and `aether-kernel` forbid it.

## What the compiler won't remind you about

A new variant or field breaks every exhaustive `match` and constructor, and the compiler leads you through those. It says nothing about these:

| Adding | Also change |
|---|---|
| A syscall (`SyscallRequest`) | The CLI: a subcommand and its arm in `build_request`. The test `roundtrip_all_request_variants`. If it's a long poll, the `write_timeout` match in `handle_connection` |
| A response (`ResponsePayload`) | The round-trip tests. If it can report a failure, the exit code in the CLI's `run`, as for `AuditVerified` |
| A scope (`CapabilityScope`) | `attenuate_goldfish_readonly`: **its `_` arm gives a Goldfish the parent's whole scope, ignoring `path_bounds`**. `scope_is_subset`: until it has an arm, every attempt to derive this scope is refused. `resolve_tool_cap_with_approval`. The CLI's `into_scopes` and `into_scope`. The test `roundtrip_capability_scopes` |
| An error code (`ErrorCode`) | `is_sandbox_audit_code` if it's a security refusal. The test `exit_code_mapping_is_exact_for_all_error_codes` |
| A metric (`MetricsSnapshot`) | `format_metrics_prometheus` and the `Metrics` arm of `format_response`. Three assertions in `aether-cli` that hard-code the number of series |
| A field on `AgentInfo` or `CapabilityRecord` | A migration. The SQL in `insert_agent_row` or `insert_cap_row`, in both the column list and `DO UPDATE SET`, or the field is never saved. The query in `load_all`: a placeholder like `None` there compiles, and loses the value on restart |
| An effort level (`Effort`) | `Effort::ALL`, or nobody can choose it. The levels of each vendor CLI in `CliProviderConfig::efforts`, because `claude` ignores one that it doesn't know |
| An agent state (`AgentState`) | `str_to_state` and `is_legal_transition`. The `CHECK` on `agents.state`: it has no name, so it can't be dropped, and the migration has to rebuild the table |
| A table that references agents | `prune_terminated_agents` in `state.rs`, or pruning fails on the foreign key |

### A tool the model can call

1. Describe it in `ask_tool_definitions` (`daemon/tools.rs`).
2. Normalize and check its arguments in the `match` at the top of `run_ask_tool`.
3. Map it to a scope in the kernel's `resolve_tool_cap_with_approval`. Until then it's refused as an unknown tool.
4. Write the summary an approver sees, in `canon_summary_args` and `format_redacted_summary`. Without it they see only the tool's name. Show paths, sizes and counts, never contents.
5. Add its execution arm. Audit the run as `ToolExec` and count it in `tools_executed`, as `execute_fs_read` does. `run_ask_tool` has already charged its rate limits by then, unless you exempt it in `charge_here` because its executor charges them.
6. Return failures to the model with `format_tool_error`.

### A database migration

In `crates/aetherd/src/migrations.rs`:

1. Raise `STATE_SCHEMA_VERSION`. If you add tables, put them in a new `STATE_SCHEMA_V<n>` constant.
2. Add an `if version <= <n-1>` block to `migrate_state_db`, with a `column_exists` check around each `ALTER TABLE`.
3. Prove that existing data survives, as `migrates_v4_state_to_v5_losslessly` does. Older tests in `migrations.rs` and `e2e_os.rs` assert the current version number, so update those too.

## Writing tests

- Test daemon behaviour in `crates/aetherd/tests/e2e_os.rs`, which runs daemons inside the test process. Start from `short_tempdir`, `boot_daemon`, `call_ok` and `call_err`. Test the CLI in `crates/aether-cli/tests/e2e_cli.rs`, which runs the real binary.
- Shorten waits with `approval_timeout_ms`, `min_trigger_interval_ms` and `min_trigger_cooldown_ms` in `DaemonConfig`.
- `allow_loopback_net_for_tests` switches off SSRF protection for loopback so tests can use `spawn_http_mock`. Never expose it through a flag, the environment or the config file.
- When you wait for an event with `SubscribeEvents`, move `after_seq` past the events you've seen. Otherwise each call returns at once and the loop gives up early.
- To check what the daemon logs, install a process-wide `tracing` subscriber as `v5_cuj32` does, and make sure that it also catches a line which must be there. With a thread-local one, other threads can switch a log statement off, and the test passes because it sees nothing.
- CI has fewer cores than most desktops. If a test depends on timing, run it many times on two: `cargo test -p aetherd --test e2e_os --no-run` prints the binary to run under `taskset -c 0,1`.

## Deliberate, though it looks wrong

- Direct syscalls such as `FsRead`, `Exec` and `VcmCompact` ignore `require_approval`. The operator who sends them is trusted. Approval governs what an agent does inside a turn.
- The seccomp filter for vendor CLIs refuses Unix sockets, but allows `socketpair(AF_UNIX, SOCK_STREAM)`. Codex can't start without it, and neither end can be connected to anything else. Don't widen the exception.
- `build_outer_command` clears the environment although `bwrap` gets `--clearenv`. That flag doesn't cover the sandbox's PID 1, whose environment a sandboxed program can read.
- `SandboxProcess::kill` also signals the process group and the sandbox's PID 1, although `bwrap` gets `--die-with-parent`. PID 1 asks for that signal late in the setup, and a sandbox whose `bwrap` is killed before then lives on.
- `RLIMIT_NPROC` isn't set. It counts every process the user owns, so it would stop bubblewrap from starting.
- `openat2` directory opens leave out `O_NOFOLLOW`. `RESOLVE_NO_SYMLINKS` already refuses symlinks, and adding the flag changes the error.
- `ProviderRegistry` doesn't implement `InferenceProvider`, so nothing can bypass the fallback check in `complete_routed`.
- `MAX_NET_RESPONSE_BYTES` exists in both the kernel and the daemon. Keep the two equal.
- `aetherd.lock` is never deleted. Deleting it would let two daemons hold "the" lock.

## Keeping the docs true

- `README.md` and `docs/GUIDE.md` are for people who have never seen the project. Explain a term before you use it, and keep counts, version history and internals out. Run the commands that you change there.
- `docs/ARCHITECTURE.md` and the crate READMEs state how many tests, syscalls, responses, metrics and tools there are. When a number changes, search all six files for the old one.
- If a change makes something in this file untrue, fix it in the same commit.
- `docs/designs/reviews/` records what reviewers found at the time. Don't rewrite it.
- The drift reports there (`*_drift_report.md`) list bugs that got past the spec. Read the latest one before you change the daemon.

Each version so far went through a brief, a spec, independent reviews, a written resolution of their findings, the implementation from `aether-proto` outwards, and a drift report comparing the code with the spec. For a feature that size, ask whether to do the same.

## Commits

Use Conventional Commits with the affected crates or area as the scope: `feat(proto,kernel): …`, `fix(audit): …`, `docs: …`. `main` has a linear history.
