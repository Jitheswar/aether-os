# AetherOS v5.0 Drift Report

*   **Date:** 2027-01-01
*   **Spec:** [AetherOS v5.0](../aether-os-v5.md)
*   **Checked by:** Claude Code, which also finished the implementation. Unlike v2.0 to v4.0, no auditor with a fresh context has looked at it.
*   **Status:** Everything under "Blockers" and "Majors" is fixed. The spec now describes what was built.

## Blockers (fixed)

1.  **Sandboxes could read the daemon's environment.** `bwrap --clearenv` clears the environment of the sandboxed program, but not of the sandbox's PID 1, which is `bwrap` itself. `/proc/1/environ` showed everything `aetherd` was started with, API keys included. Agent `Exec` had the same leak before v5.0. `build_outer_command` now starts from an empty environment and passes only `XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS` to `systemd-run`. Test: `daemon_environment_is_not_readable_from_the_sandbox`.
2.  **Agents could be given a login directory.** The spec kept capabilities away from `state_dir`, but not from the `auth_home` of a CLI profile, so an agent with `FsRead` around it could read the subscription's credentials. The kernel now refuses a capability that overlaps one, when it is granted and each time it is used, because it can be older than the profile. Test: `v5_audit_agents_cannot_reach_login_directories`.
3.  **`agy` passed conversations from one agent to the next.** It saves every conversation under `~/.gemini`, and all agents on a profile share that directory. Finding D-2 had warned about this, but the spec's answer, to mount the login directory at `~/.gemini` instead of `~`, kept the conversations inside it. An empty `tmpfs` now covers those directories during each run. Test: `v5_audit_agy_conversations_do_not_reach_other_agents`.
4.  **A stopped CLI could outlive its lock on `auth_home`.** `SIGTERM` went to `bwrap` and never reached the CLI, and the sandbox could outlive `bwrap`. The runner now signals the CLI's own processes, allows 2 s, kills what is left, and waits on a pidfd of the sandbox's PID 1.
5.  **Scopes were left running.** `systemctl --user stop <unit>` looks for a `.service`. It is now `kill --signal=SIGKILL <unit>.scope`.
6.  **Cancelled and killed turns lost the audit record and metrics of their CLI run.** The supervisor task now writes both, whatever happens to the turn.
7.  **`codex` could not start.** It needs `socketpair(AF_UNIX, SOCK_STREAM)`, and the CLI seccomp filter refused every Unix socket. The filter now allows that one call, which the project's owner approved on 2027-01-01. It still refuses `socket(AF_UNIX)` and every other pair type. Test: `stream_socket_pairs_cannot_reach_the_host`.
8.  **The `agy` preset could not have worked.** Its arguments, stdin and output format did not match the real CLI (1.6.6).
9.  **The end-to-end tests did not compile.** Once they did, CUJ 28 discarded its result, and the `state_dir` overlap case of CUJ 29 proved nothing.

## Majors (fixed)

1.  `codex` `error` events were treated as fatal, but Codex can recover from them.
2.  `claude` retried 401 and 429 for over 100 s. It now gets `CLAUDE_CODE_MAX_RETRIES=2`.
3.  Several real "limit reached" and "not logged in" messages were not recognized, so there was no fallback. The markers are wider, and Claude's `api_error_status` is used.
4.  `agy` keeps its login in the system keyring, which the sandbox can't reach. `aether provider discover` now warns when a login is not in a file.
5.  The config that `discover` printed could not be pasted: old model names, no `default_provider`, and two accounts claiming one model. It also read `grok.json`, which the spec leaves out.
6.  `validate_model_name` refused names starting with `/`, `.`, `_` or `:`, which v4.0 configs may use. It now refuses only a leading `-`.
7.  Nothing said that a shared login directory leads out of the sandbox: a CLI can change the settings in it, and the user's own CLI would use them unsandboxed. `README.md`, `discover` and the startup warning now do.

## Known limits

*   No run has used a real subscription. `claude`, `codex` and `agy` were tested as real binaries against a fake API. Logging `agy` in to a file is untested.
*   Apart from `agy`'s conversations, what a CLI leaves in its login directory is there for later runs, which can be another agent's. `claude` and `codex` are told not to save sessions. A `custom` CLI can save anything.
*   The tokens of a cancelled run are not charged.
*   When a login has expired, each turn that was already waiting for it still starts the CLI once.
*   Bind sources are checked through a file descriptor but mounted by path.
*   The circuit breaker of a CLI profile (5 failures, 30 s) is not configurable, and proxy variables are not passed on.

## Post-Remediation Verification

- `cargo fmt --all -- --check` — passed
- `cargo clippy --workspace --all-targets --locked -- -D warnings` — passed (0 warnings)
- `cargo doc --workspace --no-deps --document-private-items --locked` with `RUSTDOCFLAGS='-D warnings'` — passed
- `cargo test --workspace --locked` — **282 passed, 0 failed, 0 ignored**
  - `aether-proto`: 16 unit
  - `aether-sandbox`: 52 unit
  - `aether-kernel`: 59 unit
  - `aetherd`: 88 lib + 40 `e2e_os`
  - `aether-cli`: 21 unit + 6 `e2e_cli`
- `Cargo.lock` contains only the 5 workspace version bumps (`4.0.0 -> 5.0.0`).
