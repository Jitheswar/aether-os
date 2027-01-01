# AetherOS v5.0 Drift Report

*   **Date:** 2027-01-01
*   **Spec:** [AetherOS v5.0](../aether-os-v5.md)
*   **Checked by:** Claude Code, which also finished the implementation ("Blockers" and "Majors"), and then a separate agent with a fresh context ("Independent Review").
*   **Status:** Every finding is fixed. The spec now describes what was built. An older bug, which is not fixed, and the known limits are at the end.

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

## Independent Review (fixed)

A separate agent reviewed commit `9ce8df6` without having seen the work on it. All 13 findings held up. For each there is now a test that fails without the fix.

1.  **Blocker: untrusted text could bring `claude`'s own login into the prompt.** `claude` replaces `@path` in its prompt with the content of that file, even with `--tools ""`, and it can read its login directory. A web page with the right text was enough, and it worked on a Goldfish too. `encode_stdin` now writes every `@` as a JSON escape, and `CLAUDE_CODE_DISABLE_FILE_MENTIONS=1` is set. Both the problem and the fix were checked with the real `claude` and a fake API. Test: `prompts_cannot_mention_files`.
2.  **Blocker: the search index ignored login directories.** A query checked only one of the capabilities whose paths it used. `SemFsIndex` accepted a login directory. What had been indexed before the profile existed stayed in `semfs.db`. Every capability and path is now checked, and the daemon deletes the files of login directories from the index when it starts. Tests: `v5_audit_agents_cannot_reach_login_directories`, `forgotten_files_leave_nothing_in_the_database`.
3.  **Major: an agent could replace a program that the daemon runs.** With write access to the directory of a CLI's binary or of the config file, it got its own code run outside its sandbox. The kernel now refuses such access. That also covers `bwrap`, `systemd-run`, `systemctl` and every symlink that leads to one of these files. `aetherd` no longer starts with a CLI that is inside a login directory. The config file had the same problem in v4.0. Tests: `v5_audit_agents_cannot_replace_the_programs_of_the_daemon`, `v5_audit_config_file_and_overridden_profiles_are_protected`, `capabilities_cannot_replace_a_write_protected_file`.
4.  **Major: an agent that could write to `/tmp` chose a file for `codex` to see.** The schema of the reply was a file there, and `bwrap` looked up its path again after the daemon had checked it. The sandbox now gets the schema from memory. Test: `invocation_per_preset`.
5.  **Minor: without cgroups, a CLI that was cancelled in its first milliseconds kept running.** `--die-with-parent` takes effect only late in the setup of a sandbox. The runner now also kills the sandbox's PID 1 itself. Tests: `no_cli_outlives_a_run_that_ends_early`, `dropping_a_sandbox_kills_it`.
6.  **Minor: an early cancel left an empty systemd scope registered.** `systemctl --user stop` now follows the `kill`. Test: `early_ends_leave_no_scope_behind`.
7.  **Minor: `DaemonBackup` accepted a target inside a login directory**, where the next CLI could read the copy of `state.db`. Test: `v5_audit_agents_cannot_reach_login_directories`.
8.  **Minor: `--provider` switched off the protection of the login directories in the config file.** Test: `v5_audit_config_file_and_overridden_profiles_are_protected`.
9.  **Minor: a failed run was free if the turn ended during its fallback.** It is now charged before the fallback starts. Test: `v5_audit_timed_out_run_is_charged_before_its_fallback_answers`.
10. **Minor: cached prompt tokens were not counted.** `claude` reports them separately, and so does `agy`. Test: `reads_the_reply_out_of_each_vendors_output`.
11. **Minor: `provider discover` dropped an account** whose ID became the same profile name as another one's. Such names now get a number. Test: `suggests_a_profile_for_every_account`.
12. **Minor: tests passed although the feature was broken.** Beside other tests, `v5_cuj32` missed raw stderr in the log. Nothing failed when the runner didn't wait for the sandbox's PID 1. Two safeguards had no test: withholding an answer that can't be audited, and stopping the CLI of a turn that is dropped. `v5_cuj32` now sees the whole log. New tests: `a_run_returns_only_when_its_last_process_is_gone`, `v5_audit_answer_of_a_run_that_cannot_be_audited_is_withheld`, `dropping_a_request_stops_its_cli`.
13. **Minor, older than v5.0: an agent's `Exec` program could outlive its cancellation**, for the same reason as in 5 but with cgroups as well. Both runners now end their sandbox in `process.rs`. Test: `no_program_outlives_a_run_that_ends_early`.

## Older Bug (not fixed)

**A restart can give an agent back the tokens of a cancelled turn.** The steps that the turn had finished are charged in memory, but `state.db` gets the new total only when a later turn completes. If the daemon restarts before that, the old total counts again. v4.0 does the same.

## Known limits

*   No run has used a real subscription. `claude`, `codex` and `agy` were tested as real binaries against a fake API. Logging `agy` in to a file is untested.
*   Apart from `agy`'s conversations, what a CLI leaves in its login directory is there for later runs, which can be another agent's. `claude` and `codex` are told not to save sessions. A `custom` CLI can save anything.
*   The tokens of a cancelled run are not charged.
*   A fallback still runs once if the failed run before it has used up the agent's budget.
*   When a login has expired, each turn that was already waiting for it still starts the CLI once.
*   Bind sources are checked through a file descriptor but mounted by path. The ones that are left, the login directory, the binary and `~/.claude.json`, are where no agent can write.
*   Agents are kept from replacing the programs in finding 3, but not the libraries or scripts that such a program loads, another hard link to it, or the `aetherd` executable.
*   If `aetherd` itself is killed in the few milliseconds in which `bwrap` sets up a sandbox, the sandbox's first process can stay behind. It sleeps and never starts the program.
*   The circuit breaker of a CLI profile (5 failures, 30 s) is not configurable, and proxy variables are not passed on.

## Post-Remediation Verification

- `cargo fmt --all -- --check` — passed
- `cargo clippy --workspace --all-targets --locked -- -D warnings` — passed (0 warnings)
- `cargo doc --workspace --no-deps --document-private-items --locked` with `RUSTDOCFLAGS='-D warnings'` — passed
- `cargo test --workspace --locked` — **298 passed, 0 failed, 0 ignored**
  - `aether-proto`: 16 unit
  - `aether-sandbox`: 58 unit
  - `aether-kernel`: 60 unit
  - `aetherd`: 92 lib + 44 `e2e_os`
  - `aether-cli`: 22 unit + 6 `e2e_cli`
- `Cargo.lock` contains only the 5 workspace version bumps (`4.0.0 -> 5.0.0`).
