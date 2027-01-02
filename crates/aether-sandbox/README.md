# aether-sandbox

## Overview

`aether-sandbox` (v6.0.0) implements fail-closed filesystem and subprocess confinement on Linux x86_64 with no workspace dependencies. File reads and writes go through Linux `openat2` (`SYS_openat2`) to block path traversal, symlink escapes, and FIFO hangs. Subprocesses run inside ephemeral `bubblewrap` (`bwrap`) namespaces with nested user namespaces disabled, a pure-Rust x86_64 cBPF seccomp filter, optional per-sandbox cgroup v2 resource limits via `systemd-run --user --scope`, an empty environment, bounded output, and cooperative cancellation. v6.0 adds safe daemon-lifecycle helpers (`src/daemon_ctl.rs`), TTY/termios wrappers (`src/tty.rs`), and private `0700`/`0600` file/log helpers in `src/openat2.rs` so `aether-cli` remains zero-`unsafe`.

There are two runners, kept apart so that an agent's `Exec` can never get a network:

- `run_sandboxed` (`src/bwrap.rs`) runs what an agent executes, without a network.
- `run_cli_sandboxed` (`src/cli_bwrap.rs`, new in v5.0) runs a vendor CLI for an inference step, with the host's network, a writable login directory and a stricter filter.

Both start and end their sandbox through `src/process.rs`, and return only when nothing in it is left running.

`aether-cli` also uses this crate, for the host probes of `aether doctor` and the file checks of `aether provider discover`.

## File Map

| File | Responsibility |
| :--- | :--- |
| `src/lib.rs` | Declares `bwrap`, `cgroup`, `cli_bwrap`, `daemon_ctl`, `openat2`, `seccomp`, `tty` and the private `process`; re-exports all public helpers and `SandboxError`. |
| `src/openat2.rs` | `OpenHow` syscall wrapper, `validate_rel_path`, `open_confined_dir`, `open_dir_path_nosymlink`, `read_confined_file`, atomic `write_confined_file`, `open_regular_file_nofollow`, `read_regular_file_nofollow`, `validate_dir_0700_owned`, `ensure_private_dir_0700`, `read_owned_private_file`, `write_private_file_0600_atomic`, `open_log_file_0600_append`, and `AuthDirLock`. |
| `src/daemon_ctl.rs` | Detached daemon spawning (`setsid`), `LockProbeStatus`, `probe_lock_file` (parent `open_confined_dir` + `openat2` + `flock`), and `signal_verified_daemon` (`SYS_pidfd_open` -> `/proc` comm+UID check -> `SYS_pidfd_send_signal`). |
| `src/tty.rs` | `is_tty_stdin`, `is_tty_stdout`, `terminal_size`, RAII `TermiosGuard`, `SIGINT`-safe no-echo `read_secret_line_tty`, and `read_single_key_tty`. |
| `src/seccomp.rs` | Pure-Rust x86_64 cBPF seccomp program builder (`SockFilter`, `SeccompMode`): `build_seccomp_filter` for agents (53 instructions / 424 bytes, 45 denied syscalls + non-x86_64/x32 ABI kill) and `build_cli_seccomp_bpf` for vendor CLIs (60 instructions / 480 bytes, which also refuses Unix sockets), each with a function that puts it in a pipe for `bwrap`. |
| `src/cgroup.rs` | `CgroupMode`, `ResourceLimits`, `new_scope_unit_name`, `build_systemd_scope_args`, timeout-bounded `run_probe_command_sync`, `cgroup_env_plausible`, and `probe_cgroup_v2`. |
| `src/bwrap.rs` | `BwrapSpec`, `BwrapOutput`, `SandboxProbe`, `build_bwrap_args`, composed `probe_sandbox_capabilities`, and async `run_sandboxed`. |
| `src/cli_bwrap.rs` | `CliSandboxSpec`, `CliSandboxOutput`, `BindMount`, `validate_cli_executable`, and async `run_cli_sandboxed`. |
| `src/process.rs` | `SandboxProcess`, the host's side of a running sandbox for both runners: the outer command with its environment, rlimits and inherited FDs, concurrent stdin/stdout/stderr, timeout, cancellation, and the end of every process in the sandbox. |

## Confinement Architecture

### `openat2` Confined File I/O (`src/openat2.rs`)

- Resolve flags: `RESOLVE_NO_MAGICLINKS = 0x02`, `RESOLVE_NO_SYMLINKS = 0x04`, `RESOLVE_BENEATH = 0x08`.
- Size limits: `UDS_MAX_FILE_BYTES = 786_432` (768 KiB) and `SEMFS_MAX_FILE_BYTES = 4_194_304` (4 MiB).
- `validate_rel_path` rejects empty strings, NUL bytes, absolute paths, `..` components, and paths resolving to `.`.
- `open_confined_dir` uses `O_RDONLY | O_DIRECTORY | O_CLOEXEC` with `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`. `O_NOFOLLOW` is intentionally omitted with `O_DIRECTORY` because Linux reports `ENOTDIR` instead of `ELOOP` on symlinked directories; `RESOLVE_NO_SYMLINKS` returns `ELOOP`, mapped to `SandboxError::PathEscape`.
- `open_dir_path_nosymlink` validates directories with `O_PATH | O_DIRECTORY | O_CLOEXEC` and `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`.
- `read_confined_file` opens the leaf with `O_RDONLY | O_CLOEXEC | O_NONBLOCK` and `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, verifies `metadata().is_file()` (preventing FIFO hangs), and reads up to `max_bytes + 1` bytes.
- `write_confined_file` creates missing parent dirs (`0o700`), rejects existing symlinks and non-regular files via `fstatat(..., AT_SYMLINK_NOFOLLOW)`, writes to `.aether-tmp-<uuid>` (`O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NONBLOCK`, mode `0o600`), calls `sync_data()`, atomically renames via `renameat`, and `fsync`s the parent dirfd. Errors unlink the temp file.
- Errno mapping: `EXDEV`/`ELOOP` -> `PathEscape`, `ENOENT` -> `NotFound`, `EACCES`/`EPERM` -> `PermissionDenied`, `ENOSYS` -> `KernelUnsupported`, `EISDIR`/`ENOTDIR` -> `NonRegularFile`. Never falls back to `std::fs`.
- `open_regular_file_nofollow` and `read_regular_file_nofollow` open a file outside a confined root with `O_NOFOLLOW | O_NONBLOCK` and refuse anything but a regular file, so that a planted symlink or FIFO can't redirect or hang the caller.
- `validate_dir_0700_owned` accepts a directory only if no part of its path is a symlink, the given user owns it, and nobody else has access. `AuthDirLock` holds an exclusive `flock` on such a directory.

### x86_64 cBPF Seccomp (`src/seccomp.rs`)

- Pure-Rust 53-instruction (424-byte) `SockFilter` program:
  - Kills any non-x86_64 architecture (`arch != AUDIT_ARCH_X86_64 = 0xC000_003E`) with `SECCOMP_RET_KILL_PROCESS` (`0x8000_0000`).
  - Kills any x32 ABI / high-bit syscall (`nr >= X32_SYSCALL_BIT = 0x4000_0000`) with `SECCOMP_RET_KILL_PROCESS`.
  - Denies 45 high-risk Linux x86_64 syscalls (`DENIED_SYSCALLS`) with `SECCOMP_RET_ERRNO_EPERM` (`0x0005_0001`).
  - Allows remaining syscalls (including `openat2`) with `SECCOMP_RET_ALLOW` (`0x7FFF_0000`).
- `create_seccomp_pipe()` creates an `O_CLOEXEC` pipe via `libc::pipe2`, writes all 424 little-endian bytes, closes the write end, and returns the read end `OwnedFd`. `process.rs` clears `FD_CLOEXEC` on that exact kernel-assigned raw FD in `pre_exec` (never hardcoding `dup2(..., 3)`), and `bwrap` gets its number as `--seccomp <fd>`.
- `build_cli_seccomp_bpf()` starts with the same checks. Then it refuses `socket(AF_UNIX, …)` and `socketpair(AF_UNIX, …)` with `EPERM`, because a CLI shares the host's network namespace, and with it abstract Unix sockets such as those of D-Bus and X11. It allows `socketpair(AF_UNIX, SOCK_STREAM)`, without which `codex` can't start. Both ends of such a pair stay connected to each other for good, so neither can be pointed at a host socket. The test `stream_socket_pairs_cannot_reach_the_host` checks that against the running kernel.
- Non-Linux or non-x86_64 builds return `SandboxError::KernelUnsupported` when `SeccompMode::Required`.

### Cgroup v2 Limits (`src/cgroup.rs`)

- Defaults: `DEFAULT_MAX_PIDS = 64` (`MIN_MAX_PIDS = 4`), `DEFAULT_MEMORY_MAX_BYTES = 268_435_456` (256 MiB, `MIN_MEMORY_MAX_BYTES = 16 MiB`), `DEFAULT_CPU_QUOTA_PERCENT = Some(100)` (min `1` when `Some`), `CgroupMode::Auto`.
- `build_systemd_scope_args` wraps `bwrap` with:
  `systemd-run --user --scope --quiet --collect --unit aether-sbx-<uuid> -p TasksMax=<max_pids> -p MemoryMax=<memory_max_bytes> -p MemorySwapMax=0 [-p CPUQuota=<pct>%] -- <bwrap> ...`
- `LimitNOFILE` and `LimitFSIZE` are rejected by `systemd-run --scope` (service-only properties) and are set in `Command::pre_exec` instead.
- `probe_cgroup_v2` tests a real transient scope running `/usr/bin/true`, bounded by `PROBE_TIMEOUT = 5s`.

### `bubblewrap` Runner & Composed Probe (`src/bwrap.rs`)

- Constants: `MAX_OUTPUT_BYTES = 262_144` (256 KiB per stream), `TMPFS_SIZE_BYTES = 67_108_864` (64 MiB `/tmp`), `RLIMIT_FSIZE_VAL = 67_108_864`, `RLIMIT_NOFILE_VAL = 256`.
- Validates `spec.bwrap_bin` is executable (`Unavailable`), `spec.bin` is in `spec.allowed_bins` (`BinNotAllowed`), `spec.resource_limits.validate()`, and every `ro_binds`, `rw_binds`, and `workdir` path via `open_dir_path_nosymlink` (holding fds across spawn).
- Mounts `--ro-bind /usr /usr` plus existing `/bin`, `/lib`, `/lib64`, then `--proc /proc --dev /dev --size 67108864 --tmpfs /tmp --unshare-all --unshare-user --disable-userns --cap-drop ALL --die-with-parent --new-session --clearenv --setenv PATH /usr/bin:/bin --setenv HOME /tmp --setenv LC_ALL C.UTF-8`, optional `--seccomp <fd>`, workspace binds, and `--chdir`.
- `probe_sandbox_capabilities` checks `openat2`, `bwrap`, `bwrap --version`, `bwrap --seccomp`, `systemd-run --user --scope`, and (when both succeed) the composed `systemd-run --user --scope ... -- bwrap ... --seccomp <fd>` invocation.
- Keeps up to `MAX_OUTPUT_BYTES` of `stdout` and `stderr` each, and discards the rest. A timeout returns `Ok(BwrapOutput { exit_code: -1, timed_out: true, .. })`, a cancellation `Err(SandboxError::Cancelled)`.

### Vendor CLI Runner (`src/cli_bwrap.rs`)

- Uses the same system mounts, isolation flags and environment rules as `run_sandboxed`, plus `--share-net`, the CLI seccomp filter, and read-only `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf` and CA certificates. `HOME` is `/home/aether` and the working directory `/work`, both empty `tmpfs` directories. Caller mounts such as the login directory go on top of them. An empty `tmpfs` can cover directories inside those mounts (`masked_dirs`), which hides what the host has there and keeps nothing of what the CLI writes. The runner creates these directories itself and refuses symlinks, because an earlier run could have left one for `bwrap` to follow.
- `files` puts read-only files of up to 4 KiB into the sandbox straight from memory (`--ro-bind-data`). Written to a directory on the host first, such as `/tmp`, they could be replaced by an agent that may write there.
- Checks everything again before every run: the executable (a regular file owned by root or the user, and writable by nobody else), the mounts, that neither overlaps `forbidden_roots`, and that `env` sets no variable such as `PATH`, `HOME` or `LD_*`.
- Defaults: `DEFAULT_CLI_TIMEOUT = 120 s`, `DEFAULT_CLI_MAX_OUTPUT_BYTES = 1 MiB` of stdout, 64 KiB of stderr, `DEFAULT_CLI_MEMORY_MAX_BYTES = 2 GiB`, `DEFAULT_CLI_MAX_PIDS = 128`, `DEFAULT_CLI_RLIMIT_NOFILE = 1024`, `DEFAULT_CLI_RLIMIT_FSIZE = 64 MiB`.
- On a timeout, a cancellation or too much output, it sends `SIGTERM` to the CLI's own processes and gives them `CLI_REAP_GRACE = 2 s` to finish writing before it kills the sandbox.
- A timeout, a cancellation and truncated output are fields of `CliSandboxOutput`, not errors. An error means that the CLI did not run or its output could not be read.

### Starting and Ending a Sandbox (`src/process.rs`)

- Starts `bwrap` with an empty environment, and `systemd-run --user` with only `XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS`. `bwrap --clearenv` is not enough: PID 1 in the sandbox is `bwrap` itself, and a sandboxed program can read the environment that `bwrap` was started with in `/proc/1/environ`.
- Gives it a process group of its own, `RLIMIT_FSIZE` and `RLIMIT_NOFILE`. `RLIMIT_NPROC` is intentionally omitted because Linux counts all processes/threads per real UID across namespaces; per-sandbox PID limits come from cgroup v2 `TasksMax`.
- Learns the sandbox's PID 1 from `bwrap --info-fd` and waits for it on a pidfd, for up to 5 s. The kernel reports that exit only after everything else in the PID namespace is gone.
- Kills both the process group and PID 1. `--die-with-parent` can't be relied on: if `bwrap` is killed while it is still setting up the sandbox, PID 1 hasn't asked for that signal yet and lives on.
- If `bwrap` reported no PID 1, or PID 1 is still there after the 5 s, it runs `systemctl --user kill` and then `stop` on the sandbox's scope.
- A run is a Tokio task of its own. Dropping its future cancels it, and it cleans up in the background.
- One gap is left: if the daemon itself is killed in the few milliseconds in which `bwrap` sets up a sandbox, PID 1 can stay behind. It sleeps and never starts the program. With no daemon running, `systemctl --user kill --signal=KILL 'aether-sbx-*.scope'` removes it.

## Interface

- `SandboxError` (`src/lib.rs`): `PathEscape`, `NotFound`, `PermissionDenied`, `SizeLimitExceeded`, `NonRegularFile`, `KernelUnsupported`, `Unavailable`, `BinNotAllowed`, `Cancelled`, `Io`.
- `openat2`: `OpenHow`, `RESOLVE_NO_MAGICLINKS`, `RESOLVE_NO_SYMLINKS`, `RESOLVE_BENEATH`, `UDS_MAX_FILE_BYTES`, `SEMFS_MAX_FILE_BYTES`, `open_confined_dir`, `open_dir_path_nosymlink`, `validate_rel_path`, `read_confined_file`, `write_confined_file`, `open_regular_file_nofollow`, `read_regular_file_nofollow`, `validate_dir_0700_owned`, `ensure_private_dir_0700`, `read_owned_private_file`, `write_private_file_0600_atomic`, `open_log_file_0600_append`, `AuthDirLock`.
- `daemon_ctl`: `LockProbeStatus`, `spawn_detached_daemon`, `probe_lock_file`, `signal_verified_daemon`.
- `tty`: `is_tty_stdin`, `is_tty_stdout`, `terminal_size`, `TermiosGuard`, `read_secret_line_tty`, `read_single_key_tty`.
- `seccomp`: `SockFilter`, `SeccompMode`, `AUDIT_ARCH_X86_64`, `X32_SYSCALL_BIT`, `SECCOMP_RET_KILL_PROCESS`, `SECCOMP_RET_ERRNO_EPERM`, `SECCOMP_RET_ALLOW`, `BPF_LD_W_ABS`, `BPF_JMP_JEQ_K`, `BPF_JMP_JGE_K`, `BPF_RET_K`, `BPF_ALU_AND_K`, `OFFSET_NR`, `OFFSET_ARCH`, `OFFSET_ARGS0_LO`, `OFFSET_ARGS1_LO`, `SYS_SOCKET`, `SYS_SOCKETPAIR`, `AF_UNIX`, `SOCK_STREAM`, `SOCK_TYPE_MASK`, `DENIED_SYSCALLS`, `build_seccomp_filter`, `build_cli_seccomp_bpf`, `encode_filter_bytes`, `create_seccomp_pipe`, `create_cli_seccomp_pipe`.
- `cgroup`: `CgroupMode`, `ResourceLimits`, `DEFAULT_MAX_PIDS`, `MIN_MAX_PIDS`, `DEFAULT_MEMORY_MAX_BYTES`, `MIN_MEMORY_MAX_BYTES`, `DEFAULT_CPU_QUOTA_PERCENT`, `new_scope_unit_name`, `build_systemd_scope_args`, `probe_cgroup_v2`.
- `bwrap`: `MAX_OUTPUT_BYTES`, `TMPFS_SIZE_BYTES`, `BwrapSpec`, `BwrapOutput`, `SandboxProbe`, `build_bwrap_args`, `probe_sandbox_capabilities`, `run_sandboxed`.
- `cli_bwrap`: `CliSandboxSpec`, `CliSandboxOutput`, `BindMount`, `BindKind`, `default_cli_resource_limits`, `validate_cli_executable`, `run_cli_sandboxed`, `CLI_SYNTHETIC_HOME`, `CLI_SYNTHETIC_WORKDIR`, `CLI_REAP_GRACE`, and the `DEFAULT_CLI_*` limits.
- `resolve_systemctl_bin`: the `systemctl` that the runners use, which `aetherd` keeps agents from replacing.

## Dependencies

- Workspace: *(none)*
- External: `thiserror`, `libc`, `tokio` (`macros`, `process`, `rt`, `time`, `io-util`), `tokio-util`, `uuid`.

## Invariants

- File access fails closed if `SYS_openat2` is unavailable (`ENOSYS`).
- Subprocess execution fails closed if `bwrap` is missing, non-executable, the target binary is not allowlisted, `SeccompMode::Required` cannot build the filter, or `CgroupMode::Required` lacks `systemd-run` or `/sys/fs/cgroup/cgroup.controllers`.
- Symlinks anywhere along root, parent, leaf, bind, or workdir paths are rejected before I/O or spawn.
- The pipes that `bwrap` reads, such as the seccomp filter's, stay open until after `cmd.spawn()` completes; `FD_CLOEXEC` is cleared on those dynamic FDs only in `pre_exec`.
- Both runners return only after every process in the sandbox has exited, whichever way the run ended. So no program outlives its cancellation, and the caller of `run_cli_sandboxed` can hand the login directory to the next CLI. Dropping the future also ends the sandbox but tells nobody when it is gone, so a caller that needs to know must cancel the run and wait.
- Only `cli_bwrap.rs` passes `--share-net`. `BwrapSpec` has no option for it.

## Side Effects

- Performs Linux syscalls (`openat2`, `mkdirat`, `fstatat`, `renameat`, `unlinkat`, `fsync`, `pipe2`, `fcntl`, `setrlimit`, `access`, `flock`, `pidfd_open`, `pidfd_send_signal`, `poll`, `setpgid`, `kill`).
- `write_confined_file` creates directories (`0o700`) and temporary/target regular files (`0o600`) strictly beneath `root`.
- `run_sandboxed`, `run_cli_sandboxed` and `probe_sandbox_capabilities` spawn isolated `bwrap` (and optional `systemd-run --user --scope`) child processes. The two runners may also run `systemctl --user kill` and `stop` on their own scope.
- A vendor CLI uses the network, and writes to the directories that the caller mounted writable. `run_cli_sandboxed` creates missing `masked_dirs` in them (`0o700`).

## Verification

- Run: `cargo test -p aether-sandbox` (63 passed; requires Linux x86_64 with `SYS_openat2`, `/usr/bin/bwrap`, `/usr/bin/python3`, and a `systemd --user` session).
