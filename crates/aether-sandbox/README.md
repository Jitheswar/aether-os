# aether-sandbox

## Overview

`aether-sandbox` implements fail-closed filesystem and subprocess confinement on Linux x86_64 with no workspace dependencies. File reads and writes go through Linux `openat2` (`SYS_openat2`) to block path traversal, symlink escapes, and FIFO hangs. Subprocess execution runs inside ephemeral `bubblewrap` (`bwrap`) namespaces with nested user namespaces disabled, a pure-Rust 53-instruction x86_64 cBPF seccomp denylist, optional per-sandbox cgroup v2 resource limits via `systemd-run --user --scope`, cleared environment variables, bounded output draining, and cooperative cancellation. It is also used by `aether-cli` for `aether doctor` host probing.

## File Map

| File | Responsibility |
| :--- | :--- |
| `src/lib.rs` | Declares `bwrap`, `cgroup`, `openat2`, `seccomp`; re-exports `probe_sandbox_capabilities`, `SandboxProbe`, `probe_cgroup_v2`, `CgroupMode`, `ResourceLimits`, `SeccompMode`; exports `SandboxError`. |
| `src/openat2.rs` | `OpenHow` syscall wrapper, `validate_rel_path`, `open_confined_dir`, `open_dir_path_nosymlink`, `read_confined_file`, and atomic `write_confined_file`. |
| `src/seccomp.rs` | Pure-Rust x86_64 cBPF seccomp program builder (`SockFilter`, 53 instructions / 424 bytes, 45 denied syscalls + non-x86_64/x32 ABI kill), `SeccompMode`, and `create_seccomp_pipe`. |
| `src/cgroup.rs` | `CgroupMode`, `ResourceLimits`, `new_scope_unit_name`, `build_systemd_scope_args`, timeout-bounded `run_probe_command_sync`, `cgroup_env_plausible`, and `probe_cgroup_v2`. |
| `src/bwrap.rs` | `BwrapSpec`, `BwrapOutput`, `SandboxProbe`, `build_bwrap_args`, composed `probe_sandbox_capabilities`, and async `run_sandboxed` with `pre_exec` rlimits/FD clearing, concurrent stdout/stderr draining, timeout, and cancellation. |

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

### x86_64 cBPF Seccomp (`src/seccomp.rs`)

- Pure-Rust 53-instruction (424-byte) `SockFilter` program:
  - Kills any non-x86_64 architecture (`arch != AUDIT_ARCH_X86_64 = 0xC000_003E`) with `SECCOMP_RET_KILL_PROCESS` (`0x8000_0000`).
  - Kills any x32 ABI / high-bit syscall (`nr >= X32_SYSCALL_BIT = 0x4000_0000`) with `SECCOMP_RET_KILL_PROCESS`.
  - Denies 45 high-risk Linux x86_64 syscalls (`DENIED_SYSCALLS`) with `SECCOMP_RET_ERRNO_EPERM` (`0x0005_0001`): `ptrace` (101), `syslog` (103), `uselib` (134), `personality` (135), `modify_ldt` (154), `pivot_root` (155), `chroot` (161), `acct` (163), `mount` (165), `umount2` (166), `swapon` (167), `swapoff` (168), `reboot` (169), `iopl` (172), `ioperm` (173), `init_module` (175), `delete_module` (176), `quotactl` (179), `kexec_load` (246), `add_key` (248), `request_key` (249), `keyctl` (250), `unshare` (272), `perf_event_open` (298), `name_to_handle_at` (303), `open_by_handle_at` (304), `setns` (308), `process_vm_readv` (310), `process_vm_writev` (311), `kcmp` (312), `finit_module` (313), `kexec_file_load` (320), `bpf` (321), `userfaultfd` (323), `io_uring_setup` (425), `io_uring_enter` (426), `io_uring_register` (427), `open_tree` (428), `move_mount` (429), `fsopen` (430), `fsconfig` (431), `fsmount` (432), `fspick` (433), `pidfd_getfd` (438), `mount_setattr` (442).
  - Allows remaining syscalls (including `openat2`) with `SECCOMP_RET_ALLOW` (`0x7FFF_0000`).
- `create_seccomp_pipe()` creates an `O_CLOEXEC` pipe via `libc::pipe2`, writes all 424 little-endian bytes, closes the write end, and returns the read end `OwnedFd`. `bwrap.rs` clears `FD_CLOEXEC` on that exact kernel-assigned raw FD in `pre_exec` (never hardcoding `dup2(..., 3)`) and passes it to `bwrap --seccomp <fd>`.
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
- `RLIMIT_NPROC` is intentionally omitted because Linux counts all processes/threads per real UID across namespaces; per-sandbox PID limits come from cgroup v2 `TasksMax`.
- Keeps the parent environment intact when invoking outer `systemd-run --user` (so it inherits `DBUS_SESSION_BUS_ADDRESS` / `XDG_RUNTIME_DIR`); `bwrap --clearenv` clears the sandbox environment.
- `probe_sandbox_capabilities` checks `openat2`, `bwrap`, `bwrap --version`, `bwrap --seccomp`, `systemd-run --user --scope`, and (when both succeed) the composed `systemd-run --user --scope ... -- bwrap ... --seccomp <fd>` invocation. Note: `probe_bwrap_version` uses `cmd.output()` without `PROBE_TIMEOUT`, and direct callers of `run_sandboxed` with `CgroupMode::Auto` use `cgroup_env_plausible`; `aetherd` resolves `Auto` once at startup via `probe_sandbox_capabilities`.
- Concurrently reads and drains `stdout`/`stderr` up to `MAX_OUTPUT_BYTES` each. Timeout kills/reaps and returns `Ok(BwrapOutput { exit_code: -1, timed_out: true, .. })`; cancellation kills/reaps and returns `Err(SandboxError::Cancelled)`.

## Interface

- `SandboxError` (`src/lib.rs`): `PathEscape`, `NotFound`, `PermissionDenied`, `SizeLimitExceeded`, `NonRegularFile`, `KernelUnsupported`, `Unavailable`, `BinNotAllowed`, `Cancelled`, `Io`.
- `openat2`: `OpenHow`, `RESOLVE_NO_MAGICLINKS`, `RESOLVE_NO_SYMLINKS`, `RESOLVE_BENEATH`, `UDS_MAX_FILE_BYTES`, `SEMFS_MAX_FILE_BYTES`, `open_confined_dir`, `open_dir_path_nosymlink`, `validate_rel_path`, `read_confined_file`, `write_confined_file`.
- `seccomp`: `SockFilter`, `SeccompMode`, `AUDIT_ARCH_X86_64`, `X32_SYSCALL_BIT`, `SECCOMP_RET_KILL_PROCESS`, `SECCOMP_RET_ERRNO_EPERM`, `SECCOMP_RET_ALLOW`, `BPF_LD_W_ABS`, `BPF_JMP_JEQ_K`, `BPF_JMP_JGE_K`, `BPF_RET_K`, `OFFSET_NR`, `OFFSET_ARCH`, `DENIED_SYSCALLS`, `build_seccomp_filter`, `encode_filter_bytes`, `create_seccomp_pipe`.
- `cgroup`: `CgroupMode`, `ResourceLimits`, `DEFAULT_MAX_PIDS`, `MIN_MAX_PIDS`, `DEFAULT_MEMORY_MAX_BYTES`, `MIN_MEMORY_MAX_BYTES`, `DEFAULT_CPU_QUOTA_PERCENT`, `new_scope_unit_name`, `build_systemd_scope_args`, `probe_cgroup_v2`.
- `bwrap`: `MAX_OUTPUT_BYTES`, `TMPFS_SIZE_BYTES`, `BwrapSpec`, `BwrapOutput`, `SandboxProbe`, `build_bwrap_args`, `probe_sandbox_capabilities`, `run_sandboxed`.

## Dependencies

- Workspace: *(none)*
- External: `thiserror`, `libc`, `tokio` (`macros`, `process`, `time`, `io-util`), `tokio-util`, `uuid`.

## Invariants

- File access fails closed if `SYS_openat2` is unavailable (`ENOSYS`).
- Subprocess execution fails closed if `bwrap` is missing, non-executable, the target binary is not allowlisted, `SeccompMode::Required` cannot build the filter, or `CgroupMode::Required` lacks `systemd-run` or `/sys/fs/cgroup/cgroup.controllers`.
- Symlinks anywhere along root, parent, leaf, bind, or workdir paths are rejected before I/O or spawn.
- The seccomp pipe `OwnedFd` stays open strictly until after `cmd.spawn()` completes; `FD_CLOEXEC` is cleared on that dynamic FD in `pre_exec`.
- `kill_on_drop(true)` and explicit `kill().await; wait().await;` prevent orphaned sandbox processes on timeout or cancellation.

## Side Effects

- Performs Linux syscalls (`openat2`, `mkdirat`, `fstatat`, `renameat`, `unlinkat`, `fsync`, `pipe2`, `fcntl`, `setrlimit`, `access`).
- `write_confined_file` creates directories (`0o700`) and temporary/target regular files (`0o600`) strictly beneath `root`.
- `run_sandboxed` and `probe_sandbox_capabilities` spawn isolated `bwrap` (and optional `systemd-run --user --scope`) child processes.

## Verification

- Run: `cargo test -p aether-sandbox` (requires Linux x86_64 with `SYS_openat2`, `/usr/bin/bwrap`, and optionally `systemd --user` for cgroup v2 tests).
