# aether-sandbox

## Overview

`aether-sandbox` implements fail-closed filesystem and subprocess confinement on Linux x86_64 with no workspace dependencies. File reads and writes go through Linux `openat2` (`SYS_openat2`) to block path traversal, symlink escapes, and FIFO hangs; subprocess execution runs inside ephemeral `bubblewrap` (`bwrap`) namespaces with cleared environment variables, bounded output draining, and cooperative cancellation.

## File Map

| File | Responsibility |
| :--- | :--- |
| `src/lib.rs` | Declares `bwrap` and `openat2` modules and exports `SandboxError`. |
| `src/openat2.rs` | `OpenHow` syscall wrapper, `validate_rel_path`, `open_confined_dir`, `open_dir_path_nosymlink`, `read_confined_file`, and atomic `write_confined_file`. |
| `src/bwrap.rs` | `BwrapSpec`, `BwrapOutput`, `build_bwrap_args`, and async `run_sandboxed` runner with `pre_exec` rlimits, concurrent stdout/stderr draining, timeout, and cancellation. |

## Confinement Rules

### `openat2` Confined File I/O (`src/openat2.rs`)

- Resolve flags: `RESOLVE_NO_MAGICLINKS = 0x02`, `RESOLVE_NO_SYMLINKS = 0x04`, `RESOLVE_BENEATH = 0x08`.
- Size constants: `UDS_MAX_FILE_BYTES = 786_432` (768 KiB) and `SEMFS_MAX_FILE_BYTES = 4_194_304` (4 MiB).
- `validate_rel_path` rejects empty strings, NUL bytes, absolute paths, `..` components, and paths resolving to `.`.
- `open_confined_dir` opens the root directory with `O_RDONLY | O_DIRECTORY | O_CLOEXEC` and `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`.
- **Verified Linux 7.3 `O_NOFOLLOW` note**: `O_NOFOLLOW` is intentionally omitted when opening directories with `O_DIRECTORY` in `open_confined_dir` and parent-directory traversal in `write_confined_file`. On Linux 7.3, combining `O_NOFOLLOW` with `O_DIRECTORY` causes the kernel to report `ENOTDIR` instead of `ELOOP` on symlinked directories. Relying on `RESOLVE_NO_SYMLINKS` rejects symlinks at every path component with `ELOOP`, which maps consistently to `SandboxError::PathEscape`.
- `read_confined_file` opens the leaf under the root dirfd with `O_RDONLY | O_CLOEXEC | O_NONBLOCK` and `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, verifies `metadata().is_file()` before reading (preventing hangs on FIFOs), and reads at most `max_bytes + 1` bytes to detect oversize files.
- `write_confined_file` creates missing parent directories with mode `0o700`, checks any existing leaf via `fstatat(..., AT_SYMLINK_NOFOLLOW)` (rejecting symlinks with `PathEscape` and non-regular files with `NonRegularFile`), writes to `.aether-tmp-<uuid>` opened with `O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NONBLOCK` (mode `0o600`), calls `sync_data()`, renames into place with `renameat`, and calls `fsync` on the parent dirfd. Any error unlinks the temporary file.
- Errno mapping: `EXDEV`/`ELOOP` -> `PathEscape`, `ENOENT` -> `NotFound`, `EACCES`/`EPERM` -> `PermissionDenied`, `ENOSYS` -> `KernelUnsupported`, `EISDIR`/`ENOTDIR` -> `NonRegularFile`. Never falls back to `std::fs`.

### `bubblewrap` Subprocess Runner (`src/bwrap.rs`)

- Constants: `MAX_OUTPUT_BYTES = 262_144` (256 KiB per stream) and `TMPFS_SIZE_BYTES = 67_108_864` (64 MiB `/tmp`).
- Verifies `spec.bwrap_bin` is an executable file (`SandboxError::Unavailable` otherwise) and `spec.bin` appears in `spec.allowed_bins` (`SandboxError::BinNotAllowed` otherwise).
- Opens every path in `ro_binds`, `rw_binds`, and `workdir` via `open_dir_path_nosymlink` before spawning `bwrap`, holding the fds across spawn to block symlink substitution.
- Mounts `--ro-bind /usr /usr` plus existing directories among `/bin`, `/lib`, `/lib64`, followed by `--proc /proc --dev /dev --size 67108864 --tmpfs /tmp --unshare-all --cap-drop ALL --die-with-parent --new-session --clearenv --setenv PATH /usr/bin:/bin --setenv HOME /tmp --setenv LC_ALL C.UTF-8`, then workspace `--ro-bind`/`--bind` entries and `--chdir`.
- `pre_exec` sets `RLIMIT_FSIZE = 67_108_864` (64 MiB) and `RLIMIT_NOFILE = 256`.
- **Verified Linux 7.3 `RLIMIT_NPROC` note**: `RLIMIT_NPROC` is intentionally omitted in `pre_exec`. On Linux 7.3, `RLIMIT_NPROC` counts all host processes and threads owned by the real UID across PID/user namespaces, so setting a low limit causes `bwrap`'s `clone()` to fail with `EAGAIN` on desktop hosts. Per-sandbox PID limits require cgroup v2 `pids.max` (deferred past v0.1).
- Reads `stdout` and `stderr` concurrently with `read_capped`, keeping up to `MAX_OUTPUT_BYTES` per stream while draining remaining bytes to EOF so pipes do not deadlock.
- On timeout, kills and reaps the child and returns `Ok(BwrapOutput { exit_code: -1, timed_out: true, .. })`. On `CancellationToken` firing, kills and reaps the child and returns `Err(SandboxError::Cancelled)`.

## Interface

- `SandboxError` (`src/lib.rs`): `PathEscape`, `NotFound`, `PermissionDenied`, `SizeLimitExceeded`, `NonRegularFile`, `KernelUnsupported`, `Unavailable`, `BinNotAllowed`, `Cancelled`, `Io`.
- `openat2` (`src/openat2.rs`): `OpenHow`, `RESOLVE_NO_MAGICLINKS`, `RESOLVE_NO_SYMLINKS`, `RESOLVE_BENEATH`, `UDS_MAX_FILE_BYTES`, `SEMFS_MAX_FILE_BYTES`, `open_confined_dir`, `open_dir_path_nosymlink`, `validate_rel_path`, `read_confined_file`, `write_confined_file`.
- `bwrap` (`src/bwrap.rs`): `MAX_OUTPUT_BYTES`, `TMPFS_SIZE_BYTES`, `BwrapSpec`, `BwrapOutput`, `build_bwrap_args`, `run_sandboxed`.

## Invariants

- File access fails closed if `SYS_openat2` is unavailable (`ENOSYS`).
- Subprocess execution fails closed if `bwrap` is missing, non-executable, or the target binary is not allowlisted.
- Symlinks anywhere along the root, parent, or leaf path are rejected before reading, writing, or binding.
- `kill_on_drop(true)` and explicit `child.kill().await; child.wait().await;` prevent orphaned sandbox processes on timeout or cancellation.

## Side Effects

- `openat2` performs Linux syscalls (`openat2`, `mkdirat`, `fstatat`, `renameat`, `unlinkat`, `fsync`).
- `write_confined_file` creates directories (`0o700`) and temporary/target regular files (`0o600`) strictly beneath `root`.
- `run_sandboxed` spawns an isolated child process via `bwrap` and applies `setrlimit` in `pre_exec`.

## Verification

- Run: `cargo test -p aether-sandbox` (requires Linux with `SYS_openat2` and unprivileged `/usr/bin/bwrap`).
