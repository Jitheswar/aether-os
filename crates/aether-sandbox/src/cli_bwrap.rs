use std::ffi::{CString, OsString};
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Component, Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::{Duration, Instant};

use tokio::io::AsyncWriteExt;
use tokio::process::{Child, Command};
use tokio_util::sync::CancellationToken;

use crate::bwrap::{
    apply_pre_exec, build_outer_command, is_executable_file, push_isolation_flags,
    push_system_ro_binds_and_mounts, read_capped, should_use_cgroup,
};
use crate::cgroup::{CgroupMode, ResourceLimits};
use crate::openat2::{create_dirs_beneath, open_confined_dir, open_regular_file_nofollow};
use crate::seccomp::{create_cli_seccomp_pipe, SeccompMode};
use crate::SandboxError;

/// Default wall-clock timeout for a CLI inference subprocess (120 s).
pub const DEFAULT_CLI_TIMEOUT: Duration = Duration::from_secs(120);
/// Default cap on captured CLI stdout bytes (1 MiB).
pub const DEFAULT_CLI_MAX_OUTPUT_BYTES: usize = 1_048_576;
/// Cap on captured CLI stderr bytes (64 KiB); excess is drained and discarded.
pub const DEFAULT_CLI_STDERR_BYTES: usize = 65_536;
/// Default `RLIMIT_NOFILE` applied in `pre_exec` for CLI sandboxes.
pub const DEFAULT_CLI_RLIMIT_NOFILE: u64 = 1024;
/// Default `RLIMIT_FSIZE` applied in `pre_exec` for CLI sandboxes (64 MiB).
pub const DEFAULT_CLI_RLIMIT_FSIZE: u64 = 67_108_864;
/// Default cgroup v2 `MemoryMax` for CLI sandboxes (2 GiB).
pub const DEFAULT_CLI_MEMORY_MAX_BYTES: u64 = 2_147_483_648;
/// Default cgroup v2 `TasksMax` for CLI sandboxes.
pub const DEFAULT_CLI_MAX_PIDS: u32 = 128;
/// Default `tmpfs` size for `/tmp`, `/home/aether`, and `/work` (64 MiB).
pub const DEFAULT_CLI_TMPFS_SIZE_BYTES: u64 = 67_108_864;
/// Synthetic `$HOME` inside the CLI sandbox.
pub const CLI_SYNTHETIC_HOME: &str = "/home/aether";
/// Synthetic working directory inside the CLI sandbox.
pub const CLI_SYNTHETIC_WORKDIR: &str = "/work";
/// Grace period between `SIGTERM` and `SIGKILL` when terminating a CLI sandbox.
pub const CLI_REAP_GRACE: Duration = Duration::from_secs(2);
/// Bound on waiting for a killed sandbox to be gone, and on `systemctl --user kill`.
const CLI_GONE_TIMEOUT: Duration = Duration::from_secs(5);
/// How often to check whether the sandbox is gone. It normally is within a millisecond.
const CLI_GONE_POLL_INTERVAL: Duration = Duration::from_millis(1);

const SYSTEM_BIN_ROOTS: &[&str] = &["/usr", "/bin", "/lib", "/lib64"];
const ETC_RO_FILES: &[&str] = &["/etc/resolv.conf", "/etc/hosts", "/etc/nsswitch.conf"];
const ETC_RO_DIRS: &[&str] = &["/etc/ssl", "/etc/ca-certificates", "/etc/pki"];

/// Kind of bind mount source validated before spawning a CLI sandbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindKind {
    Dir,
    File,
}

/// Bind mount mapped from host `src` to sandbox-internal `dst` (`src != dst` supported).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindMount {
    pub src: PathBuf,
    pub dst: PathBuf,
    pub writable: bool,
    pub kind: BindKind,
}

/// Default cgroup v2 `ResourceLimits` for CLI inference sandboxes (2 GiB, `TasksMax = 128`).
pub fn default_cli_resource_limits() -> ResourceLimits {
    ResourceLimits {
        max_pids: DEFAULT_CLI_MAX_PIDS,
        memory_max_bytes: DEFAULT_CLI_MEMORY_MAX_BYTES,
        cpu_quota_percent: None,
    }
}

/// Specification for running an unmodified vendor CLI inside a dedicated
/// bubblewrap sandbox with `--share-net` and `AF_UNIX`-blocking seccomp.
///
/// Never used for agent `Exec` (which stays on `BwrapSpec` / `run_sandboxed`).
#[derive(Debug, Clone)]
pub struct CliSandboxSpec {
    pub bwrap_bin: PathBuf,
    pub systemd_run_bin: PathBuf,
    /// Absolute executable path on the host.
    pub bin: PathBuf,
    pub args: Vec<String>,
    /// Allowlisted environment variables (checked against denylist).
    pub env: Vec<(String, String)>,
    pub binds: Vec<BindMount>,
    /// Sandbox-internal `tmpfs` directories (e.g. `/home/aether`, `/work`).
    pub tmpfs_dirs: Vec<PathBuf>,
    /// Directories inside `binds` that an empty `tmpfs` covers. The CLI doesn't see what the
    /// host keeps there, and leaves nothing behind.
    pub masked_dirs: Vec<PathBuf>,
    /// Sandbox-internal working directory (e.g. `/work`).
    pub workdir: PathBuf,
    pub stdin: Option<Vec<u8>>,
    pub timeout: Duration,
    pub max_output_bytes: usize,
    pub rlimit_nofile: u64,
    pub rlimit_fsize: u64,
    pub tmpfs_size_bytes: u64,
    pub seccomp_mode: SeccompMode,
    pub cgroup_mode: CgroupMode,
    pub resource_limits: ResourceLimits,
    /// Host directories that executables and bind sources must never overlap (e.g. `state_dir`).
    pub forbidden_roots: Vec<PathBuf>,
}

impl Default for CliSandboxSpec {
    fn default() -> Self {
        Self {
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
            systemd_run_bin: PathBuf::from("/usr/bin/systemd-run"),
            bin: PathBuf::new(),
            args: Vec::new(),
            env: Vec::new(),
            binds: Vec::new(),
            tmpfs_dirs: vec![
                PathBuf::from(CLI_SYNTHETIC_HOME),
                PathBuf::from(CLI_SYNTHETIC_WORKDIR),
            ],
            masked_dirs: Vec::new(),
            workdir: PathBuf::from(CLI_SYNTHETIC_WORKDIR),
            stdin: None,
            timeout: DEFAULT_CLI_TIMEOUT,
            max_output_bytes: DEFAULT_CLI_MAX_OUTPUT_BYTES,
            rlimit_nofile: DEFAULT_CLI_RLIMIT_NOFILE,
            rlimit_fsize: DEFAULT_CLI_RLIMIT_FSIZE,
            tmpfs_size_bytes: DEFAULT_CLI_TMPFS_SIZE_BYTES,
            seccomp_mode: SeccompMode::default(),
            cgroup_mode: CgroupMode::default(),
            resource_limits: default_cli_resource_limits(),
            forbidden_roots: Vec::new(),
        }
    }
}

/// Raw outcome returned by `run_cli_sandboxed` after the child and scope (or
/// process group) have been reaped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliSandboxOutput {
    pub exit_code: i32,
    pub signal: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub scope_unit: Option<String>,
}

/// PID 1 of a running sandbox, as seen from the host.
///
/// When it exits, the kernel kills everything else in its PID namespace and waits for it
/// before reporting the exit. So once it is gone, so is the whole sandbox.
struct SandboxInit {
    pid: i32,
    /// `None` if the process had already exited.
    pidfd: Option<OwnedFd>,
}

impl SandboxInit {
    fn open(pid: i32) -> Option<Self> {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if fd >= 0 {
            let pidfd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
            return Some(Self {
                pid,
                pidfd: Some(pidfd),
            });
        }
        let exited = std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
        exited.then_some(Self { pid, pidfd: None })
    }

    /// Sends `SIGTERM` to every process the CLI runs as. Returns `false` if there are none.
    fn request_exit(&self) -> bool {
        if self.pidfd.is_none() {
            return false;
        }
        let pids = descendants(self.pid);
        for pid in &pids {
            unsafe {
                libc::kill(*pid, libc::SIGTERM);
            }
        }
        !pids.is_empty()
    }

    fn has_exited(&self) -> bool {
        let Some(pidfd) = &self.pidfd else {
            return true;
        };
        let mut poll_fd = libc::pollfd {
            fd: pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        unsafe { libc::poll(&mut poll_fd, 1, 0) == 1 }
    }

    /// Returns `false` if it is still running after [`CLI_GONE_TIMEOUT`].
    async fn wait_for_exit(&self) -> bool {
        let deadline = Instant::now() + CLI_GONE_TIMEOUT;
        while !self.has_exited() {
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(CLI_GONE_POLL_INTERVAL).await;
        }
        true
    }
}

/// Lists every process below `root`, without `root` itself.
fn descendants(root: i32) -> Vec<i32> {
    let mut found = Vec::new();
    let mut unvisited = vec![root];
    while let Some(pid) = unvisited.pop() {
        let Ok(threads) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
            continue;
        };
        for thread in threads.flatten() {
            let children =
                std::fs::read_to_string(thread.path().join("children")).unwrap_or_default();
            for child in children.split_whitespace().filter_map(|c| c.parse().ok()) {
                found.push(child);
                unvisited.push(child);
            }
        }
    }
    found
}

/// Reads the pid out of the JSON that `bwrap --info-fd` writes: `{ "child-pid": 1234, … }`.
fn parse_child_pid(info: &str) -> Option<i32> {
    let value = info.split_once("\"child-pid\":")?.1.trim_start();
    let end = value.find(|c: char| !c.is_ascii_digit())?;
    value[..end].parse().ok().filter(|pid| *pid > 1)
}

/// Reaps one CLI sandbox: the outer `bwrap`, and the systemd scope or process group it is in.
///
/// [`Self::terminate_and_reap`] and [`Self::wait_until_gone`] return only when no process is
/// left in the sandbox, because the caller then lets the next CLI use the same `auth_home`.
/// Dropping the guard before that kills the sandbox but can't wait for it: blocking in `drop`
/// would block a Tokio worker thread.
struct ChildScopeGuard {
    child: Child,
    /// Read end of the non-blocking `--info-fd` pipe.
    info_pipe: File,
    scope_unit: Option<String>,
    pgid: Option<i32>,
    systemctl_bin: PathBuf,
}

impl ChildScopeGuard {
    /// Finds the sandbox's PID 1. `None` if `bwrap` never got as far as creating it.
    fn sandbox_init(&mut self) -> Option<SandboxInit> {
        // `bwrap` writes the whole report before it starts the CLI, and reading past it fails
        // with `WouldBlock`, which leaves what was read in `info`.
        let mut info = Vec::new();
        let _ = self.info_pipe.read_to_end(&mut info);
        parse_child_pid(&String::from_utf8_lossy(&info)).and_then(SandboxInit::open)
    }

    /// Ends the run early: asks the CLI to exit, gives it [`CLI_REAP_GRACE`] to finish writing
    /// to `auth_home`, then kills it. Returns once the sandbox is gone.
    async fn terminate_and_reap(&mut self) -> Option<ExitStatus> {
        let init = self.sandbox_init();
        let mut status = None;
        // A signal to `bwrap` would skip the grace period: it exits at once, and
        // `--die-with-parent` then kills the CLI.
        if init.as_ref().is_some_and(SandboxInit::request_exit) {
            if let Ok(Ok(st)) = tokio::time::timeout(CLI_REAP_GRACE, self.child.wait()).await {
                status = Some(st);
            }
        }
        if status.is_none() {
            self.kill_now();
            status = self.child.wait().await.ok();
        }
        self.wait_until_gone(init).await;
        status
    }

    /// Waits until the rest of the sandbox is gone, after the outer `bwrap` was reaped.
    async fn wait_until_gone(&mut self, init: Option<SandboxInit>) {
        let gone = match init {
            Some(init) => init.wait_for_exit().await,
            None => false,
        };
        if !gone {
            self.kill_scope().await;
        }
    }

    /// Kills whatever is left in the systemd scope. Not `stop`, whose `SIGTERM` has no effect
    /// on the PID 1 of a sandbox that `bwrap` had not finished setting up.
    async fn kill_scope(&mut self) {
        let Some(unit) = self.scope_unit.take() else {
            return;
        };
        // Without the suffix, `systemctl` would look for a `.service`.
        let scope = format!("{unit}.scope");
        let mut cmd = Command::new(&self.systemctl_bin);
        cmd.args(["--user", "kill", "--signal=SIGKILL", &scope])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        let _ = tokio::time::timeout(CLI_GONE_TIMEOUT, cmd.status()).await;
    }

    fn kill_now(&mut self) {
        // No id means the child was reaped, and its process group id may belong to others now.
        if self.child.id().is_none() {
            return;
        }
        if let Some(pgid) = self.pgid {
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
        let _ = self.child.start_kill();
    }
}

impl Drop for ChildScopeGuard {
    fn drop(&mut self) {
        self.kill_now();
    }
}

fn resolve_systemctl_bin(systemd_run_bin: &Path) -> PathBuf {
    if let Some(parent) = systemd_run_bin.parent() {
        let sibling = parent.join("systemctl");
        if is_executable_file(&sibling) {
            return sibling;
        }
    }
    PathBuf::from("/usr/bin/systemctl")
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

fn check_disjoint_from_forbidden(
    candidate: &Path,
    forbidden_roots: &[PathBuf],
    label: &str,
) -> Result<(), SandboxError> {
    for root in forbidden_roots {
        if paths_overlap(candidate, root) {
            return Err(SandboxError::PathEscape(format!(
                "{label} overlaps forbidden root"
            )));
        }
        if let Ok(canon_root) = std::fs::canonicalize(root) {
            if paths_overlap(candidate, &canon_root) {
                return Err(SandboxError::PathEscape(format!(
                    "{label} overlaps forbidden root"
                )));
            }
        }
    }
    Ok(())
}

fn validate_sandbox_internal_path(path: &Path, label: &str) -> Result<(), SandboxError> {
    if path.as_os_str().is_empty() {
        return Err(SandboxError::PathEscape(format!("{label} is empty")));
    }
    if path.as_os_str().as_bytes().contains(&0) {
        return Err(SandboxError::PathEscape(format!(
            "{label} contains NUL byte"
        )));
    }
    if !path.is_absolute() {
        return Err(SandboxError::PathEscape(format!(
            "{label} must be absolute"
        )));
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)))
    {
        return Err(SandboxError::PathEscape(format!(
            "{label} must not contain '..'"
        )));
    }
    Ok(())
}

fn is_denied_env_key(key: &str) -> bool {
    key.starts_with("LD_")
        || matches!(
            key,
            "PATH" | "HOME" | "LC_ALL" | "NODE_OPTIONS" | "PYTHONPATH"
        )
}

fn validate_env(env: &[(String, String)]) -> Result<(), SandboxError> {
    for (k, v) in env {
        if k.is_empty() || k.contains('=') || k.contains('\0') {
            return Err(SandboxError::PermissionDenied(
                "invalid environment variable key".to_string(),
            ));
        }
        if v.contains('\0') {
            return Err(SandboxError::PermissionDenied(
                "invalid environment variable value".to_string(),
            ));
        }
        if is_denied_env_key(k) {
            return Err(SandboxError::PermissionDenied(format!(
                "environment variable key '{k}' is denied in CLI sandbox"
            )));
        }
    }
    Ok(())
}

/// Validates and opens a CLI executable on the host:
/// - Must be absolute (no NUL bytes)
/// - Canonicalized cleanly (no symlink loops; resolved path disjoint from `forbidden_roots`)
/// - Opened with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` + `fstat` confirming `S_ISREG`
/// - Executable (`mode & 0o111 != 0` and `access(X_OK) == 0`)
/// - Owned by `uid == 0 || uid == euid`
/// - Neither group- nor world-writable (`mode & 0o022 == 0`)
pub fn validate_cli_executable(
    bin: &Path,
    forbidden_roots: &[PathBuf],
) -> Result<(PathBuf, OwnedFd), SandboxError> {
    if bin.as_os_str().is_empty() {
        return Err(SandboxError::BinNotAllowed(
            "CLI binary path is empty".to_string(),
        ));
    }
    if bin.as_os_str().as_bytes().contains(&0) {
        return Err(SandboxError::BinNotAllowed(
            "CLI binary path contains NUL byte".to_string(),
        ));
    }
    if !bin.is_absolute() {
        return Err(SandboxError::BinNotAllowed(
            "CLI binary path must be absolute".to_string(),
        ));
    }

    let canon = std::fs::canonicalize(bin).map_err(|e| match e.raw_os_error() {
        Some(libc::ELOOP) => SandboxError::PathEscape("CLI binary symlink loop".to_string()),
        Some(libc::ENOENT) => SandboxError::NotFound("CLI binary not found".to_string()),
        _ => SandboxError::BinNotAllowed(format!("cannot resolve CLI binary: {e}")),
    })?;

    check_disjoint_from_forbidden(&canon, forbidden_roots, "CLI binary")?;

    let (fd, st) = open_regular_file_nofollow(&canon)?;
    if (st.st_mode & 0o111) == 0 {
        return Err(SandboxError::BinNotAllowed(
            "CLI binary is not executable".to_string(),
        ));
    }
    let c_canon = CString::new(canon.as_os_str().as_bytes())
        .map_err(|_| SandboxError::BinNotAllowed("CLI binary path contains NUL".to_string()))?;
    if unsafe { libc::access(c_canon.as_ptr(), libc::X_OK) } != 0 {
        return Err(SandboxError::BinNotAllowed(
            "CLI binary is not executable by current user".to_string(),
        ));
    }

    let euid = unsafe { libc::geteuid() };
    if st.st_uid != 0 && st.st_uid != euid {
        return Err(SandboxError::BinNotAllowed(format!(
            "CLI binary owned by uid {}, expected 0 or {euid}",
            st.st_uid
        )));
    }
    let perm = st.st_mode & 0o777;
    if (perm & 0o022) != 0 {
        return Err(SandboxError::BinNotAllowed(format!(
            "CLI binary has insecure writable mode {perm:o} (group/world writable forbidden)"
        )));
    }

    Ok((canon, fd))
}

fn validate_and_open_bind(
    mount: &BindMount,
    forbidden_roots: &[PathBuf],
) -> Result<OwnedFd, SandboxError> {
    if !mount.src.is_absolute() || mount.src.as_os_str().as_bytes().contains(&0) {
        return Err(SandboxError::PathEscape(
            "bind mount src must be an absolute path".to_string(),
        ));
    }
    validate_sandbox_internal_path(&mount.dst, "bind dst")?;
    check_disjoint_from_forbidden(&mount.src, forbidden_roots, "bind src")?;

    let fd = match mount.kind {
        BindKind::Dir => open_confined_dir(&mount.src)?,
        BindKind::File => open_regular_file_nofollow(&mount.src)?.0,
    };

    if let Ok(canon_src) = std::fs::canonicalize(&mount.src) {
        check_disjoint_from_forbidden(&canon_src, forbidden_roots, "bind src")?;
    }
    Ok(fd)
}

/// Creates the directories that `masked_dirs` covers, without following symlinks.
///
/// `bwrap` would create them too. But the CLI can write to their parent, so an earlier run may
/// have put a symlink in the way, and `bwrap` still has access to all of the host's files then.
fn create_masked_dirs(spec: &CliSandboxSpec) -> Result<(), SandboxError> {
    for dir in &spec.masked_dirs {
        let covered = spec.binds.iter().find_map(|bind| {
            let rel = dir.strip_prefix(&bind.dst).ok()?;
            Some((&bind.src, rel))
        });
        let Some((src, rel)) = covered else {
            return Err(SandboxError::PathEscape(
                "masked_dir is not inside a bind".to_string(),
            ));
        };
        create_dirs_beneath(open_confined_dir(src)?, rel)?;
    }
    Ok(())
}

type EtcRoBinds = (Vec<(PathBuf, PathBuf)>, Vec<OwnedFd>);

fn collect_etc_ro_binds() -> Result<EtcRoBinds, SandboxError> {
    let mut binds = Vec::new();
    let mut fds = Vec::new();

    for path_str in ETC_RO_FILES {
        let dst = Path::new(path_str);
        match std::fs::symlink_metadata(dst) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(SandboxError::Io(format!("stat {path_str}: {e}"))),
        }
        let canon = match std::fs::canonicalize(dst) {
            Ok(p) => p,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(SandboxError::Io(format!("canonicalize {path_str}: {e}"))),
        };
        let (fd, _st) = open_regular_file_nofollow(&canon)?;
        binds.push((canon, dst.to_path_buf()));
        fds.push(fd);
    }

    for dir_str in ETC_RO_DIRS {
        let p = Path::new(dir_str);
        match std::fs::metadata(p) {
            Ok(m) if m.is_dir() => {
                binds.push((p.to_path_buf(), p.to_path_buf()));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(SandboxError::Io(format!("stat {dir_str}: {e}"))),
        }
    }

    Ok((binds, fds))
}

fn is_under_system_roots(path: &Path) -> bool {
    SYSTEM_BIN_ROOTS
        .iter()
        .any(|root| path.starts_with(Path::new(root)))
}

fn push_tmpfs_mounts(args: &mut Vec<OsString>, dirs: &[PathBuf], size_bytes: u64) {
    for dir in dirs {
        args.push(OsString::from("--size"));
        args.push(OsString::from(size_bytes.to_string()));
        args.push(OsString::from("--tmpfs"));
        args.push(dir.as_os_str().to_os_string());
    }
}

/// Builds the bubblewrap argument vector for `CliSandboxSpec`.
fn build_cli_bwrap_args(
    spec: &CliSandboxSpec,
    canon_bin: &Path,
    etc_binds: &[(PathBuf, PathBuf)],
    seccomp_fd: Option<RawFd>,
    info_fd: RawFd,
) -> Vec<OsString> {
    let mut args = Vec::new();
    push_system_ro_binds_and_mounts(&mut args, spec.tmpfs_size_bytes);

    for (src, dst) in etc_binds {
        args.push(OsString::from("--ro-bind"));
        args.push(src.as_os_str().to_os_string());
        args.push(dst.as_os_str().to_os_string());
    }

    push_tmpfs_mounts(&mut args, &spec.tmpfs_dirs, spec.tmpfs_size_bytes);

    push_isolation_flags(&mut args, true, CLI_SYNTHETIC_HOME, seccomp_fd);
    args.push(OsString::from("--info-fd"));
    args.push(OsString::from(info_fd.to_string()));

    for (k, v) in &spec.env {
        args.push(OsString::from("--setenv"));
        args.push(OsString::from(k));
        args.push(OsString::from(v));
    }

    // Place caller binds AFTER --tmpfs so auth_home mounts cleanly onto synthetic
    // /home/aether without creating host mountpoint stubs.
    for m in &spec.binds {
        args.push(OsString::from(if m.writable {
            "--bind"
        } else {
            "--ro-bind"
        }));
        args.push(m.src.as_os_str().to_os_string());
        args.push(m.dst.as_os_str().to_os_string());
    }
    push_tmpfs_mounts(&mut args, &spec.masked_dirs, spec.tmpfs_size_bytes);

    // Mount standalone executables outside /usr, /bin, /lib, /lib64 (e.g. test mocks under /tmp).
    if !is_under_system_roots(canon_bin) {
        args.push(OsString::from("--ro-bind"));
        args.push(canon_bin.as_os_str().to_os_string());
        args.push(canon_bin.as_os_str().to_os_string());
    }

    args.push(OsString::from("--chdir"));
    args.push(spec.workdir.as_os_str().to_os_string());
    args.push(OsString::from("--"));
    args.push(canon_bin.as_os_str().to_os_string());
    for a in &spec.args {
        args.push(OsString::from(a));
    }
    args
}

/// Creates the pipe for `bwrap --info-fd`. Both ends are non-blocking.
fn create_info_pipe() -> Result<(File, OwnedFd), SandboxError> {
    let mut fds = [0 as RawFd; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
        let err = std::io::Error::last_os_error();
        return Err(SandboxError::Io(format!("pipe2 for bwrap info: {err}")));
    }
    let read_end = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write_end = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((File::from(read_end), write_end))
}

/// Why [`run_cli_sandboxed`] stopped waiting for the CLI.
enum Ended {
    Exited(ExitStatus),
    TimedOut,
    Cancelled,
    StdoutTruncated,
    Failed(std::io::Error),
}

/// Runs a vendor CLI executable inside the dedicated `--share-net` +
/// `AF_UNIX`-blocking bubblewrap sandbox with full validation, concurrent stdin
/// piping, and capped output draining.
///
/// Once the CLI was started, this returns only after every process in the sandbox has exited,
/// whether the run succeeded, failed, timed out or was cancelled.
pub async fn run_cli_sandboxed(
    spec: &CliSandboxSpec,
    cancel: CancellationToken,
) -> Result<CliSandboxOutput, SandboxError> {
    if !is_executable_file(&spec.bwrap_bin) {
        return Err(SandboxError::Unavailable(format!(
            "bwrap binary not found or not executable: {}",
            spec.bwrap_bin.display()
        )));
    }
    spec.resource_limits.validate()?;
    validate_env(&spec.env)?;
    validate_sandbox_internal_path(&spec.workdir, "workdir")?;
    for dir in &spec.tmpfs_dirs {
        validate_sandbox_internal_path(dir, "tmpfs_dir")?;
    }
    for dir in &spec.masked_dirs {
        validate_sandbox_internal_path(dir, "masked_dir")?;
    }

    let (canon_bin, _bin_fd) = validate_cli_executable(&spec.bin, &spec.forbidden_roots)?;
    let mut _validated_fds = Vec::with_capacity(spec.binds.len());
    for m in &spec.binds {
        _validated_fds.push(validate_and_open_bind(m, &spec.forbidden_roots)?);
    }

    if !is_under_system_roots(&canon_bin) {
        if spec.tmpfs_dirs.iter().any(|d| canon_bin.starts_with(d)) {
            return Err(SandboxError::BinNotAllowed(
                "CLI binary outside system roots collides with sandbox tmpfs directory".to_string(),
            ));
        }
        if spec.binds.iter().any(|b| paths_overlap(&canon_bin, &b.dst)) {
            return Err(SandboxError::BinNotAllowed(
                "CLI binary outside system roots collides with bind mount destination".to_string(),
            ));
        }
    }

    let (etc_binds, _etc_fds) = collect_etc_ro_binds()?;

    let seccomp_fd = match spec.seccomp_mode {
        SeccompMode::Required => Some(create_cli_seccomp_pipe()?),
        SeccompMode::Disabled => None,
    };
    let raw_seccomp_fd = seccomp_fd.as_ref().map(|fd| fd.as_raw_fd());
    let (info_pipe, info_write_end) = create_info_pipe()?;

    let bwrap_args = build_cli_bwrap_args(
        spec,
        &canon_bin,
        &etc_binds,
        raw_seccomp_fd,
        info_write_end.as_raw_fd(),
    );

    let use_cgroup = should_use_cgroup(spec.cgroup_mode, &spec.systemd_run_bin)?;
    create_masked_dirs(spec)?;
    let (mut cmd, scope_unit) = build_outer_command(
        use_cgroup,
        &spec.systemd_run_bin,
        &spec.bwrap_bin,
        &spec.resource_limits,
        &bwrap_args,
    );

    cmd.stdin(if spec.stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true);

    // When cgroup v2 is inactive, create a dedicated process group so that killing it also
    // covers a `bwrap` that is still setting up the sandbox.
    apply_pre_exec(
        &mut cmd,
        raw_seccomp_fd
            .into_iter()
            .chain([info_write_end.as_raw_fd()])
            .collect(),
        spec.rlimit_nofile,
        spec.rlimit_fsize,
        !use_cgroup,
    );

    let spawn_res = cmd.spawn();
    drop(seccomp_fd);
    drop(info_write_end);
    let child = spawn_res.map_err(|e| SandboxError::Io(format!("spawn cli bwrap: {e}")))?;
    let pgid = child
        .id()
        .and_then(|pid| i32::try_from(pid).ok())
        .filter(|_| !use_cgroup);
    let mut guard = ChildScopeGuard {
        child,
        info_pipe,
        scope_unit: scope_unit.clone(),
        pgid,
        systemctl_bin: resolve_systemctl_bin(&spec.systemd_run_bin),
    };

    let stdin = guard.child.stdin.take();
    let stdout = guard
        .child
        .stdout
        .take()
        .ok_or_else(|| SandboxError::Io("cli bwrap stdout pipe missing".to_string()))?;
    let stderr = guard
        .child
        .stderr
        .take()
        .ok_or_else(|| SandboxError::Io("cli bwrap stderr pipe missing".to_string()))?;

    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();
    let mut stderr_truncated = false;

    let ended = {
        let sleep = tokio::time::sleep(spec.timeout);
        tokio::pin!(sleep);
        let in_fut = async {
            if let (Some(mut pipe), Some(payload)) = (stdin, spec.stdin.as_deref()) {
                // This fails if the CLI exits without reading it all, which is up to the CLI.
                let _ = pipe.write_all(payload).await;
            }
        };
        tokio::pin!(in_fut);
        let out_fut = async {
            let mut truncated = false;
            read_capped(
                stdout,
                &mut stdout_bytes,
                &mut truncated,
                spec.max_output_bytes,
                true,
            )
            .await
            .map(|()| truncated)
        };
        tokio::pin!(out_fut);
        let err_fut = read_capped(
            stderr,
            &mut stderr_bytes,
            &mut stderr_truncated,
            DEFAULT_CLI_STDERR_BYTES,
            false,
        );
        tokio::pin!(err_fut);

        let mut in_done = false;
        let mut out_done = false;
        let mut err_done = false;
        let mut exited: Option<ExitStatus> = None;
        loop {
            if let (Some(status), true, true) = (exited, out_done, err_done) {
                break Ended::Exited(status);
            }
            tokio::select! {
                () = &mut in_fut, if !in_done => in_done = true,
                res = &mut out_fut, if !out_done => match res {
                    Ok(false) => out_done = true,
                    Ok(true) => break Ended::StdoutTruncated,
                    Err(e) => break Ended::Failed(e),
                },
                res = &mut err_fut, if !err_done => match res {
                    Ok(()) => err_done = true,
                    Err(e) => break Ended::Failed(e),
                },
                res = guard.child.wait(), if exited.is_none() => match res {
                    Ok(status) => exited = Some(status),
                    Err(e) => break Ended::Failed(e),
                },
                () = &mut sleep => break Ended::TimedOut,
                () = cancel.cancelled() => break Ended::Cancelled,
            }
        }
    };

    let status = match ended {
        Ended::Exited(status) => {
            let init = guard.sandbox_init();
            guard.wait_until_gone(init).await;
            Some(status)
        }
        _ => guard.terminate_and_reap().await,
    };
    if let Ended::Failed(e) = ended {
        return Err(SandboxError::Io(format!("cli bwrap I/O: {e}")));
    }

    let signal = status.and_then(|st| st.signal());
    let exit_code = status
        .and_then(|st| st.code())
        .or(signal.map(|s| 128 + s))
        .unwrap_or(-1);
    Ok(CliSandboxOutput {
        exit_code,
        signal,
        stdout: stdout_bytes,
        stderr: stderr_bytes,
        timed_out: matches!(ended, Ended::TimedOut),
        cancelled: matches!(ended, Ended::Cancelled),
        stdout_truncated: matches!(ended, Ended::StdoutTruncated),
        stderr_truncated,
        scope_unit,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bwrap::{probe_sandbox_capabilities, run_sandboxed, BwrapSpec};
    use std::os::unix::fs::{symlink, PermissionsExt};
    use tempfile::TempDir;

    fn write_mock_script(dir: &Path, name: &str, body: &str, mode: u32) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    #[test]
    fn env_denylist_rejects_dangerous_keys() {
        for bad in [
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "PATH",
            "HOME",
            "LC_ALL",
            "NODE_OPTIONS",
            "PYTHONPATH",
            "BAD=KEY",
            "",
        ] {
            let err = validate_env(&[(bad.to_string(), "x".to_string())]).unwrap_err();
            assert!(
                matches!(err, SandboxError::PermissionDenied(_)),
                "expected denial for {bad:?}, got {err:?}"
            );
        }
        assert!(validate_env(&[
            (
                "CLAUDE_CONFIG_DIR".to_string(),
                "/home/aether/.claude-cfg".to_string()
            ),
            ("CODEX_HOME".to_string(), "/home/aether/.codex".to_string()),
            ("DISABLE_UPDATES".to_string(), "1".to_string()),
        ])
        .is_ok());
    }

    #[test]
    fn build_cli_bwrap_args_orders_tmpfs_before_binds_and_uses_share_net() {
        let spec = CliSandboxSpec {
            bin: PathBuf::from("/usr/bin/true"),
            env: vec![("CODEX_HOME".to_string(), "/home/aether/.codex".to_string())],
            binds: vec![BindMount {
                src: PathBuf::from("/srv/auth"),
                dst: PathBuf::from("/home/aether/.codex"),
                writable: true,
                kind: BindKind::Dir,
            }],
            ..CliSandboxSpec::default()
        };
        let args = build_cli_bwrap_args(
            &spec,
            Path::new("/usr/bin/true"),
            &[(PathBuf::from("/etc/hosts"), PathBuf::from("/etc/hosts"))],
            Some(19),
            23,
        );
        let strs: Vec<String> = args
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();

        assert!(strs.contains(&"--share-net".to_string()));
        assert!(strs.contains(&"--unshare-user".to_string()));
        assert!(strs.contains(&"--disable-userns".to_string()));
        assert!(strs.contains(&"--clearenv".to_string()));
        let home_idx = strs.iter().position(|s| s == "/home/aether").unwrap();
        let bind_idx = strs.iter().position(|s| s == "--bind").unwrap();
        assert!(
            home_idx < bind_idx,
            "--tmpfs /home/aether must appear before caller --bind"
        );
        let sec_idx = strs.iter().position(|s| s == "--seccomp").unwrap();
        assert_eq!(strs.get(sec_idx + 1).map(String::as_str), Some("19"));
        let info_idx = strs.iter().position(|s| s == "--info-fd").unwrap();
        assert_eq!(strs.get(info_idx + 1).map(String::as_str), Some("23"));
    }

    #[test]
    fn executable_validation_rejects_relative_writable_and_forbidden() {
        let dir = TempDir::new().unwrap();
        let forbidden = dir.path().join("state");
        std::fs::create_dir(&forbidden).unwrap();

        // Relative path rejected.
        assert!(matches!(
            validate_cli_executable(Path::new("bin/mock"), &[]),
            Err(SandboxError::BinNotAllowed(_))
        ));

        // Group/world-writable binary rejected.
        let writable = write_mock_script(dir.path(), "w.sh", "#!/bin/sh\n", 0o775);
        assert!(matches!(
            validate_cli_executable(&writable, &[]),
            Err(SandboxError::BinNotAllowed(_))
        ));
        let world_writable = write_mock_script(dir.path(), "ww.sh", "#!/bin/sh\n", 0o757);
        assert!(matches!(
            validate_cli_executable(&world_writable, &[]),
            Err(SandboxError::BinNotAllowed(_))
        ));

        // Binary inside forbidden root rejected (including via symlink).
        let in_state = write_mock_script(&forbidden, "evil.sh", "#!/bin/sh\n", 0o700);
        let link = dir.path().join("link_evil");
        symlink(&in_state, &link).unwrap();
        assert!(matches!(
            validate_cli_executable(&link, std::slice::from_ref(&forbidden)),
            Err(SandboxError::PathEscape(_))
        ));

        // Valid 0o700 binary outside forbidden root accepted.
        let good = write_mock_script(dir.path(), "ok.sh", "#!/bin/sh\n", 0o700);
        assert!(validate_cli_executable(&good, &[forbidden]).is_ok());
    }

    #[tokio::test]
    async fn cli_sandbox_blocks_af_unix_allows_loopback_tcp_and_isolates_home_work() {
        // Bind a loopback TCP listener on the host (std::net avoids tokio `net` feature).
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept_task = std::thread::spawn(move || {
            use std::io::Write;
            let (mut sock, _) = listener.accept().unwrap();
            let _ = sock.write_all(b"tcp-pong");
        });

        let dir = TempDir::new().unwrap();
        let auth_src = dir.path().join("host_auth");
        std::fs::create_dir(&auth_src).unwrap();
        std::fs::set_permissions(&auth_src, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(auth_src.join("token.txt"), b"ok-auth").unwrap();

        let ro_file = dir.path().join("schema.json");
        std::fs::write(&ro_file, b"ro-schema-content").unwrap();

        let script = format!(
            r#"#!/usr/bin/python3
import errno, json, os, socket

def try_call(fn):
    try:
        r = fn()
        if isinstance(r, tuple):
            for x in r: x.close()
        else:
            r.close()
        return 0
    except OSError as e:
        return e.errno

af_unix_sock = try_call(lambda: socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
af_unix_pair = try_call(lambda: socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM, 0))

with socket.create_connection(("127.0.0.1", {port}), timeout=3) as s:
    tcp_msg = s.recv(64).decode()

# Verify rw bind at src!=dst works and ro file bind refuses write.
rw_val = open("/home/aether/.cfg/token.txt").read()
open("/home/aether/.cfg/wrote.txt", "w").write("written")
ro_val = open("/tmp/test-schema.json").read()
ro_write_err = try_call(lambda: open("/tmp/test-schema.json", "w"))

print(json.dumps({{
    "home": os.environ.get("HOME"),
    "cwd": os.getcwd(),
    "work_entries": os.listdir("/work"),
    "secret_leak": "SHOULD_NOT_EXIST" in os.environ,
    "custom_env": os.environ.get("AETHER_TEST_FLAG"),
    "af_unix_sock": af_unix_sock,
    "af_unix_pair": af_unix_pair,
    "tcp_msg": tcp_msg,
    "rw_val": rw_val,
    "ro_val": ro_val,
    "ro_write_err": ro_write_err,
}}))
"#
        );
        let mock = write_mock_script(dir.path(), "mock_cli.py", &script, 0o700);
        let spec = CliSandboxSpec {
            bin: mock,
            env: vec![("AETHER_TEST_FLAG".to_string(), "present".to_string())],
            binds: vec![
                BindMount {
                    src: auth_src.clone(),
                    dst: PathBuf::from("/home/aether/.cfg"),
                    writable: true,
                    kind: BindKind::Dir,
                },
                BindMount {
                    src: ro_file,
                    dst: PathBuf::from("/tmp/test-schema.json"),
                    writable: false,
                    kind: BindKind::File,
                },
            ],
            timeout: Duration::from_secs(10),
            ..CliSandboxSpec::default()
        };

        let out = run_cli_sandboxed(&spec, CancellationToken::new())
            .await
            .unwrap();
        accept_task.join().unwrap();
        assert_eq!(
            out.exit_code,
            0,
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let v: serde_json_like::Parsed = parse_simple_json(&String::from_utf8(out.stdout).unwrap());
        let eperm = libc::EPERM.to_string();
        let erofs = libc::EROFS.to_string();
        assert_eq!(v.get_str("home"), Some("/home/aether"));
        assert_eq!(v.get_str("cwd"), Some("/work"));
        assert_eq!(v.get_raw("work_entries"), Some("[]"));
        assert_eq!(v.get_raw("secret_leak"), Some("false"));
        assert_eq!(v.get_str("custom_env"), Some("present"));
        assert_eq!(v.get_raw("af_unix_sock"), Some(eperm.as_str()));
        assert_eq!(v.get_raw("af_unix_pair"), Some(eperm.as_str()));
        assert_eq!(v.get_str("tcp_msg"), Some("tcp-pong"));
        assert_eq!(v.get_str("rw_val"), Some("ok-auth"));
        assert_eq!(v.get_str("ro_val"), Some("ro-schema-content"));
        assert_eq!(v.get_raw("ro_write_err"), Some(erofs.as_str()));
        assert_eq!(
            std::fs::read_to_string(auth_src.join("wrote.txt")).unwrap(),
            "written"
        );
    }

    #[tokio::test]
    async fn agent_exec_sandbox_remains_strictly_networkless() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir(&ws).unwrap();

        let py = format!(
            "import socket\ntry:\n s=socket.create_connection(('127.0.0.1',{port}),timeout=1); print('CONNECTED')\nexcept OSError as e:\n print(f'BLOCKED:{{e.errno}}')\n"
        );
        let spec = BwrapSpec {
            allowed_bins: vec![PathBuf::from("/usr/bin/python3")],
            bin: PathBuf::from("/usr/bin/python3"),
            args: vec!["-c".to_string(), py],
            workdir: ws.clone(),
            ro_binds: vec![ws],
            timeout: Duration::from_secs(5),
            ..BwrapSpec::default()
        };
        let out = run_sandboxed(&spec, CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0, "stderr: {}", out.stderr);
        assert!(
            out.stdout.starts_with("BLOCKED:"),
            "agent Exec must stay networkless, got: {}",
            out.stdout
        );
    }

    #[tokio::test]
    async fn cli_sandbox_rejects_symlink_binds_and_env_denylist() {
        let dir = TempDir::new().unwrap();
        let real_dir = dir.path().join("real_dir");
        std::fs::create_dir(&real_dir).unwrap();
        let link_dir = dir.path().join("link_dir");
        symlink(&real_dir, &link_dir).unwrap();

        let real_file = dir.path().join("real_file");
        std::fs::write(&real_file, b"x").unwrap();
        let link_file = dir.path().join("link_file");
        symlink(&real_file, &link_file).unwrap();

        let mock = write_mock_script(dir.path(), "m.sh", "#!/bin/sh\n", 0o700);

        let dir_spec = CliSandboxSpec {
            bin: mock.clone(),
            binds: vec![BindMount {
                src: link_dir,
                dst: PathBuf::from("/home/aether/.auth"),
                writable: true,
                kind: BindKind::Dir,
            }],
            ..CliSandboxSpec::default()
        };
        assert!(matches!(
            run_cli_sandboxed(&dir_spec, CancellationToken::new()).await,
            Err(SandboxError::PathEscape(_))
        ));

        let file_spec = CliSandboxSpec {
            bin: mock.clone(),
            binds: vec![BindMount {
                src: link_file,
                dst: PathBuf::from("/tmp/s.json"),
                writable: false,
                kind: BindKind::File,
            }],
            ..CliSandboxSpec::default()
        };
        assert!(matches!(
            run_cli_sandboxed(&file_spec, CancellationToken::new()).await,
            Err(SandboxError::PathEscape(_))
        ));

        let env_spec = CliSandboxSpec {
            bin: mock,
            env: vec![("LD_PRELOAD".to_string(), "/tmp/evil.so".to_string())],
            ..CliSandboxSpec::default()
        };
        assert!(matches!(
            run_cli_sandboxed(&env_spec, CancellationToken::new()).await,
            Err(SandboxError::PermissionDenied(_))
        ));
    }

    #[tokio::test]
    async fn cli_sandbox_concurrent_large_stdin_and_stdout_truncation() {
        let dir = TempDir::new().unwrap();
        let mock = write_mock_script(
            dir.path(),
            "echo_len.py",
            "#!/usr/bin/python3\nimport sys\ndata = sys.stdin.buffer.read()\nprint(len(data))\n",
            0o700,
        );
        // 2 MiB stdin (far larger than 64 KiB Linux pipe buffer).
        let payload = vec![b'x'; 2 * 1024 * 1024];
        let spec = CliSandboxSpec {
            bin: mock,
            stdin: Some(payload.clone()),
            timeout: Duration::from_secs(10),
            ..CliSandboxSpec::default()
        };
        let out = run_cli_sandboxed(&spec, CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(
            out.exit_code,
            0,
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8(out.stdout).unwrap().trim(),
            payload.len().to_string()
        );
        assert!(!out.stdout_truncated);

        // Stdout exceeding max_output_bytes triggers truncation + termination.
        let flood = write_mock_script(
            dir.path(),
            "flood.py",
            "#!/usr/bin/python3\nimport sys, time\nchunk = b'B' * 65536\nfor _ in range(100):\n sys.stdout.buffer.write(chunk)\n sys.stdout.buffer.flush()\ntime.sleep(30)\n",
            0o700,
        );
        let trunc_spec = CliSandboxSpec {
            bin: flood,
            max_output_bytes: 16_384,
            timeout: Duration::from_secs(10),
            ..CliSandboxSpec::default()
        };
        let trunc_out = run_cli_sandboxed(&trunc_spec, CancellationToken::new())
            .await
            .unwrap();
        assert!(trunc_out.stdout_truncated);
        assert_eq!(trunc_out.stdout.len(), 16_384);
        assert!(!trunc_out.timed_out);
        assert!(!trunc_out.cancelled);
    }

    /// A spec that runs `script` with `cfg`, a new directory in `dir`, mounted writable at
    /// `/home/aether/.cfg`.
    fn spec_with_cfg_dir(
        dir: &Path,
        script: &str,
        cgroup_mode: CgroupMode,
    ) -> (CliSandboxSpec, PathBuf) {
        let cfg = dir.join("cfg");
        std::fs::create_dir(&cfg).unwrap();
        let spec = CliSandboxSpec {
            bin: write_mock_script(dir, "mock.py", script, 0o700),
            binds: vec![BindMount {
                src: cfg.clone(),
                dst: PathBuf::from("/home/aether/.cfg"),
                writable: true,
                kind: BindKind::Dir,
            }],
            cgroup_mode,
            timeout: Duration::from_secs(15),
            ..CliSandboxSpec::default()
        };
        (spec, cfg)
    }

    /// Returns a token that is cancelled once `file` exists.
    fn cancel_when_exists(file: PathBuf) -> CancellationToken {
        let cancel = CancellationToken::new();
        let trigger = cancel.clone();
        tokio::spawn(async move {
            while !file.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            trigger.cancel();
        });
        cancel
    }

    /// Asserts that nothing in the sandbox appends to `log` any more.
    async fn assert_no_longer_written(log: &Path) {
        let len = || std::fs::metadata(log).unwrap().len();
        let before = len();
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(before, len(), "a process outlived the sandbox");
    }

    #[tokio::test]
    async fn daemon_environment_is_not_readable_from_the_cli_sandbox() {
        for cgroup_mode in [CgroupMode::Disabled, CgroupMode::Required] {
            let dir = TempDir::new().unwrap();
            let (spec, _) = spec_with_cfg_dir(
                dir.path(),
                "#!/usr/bin/python3\nprint(open('/proc/1/environ').read() + open('/proc/self/environ').read(), end='')\n",
                cgroup_mode,
            );
            let out = run_cli_sandboxed(&spec, CancellationToken::new())
                .await
                .unwrap();
            assert_eq!(out.exit_code, 0);
            crate::bwrap::assert_only_sandbox_env(
                &String::from_utf8(out.stdout).unwrap(),
                cgroup_mode,
            );
        }
    }

    /// The seccomp filter allows stream pairs because nothing below works with one.
    #[tokio::test]
    async fn stream_socket_pairs_cannot_reach_the_host() {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::{SocketAddr, UnixListener};

        let dir = TempDir::new().unwrap();
        let unique = dir.path().file_name().unwrap().to_str().unwrap();
        let name = format!("aether-test-{unique}");
        let addr = SocketAddr::from_abstract_name(&name).unwrap();
        let host = UnixListener::bind_addr(&addr).unwrap();
        host.set_nonblocking(true).unwrap();
        let script = format!(
            r#"#!/usr/bin/python3
import ctypes, errno, socket
HOST = "\0{name}"
libc = ctypes.CDLL(None, use_errno=True)

def attempt(action):
    try:
        action()
        return "ok"
    except OSError as e:
        return errno.errorcode[e.errno]

def disconnect(s):
    # connect() with AF_UNSPEC, which frees a datagram socket from its peer.
    if libc.connect(s.fileno(), bytes(16), 16) != 0:
        raise OSError(ctypes.get_errno(), "connect")

def serve(s):
    s.bind("\0{name}-2")
    s.listen()

pair, other = socket.socketpair()
orphan, peer = socket.socketpair()
peer.close()
pair.sendall(b"hi")
assert other.recv(2) == b"hi"
results = []
for s in (pair, orphan):
    results.append(attempt(lambda: disconnect(s)))
    results.append(attempt(lambda: s.connect(HOST)))
    results.append(attempt(lambda: s.sendto(b"x", HOST)))
    results.append(attempt(lambda: serve(s)))
    s.close()
for kind in (socket.SOCK_DGRAM, socket.SOCK_RAW, socket.SOCK_SEQPACKET):
    results.append(attempt(lambda: socket.socketpair(socket.AF_UNIX, kind)))
results.append(attempt(lambda: socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)))
print(" ".join(results))
"#
        );
        let (spec, _) = spec_with_cfg_dir(dir.path(), &script, CgroupMode::Disabled);
        let out = run_cli_sandboxed(&spec, CancellationToken::new())
            .await
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.exit_code, 0, "{stderr}");
        assert_eq!(
            String::from_utf8(out.stdout).unwrap().trim(),
            "EINVAL EISCONN EISCONN EINVAL \
             EINVAL EISCONN EISCONN EINVAL \
             EPERM EPERM EPERM EPERM"
        );
        let err = host.accept().unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
    }

    #[tokio::test]
    async fn masked_dirs_hide_host_files_and_keep_nothing() {
        let dir = TempDir::new().unwrap();
        let (mut spec, cfg) = spec_with_cfg_dir(
            dir.path(),
            r#"#!/usr/bin/python3
import os
cfg = "/home/aether/.cfg/"
print(os.listdir(cfg + "app/chats"), os.listdir(cfg + "app/new"))
for path in ("app/chats/mine", "app/new/mine", "app/token.tmp"):
    with open(cfg + path, "w") as f:
        f.write("new")
os.rename(cfg + "app/token.tmp", cfg + "app/token")
"#,
            CgroupMode::Disabled,
        );
        std::fs::create_dir_all(cfg.join("app/chats")).unwrap();
        std::fs::write(cfg.join("app/chats/theirs"), "secret").unwrap();
        std::fs::write(cfg.join("app/token"), "old").unwrap();
        // The CLI creates the second one itself only later.
        spec.masked_dirs = ["app/chats", "app/new"]
            .map(|sub| Path::new("/home/aether/.cfg").join(sub))
            .into();

        let out = run_cli_sandboxed(&spec, CancellationToken::new())
            .await
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.exit_code, 0, "{stderr}");
        assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), "[] []");

        let names = |sub: &str| -> Vec<_> {
            let entries = std::fs::read_dir(cfg.join(sub)).unwrap();
            entries.map(|e| e.unwrap().file_name()).collect()
        };
        assert_eq!(names("app/chats"), ["theirs"]);
        assert!(names("app/new").is_empty());
        // What lies beside them is kept, even if it is replaced by a rename.
        assert_eq!(
            std::fs::read_to_string(cfg.join("app/token")).unwrap(),
            "new"
        );
    }

    #[tokio::test]
    async fn masked_dirs_refuse_symlinks_that_an_earlier_run_left() {
        let dir = TempDir::new().unwrap();
        let (mut spec, cfg) = spec_with_cfg_dir(dir.path(), "", CgroupMode::Disabled);
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        // The second is where `bwrap` has the host's files while it mounts.
        let from_bwrap = Path::new("/oldroot").join(outside.strip_prefix("/").unwrap());
        for target in [&outside, &from_bwrap] {
            symlink(target, cfg.join("app")).unwrap();
            for masked in ["/home/aether/.cfg/app/chats", "/home/aether/.cfg/app"] {
                spec.masked_dirs = vec![masked.into()];
                let out = run_cli_sandboxed(&spec, CancellationToken::new()).await;
                assert!(matches!(out, Err(SandboxError::PathEscape(_))), "{out:?}");
            }
            std::fs::remove_file(cfg.join("app")).unwrap();
        }
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);

        spec.masked_dirs = vec!["/home/aether/elsewhere".into()];
        let out = run_cli_sandboxed(&spec, CancellationToken::new()).await;
        assert!(matches!(out, Err(SandboxError::PathEscape(_))), "{out:?}");
    }

    #[tokio::test]
    async fn cancelled_cli_can_finish_writing_before_it_is_killed() {
        for cgroup_mode in [CgroupMode::Disabled, CgroupMode::Required] {
            let dir = TempDir::new().unwrap();
            let (spec, cfg) = spec_with_cfg_dir(
                dir.path(),
                r#"#!/usr/bin/python3
import signal, sys, time
def save(*_):
    time.sleep(0.3)
    open('/home/aether/.cfg/token', 'w').write('refreshed')
    sys.exit(7)
signal.signal(signal.SIGTERM, save)
open('/home/aether/.cfg/ready', 'w').close()
time.sleep(30)
"#,
                cgroup_mode,
            );
            let out = run_cli_sandboxed(&spec, cancel_when_exists(cfg.join("ready")))
                .await
                .unwrap();
            assert!(out.cancelled);
            assert_eq!(out.exit_code, 7);
            assert_eq!(
                std::fs::read_to_string(cfg.join("token")).unwrap(),
                "refreshed"
            );
        }
    }

    #[tokio::test]
    async fn cli_that_ignores_sigterm_is_killed_after_the_grace_period() {
        for cgroup_mode in [CgroupMode::Disabled, CgroupMode::Required] {
            let dir = TempDir::new().unwrap();
            let (mut spec, cfg) = spec_with_cfg_dir(
                dir.path(),
                r#"#!/usr/bin/python3
import signal, time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
while True:
    open('/home/aether/.cfg/log', 'a').write('.')
    time.sleep(0.02)
"#,
                cgroup_mode,
            );
            spec.timeout = Duration::from_millis(500);
            let started = std::time::Instant::now();
            let out = run_cli_sandboxed(&spec, CancellationToken::new())
                .await
                .unwrap();
            assert!(out.timed_out);
            assert_ne!(out.exit_code, 0);
            assert!(started.elapsed() >= spec.timeout + CLI_REAP_GRACE);
            assert_no_longer_written(&cfg.join("log")).await;
        }
    }

    #[tokio::test]
    async fn background_processes_end_with_a_cli_that_exits_normally() {
        for cgroup_mode in [CgroupMode::Disabled, CgroupMode::Required] {
            let dir = TempDir::new().unwrap();
            let (spec, cfg) = spec_with_cfg_dir(
                dir.path(),
                r#"#!/usr/bin/python3
import os, subprocess, time
subprocess.Popen(["/usr/bin/python3", "-c",
    "import time\nwhile True:\n open('/home/aether/.cfg/log','a').write('.')\n time.sleep(0.02)"],
    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
while not os.path.exists('/home/aether/.cfg/log'):
    time.sleep(0.01)
"#,
                cgroup_mode,
            );
            let out = run_cli_sandboxed(&spec, CancellationToken::new())
                .await
                .unwrap();
            assert_eq!(out.exit_code, 0);
            assert!(!out.cancelled && !out.timed_out);
            assert_no_longer_written(&cfg.join("log")).await;
        }
    }

    #[tokio::test]
    async fn scope_is_killed_when_bwrap_reported_no_sandbox() {
        let dir = TempDir::new().unwrap();
        let log = dir.path().join("log");
        let unit = crate::cgroup::new_scope_unit_name();
        let script = format!(
            "while :; do printf . >> '{}'; sleep 0.02; done & exec sleep 30",
            log.display()
        );
        let child = Command::new("/usr/bin/systemd-run")
            .args(["--user", "--scope", "--quiet", "--collect", "--unit", &unit])
            .args(["--", "/bin/sh", "-c", &script])
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        while !log.exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let (info_pipe, _) = create_info_pipe().unwrap();
        let mut guard = ChildScopeGuard {
            child,
            info_pipe,
            scope_unit: Some(unit),
            pgid: None,
            systemctl_bin: PathBuf::from("/usr/bin/systemctl"),
        };
        guard.terminate_and_reap().await;
        assert_no_longer_written(&log).await;
    }

    #[test]
    fn child_pid_is_read_from_bwrap_info() {
        let info = "{\n    \"child-pid\": 853115,\n    \"ipc-namespace\": 4026533000\n}\n";
        assert_eq!(parse_child_pid(info), Some(853115));
        // Cut short, missing, or a pid that `kill` would take for "every process".
        for bad in [
            "",
            "{\n    \"child-pid\": 8531",
            "{ \"pid\": 9 }",
            "{ \"child-pid\": 0 }",
        ] {
            assert_eq!(parse_child_pid(bad), None, "{bad:?}");
        }
    }

    #[tokio::test]
    async fn cli_sandbox_cancel_reaps_descendants() {
        let probe = probe_sandbox_capabilities(
            Path::new("/usr/bin/bwrap"),
            Path::new("/usr/bin/systemd-run"),
        );
        let dir = TempDir::new().unwrap();
        let hb_dir = dir.path().join("hb");
        std::fs::create_dir(&hb_dir).unwrap();
        std::fs::set_permissions(&hb_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let script = r#"#!/usr/bin/python3
import os, subprocess, time
subprocess.Popen(["/usr/bin/python3", "-c",
    "import time\nwhile True:\n open('/home/aether/.hb/tick','a').write('1\\n')\n time.sleep(0.05)"])
time.sleep(30)
"#;
        let mock = write_mock_script(dir.path(), "spawn_bg.py", script, 0o700);
        let cgroup_mode = if probe.cgroup_v2_available {
            CgroupMode::Required
        } else {
            CgroupMode::Disabled
        };
        let spec = CliSandboxSpec {
            bin: mock,
            binds: vec![BindMount {
                src: hb_dir.clone(),
                dst: PathBuf::from("/home/aether/.hb"),
                writable: true,
                kind: BindKind::Dir,
            }],
            cgroup_mode,
            timeout: Duration::from_secs(15),
            ..CliSandboxSpec::default()
        };

        let cancel = CancellationToken::new();
        let trigger = cancel.clone();
        let hb_file = hb_dir.join("tick");
        tokio::spawn(async move {
            while !hb_file.exists() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            tokio::time::sleep(Duration::from_millis(120)).await;
            trigger.cancel();
        });

        let out = run_cli_sandboxed(&spec, cancel).await.unwrap();
        assert!(out.cancelled);
        let count_after_reap = std::fs::read_to_string(hb_dir.join("tick")).unwrap().len();
        tokio::time::sleep(Duration::from_millis(250)).await;
        let count_later = std::fs::read_to_string(hb_dir.join("tick")).unwrap().len();
        assert_eq!(
            count_after_reap, count_later,
            "descendant kept writing heartbeats after reap"
        );
    }

    // Minimal JSON key extractor to avoid adding serde_json to aether-sandbox.
    mod serde_json_like {
        pub struct Parsed(pub std::collections::BTreeMap<String, String>);
        impl Parsed {
            pub fn get_raw(&self, k: &str) -> Option<&str> {
                self.0.get(k).map(String::as_str)
            }
            pub fn get_str(&self, k: &str) -> Option<&str> {
                self.0
                    .get(k)
                    .and_then(|v| v.strip_prefix('"')?.strip_suffix('"'))
            }
        }
    }

    fn parse_simple_json(s: &str) -> serde_json_like::Parsed {
        let trimmed = s.trim();
        let inner = trimmed
            .strip_prefix('{')
            .and_then(|x| x.strip_suffix('}'))
            .expect("expected flat JSON object");
        let mut map = std::collections::BTreeMap::new();
        for pair in inner.split(", \"") {
            let pair = pair.trim_start_matches([' ', '"']);
            let (k, v) = pair.split_once("\":").expect("expected k:v");
            map.insert(k.trim_matches('"').to_string(), v.trim().to_string());
        }
        serde_json_like::Parsed(map)
    }
}
