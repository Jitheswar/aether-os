//! The host's side of a sandbox, for both runners: it starts `bwrap`, passes on the program's
//! input and output, and leaves nothing of the sandbox running.

use std::ffi::OsString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio_util::sync::CancellationToken;

use crate::bwrap::is_executable_file;
use crate::cgroup::{build_systemd_scope_args, new_scope_unit_name, ResourceLimits};
use crate::SandboxError;

/// What `systemd-run --user` needs to reach the user's service manager.
const SYSTEMD_RUN_ENV: [&str; 2] = ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"];
/// Bound on waiting for a killed sandbox to be gone, and on each call of `systemctl`.
const GONE_TIMEOUT: Duration = Duration::from_secs(5);
/// How often to check whether the sandbox is gone. It normally is within a millisecond.
const GONE_POLL_INTERVAL: Duration = Duration::from_millis(1);
/// What a pipe always has room for. It can have more, but not for a user with many pipes, and
/// writing more than fits would wait for a reader forever.
const MAX_FILLED_PIPE_BYTES: usize = 4096;

/// How to start a sandbox.
pub(crate) struct Launch<'a> {
    pub(crate) bwrap_bin: &'a Path,
    pub(crate) bwrap_args: &'a [OsString],
    /// The file descriptors that `bwrap_args` refers to by number.
    pub(crate) fds: Vec<OwnedFd>,
    pub(crate) stdin: Stdio,
    /// Whether to start `bwrap` in a systemd scope with `resource_limits`.
    pub(crate) use_cgroup: bool,
    pub(crate) systemd_run_bin: &'a Path,
    pub(crate) resource_limits: &'a ResourceLimits,
    pub(crate) rlimit_nofile: u64,
    pub(crate) rlimit_fsize: u64,
}

/// The limits of one run.
pub(crate) struct RunLimits {
    pub(crate) timeout: Duration,
    pub(crate) max_stdout_bytes: usize,
    pub(crate) max_stderr_bytes: usize,
    /// Whether more stdout than that ends the run. Otherwise the rest is discarded.
    pub(crate) end_on_excess_stdout: bool,
    /// How long the program may take to exit after `SIGTERM` if its run ends early.
    pub(crate) grace: Duration,
}

/// Why a run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ended {
    Exited,
    TimedOut,
    Cancelled,
    ExcessStdout,
}

/// The outcome of a run.
pub(crate) struct Finished {
    pub(crate) ended: Ended,
    /// `None` if it could not be read.
    pub(crate) status: Option<ExitStatus>,
    pub(crate) stdout: Captured,
    pub(crate) stderr: Captured,
}

impl Finished {
    /// The program's exit code, or 128 plus the number of the signal that ended it.
    pub(crate) fn exit_code(&self) -> i32 {
        let code = |status: ExitStatus| status.code().or(status.signal().map(|s| 128 + s));
        self.status.and_then(code).unwrap_or(-1)
    }
}

/// What a program wrote to one of its output streams.
#[derive(Default)]
pub(crate) struct Captured {
    pub(crate) bytes: Vec<u8>,
    /// Whether there was more than `bytes`.
    pub(crate) truncated: bool,
}

impl Captured {
    /// Reads to the end of `stream`, or only until `max_bytes` are exceeded if
    /// `stop_on_excess` is set. Returns [`Self::truncated`].
    async fn read_from<R: AsyncRead + Unpin>(
        &mut self,
        mut stream: R,
        max_bytes: usize,
        stop_on_excess: bool,
    ) -> std::io::Result<bool> {
        let mut buf = [0u8; 8192];
        while !(self.truncated && stop_on_excess) {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let kept = n.min(max_bytes - self.bytes.len());
            self.bytes.extend_from_slice(&buf[..kept]);
            self.truncated |= kept < n;
        }
        Ok(self.truncated)
    }
}

/// A running sandbox: the outer `bwrap`, and everything in the sandbox.
///
/// [`Self::run`] returns only when no process is left in it. Dropping this kills the sandbox too,
/// but can't wait for it: blocking in `drop` would block a Tokio worker thread. That only
/// happens when the Tokio runtime shuts down during a run.
pub(crate) struct SandboxProcess {
    /// `bwrap`, or `systemd-run`, which turns into `bwrap` once its scope is ready. It leads a
    /// process group of its own.
    child: Child,
    /// Read end of the non-blocking `--info-fd` pipe, and what was read from it so far.
    info_pipe: File,
    info: Vec<u8>,
    init: Option<SandboxInit>,
    scope_unit: Option<String>,
    systemctl_bin: PathBuf,
}

impl SandboxProcess {
    pub(crate) fn spawn(launch: Launch<'_>) -> Result<Self, SandboxError> {
        let (info_pipe, info_write_end) = create_info_pipe()?;
        let mut bwrap_args = vec![
            OsString::from("--info-fd"),
            OsString::from(info_write_end.as_raw_fd().to_string()),
        ];
        bwrap_args.extend_from_slice(launch.bwrap_args);
        let (mut cmd, scope_unit) = build_outer_command(
            launch.use_cgroup,
            launch.systemd_run_bin,
            launch.bwrap_bin,
            launch.resource_limits,
            &bwrap_args,
        );
        cmd.stdin(launch.stdin)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let fds = launch.fds.iter().chain([&info_write_end]);
        apply_pre_exec(
            &mut cmd,
            fds.map(AsRawFd::as_raw_fd).collect(),
            launch.rlimit_nofile,
            launch.rlimit_fsize,
        );
        // `launch` and `info_write_end` keep the file descriptors open until this has returned.
        let child = cmd
            .spawn()
            .map_err(|e| SandboxError::Io(format!("spawn bwrap: {e}")))?;
        Ok(Self {
            child,
            info_pipe,
            info: Vec::new(),
            init: None,
            scope_unit,
            systemctl_bin: resolve_systemctl_bin(launch.systemd_run_bin),
        })
    }

    /// Writes `stdin` to the program and waits for it to exit, or ends the run early.
    ///
    /// Returns once every process in the sandbox has exited, whichever way the run ended. If the
    /// future is dropped, the run is cancelled, and finishes in the background.
    pub(crate) async fn run(
        self,
        stdin: Option<Vec<u8>>,
        limits: RunLimits,
        cancel: &CancellationToken,
    ) -> Result<Finished, SandboxError> {
        let cancel = cancel.child_token();
        let _cancel_on_drop = cancel.clone().drop_guard();
        tokio::spawn(self.run_to_end(stdin, limits, cancel))
            .await
            .unwrap_or_else(|e| Err(SandboxError::Io(format!("sandbox task: {e}"))))
    }

    async fn run_to_end(
        mut self,
        stdin: Option<Vec<u8>>,
        limits: RunLimits,
        cancel: CancellationToken,
    ) -> Result<Finished, SandboxError> {
        let stdin_pipe = self.child.stdin.take();
        let missing = || SandboxError::Io("bwrap output pipe missing".to_string());
        let stdout_pipe = self.child.stdout.take().ok_or_else(missing)?;
        let stderr_pipe = self.child.stderr.take().ok_or_else(missing)?;
        let mut stdout = Captured::default();
        let mut stderr = Captured::default();

        let ended = {
            let in_fut = async {
                if let (Some(mut pipe), Some(payload)) = (stdin_pipe, stdin) {
                    // This fails if the program exits without reading it all, which is up to
                    // the program.
                    let _ = pipe.write_all(&payload).await;
                }
            };
            let out_fut = stdout.read_from(
                stdout_pipe,
                limits.max_stdout_bytes,
                limits.end_on_excess_stdout,
            );
            let err_fut = stderr.read_from(stderr_pipe, limits.max_stderr_bytes, false);
            let timeout = tokio::time::sleep(limits.timeout);
            tokio::pin!(in_fut, out_fut, err_fut, timeout);

            let mut in_done = false;
            let mut out_done = false;
            let mut err_done = false;
            let mut exited = false;
            loop {
                if exited && out_done && err_done {
                    break Ok(Ended::Exited);
                }
                tokio::select! {
                    () = &mut in_fut, if !in_done => in_done = true,
                    res = &mut out_fut, if !out_done => match res {
                        Ok(true) if limits.end_on_excess_stdout => break Ok(Ended::ExcessStdout),
                        Ok(_) => out_done = true,
                        Err(e) => break Err(e),
                    },
                    res = &mut err_fut, if !err_done => match res {
                        Ok(_) => err_done = true,
                        Err(e) => break Err(e),
                    },
                    res = self.child.wait(), if !exited => match res {
                        Ok(_) => exited = true,
                        Err(e) => break Err(e),
                    },
                    () = &mut timeout => break Ok(Ended::TimedOut),
                    () = cancel.cancelled() => break Ok(Ended::Cancelled),
                }
            }
        };

        let grace = match ended {
            Ok(Ended::Exited) => Duration::ZERO,
            _ => limits.grace,
        };
        let status = self.end(grace).await;
        Ok(Finished {
            ended: ended.map_err(|e| SandboxError::Io(format!("bwrap I/O: {e}")))?,
            status,
            stdout,
            stderr,
        })
    }

    /// Ends the sandbox: asks the program to exit if it gets a `grace` period for that, then
    /// kills whatever is left. Returns once every process in the sandbox has exited.
    async fn end(&mut self, grace: Duration) -> Option<ExitStatus> {
        // A signal to `bwrap` would skip the grace period: it exits at once, and
        // `--die-with-parent` then kills the program.
        if !grace.is_zero() && self.init().is_some_and(SandboxInit::request_exit) {
            let _ = tokio::time::timeout(grace, self.child.wait()).await;
        }
        self.kill();
        let status = self.child.wait().await.ok();
        let gone = match self.init() {
            Some(init) => init.wait_for_exit().await,
            None => false,
        };
        if !gone {
            self.remove_scope().await;
        }
        status
    }

    /// Sends `SIGKILL` to every process of the sandbox.
    ///
    /// `--die-with-parent` can't be relied on for that. PID 1 of the sandbox asks for the signal
    /// only after it has left the process group of `bwrap`, and if `bwrap` is killed before, the
    /// sandbox lives on. But PID 1 can't leave the group until `bwrap` has reported its pid. So
    /// either the signal to the group reaches it, or the pid can be read.
    fn kill(&mut self) {
        // No id means that `bwrap` was reaped, and its group's number may belong to others now.
        if let Some(pid) = self.child.id() {
            unsafe {
                libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
            }
        }
        let _ = self.child.start_kill();
        if let Some(init) = self.init() {
            init.kill();
        }
    }

    /// Finds the sandbox's PID 1. `None` if `bwrap` hasn't reported it.
    fn init(&mut self) -> Option<&SandboxInit> {
        if self.init.is_none() {
            // While `bwrap` can still write, reading up to the end fails with `WouldBlock`, and
            // leaves what there was in `info`. At the real end, the report may lack its last part.
            if self.info_pipe.read_to_end(&mut self.info).is_ok() {
                self.info.push(b'\n');
            }
            let info = String::from_utf8_lossy(&self.info);
            self.init = parse_child_pid(&info).and_then(SandboxInit::open);
        }
        self.init.as_ref()
    }

    /// Kills whatever is left in the systemd scope, and removes the scope.
    async fn remove_scope(&mut self) {
        let Some(unit) = self.scope_unit.take() else {
            return;
        };
        // Without the suffix, `systemctl` would look for a `.service`.
        let scope = format!("{unit}.scope");
        // `stop` starts with `SIGTERM`, which PID 1 of a sandbox ignores while `bwrap` sets it up.
        // `kill` alone could leave an empty scope behind: if `systemd-run` is killed before its
        // scope is ready, systemd doesn't notice that nothing is left in it.
        for action in [&["kill", "--signal=SIGKILL"][..], &["stop"]] {
            let mut cmd = Command::new(&self.systemctl_bin);
            cmd.arg("--user")
                .args(action)
                .arg(&scope)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            let _ = tokio::time::timeout(GONE_TIMEOUT, cmd.status()).await;
        }
    }
}

impl Drop for SandboxProcess {
    fn drop(&mut self) {
        self.kill();
    }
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
        if fd < 0 {
            let exited = std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
            return exited.then_some(Self { pid, pidfd: None });
        }
        let pidfd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
        // After it has exited, another process can get its pid, and must not be killed for it.
        let pidfd = is_namespace_init(pid).then_some(pidfd);
        Some(Self { pid, pidfd })
    }

    /// Sends `SIGTERM` to every process the program runs as. Returns `false` if there are none.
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

    /// Kills it, and with it every process in the sandbox.
    fn kill(&self) {
        if let Some(pidfd) = &self.pidfd {
            let info = std::ptr::null::<libc::siginfo_t>();
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    pidfd.as_raw_fd(),
                    libc::SIGKILL,
                    info,
                    0,
                );
            }
        }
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

    /// Returns `false` if it is still running after [`GONE_TIMEOUT`].
    async fn wait_for_exit(&self) -> bool {
        let deadline = Instant::now() + GONE_TIMEOUT;
        while !self.has_exited() {
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(GONE_POLL_INTERVAL).await;
        }
        true
    }
}

/// Whether `pid` is PID 1 of a PID namespace inside this one.
fn is_namespace_init(pid: i32) -> bool {
    // The pids of the process in this namespace and in every one inside it down to its own.
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let pids = status.lines().find_map(|line| line.strip_prefix("NSpid:"));
    let inner = pids.unwrap_or_default().split_whitespace().skip(1);
    inner.last() == Some("1")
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

/// Creates the pipe for `bwrap --info-fd`. Both ends are non-blocking.
fn create_info_pipe() -> Result<(File, OwnedFd), SandboxError> {
    let (read_end, write_end) = create_pipe(libc::O_NONBLOCK)?;
    Ok((File::from(read_end), write_end))
}

/// Creates a pipe that holds `data`, at most [`MAX_FILLED_PIPE_BYTES`], for `bwrap` to read.
/// Like every file descriptor in [`Launch::fds`], it has `FD_CLOEXEC` set.
pub(crate) fn create_filled_pipe(data: &[u8]) -> Result<OwnedFd, SandboxError> {
    if data.len() > MAX_FILLED_PIPE_BYTES {
        return Err(SandboxError::SizeLimitExceeded {
            limit: MAX_FILLED_PIPE_BYTES,
        });
    }
    let (read_end, write_end) = create_pipe(0)?;
    File::from(write_end)
        .write_all(data)
        .map_err(|e| SandboxError::Io(format!("write pipe: {e}")))?;
    Ok(read_end)
}

fn create_pipe(flags: libc::c_int) -> Result<(OwnedFd, OwnedFd), SandboxError> {
    let mut fds = [0 as RawFd; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | flags) } != 0 {
        let err = std::io::Error::last_os_error();
        return Err(SandboxError::Io(format!("pipe2: {err}")));
    }
    let read_end = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write_end = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((read_end, write_end))
}

/// The `systemctl` next to `systemd_run_bin`, or the usual one if there is none.
pub fn resolve_systemctl_bin(systemd_run_bin: &Path) -> PathBuf {
    if let Some(parent) = systemd_run_bin.parent() {
        let sibling = parent.join("systemctl");
        if is_executable_file(&sibling) {
            return sibling;
        }
    }
    PathBuf::from("/usr/bin/systemctl")
}

/// Builds the outer `Command`: `systemd-run --user --scope` when cgroup limiting is
/// active, otherwise `bwrap` directly.
///
/// It starts with an empty environment, apart from [`SYSTEMD_RUN_ENV`] for `systemd-run`.
/// `bwrap --clearenv` is not enough: it clears the environment of the sandboxed program, but
/// PID 1 of the sandbox is `bwrap` itself, and the program can read what `bwrap` was started
/// with in `/proc/1/environ`. That would hand it the daemon's environment, API keys included.
fn build_outer_command(
    use_cgroup: bool,
    systemd_run_bin: &Path,
    bwrap_bin: &Path,
    limits: &ResourceLimits,
    bwrap_args: &[OsString],
) -> (Command, Option<String>) {
    if use_cgroup {
        let unit = new_scope_unit_name();
        let scope_args = build_systemd_scope_args(&unit, limits, bwrap_bin, bwrap_args);
        let mut c = Command::new(systemd_run_bin);
        c.args(&scope_args).env_clear();
        for key in SYSTEMD_RUN_ENV {
            if let Some(value) = std::env::var_os(key) {
                c.env(key, value);
            }
        }
        (c, Some(unit))
    } else {
        let mut c = Command::new(bwrap_bin);
        c.args(bwrap_args).env_clear();
        (c, None)
    }
}

/// Installs the `pre_exec` hook:
/// - Clears `FD_CLOEXEC` on `inherited_fds`, which `bwrap` takes by number (never
///   hardcoding `dup2(..., 3)`, avoiding collisions with Rust's exec-error pipe).
/// - Calls `setpgid(0, 0)`, so that [`SandboxProcess::kill`] can signal the process group.
/// - Applies `RLIMIT_FSIZE` and `RLIMIT_NOFILE`. `RLIMIT_NPROC` is intentionally
///   omitted because Linux counts all processes/threads per real UID across
///   namespaces, which would block `bwrap`'s `clone()` on desktop hosts.
fn apply_pre_exec(
    cmd: &mut Command,
    inherited_fds: Vec<RawFd>,
    rlimit_nofile: u64,
    rlimit_fsize: u64,
) {
    unsafe {
        cmd.pre_exec(move || {
            for &fd in &inherited_fds {
                if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            let limits: &[(libc::__rlimit_resource_t, u64)] = &[
                (libc::RLIMIT_FSIZE, rlimit_fsize),
                (libc::RLIMIT_NOFILE, rlimit_nofile),
            ];
            for &(resource, val) in limits {
                let rlim = libc::rlimit {
                    rlim_cur: val,
                    rlim_max: val,
                };
                if libc::setrlimit(resource, &rlim) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    /// A `bwrap` that drops `--die-with-parent`. If it is killed, the rest of its sandbox lives
    /// on, just as when `bwrap` is killed before PID 1 of the sandbox has asked for that signal.
    pub(crate) fn bwrap_without_die_with_parent(dir: &Path) -> PathBuf {
        let path = dir.join("bwrap");
        let script = r#"#!/bin/bash
args=()
for arg in "$@"; do [ "$arg" = --die-with-parent ] || args+=("$arg"); done
exec /usr/bin/bwrap "${args[@]}"
"#;
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        path
    }

    /// Whether any process has `arg` among its arguments.
    pub(crate) fn is_running(arg: &str) -> bool {
        std::fs::read_dir("/proc").unwrap().flatten().any(|entry| {
            let cmdline = std::fs::read(entry.path().join("cmdline")).unwrap_or_default();
            cmdline.split(|b| *b == 0).any(|a| a == arg.as_bytes())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{bwrap_without_die_with_parent, is_running};
    use super::*;
    use uuid::Uuid;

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
    async fn another_process_with_the_reported_pid_is_left_alone() {
        let mut other = Command::new("/usr/bin/sleep").arg("30").spawn().unwrap();
        let init = SandboxInit::open(other.id().unwrap() as i32).unwrap();
        assert!(!init.request_exit());
        init.kill();
        assert!(init.wait_for_exit().await, "the sandbox counts as gone");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(other.try_wait().unwrap().is_none());
        other.kill().await.unwrap();
    }

    fn scope_is_registered(unit: &str) -> bool {
        let out = std::process::Command::new("/usr/bin/systemctl")
            .args(["--user", "show", "--property=LoadState", "--value"])
            .arg(format!("{unit}.scope"))
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap().trim() != "not-found"
    }

    #[tokio::test]
    async fn scope_is_killed_when_bwrap_reported_no_sandbox() {
        let seconds = format!("60.{}", Uuid::new_v4().as_u128());
        let unit = new_scope_unit_name();
        let script = format!("sleep {seconds} & exec sleep 30");
        let child = Command::new("/usr/bin/systemd-run")
            .args(["--user", "--scope", "--quiet", "--collect", "--unit", &unit])
            .args(["--", "/bin/sh", "-c", &script])
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        while !is_running(&seconds) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let (info_pipe, _) = create_info_pipe().unwrap();
        let mut sandbox = SandboxProcess {
            child,
            info_pipe,
            info: Vec::new(),
            init: None,
            scope_unit: Some(unit.clone()),
            systemctl_bin: PathBuf::from("/usr/bin/systemctl"),
        };
        sandbox.end(Duration::ZERO).await;
        assert!(!is_running(&seconds));
        assert!(!scope_is_registered(&unit));
    }

    fn spawn_sleep(seconds: &str, bwrap_bin: &Path, use_cgroup: bool) -> SandboxProcess {
        let bwrap_args = ["--ro-bind", "/", "/", "--unshare-all", "--die-with-parent"]
            .into_iter()
            .chain(["--new-session", "--", "/usr/bin/sleep", seconds])
            .map(OsString::from)
            .collect::<Vec<_>>();
        SandboxProcess::spawn(Launch {
            bwrap_bin,
            bwrap_args: &bwrap_args,
            fds: Vec::new(),
            stdin: Stdio::null(),
            use_cgroup,
            systemd_run_bin: Path::new("/usr/bin/systemd-run"),
            resource_limits: &ResourceLimits::default(),
            rlimit_nofile: 256,
            rlimit_fsize: 1024,
        })
        .unwrap()
    }

    #[tokio::test]
    async fn dropping_a_sandbox_kills_it() {
        let dir = tempfile::TempDir::new().unwrap();
        let seconds = format!("60.{}", Uuid::new_v4().as_u128());
        let mut sandbox = spawn_sleep(&seconds, &bwrap_without_die_with_parent(dir.path()), false);
        while sandbox
            .init()
            .is_none_or(|init| descendants(init.pid).is_empty())
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop(sandbox);
        let deadline = Instant::now() + Duration::from_secs(5);
        while is_running(&seconds) {
            assert!(Instant::now() < deadline, "it is still running");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Ends runs while `systemd-run` is setting up their scopes, and shortly after.
    #[tokio::test]
    async fn early_ends_leave_no_scope_behind() {
        let mut units = Vec::new();
        for step in 0..40 {
            let sandbox = spawn_sleep("30", Path::new("/usr/bin/bwrap"), true);
            units.extend(sandbox.scope_unit.clone());
            let limits = RunLimits {
                timeout: Duration::from_secs(30),
                max_stdout_bytes: 0,
                max_stderr_bytes: 0,
                end_on_excess_stdout: false,
                grace: Duration::ZERO,
            };
            let cancel = CancellationToken::new();
            let token = cancel.clone();
            let run = tokio::spawn(async move { sandbox.run(None, limits, &token).await });
            tokio::time::sleep(Duration::from_micros(500 * step)).await;
            if step % 2 == 0 {
                cancel.cancel();
                let run = run.await.unwrap().unwrap();
                assert_eq!(run.ended, Ended::Cancelled);
            } else {
                run.abort();
            }
        }
        assert_eq!(units.len(), 40);
        // systemd removes a scope by itself soon after the last process in it has exited.
        let deadline = Instant::now() + Duration::from_secs(5);
        while units.iter().any(|unit| scope_is_registered(unit)) {
            assert!(Instant::now() < deadline, "a scope was left behind");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}
