use std::ffi::{CString, OsString};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::cgroup::{
    build_systemd_scope_args, cgroup_env_plausible, new_scope_unit_name, probe_cgroup_v2,
    run_probe_command_sync, CgroupMode, ResourceLimits, PROBE_TIMEOUT,
};
use crate::openat2::open_dir_path_nosymlink;
use crate::seccomp::{create_seccomp_pipe, SeccompMode};
use crate::SandboxError;

pub const MAX_OUTPUT_BYTES: usize = 262_144;
pub const TMPFS_SIZE_BYTES: u64 = 67_108_864;
const RLIMIT_FSIZE_VAL: u64 = 67_108_864;
const RLIMIT_NOFILE_VAL: u64 = 256;
/// What `systemd-run --user` needs to reach the user's service manager.
const SYSTEMD_RUN_ENV: [&str; 2] = ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"];

#[derive(Debug, Clone)]
pub struct BwrapSpec {
    pub bwrap_bin: PathBuf,
    pub allowed_bins: Vec<PathBuf>,
    pub bin: PathBuf,
    pub args: Vec<String>,
    pub workdir: PathBuf,
    pub ro_binds: Vec<PathBuf>,
    pub rw_binds: Vec<PathBuf>,
    pub timeout: Duration,
    pub seccomp_mode: SeccompMode,
    pub cgroup_mode: CgroupMode,
    pub resource_limits: ResourceLimits,
    pub systemd_run_bin: PathBuf,
}

impl Default for BwrapSpec {
    fn default() -> Self {
        Self {
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
            allowed_bins: Vec::new(),
            bin: PathBuf::new(),
            args: Vec::new(),
            workdir: PathBuf::from("/"),
            ro_binds: Vec::new(),
            rw_binds: Vec::new(),
            timeout: Duration::from_secs(30),
            seccomp_mode: SeccompMode::default(),
            cgroup_mode: CgroupMode::default(),
            resource_limits: ResourceLimits::default(),
            systemd_run_bin: PathBuf::from("/usr/bin/systemd-run"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BwrapOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

/// Result of probing host sandbox capabilities (`openat2`, `bwrap`, `seccomp`,
/// and composed `systemd-run --user --scope` + `bwrap --seccomp`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SandboxProbe {
    pub openat2_available: bool,
    pub bwrap_available: bool,
    pub bwrap_version: Option<String>,
    pub seccomp_available: bool,
    pub cgroup_v2_available: bool,
}

pub(crate) fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { libc::access(c_path.as_ptr(), libc::X_OK) == 0 }
}

pub(crate) fn push_system_ro_binds_and_mounts(args: &mut Vec<OsString>, tmpfs_size_bytes: u64) {
    let push_pair = |args: &mut Vec<OsString>, flag: &str, a: &OsString, b: &OsString| {
        args.push(OsString::from(flag));
        args.push(a.clone());
        args.push(b.clone());
    };

    let usr = OsString::from("/usr");
    push_pair(args, "--ro-bind", &usr, &usr);
    for sys_dir in ["/bin", "/lib", "/lib64"] {
        if Path::new(sys_dir).exists() {
            let d = OsString::from(sys_dir);
            push_pair(args, "--ro-bind", &d, &d);
        }
    }

    for tok in [
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--size",
        &tmpfs_size_bytes.to_string(),
        "--tmpfs",
        "/tmp",
    ] {
        args.push(OsString::from(tok));
    }
}

pub(crate) fn push_isolation_flags(
    args: &mut Vec<OsString>,
    share_net: bool,
    home: &str,
    seccomp_fd: Option<RawFd>,
) {
    args.push(OsString::from("--unshare-all"));
    if share_net {
        args.push(OsString::from("--share-net"));
    }
    for tok in [
        "--unshare-user",
        "--disable-userns",
        "--cap-drop",
        "ALL",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/bin:/bin",
        "--setenv",
        "HOME",
        home,
        "--setenv",
        "LC_ALL",
        "C.UTF-8",
    ] {
        args.push(OsString::from(tok));
    }

    if let Some(fd) = seccomp_fd {
        args.push(OsString::from("--seccomp"));
        args.push(OsString::from(fd.to_string()));
    }
}

fn push_bwrap_base_args(args: &mut Vec<OsString>, seccomp_fd: Option<RawFd>) {
    push_system_ro_binds_and_mounts(args, TMPFS_SIZE_BYTES);
    push_isolation_flags(args, false, "/tmp", seccomp_fd);
}

/// Builds the bubblewrap command-line arguments matching the verified Arch/Omarchy
/// merged-`/usr` baseline with full namespace isolation, nested userns disabled,
/// cleared environment, and optional dynamic `--seccomp <fd>`.
pub fn build_bwrap_args(spec: &BwrapSpec, seccomp_fd: Option<RawFd>) -> Vec<OsString> {
    let mut args: Vec<OsString> = Vec::new();
    push_bwrap_base_args(&mut args, seccomp_fd);

    for p in &spec.ro_binds {
        let os = p.as_os_str().to_os_string();
        args.push(OsString::from("--ro-bind"));
        args.push(os.clone());
        args.push(os);
    }
    for p in &spec.rw_binds {
        let os = p.as_os_str().to_os_string();
        args.push(OsString::from("--bind"));
        args.push(os.clone());
        args.push(os);
    }

    args.push(OsString::from("--chdir"));
    args.push(spec.workdir.as_os_str().to_os_string());
    args.push(OsString::from("--"));
    args.push(spec.bin.as_os_str().to_os_string());
    for a in &spec.args {
        args.push(OsString::from(a));
    }
    args
}

fn probe_bwrap_version(bwrap_bin: &Path) -> Option<String> {
    let mut cmd = std::process::Command::new(bwrap_bin);
    cmd.arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let line = String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()?
        .trim()
        .to_string();
    if line.is_empty() {
        None
    } else {
        Some(line)
    }
}

fn run_seccomp_probe_sync(bwrap_bin: &Path, systemd_run_bin: Option<&Path>) -> bool {
    let Ok(seccomp_fd) = create_seccomp_pipe() else {
        return false;
    };
    let raw_fd = seccomp_fd.as_raw_fd();
    let mut bwrap_args = Vec::new();
    push_bwrap_base_args(&mut bwrap_args, Some(raw_fd));
    bwrap_args.push(OsString::from("--"));
    bwrap_args.push(OsString::from("/usr/bin/true"));

    let mut cmd = if let Some(sd_run) = systemd_run_bin {
        let unit = format!("aether-probe-{}", Uuid::new_v4().simple());
        let limits = ResourceLimits {
            max_pids: 8,
            memory_max_bytes: 16 * 1024 * 1024,
            cpu_quota_percent: None,
        };
        let scope_args = build_systemd_scope_args(&unit, &limits, bwrap_bin, &bwrap_args);
        let mut c = std::process::Command::new(sd_run);
        c.args(&scope_args);
        c
    } else {
        let mut c = std::process::Command::new(bwrap_bin);
        c.args(&bwrap_args);
        c
    };

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(raw_fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let ok = run_probe_command_sync(&mut cmd, PROBE_TIMEOUT).is_some_and(|s| s.success());
    drop(seccomp_fd);
    ok
}

/// Probes host sandbox capabilities synchronously (bounded by per-probe timeouts).
///
/// When both `bwrap --seccomp` and `systemd-run --user --scope` succeed standalone,
/// verifies the composed `systemd-run --user --scope ... -- bwrap ... --seccomp <fd>`
/// invocation end-to-end. Run inside `tokio::task::spawn_blocking` from async code.
pub fn probe_sandbox_capabilities(bwrap_bin: &Path, systemd_run_bin: &Path) -> SandboxProbe {
    let openat2_available = open_dir_path_nosymlink(Path::new("/")).is_ok();
    let bwrap_available = is_executable_file(bwrap_bin);
    let bwrap_version = if bwrap_available {
        probe_bwrap_version(bwrap_bin)
    } else {
        None
    };

    let seccomp_available = if bwrap_available {
        run_seccomp_probe_sync(bwrap_bin, None)
    } else {
        false
    };

    let mut cgroup_v2_available = probe_cgroup_v2(systemd_run_bin);
    if seccomp_available && cgroup_v2_available {
        cgroup_v2_available = run_seccomp_probe_sync(bwrap_bin, Some(systemd_run_bin));
    }

    SandboxProbe {
        openat2_available,
        bwrap_available,
        bwrap_version,
        seccomp_available,
        cgroup_v2_available,
    }
}

pub(crate) async fn read_capped<R: AsyncRead + Unpin>(
    mut reader: R,
    captured: &mut Vec<u8>,
    truncated: &mut bool,
    max_bytes: usize,
    stop_on_truncate: bool,
) -> Result<(), std::io::Error> {
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let remaining = max_bytes.saturating_sub(captured.len());
        if remaining > 0 {
            let take = n.min(remaining);
            captured.extend_from_slice(&buf[..take]);
            if take < n {
                *truncated = true;
                if stop_on_truncate {
                    break;
                }
            }
        } else {
            *truncated = true;
            if stop_on_truncate {
                break;
            }
        }
    }
    Ok(())
}

pub(crate) fn should_use_cgroup(
    cgroup_mode: CgroupMode,
    systemd_run_bin: &Path,
) -> Result<bool, SandboxError> {
    match cgroup_mode {
        CgroupMode::Disabled => Ok(false),
        CgroupMode::Required => {
            if !is_executable_file(systemd_run_bin) {
                return Err(SandboxError::Unavailable(format!(
                    "systemd-run binary not found or not executable: {}",
                    systemd_run_bin.display()
                )));
            }
            if !Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
                return Err(SandboxError::Unavailable(
                    "cgroup v2 controllers not available at /sys/fs/cgroup/cgroup.controllers"
                        .to_string(),
                ));
            }
            Ok(true)
        }
        CgroupMode::Auto => Ok(cgroup_env_plausible(systemd_run_bin)),
    }
}

/// Builds the outer `Command`: `systemd-run --user --scope` when cgroup limiting is
/// active, otherwise `bwrap` directly.
///
/// It starts with an empty environment, apart from [`SYSTEMD_RUN_ENV`] for `systemd-run`.
/// `bwrap --clearenv` is not enough: it clears the environment of the sandboxed program, but
/// PID 1 of the sandbox is `bwrap` itself, and the program can read what `bwrap` was started
/// with in `/proc/1/environ`. That would hand it the daemon's environment, API keys included.
pub(crate) fn build_outer_command(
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

/// Installs the shared `pre_exec` hook:
/// - Clears `FD_CLOEXEC` on `inherited_fds`, which `bwrap` takes by number (never
///   hardcoding `dup2(..., 3)`, avoiding collisions with Rust's exec-error pipe).
/// - Applies `RLIMIT_FSIZE` and `RLIMIT_NOFILE`. `RLIMIT_NPROC` is intentionally
///   omitted because Linux counts all processes/threads per real UID across
///   namespaces, which would block `bwrap`'s `clone()` on desktop hosts.
/// - Optionally calls `setpgid(0, 0)` so callers without a cgroup scope can
///   signal the whole process group.
pub(crate) fn apply_pre_exec(
    cmd: &mut Command,
    inherited_fds: Vec<RawFd>,
    rlimit_nofile: u64,
    rlimit_fsize: u64,
    set_pgid: bool,
) {
    unsafe {
        cmd.pre_exec(move || {
            for &fd in &inherited_fds {
                if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if set_pgid && libc::setpgid(0, 0) != 0 {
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

/// Runs a subprocess inside an ephemeral `bubblewrap` sandbox with strict bind
/// validation, optional x86_64 cBPF seccomp, optional cgroup v2 limits via
/// `systemd-run --user --scope`, resource limits, concurrent stdout/stderr
/// draining, timeout, and cooperative cancellation.
pub async fn run_sandboxed(
    spec: &BwrapSpec,
    cancel: CancellationToken,
) -> Result<BwrapOutput, SandboxError> {
    if !is_executable_file(&spec.bwrap_bin) {
        return Err(SandboxError::Unavailable(format!(
            "bwrap binary not found or not executable: {}",
            spec.bwrap_bin.display()
        )));
    }
    if !spec.allowed_bins.iter().any(|allowed| allowed == &spec.bin) {
        return Err(SandboxError::BinNotAllowed(spec.bin.display().to_string()));
    }
    spec.resource_limits.validate()?;

    // Validate every bind mount and workdir with openat2 to block host symlink substitution.
    let mut _validated_fds = Vec::with_capacity(spec.ro_binds.len() + spec.rw_binds.len() + 1);
    for p in spec
        .ro_binds
        .iter()
        .chain(spec.rw_binds.iter())
        .chain(std::iter::once(&spec.workdir))
    {
        _validated_fds.push(open_dir_path_nosymlink(p)?);
    }

    let seccomp_fd = match spec.seccomp_mode {
        SeccompMode::Required => Some(create_seccomp_pipe()?),
        SeccompMode::Disabled => None,
    };
    let raw_seccomp_fd = seccomp_fd.as_ref().map(|fd| fd.as_raw_fd());

    let bwrap_args = build_bwrap_args(spec, raw_seccomp_fd);

    let use_cgroup = should_use_cgroup(spec.cgroup_mode, &spec.systemd_run_bin)?;
    let (mut cmd, _unit) = build_outer_command(
        use_cgroup,
        &spec.systemd_run_bin,
        &spec.bwrap_bin,
        &spec.resource_limits,
        &bwrap_args,
    );

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    apply_pre_exec(
        &mut cmd,
        raw_seccomp_fd.into_iter().collect(),
        RLIMIT_NOFILE_VAL,
        RLIMIT_FSIZE_VAL,
        false,
    );

    let spawn_res = cmd.spawn();
    // Keep seccomp_fd alive strictly until after spawn() completes.
    drop(seccomp_fd);
    let mut child = spawn_res.map_err(|e| SandboxError::Io(format!("spawn bwrap: {e}")))?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| SandboxError::Io("bwrap stdout pipe missing".to_string()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| SandboxError::Io("bwrap stderr pipe missing".to_string()))?;

    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();
    let mut stdout_truncated = false;
    let mut stderr_truncated = false;

    let (status_opt, timed_out, cancelled) = {
        let sleep = tokio::time::sleep(spec.timeout);
        tokio::pin!(sleep);
        let cancel_fut = cancel.cancelled();
        tokio::pin!(cancel_fut);
        let wait_fut = child.wait();
        tokio::pin!(wait_fut);
        let out_fut = read_capped(
            stdout,
            &mut stdout_bytes,
            &mut stdout_truncated,
            MAX_OUTPUT_BYTES,
            false,
        );
        tokio::pin!(out_fut);
        let err_fut = read_capped(
            stderr,
            &mut stderr_bytes,
            &mut stderr_truncated,
            MAX_OUTPUT_BYTES,
            false,
        );
        tokio::pin!(err_fut);

        let mut out_done = false;
        let mut err_done = false;
        let mut status_opt: Option<Result<std::process::ExitStatus, std::io::Error>> = None;
        let mut timed_out = false;
        let mut cancelled = false;

        loop {
            tokio::select! {
                res = &mut out_fut, if !out_done => {
                    res.map_err(|e| SandboxError::Io(format!("read bwrap stdout: {e}")))?;
                    out_done = true;
                }
                res = &mut err_fut, if !err_done => {
                    res.map_err(|e| SandboxError::Io(format!("read bwrap stderr: {e}")))?;
                    err_done = true;
                }
                res = &mut wait_fut, if status_opt.is_none() => {
                    status_opt = Some(res);
                }
                _ = &mut sleep, if !timed_out => {
                    timed_out = true;
                    break;
                }
                _ = &mut cancel_fut, if !cancelled => {
                    cancelled = true;
                    break;
                }
            }
            if status_opt.is_some() && out_done && err_done {
                break;
            }
        }
        (status_opt, timed_out, cancelled)
    };

    if cancelled {
        let _ = child.kill().await;
        let _ = child.wait().await;
        return Err(SandboxError::Cancelled);
    }

    if timed_out {
        let _ = child.kill().await;
        let _ = child.wait().await;
        return Ok(BwrapOutput {
            exit_code: -1,
            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
            timed_out: true,
            stdout_truncated,
            stderr_truncated,
        });
    }

    let status = status_opt
        .expect("loop exited with status")
        .map_err(|e| SandboxError::Io(format!("wait bwrap: {e}")))?;
    let exit_code = status
        .code()
        .unwrap_or_else(|| status.signal().map(|s| 128 + s).unwrap_or(-1));

    Ok(BwrapOutput {
        exit_code,
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
        timed_out: false,
        stdout_truncated,
        stderr_truncated,
    })
}

/// Asserts that `environ`, the contents of `/proc/1/environ` and `/proc/self/environ` read in a
/// sandbox, hold nothing from this process beyond what `systemd-run` needs.
#[cfg(test)]
pub(crate) fn assert_only_sandbox_env(environ: &str, cgroup_mode: CgroupMode) {
    assert!(
        std::env::var_os("PATH").is_some(),
        "the test needs a parent environment that could leak"
    );
    let allowed: &[&str] = match cgroup_mode {
        // `systemd-run` adds INVOCATION_ID itself.
        CgroupMode::Required => &[
            "XDG_RUNTIME_DIR",
            "DBUS_SESSION_BUS_ADDRESS",
            "INVOCATION_ID",
        ],
        _ => &[],
    };
    for entry in environ.split('\0').filter(|e| !e.is_empty()) {
        let (key, value) = entry.split_once('=').unwrap_or((entry, ""));
        let set_by_bwrap = match key {
            "PATH" => value == "/usr/bin:/bin",
            "HOME" => value == "/tmp" || value == "/home/aether",
            "LC_ALL" => value == "C.UTF-8",
            "PWD" => true,
            _ => false,
        };
        assert!(
            set_by_bwrap || allowed.contains(&key),
            "the sandbox can read {key} from the daemon's environment"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    fn base_spec(ws: &Path, bin: &str, args: Vec<&str>, timeout: Duration) -> BwrapSpec {
        BwrapSpec {
            allowed_bins: vec![
                PathBuf::from("/usr/bin/cat"),
                PathBuf::from("/usr/bin/sleep"),
                PathBuf::from("/usr/bin/sh"),
            ],
            bin: PathBuf::from(bin),
            args: args.into_iter().map(String::from).collect(),
            workdir: ws.to_path_buf(),
            ro_binds: vec![ws.to_path_buf()],
            timeout,
            ..BwrapSpec::default()
        }
    }

    #[test]
    fn build_bwrap_args_includes_userns_hardening_and_seccomp_fd() {
        let spec = BwrapSpec::default();
        let args = build_bwrap_args(&spec, Some(14));
        let strs: Vec<String> = args
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert!(strs.contains(&"--unshare-user".to_string()));
        assert!(strs.contains(&"--disable-userns".to_string()));
        let idx = strs
            .iter()
            .position(|s| s == "--seccomp")
            .expect("--seccomp missing");
        assert_eq!(strs.get(idx + 1).map(String::as_str), Some("14"));
    }

    #[tokio::test]
    async fn allowed_read_succeeds_inside_bwrap() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir(&ws).unwrap();
        std::fs::write(ws.join("hello.txt"), b"inside-ok").unwrap();

        let spec = base_spec(
            &ws,
            "/usr/bin/cat",
            vec!["hello.txt"],
            Duration::from_secs(5),
        );
        let out = run_sandboxed(&spec, CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0, "stderr: {}", out.stderr);
        assert_eq!(out.stdout, "inside-ok");
        assert!(!out.timed_out);
        assert!(!out.stdout_truncated);
    }

    #[tokio::test]
    async fn daemon_environment_is_not_readable_from_the_sandbox() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir(&ws).unwrap();

        for cgroup_mode in [CgroupMode::Disabled, CgroupMode::Required] {
            let mut spec = base_spec(
                &ws,
                "/usr/bin/cat",
                vec!["/proc/1/environ", "/proc/self/environ"],
                Duration::from_secs(5),
            );
            spec.cgroup_mode = cgroup_mode;
            let out = run_sandboxed(&spec, CancellationToken::new())
                .await
                .unwrap();
            assert_eq!(out.exit_code, 0, "stderr: {}", out.stderr);
            assert_only_sandbox_env(&out.stdout, cgroup_mode);
        }
    }

    #[tokio::test]
    async fn outside_host_secret_blocked() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir(&ws).unwrap();
        let secret = dir.path().join("secret.txt");
        std::fs::write(&secret, b"TOP_SECRET_HOST_VALUE").unwrap();

        let secret_str = secret.to_string_lossy().into_owned();
        let spec = base_spec(
            &ws,
            "/usr/bin/cat",
            vec![&secret_str],
            Duration::from_secs(5),
        );
        let out = run_sandboxed(&spec, CancellationToken::new())
            .await
            .unwrap();
        assert_ne!(out.exit_code, 0);
        assert!(!out.stdout.contains("TOP_SECRET_HOST_VALUE"));
    }

    #[tokio::test]
    async fn timeout_kills_and_sets_flag() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir(&ws).unwrap();

        let spec = base_spec(
            &ws,
            "/usr/bin/sleep",
            vec!["10"],
            Duration::from_millis(200),
        );
        let out = run_sandboxed(&spec, CancellationToken::new())
            .await
            .unwrap();
        assert!(out.timed_out);
        assert_eq!(out.exit_code, -1);
    }

    #[tokio::test]
    async fn cancel_returns_cancelled_error() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir(&ws).unwrap();

        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            cancel_trigger.cancel();
        });

        let spec = base_spec(&ws, "/usr/bin/sleep", vec!["10"], Duration::from_secs(10));
        let err = run_sandboxed(&spec, cancel).await.unwrap_err();
        assert!(matches!(err, SandboxError::Cancelled), "got {err:?}");
    }

    #[tokio::test]
    async fn large_stdout_truncates_without_deadlock() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir(&ws).unwrap();
        let payload = vec![b'A'; MAX_OUTPUT_BYTES + 100_000];
        std::fs::write(ws.join("big.txt"), &payload).unwrap();

        let spec = base_spec(&ws, "/usr/bin/cat", vec!["big.txt"], Duration::from_secs(5));
        let out = run_sandboxed(&spec, CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0, "stderr: {}", out.stderr);
        assert!(out.stdout_truncated);
        assert_eq!(out.stdout.len(), MAX_OUTPUT_BYTES);
    }

    #[tokio::test]
    async fn bin_not_allowed_denied() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir(&ws).unwrap();

        let spec = base_spec(&ws, "/usr/bin/ls", vec![], Duration::from_secs(5));
        let err = run_sandboxed(&spec, CancellationToken::new())
            .await
            .unwrap_err();
        assert!(matches!(err, SandboxError::BinNotAllowed(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn symlink_bind_denied() {
        let dir = TempDir::new().unwrap();
        let real = dir.path().join("real");
        let link = dir.path().join("link_ws");
        std::fs::create_dir(&real).unwrap();
        symlink(&real, &link).unwrap();

        let spec = base_spec(&link, "/usr/bin/cat", vec!["a"], Duration::from_secs(5));
        let err = run_sandboxed(&spec, CancellationToken::new())
            .await
            .unwrap_err();
        assert!(matches!(err, SandboxError::PathEscape(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn missing_bwrap_returns_unavailable() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir(&ws).unwrap();

        let mut spec = base_spec(&ws, "/usr/bin/cat", vec![], Duration::from_secs(5));
        spec.bwrap_bin = PathBuf::from("/nonexistent/bwrap");
        let err = run_sandboxed(&spec, CancellationToken::new())
            .await
            .unwrap_err();
        assert!(matches!(err, SandboxError::Unavailable(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn missing_systemd_run_fails_closed_when_required() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir(&ws).unwrap();

        let mut spec = base_spec(&ws, "/usr/bin/cat", vec![], Duration::from_secs(5));
        spec.cgroup_mode = CgroupMode::Required;
        spec.systemd_run_bin = PathBuf::from("/nonexistent/systemd-run");
        let err = run_sandboxed(&spec, CancellationToken::new())
            .await
            .unwrap_err();
        assert!(matches!(err, SandboxError::Unavailable(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn standard_binaries_and_rlimits_work_with_seccomp() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir(&ws).unwrap();
        std::fs::write(ws.join("f.txt"), b"ok-data").unwrap();

        let mut spec = base_spec(
            &ws,
            "/usr/bin/sh",
            vec![
                "-c",
                "ls f.txt && cat f.txt && echo '' && ulimit -n && ulimit -f",
            ],
            Duration::from_secs(5),
        );
        spec.seccomp_mode = SeccompMode::Required;
        spec.cgroup_mode = CgroupMode::Auto;

        let out = run_sandboxed(&spec, CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0, "stderr: {}", out.stderr);
        let lines: Vec<&str> = out.stdout.lines().collect();
        assert_eq!(lines[0], "f.txt");
        assert_eq!(lines[1], "ok-data");
        assert_eq!(lines[2], "256", "RLIMIT_NOFILE must be 256");
        // ulimit -f reports 512-byte blocks on POSIX/dash/bash: 67_108_864 / 512 = 131_072
        let fsize_blocks: u64 = lines[3].parse().unwrap();
        assert!(
            fsize_blocks == 67_108_864 / 512 || fsize_blocks == 67_108_864 / 1024,
            "unexpected ulimit -f output: {}",
            lines[3]
        );
    }

    #[tokio::test]
    async fn seccomp_blocks_ptrace_and_io_uring_with_eperm_and_kills_x32() {
        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir(&ws).unwrap();

        // Test ptrace(101) and io_uring_setup(425) return EPERM (errno 1).
        let py_script = r#"
import ctypes, os
libc = ctypes.CDLL(None, use_errno=True)
for name, nr in [("ptrace", 101), ("io_uring_setup", 425), ("bpf", 321), ("unshare", 272)]:
    ctypes.set_errno(0)
    ret = libc.syscall(nr, 0, 0, 0, 0)
    err = ctypes.get_errno()
    print(f"{name}:{ret}:{err}")
"#;
        let mut spec = base_spec(
            &ws,
            "/usr/bin/python3",
            vec!["-c", py_script],
            Duration::from_secs(5),
        );
        spec.allowed_bins = vec![PathBuf::from("/usr/bin/python3")];
        spec.seccomp_mode = SeccompMode::Required;
        spec.cgroup_mode = CgroupMode::Auto;

        let out = run_sandboxed(&spec, CancellationToken::new())
            .await
            .unwrap();
        assert_eq!(out.exit_code, 0, "stderr: {}", out.stderr);
        for name in ["ptrace", "io_uring_setup", "bpf", "unshare"] {
            let expected = format!("{name}:-1:1");
            assert!(
                out.stdout.lines().any(|l| l == expected),
                "expected {expected} in stdout:\n{}",
                out.stdout
            );
        }

        // Test x32 ABI syscall (0x4000_0000 | 39 = getpid in x32) kills the process (SIGSYS = 31 -> 159).
        let x32_script = r#"
import ctypes
libc = ctypes.CDLL(None)
libc.syscall(0x40000027)
print("SHOULD_NOT_REACH")
"#;
        let mut x32_spec = base_spec(
            &ws,
            "/usr/bin/python3",
            vec!["-c", x32_script],
            Duration::from_secs(5),
        );
        x32_spec.allowed_bins = vec![PathBuf::from("/usr/bin/python3")];
        x32_spec.seccomp_mode = SeccompMode::Required;
        x32_spec.cgroup_mode = CgroupMode::Auto;

        let x32_out = run_sandboxed(&x32_spec, CancellationToken::new())
            .await
            .unwrap();
        assert_ne!(x32_out.exit_code, 0, "x32 syscall must kill process");
        assert!(!x32_out.stdout.contains("SHOULD_NOT_REACH"));
    }

    #[tokio::test]
    async fn cgroup_tasks_max_limits_subprocess_spawning() {
        let probe = probe_sandbox_capabilities(
            Path::new("/usr/bin/bwrap"),
            Path::new("/usr/bin/systemd-run"),
        );
        if !probe.cgroup_v2_available {
            eprintln!("skipping cgroup TasksMax test: cgroup v2 scope unavailable");
            return;
        }

        let dir = TempDir::new().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir(&ws).unwrap();

        // Try spawning 25 concurrent sleeping subprocesses under TasksMax=6;
        // at least one fork must fail due to cgroup pids.max.
        let script = r#"
fail=0
pids=""
i=0
while [ "$i" -lt 25 ]; do
    sleep 1 &
    p=$!
    if [ -z "$p" ]; then
        fail=1
    else
        pids="$pids $p"
    fi
    i=$((i + 1))
done
for p in $pids; do
    wait "$p" 2>/dev/null || fail=1
done
echo "fail=$fail"
"#;
        let mut spec = base_spec(
            &ws,
            "/usr/bin/sh",
            vec!["-c", script],
            Duration::from_secs(5),
        );
        spec.seccomp_mode = SeccompMode::Required;
        spec.cgroup_mode = CgroupMode::Required;
        spec.resource_limits = ResourceLimits {
            max_pids: 6,
            memory_max_bytes: 64 * 1024 * 1024,
            cpu_quota_percent: Some(100),
        };

        let out = run_sandboxed(&spec, CancellationToken::new())
            .await
            .unwrap();
        assert!(
            out.stderr.contains("Cannot fork")
                || out.stderr.contains("Resource temporarily unavailable")
                || out.stderr.contains("fork")
                || out.stdout.contains("fail=1")
                || out.exit_code != 0,
            "expected TasksMax to restrict spawning; exit={} stdout={:?} stderr={:?}",
            out.exit_code,
            out.stdout,
            out.stderr
        );
    }

    #[test]
    fn probe_sandbox_capabilities_succeeds_on_host() {
        let probe = probe_sandbox_capabilities(
            Path::new("/usr/bin/bwrap"),
            Path::new("/usr/bin/systemd-run"),
        );
        assert!(probe.openat2_available, "openat2 should be available");
        assert!(probe.bwrap_available, "bwrap should be available");
        assert!(
            probe
                .bwrap_version
                .as_deref()
                .is_some_and(|v| v.contains("bubblewrap")),
            "unexpected bwrap_version: {:?}",
            probe.bwrap_version
        );
        assert!(probe.seccomp_available, "seccomp should be available");
        assert!(
            probe.cgroup_v2_available,
            "composed systemd-run + bwrap --seccomp probe should succeed on this host"
        );
    }
}
