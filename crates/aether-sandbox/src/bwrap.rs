use std::ffi::{CString, OsString};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

use crate::openat2::open_dir_path_nosymlink;
use crate::SandboxError;

pub const MAX_OUTPUT_BYTES: usize = 262_144;
pub const TMPFS_SIZE_BYTES: u64 = 67_108_864;
const RLIMIT_FSIZE_VAL: u64 = 67_108_864;
const RLIMIT_NOFILE_VAL: u64 = 256;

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

fn is_executable_file(path: &Path) -> bool {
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

/// Builds the bubblewrap command-line arguments matching the verified Arch/Omarchy
/// merged-`/usr` baseline with full namespace isolation and cleared environment.
pub fn build_bwrap_args(spec: &BwrapSpec) -> Vec<OsString> {
    let mut args: Vec<OsString> = Vec::new();
    let push_pair = |args: &mut Vec<OsString>, flag: &str, a: &OsString, b: &OsString| {
        args.push(OsString::from(flag));
        args.push(a.clone());
        args.push(b.clone());
    };

    let usr = OsString::from("/usr");
    push_pair(&mut args, "--ro-bind", &usr, &usr);
    for sys_dir in ["/bin", "/lib", "/lib64"] {
        if Path::new(sys_dir).exists() {
            let d = OsString::from(sys_dir);
            push_pair(&mut args, "--ro-bind", &d, &d);
        }
    }

    for tok in [
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--size",
        &TMPFS_SIZE_BYTES.to_string(),
        "--tmpfs",
        "/tmp",
        "--unshare-all",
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
        "/tmp",
        "--setenv",
        "LC_ALL",
        "C.UTF-8",
    ] {
        args.push(OsString::from(tok));
    }

    for p in &spec.ro_binds {
        let os = p.as_os_str().to_os_string();
        push_pair(&mut args, "--ro-bind", &os, &os);
    }
    for p in &spec.rw_binds {
        let os = p.as_os_str().to_os_string();
        push_pair(&mut args, "--bind", &os, &os);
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

async fn read_capped<R: AsyncRead + Unpin>(
    mut reader: R,
    captured: &mut Vec<u8>,
    truncated: &mut bool,
    max_bytes: usize,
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
            }
        } else {
            *truncated = true;
        }
    }
    Ok(())
}

/// Runs a subprocess inside an ephemeral `bubblewrap` sandbox with strict bind
/// validation, resource limits, concurrent stdout/stderr draining, timeout,
/// and cooperative cancellation.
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

    let bwrap_args = build_bwrap_args(spec);
    let mut cmd = Command::new(&spec.bwrap_bin);
    cmd.args(&bwrap_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    unsafe {
        cmd.pre_exec(|| {
            // Note: RLIMIT_NPROC counts ALL processes/threads owned by the real UID across the
            // host (even across PID/user namespaces), so setting RLIMIT_NPROC=64 causes bwrap's
            // clone() to fail with EAGAIN on desktop hosts (>64 UID threads). Keep FSIZE/NOFILE
            // enforced here; per-sandbox PID limits require cgroup v2 pids.max.
            let limits: &[(libc::__rlimit_resource_t, u64)] = &[
                (libc::RLIMIT_FSIZE, RLIMIT_FSIZE_VAL),
                (libc::RLIMIT_NOFILE, RLIMIT_NOFILE_VAL),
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

    let mut child = cmd
        .spawn()
        .map_err(|e| SandboxError::Io(format!("spawn bwrap: {e}")))?;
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
        );
        tokio::pin!(out_fut);
        let err_fut = read_capped(
            stderr,
            &mut stderr_bytes,
            &mut stderr_truncated,
            MAX_OUTPUT_BYTES,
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    fn base_spec(ws: &Path, bin: &str, args: Vec<&str>, timeout: Duration) -> BwrapSpec {
        let bin_path = PathBuf::from(bin);
        BwrapSpec {
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
            allowed_bins: vec![
                PathBuf::from("/usr/bin/cat"),
                PathBuf::from("/usr/bin/sleep"),
                PathBuf::from("/usr/bin/sh"),
            ],
            bin: bin_path,
            args: args.into_iter().map(String::from).collect(),
            workdir: ws.to_path_buf(),
            ro_binds: vec![ws.to_path_buf()],
            rw_binds: vec![],
            timeout,
        }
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
}
