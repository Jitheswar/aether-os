use std::ffi::OsString;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use crate::openat2::{
    fstat_fd_pub, map_errno_ctx, open_confined_dir, os_str_to_cstring_pub, sys_openat2_raw,
    OpenHow, RESOLVE_BENEATH, RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS,
};
use crate::SandboxError;

/// Observed state of a daemon `flock` lock file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockProbeStatus {
    /// Lock file does not exist or is unlocked.
    Free,
    /// Lock file is currently held by a live process.
    Held {
        pid: Option<u32>,
        verified_aetherd: bool,
    },
}

/// Spawns `bin` detached in a new session (`setsid`) with stdin set to `/dev/null`
/// and stdout/stderr redirected to `log_file`.
pub fn spawn_detached_daemon(
    bin: &Path,
    args: &[OsString],
    log_file: File,
) -> Result<Child, SandboxError> {
    let stderr_file = log_file
        .try_clone()
        .map_err(|e| SandboxError::Io(format!("clone daemon log handle: {e}")))?;

    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(stderr_file));

    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    cmd.spawn()
        .map_err(|e| SandboxError::Io(format!("spawn detached daemon {}: {e}", bin.display())))
}

fn verify_pid_is_aetherd(pid: u32, euid: u32) -> bool {
    let comm_path = format!("/proc/{pid}/comm");
    let Ok(comm) = std::fs::read_to_string(&comm_path) else {
        return false;
    };
    if comm.trim() != "aetherd" {
        return false;
    }
    let status_path = format!("/proc/{pid}/status");
    let Ok(status) = std::fs::read_to_string(&status_path) else {
        return false;
    };
    let Some(uid_line) = status.lines().find(|l| l.starts_with("Uid:")) else {
        return false;
    };
    let Some(eff_uid_str) = uid_line.split_whitespace().nth(2) else {
        return false;
    };
    eff_uid_str.parse::<u32>().ok() == Some(euid)
}

/// Probes `lock_path` via parent `open_confined_dir` + `openat2(..., O_NONBLOCK)` and
/// non-blocking `flock(LOCK_EX | LOCK_NB)`. Never creates or unlinks `lock_path`.
pub fn probe_lock_file(lock_path: &Path) -> Result<LockProbeStatus, SandboxError> {
    if lock_path.as_os_str().is_empty() {
        return Err(SandboxError::PathEscape("lock path is empty".to_string()));
    }
    let (Some(parent), Some(leaf)) = (lock_path.parent(), lock_path.file_name()) else {
        return Err(SandboxError::PathEscape(format!(
            "invalid lock file path: {}",
            lock_path.display()
        )));
    };
    let parent_dir = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let parent_fd = open_confined_dir(parent_dir)?;
    let c_leaf = os_str_to_cstring_pub(leaf)?;
    let how = OpenHow {
        flags: (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK) as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };
    let fd = match sys_openat2_raw(parent_fd.as_raw_fd(), &c_leaf, &how) {
        Ok(f) => f,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
            return Ok(LockProbeStatus::Free);
        }
        Err(e) => return Err(map_errno_ctx(&e, &lock_path.display().to_string())),
    };
    let st = fstat_fd_pub(fd.as_raw_fd(), &lock_path.display().to_string())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(SandboxError::NonRegularFile(
            lock_path.display().to_string(),
        ));
    }

    let rc = unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        let _ = unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_UN) };
        return Ok(LockProbeStatus::Free);
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() != Some(libc::EWOULDBLOCK) && err.raw_os_error() != Some(libc::EAGAIN) {
        return Err(map_errno_ctx(&err, &lock_path.display().to_string()));
    }

    let file = File::from(fd);
    let mut buf = [0u8; 64];
    let n = file.read_at(&mut buf, 0).unwrap_or(0);
    let pid = std::str::from_utf8(&buf[..n])
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|p| *p > 0);
    let euid = unsafe { libc::geteuid() };
    let verified_aetherd = pid.is_some_and(|p| verify_pid_is_aetherd(p, euid));
    Ok(LockProbeStatus::Held {
        pid,
        verified_aetherd,
    })
}

/// Safely signals a verified `aetherd` process owned by the current effective UID using
/// `SYS_pidfd_open` -> `/proc/<pid>` comm+UID verification -> `SYS_pidfd_send_signal`,
/// eliminating PID-reuse TOCTOU races.
///
/// Returns `Ok(true)` if the signal was delivered, or `Ok(false)` if the process no
/// longer exists or failed identity verification.
pub fn signal_verified_daemon(pid: u32, force_kill: bool) -> Result<bool, SandboxError> {
    if pid == 0 {
        return Ok(false);
    }
    let Ok(pid_i32) = i32::try_from(pid) else {
        return Ok(false);
    };

    let raw_pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid_i32, 0 as libc::c_uint) };
    if raw_pidfd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(false);
        }
        return Err(map_errno_ctx(&err, &format!("pidfd_open({pid})")));
    }
    use std::os::fd::{FromRawFd, OwnedFd};
    let pidfd = unsafe { OwnedFd::from_raw_fd(raw_pidfd as std::os::fd::RawFd) };

    let euid = unsafe { libc::geteuid() };
    if !verify_pid_is_aetherd(pid, euid) {
        return Ok(false);
    }

    let sig = if force_kill {
        libc::SIGKILL
    } else {
        libc::SIGTERM
    };
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            sig,
            std::ptr::null::<libc::siginfo_t>(),
            0 as libc::c_uint,
        )
    };
    if rc == 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ESRCH) {
        return Ok(false);
    }
    Err(map_errno_ctx(&err, &format!("pidfd_send_signal({pid})")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    #[test]
    fn probe_lock_file_free_and_held_and_never_unlinks() {
        let dir = TempDir::new().unwrap();
        let lock_path = dir.path().join("aetherd.lock");

        // Missing file -> Free.
        assert_eq!(probe_lock_file(&lock_path).unwrap(), LockProbeStatus::Free);

        // Unlocked file -> Free (and file stays intact).
        {
            let mut f = File::create(&lock_path).unwrap();
            writeln!(f, "{}", std::process::id()).unwrap();
        }
        assert_eq!(probe_lock_file(&lock_path).unwrap(), LockProbeStatus::Free);
        assert!(lock_path.exists());

        // Held from a child process (Linux flock is per open-file description).
        let mut child = Command::new("/usr/bin/python3")
            .args([
                "-c",
                "import fcntl, os, sys, time; f=open(sys.argv[1],'r+'); fcntl.flock(f, fcntl.LOCK_EX); f.seek(0); f.truncate(); f.write(f'{os.getpid()}\\n'); f.flush(); print('READY', flush=True); time.sleep(10)",
                lock_path.to_str().unwrap(),
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        {
            use std::io::{BufRead, BufReader};
            let mut reader = BufReader::new(child.stdout.take().unwrap());
            reader.read_line(&mut line).unwrap();
        }
        assert_eq!(line.trim(), "READY");

        let status = probe_lock_file(&lock_path).unwrap();
        assert_eq!(
            status,
            LockProbeStatus::Held {
                pid: Some(child.id()),
                verified_aetherd: false,
            }
        );

        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(probe_lock_file(&lock_path).unwrap(), LockProbeStatus::Free);
        assert!(lock_path.exists());
    }

    #[test]
    fn signal_verified_daemon_refuses_non_aetherd_and_missing_pid() {
        assert!(!signal_verified_daemon(0, false).unwrap());
        // Current test binary comm is not "aetherd".
        assert!(!signal_verified_daemon(std::process::id(), false).unwrap());
        // Non-existent high PID (likely ESRCH).
        assert!(!signal_verified_daemon(u32::MAX, false).unwrap());
    }

    #[test]
    fn spawn_detached_daemon_writes_log_file() {
        let dir = TempDir::new().unwrap();
        let log_path = dir.path().join("daemon.log");
        let log = crate::openat2::open_log_file_0600_append(&log_path).unwrap();
        let mut child = spawn_detached_daemon(
            Path::new("/usr/bin/python3"),
            &[
                OsString::from("-c"),
                OsString::from("import os; print(os.getsid(0) == os.getpid(), flush=True)"),
            ],
            log,
        )
        .unwrap();
        let st = child.wait().unwrap();
        assert!(st.success());
        let text = std::fs::read_to_string(&log_path).unwrap();
        assert_eq!(text.trim(), "True");
    }
}
