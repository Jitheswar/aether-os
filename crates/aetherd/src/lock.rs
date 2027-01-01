use std::ffi::CString;
use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum LockError {
    #[error("lock already held by another instance: {0}")]
    AlreadyLocked(PathBuf),
    #[error("invalid lock path: {0}")]
    InvalidPath(String),
    #[error("lock I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Exclusive single-instance advisory lock backed by `flock(LOCK_EX | LOCK_NB)`.
///
/// The lock file is created with mode `0o600` and `O_CLOEXEC`. `Drop` unlocks it and
/// closes the fd but **never** unlinks the file, so POSIX inode-unlink lock races
/// cannot occur.
pub struct InstanceLock {
    file: File,
    path: PathBuf,
}

impl InstanceLock {
    pub fn acquire(path: impl AsRef<Path>) -> Result<Self, LockError> {
        let path = path.as_ref().to_path_buf();
        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| LockError::InvalidPath("lock path contains NUL byte".to_string()))?;

        let raw_fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_CREAT | libc::O_RDWR | libc::O_CLOEXEC,
                0o600,
            )
        };
        if raw_fd < 0 {
            return Err(LockError::Io(std::io::Error::last_os_error()));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd as RawFd) };
        let mut file = File::from(owned);

        // Enforce 0o600 even if the lock file already existed with looser permissions.
        if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
            return Err(LockError::Io(std::io::Error::last_os_error()));
        }

        let flock_rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if flock_rc != 0 {
            let err = std::io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::EWOULDBLOCK) => Err(LockError::AlreadyLocked(path)),
                _ => Err(LockError::Io(err)),
            };
        }

        let pid_line = format!("{}\n", std::process::id());
        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(pid_line.as_bytes())?;
        file.flush()?;
        file.sync_data()?;

        Ok(Self { file, path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        // Intentionally do NOT unlink self.path. Unlock explicitly instead of relying on close: a
        // child forked by another thread shares this lock until it execs, so closing only our fd
        // could leave it held and make an immediate restart fail with `AlreadyLocked`.
        let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[test]
    fn acquires_exclusively_writes_pid_and_never_unlinks() {
        let dir = TempDir::new().unwrap();
        let lock_path = dir.path().join("aetherd.lock");

        let lock1 = InstanceLock::acquire(&lock_path).unwrap();
        assert_eq!(lock1.path(), lock_path.as_path());

        let meta = std::fs::metadata(&lock_path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);

        let contents = std::fs::read_to_string(&lock_path).unwrap();
        assert_eq!(contents.trim(), std::process::id().to_string());

        let err = InstanceLock::acquire(&lock_path)
            .err()
            .expect("second lock must fail");
        assert!(matches!(err, LockError::AlreadyLocked(_)), "got {err:?}");

        drop(lock1);
        // Lock file must still exist after drop (never unlinked).
        assert!(lock_path.exists());

        // Re-acquiring succeeds once the lock is dropped.
        let _lock2 = InstanceLock::acquire(&lock_path).unwrap();
    }

    #[test]
    fn drop_releases_lock_while_a_forked_child_still_holds_the_fd() {
        let dir = TempDir::new().unwrap();
        let lock_path = dir.path().join("aetherd.lock");

        let lock = InstanceLock::acquire(&lock_path).unwrap();
        // A duplicate shares the open file description, like the fd a child holds before exec.
        let _inherited = lock.file.try_clone().unwrap();
        drop(lock);

        let _lock2 = InstanceLock::acquire(&lock_path).expect("dropped lock must be free");
    }
}
