use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use uuid::Uuid;

use crate::SandboxError;

pub const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
pub const RESOLVE_NO_SYMLINKS: u64 = 0x04;
pub const RESOLVE_BENEATH: u64 = 0x08;

pub const UDS_MAX_FILE_BYTES: usize = 786_432;
pub const SEMFS_MAX_FILE_BYTES: usize = 4_194_304;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct OpenHow {
    pub flags: u64,
    pub mode: u64,
    pub resolve: u64,
}

fn sys_openat2(dirfd: RawFd, path: &CStr, how: &OpenHow) -> Result<OwnedFd, std::io::Error> {
    let ret = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dirfd,
            path.as_ptr(),
            how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if ret < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(ret as RawFd) })
    }
}

fn map_errno(err: &std::io::Error, context: &str) -> SandboxError {
    match err.raw_os_error() {
        Some(libc::EXDEV | libc::ELOOP) => SandboxError::PathEscape(format!("{context}: {err}")),
        Some(libc::ENOENT) => SandboxError::NotFound(format!("{context}: {err}")),
        Some(libc::EACCES | libc::EPERM) => {
            SandboxError::PermissionDenied(format!("{context}: {err}"))
        }
        Some(libc::ENOSYS) => SandboxError::KernelUnsupported(format!("{context}: {err}")),
        Some(libc::EISDIR | libc::ENOTDIR) => {
            SandboxError::NonRegularFile(format!("{context}: {err}"))
        }
        _ => SandboxError::Io(format!("{context}: {err}")),
    }
}

fn os_str_to_cstring(s: &OsStr) -> Result<CString, SandboxError> {
    CString::new(s.as_bytes())
        .map_err(|_| SandboxError::PathEscape("path contains NUL byte".to_string()))
}

fn path_to_cstring(p: &Path) -> Result<CString, SandboxError> {
    os_str_to_cstring(p.as_os_str())
}

/// Opens `root` as a confined directory fd via `openat2`, rejecting symlinks
/// and magiclinks across the entire path resolution to prevent root symlink TOCTOU.
pub fn open_confined_dir(root: &Path) -> Result<OwnedFd, SandboxError> {
    if root.as_os_str().is_empty() {
        return Err(SandboxError::PathEscape(
            "root directory path is empty".to_string(),
        ));
    }
    let c_root = path_to_cstring(root)?;
    let how = OpenHow {
        // RESOLVE_NO_SYMLINKS rejects symlinks at every component with ELOOP;
        // combining O_NOFOLLOW with O_DIRECTORY causes Linux to report ENOTDIR on a leaf symlink.
        flags: (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };
    sys_openat2(libc::AT_FDCWD, &c_root, &how)
        .map_err(|e| map_errno(&e, &root.display().to_string()))
}

/// Validates a directory path with `O_PATH | O_DIRECTORY | O_CLOEXEC` and
/// `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS` via `openat2`.
pub fn open_dir_path_nosymlink(path: &Path) -> Result<OwnedFd, SandboxError> {
    if path.as_os_str().is_empty() {
        return Err(SandboxError::PathEscape(
            "directory path is empty".to_string(),
        ));
    }
    let c_path = path_to_cstring(path)?;
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };
    sys_openat2(libc::AT_FDCWD, &c_path, &how)
        .map_err(|e| map_errno(&e, &path.display().to_string()))
}

/// Pre-flight validation for relative paths inside a confined root.
/// Rejects empty paths, absolute paths, `..` components, `.` alone, and NUL bytes.
pub fn validate_rel_path(rel_path: &str) -> Result<PathBuf, SandboxError> {
    if rel_path.is_empty() {
        return Err(SandboxError::PathEscape(
            "relative path is empty".to_string(),
        ));
    }
    if rel_path.contains('\0') {
        return Err(SandboxError::PathEscape(
            "relative path contains NUL byte".to_string(),
        ));
    }
    let path = Path::new(rel_path);
    if path.is_absolute() {
        return Err(SandboxError::PathEscape(format!(
            "absolute path not allowed: {rel_path}"
        )));
    }
    let mut clean = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => continue,
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SandboxError::PathEscape(format!(
                    "disallowed path component in: {rel_path}"
                )));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(SandboxError::PathEscape(format!(
            "relative path resolves to '.': {rel_path}"
        )));
    }
    Ok(clean)
}

/// Reads a regular file strictly beneath `root` using `openat2` with
/// `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS` and
/// `O_NONBLOCK` prior to `fstat` to avoid blocking on FIFOs.
pub fn read_confined_file(
    root: &Path,
    rel_path: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, SandboxError> {
    let clean = validate_rel_path(rel_path)?;
    let dirfd = open_confined_dir(root)?;
    let c_rel = path_to_cstring(&clean)?;
    let how = OpenHow {
        flags: (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK) as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };
    let fd = sys_openat2(dirfd.as_raw_fd(), &c_rel, &how).map_err(|e| map_errno(&e, rel_path))?;
    let file = File::from(fd);
    let meta = file.metadata().map_err(|e| map_errno(&e, rel_path))?;
    if !meta.is_file() {
        return Err(SandboxError::NonRegularFile(rel_path.to_string()));
    }

    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| map_errno(&e, rel_path))?;
    if buf.len() > max_bytes {
        return Err(SandboxError::SizeLimitExceeded { limit: max_bytes });
    }
    Ok(buf)
}

fn fsync_fd(fd: RawFd, context: &str) -> Result<(), SandboxError> {
    loop {
        let ret = unsafe { libc::fsync(fd) };
        if ret == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(map_errno(&err, context));
    }
}

/// Atomically writes `data` to a regular file strictly beneath `root`.
/// Creates missing parent directories with mode `0o700`, rejects existing
/// symlinks and non-regular files via `fstatat(AT_SYMLINK_NOFOLLOW)`, writes
/// to `.aether-tmp-<uuid>` with `O_CREAT | O_EXCL | O_NONBLOCK`, syncs data,
/// atomically renames into place, and fsyncs the parent directory.
pub fn write_confined_file(
    root: &Path,
    rel_path: &str,
    data: &[u8],
    max_bytes: usize,
) -> Result<(), SandboxError> {
    if data.len() > max_bytes {
        return Err(SandboxError::SizeLimitExceeded { limit: max_bytes });
    }
    let clean = validate_rel_path(rel_path)?;
    let mut parent_fd = open_confined_dir(root)?;

    let mut components: Vec<&OsStr> = clean
        .components()
        .filter_map(|c| match c {
            Component::Normal(seg) => Some(seg),
            _ => None,
        })
        .collect();
    let leaf = components
        .pop()
        .ok_or_else(|| SandboxError::PathEscape(format!("invalid path: {rel_path}")))?;

    for comp in components {
        let c_comp = os_str_to_cstring(comp)?;
        let mk_ret = unsafe { libc::mkdirat(parent_fd.as_raw_fd(), c_comp.as_ptr(), 0o700) };
        if mk_ret < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                return Err(map_errno(&err, &comp.to_string_lossy()));
            }
        }
        let dir_how = OpenHow {
            // RESOLVE_NO_SYMLINKS rejects symlinks at every component with ELOOP;
            // omitting O_NOFOLLOW avoids Linux reporting ENOTDIR on a symlinked directory.
            flags: (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
            mode: 0,
            resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
        };
        parent_fd = sys_openat2(parent_fd.as_raw_fd(), &c_comp, &dir_how)
            .map_err(|e| map_errno(&e, &comp.to_string_lossy()))?;
    }

    let c_leaf = os_str_to_cstring(leaf)?;
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    let st_ret = unsafe {
        libc::fstatat(
            parent_fd.as_raw_fd(),
            c_leaf.as_ptr(),
            stat.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if st_ret == 0 {
        let st = unsafe { stat.assume_init() };
        let file_type = st.st_mode & libc::S_IFMT;
        if file_type == libc::S_IFLNK {
            return Err(SandboxError::PathEscape(format!(
                "refusing to overwrite symlink: {rel_path}"
            )));
        }
        if file_type != libc::S_IFREG {
            return Err(SandboxError::NonRegularFile(format!(
                "refusing to overwrite non-regular file: {rel_path}"
            )));
        }
    } else {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOENT) {
            return Err(map_errno(&err, rel_path));
        }
    }

    let tmp_name = format!(".aether-tmp-{}", Uuid::new_v4());
    let c_tmp = CString::new(tmp_name.as_str())
        .map_err(|_| SandboxError::Io("invalid temp file name".to_string()))?;
    let tmp_how = OpenHow {
        flags: (libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC | libc::O_NONBLOCK)
            as u64,
        mode: 0o600,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };
    let tmp_fd = sys_openat2(parent_fd.as_raw_fd(), &c_tmp, &tmp_how)
        .map_err(|e| map_errno(&e, &tmp_name))?;

    let write_res: Result<(), SandboxError> = (|| {
        use std::io::Write;
        let mut tmp_file = File::from(tmp_fd);
        tmp_file
            .write_all(data)
            .map_err(|e| map_errno(&e, &tmp_name))?;
        tmp_file.sync_data().map_err(|e| map_errno(&e, &tmp_name))?;
        drop(tmp_file);

        let rn_ret = unsafe {
            libc::renameat(
                parent_fd.as_raw_fd(),
                c_tmp.as_ptr(),
                parent_fd.as_raw_fd(),
                c_leaf.as_ptr(),
            )
        };
        if rn_ret < 0 {
            return Err(map_errno(&std::io::Error::last_os_error(), rel_path));
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        unsafe {
            libc::unlinkat(parent_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
        }
        return Err(err);
    }

    fsync_fd(parent_fd.as_raw_fd(), rel_path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    #[test]
    fn valid_write_and_read() {
        let dir = TempDir::new().unwrap();
        let data = b"hello aether sandbox";
        write_confined_file(dir.path(), "hello.txt", data, 1024).unwrap();
        let got = read_confined_file(dir.path(), "hello.txt", 1024).unwrap();
        assert_eq!(got, data);

        // Overwriting an existing regular file succeeds atomically.
        let updated = b"updated contents";
        write_confined_file(dir.path(), "hello.txt", updated, 1024).unwrap();
        let got = read_confined_file(dir.path(), "hello.txt", 1024).unwrap();
        assert_eq!(got, updated);
    }

    #[test]
    fn nested_write_creates_dirs() {
        let dir = TempDir::new().unwrap();
        let data = b"deeply nested";
        write_confined_file(dir.path(), "a/b/c/note.txt", data, 1024).unwrap();
        let got = read_confined_file(dir.path(), "a/b/c/note.txt", 1024).unwrap();
        assert_eq!(got, data);
    }

    #[test]
    fn validate_rel_path_rejects_bad_paths() {
        assert!(matches!(
            validate_rel_path(""),
            Err(SandboxError::PathEscape(_))
        ));
        assert!(matches!(
            validate_rel_path("."),
            Err(SandboxError::PathEscape(_))
        ));
        assert!(matches!(
            validate_rel_path("./."),
            Err(SandboxError::PathEscape(_))
        ));
        assert!(matches!(
            validate_rel_path("/etc/passwd"),
            Err(SandboxError::PathEscape(_))
        ));
        assert!(matches!(
            validate_rel_path("../secret.txt"),
            Err(SandboxError::PathEscape(_))
        ));
        assert!(matches!(
            validate_rel_path("sub/../../secret.txt"),
            Err(SandboxError::PathEscape(_))
        ));
        assert!(matches!(
            validate_rel_path("foo\0bar"),
            Err(SandboxError::PathEscape(_))
        ));
    }

    #[test]
    fn traversal_rejected() {
        let parent = TempDir::new().unwrap();
        let ws = parent.path().join("ws");
        std::fs::create_dir(&ws).unwrap();
        std::fs::write(parent.path().join("secret.txt"), b"top-secret").unwrap();

        let err = read_confined_file(&ws, "../secret.txt", 1024).unwrap_err();
        assert!(matches!(err, SandboxError::PathEscape(_)), "got {err:?}");
        let err = write_confined_file(&ws, "../pwned.txt", b"x", 1024).unwrap_err();
        assert!(matches!(err, SandboxError::PathEscape(_)), "got {err:?}");
    }

    #[test]
    fn root_symlink_escape_rejected() {
        let parent = TempDir::new().unwrap();
        let real = parent.path().join("real");
        let link = parent.path().join("link_root");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("file.txt"), b"secret").unwrap();
        symlink(&real, &link).unwrap();

        let err = open_confined_dir(&link).unwrap_err();
        assert!(matches!(err, SandboxError::PathEscape(_)), "got {err:?}");
        let err = read_confined_file(&link, "file.txt", 1024).unwrap_err();
        assert!(matches!(err, SandboxError::PathEscape(_)), "got {err:?}");
        let err = write_confined_file(&link, "out.txt", b"x", 1024).unwrap_err();
        assert!(matches!(err, SandboxError::PathEscape(_)), "got {err:?}");
    }

    #[test]
    fn leaf_and_parent_symlink_escape_rejected() {
        let parent = TempDir::new().unwrap();
        let ws = parent.path().join("ws");
        std::fs::create_dir(&ws).unwrap();
        let secret = parent.path().join("secret.txt");
        std::fs::write(&secret, b"top-secret").unwrap();

        let leaf_link = ws.join("escape_link");
        symlink(&secret, &leaf_link).unwrap();

        let err = read_confined_file(&ws, "escape_link", 1024).unwrap_err();
        assert!(matches!(err, SandboxError::PathEscape(_)), "got {err:?}");
        let err = write_confined_file(&ws, "escape_link", b"overwrite", 1024).unwrap_err();
        assert!(matches!(err, SandboxError::PathEscape(_)), "got {err:?}");

        let sub_dir = parent.path().join("outside_dir");
        std::fs::create_dir(&sub_dir).unwrap();
        symlink(&sub_dir, ws.join("dir_link")).unwrap();
        let err = write_confined_file(&ws, "dir_link/evil.txt", b"x", 1024).unwrap_err();
        assert!(matches!(err, SandboxError::PathEscape(_)), "got {err:?}");
    }

    #[test]
    fn fifo_rejected_without_blocking() {
        let dir = TempDir::new().unwrap();
        let fifo = dir.path().join("pipe.fifo");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        let ret = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(ret, 0);

        let err = read_confined_file(dir.path(), "pipe.fifo", 1024).unwrap_err();
        assert!(
            matches!(err, SandboxError::NonRegularFile(_)),
            "got {err:?}"
        );
        let err = write_confined_file(dir.path(), "pipe.fifo", b"x", 1024).unwrap_err();
        assert!(
            matches!(err, SandboxError::NonRegularFile(_)),
            "got {err:?}"
        );
    }

    #[test]
    fn size_limit_exceeded_on_read_and_write() {
        let dir = TempDir::new().unwrap();
        let err = write_confined_file(dir.path(), "big.txt", b"0123456789", 5).unwrap_err();
        assert!(
            matches!(err, SandboxError::SizeLimitExceeded { limit: 5 }),
            "got {err:?}"
        );

        write_confined_file(dir.path(), "data.txt", b"0123456789", 10).unwrap();
        let err = read_confined_file(dir.path(), "data.txt", 9).unwrap_err();
        assert!(
            matches!(err, SandboxError::SizeLimitExceeded { limit: 9 }),
            "got {err:?}"
        );
        let exact = read_confined_file(dir.path(), "data.txt", 10).unwrap();
        assert_eq!(exact, b"0123456789");
    }

    #[test]
    fn not_found_and_directory_read_mapped() {
        let dir = TempDir::new().unwrap();
        let err = read_confined_file(dir.path(), "missing.txt", 1024).unwrap_err();
        assert!(matches!(err, SandboxError::NotFound(_)), "got {err:?}");

        std::fs::create_dir(dir.path().join("subdir")).unwrap();
        let err = read_confined_file(dir.path(), "subdir", 1024).unwrap_err();
        assert!(
            matches!(err, SandboxError::NonRegularFile(_)),
            "got {err:?}"
        );
    }
}
