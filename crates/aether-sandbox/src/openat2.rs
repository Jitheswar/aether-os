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

pub(crate) fn sys_openat2_raw(
    dirfd: RawFd,
    path: &CStr,
    how: &OpenHow,
) -> Result<OwnedFd, std::io::Error> {
    sys_openat2(dirfd, path, how)
}

pub(crate) fn map_errno_ctx(err: &std::io::Error, context: &str) -> SandboxError {
    map_errno(err, context)
}

pub(crate) fn os_str_to_cstring_pub(s: &OsStr) -> Result<CString, SandboxError> {
    os_str_to_cstring(s)
}

pub(crate) fn fstat_fd_pub(fd: RawFd, context: &str) -> Result<libc::stat, SandboxError> {
    fstat_fd(fd, context)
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

/// Opens a regular file at `path` with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`,
/// returning the opened `OwnedFd` and its `libc::stat` after verifying `S_ISREG`.
///
/// Rejects symlinks (`ELOOP` -> `PathEscape`), directories, FIFOs, and device nodes
/// (`NonRegularFile`) without blocking.
pub fn open_regular_file_nofollow(path: &Path) -> Result<(OwnedFd, libc::stat), SandboxError> {
    if path.as_os_str().is_empty() {
        return Err(SandboxError::PathEscape("file path is empty".to_string()));
    }
    let c_path = path_to_cstring(path)?;
    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if raw_fd < 0 {
        return Err(map_errno(
            &std::io::Error::last_os_error(),
            &path.display().to_string(),
        ));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let st = fstat_fd(fd.as_raw_fd(), &path.display().to_string())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(SandboxError::NonRegularFile(path.display().to_string()));
    }
    Ok((fd, st))
}

fn fstat_fd(fd: RawFd, context: &str) -> Result<libc::stat, SandboxError> {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd, stat.as_mut_ptr()) } != 0 {
        return Err(map_errno(&std::io::Error::last_os_error(), context));
    }
    Ok(unsafe { stat.assume_init() })
}

/// Reads a regular file at `path` without following a leaf symlink or blocking on FIFOs,
/// bounded by `max_bytes`.
///
/// Opens with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, verifies `fstat` is
/// `S_ISREG`, and reads at most `max_bytes + 1` bytes (returning
/// `SandboxError::SizeLimitExceeded` if larger).
pub fn read_regular_file_nofollow(path: &Path, max_bytes: usize) -> Result<Vec<u8>, SandboxError> {
    let (fd, _st) = open_regular_file_nofollow(path)?;
    let file = File::from(fd);
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| map_errno(&e, &path.display().to_string()))?;
    if buf.len() > max_bytes {
        return Err(SandboxError::SizeLimitExceeded { limit: max_bytes });
    }
    Ok(buf)
}

/// Validates that `path` is a real directory (no symlinks or magiclinks anywhere in
/// the path via `open_confined_dir`), owned by `euid`, with mode `<= 0o700`
/// (`mode & 0o077 == 0`), and returns the non-`O_PATH` directory `OwnedFd` suitable
/// for `fstat` and `flock`.
pub fn validate_dir_0700_owned(path: &Path, euid: u32) -> Result<OwnedFd, SandboxError> {
    let fd = open_confined_dir(path)?;
    let st = fstat_fd(fd.as_raw_fd(), &path.display().to_string())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(SandboxError::NonRegularFile(format!(
            "not a directory: {}",
            path.display()
        )));
    }
    if st.st_uid != euid {
        return Err(SandboxError::PermissionDenied(format!(
            "directory {} owned by uid {}, expected {}",
            path.display(),
            st.st_uid,
            euid
        )));
    }
    let perm = st.st_mode & 0o777;
    if (perm & 0o077) != 0 {
        return Err(SandboxError::PermissionDenied(format!(
            "directory {} has insecure mode {perm:o} (expected 0700 or stricter)",
            path.display()
        )));
    }
    Ok(fd)
}

/// Advisory cross-process exclusive lock on a validated `auth_home` directory FD
/// backed by `flock(LOCK_EX | LOCK_NB)`, explicitly calling `flock(LOCK_UN)` on drop.
pub struct AuthDirLock {
    fd: OwnedFd,
}

impl AuthDirLock {
    /// Attempts a non-blocking exclusive `flock` on an already-opened directory FD
    /// (must be opened with `open_confined_dir`, never `O_PATH`).
    ///
    /// Returns `Ok(None)` on contention (`EWOULDBLOCK` / `EAGAIN`).
    pub fn try_lock(fd: OwnedFd) -> Result<Option<Self>, SandboxError> {
        let rc = unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(Some(Self { fd }));
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) || err.raw_os_error() == Some(libc::EAGAIN)
        {
            return Ok(None);
        }
        Err(map_errno(&err, "flock auth directory"))
    }

    /// Validates `path` with `validate_dir_0700_owned` and attempts a non-blocking
    /// exclusive `flock`.
    pub fn try_lock_path_0700(path: &Path, euid: u32) -> Result<Option<Self>, SandboxError> {
        let fd = validate_dir_0700_owned(path, euid)?;
        Self::try_lock(fd)
    }

    /// Returns the underlying locked directory descriptor.
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl Drop for AuthDirLock {
    fn drop(&mut self) {
        let _ = unsafe { libc::flock(self.fd.as_raw_fd(), libc::LOCK_UN) };
    }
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

/// Opens the directory `rel` beneath `dir`, creating the missing parts of it with mode `0o700`.
/// Refuses symlinks, and paths that lead out of `dir`. An empty `rel` stands for `dir` itself.
pub(crate) fn create_dirs_beneath(mut dir: OwnedFd, rel: &Path) -> Result<OwnedFd, SandboxError> {
    for comp in rel {
        let c_comp = os_str_to_cstring(comp)?;
        let mk_ret = unsafe { libc::mkdirat(dir.as_raw_fd(), c_comp.as_ptr(), 0o700) };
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
        dir = sys_openat2(dir.as_raw_fd(), &c_comp, &dir_how)
            .map_err(|e| map_errno(&e, &comp.to_string_lossy()))?;
    }
    Ok(dir)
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
    let (Some(parent), Some(leaf)) = (clean.parent(), clean.file_name()) else {
        return Err(SandboxError::PathEscape(format!(
            "invalid path: {rel_path}"
        )));
    };
    let parent_fd = create_dirs_beneath(open_confined_dir(root)?, parent)?;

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

/// Ensures `path` exists as a directory owned by the effective UID with mode `<= 0o700`
/// (`mode & 0o077 == 0`), creating any missing trailing components with mode `0o700`
/// without traversing symlinks.
pub fn ensure_private_dir_0700(path: &Path) -> Result<(), SandboxError> {
    if path.as_os_str().is_empty() {
        return Err(SandboxError::PathEscape(
            "directory path is empty".to_string(),
        ));
    }
    if !path.is_absolute() {
        return Err(SandboxError::PathEscape(format!(
            "directory path must be absolute: {}",
            path.display()
        )));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(SandboxError::PathEscape(format!(
            "directory path must not contain '..': {}",
            path.display()
        )));
    }
    let _ = path_to_cstring(path)?;

    let euid = unsafe { libc::geteuid() };

    // Find the longest existing prefix without following symlinks.
    let mut existing = PathBuf::new();
    let mut missing = PathBuf::new();
    let mut hit_missing = false;
    for comp in path.components() {
        if hit_missing {
            missing.push(comp.as_os_str());
            continue;
        }
        let candidate = existing.join(comp.as_os_str());
        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SandboxError::PathEscape(format!(
                        "directory path must not contain symlinks: {}",
                        candidate.display()
                    )));
                }
                if !meta.is_dir() {
                    return Err(SandboxError::NonRegularFile(format!(
                        "path component is not a directory: {}",
                        candidate.display()
                    )));
                }
                existing = candidate;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                hit_missing = true;
                missing.push(comp.as_os_str());
            }
            Err(e) => return Err(map_errno(&e, &candidate.display().to_string())),
        }
    }

    if !missing.as_os_str().is_empty() {
        let base_fd = open_confined_dir(&existing)?;
        let _ = create_dirs_beneath(base_fd, &missing)?;
    }

    let _ = validate_dir_0700_owned(path, euid)?;
    Ok(())
}

/// Opens `path` strictly via parent `open_confined_dir` + leaf `openat2`
/// (`O_RDONLY | O_CLOEXEC | O_NONBLOCK`, `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`),
/// verifies `S_ISREG`, `uid == geteuid()`, and file mode (`== 0o600` if `require_exact_0600`,
/// else `(mode & 0o177) == 0`), and reads up to `max_bytes`.
pub fn read_owned_private_file(
    path: &Path,
    max_bytes: usize,
    require_exact_0600: bool,
) -> Result<Vec<u8>, SandboxError> {
    if path.as_os_str().is_empty() {
        return Err(SandboxError::PathEscape("file path is empty".to_string()));
    }
    let (Some(parent), Some(leaf)) = (path.parent(), path.file_name()) else {
        return Err(SandboxError::PathEscape(format!(
            "invalid private file path: {}",
            path.display()
        )));
    };
    let parent_dir = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let parent_fd = open_confined_dir(parent_dir)?;
    let c_leaf = os_str_to_cstring(leaf)?;
    let how = OpenHow {
        flags: (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK) as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };
    let fd = sys_openat2(parent_fd.as_raw_fd(), &c_leaf, &how)
        .map_err(|e| map_errno(&e, &path.display().to_string()))?;
    let st = fstat_fd(fd.as_raw_fd(), &path.display().to_string())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(SandboxError::NonRegularFile(path.display().to_string()));
    }
    let euid = unsafe { libc::geteuid() };
    if st.st_uid != euid {
        return Err(SandboxError::PermissionDenied(format!(
            "file {} must be owned by uid {euid} (found {})",
            path.display(),
            st.st_uid
        )));
    }
    let mode = st.st_mode & 0o777;
    if require_exact_0600 {
        if mode != 0o600 {
            return Err(SandboxError::PermissionDenied(format!(
                "file {} must have exact mode 0o600 (found 0o{mode:o})",
                path.display()
            )));
        }
    } else if (mode & 0o177) != 0 {
        return Err(SandboxError::PermissionDenied(format!(
            "file {} must have mode 0o600 or stricter (found 0o{mode:o})",
            path.display()
        )));
    }
    if st.st_size < 0 || (st.st_size as u64) > (max_bytes as u64) {
        return Err(SandboxError::SizeLimitExceeded { limit: max_bytes });
    }

    let file = File::from(fd);
    let mut buf = Vec::with_capacity((st.st_size as usize).min(max_bytes));
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| map_errno(&e, &path.display().to_string()))?;
    if buf.len() > max_bytes {
        return Err(SandboxError::SizeLimitExceeded { limit: max_bytes });
    }
    Ok(buf)
}

/// Atomically writes `bytes` to `path` with mode `0o600`.
/// Requires an existing symlink-free parent directory (returning `NotFound` if missing)
/// and a valid UTF-8 file name (returning `PathEscape` otherwise), delegating to
/// [`write_confined_file`].
pub fn write_private_file_0600_atomic(
    path: &Path,
    bytes: &[u8],
    max_bytes: usize,
) -> Result<(), SandboxError> {
    if path.as_os_str().is_empty() {
        return Err(SandboxError::PathEscape("file path is empty".to_string()));
    }
    let (Some(parent), Some(leaf)) = (path.parent(), path.file_name()) else {
        return Err(SandboxError::PathEscape(format!(
            "invalid private file path: {}",
            path.display()
        )));
    };
    let parent_dir = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let leaf_str = leaf.to_str().ok_or_else(|| {
        SandboxError::PathEscape(format!("non-UTF-8 file name: {}", path.display()))
    })?;
    write_confined_file(parent_dir, leaf_str, bytes, max_bytes)
}

/// Opens (or creates) a regular append-only log file at `path` with mode `0o600`.
///
/// Opens the parent via [`open_confined_dir`], opens the leaf via `openat2`
/// (`O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NONBLOCK`, `0o600`,
/// `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`), verifies
/// `S_ISREG` and `uid == geteuid()` before calling `fchmod(fd, 0o600)`, and clears
/// `O_NONBLOCK` before returning the `File`.
pub fn open_log_file_0600_append(path: &Path) -> Result<File, SandboxError> {
    if path.as_os_str().is_empty() {
        return Err(SandboxError::PathEscape("log path is empty".to_string()));
    }
    let (Some(parent), Some(leaf)) = (path.parent(), path.file_name()) else {
        return Err(SandboxError::PathEscape(format!(
            "invalid log file path: {}",
            path.display()
        )));
    };
    let parent_dir = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let parent_fd = open_confined_dir(parent_dir)?;
    let c_leaf = os_str_to_cstring(leaf)?;
    let how = OpenHow {
        flags: (libc::O_WRONLY
            | libc::O_CREAT
            | libc::O_APPEND
            | libc::O_CLOEXEC
            | libc::O_NONBLOCK) as u64,
        mode: 0o600,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };
    let fd = sys_openat2(parent_fd.as_raw_fd(), &c_leaf, &how).map_err(|e| {
        if e.raw_os_error() == Some(libc::ENXIO) {
            SandboxError::NonRegularFile(format!(
                "refusing to open FIFO/non-regular log file: {}",
                path.display()
            ))
        } else {
            map_errno(&e, &path.display().to_string())
        }
    })?;
    let st = fstat_fd(fd.as_raw_fd(), &path.display().to_string())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(SandboxError::NonRegularFile(path.display().to_string()));
    }
    let euid = unsafe { libc::geteuid() };
    if st.st_uid != euid {
        return Err(SandboxError::PermissionDenied(format!(
            "log file {} must be owned by uid {euid} (found {})",
            path.display(),
            st.st_uid
        )));
    }
    if unsafe { libc::fchmod(fd.as_raw_fd(), 0o600) } != 0 {
        return Err(map_errno(
            &std::io::Error::last_os_error(),
            &path.display().to_string(),
        ));
    }
    let cur_flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if cur_flags < 0 {
        return Err(map_errno(
            &std::io::Error::last_os_error(),
            &path.display().to_string(),
        ));
    }
    if (cur_flags & libc::O_NONBLOCK) != 0
        && unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, cur_flags & !libc::O_NONBLOCK) } < 0
    {
        return Err(map_errno(
            &std::io::Error::last_os_error(),
            &path.display().to_string(),
        ));
    }
    Ok(File::from(fd))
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

    #[test]
    fn read_regular_file_nofollow_enforces_type_symlink_and_size() {
        let dir = TempDir::new().unwrap();
        let file_path = dir.path().join("ok.txt");
        std::fs::write(&file_path, b"abcdef").unwrap();

        assert_eq!(
            read_regular_file_nofollow(&file_path, 6).unwrap(),
            b"abcdef"
        );
        assert!(matches!(
            read_regular_file_nofollow(&file_path, 5),
            Err(SandboxError::SizeLimitExceeded { limit: 5 })
        ));
        assert!(matches!(
            read_regular_file_nofollow(&dir.path().join("missing"), 64),
            Err(SandboxError::NotFound(_))
        ));

        let link_path = dir.path().join("link.txt");
        symlink(&file_path, &link_path).unwrap();
        assert!(matches!(
            read_regular_file_nofollow(&link_path, 64),
            Err(SandboxError::PathEscape(_))
        ));

        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        assert!(matches!(
            read_regular_file_nofollow(&sub, 64),
            Err(SandboxError::NonRegularFile(_))
        ));

        let fifo = dir.path().join("hang.fifo");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        assert!(matches!(
            read_regular_file_nofollow(&fifo, 64),
            Err(SandboxError::NonRegularFile(_))
        ));
    }

    #[test]
    fn validate_dir_0700_owned_and_auth_dir_lock_lifecycle() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let euid = unsafe { libc::geteuid() };

        // Insecure mode 0o755 rejected.
        let bad = dir.path().join("bad");
        std::fs::create_dir(&bad).unwrap();
        std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            validate_dir_0700_owned(&bad, euid),
            Err(SandboxError::PermissionDenied(_))
        ));

        // Symlinked directory rejected.
        let good = dir.path().join("good");
        std::fs::create_dir(&good).unwrap();
        std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = dir.path().join("link");
        symlink(&good, &link).unwrap();
        assert!(matches!(
            validate_dir_0700_owned(&link, euid),
            Err(SandboxError::PathEscape(_))
        ));

        // Wrong expected UID rejected.
        assert!(matches!(
            validate_dir_0700_owned(&good, euid.wrapping_add(1)),
            Err(SandboxError::PermissionDenied(_))
        ));

        // Contention and release on drop.
        let lock1 = AuthDirLock::try_lock_path_0700(&good, euid)
            .unwrap()
            .expect("first lock should succeed");
        let lock2 = AuthDirLock::try_lock_path_0700(&good, euid).unwrap();
        assert!(
            lock2.is_none(),
            "second concurrent lock must report contention"
        );
        drop(lock1);
        let lock3 = AuthDirLock::try_lock_path_0700(&good, euid)
            .unwrap()
            .expect("lock after drop should succeed");
        drop(lock3);
    }

    #[test]
    fn ensure_private_dir_0700_and_private_file_helpers() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let nested = dir.path().join("a/b/c");
        ensure_private_dir_0700(&nested).unwrap();
        for p in [dir.path().join("a"), dir.path().join("a/b"), nested.clone()] {
            let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "expected 0o700 for {}", p.display());
        }

        // Insecure existing dir rejected.
        let loose = dir.path().join("loose");
        std::fs::create_dir(&loose).unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            ensure_private_dir_0700(&loose),
            Err(SandboxError::PermissionDenied(_))
        ));

        // Symlinked dir rejected.
        let link_dir = dir.path().join("link_dir");
        symlink(&nested, &link_dir).unwrap();
        assert!(matches!(
            ensure_private_dir_0700(&link_dir),
            Err(SandboxError::PathEscape(_))
        ));

        // Missing parent fails with NotFound on atomic write.
        let missing_parent_file = dir.path().join("does-not-exist/file.json");
        assert!(matches!(
            write_private_file_0600_atomic(&missing_parent_file, b"{}", 64),
            Err(SandboxError::NotFound(_))
        ));

        // Atomic write creates 0o600 file readable by read_owned_private_file.
        let cfg = nested.join("config.json");
        write_private_file_0600_atomic(&cfg, br#"{"ok":true}"#, 64).unwrap();
        let mode = std::fs::metadata(&cfg).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(
            read_owned_private_file(&cfg, 64, true).unwrap(),
            br#"{"ok":true}"#
        );

        // 0o400 rejected when require_exact_0600=true, accepted when false.
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(matches!(
            read_owned_private_file(&cfg, 64, true),
            Err(SandboxError::PermissionDenied(_))
        ));
        assert_eq!(
            read_owned_private_file(&cfg, 64, false).unwrap(),
            br#"{"ok":true}"#
        );

        // 0o644 rejected in both modes.
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            read_owned_private_file(&cfg, 64, false),
            Err(SandboxError::PermissionDenied(_))
        ));

        // Symlinked parent rejected on read_owned_private_file.
        assert!(matches!(
            read_owned_private_file(&link_dir.join("config.json"), 64, false),
            Err(SandboxError::PathEscape(_))
        ));

        // FIFO rejected without blocking on open_log_file_0600_append and read_owned_private_file.
        let fifo = nested.join("log.fifo");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        assert!(matches!(
            open_log_file_0600_append(&fifo),
            Err(SandboxError::NonRegularFile(_))
        ));
        assert!(matches!(
            read_owned_private_file(&fifo, 64, false),
            Err(SandboxError::NonRegularFile(_))
        ));

        // Regular log file created with 0o600 and tightened if previously 0o644.
        let log_path = nested.join("aetherd.log");
        {
            use std::io::Write;
            let mut f = open_log_file_0600_append(&log_path).unwrap();
            f.write_all(b"line1\n").unwrap();
        }
        assert_eq!(
            std::fs::metadata(&log_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        std::fs::set_permissions(&log_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        {
            use std::io::Write;
            let mut f = open_log_file_0600_append(&log_path).unwrap();
            f.write_all(b"line2\n").unwrap();
        }
        assert_eq!(
            std::fs::metadata(&log_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::read_to_string(&log_path).unwrap(),
            "line1\nline2\n"
        );
    }
}
