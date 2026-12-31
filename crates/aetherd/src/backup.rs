use std::collections::HashSet;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

use aether_proto::{BackupManifest, BackupVerifyResult, ErrorCode, ProtocolError};
use rusqlite::{Connection, OpenFlags};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::audit::verify_chain_on_conn;
use crate::daemon::ensure_dir_0700;
use crate::lock::InstanceLock;
use crate::migrations::{
    verify_quick_check, AUDIT_SCHEMA_VERSION, SEMFS_SCHEMA_VERSION, STATE_SCHEMA_VERSION,
};

pub const BACKUP_DB_FILES: [&str; 3] = ["state.db", "audit.db", "semfs.db"];
pub const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
pub const RESTORE_MARKER_FILE: &str = "restore.in_progress";

fn proto_err(code: ErrorCode, message: impl Into<String>) -> ProtocolError {
    ProtocolError {
        code,
        message: message.into(),
    }
}

fn open_dir_nosymlink(path: &Path) -> Result<OwnedFd, ProtocolError> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| proto_err(ErrorCode::InvalidRequest, "path contains NUL byte"))?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        return Err(proto_err(
            ErrorCode::SandboxDenied,
            format!(
                "cannot open directory {} without symlinks: {e}",
                path.display()
            ),
        ));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn openat_reg_nosymlink(dir_fd: &OwnedFd, name: &str) -> Result<File, ProtocolError> {
    if name.is_empty() || name.contains('/') || name == "." || name == ".." {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            format!("invalid backup filename '{name}'"),
        ));
    }
    let c_name = CString::new(name)
        .map_err(|_| proto_err(ErrorCode::InvalidRequest, "filename contains NUL byte"))?;
    let fd = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        return Err(proto_err(
            ErrorCode::SandboxDenied,
            format!("cannot safely open backup file '{name}': {e}"),
        ));
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file.metadata().map_err(|e| {
        proto_err(
            ErrorCode::Internal,
            format!("fstat failed for '{name}': {e}"),
        )
    })?;
    if !meta.file_type().is_file() {
        return Err(proto_err(
            ErrorCode::SandboxDenied,
            format!("backup entry '{name}' is not a regular file"),
        ));
    }
    Ok(file)
}

fn list_dir_entries_strict(dir_fd: &OwnedFd) -> Result<HashSet<String>, ProtocolError> {
    let mut allowed: HashSet<&str> = BACKUP_DB_FILES.into_iter().collect();
    allowed.insert("manifest.json");
    let mut found = HashSet::new();

    // Duplicate dir_fd so fdopendir takes ownership of the dup without closing dir_fd.
    let dup_fd = unsafe { libc::fcntl(dir_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(proto_err(
            ErrorCode::Internal,
            format!("dup dir fd: {}", std::io::Error::last_os_error()),
        ));
    }
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        let e = std::io::Error::last_os_error();
        unsafe {
            libc::close(dup_fd);
        }
        return Err(proto_err(
            ErrorCode::Internal,
            format!("fdopendir failed: {e}"),
        ));
    }
    let res = (|| -> Result<HashSet<String>, ProtocolError> {
        loop {
            let ent = unsafe { libc::readdir(dirp) };
            if ent.is_null() {
                break;
            }
            let name_c = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
            let name_str = name_c.to_str().map_err(|_| {
                proto_err(
                    ErrorCode::InvalidRequest,
                    "backup directory contains non-UTF-8 entry",
                )
            })?;
            if name_str == "." || name_str == ".." {
                continue;
            }
            if !allowed.contains(name_str) {
                return Err(proto_err(
                    ErrorCode::SandboxDenied,
                    format!("unexpected extra entry '{name_str}' in backup directory"),
                ));
            }
            // Validate regular file type without following symlinks via fstatat.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                libc::fstatat(
                    dir_fd.as_raw_fd(),
                    name_c.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc != 0 {
                return Err(proto_err(
                    ErrorCode::Internal,
                    format!("fstatat '{name_str}': {}", std::io::Error::last_os_error()),
                ));
            }
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
                return Err(proto_err(
                    ErrorCode::SandboxDenied,
                    format!("backup entry '{name_str}' is not a regular file (symlink/dir/special rejected)"),
                ));
            }
            found.insert(name_str.to_string());
        }
        for req in &allowed {
            if !found.contains(*req) {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    format!("missing required backup file '{req}'"),
                ));
            }
        }
        Ok(found)
    })();
    unsafe {
        libc::closedir(dirp);
    }
    res
}

fn read_manifest_from_dir(dir_fd: &OwnedFd) -> Result<BackupManifest, ProtocolError> {
    let mut file = openat_reg_nosymlink(dir_fd, "manifest.json")?;
    let meta = file
        .metadata()
        .map_err(|e| proto_err(ErrorCode::Internal, format!("stat manifest.json: {e}")))?;
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid || (meta.mode() & 0o077) != 0 {
        return Err(proto_err(
            ErrorCode::SandboxDenied,
            format!(
                "manifest.json must be owned by uid {euid} with no group/other perms (found uid={}, mode={:o})",
                meta.uid(),
                meta.mode() & 0o777
            ),
        ));
    }
    if meta.len() == 0 || meta.len() > MAX_MANIFEST_BYTES as u64 {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            format!(
                "manifest.json size {} out of bounds (1..={MAX_MANIFEST_BYTES})",
                meta.len()
            ),
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    Read::by_ref(&mut file)
        .take((MAX_MANIFEST_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| proto_err(ErrorCode::Internal, format!("read manifest.json: {e}")))?;
    if buf.len() > MAX_MANIFEST_BYTES {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            "manifest.json exceeds 1 MiB limit",
        ));
    }
    let manifest: BackupManifest = serde_json::from_slice(&buf).map_err(|e| {
        proto_err(
            ErrorCode::InvalidRequest,
            format!("invalid manifest.json: {e}"),
        )
    })?;

    let mut seen = HashSet::new();
    let expected: HashSet<&str> = BACKUP_DB_FILES.into_iter().collect();
    for entry in &manifest.files {
        if entry.name.contains('/') || entry.name.contains("..") {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                format!("invalid manifest entry name '{}'", entry.name),
            ));
        }
        if !seen.insert(entry.name.as_str()) {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                format!("duplicate manifest entry '{}'", entry.name),
            ));
        }
        if !expected.contains(entry.name.as_str()) {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                format!("unexpected manifest entry '{}'", entry.name),
            ));
        }
    }
    if seen.len() != BACKUP_DB_FILES.len() {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            "manifest.json missing one or more required DB entries",
        ));
    }
    Ok(manifest)
}

fn hash_file_stream(file: &mut File) -> Result<(u64, String), ProtocolError> {
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| proto_err(ErrorCode::Internal, format!("read backup file: {e}")))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((total, hex::encode(hasher.finalize())))
}

fn open_ro_immutable_fd(fd: &File) -> Result<Connection, ProtocolError> {
    let uri = format!("file:/proc/self/fd/{}?mode=ro&immutable=1", fd.as_raw_fd());
    Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| proto_err(ErrorCode::InvalidRequest, format!("open sqlite ro: {e}")))
}

fn verify_sqlite_conn(
    conn: &Connection,
    name: &'static str,
    max_version: i32,
) -> Result<i32, ProtocolError> {
    let version: i32 = conn
        .query_row("PRAGMA user_version;", [], |r| r.get(0))
        .map_err(|e| {
            proto_err(
                ErrorCode::InvalidRequest,
                format!("{name} user_version: {e}"),
            )
        })?;
    if version < 0 || version > max_version {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            format!("unsupported {name} schema version {version} (supported: 0..={max_version})"),
        ));
    }
    verify_quick_check(conn, name).map_err(|e| {
        proto_err(
            ErrorCode::InvalidRequest,
            format!("{name} integrity check failed: {e}"),
        )
    })?;
    Ok(version)
}

fn max_schema_for_name(name: &str) -> (&'static str, i32) {
    match name {
        "state.db" => ("state.db", STATE_SCHEMA_VERSION),
        "audit.db" => ("audit.db", AUDIT_SCHEMA_VERSION),
        _ => ("semfs.db", SEMFS_SCHEMA_VERSION),
    }
}

/// Verifies a backup directory strictly read-only without path-swap TOCTOU.
pub fn verify_backup_dir(
    backup_dir: &Path,
    hmac_key: Option<&[u8]>,
) -> Result<BackupVerifyResult, ProtocolError> {
    // Reject any intermediate symlink component via openat2 RESOLVE_NO_SYMLINKS, then
    // open a readable directory fd (open_dir_path_nosymlink uses O_PATH which fdopendir rejects).
    let _no_symlink_guard =
        aether_sandbox::openat2::open_dir_path_nosymlink(backup_dir).map_err(|e| {
            proto_err(
                ErrorCode::SandboxDenied,
                format!(
                    "backup dir {} failed nosymlink check: {e}",
                    backup_dir.display()
                ),
            )
        })?;
    let dir_fd = open_dir_nosymlink(backup_dir)?;
    list_dir_entries_strict(&dir_fd)?;
    let manifest = read_manifest_from_dir(&dir_fd)?;

    let mut state_version: Option<i32> = None;
    let mut audit_events_verified: u64 = 0;
    let mut audit_checkpoints_verified: u64 = 0;

    for db_name in BACKUP_DB_FILES {
        let entry = manifest
            .files
            .iter()
            .find(|f| f.name == db_name)
            .ok_or_else(|| proto_err(ErrorCode::InvalidRequest, format!("missing {db_name}")))?;
        let mut file = openat_reg_nosymlink(&dir_fd, db_name)?;
        let (bytes, sha256) = hash_file_stream(&mut file)?;
        if bytes == 0 {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                format!("backup file '{db_name}' is empty (0 bytes)"),
            ));
        }
        if bytes != entry.bytes {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                format!(
                    "backup file '{db_name}' byte length mismatch: actual={bytes}, manifest={}",
                    entry.bytes
                ),
            ));
        }
        if !sha256.eq_ignore_ascii_case(&entry.sha256) {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                format!(
                    "backup file '{db_name}' SHA-256 mismatch: actual={sha256}, manifest={}",
                    entry.sha256
                ),
            ));
        }

        let (label, max_ver) = max_schema_for_name(db_name);
        let conn = open_ro_immutable_fd(&file)?;
        let ver = verify_sqlite_conn(&conn, label, max_ver)?;
        if db_name == "state.db" {
            state_version = Some(ver);
        } else if db_name == "audit.db" {
            let (audit_res, cps) = verify_chain_on_conn(&conn, hmac_key, None).map_err(|e| {
                proto_err(
                    ErrorCode::InvalidRequest,
                    format!("audit.db verification error: {e}"),
                )
            })?;
            if !audit_res.valid {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    format!(
                        "audit.db chain invalid: {}",
                        audit_res.reason.unwrap_or_else(|| "unknown".to_string())
                    ),
                ));
            }
            audit_events_verified = audit_res.checked_entries;
            audit_checkpoints_verified = cps;
        }
    }

    let sv = state_version.unwrap_or(0);
    if manifest.schema_version != sv {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            format!(
                "manifest schema_version ({}) does not match state.db user_version ({sv})",
                manifest.schema_version
            ),
        ));
    }

    Ok(BackupVerifyResult {
        valid: true,
        aether_version: manifest.aether_version,
        schema_version: sv,
        files_verified: BACKUP_DB_FILES.len(),
        audit_events_verified,
        audit_checkpoints_verified,
        detail: "ok".to_string(),
    })
}

fn sync_dir(path: &Path) -> Result<(), ProtocolError> {
    let f = File::open(path)
        .map_err(|e| proto_err(ErrorCode::Internal, format!("open dir for fsync: {e}")))?;
    f.sync_all()
        .map_err(|e| proto_err(ErrorCode::Internal, format!("fsync dir: {e}")))
}

fn same_fd_identity(a: &OwnedFd, b: &OwnedFd) -> bool {
    let (mut sa, mut sb): (libc::stat, libc::stat) =
        unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
    let ra = unsafe { libc::fstat(a.as_raw_fd(), &mut sa) };
    let rb = unsafe { libc::fstat(b.as_raw_fd(), &mut sb) };
    ra == 0 && rb == 0 && sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino
}

/// Restores a verified backup atomically into `state_dir` using two-phase staging
/// and reversible `.bak.<uuid>` swaps under `InstanceLock`.
pub fn restore_backup_dir(
    backup_dir: &Path,
    state_dir: &Path,
    hmac_key: Option<&[u8]>,
    force: bool,
) -> Result<BackupVerifyResult, ProtocolError> {
    let euid = unsafe { libc::geteuid() };
    let backup_fd = open_dir_nosymlink(backup_dir)?;
    list_dir_entries_strict(&backup_fd)?;
    let manifest = read_manifest_from_dir(&backup_fd)?;

    ensure_dir_0700(state_dir, euid)
        .map_err(|e| proto_err(ErrorCode::SandboxDenied, e.to_string()))?;
    let state_fd = open_dir_nosymlink(state_dir)?;
    if same_fd_identity(&backup_fd, &state_fd) {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            "backup_dir and state_dir must be distinct directories",
        ));
    }
    let canon_state = fs::canonicalize(state_dir).map_err(|e| {
        proto_err(
            ErrorCode::SandboxDenied,
            format!("canonicalize state_dir: {e}"),
        )
    })?;

    let _lock = InstanceLock::acquire(canon_state.join("aetherd.lock")).map_err(|e| {
        proto_err(
            ErrorCode::PermissionDenied,
            format!("cannot acquire daemon lock (is aetherd running?): {e}"),
        )
    })?;

    if !force {
        for db_name in BACKUP_DB_FILES {
            if fs::symlink_metadata(canon_state.join(db_name)).is_ok() {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    format!(
                        "existing database '{}' found in state_dir; pass --force to overwrite",
                        db_name
                    ),
                ));
            }
        }
    }

    let op_id = Uuid::new_v4();
    let mut staged_paths = Vec::with_capacity(BACKUP_DB_FILES.len());
    let mut state_version: Option<i32> = None;
    let mut audit_events_verified: u64 = 0;
    let mut audit_checkpoints_verified: u64 = 0;

    // Phase 1: Single-pass copy from O_NOFOLLOW|O_NONBLOCK fds into private 0o600 temp files,
    // computing SHA-256 + byte count and verifying SQLite integrity on the staged copies.
    let stage_res = (|| -> Result<(), ProtocolError> {
        for db_name in BACKUP_DB_FILES {
            let entry = manifest
                .files
                .iter()
                .find(|f| f.name == db_name)
                .ok_or_else(|| {
                    proto_err(ErrorCode::InvalidRequest, format!("missing {db_name}"))
                })?;
            let mut src = openat_reg_nosymlink(&backup_fd, db_name)?;
            let tmp_path = canon_state.join(format!("{db_name}.restore.{op_id}.tmp"));
            let mut dst = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&tmp_path)
                .map_err(|e| {
                    proto_err(
                        ErrorCode::Internal,
                        format!("create staged file {}: {e}", tmp_path.display()),
                    )
                })?;
            staged_paths.push((db_name, tmp_path.clone()));

            let mut hasher = Sha256::new();
            let mut total: u64 = 0;
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = src
                    .read(&mut buf)
                    .map_err(|e| proto_err(ErrorCode::Internal, format!("read {db_name}: {e}")))?;
                if n == 0 {
                    break;
                }
                dst.write_all(&buf[..n]).map_err(|e| {
                    proto_err(ErrorCode::Internal, format!("write staged {db_name}: {e}"))
                })?;
                hasher.update(&buf[..n]);
                total = total.saturating_add(n as u64);
            }
            dst.sync_all().map_err(|e| {
                proto_err(ErrorCode::Internal, format!("fsync staged {db_name}: {e}"))
            })?;
            dst.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    proto_err(ErrorCode::Internal, format!("fchmod staged {db_name}: {e}"))
                })?;
            drop(dst);

            let sha = hex::encode(hasher.finalize());
            if total == 0 || total != entry.bytes || !sha.eq_ignore_ascii_case(&entry.sha256) {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    format!(
                        "backup verification failed for '{db_name}' (bytes={total}/{}, sha match={})",
                        entry.bytes,
                        sha.eq_ignore_ascii_case(&entry.sha256)
                    ),
                ));
            }

            let ro_file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&tmp_path)
                .map_err(|e| {
                    proto_err(
                        ErrorCode::InvalidRequest,
                        format!("reopen staged {db_name}: {e}"),
                    )
                })?;
            let conn = open_ro_immutable_fd(&ro_file)?;
            let (label, max_ver) = max_schema_for_name(db_name);
            let ver = verify_sqlite_conn(&conn, label, max_ver)?;
            if db_name == "state.db" {
                state_version = Some(ver);
            } else if db_name == "audit.db" {
                let (audit_res, cps) =
                    verify_chain_on_conn(&conn, hmac_key, None).map_err(|e| {
                        proto_err(
                            ErrorCode::InvalidRequest,
                            format!("audit.db verification failed: {e}"),
                        )
                    })?;
                if !audit_res.valid {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        format!(
                            "audit.db chain invalid: {}",
                            audit_res.reason.unwrap_or_else(|| "unknown".to_string())
                        ),
                    ));
                }
                audit_events_verified = audit_res.checked_entries;
                audit_checkpoints_verified = cps;
            }
        }
        let sv = state_version.unwrap_or(0);
        if manifest.schema_version != sv {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                format!(
                    "manifest schema_version ({}) does not match state.db user_version ({sv})",
                    manifest.schema_version
                ),
            ));
        }
        Ok(())
    })();

    if let Err(e) = stage_res {
        for (_, tmp) in &staged_paths {
            let _ = fs::remove_file(tmp);
        }
        return Err(e);
    }

    // Phase 2: Write restore.in_progress marker, swap live DBs (+ sidecars) to .bak, rename staged.
    let marker_path = canon_state.join(RESTORE_MARKER_FILE);
    {
        let mut marker = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&marker_path)
            .map_err(|e| proto_err(ErrorCode::Internal, format!("create restore marker: {e}")))?;
        marker
            .write_all(op_id.to_string().as_bytes())
            .map_err(|e| proto_err(ErrorCode::Internal, format!("write restore marker: {e}")))?;
        marker
            .sync_all()
            .map_err(|e| proto_err(ErrorCode::Internal, format!("fsync restore marker: {e}")))?;
    }
    sync_dir(&canon_state)?;

    let mut backups: Vec<(std::path::PathBuf, std::path::PathBuf)> = Vec::new();
    let mut installed: Vec<std::path::PathBuf> = Vec::new();

    let swap_res = (|| -> Result<(), ProtocolError> {
        for db_name in BACKUP_DB_FILES {
            for suffix in ["", "-wal", "-shm", "-journal"] {
                let src = canon_state.join(format!("{db_name}{suffix}"));
                if fs::symlink_metadata(&src).is_ok() {
                    let bak = canon_state.join(format!("{db_name}{suffix}.bak.{op_id}"));
                    fs::rename(&src, &bak).map_err(|e| {
                        proto_err(
                            ErrorCode::Internal,
                            format!("backup live {}: {e}", src.display()),
                        )
                    })?;
                    backups.push((src, bak));
                }
            }
        }
        for (db_name, tmp) in &staged_paths {
            let dst = canon_state.join(db_name);
            fs::rename(tmp, &dst).map_err(|e| {
                proto_err(
                    ErrorCode::Internal,
                    format!("install restored {}: {e}", dst.display()),
                )
            })?;
            installed.push(dst);
        }
        sync_dir(&canon_state)?;
        Ok(())
    })();

    if let Err(e) = swap_res {
        let mut rollback_ok = true;
        for dst in &installed {
            if let Err(re) = fs::remove_file(dst) {
                tracing::error!(error = %re, path = %dst.display(), "restore rollback remove failed");
                rollback_ok = false;
            }
        }
        for (orig, bak) in backups.into_iter().rev() {
            if let Err(re) = fs::rename(&bak, &orig) {
                tracing::error!(error = %re, from = %bak.display(), to = %orig.display(), "restore rollback rename failed");
                rollback_ok = false;
            }
        }
        for (_, tmp) in &staged_paths {
            let _ = fs::remove_file(tmp);
        }
        if rollback_ok {
            let _ = fs::remove_file(&marker_path);
        }
        let _ = sync_dir(&canon_state);
        if !rollback_ok {
            return Err(proto_err(
                ErrorCode::Internal,
                format!(
                    "{}; rollback incomplete — {} left in place",
                    e.message,
                    marker_path.display()
                ),
            ));
        }
        return Err(e);
    }

    for (_, bak) in backups {
        if let Err(e) = fs::remove_file(&bak) {
            tracing::warn!(error = %e, path = %bak.display(), "failed to remove restore backup file");
        }
    }
    let _ = fs::remove_file(&marker_path);
    let _ = sync_dir(&canon_state);

    Ok(BackupVerifyResult {
        valid: true,
        aether_version: manifest.aether_version,
        schema_version: state_version.unwrap_or(0),
        files_verified: BACKUP_DB_FILES.len(),
        audit_events_verified,
        audit_checkpoints_verified,
        detail: "restored".to_string(),
    })
}
