use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use aether_proto::{BackupFileEntry, BackupManifest, ErrorCode, ProtocolError, ResponsePayload};
use aether_sandbox::openat2::open_dir_path_nosymlink;
use serde_json::json;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::migrations::STATE_SCHEMA_VERSION;

use super::protocol::*;
use super::*;

pub(crate) fn validate_or_create_backup_dir(
    prep_dir: &Path,
    euid: u32,
) -> Result<PathBuf, ProtocolError> {
    match fs::symlink_metadata(prep_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(proto_err(
                    ErrorCode::SandboxDenied,
                    format!(
                        "backup target_dir must be a real directory: {}",
                        prep_dir.display()
                    ),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(prep_dir)
                .map_err(|e| proto_err(ErrorCode::Internal, format!("create backup dir: {e}")))?;
        }
        Err(e) => {
            return Err(proto_err(
                ErrorCode::Internal,
                format!("stat backup dir: {e}"),
            ));
        }
    }
    let dir_file = fs::File::from(open_dir_path_nosymlink(prep_dir).map_err(map_sandbox_err)?);
    let meta = dir_file
        .metadata()
        .map_err(|e| proto_err(ErrorCode::Internal, format!("fstat backup dir: {e}")))?;
    if meta.uid() != euid {
        return Err(proto_err(
            ErrorCode::SandboxDenied,
            format!(
                "backup target_dir {} is owned by uid {}, expected {euid}",
                prep_dir.display(),
                meta.uid()
            ),
        ));
    }
    if (meta.mode() & 0o077) != 0 {
        // `open_dir_path_nosymlink` returns an `O_PATH` fd, which Linux rejects for `fchmod` (`EBADF`).
        // Re-open with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`, verify `(dev, ino)` matches
        // the `openat2`-validated fd to defeat TOCTOU swaps, then tighten via `fchmod`.
        let chmod_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(prep_dir)
            .map_err(|e| {
                proto_err(
                    ErrorCode::SandboxDenied,
                    format!(
                        "failed to reopen backup target_dir {} for chmod: {e}",
                        prep_dir.display()
                    ),
                )
            })?;
        let chmod_meta = chmod_file
            .metadata()
            .map_err(|e| proto_err(ErrorCode::Internal, format!("fstat backup dir: {e}")))?;
        if chmod_meta.dev() != meta.dev()
            || chmod_meta.ino() != meta.ino()
            || chmod_meta.uid() != euid
        {
            return Err(proto_err(
                ErrorCode::SandboxDenied,
                format!(
                    "backup target_dir {} changed during validation",
                    prep_dir.display()
                ),
            ));
        }
        chmod_file
            .set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(|e| {
                proto_err(
                    ErrorCode::SandboxDenied,
                    format!(
                        "failed to set backup target_dir {} permissions to 0o700: {e}",
                        prep_dir.display()
                    ),
                )
            })?;
        let recheck = chmod_file
            .metadata()
            .map_err(|e| proto_err(ErrorCode::Internal, format!("re-fstat backup dir: {e}")))?;
        if (recheck.mode() & 0o077) != 0 {
            return Err(proto_err(
                ErrorCode::SandboxDenied,
                format!(
                    "backup target_dir {} permissions remain too open ({:o})",
                    prep_dir.display(),
                    recheck.mode() & 0o777
                ),
            ));
        }
    }
    let mut iter = fs::read_dir(prep_dir)
        .map_err(|e| proto_err(ErrorCode::Internal, format!("read backup dir: {e}")))?;
    if iter.next().is_some() {
        return Err(proto_err(
            ErrorCode::SandboxDenied,
            format!("backup target_dir is not empty: {}", prep_dir.display()),
        ));
    }
    fs::canonicalize(prep_dir)
        .map_err(|e| proto_err(ErrorCode::Internal, format!("canonicalize backup dir: {e}")))
}

pub(crate) fn sha256_file_hex(path: &Path) -> Result<(u64, String), std::io::Error> {
    let bytes = fs::read(path)?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok((bytes.len() as u64, hex::encode(hasher.finalize())))
}

pub(crate) async fn handle_backup(
    ctx: &DaemonCtx,
    actor_uid: u32,
    target_dir: PathBuf,
) -> Result<ResponsePayload, ProtocolError> {
    if !target_dir.is_absolute()
        || target_dir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        let pe = proto_err(
            ErrorCode::SandboxDenied,
            format!(
                "backup target_dir must be absolute without '..': {}",
                target_dir.display()
            ),
        );
        audit_if_sandbox_denied(ctx, actor_uid, None, "DaemonBackup", &pe).await;
        return Err(pe);
    }

    // Check overlap against protected daemon paths (both raw and canonical when existing).
    let protected = lock_kernel(&ctx.kernel)?.protected_paths().to_vec();
    for prot in &protected {
        if target_dir.starts_with(prot) || prot.starts_with(&target_dir) {
            let pe = proto_err(
                ErrorCode::SandboxDenied,
                format!(
                    "backup target_dir {} overlaps protected daemon path {}",
                    target_dir.display(),
                    prot.display()
                ),
            );
            audit_if_sandbox_denied(ctx, actor_uid, None, "DaemonBackup", &pe).await;
            return Err(pe);
        }
    }

    // Validate/create 0o700 target_dir and ensure it is completely empty (blocks dangling symlinks).
    let prep_dir = target_dir.clone();
    let euid = ctx.daemon_uid;
    let canon_dir =
        tokio::task::spawn_blocking(move || validate_or_create_backup_dir(&prep_dir, euid))
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?;

    let canon_dir = match canon_dir {
        Ok(d) => d,
        Err(pe) => {
            audit_if_sandbox_denied(ctx, actor_uid, None, "DaemonBackup", &pe).await;
            return Err(pe);
        }
    };

    for prot in &protected {
        if canon_dir.starts_with(prot) || prot.starts_with(&canon_dir) {
            let pe = proto_err(
                ErrorCode::SandboxDenied,
                format!(
                    "canonical backup target_dir {} overlaps protected path {}",
                    canon_dir.display(),
                    prot.display()
                ),
            );
            audit_if_sandbox_denied(ctx, actor_uid, None, "DaemonBackup", &pe).await;
            return Err(pe);
        }
    }

    let state_dest = canon_dir.join("state.db");
    let audit_dest = canon_dir.join("audit.db");
    let semfs_dest = canon_dir.join("semfs.db");
    let manifest_dest = canon_dir.join("manifest.json");
    let manifest_tmp = canon_dir.join(format!("manifest.{}.tmp", Uuid::new_v4()));

    let cleanup_partials = || {
        for p in [
            &state_dest,
            &audit_dest,
            &semfs_dest,
            &manifest_tmp,
            &manifest_dest,
        ] {
            let _ = fs::remove_file(p);
        }
    };

    // Hold mutation_lock + audit.flush() across state.db and audit.db for causal consistency.
    let backup_core = async {
        let _mutation = ctx.mutation_lock.lock().await;
        ctx.audit
            .flush()
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, format!("audit flush: {e}")))?;

        let st = ctx.state.clone();
        let sd = state_dest.clone();
        tokio::task::spawn_blocking(move || st.backup_to(&sd))
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
            .map_err(map_kernel_err)?;

        ctx.audit
            .backup_to(audit_dest.clone())
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, format!("audit backup: {e}")))?;
        Ok::<(), ProtocolError>(())
    }
    .await;

    if let Err(pe) = backup_core {
        cleanup_partials();
        return Err(pe);
    }

    // SemFS backup under heavy_ops semaphore (outside mutation_lock).
    let backup_semfs = async {
        let _heavy = ctx
            .heavy_ops
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| proto_err(ErrorCode::Internal, "heavy op semaphore closed"))?;
        let sf = ctx.semfs.clone();
        let sfd = semfs_dest.clone();
        tokio::task::spawn_blocking(move || sf.backup_to(&sfd))
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
            .map_err(map_semfs_err)?;
        Ok::<(), ProtocolError>(())
    }
    .await;

    if let Err(pe) = backup_semfs {
        cleanup_partials();
        return Err(pe);
    }

    let created_at_ms = read_now_ms(ctx, actor_uid);
    let sd_m = state_dest.clone();
    let ad_m = audit_dest.clone();
    let sfd_m = semfs_dest.clone();
    let mt_m = manifest_tmp.clone();
    let md_m = manifest_dest.clone();
    let cd_m = canon_dir.clone();
    let manifest_res =
        tokio::task::spawn_blocking(move || -> Result<BackupManifest, ProtocolError> {
            let mut files = Vec::with_capacity(3);
            for (name, path) in [
                ("state.db", &sd_m),
                ("audit.db", &ad_m),
                ("semfs.db", &sfd_m),
            ] {
                fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                    .map_err(|e| proto_err(ErrorCode::Internal, format!("chmod {name}: {e}")))?;
                let (bytes, sha256) = sha256_file_hex(path)
                    .map_err(|e| proto_err(ErrorCode::Internal, format!("hash {name}: {e}")))?;
                files.push(BackupFileEntry {
                    name: name.to_string(),
                    bytes,
                    sha256,
                });
            }
            let manifest = BackupManifest {
                aether_version: env!("CARGO_PKG_VERSION").to_string(),
                schema_version: STATE_SCHEMA_VERSION,
                created_at_ms,
                target_dir: cd_m.clone(),
                files,
            };
            let encoded = serde_json::to_vec_pretty(&manifest)
                .map_err(|e| proto_err(ErrorCode::Internal, format!("serialize manifest: {e}")))?;
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&mt_m)
                .map_err(|e| proto_err(ErrorCode::Internal, format!("write manifest tmp: {e}")))?;
            f.write_all(&encoded)
                .map_err(|e| proto_err(ErrorCode::Internal, format!("write manifest: {e}")))?;
            f.sync_data()
                .map_err(|e| proto_err(ErrorCode::Internal, format!("sync manifest: {e}")))?;
            drop(f);
            fs::rename(&mt_m, &md_m)
                .map_err(|e| proto_err(ErrorCode::Internal, format!("rename manifest: {e}")))?;
            if let Ok(df) = fs::File::open(&cd_m) {
                let _ = df.sync_all();
            }
            Ok(manifest)
        })
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?;

    let manifest = match manifest_res {
        Ok(m) => m,
        Err(pe) => {
            cleanup_partials();
            return Err(pe);
        }
    };

    audit_normal(
        ctx,
        actor_uid,
        None,
        "DaemonBackup",
        json!({ "target_dir": manifest.target_dir, "files": manifest.files.len() }),
    )
    .await;

    Ok(ResponsePayload::BackupCompleted(manifest))
}
