#[allow(unused_imports)]
use std::collections::{HashMap, HashSet, VecDeque};
#[allow(unused_imports)]
use std::fs::{self, OpenOptions};
#[allow(unused_imports)]
use std::io::Write;
#[allow(unused_imports)]
use std::os::unix::ffi::OsStrExt;
#[allow(unused_imports)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
#[allow(unused_imports)]
use std::path::{Path, PathBuf};
#[allow(unused_imports)]
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
#[allow(unused_imports)]
use std::sync::{Arc, Mutex};
#[allow(unused_imports)]
use std::time::{Duration, Instant};

#[allow(unused_imports)]
use aether_kernel::infer::{
    CassetteProvider, DeterministicProvider, InferenceMessage, InferenceProvider, InferenceRequest,
    ToolDefinition,
};
#[allow(unused_imports)]
use aether_kernel::sched::TurnGate;
#[allow(unused_imports)]
use aether_kernel::swarm::{DEFAULT_RECENT_POSTS, DEFAULT_SWARM_READ_LIMIT, MAX_SWARM_READ_LIMIT};
#[allow(unused_imports)]
use aether_kernel::vcm::{
    truncate_to_tokens_with_milli, HistoryPageOptions, PreparedVcmAppend, PRIORITY_SEMFS_RECALL,
};
#[allow(unused_imports)]
use aether_kernel::{Kernel, KernelError, KillAgentResult, SpawnAgentParams};
#[allow(unused_imports)]
use aether_proto::{
    read_frame, write_frame, AgentId, AgentRole, AgentState, AskOutcome, BackupFileEntry,
    BackupManifest, CapId, CapabilityRecord, CapabilityScope, DaemonStatus, ErrorCode,
    HealthReport, HttpMethod, MessageRole, ProtocolError, RawRequestHeader, ResponseEnvelope,
    ResponsePayload, SandboxCapabilities, SwarmId, SwarmState, SwarmTaskSpec, SwarmWorkerResult,
    SyscallRequest, SyscallResponse,
};
#[allow(unused_imports)]
use aether_sandbox::bwrap::{run_sandboxed, BwrapSpec};
#[allow(unused_imports)]
use aether_sandbox::openat2::{
    open_dir_path_nosymlink, read_confined_file, write_confined_file, UDS_MAX_FILE_BYTES,
};
#[allow(unused_imports)]
use aether_sandbox::{
    probe_sandbox_capabilities, CgroupMode, ResourceLimits, SandboxError, SeccompMode,
};
#[allow(unused_imports)]
use reqwest::Client;
#[allow(unused_imports)]
use serde_json::json;
#[allow(unused_imports)]
use sha2::{Digest, Sha256};
#[allow(unused_imports)]
use tokio::net::{UnixListener, UnixStream};
#[allow(unused_imports)]
use tokio::sync::Semaphore;
#[allow(unused_imports)]
use tokio::task::JoinHandle;
#[allow(unused_imports)]
use tokio_util::sync::CancellationToken;
#[allow(unused_imports)]
use uuid::Uuid;

#[allow(unused_imports)]
use crate::audit::{AuditActor, AuditEntry, AuditError};
#[allow(unused_imports)]
use crate::backup::{verify_backup_dir, RESTORE_MARKER_FILE};
#[allow(unused_imports)]
use crate::lock::{InstanceLock, LockError};
#[allow(unused_imports)]
use crate::metrics::Metrics;
#[allow(unused_imports)]
use crate::migrations::STATE_SCHEMA_VERSION;
#[allow(unused_imports)]
use crate::net::{
    build_net_client, execute_http_fetch, normalize_url_for_cap, DEFAULT_NET_TIMEOUT_MS,
    MAX_NET_TIMEOUT_MS, NET_OP_PERMITS,
};
#[allow(unused_imports)]
use crate::openai::OpenAiCompatProvider;
#[allow(unused_imports)]
use crate::semfs::{SemFsError, SemFsStore};
#[allow(unused_imports)]
use crate::state::StateStore;
#[allow(unused_imports)]
use crate::{now_ms as wall_now_ms, DaemonConfig, FileCassetteStore, ProviderConfig};

#[allow(unused_imports)]
use super::ask::*;
#[allow(unused_imports)]
use super::delegate::*;
#[allow(unused_imports)]
use super::protocol::*;
#[allow(unused_imports)]
use super::swarm::*;
#[allow(unused_imports)]
use super::tools::*;
#[allow(unused_imports)]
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
