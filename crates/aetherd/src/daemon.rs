use std::collections::{HashSet, VecDeque};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aether_kernel::infer::{
    CassetteProvider, DeterministicProvider, InferenceMessage, InferenceProvider, InferenceRequest,
    ToolDefinition,
};
use aether_kernel::sched::TurnGate;
use aether_kernel::vcm::{
    estimate_page_tokens, truncate_to_tokens, HistoryPageOptions, VcmPage, PRIORITY_SEMFS_RECALL,
};
use aether_kernel::{Kernel, KernelError, KillAgentResult, SpawnAgentParams};
use aether_proto::{
    read_frame, write_frame, AgentId, AgentState, AskOutcome, CapId, CapabilityRecord,
    CapabilityScope, DaemonStatus, ErrorCode, MessageRole, ProtocolError, RequestEnvelope,
    ResponseEnvelope, ResponsePayload, SyscallRequest, SyscallResponse,
};
use aether_sandbox::bwrap::{run_sandboxed, BwrapSpec};
use aether_sandbox::openat2::{
    open_dir_path_nosymlink, read_confined_file, write_confined_file, UDS_MAX_FILE_BYTES,
};
use aether_sandbox::SandboxError;
use serde_json::json;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::audit::{AuditActor, AuditEntry, AuditError};
use crate::lock::{InstanceLock, LockError};
use crate::openai::OpenAiCompatProvider;
use crate::semfs::{SemFsError, SemFsStore};
use crate::state::StateStore;
use crate::{now_ms, DaemonConfig, FileCassetteStore, ProviderConfig};

pub const MAX_CONNECTIONS: usize = 64;
pub const MAX_SUN_PATH_BYTES: usize = 107;
pub const FRAME_IO_TIMEOUT: Duration = Duration::from_secs(30);
pub const HEAVY_OP_PERMITS: usize = 4;
pub const DEFAULT_EXEC_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_MAX_STEPS: u32 = 8;
pub const DEFAULT_RECALL_K: usize = 5;
pub const DEFAULT_SEMFS_TOP_K: usize = 10;
pub const DEFAULT_MAX_CONTEXT_TOKENS: u32 = 8192;
pub const DEFAULT_PRIORITY: u8 = 100;
pub const DEFAULT_TTL_SECS: u64 = 3600;

#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    #[error("invalid socket path: {0}")]
    InvalidSocketPath(String),
    #[error("directory permission error: {0}")]
    PermissionError(String),
    #[error("instance lock error: {0}")]
    Lock(#[from] LockError),
    #[error("audit error: {0}")]
    Audit(#[from] AuditError),
    #[error("kernel error: {0}")]
    Kernel(#[from] KernelError),
    #[error("semfs error: {0}")]
    SemFs(#[from] SemFsError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("task join error: {0}")]
    Join(String),
}

/// Handle to a running `aetherd` instance.
pub struct DaemonHandle {
    socket_path: PathBuf,
    state_dir: PathBuf,
    shutdown: CancellationToken,
    task: Option<JoinHandle<Result<(), DaemonError>>>,
}

impl DaemonHandle {
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn shutdown(&self) {
        self.shutdown.cancel();
    }

    pub fn shutdown_token(&self) -> CancellationToken {
        self.shutdown.clone()
    }

    pub async fn wait(mut self) -> Result<(), DaemonError> {
        if let Some(task) = self.task.take() {
            task.await.map_err(|e| DaemonError::Join(e.to_string()))?
        } else {
            Ok(())
        }
    }
}

struct DaemonCtx {
    kernel: Arc<Mutex<Kernel>>,
    mutation_lock: Arc<tokio::sync::Mutex<()>>,
    state: StateStore,
    audit: AuditActor,
    semfs: SemFsStore,
    provider: Arc<dyn InferenceProvider>,
    provider_model: String,
    turn_gate: TurnGate,
    heavy_ops: Arc<Semaphore>,
    bwrap_bin: PathBuf,
    start_instant: Instant,
    daemon_uid: u32,
    shutdown: CancellationToken,
}

/// RAII guard that unconditionally clears Zone 2 and restores an agent from
/// `Inferring`/`WaitingTool` back to `Ready` on early error or drop.
struct TurnGuard {
    kernel: Arc<Mutex<Kernel>>,
    state: StateStore,
    agent_id: AgentId,
    armed: bool,
}

impl TurnGuard {
    fn new(kernel: Arc<Mutex<Kernel>>, state: StateStore, agent_id: AgentId) -> Self {
        Self {
            kernel,
            state,
            agent_id,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TurnGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let now = now_ms();
        let transitioned = if let Ok(mut k) = self.kernel.lock() {
            k.clear_ephemeral(self.agent_id);
            let st = k.get_agent(self.agent_id).map(|a| a.state);
            if matches!(st, Some(AgentState::Inferring | AgentState::WaitingTool)) {
                k.transition_agent(self.agent_id, AgentState::Ready, now)
                    .is_ok()
            } else {
                false
            }
        } else {
            false
        };
        if transitioned {
            let state = self.state.clone();
            let aid = self.agent_id;
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(move || {
                    let _ = state.update_agent_state(aid, AgentState::Ready, now);
                });
            }
        }
    }
}

fn ensure_dir_0700(path: &Path, euid: u32) -> Result<(), DaemonError> {
    if !path.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
    }
    let meta = fs::metadata(path)?;
    if !meta.is_dir() {
        return Err(DaemonError::PermissionError(format!(
            "path is not a directory: {}",
            path.display()
        )));
    }
    if meta.uid() != euid {
        return Err(DaemonError::PermissionError(format!(
            "directory {} is owned by uid {}, expected {euid}",
            path.display(),
            meta.uid()
        )));
    }
    if (meta.mode() & 0o077) != 0 {
        return Err(DaemonError::PermissionError(format!(
            "directory {} must have mode 0o700 (found {:o})",
            path.display(),
            meta.mode() & 0o777
        )));
    }
    Ok(())
}

fn build_provider(
    cfg: ProviderConfig,
) -> Result<(Arc<dyn InferenceProvider>, String), DaemonError> {
    match cfg {
        ProviderConfig::Deterministic => Ok((
            Arc::new(DeterministicProvider::new()),
            "deterministic".into(),
        )),
        ProviderConfig::OpenAi {
            base_url,
            api_key,
            model,
        } => {
            let p = OpenAiCompatProvider::new(base_url, api_key, model)?;
            let m = p.model().to_string();
            Ok((Arc::new(p), m))
        }
        ProviderConfig::Cassette { dir, mode, inner } => {
            let (inner_p, model) = build_provider(*inner)?;
            let store = FileCassetteStore::new(dir)?;
            Ok((
                Arc::new(CassetteProvider::new(inner_p, Arc::new(store), mode)),
                model,
            ))
        }
    }
}

/// Starts `aetherd`: acquires lock(s), opens and reconciles databases, binds `0o600` UDS,
/// and spawns the accept loop returning a [`DaemonHandle`].
pub async fn start_daemon(config: DaemonConfig) -> Result<DaemonHandle, DaemonError> {
    let sock_bytes = config.socket_path.as_os_str().as_bytes().len();
    if sock_bytes == 0 || sock_bytes > MAX_SUN_PATH_BYTES {
        return Err(DaemonError::InvalidSocketPath(format!(
            "socket path byte length {sock_bytes} must be within 1..={MAX_SUN_PATH_BYTES}"
        )));
    }
    let socket_parent = config
        .socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            DaemonError::InvalidSocketPath("socket path must have a parent directory".into())
        })?
        .to_path_buf();
    let socket_file_name = config
        .socket_path
        .file_name()
        .ok_or_else(|| DaemonError::InvalidSocketPath("socket path must have a file name".into()))?
        .to_os_string();

    let euid = unsafe { libc::geteuid() };
    ensure_dir_0700(&config.state_dir, euid)?;
    if socket_parent != config.state_dir {
        ensure_dir_0700(&socket_parent, euid)?;
    }

    let state_dir = fs::canonicalize(&config.state_dir)?;
    let canon_sock_parent = fs::canonicalize(&socket_parent)?;
    let socket_path = canon_sock_parent.join(&socket_file_name);

    let mut protected_paths = vec![state_dir.clone(), socket_path.clone()];
    if canon_sock_parent != state_dir {
        protected_paths.push(canon_sock_parent.clone());
    }

    // Acquire exclusive lock(s) BEFORE touching any existing socket file.
    let mut locks = Vec::new();
    locks.push(InstanceLock::acquire(state_dir.join("aetherd.lock"))?);
    if canon_sock_parent != state_dir {
        let extra_lock = PathBuf::from(format!("{}.lock", socket_path.display()));
        locks.push(InstanceLock::acquire(extra_lock)?);
    }

    // Only unlink stale socket after holding lock(s).
    match fs::remove_file(&socket_path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(DaemonError::Io(e)),
    }

    // Open all 3 decoupled SQLite WAL databases on blocking threads.
    let audit_path = state_dir.join("audit.db");
    let state_path = state_dir.join("state.db");
    let semfs_path = state_dir.join("semfs.db");

    let audit = tokio::task::spawn_blocking(move || AuditActor::open(&audit_path))
        .await
        .map_err(|e| DaemonError::Join(e.to_string()))??;
    let state = tokio::task::spawn_blocking(move || StateStore::open(&state_path))
        .await
        .map_err(|e| DaemonError::Join(e.to_string()))??;
    let semfs = tokio::task::spawn_blocking(move || SemFsStore::open(&semfs_path))
        .await
        .map_err(|e| DaemonError::Join(e.to_string()))??;

    // Startup crash-recovery reconciliation.
    let boot_ms = now_ms();
    let reconciled = {
        let st = state.clone();
        tokio::task::spawn_blocking(move || st.reconcile_on_startup(boot_ms))
            .await
            .map_err(|e| DaemonError::Join(e.to_string()))??
    };
    let (agents, caps, pages) = {
        let st = state.clone();
        tokio::task::spawn_blocking(move || st.load_all())
            .await
            .map_err(|e| DaemonError::Join(e.to_string()))??
    };

    let mut kernel = Kernel::new(protected_paths);
    kernel.restore_state(agents, caps, pages);
    for aid in &reconciled {
        kernel.record_event(
            "CrashRecovered",
            Some(*aid),
            json!({ "reconciled_to": "Interrupted" }),
            boot_ms,
        );
        audit
            .log_normal(AuditEntry {
                timestamp_ms: boot_ms,
                agent_id: Some(*aid),
                actor_uid: euid,
                event_type: "CrashRecovered".to_string(),
                payload: json!({ "reconciled_to": "Interrupted" }),
            })
            .await?;
    }

    let (provider, provider_model) = build_provider(config.provider)?;
    let listener = UnixListener::bind(&socket_path)?;
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;

    let shutdown = CancellationToken::new();
    let ctx = Arc::new(DaemonCtx {
        kernel: Arc::new(Mutex::new(kernel)),
        mutation_lock: Arc::new(tokio::sync::Mutex::new(())),
        state,
        audit,
        semfs,
        provider,
        provider_model,
        turn_gate: TurnGate::new(config.max_concurrent_turns),
        heavy_ops: Arc::new(Semaphore::new(HEAVY_OP_PERMITS)),
        bwrap_bin: config.bwrap_bin,
        start_instant: Instant::now(),
        daemon_uid: euid,
        shutdown: shutdown.clone(),
    });

    ctx.audit
        .log_normal(AuditEntry {
            timestamp_ms: boot_ms,
            agent_id: None,
            actor_uid: euid,
            event_type: "DaemonStarted".to_string(),
            payload: json!({
                "pid": std::process::id(),
                "provider": ctx.provider.name(),
                "reconciled_agents": reconciled.len(),
            }),
        })
        .await?;

    let task_socket = socket_path.clone();
    let task_ctx = ctx.clone();
    let task = tokio::spawn(async move {
        let _locks = locks;
        let conn_sem = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let mut conn_tasks: Vec<JoinHandle<()>> = Vec::new();

        loop {
            tokio::select! {
                _ = task_ctx.shutdown.cancelled() => break,
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _)) => {
                            let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                                drop(stream);
                                continue;
                            };
                            let peer_uid = match stream.peer_cred() {
                                Ok(cred) => cred.uid(),
                                Err(e) => {
                                    tracing::warn!(error = %e, "peer_cred failed");
                                    drop(stream);
                                    continue;
                                }
                            };
                            if peer_uid != task_ctx.daemon_uid {
                                let _ = task_ctx.audit.log_critical(AuditEntry {
                                    timestamp_ms: now_ms(),
                                    agent_id: None,
                                    actor_uid: peer_uid,
                                    event_type: "AuthRejected".to_string(),
                                    payload: json!({ "reason": "uid_mismatch", "expected_uid": task_ctx.daemon_uid }),
                                }).await;
                                drop(stream);
                                continue;
                            }
                            let cctx = task_ctx.clone();
                            conn_tasks.push(tokio::spawn(async move {
                                let _permit = permit;
                                handle_connection(stream, cctx, peer_uid).await;
                            }));
                            // Reap finished handles periodically so the vec stays bounded.
                            conn_tasks.retain(|h| !h.is_finished());
                        }
                        Err(e) => {
                            tracing::error!(error = %e, "UDS accept error");
                        }
                    }
                }
            }
        }

        // Clean shutdown: cancel all agent tokens, wait briefly for active connections,
        // flush audit.db, unlink socket, and release locks by dropping `_locks` (never unlink).
        cancel_all_agents(&task_ctx.kernel);
        let drain_deadline = tokio::time::sleep(Duration::from_secs(2));
        tokio::pin!(drain_deadline);
        for handle in conn_tasks {
            tokio::select! {
                _ = handle => {}
                _ = &mut drain_deadline => break,
            }
        }

        let _ = task_ctx
            .audit
            .log_normal(AuditEntry {
                timestamp_ms: now_ms(),
                agent_id: None,
                actor_uid: task_ctx.daemon_uid,
                event_type: "DaemonShutdown".to_string(),
                payload: json!({}),
            })
            .await;
        let _ = task_ctx.audit.flush().await;
        let _ = task_ctx.audit.shutdown().await;

        match fs::remove_file(&task_socket) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!(error = %e, "failed to remove socket on shutdown"),
        }

        Ok(())
    });

    Ok(DaemonHandle {
        socket_path,
        state_dir,
        shutdown,
        task: Some(task),
    })
}

fn cancel_all_agents(kernel: &Arc<Mutex<Kernel>>) {
    if let Ok(k) = kernel.lock() {
        for agent in k.list_agents() {
            if let Some(tok) = k.agent_cap_token(agent.agent_id) {
                tok.cancel();
            }
            if let Some(tok) = k.agent_turn_token(agent.agent_id) {
                tok.cancel();
            }
        }
    }
}

async fn handle_connection(mut stream: UnixStream, ctx: Arc<DaemonCtx>, actor_uid: u32) {
    loop {
        let req_opt = match tokio::time::timeout(
            FRAME_IO_TIMEOUT,
            read_frame::<_, RequestEnvelope>(&mut stream),
        )
        .await
        {
            Ok(Ok(opt)) => opt,
            Ok(Err(e)) => {
                tracing::debug!(error = %e, "closing connection on frame read error");
                break;
            }
            Err(_) => {
                tracing::debug!("closing connection on frame read timeout");
                break;
            }
        };

        let Some(env) = req_opt else {
            break;
        };

        let is_shutdown = matches!(env.syscall, SyscallRequest::DaemonShutdown);
        let result = dispatch_syscall(&ctx, actor_uid, env.syscall).await;
        let resp = ResponseEnvelope {
            request_id: env.request_id,
            result: match result {
                Ok(payload) => SyscallResponse::Ok(payload),
                Err(err) => SyscallResponse::Err(err),
            },
        };

        if tokio::time::timeout(FRAME_IO_TIMEOUT, write_frame(&mut stream, &resp))
            .await
            .is_err()
        {
            break;
        }
        // Only stop the accept loop AFTER Ack has been flushed to the client.
        if is_shutdown {
            ctx.shutdown.cancel();
            break;
        }
    }
}

fn proto_err(code: ErrorCode, message: impl Into<String>) -> ProtocolError {
    ProtocolError {
        code,
        message: message.into(),
    }
}

fn map_kernel_err(err: KernelError) -> ProtocolError {
    ProtocolError {
        code: err.to_error_code(),
        message: err.to_string(),
    }
}

fn map_sandbox_err(err: SandboxError) -> ProtocolError {
    let code = match &err {
        SandboxError::NotFound(_) => ErrorCode::NotFound,
        SandboxError::PermissionDenied(_) => ErrorCode::PermissionDenied,
        SandboxError::PathEscape(_)
        | SandboxError::BinNotAllowed(_)
        | SandboxError::NonRegularFile(_)
        | SandboxError::SizeLimitExceeded { .. } => ErrorCode::SandboxDenied,
        SandboxError::Unavailable(_) | SandboxError::KernelUnsupported(_) => {
            ErrorCode::SandboxUnavailable
        }
        SandboxError::Cancelled | SandboxError::Io(_) => ErrorCode::Internal,
    };
    ProtocolError {
        code,
        message: err.to_string(),
    }
}

fn map_semfs_err(err: SemFsError) -> ProtocolError {
    match err {
        SemFsError::SandboxDenied(m) => proto_err(ErrorCode::SandboxDenied, m),
        SemFsError::CapabilityDenied(m) => proto_err(ErrorCode::CapabilityDenied, m),
        SemFsError::Sandbox(s) => map_sandbox_err(s),
        other => proto_err(ErrorCode::Internal, other.to_string()),
    }
}

fn is_sandbox_audit_code(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::PermissionDenied
            | ErrorCode::CapabilityDenied
            | ErrorCode::CapabilityRevoked
            | ErrorCode::AttenuationViolation
            | ErrorCode::SandboxDenied
            | ErrorCode::SandboxUnavailable
    )
}

async fn audit_critical(
    ctx: &DaemonCtx,
    actor_uid: u32,
    agent_id: Option<AgentId>,
    event_type: &str,
    payload: serde_json::Value,
) -> Result<(), ProtocolError> {
    ctx.audit
        .log_critical(AuditEntry {
            timestamp_ms: now_ms(),
            agent_id,
            actor_uid,
            event_type: event_type.to_string(),
            payload,
        })
        .await
        .map(|_| ())
        .map_err(|e| proto_err(ErrorCode::Internal, format!("audit failure: {e}")))
}

async fn audit_normal(
    ctx: &DaemonCtx,
    actor_uid: u32,
    agent_id: Option<AgentId>,
    event_type: &str,
    payload: serde_json::Value,
) {
    let _ = ctx
        .audit
        .log_normal(AuditEntry {
            timestamp_ms: now_ms(),
            agent_id,
            actor_uid,
            event_type: event_type.to_string(),
            payload,
        })
        .await;
}

async fn audit_if_sandbox_denied(
    ctx: &DaemonCtx,
    actor_uid: u32,
    agent_id: Option<AgentId>,
    op: &str,
    err: &ProtocolError,
) {
    if is_sandbox_audit_code(err.code) {
        let _ = audit_critical(
            ctx,
            actor_uid,
            agent_id,
            "SandboxDenied",
            json!({ "op": op, "code": err.code, "message": err.message }),
        )
        .await;
    } else if err.code == ErrorCode::BudgetPreempted {
        let _ = audit_critical(
            ctx,
            actor_uid,
            agent_id,
            "BudgetPreempted",
            json!({ "op": op, "code": err.code, "message": err.message }),
        )
        .await;
    }
}

fn canonicalize_dir_nosymlink(path: &Path) -> Result<PathBuf, SandboxError> {
    let _fd = open_dir_path_nosymlink(path)?;
    fs::canonicalize(path)
        .map_err(|e| SandboxError::Io(format!("canonicalize {}: {e}", path.display())))
}

fn canonicalize_exec_bin(path: &Path) -> Result<PathBuf, SandboxError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(SandboxError::PathEscape(format!(
            "Exec binary path must be absolute without '..': {}",
            path.display()
        )));
    }
    let canon = fs::canonicalize(path).map_err(|e| {
        SandboxError::BinNotAllowed(format!("Exec binary {} invalid: {e}", path.display()))
    })?;
    let meta = fs::metadata(&canon).map_err(|e| {
        SandboxError::BinNotAllowed(format!("Exec binary {} stat failed: {e}", canon.display()))
    })?;
    if !meta.is_file() {
        return Err(SandboxError::BinNotAllowed(format!(
            "Exec binary {} is not a regular file",
            canon.display()
        )));
    }
    Ok(canon)
}

fn canonicalize_scope(scope: CapabilityScope) -> Result<CapabilityScope, SandboxError> {
    match scope {
        CapabilityScope::FsRead { root } => Ok(CapabilityScope::FsRead {
            root: canonicalize_dir_nosymlink(&root)?,
        }),
        CapabilityScope::FsWrite { root } => Ok(CapabilityScope::FsWrite {
            root: canonicalize_dir_nosymlink(&root)?,
        }),
        CapabilityScope::SemFsQuery { path_prefix } => Ok(CapabilityScope::SemFsQuery {
            path_prefix: canonicalize_dir_nosymlink(&path_prefix)?,
        }),
        CapabilityScope::Exec {
            allowed_bins,
            workdir,
            ro_binds,
            rw_binds,
        } => {
            let workdir = canonicalize_dir_nosymlink(&workdir)?;
            let mut ro = Vec::with_capacity(ro_binds.len());
            for p in ro_binds {
                ro.push(canonicalize_dir_nosymlink(&p)?);
            }
            let mut rw = Vec::with_capacity(rw_binds.len());
            for p in rw_binds {
                rw.push(canonicalize_dir_nosymlink(&p)?);
            }
            let mut canon_bins = Vec::with_capacity(allowed_bins.len());
            for bin in allowed_bins {
                let canon_bin = canonicalize_exec_bin(&bin)?;
                if rw.iter().any(|r| canon_bin.starts_with(r)) {
                    return Err(SandboxError::PathEscape(format!(
                        "Exec allowed_bin {} resolves to {} inside rw_bind",
                        bin.display(),
                        canon_bin.display()
                    )));
                }
                if !canon_bins.contains(&canon_bin) {
                    canon_bins.push(canon_bin);
                }
            }
            Ok(CapabilityScope::Exec {
                allowed_bins: canon_bins,
                workdir,
                ro_binds: ro,
                rw_binds: rw,
            })
        }
        CapabilityScope::Infer {
            max_tokens_per_turn,
        } => Ok(CapabilityScope::Infer {
            max_tokens_per_turn,
        }),
    }
}

async fn canonicalize_scope_blocking(
    scope: CapabilityScope,
) -> Result<CapabilityScope, ProtocolError> {
    tokio::task::spawn_blocking(move || canonicalize_scope(scope))
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
        .map_err(map_sandbox_err)
}

fn lock_kernel(
    kernel: &Arc<Mutex<Kernel>>,
) -> Result<std::sync::MutexGuard<'_, Kernel>, ProtocolError> {
    kernel
        .lock()
        .map_err(|_| proto_err(ErrorCode::Internal, "kernel mutex poisoned"))
}

struct CancelOnDrop(CancellationToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

fn combine_cancel(a: &CancellationToken, b: &CancellationToken) -> CancelOnDrop {
    let combined = CancellationToken::new();
    let a = a.clone();
    let b = b.clone();
    let out = combined.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = a.cancelled() => out.cancel(),
            _ = b.cancelled() => out.cancel(),
            _ = out.cancelled() => {}
        }
    });
    CancelOnDrop(combined)
}

/// Returns the 4 JSON parameter schemas exposed to `InferenceProvider.tools` (never contains `CapId`).
fn ask_tool_definitions() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "fs_read".to_string(),
            description: "Read a UTF-8 file relative to an authorized directory root.".to_string(),
            parameters_schema: json!({
                "type": "object",
                "required": ["rel_path"],
                "properties": {
                    "rel_path": { "type": "string" },
                    "root": { "type": "string" }
                }
            }),
        },
        ToolDefinition {
            name: "fs_write".to_string(),
            description: "Atomically write a UTF-8 file relative to an authorized directory root."
                .to_string(),
            parameters_schema: json!({
                "type": "object",
                "required": ["rel_path", "content_utf8"],
                "properties": {
                    "rel_path": { "type": "string" },
                    "content_utf8": { "type": "string" },
                    "root": { "type": "string" }
                }
            }),
        },
        ToolDefinition {
            name: "exec".to_string(),
            description: "Execute an allowed binary inside a bubblewrap sandbox.".to_string(),
            parameters_schema: json!({
                "type": "object",
                "required": ["bin"],
                "properties": {
                    "bin": { "type": "string" },
                    "args": { "type": "array", "items": { "type": "string" } },
                    "timeout_ms": { "type": "integer" }
                }
            }),
        },
        ToolDefinition {
            name: "semfs_query".to_string(),
            description: "Query authorized Semantic Filesystem documents and VCM pages."
                .to_string(),
            parameters_schema: json!({
                "type": "object",
                "required": ["query"],
                "properties": {
                    "query": { "type": "string" },
                    "top_k": { "type": "integer" }
                }
            }),
        },
    ]
}

async fn persist_and_index_history(
    ctx: &DaemonCtx,
    agent_id: AgentId,
    appended: VcmPage,
    evicted: Vec<VcmPage>,
) -> Result<(), ProtocolError> {
    let st = ctx.state.clone();
    let app_clone = appended.clone();
    let ev_clone = evicted.clone();
    tokio::task::spawn_blocking(move || st.persist_history_append(&app_clone, &ev_clone))
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
        .map_err(map_kernel_err)?;

    if !evicted.is_empty() {
        let semfs = ctx.semfs.clone();
        let now = now_ms();
        let _ = tokio::task::spawn_blocking(move || {
            for ev in evicted {
                let mut text = ev.content;
                if let Some(calls) = ev.tool_calls {
                    if let Ok(j) = serde_json::to_string(&calls) {
                        if !text.is_empty() {
                            text.push('\n');
                        }
                        text.push_str(&j);
                    }
                }
                if !text.is_empty() {
                    let _ = semfs.index_vcm_page(agent_id, ev.page_id, &text, now);
                }
            }
        })
        .await;
    }
    Ok(())
}

async fn execute_fs_read(
    ctx: &DaemonCtx,
    actor_uid: u32,
    agent_id: AgentId,
    cap: &CapabilityRecord,
    rel_path: &str,
) -> Result<(String, usize), ProtocolError> {
    let root = match &cap.scope {
        CapabilityScope::FsRead { root } => root.clone(),
        _ => {
            let err = proto_err(ErrorCode::CapabilityDenied, "capability is not FsRead");
            audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "fs_read", &err).await;
            return Err(err);
        }
    };
    let rel = rel_path.to_string();
    let read_res =
        tokio::task::spawn_blocking(move || read_confined_file(&root, &rel, UDS_MAX_FILE_BYTES))
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?;

    let bytes = match read_res {
        Ok(b) => b,
        Err(e) => {
            let pe = map_sandbox_err(e);
            audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "fs_read", &pe).await;
            return Err(pe);
        }
    };
    let len = bytes.len();
    let content_utf8 = String::from_utf8(bytes).map_err(|e| {
        proto_err(
            ErrorCode::InvalidRequest,
            format!("file is not valid UTF-8: {e}"),
        )
    })?;

    audit_critical(
        ctx,
        actor_uid,
        Some(agent_id),
        "ToolExec",
        json!({ "tool": "fs_read", "rel_path": rel_path, "bytes": len }),
    )
    .await?;

    Ok((content_utf8, len))
}

async fn execute_fs_write(
    ctx: &DaemonCtx,
    actor_uid: u32,
    agent_id: AgentId,
    cap: &CapabilityRecord,
    rel_path: &str,
    content_utf8: &str,
) -> Result<usize, ProtocolError> {
    let root = match &cap.scope {
        CapabilityScope::FsWrite { root } => root.clone(),
        _ => {
            let err = proto_err(ErrorCode::CapabilityDenied, "capability is not FsWrite");
            audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "fs_write", &err).await;
            return Err(err);
        }
    };
    let rel = rel_path.to_string();
    let data = content_utf8.as_bytes().to_vec();
    let len = data.len();
    let write_res = tokio::task::spawn_blocking(move || {
        write_confined_file(&root, &rel, &data, UDS_MAX_FILE_BYTES)
    })
    .await
    .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?;

    if let Err(e) = write_res {
        let pe = map_sandbox_err(e);
        audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "fs_write", &pe).await;
        return Err(pe);
    }

    audit_critical(
        ctx,
        actor_uid,
        Some(agent_id),
        "ToolExec",
        json!({ "tool": "fs_write", "rel_path": rel_path, "bytes": len }),
    )
    .await?;

    Ok(len)
}

struct ExecInvocation<'a> {
    bin: &'a str,
    args: Vec<String>,
    timeout_ms: u64,
}

async fn execute_bwrap_exec(
    ctx: &DaemonCtx,
    actor_uid: u32,
    agent_id: AgentId,
    cap: &CapabilityRecord,
    cap_token: CancellationToken,
    inv: ExecInvocation<'_>,
) -> Result<aether_sandbox::bwrap::BwrapOutput, ProtocolError> {
    let ExecInvocation {
        bin,
        args,
        timeout_ms,
    } = inv;
    let (allowed_bins, workdir, ro_binds, rw_binds) = match &cap.scope {
        CapabilityScope::Exec {
            allowed_bins,
            workdir,
            ro_binds,
            rw_binds,
        } => (
            allowed_bins.clone(),
            workdir.clone(),
            ro_binds.clone(),
            rw_binds.clone(),
        ),
        _ => {
            let err = proto_err(ErrorCode::CapabilityDenied, "capability is not Exec");
            audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "exec", &err).await;
            return Err(err);
        }
    };

    let bin_path_raw = PathBuf::from(bin);
    let canon_bin = match tokio::task::spawn_blocking(move || canonicalize_exec_bin(&bin_path_raw))
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
    {
        Ok(p) => p,
        Err(e) => {
            let pe = map_sandbox_err(e);
            audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "exec", &pe).await;
            return Err(pe);
        }
    };

    let _heavy = ctx
        .heavy_ops
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| proto_err(ErrorCode::Internal, "heavy op semaphore closed"))?;

    let spec = BwrapSpec {
        bwrap_bin: ctx.bwrap_bin.clone(),
        allowed_bins,
        bin: canon_bin,
        args,
        workdir,
        ro_binds,
        rw_binds,
        timeout: Duration::from_millis(timeout_ms.max(1)),
    };

    let combined = combine_cancel(&cap_token, &ctx.shutdown);
    let out = match run_sandboxed(&spec, combined.0.clone()).await {
        Ok(o) => o,
        Err(e) => {
            let pe = map_sandbox_err(e);
            audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "exec", &pe).await;
            return Err(pe);
        }
    };
    drop(combined);

    audit_critical(
        ctx,
        actor_uid,
        Some(agent_id),
        "ToolExec",
        json!({
            "tool": "exec",
            "bin": bin,
            "exit_code": out.exit_code,
            "timed_out": out.timed_out,
        }),
    )
    .await?;

    Ok(out)
}

async fn execute_semfs_query(
    ctx: &DaemonCtx,
    actor_uid: u32,
    agent_id: AgentId,
    query: &str,
    top_k: usize,
    require_fs_read: bool,
) -> Result<Vec<aether_proto::SemFsHit>, ProtocolError> {
    let (fs_roots, query_prefixes) = {
        let now = now_ms();
        let k = lock_kernel(&ctx.kernel)?;
        if k.get_agent(agent_id).is_none() {
            return Err(map_kernel_err(KernelError::AgentNotFound(agent_id)));
        }
        let active = k.active_caps_for_agent(agent_id, now);
        let mut fs_roots = Vec::new();
        let mut q_prefixes = Vec::new();
        for c in active {
            match c.scope {
                CapabilityScope::FsRead { root } => fs_roots.push(root),
                CapabilityScope::SemFsQuery { path_prefix } => q_prefixes.push(path_prefix),
                _ => {}
            }
        }
        (fs_roots, q_prefixes)
    };

    if query_prefixes.is_empty() {
        let err = proto_err(
            ErrorCode::CapabilityDenied,
            format!("agent {agent_id} holds no active SemFsQuery capability"),
        );
        audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "semfs_query", &err).await;
        return Err(err);
    }

    if require_fs_read && fs_roots.is_empty() {
        let err = proto_err(
            ErrorCode::CapabilityDenied,
            format!("agent {agent_id} holds no active FsRead capability for SemFS recall"),
        );
        audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "semfs_query", &err).await;
        return Err(err);
    }

    let semfs = ctx.semfs.clone();
    let q = query.to_string();
    let hits = tokio::task::spawn_blocking(move || {
        semfs.query(agent_id, &q, &fs_roots, &query_prefixes, top_k)
    })
    .await
    .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
    .map_err(map_semfs_err)?;

    audit_normal(
        ctx,
        actor_uid,
        Some(agent_id),
        "SemFsQueried",
        json!({ "hits": hits.len() }),
    )
    .await;

    Ok(hits)
}

async fn dispatch_syscall(
    ctx: &DaemonCtx,
    actor_uid: u32,
    syscall: SyscallRequest,
) -> Result<ResponsePayload, ProtocolError> {
    match syscall {
        SyscallRequest::Ping => {
            let agent_count = {
                let k = lock_kernel(&ctx.kernel)?;
                k.list_agents().len() as u64
            };
            Ok(ResponsePayload::Pong(DaemonStatus {
                version: env!("CARGO_PKG_VERSION").to_string(),
                pid: std::process::id(),
                provider: ctx.provider.name().to_string(),
                uptime_ms: ctx.start_instant.elapsed().as_millis() as u64,
                agent_count,
            }))
        }

        SyscallRequest::DaemonShutdown => Ok(ResponsePayload::Ack),

        SyscallRequest::SpawnAgent {
            name,
            role,
            parent_id,
            system_prompt,
            token_budget,
            max_context_tokens,
            priority,
            initial_scopes,
            path_bounds,
            ttl_secs,
        } => {
            let _mutation = ctx.mutation_lock.lock().await;

            // Canonicalize directory paths via openat2 outside Kernel mutex.
            let mut canon_scopes = Vec::with_capacity(initial_scopes.len());
            for scope in initial_scopes {
                match canonicalize_scope_blocking(scope).await {
                    Ok(cs) => canon_scopes.push(cs),
                    Err(pe) => {
                        audit_if_sandbox_denied(ctx, actor_uid, parent_id, "SpawnAgent", &pe).await;
                        return Err(pe);
                    }
                }
            }
            let canon_bounds = match path_bounds {
                Some(bounds) => {
                    let mut out = Vec::with_capacity(bounds.len());
                    for b in bounds {
                        let cb =
                            tokio::task::spawn_blocking(move || canonicalize_dir_nosymlink(&b))
                                .await
                                .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                                .map_err(map_sandbox_err);
                        match cb {
                            Ok(dir) => out.push(dir),
                            Err(pe) => {
                                audit_if_sandbox_denied(
                                    ctx,
                                    actor_uid,
                                    parent_id,
                                    "SpawnAgent",
                                    &pe,
                                )
                                .await;
                                return Err(pe);
                            }
                        }
                    }
                    Some(out)
                }
                None => None,
            };

            let now = now_ms();
            let params = SpawnAgentParams {
                name,
                role,
                parent_id,
                system_prompt,
                token_budget,
                max_context_tokens: max_context_tokens.unwrap_or(DEFAULT_MAX_CONTEXT_TOKENS),
                priority: priority.unwrap_or(DEFAULT_PRIORITY),
                initial_scopes: canon_scopes,
                path_bounds: canon_bounds,
                ttl_secs,
            };

            // 1. Validate against Kernel (short lock).
            let prepared = {
                let k = lock_kernel(&ctx.kernel)?;
                k.prepare_spawn_agent(params, now)
            };
            let prepared = match prepared {
                Ok(p) => p,
                Err(e) => {
                    let pe = map_kernel_err(e);
                    audit_if_sandbox_denied(ctx, actor_uid, parent_id, "SpawnAgent", &pe).await;
                    return Err(pe);
                }
            };

            // 2. Persist to state.db.
            let st = ctx.state.clone();
            let prep_for_db = prepared.clone();
            tokio::task::spawn_blocking(move || st.persist_spawn(&prep_for_db))
                .await
                .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                .map_err(map_kernel_err)?;

            // 3. Flush critical audit entries for any initial capabilities + normal AgentSpawned.
            for cap in &prepared.capabilities {
                let ev = if cap.parent_cap_id.is_some() {
                    "CapAttenuated"
                } else {
                    "CapGranted"
                };
                audit_critical(
                    ctx,
                    actor_uid,
                    Some(prepared.agent.agent_id),
                    ev,
                    json!({ "cap_id": cap.cap_id, "parent_cap_id": cap.parent_cap_id }),
                )
                .await?;
            }
            audit_normal(
                ctx,
                actor_uid,
                Some(prepared.agent.agent_id),
                "AgentSpawned",
                json!({ "name": prepared.agent.name, "role": prepared.agent.role }),
            )
            .await;

            // 4. Commit mutation to in-memory Kernel.
            let agent = prepared.agent.clone();
            let capabilities = prepared.capabilities.clone();
            {
                let mut k = lock_kernel(&ctx.kernel)?;
                k.commit_spawn_agent(prepared, now);
            }

            Ok(ResponsePayload::AgentSpawned {
                agent,
                capabilities,
            })
        }

        SyscallRequest::ListAgents => {
            let agents = lock_kernel(&ctx.kernel)?.list_agents();
            Ok(ResponsePayload::AgentList(agents))
        }

        SyscallRequest::InspectAgent { agent_id } => {
            let (agent, capabilities, vcm) = lock_kernel(&ctx.kernel)?
                .inspect_agent(agent_id)
                .map_err(map_kernel_err)?;
            Ok(ResponsePayload::AgentInspected {
                agent,
                capabilities,
                vcm,
            })
        }

        SyscallRequest::PauseAgent { agent_id } => {
            let _mutation = ctx.mutation_lock.lock().await;
            let now = now_ms();
            let info = lock_kernel(&ctx.kernel)?
                .pause_agent(agent_id, now)
                .map_err(map_kernel_err)?;
            let st = ctx.state.clone();
            tokio::task::spawn_blocking(move || {
                st.update_agent_state(agent_id, AgentState::Paused, now)
            })
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
            .map_err(map_kernel_err)?;
            audit_normal(ctx, actor_uid, Some(agent_id), "AgentPaused", json!({})).await;
            Ok(ResponsePayload::AgentUpdated(info))
        }

        SyscallRequest::ResumeAgent { agent_id } => {
            let _mutation = ctx.mutation_lock.lock().await;
            let now = now_ms();
            let info = lock_kernel(&ctx.kernel)?
                .resume_agent(agent_id, now)
                .map_err(map_kernel_err)?;
            let st = ctx.state.clone();
            tokio::task::spawn_blocking(move || {
                st.update_agent_state(agent_id, AgentState::Ready, now)
            })
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
            .map_err(map_kernel_err)?;
            audit_normal(ctx, actor_uid, Some(agent_id), "AgentResumed", json!({})).await;
            Ok(ResponsePayload::AgentUpdated(info))
        }

        SyscallRequest::KillAgent { agent_id } => {
            let _mutation = ctx.mutation_lock.lock().await;
            let now = now_ms();
            // 1. Validate and preview cascade without mutating Kernel.
            let preview = {
                let k = lock_kernel(&ctx.kernel)?;
                preview_kill_cascade(&k, agent_id)?
            };

            if !preview.terminated_agents.is_empty() {
                // 2. Persist to state.db.
                let st = ctx.state.clone();
                let prev_clone = preview.clone();
                tokio::task::spawn_blocking(move || st.persist_kill_cascade(&prev_clone, now))
                    .await
                    .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                    .map_err(map_kernel_err)?;

                // 3. Flush critical AgentRevoked audit.
                audit_critical(
                    ctx,
                    actor_uid,
                    Some(agent_id),
                    "AgentRevoked",
                    json!({
                        "terminated_agents": preview.terminated_agents.len(),
                        "revoked_caps": preview.revoked_caps.len(),
                    }),
                )
                .await?;
            }

            // 4. Commit to in-memory Kernel.
            let committed = lock_kernel(&ctx.kernel)?
                .kill_agent(agent_id, now)
                .map_err(map_kernel_err)?;

            // Purge indexed VCM pages for terminated agents from semfs.db.
            if !committed.terminated_agents.is_empty() {
                let semfs = ctx.semfs.clone();
                let term_ids = committed.terminated_agents.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    for aid in term_ids {
                        let _ = semfs.delete_vcm_for_agent(aid);
                    }
                })
                .await;
            }

            Ok(ResponsePayload::AgentsKilled {
                terminated_agents: committed.terminated_agents,
                revoked_caps: committed.revoked_caps,
            })
        }

        SyscallRequest::Ask {
            agent_id,
            prompt,
            max_steps,
            recall_query,
            recall_k,
        } => {
            handle_ask(
                ctx,
                actor_uid,
                agent_id,
                prompt,
                max_steps.unwrap_or(DEFAULT_MAX_STEPS),
                recall_query,
                recall_k.unwrap_or(DEFAULT_RECALL_K),
            )
            .await
        }

        SyscallRequest::CapGrant {
            agent_id,
            scope,
            ttl_secs,
        } => {
            let _mutation = ctx.mutation_lock.lock().await;
            let scope = match canonicalize_scope_blocking(scope).await {
                Ok(s) => s,
                Err(pe) => {
                    audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "CapGrant", &pe).await;
                    return Err(pe);
                }
            };
            let now = now_ms();
            let record = {
                let k = lock_kernel(&ctx.kernel)?;
                k.prepare_grant_cap(agent_id, scope, ttl_secs.unwrap_or(DEFAULT_TTL_SECS), now)
            };
            let record = match record {
                Ok(r) => r,
                Err(e) => {
                    let pe = map_kernel_err(e);
                    audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "CapGrant", &pe).await;
                    return Err(pe);
                }
            };

            let st = ctx.state.clone();
            let rec_db = record.clone();
            tokio::task::spawn_blocking(move || st.save_cap(&rec_db))
                .await
                .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                .map_err(map_kernel_err)?;

            audit_critical(
                ctx,
                actor_uid,
                Some(agent_id),
                "CapGranted",
                json!({ "cap_id": record.cap_id }),
            )
            .await?;

            lock_kernel(&ctx.kernel)?
                .commit_cap(record.clone(), now)
                .map_err(map_kernel_err)?;

            Ok(ResponsePayload::CapGranted(record))
        }

        SyscallRequest::CapAttenuate {
            parent_cap_id,
            target_agent_id,
            scope,
            ttl_secs,
        } => {
            let _mutation = ctx.mutation_lock.lock().await;
            let scope = match canonicalize_scope_blocking(scope).await {
                Ok(s) => s,
                Err(pe) => {
                    audit_if_sandbox_denied(
                        ctx,
                        actor_uid,
                        Some(target_agent_id),
                        "CapAttenuate",
                        &pe,
                    )
                    .await;
                    return Err(pe);
                }
            };
            let now = now_ms();
            let record = {
                let k = lock_kernel(&ctx.kernel)?;
                k.prepare_attenuate_cap(
                    parent_cap_id,
                    target_agent_id,
                    scope,
                    ttl_secs.unwrap_or(DEFAULT_TTL_SECS),
                    now,
                )
            };
            let record = match record {
                Ok(r) => r,
                Err(e) => {
                    let pe = map_kernel_err(e);
                    audit_if_sandbox_denied(
                        ctx,
                        actor_uid,
                        Some(target_agent_id),
                        "CapAttenuate",
                        &pe,
                    )
                    .await;
                    return Err(pe);
                }
            };

            let st = ctx.state.clone();
            let rec_db = record.clone();
            tokio::task::spawn_blocking(move || st.save_cap(&rec_db))
                .await
                .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                .map_err(map_kernel_err)?;

            audit_critical(
                ctx,
                actor_uid,
                Some(target_agent_id),
                "CapAttenuated",
                json!({ "cap_id": record.cap_id, "parent_cap_id": parent_cap_id }),
            )
            .await?;

            lock_kernel(&ctx.kernel)?
                .commit_cap(record.clone(), now)
                .map_err(map_kernel_err)?;

            Ok(ResponsePayload::CapGranted(record))
        }

        SyscallRequest::CapRevoke { cap_id } => {
            let _mutation = ctx.mutation_lock.lock().await;
            let now = now_ms();
            let (owner, to_revoke) = {
                let k = lock_kernel(&ctx.kernel)?;
                preview_revoke_cascade(&k, cap_id)?
            };

            if !to_revoke.is_empty() {
                let st = ctx.state.clone();
                let ids_db = to_revoke.clone();
                tokio::task::spawn_blocking(move || st.mark_caps_revoked(&ids_db))
                    .await
                    .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                    .map_err(map_kernel_err)?;

                audit_critical(
                    ctx,
                    actor_uid,
                    owner,
                    "CapRevoked",
                    json!({ "cap_id": cap_id, "revoked_count": to_revoke.len() }),
                )
                .await?;
            }

            let revoked_ids = lock_kernel(&ctx.kernel)?
                .revoke_cap(cap_id, now)
                .map_err(map_kernel_err)?;

            Ok(ResponsePayload::CapRevoked { revoked_ids })
        }

        SyscallRequest::CapList { agent_id } => {
            let caps = lock_kernel(&ctx.kernel)?.list_caps(agent_id);
            Ok(ResponsePayload::CapList(caps))
        }

        SyscallRequest::FsRead {
            agent_id,
            cap_id,
            rel_path,
        } => {
            let cap = {
                let k = lock_kernel(&ctx.kernel)?;
                k.verify_agent_cap(agent_id, cap_id, now_ms())
            };
            let (cap, _tok) = match cap {
                Ok(v) => v,
                Err(e) => {
                    let pe = map_kernel_err(e);
                    audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "FsRead", &pe).await;
                    return Err(pe);
                }
            };
            let (content_utf8, bytes) =
                execute_fs_read(ctx, actor_uid, agent_id, &cap, &rel_path).await?;
            Ok(ResponsePayload::FsReadResult {
                content_utf8,
                bytes,
            })
        }

        SyscallRequest::FsWrite {
            agent_id,
            cap_id,
            rel_path,
            content_utf8,
        } => {
            let cap = {
                let k = lock_kernel(&ctx.kernel)?;
                k.verify_agent_cap(agent_id, cap_id, now_ms())
            };
            let (cap, _tok) = match cap {
                Ok(v) => v,
                Err(e) => {
                    let pe = map_kernel_err(e);
                    audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "FsWrite", &pe).await;
                    return Err(pe);
                }
            };
            let bytes =
                execute_fs_write(ctx, actor_uid, agent_id, &cap, &rel_path, &content_utf8).await?;
            Ok(ResponsePayload::FsWriteResult { bytes })
        }

        SyscallRequest::Exec {
            agent_id,
            cap_id,
            bin,
            args,
            timeout_ms,
        } => {
            let cap = {
                let k = lock_kernel(&ctx.kernel)?;
                k.verify_agent_cap(agent_id, cap_id, now_ms())
            };
            let (cap, cap_token) = match cap {
                Ok(v) => v,
                Err(e) => {
                    let pe = map_kernel_err(e);
                    audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "Exec", &pe).await;
                    return Err(pe);
                }
            };
            let out = execute_bwrap_exec(
                ctx,
                actor_uid,
                agent_id,
                &cap,
                cap_token,
                ExecInvocation {
                    bin: &bin,
                    args,
                    timeout_ms: timeout_ms.unwrap_or(DEFAULT_EXEC_TIMEOUT_MS),
                },
            )
            .await?;
            Ok(ResponsePayload::ExecResult {
                exit_code: out.exit_code,
                stdout: out.stdout,
                stderr: out.stderr,
                timed_out: out.timed_out,
                stdout_truncated: out.stdout_truncated,
                stderr_truncated: out.stderr_truncated,
            })
        }

        SyscallRequest::SemFsIndex { root_path } => {
            let _heavy = ctx
                .heavy_ops
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| proto_err(ErrorCode::Internal, "heavy op semaphore closed"))?;
            let protected = lock_kernel(&ctx.kernel)?.protected_paths().to_vec();
            let now = now_ms();
            let semfs = ctx.semfs.clone();
            let stats_res = tokio::task::spawn_blocking(move || {
                semfs.index_directory(&root_path, &protected, now)
            })
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?;

            let stats = match stats_res {
                Ok(s) => s,
                Err(e) => {
                    let pe = map_semfs_err(e);
                    audit_if_sandbox_denied(ctx, actor_uid, None, "SemFsIndex", &pe).await;
                    return Err(pe);
                }
            };

            audit_normal(
                ctx,
                actor_uid,
                None,
                "SemFsIndexed",
                json!({
                    "scanned": stats.files_scanned,
                    "updated": stats.files_updated,
                    "skipped": stats.files_skipped,
                    "removed": stats.files_removed,
                }),
            )
            .await;

            Ok(ResponsePayload::SemFsIndexed {
                files_scanned: stats.files_scanned,
                files_updated: stats.files_updated,
                files_skipped: stats.files_skipped,
                files_removed: stats.files_removed,
            })
        }

        SyscallRequest::SemFsQuery {
            agent_id,
            query,
            top_k,
        } => {
            let hits = execute_semfs_query(
                ctx,
                actor_uid,
                agent_id,
                &query,
                top_k.unwrap_or(DEFAULT_SEMFS_TOP_K),
                false,
            )
            .await?;
            Ok(ResponsePayload::SemFsQueryResult { hits })
        }

        SyscallRequest::VcmInspect { agent_id } => {
            let info = lock_kernel(&ctx.kernel)?
                .inspect_vcm(agent_id)
                .map_err(map_kernel_err)?;
            Ok(ResponsePayload::VcmInspected(info))
        }

        SyscallRequest::VcmFaultIn { agent_id, page_id } => {
            {
                let k = lock_kernel(&ctx.kernel)?;
                if k.get_agent(agent_id).is_none() {
                    return Err(map_kernel_err(KernelError::AgentNotFound(agent_id)));
                }
            }
            let st = ctx.state.clone();
            let evicted = tokio::task::spawn_blocking(move || {
                use aether_kernel::vcm::ContextSwapStore;
                st.load_evicted_page(agent_id, page_id)
            })
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
            .map_err(map_kernel_err)?
            .ok_or_else(|| map_kernel_err(KernelError::PageNotFound(page_id)))?;

            let now = now_ms();
            let (page, turn) = lock_kernel(&ctx.kernel)?
                .insert_faulted_copy(agent_id, page_id, evicted.content, now)
                .map_err(map_kernel_err)?;

            let st2 = ctx.state.clone();
            tokio::task::spawn_blocking(move || {
                use aether_kernel::vcm::ContextSwapStore;
                st2.touch_evicted(page_id, turn)
            })
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
            .map_err(map_kernel_err)?;

            audit_normal(
                ctx,
                actor_uid,
                Some(agent_id),
                "VcmFaultedIn",
                json!({ "source_page_id": page_id, "zone2_page_id": page.page_id }),
            )
            .await;

            Ok(ResponsePayload::VcmFaultedIn { page })
        }

        SyscallRequest::SubscribeEvents { after_seq, limit } => {
            let (events, dropped_before_seq) =
                lock_kernel(&ctx.kernel)?.events_after(after_seq, limit.unwrap_or(50));
            Ok(ResponsePayload::Events {
                events,
                dropped_before_seq,
            })
        }

        SyscallRequest::AuditTail { limit } => {
            let entries = ctx
                .audit
                .tail(limit.unwrap_or(50))
                .await
                .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?;
            Ok(ResponsePayload::AuditEntries(entries))
        }

        SyscallRequest::AuditVerify => {
            let res = ctx
                .audit
                .verify_chain()
                .await
                .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?;
            Ok(ResponsePayload::AuditVerified(res))
        }
    }
}

fn preview_revoke_cascade(
    kernel: &Kernel,
    root_cap_id: CapId,
) -> Result<(Option<AgentId>, Vec<CapId>), ProtocolError> {
    let all = kernel.list_caps(None);
    let Some(root) = all.iter().find(|c| c.cap_id == root_cap_id) else {
        return Err(map_kernel_err(KernelError::CapNotFound(root_cap_id)));
    };
    let owner = Some(root.owner_agent_id);
    let mut queue = VecDeque::new();
    let mut visited = HashSet::new();
    let mut newly_revoked = Vec::new();
    queue.push_back(root_cap_id);
    visited.insert(root_cap_id);

    while let Some(cur) = queue.pop_front() {
        if let Some(rec) = all.iter().find(|c| c.cap_id == cur) {
            if !rec.revoked {
                newly_revoked.push(cur);
            }
        }
        for c in &all {
            if c.parent_cap_id == Some(cur) && visited.insert(c.cap_id) {
                queue.push_back(c.cap_id);
            }
        }
    }
    Ok((owner, newly_revoked))
}

fn preview_kill_cascade(
    kernel: &Kernel,
    root_agent_id: AgentId,
) -> Result<KillAgentResult, ProtocolError> {
    let agents = kernel.list_agents();
    let Some(root) = agents.iter().find(|a| a.agent_id == root_agent_id) else {
        return Err(map_kernel_err(KernelError::AgentNotFound(root_agent_id)));
    };
    if root.state == AgentState::Terminated {
        return Ok(KillAgentResult::default());
    }

    let mut queue = VecDeque::new();
    let mut visited = HashSet::new();
    let mut subtree = Vec::new();
    queue.push_back(root_agent_id);
    visited.insert(root_agent_id);
    while let Some(cur) = queue.pop_front() {
        subtree.push(cur);
        for a in &agents {
            if a.parent_id == Some(cur) && visited.insert(a.agent_id) {
                queue.push_back(a.agent_id);
            }
        }
    }

    let mut terminated_agents = Vec::new();
    let mut parent_refunds = Vec::new();
    for id in &subtree {
        let Some(a) = agents.iter().find(|x| x.agent_id == *id) else {
            continue;
        };
        if a.state == AgentState::Terminated {
            continue;
        }
        terminated_agents.push(*id);
        let unused = a.token_budget_total.saturating_sub(a.token_budget_used);
        if unused > 0 {
            if let Some(pid) = a.parent_id {
                if !visited.contains(&pid) {
                    if let Some(parent) = agents.iter().find(|x| x.agent_id == pid) {
                        if parent.state != AgentState::Terminated {
                            parent_refunds.push((pid, unused));
                        }
                    }
                }
            }
        }
    }

    let all_caps = kernel.list_caps(None);
    let term_set: HashSet<AgentId> = terminated_agents.iter().copied().collect();
    let mut cap_queue = VecDeque::new();
    let mut cap_visited = HashSet::new();
    for c in &all_caps {
        if term_set.contains(&c.owner_agent_id) && cap_visited.insert(c.cap_id) {
            cap_queue.push_back(c.cap_id);
        }
    }
    let mut revoked_caps = Vec::new();
    while let Some(cid) = cap_queue.pop_front() {
        if let Some(rec) = all_caps.iter().find(|c| c.cap_id == cid) {
            if !rec.revoked {
                revoked_caps.push(cid);
            }
        }
        for c in &all_caps {
            if c.parent_cap_id == Some(cid) && cap_visited.insert(c.cap_id) {
                cap_queue.push_back(c.cap_id);
            }
        }
    }

    Ok(KillAgentResult {
        terminated_agents,
        revoked_caps,
        parent_refunds,
    })
}

async fn handle_preempt(
    ctx: &DaemonCtx,
    actor_uid: u32,
    agent_id: AgentId,
    steps_taken: u32,
    turn_tokens_used: u64,
    guard: &mut TurnGuard,
    reason: &str,
) -> Result<ResponsePayload, ProtocolError> {
    let now = now_ms();
    let info = {
        let mut k = lock_kernel(&ctx.kernel)?;
        k.clear_ephemeral(agent_id);
        k.mark_preempted(agent_id, now).map_err(map_kernel_err)?
    };
    let st = ctx.state.clone();
    tokio::task::spawn_blocking(move || {
        st.update_agent_budget_and_state(
            agent_id,
            info.token_budget_used,
            AgentState::Preempted,
            now,
        )
    })
    .await
    .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
    .map_err(map_kernel_err)?;

    audit_critical(
        ctx,
        actor_uid,
        Some(agent_id),
        "BudgetPreempted",
        json!({
            "reason": reason,
            "used": info.token_budget_used,
            "total": info.token_budget_total,
        }),
    )
    .await?;

    guard.disarm();
    Ok(ResponsePayload::AskResult {
        outcome: AskOutcome::Preempted,
        answer: None,
        steps_taken,
        tokens_used: turn_tokens_used,
        budget_remaining: 0,
    })
}

async fn handle_ask(
    ctx: &DaemonCtx,
    actor_uid: u32,
    agent_id: AgentId,
    prompt: String,
    max_steps: u32,
    recall_query: Option<String>,
    recall_k: usize,
) -> Result<ResponsePayload, ProtocolError> {
    // 1. Atomic admission: acquire TurnGate permit, verify Ready + Infer cap + budget, transition Ready -> Inferring.
    let _turn_permit = ctx.turn_gate.acquire().await.map_err(map_kernel_err)?;

    let turn_token = {
        let now = now_ms();
        let res = (|| -> Result<CancellationToken, ProtocolError> {
            let mut k = lock_kernel(&ctx.kernel)?;
            let agent = k
                .get_agent(agent_id)
                .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(agent_id)))?;
            if agent.state != AgentState::Ready {
                return Err(map_kernel_err(KernelError::AgentNotReady {
                    agent_id,
                    state: agent.state,
                }));
            }
            let has_infer = k
                .active_caps_for_agent(agent_id, now)
                .iter()
                .any(|c| matches!(c.scope, CapabilityScope::Infer { .. }));
            if !has_infer {
                return Err(proto_err(
                    ErrorCode::CapabilityDenied,
                    format!("agent {agent_id} holds no active Infer capability"),
                ));
            }
            let remaining = agent
                .token_budget_total
                .saturating_sub(agent.token_budget_used);
            if remaining == 0 {
                return Err(map_kernel_err(KernelError::BudgetPreempted {
                    needed: 1,
                    remaining: 0,
                }));
            }
            let tok = k
                .agent_turn_token(agent_id)
                .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(agent_id)))?;
            k.transition_agent(agent_id, AgentState::Inferring, now)
                .map_err(map_kernel_err)?;
            Ok(tok)
        })();
        match res {
            Ok(tok) => tok,
            Err(pe) => {
                audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "Ask", &pe).await;
                return Err(pe);
            }
        }
    };

    let mut guard = TurnGuard::new(ctx.kernel.clone(), ctx.state.clone(), agent_id);
    let combined_cancel = combine_cancel(&turn_token, &ctx.shutdown);

    {
        let st = ctx.state.clone();
        let now = now_ms();
        tokio::task::spawn_blocking(move || {
            st.update_agent_state(agent_id, AgentState::Inferring, now)
        })
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
        .map_err(map_kernel_err)?;
    }

    // 2. Optional SemFS recall into Zone 2 (requires BOTH active SemFsQuery + FsRead caps).
    if let Some(q) = recall_query {
        let hits = execute_semfs_query(ctx, actor_uid, agent_id, &q, recall_k, true).await?;
        if !hits.is_empty() {
            let mut text = String::from("Relevant recalled context:\n");
            for (i, h) in hits.iter().enumerate() {
                text.push_str(&format!("[{}] ({}) {}\n", i + 1, h.path, h.text));
            }
            let now = now_ms();
            let mut k = lock_kernel(&ctx.kernel)?;
            if let Ok(vcm) = k.inspect_vcm(agent_id) {
                let avail = vcm
                    .effective_limit
                    .saturating_sub(vcm.zone0_tokens.saturating_add(vcm.zone1_tokens));
                if avail > 0 {
                    let fitted = truncate_to_tokens(&text, avail);
                    let _ = k.push_ephemeral(agent_id, fitted, PRIORITY_SEMFS_RECALL, now);
                }
            }
        }
    }

    let tools = ask_tool_definitions();
    let mut turn_tokens_used: u64 = 0;
    let mut user_committed = false;

    for step in 0..max_steps.max(1) {
        // 3. Pre-flight budget check & prompt assembly.
        let req_res: Result<Option<InferenceRequest>, ProtocolError> = (|| {
            let now = now_ms();
            let k = lock_kernel(&ctx.kernel)?;
            let agent = k
                .get_agent(agent_id)
                .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(agent_id)))?;
            let mut messages = k.assemble_messages(agent_id).map_err(map_kernel_err)?;
            if !user_committed {
                messages.push(InferenceMessage {
                    role: MessageRole::User,
                    content: prompt.clone(),
                    tool_calls: None,
                    tool_call_id: None,
                });
            }

            let est_prompt: u64 = messages
                .iter()
                .map(|m| estimate_page_tokens(&m.content, m.tool_calls.as_deref()) as u64)
                .sum();
            if agent.token_budget_used.saturating_add(est_prompt) > agent.token_budget_total {
                Ok(None)
            } else {
                let infer_max = k
                    .active_caps_for_agent(agent_id, now)
                    .into_iter()
                    .filter_map(|c| match c.scope {
                        CapabilityScope::Infer {
                            max_tokens_per_turn,
                        } => Some(max_tokens_per_turn),
                        _ => None,
                    })
                    .max()
                    .ok_or_else(|| {
                        proto_err(
                            ErrorCode::CapabilityDenied,
                            format!("agent {agent_id} Infer capability revoked or expired"),
                        )
                    })?;

                let remaining = agent
                    .token_budget_total
                    .saturating_sub(agent.token_budget_used);
                let max_tokens = infer_max.min(remaining.max(1).min(u32::MAX as u64) as u32);
                Ok(Some(InferenceRequest {
                    model: ctx.provider_model.clone(),
                    messages,
                    tools: tools.clone(),
                    max_tokens,
                    temperature: 0.0,
                }))
            }
        })();
        let req = match req_res {
            Ok(r) => r,
            Err(pe) => {
                audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "Ask", &pe).await;
                return Err(pe);
            }
        };

        let Some(req) = req else {
            return handle_preempt(
                ctx,
                actor_uid,
                agent_id,
                step,
                turn_tokens_used,
                &mut guard,
                "preflight",
            )
            .await;
        };

        // 4. Cooperative yield + inference racing cancellation.
        tokio::task::yield_now().await;
        let resp = tokio::select! {
            _ = combined_cancel.0.cancelled() => {
                let now = now_ms();
                let (transitioned, budget_remaining) = {
                    let mut k = lock_kernel(&ctx.kernel)?;
                    k.clear_ephemeral(agent_id);
                    let st = k.get_agent(agent_id).map(|a| a.state);
                    let transitioned = if matches!(
                        st,
                        Some(AgentState::Inferring | AgentState::WaitingTool)
                    ) {
                        k.transition_agent(agent_id, AgentState::Ready, now).is_ok()
                    } else {
                        false
                    };
                    let remaining = k
                        .get_agent(agent_id)
                        .map(|a| a.token_budget_total.saturating_sub(a.token_budget_used))
                        .unwrap_or(0);
                    (transitioned, remaining)
                };
                if transitioned {
                    let st = ctx.state.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        st.update_agent_state(agent_id, AgentState::Ready, now)
                    })
                    .await;
                }
                guard.disarm();
                return Ok(ResponsePayload::AskResult {
                    outcome: AskOutcome::Cancelled,
                    answer: None,
                    steps_taken: step,
                    tokens_used: turn_tokens_used,
                    budget_remaining,
                });
            }
            res = ctx.provider.complete(req) => res.map_err(map_kernel_err)?,
        };

        // 5. Post-call budget accounting.
        let step_tokens = (resp.prompt_tokens as u64).saturating_add(resp.completion_tokens as u64);
        let over_budget = {
            let now = now_ms();
            let mut k = lock_kernel(&ctx.kernel)?;
            let agent = k
                .get_agent(agent_id)
                .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(agent_id)))?;
            if agent.token_budget_used.saturating_add(step_tokens) > agent.token_budget_total {
                true
            } else {
                k.charge_tokens(agent_id, step_tokens, now)
                    .map_err(map_kernel_err)?;
                turn_tokens_used = turn_tokens_used.saturating_add(step_tokens);
                false
            }
        };
        if over_budget {
            return handle_preempt(
                ctx,
                actor_uid,
                agent_id,
                step + 1,
                turn_tokens_used,
                &mut guard,
                "post_call",
            )
            .await;
        }

        // Commit staged user prompt on step 0 only after passing budget check.
        if !user_committed {
            let now = now_ms();
            let (appended, evicted) = lock_kernel(&ctx.kernel)?
                .append_history(
                    agent_id,
                    MessageRole::User,
                    prompt.clone(),
                    HistoryPageOptions::default(),
                    now,
                )
                .map_err(map_kernel_err)?;
            persist_and_index_history(ctx, agent_id, appended, evicted).await?;
            user_committed = true;
        }

        // 6. Execute tool calls if any.
        if !resp.tool_calls.is_empty() {
            let tool_group_id = Uuid::new_v4();
            let now = now_ms();
            {
                let mut k = lock_kernel(&ctx.kernel)?;
                k.transition_agent(agent_id, AgentState::WaitingTool, now)
                    .map_err(map_kernel_err)?;
            }
            {
                let st = ctx.state.clone();
                tokio::task::spawn_blocking(move || {
                    st.update_agent_state(agent_id, AgentState::WaitingTool, now)
                })
                .await
                .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                .map_err(map_kernel_err)?;
            }

            let (asst_page, asst_ev) = lock_kernel(&ctx.kernel)?
                .append_history(
                    agent_id,
                    MessageRole::Assistant,
                    resp.content.unwrap_or_default(),
                    HistoryPageOptions {
                        tool_calls: Some(resp.tool_calls.clone()),
                        tool_call_id: None,
                        tool_group_id: Some(tool_group_id),
                        priority: None,
                    },
                    now,
                )
                .map_err(map_kernel_err)?;
            persist_and_index_history(ctx, agent_id, asst_page, asst_ev).await?;

            for tc in resp.tool_calls {
                let tool_output =
                    run_ask_tool(ctx, actor_uid, agent_id, &tc.name, &tc.arguments).await;
                let tnow = now_ms();
                let (tool_page, tool_ev) = lock_kernel(&ctx.kernel)?
                    .append_history(
                        agent_id,
                        MessageRole::Tool,
                        tool_output,
                        HistoryPageOptions {
                            tool_calls: None,
                            tool_call_id: Some(tc.call_id),
                            tool_group_id: Some(tool_group_id),
                            priority: None,
                        },
                        tnow,
                    )
                    .map_err(map_kernel_err)?;
                persist_and_index_history(ctx, agent_id, tool_page, tool_ev).await?;
            }

            let rnow = now_ms();
            {
                let mut k = lock_kernel(&ctx.kernel)?;
                k.transition_agent(agent_id, AgentState::Inferring, rnow)
                    .map_err(map_kernel_err)?;
            }
            {
                let st = ctx.state.clone();
                tokio::task::spawn_blocking(move || {
                    st.update_agent_state(agent_id, AgentState::Inferring, rnow)
                })
                .await
                .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                .map_err(map_kernel_err)?;
            }
            continue;
        }

        // 7. Final completion.
        let now = now_ms();
        let answer = resp.content.unwrap_or_default();
        let (final_page, final_ev) = lock_kernel(&ctx.kernel)?
            .append_history(
                agent_id,
                MessageRole::Assistant,
                answer.clone(),
                HistoryPageOptions::default(),
                now,
            )
            .map_err(map_kernel_err)?;
        persist_and_index_history(ctx, agent_id, final_page, final_ev).await?;

        let (turn, budget_used, budget_remaining) = {
            let mut k = lock_kernel(&ctx.kernel)?;
            let turn = k.increment_turn(agent_id, now).map_err(map_kernel_err)?;
            k.clear_ephemeral(agent_id);
            let info = k
                .transition_agent(agent_id, AgentState::Ready, now)
                .map_err(map_kernel_err)?;
            (
                turn,
                info.token_budget_used,
                info.token_budget_total
                    .saturating_sub(info.token_budget_used),
            )
        };
        let st = ctx.state.clone();
        tokio::task::spawn_blocking(move || {
            st.update_agent_turn_budget_and_state(
                agent_id,
                budget_used,
                turn,
                AgentState::Ready,
                now,
            )
        })
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
        .map_err(map_kernel_err)?;

        drop(combined_cancel);
        guard.disarm();
        return Ok(ResponsePayload::AskResult {
            outcome: AskOutcome::Completed,
            answer: Some(answer),
            steps_taken: step + 1,
            tokens_used: turn_tokens_used,
            budget_remaining,
        });
    }

    // Max steps exhausted without a final text reply.
    let now = now_ms();
    let (turn, budget_used, budget_remaining) = {
        let mut k = lock_kernel(&ctx.kernel)?;
        let turn = k.increment_turn(agent_id, now).map_err(map_kernel_err)?;
        k.clear_ephemeral(agent_id);
        let info = k
            .transition_agent(agent_id, AgentState::Ready, now)
            .map_err(map_kernel_err)?;
        (
            turn,
            info.token_budget_used,
            info.token_budget_total
                .saturating_sub(info.token_budget_used),
        )
    };
    let st = ctx.state.clone();
    tokio::task::spawn_blocking(move || {
        st.update_agent_turn_budget_and_state(agent_id, budget_used, turn, AgentState::Ready, now)
    })
    .await
    .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
    .map_err(map_kernel_err)?;

    drop(combined_cancel);
    guard.disarm();
    Ok(ResponsePayload::AskResult {
        outcome: AskOutcome::MaxStepsReached,
        answer: None,
        steps_taken: max_steps.max(1),
        tokens_used: turn_tokens_used,
        budget_remaining,
    })
}

fn format_tool_error(err: &ProtocolError) -> String {
    json!({
        "error": {
            "code": err.code,
            "message": err.message,
        }
    })
    .to_string()
}

fn normalize_ask_fs_rel_path(
    cap_root: &Path,
    args: &serde_json::Value,
    raw_rel_path: &str,
) -> Result<String, ProtocolError> {
    let raw_path = Path::new(raw_rel_path);
    let combined = if let Some(root_str) = args.get("root").and_then(|v| v.as_str()) {
        let arg_root = Path::new(root_str);
        if !arg_root.is_absolute()
            || arg_root
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(proto_err(
                ErrorCode::SandboxDenied,
                format!("invalid root argument: {root_str}"),
            ));
        }
        let sub_root = arg_root.strip_prefix(cap_root).map_err(|_| {
            proto_err(
                ErrorCode::CapabilityDenied,
                format!(
                    "root {root_str} is outside capability root {}",
                    cap_root.display()
                ),
            )
        })?;
        if raw_path.is_absolute() {
            if !raw_path.starts_with(arg_root)
                || raw_path
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(proto_err(
                    ErrorCode::SandboxDenied,
                    format!("path {raw_rel_path} escapes requested root {root_str}"),
                ));
            }
            raw_path
                .strip_prefix(cap_root)
                .map_err(|_| {
                    proto_err(
                        ErrorCode::SandboxDenied,
                        format!("path {raw_rel_path} is outside capability root"),
                    )
                })?
                .to_path_buf()
        } else {
            if raw_path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(proto_err(
                    ErrorCode::SandboxDenied,
                    format!("path traversal rejected: {raw_rel_path}"),
                ));
            }
            if sub_root.as_os_str().is_empty() {
                raw_path.to_path_buf()
            } else {
                sub_root.join(raw_path)
            }
        }
    } else if raw_path.is_absolute() {
        if raw_path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(proto_err(
                ErrorCode::SandboxDenied,
                format!("path traversal rejected: {raw_rel_path}"),
            ));
        }
        raw_path
            .strip_prefix(cap_root)
            .map_err(|_| {
                proto_err(
                    ErrorCode::SandboxDenied,
                    format!(
                        "path {raw_rel_path} is outside capability root {}",
                        cap_root.display()
                    ),
                )
            })?
            .to_path_buf()
    } else {
        return Ok(raw_rel_path.to_string());
    };

    let s = combined
        .to_str()
        .ok_or_else(|| proto_err(ErrorCode::InvalidRequest, "path is not valid UTF-8"))?;
    if s.is_empty() {
        return Err(proto_err(
            ErrorCode::SandboxDenied,
            "normalized relative path is empty",
        ));
    }
    Ok(s.to_string())
}

async fn run_ask_tool(
    ctx: &DaemonCtx,
    actor_uid: u32,
    agent_id: AgentId,
    tool_name: &str,
    args: &serde_json::Value,
) -> String {
    let mut normalized_args = args.clone();
    if tool_name == "exec" {
        if let Some(bin_str) = args.get("bin").and_then(|v| v.as_str()) {
            let bin_pb = PathBuf::from(bin_str);
            match tokio::task::spawn_blocking(move || canonicalize_exec_bin(&bin_pb)).await {
                Ok(Ok(canon)) => {
                    if let Some(obj) = normalized_args.as_object_mut() {
                        obj.insert(
                            "bin".to_string(),
                            serde_json::Value::String(canon.to_string_lossy().into_owned()),
                        );
                    }
                }
                Ok(Err(e)) => {
                    let pe = map_sandbox_err(e);
                    audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), tool_name, &pe).await;
                    return format_tool_error(&pe);
                }
                Err(e) => {
                    return format_tool_error(&proto_err(ErrorCode::Internal, e.to_string()));
                }
            }
        }
    }

    let resolved = {
        let k = match lock_kernel(&ctx.kernel) {
            Ok(g) => g,
            Err(e) => return format_tool_error(&e),
        };
        k.resolve_tool_cap(agent_id, tool_name, &normalized_args, now_ms())
    };
    let (cap, cap_token) = match resolved {
        Ok(v) => v,
        Err(e) => {
            let pe = map_kernel_err(e);
            audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), tool_name, &pe).await;
            return format_tool_error(&pe);
        }
    };

    match tool_name {
        "fs_read" => {
            let Some(rel_path) = args.get("rel_path").and_then(|v| v.as_str()) else {
                return format_tool_error(&proto_err(
                    ErrorCode::InvalidRequest,
                    "fs_read missing 'rel_path' string",
                ));
            };
            let CapabilityScope::FsRead { root: cap_root } = &cap.scope else {
                let pe = proto_err(ErrorCode::CapabilityDenied, "capability is not FsRead");
                audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), tool_name, &pe).await;
                return format_tool_error(&pe);
            };
            let eff_rel = match normalize_ask_fs_rel_path(cap_root, args, rel_path) {
                Ok(p) => p,
                Err(pe) => {
                    audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), tool_name, &pe).await;
                    return format_tool_error(&pe);
                }
            };
            match execute_fs_read(ctx, actor_uid, agent_id, &cap, &eff_rel).await {
                Ok((content, _)) => content,
                Err(pe) => format_tool_error(&pe),
            }
        }
        "fs_write" => {
            let Some(rel_path) = args.get("rel_path").and_then(|v| v.as_str()) else {
                return format_tool_error(&proto_err(
                    ErrorCode::InvalidRequest,
                    "fs_write missing 'rel_path' string",
                ));
            };
            let Some(content) = args.get("content_utf8").and_then(|v| v.as_str()) else {
                return format_tool_error(&proto_err(
                    ErrorCode::InvalidRequest,
                    "fs_write missing 'content_utf8' string",
                ));
            };
            let CapabilityScope::FsWrite { root: cap_root } = &cap.scope else {
                let pe = proto_err(ErrorCode::CapabilityDenied, "capability is not FsWrite");
                audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), tool_name, &pe).await;
                return format_tool_error(&pe);
            };
            let eff_rel = match normalize_ask_fs_rel_path(cap_root, args, rel_path) {
                Ok(p) => p,
                Err(pe) => {
                    audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), tool_name, &pe).await;
                    return format_tool_error(&pe);
                }
            };
            match execute_fs_write(ctx, actor_uid, agent_id, &cap, &eff_rel, content).await {
                Ok(bytes) => json!({ "bytes": bytes }).to_string(),
                Err(pe) => format_tool_error(&pe),
            }
        }
        "exec" => {
            let Some(bin) = normalized_args.get("bin").and_then(|v| v.as_str()) else {
                return format_tool_error(&proto_err(
                    ErrorCode::InvalidRequest,
                    "exec missing 'bin' string",
                ));
            };
            let exec_args: Vec<String> = args
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let timeout_ms = args
                .get("timeout_ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(DEFAULT_EXEC_TIMEOUT_MS);
            match execute_bwrap_exec(
                ctx,
                actor_uid,
                agent_id,
                &cap,
                cap_token,
                ExecInvocation {
                    bin,
                    args: exec_args,
                    timeout_ms,
                },
            )
            .await
            {
                Ok(out) => json!({
                    "exit_code": out.exit_code,
                    "stdout": out.stdout,
                    "stderr": out.stderr,
                    "timed_out": out.timed_out,
                    "stdout_truncated": out.stdout_truncated,
                    "stderr_truncated": out.stderr_truncated,
                })
                .to_string(),
                Err(pe) => format_tool_error(&pe),
            }
        }
        "semfs_query" => {
            let Some(query) = args.get("query").and_then(|v| v.as_str()) else {
                return format_tool_error(&proto_err(
                    ErrorCode::InvalidRequest,
                    "semfs_query missing 'query' string",
                ));
            };
            let top_k = args
                .get("top_k")
                .and_then(|v| v.as_u64())
                .map(|v| v as usize)
                .unwrap_or(DEFAULT_SEMFS_TOP_K);
            match execute_semfs_query(ctx, actor_uid, agent_id, query, top_k, true).await {
                Ok(hits) => serde_json::to_string(&hits).unwrap_or_else(|_| "[]".to_string()),
                Err(pe) => format_tool_error(&pe),
            }
        }
        other => format_tool_error(&proto_err(
            ErrorCode::CapabilityDenied,
            format!("unknown tool '{other}'"),
        )),
    }
}
