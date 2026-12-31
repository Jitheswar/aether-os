use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aether_kernel::infer::{
    CassetteProvider, DeterministicProvider, InferenceMessage, InferenceProvider, InferenceRequest,
    ToolDefinition,
};
use aether_kernel::sched::TurnGate;
use aether_kernel::swarm::{DEFAULT_RECENT_POSTS, DEFAULT_SWARM_READ_LIMIT, MAX_SWARM_READ_LIMIT};
use aether_kernel::vcm::{
    truncate_to_tokens_with_milli, HistoryPageOptions, PreparedVcmAppend, PRIORITY_SEMFS_RECALL,
};
use aether_kernel::{Kernel, KernelError, KillAgentResult, SpawnAgentParams};
use aether_proto::{
    read_frame, write_frame, AgentId, AgentRole, AgentState, AskOutcome, BackupFileEntry,
    BackupManifest, CapId, CapabilityRecord, CapabilityScope, DaemonStatus, ErrorCode,
    HealthReport, HttpMethod, MessageRole, ProtocolError, RawRequestHeader, ResponseEnvelope,
    ResponsePayload, SandboxCapabilities, SwarmId, SwarmState, SwarmTaskSpec, SwarmWorkerResult,
    SyscallRequest, SyscallResponse,
};
use aether_sandbox::bwrap::{run_sandboxed, BwrapSpec};
use aether_sandbox::openat2::{
    open_dir_path_nosymlink, read_confined_file, write_confined_file, UDS_MAX_FILE_BYTES,
};
use aether_sandbox::{
    probe_sandbox_capabilities, CgroupMode, ResourceLimits, SandboxError, SeccompMode,
};
use reqwest::Client;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::audit::{AuditActor, AuditEntry, AuditError};
use crate::backup::{verify_backup_dir, RESTORE_MARKER_FILE};
use crate::lock::{InstanceLock, LockError};
use crate::metrics::Metrics;
use crate::migrations::STATE_SCHEMA_VERSION;
use crate::net::{
    build_net_client, execute_http_fetch, normalize_url_for_cap, DEFAULT_NET_TIMEOUT_MS,
    MAX_NET_TIMEOUT_MS, NET_OP_PERMITS,
};
use crate::openai::OpenAiCompatProvider;
use crate::semfs::{SemFsError, SemFsStore};
use crate::state::StateStore;
use crate::{now_ms as wall_now_ms, DaemonConfig, FileCassetteStore, ProviderConfig};

pub const MAX_CONNECTIONS: usize = 64;
pub const MAX_SUN_PATH_BYTES: usize = 107;
pub const FRAME_IO_TIMEOUT: Duration = Duration::from_secs(30);
pub const HEAVY_OP_PERMITS: usize = 4;
pub const DEFAULT_EXEC_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_MAX_STEPS: u32 = 8;
pub const MAX_DELEGATE_STEPS: u32 = 16;
pub const DEFAULT_RECALL_K: usize = 5;
pub const DEFAULT_SEMFS_TOP_K: usize = 10;
pub const DEFAULT_MAX_CONTEXT_TOKENS: u32 = 8192;
pub const DEFAULT_PRIORITY: u8 = 100;
pub const DEFAULT_TTL_SECS: u64 = 3600;
pub const MAX_SUBSCRIBE_WAIT_MS: u64 = 25_000;
pub const MAX_TOOL_BOARD_WAIT_MS: u64 = 5_000;
pub const MAX_DELEGATE_SWARM_TASKS: usize = 8;
const CLOCK_ROLLBACK_THRESHOLD_MS: i64 = 1000;
const MIN_CALIBRATION_PROMPT_CHARS: usize = 200;

/// Lock-free monotonic clock preventing wall-clock rollbacks from reviving expired capabilities
/// while advancing active capability TTLs at 1x real elapsed time during a rollback.
pub struct MonotonicClock {
    boot_instant: Instant,
    boot_effective_ms: i64,
    watermark_ms: AtomicI64,
    in_rollback: AtomicBool,
    ever_rolled_back: AtomicBool,
}

impl MonotonicClock {
    pub fn new(boot_wall_ms: i64, persisted_last_seen_ms: Option<i64>) -> Self {
        let persisted = persisted_last_seen_ms.unwrap_or(0);
        let boot_effective_ms = boot_wall_ms.max(persisted);
        let rolled_back_at_boot =
            persisted > 0 && boot_wall_ms.saturating_add(CLOCK_ROLLBACK_THRESHOLD_MS) < persisted;
        Self {
            boot_instant: Instant::now(),
            boot_effective_ms,
            watermark_ms: AtomicI64::new(boot_effective_ms),
            // Leave `in_rollback` false so the initial `now_with_wall(boot_wall)`
            // call in `start_daemon` latches the boot rollback episode and emits
            // the critical `ClockRollbackDetected` audit entry exactly once.
            in_rollback: AtomicBool::new(false),
            ever_rolled_back: AtomicBool::new(rolled_back_at_boot),
        }
    }

    /// Reads the monotonic timestamp and returns `(effective_ms, entered_new_rollback_episode)`.
    pub fn now_with_wall(&self, wall_ms: i64) -> (i64, bool) {
        let elapsed_ms = self.boot_instant.elapsed().as_millis() as i64;
        let floor = self.boot_effective_ms.saturating_add(elapsed_ms);
        let prev_wm = self.watermark_ms.load(Ordering::Relaxed);
        let effective = wall_ms.max(floor).max(prev_wm);
        self.watermark_ms.fetch_max(effective, Ordering::Relaxed);

        let rolled = wall_ms.saturating_add(CLOCK_ROLLBACK_THRESHOLD_MS) < effective;
        if rolled {
            self.ever_rolled_back.store(true, Ordering::Relaxed);
            let was = self.in_rollback.swap(true, Ordering::Relaxed);
            (effective, !was)
        } else {
            self.in_rollback.store(false, Ordering::Relaxed);
            (effective, false)
        }
    }

    pub fn now_ms(&self) -> (i64, bool) {
        self.now_with_wall(wall_now_ms())
    }

    pub fn current_watermark_ms(&self) -> i64 {
        self.now_ms().0
    }

    pub fn clock_rollback_detected(&self) -> bool {
        self.ever_rolled_back.load(Ordering::Relaxed)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    #[error("invalid socket path: {0}")]
    InvalidSocketPath(String),
    #[error("directory permission error: {0}")]
    PermissionError(String),
    #[error("invalid sandbox configuration: {0}")]
    InvalidConfig(String),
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
    state_dir: PathBuf,
    audit: AuditActor,
    semfs: SemFsStore,
    provider: Arc<dyn InferenceProvider>,
    provider_model: String,
    turn_gate: TurnGate,
    heavy_ops: Arc<Semaphore>,
    net_ops: Arc<Semaphore>,
    net_client: Client,
    allow_loopback_net_for_tests: bool,
    bwrap_bin: PathBuf,
    systemd_run_bin: PathBuf,
    seccomp_mode: SeccompMode,
    effective_cgroup_mode: CgroupMode,
    resource_limits: ResourceLimits,
    sandbox_caps: SandboxCapabilities,
    clock: Arc<MonotonicClock>,
    metrics: Arc<Metrics>,
    start_instant: Instant,
    daemon_uid: u32,
    shutdown: CancellationToken,
}

fn read_now_ms(ctx: &DaemonCtx, actor_uid: u32) -> i64 {
    let (ts, entered_rollback) = ctx.clock.now_ms();
    if entered_rollback {
        let audit = ctx.audit.clone();
        let wall = wall_now_ms();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = audit
                    .log_critical(AuditEntry {
                        timestamp_ms: ts,
                        agent_id: None,
                        actor_uid,
                        event_type: "ClockRollbackDetected".to_string(),
                        payload: json!({ "wall_ms": wall, "effective_ms": ts }),
                    })
                    .await;
            });
        }
    }
    ts
}

/// RAII guard that unconditionally clears Zone 2 and restores an agent from
/// `Inferring`/`WaitingTool` back to `Ready` on early error or drop.
struct TurnGuard {
    kernel: Arc<Mutex<Kernel>>,
    state: StateStore,
    clock: Arc<MonotonicClock>,
    agent_id: AgentId,
    armed: bool,
}

impl TurnGuard {
    fn new(
        kernel: Arc<Mutex<Kernel>>,
        state: StateStore,
        clock: Arc<MonotonicClock>,
        agent_id: AgentId,
    ) -> Self {
        Self {
            kernel,
            state,
            clock,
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
        let now = self.clock.now_ms().0;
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

/// N2: Validates directory ownership/mode strictly without following symlinks
/// via `symlink_metadata` + `open_dir_path_nosymlink` + `fstat`.
pub(crate) fn ensure_dir_0700(path: &Path, euid: u32) -> Result<(), DaemonError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(DaemonError::PermissionError(format!(
                    "directory path must not be a symlink: {}",
                    path.display()
                )));
            }
            if !meta.is_dir() {
                return Err(DaemonError::PermissionError(format!(
                    "path is not a directory: {}",
                    path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)?;
        }
        Err(e) => return Err(DaemonError::Io(e)),
    }

    let dir_file = fs::File::from(open_dir_path_nosymlink(path).map_err(|e| {
        DaemonError::PermissionError(format!(
            "directory {} failed nosymlink validation: {e}",
            path.display()
        ))
    })?);
    let meta = dir_file.metadata()?;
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
    retries_counter: Arc<std::sync::atomic::AtomicU64>,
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
            let p = OpenAiCompatProvider::new(base_url, api_key, model)?
                .with_retries_counter(retries_counter);
            let m = p.model().to_string();
            Ok((Arc::new(p), m))
        }
        ProviderConfig::Cassette { dir, mode, inner } => {
            let (inner_p, model) = build_provider(*inner, retries_counter)?;
            let store = FileCassetteStore::new(dir)?;
            Ok((
                Arc::new(CassetteProvider::new(inner_p, Arc::new(store), mode)),
                model,
            ))
        }
    }
}

/// Starts `aetherd`: validates config, acquires lock(s), probes sandbox, opens and reconciles
/// databases, binds `0o600` UDS, and spawns the accept loop returning a [`DaemonHandle`].
pub async fn start_daemon(config: DaemonConfig) -> Result<DaemonHandle, DaemonError> {
    config
        .resource_limits
        .validate()
        .map_err(|e| DaemonError::InvalidConfig(e.to_string()))?;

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

    // N2: Canonicalize socket parent BEFORE checking sun_path byte length <= 107.
    let state_dir = fs::canonicalize(&config.state_dir)?;
    let canon_sock_parent = fs::canonicalize(&socket_parent)?;
    let socket_path = canon_sock_parent.join(&socket_file_name);
    let sock_bytes = socket_path.as_os_str().as_bytes().len();
    if sock_bytes == 0 || sock_bytes > MAX_SUN_PATH_BYTES {
        return Err(DaemonError::InvalidSocketPath(format!(
            "canonical socket path byte length {sock_bytes} must be within 1..={MAX_SUN_PATH_BYTES}"
        )));
    }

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

    // Composed startup sandbox probe (runs once inside spawn_blocking).
    let bwrap_for_probe = config.bwrap_bin.clone();
    let systemd_for_probe = config.systemd_run_bin.clone();
    let probe = tokio::task::spawn_blocking(move || {
        probe_sandbox_capabilities(&bwrap_for_probe, &systemd_for_probe)
    })
    .await
    .map_err(|e| DaemonError::Join(e.to_string()))?;

    let effective_cgroup_mode = match config.cgroup_mode {
        CgroupMode::Required => CgroupMode::Required,
        CgroupMode::Auto => {
            if probe.cgroup_v2_available {
                CgroupMode::Required
            } else {
                CgroupMode::Disabled
            }
        }
        CgroupMode::Disabled => CgroupMode::Disabled,
    };
    let sandbox_caps = SandboxCapabilities {
        openat2_available: probe.openat2_available,
        bwrap_available: probe.bwrap_available,
        bwrap_version: probe.bwrap_version,
        seccomp_available: probe.seccomp_available,
        seccomp_enforced: config.seccomp_mode == SeccompMode::Required && probe.seccomp_available,
        cgroup_v2_available: probe.cgroup_v2_available,
        cgroup_v2_enforced: effective_cgroup_mode == CgroupMode::Required
            && probe.cgroup_v2_available,
    };

    // Refuse boot if a previous atomic backup restore did not finish cleanly.
    if state_dir.join(RESTORE_MARKER_FILE).exists() {
        return Err(DaemonError::InvalidConfig(format!(
            "incomplete backup restore detected ({} present in {}); re-run `aetherd --restore-from`",
            RESTORE_MARKER_FILE,
            state_dir.display()
        )));
    }

    // Open all 3 decoupled SQLite WAL databases on blocking threads.
    let audit_path = state_dir.join("audit.db");
    let state_path = state_dir.join("state.db");
    let semfs_path = state_dir.join("semfs.db");
    let hmac_key_path = config.audit_hmac_key_path.clone();

    let audit = tokio::task::spawn_blocking(move || {
        AuditActor::open_with_hmac_key(&audit_path, hmac_key_path.as_deref())
    })
    .await
    .map_err(|e| DaemonError::Join(e.to_string()))??;
    let state = tokio::task::spawn_blocking(move || StateStore::open(&state_path))
        .await
        .map_err(|e| DaemonError::Join(e.to_string()))??;
    let semfs = tokio::task::spawn_blocking(move || SemFsStore::open(&semfs_path))
        .await
        .map_err(|e| DaemonError::Join(e.to_string()))??;

    // Load persisted monotonic clock watermark BEFORE crash reconciliation.
    let persisted_last_seen = {
        let st = state.clone();
        tokio::task::spawn_blocking(move || st.load_last_seen_ms())
            .await
            .map_err(|e| DaemonError::Join(e.to_string()))??
    };
    let boot_wall = wall_now_ms();
    let clock = Arc::new(MonotonicClock::new(boot_wall, persisted_last_seen));
    let (boot_ms, boot_rollback) = clock.now_with_wall(boot_wall);
    {
        let st = state.clone();
        tokio::task::spawn_blocking(move || st.save_last_seen_ms(boot_ms))
            .await
            .map_err(|e| DaemonError::Join(e.to_string()))??;
    }
    if boot_rollback {
        audit
            .log_critical(AuditEntry {
                timestamp_ms: boot_ms,
                agent_id: None,
                actor_uid: euid,
                event_type: "ClockRollbackDetected".to_string(),
                payload: json!({
                    "wall_ms": boot_wall,
                    "persisted_last_seen_ms": persisted_last_seen,
                    "effective_ms": boot_ms,
                }),
            })
            .await?;
    }

    // Startup crash-recovery reconciliation.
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
    let active_swarms = {
        let st = state.clone();
        tokio::task::spawn_blocking(move || st.load_active_swarms())
            .await
            .map_err(|e| DaemonError::Join(e.to_string()))??
    };

    let mut kernel = Kernel::new(protected_paths);
    kernel.restore_state(agents, caps, pages);
    kernel.restore_swarms(active_swarms);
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

    let metrics = Arc::new(Metrics::new());
    let (provider, provider_model) =
        build_provider(config.provider, metrics.inference_retries_total.clone())?;
    let net_client = build_net_client(config.allow_loopback_net_for_tests)
        .map_err(|e| DaemonError::InvalidConfig(format!("build SSRF-safe HTTP client: {e}")))?;

    let listener = UnixListener::bind(&socket_path)?;
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;

    let shutdown = CancellationToken::new();
    let ctx = Arc::new(DaemonCtx {
        kernel: Arc::new(Mutex::new(kernel)),
        mutation_lock: Arc::new(tokio::sync::Mutex::new(())),
        state,
        state_dir: state_dir.clone(),
        audit,
        semfs,
        provider,
        provider_model,
        turn_gate: TurnGate::new(config.max_concurrent_turns),
        heavy_ops: Arc::new(Semaphore::new(HEAVY_OP_PERMITS)),
        net_ops: Arc::new(Semaphore::new(NET_OP_PERMITS)),
        net_client,
        allow_loopback_net_for_tests: config.allow_loopback_net_for_tests,
        bwrap_bin: config.bwrap_bin,
        systemd_run_bin: config.systemd_run_bin,
        seccomp_mode: config.seccomp_mode,
        effective_cgroup_mode,
        resource_limits: config.resource_limits,
        sandbox_caps,
        clock,
        metrics,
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
                "version": env!("CARGO_PKG_VERSION"),
                "provider": ctx.provider.name(),
                "reconciled_agents": reconciled.len(),
                "seccomp_enforced": ctx.sandbox_caps.seccomp_enforced,
                "cgroup_v2_enforced": ctx.sandbox_caps.cgroup_v2_enforced,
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
                                    timestamp_ms: read_now_ms(&task_ctx, peer_uid),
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
                            conn_tasks.retain(|h| !h.is_finished());
                        }
                        Err(e) => {
                            tracing::error!(error = %e, "UDS accept error");
                        }
                    }
                }
            }
        }

        cancel_all_agents(&task_ctx.kernel);
        task_ctx.turn_gate.close();
        let drain_deadline = tokio::time::sleep(Duration::from_secs(2));
        tokio::pin!(drain_deadline);
        for handle in conn_tasks {
            tokio::select! {
                _ = handle => {}
                _ = &mut drain_deadline => break,
            }
        }

        let shutdown_ms = read_now_ms(&task_ctx, task_ctx.daemon_uid);
        let st_shut = task_ctx.state.clone();
        let _ = tokio::task::spawn_blocking(move || st_shut.save_last_seen_ms(shutdown_ms)).await;

        let _ = task_ctx
            .audit
            .log_normal(AuditEntry {
                timestamp_ms: shutdown_ms,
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

struct ActiveConnGuard(Arc<Metrics>);
impl ActiveConnGuard {
    fn new(m: Arc<Metrics>) -> Self {
        m.active_connections.fetch_add(1, Ordering::Relaxed);
        Self(m)
    }
}
impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.active_connections.fetch_sub(1, Ordering::Relaxed);
    }
}

struct ActiveTurnGuard(Arc<Metrics>);
impl ActiveTurnGuard {
    fn new(m: Arc<Metrics>) -> Self {
        m.active_turns.fetch_add(1, Ordering::Relaxed);
        Self(m)
    }
}
impl Drop for ActiveTurnGuard {
    fn drop(&mut self) {
        self.0.active_turns.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn handle_connection(mut stream: UnixStream, ctx: Arc<DaemonCtx>, actor_uid: u32) {
    let _conn_guard = ActiveConnGuard::new(ctx.metrics.clone());
    loop {
        // Two-phase decode: check protocol_version BEFORE deserializing SyscallRequest.
        let hdr_opt = match tokio::time::timeout(
            FRAME_IO_TIMEOUT,
            read_frame::<_, RawRequestHeader>(&mut stream),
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

        let Some(header) = hdr_opt else {
            break;
        };

        if let Err(pe) = header.check_version() {
            ctx.metrics.syscalls_total.fetch_add(1, Ordering::Relaxed);
            ctx.metrics
                .syscall_errors_total
                .fetch_add(1, Ordering::Relaxed);
            let resp = ResponseEnvelope::new(header.request_id, SyscallResponse::Err(pe));
            let _ = tokio::time::timeout(FRAME_IO_TIMEOUT, write_frame(&mut stream, &resp)).await;
            break;
        }

        let request_id = header.request_id;
        let env = match header.into_request_envelope() {
            Ok(e) => e,
            Err(pe) => {
                ctx.metrics.syscalls_total.fetch_add(1, Ordering::Relaxed);
                ctx.metrics
                    .syscall_errors_total
                    .fetch_add(1, Ordering::Relaxed);
                let resp = ResponseEnvelope::err(request_id, pe.code, pe.message);
                let _ =
                    tokio::time::timeout(FRAME_IO_TIMEOUT, write_frame(&mut stream, &resp)).await;
                break;
            }
        };

        let write_timeout = match &env.syscall {
            SyscallRequest::SubscribeEvents {
                wait_ms: Some(w), ..
            }
            | SyscallRequest::SwarmRead {
                wait_ms: Some(w), ..
            } => FRAME_IO_TIMEOUT + Duration::from_millis((*w).min(MAX_SUBSCRIBE_WAIT_MS)),
            _ => FRAME_IO_TIMEOUT,
        };
        let is_shutdown = matches!(env.syscall, SyscallRequest::DaemonShutdown);

        ctx.metrics.syscalls_total.fetch_add(1, Ordering::Relaxed);
        let result = dispatch_syscall(&ctx, actor_uid, env.syscall).await;
        if let Err(ref pe) = result {
            ctx.metrics
                .syscall_errors_total
                .fetch_add(1, Ordering::Relaxed);
            if is_sandbox_audit_code(pe.code) {
                ctx.metrics.sandbox_denials.fetch_add(1, Ordering::Relaxed);
            }
        }

        let resp = ResponseEnvelope::new(
            env.request_id,
            match result {
                Ok(payload) => SyscallResponse::Ok(payload),
                Err(err) => SyscallResponse::Err(err),
            },
        );

        if tokio::time::timeout(write_timeout, write_frame(&mut stream, &resp))
            .await
            .is_err()
        {
            break;
        }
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
    let ts = read_now_ms(ctx, actor_uid);
    ctx.audit
        .log_critical(AuditEntry {
            timestamp_ms: ts,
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
    let ts = read_now_ms(ctx, actor_uid);
    let _ = ctx
        .audit
        .log_normal(AuditEntry {
            timestamp_ms: ts,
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
        CapabilityScope::SemFsWrite { root } => Ok(CapabilityScope::SemFsWrite {
            root: canonicalize_dir_nosymlink(&root)?,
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
        CapabilityScope::Delegate {
            max_children,
            max_child_budget,
            allow_roles,
        } => {
            let mut dedup = Vec::with_capacity(allow_roles.len());
            for r in allow_roles {
                if !dedup.contains(&r) {
                    dedup.push(r);
                }
            }
            Ok(CapabilityScope::Delegate {
                max_children,
                max_child_budget,
                allow_roles: dedup,
            })
        }
        other @ (CapabilityScope::Infer { .. }
        | CapabilityScope::Net { .. }
        | CapabilityScope::BoardAccess { .. }) => Ok(other),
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

fn combine_cancel(tokens: &[CancellationToken]) -> CancelOnDrop {
    let combined = CancellationToken::new();
    for tok in tokens {
        let t = tok.clone();
        let out = combined.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = t.cancelled() => out.cancel(),
                _ = out.cancelled() => {}
            }
        });
    }
    CancelOnDrop(combined)
}

/// Returns the 10 JSON parameter schemas exposed to `InferenceProvider.tools` (never contains `CapId`).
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
                    "workdir": { "type": "string" },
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
        ToolDefinition {
            name: "semfs_index".to_string(),
            description: "Index an authorized directory into the Semantic Filesystem.".to_string(),
            parameters_schema: json!({
                "type": "object",
                "required": ["root_path"],
                "properties": {
                    "root_path": { "type": "string" }
                }
            }),
        },
        ToolDefinition {
            name: "http_fetch".to_string(),
            description: "Perform an HTTP request to an authorized host and method.".to_string(),
            parameters_schema: json!({
                "type": "object",
                "required": ["url"],
                "properties": {
                    "url": { "type": "string" },
                    "method": { "type": "string", "enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"] },
                    "headers": {
                        "type": "array",
                        "items": { "type": "array", "items": { "type": "string" } }
                    },
                    "body_utf8": { "type": "string" },
                    "timeout_ms": { "type": "integer" }
                }
            }),
        },
        ToolDefinition {
            name: "delegate_goldfish".to_string(),
            description: "Spawn an ephemeral read-only Goldfish child to execute a subtask."
                .to_string(),
            parameters_schema: json!({
                "type": "object",
                "required": ["prompt", "token_budget"],
                "properties": {
                    "name": { "type": "string" },
                    "system_prompt": { "type": "string" },
                    "prompt": { "type": "string" },
                    "token_budget": { "type": "integer" },
                    "max_steps": { "type": "integer" },
                    "path_bounds": { "type": "array", "items": { "type": "string" } },
                    "recall_query": { "type": "string" },
                    "recall_k": { "type": "integer" },
                    "ttl_secs": { "type": "integer" }
                }
            }),
        },
        ToolDefinition {
            name: "board_post".to_string(),
            description: "Post a message to an authorized Swarm Board.".to_string(),
            parameters_schema: json!({
                "type": "object",
                "required": ["swarm_id", "body"],
                "properties": {
                    "swarm_id": { "type": "string" },
                    "body": { "type": "string" },
                    "mentions": { "type": "array", "items": { "type": "string" } }
                }
            }),
        },
        ToolDefinition {
            name: "board_read".to_string(),
            description: "Read messages from an authorized Swarm Board.".to_string(),
            parameters_schema: json!({
                "type": "object",
                "required": ["swarm_id"],
                "properties": {
                    "swarm_id": { "type": "string" },
                    "after_seq": { "type": "integer" },
                    "limit": { "type": "integer" },
                    "wait_ms": { "type": "integer" }
                }
            }),
        },
        ToolDefinition {
            name: "delegate_swarm".to_string(),
            description: "Fan out 1..=8 concurrent read-only Goldfish workers.".to_string(),
            parameters_schema: json!({
                "type": "object",
                "required": ["tasks"],
                "properties": {
                    "swarm_id": { "type": "string" },
                    "workers_can_read": { "type": "boolean" },
                    "ttl_secs": { "type": "integer" },
                    "tasks": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["prompt", "token_budget"],
                            "properties": {
                                "name": { "type": "string" },
                                "system_prompt": { "type": "string" },
                                "prompt": { "type": "string" },
                                "token_budget": { "type": "integer" },
                                "max_steps": { "type": "integer" }
                            }
                        }
                    }
                }
            }),
        },
    ]
}

/// N8: Two-phase VCM append: prepare without mutating `Kernel` -> persist to `state.db` ->
/// commit to in-memory `Kernel` ONLY if SQLite succeeds.
async fn append_and_persist_history(
    ctx: &DaemonCtx,
    agent_id: AgentId,
    role: MessageRole,
    content: String,
    opts: HistoryPageOptions,
    now: i64,
) -> Result<(), ProtocolError> {
    let prepared: PreparedVcmAppend = lock_kernel(&ctx.kernel)?
        .prepare_append_history(agent_id, role, content, opts, now)
        .map_err(map_kernel_err)?;

    let st = ctx.state.clone();
    let app_clone = prepared.page.clone();
    let ev_clone = prepared.evicted.clone();
    tokio::task::spawn_blocking(move || st.persist_history_append(&app_clone, &ev_clone))
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
        .map_err(map_kernel_err)?;

    let evicted = prepared.evicted.clone();
    lock_kernel(&ctx.kernel)?
        .commit_append_history(prepared)
        .map_err(map_kernel_err)?;

    if !evicted.is_empty() {
        let semfs = ctx.semfs.clone();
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

    ctx.metrics.tools_executed.fetch_add(1, Ordering::Relaxed);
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

    ctx.metrics.tools_executed.fetch_add(1, Ordering::Relaxed);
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
    extra_cancel: &[CancellationToken],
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

    if ctx.seccomp_mode == SeccompMode::Required && !ctx.sandbox_caps.seccomp_available {
        let err = proto_err(
            ErrorCode::SandboxUnavailable,
            "seccomp mode is required but startup probe found seccomp unavailable",
        );
        audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "exec", &err).await;
        return Err(err);
    }
    if ctx.effective_cgroup_mode == CgroupMode::Required && !ctx.sandbox_caps.cgroup_v2_available {
        let err = proto_err(
            ErrorCode::SandboxUnavailable,
            "cgroup v2 mode is required but startup probe found cgroup v2 unavailable",
        );
        audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "exec", &err).await;
        return Err(err);
    }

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
        seccomp_mode: ctx.seccomp_mode,
        cgroup_mode: ctx.effective_cgroup_mode,
        resource_limits: ctx.resource_limits.clone(),
        systemd_run_bin: ctx.systemd_run_bin.clone(),
    };

    // N5: Combine cap_token, shutdown, and agent turn_token (plus any parent tokens).
    let mut tokens = Vec::with_capacity(2 + extra_cancel.len());
    tokens.push(cap_token);
    tokens.push(ctx.shutdown.clone());
    tokens.extend(extra_cancel.iter().cloned());
    let combined = combine_cancel(&tokens);

    let t0 = Instant::now();
    let out = match run_sandboxed(&spec, combined.0.clone()).await {
        Ok(o) => o,
        Err(e) => {
            let pe = map_sandbox_err(e);
            audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "exec", &pe).await;
            return Err(pe);
        }
    };
    let elapsed_ms = t0.elapsed().as_millis() as u64;
    drop(combined);

    ctx.metrics.exec_latency.record_ms(elapsed_ms);
    ctx.metrics.tools_executed.fetch_add(1, Ordering::Relaxed);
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
        let now = read_now_ms(ctx, actor_uid);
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

    ctx.metrics.tools_executed.fetch_add(1, Ordering::Relaxed);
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

#[allow(clippy::too_many_arguments)]
async fn execute_http_fetch_audited(
    ctx: &DaemonCtx,
    actor_uid: u32,
    agent_id: AgentId,
    cap: &CapabilityRecord,
    cap_token: CancellationToken,
    extra_cancel: &[CancellationToken],
    method: HttpMethod,
    url: &str,
    headers: &[(String, String)],
    body_utf8: Option<&str>,
    timeout_ms: u64,
) -> Result<crate::net::NetFetchOutput, ProtocolError> {
    let mut tokens = Vec::with_capacity(2 + extra_cancel.len());
    tokens.push(cap_token);
    tokens.push(ctx.shutdown.clone());
    tokens.extend(extra_cancel.iter().cloned());
    let combined = combine_cancel(&tokens);

    let res = execute_http_fetch(
        &ctx.net_client,
        &ctx.net_ops,
        &cap.scope,
        method,
        url,
        headers,
        body_utf8,
        timeout_ms.clamp(1, MAX_NET_TIMEOUT_MS),
        ctx.allow_loopback_net_for_tests,
        &combined.0,
    )
    .await;
    drop(combined);

    let effective_body = match (method, body_utf8) {
        (HttpMethod::Get | HttpMethod::Head, Some("")) => None,
        (_, other) => other,
    };
    let body_len = effective_body.map(|b| b.len()).unwrap_or(0);
    let body_sha256 = effective_body.map(|b| {
        let mut h = Sha256::new();
        h.update(b.as_bytes());
        hex::encode(h.finalize())
    });

    match res {
        Ok(out) => {
            ctx.metrics
                .net_requests_total
                .fetch_add(1, Ordering::Relaxed);
            ctx.metrics.tools_executed.fetch_add(1, Ordering::Relaxed);
            audit_critical(
                ctx,
                actor_uid,
                Some(agent_id),
                "NetRequest",
                json!({
                    "method": method,
                    "final_url": out.final_url,
                    "status": out.status,
                    "bytes": out.bytes,
                    "truncated": out.truncated,
                    "req_body_bytes": body_len,
                    "req_body_sha256": body_sha256,
                }),
            )
            .await?;
            Ok(out)
        }
        Err(pe) => {
            if matches!(
                pe.code,
                ErrorCode::CapabilityDenied
                    | ErrorCode::CapabilityRevoked
                    | ErrorCode::SandboxDenied
            ) {
                ctx.metrics
                    .net_denials_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "http_fetch", &pe).await;
            Err(pe)
        }
    }
}

fn validate_or_create_backup_dir(prep_dir: &Path, euid: u32) -> Result<PathBuf, ProtocolError> {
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

fn sha256_file_hex(path: &Path) -> Result<(u64, String), std::io::Error> {
    let bytes = fs::read(path)?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok((bytes.len() as u64, hex::encode(hasher.finalize())))
}

async fn handle_backup(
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

struct DelegateRequest {
    parent_agent_id: AgentId,
    cap_id: Option<CapId>,
    name: Option<String>,
    system_prompt: String,
    prompt: String,
    token_budget: u64,
    max_steps: u32,
    path_bounds: Option<Vec<PathBuf>>,
    recall_query: Option<String>,
    recall_k: usize,
    ttl_secs: u64,
    nested: bool,
    parent_turn_token: Option<CancellationToken>,
}

async fn handle_delegate_goldfish(
    ctx: &Arc<DaemonCtx>,
    actor_uid: u32,
    req: DelegateRequest,
) -> Result<ResponsePayload, ProtocolError> {
    let DelegateRequest {
        parent_agent_id,
        cap_id,
        name,
        system_prompt,
        prompt,
        token_budget,
        max_steps,
        path_bounds,
        recall_query,
        recall_k,
        ttl_secs,
        nested,
        parent_turn_token,
    } = req;

    let canon_bounds = match path_bounds {
        Some(bounds) => {
            let mut out = Vec::with_capacity(bounds.len());
            for b in bounds {
                let cb = tokio::task::spawn_blocking(move || canonicalize_dir_nosymlink(&b))
                    .await
                    .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                    .map_err(map_sandbox_err);
                match cb {
                    Ok(dir) => out.push(dir),
                    Err(pe) => {
                        audit_if_sandbox_denied(
                            ctx,
                            actor_uid,
                            Some(parent_agent_id),
                            "DelegateGoldfish",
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

    // Admit and spawn Goldfish child under mutation_lock.
    let (prepared, delegate_cap_token, child_agent_id) = {
        let _mutation = ctx.mutation_lock.lock().await;
        let now = read_now_ms(ctx, actor_uid);

        let admitted = (|| -> Result<(_, CancellationToken, AgentId), ProtocolError> {
            let k = lock_kernel(&ctx.kernel)?;
            let parent = k
                .get_agent(parent_agent_id)
                .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(parent_agent_id)))?;
            if parent.role != AgentRole::Elephant {
                return Err(proto_err(
                    ErrorCode::AttenuationViolation,
                    "only Elephant agents may delegate to Goldfish",
                ));
            }
            let expected_state = if nested {
                AgentState::WaitingTool
            } else {
                AgentState::Ready
            };
            if parent.state != expected_state {
                return Err(map_kernel_err(KernelError::AgentNotReady {
                    agent_id: parent_agent_id,
                    state: parent.state,
                }));
            }

            let (del_cap, del_tok) = if let Some(cid) = cap_id {
                k.verify_agent_cap(parent_agent_id, cid, now)
                    .map_err(map_kernel_err)?
            } else {
                k.resolve_tool_cap(
                    parent_agent_id,
                    "delegate_goldfish",
                    &json!({ "token_budget": token_budget }),
                    now,
                )
                .map_err(map_kernel_err)?
            };

            let (max_children, max_child_budget, allow_roles) = match &del_cap.scope {
                CapabilityScope::Delegate {
                    max_children,
                    max_child_budget,
                    allow_roles,
                } => (*max_children, *max_child_budget, allow_roles),
                _ => {
                    return Err(proto_err(
                        ErrorCode::CapabilityDenied,
                        "capability is not Delegate",
                    ));
                }
            };
            if !allow_roles.contains(&AgentRole::Goldfish) {
                return Err(proto_err(
                    ErrorCode::AttenuationViolation,
                    "Delegate capability does not allow Goldfish role",
                ));
            }
            if token_budget == 0 || token_budget > max_child_budget {
                return Err(proto_err(
                    ErrorCode::AttenuationViolation,
                    format!(
                        "token_budget {token_budget} exceeds max_child_budget {max_child_budget}"
                    ),
                ));
            }
            let active_children = k.active_children_count(parent_agent_id);
            if active_children >= max_children {
                return Err(proto_err(
                    ErrorCode::CapabilityDenied,
                    format!(
                        "parent {parent_agent_id} already has {active_children} active children (max {max_children})"
                    ),
                ));
            }

            let child_name = name.unwrap_or_else(|| format!("{}-goldfish", parent.name));
            let prep = k
                .prepare_spawn_agent(
                    SpawnAgentParams {
                        name: child_name,
                        role: AgentRole::Goldfish,
                        parent_id: Some(parent_agent_id),
                        system_prompt,
                        token_budget,
                        max_context_tokens: parent.max_context_tokens,
                        priority: parent.priority,
                        initial_scopes: Vec::new(),
                        path_bounds: canon_bounds,
                        ttl_secs: Some(ttl_secs),
                    },
                    now,
                )
                .map_err(map_kernel_err)?;
            let cid = prep.agent.agent_id;
            Ok((prep, del_tok, cid))
        })();

        let (prep, del_tok, child_id) = match admitted {
            Ok(v) => v,
            Err(pe) => {
                audit_if_sandbox_denied(
                    ctx,
                    actor_uid,
                    Some(parent_agent_id),
                    "DelegateGoldfish",
                    &pe,
                )
                .await;
                return Err(pe);
            }
        };

        // Persist spawn bundle to state.db.
        let st = ctx.state.clone();
        let prep_db = prep.clone();
        tokio::task::spawn_blocking(move || st.persist_spawn(&prep_db))
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
            .map_err(map_kernel_err)?;

        for cap in &prep.capabilities {
            let _ = audit_critical(
                ctx,
                actor_uid,
                Some(child_id),
                "CapAttenuated",
                json!({ "cap_id": cap.cap_id, "parent_cap_id": cap.parent_cap_id }),
            )
            .await;
        }
        audit_normal(
            ctx,
            actor_uid,
            Some(child_id),
            "AgentSpawned",
            json!({ "name": prep.agent.name, "role": "Goldfish", "parent_id": parent_agent_id }),
        )
        .await;
        audit_critical(
            ctx,
            actor_uid,
            Some(parent_agent_id),
            "GoldfishDelegated",
            json!({
                "child_agent_id": child_id,
                "token_budget": token_budget,
                "nested": nested,
            }),
        )
        .await?;

        {
            let mut k = lock_kernel(&ctx.kernel)?;
            k.commit_spawn_agent(prep.clone(), now);
        }
        ctx.metrics
            .delegations_total
            .fetch_add(1, Ordering::Relaxed);
        (prep, del_tok, child_id)
    };
    let _ = prepared;

    // Build extra cancellation tokens: delegate cap revocation (+ parent turn token when nested).
    let mut extra_cancel = vec![delegate_cap_token];
    if let Some(ptok) = parent_turn_token {
        extra_cancel.push(ptok);
    }

    // Execute child turn (reusing parent's TurnGate permit when nested to avoid deadlock).
    let ask_res = Box::pin(handle_ask_inner(
        ctx,
        actor_uid,
        child_agent_id,
        prompt,
        max_steps.clamp(1, MAX_DELEGATE_STEPS),
        recall_query,
        recall_k,
        !nested,
        extra_cancel,
    ))
    .await;

    // Unconditionally terminate child, revoke its caps, purge its VCM index, and refund unused budget.
    let budget_refunded = {
        let _mutation = ctx.mutation_lock.lock().await;
        let now = read_now_ms(ctx, actor_uid);
        let preview = {
            let k = lock_kernel(&ctx.kernel)?;
            preview_kill_cascade(&k, child_agent_id).unwrap_or_default()
        };
        let mut refunded = 0u64;
        if !preview.terminated_agents.is_empty() {
            let st = ctx.state.clone();
            let prev_db = preview.clone();
            let _ =
                tokio::task::spawn_blocking(move || st.persist_kill_cascade(&prev_db, now)).await;
            let _ = audit_critical(
                ctx,
                actor_uid,
                Some(child_agent_id),
                "AgentRevoked",
                json!({
                    "reason": "delegate_completed",
                    "terminated_agents": preview.terminated_agents.len(),
                    "revoked_caps": preview.revoked_caps.len(),
                }),
            )
            .await;
            if let Ok(mut k) = lock_kernel(&ctx.kernel) {
                if let Ok(committed) = k.kill_agent(child_agent_id, now) {
                    refunded = committed
                        .parent_refunds
                        .iter()
                        .filter(|(pid, _)| *pid == parent_agent_id)
                        .map(|(_, r)| *r)
                        .sum();
                }
            }
            let semfs = ctx.semfs.clone();
            let term_ids = preview.terminated_agents;
            let _ = tokio::task::spawn_blocking(move || {
                for aid in term_ids {
                    let _ = semfs.delete_vcm_for_agent(aid);
                }
            })
            .await;
        }
        refunded
    };

    match ask_res {
        Ok(ResponsePayload::AskResult {
            outcome,
            answer,
            steps_taken,
            tokens_used,
            ..
        }) => Ok(ResponsePayload::DelegatedGoldfishResult {
            child_agent_id,
            outcome,
            answer,
            steps_taken,
            tokens_used,
            budget_refunded,
        }),
        Ok(other) => Err(proto_err(
            ErrorCode::Internal,
            format!("unexpected delegation payload: {other:?}"),
        )),
        Err(pe) => Err(pe),
    }
}

async fn dispatch_syscall(
    ctx: &Arc<DaemonCtx>,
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
                sandbox: ctx.sandbox_caps.clone(),
            }))
        }

        SyscallRequest::DaemonHealth => {
            let st = ctx.state.clone();
            let state_db_ok = tokio::task::spawn_blocking(move || st.health_check())
                .await
                .unwrap_or(false);
            let audit_db_ok = ctx.audit.health_check().await;
            let sf = ctx.semfs.clone();
            let semfs_db_ok = tokio::task::spawn_blocking(move || sf.health_check())
                .await
                .unwrap_or(false);
            let inference_circuit_open = ctx.provider.is_circuit_open();
            let seccomp_ok =
                ctx.seccomp_mode != SeccompMode::Required || ctx.sandbox_caps.seccomp_available;
            let cgroup_ok = ctx.effective_cgroup_mode != CgroupMode::Required
                || ctx.sandbox_caps.cgroup_v2_available;
            let healthy = state_db_ok
                && audit_db_ok
                && semfs_db_ok
                && !inference_circuit_open
                && seccomp_ok
                && cgroup_ok;
            Ok(ResponsePayload::Health(HealthReport {
                healthy,
                version: env!("CARGO_PKG_VERSION").to_string(),
                uptime_ms: ctx.start_instant.elapsed().as_millis() as u64,
                state_db_ok,
                audit_db_ok,
                semfs_db_ok,
                // Rollback is surfaced as a warning without failing healthy.
                clock_rollback_detected: ctx.clock.clock_rollback_detected(),
                inference_circuit_open,
                sandbox: ctx.sandbox_caps.clone(),
            }))
        }

        SyscallRequest::DaemonMetrics => {
            let (agent_count, active_agent_count, swarms_active) = {
                let k = lock_kernel(&ctx.kernel)?;
                let list = k.list_agents();
                let active = list
                    .iter()
                    .filter(|a| !matches!(a.state, AgentState::Terminated | AgentState::Preempted))
                    .count() as u64;
                (list.len() as u64, active, k.active_swarm_count() as u64)
            };
            let snap = ctx.metrics.snapshot(
                ctx.start_instant,
                agent_count,
                active_agent_count,
                swarms_active,
                ctx.turn_gate.queue_depth() as u64,
                &ctx.state_dir.join("state.db"),
                &ctx.state_dir.join("audit.db"),
                &ctx.state_dir.join("semfs.db"),
            );
            Ok(ResponsePayload::Metrics(snap))
        }

        SyscallRequest::DaemonBackup { target_dir } => {
            handle_backup(ctx, actor_uid, target_dir).await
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

            let now = read_now_ms(ctx, actor_uid);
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

            let st = ctx.state.clone();
            let prep_for_db = prepared.clone();
            tokio::task::spawn_blocking(move || st.persist_spawn(&prep_for_db))
                .await
                .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                .map_err(map_kernel_err)?;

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
            let now = read_now_ms(ctx, actor_uid);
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
            let now = read_now_ms(ctx, actor_uid);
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
            let now = read_now_ms(ctx, actor_uid);
            let preview = {
                let k = lock_kernel(&ctx.kernel)?;
                preview_kill_cascade(&k, agent_id)?
            };

            if !preview.terminated_agents.is_empty() {
                let st = ctx.state.clone();
                let prev_clone = preview.clone();
                tokio::task::spawn_blocking(move || st.persist_kill_cascade(&prev_clone, now))
                    .await
                    .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                    .map_err(map_kernel_err)?;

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

            let committed = lock_kernel(&ctx.kernel)?
                .kill_agent(agent_id, now)
                .map_err(map_kernel_err)?;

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
            handle_ask_inner(
                ctx,
                actor_uid,
                agent_id,
                prompt,
                max_steps.unwrap_or(DEFAULT_MAX_STEPS),
                recall_query,
                recall_k.unwrap_or(DEFAULT_RECALL_K),
                true,
                Vec::new(),
            )
            .await
        }

        SyscallRequest::DelegateGoldfish {
            parent_agent_id,
            cap_id,
            name,
            system_prompt,
            prompt,
            token_budget,
            max_steps,
            path_bounds,
            recall_query,
            recall_k,
            ttl_secs,
        } => {
            handle_delegate_goldfish(
                ctx,
                actor_uid,
                DelegateRequest {
                    parent_agent_id,
                    cap_id,
                    name,
                    system_prompt,
                    prompt,
                    token_budget,
                    max_steps: max_steps.unwrap_or(DEFAULT_MAX_STEPS),
                    path_bounds,
                    recall_query,
                    recall_k: recall_k.unwrap_or(DEFAULT_RECALL_K),
                    ttl_secs: ttl_secs.unwrap_or(DEFAULT_TTL_SECS),
                    nested: false,
                    parent_turn_token: None,
                },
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
            let now = read_now_ms(ctx, actor_uid);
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
            tokio::task::spawn_blocking(move || st.save_cap(&rec_db, now))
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
            let now = read_now_ms(ctx, actor_uid);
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
            tokio::task::spawn_blocking(move || st.save_cap(&rec_db, now))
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
            let now = read_now_ms(ctx, actor_uid);
            let (owner, to_revoke) = {
                let k = lock_kernel(&ctx.kernel)?;
                preview_revoke_cascade(&k, cap_id)?
            };

            if !to_revoke.is_empty() {
                let st = ctx.state.clone();
                let ids_db = to_revoke.clone();
                tokio::task::spawn_blocking(move || st.mark_caps_revoked(&ids_db, now))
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
                k.verify_agent_cap(agent_id, cap_id, read_now_ms(ctx, actor_uid))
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
                k.verify_agent_cap(agent_id, cap_id, read_now_ms(ctx, actor_uid))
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
                k.verify_agent_cap(agent_id, cap_id, read_now_ms(ctx, actor_uid))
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
                &[],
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

        SyscallRequest::HttpFetch {
            agent_id,
            cap_id,
            method,
            url,
            headers,
            body_utf8,
            timeout_ms,
        } => {
            let cap = {
                let k = lock_kernel(&ctx.kernel)?;
                k.verify_agent_cap(agent_id, cap_id, read_now_ms(ctx, actor_uid))
            };
            let (cap, cap_token) = match cap {
                Ok(v) => v,
                Err(e) => {
                    let pe = map_kernel_err(e);
                    ctx.metrics
                        .net_denials_total
                        .fetch_add(1, Ordering::Relaxed);
                    audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "HttpFetch", &pe).await;
                    return Err(pe);
                }
            };
            let out = execute_http_fetch_audited(
                ctx,
                actor_uid,
                agent_id,
                &cap,
                cap_token,
                &[],
                method,
                &url,
                &headers,
                body_utf8.as_deref(),
                timeout_ms.unwrap_or(DEFAULT_NET_TIMEOUT_MS),
            )
            .await?;
            Ok(ResponsePayload::HttpFetchResult {
                status: out.status,
                final_url: out.final_url,
                headers: out.headers,
                body_utf8: out.body_utf8,
                bytes: out.bytes,
                truncated: out.truncated,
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
            let now = read_now_ms(ctx, actor_uid);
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

            let now = read_now_ms(ctx, actor_uid);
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

        SyscallRequest::SubscribeEvents {
            after_seq,
            limit,
            wait_ms,
        } => {
            let max_items = limit.unwrap_or(50);
            let wait = wait_ms.unwrap_or(0).min(MAX_SUBSCRIBE_WAIT_MS);
            if wait == 0 {
                let (events, dropped_before_seq) =
                    lock_kernel(&ctx.kernel)?.events_after(after_seq, max_items);
                return Ok(ResponsePayload::Events {
                    events,
                    dropped_before_seq,
                });
            }

            let notify = lock_kernel(&ctx.kernel)?.event_notify();
            let notified = notify.notified();
            tokio::pin!(notified);
            // Register waiter BEFORE checking buffer to prevent lost wakeups.
            notified.as_mut().enable();

            let (events, dropped_before_seq) =
                lock_kernel(&ctx.kernel)?.events_after(after_seq, max_items);
            if !events.is_empty() || dropped_before_seq.is_some() {
                return Ok(ResponsePayload::Events {
                    events,
                    dropped_before_seq,
                });
            }

            let _ = tokio::time::timeout(Duration::from_millis(wait), async {
                tokio::select! {
                    _ = &mut notified => {}
                    _ = ctx.shutdown.cancelled() => {}
                }
            })
            .await;

            let (events, dropped_before_seq) =
                lock_kernel(&ctx.kernel)?.events_after(after_seq, max_items);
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

        SyscallRequest::AuditVerifyTip {
            expected_seq,
            expected_hash,
        } => {
            let res = ctx
                .audit
                .verify_chain_with_tip(Some((expected_seq, expected_hash)))
                .await
                .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?;
            Ok(ResponsePayload::AuditVerified(res))
        }

        SyscallRequest::AuditCheckpoint => {
            let ts = read_now_ms(ctx, actor_uid);
            // Log AuditCheckpointed BEFORE anchoring so the returned (last_seq, tip_hash)
            // immediately matches the live chain tip for `AuditVerifyTip`.
            audit_normal(
                ctx,
                actor_uid,
                None,
                "AuditCheckpointed",
                json!({ "requested_at_ms": ts }),
            )
            .await;
            ctx.audit
                .flush()
                .await
                .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?;
            let record = ctx
                .audit
                .checkpoint(ts)
                .await
                .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?;
            Ok(ResponsePayload::AuditCheckpointed(record))
        }

        SyscallRequest::AuditExport { after_seq, limit } => {
            let (jsonl, count, last_seq, truncated) = ctx
                .audit
                .export_jsonl(after_seq.unwrap_or(0), limit.unwrap_or(500))
                .await
                .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?;
            Ok(ResponsePayload::AuditExported {
                jsonl,
                count,
                last_seq,
                truncated,
            })
        }

        SyscallRequest::SwarmCreate {
            name,
            coordinator_id,
            max_members,
            max_posts,
            ttl_secs,
        } => {
            let _mutation = ctx.mutation_lock.lock().await;
            let now = read_now_ms(ctx, actor_uid);
            let (swarm, member, coord_cap) = lock_kernel(&ctx.kernel)?
                .prepare_swarm_create(
                    &name,
                    coordinator_id,
                    max_members,
                    max_posts,
                    ttl_secs.unwrap_or(DEFAULT_TTL_SECS),
                    now,
                )
                .map_err(map_kernel_err)?;
            let st = ctx.state.clone();
            let s_db = swarm.clone();
            let m_db = member.clone();
            let c_db = coord_cap.clone();
            tokio::task::spawn_blocking(move || {
                st.persist_swarm_create_with_cap(&s_db, &m_db, &c_db, now)
            })
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
            .map_err(map_kernel_err)?;

            // Commit in-memory state immediately after DB tx succeeds so RAM and state.db never diverge.
            lock_kernel(&ctx.kernel)?.commit_swarm_create(
                swarm.clone(),
                member,
                coord_cap.clone(),
                now,
            );
            audit_critical(
                ctx,
                actor_uid,
                Some(coordinator_id),
                "SwarmCreated",
                json!({ "swarm_id": swarm.swarm_id, "name": swarm.name }),
            )
            .await?;
            Ok(ResponsePayload::SwarmCreated {
                swarm,
                coordinator_cap: coord_cap,
            })
        }

        SyscallRequest::SwarmJoin {
            swarm_id,
            agent_id,
            role_label,
        } => {
            let _mutation = ctx.mutation_lock.lock().await;
            let now = read_now_ms(ctx, actor_uid);
            let member = lock_kernel(&ctx.kernel)?
                .prepare_swarm_join(swarm_id, agent_id, role_label.as_deref(), now)
                .map_err(map_kernel_err)?;
            let st = ctx.state.clone();
            let m_db = member.clone();
            tokio::task::spawn_blocking(move || st.persist_swarm_join(&m_db, now))
                .await
                .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                .map_err(map_kernel_err)?;
            audit_normal(
                ctx,
                actor_uid,
                Some(agent_id),
                "SwarmJoined",
                json!({ "swarm_id": swarm_id, "role_label": member.role_label }),
            )
            .await;
            lock_kernel(&ctx.kernel)?.commit_swarm_join(member.clone(), now);
            Ok(ResponsePayload::SwarmJoined(member))
        }

        SyscallRequest::SwarmLeave { swarm_id, agent_id } => {
            let _mutation = ctx.mutation_lock.lock().await;
            let now = read_now_ms(ctx, actor_uid);
            let exists_active = lock_kernel(&ctx.kernel)?.get_swarm(swarm_id).cloned();
            let swarm_info = if let Some(s) = exists_active {
                let st = ctx.state.clone();
                tokio::task::spawn_blocking(move || {
                    st.persist_swarm_leave(swarm_id, agent_id, now)
                })
                .await
                .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                .map_err(map_kernel_err)?;
                audit_normal(
                    ctx,
                    actor_uid,
                    Some(agent_id),
                    "SwarmLeft",
                    json!({ "swarm_id": swarm_id }),
                )
                .await;
                lock_kernel(&ctx.kernel)?
                    .commit_swarm_leave(swarm_id, agent_id, now)
                    .unwrap_or(s)
            } else {
                let st = ctx.state.clone();
                let loaded = tokio::task::spawn_blocking(move || st.load_swarm_by_id(swarm_id))
                    .await
                    .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                    .map_err(map_kernel_err)?;
                let Some((s, _)) = loaded else {
                    return Err(map_kernel_err(KernelError::SwarmNotFound(swarm_id)));
                };
                s
            };
            Ok(ResponsePayload::SwarmUpdated(swarm_info))
        }

        SyscallRequest::SwarmPost {
            swarm_id,
            agent_id,
            cap_id,
            body,
            mentions,
        } => {
            let post = execute_swarm_post(
                ctx,
                actor_uid,
                swarm_id,
                agent_id,
                cap_id,
                &body,
                mentions.as_deref(),
            )
            .await?;
            Ok(ResponsePayload::SwarmPosted(post))
        }

        SyscallRequest::SwarmRead {
            swarm_id,
            agent_id,
            cap_id,
            after_seq,
            limit,
            wait_ms,
        } => {
            let (posts, closed) = execute_swarm_read(
                ctx,
                actor_uid,
                swarm_id,
                agent_id,
                cap_id,
                after_seq,
                limit.unwrap_or(DEFAULT_SWARM_READ_LIMIT),
                wait_ms.unwrap_or(0).min(MAX_SUBSCRIBE_WAIT_MS),
                None,
            )
            .await?;
            Ok(ResponsePayload::SwarmPosts { posts, closed })
        }

        SyscallRequest::SwarmList => {
            let st = ctx.state.clone();
            let list = tokio::task::spawn_blocking(move || st.load_all_swarms())
                .await
                .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                .map_err(map_kernel_err)?;
            Ok(ResponsePayload::SwarmList(list))
        }

        SyscallRequest::SwarmInspect { swarm_id } => {
            let st = ctx.state.clone();
            let loaded = tokio::task::spawn_blocking(move || {
                let Some((swarm, members)) = st.load_swarm_by_id(swarm_id)? else {
                    return Ok(None);
                };
                let recent = st.load_recent_swarm_posts(swarm_id, DEFAULT_RECENT_POSTS)?;
                Ok::<_, KernelError>(Some((swarm, members, recent)))
            })
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
            .map_err(map_kernel_err)?;
            let Some((swarm, members, recent_posts)) = loaded else {
                return Err(map_kernel_err(KernelError::SwarmNotFound(swarm_id)));
            };
            Ok(ResponsePayload::SwarmInspected {
                swarm,
                members,
                recent_posts,
            })
        }

        SyscallRequest::SwarmClose { swarm_id, agent_id } => {
            let _mutation = ctx.mutation_lock.lock().await;
            let now = read_now_ms(ctx, actor_uid);
            let existing = lock_kernel(&ctx.kernel)?.get_swarm(swarm_id).cloned();
            let closed_info = match existing {
                Some(s) => {
                    if let Some(aid) = agent_id {
                        if aid != s.coordinator_id {
                            return Err(proto_err(
                                ErrorCode::PermissionDenied,
                                "only the swarm coordinator or operator may close a swarm",
                            ));
                        }
                    }
                    let st = ctx.state.clone();
                    tokio::task::spawn_blocking(move || st.persist_swarm_close(swarm_id, now))
                        .await
                        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                        .map_err(map_kernel_err)?;
                    let committed = lock_kernel(&ctx.kernel)?
                        .commit_swarm_close(swarm_id, now)
                        .unwrap_or(s);
                    audit_critical(
                        ctx,
                        actor_uid,
                        agent_id,
                        "SwarmClosed",
                        json!({ "swarm_id": swarm_id }),
                    )
                    .await?;
                    committed
                }
                None => {
                    let st = ctx.state.clone();
                    let loaded = tokio::task::spawn_blocking(move || st.load_swarm_by_id(swarm_id))
                        .await
                        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                        .map_err(map_kernel_err)?;
                    let Some((s, _)) = loaded else {
                        return Err(map_kernel_err(KernelError::SwarmNotFound(swarm_id)));
                    };
                    if let Some(aid) = agent_id {
                        if aid != s.coordinator_id {
                            return Err(proto_err(
                                ErrorCode::PermissionDenied,
                                "only the swarm coordinator or operator may close a swarm",
                            ));
                        }
                    }
                    s
                }
            };
            Ok(ResponsePayload::SwarmUpdated(closed_info))
        }

        SyscallRequest::DelegateSwarm {
            parent_agent_id,
            cap_id,
            swarm_id,
            workers_can_read,
            tasks,
            ttl_secs,
        } => {
            handle_delegate_swarm(
                ctx,
                actor_uid,
                DelegateSwarmRequest {
                    parent_agent_id,
                    cap_id,
                    swarm_id,
                    workers_can_read,
                    tasks,
                    ttl_secs: ttl_secs.unwrap_or(DEFAULT_TTL_SECS),
                    nested: false,
                    parent_turn_token: None,
                },
            )
            .await
        }

        SyscallRequest::DaemonVerifyBackup { target_dir } => {
            if !target_dir.is_absolute()
                || target_dir
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    "backup target_dir must be an absolute path without '..'",
                ));
            }
            let prot_res = lock_kernel(&ctx.kernel)?.validate_protected_path(&target_dir);
            if let Err(e) = prot_res {
                let pe = map_kernel_err(e);
                audit_if_sandbox_denied(ctx, actor_uid, None, "DaemonVerifyBackup", &pe).await;
                return Err(pe);
            }
            let _heavy = ctx
                .heavy_ops
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| proto_err(ErrorCode::Internal, "heavy op semaphore closed"))?;
            let audit = ctx.audit.clone();
            let res = match tokio::task::spawn_blocking(move || {
                verify_backup_dir(&target_dir, audit.hmac_key())
            })
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
            {
                Ok(r) => r,
                Err(pe) => {
                    audit_if_sandbox_denied(ctx, actor_uid, None, "DaemonVerifyBackup", &pe).await;
                    return Err(pe);
                }
            };
            audit_normal(
                ctx,
                actor_uid,
                None,
                "BackupVerified",
                json!({ "schema_version": res.schema_version, "files": res.files_verified }),
            )
            .await;
            Ok(ResponsePayload::BackupVerified(res))
        }
    }
}

struct DelegateSwarmRequest {
    parent_agent_id: AgentId,
    cap_id: Option<CapId>,
    swarm_id: Option<SwarmId>,
    workers_can_read: bool,
    tasks: Vec<SwarmTaskSpec>,
    ttl_secs: u64,
    nested: bool,
    parent_turn_token: Option<CancellationToken>,
}

async fn execute_swarm_post(
    ctx: &DaemonCtx,
    actor_uid: u32,
    swarm_id: SwarmId,
    agent_id: AgentId,
    cap_id: Option<CapId>,
    body: &str,
    mentions: Option<&[String]>,
) -> Result<aether_proto::SwarmPostView, ProtocolError> {
    let _mutation = ctx.mutation_lock.lock().await;
    let now = read_now_ms(ctx, actor_uid);
    let post = match (|| -> Result<aether_proto::SwarmPostView, ProtocolError> {
        let k = lock_kernel(&ctx.kernel)?;
        if let Some(cid) = cap_id {
            let (cap, _) = k
                .verify_agent_cap(agent_id, cid, now)
                .map_err(map_kernel_err)?;
            match cap.scope {
                CapabilityScope::BoardAccess {
                    swarm_id: cs,
                    can_post: true,
                    ..
                } if cs == swarm_id => {}
                _ => {
                    return Err(proto_err(
                        ErrorCode::CapabilityDenied,
                        format!("capability {cid} does not grant board_post on swarm {swarm_id}"),
                    ));
                }
            }
        } else {
            k.resolve_tool_cap(
                agent_id,
                "board_post",
                &json!({ "swarm_id": swarm_id.to_string() }),
                now,
            )
            .map_err(map_kernel_err)?;
        }
        k.prepare_swarm_post(swarm_id, agent_id, body, mentions, now)
            .map_err(map_kernel_err)
    })() {
        Ok(p) => p,
        Err(pe) => {
            audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "SwarmPost", &pe).await;
            return Err(pe);
        }
    };

    let st = ctx.state.clone();
    let p_db = post.clone();
    tokio::task::spawn_blocking(move || st.persist_swarm_post(&p_db, now))
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
        .map_err(map_kernel_err)?;

    audit_normal(
        ctx,
        actor_uid,
        Some(agent_id),
        "SwarmPosted",
        json!({ "swarm_id": swarm_id, "seq": post.seq, "bytes": post.body.len() }),
    )
    .await;
    ctx.metrics
        .swarm_posts_total
        .fetch_add(1, Ordering::Relaxed);
    lock_kernel(&ctx.kernel)?.commit_swarm_post(&post, now);
    Ok(post)
}

#[allow(clippy::too_many_arguments)]
async fn execute_swarm_read(
    ctx: &DaemonCtx,
    actor_uid: u32,
    swarm_id: SwarmId,
    agent_id: Option<AgentId>,
    cap_id: Option<CapId>,
    after_seq: u64,
    limit: usize,
    wait_ms: u64,
    extra_cancel: Option<CancellationToken>,
) -> Result<(Vec<aether_proto::SwarmPostView>, bool), ProtocolError> {
    if agent_id.is_none() && cap_id.is_some() {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            "cap_id requires agent_id on SwarmRead",
        ));
    }
    let clamped_limit = limit.min(MAX_SWARM_READ_LIMIT);
    let clamped_wait = wait_ms.min(MAX_SUBSCRIBE_WAIT_MS);

    let check_cap = |now: i64| -> Result<Option<CancellationToken>, ProtocolError> {
        let Some(aid) = agent_id else {
            return Ok(None);
        };
        let k = lock_kernel(&ctx.kernel)?;
        if let Some(cid) = cap_id {
            let (cap, tok) = k.verify_agent_cap(aid, cid, now).map_err(map_kernel_err)?;
            match cap.scope {
                CapabilityScope::BoardAccess {
                    swarm_id: cs,
                    can_read: true,
                    ..
                } if cs == swarm_id => Ok(Some(tok)),
                _ => Err(proto_err(
                    ErrorCode::CapabilityDenied,
                    format!("capability {cid} does not grant board_read on swarm {swarm_id}"),
                )),
            }
        } else {
            let (_, tok) = k
                .resolve_tool_cap(
                    aid,
                    "board_read",
                    &json!({ "swarm_id": swarm_id.to_string() }),
                    now,
                )
                .map_err(map_kernel_err)?;
            Ok(Some(tok))
        }
    };

    let cap_tok = match check_cap(read_now_ms(ctx, actor_uid)) {
        Ok(t) => t,
        Err(pe) => {
            audit_if_sandbox_denied(ctx, actor_uid, agent_id, "SwarmRead", &pe).await;
            return Err(pe);
        }
    };

    let notify_opt = {
        let k = lock_kernel(&ctx.kernel)?;
        k.swarm_notify(swarm_id)
    };
    let is_closed = notify_opt.is_none();

    if let Some(notify) = notify_opt {
        let notified = notify.notified();
        tokio::pin!(notified);
        if clamped_wait > 0 {
            notified.as_mut().enable();
        }
        let st = ctx.state.clone();
        let posts = tokio::task::spawn_blocking(move || {
            st.load_swarm_posts(swarm_id, after_seq, clamped_limit)
        })
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
        .map_err(map_kernel_err)?;
        if !posts.is_empty() || clamped_wait == 0 {
            return Ok((posts, false));
        }

        let mut tokens = vec![ctx.shutdown.clone()];
        if let Some(t) = cap_tok {
            tokens.push(t);
        }
        if let Some(t) = extra_cancel {
            tokens.push(t);
        }
        let combined = combine_cancel(&tokens);
        let _ = tokio::time::timeout(Duration::from_millis(clamped_wait), async {
            tokio::select! {
                _ = &mut notified => {}
                _ = combined.0.cancelled() => {}
            }
        })
        .await;
        drop(combined);

        // Re-verify capability on wake so revoked/expired caps never read newly posted messages.
        let _ = check_cap(read_now_ms(ctx, actor_uid))?;
        let closed_now = lock_kernel(&ctx.kernel)?.get_swarm(swarm_id).is_none();
        let st = ctx.state.clone();
        let posts = tokio::task::spawn_blocking(move || {
            st.load_swarm_posts(swarm_id, after_seq, clamped_limit)
        })
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
        .map_err(map_kernel_err)?;
        return Ok((posts, closed_now));
    }

    // Swarm not active: confirm it exists in state.db and return unread posts with closed=true.
    let st = ctx.state.clone();
    let loaded = tokio::task::spawn_blocking(move || {
        let Some((info, _)) = st.load_swarm_by_id(swarm_id)? else {
            return Ok(None);
        };
        let posts = st.load_swarm_posts(swarm_id, after_seq, clamped_limit)?;
        Ok::<_, KernelError>(Some((info.state == SwarmState::Closed, posts)))
    })
    .await
    .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
    .map_err(map_kernel_err)?;
    let Some((closed_flag, posts)) = loaded else {
        return Err(map_kernel_err(KernelError::SwarmNotFound(swarm_id)));
    };
    Ok((posts, closed_flag || is_closed))
}

async fn cleanup_spawned_child(
    ctx: &DaemonCtx,
    actor_uid: u32,
    parent_id: AgentId,
    child_id: AgentId,
) -> u64 {
    let _mutation = ctx.mutation_lock.lock().await;
    let now = read_now_ms(ctx, actor_uid);
    let preview = {
        let Ok(k) = lock_kernel(&ctx.kernel) else {
            return 0;
        };
        preview_kill_cascade(&k, child_id).unwrap_or_default()
    };
    let mut refunded = 0u64;
    if !preview.terminated_agents.is_empty() {
        let st = ctx.state.clone();
        let prev_db = preview.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || st.persist_kill_cascade(&prev_db, now))
            .await
            .map_err(|e| KernelError::Storage(e.to_string()))
            .and_then(|r| r)
        {
            tracing::error!(error = %e, child = %child_id, "persist_kill_cascade failed during delegate cleanup");
        }
        let _ = audit_critical(
            ctx,
            actor_uid,
            Some(child_id),
            "AgentRevoked",
            json!({
                "reason": "delegate_swarm_completed",
                "terminated_agents": preview.terminated_agents.len(),
                "revoked_caps": preview.revoked_caps.len(),
            }),
        )
        .await;
        if let Ok(mut k) = lock_kernel(&ctx.kernel) {
            if let Ok(committed) = k.kill_agent(child_id, now) {
                refunded = committed
                    .parent_refunds
                    .iter()
                    .filter(|(pid, _)| *pid == parent_id)
                    .map(|(_, r)| *r)
                    .sum();
            }
        }
        let semfs = ctx.semfs.clone();
        let term_ids = preview.terminated_agents;
        let _ = tokio::task::spawn_blocking(move || {
            for aid in term_ids {
                let _ = semfs.delete_vcm_for_agent(aid);
            }
        })
        .await;
    }
    refunded
}

fn handle_delegate_swarm(
    ctx: &Arc<DaemonCtx>,
    actor_uid: u32,
    req: DelegateSwarmRequest,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<ResponsePayload, ProtocolError>> + Send + '_>,
> {
    let ctx = ctx.clone();
    Box::pin(async move {
        let ctx = &ctx;
        let DelegateSwarmRequest {
            parent_agent_id,
            cap_id,
            swarm_id,
            workers_can_read,
            tasks,
            ttl_secs,
            nested,
            parent_turn_token,
        } = req;

        if tasks.is_empty() || tasks.len() > MAX_DELEGATE_SWARM_TASKS {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                format!("DelegateSwarm requires 1..={MAX_DELEGATE_SWARM_TASKS} tasks"),
            ));
        }
        let mut total_budget: u64 = 0;
        let mut max_task_budget: u64 = 0;
        for t in &tasks {
            if t.token_budget == 0 {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    "every DelegateSwarm task requires token_budget >= 1",
                ));
            }
            total_budget = total_budget.checked_add(t.token_budget).ok_or_else(|| {
                proto_err(ErrorCode::InvalidRequest, "task token_budget overflow")
            })?;
            max_task_budget = max_task_budget.max(t.token_budget);
        }

        // Acquire one TurnPermit for top-level DelegateSwarm; nested tool calls reuse parent's permit.
        let top_permit = if !nested {
            let priority = lock_kernel(&ctx.kernel)?
                .get_agent(parent_agent_id)
                .map(|a| a.priority)
                .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(parent_agent_id)))?;
            Some(
                ctx.turn_gate
                    .acquire_with_priority(priority)
                    .await
                    .map_err(map_kernel_err)?,
            )
        } else {
            None
        };

        // Canonicalize any per-task path_bounds ahead of locking kernel.
        let mut canon_bounds_list: Vec<Option<Vec<PathBuf>>> = Vec::with_capacity(tasks.len());
        for t in &tasks {
            match &t.path_bounds {
                Some(bounds) => {
                    let mut out = Vec::with_capacity(bounds.len());
                    for b in bounds {
                        let bp = b.clone();
                        let cb =
                            tokio::task::spawn_blocking(move || canonicalize_dir_nosymlink(&bp))
                                .await
                                .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                                .map_err(map_sandbox_err)?;
                        out.push(cb);
                    }
                    canon_bounds_list.push(Some(out));
                }
                None => canon_bounds_list.push(None),
            }
        }

        // Validate and spawn all Goldfish workers under mutation_lock.
        struct SpawnedWorker {
            task_index: usize,
            child_id: AgentId,
            name: String,
            spec: SwarmTaskSpec,
        }
        let mut spawned: Vec<SpawnedWorker> = Vec::with_capacity(tasks.len());
        let (delegate_cap_token, board_cap_token) = {
            let _mutation = ctx.mutation_lock.lock().await;
            let now = read_now_ms(ctx, actor_uid);

            let (del_tok, board_cap_opt, parent_name, parent_max_ctx, parent_prio) = {
                let k = lock_kernel(&ctx.kernel)?;
                let parent = k
                    .get_agent(parent_agent_id)
                    .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(parent_agent_id)))?;
                if parent.role != AgentRole::Elephant {
                    return Err(proto_err(
                        ErrorCode::AttenuationViolation,
                        "only Elephant agents may invoke DelegateSwarm",
                    ));
                }
                let expected_state = if nested {
                    AgentState::WaitingTool
                } else {
                    AgentState::Ready
                };
                if parent.state != expected_state {
                    return Err(map_kernel_err(KernelError::AgentNotReady {
                        agent_id: parent_agent_id,
                        state: parent.state,
                    }));
                }
                let (del_cap, del_tok) = if let Some(cid) = cap_id {
                    k.verify_agent_cap(parent_agent_id, cid, now)
                        .map_err(map_kernel_err)?
                } else {
                    k.resolve_tool_cap(
                        parent_agent_id,
                        "delegate_swarm",
                        &json!({
                            "task_count": tasks.len() as u64,
                            "max_task_budget": max_task_budget,
                        }),
                        now,
                    )
                    .map_err(map_kernel_err)?
                };
                let (max_children, max_child_budget, allow_roles) = match &del_cap.scope {
                    CapabilityScope::Delegate {
                        max_children,
                        max_child_budget,
                        allow_roles,
                    } => (*max_children, *max_child_budget, allow_roles),
                    _ => {
                        return Err(proto_err(
                            ErrorCode::CapabilityDenied,
                            "capability is not Delegate",
                        ));
                    }
                };
                if !allow_roles.contains(&AgentRole::Goldfish) {
                    return Err(proto_err(
                        ErrorCode::AttenuationViolation,
                        "Delegate capability does not allow Goldfish role",
                    ));
                }
                if max_task_budget > max_child_budget {
                    return Err(proto_err(
                    ErrorCode::AttenuationViolation,
                    format!(
                        "task token_budget {max_task_budget} exceeds max_child_budget {max_child_budget}"
                    ),
                ));
                }
                let active_children = k.active_children_count(parent_agent_id);
                if active_children.saturating_add(tasks.len() as u32) > max_children {
                    return Err(proto_err(
                    ErrorCode::CapabilityDenied,
                    format!(
                        "parent {parent_agent_id} active_children ({active_children}) + {} exceeds max_children ({max_children})",
                        tasks.len()
                    ),
                ));
                }
                let remaining = parent
                    .token_budget_total
                    .saturating_sub(parent.token_budget_used);
                if total_budget > remaining {
                    return Err(map_kernel_err(KernelError::BudgetPreempted {
                        needed: total_budget,
                        remaining,
                    }));
                }

                let board_opt = if let Some(sid) = swarm_id {
                    let sw = k
                        .get_swarm(sid)
                        .ok_or_else(|| map_kernel_err(KernelError::SwarmNotFound(sid)))?;
                    if sw.state != SwarmState::Active {
                        return Err(map_kernel_err(KernelError::SwarmClosed(sid)));
                    }
                    if sw.member_count.saturating_add(tasks.len() as u32) > sw.max_members {
                        return Err(map_kernel_err(KernelError::MaxSwarmMembersReached {
                            swarm_id: sid,
                            max_members: sw.max_members,
                        }));
                    }
                    let active_board_cap_id = k
                    .active_caps_for_agent(parent_agent_id, now)
                    .into_iter()
                    .find_map(|cap| match &cap.scope {
                        CapabilityScope::BoardAccess {
                            swarm_id: cs,
                            can_read,
                            can_post,
                        } if *cs == sid && *can_post && (!workers_can_read || *can_read) => {
                            Some(cap.cap_id)
                        }
                        _ => None,
                    })
                    .ok_or_else(|| {
                        proto_err(
                            ErrorCode::CapabilityDenied,
                            format!(
                                "parent lacks active BoardAccess (can_post=true, can_read>={workers_can_read}) on swarm {sid}"
                            ),
                        )
                    })?;
                    let (bcap, btok) = k
                        .verify_agent_cap(parent_agent_id, active_board_cap_id, now)
                        .map_err(map_kernel_err)?;
                    Some((sid, bcap, btok))
                } else {
                    None
                };

                (
                    del_tok,
                    board_opt,
                    parent.name.clone(),
                    parent.max_context_tokens,
                    parent.priority,
                )
            };

            let mut spawn_err: Option<ProtocolError> = None;
            for (idx, (task, bounds)) in tasks.into_iter().zip(canon_bounds_list).enumerate() {
                let worker_name = task
                    .name
                    .clone()
                    .unwrap_or_else(|| format!("{parent_name}-swarm-{idx}"));
                // Spawn with initial_scopes: Vec::new() so attenuate_goldfish_readonly derives
                // Infer/FsRead/SemFsQuery/read-only Net; attach BoardAccess separately below.
                let prep_res = lock_kernel(&ctx.kernel)?.prepare_spawn_agent(
                    SpawnAgentParams {
                        name: worker_name.clone(),
                        role: AgentRole::Goldfish,
                        parent_id: Some(parent_agent_id),
                        system_prompt: task.system_prompt.clone(),
                        token_budget: task.token_budget,
                        max_context_tokens: parent_max_ctx,
                        priority: parent_prio,
                        initial_scopes: Vec::new(),
                        path_bounds: bounds,
                        ttl_secs: Some(ttl_secs),
                    },
                    now,
                );
                let mut prep = match prep_res {
                    Ok(p) => p,
                    Err(e) => {
                        spawn_err = Some(map_kernel_err(e));
                        break;
                    }
                };
                let child_id = prep.agent.agent_id;
                if let Some((sid, ref parent_board_cap, _)) = board_cap_opt {
                    let ttl_deadline = now.saturating_add((ttl_secs as i64).saturating_mul(1000));
                    prep.capabilities.push(CapabilityRecord {
                        cap_id: CapId::new(),
                        owner_agent_id: child_id,
                        parent_cap_id: Some(parent_board_cap.cap_id),
                        scope: CapabilityScope::BoardAccess {
                            swarm_id: sid,
                            can_read: workers_can_read,
                            can_post: true,
                        },
                        expires_at_ms: parent_board_cap.expires_at_ms.min(ttl_deadline),
                        revoked: false,
                        created_at_ms: now,
                    });
                }

                let join_member_opt = if let Some((sid, _, _)) = board_cap_opt {
                    Some(aether_proto::SwarmMemberInfo {
                        swarm_id: sid,
                        agent_id: child_id,
                        role_label: "worker".to_string(),
                        active: true,
                        joined_at_ms: now,
                    })
                } else {
                    None
                };

                let st = ctx.state.clone();
                let p_db = prep.clone();
                let m_db = join_member_opt.clone();
                let persist_res = tokio::task::spawn_blocking(move || {
                    st.persist_spawn_with_swarm_join(&p_db, m_db.as_ref())
                })
                .await
                .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))
                .and_then(|r| r.map_err(map_kernel_err));
                if let Err(pe) = persist_res {
                    spawn_err = Some(pe);
                    break;
                }
                for cap in &prep.capabilities {
                    let _ = audit_critical(
                        ctx,
                        actor_uid,
                        Some(child_id),
                        "CapAttenuated",
                        json!({ "cap_id": cap.cap_id, "parent_cap_id": cap.parent_cap_id }),
                    )
                    .await;
                }
                audit_normal(
                ctx,
                actor_uid,
                Some(child_id),
                "AgentSpawned",
                json!({ "name": prep.agent.name, "role": "Goldfish", "parent_id": parent_agent_id }),
            )
            .await;
                lock_kernel(&ctx.kernel)?.commit_spawn_agent(prep, now);
                if let Some(member) = join_member_opt {
                    lock_kernel(&ctx.kernel)?.commit_swarm_join(member, now);
                }

                ctx.metrics
                    .delegations_total
                    .fetch_add(1, Ordering::Relaxed);
                spawned.push(SpawnedWorker {
                    task_index: idx,
                    child_id,
                    name: worker_name,
                    spec: task,
                });
            }

            if let Some(pe) = spawn_err {
                // Roll back any workers already spawned before releasing permit or returning error.
                let to_clean: Vec<AgentId> = spawned.iter().map(|w| w.child_id).collect();
                for cid in to_clean {
                    let _ = cleanup_spawned_child(ctx, actor_uid, parent_agent_id, cid).await;
                }
                drop(top_permit);
                audit_if_sandbox_denied(
                    ctx,
                    actor_uid,
                    Some(parent_agent_id),
                    "DelegateSwarm",
                    &pe,
                )
                .await;
                return Err(pe);
            }

            let btok = board_cap_opt.map(|(_, _, t)| t);
            (del_tok, btok)
        };

        ctx.metrics
            .parallel_delegations_total
            .fetch_add(1, Ordering::Relaxed);
        let _ = audit_critical(
            ctx,
            actor_uid,
            Some(parent_agent_id),
            "DelegateSwarm",
            json!({
                "task_count": spawned.len(),
                "swarm_id": swarm_id,
                "workers_can_read": workers_can_read,
                "nested": nested,
            }),
        )
        .await;

        // Run JoinSet + unconditional cleanup inside a detached supervisor task so dropping
        // the RPC future cancels execution cleanly while async cleanup always finishes.
        let sup_cancel = CancellationToken::new();
        let cancel_guard = CancelOnDrop(sup_cancel.clone());
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let sup_ctx = ctx.clone();

        tokio::spawn(async move {
            let _hold_permit = top_permit;
            let mut cancel_tokens = vec![delegate_cap_token, sup_cancel];
            if let Some(bt) = board_cap_token {
                cancel_tokens.push(bt);
            }
            if let Some(pt) = parent_turn_token {
                cancel_tokens.push(pt);
            }
            let combined = combine_cancel(&cancel_tokens);
            let worker_ids: Vec<(usize, AgentId, String)> = spawned
                .iter()
                .map(|w| (w.task_index, w.child_id, w.name.clone()))
                .collect();

            let mut join_set = tokio::task::JoinSet::new();
            for w in spawned {
                let w_ctx = sup_ctx.clone();
                let w_cancel = combined.0.clone();
                join_set.spawn(async move {
                    let sup_res = Box::pin(handle_ask_inner(
                        &w_ctx,
                        actor_uid,
                        w.child_id,
                        w.spec.prompt,
                        w.spec
                            .max_steps
                            .unwrap_or(DEFAULT_MAX_STEPS)
                            .clamp(1, MAX_DELEGATE_STEPS),
                        w.spec.recall_query,
                        w.spec.recall_k.unwrap_or(DEFAULT_RECALL_K),
                        false,
                        vec![w_cancel],
                    ))
                    .await;
                    (w.task_index, w.child_id, w.name, sup_res)
                });
            }

            let mut raw_results: HashMap<usize, Result<ResponsePayload, ProtocolError>> =
                HashMap::new();
            let mut panic_msg: Option<String> = None;
            loop {
                tokio::select! {
                    _ = combined.0.cancelled() => {
                        join_set.abort_all();
                        while let Some(joined) = join_set.join_next().await {
                            match joined {
                                Ok((idx, _, _, res)) => {
                                    raw_results.insert(idx, res);
                                }
                                Err(e) if e.is_panic() => {
                                    panic_msg = Some(format!("worker panicked: {e}"));
                                }
                                Err(_) => {}
                            }
                        }
                        break;
                    }
                    next = join_set.join_next() => {
                        match next {
                            Some(Ok((idx, _, _, res))) => {
                                raw_results.insert(idx, res);
                            }
                            Some(Err(e)) if e.is_panic() => {
                                panic_msg = Some(format!("worker panicked: {e}"));
                            }
                            Some(Err(_)) => {}
                            None => break,
                        }
                    }
                }
            }
            drop(combined);

            let mut results = Vec::with_capacity(worker_ids.len());
            for (idx, child_id, name) in worker_ids {
                let refunded =
                    cleanup_spawned_child(&sup_ctx, actor_uid, parent_agent_id, child_id).await;
                let entry = match raw_results.remove(&idx) {
                    Some(Ok(ResponsePayload::AskResult {
                        outcome,
                        answer,
                        steps_taken,
                        tokens_used,
                        ..
                    })) => SwarmWorkerResult {
                        task_index: idx,
                        child_agent_id: Some(child_id),
                        name,
                        outcome: Some(outcome),
                        answer,
                        error: None,
                        steps_taken,
                        tokens_used,
                        budget_refunded: refunded,
                    },
                    Some(Ok(_)) => SwarmWorkerResult {
                        task_index: idx,
                        child_agent_id: Some(child_id),
                        name,
                        outcome: None,
                        answer: None,
                        error: Some("unexpected worker response".to_string()),
                        steps_taken: 0,
                        tokens_used: 0,
                        budget_refunded: refunded,
                    },
                    Some(Err(pe)) => SwarmWorkerResult {
                        task_index: idx,
                        child_agent_id: Some(child_id),
                        name,
                        outcome: None,
                        answer: None,
                        error: Some(format!("{:?}: {}", pe.code, pe.message)),
                        steps_taken: 0,
                        tokens_used: 0,
                        budget_refunded: refunded,
                    },
                    None => SwarmWorkerResult {
                        task_index: idx,
                        child_agent_id: Some(child_id),
                        name,
                        outcome: if panic_msg.is_some() {
                            None
                        } else {
                            Some(AskOutcome::Cancelled)
                        },
                        answer: None,
                        error: panic_msg.clone().or_else(|| Some("cancelled".to_string())),
                        steps_taken: 0,
                        tokens_used: 0,
                        budget_refunded: refunded,
                    },
                };
                results.push(entry);
            }
            results.sort_by_key(|r| r.task_index);
            let _ = done_tx.send(results);
        });

        let results = done_rx
            .await
            .map_err(|_| proto_err(ErrorCode::Internal, "DelegateSwarm supervisor aborted"))?;
        drop(cancel_guard);
        Ok(ResponsePayload::DelegatedSwarmResult { results })
    })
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

/// N4: Mirrors `Scheduler::kill_cascade` surviving-ancestor refund walk,
/// aggregating refunds deterministically in first-seen ancestor order.
fn preview_kill_cascade(
    kernel: &Kernel,
    root_agent_id: AgentId,
) -> Result<KillAgentResult, ProtocolError> {
    let agents = kernel.list_agents();
    let by_id: HashMap<AgentId, &aether_proto::AgentInfo> =
        agents.iter().map(|a| (a.agent_id, a)).collect();
    let Some(root) = by_id.get(&root_agent_id) else {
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
    let mut refund_order: Vec<AgentId> = Vec::new();
    let mut refund_totals: HashMap<AgentId, u64> = HashMap::new();

    for id in &subtree {
        let Some(a) = by_id.get(id) else {
            continue;
        };
        if a.state == AgentState::Terminated {
            continue;
        }
        terminated_agents.push(*id);
        let unused = a.token_budget_total.saturating_sub(a.token_budget_used);
        if unused > 0 {
            // Walk upward to the nearest surviving ancestor outside `visited`.
            let mut cur_parent = a.parent_id;
            let mut seen_anc = HashSet::new();
            while let Some(pid) = cur_parent {
                if !seen_anc.insert(pid) {
                    break;
                }
                let Some(parent) = by_id.get(&pid) else {
                    break;
                };
                if !visited.contains(&pid)
                    && !matches!(parent.state, AgentState::Terminated | AgentState::Preempted)
                {
                    let entry = refund_totals.entry(pid).or_insert_with(|| {
                        refund_order.push(pid);
                        0
                    });
                    *entry = entry.saturating_add(unused);
                    break;
                }
                cur_parent = parent.parent_id;
            }
        }
    }

    let parent_refunds: Vec<(AgentId, u64)> = refund_order
        .into_iter()
        .map(|pid| (pid, refund_totals[&pid]))
        .collect();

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
    let now = read_now_ms(ctx, actor_uid);
    let info = {
        let mut k = lock_kernel(&ctx.kernel)?;
        k.clear_ephemeral(agent_id);
        let i = k.mark_preempted(agent_id, now).map_err(map_kernel_err)?;
        k.record_event(
            "TurnCompleted",
            Some(agent_id),
            json!({ "outcome": "Preempted", "steps": steps_taken, "tokens_used": turn_tokens_used }),
            now,
        );
        i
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

    ctx.metrics.turns_preempted.fetch_add(1, Ordering::Relaxed);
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

fn measure_prompt_chars(req: &InferenceRequest) -> usize {
    let mut chars = 0usize;
    for m in &req.messages {
        chars = chars.saturating_add(m.content.chars().count());
        if let Some(calls) = &m.tool_calls {
            if let Ok(j) = serde_json::to_string(calls) {
                chars = chars.saturating_add(j.chars().count());
            }
        }
    }
    if !req.tools.is_empty() {
        if let Ok(j) = serde_json::to_string(&req.tools) {
            chars = chars.saturating_add(j.chars().count());
        }
    }
    chars
}

#[allow(clippy::too_many_arguments)]
async fn handle_ask_inner(
    ctx: &Arc<DaemonCtx>,
    actor_uid: u32,
    agent_id: AgentId,
    prompt: String,
    max_steps: u32,
    recall_query: Option<String>,
    recall_k: usize,
    acquire_turn_gate: bool,
    extra_cancel: Vec<CancellationToken>,
) -> Result<ResponsePayload, ProtocolError> {
    let _turn_permit = if acquire_turn_gate {
        let priority = lock_kernel(&ctx.kernel)?
            .get_agent(agent_id)
            .map(|a| a.priority)
            .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(agent_id)))?;
        Some(
            ctx.turn_gate
                .acquire_with_priority(priority)
                .await
                .map_err(map_kernel_err)?,
        )
    } else {
        None
    };

    let turn_token = {
        let now = read_now_ms(ctx, actor_uid);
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
            k.record_event(
                "TurnStarted",
                Some(agent_id),
                json!({ "max_steps": max_steps.max(1) }),
                now,
            );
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

    let _active_turn = ActiveTurnGuard::new(ctx.metrics.clone());
    let mut guard = TurnGuard::new(
        ctx.kernel.clone(),
        ctx.state.clone(),
        ctx.clock.clone(),
        agent_id,
    );

    let mut cancel_tokens = Vec::with_capacity(2 + extra_cancel.len());
    cancel_tokens.push(turn_token.clone());
    cancel_tokens.push(ctx.shutdown.clone());
    cancel_tokens.extend(extra_cancel);
    let combined_cancel = combine_cancel(&cancel_tokens);

    {
        let st = ctx.state.clone();
        let now = read_now_ms(ctx, actor_uid);
        tokio::task::spawn_blocking(move || {
            st.update_agent_state(agent_id, AgentState::Inferring, now)
        })
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
        .map_err(map_kernel_err)?;
    }

    if let Some(q) = recall_query {
        let hits = execute_semfs_query(ctx, actor_uid, agent_id, &q, recall_k, true).await?;
        if !hits.is_empty() {
            let mut text = String::from("Relevant recalled context:\n");
            for (i, h) in hits.iter().enumerate() {
                text.push_str(&format!("[{}] ({}) {}\n", i + 1, h.path, h.text));
            }
            let now = read_now_ms(ctx, actor_uid);
            let mut k = lock_kernel(&ctx.kernel)?;
            if let Ok(vcm) = k.inspect_vcm(agent_id) {
                let avail = vcm
                    .effective_limit
                    .saturating_sub(vcm.zone0_tokens.saturating_add(vcm.zone1_tokens));
                if avail > 0 {
                    let fitted =
                        truncate_to_tokens_with_milli(&text, avail, vcm.chars_per_token_milli);
                    let _ = k.push_ephemeral(agent_id, fitted, PRIORITY_SEMFS_RECALL, now);
                }
            }
        }
    }

    let tools = ask_tool_definitions();
    let mut turn_tokens_used: u64 = 0;
    let mut user_committed = false;

    for step in 0..max_steps.max(1) {
        let req_res: Result<Option<InferenceRequest>, ProtocolError> = (|| {
            let now = read_now_ms(ctx, actor_uid);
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

            let est_prompt = k
                .estimate_agent_message_tokens(agent_id, &messages)
                .map_err(map_kernel_err)? as u64;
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

        let prompt_chars = measure_prompt_chars(&req);
        let inf_start = Instant::now();
        tokio::task::yield_now().await;
        let resp = tokio::select! {
            _ = combined_cancel.0.cancelled() => {
                let now = read_now_ms(ctx, actor_uid);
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
                    k.record_event(
                        "TurnCompleted",
                        Some(agent_id),
                        json!({ "outcome": "Cancelled", "steps": step, "tokens_used": turn_tokens_used }),
                        now,
                    );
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
                ctx.metrics.turns_cancelled.fetch_add(1, Ordering::Relaxed);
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
        ctx.metrics
            .inference_latency
            .record_ms(inf_start.elapsed().as_millis() as u64);

        // Adaptive in-memory token calibration ONLY for live OpenAI provider.
        if ctx.provider.name() == "openai"
            && resp.prompt_tokens > 0
            && prompt_chars >= MIN_CALIBRATION_PROMPT_CHARS
        {
            if let Ok(mut k) = lock_kernel(&ctx.kernel) {
                let _ = k.record_token_calibration(agent_id, prompt_chars, resp.prompt_tokens);
            }
        }

        let step_tokens = (resp.prompt_tokens as u64).saturating_add(resp.completion_tokens as u64);
        let over_budget = {
            let now = read_now_ms(ctx, actor_uid);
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
                k.record_event(
                    "StepCompleted",
                    Some(agent_id),
                    json!({
                        "step": step,
                        "prompt_tokens": resp.prompt_tokens,
                        "completion_tokens": resp.completion_tokens,
                        "tool_calls": resp.tool_calls.len(),
                    }),
                    now,
                );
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

        if !user_committed {
            let now = read_now_ms(ctx, actor_uid);
            append_and_persist_history(
                ctx,
                agent_id,
                MessageRole::User,
                prompt.clone(),
                HistoryPageOptions::default(),
                now,
            )
            .await?;
            user_committed = true;
        }

        if !resp.tool_calls.is_empty() {
            let tool_group_id = Uuid::new_v4();
            let now = read_now_ms(ctx, actor_uid);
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

            append_and_persist_history(
                ctx,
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
            .await?;

            let mut pending = resp.tool_calls.into_iter();
            while let Some(tc) = pending.next() {
                if combined_cancel.0.is_cancelled() {
                    let tnow = read_now_ms(ctx, actor_uid);
                    let cancelled_payload =
                        r#"{"error":{"code":"Cancelled","message":"tool execution cancelled"}}"#;
                    for rem_tc in std::iter::once(tc).chain(pending) {
                        append_and_persist_history(
                            ctx,
                            agent_id,
                            MessageRole::Tool,
                            cancelled_payload.to_string(),
                            HistoryPageOptions {
                                tool_calls: None,
                                tool_call_id: Some(rem_tc.call_id),
                                tool_group_id: Some(tool_group_id),
                                priority: None,
                            },
                            tnow,
                        )
                        .await?;
                    }
                    let (transitioned, budget_remaining) = {
                        let mut k = lock_kernel(&ctx.kernel)?;
                        k.clear_ephemeral(agent_id);
                        let st = k.get_agent(agent_id).map(|a| a.state);
                        let transitioned = if matches!(
                            st,
                            Some(AgentState::Inferring | AgentState::WaitingTool)
                        ) {
                            k.transition_agent(agent_id, AgentState::Ready, tnow)
                                .is_ok()
                        } else {
                            false
                        };
                        k.record_event(
                            "TurnCompleted",
                            Some(agent_id),
                            json!({ "outcome": "Cancelled", "steps": step + 1, "tokens_used": turn_tokens_used }),
                            tnow,
                        );
                        let rem = k
                            .get_agent(agent_id)
                            .map(|a| a.token_budget_total.saturating_sub(a.token_budget_used))
                            .unwrap_or(0);
                        (transitioned, rem)
                    };
                    if transitioned {
                        let st = ctx.state.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            st.update_agent_state(agent_id, AgentState::Ready, tnow)
                        })
                        .await;
                    }
                    ctx.metrics.turns_cancelled.fetch_add(1, Ordering::Relaxed);
                    guard.disarm();
                    return Ok(ResponsePayload::AskResult {
                        outcome: AskOutcome::Cancelled,
                        answer: None,
                        steps_taken: step + 1,
                        tokens_used: turn_tokens_used,
                        budget_remaining,
                    });
                }
                {
                    let now_ts = read_now_ms(ctx, actor_uid);
                    if let Ok(mut k) = lock_kernel(&ctx.kernel) {
                        k.record_event(
                            "ToolStarted",
                            Some(agent_id),
                            json!({ "tool": tc.name, "call_id": tc.call_id }),
                            now_ts,
                        );
                    }
                }
                let tool_output = run_ask_tool(
                    ctx,
                    actor_uid,
                    agent_id,
                    &tc.name,
                    &tc.arguments,
                    combined_cancel.0.clone(),
                )
                .await;
                let tnow = read_now_ms(ctx, actor_uid);
                {
                    if let Ok(mut k) = lock_kernel(&ctx.kernel) {
                        k.record_event(
                            "ToolCompleted",
                            Some(agent_id),
                            json!({ "tool": tc.name, "call_id": tc.call_id, "bytes": tool_output.len() }),
                            tnow,
                        );
                    }
                }
                // N5/M4: If agent turn token was cancelled while tool ran (e.g. PauseAgent during bwrap),
                // append deterministic cancelled Tool replies for this and any remaining calls in the
                // group so Zone 1 never contains an orphaned Assistant(tool_calls) page.
                if combined_cancel.0.is_cancelled() {
                    let cancelled_payload =
                        r#"{"error":{"code":"Cancelled","message":"tool execution cancelled"}}"#;
                    for rem_tc in std::iter::once(tc).chain(pending) {
                        append_and_persist_history(
                            ctx,
                            agent_id,
                            MessageRole::Tool,
                            cancelled_payload.to_string(),
                            HistoryPageOptions {
                                tool_calls: None,
                                tool_call_id: Some(rem_tc.call_id),
                                tool_group_id: Some(tool_group_id),
                                priority: None,
                            },
                            tnow,
                        )
                        .await?;
                    }
                    let (transitioned, budget_remaining) = {
                        let mut k = lock_kernel(&ctx.kernel)?;
                        k.clear_ephemeral(agent_id);
                        let st = k.get_agent(agent_id).map(|a| a.state);
                        let transitioned = if matches!(
                            st,
                            Some(AgentState::Inferring | AgentState::WaitingTool)
                        ) {
                            k.transition_agent(agent_id, AgentState::Ready, tnow)
                                .is_ok()
                        } else {
                            false
                        };
                        k.record_event(
                            "TurnCompleted",
                            Some(agent_id),
                            json!({ "outcome": "Cancelled", "steps": step + 1, "tokens_used": turn_tokens_used }),
                            tnow,
                        );
                        let rem = k
                            .get_agent(agent_id)
                            .map(|a| a.token_budget_total.saturating_sub(a.token_budget_used))
                            .unwrap_or(0);
                        (transitioned, rem)
                    };
                    if transitioned {
                        let st = ctx.state.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            st.update_agent_state(agent_id, AgentState::Ready, tnow)
                        })
                        .await;
                    }
                    ctx.metrics.turns_cancelled.fetch_add(1, Ordering::Relaxed);
                    guard.disarm();
                    return Ok(ResponsePayload::AskResult {
                        outcome: AskOutcome::Cancelled,
                        answer: None,
                        steps_taken: step + 1,
                        tokens_used: turn_tokens_used,
                        budget_remaining,
                    });
                }

                append_and_persist_history(
                    ctx,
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
                .await?;
            }

            let rnow = read_now_ms(ctx, actor_uid);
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

        // Final completion.
        let now = read_now_ms(ctx, actor_uid);
        let answer = resp.content.unwrap_or_default();
        append_and_persist_history(
            ctx,
            agent_id,
            MessageRole::Assistant,
            answer.clone(),
            HistoryPageOptions::default(),
            now,
        )
        .await?;

        let (turn, budget_used, budget_remaining) = {
            let mut k = lock_kernel(&ctx.kernel)?;
            let turn = k.increment_turn(agent_id, now).map_err(map_kernel_err)?;
            k.clear_ephemeral(agent_id);
            let info = k
                .transition_agent(agent_id, AgentState::Ready, now)
                .map_err(map_kernel_err)?;
            k.record_event(
                "TurnCompleted",
                Some(agent_id),
                json!({ "outcome": "Completed", "steps": step + 1, "tokens_used": turn_tokens_used }),
                now,
            );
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

        ctx.metrics.turns_completed.fetch_add(1, Ordering::Relaxed);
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

    // Max steps exhausted.
    let now = read_now_ms(ctx, actor_uid);
    let (turn, budget_used, budget_remaining) = {
        let mut k = lock_kernel(&ctx.kernel)?;
        let turn = k.increment_turn(agent_id, now).map_err(map_kernel_err)?;
        k.clear_ephemeral(agent_id);
        let info = k
            .transition_agent(agent_id, AgentState::Ready, now)
            .map_err(map_kernel_err)?;
        k.record_event(
            "TurnCompleted",
            Some(agent_id),
            json!({ "outcome": "MaxStepsReached", "steps": max_steps.max(1), "tokens_used": turn_tokens_used }),
            now,
        );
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

    ctx.metrics.turns_completed.fetch_add(1, Ordering::Relaxed);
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
    ctx: &Arc<DaemonCtx>,
    actor_uid: u32,
    agent_id: AgentId,
    tool_name: &str,
    args: &serde_json::Value,
    turn_cancel: CancellationToken,
) -> String {
    let mut normalized_args = args.clone();
    match tool_name {
        "exec" => {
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
                        audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), tool_name, &pe)
                            .await;
                        return format_tool_error(&pe);
                    }
                    Err(e) => {
                        return format_tool_error(&proto_err(ErrorCode::Internal, e.to_string()));
                    }
                }
            }
        }
        "http_fetch" => {
            let Some(url_str) = args.get("url").and_then(|v| v.as_str()) else {
                return format_tool_error(&proto_err(
                    ErrorCode::InvalidRequest,
                    "http_fetch missing 'url' string",
                ));
            };
            match normalize_url_for_cap(url_str) {
                Ok((scheme, host, port)) => {
                    if let Some(obj) = normalized_args.as_object_mut() {
                        obj.insert("_scheme".to_string(), serde_json::Value::String(scheme));
                        obj.insert("_host".to_string(), serde_json::Value::String(host));
                        obj.insert("_port".to_string(), serde_json::Value::from(port));
                        let m = args
                            .get("method")
                            .and_then(|v| v.as_str())
                            .unwrap_or("GET")
                            .to_ascii_uppercase();
                        obj.insert("_method".to_string(), serde_json::Value::String(m));
                    }
                }
                Err(pe) => {
                    ctx.metrics
                        .net_denials_total
                        .fetch_add(1, Ordering::Relaxed);
                    audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), tool_name, &pe).await;
                    return format_tool_error(&pe);
                }
            }
        }
        "delegate_swarm" => {
            let tasks_arr = args.get("tasks").and_then(|v| v.as_array());
            let Some(arr) = tasks_arr else {
                return format_tool_error(&proto_err(
                    ErrorCode::InvalidRequest,
                    "delegate_swarm missing 'tasks' array",
                ));
            };
            let max_budget = arr
                .iter()
                .filter_map(|t| t.get("token_budget").and_then(|v| v.as_u64()))
                .max()
                .unwrap_or(0);
            if let Some(obj) = normalized_args.as_object_mut() {
                obj.insert("task_count".to_string(), json!(arr.len() as u64));
                obj.insert("max_task_budget".to_string(), json!(max_budget));
            }
        }
        "semfs_index" => {
            let Some(root_str) = args.get("root_path").and_then(|v| v.as_str()) else {
                return format_tool_error(&proto_err(
                    ErrorCode::InvalidRequest,
                    "semfs_index missing 'root_path' string",
                ));
            };
            let pb = PathBuf::from(root_str);
            match tokio::task::spawn_blocking(move || canonicalize_dir_nosymlink(&pb)).await {
                Ok(Ok(canon)) => {
                    if let Some(obj) = normalized_args.as_object_mut() {
                        obj.insert(
                            "root_path".to_string(),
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
        _ => {}
    }

    let resolved = {
        let k = match lock_kernel(&ctx.kernel) {
            Ok(g) => g,
            Err(e) => return format_tool_error(&e),
        };
        k.resolve_tool_cap(
            agent_id,
            tool_name,
            &normalized_args,
            read_now_ms(ctx, actor_uid),
        )
    };
    let (cap, cap_token) = match resolved {
        Ok(v) => v,
        Err(e) => {
            let pe = map_kernel_err(e);
            if tool_name == "http_fetch" {
                ctx.metrics
                    .net_denials_total
                    .fetch_add(1, Ordering::Relaxed);
            }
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
                &[turn_cancel],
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
        "semfs_index" => {
            let Some(canon_str) = normalized_args.get("root_path").and_then(|v| v.as_str()) else {
                return format_tool_error(&proto_err(
                    ErrorCode::InvalidRequest,
                    "semfs_index missing canonical root_path",
                ));
            };
            let _heavy = match ctx.heavy_ops.clone().acquire_owned().await {
                Ok(p) => p,
                Err(_) => {
                    return format_tool_error(&proto_err(
                        ErrorCode::Internal,
                        "heavy op semaphore closed",
                    ));
                }
            };
            let protected = match lock_kernel(&ctx.kernel) {
                Ok(k) => k.protected_paths().to_vec(),
                Err(e) => return format_tool_error(&e),
            };
            let semfs = ctx.semfs.clone();
            let root_pb = PathBuf::from(canon_str);
            let now = read_now_ms(ctx, actor_uid);
            let stats_res = tokio::task::spawn_blocking(move || {
                semfs.index_directory(&root_pb, &protected, now)
            })
            .await;
            let stats = match stats_res {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    let pe = map_semfs_err(e);
                    audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), tool_name, &pe).await;
                    return format_tool_error(&pe);
                }
                Err(e) => {
                    return format_tool_error(&proto_err(ErrorCode::Internal, e.to_string()));
                }
            };
            ctx.metrics.tools_executed.fetch_add(1, Ordering::Relaxed);
            if let Err(pe) = audit_critical(
                ctx,
                actor_uid,
                Some(agent_id),
                "ToolExec",
                json!({
                    "tool": "semfs_index",
                    "root_path": canon_str,
                    "files_scanned": stats.files_scanned,
                    "files_updated": stats.files_updated,
                    "files_skipped": stats.files_skipped,
                    "files_removed": stats.files_removed,
                }),
            )
            .await
            {
                return format_tool_error(&pe);
            }
            json!({
                "files_scanned": stats.files_scanned,
                "files_updated": stats.files_updated,
                "files_skipped": stats.files_skipped,
                "files_removed": stats.files_removed,
            })
            .to_string()
        }
        "http_fetch" => {
            let Some(url) = args.get("url").and_then(|v| v.as_str()) else {
                return format_tool_error(&proto_err(
                    ErrorCode::InvalidRequest,
                    "http_fetch missing 'url' string",
                ));
            };
            let method = match args
                .get("method")
                .and_then(|v| v.as_str())
                .map(|s| s.to_ascii_uppercase())
                .as_deref()
            {
                None | Some("GET") => HttpMethod::Get,
                Some("HEAD") => HttpMethod::Head,
                Some("POST") => HttpMethod::Post,
                Some("PUT") => HttpMethod::Put,
                Some("PATCH") => HttpMethod::Patch,
                Some("DELETE") => HttpMethod::Delete,
                Some(other) => {
                    return format_tool_error(&proto_err(
                        ErrorCode::InvalidRequest,
                        format!("unsupported http_fetch method '{other}'"),
                    ));
                }
            };
            let body_utf8 = args.get("body_utf8").and_then(|v| v.as_str());
            let headers: Vec<(String, String)> = args
                .get("headers")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|pair| {
                            let p = pair.as_array()?;
                            Some((
                                p.first()?.as_str()?.to_string(),
                                p.get(1)?.as_str()?.to_string(),
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let timeout_ms = args
                .get("timeout_ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(DEFAULT_NET_TIMEOUT_MS);
            match execute_http_fetch_audited(
                ctx,
                actor_uid,
                agent_id,
                &cap,
                cap_token,
                &[turn_cancel],
                method,
                url,
                &headers,
                body_utf8,
                timeout_ms,
            )
            .await
            {
                Ok(out) => json!({
                    "status": out.status,
                    "final_url": out.final_url,
                    "bytes": out.bytes,
                    "truncated": out.truncated,
                    "body_utf8": out.body_utf8,
                })
                .to_string(),
                Err(pe) => format_tool_error(&pe),
            }
        }
        "delegate_goldfish" => {
            let Some(prompt) = args.get("prompt").and_then(|v| v.as_str()) else {
                return format_tool_error(&proto_err(
                    ErrorCode::InvalidRequest,
                    "delegate_goldfish missing 'prompt' string",
                ));
            };
            let Some(token_budget) = args.get("token_budget").and_then(|v| v.as_u64()) else {
                return format_tool_error(&proto_err(
                    ErrorCode::InvalidRequest,
                    "delegate_goldfish missing 'token_budget' integer",
                ));
            };
            let system_prompt = args
                .get("system_prompt")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let name = args.get("name").and_then(|v| v.as_str()).map(String::from);
            let max_steps = args
                .get("max_steps")
                .and_then(|v| v.as_u64())
                .map(|v| v as u32)
                .unwrap_or(DEFAULT_MAX_STEPS)
                .clamp(1, MAX_DELEGATE_STEPS);
            let path_bounds = args
                .get("path_bounds")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(PathBuf::from))
                        .collect()
                });
            let recall_query = args
                .get("recall_query")
                .and_then(|v| v.as_str())
                .map(String::from);
            let recall_k = args
                .get("recall_k")
                .and_then(|v| v.as_u64())
                .map(|v| v as usize)
                .unwrap_or(DEFAULT_RECALL_K);
            let ttl_secs = args
                .get("ttl_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(DEFAULT_TTL_SECS);

            match handle_delegate_goldfish(
                ctx,
                actor_uid,
                DelegateRequest {
                    parent_agent_id: agent_id,
                    cap_id: Some(cap.cap_id),
                    name,
                    system_prompt,
                    prompt: prompt.to_string(),
                    token_budget,
                    max_steps,
                    path_bounds,
                    recall_query,
                    recall_k,
                    ttl_secs,
                    nested: true,
                    parent_turn_token: Some(turn_cancel),
                },
            )
            .await
            {
                Ok(ResponsePayload::DelegatedGoldfishResult {
                    child_agent_id,
                    outcome,
                    answer,
                    steps_taken,
                    tokens_used,
                    budget_refunded,
                }) => json!({
                    "child_agent_id": child_agent_id,
                    "outcome": outcome,
                    "answer": answer,
                    "steps_taken": steps_taken,
                    "tokens_used": tokens_used,
                    "budget_refunded": budget_refunded,
                })
                .to_string(),
                Ok(_) => format_tool_error(&proto_err(
                    ErrorCode::Internal,
                    "unexpected delegate_goldfish result",
                )),
                Err(pe) => format_tool_error(&pe),
            }
        }
        "board_post" => {
            let Some(sid_str) = args.get("swarm_id").and_then(|v| v.as_str()) else {
                return format_tool_error(&proto_err(
                    ErrorCode::InvalidRequest,
                    "board_post missing 'swarm_id' string",
                ));
            };
            let Ok(sid_uuid) = Uuid::parse_str(sid_str) else {
                return format_tool_error(&proto_err(
                    ErrorCode::InvalidRequest,
                    format!("invalid swarm_id '{sid_str}'"),
                ));
            };
            let Some(body) = args.get("body").and_then(|v| v.as_str()) else {
                return format_tool_error(&proto_err(
                    ErrorCode::InvalidRequest,
                    "board_post missing 'body' string",
                ));
            };
            let mentions: Option<Vec<String>> =
                args.get("mentions").and_then(|v| v.as_array()).map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                });
            match execute_swarm_post(
                ctx,
                actor_uid,
                SwarmId(sid_uuid),
                agent_id,
                Some(cap.cap_id),
                body,
                mentions.as_deref(),
            )
            .await
            {
                Ok(post) => serde_json::to_string(&post).unwrap_or_else(|_| "{}".to_string()),
                Err(pe) => format_tool_error(&pe),
            }
        }
        "board_read" => {
            let Some(sid_str) = args.get("swarm_id").and_then(|v| v.as_str()) else {
                return format_tool_error(&proto_err(
                    ErrorCode::InvalidRequest,
                    "board_read missing 'swarm_id' string",
                ));
            };
            let Ok(sid_uuid) = Uuid::parse_str(sid_str) else {
                return format_tool_error(&proto_err(
                    ErrorCode::InvalidRequest,
                    format!("invalid swarm_id '{sid_str}'"),
                ));
            };
            let after_seq = args.get("after_seq").and_then(|v| v.as_u64()).unwrap_or(0);
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .map(|v| v as usize)
                .unwrap_or(DEFAULT_SWARM_READ_LIMIT);
            let wait_ms = args
                .get("wait_ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(0)
                .min(MAX_TOOL_BOARD_WAIT_MS);
            match execute_swarm_read(
                ctx,
                actor_uid,
                SwarmId(sid_uuid),
                Some(agent_id),
                Some(cap.cap_id),
                after_seq,
                limit,
                wait_ms,
                Some(turn_cancel),
            )
            .await
            {
                Ok((posts, closed)) => json!({ "posts": posts, "closed": closed }).to_string(),
                Err(pe) => format_tool_error(&pe),
            }
        }
        "delegate_swarm" => {
            let Some(arr) = args.get("tasks").and_then(|v| v.as_array()) else {
                return format_tool_error(&proto_err(
                    ErrorCode::InvalidRequest,
                    "delegate_swarm missing 'tasks' array",
                ));
            };
            let mut tasks = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(prompt) = item.get("prompt").and_then(|v| v.as_str()) else {
                    return format_tool_error(&proto_err(
                        ErrorCode::InvalidRequest,
                        "delegate_swarm task missing 'prompt'",
                    ));
                };
                let Some(token_budget) = item.get("token_budget").and_then(|v| v.as_u64()) else {
                    return format_tool_error(&proto_err(
                        ErrorCode::InvalidRequest,
                        "delegate_swarm task missing 'token_budget'",
                    ));
                };
                tasks.push(SwarmTaskSpec {
                    name: item.get("name").and_then(|v| v.as_str()).map(String::from),
                    system_prompt: item
                        .get("system_prompt")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    prompt: prompt.to_string(),
                    token_budget,
                    max_steps: item
                        .get("max_steps")
                        .and_then(|v| v.as_u64())
                        .map(|v| v as u32),
                    path_bounds: None,
                    recall_query: None,
                    recall_k: None,
                });
            }
            let swarm_id = match args.get("swarm_id").and_then(|v| v.as_str()) {
                Some(s) => match Uuid::parse_str(s) {
                    Ok(u) => Some(SwarmId(u)),
                    Err(_) => {
                        return format_tool_error(&proto_err(
                            ErrorCode::InvalidRequest,
                            format!("invalid swarm_id '{s}'"),
                        ));
                    }
                },
                None => None,
            };
            let workers_can_read = args
                .get("workers_can_read")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let ttl_secs = args
                .get("ttl_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(DEFAULT_TTL_SECS);
            match Box::pin(handle_delegate_swarm(
                ctx,
                actor_uid,
                DelegateSwarmRequest {
                    parent_agent_id: agent_id,
                    cap_id: Some(cap.cap_id),
                    swarm_id,
                    workers_can_read,
                    tasks,
                    ttl_secs,
                    nested: true,
                    parent_turn_token: Some(turn_cancel),
                },
            ))
            .await
            {
                Ok(ResponsePayload::DelegatedSwarmResult { results }) => {
                    serde_json::to_string(&results).unwrap_or_else(|_| "[]".to_string())
                }
                Ok(_) => format_tool_error(&proto_err(
                    ErrorCode::Internal,
                    "unexpected delegate_swarm result",
                )),
                Err(pe) => format_tool_error(&pe),
            }
        }
        other => format_tool_error(&proto_err(
            ErrorCode::CapabilityDenied,
            format!("unknown tool '{other}'"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotonic_clock_prevents_rollback_revival_and_latches_episode() {
        let clock = MonotonicClock::new(10_000, Some(20_000));
        assert!(clock.clock_rollback_detected());

        // First boot read latches the rollback episode so start_daemon logs ClockRollbackDetected.
        let (t1, entered1) = clock.now_with_wall(10_000);
        assert!(t1 >= 20_000);
        assert!(entered1, "boot rollback episode must emit once");

        // Subsequent reads during the same episode must not double-log.
        let (t1b, entered1b) = clock.now_with_wall(10_000);
        assert!(t1b >= 20_000);
        assert!(!entered1b, "same rollback episode must not double-log");

        // Recover clock past watermark -> clears in_rollback latch.
        let (t2, entered2) = clock.now_with_wall(25_000);
        assert_eq!(t2, 25_000);
        assert!(!entered2);

        // New rollback episode triggers latch once.
        let (t3, entered3) = clock.now_with_wall(20_000);
        assert!(t3 >= 25_000);
        assert!(entered3);
        let (t4, entered4) = clock.now_with_wall(19_000);
        assert!(t4 >= 25_000);
        assert!(!entered4);
    }

    #[test]
    fn validate_backup_dir_rejects_wrong_uid_and_tightens_mode() {
        let dir = tempfile::TempDir::new().unwrap();
        let target = dir.path().join("bk");
        fs::create_dir(&target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
        let euid = unsafe { libc::geteuid() };

        // Wrong expected UID must fail closed with SandboxDenied.
        let wrong_uid = euid.wrapping_add(1);
        let err = validate_or_create_backup_dir(&target, wrong_uid).unwrap_err();
        assert_eq!(err.code, ErrorCode::SandboxDenied);

        // Matching UID tightens 0o755 -> 0o700 and succeeds.
        let canon = validate_or_create_backup_dir(&target, euid).unwrap();
        assert_eq!(fs::metadata(&canon).unwrap().mode() & 0o777, 0o700);
    }

    #[test]
    fn preview_kill_cascade_refunds_surviving_grandparent_n4() {
        let mut kernel = Kernel::new(vec![]);
        let ele = kernel
            .spawn_agent(
                SpawnAgentParams {
                    name: "ele".into(),
                    role: AgentRole::Elephant,
                    parent_id: None,
                    system_prompt: "p".into(),
                    token_budget: 200,
                    max_context_tokens: 1024,
                    priority: 100,
                    initial_scopes: vec![],
                    path_bounds: None,
                    ttl_secs: Some(3600),
                },
                1000,
            )
            .unwrap()
            .0
            .agent_id;
        let mid = kernel
            .spawn_agent(
                SpawnAgentParams {
                    name: "mid".into(),
                    role: AgentRole::Elephant,
                    parent_id: Some(ele),
                    system_prompt: "p".into(),
                    token_budget: 80,
                    max_context_tokens: 1024,
                    priority: 100,
                    initial_scopes: vec![],
                    path_bounds: None,
                    ttl_secs: Some(3600),
                },
                1001,
            )
            .unwrap()
            .0
            .agent_id;
        let gf = kernel
            .spawn_agent(
                SpawnAgentParams {
                    name: "gf".into(),
                    role: AgentRole::Goldfish,
                    parent_id: Some(mid),
                    system_prompt: "p".into(),
                    token_budget: 50,
                    max_context_tokens: 1024,
                    priority: 100,
                    initial_scopes: vec![],
                    path_bounds: None,
                    ttl_secs: Some(3600),
                },
                1002,
            )
            .unwrap()
            .0
            .agent_id;

        // Charge mid 10 tokens so mid unused=20, gf unused=50 -> total refund to ele = 70.
        kernel.charge_tokens(mid, 10, 1003).unwrap();
        let preview = preview_kill_cascade(&kernel, mid).unwrap();
        assert_eq!(preview.terminated_agents, vec![mid, gf]);
        assert_eq!(preview.parent_refunds, vec![(ele, 70)]);

        let committed = kernel.kill_agent(mid, 1004).unwrap();
        assert_eq!(preview.parent_refunds, committed.parent_refunds);
        assert_eq!(kernel.get_agent(ele).unwrap().token_budget_total, 190);
    }
}
