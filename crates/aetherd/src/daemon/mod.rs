use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aether_kernel::sched::TurnGate;
use aether_kernel::{Kernel, KernelError};
use aether_proto::{AgentId, AgentState, SandboxCapabilities};
use aether_sandbox::openat2::validate_dir_0700_owned;
use aether_sandbox::{
    probe_sandbox_capabilities, resolve_systemctl_bin, CgroupMode, ResourceLimits, SeccompMode,
};
use reqwest::Client;
use serde_json::json;
use tokio::net::UnixListener;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::audit::{AuditActor, AuditEntry, AuditError};
use crate::backup::RESTORE_MARKER_FILE;
use crate::cli_provider::ActiveSupervisors;
use crate::lock::{InstanceLock, LockError};
use crate::metrics::Metrics;
use crate::net::{build_net_client, NET_OP_PERMITS};
use crate::providers::{ProviderRegistry, SandboxRuntime};
use crate::semfs::{SemFsError, SemFsStore};
use crate::state::StateStore;
use crate::{now_ms as wall_now_ms, DaemonConfig, ProviderConfig};

pub(crate) mod approval;
pub(crate) mod ask;
pub(crate) mod backup_rpc;
pub(crate) mod delegate;
pub(crate) mod ops_rpc;
pub(crate) mod protocol;
pub(crate) mod secret_rpc;
pub(crate) mod swarm;
pub(crate) mod tools;
pub(crate) mod trigger;
pub(crate) mod vcm_rpc;

use approval::*;
use protocol::*;
use trigger::*;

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
pub(crate) const CLOCK_ROLLBACK_THRESHOLD_MS: i64 = 1000;
pub(crate) const MIN_CALIBRATION_PROMPT_CHARS: usize = 200;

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

pub(crate) struct DaemonCtx {
    kernel: Arc<Mutex<Kernel>>,
    mutation_lock: Arc<tokio::sync::Mutex<()>>,
    state: StateStore,
    state_dir: PathBuf,
    audit: AuditActor,
    semfs: SemFsStore,
    provider_registry: Arc<ProviderRegistry>,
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
    pub(crate) clock: Arc<MonotonicClock>,
    pub(crate) metrics: Arc<Metrics>,
    pub(crate) active_supervisors: Arc<ActiveSupervisors>,
    pub(crate) approval_waiters: ApprovalWaiters,
    pub(crate) approval_timeout_ms: u64,
    pub(crate) trigger_wake: Arc<tokio::sync::Notify>,
    pub(crate) min_trigger_interval_ms: u64,
    pub(crate) min_trigger_cooldown_ms: u64,
    pub(crate) start_instant: Instant,
    pub(crate) daemon_uid: u32,
    pub(crate) shutdown: CancellationToken,
}

pub(crate) fn read_now_ms(ctx: &DaemonCtx, actor_uid: u32) -> i64 {
    read_clock_ms(&ctx.clock, &ctx.audit, actor_uid)
}

/// Like `read_now_ms`, for code that has no `DaemonCtx`.
pub(crate) fn read_clock_ms(clock: &MonotonicClock, audit: &AuditActor, actor_uid: u32) -> i64 {
    let (ts, entered_rollback) = clock.now_ms();
    if entered_rollback {
        let audit = audit.clone();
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
/// `Inferring`/`WaitingTool` back to `Ready` on early error or drop, strictly
/// guarded by `turn_gen` so stale turns never clobber a newer turn.
pub(crate) struct TurnGuard {
    kernel: Arc<Mutex<Kernel>>,
    state: StateStore,
    clock: Arc<MonotonicClock>,
    mutation_lock: Arc<tokio::sync::Mutex<()>>,
    trigger_wake: Arc<tokio::sync::Notify>,
    agent_id: AgentId,
    turn_gen: u64,
    armed: bool,
}

impl TurnGuard {
    pub(crate) fn new(
        kernel: Arc<Mutex<Kernel>>,
        state: StateStore,
        clock: Arc<MonotonicClock>,
        mutation_lock: Arc<tokio::sync::Mutex<()>>,
        trigger_wake: Arc<tokio::sync::Notify>,
        agent_id: AgentId,
        turn_gen: u64,
    ) -> Self {
        Self {
            kernel,
            state,
            clock,
            mutation_lock,
            trigger_wake,
            agent_id,
            turn_gen,
            armed: true,
        }
    }

    pub(crate) fn disarm(&mut self) {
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
            if k.current_turn_gen(self.agent_id) == Some(self.turn_gen) {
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
            }
        } else {
            false
        };
        if transitioned {
            let state = self.state.clone();
            let kernel = self.kernel.clone();
            let mut_lock = self.mutation_lock.clone();
            let trigger_wake = self.trigger_wake.clone();
            let aid = self.agent_id;
            let tgen = self.turn_gen;
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let _mut = mut_lock.lock().await;
                    let still_ready = kernel.lock().ok().is_some_and(|k| {
                        k.current_turn_gen(aid) == Some(tgen)
                            && k.get_agent(aid).map(|a| a.state) == Some(AgentState::Ready)
                    });
                    if still_ready {
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = state.update_agent_state(aid, AgentState::Ready, now);
                        })
                        .await;
                    }
                    trigger_wake.notify_one();
                });
            }
        }
    }
}

/// Validates directory ownership/mode strictly without following symlinks
/// via `aether_sandbox::ensure_private_dir_0700` (and verifies ownership against `euid`).
pub(crate) fn ensure_dir_0700(path: &Path, euid: u32) -> Result<(), DaemonError> {
    aether_sandbox::ensure_private_dir_0700(path).map_err(|e| {
        DaemonError::PermissionError(format!(
            "directory {} failed ownership/mode validation: {e}",
            path.display()
        ))
    })?;
    validate_dir_0700_owned(path, euid).map_err(|e| {
        DaemonError::PermissionError(format!(
            "directory {} failed ownership/mode validation: {e}",
            path.display()
        ))
    })?;
    Ok(())
}

/// Every file that decides what `path` leads to: each symlink on the way there, and the file
/// itself.
fn links_and_file(path: &Path) -> Vec<PathBuf> {
    /// How many symlinks Linux follows before it gives up.
    const MAX_SYMLINKS: usize = 40;
    let reversed = |path: &Path| -> Vec<OsString> {
        let names = path.components().rev();
        names.map(|name| name.as_os_str().into()).collect()
    };
    let mut found = Vec::new();
    let mut resolved = PathBuf::new();
    let mut ahead = reversed(&std::path::absolute(path).unwrap_or_else(|_| path.into()));
    while let Some(name) = ahead.pop() {
        if name == ".." {
            resolved.pop();
        } else if name != "." {
            resolved.push(name);
            if let Ok(target) = fs::read_link(&resolved) {
                found.push(resolved.clone());
                if found.len() > MAX_SYMLINKS {
                    break;
                }
                resolved.pop();
                ahead.extend(reversed(&target));
            }
        }
    }
    found.push(resolved);
    found
}

/// Collects what the configuration puts out of the agents' reach: the login directories of the
/// CLI profiles, and the files that decide what the daemon runs outside the agents' sandbox.
fn guarded_paths(config: &DaemonConfig) -> Result<(Vec<PathBuf>, Vec<PathBuf>), DaemonError> {
    let registry = config.provider_registry.iter().flat_map(|r| &r.profiles);
    let in_use = registry.filter_map(|(name, profile)| match &profile.provider {
        ProviderConfig::Cli(cli) => Some((name, &cli.binary, &cli.auth_home)),
        _ => None,
    });
    let in_file = config.file_cli_profiles.iter();
    let in_file = in_file.map(|(name, cli)| (name, &cli.binary, &cli.auth_home));

    let systemctl = resolve_systemctl_bin(&config.systemd_run_bin);
    let mut files = vec![
        ("bwrap_bin".to_string(), &config.bwrap_bin),
        ("systemd_run_bin".to_string(), &config.systemd_run_bin),
        ("systemctl".to_string(), &systemctl),
    ];
    files.extend(
        config
            .config_path
            .iter()
            .map(|p| ("the config file".to_string(), p)),
    );
    let mut login_dirs = Vec::new();
    for (name, binary, auth_home) in in_use.chain(in_file) {
        files.push((format!("the binary of CLI profile '{name}'"), binary));
        // Nobody has validated a profile that `--provider` overrides.
        let auth_home = auth_home.iter().filter(|dir| dir.is_absolute());
        login_dirs
            .extend(auth_home.map(|dir| fs::canonicalize(dir).unwrap_or_else(|_| dir.clone())));
    }

    let mut guarded = Vec::new();
    for (what, path) in files {
        for path in links_and_file(path) {
            if login_dirs.iter().any(|dir| path.starts_with(dir)) {
                return Err(DaemonError::InvalidConfig(format!(
                    "{what} must not be inside the login directory of a CLI profile, because \
                     the CLI could replace it"
                )));
            }
            guarded.push(path);
        }
    }
    Ok((login_dirs, guarded))
}

/// Starts `aetherd`: validates config, acquires lock(s), probes sandbox, opens and reconciles
/// databases, binds `0o600` UDS, and spawns the accept loop returning a [`DaemonHandle`].
pub async fn start_daemon(config: DaemonConfig) -> Result<DaemonHandle, DaemonError> {
    config
        .resource_limits
        .validate()
        .map_err(|e| DaemonError::InvalidConfig(e.to_string()))?;
    let (login_dirs, guarded_files) = guarded_paths(&config)?;

    let abs_state_dir = std::path::absolute(&config.state_dir)?;
    let abs_socket_path = std::path::absolute(&config.socket_path)?;
    let socket_parent = abs_socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            DaemonError::InvalidSocketPath("socket path must have a parent directory".into())
        })?
        .to_path_buf();
    let socket_file_name = abs_socket_path
        .file_name()
        .ok_or_else(|| DaemonError::InvalidSocketPath("socket path must have a file name".into()))?
        .to_os_string();

    let euid = unsafe { libc::geteuid() };
    ensure_dir_0700(&abs_state_dir, euid)?;
    if socket_parent != abs_state_dir {
        ensure_dir_0700(&socket_parent, euid)?;
    }

    // N2: Canonicalize socket parent BEFORE checking sun_path byte length <= 107.
    let state_dir = fs::canonicalize(&abs_state_dir)?;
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
    let mut raw_env_paths = config.protected_env_paths.clone();
    if let Some(cfg_path) = &config.config_path {
        let abs_cfg = std::path::absolute(cfg_path).unwrap_or_else(|_| cfg_path.clone());
        if let Some(parent) = abs_cfg.parent().filter(|p| !p.as_os_str().is_empty()) {
            raw_env_paths.push(parent.join("env"));
        }
    }
    let mut protected_env_paths_resolved = Vec::new();
    for env_path in raw_env_paths {
        let abs = std::path::absolute(&env_path).unwrap_or_else(|_| env_path.clone());
        if !protected_paths.contains(&abs) {
            protected_paths.push(abs.clone());
        }
        if !protected_env_paths_resolved.contains(&abs) {
            protected_env_paths_resolved.push(abs.clone());
        }
        if let (Some(parent), Some(name)) = (abs.parent(), abs.file_name()) {
            if let Ok(canon_parent) = fs::canonicalize(parent) {
                let canon_env = canon_parent.join(name);
                if !protected_paths.contains(&canon_env) {
                    protected_paths.push(canon_env.clone());
                }
                if !protected_env_paths_resolved.contains(&canon_env) {
                    protected_env_paths_resolved.push(canon_env);
                }
            }
        }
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

    // Refuse boot if a previous atomic backup restore did not finish cleanly (symlink-safe).
    if fs::symlink_metadata(state_dir.join(RESTORE_MARKER_FILE)).is_ok() {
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
    let loaded_state = {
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
    kernel.restore_state(
        loaded_state.agents,
        loaded_state.caps,
        loaded_state.pages_by_agent,
        &loaded_state.agent_calibrations,
    );
    kernel.restore_swarms(active_swarms);
    for aid in &reconciled.interrupted_agents {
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
    if reconciled.expired_approvals > 0 {
        audit
            .log_normal(AuditEntry {
                timestamp_ms: boot_ms,
                agent_id: None,
                actor_uid: euid,
                event_type: "ApprovalDecided".to_string(),
                payload: json!({
                    "status": "Expired",
                    "reason": "daemon_restart",
                    "count": reconciled.expired_approvals,
                }),
            })
            .await?;
    }

    let metrics = Arc::new(Metrics::new());
    let initial_checkpoints = {
        let st = state.clone();
        tokio::task::spawn_blocking(move || st.count_checkpoints())
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or(0)
    };
    metrics
        .checkpoints_total
        .store(initial_checkpoints, Ordering::Relaxed);
    let initial_secrets = {
        let st = state.clone();
        tokio::task::spawn_blocking(move || st.count_secrets())
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or(0)
    };
    metrics
        .secrets_stored
        .store(initial_secrets, Ordering::Relaxed);
    let active_supervisors = Arc::new(ActiveSupervisors::default());
    let real_home = std::env::var_os("HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    let sandbox_runtime = SandboxRuntime {
        state_dir: state_dir.clone(),
        socket_path: socket_path.clone(),
        real_home,
        bwrap_bin: config.bwrap_bin.clone(),
        systemd_run_bin: config.systemd_run_bin.clone(),
        seccomp_mode: config.seccomp_mode,
        effective_cgroup_mode,
        metrics: metrics.clone(),
        clock: clock.clone(),
        audit: audit.clone(),
        active_supervisors: active_supervisors.clone(),
    };
    let provider_registry = Arc::new(match config.provider_registry {
        Some(reg_cfg) => ProviderRegistry::build(
            reg_cfg,
            &state_dir,
            metrics.inference_retries_total.clone(),
            Some(&sandbox_runtime),
        )?,
        None => ProviderRegistry::from_single(
            config.provider,
            config.default_effort,
            metrics.inference_retries_total.clone(),
        )?,
    });
    kernel.protect_login_dirs(login_dirs.clone());
    kernel.write_protect(guarded_files);
    let mut paths_to_forget = login_dirs;
    for env_path in protected_env_paths_resolved {
        if !paths_to_forget.contains(&env_path) {
            paths_to_forget.push(env_path);
        }
    }
    if !paths_to_forget.is_empty() {
        // The index can hold files that were read before a profile or env file was protected.
        let index = semfs.clone();
        let forgotten =
            tokio::task::spawn_blocking(move || index.forget_files_in(&paths_to_forget))
                .await
                .map_err(|e| DaemonError::Join(e.to_string()))?;
        match forgotten {
            Ok(0) => {}
            Ok(files) => tracing::warn!(
                files,
                "removed files in protected CLI login directories or env files from the search index"
            ),
            Err(error) => tracing::error!(
                %error,
                "could not remove protected CLI login directories or env files from the search index"
            ),
        }
    }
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
        provider_registry,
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
        active_supervisors,
        approval_waiters: Arc::new(Mutex::new(HashMap::new())),
        approval_timeout_ms: config.approval_timeout_ms,
        trigger_wake: Arc::new(tokio::sync::Notify::new()),
        min_trigger_interval_ms: config.min_trigger_interval_ms,
        min_trigger_cooldown_ms: config.min_trigger_cooldown_ms,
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
                "provider": ctx.provider_registry.default_provider_kind(),
                "reconciled_agents": reconciled.interrupted_agents.len(),
                "expired_approvals": reconciled.expired_approvals,
                "seccomp_enforced": ctx.sandbox_caps.seccomp_enforced,
                "cgroup_v2_enforced": ctx.sandbox_caps.cgroup_v2_enforced,
            }),
        })
        .await?;

    let mut trigger_task = tokio::spawn(run_trigger_scheduler(ctx.clone()));
    tokio::spawn(retry_failed_writes(ctx.clone()));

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
        task_ctx.trigger_wake.notify_waiters();
        let conn_deadline = tokio::time::sleep(Duration::from_secs(2));
        tokio::pin!(conn_deadline);
        for handle in conn_tasks {
            tokio::select! {
                _ = handle => {}
                _ = &mut conn_deadline => break,
            }
        }
        // Dedicated drain + abort window for TriggerScheduler before save_last_seen_ms / audit.shutdown().
        let trig_deadline = tokio::time::sleep(Duration::from_secs(3));
        tokio::pin!(trig_deadline);
        tokio::select! {
            _ = &mut trigger_task => {}
            _ = &mut trig_deadline => {
                trigger_task.abort();
                let _ = trigger_task.await;
            }
        }
        // Vendor CLIs are cancelled by now. Wait until they are gone and audited.
        task_ctx.active_supervisors.drain().await;

        let shutdown_ms = read_now_ms(&task_ctx, task_ctx.daemon_uid);
        let st_shut = task_ctx.state.clone();
        // The last chance to save a revoke, kill or charge that could not be saved before.
        if let Ok(Err(e)) =
            tokio::task::spawn_blocking(move || st_shut.save_last_seen_ms(shutdown_ms)).await
        {
            tracing::error!(error = %e, "state.db not writable at shutdown; any unsaved revoke, kill or charge is undone at the next start");
        }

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

/// Keeps retrying what could not be written, for example because the disk was full: revokes, kills,
/// their audit entries, and charges. Any other write saves them too, but an idle daemon makes none.
async fn retry_failed_writes(ctx: Arc<DaemonCtx>) {
    let interval = Duration::from_secs(5);
    while tokio::time::timeout(interval, ctx.shutdown.cancelled())
        .await
        .is_err()
    {
        let st = ctx.state.clone();
        let _ = tokio::task::spawn_blocking(move || st.retry_unsaved()).await;
        let _ = ctx.audit.flush().await;
    }
}

pub(crate) fn cancel_all_agents(kernel: &Arc<Mutex<Kernel>>) {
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

pub(crate) struct ActiveConnGuard(Arc<Metrics>);
impl ActiveConnGuard {
    pub(crate) fn new(m: Arc<Metrics>) -> Self {
        m.active_connections.fetch_add(1, Ordering::Relaxed);
        Self(m)
    }
}
impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.active_connections.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(crate) struct ActiveTurnGuard(Arc<Metrics>);
impl ActiveTurnGuard {
    pub(crate) fn new(m: Arc<Metrics>) -> Self {
        m.active_turns.fetch_add(1, Ordering::Relaxed);
        Self(m)
    }
}
impl Drop for ActiveTurnGuard {
    fn drop(&mut self) {
        self.0.active_turns.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;

    use super::*;
    use crate::daemon::backup_rpc::validate_or_create_backup_dir;
    use aether_kernel::SpawnAgentParams;
    use aether_proto::{AgentRole, ErrorCode};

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
                    approval_scopes: vec![],
                    path_bounds: None,
                    ttl_secs: Some(3600),
                    require_approval: false,
                    model: None,
                    effort: None,
                    max_calls_per_minute: None,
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
                    approval_scopes: vec![],
                    path_bounds: None,
                    ttl_secs: Some(3600),
                    require_approval: false,
                    model: None,
                    effort: None,
                    max_calls_per_minute: None,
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
                    approval_scopes: vec![],
                    path_bounds: None,
                    ttl_secs: Some(3600),
                    require_approval: false,
                    model: None,
                    effort: None,
                    max_calls_per_minute: None,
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

    #[test]
    fn finds_every_symlink_on_the_way_to_a_file() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::TempDir::new().unwrap();
        let root = fs::canonicalize(tmp.path()).unwrap();
        let at = |path: &str| root.join(path);
        fs::create_dir_all(at("versions/2")).unwrap();
        fs::write(at("versions/2/claude"), "").unwrap();
        symlink("2", at("versions/current")).unwrap();
        fs::create_dir(at("bin")).unwrap();
        symlink("../versions/./current/claude", at("bin/claude")).unwrap();
        symlink(at("bin"), at("tools")).unwrap();
        symlink("loop", at("loop")).unwrap();

        for (path, expected) in [
            ("versions/2/claude", &["versions/2/claude"][..]),
            (
                "tools/claude",
                &[
                    "tools",
                    "bin/claude",
                    "versions/current",
                    "versions/2/claude",
                ],
            ),
            ("bin/../tools/missing", &["tools", "bin/missing"]),
        ] {
            let expected: Vec<_> = expected.iter().map(|p| at(p)).collect();
            assert_eq!(links_and_file(&at(path)), expected, "{path}");
        }
        assert!(links_and_file(&at("loop/x")).contains(&at("loop")));
    }

    #[test]
    fn canonicalize_scope_deduplicates_infer_allowed_models() {
        use aether_proto::CapabilityScope;
        let out = canonicalize_scope(CapabilityScope::Infer {
            max_tokens_per_turn: 256,
            allowed_models: vec![
                "gpt-4o".into(),
                "claude".into(),
                "gpt-4o".into(),
                "fast".into(),
                "claude".into(),
            ],
        })
        .unwrap();
        assert_eq!(
            out,
            CapabilityScope::Infer {
                max_tokens_per_turn: 256,
                allowed_models: vec!["gpt-4o".into(), "claude".into(), "fast".into()],
            }
        );
    }
}
