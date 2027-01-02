//! Managed daemon lifecycle commands (`aether daemon start | stop | status | restart`).

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use aether_proto::{ErrorCode, ProtocolError, ResponsePayload, SyscallRequest};
use aether_sandbox::{
    ensure_private_dir_0700, open_log_file_0600_append, probe_lock_file, signal_verified_daemon,
    spawn_detached_daemon, LockProbeStatus,
};
use serde_json::json;

use crate::config_edit::{
    default_config_path_with, load_config_file, load_env_file, sibling_env_path,
};
use crate::{
    env_path_non_empty, resolve_state_dir_with, send_request, CliError, MAX_SUN_PATH_BYTES,
};
use std::os::unix::ffi::OsStrExt;

const DEFAULT_START_TIMEOUT_MS: u64 = 10_000;
const DEFAULT_STOP_TIMEOUT_MS: u64 = 10_000;
const FORCE_KILL_WAIT_MS: u64 = 5_000;
const POLL_INTERVAL_MS: u64 = 50;
const MAX_EARLY_EXIT_LOG_BYTES: usize = 4 * 1024;

/// Effective daemon filesystem paths computed with `CLI > env > FileConfig > default`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveDaemonPaths {
    pub state_dir: PathBuf,
    pub socket_path: PathBuf,
    pub lock_paths: Vec<PathBuf>,
}

/// Computes effective `state_dir`, `socket_path`, and lock paths to probe.
/// When `--socket` / `AETHER_SOCKET` is set without `--state-dir` / `AETHER_STATE_DIR`,
/// probes `<socket_path>.lock` only (never the default host `state_dir/aetherd.lock`).
#[allow(clippy::too_many_arguments)]
pub fn effective_daemon_paths_with(
    cli_socket: Option<PathBuf>,
    cli_state_dir: Option<PathBuf>,
    env_socket: Option<PathBuf>,
    env_state_dir: Option<PathBuf>,
    cfg_socket: Option<PathBuf>,
    cfg_state_dir: Option<PathBuf>,
    xdg_state_home: Option<PathBuf>,
    home: Option<PathBuf>,
) -> Result<EffectiveDaemonPaths, CliError> {
    let explicit_socket = cli_socket.or(env_socket);
    let explicit_state = cli_state_dir.or(env_state_dir);

    let state_dir = if let Some(sd) = explicit_state.clone() {
        sd
    } else if let Some(sock) = explicit_socket.as_ref() {
        sock.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/tmp/aetheros"))
    } else if let Some(sd) = cfg_state_dir {
        sd
    } else {
        resolve_state_dir_with(None, None, xdg_state_home, home)
            .unwrap_or_else(|| PathBuf::from("/tmp/aetheros"))
    };

    let socket_path = explicit_socket
        .clone()
        .or_else(|| {
            if explicit_state.is_some() {
                None
            } else {
                cfg_socket
            }
        })
        .unwrap_or_else(|| state_dir.join("aetherd.sock"));

    let len = socket_path.as_os_str().as_bytes().len();
    if len > MAX_SUN_PATH_BYTES {
        return Err(CliError::Connect(format!(
            "socket path exceeds Linux sun_path limit ({len} > {MAX_SUN_PATH_BYTES}): {}",
            socket_path.display()
        )));
    }

    let lock_paths = if explicit_socket.is_some() && explicit_state.is_none() {
        vec![socket_lock_path(&socket_path)]
    } else {
        let mut locks = vec![state_dir.join("aetherd.lock")];
        if socket_path.parent() != Some(state_dir.as_path()) {
            locks.push(socket_lock_path(&socket_path));
        }
        locks
    };

    Ok(EffectiveDaemonPaths {
        state_dir,
        socket_path,
        lock_paths,
    })
}

fn socket_lock_path(socket_path: &Path) -> PathBuf {
    let mut os = socket_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn env_abs_path(name: &str) -> Option<PathBuf> {
    let p = env_path_non_empty(name)?;
    p.is_absolute().then_some(p)
}

fn load_active_file_config_paths(
    explicit_config: Option<&Path>,
    no_config: bool,
    has_state_override: bool,
    has_socket_override: bool,
) -> (Option<PathBuf>, Option<PathBuf>) {
    let cfg_path = if no_config {
        None
    } else if let Some(p) = explicit_config {
        Some(p.to_path_buf())
    } else if let Some(p) = env_path_non_empty("AETHER_CONFIG") {
        Some(p)
    } else if has_state_override || has_socket_override {
        None
    } else {
        default_config_path_with(env_abs_path("XDG_CONFIG_HOME"), env_abs_path("HOME"))
            .filter(|p| fs::symlink_metadata(p).is_ok())
    };
    let Some(p) = cfg_path else {
        return (None, None);
    };
    match load_config_file(&p) {
        Ok(cfg) => (cfg.socket_path, cfg.state_dir),
        Err(_) => (None, None),
    }
}

/// Computes effective daemon paths using current CLI flags and process environment.
pub fn effective_daemon_paths(
    cli_socket: Option<PathBuf>,
    cli_state_dir: Option<PathBuf>,
    explicit_config: Option<&Path>,
    no_config: bool,
) -> Result<EffectiveDaemonPaths, CliError> {
    let env_socket = env_path_non_empty("AETHER_SOCKET");
    let env_state = env_path_non_empty("AETHER_STATE_DIR");
    let (cfg_socket, cfg_state) = load_active_file_config_paths(
        explicit_config,
        no_config,
        cli_state_dir.is_some() || env_state.is_some(),
        cli_socket.is_some() || env_socket.is_some(),
    );
    effective_daemon_paths_with(
        cli_socket,
        cli_state_dir,
        env_socket,
        env_state,
        cfg_socket,
        cfg_state,
        env_path_non_empty("XDG_STATE_HOME"),
        env_path_non_empty("HOME"),
    )
}

fn is_regular_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & 0o111) != 0
}

/// Resolves the `aetherd` binary:
/// `--aetherd-bin` -> sibling `aetherd` next to canonical `current_exe()` -> `aetherd` on `PATH`.
pub fn resolve_aetherd_binary(explicit: Option<&Path>) -> Result<PathBuf, ProtocolError> {
    if let Some(p) = explicit {
        if !is_regular_executable(p) {
            return Err(ProtocolError {
                code: ErrorCode::InvalidRequest,
                message: format!(
                    "specified --aetherd-bin '{}' does not exist or is not an executable regular file",
                    p.display()
                ),
            });
        }
        return Ok(p.to_path_buf());
    }

    if let Ok(exe) = std::env::current_exe() {
        let exe = fs::canonicalize(&exe).unwrap_or(exe);
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("aetherd");
            if is_regular_executable(&sibling) {
                return Ok(sibling);
            }
        }
    }

    if let Some(path_os) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_os) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let cand = dir.join("aetherd");
            if is_regular_executable(&cand) {
                return Ok(cand);
            }
        }
    }

    Err(ProtocolError {
        code: ErrorCode::NotFound,
        message:
            "could not locate 'aetherd' binary (build it, place it on PATH, or pass --aetherd-bin)"
                .to_string(),
    })
}

fn precheck_env_file(
    explicit_env_file: Option<&Path>,
    explicit_config: Option<&Path>,
    no_config: bool,
    has_state_override: bool,
    has_socket_override: bool,
) -> Result<(), ProtocolError> {
    if let Some(p) = explicit_env_file {
        load_env_file(p).map(|_| ()).map_err(|e| ProtocolError {
            code: ErrorCode::InvalidRequest,
            message: e,
        })?;
        return Ok(());
    }

    if no_config
        || explicit_config.is_some()
        || env_path_non_empty("AETHER_CONFIG").is_some()
        || env_path_non_empty("AETHER_ENV_FILE").is_some()
        || env_path_non_empty("AETHER_LLM_BASE_URL").is_some()
        || has_state_override
        || has_socket_override
    {
        return Ok(());
    }

    if let Some(cfg_p) =
        default_config_path_with(env_abs_path("XDG_CONFIG_HOME"), env_abs_path("HOME"))
    {
        let sibling = sibling_env_path(&cfg_p);
        if fs::symlink_metadata(&sibling).is_ok() {
            load_env_file(&sibling)
                .map(|_| ())
                .map_err(|e| ProtocolError {
                    code: ErrorCode::InvalidRequest,
                    message: e,
                })?;
        }
    }
    Ok(())
}

fn read_log_tail_from(path: &Path, start_offset: u64) -> String {
    let Ok((fd, st)) = aether_sandbox::open_regular_file_nofollow(path) else {
        return String::new();
    };
    let mut f = File::from(fd);
    let len = st.st_size.max(0) as u64;
    let offset = start_offset.min(len);
    let read_from = if len.saturating_sub(offset) > MAX_EARLY_EXIT_LOG_BYTES as u64 {
        len - MAX_EARLY_EXIT_LOG_BYTES as u64
    } else {
        offset
    };
    if f.seek(SeekFrom::Start(read_from)).is_err() {
        return String::new();
    }
    let mut buf = Vec::new();
    let _ = f
        .take(MAX_EARLY_EXIT_LOG_BYTES as u64)
        .read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

fn build_aetherd_args(
    cli_socket: Option<&Path>,
    cli_state_dir: Option<&Path>,
    config: Option<&Path>,
    env_file: Option<&Path>,
    no_config: bool,
) -> Vec<OsString> {
    let mut args = Vec::new();
    if let Some(sd) = cli_state_dir {
        args.push(OsString::from("--state-dir"));
        args.push(sd.as_os_str().to_os_string());
    }
    if let Some(sock) = cli_socket {
        args.push(OsString::from("--socket"));
        args.push(sock.as_os_str().to_os_string());
    }
    if no_config {
        args.push(OsString::from("--no-config"));
    } else if let Some(cfg) = config {
        args.push(OsString::from("--config"));
        args.push(cfg.as_os_str().to_os_string());
    }
    if let Some(ef) = env_file {
        args.push(OsString::from("--env-file"));
        args.push(ef.as_os_str().to_os_string());
    }
    args
}

#[derive(Debug, Clone)]
pub struct DaemonStartOpts {
    pub cli_socket: Option<PathBuf>,
    pub cli_state_dir: Option<PathBuf>,
    pub config: Option<PathBuf>,
    pub env_file: Option<PathBuf>,
    pub no_config: bool,
    pub foreground: bool,
    pub log_file: Option<PathBuf>,
    pub timeout_ms: Option<u64>,
    pub aetherd_bin: Option<PathBuf>,
    pub json: bool,
}

/// Runs `aether daemon start`.
pub async fn run_daemon_start(opts: DaemonStartOpts) -> Result<u8, CliError> {
    run_daemon_start_inner(opts, false).await
}

/// Runs `aether daemon start`, optionally suppressing stdout output (used by `init --json`).
pub async fn run_daemon_start_inner(opts: DaemonStartOpts, quiet: bool) -> Result<u8, CliError> {
    let paths = effective_daemon_paths(
        opts.cli_socket.clone(),
        opts.cli_state_dir.clone(),
        opts.config.as_deref(),
        opts.no_config,
    )?;

    // Fail-closed pre-check on explicit or default auto-discovered env file.
    precheck_env_file(
        opts.env_file.as_deref(),
        opts.config.as_deref(),
        opts.no_config,
        opts.cli_state_dir.is_some() || env_path_non_empty("AETHER_STATE_DIR").is_some(),
        opts.cli_socket.is_some() || env_path_non_empty("AETHER_SOCKET").is_some(),
    )
    .map_err(CliError::Protocol)?;

    // Pre-check if already running.
    if let Ok(ResponsePayload::Pong(status)) =
        send_request(&paths.socket_path, SyscallRequest::Ping).await
    {
        if opts.config.is_some() || opts.env_file.is_some() || opts.no_config {
            eprintln!(
                "note: aetherd is already running (pid {}); config flags were not applied. Run 'aether daemon restart' to reload.",
                status.pid
            );
        }
        if !quiet {
            if opts.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "state": "running",
                        "already_running": true,
                        "socket_path": paths.socket_path,
                        "state_dir": paths.state_dir,
                        "pid": status.pid,
                        "version": status.version,
                        "provider": status.provider,
                    }))
                    .unwrap()
                );
            } else {
                println!(
                    "aetherd already running (pid {}, socket: {})",
                    status.pid,
                    paths.socket_path.display()
                );
            }
        }
        return Ok(0);
    }

    let bin = resolve_aetherd_binary(opts.aetherd_bin.as_deref()).map_err(CliError::Protocol)?;
    ensure_private_dir_0700(&paths.state_dir).map_err(|e| {
        CliError::Protocol(ProtocolError {
            code: ErrorCode::InvalidRequest,
            message: format!(
                "failed to ensure 0700 state_dir {}: {e}",
                paths.state_dir.display()
            ),
        })
    })?;

    let args = build_aetherd_args(
        opts.cli_socket.as_deref(),
        opts.cli_state_dir.as_deref(),
        opts.config.as_deref(),
        opts.env_file.as_deref(),
        opts.no_config,
    );

    if opts.foreground {
        let status = Command::new(&bin)
            .args(&args)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .map_err(|e| {
                CliError::Protocol(ProtocolError {
                    code: ErrorCode::Internal,
                    message: format!("failed to run {}: {e}", bin.display()),
                })
            })?;
        return Ok(status.code().unwrap_or(1) as u8);
    }

    let log_path = opts
        .log_file
        .unwrap_or_else(|| paths.state_dir.join("aetherd.log"));
    if let Some(parent) = log_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_private_dir_0700(parent).map_err(|e| {
            CliError::Protocol(ProtocolError {
                code: ErrorCode::InvalidRequest,
                message: format!("failed to ensure 0700 log dir {}: {e}", parent.display()),
            })
        })?;
    }
    let log_file = open_log_file_0600_append(&log_path).map_err(|e| {
        CliError::Protocol(ProtocolError {
            code: ErrorCode::InvalidRequest,
            message: format!("failed to open 0600 log file {}: {e}", log_path.display()),
        })
    })?;
    let start_offset = log_file.metadata().map(|m| m.len()).unwrap_or(0);

    let mut child = spawn_detached_daemon(&bin, &args, log_file).map_err(|e| {
        CliError::Protocol(ProtocolError {
            code: ErrorCode::Internal,
            message: e.to_string(),
        })
    })?;

    let timeout = Duration::from_millis(opts.timeout_ms.unwrap_or(DEFAULT_START_TIMEOUT_MS));
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(ResponsePayload::Pong(status)) =
            send_request(&paths.socket_path, SyscallRequest::Ping).await
        {
            if !quiet {
                if opts.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "state": "running",
                            "already_running": false,
                            "socket_path": paths.socket_path,
                            "state_dir": paths.state_dir,
                            "log_file": log_path,
                            "pid": status.pid,
                            "version": status.version,
                            "provider": status.provider,
                        }))
                        .unwrap()
                    );
                } else {
                    println!(
                        "aetherd started (pid {}, socket: {}, log: {})",
                        status.pid,
                        paths.socket_path.display(),
                        log_path.display()
                    );
                }
            }
            return Ok(0);
        }

        if let Ok(Some(exit_status)) = child.try_wait() {
            let tail = read_log_tail_from(&log_path, start_offset);
            let mut msg = format!("aetherd exited early with {exit_status}");
            if !tail.trim().is_empty() {
                msg.push_str("\n--- log output ---\n");
                msg.push_str(tail.trim_end());
            }
            return Err(CliError::Protocol(ProtocolError {
                code: ErrorCode::Internal,
                message: msg,
            }));
        }

        if Instant::now() >= deadline {
            return Err(CliError::Protocol(ProtocolError {
                code: ErrorCode::Internal,
                message: format!(
                    "timed out waiting for aetherd socket {} after {} ms (check {})",
                    paths.socket_path.display(),
                    timeout.as_millis(),
                    log_path.display()
                ),
            }));
        }
        tokio::time::sleep(Duration::from_millis(POLL_INTERVAL_MS)).await;
    }
}

fn probe_locks(lock_paths: &[PathBuf]) -> LockProbeStatus {
    for lock in lock_paths {
        match probe_lock_file(lock) {
            Ok(LockProbeStatus::Free) => {}
            Ok(held) => return held,
            Err(_) => {}
        }
    }
    LockProbeStatus::Free
}

async fn wait_for_locks_free(lock_paths: &[PathBuf], timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if matches!(probe_locks(lock_paths), LockProbeStatus::Free) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(POLL_INTERVAL_MS)).await;
    }
}

/// Runs `aether daemon stop [--timeout-ms] [--force]`.
pub async fn run_daemon_stop(
    cli_socket: Option<PathBuf>,
    cli_state_dir: Option<PathBuf>,
    timeout_ms: Option<u64>,
    force: bool,
    json: bool,
) -> Result<u8, CliError> {
    run_daemon_stop_inner(
        cli_socket,
        cli_state_dir,
        None,
        false,
        timeout_ms,
        force,
        json,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_daemon_stop_inner(
    cli_socket: Option<PathBuf>,
    cli_state_dir: Option<PathBuf>,
    explicit_config: Option<&Path>,
    no_config: bool,
    timeout_ms: Option<u64>,
    force: bool,
    json: bool,
    quiet: bool,
) -> Result<u8, CliError> {
    let paths = effective_daemon_paths(cli_socket, cli_state_dir, explicit_config, no_config)?;
    let timeout = Duration::from_millis(timeout_ms.unwrap_or(DEFAULT_STOP_TIMEOUT_MS));

    let reachable = send_request(&paths.socket_path, SyscallRequest::Ping)
        .await
        .is_ok();

    if reachable {
        let _ = send_request(&paths.socket_path, SyscallRequest::DaemonShutdown).await;
        if wait_for_locks_free(&paths.lock_paths, timeout).await {
            if !quiet {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "state": "stopped",
                            "forced": false,
                            "socket_path": paths.socket_path,
                        }))
                        .unwrap()
                    );
                } else {
                    println!("aetherd stopped");
                }
            }
            return Ok(0);
        }
    }

    match probe_locks(&paths.lock_paths) {
        LockProbeStatus::Free => {
            if !quiet {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "state": "stopped",
                            "forced": false,
                            "socket_path": paths.socket_path,
                        }))
                        .unwrap()
                    );
                } else {
                    println!("aetherd is not running");
                }
            }
            Ok(0)
        }
        LockProbeStatus::Held {
            pid: Some(pid),
            verified_aetherd: true,
        } => {
            if !force && !reachable {
                return Err(CliError::Protocol(ProtocolError {
                    code: ErrorCode::Internal,
                    message: format!(
                        "aetherd lock is held by pid {pid} but socket {} is unreachable; run 'aether daemon stop --force'",
                        paths.socket_path.display()
                    ),
                }));
            }
            let _ = signal_verified_daemon(pid, false);
            if wait_for_locks_free(&paths.lock_paths, Duration::from_millis(FORCE_KILL_WAIT_MS))
                .await
            {
                if !quiet {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "state": "stopped",
                                "forced": true,
                                "signal": "SIGTERM",
                                "pid": pid,
                                "socket_path": paths.socket_path,
                            }))
                            .unwrap()
                        );
                    } else {
                        println!("aetherd (pid {pid}) stopped via SIGTERM");
                    }
                }
                return Ok(0);
            }
            if force {
                let _ = signal_verified_daemon(pid, true);
                if wait_for_locks_free(&paths.lock_paths, Duration::from_millis(FORCE_KILL_WAIT_MS))
                    .await
                {
                    eprintln!("warning: SIGKILL sent to pid {pid}; SQLite will perform WAL recovery on next start");
                    if !quiet {
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&json!({
                                    "state": "stopped",
                                    "forced": true,
                                    "signal": "SIGKILL",
                                    "pid": pid,
                                    "socket_path": paths.socket_path,
                                }))
                                .unwrap()
                            );
                        } else {
                            println!("aetherd (pid {pid}) stopped via SIGKILL");
                        }
                    }
                    return Ok(0);
                }
            }
            Err(CliError::Protocol(ProtocolError {
                code: ErrorCode::Internal,
                message: format!(
                    "aetherd (pid {pid}) did not release lock after signal; try 'aether daemon stop --force'"
                ),
            }))
        }
        LockProbeStatus::Held { pid, .. } => Err(CliError::Protocol(ProtocolError {
            code: ErrorCode::Internal,
            message: format!(
                "daemon lock is held by unverified process (pid={pid:?}); refusing to signal"
            ),
        })),
    }
}

/// Runs `aether daemon status` (local service probe: exit `0` if running+healthy, `1` otherwise).
pub async fn run_daemon_status(
    cli_socket: Option<PathBuf>,
    cli_state_dir: Option<PathBuf>,
    json: bool,
) -> Result<u8, CliError> {
    let paths = effective_daemon_paths(cli_socket, cli_state_dir, None, false)?;

    let ping = send_request(&paths.socket_path, SyscallRequest::Ping).await;
    if let Ok(ResponsePayload::Pong(status)) = ping {
        let healthy = match send_request(&paths.socket_path, SyscallRequest::DaemonHealth).await {
            Ok(ResponsePayload::Health(h)) => Some(h.healthy),
            _ => Some(false),
        };
        if json {
            let doc = json!({
                "state": "running",
                "socket_path": paths.socket_path,
                "state_dir": paths.state_dir,
                "pid": status.pid,
                "healthy": healthy,
                "version": status.version,
                "uptime_ms": status.uptime_ms,
                "provider": status.provider,
            });
            println!("{}", serde_json::to_string_pretty(&doc).unwrap());
        } else {
            println!(
                "state=running healthy={} pid={} version={} uptime_ms={} provider={} socket={}",
                healthy.unwrap_or(false),
                status.pid,
                status.version,
                status.uptime_ms,
                status.provider,
                paths.socket_path.display()
            );
        }
        return Ok(if healthy == Some(true) { 0 } else { 1 });
    }

    match probe_locks(&paths.lock_paths) {
        LockProbeStatus::Held { pid, .. } => {
            if json {
                let doc = json!({
                    "state": "stuck",
                    "socket_path": paths.socket_path,
                    "state_dir": paths.state_dir,
                    "pid": pid,
                    "healthy": null,
                    "version": null,
                    "uptime_ms": null,
                    "provider": null,
                });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap());
            } else {
                println!(
                    "state=stuck pid={} socket={}",
                    pid.map(|p| p.to_string())
                        .unwrap_or_else(|| "unknown".into()),
                    paths.socket_path.display()
                );
            }
            Ok(1)
        }
        LockProbeStatus::Free => {
            if json {
                let doc = json!({
                    "state": "stopped",
                    "socket_path": paths.socket_path,
                    "state_dir": paths.state_dir,
                    "pid": null,
                    "healthy": null,
                    "version": null,
                    "uptime_ms": null,
                    "provider": null,
                });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap());
            } else {
                println!("state=stopped socket={}", paths.socket_path.display());
            }
            Ok(1)
        }
    }
}

/// Runs `aether daemon restart`.
pub async fn run_daemon_restart(opts: DaemonStartOpts, force: bool) -> Result<u8, CliError> {
    let _ = run_daemon_stop_inner(
        opts.cli_socket.clone(),
        opts.cli_state_dir.clone(),
        opts.config.as_deref(),
        opts.no_config,
        opts.timeout_ms,
        force,
        false,
        opts.json,
    )
    .await?;
    run_daemon_start_inner(opts, false).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn custom_socket_probes_socket_lock_only() {
        let paths = effective_daemon_paths_with(
            Some(PathBuf::from("/tmp/custom.sock")),
            None,
            None,
            None,
            None,
            None,
            Some(PathBuf::from("/xdg")),
            Some(PathBuf::from("/home/u")),
        )
        .unwrap();
        assert_eq!(paths.socket_path, PathBuf::from("/tmp/custom.sock"));
        assert_eq!(
            paths.lock_paths,
            vec![PathBuf::from("/tmp/custom.sock.lock")]
        );
    }

    #[test]
    fn state_dir_uses_aetherd_lock_and_file_config_fallback() {
        let paths = effective_daemon_paths_with(
            None,
            None,
            None,
            None,
            Some(PathBuf::from("/cfg/custom.sock")),
            Some(PathBuf::from("/cfg/state")),
            Some(PathBuf::from("/xdg")),
            Some(PathBuf::from("/home/u")),
        )
        .unwrap();
        assert_eq!(paths.state_dir, PathBuf::from("/cfg/state"));
        assert_eq!(paths.socket_path, PathBuf::from("/cfg/custom.sock"));
        assert_eq!(
            paths.lock_paths,
            vec![
                PathBuf::from("/cfg/state/aetherd.lock"),
                PathBuf::from("/cfg/custom.sock.lock"),
            ]
        );
    }

    #[test]
    fn resolve_aetherd_binary_validates_executable() {
        let tmp = TempDir::new().unwrap();
        let non_exec = tmp.path().join("aetherd");
        fs::write(&non_exec, b"#!/bin/sh\n").unwrap();
        assert!(resolve_aetherd_binary(Some(&non_exec)).is_err());

        let mut perms = fs::metadata(&non_exec).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&non_exec, perms).unwrap();
        assert_eq!(resolve_aetherd_binary(Some(&non_exec)).unwrap(), non_exec);
    }
}
