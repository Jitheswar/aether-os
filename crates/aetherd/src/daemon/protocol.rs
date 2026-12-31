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
    build_net_client, execute_http_fetch, is_loopback_target, normalize_url_for_cap,
    InjectedSecret, DEFAULT_NET_TIMEOUT_MS, MAX_NET_TIMEOUT_MS, NET_OP_PERMITS,
};
#[allow(unused_imports)]
use crate::openai::OpenAiCompatProvider;
#[allow(unused_imports)]
use crate::providers::{FallbackAuth, RoutedMeta};
#[allow(unused_imports)]
use crate::semfs::{SemFsError, SemFsStore};
#[allow(unused_imports)]
use crate::state::StateStore;
#[allow(unused_imports)]
use crate::{now_ms as wall_now_ms, DaemonConfig, FileCassetteStore, ProviderConfig};

#[allow(unused_imports)]
use super::approval::*;
#[allow(unused_imports)]
use super::ask::*;
#[allow(unused_imports)]
use super::backup_rpc::*;
#[allow(unused_imports)]
use super::delegate::*;
#[allow(unused_imports)]
use super::ops_rpc::*;
#[allow(unused_imports)]
use super::secret_rpc::*;
#[allow(unused_imports)]
use super::swarm::*;
#[allow(unused_imports)]
use super::tools::*;
#[allow(unused_imports)]
use super::trigger::*;
#[allow(unused_imports)]
use super::vcm_rpc::*;
#[allow(unused_imports)]
use super::*;

pub(crate) async fn handle_connection(mut stream: UnixStream, ctx: Arc<DaemonCtx>, actor_uid: u32) {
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

pub(crate) fn proto_err(code: ErrorCode, message: impl Into<String>) -> ProtocolError {
    ProtocolError {
        code,
        message: message.into(),
    }
}

pub(crate) fn map_kernel_err(err: KernelError) -> ProtocolError {
    ProtocolError {
        code: err.to_error_code(),
        message: err.to_string(),
    }
}

pub(crate) fn map_sandbox_err(err: SandboxError) -> ProtocolError {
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

pub(crate) fn map_semfs_err(err: SemFsError) -> ProtocolError {
    match err {
        SemFsError::SandboxDenied(m) => proto_err(ErrorCode::SandboxDenied, m),
        SemFsError::CapabilityDenied(m) => proto_err(ErrorCode::CapabilityDenied, m),
        SemFsError::Sandbox(s) => map_sandbox_err(s),
        other => proto_err(ErrorCode::Internal, other.to_string()),
    }
}

pub(crate) fn is_sandbox_audit_code(code: ErrorCode) -> bool {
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

pub(crate) async fn audit_critical(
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

pub(crate) async fn audit_normal(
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

pub(crate) async fn audit_if_sandbox_denied(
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
    } else if err.code == ErrorCode::RateLimited {
        record_rate_limit_denied(ctx, actor_uid, agent_id, op, &err.message).await;
    }
}

pub(crate) async fn record_rate_limit_denied(
    ctx: &DaemonCtx,
    actor_uid: u32,
    agent_id: Option<AgentId>,
    op: &str,
    message: &str,
) {
    ctx.metrics
        .rate_limit_denials_total
        .fetch_add(1, Ordering::Relaxed);
    let ts = read_now_ms(ctx, actor_uid);
    if let Ok(mut k) = lock_kernel(&ctx.kernel) {
        k.record_event(
            "RateLimitDenied",
            agent_id,
            json!({ "op": op, "message": message }),
            ts,
        );
    }
    let _ = audit_critical(
        ctx,
        actor_uid,
        agent_id,
        "RateLimitDenied",
        json!({ "op": op, "code": ErrorCode::RateLimited, "message": message }),
    )
    .await;
}

pub(crate) fn authorize_infer_fallback(
    ctx: &DaemonCtx,
    agent_id: AgentId,
    fb_model: &str,
    check_hitl_approval: bool,
    now_ms: i64,
) -> Result<FallbackAuth, KernelError> {
    let mut k = ctx
        .kernel
        .lock()
        .map_err(|_| KernelError::Storage("kernel mutex poisoned".into()))?;
    let (fb_res, fb_cap, _) = k.resolve_infer_cap_for_model(agent_id, fb_model, now_ms)?;
    if check_hitl_approval && fb_res.require_approval {
        return Err(KernelError::CapabilityDenied(format!(
            "fallback model '{fb_model}' requires HITL approval"
        )));
    }
    k.check_and_record_rate_limits(&fb_res.watched_cap_ids, now_ms)?;
    let max_tokens_per_turn = match fb_cap.scope {
        CapabilityScope::Infer {
            max_tokens_per_turn,
            ..
        } => max_tokens_per_turn,
        _ => {
            return Err(KernelError::CapabilityDenied(
                "resolved fallback cap is not Infer".into(),
            ));
        }
    };
    Ok(FallbackAuth {
        max_tokens_per_turn,
    })
}

pub(crate) async fn record_provider_fallback(
    ctx: &DaemonCtx,
    actor_uid: u32,
    agent_id: AgentId,
    primary_model: &str,
    routed: &RoutedMeta,
) {
    ctx.metrics
        .provider_fallbacks_total
        .fetch_add(1, Ordering::Relaxed);
    let ts = read_now_ms(ctx, actor_uid);
    let detail = json!({
        "primary_model": primary_model,
        "fallback_provider": routed.provider_name,
        "fallback_kind": routed.provider_kind,
        "fallback_model": routed.model,
    });
    if let Ok(mut k) = lock_kernel(&ctx.kernel) {
        k.record_event("ProviderFallback", Some(agent_id), detail.clone(), ts);
    }
    audit_normal(ctx, actor_uid, Some(agent_id), "ProviderFallback", detail).await;
}

pub(crate) fn check_secret_https_allowed(
    scheme: &str,
    host: &str,
    allow_loopback_net_for_tests: bool,
) -> Result<(), ProtocolError> {
    if scheme.eq_ignore_ascii_case("https")
        || (allow_loopback_net_for_tests && is_loopback_target(host))
    {
        Ok(())
    } else {
        Err(proto_err(
            ErrorCode::SandboxDenied,
            "secret-authenticated HTTP fetch requires https://",
        ))
    }
}

pub(crate) async fn load_secret_for_fetch(
    ctx: &DaemonCtx,
    actor_uid: u32,
    agent_id: AgentId,
    secret_name: &str,
    header_name: &str,
    host: &str,
) -> Result<aether_proto::SecretString, ProtocolError> {
    let st = ctx.state.clone();
    let name_owned = secret_name.to_string();
    let maybe_val = tokio::task::spawn_blocking(move || st.load_secret_value(&name_owned))
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
        .map_err(map_kernel_err)?;
    match maybe_val {
        Some(v) => Ok(v),
        None => {
            ctx.metrics
                .secret_denials_total
                .fetch_add(1, Ordering::Relaxed);
            let pe = proto_err(
                ErrorCode::CapabilityDenied,
                format!("brokered secret '{secret_name}' is not stored"),
            );
            let _ = audit_critical(
                ctx,
                actor_uid,
                Some(agent_id),
                "SecretDenied",
                json!({
                    "secret_name": secret_name,
                    "header_name": header_name,
                    "host": host,
                    "code": pe.code,
                    "message": pe.message,
                }),
            )
            .await;
            Err(pe)
        }
    }
}

pub(crate) fn canonicalize_dir_nosymlink(path: &Path) -> Result<PathBuf, SandboxError> {
    let _fd = open_dir_path_nosymlink(path)?;
    fs::canonicalize(path)
        .map_err(|e| SandboxError::Io(format!("canonicalize {}: {e}", path.display())))
}

pub(crate) fn canonicalize_exec_bin(path: &Path) -> Result<PathBuf, SandboxError> {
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

pub(crate) fn canonicalize_scope(scope: CapabilityScope) -> Result<CapabilityScope, SandboxError> {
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
        CapabilityScope::Infer {
            max_tokens_per_turn,
            allowed_models,
        } => {
            let mut dedup = Vec::with_capacity(allowed_models.len());
            for m in allowed_models {
                if !dedup.contains(&m) {
                    dedup.push(m);
                }
            }
            Ok(CapabilityScope::Infer {
                max_tokens_per_turn,
                allowed_models: dedup,
            })
        }
        other @ (CapabilityScope::Net { .. }
        | CapabilityScope::BoardAccess { .. }
        | CapabilityScope::SecretUse { .. }) => Ok(other),
    }
}

pub(crate) async fn canonicalize_scope_blocking(
    scope: CapabilityScope,
) -> Result<CapabilityScope, ProtocolError> {
    tokio::task::spawn_blocking(move || canonicalize_scope(scope))
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
        .map_err(map_sandbox_err)
}

pub(crate) fn lock_kernel(
    kernel: &Arc<Mutex<Kernel>>,
) -> Result<std::sync::MutexGuard<'_, Kernel>, ProtocolError> {
    kernel
        .lock()
        .map_err(|_| proto_err(ErrorCode::Internal, "kernel mutex poisoned"))
}

pub(crate) struct CancelOnDrop(pub(crate) CancellationToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

pub(crate) fn combine_cancel(tokens: &[CancellationToken]) -> CancelOnDrop {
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

pub(crate) async fn dispatch_syscall(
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
                provider: ctx.provider_registry.default_provider_kind().to_string(),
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
            let inference_circuit_open = ctx.provider_registry.is_default_serving_degraded();
            let provider_circuits = ctx.provider_registry.health_circuits();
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
                provider_circuits,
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
            let st = ctx.state.clone();
            let (approvals_pending, triggers_active, secrets_stored) =
                tokio::task::spawn_blocking(move || {
                    (
                        st.count_pending_approvals().unwrap_or(0),
                        st.count_active_triggers().unwrap_or(0),
                        st.count_secrets().unwrap_or(0),
                    )
                })
                .await
                .unwrap_or((0, 0, 0));
            ctx.metrics
                .secrets_stored
                .store(secrets_stored, Ordering::Relaxed);
            let snap = ctx.metrics.snapshot(
                ctx.start_instant,
                agent_count,
                active_agent_count,
                swarms_active,
                ctx.turn_gate.queue_depth() as u64,
                approvals_pending,
                triggers_active,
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
            require_approval,
            model,
            max_calls_per_minute,
        } => {
            if let Some(m) = model.as_deref() {
                aether_kernel::cap::validate_model_name(m).map_err(map_kernel_err)?;
            }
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
                require_approval,
                model,
                max_calls_per_minute,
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
            // Validate legal transition and check open tool group strictly BEFORE writing SQLite.
            let open_group = {
                let k = lock_kernel(&ctx.kernel)?;
                let agent = k
                    .get_agent(agent_id)
                    .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(agent_id)))?;
                if !matches!(
                    agent.state,
                    AgentState::Ready | AgentState::Inferring | AgentState::WaitingTool
                ) {
                    return Err(map_kernel_err(KernelError::InvalidTransition {
                        from: agent.state,
                        to: AgentState::Paused,
                    }));
                }
                k.missing_tool_call_ids_for_open_group(agent_id)
                    .map_err(map_kernel_err)?
                    .map(|g| (g, agent.max_context_tokens, agent.current_turn))
            };
            let (synthetic_pages, evicted_pages) = if let Some((
                (gid, missing_ids),
                max_ctx,
                cur_turn,
            )) = open_group
            {
                let st_load = ctx.state.clone();
                let loaded = tokio::task::spawn_blocking(move || st_load.load_all())
                    .await
                    .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                    .map_err(map_kernel_err)?;
                let tmp_pages = loaded
                    .pages_by_agent
                    .get(&agent_id)
                    .cloned()
                    .unwrap_or_default();
                let cpt = loaded
                    .agent_calibrations
                    .get(&agent_id)
                    .copied()
                    .unwrap_or(aether_kernel::vcm::DEFAULT_CHARS_PER_TOKEN_MILLI);
                let mut sim_vcm = aether_kernel::vcm::VcmManager::new();
                sim_vcm.restore_agent_pages(agent_id, max_ctx, cur_turn, cpt, tmp_pages);
                let cancelled_payload = r#"{"error":{"code":"Cancelled","message":"tool execution cancelled by PauseAgent"}}"#;
                let mut syn_pages = Vec::new();
                let mut ev_pages = Vec::new();
                for call_id in missing_ids {
                    let prep = sim_vcm
                        .prepare_append_history(
                            agent_id,
                            MessageRole::Tool,
                            cancelled_payload.to_string(),
                            HistoryPageOptions {
                                tool_calls: None,
                                tool_call_id: Some(call_id),
                                tool_group_id: Some(gid),
                                priority: None,
                            },
                            now,
                        )
                        .map_err(map_kernel_err)?;
                    syn_pages.push(prep.page.clone());
                    ev_pages.extend(prep.evicted.clone());
                    sim_vcm
                        .commit_append_history(prep)
                        .map_err(map_kernel_err)?;
                }
                (syn_pages, ev_pages)
            } else {
                (Vec::new(), Vec::new())
            };

            let st = ctx.state.clone();
            let syn_db = synthetic_pages.clone();
            let ev_db = evicted_pages.clone();
            let cancelled_approvals = tokio::task::spawn_blocking(move || {
                st.persist_pause_agent(agent_id, &syn_db, &ev_db, now)
            })
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
            .map_err(map_kernel_err)?;

            let reloaded = if !synthetic_pages.is_empty() {
                // Reload persisted pages for exact seq/page_id parity BEFORE taking kernel lock.
                let st2 = ctx.state.clone();
                tokio::task::spawn_blocking(move || st2.load_all())
                    .await
                    .ok()
                    .and_then(|r| r.ok())
            } else {
                None
            };

            let info = {
                let mut k = lock_kernel(&ctx.kernel)?;
                if let Some(ls) = reloaded {
                    if let Some(pages) = ls.pages_by_agent.get(&agent_id) {
                        let max_ctx = k
                            .get_agent(agent_id)
                            .map(|a| a.max_context_tokens)
                            .unwrap_or(DEFAULT_MAX_CONTEXT_TOKENS);
                        let cur_turn = k.get_agent(agent_id).map(|a| a.current_turn).unwrap_or(0);
                        let cpt = ls
                            .agent_calibrations
                            .get(&agent_id)
                            .copied()
                            .unwrap_or(aether_kernel::vcm::DEFAULT_CHARS_PER_TOKEN_MILLI);
                        k.restore_agent_pages(agent_id, max_ctx, cur_turn, cpt, pages.clone());
                    }
                }
                k.pause_agent(agent_id, now).map_err(map_kernel_err)?
            };
            drop_approval_waiters(ctx, &cancelled_approvals);
            audit_normal(
                ctx,
                actor_uid,
                Some(agent_id),
                "AgentPaused",
                json!({
                    "cancelled_approvals": cancelled_approvals.len(),
                    "closed_tool_calls": synthetic_pages.len(),
                }),
            )
            .await;
            Ok(ResponsePayload::AgentUpdated(info))
        }

        SyscallRequest::ResumeAgent { agent_id } => {
            let _mutation = ctx.mutation_lock.lock().await;
            let now = read_now_ms(ctx, actor_uid);
            {
                let k = lock_kernel(&ctx.kernel)?;
                let agent = k
                    .get_agent(agent_id)
                    .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(agent_id)))?;
                if !matches!(agent.state, AgentState::Paused | AgentState::Interrupted) {
                    return Err(map_kernel_err(KernelError::InvalidTransition {
                        from: agent.state,
                        to: AgentState::Ready,
                    }));
                }
            }
            let st = ctx.state.clone();
            tokio::task::spawn_blocking(move || {
                st.update_agent_state(agent_id, AgentState::Ready, now)
            })
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
            .map_err(map_kernel_err)?;
            let info = lock_kernel(&ctx.kernel)?
                .resume_agent(agent_id, now)
                .map_err(map_kernel_err)?;
            ctx.trigger_wake.notify_one();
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

            let mut cancelled_approvals = Vec::new();
            if !preview.terminated_agents.is_empty() {
                let st = ctx.state.clone();
                let prev_clone = preview.clone();
                cancelled_approvals =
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
                        "cancelled_approvals": cancelled_approvals.len(),
                    }),
                )
                .await?;
            }

            let committed = lock_kernel(&ctx.kernel)?
                .kill_agent(agent_id, now)
                .map_err(map_kernel_err)?;
            drop_approval_waiters(ctx, &cancelled_approvals);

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
            model,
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
                model,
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
            model,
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
                    model,
                    already_rate_charged: false,
                },
            )
            .await
        }

        SyscallRequest::CapGrant {
            agent_id,
            scope,
            ttl_secs,
            require_approval,
            max_calls_per_minute,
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
                k.prepare_grant_cap(
                    agent_id,
                    scope,
                    ttl_secs.unwrap_or(DEFAULT_TTL_SECS),
                    require_approval,
                    max_calls_per_minute,
                    now,
                )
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
            require_approval,
            max_calls_per_minute,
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
                    require_approval,
                    max_calls_per_minute,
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

            let mut cancelled_approvals = Vec::new();
            if !to_revoke.is_empty() {
                let st = ctx.state.clone();
                let ids_db = to_revoke.clone();
                cancelled_approvals =
                    tokio::task::spawn_blocking(move || st.mark_caps_revoked(&ids_db, now))
                        .await
                        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                        .map_err(map_kernel_err)?;

                audit_critical(
                    ctx,
                    actor_uid,
                    owner,
                    "CapRevoked",
                    json!({
                        "cap_id": cap_id,
                        "revoked_count": to_revoke.len(),
                        "cancelled_approvals": cancelled_approvals.len(),
                    }),
                )
                .await?;
            }

            let revoked_ids = lock_kernel(&ctx.kernel)?
                .revoke_cap(cap_id, now)
                .map_err(map_kernel_err)?;
            drop_approval_waiters(ctx, &cancelled_approvals);
            drop_approval_waiters_for_caps(ctx, &revoked_ids);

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
                let now = read_now_ms(ctx, actor_uid);
                let mut k = lock_kernel(&ctx.kernel)?;
                k.verify_agent_cap(agent_id, cap_id, now)
                    .and_then(|(cap, tok)| {
                        k.check_and_record_rate_limits(&[cap.cap_id], now)?;
                        Ok((cap, tok))
                    })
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
                let now = read_now_ms(ctx, actor_uid);
                let mut k = lock_kernel(&ctx.kernel)?;
                k.verify_agent_cap(agent_id, cap_id, now)
                    .and_then(|(cap, tok)| {
                        k.check_and_record_rate_limits(&[cap.cap_id], now)?;
                        Ok((cap, tok))
                    })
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
                let now = read_now_ms(ctx, actor_uid);
                let mut k = lock_kernel(&ctx.kernel)?;
                k.verify_agent_cap(agent_id, cap_id, now)
                    .and_then(|(cap, tok)| {
                        k.check_and_record_rate_limits(&[cap.cap_id], now)?;
                        Ok((cap, tok))
                    })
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
            auth_secret,
        } => {
            let (scheme, host, _port) = match normalize_url_for_cap(&url) {
                Ok(t) => t,
                Err(pe) => {
                    ctx.metrics
                        .net_denials_total
                        .fetch_add(1, Ordering::Relaxed);
                    if auth_secret.is_some() {
                        ctx.metrics
                            .secret_denials_total
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "HttpFetch", &pe).await;
                    return Err(pe);
                }
            };

            let (cap, cap_token, secret_resolved, secret_tokens) = if let Some(ref sec_name) =
                auth_secret
            {
                if let Err(e) = aether_kernel::secret::validate_secret_name(sec_name) {
                    return Err(map_kernel_err(e));
                }
                if let Err(pe) =
                    check_secret_https_allowed(&scheme, &host, ctx.allow_loopback_net_for_tests)
                {
                    ctx.metrics
                        .net_denials_total
                        .fetch_add(1, Ordering::Relaxed);
                    ctx.metrics
                        .secret_denials_total
                        .fetch_add(1, Ordering::Relaxed);
                    let _ = audit_critical(
                        ctx,
                        actor_uid,
                        Some(agent_id),
                        "SecretDenied",
                        json!({
                            "secret_name": sec_name,
                            "host": host,
                            "code": pe.code,
                            "message": pe.message,
                        }),
                    )
                    .await;
                    audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "HttpFetch", &pe).await;
                    return Err(pe);
                }
                let now = read_now_ms(ctx, actor_uid);
                let resolved = {
                    let mut k = lock_kernel(&ctx.kernel)?;
                    let (cap, tok) = k
                        .verify_agent_cap(agent_id, cap_id, now)
                        .map_err(map_kernel_err)?;
                    let (sec_res, sec_toks) = k
                        .resolve_secret_use_caps(agent_id, sec_name, &host, now)
                        .map_err(map_kernel_err)?;
                    let mut rate_ids = Vec::with_capacity(1 + sec_res.cap_ids.len());
                    rate_ids.push(cap.cap_id);
                    rate_ids.extend_from_slice(&sec_res.cap_ids);
                    k.check_and_record_rate_limits(&rate_ids, now)
                        .map_err(map_kernel_err)?;
                    Ok::<_, ProtocolError>((cap, tok, sec_res, sec_toks))
                };
                match resolved {
                    Ok((cap, tok, sec_res, sec_toks)) => (cap, tok, Some(sec_res), sec_toks),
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
                        if matches!(
                            pe.code,
                            ErrorCode::CapabilityDenied
                                | ErrorCode::CapabilityRevoked
                                | ErrorCode::SandboxDenied
                                | ErrorCode::RateLimited
                        ) {
                            ctx.metrics
                                .secret_denials_total
                                .fetch_add(1, Ordering::Relaxed);
                            let _ = audit_critical(
                                ctx,
                                actor_uid,
                                Some(agent_id),
                                "SecretDenied",
                                json!({
                                    "secret_name": sec_name,
                                    "host": host,
                                    "code": pe.code,
                                    "message": pe.message,
                                }),
                            )
                            .await;
                        }
                        audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "HttpFetch", &pe)
                            .await;
                        return Err(pe);
                    }
                }
            } else {
                let now = read_now_ms(ctx, actor_uid);
                let res = {
                    let mut k = lock_kernel(&ctx.kernel)?;
                    k.verify_agent_cap(agent_id, cap_id, now)
                        .and_then(|(cap, tok)| {
                            k.check_and_record_rate_limits(&[cap.cap_id], now)?;
                            Ok((cap, tok))
                        })
                };
                match res {
                    Ok((cap, tok)) => (cap, tok, None, Vec::new()),
                    Err(e) => {
                        let pe = map_kernel_err(e);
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
                        audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "HttpFetch", &pe)
                            .await;
                        return Err(pe);
                    }
                }
            };

            let loaded_secret = if let (Some(sec_name), Some(sec_res)) =
                (auth_secret.as_deref(), secret_resolved.as_ref())
            {
                Some(
                    load_secret_for_fetch(
                        ctx,
                        actor_uid,
                        agent_id,
                        sec_name,
                        &sec_res.header_name,
                        &host,
                    )
                    .await?,
                )
            } else {
                None
            };
            let secret_ctx = match (
                auth_secret.as_deref(),
                secret_resolved.as_ref(),
                loaded_secret.as_ref(),
            ) {
                (Some(sec_name), Some(sec_res), Some(sec_val)) => Some(SecretFetchContext {
                    secret_name: sec_name,
                    host: &host,
                    injected: InjectedSecret {
                        header_name: &sec_res.header_name,
                        scheme_prefix: sec_res.scheme_prefix.as_deref(),
                        raw: sec_val.as_str(),
                    },
                }),
                _ => None,
            };

            let out = execute_http_fetch_audited(
                ctx,
                actor_uid,
                agent_id,
                &cap,
                cap_token,
                &secret_tokens,
                method,
                &url,
                &headers,
                body_utf8.as_deref(),
                timeout_ms.unwrap_or(DEFAULT_NET_TIMEOUT_MS),
                secret_ctx,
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
                false,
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
                false,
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
                    already_rate_charged: false,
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
            let td_for_canon = target_dir.clone();
            let canon_target = match tokio::task::spawn_blocking(move || {
                canonicalize_dir_nosymlink(&td_for_canon)
            })
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
            {
                Ok(p) => p,
                Err(e) => {
                    let pe = map_sandbox_err(e);
                    audit_if_sandbox_denied(ctx, actor_uid, None, "DaemonVerifyBackup", &pe).await;
                    return Err(pe);
                }
            };
            let prot_res = lock_kernel(&ctx.kernel)?.validate_protected_path(&canon_target);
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
                verify_backup_dir(&canon_target, audit.hmac_key())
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

        SyscallRequest::AgentCheckpoint { agent_id, label } => {
            handle_agent_checkpoint(ctx, actor_uid, agent_id, label).await
        }
        SyscallRequest::AgentCheckpointList { agent_id } => {
            handle_agent_checkpoint_list(ctx, agent_id).await
        }
        SyscallRequest::AgentCheckpointDelete {
            agent_id,
            checkpoint_id,
        } => handle_agent_checkpoint_delete(ctx, actor_uid, agent_id, checkpoint_id).await,
        SyscallRequest::AgentRewind {
            agent_id,
            checkpoint_id,
        } => handle_agent_rewind(ctx, actor_uid, agent_id, checkpoint_id).await,
        SyscallRequest::AgentFork {
            source_agent_id,
            checkpoint_id,
            name,
            token_budget,
            priority,
            initial_scopes,
            ttl_secs,
            require_approval,
            model,
            max_calls_per_minute,
        } => {
            handle_agent_fork(
                ctx,
                actor_uid,
                source_agent_id,
                checkpoint_id,
                name,
                token_budget,
                priority,
                initial_scopes,
                ttl_secs,
                require_approval,
                model,
                max_calls_per_minute,
            )
            .await
        }
        SyscallRequest::VcmCompact {
            agent_id,
            preserve_recent_pages,
            max_summary_tokens,
            model,
        } => {
            handle_vcm_compact(
                ctx,
                actor_uid,
                agent_id,
                preserve_recent_pages,
                max_summary_tokens,
                model,
            )
            .await
        }
        SyscallRequest::ApprovalList { agent_id, status } => {
            handle_approval_list(ctx, agent_id, status).await
        }
        SyscallRequest::ApprovalDecide {
            approval_id,
            decision,
            note,
        } => handle_approval_decide(ctx, actor_uid, approval_id, decision, note).await,
        SyscallRequest::TriggerCreate {
            agent_id,
            name,
            kind,
            prompt,
            cooldown_ms,
            max_fires,
            max_steps,
        } => {
            handle_trigger_create(
                ctx,
                actor_uid,
                agent_id,
                name,
                kind,
                prompt,
                cooldown_ms,
                max_fires,
                max_steps,
            )
            .await
        }
        SyscallRequest::TriggerList { agent_id } => handle_trigger_list(ctx, agent_id).await,
        SyscallRequest::TriggerSetState { trigger_id, active } => {
            handle_trigger_set_state(ctx, actor_uid, trigger_id, active).await
        }
        SyscallRequest::TriggerDelete { trigger_id } => {
            handle_trigger_delete(ctx, actor_uid, trigger_id).await
        }
        SyscallRequest::SecretSet { name, value } => {
            handle_secret_set(ctx, actor_uid, name, value).await
        }
        SyscallRequest::SecretList => handle_secret_list(ctx).await,
        SyscallRequest::SecretDelete { name } => handle_secret_delete(ctx, actor_uid, name).await,
        SyscallRequest::ProviderList => handle_provider_list(ctx),
        SyscallRequest::AgentTopUpBudget {
            agent_id,
            add_tokens,
            resume_if_preempted,
        } => {
            handle_agent_top_up_budget(ctx, actor_uid, agent_id, add_tokens, resume_if_preempted)
                .await
        }
        SyscallRequest::AuditQuery {
            agent_id,
            event_type,
            since_ms,
            until_ms,
            after_seq,
            limit,
        } => {
            handle_audit_query(
                ctx, agent_id, event_type, since_ms, until_ms, after_seq, limit,
            )
            .await
        }
        SyscallRequest::AgentPrune {
            older_than_ms,
            dry_run,
        } => handle_agent_prune(ctx, actor_uid, older_than_ms, dry_run).await,
    }
}

pub(crate) fn preview_revoke_cascade(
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
pub(crate) fn preview_kill_cascade(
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
