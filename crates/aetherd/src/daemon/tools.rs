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
    build_net_client, execute_http_fetch, normalize_url_for_cap, InjectedSecret,
    DEFAULT_NET_TIMEOUT_MS, MAX_NET_TIMEOUT_MS, NET_OP_PERMITS,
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
use super::backup_rpc::*;
#[allow(unused_imports)]
use super::delegate::*;
#[allow(unused_imports)]
use super::protocol::*;
#[allow(unused_imports)]
use super::swarm::*;
#[allow(unused_imports)]
use super::*;

pub(crate) fn ask_tool_definitions() -> Vec<ToolDefinition> {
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
                    "timeout_ms": { "type": "integer" },
                    "auth_secret": { "type": "string" }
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
                    "ttl_secs": { "type": "integer" },
                    "model": { "type": "string" }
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
                                "max_steps": { "type": "integer" },
                                "model": { "type": "string" }
                            }
                        }
                    }
                }
            }),
        },
    ]
}

/// N8: Two-phase VCM append: prepare without mutating `Kernel` -> persist to `state.db` ->
pub(crate) async fn execute_fs_read(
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

pub(crate) async fn execute_fs_write(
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

pub(crate) struct ExecInvocation<'a> {
    pub(crate) bin: &'a str,
    pub(crate) args: Vec<String>,
    pub(crate) timeout_ms: u64,
}

pub(crate) async fn execute_bwrap_exec(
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

pub(crate) async fn execute_semfs_query(
    ctx: &DaemonCtx,
    actor_uid: u32,
    agent_id: AgentId,
    query: &str,
    top_k: usize,
    require_fs_read: bool,
) -> Result<Vec<aether_proto::SemFsHit>, ProtocolError> {
    let (fs_roots, query_prefixes) = {
        let now = read_now_ms(ctx, actor_uid);
        let rate_check: Result<(Vec<PathBuf>, Vec<PathBuf>), ProtocolError> = (|| {
            let mut k = lock_kernel(&ctx.kernel)?;
            if k.get_agent(agent_id).is_none() {
                return Err(map_kernel_err(KernelError::AgentNotFound(agent_id)));
            }
            let active = k.active_caps_for_agent(agent_id, now);
            let mut fs_roots = Vec::new();
            let mut q_prefixes = Vec::new();
            let mut rate_ids = Vec::new();
            for c in active {
                match c.scope {
                    CapabilityScope::FsRead { root } => {
                        if require_fs_read {
                            rate_ids.push(c.cap_id);
                        }
                        fs_roots.push(root);
                    }
                    CapabilityScope::SemFsQuery { path_prefix } => {
                        rate_ids.push(c.cap_id);
                        q_prefixes.push(path_prefix);
                    }
                    _ => {}
                }
            }
            if !q_prefixes.is_empty() && (!require_fs_read || !fs_roots.is_empty()) {
                k.check_and_record_rate_limits(&rate_ids, now)
                    .map_err(map_kernel_err)?;
            }
            Ok((fs_roots, q_prefixes))
        })();
        match rate_check {
            Ok(pair) => pair,
            Err(pe) => {
                audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "semfs_query", &pe).await;
                return Err(pe);
            }
        }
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

pub(crate) struct SecretFetchContext<'a> {
    pub(crate) secret_name: &'a str,
    pub(crate) host: &'a str,
    pub(crate) injected: InjectedSecret<'a>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_http_fetch_audited(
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
    secret_ctx: Option<SecretFetchContext<'_>>,
) -> Result<crate::net::NetFetchOutput, ProtocolError> {
    let mut tokens = Vec::with_capacity(2 + extra_cancel.len());
    tokens.push(cap_token);
    tokens.push(ctx.shutdown.clone());
    tokens.extend(extra_cancel.iter().cloned());
    let combined = combine_cancel(&tokens);

    let sec_meta = secret_ctx.as_ref().map(|s| {
        (
            s.secret_name.to_string(),
            s.injected.header_name.to_string(),
            s.host.to_string(),
        )
    });
    if secret_ctx.is_some() {
        ctx.metrics
            .secret_injections_total
            .fetch_add(1, Ordering::Relaxed);
    }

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
        secret_ctx.as_ref().map(|s| InjectedSecret {
            header_name: s.injected.header_name,
            scheme_prefix: s.injected.scheme_prefix,
            raw: s.injected.raw,
        }),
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
            if let Some((sec_name, hdr_name, host)) = sec_meta {
                audit_critical(
                    ctx,
                    actor_uid,
                    Some(agent_id),
                    "SecretUsed",
                    json!({
                        "secret_name": sec_name,
                        "header_name": hdr_name,
                        "host": host,
                        "status": out.status,
                    }),
                )
                .await?;
            }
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
            if let Some((sec_name, hdr_name, host)) = sec_meta {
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
                            "header_name": hdr_name,
                            "host": host,
                            "code": pe.code,
                            "message": pe.message,
                        }),
                    )
                    .await;
                }
            }
            audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "http_fetch", &pe).await;
            Err(pe)
        }
    }
}

pub(crate) fn format_tool_error(err: &ProtocolError) -> String {
    json!({
        "error": {
            "code": err.code,
            "message": err.message,
        }
    })
    .to_string()
}

pub(crate) fn normalize_ask_fs_rel_path(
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

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_ask_tool(
    ctx: &Arc<DaemonCtx>,
    actor_uid: u32,
    agent_id: AgentId,
    tool_name: &str,
    args: &serde_json::Value,
    turn_cancel: CancellationToken,
    turn_permit: &mut Option<aether_kernel::sched::TurnPermit>,
    turn_gen: u64,
    agent_priority: u8,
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
            // Unconditionally strip any LLM-supplied internal `_auth_secret` field.
            if let Some(obj) = normalized_args.as_object_mut() {
                obj.remove("_auth_secret");
            }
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
            if let Some(auth_val) = args.get("auth_secret") {
                if !auth_val.is_null() {
                    let Some(sec_name) = auth_val.as_str() else {
                        return format_tool_error(&proto_err(
                            ErrorCode::InvalidRequest,
                            "http_fetch 'auth_secret' must be a string",
                        ));
                    };
                    if let Err(e) = aether_kernel::secret::validate_secret_name(sec_name) {
                        return format_tool_error(&map_kernel_err(e));
                    }
                    if let Some(obj) = normalized_args.as_object_mut() {
                        obj.insert(
                            "_auth_secret".to_string(),
                            serde_json::Value::String(sec_name.to_string()),
                        );
                    }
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

    let now_resolve = read_now_ms(ctx, actor_uid);
    let resolved_approval = {
        let k = match lock_kernel(&ctx.kernel) {
            Ok(g) => g,
            Err(e) => return format_tool_error(&e),
        };
        k.resolve_tool_cap_with_approval(agent_id, tool_name, &normalized_args, now_resolve)
    };
    let (resolved_approval, cap_for_summary, _watched_toks) = match resolved_approval {
        Ok(v) => v,
        Err(e) => {
            let pe = map_kernel_err(e);
            if tool_name == "http_fetch" {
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
                if let Some(sec_name) = normalized_args.get("_auth_secret").and_then(|v| v.as_str())
                {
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
                        let host = normalized_args
                            .get("_host")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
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
                }
            }
            audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), tool_name, &pe).await;
            return format_tool_error(&pe);
        }
    };

    // HITL approval gate after argument canonicalization.
    if resolved_approval.require_approval {
        let cap_for_summary = Some(cap_for_summary);
        let canon_summary_args = match tool_name {
            "fs_read" => {
                let Some(raw_rel) = args.get("rel_path").and_then(|v| v.as_str()) else {
                    return format_tool_error(&proto_err(
                        ErrorCode::InvalidRequest,
                        "fs_read missing 'rel_path' string",
                    ));
                };
                let Some(CapabilityScope::FsRead { root }) =
                    cap_for_summary.as_ref().map(|c| &c.scope)
                else {
                    return format_tool_error(&proto_err(
                        ErrorCode::CapabilityDenied,
                        "capability is not FsRead",
                    ));
                };
                let eff_rel = match normalize_ask_fs_rel_path(root, args, raw_rel) {
                    Ok(p) => p,
                    Err(pe) => {
                        audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), tool_name, &pe)
                            .await;
                        return format_tool_error(&pe);
                    }
                };
                json!({ "rel_path": eff_rel })
            }
            "fs_write" => {
                let Some(raw_rel) = args.get("rel_path").and_then(|v| v.as_str()) else {
                    return format_tool_error(&proto_err(
                        ErrorCode::InvalidRequest,
                        "fs_write missing 'rel_path' string",
                    ));
                };
                let Some(content_utf8) = args.get("content_utf8").and_then(|v| v.as_str()) else {
                    return format_tool_error(&proto_err(
                        ErrorCode::InvalidRequest,
                        "fs_write missing 'content_utf8' string",
                    ));
                };
                let Some(CapabilityScope::FsWrite { root }) =
                    cap_for_summary.as_ref().map(|c| &c.scope)
                else {
                    return format_tool_error(&proto_err(
                        ErrorCode::CapabilityDenied,
                        "capability is not FsWrite",
                    ));
                };
                let eff_rel = match normalize_ask_fs_rel_path(root, args, raw_rel) {
                    Ok(p) => p,
                    Err(pe) => {
                        audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), tool_name, &pe)
                            .await;
                        return format_tool_error(&pe);
                    }
                };
                json!({
                    "rel_path": eff_rel,
                    "content_utf8": content_utf8,
                    "content_bytes": content_utf8.len() as u64,
                })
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
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                let argc = exec_args.len() as u64;
                json!({ "bin": bin, "args": exec_args, "argc": argc })
            }
            "http_fetch" => {
                let method = normalized_args
                    .get("_method")
                    .and_then(|v| v.as_str())
                    .unwrap_or("GET");
                let Some(url) = args.get("url").and_then(|v| v.as_str()) else {
                    return format_tool_error(&proto_err(
                        ErrorCode::InvalidRequest,
                        "http_fetch missing 'url' string",
                    ));
                };
                let body_utf8 = args.get("body_utf8").and_then(|v| v.as_str());
                let body_bytes = body_utf8.map(|s| s.len() as u64).unwrap_or(0);
                let mut summary_obj = json!({
                    "method": method,
                    "url": url,
                    "body_utf8": body_utf8,
                    "body_bytes": body_bytes,
                });
                if let Some(sec_name) = normalized_args.get("_auth_secret").and_then(|v| v.as_str())
                {
                    if let Some(m) = summary_obj.as_object_mut() {
                        m.insert(
                            "auth_secret".to_string(),
                            serde_json::Value::String(sec_name.to_string()),
                        );
                    }
                }
                summary_obj
            }
            "board_post" => {
                let Some(swarm_id) = args.get("swarm_id").and_then(|v| v.as_str()) else {
                    return format_tool_error(&proto_err(
                        ErrorCode::InvalidRequest,
                        "board_post missing 'swarm_id' string",
                    ));
                };
                let Some(body) = args.get("body").and_then(|v| v.as_str()) else {
                    return format_tool_error(&proto_err(
                        ErrorCode::InvalidRequest,
                        "board_post missing 'body' string",
                    ));
                };
                json!({
                    "swarm_id": swarm_id,
                    "body": body,
                    "body_bytes": body.len() as u64,
                })
            }
            "board_read" => {
                let Some(swarm_id) = args.get("swarm_id").and_then(|v| v.as_str()) else {
                    return format_tool_error(&proto_err(
                        ErrorCode::InvalidRequest,
                        "board_read missing 'swarm_id' string",
                    ));
                };
                let after_seq = args.get("after_seq").and_then(|v| v.as_u64()).unwrap_or(0);
                json!({ "swarm_id": swarm_id, "after_seq": after_seq })
            }
            "delegate_goldfish" => {
                let budget = args
                    .get("token_budget")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let prompt = args.get("prompt").and_then(|v| v.as_str()).unwrap_or("");
                json!({ "tasks": 1u64, "budget": budget, "prompt": prompt })
            }
            "delegate_swarm" => {
                let tasks_arr = args.get("tasks").and_then(|v| v.as_array());
                let tasks = tasks_arr.map(|a| a.len() as u64).unwrap_or(0);
                let budget = tasks_arr
                    .map(|a| {
                        a.iter()
                            .filter_map(|t| t.get("token_budget").and_then(|v| v.as_u64()))
                            .sum::<u64>()
                    })
                    .unwrap_or(0);
                json!({ "tasks": tasks, "budget": budget, "task_specs": tasks_arr })
            }
            "semfs_index" => {
                let Some(path) = normalized_args.get("root_path").and_then(|v| v.as_str()) else {
                    return format_tool_error(&proto_err(
                        ErrorCode::InvalidRequest,
                        "semfs_index missing canonical root_path",
                    ));
                };
                json!({ "path": path })
            }
            "semfs_query" => {
                let Some(query) = args.get("query").and_then(|v| v.as_str()) else {
                    return format_tool_error(&proto_err(
                        ErrorCode::InvalidRequest,
                        "semfs_query missing 'query' string",
                    ));
                };
                let k = args
                    .get("top_k")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(DEFAULT_SEMFS_TOP_K as u64);
                json!({ "k": k, "query": query, "query_bytes": query.len() as u64 })
            }
            _ => normalized_args.clone(),
        };

        let outcome = super::approval::request_and_wait_approval(
            ctx,
            super::approval::ApprovalRequest {
                agent_id,
                actor_uid,
                turn_gen,
                expected_state: AgentState::WaitingTool,
                tool_name,
                canonical_args: canon_summary_args,
                resolve_args: normalized_args.clone(),
                resolved: resolved_approval.clone(),
                turn_token: &turn_cancel,
                agent_priority,
            },
            turn_permit,
        )
        .await;
        match outcome {
            super::approval::ApprovalWaitOutcome::Approved => {}
            super::approval::ApprovalWaitOutcome::Denied { reason }
            | super::approval::ApprovalWaitOutcome::Expired { reason } => {
                return format_tool_error(&proto_err(ErrorCode::CapabilityDenied, reason));
            }
            super::approval::ApprovalWaitOutcome::CapabilityRevoked { reason } => {
                return format_tool_error(&proto_err(ErrorCode::CapabilityRevoked, reason));
            }
            super::approval::ApprovalWaitOutcome::TurnCancelled { reason } => {
                return format_tool_error(&proto_err(ErrorCode::CapabilityRevoked, reason));
            }
            super::approval::ApprovalWaitOutcome::Error(pe) => {
                return format_tool_error(&pe);
            }
        }
    }

    let resolved = {
        let now_exec = read_now_ms(ctx, actor_uid);
        let mut k = match lock_kernel(&ctx.kernel) {
            Ok(g) => g,
            Err(e) => return format_tool_error(&e),
        };
        match k.resolve_tool_cap_with_approval(agent_id, tool_name, &normalized_args, now_exec) {
            Ok((res_after, cap, toks)) => {
                // Skip charging here only for tools that charge all participating caps inside
                // their dedicated executors (`semfs_query`, `http_fetch`).
                // `board_post`, `board_read`, `delegate_goldfish`, and `delegate_swarm` charge
                // all `watched_cap_ids` right here and pass `already_rate_charged: true`.
                let charge_here = !matches!(tool_name, "semfs_query" | "http_fetch");
                if charge_here {
                    if let Err(e) =
                        k.check_and_record_rate_limits(&res_after.watched_cap_ids, now_exec)
                    {
                        Err(e)
                    } else {
                        let primary_tok = res_after
                            .watched_cap_ids
                            .iter()
                            .position(|id| *id == res_after.cap_id)
                            .and_then(|idx| toks.get(idx).cloned())
                            .or_else(|| toks.into_iter().next())
                            .ok_or(KernelError::CapNotFound(res_after.cap_id));
                        primary_tok.map(|t| (cap, t))
                    }
                } else {
                    let primary_tok = res_after
                        .watched_cap_ids
                        .iter()
                        .position(|id| *id == res_after.cap_id)
                        .and_then(|idx| toks.get(idx).cloned())
                        .or_else(|| toks.into_iter().next())
                        .ok_or(KernelError::CapNotFound(res_after.cap_id));
                    primary_tok.map(|t| (cap, t))
                }
            }
            Err(e) => Err(e),
        }
    };
    let (cap, cap_token) = match resolved {
        Ok(v) => v,
        Err(e) => {
            let pe = map_kernel_err(e);
            if tool_name == "http_fetch" {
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
                if let Some(sec_name) = normalized_args.get("_auth_secret").and_then(|v| v.as_str())
                {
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
                        let host = normalized_args
                            .get("_host")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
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
                }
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
            let auth_secret = normalized_args
                .get("_auth_secret")
                .and_then(|v| v.as_str())
                .map(String::from);
            let scheme = normalized_args
                .get("_scheme")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let host = normalized_args
                .get("_host")
                .and_then(|v| v.as_str())
                .unwrap_or("");

            let (secret_resolved, secret_tokens) = if let Some(ref sec_name) = auth_secret {
                if let Err(pe) =
                    check_secret_https_allowed(scheme, host, ctx.allow_loopback_net_for_tests)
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
                    audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), tool_name, &pe).await;
                    return format_tool_error(&pe);
                }
                let now_sec = read_now_ms(ctx, actor_uid);
                let dual_res = {
                    let mut k = match lock_kernel(&ctx.kernel) {
                        Ok(g) => g,
                        Err(e) => return format_tool_error(&e),
                    };
                    k.resolve_tool_cap_with_approval(agent_id, tool_name, &normalized_args, now_sec)
                        .and_then(|(res_all, _, _)| {
                            let (sec_res, sec_toks) =
                                k.resolve_secret_use_caps(agent_id, sec_name, host, now_sec)?;
                            k.check_and_record_rate_limits(&res_all.watched_cap_ids, now_sec)?;
                            Ok((sec_res, sec_toks))
                        })
                };
                match dual_res {
                    Ok((sec_res, sec_toks)) => (Some(sec_res), sec_toks),
                    Err(e) => {
                        let pe = map_kernel_err(e);
                        ctx.metrics
                            .secret_denials_total
                            .fetch_add(1, Ordering::Relaxed);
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
                        audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), tool_name, &pe)
                            .await;
                        return format_tool_error(&pe);
                    }
                }
            } else {
                let now_net = read_now_ms(ctx, actor_uid);
                let rate_res = {
                    let mut k = match lock_kernel(&ctx.kernel) {
                        Ok(g) => g,
                        Err(e) => return format_tool_error(&e),
                    };
                    k.resolve_tool_cap_with_approval(agent_id, tool_name, &normalized_args, now_net)
                        .and_then(|(res_all, _, _)| {
                            k.check_and_record_rate_limits(&res_all.watched_cap_ids, now_net)
                        })
                };
                if let Err(e) = rate_res {
                    let pe = map_kernel_err(e);
                    audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), tool_name, &pe).await;
                    return format_tool_error(&pe);
                }
                (None, Vec::new())
            };

            let loaded_secret = if let (Some(sec_name), Some(sec_res)) =
                (auth_secret.as_deref(), secret_resolved.as_ref())
            {
                match load_secret_for_fetch(
                    ctx,
                    actor_uid,
                    agent_id,
                    sec_name,
                    &sec_res.header_name,
                    host,
                )
                .await
                {
                    Ok(v) => Some(v),
                    Err(pe) => return format_tool_error(&pe),
                }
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
                    host,
                    injected: InjectedSecret {
                        header_name: &sec_res.header_name,
                        scheme_prefix: sec_res.scheme_prefix.as_deref(),
                        raw: sec_val.as_str(),
                    },
                }),
                _ => None,
            };

            let mut extra_cancel = Vec::with_capacity(1 + secret_tokens.len());
            extra_cancel.push(turn_cancel);
            extra_cancel.extend(secret_tokens);

            match execute_http_fetch_audited(
                ctx,
                actor_uid,
                agent_id,
                &cap,
                cap_token,
                &extra_cancel,
                method,
                url,
                &headers,
                body_utf8,
                timeout_ms,
                secret_ctx,
            )
            .await
            {
                Ok(out) => json!({
                    "status": out.status,
                    "final_url": out.final_url,
                    "headers": out.headers,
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
                    model: args.get("model").and_then(|v| v.as_str()).map(String::from),
                    already_rate_charged: true,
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
                true,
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
                true,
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
                    model: item.get("model").and_then(|v| v.as_str()).map(String::from),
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
                    already_rate_charged: true,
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
