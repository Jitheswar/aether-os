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
use super::backup_rpc::*;
#[allow(unused_imports)]
use super::protocol::*;
#[allow(unused_imports)]
use super::swarm::*;
#[allow(unused_imports)]
use super::tools::*;
#[allow(unused_imports)]
use super::*;

pub(crate) struct DelegateRequest {
    pub(crate) parent_agent_id: AgentId,
    pub(crate) cap_id: Option<CapId>,
    pub(crate) name: Option<String>,
    pub(crate) system_prompt: String,
    pub(crate) prompt: String,
    pub(crate) token_budget: u64,
    pub(crate) max_steps: u32,
    pub(crate) path_bounds: Option<Vec<PathBuf>>,
    pub(crate) recall_query: Option<String>,
    pub(crate) recall_k: usize,
    pub(crate) ttl_secs: u64,
    pub(crate) nested: bool,
    pub(crate) parent_turn_token: Option<CancellationToken>,
    pub(crate) model: Option<String>,
    pub(crate) already_rate_charged: bool,
}

pub(crate) fn handle_delegate_goldfish<'a>(
    ctx: &'a Arc<DaemonCtx>,
    actor_uid: u32,
    req: DelegateRequest,
) -> std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<ResponsePayload, ProtocolError>> + Send + 'a>,
> {
    Box::pin(handle_delegate_goldfish_inner(ctx, actor_uid, req))
}

async fn handle_delegate_goldfish_inner(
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
        model,
        already_rate_charged,
    } = req;

    if let Some(m) = model.as_deref() {
        aether_kernel::cap::validate_model_name(m).map_err(map_kernel_err)?;
    }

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
            let mut k = lock_kernel(&ctx.kernel)?;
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

            let (del_cap, del_tok, rate_cap_ids) = if let Some(cid) = cap_id {
                let (c, t) = k
                    .verify_agent_cap(parent_agent_id, cid, now)
                    .map_err(map_kernel_err)?;
                let ids = vec![c.cap_id];
                (c, t, ids)
            } else {
                let (resolved, c, toks) = k
                    .resolve_tool_cap_with_approval(
                        parent_agent_id,
                        "delegate_goldfish",
                        &json!({ "token_budget": token_budget }),
                        now,
                    )
                    .map_err(map_kernel_err)?;
                let primary_tok = resolved
                    .watched_cap_ids
                    .iter()
                    .position(|id| *id == resolved.cap_id)
                    .and_then(|idx| toks.get(idx).cloned())
                    .or_else(|| toks.into_iter().next())
                    .ok_or_else(|| map_kernel_err(KernelError::CapNotFound(resolved.cap_id)))?;
                (c, primary_tok, resolved.watched_cap_ids)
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
            let child_model = model.clone().or_else(|| parent.model.clone());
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
                        require_approval: false,
                        model: child_model,
                        max_calls_per_minute: None,
                    },
                    now,
                )
                .map_err(map_kernel_err)?;
            if !already_rate_charged {
                k.check_and_record_rate_limits(&rate_cap_ids, now)
                    .map_err(map_kernel_err)?;
            }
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

    // Wrap execution + cleanup in a detached drop-safe supervisor task so dropping
    // handle_delegate_goldfish mid-turn never leaks escrowed parent budget or a child slot.
    let sup_ctx = ctx.clone();
    let sup_cancel = combine_cancel(&extra_cancel);
    let sup_handle = tokio::spawn(async move {
        let ask_res = Box::pin(handle_ask_inner(
            &sup_ctx,
            actor_uid,
            child_agent_id,
            prompt,
            max_steps.clamp(1, MAX_DELEGATE_STEPS),
            recall_query,
            recall_k,
            !nested,
            extra_cancel,
            model,
        ))
        .await;
        let budget_refunded =
            cleanup_spawned_child(&sup_ctx, actor_uid, parent_agent_id, child_agent_id).await;
        (ask_res, budget_refunded)
    });
    let (ask_res, budget_refunded) = sup_handle.await.map_err(|e| {
        proto_err(
            ErrorCode::Internal,
            format!("delegate supervisor failed: {e}"),
        )
    })?;
    drop(sup_cancel);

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

pub(crate) struct DelegateSwarmRequest {
    pub(crate) parent_agent_id: AgentId,
    pub(crate) cap_id: Option<CapId>,
    pub(crate) swarm_id: Option<SwarmId>,
    pub(crate) workers_can_read: bool,
    pub(crate) tasks: Vec<SwarmTaskSpec>,
    pub(crate) ttl_secs: u64,
    pub(crate) nested: bool,
    pub(crate) parent_turn_token: Option<CancellationToken>,
    pub(crate) already_rate_charged: bool,
}

pub(crate) async fn cleanup_spawned_child_locked(
    ctx: &DaemonCtx,
    actor_uid: u32,
    parent_id: AgentId,
    child_id: AgentId,
) -> u64 {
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
                "reason": "delegate_completed",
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

pub(crate) async fn cleanup_spawned_child(
    ctx: &DaemonCtx,
    actor_uid: u32,
    parent_id: AgentId,
    child_id: AgentId,
) -> u64 {
    let _mutation = ctx.mutation_lock.lock().await;
    cleanup_spawned_child_locked(ctx, actor_uid, parent_id, child_id).await
}

pub(crate) fn handle_delegate_swarm(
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
            already_rate_charged,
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

            let admitted = (|| -> Result<(_, _, _, _, _, _), ProtocolError> {
                let mut k = lock_kernel(&ctx.kernel)?;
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
                let (del_cap, del_tok, rate_cap_ids) = if let Some(cid) = cap_id {
                    let (c, t) = k
                        .verify_agent_cap(parent_agent_id, cid, now)
                        .map_err(map_kernel_err)?;
                    let ids = vec![c.cap_id];
                    (c, t, ids)
                } else {
                    let (resolved, c, toks) = k
                        .resolve_tool_cap_with_approval(
                            parent_agent_id,
                            "delegate_swarm",
                            &json!({
                                "task_count": tasks.len() as u64,
                                "max_task_budget": max_task_budget,
                            }),
                            now,
                        )
                        .map_err(map_kernel_err)?;
                    let primary_tok = resolved
                        .watched_cap_ids
                        .iter()
                        .position(|id| *id == resolved.cap_id)
                        .and_then(|idx| toks.get(idx).cloned())
                        .or_else(|| toks.into_iter().next())
                        .ok_or_else(|| map_kernel_err(KernelError::CapNotFound(resolved.cap_id)))?;
                    (c, primary_tok, resolved.watched_cap_ids)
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
                if !already_rate_charged {
                    k.check_and_record_rate_limits(&rate_cap_ids, now)
                        .map_err(map_kernel_err)?;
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
                    let matching_board_caps: Vec<CapabilityRecord> = k
                        .active_caps_for_agent(parent_agent_id, now)
                        .into_iter()
                        .filter(|cap| {
                            matches!(&cap.scope, CapabilityScope::BoardAccess {
                            swarm_id: cs,
                            can_read,
                            can_post,
                        } if *cs == sid && *can_post && (!workers_can_read || *can_read))
                        })
                        .collect();
                    if matching_board_caps.is_empty() {
                        return Err(proto_err(
                            ErrorCode::CapabilityDenied,
                            format!(
                                "parent lacks active BoardAccess (can_post=true, can_read>={workers_can_read}) on swarm {sid}"
                            ),
                        ));
                    }
                    let board_require_approval =
                        matching_board_caps.iter().any(|c| c.require_approval);
                    // All DelegateSwarm workers run with turn_permit = None; fail closed
                    // regardless of whether DelegateSwarm was invoked top-level or nested.
                    if board_require_approval {
                        return Err(proto_err(
                            ErrorCode::CapabilityDenied,
                            format!(
                                "DelegateSwarm cannot inherit approval-gated BoardAccess on swarm {sid}"
                            ),
                        ));
                    }
                    let chosen_id = matching_board_caps
                        .iter()
                        .find(|c| c.require_approval)
                        .unwrap_or(&matching_board_caps[0])
                        .cap_id;
                    let board_rpm = matching_board_caps.iter().fold(None, |acc, c| {
                        aether_kernel::cap::tightest_rate_limit(acc, c.max_calls_per_minute)
                    });
                    let (mut bcap, btok) = k
                        .verify_agent_cap(parent_agent_id, chosen_id, now)
                        .map_err(map_kernel_err)?;
                    bcap.require_approval = board_require_approval;
                    bcap.max_calls_per_minute = board_rpm;
                    Some((sid, bcap, btok))
                } else {
                    None
                };

                Ok((
                    del_tok,
                    board_opt,
                    parent.name.clone(),
                    parent.max_context_tokens,
                    parent.priority,
                    parent.model.clone(),
                ))
            })();
            let (del_tok, board_cap_opt, parent_name, parent_max_ctx, parent_prio, parent_model) =
                match admitted {
                    Ok(v) => v,
                    Err(pe) => {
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
                };

            let mut spawn_err: Option<ProtocolError> = None;
            for (idx, (task, bounds)) in tasks.into_iter().zip(canon_bounds_list).enumerate() {
                if let Some(m) = task.model.as_deref() {
                    if let Err(e) = aether_kernel::cap::validate_model_name(m) {
                        spawn_err = Some(map_kernel_err(e));
                        break;
                    }
                }
                let worker_name = task
                    .name
                    .clone()
                    .unwrap_or_else(|| format!("{parent_name}-swarm-{idx}"));
                let worker_model = task.model.clone().or_else(|| parent_model.clone());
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
                        require_approval: false,
                        model: worker_model,
                        max_calls_per_minute: None,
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
                        require_approval: parent_board_cap.require_approval,
                        max_calls_per_minute: parent_board_cap.max_calls_per_minute,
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
                // Roll back any workers already spawned while holding ctx.mutation_lock
                // (use cleanup_spawned_child_locked to avoid reentrant self-deadlock).
                let to_clean: Vec<AgentId> = spawned.iter().map(|w| w.child_id).collect();
                for cid in to_clean {
                    let _ =
                        cleanup_spawned_child_locked(ctx, actor_uid, parent_agent_id, cid).await;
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
                        w.spec.model,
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
