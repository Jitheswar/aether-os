use std::sync::atomic::Ordering;
use std::sync::Arc;

use aether_kernel::infer::ModelChoice;
use aether_kernel::sched::is_quiescent;
use aether_kernel::KernelError;
use aether_proto::{AgentId, AgentRole, AgentState, ErrorCode, ProtocolError, ResponsePayload};
use serde_json::json;

use crate::audit::AuditQueryParams;

use super::protocol::{audit_critical, lock_kernel, map_kernel_err, proto_err};
use super::{read_now_ms, DaemonCtx};

pub(crate) const DEFAULT_AUDIT_QUERY_LIMIT: usize = 100;
pub(crate) const MAX_AUDIT_QUERY_LIMIT: usize = 1_000;
pub(crate) const MAX_AUDIT_EVENT_TYPE_LEN: usize = 128;

/// Handles `SyscallRequest::ProviderList`.
pub(crate) fn handle_provider_list(ctx: &Arc<DaemonCtx>) -> Result<ResponsePayload, ProtocolError> {
    Ok(ResponsePayload::ProviderList(
        ctx.provider_registry.list_profiles(),
    ))
}

/// Handles `SyscallRequest::AgentTopUpBudget`.
///
/// Only quiescent (`Ready`, `Paused`, `Interrupted`, `Preempted`) root `Elephant`
/// agents may receive budget top-ups. Persists to `state.db` before committing in
/// `Kernel` under `ctx.mutation_lock`.
pub(crate) async fn handle_agent_top_up_budget(
    ctx: &Arc<DaemonCtx>,
    actor_uid: u32,
    agent_id: AgentId,
    add_tokens: u64,
    resume_if_preempted: bool,
) -> Result<ResponsePayload, ProtocolError> {
    if add_tokens == 0 {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            "add_tokens must be >= 1",
        ));
    }

    let _mut = ctx.mutation_lock.lock().await;
    let now = read_now_ms(ctx, actor_uid);

    let resumed = {
        let k = lock_kernel(&ctx.kernel)?;
        let agent = k
            .get_agent(agent_id)
            .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(agent_id)))?;
        if agent.role != AgentRole::Elephant {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "AgentTopUpBudget is only permitted for Elephant agents",
            ));
        }
        if agent.parent_id.is_some() {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "AgentTopUpBudget is only permitted for root agents",
            ));
        }
        if !is_quiescent(agent.state) {
            return Err(map_kernel_err(KernelError::AgentNotReady {
                agent_id,
                state: agent.state,
            }));
        }
        let new_total = agent
            .token_budget_total
            .checked_add(add_tokens)
            .ok_or_else(|| {
                proto_err(
                    ErrorCode::InvalidRequest,
                    "token_budget_total overflow on top-up",
                )
            })?;
        if i64::try_from(new_total).is_err() {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "token_budget_total exceeds signed 64-bit limit on top-up",
            ));
        }
        resume_if_preempted && agent.state == AgentState::Preempted
    };

    let st = ctx.state.clone();
    tokio::task::spawn_blocking(move || {
        st.persist_budget_top_up(agent_id, add_tokens, resumed, now)
    })
    .await
    .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
    .map_err(map_kernel_err)?;

    let (agent, actual_resumed) = lock_kernel(&ctx.kernel)?
        .top_up_budget(agent_id, add_tokens, resume_if_preempted, now)
        .map_err(map_kernel_err)?;

    ctx.metrics
        .budget_topups_total
        .fetch_add(1, Ordering::Relaxed);
    if actual_resumed {
        ctx.trigger_wake.notify_one();
    }

    audit_critical(
        ctx,
        actor_uid,
        Some(agent_id),
        "AgentBudgetToppedUp",
        json!({
            "added_tokens": add_tokens,
            "new_total": agent.token_budget_total,
            "resumed": actual_resumed,
        }),
    )
    .await?;

    Ok(ResponsePayload::AgentBudgetToppedUp {
        agent,
        added_tokens: add_tokens,
        resumed: actual_resumed,
    })
}

/// Handles `SyscallRequest::AgentSetModel`.
///
/// Whether the agent may use the model is checked with every question, as for a model that it was
/// created with.
pub(crate) async fn handle_agent_set_model(
    ctx: &DaemonCtx,
    actor_uid: u32,
    agent_id: AgentId,
    asked: ModelChoice,
) -> Result<ResponsePayload, ProtocolError> {
    let _mut = ctx.mutation_lock.lock().await;
    let now = read_now_ms(ctx, actor_uid);
    let choice = lock_kernel(&ctx.kernel)?
        .prepare_set_model(agent_id, asked)
        .map_err(map_kernel_err)?;
    ctx.provider_registry
        .resolve(&choice)
        .map_err(map_kernel_err)?;

    let st = ctx.state.clone();
    let saved = choice.clone();
    tokio::task::spawn_blocking(move || st.persist_agent_model(agent_id, &saved, now))
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
        .map_err(map_kernel_err)?;

    let agent = lock_kernel(&ctx.kernel)?
        .commit_set_model(agent_id, choice, now)
        .map_err(map_kernel_err)?;

    audit_critical(
        ctx,
        actor_uid,
        Some(agent_id),
        "AgentModelSet",
        json!({ "model": agent.model, "effort": agent.effort }),
    )
    .await?;
    Ok(ResponsePayload::AgentUpdated(agent))
}

/// Handles `SyscallRequest::AuditQuery`.
///
/// All parameter validation runs BEFORE invoking `AuditActor` so invalid input
/// returns `ErrorCode::InvalidRequest` instead of `ErrorCode::Internal`.
pub(crate) async fn handle_audit_query(
    ctx: &Arc<DaemonCtx>,
    agent_id: Option<AgentId>,
    event_type: Option<String>,
    since_ms: Option<i64>,
    until_ms: Option<i64>,
    after_seq: Option<i64>,
    limit: Option<usize>,
) -> Result<ResponsePayload, ProtocolError> {
    let eff_limit = limit.unwrap_or(DEFAULT_AUDIT_QUERY_LIMIT);
    if eff_limit > MAX_AUDIT_QUERY_LIMIT {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            format!("limit {eff_limit} exceeds MAX_AUDIT_QUERY_LIMIT={MAX_AUDIT_QUERY_LIMIT}"),
        ));
    }
    if let Some(seq) = after_seq {
        if seq < 0 {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "after_seq must be >= 0",
            ));
        }
    }
    if let Some(s) = since_ms {
        if s < 0 {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "since_ms must be >= 0",
            ));
        }
    }
    if let Some(u) = until_ms {
        if u < 0 {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "until_ms must be >= 0",
            ));
        }
    }
    if let (Some(s), Some(u)) = (since_ms, until_ms) {
        if s > u {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "since_ms must be <= until_ms",
            ));
        }
    }
    if let Some(ref et) = event_type {
        if et.trim().is_empty() || et.len() > MAX_AUDIT_EVENT_TYPE_LEN {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                format!("event_type must be non-empty and <= {MAX_AUDIT_EVENT_TYPE_LEN} bytes"),
            ));
        }
    }

    if eff_limit == 0 {
        return Ok(ResponsePayload::AuditQueryResult {
            entries: Vec::new(),
            truncated: false,
            last_seq: None,
        });
    }

    ctx.audit
        .flush()
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, format!("audit flush failed: {e}")))?;

    let (entries, truncated, last_seq) = ctx
        .audit
        .query_events(AuditQueryParams {
            agent_id,
            event_type,
            since_ms,
            until_ms,
            after_seq,
            limit: eff_limit,
        })
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?;

    Ok(ResponsePayload::AuditQueryResult {
        entries,
        truncated,
        last_seq,
    })
}

/// Handles `SyscallRequest::AgentPrune`.
///
/// `dry_run: true` executes inside a read-only `BEGIN DEFERRED` snapshot with zero
/// DB/RAM/metric/audit mutations. `dry_run: false` commits DB + RAM cleanup under
/// `ctx.mutation_lock`, then releases `ctx.mutation_lock` before best-effort
/// `semfs.db` purging and critical audit logging.
pub(crate) async fn handle_agent_prune(
    ctx: &Arc<DaemonCtx>,
    actor_uid: u32,
    older_than_ms: Option<i64>,
    dry_run: bool,
) -> Result<ResponsePayload, ProtocolError> {
    if let Some(ms) = older_than_ms {
        if ms < 0 {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "older_than_ms must be >= 0",
            ));
        }
    }

    if dry_run {
        let now = read_now_ms(ctx, actor_uid);
        let st = ctx.state.clone();
        let res = tokio::task::spawn_blocking(move || {
            st.prune_terminated_agents(older_than_ms, true, now)
        })
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
        .map_err(map_kernel_err)?;
        return Ok(ResponsePayload::AgentsPruned(res));
    }

    let (res, now) = {
        let _mut = ctx.mutation_lock.lock().await;
        let now = read_now_ms(ctx, actor_uid);

        let st = ctx.state.clone();
        let res = tokio::task::spawn_blocking(move || {
            st.prune_terminated_agents(older_than_ms, false, now)
        })
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
        .map_err(map_kernel_err)?;

        if !res.pruned_agents.is_empty() {
            {
                let mut k = lock_kernel(&ctx.kernel)?;
                k.prune_agents(&res.pruned_agents, now);
            }
            ctx.metrics
                .agents_pruned_total
                .fetch_add(res.pruned_agents.len() as u64, Ordering::Relaxed);
        }
        (res, now)
    };

    if !res.pruned_agents.is_empty() {
        let semfs = ctx.semfs.clone();
        let pruned_ids = res.pruned_agents.clone();
        let _ = tokio::task::spawn_blocking(move || {
            for aid in pruned_ids {
                if let Err(e) = semfs.delete_vcm_for_agent(aid) {
                    tracing::warn!(agent_id = %aid, error = %e, "post-prune semfs cleanup failed");
                }
            }
        })
        .await;

        audit_critical(
            ctx,
            actor_uid,
            None,
            "AgentsPruned",
            json!({
                "pruned_count": res.pruned_agents.len(),
                "skipped_count": res.skipped_agents.len(),
                "deleted_caps": res.deleted_caps,
                "deleted_pages": res.deleted_pages,
                "deleted_checkpoints": res.deleted_checkpoints,
                "deleted_approvals": res.deleted_approvals,
                "deleted_triggers": res.deleted_triggers,
                "deleted_swarm_members": res.deleted_swarm_members,
                "timestamp_ms": now,
            }),
        )
        .await?;
    }

    Ok(ResponsePayload::AgentsPruned(res))
}
