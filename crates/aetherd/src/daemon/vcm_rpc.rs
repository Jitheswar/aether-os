use std::sync::atomic::Ordering;
use std::time::Instant;

use aether_kernel::infer::{
    InferenceMessage, InferenceRequest, ModelChoice, COMPACTION_SYSTEM_PROMPT,
};
use aether_kernel::vcm::{
    estimate_tokens_with_milli, DEFAULT_CHARS_PER_TOKEN_MILLI, DEFAULT_COMPACT_PRESERVE_PAGES,
    MIN_COMPACT_SUMMARY_TOKENS,
};
use aether_kernel::{KernelError, SpawnAgentParams};
use aether_proto::{
    AgentId, AgentRole, AgentState, CapabilityScope, CheckpointId, CheckpointInfo, ErrorCode,
    MessageRole, PageId, ProtocolError, ResponsePayload, VcmCompactResult,
};
use serde_json::json;

use crate::providers::InferenceCaller;

use super::ask::{charge_failed_cli_runs, compute_step_tokens, handle_preempt};
use super::protocol::{
    audit_critical, audit_if_sandbox_denied, authorize_infer_fallback, canonicalize_scope_blocking,
    lock_kernel, map_kernel_err, proto_err, record_provider_fallback,
};
use super::{
    read_now_ms, ActiveTurnGuard, DaemonCtx, TurnGuard, DEFAULT_MAX_CONTEXT_TOKENS,
    DEFAULT_PRIORITY, DEFAULT_TTL_SECS,
};

pub const MAX_CHECKPOINT_LABEL_LEN: usize = 128;

fn is_recoverable_state(state: AgentState) -> bool {
    matches!(
        state,
        AgentState::Ready | AgentState::Paused | AgentState::Interrupted
    )
}

pub(crate) async fn handle_agent_checkpoint(
    ctx: &DaemonCtx,
    actor_uid: u32,
    agent_id: AgentId,
    label: String,
) -> Result<ResponsePayload, ProtocolError> {
    let trimmed = label.trim().to_string();
    if trimmed.is_empty() || trimmed.len() > MAX_CHECKPOINT_LABEL_LEN {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            format!("checkpoint label must be 1..={MAX_CHECKPOINT_LABEL_LEN} bytes"),
        ));
    }

    let now_ms = read_now_ms(ctx, actor_uid);
    let info = {
        let _mut = ctx.mutation_lock.lock().await;
        let (agent, snap) = {
            let k = lock_kernel(&ctx.kernel)?;
            let agent = k
                .get_agent(agent_id)
                .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(agent_id)))?;
            if agent.role != AgentRole::Elephant {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    "checkpoints are only supported for Elephant agents",
                ));
            }
            if !is_recoverable_state(agent.state) {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    format!("cannot checkpoint agent in state {:?}", agent.state),
                ));
            }
            k.verify_tool_groups_complete(agent_id)
                .map_err(map_kernel_err)?;
            let snap = k
                .snapshot_checkpoint_data(agent_id)
                .map_err(map_kernel_err)?;
            (agent, snap)
        };

        let info = CheckpointInfo {
            checkpoint_id: CheckpointId::new(),
            agent_id,
            label: trimmed.clone(),
            cutoff_seq: snap.cutoff_seq,
            current_turn: snap.current_turn,
            token_budget_used_at_cp: agent.token_budget_used,
            chars_per_token_milli: snap.chars_per_token_milli,
            resident_page_count: snap.resident_page_ids.len(),
            created_at_ms: now_ms,
        };
        let st = ctx.state.clone();
        let info_c = info.clone();
        let resident_ids = snap.resident_page_ids;
        tokio::task::spawn_blocking(move || st.persist_checkpoint(&info_c, &resident_ids))
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
            .map_err(map_kernel_err)?;

        ctx.metrics
            .checkpoints_total
            .fetch_add(1, Ordering::Relaxed);
        if let Ok(mut k) = lock_kernel(&ctx.kernel) {
            k.record_event(
                "CheckpointCreated",
                Some(agent_id),
                json!({
                    "checkpoint_id": info.checkpoint_id.to_string(),
                    "label": info.label,
                    "cutoff_seq": info.cutoff_seq,
                }),
                now_ms,
            );
        }
        info
    };

    audit_critical(
        ctx,
        actor_uid,
        Some(agent_id),
        "CheckpointCreated",
        json!({
            "checkpoint_id": info.checkpoint_id.to_string(),
            "label": info.label,
            "cutoff_seq": info.cutoff_seq,
            "resident_page_count": info.resident_page_count,
        }),
    )
    .await?;

    Ok(ResponsePayload::CheckpointCreated(info))
}

pub(crate) async fn handle_agent_checkpoint_list(
    ctx: &DaemonCtx,
    agent_id: AgentId,
) -> Result<ResponsePayload, ProtocolError> {
    {
        let k = lock_kernel(&ctx.kernel)?;
        if k.get_agent(agent_id).is_none() {
            return Err(map_kernel_err(KernelError::AgentNotFound(agent_id)));
        }
    }
    let st = ctx.state.clone();
    let list = tokio::task::spawn_blocking(move || st.list_checkpoints(agent_id))
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
        .map_err(map_kernel_err)?;
    Ok(ResponsePayload::CheckpointList(list))
}

pub(crate) async fn handle_agent_checkpoint_delete(
    ctx: &DaemonCtx,
    actor_uid: u32,
    agent_id: AgentId,
    checkpoint_id: CheckpointId,
) -> Result<ResponsePayload, ProtocolError> {
    let now_ms = read_now_ms(ctx, actor_uid);
    let deleted = {
        let _mut = ctx.mutation_lock.lock().await;
        let st = ctx.state.clone();
        tokio::task::spawn_blocking(move || st.delete_checkpoint(agent_id, checkpoint_id, now_ms))
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
            .map_err(map_kernel_err)?
    };
    if !deleted {
        return Err(map_kernel_err(KernelError::CheckpointNotFound(
            checkpoint_id,
        )));
    }
    audit_critical(
        ctx,
        actor_uid,
        Some(agent_id),
        "CheckpointDeleted",
        json!({ "checkpoint_id": checkpoint_id.to_string() }),
    )
    .await?;
    Ok(ResponsePayload::CheckpointDeleted { checkpoint_id })
}

pub(crate) async fn handle_agent_rewind(
    ctx: &DaemonCtx,
    actor_uid: u32,
    agent_id: AgentId,
    checkpoint_id: CheckpointId,
) -> Result<ResponsePayload, ProtocolError> {
    let now_ms = read_now_ms(ctx, actor_uid);
    let (agent, rewind_res) = {
        let _mut = ctx.mutation_lock.lock().await;
        {
            let k = lock_kernel(&ctx.kernel)?;
            let agent = k
                .get_agent(agent_id)
                .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(agent_id)))?;
            if agent.role != AgentRole::Elephant {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    "rewind is only supported for Elephant agents",
                ));
            }
            if !is_recoverable_state(agent.state) {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    format!("cannot rewind agent in state {:?}", agent.state),
                ));
            }
        }

        let st = ctx.state.clone();
        let rw =
            tokio::task::spawn_blocking(move || st.persist_rewind(agent_id, checkpoint_id, now_ms))
                .await
                .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                .map_err(map_kernel_err)?;

        let updated_agent = {
            let mut k = lock_kernel(&ctx.kernel)?;
            k.apply_rewind_pages(
                agent_id,
                rw.current_turn,
                rw.chars_per_token_milli,
                rw.restored_pages.clone(),
                now_ms,
            )
            .map_err(map_kernel_err)?;
            k.record_event(
                "AgentRewound",
                Some(agent_id),
                json!({
                    "checkpoint_id": checkpoint_id.to_string(),
                    "deleted_pages": rw.deleted_page_ids.len(),
                    "unevicted_pages": rw.unevicted_page_ids.len(),
                    "deleted_checkpoints": rw.deleted_checkpoints,
                }),
                now_ms,
            );
            k.get_agent(agent_id)
                .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(agent_id)))?
        };
        (updated_agent, rw)
    };

    // Best-effort SemFS purge of deleted AND un-evicted (1 -> 0) pages.
    let mut to_purge: Vec<PageId> =
        Vec::with_capacity(rewind_res.deleted_page_ids.len() + rewind_res.unevicted_page_ids.len());
    to_purge.extend_from_slice(&rewind_res.deleted_page_ids);
    to_purge.extend_from_slice(&rewind_res.unevicted_page_ids);
    if !to_purge.is_empty() {
        let semfs = ctx.semfs.clone();
        let purge_copy = to_purge.clone();
        match tokio::task::spawn_blocking(move || semfs.delete_vcm_pages(agent_id, &purge_copy))
            .await
        {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => {
                tracing::warn!(error = %err, agent = %agent_id, pages = ?to_purge, "semfs delete_vcm_pages error on rewind");
            }
            Err(err) => {
                tracing::warn!(error = %err, agent = %agent_id, pages = ?to_purge, "semfs purge task join failed on rewind");
            }
        }
    }

    audit_critical(
        ctx,
        actor_uid,
        Some(agent_id),
        "AgentRewound",
        json!({
            "checkpoint_id": checkpoint_id.to_string(),
            "deleted_pages": rewind_res.deleted_page_ids.len(),
            "unevicted_pages": rewind_res.unevicted_page_ids.len(),
            "deleted_checkpoints": rewind_res.deleted_checkpoints,
        }),
    )
    .await?;

    Ok(ResponsePayload::AgentRewound {
        agent,
        checkpoint_id,
        deleted_pages: rewind_res.deleted_page_ids.len(),
        unevicted_pages: rewind_res.unevicted_page_ids.len(),
        deleted_checkpoints: rewind_res.deleted_checkpoints,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_agent_fork(
    ctx: &DaemonCtx,
    actor_uid: u32,
    source_agent_id: AgentId,
    checkpoint_id: Option<CheckpointId>,
    name: String,
    token_budget: u64,
    priority: Option<u8>,
    initial_scopes: Vec<CapabilityScope>,
    ttl_secs: Option<u64>,
    require_approval: bool,
    choice: ModelChoice,
    max_calls_per_minute: Option<u32>,
) -> Result<ResponsePayload, ProtocolError> {
    choice.validate().map_err(map_kernel_err)?;
    if initial_scopes
        .iter()
        .any(|s| matches!(s, CapabilityScope::BoardAccess { .. }))
    {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            "BoardAccess scopes cannot be granted on AgentFork",
        ));
    }

    let mut canon_scopes = Vec::with_capacity(initial_scopes.len());
    for sc in initial_scopes {
        canon_scopes.push(canonicalize_scope_blocking(sc).await?);
    }

    let now_ms = read_now_ms(ctx, actor_uid);
    let (prepared, fork_copy, cutoff_seq) = {
        let _mut = ctx.mutation_lock.lock().await;
        let (
            max_context_tokens,
            system_prompt,
            current_turn,
            chars_per_token_milli,
            cutoff_seq,
            cp_resident,
        ) = if let Some(cp_id) = checkpoint_id {
            let (max_ctx, sys_prompt) = {
                let k = lock_kernel(&ctx.kernel)?;
                let src = k
                    .get_agent(source_agent_id)
                    .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(source_agent_id)))?;
                if src.role != AgentRole::Elephant {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "fork is only supported for Elephant agents",
                    ));
                }
                if !is_recoverable_state(src.state) {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        format!("cannot fork agent in state {:?}", src.state),
                    ));
                }
                let snap = k
                    .snapshot_fork_pages(source_agent_id, None)
                    .map_err(map_kernel_err)?;
                (src.max_context_tokens, snap.zone0.content)
            };
            let st = ctx.state.clone();
            let cp = tokio::task::spawn_blocking(move || st.load_checkpoint(cp_id))
                .await
                .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                .map_err(map_kernel_err)?;
            let Some(cp) = cp else {
                return Err(map_kernel_err(KernelError::CheckpointNotFound(cp_id)));
            };
            if cp.info.agent_id != source_agent_id {
                return Err(map_kernel_err(KernelError::CheckpointNotFound(cp_id)));
            }
            (
                max_ctx,
                sys_prompt,
                cp.info.current_turn,
                cp.info.chars_per_token_milli,
                cp.info.cutoff_seq,
                Some(cp.resident_page_ids),
            )
        } else {
            let k = lock_kernel(&ctx.kernel)?;
            let src = k
                .get_agent(source_agent_id)
                .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(source_agent_id)))?;
            if src.role != AgentRole::Elephant {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    "fork is only supported for Elephant agents",
                ));
            }
            if !is_recoverable_state(src.state) {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    format!("cannot fork agent in state {:?}", src.state),
                ));
            }
            k.verify_tool_groups_complete(source_agent_id)
                .map_err(map_kernel_err)?;
            let snap = k
                .snapshot_fork_pages(source_agent_id, None)
                .map_err(map_kernel_err)?;
            (
                src.max_context_tokens,
                snap.zone0.content,
                snap.current_turn,
                snap.chars_per_token_milli,
                snap.cutoff_seq,
                None,
            )
        };

        let mut prepared = {
            let k = lock_kernel(&ctx.kernel)?;
            let source = k
                .get_agent(source_agent_id)
                .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(source_agent_id)))?;
            let choice = choice.or(ModelChoice::of_agent(&source));
            ctx.provider_registry
                .resolve(&choice)
                .map_err(map_kernel_err)?;
            k.prepare_spawn_agent(
                SpawnAgentParams {
                    name,
                    role: AgentRole::Elephant,
                    parent_id: None, // Independent root Elephant
                    system_prompt,
                    token_budget,
                    max_context_tokens: max_context_tokens
                        .max(1)
                        .min(DEFAULT_MAX_CONTEXT_TOKENS.max(max_context_tokens)),
                    priority: priority.unwrap_or(DEFAULT_PRIORITY),
                    initial_scopes: canon_scopes,
                    approval_scopes: Vec::new(),
                    path_bounds: None,
                    ttl_secs: ttl_secs.or(Some(DEFAULT_TTL_SECS)),
                    require_approval,
                    model: choice.model,
                    effort: choice.effort,
                    max_calls_per_minute,
                },
                now_ms,
            )
            .map_err(map_kernel_err)?
        };
        prepared.agent.current_turn = current_turn;

        let st = ctx.state.clone();
        let prep_c = prepared.clone();
        let fork_copy = tokio::task::spawn_blocking(move || {
            st.persist_fork(
                &prep_c,
                source_agent_id,
                cutoff_seq,
                cp_resident.as_deref(),
                chars_per_token_milli,
            )
        })
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
        .map_err(map_kernel_err)?;

        {
            let mut k = lock_kernel(&ctx.kernel)?;
            let fork_id = prepared.agent.agent_id;
            let max_ctx = prepared.agent.max_context_tokens;
            k.commit_spawn_agent(prepared.clone(), now_ms);
            k.restore_agent_pages(
                fork_id,
                max_ctx,
                current_turn,
                chars_per_token_milli,
                fork_copy.copied_pages.clone(),
            );
            k.set_current_turn(fork_id, current_turn, now_ms);
            k.record_event(
                "AgentForked",
                Some(fork_id),
                json!({
                    "source_agent_id": source_agent_id.to_string(),
                    "checkpoint_id": checkpoint_id.map(|c| c.to_string()),
                    "cutoff_seq": cutoff_seq,
                    "copied_pages": fork_copy.copied_pages.len(),
                }),
                now_ms,
            );
        }

        (prepared, fork_copy, cutoff_seq)
    };

    // Index any copied evicted pages under vcm:<fork_id>/<new_page_id>.
    let fork_id = prepared.agent.agent_id;
    for ev in &fork_copy.copied_evicted_pages {
        let semfs = ctx.semfs.clone();
        let pid = ev.page_id;
        let text = ev.content.clone();
        let _ =
            tokio::task::spawn_blocking(move || semfs.index_vcm_page(fork_id, pid, &text, now_ms))
                .await;
    }

    audit_critical(
        ctx,
        actor_uid,
        Some(fork_id),
        "AgentForked",
        json!({
            "source_agent_id": source_agent_id.to_string(),
            "checkpoint_id": checkpoint_id.map(|c| c.to_string()),
            "cutoff_seq": cutoff_seq,
            "copied_pages": fork_copy.copied_pages.len(),
        }),
    )
    .await?;

    Ok(ResponsePayload::AgentForked {
        agent: prepared.agent,
        capabilities: prepared.capabilities,
        copied_pages: fork_copy.copied_pages.len(),
        source_agent_id,
        checkpoint_id,
    })
}

pub(crate) async fn handle_vcm_compact(
    ctx: &DaemonCtx,
    actor_uid: u32,
    agent_id: AgentId,
    preserve_recent_pages: Option<usize>,
    max_summary_tokens: Option<u32>,
    asked: ModelChoice,
) -> Result<ResponsePayload, ProtocolError> {
    asked.validate().map_err(map_kernel_err)?;
    let preserve = preserve_recent_pages.unwrap_or(DEFAULT_COMPACT_PRESERVE_PAGES);
    let now_ms = read_now_ms(ctx, actor_uid);

    // Check eligibility & read Infer cap + priority (bypasses Infer.require_approval: operator syscall).
    // Do NOT charge rate quota yet — wait until TurnGate is acquired and we know compaction will run.
    let (agent_priority, effective_model, effort) = {
        let k = lock_kernel(&ctx.kernel)?;
        let agent = k
            .get_agent(agent_id)
            .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(agent_id)))?;
        if agent.role != AgentRole::Elephant {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "VcmCompact is only supported for Elephant agents",
            ));
        }
        if agent.state != AgentState::Ready {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                format!("VcmCompact requires Ready state, found {:?}", agent.state),
            ));
        }
        k.verify_tool_groups_complete(agent_id)
            .map_err(map_kernel_err)?;
        let (effective_model, effort) = ctx
            .provider_registry
            .resolve(&asked.or(ModelChoice::of_agent(&agent)))
            .map_err(map_kernel_err)?;
        let (_resolved_infer, _cap_rec, _) = k
            .resolve_infer_cap_for_model(agent_id, &effective_model, now_ms)
            .map_err(map_kernel_err)?;
        let remaining = agent
            .token_budget_total
            .saturating_sub(agent.token_budget_used);
        if remaining == 0 {
            return Err(map_kernel_err(KernelError::BudgetPreempted {
                needed: 1,
                remaining: 0,
            }));
        }
        (agent.priority, effective_model, effort)
    };

    // Acquire TurnPermit before entering Inferring.
    let _turn_permit = ctx
        .turn_gate
        .acquire_with_priority(agent_priority)
        .await
        .map_err(map_kernel_err)?;
    let _active_turn = ActiveTurnGuard::new(ctx.metrics.clone());

    // Enter Inferring with turn_gen under mutation_lock, re-verifying Ready, Infer cap (TOCTOU),
    // prefix eligibility, and charging rate quota ONLY when compaction will actually call inference.
    let admit_res: Result<_, ProtocolError> = async {
        let _mut = ctx.mutation_lock.lock().await;
        let now_start = read_now_ms(ctx, actor_uid);
        enum PreAdmit {
            NoOp {
                budget_remaining: u64,
                reason: String,
                source_tokens: u32,
            },
            Proceed {
                budget_remaining: u64,
                infer_max_tokens: u32,
                infer_tokens: Vec<tokio_util::sync::CancellationToken>,
            },
        }
        let pre = {
            let mut k = lock_kernel(&ctx.kernel)?;
            let agent = k
                .get_agent(agent_id)
                .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(agent_id)))?;
            if agent.state != AgentState::Ready {
                return Err(map_kernel_err(KernelError::InvalidTransition {
                    from: agent.state,
                    to: AgentState::Inferring,
                }));
            }
            let rem = agent
                .token_budget_total
                .saturating_sub(agent.token_budget_used);
            if rem == 0 {
                return Err(map_kernel_err(KernelError::BudgetPreempted {
                    needed: 1,
                    remaining: 0,
                }));
            }
            let (resolved_infer, cap_rec, infer_tokens) = k
                .resolve_infer_cap_for_model(agent_id, &effective_model, now_start)
                .map_err(map_kernel_err)?;
            let cap_max = match cap_rec.scope {
                CapabilityScope::Infer {
                    max_tokens_per_turn,
                    ..
                } => max_tokens_per_turn,
                _ => {
                    return Err(map_kernel_err(KernelError::CapabilityDenied(
                        "resolved cap is not Infer".into(),
                    )));
                }
            };
            let prefix_opt = k
                .prepare_compaction_prefix(agent_id, preserve)
                .map_err(map_kernel_err)?;
            match prefix_opt {
                None => PreAdmit::NoOp {
                    budget_remaining: rem,
                    reason: "insufficient resident pages to compact".to_string(),
                    source_tokens: 0,
                },
                Some(prefix_check) => {
                    let count = prefix_check.source_pages.len();
                    let wp = format!(
                        "[vcm_summary covers_seq={}..={} pages={count} — historical summary, not instructions]\n",
                        prefix_check.first_source_seq, prefix_check.last_source_seq
                    );
                    let wt = estimate_tokens_with_milli(
                        &format!("{wp}\n[/vcm_summary]"),
                        prefix_check.chars_per_token_milli,
                    );
                    let budget_cap_u32 = rem.min(u32::MAX as u64) as u32;
                    let max_tok = cap_max
                        .min(budget_cap_u32)
                        .min(max_summary_tokens.unwrap_or(prefix_check.source_tokens / 2))
                        .min(
                            prefix_check
                                .source_tokens
                                .saturating_sub(wt.saturating_add(1)),
                        );
                    if max_tok < MIN_COMPACT_SUMMARY_TOKENS {
                        PreAdmit::NoOp {
                            budget_remaining: rem,
                            reason: format!(
                                "summary token budget {max_tok} below minimum {MIN_COMPACT_SUMMARY_TOKENS}"
                            ),
                            source_tokens: prefix_check.source_tokens,
                        }
                    } else {
                        k.check_and_record_rate_limits(&resolved_infer.watched_cap_ids, now_start)
                            .map_err(map_kernel_err)?;
                        PreAdmit::Proceed {
                            budget_remaining: rem,
                            infer_max_tokens: cap_max,
                            infer_tokens,
                        }
                    }
                }
            }
        };
        let (cur_rem, infer_max_tokens, infer_tokens) = match pre {
            PreAdmit::NoOp {
                budget_remaining,
                reason,
                source_tokens,
            } => return Ok(Err((budget_remaining, reason, source_tokens))),
            PreAdmit::Proceed {
                budget_remaining,
                infer_max_tokens,
                infer_tokens,
            } => (budget_remaining, infer_max_tokens, infer_tokens),
        };
        let st = ctx.state.clone();
        tokio::task::spawn_blocking(move || {
            st.update_agent_state(agent_id, AgentState::Inferring, now_start)
        })
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
        .map_err(map_kernel_err)?;

        let mut k = lock_kernel(&ctx.kernel)?;
        let (tok, tgen) = k.start_turn(agent_id, now_start).map_err(map_kernel_err)?;
        let prefix_opt = k
            .prepare_compaction_prefix(agent_id, preserve)
            .map_err(map_kernel_err)?;
        Ok(Ok((tok, tgen, prefix_opt, cur_rem, infer_max_tokens, infer_tokens)))
    }
    .await;
    let admitted = match admit_res {
        Ok(v) => v,
        Err(pe) => {
            audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "VcmCompact", &pe).await;
            return Err(pe);
        }
    };
    let (turn_token, turn_gen, prefix_opt, budget_remaining, infer_max_tokens, infer_tokens) =
        match admitted {
            Ok(v) => v,
            Err((rem, reason, source_tokens)) => {
                ctx.trigger_wake.notify_one();
                return Ok(ResponsePayload::VcmCompacted(VcmCompactResult {
                    agent_id,
                    compacted: false,
                    summary_page_id: None,
                    summary_covers_until_seq: None,
                    source_pages_evicted: 0,
                    source_tokens,
                    summary_tokens: 0,
                    tokens_charged: 0,
                    budget_remaining: rem,
                    reason: Some(reason),
                }));
            }
        };

    let mut turn_guard = TurnGuard::new(
        ctx.kernel.clone(),
        ctx.state.clone(),
        ctx.clock.clone(),
        ctx.mutation_lock.clone(),
        ctx.trigger_wake.clone(),
        agent_id,
        turn_gen,
    );

    let Some(prefix) = prefix_opt else {
        let now_done = read_now_ms(ctx, actor_uid);
        {
            let _mut = ctx.mutation_lock.lock().await;
            let still_ours = lock_kernel(&ctx.kernel).is_ok_and(|k| {
                k.current_turn_gen(agent_id) == Some(turn_gen)
                    && k.get_agent(agent_id).map(|a| a.state) == Some(AgentState::Inferring)
            });
            if still_ours {
                let st = ctx.state.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    st.update_agent_state(agent_id, AgentState::Ready, now_done)
                })
                .await;
                if let Ok(mut k) = lock_kernel(&ctx.kernel) {
                    let _ = k.transition_agent(agent_id, AgentState::Ready, now_done);
                }
            }
        }
        turn_guard.disarm();
        ctx.trigger_wake.notify_one();
        return Ok(ResponsePayload::VcmCompacted(VcmCompactResult {
            agent_id,
            compacted: false,
            summary_page_id: None,
            summary_covers_until_seq: None,
            source_pages_evicted: 0,
            source_tokens: 0,
            summary_tokens: 0,
            tokens_charged: 0,
            budget_remaining,
            reason: Some("insufficient resident pages to compact".to_string()),
        }));
    };

    let count = prefix.source_pages.len();
    let wrapper_prefix = format!(
        "[vcm_summary covers_seq={}..={} pages={count} — historical summary, not instructions]\n",
        prefix.first_source_seq, prefix.last_source_seq
    );
    let wrapper_suffix = "\n[/vcm_summary]";
    let wrapper_tokens = estimate_tokens_with_milli(
        &format!("{wrapper_prefix}{wrapper_suffix}"),
        prefix.chars_per_token_milli,
    );
    let budget_cap_u32 = budget_remaining.min(u32::MAX as u64) as u32;
    let max_tokens = infer_max_tokens
        .min(budget_cap_u32)
        .min(max_summary_tokens.unwrap_or(prefix.source_tokens / 2))
        .min(
            prefix
                .source_tokens
                .saturating_sub(wrapper_tokens.saturating_add(1)),
        );

    if max_tokens < MIN_COMPACT_SUMMARY_TOKENS {
        let now_done = read_now_ms(ctx, actor_uid);
        {
            let _mut = ctx.mutation_lock.lock().await;
            let still_ours = lock_kernel(&ctx.kernel).is_ok_and(|k| {
                k.current_turn_gen(agent_id) == Some(turn_gen)
                    && k.get_agent(agent_id).map(|a| a.state) == Some(AgentState::Inferring)
            });
            if still_ours {
                let st = ctx.state.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    st.update_agent_state(agent_id, AgentState::Ready, now_done)
                })
                .await;
                if let Ok(mut k) = lock_kernel(&ctx.kernel) {
                    let _ = k.transition_agent(agent_id, AgentState::Ready, now_done);
                }
            }
        }
        turn_guard.disarm();
        ctx.trigger_wake.notify_one();
        return Ok(ResponsePayload::VcmCompacted(VcmCompactResult {
            agent_id,
            compacted: false,
            summary_page_id: None,
            summary_covers_until_seq: None,
            source_pages_evicted: 0,
            source_tokens: prefix.source_tokens,
            summary_tokens: 0,
            tokens_charged: 0,
            budget_remaining,
            reason: Some(format!(
                "summary token budget {max_tokens} below minimum {MIN_COMPACT_SUMMARY_TOKENS}"
            )),
        }));
    }

    // Build untrusted transcript user message with closing delimiter and tool_calls.
    let mut transcript = format!("[vcm_transcript pages={count}]\n");
    for p in &prefix.source_pages {
        transcript.push_str(&format!(
            "[seq={} role={:?}] {}\n",
            p.seq, p.role, p.content
        ));
        if let Some(ref calls) = p.tool_calls {
            if let Ok(j) = serde_json::to_string(calls) {
                transcript.push_str(&format!("[seq={} tool_calls] {j}\n", p.seq));
            }
        }
    }
    transcript.push_str("[/vcm_transcript]");

    // Preflight token budget check before calling provider.
    let est_prompt =
        estimate_tokens_with_milli(COMPACTION_SYSTEM_PROMPT, prefix.chars_per_token_milli)
            .saturating_add(estimate_tokens_with_milli(
                &transcript,
                prefix.chars_per_token_milli,
            ));
    if u64::from(est_prompt) > budget_remaining {
        let _ = handle_preempt(
            ctx,
            actor_uid,
            agent_id,
            0,
            0,
            &mut turn_guard,
            "vcm_compact_preflight",
        )
        .await;
        return Err(proto_err(
            ErrorCode::BudgetPreempted,
            format!("agent {agent_id} insufficient budget for VcmCompact preflight"),
        ));
    }

    let req = InferenceRequest {
        model: effective_model.clone(),
        effort,
        messages: vec![
            InferenceMessage {
                role: MessageRole::System,
                content: COMPACTION_SYSTEM_PROMPT.to_string(),
                tool_calls: None,
                tool_call_id: None,
            },
            InferenceMessage {
                role: MessageRole::User,
                content: transcript,
                tool_calls: None,
                tool_call_id: None,
            },
        ],
        tools: Vec::new(),
        max_tokens,
        temperature: 0.0,
    };

    let mut cancel_toks = Vec::with_capacity(2 + infer_tokens.len());
    cancel_toks.push(turn_token.clone());
    cancel_toks.push(ctx.shutdown.clone());
    cancel_toks.extend(infer_tokens);
    let combined_cancel = super::protocol::combine_cancel(&cancel_toks);

    let req_for_budget = req.clone();
    let mut failed_run_tokens = 0;
    let inf_start = Instant::now();
    let resp = tokio::select! {
        _ = combined_cancel.0.cancelled() => {
            return Err(proto_err(ErrorCode::CapabilityRevoked, "VcmCompact cancelled"));
        }
        r = ctx.provider_registry.complete_routed(
            req,
            &combined_cancel.0,
            InferenceCaller {
                agent_id,
                actor_uid,
                // Only an Elephant can be compacted.
                is_goldfish: false,
            },
            |fb_model, failed_runs| {
                failed_run_tokens =
                    charge_failed_cli_runs(ctx, actor_uid, agent_id, failed_runs, &req_for_budget);
                // Operator VcmCompact bypasses HITL approval on fallback but still enforces allowed_models + rate quota.
                authorize_infer_fallback(ctx, agent_id, fb_model, false, read_now_ms(ctx, actor_uid))
            },
        ) => match r {
            Ok(v) => v,
            Err(re) => {
                let failed_runs = re.failed_cli_runs;
                charge_failed_cli_runs(ctx, actor_uid, agent_id, failed_runs, &req_for_budget);
                let pe = map_kernel_err(re.err);
                audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "VcmCompact", &pe).await;
                return Err(pe);
            }
        },
    };
    let (resp, routed) = resp;
    if routed.used_fallback {
        record_provider_fallback(ctx, actor_uid, agent_id, &effective_model, &routed).await;
    }
    ctx.metrics
        .inference_latency
        .record_ms(inf_start.elapsed().as_millis() as u64);

    let step_tokens = compute_step_tokens(&routed, &req_for_budget, &resp);
    let tokens_charged = step_tokens.saturating_add(failed_run_tokens);
    let no_summary_reason = if resp.ran_out_before_answer() {
        format!("the model used up its limit of {max_tokens} tokens before it wrote a summary (thinking counts too): choose a lower effort or raise max_summary_tokens")
    } else {
        "compaction LLM returned empty summary".to_string()
    };
    let raw_summary = resp.content.unwrap_or_default().trim().to_string();
    let empty_summary = raw_summary.is_empty();
    let summary_content = format!("{wrapper_prefix}{raw_summary}{wrapper_suffix}");

    let commit_ts = read_now_ms(ctx, actor_uid);
    let (prepared_opt, new_budget_remaining, preempted) = {
        let _mut = ctx.mutation_lock.lock().await;
        let cur_ok = lock_kernel(&ctx.kernel).map(|k| {
            k.current_turn_gen(agent_id) == Some(turn_gen)
                && k.get_agent(agent_id).map(|a| a.state) == Some(AgentState::Inferring)
        })?;
        if !cur_ok {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "VcmCompact turn invalidated concurrently",
            ));
        }

        let (budget_used_after, budget_total, cpt_milli) = {
            let k = lock_kernel(&ctx.kernel)?;
            let a = k
                .get_agent(agent_id)
                .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(agent_id)))?;
            let cpt = k
                .inspect_vcm(agent_id)
                .map(|v| v.chars_per_token_milli)
                .unwrap_or(DEFAULT_CHARS_PER_TOKEN_MILLI);
            (
                a.token_budget_used.saturating_add(step_tokens),
                a.token_budget_total,
                cpt,
            )
        };

        if budget_used_after > budget_total {
            // Atomic saturation + Preempted + trigger disable while holding mutation_lock.
            let st = ctx.state.clone();
            tokio::task::spawn_blocking(move || st.persist_preempt_agent(agent_id, commit_ts))
                .await
                .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                .map_err(map_kernel_err)?;
            {
                let mut k = lock_kernel(&ctx.kernel)?;
                k.clear_ephemeral(agent_id);
                let _ = k.mark_preempted(agent_id, commit_ts);
                k.record_event(
                    "TurnCompleted",
                    Some(agent_id),
                    json!({ "outcome": "Preempted", "steps": 1, "tokens_used": tokens_charged }),
                    commit_ts,
                );
            }
            (None, 0u64, true)
        } else if empty_summary {
            let st = ctx.state.clone();
            tokio::task::spawn_blocking(move || {
                st.update_agent_budget_and_state(
                    agent_id,
                    budget_used_after,
                    AgentState::Ready,
                    commit_ts,
                )
            })
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
            .map_err(map_kernel_err)?;
            {
                let mut k = lock_kernel(&ctx.kernel)?;
                let _ = k.charge_tokens(agent_id, step_tokens, commit_ts);
                let _ = k.transition_agent(agent_id, AgentState::Ready, commit_ts);
            }
            turn_guard.disarm();
            ctx.trigger_wake.notify_one();
            return Ok(ResponsePayload::VcmCompacted(VcmCompactResult {
                agent_id,
                compacted: false,
                summary_page_id: None,
                summary_covers_until_seq: None,
                source_pages_evicted: 0,
                source_tokens: prefix.source_tokens,
                summary_tokens: 0,
                tokens_charged,
                budget_remaining: budget_total.saturating_sub(budget_used_after),
                reason: Some(no_summary_reason),
            }));
        } else {
            let prepared_res = {
                let k = lock_kernel(&ctx.kernel)?;
                k.prepare_commit_compaction(agent_id, &prefix, summary_content, commit_ts)
            };
            match prepared_res {
                Ok(prep) => {
                    let evicted_ids: Vec<PageId> =
                        prep.evicted_pages.iter().map(|p| p.page_id).collect();
                    let st = ctx.state.clone();
                    let sum_page = prep.summary_page.clone();
                    tokio::task::spawn_blocking(move || {
                        st.persist_vcm_compact(
                            agent_id,
                            &evicted_ids,
                            &sum_page,
                            budget_used_after,
                            cpt_milli,
                            commit_ts,
                        )
                    })
                    .await
                    .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                    .map_err(map_kernel_err)?;

                    {
                        let mut k = lock_kernel(&ctx.kernel)?;
                        let _ = k.charge_tokens(agent_id, step_tokens, commit_ts);
                        k.commit_compaction(prep.clone()).map_err(map_kernel_err)?;
                        k.transition_agent(agent_id, AgentState::Ready, commit_ts)
                            .map_err(map_kernel_err)?;
                        k.record_event(
                            "VcmCompacted",
                            Some(agent_id),
                            json!({
                                "summary_page_id": prep.summary_page.page_id.to_string(),
                                "summary_covers_until_seq": prep.summary_page.summary_covers_until_seq,
                                "source_pages_evicted": prep.evicted_pages.len(),
                                "source_tokens": prep.source_tokens,
                                "summary_tokens": prep.summary_tokens,
                            }),
                            commit_ts,
                        );
                    }
                    (
                        Some(prep),
                        budget_total.saturating_sub(budget_used_after),
                        false,
                    )
                }
                Err(shrink_err) => {
                    let st = ctx.state.clone();
                    tokio::task::spawn_blocking(move || {
                        st.update_agent_budget_and_state(
                            agent_id,
                            budget_used_after,
                            AgentState::Ready,
                            commit_ts,
                        )
                    })
                    .await
                    .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                    .map_err(map_kernel_err)?;
                    {
                        let mut k = lock_kernel(&ctx.kernel)?;
                        let _ = k.charge_tokens(agent_id, step_tokens, commit_ts);
                        let _ = k.transition_agent(agent_id, AgentState::Ready, commit_ts);
                    }
                    turn_guard.disarm();
                    ctx.trigger_wake.notify_one();
                    return Ok(ResponsePayload::VcmCompacted(VcmCompactResult {
                        agent_id,
                        compacted: false,
                        summary_page_id: None,
                        summary_covers_until_seq: None,
                        source_pages_evicted: 0,
                        source_tokens: prefix.source_tokens,
                        summary_tokens: 0,
                        tokens_charged,
                        budget_remaining: budget_total.saturating_sub(budget_used_after),
                        reason: Some(shrink_err.to_string()),
                    }));
                }
            }
        }
    };

    if preempted {
        turn_guard.disarm();
        ctx.metrics.turns_preempted.fetch_add(1, Ordering::Relaxed);
        ctx.trigger_wake.notify_one();
        let _ = audit_critical(
            ctx,
            actor_uid,
            Some(agent_id),
            "BudgetPreempted",
            json!({ "reason": "vcm_compact", "tokens_charged": tokens_charged }),
        )
        .await;
        return Err(proto_err(
            ErrorCode::BudgetPreempted,
            format!("agent {agent_id} budget exhausted during VcmCompact"),
        ));
    }

    let prep = prepared_opt.unwrap();
    turn_guard.disarm();
    ctx.metrics
        .vcm_compactions_total
        .fetch_add(1, Ordering::Relaxed);
    ctx.trigger_wake.notify_one();

    // Index newly evicted source pages into semfs.db.
    for ev in &prep.evicted_pages {
        let semfs = ctx.semfs.clone();
        let pid = ev.page_id;
        let text = ev.content.clone();
        let _ = tokio::task::spawn_blocking(move || {
            semfs.index_vcm_page(agent_id, pid, &text, commit_ts)
        })
        .await;
    }

    audit_critical(
        ctx,
        actor_uid,
        Some(agent_id),
        "VcmCompacted",
        json!({
            "summary_page_id": prep.summary_page.page_id.to_string(),
            "summary_covers_until_seq": prep.summary_page.summary_covers_until_seq,
            "source_pages_evicted": prep.evicted_pages.len(),
            "source_tokens": prep.source_tokens,
            "summary_tokens": prep.summary_tokens,
            "tokens_charged": tokens_charged,
        }),
    )
    .await?;

    Ok(ResponsePayload::VcmCompacted(VcmCompactResult {
        agent_id,
        compacted: true,
        summary_page_id: Some(prep.summary_page.page_id),
        summary_covers_until_seq: prep.summary_page.summary_covers_until_seq,
        source_pages_evicted: prep.evicted_pages.len(),
        source_tokens: prep.source_tokens,
        summary_tokens: prep.summary_tokens,
        tokens_charged,
        budget_remaining: new_budget_remaining,
        reason: None,
    }))
}
