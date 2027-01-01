use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;

use aether_kernel::infer::{InferenceMessage, InferenceRequest, InferenceResponse, ModelChoice};
use aether_kernel::vcm::{
    truncate_to_tokens_with_milli, HistoryPageOptions, PreparedVcmAppend,
    DEFAULT_CHARS_PER_TOKEN_MILLI, PRIORITY_SEMFS_RECALL,
};
use aether_kernel::KernelError;
use aether_proto::{
    AgentId, AgentRole, AgentState, AskOutcome, CapabilityScope, ErrorCode, MessageRole,
    ProtocolError, ResponsePayload,
};
use serde_json::json;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::providers::{InferenceCaller, RoutedMeta};

use super::protocol::*;
use super::tools::*;
use super::*;

pub(crate) async fn append_and_persist_history(
    ctx: &DaemonCtx,
    agent_id: AgentId,
    role: MessageRole,
    content: String,
    opts: HistoryPageOptions,
    now: i64,
) -> Result<(), ProtocolError> {
    let _mut = ctx.mutation_lock.lock().await;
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
    drop(_mut);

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

pub(crate) async fn handle_preempt(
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
        let _mut = ctx.mutation_lock.lock().await;
        let can_preempt = {
            let k = lock_kernel(&ctx.kernel)?;
            let agent = k
                .get_agent(agent_id)
                .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(agent_id)))?;
            matches!(agent.state, AgentState::Inferring | AgentState::WaitingTool)
        };
        if !can_preempt {
            guard.disarm();
            return Ok(ResponsePayload::AskResult {
                outcome: AskOutcome::Cancelled,
                answer: None,
                steps_taken,
                tokens_used: turn_tokens_used,
                budget_remaining: 0,
            });
        }
        // Single atomic transaction: saturate token_budget_used = token_budget_total,
        // transition to Preempted, and disable triggers.
        let st = ctx.state.clone();
        tokio::task::spawn_blocking(move || st.persist_preempt_agent(agent_id, now))
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
            .map_err(map_kernel_err)?;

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

    ctx.metrics.turns_preempted.fetch_add(1, Ordering::Relaxed);
    ctx.trigger_wake.notify_one();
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

pub(crate) fn measure_prompt_chars(req: &InferenceRequest) -> usize {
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

/// Converts a character count to tokens at the default ratio. At least 1, so no call is free.
fn chars_to_tokens(chars: usize) -> u64 {
    (chars as u64)
        .saturating_mul(1000)
        .div_ceil(u64::from(DEFAULT_CHARS_PER_TOKEN_MILLI))
        .max(1)
}

/// The tokens to charge for an answered inference request.
///
/// A CLI can leave its usage out or report 0, so its agent pays for at least the estimated size of
/// the prompt and the answer.
pub(crate) fn compute_step_tokens(
    routed: &RoutedMeta,
    req: &InferenceRequest,
    resp: &InferenceResponse,
) -> u64 {
    let reported = u64::from(resp.prompt_tokens).saturating_add(u64::from(resp.completion_tokens));
    if routed.provider_kind == "cli" {
        let mut chars = measure_prompt_chars(req);
        if let Some(content) = &resp.content {
            chars = chars.saturating_add(content.chars().count());
        }
        if !resp.tool_calls.is_empty() {
            if let Ok(j) = serde_json::to_string(&resp.tool_calls) {
                chars = chars.saturating_add(j.chars().count());
            }
        }
        reported.max(chars_to_tokens(chars))
    } else {
        reported
    }
}

/// Charges the agent for CLI runs that were given `req` and then failed, so that it can't keep
/// spending the user's subscription for free. Returns how many tokens that were.
pub(crate) fn charge_failed_cli_runs(
    ctx: &DaemonCtx,
    actor_uid: u32,
    agent_id: AgentId,
    failed_cli_runs: u32,
    req: &InferenceRequest,
) -> u64 {
    if failed_cli_runs == 0 {
        return 0;
    }
    let prompt_tokens = chars_to_tokens(measure_prompt_chars(req));
    let tokens = u64::from(failed_cli_runs).saturating_mul(prompt_tokens);
    let now = read_now_ms(ctx, actor_uid);
    let charged =
        lock_kernel(&ctx.kernel).is_ok_and(|mut k| k.charge_tokens(agent_id, tokens, now).is_ok());
    if !charged {
        return 0;
    }
    save_budget_used(ctx, agent_id);
    tokens
}

/// Saves what the kernel has charged the agent. Call it after every `charge_tokens` in a turn: the
/// tokens are spent, so neither the end of the turn nor a restart may give them back. It goes on in
/// the background, even if the turn is dropped.
fn save_budget_used(ctx: &DaemonCtx, agent_id: AgentId) {
    let (kernel, state) = (ctx.kernel.clone(), ctx.state.clone());
    let mutation_lock = ctx.mutation_lock.clone();
    ctx.active_supervisors.spawn(async move {
        let _mut = mutation_lock.lock().await;
        let agent = lock_kernel(&kernel)
            .ok()
            .and_then(|k| k.get_agent(agent_id));
        let Some(agent) = agent else {
            return;
        };
        let saved = tokio::task::spawn_blocking(move || {
            state.save_budget_used(agent_id, agent.token_budget_used, agent.updated_at_ms)
        })
        .await;
        if !matches!(saved, Ok(Ok(()))) {
            tracing::error!(%agent_id, "the tokens that the agent has used could not be saved yet");
        }
    });
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_ask_inner(
    ctx: &Arc<DaemonCtx>,
    actor_uid: u32,
    agent_id: AgentId,
    prompt: String,
    max_steps: u32,
    recall_query: Option<String>,
    recall_k: usize,
    acquire_turn_gate: bool,
    extra_cancel: Vec<CancellationToken>,
    asked: ModelChoice,
) -> Result<ResponsePayload, ProtocolError> {
    asked.validate().map_err(map_kernel_err)?;
    let mut turn_permit = if acquire_turn_gate {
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

    let (
        turn_token,
        turn_gen,
        agent_role,
        agent_priority,
        resolved_infer,
        infer_max_tokens,
        current_turn_num,
        effective_model,
        effort,
    ) = {
        let _mut = ctx.mutation_lock.lock().await;
        let now = read_now_ms(ctx, actor_uid);
        let pre = (|| {
            let k = lock_kernel(&ctx.kernel)?;
            let agent = k
                .get_agent(agent_id)
                .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(agent_id)))?;
            if agent.state != AgentState::Ready {
                return Err(map_kernel_err(KernelError::AgentNotReady {
                    agent_id,
                    state: agent.state,
                }));
            }
            let (effective_model, effort) = ctx
                .provider_registry
                .resolve(&asked.or(ModelChoice::of_agent(&agent)))
                .map_err(map_kernel_err)?;
            let (resolved_infer, infer_cap, _) = k
                .resolve_infer_cap_for_model(agent_id, &effective_model, now)
                .map_err(map_kernel_err)?;
            let infer_max = match infer_cap.scope {
                CapabilityScope::Infer {
                    max_tokens_per_turn,
                    ..
                } => max_tokens_per_turn,
                _ => 256,
            };
            let remaining = agent
                .token_budget_total
                .saturating_sub(agent.token_budget_used);
            if remaining == 0 {
                return Err(map_kernel_err(KernelError::BudgetPreempted {
                    needed: 1,
                    remaining: 0,
                }));
            }
            Ok::<_, ProtocolError>((
                agent.role,
                agent.priority,
                resolved_infer,
                infer_max,
                agent.current_turn,
                effective_model,
                effort,
            ))
        })();
        let (role, prio, res_infer, infer_max, cur_turn, eff_model, effort) = match pre {
            Ok(v) => v,
            Err(pe) => {
                audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "Ask", &pe).await;
                return Err(pe);
            }
        };

        // Persist Inferring BEFORE committing start_turn in Kernel.
        let st = ctx.state.clone();
        tokio::task::spawn_blocking(move || {
            st.update_agent_state(agent_id, AgentState::Inferring, now)
        })
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
        .map_err(map_kernel_err)?;

        let mut k = lock_kernel(&ctx.kernel)?;
        let (tok, tgen) = k.start_turn(agent_id, now).map_err(map_kernel_err)?;
        k.record_event(
            "TurnStarted",
            Some(agent_id),
            json!({
                "max_steps": max_steps.max(1),
                "turn_gen": tgen,
                "model": eff_model,
                "effort": effort,
            }),
            now,
        );
        (
            tok, tgen, role, prio, res_infer, infer_max, cur_turn, eff_model, effort,
        )
    };
    let is_goldfish = agent_role == AgentRole::Goldfish;

    let _active_turn = ActiveTurnGuard::new(ctx.metrics.clone());
    let mut guard = TurnGuard::new(
        ctx.kernel.clone(),
        ctx.state.clone(),
        ctx.clock.clone(),
        ctx.mutation_lock.clone(),
        ctx.trigger_wake.clone(),
        agent_id,
        turn_gen,
    );

    let mut cancel_tokens = Vec::with_capacity(2 + extra_cancel.len());
    cancel_tokens.push(turn_token.clone());
    cancel_tokens.push(ctx.shutdown.clone());
    cancel_tokens.extend(extra_cancel);
    let combined_cancel = combine_cancel(&cancel_tokens);

    // HITL gate for Ask Infer capability (once per turn before step 0).
    if resolved_infer.require_approval {
        let outcome = super::approval::request_and_wait_approval(
            ctx,
            super::approval::ApprovalRequest {
                agent_id,
                actor_uid,
                turn_gen,
                expected_state: AgentState::Inferring,
                tool_name: "infer",
                canonical_args: json!({
                    "turn": current_turn_num,
                    "max_tokens": infer_max_tokens,
                    "model": effective_model,
                    "effort": effort,
                }),
                resolve_args: json!({ "model": effective_model }),
                resolved: resolved_infer,
                turn_token: &combined_cancel.0,
                agent_priority,
            },
            &mut turn_permit,
        )
        .await;
        match outcome {
            super::approval::ApprovalWaitOutcome::Approved => {}
            super::approval::ApprovalWaitOutcome::Denied { reason }
            | super::approval::ApprovalWaitOutcome::Expired { reason } => {
                return Err(proto_err(ErrorCode::CapabilityDenied, reason));
            }
            super::approval::ApprovalWaitOutcome::CapabilityRevoked { reason } => {
                return Err(proto_err(ErrorCode::CapabilityRevoked, reason));
            }
            super::approval::ApprovalWaitOutcome::TurnCancelled { .. } => {
                let budget_remaining = lock_kernel(&ctx.kernel)
                    .ok()
                    .and_then(|k| {
                        k.get_agent(agent_id)
                            .map(|a| a.token_budget_total.saturating_sub(a.token_budget_used))
                    })
                    .unwrap_or(0);
                ctx.metrics.turns_cancelled.fetch_add(1, Ordering::Relaxed);
                return Ok(ResponsePayload::AskResult {
                    outcome: AskOutcome::Cancelled,
                    answer: None,
                    steps_taken: 0,
                    tokens_used: 0,
                    budget_remaining,
                });
            }
            super::approval::ApprovalWaitOutcome::Error(pe) => return Err(pe),
        }
    }

    if let Some(q) = recall_query {
        // HITL gate for Ask recall_query (dual-cap FsRead + SemFsQuery).
        let now_rq = read_now_ms(ctx, actor_uid);
        let rq_lookup = {
            let k = lock_kernel(&ctx.kernel)?;
            k.resolve_tool_cap_with_approval(
                agent_id,
                "semfs_query",
                &json!({ "query": q }),
                now_rq,
            )
        };
        let (rq_res, _, _) = match rq_lookup {
            Ok(v) => v,
            Err(e) => {
                let pe = map_kernel_err(e);
                audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "Ask", &pe).await;
                return Err(pe);
            }
        };
        if rq_res.require_approval {
            let outcome = super::approval::request_and_wait_approval(
                ctx,
                super::approval::ApprovalRequest {
                    agent_id,
                    actor_uid,
                    turn_gen,
                    expected_state: AgentState::Inferring,
                    tool_name: "recall_query",
                    canonical_args: json!({ "k": recall_k, "query_bytes": q.len() }),
                    resolve_args: json!({ "query": q }),
                    resolved: rq_res,
                    turn_token: &combined_cancel.0,
                    agent_priority,
                },
                &mut turn_permit,
            )
            .await;
            match outcome {
                super::approval::ApprovalWaitOutcome::Approved => {}
                super::approval::ApprovalWaitOutcome::Denied { reason }
                | super::approval::ApprovalWaitOutcome::Expired { reason } => {
                    return Err(proto_err(ErrorCode::CapabilityDenied, reason));
                }
                super::approval::ApprovalWaitOutcome::CapabilityRevoked { reason } => {
                    return Err(proto_err(ErrorCode::CapabilityRevoked, reason));
                }
                super::approval::ApprovalWaitOutcome::TurnCancelled { .. } => {
                    let budget_remaining = lock_kernel(&ctx.kernel)
                        .ok()
                        .and_then(|k| {
                            k.get_agent(agent_id)
                                .map(|a| a.token_budget_total.saturating_sub(a.token_budget_used))
                        })
                        .unwrap_or(0);
                    ctx.metrics.turns_cancelled.fetch_add(1, Ordering::Relaxed);
                    return Ok(ResponsePayload::AskResult {
                        outcome: AskOutcome::Cancelled,
                        answer: None,
                        steps_taken: 0,
                        tokens_used: 0,
                        budget_remaining,
                    });
                }
                super::approval::ApprovalWaitOutcome::Error(pe) => return Err(pe),
            }
        }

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
            let mut k = lock_kernel(&ctx.kernel)?;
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
                // Per-step model-scoped Infer resolution + sliding-window rate charge.
                let (step_resolved, step_cap, _) = k
                    .resolve_infer_cap_for_model(agent_id, &effective_model, now)
                    .map_err(map_kernel_err)?;
                let infer_max = match step_cap.scope {
                    CapabilityScope::Infer {
                        max_tokens_per_turn,
                        ..
                    } => max_tokens_per_turn,
                    _ => 256,
                };
                k.check_and_record_rate_limits(&step_resolved.watched_cap_ids, now)
                    .map_err(map_kernel_err)?;

                let remaining = agent
                    .token_budget_total
                    .saturating_sub(agent.token_budget_used);
                let max_tokens = infer_max.min(remaining.max(1).min(u32::MAX as u64) as u32);
                Ok(Some(InferenceRequest {
                    model: effective_model.clone(),
                    effort,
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
        let req_for_budget = req.clone();
        let inf_start = Instant::now();
        tokio::task::yield_now().await;
        let resp = tokio::select! {
            _ = combined_cancel.0.cancelled() => {
                let _mut = ctx.mutation_lock.lock().await;
                let now = read_now_ms(ctx, actor_uid);
                let (transitioned, budget_remaining) = {
                    let mut k = lock_kernel(&ctx.kernel)?;
                    let same_gen = k.current_turn_gen(agent_id) == Some(turn_gen);
                    let transitioned = if same_gen {
                        k.clear_ephemeral(agent_id);
                        let st = k.get_agent(agent_id).map(|a| a.state);
                        if matches!(st, Some(AgentState::Inferring | AgentState::WaitingTool)) {
                            k.transition_agent(agent_id, AgentState::Ready, now).is_ok()
                        } else {
                            false
                        }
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
                    ctx.trigger_wake.notify_one();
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
            res = ctx.provider_registry.complete_routed(
                req,
                &combined_cancel.0,
                InferenceCaller {
                    agent_id,
                    actor_uid,
                    is_goldfish,
                },
                |fb_model, failed_runs| {
                    turn_tokens_used +=
                        charge_failed_cli_runs(ctx, actor_uid, agent_id, failed_runs, &req_for_budget);
                    authorize_infer_fallback(ctx, agent_id, fb_model, true, read_now_ms(ctx, actor_uid))
                },
            ) => match res {
                Ok(v) => v,
                Err(re) => {
                    let failed_runs = re.failed_cli_runs;
                    charge_failed_cli_runs(ctx, actor_uid, agent_id, failed_runs, &req_for_budget);
                    let pe = map_kernel_err(re.err);
                    audit_if_sandbox_denied(ctx, actor_uid, Some(agent_id), "Ask", &pe).await;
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

        // Adaptive token calibration for live OpenAI or Cassette providers:
        // persist to state.db under mutation_lock strictly BEFORE committing in Kernel.
        if matches!(routed.provider_kind, "openai" | "cassette")
            && resp.prompt_tokens > 0
            && prompt_chars >= MIN_CALIBRATION_PROMPT_CHARS
        {
            let _mut = ctx.mutation_lock.lock().await;
            let computed = lock_kernel(&ctx.kernel).ok().and_then(|k| {
                if k.current_turn_gen(agent_id) != Some(turn_gen) {
                    return None;
                }
                let old = k.inspect_vcm(agent_id).ok()?.chars_per_token_milli;
                let observed = ((prompt_chars as u64).saturating_mul(1000)
                    / (resp.prompt_tokens as u64))
                    .clamp(1000, 8000) as u32;
                let next = ((old as u64 * 3 + observed as u64) / 4).clamp(1000, 8000) as u32;
                Some(next)
            });
            if let Some(cpt) = computed {
                let st = ctx.state.clone();
                let cal_now = read_now_ms(ctx, actor_uid);
                let persisted = tokio::task::spawn_blocking(move || {
                    st.update_agent_chars_per_token_milli(agent_id, cpt, cal_now)
                })
                .await
                .is_ok_and(|r| r.is_ok());
                if persisted {
                    if let Ok(mut k) = lock_kernel(&ctx.kernel) {
                        if k.current_turn_gen(agent_id) == Some(turn_gen) {
                            let _ = k.record_token_calibration(
                                agent_id,
                                prompt_chars,
                                resp.prompt_tokens,
                            );
                        }
                    }
                }
            }
        }

        let step_tokens = compute_step_tokens(&routed, &req_for_budget, &resp);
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
        save_budget_used(ctx, agent_id);

        if resp.ran_out_before_answer() {
            let limit = req_for_budget.max_tokens;
            return Err(proto_err(
                ErrorCode::Internal,
                format!("the model used up its limit of {limit} tokens before it answered (thinking counts too): choose a lower effort or raise max_tokens_per_turn"),
            ));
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
                let _mut = ctx.mutation_lock.lock().await;
                let still_ours = lock_kernel(&ctx.kernel).is_ok_and(|k| {
                    !combined_cancel.0.is_cancelled()
                        && k.current_turn_gen(agent_id) == Some(turn_gen)
                        && k.get_agent(agent_id).map(|a| a.state) == Some(AgentState::Inferring)
                });
                if !still_ours {
                    guard.disarm();
                    return Ok(ResponsePayload::AskResult {
                        outcome: AskOutcome::Cancelled,
                        answer: None,
                        steps_taken: step + 1,
                        tokens_used: turn_tokens_used,
                        budget_remaining: 0,
                    });
                }
                let st = ctx.state.clone();
                tokio::task::spawn_blocking(move || {
                    st.update_agent_state(agent_id, AgentState::WaitingTool, now)
                })
                .await
                .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                .map_err(map_kernel_err)?;
                let mut k = lock_kernel(&ctx.kernel)?;
                k.transition_agent(agent_id, AgentState::WaitingTool, now)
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
                    let missing_to_close: Option<std::collections::HashSet<String>> =
                        lock_kernel(&ctx.kernel).ok().and_then(|k| {
                            if k.current_turn_gen(agent_id) != Some(turn_gen) {
                                return None;
                            }
                            k.missing_tool_call_ids_for_open_group(agent_id)
                                .ok()
                                .flatten()
                                .filter(|(gid, _)| *gid == tool_group_id)
                                .map(|(_, ids)| ids.into_iter().collect())
                        });
                    if let Some(missing) = missing_to_close {
                        let cancelled_payload = r#"{"error":{"code":"Cancelled","message":"tool execution cancelled"}}"#;
                        for rem_tc in std::iter::once(tc).chain(pending) {
                            if !missing.contains(&rem_tc.call_id) {
                                continue;
                            }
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
                    }
                    let _mut = ctx.mutation_lock.lock().await;
                    let (transitioned, budget_remaining) = {
                        let mut k = lock_kernel(&ctx.kernel)?;
                        let sg = k.current_turn_gen(agent_id) == Some(turn_gen);
                        let transitioned = if sg {
                            k.clear_ephemeral(agent_id);
                            let st = k.get_agent(agent_id).map(|a| a.state);
                            if matches!(st, Some(AgentState::Inferring | AgentState::WaitingTool)) {
                                k.transition_agent(agent_id, AgentState::Ready, tnow)
                                    .is_ok()
                            } else {
                                false
                            }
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
                        ctx.trigger_wake.notify_one();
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
                    &mut turn_permit,
                    turn_gen,
                    agent_priority,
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
                // append deterministic cancelled Tool replies only for still-missing call_ids so
                // PauseAgent + Ask never duplicate a Tool reply for the same (tool_group_id, call_id).
                if combined_cancel.0.is_cancelled() {
                    let tnow = read_now_ms(ctx, actor_uid);
                    let missing_to_close: Option<std::collections::HashSet<String>> =
                        lock_kernel(&ctx.kernel).ok().and_then(|k| {
                            if k.current_turn_gen(agent_id) != Some(turn_gen) {
                                return None;
                            }
                            k.missing_tool_call_ids_for_open_group(agent_id)
                                .ok()
                                .flatten()
                                .filter(|(gid, _)| *gid == tool_group_id)
                                .map(|(_, ids)| ids.into_iter().collect())
                        });
                    if let Some(missing) = missing_to_close {
                        let cancelled_payload = r#"{"error":{"code":"Cancelled","message":"tool execution cancelled"}}"#;
                        for rem_tc in std::iter::once(tc).chain(pending) {
                            if !missing.contains(&rem_tc.call_id) {
                                continue;
                            }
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
                    }
                    let _mut = ctx.mutation_lock.lock().await;
                    let (transitioned, budget_remaining) = {
                        let mut k = lock_kernel(&ctx.kernel)?;
                        let sg = k.current_turn_gen(agent_id) == Some(turn_gen);
                        let transitioned = if sg {
                            k.clear_ephemeral(agent_id);
                            let st = k.get_agent(agent_id).map(|a| a.state);
                            if matches!(st, Some(AgentState::Inferring | AgentState::WaitingTool)) {
                                k.transition_agent(agent_id, AgentState::Ready, tnow)
                                    .is_ok()
                            } else {
                                false
                            }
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
                        ctx.trigger_wake.notify_one();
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
                let _mut = ctx.mutation_lock.lock().await;
                let still_ours = lock_kernel(&ctx.kernel).is_ok_and(|k| {
                    !combined_cancel.0.is_cancelled()
                        && k.current_turn_gen(agent_id) == Some(turn_gen)
                        && k.get_agent(agent_id).map(|a| a.state) == Some(AgentState::WaitingTool)
                });
                if !still_ours {
                    guard.disarm();
                    return Ok(ResponsePayload::AskResult {
                        outcome: AskOutcome::Cancelled,
                        answer: None,
                        steps_taken: step + 1,
                        tokens_used: turn_tokens_used,
                        budget_remaining: 0,
                    });
                }
                let st = ctx.state.clone();
                tokio::task::spawn_blocking(move || {
                    st.update_agent_state(agent_id, AgentState::Inferring, rnow)
                })
                .await
                .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
                .map_err(map_kernel_err)?;
                let mut k = lock_kernel(&ctx.kernel)?;
                k.transition_agent(agent_id, AgentState::Inferring, rnow)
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

        let (budget_remaining,) = {
            let _mut = ctx.mutation_lock.lock().await;
            let (turn, budget_used, budget_remaining) = {
                let k = lock_kernel(&ctx.kernel)?;
                if k.current_turn_gen(agent_id) != Some(turn_gen)
                    || combined_cancel.0.is_cancelled()
                {
                    guard.disarm();
                    return Ok(ResponsePayload::AskResult {
                        outcome: AskOutcome::Cancelled,
                        answer: None,
                        steps_taken: step + 1,
                        tokens_used: turn_tokens_used,
                        budget_remaining: 0,
                    });
                }
                let a = k
                    .get_agent(agent_id)
                    .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(agent_id)))?;
                if !matches!(a.state, AgentState::Inferring | AgentState::WaitingTool) {
                    guard.disarm();
                    return Ok(ResponsePayload::AskResult {
                        outcome: AskOutcome::Cancelled,
                        answer: None,
                        steps_taken: step + 1,
                        tokens_used: turn_tokens_used,
                        budget_remaining: a.token_budget_total.saturating_sub(a.token_budget_used),
                    });
                }
                (
                    a.current_turn.saturating_add(1),
                    a.token_budget_used,
                    a.token_budget_total.saturating_sub(a.token_budget_used),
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
            let mut k = lock_kernel(&ctx.kernel)?;
            let _ = k.increment_turn(agent_id, now).map_err(map_kernel_err)?;
            k.clear_ephemeral(agent_id);
            let _ = k
                .transition_agent(agent_id, AgentState::Ready, now)
                .map_err(map_kernel_err)?;
            k.record_event(
                "TurnCompleted",
                Some(agent_id),
                json!({ "outcome": "Completed", "steps": step + 1, "tokens_used": turn_tokens_used }),
                now,
            );
            (budget_remaining,)
        };

        ctx.metrics.turns_completed.fetch_add(1, Ordering::Relaxed);
        ctx.trigger_wake.notify_one();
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
    let budget_remaining = {
        let _mut = ctx.mutation_lock.lock().await;
        let (turn, budget_used, budget_remaining) = {
            let k = lock_kernel(&ctx.kernel)?;
            if k.current_turn_gen(agent_id) != Some(turn_gen) || combined_cancel.0.is_cancelled() {
                guard.disarm();
                return Ok(ResponsePayload::AskResult {
                    outcome: AskOutcome::Cancelled,
                    answer: None,
                    steps_taken: max_steps.max(1),
                    tokens_used: turn_tokens_used,
                    budget_remaining: 0,
                });
            }
            let a = k
                .get_agent(agent_id)
                .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(agent_id)))?;
            if !matches!(a.state, AgentState::Inferring | AgentState::WaitingTool) {
                guard.disarm();
                return Ok(ResponsePayload::AskResult {
                    outcome: AskOutcome::Cancelled,
                    answer: None,
                    steps_taken: max_steps.max(1),
                    tokens_used: turn_tokens_used,
                    budget_remaining: a.token_budget_total.saturating_sub(a.token_budget_used),
                });
            }
            (
                a.current_turn.saturating_add(1),
                a.token_budget_used,
                a.token_budget_total.saturating_sub(a.token_budget_used),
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
        let mut k = lock_kernel(&ctx.kernel)?;
        let _ = k.increment_turn(agent_id, now).map_err(map_kernel_err)?;
        k.clear_ephemeral(agent_id);
        let _ = k
            .transition_agent(agent_id, AgentState::Ready, now)
            .map_err(map_kernel_err)?;
        k.record_event(
            "TurnCompleted",
            Some(agent_id),
            json!({ "outcome": "MaxStepsReached", "steps": max_steps.max(1), "tokens_used": turn_tokens_used }),
            now,
        );
        budget_remaining
    };

    ctx.metrics.turns_completed.fetch_add(1, Ordering::Relaxed);
    ctx.trigger_wake.notify_one();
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
