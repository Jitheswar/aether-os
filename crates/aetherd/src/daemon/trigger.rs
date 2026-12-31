use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use aether_kernel::trigger::{
    compute_initial_next_fire_ms, validate_trigger_create, MAX_CONSECUTIVE_TRIGGER_FAILURES,
};
use aether_kernel::KernelError;
use aether_proto::{
    AgentId, AgentRole, AgentState, AskOutcome, CapabilityScope, ErrorCode, ProtocolError,
    ResponsePayload, SwarmId, SwarmState, TriggerId, TriggerInfo, TriggerKind, TriggerState,
};
use serde_json::json;
use tokio::task::JoinSet;

use super::ask::handle_ask_inner;
use super::protocol::{audit_critical, audit_normal, lock_kernel, map_kernel_err, proto_err};
use super::{read_now_ms, DaemonCtx};

const MAX_MENTION_BLOCK_BYTES: usize = 4_096;

struct TriggerTaskOutcome {
    trigger_id: TriggerId,
    agent_id: AgentId,
    result: Result<ResponsePayload, ProtocolError>,
}

/// Checks whether an agent currently holds active `BoardAccess { swarm_id, can_read: true }`,
/// belongs to the swarm as an active member, and the swarm is `Active`.
fn check_swarm_mention_auth(
    ctx: &DaemonCtx,
    agent_id: AgentId,
    swarm_id: SwarmId,
    now_ms: i64,
) -> (bool, bool) {
    // Returns (swarm_is_active, authorized_to_read)
    let Ok(k) = lock_kernel(&ctx.kernel) else {
        return (false, false);
    };
    let Some(swarm) = k.get_swarm(swarm_id) else {
        return (false, false);
    };
    if swarm.state != SwarmState::Active {
        return (false, false);
    }
    let is_member = k.is_active_swarm_member(swarm_id, agent_id);
    let has_cap = k.active_caps_for_agent(agent_id, now_ms).iter().any(|c| {
        matches!(
            c.scope,
            CapabilityScope::BoardAccess {
                swarm_id: sid,
                can_read: true,
                ..
            } if sid == swarm_id
        )
    });
    (true, is_member && has_cap)
}

fn post_matches_tag(post_mentions: &[String], body: &str, tag: &str) -> bool {
    if post_mentions.iter().any(|m| m.eq_ignore_ascii_case(tag)) {
        return true;
    }
    let needle = format!("@{tag}");
    body.match_indices(&needle).any(|(idx, matched)| {
        let after = idx + matched.len();
        body[after..]
            .chars()
            .next()
            .map(|c| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
            .unwrap_or(true)
    })
}

fn format_coalesced_mentions(
    swarm_id: SwarmId,
    matches: &[aether_proto::SwarmPostView],
    trigger_prompt: &str,
) -> String {
    let first = matches.first().map(|p| p.seq).unwrap_or(0);
    let last = matches.last().map(|p| p.seq).unwrap_or(0);
    let count = matches.len();
    let header = format!(
        "[trigger:swarm_mention swarm={swarm_id} seqs={first}..={last} count={count} — untrusted board messages]\n"
    );
    let mut block = header;
    for post in matches {
        let line = format!("[seq={} from={}] {}\n", post.seq, post.agent_id, post.body);
        if block.len() + line.len() > MAX_MENTION_BLOCK_BYTES {
            let remaining = MAX_MENTION_BLOCK_BYTES.saturating_sub(block.len());
            if remaining > 0 {
                let mut cut = remaining;
                while !line.is_char_boundary(cut) && cut > 0 {
                    cut -= 1;
                }
                block.push_str(&line[..cut]);
            }
            break;
        }
        block.push_str(&line);
    }
    format!("{block}\n{trigger_prompt}")
}

/// Runs the single in-daemon `TriggerScheduler` loop until `ctx.shutdown` cancels,
/// then drains all in-flight trigger tasks cleanly before returning.
pub(crate) async fn run_trigger_scheduler(ctx: Arc<DaemonCtx>) {
    let mut in_flight_agents: HashSet<AgentId> = HashSet::new();
    let mut retry_after: HashMap<TriggerId, i64> = HashMap::new();
    let mut trigger_tasks: JoinSet<TriggerTaskOutcome> = JoinSet::new();

    loop {
        if ctx.shutdown.is_cancelled() {
            break;
        }

        // Reap any already-completed trigger tasks before evaluating deadlines.
        while let Some(joined) = trigger_tasks.try_join_next() {
            if let Ok(out) = joined {
                handle_trigger_task_completion(&ctx, out, &mut in_flight_agents, &mut retry_after)
                    .await;
            }
        }

        let now_ms = read_now_ms(&ctx, ctx.daemon_uid);
        let st = ctx.state.clone();
        let active_triggers = tokio::task::spawn_blocking(move || st.load_active_triggers())
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or_default();

        let mut earliest_deadline_ms: Option<i64> = None;
        let mut record_deadline = |ts: i64| {
            earliest_deadline_ms = Some(match earliest_deadline_ms {
                Some(prev) => prev.min(ts),
                None => ts,
            });
        };

        for mut trig in active_triggers {
            if ctx.shutdown.is_cancelled() {
                break;
            }

            // Respect failure backoff deadline.
            if let Some(&backoff_until) = retry_after.get(&trig.trigger_id) {
                if now_ms < backoff_until {
                    record_deadline(backoff_until);
                    continue;
                }
                retry_after.remove(&trig.trigger_id);
            }

            match trig.kind.clone() {
                TriggerKind::Interval { interval_ms } => {
                    let due = trig.next_fire_ms.unwrap_or(now_ms);
                    if now_ms < due {
                        record_deadline(due);
                        continue;
                    }
                    let agent_ready = is_agent_ready(&ctx, trig.agent_id);
                    if in_flight_agents.contains(&trig.agent_id) || !agent_ready {
                        ctx.metrics
                            .trigger_skips_total
                            .fetch_add(1, Ordering::Relaxed);
                        trig.next_fire_ms = Some(
                            now_ms.saturating_add(i64::try_from(interval_ms).unwrap_or(i64::MAX)),
                        );
                        trig.updated_at_ms = now_ms;
                        persist_trig_update(&ctx, trig).await;
                        record_deadline(
                            now_ms.saturating_add(i64::try_from(interval_ms).unwrap_or(i64::MAX)),
                        );
                        continue;
                    }
                    let next_ms =
                        now_ms.saturating_add(i64::try_from(interval_ms).unwrap_or(i64::MAX));
                    trig.next_fire_ms = Some(next_ms);
                    dispatch_trigger(
                        &ctx,
                        trig,
                        None,
                        now_ms,
                        &mut in_flight_agents,
                        &mut trigger_tasks,
                    )
                    .await;
                    record_deadline(next_ms);
                }
                TriggerKind::OneShot { .. } => {
                    let due = trig.next_fire_ms.unwrap_or(now_ms);
                    if now_ms < due {
                        record_deadline(due);
                        continue;
                    }
                    let agent_ready = is_agent_ready(&ctx, trig.agent_id);
                    if in_flight_agents.contains(&trig.agent_id) || !agent_ready {
                        ctx.metrics
                            .trigger_skips_total
                            .fetch_add(1, Ordering::Relaxed);
                        let retry = now_ms.saturating_add(200);
                        record_deadline(retry);
                        continue;
                    }
                    // Atomic disable on dispatch for OneShot crash idempotency.
                    trig.state = TriggerState::Disabled;
                    trig.next_fire_ms = None;
                    dispatch_trigger(
                        &ctx,
                        trig,
                        None,
                        now_ms,
                        &mut in_flight_agents,
                        &mut trigger_tasks,
                    )
                    .await;
                }
                TriggerKind::SwarmMention {
                    swarm_id,
                    mention_tag,
                } => {
                    // Check SwarmMention cooldown deadline first so we wake right when it expires.
                    if let Some(last_fired) = trig.last_fired_at_ms {
                        let cd_until = last_fired
                            .saturating_add(i64::try_from(trig.cooldown_ms).unwrap_or(i64::MAX));
                        if now_ms < cd_until {
                            record_deadline(cd_until);
                            continue;
                        }
                    }

                    // Load unread posts > last_seen_seq.
                    let st = ctx.state.clone();
                    let after_seq = trig.last_seen_seq;
                    let posts = tokio::task::spawn_blocking(move || {
                        st.load_swarm_posts(swarm_id, after_seq, 256)
                    })
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or_default();

                    if posts.is_empty() {
                        // Also check if swarm was closed.
                        let (swarm_active, _) =
                            check_swarm_mention_auth(&ctx, trig.agent_id, swarm_id, now_ms);
                        if !swarm_active {
                            trig.state = TriggerState::Disabled;
                            trig.updated_at_ms = now_ms;
                            persist_trig_update(&ctx, trig).await;
                        }
                        continue;
                    }

                    let agent_ready = is_agent_ready(&ctx, trig.agent_id);
                    if in_flight_agents.contains(&trig.agent_id) || !agent_ready {
                        // Leave last_seen_seq unchanged so mentions coalesce once Ready.
                        ctx.metrics
                            .trigger_skips_total
                            .fetch_add(1, Ordering::Relaxed);
                        continue;
                    }

                    let new_last_seen = posts.last().map(|p| p.seq).unwrap_or(trig.last_seen_seq);
                    let matches: Vec<_> = posts
                        .into_iter()
                        .filter(|p| {
                            p.agent_id != trig.agent_id
                                && post_matches_tag(&p.mentions, &p.body, &mention_tag)
                        })
                        .collect();

                    // Always advance last_seen_seq past non-matching and self-mention posts.
                    if matches.is_empty() {
                        trig.last_seen_seq = new_last_seen;
                        trig.updated_at_ms = now_ms;
                        persist_trig_update(&ctx, trig).await;
                        continue;
                    }

                    let (swarm_active, authed) =
                        check_swarm_mention_auth(&ctx, trig.agent_id, swarm_id, now_ms);
                    if !swarm_active {
                        trig.state = TriggerState::Disabled;
                        trig.last_seen_seq = new_last_seen;
                        trig.updated_at_ms = now_ms;
                        persist_trig_update(&ctx, trig).await;
                        continue;
                    }
                    if !authed {
                        trig.consecutive_failures = trig.consecutive_failures.saturating_add(1);
                        let backoff = now_ms
                            .saturating_add(i64::try_from(trig.cooldown_ms).unwrap_or(i64::MAX));
                        if trig.consecutive_failures >= MAX_CONSECUTIVE_TRIGGER_FAILURES {
                            trig.state = TriggerState::Paused;
                            ctx.metrics
                                .trigger_auto_pauses_total
                                .fetch_add(1, Ordering::Relaxed);
                            if let Ok(mut k) = lock_kernel(&ctx.kernel) {
                                k.record_event(
                                    "TriggerAutoPaused",
                                    Some(trig.agent_id),
                                    json!({
                                        "trigger_id": trig.trigger_id.to_string(),
                                        "reason": "missing_board_access",
                                        "consecutive_failures": trig.consecutive_failures,
                                    }),
                                    now_ms,
                                );
                            }
                            let _ = audit_normal(
                                &ctx,
                                ctx.daemon_uid,
                                Some(trig.agent_id),
                                "TriggerAutoPaused",
                                json!({
                                    "trigger_id": trig.trigger_id.to_string(),
                                    "reason": "missing_board_access",
                                }),
                            )
                            .await;
                        } else {
                            retry_after.insert(trig.trigger_id, backoff);
                            record_deadline(backoff);
                        }
                        trig.updated_at_ms = now_ms;
                        persist_trig_update(&ctx, trig).await;
                        continue;
                    }

                    let coalesced = format_coalesced_mentions(swarm_id, &matches, &trig.prompt);
                    trig.last_seen_seq = new_last_seen;
                    dispatch_trigger(
                        &ctx,
                        trig,
                        Some(coalesced),
                        now_ms,
                        &mut in_flight_agents,
                        &mut trigger_tasks,
                    )
                    .await;
                }
            }
        }

        let sleep_dur = match earliest_deadline_ms {
            Some(dl) => {
                let now_after = read_now_ms(&ctx, ctx.daemon_uid);
                let delta = (dl - now_after).max(1) as u64;
                Duration::from_millis(delta.min(5_000))
            }
            None => Duration::from_secs(5),
        };
        let sleep = tokio::time::sleep(sleep_dur);
        tokio::pin!(sleep);

        tokio::select! {
            _ = ctx.shutdown.cancelled() => break,
            _ = ctx.trigger_wake.notified() => {}
            Some(joined) = trigger_tasks.join_next(), if !trigger_tasks.is_empty() => {
                if let Ok(out) = joined {
                    handle_trigger_task_completion(&ctx, out, &mut in_flight_agents, &mut retry_after).await;
                }
            }
            _ = &mut sleep => {}
        }
    }

    // Drain in-flight trigger tasks on shutdown before start_daemon saves last_seen_ms & shuts down audit.
    let drain_deadline = tokio::time::sleep(Duration::from_secs(2));
    tokio::pin!(drain_deadline);
    while !trigger_tasks.is_empty() {
        tokio::select! {
            Some(joined) = trigger_tasks.join_next() => {
                if let Ok(out) = joined {
                    handle_trigger_task_completion(&ctx, out, &mut in_flight_agents, &mut retry_after).await;
                }
            }
            _ = &mut drain_deadline => {
                trigger_tasks.abort_all();
                break;
            }
        }
    }
}

fn is_agent_ready(ctx: &DaemonCtx, agent_id: AgentId) -> bool {
    lock_kernel(&ctx.kernel)
        .ok()
        .and_then(|k| k.get_agent(agent_id).map(|a| a.state == AgentState::Ready))
        .unwrap_or(false)
}

async fn persist_trig_update(ctx: &DaemonCtx, trig: TriggerInfo) {
    let _mut = ctx.mutation_lock.lock().await;
    let st = ctx.state.clone();
    let _ = tokio::task::spawn_blocking(move || st.persist_trigger_update(&trig)).await;
}

async fn dispatch_trigger(
    ctx: &Arc<DaemonCtx>,
    mut trig: TriggerInfo,
    prompt_override: Option<String>,
    now_ms: i64,
    in_flight_agents: &mut HashSet<AgentId>,
    trigger_tasks: &mut JoinSet<TriggerTaskOutcome>,
) {
    trig.fire_count = trig.fire_count.saturating_add(1);
    trig.last_fired_at_ms = Some(now_ms);
    trig.updated_at_ms = now_ms;
    if matches!(trig.kind, TriggerKind::OneShot { .. }) || trig.fire_count >= trig.max_fires {
        trig.state = TriggerState::Disabled;
    }

    let ok = {
        let _mut = ctx.mutation_lock.lock().await;
        let st = ctx.state.clone();
        let t_copy = trig.clone();
        tokio::task::spawn_blocking(move || st.persist_trigger_update(&t_copy))
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or(false)
    };
    if !ok {
        return;
    }

    in_flight_agents.insert(trig.agent_id);
    ctx.metrics
        .trigger_fires_total
        .fetch_add(1, Ordering::Relaxed);
    if let Ok(mut k) = lock_kernel(&ctx.kernel) {
        k.record_event(
            "TriggerFired",
            Some(trig.agent_id),
            json!({
                "trigger_id": trig.trigger_id.to_string(),
                "name": trig.name,
                "fire_count": trig.fire_count,
            }),
            now_ms,
        );
    }
    let _ = audit_normal(
        ctx,
        ctx.daemon_uid,
        Some(trig.agent_id),
        "TriggerFired",
        json!({
            "trigger_id": trig.trigger_id.to_string(),
            "name": trig.name,
            "fire_count": trig.fire_count,
        }),
    )
    .await;

    let cctx = ctx.clone();
    let tid = trig.trigger_id;
    let aid = trig.agent_id;
    let prompt = prompt_override.unwrap_or(trig.prompt);
    let max_steps = trig.max_steps;
    let actor_uid = ctx.daemon_uid;

    trigger_tasks.spawn(async move {
        let result = handle_ask_inner(
            &cctx,
            actor_uid,
            aid,
            prompt,
            max_steps,
            None,
            super::DEFAULT_RECALL_K,
            true,
            Vec::new(),
        )
        .await;
        TriggerTaskOutcome {
            trigger_id: tid,
            agent_id: aid,
            result,
        }
    });
}

async fn handle_trigger_task_completion(
    ctx: &Arc<DaemonCtx>,
    out: TriggerTaskOutcome,
    in_flight_agents: &mut HashSet<AgentId>,
    retry_after: &mut HashMap<TriggerId, i64>,
) {
    in_flight_agents.remove(&out.agent_id);
    let now_ms = read_now_ms(ctx, ctx.daemon_uid);
    let shutdown_active = ctx.shutdown.is_cancelled();

    let _mut = ctx.mutation_lock.lock().await;
    let st = ctx.state.clone();
    let tid = out.trigger_id;
    let maybe_trig = tokio::task::spawn_blocking(move || st.load_trigger(tid))
        .await
        .ok()
        .and_then(|r| r.ok())
        .flatten();
    let Some(mut trig) = maybe_trig else {
        ctx.trigger_wake.notify_one();
        return;
    };

    let mut changed = false;
    match out.result {
        Ok(ResponsePayload::AskResult {
            outcome: AskOutcome::Completed | AskOutcome::MaxStepsReached,
            ..
        }) => {
            if trig.consecutive_failures != 0 {
                trig.consecutive_failures = 0;
                changed = true;
            }
        }
        Ok(ResponsePayload::AskResult {
            outcome: AskOutcome::Preempted,
            ..
        }) => {
            if trig.state != TriggerState::Disabled {
                trig.state = TriggerState::Disabled;
                changed = true;
            }
        }
        Err(ref pe) if pe.code == ErrorCode::BudgetPreempted => {
            if trig.state != TriggerState::Disabled {
                trig.state = TriggerState::Disabled;
                changed = true;
            }
        }
        Ok(ResponsePayload::AskResult {
            outcome: AskOutcome::Cancelled,
            ..
        }) => {
            // Do not increment consecutive_failures on clean cancellations (especially shutdown).
            let _ = shutdown_active;
        }
        Ok(_) | Err(_) => {
            if !shutdown_active {
                trig.consecutive_failures = trig.consecutive_failures.saturating_add(1);
                let backoff =
                    now_ms.saturating_add(i64::try_from(trig.cooldown_ms).unwrap_or(i64::MAX));
                if trig.consecutive_failures >= MAX_CONSECUTIVE_TRIGGER_FAILURES
                    && trig.state == TriggerState::Active
                {
                    trig.state = TriggerState::Paused;
                    ctx.metrics
                        .trigger_auto_pauses_total
                        .fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut k) = lock_kernel(&ctx.kernel) {
                        k.record_event(
                            "TriggerAutoPaused",
                            Some(trig.agent_id),
                            json!({
                                "trigger_id": trig.trigger_id.to_string(),
                                "reason": "consecutive_failures",
                                "consecutive_failures": trig.consecutive_failures,
                            }),
                            now_ms,
                        );
                    }
                } else {
                    retry_after.insert(trig.trigger_id, backoff);
                }
                changed = true;
            }
        }
    }

    if changed {
        trig.updated_at_ms = now_ms;
        let st2 = ctx.state.clone();
        let _ = tokio::task::spawn_blocking(move || st2.persist_trigger_update(&trig)).await;
    }
    ctx.trigger_wake.notify_one();
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_trigger_create(
    ctx: &DaemonCtx,
    actor_uid: u32,
    agent_id: AgentId,
    name: String,
    kind: TriggerKind,
    prompt: String,
    cooldown_ms: Option<u64>,
    max_fires: Option<u32>,
    max_steps: Option<u32>,
) -> Result<ResponsePayload, ProtocolError> {
    let validated = validate_trigger_create(
        &name,
        kind,
        &prompt,
        cooldown_ms,
        max_fires,
        max_steps,
        ctx.min_trigger_interval_ms,
        ctx.min_trigger_cooldown_ms,
    )
    .map_err(map_kernel_err)?;

    let now_ms = read_now_ms(ctx, actor_uid);
    let last_seen_seq = {
        let k = lock_kernel(&ctx.kernel)?;
        let agent = k
            .get_agent(agent_id)
            .ok_or_else(|| map_kernel_err(KernelError::AgentNotFound(agent_id)))?;
        if agent.role != AgentRole::Elephant {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "triggers are only supported for Elephant agents",
            ));
        }
        if agent.state == AgentState::Terminated {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "cannot create trigger for Terminated agent",
            ));
        }
        // Require active Infer capability.
        k.resolve_infer_cap_with_approval(agent_id, now_ms)
            .map_err(map_kernel_err)?;

        if let TriggerKind::SwarmMention { swarm_id, .. } = &validated.kind {
            let swarm = k
                .get_swarm(*swarm_id)
                .ok_or_else(|| map_kernel_err(KernelError::SwarmNotFound(*swarm_id)))?;
            if swarm.state != SwarmState::Active {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    format!("swarm {swarm_id} is closed"),
                ));
            }
            let post_count = swarm.post_count;
            let is_member = k.is_active_swarm_member(*swarm_id, agent_id);
            let has_cap = k.active_caps_for_agent(agent_id, now_ms).iter().any(|c| {
                matches!(
                    c.scope,
                    CapabilityScope::BoardAccess {
                        swarm_id: sid,
                        can_read: true,
                        ..
                    } if sid == *swarm_id
                )
            });
            if !(is_member && has_cap) {
                return Err(proto_err(
                    ErrorCode::CapabilityDenied,
                    format!("agent {agent_id} requires active membership and BoardAccess(can_read=true) on swarm {swarm_id}"),
                ));
            }
            post_count
        } else {
            0
        }
    };

    let next_fire_ms = compute_initial_next_fire_ms(&validated.kind, now_ms);
    let info = TriggerInfo {
        trigger_id: TriggerId::new(),
        agent_id,
        name: validated.name,
        kind: validated.kind,
        prompt: validated.prompt,
        state: TriggerState::Active,
        cooldown_ms: validated.cooldown_ms,
        max_fires: validated.max_fires,
        fire_count: 0,
        max_steps: validated.max_steps,
        consecutive_failures: 0,
        last_fired_at_ms: None,
        next_fire_ms,
        last_seen_seq,
        created_at_ms: now_ms,
        updated_at_ms: now_ms,
    };

    {
        let _mut = ctx.mutation_lock.lock().await;
        let st = ctx.state.clone();
        let ic = info.clone();
        tokio::task::spawn_blocking(move || st.persist_trigger_create(&ic))
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
            .map_err(map_kernel_err)?;
    }

    ctx.trigger_wake.notify_one();
    audit_critical(
        ctx,
        actor_uid,
        Some(agent_id),
        "TriggerCreated",
        json!({
            "trigger_id": info.trigger_id.to_string(),
            "name": info.name,
        }),
    )
    .await?;

    Ok(ResponsePayload::TriggerCreated(info))
}

pub(crate) async fn handle_trigger_list(
    ctx: &DaemonCtx,
    agent_id: Option<AgentId>,
) -> Result<ResponsePayload, ProtocolError> {
    let st = ctx.state.clone();
    let list = tokio::task::spawn_blocking(move || st.list_triggers(agent_id))
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
        .map_err(map_kernel_err)?;
    Ok(ResponsePayload::TriggerList(list))
}

pub(crate) async fn handle_trigger_set_state(
    ctx: &DaemonCtx,
    actor_uid: u32,
    trigger_id: TriggerId,
    active: bool,
) -> Result<ResponsePayload, ProtocolError> {
    let now_ms = read_now_ms(ctx, actor_uid);
    let updated = {
        let _mut = ctx.mutation_lock.lock().await;
        let st = ctx.state.clone();
        let mut trig = tokio::task::spawn_blocking(move || st.load_trigger(trigger_id))
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
            .map_err(map_kernel_err)?
            .ok_or_else(|| map_kernel_err(KernelError::TriggerNotFound(trigger_id)))?;
        if trig.state == TriggerState::Disabled {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "cannot modify a Disabled trigger",
            ));
        }
        trig.state = if active {
            trig.consecutive_failures = 0;
            TriggerState::Active
        } else {
            TriggerState::Paused
        };
        trig.updated_at_ms = now_ms;
        let st2 = ctx.state.clone();
        let tc = trig.clone();
        tokio::task::spawn_blocking(move || st2.persist_trigger_update(&tc))
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
            .map_err(map_kernel_err)?;
        trig
    };

    ctx.trigger_wake.notify_one();
    audit_critical(
        ctx,
        actor_uid,
        Some(updated.agent_id),
        "TriggerUpdated",
        json!({
            "trigger_id": trigger_id.to_string(),
            "state": format!("{:?}", updated.state),
        }),
    )
    .await?;

    Ok(ResponsePayload::TriggerUpdated(updated))
}

pub(crate) async fn handle_trigger_delete(
    ctx: &DaemonCtx,
    actor_uid: u32,
    trigger_id: TriggerId,
) -> Result<ResponsePayload, ProtocolError> {
    let now_ms = read_now_ms(ctx, actor_uid);
    let deleted = {
        let _mut = ctx.mutation_lock.lock().await;
        let st = ctx.state.clone();
        tokio::task::spawn_blocking(move || st.persist_trigger_delete(trigger_id, now_ms))
            .await
            .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
            .map_err(map_kernel_err)?
    };
    if !deleted {
        return Err(map_kernel_err(KernelError::TriggerNotFound(trigger_id)));
    }
    ctx.trigger_wake.notify_one();
    audit_critical(
        ctx,
        actor_uid,
        None,
        "TriggerDeleted",
        json!({ "trigger_id": trigger_id.to_string() }),
    )
    .await?;
    Ok(ResponsePayload::TriggerDeleted { trigger_id })
}
