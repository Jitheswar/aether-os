use std::sync::atomic::Ordering;
use std::time::Duration;

use aether_kernel::swarm::MAX_SWARM_READ_LIMIT;
use aether_kernel::KernelError;
use aether_proto::{
    AgentId, CapId, CapabilityScope, ErrorCode, ProtocolError, SwarmId, SwarmState,
};
use serde_json::json;
use tokio_util::sync::CancellationToken;

use super::protocol::*;
use super::*;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_swarm_post(
    ctx: &DaemonCtx,
    actor_uid: u32,
    swarm_id: SwarmId,
    agent_id: AgentId,
    cap_id: Option<CapId>,
    body: &str,
    mentions: Option<&[String]>,
    already_rate_charged: bool,
) -> Result<aether_proto::SwarmPostView, ProtocolError> {
    let _mutation = ctx.mutation_lock.lock().await;
    let now = read_now_ms(ctx, actor_uid);
    let post = match (|| -> Result<aether_proto::SwarmPostView, ProtocolError> {
        let mut k = lock_kernel(&ctx.kernel)?;
        let cap_ids = if let Some(cid) = cap_id {
            let (cap, _) = k
                .verify_agent_cap(agent_id, cid, now)
                .map_err(map_kernel_err)?;
            match cap.scope {
                CapabilityScope::BoardAccess {
                    swarm_id: cs,
                    can_post: true,
                    ..
                } if cs == swarm_id => vec![cap.cap_id],
                _ => {
                    return Err(proto_err(
                        ErrorCode::CapabilityDenied,
                        format!("capability {cid} does not grant board_post on swarm {swarm_id}"),
                    ));
                }
            }
        } else {
            let (resolved, _, _) = k
                .resolve_tool_cap_with_approval(
                    agent_id,
                    "board_post",
                    &json!({ "swarm_id": swarm_id.to_string() }),
                    now,
                )
                .map_err(map_kernel_err)?;
            resolved.watched_cap_ids
        };
        let post = k
            .prepare_swarm_post(swarm_id, agent_id, body, mentions, now)
            .map_err(map_kernel_err)?;
        if !already_rate_charged {
            k.check_and_record_rate_limits(&cap_ids, now)
                .map_err(map_kernel_err)?;
        }
        Ok(post)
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
    ctx.trigger_wake.notify_one();
    Ok(post)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_swarm_read(
    ctx: &DaemonCtx,
    actor_uid: u32,
    swarm_id: SwarmId,
    agent_id: Option<AgentId>,
    cap_id: Option<CapId>,
    after_seq: u64,
    limit: usize,
    wait_ms: u64,
    extra_cancel: Option<CancellationToken>,
    already_rate_charged: bool,
) -> Result<(Vec<aether_proto::SwarmPostView>, bool), ProtocolError> {
    if agent_id.is_none() && cap_id.is_some() {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            "cap_id requires agent_id on SwarmRead",
        ));
    }
    let clamped_limit = limit.min(MAX_SWARM_READ_LIMIT);
    let clamped_wait = wait_ms.min(MAX_SUBSCRIBE_WAIT_MS);

    let check_cap =
        |now: i64, charge_rate: bool| -> Result<Option<CancellationToken>, ProtocolError> {
            let Some(aid) = agent_id else {
                return Ok(None);
            };
            let mut k = lock_kernel(&ctx.kernel)?;
            if let Some(cid) = cap_id {
                let (cap, tok) = k.verify_agent_cap(aid, cid, now).map_err(map_kernel_err)?;
                match cap.scope {
                    CapabilityScope::BoardAccess {
                        swarm_id: cs,
                        can_read: true,
                        ..
                    } if cs == swarm_id => {
                        if charge_rate {
                            k.check_and_record_rate_limits(&[cap.cap_id], now)
                                .map_err(map_kernel_err)?;
                        }
                        Ok(Some(tok))
                    }
                    _ => Err(proto_err(
                        ErrorCode::CapabilityDenied,
                        format!("capability {cid} does not grant board_read on swarm {swarm_id}"),
                    )),
                }
            } else {
                let (resolved, _, toks) = k
                    .resolve_tool_cap_with_approval(
                        aid,
                        "board_read",
                        &json!({ "swarm_id": swarm_id.to_string() }),
                        now,
                    )
                    .map_err(map_kernel_err)?;
                if charge_rate {
                    k.check_and_record_rate_limits(&resolved.watched_cap_ids, now)
                        .map_err(map_kernel_err)?;
                }
                let primary_tok = resolved
                    .watched_cap_ids
                    .iter()
                    .position(|id| *id == resolved.cap_id)
                    .and_then(|idx| toks.get(idx).cloned())
                    .or_else(|| toks.into_iter().next());
                Ok(primary_tok)
            }
        };

    let cap_tok = match check_cap(read_now_ms(ctx, actor_uid), !already_rate_charged) {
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
        // Do NOT re-charge sliding-window rate limits on long-poll wakeup.
        let _ = check_cap(read_now_ms(ctx, actor_uid), false)?;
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
