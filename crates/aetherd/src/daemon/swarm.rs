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
use super::delegate::*;
#[allow(unused_imports)]
use super::protocol::*;
#[allow(unused_imports)]
use super::tools::*;
#[allow(unused_imports)]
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
