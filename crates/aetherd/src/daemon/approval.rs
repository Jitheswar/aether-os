use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aether_kernel::cap::ResolvedToolCap;
use aether_kernel::sched::TurnPermit;
use aether_kernel::KernelError;
use aether_proto::{
    AgentId, AgentState, ApprovalDecision, ApprovalId, ApprovalStatus, CapId, ErrorCode,
    PendingApprovalRecord, ProtocolError, ResponsePayload,
};
use reqwest::Url;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

use crate::state::MAX_PENDING_APPROVALS;

use super::protocol::{
    audit_critical, audit_normal, combine_cancel, lock_kernel, map_kernel_err, proto_err,
};
use super::{read_now_ms, DaemonCtx};

pub const MAX_ACTION_SUMMARY_BYTES: usize = 512;
pub const MAX_DECISION_NOTE_BYTES: usize = 512;

pub(crate) struct ApprovalWaiter {
    pub(crate) tx: oneshot::Sender<ApprovalDecision>,
    pub(crate) watched_cap_ids: Vec<CapId>,
}

pub(crate) type ApprovalWaiters = Arc<Mutex<HashMap<ApprovalId, ApprovalWaiter>>>;

struct ApprovalWaiterDropGuard {
    waiters: ApprovalWaiters,
    state: crate::state::StateStore,
    clock: Arc<super::MonotonicClock>,
    approval_id: ApprovalId,
    armed: bool,
}

impl ApprovalWaiterDropGuard {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ApprovalWaiterDropGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if let Ok(mut map) = self.waiters.lock() {
            map.remove(&self.approval_id);
        }
        let st = self.state.clone();
        let aid = self.approval_id;
        let ts = self.clock.now_ms().0;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn_blocking(move || {
                let _ = st.expire_or_cancel_pending_approval(
                    aid,
                    ApprovalStatus::Cancelled,
                    "waiter dropped",
                    ts,
                );
            });
        }
    }
}

/// Outcome of awaiting an HITL approval decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ApprovalWaitOutcome {
    Approved,
    Denied { reason: String },
    Expired { reason: String },
    CapabilityRevoked { reason: String },
    TurnCancelled { reason: String },
    Error(ProtocolError),
}

/// Canonicalizes a JSON value by sorting object keys recursively for deterministic hashing.
fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

/// Computes SHA-256 hex digest over sorted-key canonical JSON:
/// `{agent_id, cap_id, tool_name, turn_gen, canonical_args}`.
pub(crate) fn canonical_args_sha256(
    agent_id: AgentId,
    cap_id: CapId,
    tool_name: &str,
    turn_gen: u64,
    canonical_args: &Value,
) -> String {
    let envelope = json!({
        "agent_id": agent_id.to_string(),
        "canonical_args": canonical_args,
        "cap_id": cap_id.to_string(),
        "tool_name": tool_name,
        "turn_gen": turn_gen,
    });
    let canonical = canonicalize_json(&envelope);
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn clamp_summary(mut s: String) -> String {
    if s.len() <= MAX_ACTION_SUMMARY_BYTES {
        return s;
    }
    let mut cut = MAX_ACTION_SUMMARY_BYTES;
    while !s.is_char_boundary(cut) && cut > 0 {
        cut -= 1;
    }
    s.truncate(cut);
    s
}

/// Strict secret-redaction allowlist (unclamped) for `pending_approvals.action_summary`,
/// `ToolStarted`, and `ToolCompleted`. Always pass through [`scrub_and_clamp_summary`]
/// before emitting or persisting so stored secrets are scrubbed BEFORE `512` B truncation.
pub(crate) fn format_redacted_summary_raw(tool_name: &str, canonical_args: &Value) -> String {
    match tool_name {
        "fs_write" => {
            let path = canonical_args
                .get("rel_path")
                .and_then(|v| v.as_str())
                .unwrap_or("?");
            let bytes = canonical_args
                .get("content_bytes")
                .and_then(|v| v.as_u64())
                .or_else(|| {
                    canonical_args
                        .get("content_utf8")
                        .and_then(|v| v.as_str())
                        .map(|t| t.len() as u64)
                })
                .unwrap_or(0);
            format!("fs_write path={path} bytes={bytes}")
        }
        "fs_read" => {
            let path = canonical_args
                .get("rel_path")
                .and_then(|v| v.as_str())
                .unwrap_or("?");
            format!("fs_read path={path}")
        }
        "exec" => {
            let bin = canonical_args
                .get("bin")
                .and_then(|v| v.as_str())
                .unwrap_or("?");
            let argc = canonical_args
                .get("argc")
                .and_then(|v| v.as_u64())
                .or_else(|| {
                    canonical_args
                        .get("args")
                        .and_then(|v| v.as_array())
                        .map(|a| a.len() as u64)
                })
                .unwrap_or(0);
            format!("exec bin={bin} argc={argc}")
        }
        "http_fetch" => {
            let method = canonical_args
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("GET")
                .to_ascii_uppercase();
            let raw_url = canonical_args
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let redacted_url = match Url::parse(raw_url) {
                Ok(parsed) => {
                    let host = match parsed.host_str() {
                        Some(h) if h.contains(':') && !h.starts_with('[') => format!("[{h}]"),
                        Some(h) => h.to_string(),
                        None => "invalid-host".to_string(),
                    };
                    let port_part = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
                    format!(
                        "{}://{}{}{}",
                        parsed.scheme(),
                        host,
                        port_part,
                        parsed.path()
                    )
                }
                Err(_) => "invalid-url".to_string(),
            };
            let body_bytes = canonical_args
                .get("body_bytes")
                .and_then(|v| v.as_u64())
                .or_else(|| {
                    canonical_args
                        .get("body_utf8")
                        .and_then(|v| v.as_str())
                        .map(|t| t.len() as u64)
                })
                .unwrap_or(0);
            if let Some(sec) = canonical_args.get("auth_secret").and_then(|v| v.as_str()) {
                format!(
                    "http_fetch method={method} url={redacted_url} body_bytes={body_bytes} auth_secret={sec}"
                )
            } else {
                format!("http_fetch method={method} url={redacted_url} body_bytes={body_bytes}")
            }
        }
        "board_post" => {
            let swarm = canonical_args
                .get("swarm_id")
                .and_then(|v| v.as_str())
                .unwrap_or("?");
            let bytes = canonical_args
                .get("body_bytes")
                .and_then(|v| v.as_u64())
                .or_else(|| {
                    canonical_args
                        .get("body")
                        .and_then(|v| v.as_str())
                        .map(|t| t.len() as u64)
                })
                .unwrap_or(0);
            format!("board_post swarm={swarm} bytes={bytes}")
        }
        "board_read" => {
            let swarm = canonical_args
                .get("swarm_id")
                .and_then(|v| v.as_str())
                .unwrap_or("?");
            let after_seq = canonical_args
                .get("after_seq")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            format!("board_read swarm={swarm} after_seq={after_seq}")
        }
        "delegate_goldfish" | "delegate_swarm" => {
            let tasks = canonical_args
                .get("tasks")
                .and_then(|v| v.as_u64())
                .unwrap_or(1);
            let budget = canonical_args
                .get("budget")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            format!("{tool_name} tasks={tasks} budget={budget}")
        }
        "semfs_index" => {
            let path = canonical_args
                .get("path")
                .and_then(|v| v.as_str())
                .unwrap_or("?");
            format!("semfs_index path={path}")
        }
        "semfs_query" | "recall_query" => {
            let k = canonical_args
                .get("k")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let qbytes = canonical_args
                .get("query_bytes")
                .and_then(|v| v.as_u64())
                .or_else(|| {
                    canonical_args
                        .get("query")
                        .and_then(|v| v.as_str())
                        .map(|t| t.len() as u64)
                })
                .unwrap_or(0);
            format!("{tool_name} k={k} query_bytes={qbytes}")
        }
        "infer" => {
            let turn = canonical_args
                .get("turn")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let max_tokens = canonical_args
                .get("max_tokens")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let mut summary = "infer".to_string();
            for key in ["model", "effort"] {
                if let Some(value) = canonical_args.get(key).and_then(|v| v.as_str()) {
                    summary.push_str(&format!(" {key}={value}"));
                }
            }
            format!("{summary} turn={turn} max_tokens={max_tokens}")
        }
        other => other.to_string(),
    }
}

/// Strict secret-redaction allowlist for `pending_approvals.action_summary` (`<= 512` B).
/// Never includes file contents, exec args, HTTP headers/bodies/queries/fragments,
/// board post bodies, delegation prompts, or search query text.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn format_redacted_summary(tool_name: &str, canonical_args: &Value) -> String {
    clamp_summary(format_redacted_summary_raw(tool_name, canonical_args))
}

/// Redacted placeholder returned if `load_all_secret_values()` fails while secrets exist.
pub(crate) const SUMMARY_REDACT_FALLBACK: &str = "[summary redacted: secret vault read failed]";

fn scrub_and_clamp_with_secrets(
    secrets_res: Result<Vec<aether_proto::SecretString>, String>,
    mut raw_summary: String,
) -> String {
    match secrets_res {
        Ok(secrets) => {
            for sec in secrets {
                raw_summary = aether_kernel::secret::scrub_secret_text(&raw_summary, sec.as_str());
            }
            clamp_summary(raw_summary)
        }
        Err(err) => {
            tracing::error!(error = %err, "failed to load stored secrets for summary scrubbing");
            SUMMARY_REDACT_FALLBACK.to_string()
        }
    }
}

/// Scrubs all stored secret values from `raw_summary` BEFORE truncating to
/// `MAX_ACTION_SUMMARY_BYTES` (512 B) on a UTF-8 boundary, preventing partial
/// secrets from surviving truncation. Fails closed with [`SUMMARY_REDACT_FALLBACK`]
/// if reading stored secrets fails while `secrets_stored > 0`.
pub(crate) async fn scrub_and_clamp_summary(ctx: &DaemonCtx, raw_summary: String) -> String {
    if ctx.metrics.secrets_stored.load(Ordering::Relaxed) > 0 {
        let st = ctx.state.clone();
        let secrets_res =
            match tokio::task::spawn_blocking(move || st.load_all_secret_values()).await {
                Ok(Ok(secrets)) => Ok(secrets),
                Ok(Err(e)) => Err(e.to_string()),
                Err(e) => Err(e.to_string()),
            };
        return scrub_and_clamp_with_secrets(secrets_res, raw_summary);
    }
    clamp_summary(raw_summary)
}

/// Drops any pending oneshot waiters for the given approval IDs (e.g. after pause/kill/revoke).
pub(crate) fn drop_approval_waiters(ctx: &DaemonCtx, approval_ids: &[ApprovalId]) {
    if approval_ids.is_empty() {
        return;
    }
    if let Ok(mut map) = ctx.approval_waiters.lock() {
        for aid in approval_ids {
            map.remove(aid);
        }
    }
}

/// Drops any pending oneshot waiters watching any of the given revoked capability IDs.
pub(crate) fn drop_approval_waiters_for_caps(ctx: &DaemonCtx, cap_ids: &[CapId]) {
    if cap_ids.is_empty() {
        return;
    }
    if let Ok(mut map) = ctx.approval_waiters.lock() {
        map.retain(|_, w| !w.watched_cap_ids.iter().any(|c| cap_ids.contains(c)));
    }
}

pub(crate) struct ApprovalRequest<'a> {
    pub(crate) agent_id: AgentId,
    pub(crate) actor_uid: u32,
    pub(crate) turn_gen: u64,
    pub(crate) expected_state: AgentState,
    pub(crate) tool_name: &'a str,
    pub(crate) canonical_args: Value,
    pub(crate) resolve_args: Value,
    pub(crate) resolved: ResolvedToolCap,
    pub(crate) turn_token: &'a CancellationToken,
    pub(crate) agent_priority: u8,
}

/// Persists a `pending_approvals` row, releases `turn_permit` to prevent `TurnGate`
/// deadlocks, awaits operator decision / expiry / revocation / cancellation, then
/// re-acquires `turn_permit` and re-verifies all invariants before returning `Approved`.
pub(crate) async fn request_and_wait_approval(
    ctx: &DaemonCtx,
    req: ApprovalRequest<'_>,
    turn_permit: &mut Option<TurnPermit>,
) -> ApprovalWaitOutcome {
    if turn_permit.is_none() {
        return ApprovalWaitOutcome::Error(proto_err(
            ErrorCode::CapabilityDenied,
            format!(
                "nested delegation cannot suspend for HITL approval on '{}'",
                req.tool_name
            ),
        ));
    }

    let now_ms = read_now_ms(ctx, req.actor_uid);
    let expires_at_ms =
        now_ms.saturating_add(i64::try_from(ctx.approval_timeout_ms).unwrap_or(60_000));
    let approval_id = ApprovalId::new();
    let args_sha256 = canonical_args_sha256(
        req.agent_id,
        req.resolved.cap_id,
        req.tool_name,
        req.turn_gen,
        &req.canonical_args,
    );
    let action_summary = scrub_and_clamp_summary(
        ctx,
        format_redacted_summary_raw(req.tool_name, &req.canonical_args),
    )
    .await;

    let record = PendingApprovalRecord {
        approval_id,
        agent_id: req.agent_id,
        cap_id: req.resolved.cap_id,
        tool_name: req.tool_name.to_string(),
        action_summary: action_summary.clone(),
        args_sha256: args_sha256.clone(),
        turn_gen: req.turn_gen,
        status: ApprovalStatus::Pending,
        decision_note: None,
        created_at_ms: now_ms,
        expires_at_ms,
        decided_at_ms: None,
    };

    let (decision_tx, decision_rx) = oneshot::channel::<ApprovalDecision>();
    let cap_tokens: Vec<CancellationToken>;
    {
        let _mut_guard = ctx.mutation_lock.lock().await;
        // Double-check turn ownership and cap tokens before persisting.
        match lock_kernel(&ctx.kernel) {
            Ok(k) => {
                if k.current_turn_gen(req.agent_id) != Some(req.turn_gen)
                    || req.turn_token.is_cancelled()
                {
                    return ApprovalWaitOutcome::TurnCancelled {
                        reason: "turn cancelled before approval wait".to_string(),
                    };
                }
                let mut toks = Vec::with_capacity(req.resolved.watched_cap_ids.len());
                for cid in &req.resolved.watched_cap_ids {
                    match k.verify_agent_cap(req.agent_id, *cid, now_ms) {
                        Ok((_, tok)) => {
                            if tok.is_cancelled() {
                                return ApprovalWaitOutcome::CapabilityRevoked {
                                    reason: format!("capability {cid} revoked"),
                                };
                            }
                            toks.push(tok);
                        }
                        Err(err) => {
                            return ApprovalWaitOutcome::CapabilityRevoked {
                                reason: format!("capability {cid} invalid: {err}"),
                            };
                        }
                    }
                }
                cap_tokens = toks;
            }
            Err(e) => return ApprovalWaitOutcome::Error(e),
        }

        let st = ctx.state.clone();
        let rec_clone = record.clone();
        let persist_res =
            tokio::task::spawn_blocking(move || st.persist_pending_approval(&rec_clone))
                .await
                .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))
                .and_then(|r| r.map_err(map_kernel_err));
        if let Err(e) = persist_res {
            return ApprovalWaitOutcome::Error(e);
        }

        if let Ok(mut waiters) = ctx.approval_waiters.lock() {
            waiters.insert(
                approval_id,
                ApprovalWaiter {
                    tx: decision_tx,
                    watched_cap_ids: req.resolved.watched_cap_ids.clone(),
                },
            );
        }
        if let Ok(mut k) = lock_kernel(&ctx.kernel) {
            k.record_event(
                "ApprovalRequested",
                Some(req.agent_id),
                json!({
                    "approval_id": approval_id.to_string(),
                    "cap_id": req.resolved.cap_id.to_string(),
                    "tool_name": req.tool_name,
                    "action_summary": action_summary,
                    "expires_at_ms": expires_at_ms,
                }),
                now_ms,
            );
        }
    }

    let _ = audit_normal(
        ctx,
        req.actor_uid,
        Some(req.agent_id),
        "ApprovalRequested",
        json!({
            "approval_id": approval_id.to_string(),
            "cap_id": req.resolved.cap_id.to_string(),
            "tool_name": req.tool_name,
            "action_summary": action_summary,
            "args_sha256": args_sha256,
            "turn_gen": req.turn_gen,
            "expires_at_ms": expires_at_ms,
        }),
    )
    .await;

    // Guard ensures waiter entry + Pending DB row are cleaned up if this future is dropped/aborted.
    let mut waiter_guard = ApprovalWaiterDropGuard {
        waiters: ctx.approval_waiters.clone(),
        state: ctx.state.clone(),
        clock: ctx.clock.clone(),
        approval_id,
        armed: true,
    };

    // Release TurnPermit BEFORE awaiting decision so other agents never deadlock.
    drop(turn_permit.take());

    let combined_cap_cancel = combine_cancel(&cap_tokens);
    let wait_duration = Duration::from_millis(ctx.approval_timeout_ms);
    let sleep = tokio::time::sleep(wait_duration);
    tokio::pin!(sleep);

    let outcome = tokio::select! {
        res = decision_rx => match res {
            Ok(ApprovalDecision::Approved) => ApprovalWaitOutcome::Approved,
            Ok(ApprovalDecision::Denied) => ApprovalWaitOutcome::Denied {
                reason: format!("approval {approval_id} denied by operator"),
            },
            Err(_) => {
                // Sender dropped: either pause/kill/revoke cancelled it or decide failed.
                let st = ctx.state.clone();
                let loaded = tokio::task::spawn_blocking(move || st.load_pending_approval(approval_id))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .flatten();
                match loaded.map(|r| r.status) {
                    Some(ApprovalStatus::Approved) => ApprovalWaitOutcome::Approved,
                    Some(ApprovalStatus::Denied) => ApprovalWaitOutcome::Denied {
                        reason: format!("approval {approval_id} denied by operator"),
                    },
                    Some(ApprovalStatus::Expired) => ApprovalWaitOutcome::Expired {
                        reason: format!("approval {approval_id} expired"),
                    },
                    _ => {
                        if req.turn_token.is_cancelled() || ctx.shutdown.is_cancelled() {
                            ApprovalWaitOutcome::TurnCancelled {
                                reason: format!("approval {approval_id} cancelled"),
                            }
                        } else {
                            ApprovalWaitOutcome::CapabilityRevoked {
                                reason: format!("approval {approval_id} cancelled"),
                            }
                        }
                    }
                }
            }
        },
        _ = &mut sleep => {
            if let Ok(mut waiters) = ctx.approval_waiters.lock() {
                waiters.remove(&approval_id);
            }
            let ts = read_now_ms(ctx, req.actor_uid);
            let transitioned = {
                let _mut = ctx.mutation_lock.lock().await;
                let st = ctx.state.clone();
                let t = tokio::task::spawn_blocking(move || {
                    st.expire_or_cancel_pending_approval(
                        approval_id,
                        ApprovalStatus::Expired,
                        "approval timeout",
                        ts,
                    )
                })
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or(false);
                if t {
                    ctx.metrics.approvals_expired_total.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if let Ok(mut k) = lock_kernel(&ctx.kernel) {
                        k.record_event(
                            "ApprovalDecided",
                            Some(req.agent_id),
                            json!({
                                "approval_id": approval_id.to_string(),
                                "status": "Expired",
                            }),
                            ts,
                        );
                    }
                }
                t
            };
            if transitioned {
                let _ = audit_normal(
                    ctx,
                    req.actor_uid,
                    Some(req.agent_id),
                    "ApprovalDecided",
                    json!({
                        "approval_id": approval_id.to_string(),
                        "status": "Expired",
                        "tool_name": req.tool_name,
                    }),
                )
                .await;
                ApprovalWaitOutcome::Expired {
                    reason: format!("approval {approval_id} expired after {}ms", ctx.approval_timeout_ms),
                }
            } else {
                // CAS returned false: ApprovalDecide(Approved/Denied) may have committed right before timeout.
                let st = ctx.state.clone();
                let loaded = tokio::task::spawn_blocking(move || st.load_pending_approval(approval_id))
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .flatten();
                match loaded.map(|r| r.status) {
                    Some(ApprovalStatus::Approved) => ApprovalWaitOutcome::Approved,
                    Some(ApprovalStatus::Denied) => ApprovalWaitOutcome::Denied {
                        reason: format!("approval {approval_id} denied by operator"),
                    },
                    Some(ApprovalStatus::Cancelled) => ApprovalWaitOutcome::TurnCancelled {
                        reason: format!("approval {approval_id} cancelled"),
                    },
                    _ => ApprovalWaitOutcome::Expired {
                        reason: format!("approval {approval_id} expired after {}ms", ctx.approval_timeout_ms),
                    },
                }
            }
        }
        _ = combined_cap_cancel.0.cancelled() => {
            if let Ok(mut waiters) = ctx.approval_waiters.lock() {
                waiters.remove(&approval_id);
            }
            let ts = read_now_ms(ctx, req.actor_uid);
            let transitioned = {
                let _mut = ctx.mutation_lock.lock().await;
                let st = ctx.state.clone();
                let t = tokio::task::spawn_blocking(move || {
                    st.expire_or_cancel_pending_approval(
                        approval_id,
                        ApprovalStatus::Cancelled,
                        "capability revoked",
                        ts,
                    )
                })
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or(false);
                if t {
                    if let Ok(mut k) = lock_kernel(&ctx.kernel) {
                        k.record_event(
                            "ApprovalDecided",
                            Some(req.agent_id),
                            json!({
                                "approval_id": approval_id.to_string(),
                                "status": "Cancelled",
                                "reason": "capability_revoked",
                            }),
                            ts,
                        );
                    }
                }
                t
            };
            if transitioned {
                let _ = audit_normal(
                    ctx,
                    req.actor_uid,
                    Some(req.agent_id),
                    "ApprovalDecided",
                    json!({
                        "approval_id": approval_id.to_string(),
                        "status": "Cancelled",
                        "reason": "capability_revoked",
                    }),
                )
                .await;
            }
            ApprovalWaitOutcome::CapabilityRevoked {
                reason: format!("capability revoked while awaiting approval {approval_id}"),
            }
        }
        _ = req.turn_token.cancelled() => {
            if let Ok(mut waiters) = ctx.approval_waiters.lock() {
                waiters.remove(&approval_id);
            }
            let ts = read_now_ms(ctx, req.actor_uid);
            let transitioned = {
                let _mut = ctx.mutation_lock.lock().await;
                let st = ctx.state.clone();
                let t = tokio::task::spawn_blocking(move || {
                    st.expire_or_cancel_pending_approval(
                        approval_id,
                        ApprovalStatus::Cancelled,
                        "turn cancelled",
                        ts,
                    )
                })
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or(false);
                if t {
                    if let Ok(mut k) = lock_kernel(&ctx.kernel) {
                        k.record_event(
                            "ApprovalDecided",
                            Some(req.agent_id),
                            json!({
                                "approval_id": approval_id.to_string(),
                                "status": "Cancelled",
                                "reason": "turn_cancelled",
                            }),
                            ts,
                        );
                    }
                }
                t
            };
            if transitioned {
                let _ = audit_normal(
                    ctx,
                    req.actor_uid,
                    Some(req.agent_id),
                    "ApprovalDecided",
                    json!({
                        "approval_id": approval_id.to_string(),
                        "status": "Cancelled",
                        "reason": "turn_cancelled",
                    }),
                )
                .await;
            }
            ApprovalWaitOutcome::TurnCancelled {
                reason: format!("turn cancelled while awaiting approval {approval_id}"),
            }
        }
        _ = ctx.shutdown.cancelled() => {
            if let Ok(mut waiters) = ctx.approval_waiters.lock() {
                waiters.remove(&approval_id);
            }
            let ts = read_now_ms(ctx, req.actor_uid);
            let _ = {
                let _mut = ctx.mutation_lock.lock().await;
                let st = ctx.state.clone();
                tokio::task::spawn_blocking(move || {
                    st.expire_or_cancel_pending_approval(
                        approval_id,
                        ApprovalStatus::Cancelled,
                        "daemon shutdown",
                        ts,
                    )
                })
                .await
            };
            ApprovalWaitOutcome::TurnCancelled {
                reason: "daemon shutting down".to_string(),
            }
        }
    };
    drop(combined_cap_cancel);
    waiter_guard.disarm();

    // For non-approved outcomes, re-acquire TurnPermit if turn is still alive so caller unwinds cleanly.
    if !matches!(outcome, ApprovalWaitOutcome::Approved) {
        if !req.turn_token.is_cancelled() && !ctx.shutdown.is_cancelled() {
            let reacquire_fut = ctx.turn_gate.acquire_with_priority(req.agent_priority);
            if let Ok(Ok(p)) = tokio::select! {
                r = reacquire_fut => Ok(r),
                _ = req.turn_token.cancelled() => Err(()),
                _ = ctx.shutdown.cancelled() => Err(()),
            } {
                *turn_permit = Some(p);
            }
        }
        return outcome;
    }

    // Re-acquire TurnPermit after approval, racing turn_token & shutdown.
    let reacquire_fut = ctx.turn_gate.acquire_with_priority(req.agent_priority);
    let new_permit = tokio::select! {
        res = reacquire_fut => match res {
            Ok(p) => p,
            Err(_) => {
                return ApprovalWaitOutcome::TurnCancelled {
                    reason: "turn cancelled while re-acquiring TurnPermit".to_string(),
                };
            }
        },
        _ = req.turn_token.cancelled() => {
            return ApprovalWaitOutcome::TurnCancelled {
                reason: "turn cancelled while re-acquiring TurnPermit".to_string(),
            };
        }
        _ = ctx.shutdown.cancelled() => {
            return ApprovalWaitOutcome::TurnCancelled {
                reason: "daemon shutting down".to_string(),
            };
        }
    };
    *turn_permit = Some(new_permit);

    // Verify persisted Approved row + canonical args_sha256.
    let st = ctx.state.clone();
    let loaded =
        match tokio::task::spawn_blocking(move || st.load_pending_approval(approval_id)).await {
            Ok(Ok(Some(rec))) => rec,
            Ok(Ok(None)) => {
                return ApprovalWaitOutcome::Error(map_kernel_err(KernelError::ApprovalNotFound(
                    approval_id,
                )));
            }
            Ok(Err(e)) => return ApprovalWaitOutcome::Error(map_kernel_err(e)),
            Err(e) => {
                return ApprovalWaitOutcome::Error(proto_err(ErrorCode::Internal, e.to_string()));
            }
        };
    if loaded.status != ApprovalStatus::Approved || loaded.args_sha256 != args_sha256 {
        return ApprovalWaitOutcome::Error(proto_err(
            ErrorCode::CapabilityDenied,
            format!("approval {approval_id} verification failed on resume"),
        ));
    }

    // Re-verify turn_gen, !turn_token.is_cancelled(), AgentState, and active caps (dual-cap safety).
    let now_resume = read_now_ms(ctx, req.actor_uid);
    let check_res = lock_kernel(&ctx.kernel).map(|k| {
        if req.turn_token.is_cancelled() || k.current_turn_gen(req.agent_id) != Some(req.turn_gen) {
            return ApprovalWaitOutcome::TurnCancelled {
                reason: "turn invalidated during approval resume".to_string(),
            };
        }
        let st = k.get_agent(req.agent_id).map(|a| a.state);
        if st != Some(req.expected_state) {
            return ApprovalWaitOutcome::TurnCancelled {
                reason: format!("agent state changed to {st:?} during approval resume"),
            };
        }
        // Ensure the originally approved cap_id itself is still active and valid.
        if let Err(err) = k.verify_agent_cap(req.agent_id, req.resolved.cap_id, now_resume) {
            return ApprovalWaitOutcome::CapabilityRevoked {
                reason: format!(
                    "approved capability {} no longer active: {err}",
                    req.resolved.cap_id
                ),
            };
        }
        let cap_check = if req.tool_name == "infer" {
            if let Some(model) = req.resolve_args.get("model").and_then(|v| v.as_str()) {
                k.resolve_infer_cap_for_model(req.agent_id, model, now_resume)
            } else {
                k.resolve_infer_cap_with_approval(req.agent_id, now_resume)
            }
        } else {
            k.resolve_tool_cap_with_approval(
                req.agent_id,
                req.tool_name,
                &req.resolve_args,
                now_resume,
            )
        };
        match cap_check {
            Ok(_) => ApprovalWaitOutcome::Approved,
            Err(err) => ApprovalWaitOutcome::CapabilityRevoked {
                reason: format!("capability check failed after approval: {err}"),
            },
        }
    });
    match check_res {
        Ok(o) => o,
        Err(e) => ApprovalWaitOutcome::Error(e),
    }
}

pub(crate) async fn handle_approval_list(
    ctx: &DaemonCtx,
    agent_id: Option<AgentId>,
    status: Option<ApprovalStatus>,
) -> Result<ResponsePayload, ProtocolError> {
    let st = ctx.state.clone();
    let list = tokio::task::spawn_blocking(move || st.list_pending_approvals(agent_id, status))
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
        .map_err(map_kernel_err)?;
    Ok(ResponsePayload::ApprovalList(list))
}

pub(crate) async fn handle_approval_decide(
    ctx: &DaemonCtx,
    actor_uid: u32,
    approval_id: ApprovalId,
    decision: ApprovalDecision,
    note: Option<String>,
) -> Result<ResponsePayload, ProtocolError> {
    if let Some(ref n) = note {
        if n.len() > MAX_DECISION_NOTE_BYTES {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                format!("decision note exceeds {MAX_DECISION_NOTE_BYTES} bytes"),
            ));
        }
    }
    let now_ms = read_now_ms(ctx, actor_uid);
    let updated = {
        let _mut = ctx.mutation_lock.lock().await;
        let st = ctx.state.clone();
        let note_clone = note.clone();
        let rec = tokio::task::spawn_blocking(move || {
            st.decide_pending_approval_atomic(approval_id, decision, note_clone.as_deref(), now_ms)
        })
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
        .map_err(map_kernel_err)?;

        match decision {
            ApprovalDecision::Approved => {
                ctx.metrics
                    .approvals_approved_total
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            ApprovalDecision::Denied => {
                ctx.metrics
                    .approvals_denied_total
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
        if let Ok(mut k) = lock_kernel(&ctx.kernel) {
            k.record_event(
                "ApprovalDecided",
                Some(rec.agent_id),
                json!({
                    "approval_id": approval_id.to_string(),
                    "status": format!("{:?}", rec.status),
                    "tool_name": rec.tool_name,
                }),
                now_ms,
            );
        }
        // Wake waiting turn AFTER DB commit.
        if let Ok(mut waiters) = ctx.approval_waiters.lock() {
            if let Some(waiter) = waiters.remove(&approval_id) {
                let _ = waiter.tx.send(decision);
            }
        }
        rec
    };

    audit_critical(
        ctx,
        actor_uid,
        Some(updated.agent_id),
        "ApprovalDecided",
        json!({
            "approval_id": approval_id.to_string(),
            "status": format!("{:?}", updated.status),
            "tool_name": updated.tool_name,
            "note": note,
            "max_pending_approvals": MAX_PENDING_APPROVALS,
        }),
    )
    .await?;

    Ok(ResponsePayload::ApprovalDecided(updated))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacted_summary_strips_secrets_and_brackets_ipv6() {
        let s1 = format_redacted_summary(
            "fs_write",
            &json!({"rel_path": "out.txt", "content_utf8": "secret=abc"}),
        );
        assert_eq!(s1, "fs_write path=out.txt bytes=10");
        assert!(!s1.contains("secret"));

        let s2 = format_redacted_summary(
            "http_fetch",
            &json!({
                "method": "post",
                "url": "https://[::1]:8443/api/v1?token=TOPSECRET#frag",
                "headers": [["Authorization", "Bearer XYZ"]],
                "body_utf8": "{\"pw\":\"123\"}"
            }),
        );
        assert_eq!(
            s2,
            "http_fetch method=POST url=https://[::1]:8443/api/v1 body_bytes=12"
        );
        assert!(!s2.contains("TOPSECRET"));
        assert!(!s2.contains("Bearer"));
        assert!(!s2.contains("pw"));

        let s3 = format_redacted_summary(
            "exec",
            &json!({"bin": "/usr/bin/echo", "args": ["secret-arg", "2"]}),
        );
        assert_eq!(s3, "exec bin=/usr/bin/echo argc=2");
        assert!(!s3.contains("secret-arg"));

        let s4 =
            format_redacted_summary("semfs_query", &json!({"k": 5, "query": "private password"}));
        assert_eq!(s4, "semfs_query k=5 query_bytes=16");
        assert!(!s4.contains("private"));

        let s5 = format_redacted_summary(
            "board_post",
            &json!({"swarm_id": "s1", "body": "confidential"}),
        );
        assert_eq!(s5, "board_post swarm=s1 bytes=12");
        assert!(!s5.contains("confidential"));

        let long_path = "a/".repeat(400);
        let s6 = format_redacted_summary("fs_read", &json!({"rel_path": long_path}));
        assert!(s6.len() <= MAX_ACTION_SUMMARY_BYTES);
    }

    #[test]
    fn canonical_args_sha256_is_order_independent() {
        let aid = AgentId::new();
        let cid = CapId::new();
        let h1 = canonical_args_sha256(aid, cid, "fs_write", 1, &json!({"a": 1, "b": 2}));
        let h2 = canonical_args_sha256(aid, cid, "fs_write", 1, &json!({"b": 2, "a": 1}));
        let h3 = canonical_args_sha256(aid, cid, "fs_write", 2, &json!({"a": 1, "b": 2}));
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
        assert_eq!(h1.len(), 64);
    }

    #[test]
    fn scrub_and_clamp_fails_closed_on_secret_load_error() {
        let raw = "fs_write path=tok_secret_value_12345678.txt bytes=10".to_string();
        let redacted = scrub_and_clamp_with_secrets(Err("sqlite busy".into()), raw.clone());
        assert_eq!(redacted, SUMMARY_REDACT_FALLBACK);
        assert!(!redacted.contains("tok_secret_value_12345678"));

        let ok = scrub_and_clamp_with_secrets(
            Ok(vec![aether_proto::SecretString::new(
                "tok_secret_value_12345678",
            )]),
            raw,
        );
        assert!(!ok.contains("tok_secret_value_12345678"));
        assert!(ok.contains("[REDACTED_SECRET]"));
    }
}
