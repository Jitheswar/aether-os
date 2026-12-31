use std::sync::atomic::Ordering;
use std::sync::Arc;

use aether_kernel::secret::{validate_secret_name, validate_secret_value};
use aether_proto::{ErrorCode, ProtocolError, ResponsePayload, SecretString};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::protocol::{audit_critical, lock_kernel, map_kernel_err, proto_err};
use super::{read_now_ms, DaemonCtx};

/// Handles `SyscallRequest::SecretSet`.
///
/// Raw secret bytes are NEVER placed in audit payloads, `KernelEvent` details,
/// `tracing` spans/events, or error messages.
pub(crate) async fn handle_secret_set(
    ctx: &Arc<DaemonCtx>,
    actor_uid: u32,
    name: String,
    value: SecretString,
) -> Result<ResponsePayload, ProtocolError> {
    validate_secret_name(&name).map_err(map_kernel_err)?;
    validate_secret_value(value.as_str()).map_err(map_kernel_err)?;

    let mut hasher = Sha256::new();
    hasher.update(value.as_str().as_bytes());
    let fingerprint = hex::encode(hasher.finalize());
    let byte_len = value.len();

    let _mut = ctx.mutation_lock.lock().await;
    let now = read_now_ms(ctx, actor_uid);

    let st = ctx.state.clone();
    let name_db = name.clone();
    let fp_db = fingerprint.clone();
    let meta = tokio::task::spawn_blocking(move || {
        let res = st.upsert_secret(&name_db, value.as_str(), &fp_db, byte_len, now);
        drop(value);
        res
    })
    .await
    .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
    .map_err(map_kernel_err)?;

    let st_count = ctx.state.clone();
    if let Ok(Ok(cnt)) = tokio::task::spawn_blocking(move || st_count.count_secrets()).await {
        ctx.metrics.secrets_stored.store(cnt, Ordering::Relaxed);
    }

    if let Ok(mut k) = lock_kernel(&ctx.kernel) {
        k.record_event(
            "SecretStored",
            None,
            json!({
                "name": meta.name,
                "sha256_fingerprint": meta.sha256_fingerprint,
                "byte_len": meta.byte_len,
            }),
            now,
        );
    }

    audit_critical(
        ctx,
        actor_uid,
        None,
        "SecretStored",
        json!({
            "name": meta.name,
            "sha256_fingerprint": meta.sha256_fingerprint,
            "byte_len": meta.byte_len,
        }),
    )
    .await?;

    Ok(ResponsePayload::SecretStored(meta))
}

/// Handles `SyscallRequest::SecretList` (metadata only; never selects secret values).
pub(crate) async fn handle_secret_list(
    ctx: &Arc<DaemonCtx>,
) -> Result<ResponsePayload, ProtocolError> {
    let st = ctx.state.clone();
    let list = tokio::task::spawn_blocking(move || st.list_secret_metadata())
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
        .map_err(map_kernel_err)?;
    Ok(ResponsePayload::SecretList(list))
}

/// Handles `SyscallRequest::SecretDelete`.
pub(crate) async fn handle_secret_delete(
    ctx: &Arc<DaemonCtx>,
    actor_uid: u32,
    name: String,
) -> Result<ResponsePayload, ProtocolError> {
    validate_secret_name(&name).map_err(map_kernel_err)?;

    let _mut = ctx.mutation_lock.lock().await;
    let now = read_now_ms(ctx, actor_uid);

    let st = ctx.state.clone();
    let name_db = name.clone();
    let deleted = tokio::task::spawn_blocking(move || st.delete_secret(&name_db, now))
        .await
        .map_err(|e| proto_err(ErrorCode::Internal, e.to_string()))?
        .map_err(map_kernel_err)?;

    if !deleted {
        return Err(map_kernel_err(aether_kernel::KernelError::SecretNotFound(
            name,
        )));
    }

    let st_count = ctx.state.clone();
    if let Ok(Ok(cnt)) = tokio::task::spawn_blocking(move || st_count.count_secrets()).await {
        ctx.metrics.secrets_stored.store(cnt, Ordering::Relaxed);
    }

    if let Ok(mut k) = lock_kernel(&ctx.kernel) {
        k.record_event("SecretDeleted", None, json!({ "name": name }), now);
    }

    audit_critical(
        ctx,
        actor_uid,
        None,
        "SecretDeleted",
        json!({ "name": name }),
    )
    .await?;

    Ok(ResponsePayload::SecretDeleted { name })
}
