//! Client-side friendly target resolution for `<AGENT>`, `<APPROVAL>`, and `<CHECKPOINT>`.
//!
//! All wire syscalls remain strictly UUID-typed. Full UUID inputs take a zero-RPC fast path.
//! Non-UUID inputs match against the deduplicated union of exact name/label and `>= 4`-char
//! hex UUID prefixes, failing closed on zero matches or ambiguity.

use std::collections::BTreeSet;
use std::path::Path;

use aether_proto::{
    AgentId, AgentInfo, AgentState, ApprovalId, ApprovalStatus, CheckpointId, CheckpointInfo,
    ErrorCode, PendingApprovalRecord, ProtocolError, ResponsePayload, SyscallRequest,
};
use uuid::Uuid;

use crate::{send_request, CliError};

const MIN_HEX_PREFIX_LEN: usize = 4;

fn is_hex_prefix(raw: &str) -> bool {
    raw.len() >= MIN_HEX_PREFIX_LEN && raw.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

fn uuid_matches_prefix(id: Uuid, prefix: &str) -> bool {
    if !is_hex_prefix(prefix) {
        return false;
    }
    let lower = prefix.to_ascii_lowercase();
    let hyph = id.to_string();
    let simple = id.simple().to_string();
    hyph.starts_with(&lower) || simple.starts_with(&lower)
}

fn short_id(id: Uuid) -> String {
    let s = id.to_string();
    s[..8].to_string()
}

/// Pure matcher resolving an `<AGENT>` reference from a `ListAgents` slice.
pub fn resolve_agent_from_list(
    raw: &str,
    agents: &[AgentInfo],
    active_preferred: bool,
) -> Result<AgentId, ProtocolError> {
    if let Ok(uuid) = Uuid::parse_str(raw) {
        return Ok(AgentId(uuid));
    }

    let mut matched_ids = BTreeSet::new();
    let mut matches = Vec::new();
    for a in agents {
        if (a.name == raw || uuid_matches_prefix(a.agent_id.0, raw))
            && matched_ids.insert(a.agent_id.0)
        {
            matches.push(a);
        }
    }

    if matches.is_empty() {
        return Err(ProtocolError {
            code: ErrorCode::NotFound,
            message: format!("no agent matching '{raw}'"),
        });
    }
    if matches.len() == 1 {
        return Ok(matches[0].agent_id);
    }

    if active_preferred {
        let active: Vec<&AgentInfo> = matches
            .iter()
            .copied()
            .filter(|a| a.state != AgentState::Terminated)
            .collect();
        if active.len() == 1 {
            return Ok(active[0].agent_id);
        }
        if active.len() > 1 {
            let listing = active
                .iter()
                .map(|a| {
                    format!(
                        "  {}  {}  {:?}  {:?}",
                        short_id(a.agent_id.0),
                        a.name,
                        a.role,
                        a.state
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            return Err(ProtocolError {
                code: ErrorCode::InvalidRequest,
                message: format!(
                    "ambiguous agent reference '{raw}' (multiple active matches):\n{listing}"
                ),
            });
        }
    }

    let has_terminated = matches.iter().any(|a| a.state == AgentState::Terminated);
    let listing = matches
        .iter()
        .map(|a| {
            format!(
                "  {}  {}  {:?}  {:?}",
                short_id(a.agent_id.0),
                a.name,
                a.role,
                a.state
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let prune_note = if has_terminated {
        "\nRun 'aether agent prune' to remove Terminated records."
    } else {
        ""
    };
    Err(ProtocolError {
        code: ErrorCode::InvalidRequest,
        message: format!("ambiguous agent reference '{raw}':\n{listing}{prune_note}"),
    })
}

/// Pure matcher resolving an `<APPROVAL>` reference from an `ApprovalList` slice.
pub fn resolve_approval_from_list(
    raw: &str,
    approvals: &[PendingApprovalRecord],
) -> Result<ApprovalId, ProtocolError> {
    if let Ok(uuid) = Uuid::parse_str(raw) {
        return Ok(ApprovalId(uuid));
    }
    if !is_hex_prefix(raw) {
        return Err(ProtocolError {
            code: ErrorCode::InvalidRequest,
            message: format!(
                "invalid approval reference '{raw}' (expected full UUID or >= {MIN_HEX_PREFIX_LEN}-char hex prefix)"
            ),
        });
    }
    let matches: Vec<&PendingApprovalRecord> = approvals
        .iter()
        .filter(|a| uuid_matches_prefix(a.approval_id.0, raw))
        .collect();
    match matches.as_slice() {
        [] => Err(ProtocolError {
            code: ErrorCode::NotFound,
            message: format!("no approval matching '{raw}'"),
        }),
        [one] => Ok(one.approval_id),
        many => {
            let listing = many
                .iter()
                .map(|a| {
                    format!(
                        "  {}  {}  {:?}  {}",
                        short_id(a.approval_id.0),
                        a.tool_name,
                        a.status,
                        short_id(a.agent_id.0)
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            Err(ProtocolError {
                code: ErrorCode::InvalidRequest,
                message: format!("ambiguous approval reference '{raw}':\n{listing}"),
            })
        }
    }
}

/// Pure matcher resolving a `<CHECKPOINT>` reference from a `CheckpointList` slice.
pub fn resolve_checkpoint_from_list(
    raw: &str,
    checkpoints: &[CheckpointInfo],
) -> Result<CheckpointId, ProtocolError> {
    if let Ok(uuid) = Uuid::parse_str(raw) {
        return Ok(CheckpointId(uuid));
    }
    let mut matched_ids = BTreeSet::new();
    let mut matches = Vec::new();
    for cp in checkpoints {
        if (cp.label == raw || uuid_matches_prefix(cp.checkpoint_id.0, raw))
            && matched_ids.insert(cp.checkpoint_id.0)
        {
            matches.push(cp);
        }
    }
    match matches.as_slice() {
        [] => Err(ProtocolError {
            code: ErrorCode::NotFound,
            message: format!("no checkpoint matching '{raw}'"),
        }),
        [one] => Ok(one.checkpoint_id),
        many => {
            let listing = many
                .iter()
                .map(|cp| {
                    format!(
                        "  {}  {}  seq={}",
                        short_id(cp.checkpoint_id.0),
                        cp.label,
                        cp.cutoff_seq
                    )
                })
                .collect::<Vec<_>>()
                .join("\n");
            Err(ProtocolError {
                code: ErrorCode::InvalidRequest,
                message: format!("ambiguous checkpoint reference '{raw}':\n{listing}"),
            })
        }
    }
}

/// Resolves an `<AGENT>` reference over UDS (0 extra RPCs for full UUIDs).
pub async fn resolve_agent(
    socket_path: &Path,
    raw: &str,
    active_preferred: bool,
) -> Result<AgentId, CliError> {
    if let Ok(uuid) = Uuid::parse_str(raw) {
        return Ok(AgentId(uuid));
    }
    let payload = send_request(socket_path, SyscallRequest::ListAgents).await?;
    let ResponsePayload::AgentList(agents) = payload else {
        return Err(CliError::Protocol(ProtocolError {
            code: ErrorCode::Internal,
            message: "unexpected response to ListAgents".to_string(),
        }));
    };
    resolve_agent_from_list(raw, &agents, active_preferred).map_err(CliError::Protocol)
}

/// Resolves an `<APPROVAL>` reference over UDS (0 extra RPCs for full UUIDs).
pub async fn resolve_approval(
    socket_path: &Path,
    raw: &str,
    pending_only: bool,
) -> Result<ApprovalId, CliError> {
    if let Ok(uuid) = Uuid::parse_str(raw) {
        return Ok(ApprovalId(uuid));
    }
    if !is_hex_prefix(raw) {
        return Err(CliError::Protocol(ProtocolError {
            code: ErrorCode::InvalidRequest,
            message: format!(
                "invalid approval reference '{raw}' (expected full UUID or >= {MIN_HEX_PREFIX_LEN}-char hex prefix)"
            ),
        }));
    }
    let payload = send_request(
        socket_path,
        SyscallRequest::ApprovalList {
            agent_id: None,
            status: pending_only.then_some(ApprovalStatus::Pending),
        },
    )
    .await?;
    let ResponsePayload::ApprovalList(approvals) = payload else {
        return Err(CliError::Protocol(ProtocolError {
            code: ErrorCode::Internal,
            message: "unexpected response to ApprovalList".to_string(),
        }));
    };
    resolve_approval_from_list(raw, &approvals).map_err(CliError::Protocol)
}

/// Resolves a `<CHECKPOINT>` reference for `agent_id` over UDS (0 extra RPCs for full UUIDs).
pub async fn resolve_checkpoint(
    socket_path: &Path,
    agent_id: AgentId,
    raw: &str,
) -> Result<CheckpointId, CliError> {
    if let Ok(uuid) = Uuid::parse_str(raw) {
        return Ok(CheckpointId(uuid));
    }
    let payload = send_request(
        socket_path,
        SyscallRequest::AgentCheckpointList { agent_id },
    )
    .await?;
    let ResponsePayload::CheckpointList(checkpoints) = payload else {
        return Err(CliError::Protocol(ProtocolError {
            code: ErrorCode::Internal,
            message: "unexpected response to AgentCheckpointList".to_string(),
        }));
    };
    resolve_checkpoint_from_list(raw, &checkpoints).map_err(CliError::Protocol)
}

/// Resolves an optional `<AGENT>` reference in place.
pub async fn resolve_opt_agent(
    socket_path: &Path,
    raw: &mut Option<String>,
    active_preferred: bool,
) -> Result<(), CliError> {
    if let Some(s) = raw.as_deref() {
        let id = resolve_agent(socket_path, s, active_preferred).await?;
        *raw = Some(id.0.to_string());
    }
    Ok(())
}

/// Resolves an `<AGENT>` reference in place.
pub async fn resolve_agent_in_place(
    socket_path: &Path,
    raw: &mut String,
    active_preferred: bool,
) -> Result<(), CliError> {
    let id = resolve_agent(socket_path, raw, active_preferred).await?;
    *raw = id.0.to_string();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_proto::{AgentRole, CapId};

    fn mk_agent(id_u128: u128, name: &str, state: AgentState) -> AgentInfo {
        AgentInfo {
            agent_id: AgentId(Uuid::from_u128(id_u128)),
            name: name.to_string(),
            role: AgentRole::Elephant,
            parent_id: None,
            state,
            priority: 100,
            token_budget_total: 10_000,
            token_budget_used: 0,
            max_context_tokens: 8_192,
            current_turn: 0,
            created_at_ms: 0,
            updated_at_ms: 0,
            model: None,
            effort: None,
        }
    }

    #[test]
    fn agent_resolution_fast_path_exact_prefix_spoofing_and_terminated() {
        let a_id = 0xabcd_0001_0000_0000_0000_0000_0000_0001_u128;
        let b_id = 0x1234_0002_0000_0000_0000_0000_0000_0002_u128;
        let agents = vec![
            mk_agent(a_id, "alpha", AgentState::Ready),
            // Named with another agent's hex prefix -> union must catch spoofing.
            mk_agent(b_id, "abcd", AgentState::Ready),
            mk_agent(
                0x9999_0001_0000_0000_0000_0000_0000_0003,
                "reused",
                AgentState::Terminated,
            ),
            mk_agent(
                0x9999_0002_0000_0000_0000_0000_0000_0004,
                "reused",
                AgentState::Ready,
            ),
        ];

        // UUID fast path works even when not in list.
        let arbitrary = Uuid::new_v4();
        assert_eq!(
            resolve_agent_from_list(&arbitrary.to_string(), &[], false).unwrap(),
            AgentId(arbitrary)
        );
        // Exact unique name
        assert_eq!(
            resolve_agent_from_list("alpha", &agents, false).unwrap(),
            AgentId(Uuid::from_u128(a_id))
        );
        // Prefix spoof: "abcd" matches both agent alpha (prefix) and agent b (name).
        let err = resolve_agent_from_list("abcd", &agents, true).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest);
        assert!(err.message.contains("ambiguous"));
        // Active-preferred resolves reused -> sole active record.
        assert_eq!(
            resolve_agent_from_list("reused", &agents, true).unwrap(),
            AgentId(Uuid::from_u128(0x9999_0002_0000_0000_0000_0000_0000_0004))
        );
        // Read-only fails closed and hints prune.
        let err = resolve_agent_from_list("reused", &agents, false).unwrap_err();
        assert!(err.message.contains("agent prune"));
        // Too-short prefix fails NotFound.
        let err = resolve_agent_from_list("abc", &agents, false).unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound);
    }

    #[test]
    fn approval_and_checkpoint_resolution_rules() {
        let app1 = PendingApprovalRecord {
            approval_id: ApprovalId(Uuid::from_u128(0xdead_0001_0000_0000_0000_0000_0000_0001)),
            agent_id: AgentId::new(),
            cap_id: CapId::new(),
            tool_name: "fs_write".into(),
            action_summary: "write".into(),
            args_sha256: "abc".into(),
            turn_gen: 1,
            status: ApprovalStatus::Pending,
            decision_note: None,
            created_at_ms: 0,
            expires_at_ms: 1000,
            decided_at_ms: None,
        };
        let app2 = PendingApprovalRecord {
            approval_id: ApprovalId(Uuid::from_u128(0xdead_0002_0000_0000_0000_0000_0000_0002)),
            ..app1.clone()
        };
        assert_eq!(
            resolve_approval_from_list("dead0001", &[app1.clone(), app2.clone()]).unwrap(),
            app1.approval_id
        );
        assert!(resolve_approval_from_list("dead", &[app1.clone(), app2]).is_err());
        assert!(resolve_approval_from_list("dea", &[app1]).is_err());

        let cp = CheckpointInfo {
            checkpoint_id: CheckpointId(Uuid::from_u128(0xbeef_1111_0000_0000_0000_0000_0000_0001)),
            agent_id: AgentId::new(),
            label: "before-edit".into(),
            cutoff_seq: 12,
            current_turn: 3,
            token_budget_used_at_cp: 100,
            chars_per_token_milli: 4000,
            resident_page_count: 4,
            created_at_ms: 0,
        };
        assert_eq!(
            resolve_checkpoint_from_list("before-edit", std::slice::from_ref(&cp)).unwrap(),
            cp.checkpoint_id
        );
        assert_eq!(
            resolve_checkpoint_from_list("beef", &[cp]).unwrap(),
            CheckpointId(Uuid::from_u128(0xbeef_1111_0000_0000_0000_0000_0000_0001))
        );
    }
}
