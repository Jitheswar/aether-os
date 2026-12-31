use crate::types::{
    AgentId, AgentInfo, AgentRole, AskOutcome, AuditEntryView, AuditVerifyResult, CapId,
    CapabilityRecord, CapabilityScope, DaemonStatus, ErrorCode, KernelEvent, PageId, SemFsHit,
    VcmInspectInfo, VcmPageInfo,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestEnvelope {
    pub request_id: Uuid,
    pub syscall: SyscallRequest,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    pub request_id: Uuid,
    pub result: SyscallResponse,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolError {
    pub code: ErrorCode,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SyscallResponse {
    Ok(ResponsePayload),
    Err(ProtocolError),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SyscallRequest {
    Ping,
    DaemonShutdown,
    SpawnAgent {
        name: String,
        role: AgentRole,
        parent_id: Option<AgentId>,
        system_prompt: String,
        token_budget: u64,
        max_context_tokens: Option<u32>,
        priority: Option<u8>,
        initial_scopes: Vec<CapabilityScope>,
        path_bounds: Option<Vec<PathBuf>>,
        ttl_secs: Option<u64>,
    },
    ListAgents,
    InspectAgent {
        agent_id: AgentId,
    },
    PauseAgent {
        agent_id: AgentId,
    },
    ResumeAgent {
        agent_id: AgentId,
    },
    KillAgent {
        agent_id: AgentId,
    },
    Ask {
        agent_id: AgentId,
        prompt: String,
        max_steps: Option<u32>,
        recall_query: Option<String>,
        recall_k: Option<usize>,
    },
    CapGrant {
        agent_id: AgentId,
        scope: CapabilityScope,
        ttl_secs: Option<u64>,
    },
    CapAttenuate {
        parent_cap_id: CapId,
        target_agent_id: AgentId,
        scope: CapabilityScope,
        ttl_secs: Option<u64>,
    },
    CapRevoke {
        cap_id: CapId,
    },
    CapList {
        agent_id: Option<AgentId>,
    },
    FsRead {
        agent_id: AgentId,
        cap_id: CapId,
        rel_path: String,
    },
    FsWrite {
        agent_id: AgentId,
        cap_id: CapId,
        rel_path: String,
        content_utf8: String,
    },
    Exec {
        agent_id: AgentId,
        cap_id: CapId,
        bin: String,
        args: Vec<String>,
        timeout_ms: Option<u64>,
    },
    SemFsIndex {
        root_path: PathBuf,
    },
    SemFsQuery {
        agent_id: AgentId,
        query: String,
        top_k: Option<usize>,
    },
    VcmInspect {
        agent_id: AgentId,
    },
    VcmFaultIn {
        agent_id: AgentId,
        page_id: PageId,
    },
    SubscribeEvents {
        after_seq: u64,
        limit: Option<usize>,
    },
    AuditTail {
        limit: Option<usize>,
    },
    AuditVerify,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ResponsePayload {
    Pong(DaemonStatus),
    Ack,
    AgentSpawned {
        agent: AgentInfo,
        capabilities: Vec<CapabilityRecord>,
    },
    AgentList(Vec<AgentInfo>),
    AgentInspected {
        agent: AgentInfo,
        capabilities: Vec<CapabilityRecord>,
        vcm: VcmInspectInfo,
    },
    AgentUpdated(AgentInfo),
    AgentsKilled {
        terminated_agents: Vec<AgentId>,
        revoked_caps: Vec<CapId>,
    },
    AskResult {
        outcome: AskOutcome,
        answer: Option<String>,
        steps_taken: u32,
        tokens_used: u64,
        budget_remaining: u64,
    },
    CapGranted(CapabilityRecord),
    CapRevoked {
        revoked_ids: Vec<CapId>,
    },
    CapList(Vec<CapabilityRecord>),
    FsReadResult {
        content_utf8: String,
        bytes: usize,
    },
    FsWriteResult {
        bytes: usize,
    },
    ExecResult {
        exit_code: i32,
        stdout: String,
        stderr: String,
        timed_out: bool,
        stdout_truncated: bool,
        stderr_truncated: bool,
    },
    SemFsIndexed {
        files_scanned: u64,
        files_updated: u64,
        files_skipped: u64,
        files_removed: u64,
    },
    SemFsQueryResult {
        hits: Vec<SemFsHit>,
    },
    VcmInspected(VcmInspectInfo),
    VcmFaultedIn {
        page: VcmPageInfo,
    },
    Events {
        events: Vec<KernelEvent>,
        dropped_before_seq: Option<u64>,
    },
    AuditEntries(Vec<AuditEntryView>),
    AuditVerified(AuditVerifyResult),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AgentState, MessageRole, VcmZone};

    #[test]
    fn roundtrip_all_request_variants() {
        let aid = AgentId::new();
        let cid = CapId::new();
        let pid = PageId::new();
        let requests = vec![
            SyscallRequest::Ping,
            SyscallRequest::DaemonShutdown,
            SyscallRequest::SpawnAgent {
                name: "ele".into(),
                role: AgentRole::Elephant,
                parent_id: None,
                system_prompt: "sys".into(),
                token_budget: 1000,
                max_context_tokens: Some(4096),
                priority: Some(50),
                initial_scopes: vec![CapabilityScope::Infer {
                    max_tokens_per_turn: 256,
                }],
                path_bounds: Some(vec![PathBuf::from("/tmp/ws")]),
                ttl_secs: Some(600),
            },
            SyscallRequest::ListAgents,
            SyscallRequest::InspectAgent { agent_id: aid },
            SyscallRequest::PauseAgent { agent_id: aid },
            SyscallRequest::ResumeAgent { agent_id: aid },
            SyscallRequest::KillAgent { agent_id: aid },
            SyscallRequest::Ask {
                agent_id: aid,
                prompt: "hello".into(),
                max_steps: Some(4),
                recall_query: Some("notes".into()),
                recall_k: Some(3),
            },
            SyscallRequest::CapGrant {
                agent_id: aid,
                scope: CapabilityScope::FsRead {
                    root: PathBuf::from("/tmp/ws"),
                },
                ttl_secs: None,
            },
            SyscallRequest::CapAttenuate {
                parent_cap_id: cid,
                target_agent_id: aid,
                scope: CapabilityScope::FsRead {
                    root: PathBuf::from("/tmp/ws/sub"),
                },
                ttl_secs: Some(120),
            },
            SyscallRequest::CapRevoke { cap_id: cid },
            SyscallRequest::CapList {
                agent_id: Some(aid),
            },
            SyscallRequest::FsRead {
                agent_id: aid,
                cap_id: cid,
                rel_path: "a.txt".into(),
            },
            SyscallRequest::FsWrite {
                agent_id: aid,
                cap_id: cid,
                rel_path: "a.txt".into(),
                content_utf8: "hi".into(),
            },
            SyscallRequest::Exec {
                agent_id: aid,
                cap_id: cid,
                bin: "/usr/bin/echo".into(),
                args: vec!["ok".into()],
                timeout_ms: Some(5000),
            },
            SyscallRequest::SemFsIndex {
                root_path: PathBuf::from("/tmp/ws"),
            },
            SyscallRequest::SemFsQuery {
                agent_id: aid,
                query: "kernel".into(),
                top_k: Some(5),
            },
            SyscallRequest::VcmInspect { agent_id: aid },
            SyscallRequest::VcmFaultIn {
                agent_id: aid,
                page_id: pid,
            },
            SyscallRequest::SubscribeEvents {
                after_seq: 0,
                limit: Some(10),
            },
            SyscallRequest::AuditTail { limit: Some(10) },
            SyscallRequest::AuditVerify,
        ];

        for syscall in requests {
            let env = RequestEnvelope {
                request_id: Uuid::new_v4(),
                syscall,
            };
            let json = serde_json::to_string(&env).unwrap();
            let back: RequestEnvelope = serde_json::from_str(&json).unwrap();
            assert_eq!(env, back);
        }
    }

    #[test]
    fn roundtrip_response_envelope() {
        let env = ResponseEnvelope {
            request_id: Uuid::new_v4(),
            result: SyscallResponse::Ok(ResponsePayload::VcmFaultedIn {
                page: VcmPageInfo {
                    page_id: PageId::new(),
                    zone: VcmZone::EphemeralRecall,
                    seq: 2,
                    role: MessageRole::System,
                    token_count: 10,
                    priority: 90,
                    last_accessed_turn: 3,
                    evicted: false,
                    content_preview: "preview".into(),
                },
            }),
        };
        let back: ResponseEnvelope =
            serde_json::from_str(&serde_json::to_string(&env).unwrap()).unwrap();
        assert_eq!(env, back);

        let err = ResponseEnvelope {
            request_id: Uuid::new_v4(),
            result: SyscallResponse::Err(ProtocolError {
                code: ErrorCode::AttenuationViolation,
                message: "goldfish cannot hold FsWrite".into(),
            }),
        };
        let back_err: ResponseEnvelope =
            serde_json::from_str(&serde_json::to_string(&err).unwrap()).unwrap();
        assert_eq!(err, back_err);

        let info = AgentInfo {
            agent_id: AgentId::new(),
            name: "g".into(),
            role: AgentRole::Goldfish,
            parent_id: Some(AgentId::new()),
            state: AgentState::Ready,
            priority: 100,
            token_budget_total: 100,
            token_budget_used: 0,
            max_context_tokens: 1024,
            current_turn: 0,
            created_at_ms: 0,
            updated_at_ms: 0,
        };
        let ok = ResponsePayload::AgentUpdated(info);
        let back_ok: ResponsePayload =
            serde_json::from_str(&serde_json::to_string(&ok).unwrap()).unwrap();
        assert_eq!(ok, back_ok);
    }
}
