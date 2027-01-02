use crate::types::{
    default_legacy_protocol_version, is_supported_protocol_version, AgentId, AgentInfo,
    AgentPruneResult, AgentRole, ApprovalDecision, ApprovalId, ApprovalStatus, AskOutcome,
    AuditCheckpointRecord, AuditEntryView, AuditVerifyResult, BackupManifest, BackupVerifyResult,
    CapId, CapabilityRecord, CapabilityScope, CheckpointId, CheckpointInfo, DaemonStatus, Effort,
    ErrorCode, HealthReport, HttpMethod, KernelEvent, MetricsSnapshot, PageId,
    PendingApprovalRecord, ProviderProfileInfo, SecretMetadata, SecretString, SemFsHit, SwarmId,
    SwarmInfo, SwarmMemberInfo, SwarmPostView, SwarmTaskSpec, SwarmWorkerResult, TriggerId,
    TriggerInfo, TriggerKind, VcmCompactResult, VcmInspectInfo, VcmPageInfo, PROTOCOL_VERSION,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestEnvelope {
    #[serde(default = "default_legacy_protocol_version")]
    pub protocol_version: u16,
    pub request_id: Uuid,
    pub syscall: SyscallRequest,
}

impl RequestEnvelope {
    pub fn new(syscall: SyscallRequest) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            request_id: Uuid::new_v4(),
            syscall,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    #[serde(default = "default_legacy_protocol_version")]
    pub protocol_version: u16,
    pub request_id: Uuid,
    pub result: SyscallResponse,
}

impl ResponseEnvelope {
    pub fn new(request_id: Uuid, result: SyscallResponse) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            request_id,
            result,
        }
    }

    pub fn ok(request_id: Uuid, payload: ResponsePayload) -> Self {
        Self::new(request_id, SyscallResponse::Ok(payload))
    }

    pub fn err(request_id: Uuid, code: ErrorCode, message: impl Into<String>) -> Self {
        Self::new(
            request_id,
            SyscallResponse::Err(ProtocolError {
                code,
                message: message.into(),
            }),
        )
    }
}

/// Two-phase server decode header so unknown future syscalls still return UnsupportedProtocolVersion.
#[derive(Debug, Clone, Deserialize)]
pub struct RawRequestHeader {
    #[serde(default = "default_legacy_protocol_version")]
    pub protocol_version: u16,
    pub request_id: Uuid,
    pub syscall: serde_json::Value,
}

impl RawRequestHeader {
    pub fn check_version(&self) -> Result<u16, ProtocolError> {
        if is_supported_protocol_version(self.protocol_version) {
            Ok(self.protocol_version)
        } else {
            Err(ProtocolError {
                code: ErrorCode::UnsupportedProtocolVersion,
                message: format!(
                    "unsupported protocol version {} (supported: 1..={PROTOCOL_VERSION})",
                    self.protocol_version
                ),
            })
        }
    }

    pub fn into_request_envelope(self) -> Result<RequestEnvelope, ProtocolError> {
        let protocol_version = self.check_version()?;
        let syscall: SyscallRequest =
            serde_json::from_value(self.syscall).map_err(|e| ProtocolError {
                code: ErrorCode::InvalidRequest,
                message: format!("invalid syscall payload: {e}"),
            })?;
        Ok(RequestEnvelope {
            protocol_version,
            request_id: self.request_id,
            syscall,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolError {
    pub code: ErrorCode,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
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
        #[serde(default)]
        approval_scopes: Vec<CapabilityScope>,
        path_bounds: Option<Vec<PathBuf>>,
        ttl_secs: Option<u64>,
        #[serde(default)]
        require_approval: bool,
        #[serde(default)]
        model: Option<String>,
        #[serde(default)]
        effort: Option<Effort>,
        #[serde(default)]
        max_calls_per_minute: Option<u32>,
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
        #[serde(default)]
        model: Option<String>,
        #[serde(default)]
        effort: Option<Effort>,
    },
    CapGrant {
        agent_id: AgentId,
        scope: CapabilityScope,
        ttl_secs: Option<u64>,
        #[serde(default)]
        require_approval: bool,
        #[serde(default)]
        max_calls_per_minute: Option<u32>,
    },
    CapAttenuate {
        parent_cap_id: CapId,
        target_agent_id: AgentId,
        scope: CapabilityScope,
        ttl_secs: Option<u64>,
        #[serde(default)]
        require_approval: bool,
        #[serde(default)]
        max_calls_per_minute: Option<u32>,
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
        #[serde(default)]
        wait_ms: Option<u64>,
    },
    AuditTail {
        limit: Option<usize>,
    },
    AuditVerify,
    AuditVerifyTip {
        expected_seq: i64,
        expected_hash: String,
    },
    HttpFetch {
        agent_id: AgentId,
        cap_id: CapId,
        method: HttpMethod,
        url: String,
        #[serde(default)]
        headers: Vec<(String, String)>,
        #[serde(default)]
        body_utf8: Option<String>,
        timeout_ms: Option<u64>,
        #[serde(default)]
        auth_secret: Option<String>,
    },
    DelegateGoldfish {
        parent_agent_id: AgentId,
        cap_id: Option<CapId>,
        name: Option<String>,
        system_prompt: String,
        prompt: String,
        token_budget: u64,
        max_steps: Option<u32>,
        path_bounds: Option<Vec<PathBuf>>,
        recall_query: Option<String>,
        recall_k: Option<usize>,
        ttl_secs: Option<u64>,
        #[serde(default)]
        model: Option<String>,
        #[serde(default)]
        effort: Option<Effort>,
    },
    DaemonHealth,
    DaemonMetrics,
    DaemonBackup {
        target_dir: PathBuf,
    },
    AuditCheckpoint,
    AuditExport {
        after_seq: Option<i64>,
        limit: Option<usize>,
    },
    SwarmCreate {
        name: String,
        coordinator_id: AgentId,
        max_members: Option<u32>,
        max_posts: Option<u32>,
        ttl_secs: Option<u64>,
    },
    SwarmJoin {
        swarm_id: SwarmId,
        agent_id: AgentId,
        role_label: Option<String>,
    },
    SwarmLeave {
        swarm_id: SwarmId,
        agent_id: AgentId,
    },
    SwarmPost {
        swarm_id: SwarmId,
        agent_id: AgentId,
        cap_id: Option<CapId>,
        body: String,
        mentions: Option<Vec<String>>,
    },
    SwarmRead {
        swarm_id: SwarmId,
        agent_id: Option<AgentId>,
        cap_id: Option<CapId>,
        after_seq: u64,
        limit: Option<usize>,
        #[serde(default)]
        wait_ms: Option<u64>,
    },
    SwarmList,
    SwarmInspect {
        swarm_id: SwarmId,
    },
    SwarmClose {
        swarm_id: SwarmId,
        agent_id: Option<AgentId>,
    },
    DelegateSwarm {
        parent_agent_id: AgentId,
        cap_id: Option<CapId>,
        swarm_id: Option<SwarmId>,
        #[serde(default)]
        workers_can_read: bool,
        tasks: Vec<SwarmTaskSpec>,
        ttl_secs: Option<u64>,
    },
    DaemonVerifyBackup {
        target_dir: PathBuf,
    },
    AgentCheckpoint {
        agent_id: AgentId,
        label: String,
    },
    AgentCheckpointList {
        agent_id: AgentId,
    },
    AgentCheckpointDelete {
        agent_id: AgentId,
        checkpoint_id: CheckpointId,
    },
    AgentRewind {
        agent_id: AgentId,
        checkpoint_id: CheckpointId,
    },
    AgentFork {
        source_agent_id: AgentId,
        checkpoint_id: Option<CheckpointId>,
        name: String,
        token_budget: u64,
        priority: Option<u8>,
        initial_scopes: Vec<CapabilityScope>,
        ttl_secs: Option<u64>,
        #[serde(default)]
        require_approval: bool,
        #[serde(default)]
        model: Option<String>,
        #[serde(default)]
        effort: Option<Effort>,
        #[serde(default)]
        max_calls_per_minute: Option<u32>,
    },
    VcmCompact {
        agent_id: AgentId,
        preserve_recent_pages: Option<usize>,
        max_summary_tokens: Option<u32>,
        #[serde(default)]
        model: Option<String>,
        #[serde(default)]
        effort: Option<Effort>,
    },
    ApprovalList {
        agent_id: Option<AgentId>,
        status: Option<ApprovalStatus>,
    },
    ApprovalDecide {
        approval_id: ApprovalId,
        decision: ApprovalDecision,
        note: Option<String>,
    },
    TriggerCreate {
        agent_id: AgentId,
        name: String,
        kind: TriggerKind,
        prompt: String,
        cooldown_ms: Option<u64>,
        max_fires: Option<u32>,
        max_steps: Option<u32>,
    },
    TriggerList {
        agent_id: Option<AgentId>,
    },
    TriggerSetState {
        trigger_id: TriggerId,
        active: bool,
    },
    TriggerDelete {
        trigger_id: TriggerId,
    },
    SecretSet {
        name: String,
        value: SecretString,
    },
    SecretList,
    SecretDelete {
        name: String,
    },
    ProviderList,
    AgentTopUpBudget {
        agent_id: AgentId,
        add_tokens: u64,
        #[serde(default)]
        resume_if_preempted: bool,
    },
    /// Changes the model and effort that an agent uses from its next turn on. What is left out
    /// stays, except that an effort doesn't outlast the model it was chosen for.
    AgentSetModel {
        agent_id: AgentId,
        #[serde(default)]
        model: Option<String>,
        #[serde(default)]
        effort: Option<Effort>,
    },
    AuditQuery {
        agent_id: Option<AgentId>,
        event_type: Option<String>,
        since_ms: Option<i64>,
        until_ms: Option<i64>,
        after_seq: Option<i64>,
        limit: Option<usize>,
    },
    AgentPrune {
        older_than_ms: Option<i64>,
        #[serde(default)]
        dry_run: bool,
    },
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
    HttpFetchResult {
        status: u16,
        final_url: String,
        headers: Vec<(String, String)>,
        body_utf8: String,
        bytes: usize,
        truncated: bool,
    },
    DelegatedGoldfishResult {
        child_agent_id: AgentId,
        outcome: AskOutcome,
        answer: Option<String>,
        steps_taken: u32,
        tokens_used: u64,
        budget_refunded: u64,
    },
    Health(HealthReport),
    Metrics(MetricsSnapshot),
    BackupCompleted(BackupManifest),
    AuditCheckpointed(AuditCheckpointRecord),
    AuditExported {
        jsonl: String,
        count: u64,
        last_seq: Option<i64>,
        truncated: bool,
    },
    SwarmCreated {
        swarm: SwarmInfo,
        coordinator_cap: CapabilityRecord,
    },
    SwarmJoined(SwarmMemberInfo),
    SwarmUpdated(SwarmInfo),
    SwarmPosted(SwarmPostView),
    SwarmPosts {
        posts: Vec<SwarmPostView>,
        closed: bool,
    },
    SwarmList(Vec<SwarmInfo>),
    SwarmInspected {
        swarm: SwarmInfo,
        members: Vec<SwarmMemberInfo>,
        recent_posts: Vec<SwarmPostView>,
    },
    DelegatedSwarmResult {
        results: Vec<SwarmWorkerResult>,
    },
    BackupVerified(BackupVerifyResult),
    CheckpointCreated(CheckpointInfo),
    CheckpointList(Vec<CheckpointInfo>),
    CheckpointDeleted {
        checkpoint_id: CheckpointId,
    },
    AgentRewound {
        agent: AgentInfo,
        checkpoint_id: CheckpointId,
        deleted_pages: usize,
        unevicted_pages: usize,
        deleted_checkpoints: usize,
    },
    AgentForked {
        agent: AgentInfo,
        capabilities: Vec<CapabilityRecord>,
        copied_pages: usize,
        source_agent_id: AgentId,
        checkpoint_id: Option<CheckpointId>,
    },
    VcmCompacted(VcmCompactResult),
    ApprovalList(Vec<PendingApprovalRecord>),
    ApprovalDecided(PendingApprovalRecord),
    TriggerCreated(TriggerInfo),
    TriggerList(Vec<TriggerInfo>),
    TriggerUpdated(TriggerInfo),
    TriggerDeleted {
        trigger_id: TriggerId,
    },
    SecretStored(SecretMetadata),
    SecretList(Vec<SecretMetadata>),
    SecretDeleted {
        name: String,
    },
    ProviderList(Vec<ProviderProfileInfo>),
    AgentBudgetToppedUp {
        agent: AgentInfo,
        added_tokens: u64,
        resumed: bool,
    },
    AuditQueryResult {
        entries: Vec<AuditEntryView>,
        truncated: bool,
        last_seq: Option<i64>,
    },
    AgentsPruned(AgentPruneResult),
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
                    allowed_models: vec!["fast-1".into()],
                }],
                approval_scopes: vec![CapabilityScope::FsWrite {
                    root: PathBuf::from("/tmp/ws"),
                }],
                path_bounds: Some(vec![PathBuf::from("/tmp/ws")]),
                ttl_secs: Some(600),
                require_approval: false,
                model: Some("fast-1".into()),
                effort: Some(Effort::High),
                max_calls_per_minute: Some(60),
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
                model: Some("fast-1".into()),
                effort: Some(Effort::Low),
            },
            SyscallRequest::CapGrant {
                agent_id: aid,
                scope: CapabilityScope::FsRead {
                    root: PathBuf::from("/tmp/ws"),
                },
                ttl_secs: None,
                require_approval: true,
                max_calls_per_minute: Some(30),
            },
            SyscallRequest::CapAttenuate {
                parent_cap_id: cid,
                target_agent_id: aid,
                scope: CapabilityScope::FsRead {
                    root: PathBuf::from("/tmp/ws/sub"),
                },
                ttl_secs: Some(120),
                require_approval: true,
                max_calls_per_minute: Some(15),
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
                wait_ms: Some(500),
            },
            SyscallRequest::AuditTail { limit: Some(10) },
            SyscallRequest::AuditVerify,
            SyscallRequest::AuditVerifyTip {
                expected_seq: 4,
                expected_hash: "deadbeef".into(),
            },
            SyscallRequest::HttpFetch {
                agent_id: aid,
                cap_id: cid,
                method: HttpMethod::Post,
                url: "https://example.com/data".into(),
                headers: vec![("Accept".into(), "application/json".into())],
                body_utf8: Some("{\"ok\":true}".into()),
                timeout_ms: Some(5000),
                auth_secret: Some("api_tok".into()),
            },
            SyscallRequest::DelegateGoldfish {
                parent_agent_id: aid,
                cap_id: Some(cid),
                name: Some("reviewer".into()),
                system_prompt: "review".into(),
                prompt: "check".into(),
                token_budget: 200,
                max_steps: Some(4),
                path_bounds: Some(vec![PathBuf::from("/tmp/ws")]),
                recall_query: Some("notes".into()),
                recall_k: Some(3),
                ttl_secs: Some(60),
                model: Some("fast-1".into()),
                effort: Some(Effort::Max),
            },
            SyscallRequest::DaemonHealth,
            SyscallRequest::DaemonMetrics,
            SyscallRequest::DaemonBackup {
                target_dir: PathBuf::from("/tmp/backup"),
            },
            SyscallRequest::AuditCheckpoint,
            SyscallRequest::AuditExport {
                after_seq: Some(0),
                limit: Some(100),
            },
            SyscallRequest::SwarmCreate {
                name: "reviewers".into(),
                coordinator_id: aid,
                max_members: Some(8),
                max_posts: Some(100),
                ttl_secs: Some(600),
            },
            SyscallRequest::SwarmJoin {
                swarm_id: SwarmId::new(),
                agent_id: aid,
                role_label: Some("worker".into()),
            },
            SyscallRequest::SwarmLeave {
                swarm_id: SwarmId::new(),
                agent_id: aid,
            },
            SyscallRequest::SwarmPost {
                swarm_id: SwarmId::new(),
                agent_id: aid,
                cap_id: Some(cid),
                body: "hello @worker".into(),
                mentions: Some(vec!["worker".into()]),
            },
            SyscallRequest::SwarmRead {
                swarm_id: SwarmId::new(),
                agent_id: Some(aid),
                cap_id: Some(cid),
                after_seq: 0,
                limit: Some(20),
                wait_ms: Some(500),
            },
            SyscallRequest::SwarmList,
            SyscallRequest::SwarmInspect {
                swarm_id: SwarmId::new(),
            },
            SyscallRequest::SwarmClose {
                swarm_id: SwarmId::new(),
                agent_id: Some(aid),
            },
            SyscallRequest::DelegateSwarm {
                parent_agent_id: aid,
                cap_id: Some(cid),
                swarm_id: Some(SwarmId::new()),
                workers_can_read: false,
                tasks: vec![SwarmTaskSpec {
                    name: Some("w1".into()),
                    system_prompt: "sys".into(),
                    prompt: "go".into(),
                    token_budget: 100,
                    max_steps: Some(4),
                    path_bounds: None,
                    recall_query: None,
                    recall_k: None,
                    model: Some("fast-1".into()),
                    effort: Some(Effort::Off),
                }],
                ttl_secs: Some(60),
            },
            SyscallRequest::DaemonVerifyBackup {
                target_dir: PathBuf::from("/tmp/backup"),
            },
            SyscallRequest::AgentCheckpoint {
                agent_id: aid,
                label: "before-compact".into(),
            },
            SyscallRequest::AgentCheckpointList { agent_id: aid },
            SyscallRequest::AgentCheckpointDelete {
                agent_id: aid,
                checkpoint_id: CheckpointId::new(),
            },
            SyscallRequest::AgentRewind {
                agent_id: aid,
                checkpoint_id: CheckpointId::new(),
            },
            SyscallRequest::AgentFork {
                source_agent_id: aid,
                checkpoint_id: Some(CheckpointId::new()),
                name: "forked".into(),
                token_budget: 500,
                priority: Some(128),
                initial_scopes: vec![CapabilityScope::Infer {
                    max_tokens_per_turn: 256,
                    allowed_models: vec!["fast-1".into()],
                }],
                ttl_secs: Some(3600),
                require_approval: true,
                model: Some("fast-1".into()),
                effort: Some(Effort::Xhigh),
                max_calls_per_minute: Some(60),
            },
            SyscallRequest::VcmCompact {
                agent_id: aid,
                preserve_recent_pages: Some(4),
                max_summary_tokens: Some(128),
                model: Some("fast-1".into()),
                effort: Some(Effort::Minimal),
            },
            SyscallRequest::ApprovalList {
                agent_id: Some(aid),
                status: Some(ApprovalStatus::Pending),
            },
            SyscallRequest::ApprovalDecide {
                approval_id: ApprovalId::new(),
                decision: ApprovalDecision::Approved,
                note: Some("lgtm".into()),
            },
            SyscallRequest::TriggerCreate {
                agent_id: aid,
                name: "triage".into(),
                kind: TriggerKind::SwarmMention {
                    swarm_id: SwarmId::new(),
                    mention_tag: "triage".into(),
                },
                prompt: "handle mentions".into(),
                cooldown_ms: Some(1_000),
                max_fires: Some(5),
                max_steps: Some(4),
            },
            SyscallRequest::TriggerList {
                agent_id: Some(aid),
            },
            SyscallRequest::TriggerSetState {
                trigger_id: TriggerId::new(),
                active: false,
            },
            SyscallRequest::TriggerDelete {
                trigger_id: TriggerId::new(),
            },
            SyscallRequest::SecretSet {
                name: "api_tok".into(),
                value: SecretString::new("sk_live_0123456789"),
            },
            SyscallRequest::SecretList,
            SyscallRequest::SecretDelete {
                name: "api_tok".into(),
            },
            SyscallRequest::ProviderList,
            SyscallRequest::AgentTopUpBudget {
                agent_id: aid,
                add_tokens: 500,
                resume_if_preempted: true,
            },
            SyscallRequest::AgentSetModel {
                agent_id: aid,
                model: Some("fast-1".into()),
                effort: Some(Effort::High),
            },
            SyscallRequest::AuditQuery {
                agent_id: Some(aid),
                event_type: Some("AgentSpawned".into()),
                since_ms: Some(0),
                until_ms: Some(10_000),
                after_seq: Some(1),
                limit: Some(50),
            },
            SyscallRequest::AgentPrune {
                older_than_ms: Some(60_000),
                dry_run: true,
            },
        ];

        for syscall in requests {
            let env = RequestEnvelope::new(syscall);
            let json = serde_json::to_string(&env).unwrap();
            let back: RequestEnvelope = serde_json::from_str(&json).unwrap();
            assert_eq!(env, back);
            assert_eq!(back.protocol_version, PROTOCOL_VERSION);
        }
    }

    #[test]
    fn roundtrip_response_envelope() {
        let req_id = Uuid::new_v4();
        let env = ResponseEnvelope::ok(
            req_id,
            ResponsePayload::VcmFaultedIn {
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
                    summary_covers_until_seq: None,
                },
            },
        );
        assert_eq!(env.protocol_version, PROTOCOL_VERSION);
        let back: ResponseEnvelope =
            serde_json::from_str(&serde_json::to_string(&env).unwrap()).unwrap();
        assert_eq!(env, back);

        let err = ResponseEnvelope::err(
            Uuid::new_v4(),
            ErrorCode::AttenuationViolation,
            "goldfish cannot hold FsWrite",
        );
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
            model: None,
            effort: None,
        };
        let ok = ResponsePayload::AgentUpdated(info);
        let back_ok: ResponsePayload =
            serde_json::from_str(&serde_json::to_string(&ok).unwrap()).unwrap();
        assert_eq!(ok, back_ok);
    }

    #[test]
    fn roundtrip_v1_response_payloads() {
        let payloads = vec![
            ResponsePayload::HttpFetchResult {
                status: 200,
                final_url: "https://example.com/".into(),
                headers: vec![("content-type".into(), "text/plain".into())],
                body_utf8: "ok".into(),
                bytes: 2,
                truncated: false,
            },
            ResponsePayload::DelegatedGoldfishResult {
                child_agent_id: AgentId::new(),
                outcome: AskOutcome::Completed,
                answer: Some("done".into()),
                steps_taken: 2,
                tokens_used: 40,
                budget_refunded: 60,
            },
            ResponsePayload::Health(HealthReport {
                healthy: true,
                version: "1.0.0".into(),
                uptime_ms: 10,
                state_db_ok: true,
                audit_db_ok: true,
                semfs_db_ok: true,
                clock_rollback_detected: false,
                inference_circuit_open: false,
                sandbox: crate::types::SandboxCapabilities::default(),
                provider_circuits: vec![],
            }),
            ResponsePayload::Metrics(MetricsSnapshot {
                uptime_ms: 10,
                agent_count: 0,
                active_agent_count: 0,
                syscalls_total: 0,
                syscall_errors_total: 0,
                active_connections: 0,
                active_turns: 0,
                turns_completed: 0,
                turns_preempted: 0,
                turns_cancelled: 0,
                tools_executed: 0,
                sandbox_denials: 0,
                net_requests_total: 0,
                net_denials_total: 0,
                delegations_total: 0,
                inference_retries_total: 0,
                inference_latency: crate::types::LatencyStats::default(),
                exec_latency: crate::types::LatencyStats::default(),
                state_db_bytes: 0,
                audit_db_bytes: 0,
                semfs_db_bytes: 0,
                swarms_active: 0,
                swarm_posts_total: 0,
                parallel_delegations_total: 0,
                turn_queue_depth: 0,
                checkpoints_total: 0,
                vcm_compactions_total: 0,
                approvals_pending: 0,
                approvals_approved_total: 0,
                approvals_denied_total: 0,
                approvals_expired_total: 0,
                triggers_active: 0,
                trigger_fires_total: 0,
                trigger_skips_total: 0,
                trigger_auto_pauses_total: 0,
                secrets_stored: 0,
                secret_injections_total: 0,
                secret_denials_total: 0,
                rate_limit_denials_total: 0,
                provider_fallbacks_total: 0,
                budget_topups_total: 0,
                agents_pruned_total: 0,
                cli_spawns_total: 0,
                cli_failures_total: 0,
                cli_output_truncations_total: 0,
                cli_auth_lock_wait_ms_total: 0,
            }),
            ResponsePayload::BackupCompleted(BackupManifest {
                aether_version: "1.0.0".into(),
                schema_version: 1,
                created_at_ms: 1,
                target_dir: PathBuf::from("/tmp/b"),
                files: vec![],
            }),
            ResponsePayload::AuditCheckpointed(AuditCheckpointRecord {
                checkpoint_id: 1,
                created_at_ms: 1,
                last_seq: 1,
                tip_hash: "aa".into(),
                anchor_alg: "sha256".into(),
                anchor_hex: "bb".into(),
            }),
            ResponsePayload::AuditExported {
                jsonl: "{\"seq\":1}\n".into(),
                count: 1,
                last_seq: Some(1),
                truncated: false,
            },
            ResponsePayload::SwarmCreated {
                swarm: SwarmInfo {
                    swarm_id: SwarmId::new(),
                    name: "s".into(),
                    coordinator_id: AgentId::new(),
                    state: crate::types::SwarmState::Active,
                    max_members: 16,
                    max_posts: 1000,
                    post_count: 0,
                    member_count: 1,
                    created_at_ms: 1,
                    updated_at_ms: 1,
                },
                coordinator_cap: CapabilityRecord {
                    cap_id: CapId::new(),
                    owner_agent_id: AgentId::new(),
                    parent_cap_id: None,
                    scope: CapabilityScope::BoardAccess {
                        swarm_id: SwarmId::new(),
                        can_read: true,
                        can_post: true,
                    },
                    expires_at_ms: 100,
                    revoked: false,
                    created_at_ms: 1,
                    require_approval: false,
                    max_calls_per_minute: None,
                },
            },
            ResponsePayload::SwarmJoined(SwarmMemberInfo {
                swarm_id: SwarmId::new(),
                agent_id: AgentId::new(),
                role_label: "worker".into(),
                active: true,
                joined_at_ms: 1,
            }),
            ResponsePayload::SwarmUpdated(SwarmInfo {
                swarm_id: SwarmId::new(),
                name: "s".into(),
                coordinator_id: AgentId::new(),
                state: crate::types::SwarmState::Closed,
                max_members: 16,
                max_posts: 1000,
                post_count: 0,
                member_count: 0,
                created_at_ms: 1,
                updated_at_ms: 2,
            }),
            ResponsePayload::SwarmPosted(SwarmPostView {
                seq: 1,
                swarm_id: SwarmId::new(),
                agent_id: AgentId::new(),
                body: "hi".into(),
                mentions: vec![],
                created_at_ms: 2,
            }),
            ResponsePayload::SwarmPosts {
                posts: vec![],
                closed: false,
            },
            ResponsePayload::SwarmList(vec![]),
            ResponsePayload::SwarmInspected {
                swarm: SwarmInfo {
                    swarm_id: SwarmId::new(),
                    name: "s".into(),
                    coordinator_id: AgentId::new(),
                    state: crate::types::SwarmState::Active,
                    max_members: 16,
                    max_posts: 1000,
                    post_count: 0,
                    member_count: 1,
                    created_at_ms: 1,
                    updated_at_ms: 1,
                },
                members: vec![],
                recent_posts: vec![],
            },
            ResponsePayload::DelegatedSwarmResult {
                results: vec![SwarmWorkerResult {
                    task_index: 0,
                    child_agent_id: Some(AgentId::new()),
                    name: "w1".into(),
                    outcome: Some(AskOutcome::Completed),
                    answer: Some("done".into()),
                    error: None,
                    steps_taken: 1,
                    tokens_used: 10,
                    budget_refunded: 90,
                }],
            },
            ResponsePayload::BackupVerified(BackupVerifyResult {
                valid: true,
                aether_version: "2.0.0".into(),
                schema_version: 2,
                files_verified: 3,
                audit_events_verified: 5,
                audit_checkpoints_verified: 1,
                detail: "ok".into(),
            }),
            ResponsePayload::CheckpointCreated(CheckpointInfo {
                checkpoint_id: CheckpointId::new(),
                agent_id: AgentId::new(),
                label: "cp".into(),
                cutoff_seq: 4,
                current_turn: 2,
                token_budget_used_at_cp: 100,
                chars_per_token_milli: 4000,
                resident_page_count: 4,
                created_at_ms: 1,
            }),
            ResponsePayload::CheckpointList(vec![]),
            ResponsePayload::CheckpointDeleted {
                checkpoint_id: CheckpointId::new(),
            },
            ResponsePayload::AgentRewound {
                agent: AgentInfo {
                    agent_id: AgentId::new(),
                    name: "e".into(),
                    role: AgentRole::Elephant,
                    parent_id: None,
                    state: AgentState::Ready,
                    priority: 128,
                    token_budget_total: 1000,
                    token_budget_used: 200,
                    max_context_tokens: 4096,
                    current_turn: 2,
                    created_at_ms: 1,
                    updated_at_ms: 2,
                    model: None,
                    effort: None,
                },
                checkpoint_id: CheckpointId::new(),
                deleted_pages: 4,
                unevicted_pages: 2,
                deleted_checkpoints: 1,
            },
            ResponsePayload::AgentForked {
                agent: AgentInfo {
                    agent_id: AgentId::new(),
                    name: "fork".into(),
                    role: AgentRole::Elephant,
                    parent_id: None,
                    state: AgentState::Ready,
                    priority: 128,
                    token_budget_total: 500,
                    token_budget_used: 0,
                    max_context_tokens: 4096,
                    current_turn: 2,
                    created_at_ms: 3,
                    updated_at_ms: 3,
                    model: None,
                    effort: None,
                },
                capabilities: vec![],
                copied_pages: 5,
                source_agent_id: AgentId::new(),
                checkpoint_id: Some(CheckpointId::new()),
            },
            ResponsePayload::VcmCompacted(VcmCompactResult {
                agent_id: AgentId::new(),
                compacted: true,
                summary_page_id: Some(PageId::new()),
                summary_covers_until_seq: Some(4),
                source_pages_evicted: 4,
                source_tokens: 200,
                summary_tokens: 40,
                tokens_charged: 60,
                budget_remaining: 440,
                reason: None,
            }),
            ResponsePayload::ApprovalList(vec![]),
            ResponsePayload::ApprovalDecided(PendingApprovalRecord {
                approval_id: ApprovalId::new(),
                agent_id: AgentId::new(),
                cap_id: CapId::new(),
                tool_name: "fs_write".into(),
                action_summary: "fs_write path=a.txt bytes=3".into(),
                args_sha256: "deadbeef".into(),
                turn_gen: 1,
                status: ApprovalStatus::Approved,
                decision_note: Some("ok".into()),
                created_at_ms: 1,
                expires_at_ms: 60_001,
                decided_at_ms: Some(10),
            }),
            ResponsePayload::TriggerCreated(TriggerInfo {
                trigger_id: TriggerId::new(),
                agent_id: AgentId::new(),
                name: "t".into(),
                kind: TriggerKind::OneShot { delay_ms: 1_000 },
                prompt: "go".into(),
                state: crate::types::TriggerState::Active,
                cooldown_ms: 1_000,
                max_fires: 1,
                fire_count: 0,
                max_steps: 4,
                consecutive_failures: 0,
                last_fired_at_ms: None,
                next_fire_ms: Some(2_000),
                last_seen_seq: 0,
                created_at_ms: 1_000,
                updated_at_ms: 1_000,
            }),
            ResponsePayload::TriggerList(vec![]),
            ResponsePayload::TriggerUpdated(TriggerInfo {
                trigger_id: TriggerId::new(),
                agent_id: AgentId::new(),
                name: "t".into(),
                kind: TriggerKind::Interval { interval_ms: 2_000 },
                prompt: "go".into(),
                state: crate::types::TriggerState::Paused,
                cooldown_ms: 1_000,
                max_fires: 100,
                fire_count: 1,
                max_steps: 4,
                consecutive_failures: 0,
                last_fired_at_ms: Some(2_000),
                next_fire_ms: Some(4_000),
                last_seen_seq: 0,
                created_at_ms: 1_000,
                updated_at_ms: 2_000,
            }),
            ResponsePayload::TriggerDeleted {
                trigger_id: TriggerId::new(),
            },
            ResponsePayload::SecretStored(SecretMetadata {
                name: "api_tok".into(),
                sha256_fingerprint: "deadbeef".into(),
                byte_len: 16,
                created_at_ms: 1,
                updated_at_ms: 2,
            }),
            ResponsePayload::SecretList(vec![]),
            ResponsePayload::SecretDeleted {
                name: "api_tok".into(),
            },
            ResponsePayload::ProviderList(vec![ProviderProfileInfo {
                name: "default".into(),
                kind: "deterministic".into(),
                default_model: "det-1".into(),
                models: vec!["det-1".into()],
                is_default: true,
                circuit_open: false,
                fallback_provider: None,
                fallback_model: None,
                unverified_tool_isolation: false,
                last_error_class: None,
                default_effort: Some(Effort::Medium),
                efforts: vec![Effort::Medium, Effort::High],
            }]),
            ResponsePayload::AgentBudgetToppedUp {
                agent: AgentInfo {
                    agent_id: AgentId::new(),
                    name: "e".into(),
                    role: AgentRole::Elephant,
                    parent_id: None,
                    state: AgentState::Ready,
                    priority: 128,
                    token_budget_total: 600,
                    token_budget_used: 100,
                    max_context_tokens: 4096,
                    current_turn: 1,
                    created_at_ms: 1,
                    updated_at_ms: 2,
                    model: Some("det-1".into()),
                    effort: Some(Effort::Medium),
                },
                added_tokens: 500,
                resumed: true,
            },
            ResponsePayload::AuditQueryResult {
                entries: vec![],
                truncated: false,
                last_seq: None,
            },
            ResponsePayload::AgentsPruned(AgentPruneResult {
                dry_run: false,
                pruned_agents: vec![AgentId::new()],
                skipped_agents: vec![],
                deleted_caps: 1,
                deleted_pages: 2,
                deleted_checkpoints: 0,
                deleted_approvals: 0,
                deleted_triggers: 0,
                deleted_swarm_members: 1,
            }),
        ];

        for payload in payloads {
            let env = ResponseEnvelope::ok(Uuid::new_v4(), payload);
            let back: ResponseEnvelope =
                serde_json::from_str(&serde_json::to_string(&env).unwrap()).unwrap();
            assert_eq!(env, back);
        }
    }

    #[test]
    fn legacy_v1_envelopes_and_two_phase_version_check() {
        let req_id = Uuid::new_v4();

        // v0.1 request omitting protocol_version and wait_ms defaults cleanly to version 1.
        let legacy_req = serde_json::json!({
            "request_id": req_id,
            "syscall": { "SubscribeEvents": { "after_seq": 3, "limit": 5 } }
        });
        let header: RawRequestHeader = serde_json::from_value(legacy_req.clone()).unwrap();
        assert_eq!(header.protocol_version, 1);
        let env = header.into_request_envelope().unwrap();
        assert_eq!(env.protocol_version, 1);
        assert_eq!(
            env.syscall,
            SyscallRequest::SubscribeEvents {
                after_seq: 3,
                limit: Some(5),
                wait_ms: None,
            }
        );

        let direct: RequestEnvelope = serde_json::from_value(legacy_req).unwrap();
        assert_eq!(direct.protocol_version, 1);

        // v0.1 unit AuditVerify and response omitting protocol_version remain compatible.
        let legacy_verify = serde_json::json!({
            "request_id": req_id,
            "syscall": "AuditVerify"
        });
        let verify_env: RequestEnvelope = serde_json::from_value(legacy_verify).unwrap();
        assert_eq!(verify_env.protocol_version, 1);
        assert_eq!(verify_env.syscall, SyscallRequest::AuditVerify);

        let legacy_resp = serde_json::json!({
            "request_id": req_id,
            "result": { "Ok": "Ack" }
        });
        let resp_env: ResponseEnvelope = serde_json::from_value(legacy_resp).unwrap();
        assert_eq!(resp_env.protocol_version, 1);
        assert_eq!(resp_env.result, SyscallResponse::Ok(ResponsePayload::Ack));

        // Unknown future syscall with version 99 fails with UnsupportedProtocolVersion before decode.
        let future_req = serde_json::json!({
            "protocol_version": 99,
            "request_id": req_id,
            "syscall": { "FutureSyscallV99": { "foo": "bar" } }
        });
        let future_header: RawRequestHeader = serde_json::from_value(future_req).unwrap();
        let err = future_header.into_request_envelope().unwrap_err();
        assert_eq!(err.code, ErrorCode::UnsupportedProtocolVersion);

        // Version 0 also fails with UnsupportedProtocolVersion.
        let zero_req = serde_json::json!({
            "protocol_version": 0,
            "request_id": req_id,
            "syscall": "Ping"
        });
        let zero_header: RawRequestHeader = serde_json::from_value(zero_req).unwrap();
        let err = zero_header.into_request_envelope().unwrap_err();
        assert_eq!(err.code, ErrorCode::UnsupportedProtocolVersion);

        // Supported version with unknown syscall returns InvalidRequest.
        let bad_syscall = serde_json::json!({
            "protocol_version": PROTOCOL_VERSION,
            "request_id": req_id,
            "syscall": { "NoSuchSyscall": {} }
        });
        let bad_header: RawRequestHeader = serde_json::from_value(bad_syscall).unwrap();
        let err = bad_header.into_request_envelope().unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest);

        // Protocol versions 1..=7 are all accepted; 0 and 8 are rejected.
        for v in 1u16..=7 {
            let env_json = serde_json::json!({
                "protocol_version": v,
                "request_id": req_id,
                "syscall": "Ping"
            });
            let header: RawRequestHeader = serde_json::from_value(env_json).unwrap();
            let env = header.into_request_envelope().unwrap();
            assert_eq!(env.protocol_version, v);
        }
        let v8_json = serde_json::json!({
            "protocol_version": 8,
            "request_id": req_id,
            "syscall": "Ping"
        });
        let v8_header: RawRequestHeader = serde_json::from_value(v8_json).unwrap();
        assert_eq!(
            v8_header.into_request_envelope().unwrap_err().code,
            ErrorCode::UnsupportedProtocolVersion
        );

        // Legacy v1..v3 requests omitting require_approval default to false.
        let legacy_grant = serde_json::json!({
            "protocol_version": 3,
            "request_id": req_id,
            "syscall": {
                "CapGrant": {
                    "agent_id": AgentId::new(),
                    "scope": { "Infer": { "max_tokens_per_turn": 64 } },
                    "ttl_secs": 60
                }
            }
        });
        let grant_env = serde_json::from_value::<RawRequestHeader>(legacy_grant)
            .unwrap()
            .into_request_envelope()
            .unwrap();
        assert!(matches!(
            grant_env.syscall,
            SyscallRequest::CapGrant {
                require_approval: false,
                max_calls_per_minute: None,
                ..
            }
        ));

        let legacy_att = serde_json::json!({
            "protocol_version": 3,
            "request_id": req_id,
            "syscall": {
                "CapAttenuate": {
                    "parent_cap_id": CapId::new(),
                    "target_agent_id": AgentId::new(),
                    "scope": { "Infer": { "max_tokens_per_turn": 32 } },
                    "ttl_secs": 30
                }
            }
        });
        let att_env = serde_json::from_value::<RawRequestHeader>(legacy_att)
            .unwrap()
            .into_request_envelope()
            .unwrap();
        assert!(matches!(
            att_env.syscall,
            SyscallRequest::CapAttenuate {
                require_approval: false,
                max_calls_per_minute: None,
                ..
            }
        ));

        let legacy_spawn = serde_json::json!({
            "protocol_version": 2,
            "request_id": req_id,
            "syscall": {
                "SpawnAgent": {
                    "name": "legacy",
                    "role": "Elephant",
                    "parent_id": null,
                    "system_prompt": "sys",
                    "token_budget": 100,
                    "max_context_tokens": null,
                    "priority": null,
                    "initial_scopes": [],
                    "path_bounds": null,
                    "ttl_secs": null
                }
            }
        });
        let spawn_env = serde_json::from_value::<RawRequestHeader>(legacy_spawn)
            .unwrap()
            .into_request_envelope()
            .unwrap();
        assert!(matches!(
            spawn_env.syscall,
            SyscallRequest::SpawnAgent {
                approval_scopes,
                require_approval: false,
                model: None,
                effort: None,
                max_calls_per_minute: None,
                ..
            } if approval_scopes.is_empty()
        ));

        // Legacy v6 SpawnAgent omitting approval_scopes defaults cleanly to empty.
        let legacy_v6_spawn = serde_json::json!({
            "protocol_version": 6,
            "request_id": req_id,
            "syscall": {
                "SpawnAgent": {
                    "name": "legacy-v6",
                    "role": "Elephant",
                    "parent_id": null,
                    "system_prompt": "sys",
                    "token_budget": 100,
                    "max_context_tokens": null,
                    "priority": null,
                    "initial_scopes": [],
                    "path_bounds": null,
                    "ttl_secs": null,
                    "require_approval": false,
                    "model": null,
                    "effort": null,
                    "max_calls_per_minute": null
                }
            }
        });
        let v6_spawn_env = serde_json::from_value::<RawRequestHeader>(legacy_v6_spawn)
            .unwrap()
            .into_request_envelope()
            .unwrap();
        assert!(matches!(
            v6_spawn_env.syscall,
            SyscallRequest::SpawnAgent {
                approval_scopes,
                ..
            } if approval_scopes.is_empty()
        ));

        // SecretSet Debug representation must redact the secret value.
        let secret_req = SyscallRequest::SecretSet {
            name: "api_tok".into(),
            value: SecretString::new("sk_live_0123456789abcdef"),
        };
        let dbg = format!("{secret_req:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("sk_live_0123456789abcdef"));

        // Legacy v3 requests omitting v4 optional fields deserialize cleanly.
        let legacy_ask = serde_json::json!({
            "protocol_version": 4,
            "request_id": req_id,
            "syscall": {
                "Ask": {
                    "agent_id": AgentId::new(),
                    "prompt": "hi",
                    "max_steps": 2,
                    "recall_query": null,
                    "recall_k": null
                }
            }
        });
        let ask_env = serde_json::from_value::<RawRequestHeader>(legacy_ask)
            .unwrap()
            .into_request_envelope()
            .unwrap();
        assert!(matches!(
            ask_env.syscall,
            SyscallRequest::Ask {
                model: None,
                effort: None,
                ..
            }
        ));

        let legacy_http = serde_json::json!({
            "protocol_version": 4,
            "request_id": req_id,
            "syscall": {
                "HttpFetch": {
                    "agent_id": AgentId::new(),
                    "cap_id": CapId::new(),
                    "method": "Get",
                    "url": "https://example.com/",
                    "headers": [],
                    "body_utf8": null,
                    "timeout_ms": null
                }
            }
        });
        let http_env = serde_json::from_value::<RawRequestHeader>(legacy_http)
            .unwrap()
            .into_request_envelope()
            .unwrap();
        assert!(matches!(
            http_env.syscall,
            SyscallRequest::HttpFetch {
                auth_secret: None,
                ..
            }
        ));

        let legacy_prune = serde_json::json!({
            "protocol_version": 5,
            "request_id": req_id,
            "syscall": {
                "AgentPrune": {
                    "older_than_ms": null
                }
            }
        });
        let prune_env = serde_json::from_value::<RawRequestHeader>(legacy_prune)
            .unwrap()
            .into_request_envelope()
            .unwrap();
        assert!(matches!(
            prune_env.syscall,
            SyscallRequest::AgentPrune { dry_run: false, .. }
        ));

        let legacy_topup = serde_json::json!({
            "protocol_version": 5,
            "request_id": req_id,
            "syscall": {
                "AgentTopUpBudget": {
                    "agent_id": AgentId::new(),
                    "add_tokens": 100
                }
            }
        });
        let topup_env = serde_json::from_value::<RawRequestHeader>(legacy_topup)
            .unwrap()
            .into_request_envelope()
            .unwrap();
        assert!(matches!(
            topup_env.syscall,
            SyscallRequest::AgentTopUpBudget {
                resume_if_preempted: false,
                ..
            }
        ));

        // Requests of clients that don't know about effort levels. SpawnAgent and Ask are above.
        let id = AgentId::new();
        let without_effort = [
            serde_json::json!({ "DelegateGoldfish": {
                "parent_agent_id": id, "cap_id": null, "name": null, "system_prompt": "",
                "prompt": "p", "token_budget": 10, "max_steps": null, "path_bounds": null,
                "recall_query": null, "recall_k": null, "ttl_secs": null, "model": "m"
            }}),
            serde_json::json!({ "AgentFork": {
                "source_agent_id": id, "checkpoint_id": null, "name": "f", "token_budget": 10,
                "priority": null, "initial_scopes": [], "ttl_secs": null, "model": "m"
            }}),
            serde_json::json!({ "VcmCompact": {
                "agent_id": id, "preserve_recent_pages": null, "max_summary_tokens": null,
                "model": "m"
            }}),
        ];
        for json in without_effort {
            let request: SyscallRequest = serde_json::from_value(json).unwrap();
            assert!(
                matches!(
                    &request,
                    SyscallRequest::DelegateGoldfish { model: Some(m), effort: None, .. }
                    | SyscallRequest::AgentFork { model: Some(m), effort: None, .. }
                    | SyscallRequest::VcmCompact { model: Some(m), effort: None, .. }
                    if m == "m"
                ),
                "{request:?}"
            );
        }
    }
}
