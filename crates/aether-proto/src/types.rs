use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AgentId(pub Uuid);

impl AgentId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for AgentId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for AgentId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CapId(pub Uuid);

impl CapId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for CapId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for CapId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PageId(pub Uuid);

impl PageId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for PageId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for PageId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentRole {
    Elephant,
    Goldfish,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgentState {
    Ready,
    Inferring,
    WaitingTool,
    Paused,
    Preempted,
    Interrupted,
    Terminated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VcmZone {
    PinnedSystem,
    AppendOnlyHistory,
    EphemeralRecall,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MessageRole {
    System,
    User,
    Assistant,
    Tool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AskOutcome {
    Completed,
    Preempted,
    Cancelled,
    MaxStepsReached,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    InvalidRequest,
    NotFound,
    PermissionDenied,
    CapabilityDenied,
    CapabilityRevoked,
    AttenuationViolation,
    SandboxDenied,
    SandboxUnavailable,
    BudgetPreempted,
    AgentNotReady,
    Internal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapabilityScope {
    FsRead {
        root: PathBuf,
    },
    FsWrite {
        root: PathBuf,
    },
    Exec {
        allowed_bins: Vec<PathBuf>,
        workdir: PathBuf,
        ro_binds: Vec<PathBuf>,
        rw_binds: Vec<PathBuf>,
    },
    SemFsQuery {
        path_prefix: PathBuf,
    },
    Infer {
        max_tokens_per_turn: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInfo {
    pub agent_id: AgentId,
    pub name: String,
    pub role: AgentRole,
    pub parent_id: Option<AgentId>,
    pub state: AgentState,
    pub priority: u8,
    pub token_budget_total: u64,
    pub token_budget_used: u64,
    pub max_context_tokens: u32,
    pub current_turn: u64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityRecord {
    pub cap_id: CapId,
    pub owner_agent_id: AgentId,
    pub parent_cap_id: Option<CapId>,
    pub scope: CapabilityScope,
    pub expires_at_ms: i64,
    pub revoked: bool,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcmPageInfo {
    pub page_id: PageId,
    pub zone: VcmZone,
    pub seq: u64,
    pub role: MessageRole,
    pub token_count: u32,
    pub priority: u8,
    pub last_accessed_turn: u64,
    pub evicted: bool,
    pub content_preview: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcmInspectInfo {
    pub agent_id: AgentId,
    pub max_context_tokens: u32,
    pub effective_limit: u32,
    pub current_turn: u64,
    pub zone0_tokens: u32,
    pub zone1_tokens: u32,
    pub zone2_tokens: u32,
    pub evicted_count: u64,
    pub resident_pages: Vec<VcmPageInfo>,
    pub evicted_pages: Vec<VcmPageInfo>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SemFsHit {
    pub path: String,
    pub namespace: String,
    pub chunk_index: u32,
    pub text: String,
    pub rrf_score: f64,
    pub fts_rank: Option<u32>,
    pub vec_rank: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KernelEvent {
    pub seq: u64,
    pub timestamp_ms: i64,
    pub kind: String,
    pub agent_id: Option<AgentId>,
    pub detail: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEntryView {
    pub seq: i64,
    pub timestamp_ms: i64,
    pub agent_id: Option<AgentId>,
    pub actor_uid: u32,
    pub event_type: String,
    pub payload: serde_json::Value,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerifyResult {
    pub valid: bool,
    pub checked_entries: u64,
    pub first_corrupt_seq: Option<i64>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub version: String,
    pub pid: u32,
    pub provider: String,
    pub uptime_ms: u64,
    pub agent_count: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_capability_scopes() {
        let scopes = vec![
            CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/ws"),
            },
            CapabilityScope::FsWrite {
                root: PathBuf::from("/tmp/ws"),
            },
            CapabilityScope::Exec {
                allowed_bins: vec![PathBuf::from("/usr/bin/cat")],
                workdir: PathBuf::from("/tmp/ws"),
                ro_binds: vec![PathBuf::from("/tmp/ws")],
                rw_binds: vec![],
            },
            CapabilityScope::SemFsQuery {
                path_prefix: PathBuf::from("/tmp/ws"),
            },
            CapabilityScope::Infer {
                max_tokens_per_turn: 512,
            },
        ];

        for scope in scopes {
            let json = serde_json::to_string(&scope).unwrap();
            let back: CapabilityScope = serde_json::from_str(&json).unwrap();
            assert_eq!(scope, back);
        }
    }

    #[test]
    fn roundtrip_enums_pascal_case() {
        assert_eq!(
            serde_json::to_string(&AgentRole::Elephant).unwrap(),
            "\"Elephant\""
        );
        assert_eq!(
            serde_json::to_string(&AgentRole::Goldfish).unwrap(),
            "\"Goldfish\""
        );
        assert_eq!(
            serde_json::to_string(&AgentState::WaitingTool).unwrap(),
            "\"WaitingTool\""
        );
        assert_eq!(
            serde_json::to_string(&VcmZone::PinnedSystem).unwrap(),
            "\"PinnedSystem\""
        );
        assert_eq!(
            serde_json::to_string(&AskOutcome::MaxStepsReached).unwrap(),
            "\"MaxStepsReached\""
        );
    }

    #[test]
    fn roundtrip_float_and_json_structs() {
        let hit = SemFsHit {
            path: "/tmp/ws/a.txt".to_string(),
            namespace: "fs".to_string(),
            chunk_index: 0,
            text: "hello".to_string(),
            rrf_score: 0.03278688524590164,
            fts_rank: Some(1),
            vec_rank: Some(1),
        };
        let back: SemFsHit = serde_json::from_str(&serde_json::to_string(&hit).unwrap()).unwrap();
        assert_eq!(hit, back);

        let event = KernelEvent {
            seq: 1,
            timestamp_ms: 1234,
            kind: "AgentSpawned".to_string(),
            agent_id: Some(AgentId::new()),
            detail: serde_json::json!({ "role": "Goldfish" }),
        };
        let back_ev: KernelEvent =
            serde_json::from_str(&serde_json::to_string(&event).unwrap()).unwrap();
        assert_eq!(event, back_ev);
    }
}
