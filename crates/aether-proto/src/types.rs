use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use uuid::Uuid;

pub const PROTOCOL_VERSION: u16 = 7;

/// Safe-Rust wrapper for write-only secrets whose `Debug` output is redacted
/// and whose buffer is cleared on drop (no `Display` implementation).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.clear();
    }
}

pub fn default_net_allowed_methods() -> Vec<HttpMethod> {
    vec![HttpMethod::Get, HttpMethod::Head]
}

pub fn default_legacy_protocol_version() -> u16 {
    1
}

pub fn default_chars_per_token_milli() -> u32 {
    4000
}

pub fn is_supported_protocol_version(version: u16) -> bool {
    (1..=PROTOCOL_VERSION).contains(&version)
}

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
    UnsupportedProtocolVersion,
    NotFound,
    PermissionDenied,
    CapabilityDenied,
    CapabilityRevoked,
    AttenuationViolation,
    SandboxDenied,
    SandboxUnavailable,
    BudgetPreempted,
    AgentNotReady,
    RateLimited,
    Internal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SwarmId(pub Uuid);

impl SwarmId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for SwarmId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for SwarmId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct CheckpointId(pub Uuid);

impl CheckpointId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for CheckpointId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for CheckpointId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ApprovalId(pub Uuid);

impl ApprovalId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for ApprovalId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for ApprovalId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TriggerId(pub Uuid);

impl TriggerId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for TriggerId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for TriggerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointInfo {
    pub checkpoint_id: CheckpointId,
    pub agent_id: AgentId,
    pub label: String,
    pub cutoff_seq: u64,
    pub current_turn: u64,
    pub token_budget_used_at_cp: u64,
    pub chars_per_token_milli: u32,
    pub resident_page_count: usize,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcmCompactResult {
    pub agent_id: AgentId,
    pub compacted: bool,
    pub summary_page_id: Option<PageId>,
    pub summary_covers_until_seq: Option<u64>,
    pub source_pages_evicted: usize,
    pub source_tokens: u32,
    pub summary_tokens: u32,
    pub tokens_charged: u64,
    pub budget_remaining: u64,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Expired,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalDecision {
    Approved,
    Denied,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApprovalRecord {
    pub approval_id: ApprovalId,
    pub agent_id: AgentId,
    pub cap_id: CapId,
    pub tool_name: String,
    pub action_summary: String,
    pub args_sha256: String,
    pub turn_gen: u64,
    pub status: ApprovalStatus,
    pub decision_note: Option<String>,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
    pub decided_at_ms: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TriggerKind {
    Interval {
        interval_ms: u64,
    },
    OneShot {
        delay_ms: u64,
    },
    SwarmMention {
        swarm_id: SwarmId,
        mention_tag: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TriggerState {
    Active,
    Paused,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriggerInfo {
    pub trigger_id: TriggerId,
    pub agent_id: AgentId,
    pub name: String,
    pub kind: TriggerKind,
    pub prompt: String,
    pub state: TriggerState,
    pub cooldown_ms: u64,
    pub max_fires: u32,
    pub fire_count: u32,
    pub max_steps: u32,
    pub consecutive_failures: u32,
    pub last_fired_at_ms: Option<i64>,
    pub next_fire_ms: Option<i64>,
    pub last_seen_seq: u64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SwarmState {
    Active,
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmInfo {
    pub swarm_id: SwarmId,
    pub name: String,
    pub coordinator_id: AgentId,
    pub state: SwarmState,
    pub max_members: u32,
    pub max_posts: u32,
    pub post_count: u64,
    pub member_count: u32,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmMemberInfo {
    pub swarm_id: SwarmId,
    pub agent_id: AgentId,
    pub role_label: String,
    pub active: bool,
    pub joined_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmPostView {
    pub seq: u64,
    pub swarm_id: SwarmId,
    pub agent_id: AgentId,
    pub body: String,
    pub mentions: Vec<String>,
    pub created_at_ms: i64,
}

/// How much a model thinks before it answers. More takes longer and costs more tokens. No model has
/// all of these levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Effort {
    /// No thinking at all. `None` would read as "no level chosen".
    #[serde(rename = "none")]
    Off,
    Minimal,
    Low,
    Medium,
    High,
    Xhigh,
    Max,
}

impl Effort {
    pub const ALL: [Self; 7] = [
        Self::Off,
        Self::Minimal,
        Self::Low,
        Self::Medium,
        Self::High,
        Self::Xhigh,
        Self::Max,
    ];

    /// The name that users, config files and model providers use.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "none",
            Self::Minimal => "minimal",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Xhigh => "xhigh",
            Self::Max => "max",
        }
    }
}

impl std::fmt::Display for Effort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(self.as_str())
    }
}

impl std::str::FromStr for Effort {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let found = Self::ALL.into_iter().find(|effort| effort.as_str() == s);
        found.ok_or_else(|| {
            let known = Self::ALL.map(Self::as_str).join(", ");
            format!("unknown effort '{s}' (expected one of {known})")
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmTaskSpec {
    pub name: Option<String>,
    pub system_prompt: String,
    pub prompt: String,
    pub token_budget: u64,
    pub max_steps: Option<u32>,
    pub path_bounds: Option<Vec<PathBuf>>,
    pub recall_query: Option<String>,
    pub recall_k: Option<usize>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub effort: Option<Effort>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmWorkerResult {
    pub task_index: usize,
    pub child_agent_id: Option<AgentId>,
    pub name: String,
    pub outcome: Option<AskOutcome>,
    pub answer: Option<String>,
    pub error: Option<String>,
    pub steps_taken: u32,
    pub tokens_used: u64,
    pub budget_refunded: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupVerifyResult {
    pub valid: bool,
    pub aether_version: String,
    pub schema_version: i32,
    pub files_verified: usize,
    pub audit_events_verified: u64,
    pub audit_checkpoints_verified: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HttpMethod {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
}

impl HttpMethod {
    pub fn is_mutating(self) -> bool {
        matches!(
            self,
            HttpMethod::Post | HttpMethod::Put | HttpMethod::Patch | HttpMethod::Delete
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            HttpMethod::Get => "GET",
            HttpMethod::Head => "HEAD",
            HttpMethod::Post => "POST",
            HttpMethod::Put => "PUT",
            HttpMethod::Patch => "PATCH",
            HttpMethod::Delete => "DELETE",
        }
    }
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
        #[serde(default)]
        allowed_models: Vec<String>,
    },
    Net {
        allowed_hosts: Vec<String>,
        allowed_ports: Vec<u16>,
        allow_http: bool,
        max_response_bytes: usize,
        #[serde(default = "default_net_allowed_methods")]
        allowed_methods: Vec<HttpMethod>,
    },
    SemFsWrite {
        root: PathBuf,
    },
    Delegate {
        max_children: u32,
        max_child_budget: u64,
        allow_roles: Vec<AgentRole>,
    },
    BoardAccess {
        swarm_id: SwarmId,
        can_read: bool,
        can_post: bool,
    },
    SecretUse {
        secret_name: String,
        allowed_hosts: Vec<String>,
        header_name: String,
        #[serde(default)]
        scheme_prefix: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SandboxCapabilities {
    pub openat2_available: bool,
    pub bwrap_available: bool,
    pub bwrap_version: Option<String>,
    pub seccomp_available: bool,
    pub seccomp_enforced: bool,
    pub cgroup_v2_available: bool,
    pub cgroup_v2_enforced: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupFileEntry {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub aether_version: String,
    pub schema_version: i32,
    pub created_at_ms: i64,
    pub target_dir: PathBuf,
    pub files: Vec<BackupFileEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCheckpointRecord {
    pub checkpoint_id: i64,
    pub created_at_ms: i64,
    pub last_seq: i64,
    pub tip_hash: String,
    pub anchor_alg: String,
    pub anchor_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretMetadata {
    pub name: String,
    pub sha256_fingerprint: String,
    pub byte_len: usize,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderProfileInfo {
    pub name: String,
    pub kind: String,
    pub default_model: String,
    pub models: Vec<String>,
    pub is_default: bool,
    pub circuit_open: bool,
    pub fallback_provider: Option<String>,
    pub fallback_model: Option<String>,
    #[serde(default)]
    pub unverified_tool_isolation: bool,
    #[serde(default)]
    pub last_error_class: Option<String>,
    /// The level that applies if neither the question nor the agent has one. Without it, the
    /// provider decides.
    #[serde(default)]
    pub default_effort: Option<Effort>,
    /// The levels that the provider knows. A model may have fewer.
    #[serde(default)]
    pub efforts: Vec<Effort>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderHealth {
    pub name: String,
    pub kind: String,
    pub circuit_open: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneSkippedAgent {
    pub agent_id: AgentId,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPruneResult {
    pub dry_run: bool,
    pub pruned_agents: Vec<AgentId>,
    pub skipped_agents: Vec<PruneSkippedAgent>,
    pub deleted_caps: usize,
    pub deleted_pages: usize,
    pub deleted_checkpoints: usize,
    pub deleted_approvals: usize,
    pub deleted_triggers: usize,
    #[serde(default)]
    pub deleted_swarm_members: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    pub healthy: bool,
    pub version: String,
    pub uptime_ms: u64,
    pub state_db_ok: bool,
    pub audit_db_ok: bool,
    pub semfs_db_ok: bool,
    pub clock_rollback_detected: bool,
    pub inference_circuit_open: bool,
    pub sandbox: SandboxCapabilities,
    #[serde(default)]
    pub provider_circuits: Vec<ProviderHealth>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LatencyStats {
    pub count: u64,
    pub sum_ms: u64,
    pub max_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsSnapshot {
    pub uptime_ms: u64,
    pub agent_count: u64,
    pub active_agent_count: u64,
    pub syscalls_total: u64,
    pub syscall_errors_total: u64,
    pub active_connections: u64,
    pub active_turns: u64,
    pub turns_completed: u64,
    pub turns_preempted: u64,
    pub turns_cancelled: u64,
    pub tools_executed: u64,
    pub sandbox_denials: u64,
    pub net_requests_total: u64,
    pub net_denials_total: u64,
    pub delegations_total: u64,
    pub inference_retries_total: u64,
    pub inference_latency: LatencyStats,
    pub exec_latency: LatencyStats,
    pub state_db_bytes: u64,
    pub audit_db_bytes: u64,
    pub semfs_db_bytes: u64,
    #[serde(default)]
    pub swarms_active: u64,
    #[serde(default)]
    pub swarm_posts_total: u64,
    #[serde(default)]
    pub parallel_delegations_total: u64,
    #[serde(default)]
    pub turn_queue_depth: u64,
    #[serde(default)]
    pub checkpoints_total: u64,
    #[serde(default)]
    pub vcm_compactions_total: u64,
    #[serde(default)]
    pub approvals_pending: u64,
    #[serde(default)]
    pub approvals_approved_total: u64,
    #[serde(default)]
    pub approvals_denied_total: u64,
    #[serde(default)]
    pub approvals_expired_total: u64,
    #[serde(default)]
    pub triggers_active: u64,
    #[serde(default)]
    pub trigger_fires_total: u64,
    #[serde(default)]
    pub trigger_skips_total: u64,
    #[serde(default)]
    pub trigger_auto_pauses_total: u64,
    #[serde(default)]
    pub secrets_stored: u64,
    #[serde(default)]
    pub secret_injections_total: u64,
    #[serde(default)]
    pub secret_denials_total: u64,
    #[serde(default)]
    pub rate_limit_denials_total: u64,
    #[serde(default)]
    pub provider_fallbacks_total: u64,
    #[serde(default)]
    pub budget_topups_total: u64,
    #[serde(default)]
    pub agents_pruned_total: u64,
    #[serde(default)]
    pub cli_spawns_total: u64,
    #[serde(default)]
    pub cli_failures_total: u64,
    #[serde(default)]
    pub cli_output_truncations_total: u64,
    #[serde(default)]
    pub cli_auth_lock_wait_ms_total: u64,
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
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub effort: Option<Effort>,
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
    #[serde(default)]
    pub require_approval: bool,
    #[serde(default)]
    pub max_calls_per_minute: Option<u32>,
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
    #[serde(default)]
    pub summary_covers_until_seq: Option<u64>,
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
    #[serde(default = "default_chars_per_token_milli")]
    pub chars_per_token_milli: u32,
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
    #[serde(default)]
    pub sandbox: SandboxCapabilities,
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
                allowed_models: vec!["fast-1".into(), "smart-1".into()],
            },
            CapabilityScope::Net {
                allowed_hosts: vec!["api.example.com".into()],
                allowed_ports: vec![443],
                allow_http: false,
                max_response_bytes: 65_536,
                allowed_methods: default_net_allowed_methods(),
            },
            CapabilityScope::SemFsWrite {
                root: PathBuf::from("/tmp/ws"),
            },
            CapabilityScope::Delegate {
                max_children: 2,
                max_child_budget: 500,
                allow_roles: vec![AgentRole::Goldfish],
            },
            CapabilityScope::BoardAccess {
                swarm_id: SwarmId::new(),
                can_read: true,
                can_post: true,
            },
            CapabilityScope::SecretUse {
                secret_name: "api_tok".into(),
                allowed_hosts: vec!["api.example.com".into()],
                header_name: "Authorization".into(),
                scheme_prefix: Some("Bearer".into()),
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

    #[test]
    fn roundtrip_v1_structs_and_legacy_defaults() {
        assert_eq!(PROTOCOL_VERSION, 7);
        assert!(is_supported_protocol_version(1));
        assert!(is_supported_protocol_version(2));
        assert!(is_supported_protocol_version(3));
        assert!(is_supported_protocol_version(4));
        assert!(is_supported_protocol_version(5));
        assert!(is_supported_protocol_version(6));
        assert!(is_supported_protocol_version(7));
        assert!(!is_supported_protocol_version(0));
        assert!(!is_supported_protocol_version(8));

        // Legacy v1.0 Net scope without `allowed_methods` defaults to [Get, Head].
        let legacy_net = r#"{
            "Net": {
                "allowed_hosts": ["example.com"],
                "allowed_ports": [443],
                "allow_http": false,
                "max_response_bytes": 1024
            }
        }"#;
        let net_scope: CapabilityScope = serde_json::from_str(legacy_net).unwrap();
        assert_eq!(
            net_scope,
            CapabilityScope::Net {
                allowed_hosts: vec!["example.com".into()],
                allowed_ports: vec![443],
                allow_http: false,
                max_response_bytes: 1024,
                allowed_methods: vec![HttpMethod::Get, HttpMethod::Head],
            }
        );

        assert!(!HttpMethod::Get.is_mutating());
        assert!(!HttpMethod::Head.is_mutating());
        assert!(HttpMethod::Post.is_mutating());
        assert!(HttpMethod::Put.is_mutating());
        assert!(HttpMethod::Patch.is_mutating());
        assert!(HttpMethod::Delete.is_mutating());

        // Legacy v0.1 DaemonStatus without `sandbox` defaults cleanly.
        let legacy_status = r#"{
            "version": "0.1.0",
            "pid": 42,
            "provider": "deterministic",
            "uptime_ms": 100,
            "agent_count": 1
        }"#;
        let status: DaemonStatus = serde_json::from_str(legacy_status).unwrap();
        assert_eq!(status.sandbox, SandboxCapabilities::default());

        // Legacy v0.1 VcmInspectInfo without `chars_per_token_milli` defaults to 4000.
        let legacy_vcm = serde_json::json!({
            "agent_id": AgentId::new(),
            "max_context_tokens": 4096,
            "effective_limit": 3072,
            "current_turn": 1,
            "zone0_tokens": 10,
            "zone1_tokens": 20,
            "zone2_tokens": 0,
            "evicted_count": 0,
            "resident_pages": [],
            "evicted_pages": []
        });
        let vcm: VcmInspectInfo = serde_json::from_value(legacy_vcm).unwrap();
        assert_eq!(vcm.chars_per_token_milli, 4000);

        let health = HealthReport {
            healthy: true,
            version: "1.0.0".into(),
            uptime_ms: 500,
            state_db_ok: true,
            audit_db_ok: true,
            semfs_db_ok: true,
            clock_rollback_detected: false,
            inference_circuit_open: false,
            sandbox: SandboxCapabilities {
                openat2_available: true,
                bwrap_available: true,
                bwrap_version: Some("0.13.1".into()),
                seccomp_available: true,
                seccomp_enforced: true,
                cgroup_v2_available: true,
                cgroup_v2_enforced: true,
            },
            provider_circuits: vec![],
        };
        assert_eq!(
            health,
            serde_json::from_str(&serde_json::to_string(&health).unwrap()).unwrap()
        );

        let legacy_metrics = serde_json::json!({
            "uptime_ms": 1,
            "agent_count": 0,
            "active_agent_count": 0,
            "syscalls_total": 0,
            "syscall_errors_total": 0,
            "active_connections": 0,
            "active_turns": 0,
            "turns_completed": 0,
            "turns_preempted": 0,
            "turns_cancelled": 0,
            "tools_executed": 0,
            "sandbox_denials": 0,
            "net_requests_total": 0,
            "net_denials_total": 0,
            "delegations_total": 0,
            "inference_retries_total": 0,
            "inference_latency": { "count": 0, "sum_ms": 0, "max_ms": 0 },
            "exec_latency": { "count": 0, "sum_ms": 0, "max_ms": 0 },
            "state_db_bytes": 0,
            "audit_db_bytes": 0,
            "semfs_db_bytes": 0
        });
        let lm: MetricsSnapshot = serde_json::from_value(legacy_metrics).unwrap();
        assert_eq!(lm.swarms_active, 0);
        assert_eq!(lm.swarm_posts_total, 0);
        assert_eq!(lm.parallel_delegations_total, 0);
        assert_eq!(lm.turn_queue_depth, 0);
        assert_eq!(lm.checkpoints_total, 0);
        assert_eq!(lm.vcm_compactions_total, 0);
        assert_eq!(lm.approvals_pending, 0);
        assert_eq!(lm.approvals_approved_total, 0);
        assert_eq!(lm.approvals_denied_total, 0);
        assert_eq!(lm.approvals_expired_total, 0);
        assert_eq!(lm.triggers_active, 0);
        assert_eq!(lm.trigger_fires_total, 0);
        assert_eq!(lm.trigger_skips_total, 0);
        assert_eq!(lm.trigger_auto_pauses_total, 0);
        assert_eq!(lm.secrets_stored, 0);
        assert_eq!(lm.secret_injections_total, 0);
        assert_eq!(lm.secret_denials_total, 0);
        assert_eq!(lm.rate_limit_denials_total, 0);
        assert_eq!(lm.provider_fallbacks_total, 0);
        assert_eq!(lm.budget_topups_total, 0);
        assert_eq!(lm.agents_pruned_total, 0);
        assert_eq!(lm.cli_spawns_total, 0);
        assert_eq!(lm.cli_failures_total, 0);
        assert_eq!(lm.cli_output_truncations_total, 0);
        assert_eq!(lm.cli_auth_lock_wait_ms_total, 0);

        let metrics = MetricsSnapshot {
            uptime_ms: 500,
            agent_count: 2,
            active_agent_count: 1,
            syscalls_total: 10,
            syscall_errors_total: 1,
            active_connections: 1,
            active_turns: 0,
            turns_completed: 3,
            turns_preempted: 0,
            turns_cancelled: 0,
            tools_executed: 2,
            sandbox_denials: 1,
            net_requests_total: 1,
            net_denials_total: 0,
            delegations_total: 1,
            inference_retries_total: 0,
            inference_latency: LatencyStats {
                count: 3,
                sum_ms: 120,
                max_ms: 60,
            },
            exec_latency: LatencyStats::default(),
            state_db_bytes: 4096,
            audit_db_bytes: 8192,
            semfs_db_bytes: 4096,
            swarms_active: 1,
            swarm_posts_total: 4,
            parallel_delegations_total: 2,
            turn_queue_depth: 0,
            checkpoints_total: 3,
            vcm_compactions_total: 2,
            approvals_pending: 1,
            approvals_approved_total: 4,
            approvals_denied_total: 1,
            approvals_expired_total: 0,
            triggers_active: 2,
            trigger_fires_total: 5,
            trigger_skips_total: 1,
            trigger_auto_pauses_total: 0,
            secrets_stored: 1,
            secret_injections_total: 2,
            secret_denials_total: 3,
            rate_limit_denials_total: 4,
            provider_fallbacks_total: 5,
            budget_topups_total: 6,
            agents_pruned_total: 7,
            cli_spawns_total: 8,
            cli_failures_total: 9,
            cli_output_truncations_total: 10,
            cli_auth_lock_wait_ms_total: 11,
        };
        assert_eq!(
            metrics,
            serde_json::from_str(&serde_json::to_string(&metrics).unwrap()).unwrap()
        );

        let manifest = BackupManifest {
            aether_version: "1.0.0".into(),
            schema_version: 1,
            created_at_ms: 123456,
            target_dir: PathBuf::from("/tmp/backup"),
            files: vec![BackupFileEntry {
                name: "state.db".into(),
                bytes: 4096,
                sha256: "abc".into(),
            }],
        };
        assert_eq!(
            manifest,
            serde_json::from_str(&serde_json::to_string(&manifest).unwrap()).unwrap()
        );

        let cp = AuditCheckpointRecord {
            checkpoint_id: 1,
            created_at_ms: 123456,
            last_seq: 9,
            tip_hash: "deadbeef".into(),
            anchor_alg: "sha256".into(),
            anchor_hex: "cafebabe".into(),
        };
        assert_eq!(
            cp,
            serde_json::from_str(&serde_json::to_string(&cp).unwrap()).unwrap()
        );

        assert_eq!(serde_json::to_string(&HttpMethod::Get).unwrap(), "\"Get\"");
        assert_eq!(
            serde_json::to_string(&HttpMethod::Head).unwrap(),
            "\"Head\""
        );
        assert_eq!(
            serde_json::to_string(&ErrorCode::UnsupportedProtocolVersion).unwrap(),
            "\"UnsupportedProtocolVersion\""
        );
    }

    #[test]
    fn roundtrip_v3_types_and_legacy_defaults() {
        // Legacy CapabilityRecord omitting require_approval defaults to false.
        let legacy_cap = serde_json::json!({
            "cap_id": CapId::new(),
            "owner_agent_id": AgentId::new(),
            "parent_cap_id": null,
            "scope": { "Infer": { "max_tokens_per_turn": 128 } },
            "expires_at_ms": 1000,
            "revoked": false,
            "created_at_ms": 100
        });
        let cap: CapabilityRecord = serde_json::from_value(legacy_cap).unwrap();
        assert!(!cap.require_approval);

        // Legacy VcmPageInfo omitting summary_covers_until_seq defaults to None.
        let legacy_page = serde_json::json!({
            "page_id": PageId::new(),
            "zone": "AppendOnlyHistory",
            "seq": 2,
            "role": "User",
            "token_count": 5,
            "priority": 100,
            "last_accessed_turn": 1,
            "evicted": false,
            "content_preview": "hi"
        });
        let page: VcmPageInfo = serde_json::from_value(legacy_page).unwrap();
        assert_eq!(page.summary_covers_until_seq, None);

        let cp = CheckpointInfo {
            checkpoint_id: CheckpointId::new(),
            agent_id: AgentId::new(),
            label: "cp-1".into(),
            cutoff_seq: 10,
            current_turn: 3,
            token_budget_used_at_cp: 250,
            chars_per_token_milli: 3200,
            resident_page_count: 8,
            created_at_ms: 1234,
        };
        assert_eq!(
            cp,
            serde_json::from_str(&serde_json::to_string(&cp).unwrap()).unwrap()
        );

        let compact = VcmCompactResult {
            agent_id: AgentId::new(),
            compacted: true,
            summary_page_id: Some(PageId::new()),
            summary_covers_until_seq: Some(6),
            source_pages_evicted: 4,
            source_tokens: 400,
            summary_tokens: 60,
            tokens_charged: 90,
            budget_remaining: 500,
            reason: None,
        };
        assert_eq!(
            compact,
            serde_json::from_str(&serde_json::to_string(&compact).unwrap()).unwrap()
        );

        let approval = PendingApprovalRecord {
            approval_id: ApprovalId::new(),
            agent_id: AgentId::new(),
            cap_id: CapId::new(),
            tool_name: "fs_write".into(),
            action_summary: "fs_write path=out.txt bytes=10".into(),
            args_sha256: "abc123".into(),
            turn_gen: 2,
            status: ApprovalStatus::Pending,
            decision_note: None,
            created_at_ms: 1000,
            expires_at_ms: 61_000,
            decided_at_ms: None,
        };
        assert_eq!(
            approval,
            serde_json::from_str(&serde_json::to_string(&approval).unwrap()).unwrap()
        );

        for status in [
            ApprovalStatus::Pending,
            ApprovalStatus::Approved,
            ApprovalStatus::Denied,
            ApprovalStatus::Expired,
            ApprovalStatus::Cancelled,
        ] {
            assert_eq!(
                status,
                serde_json::from_str(&serde_json::to_string(&status).unwrap()).unwrap()
            );
        }
        for decision in [ApprovalDecision::Approved, ApprovalDecision::Denied] {
            assert_eq!(
                decision,
                serde_json::from_str(&serde_json::to_string(&decision).unwrap()).unwrap()
            );
        }

        let kinds = vec![
            TriggerKind::Interval { interval_ms: 5_000 },
            TriggerKind::OneShot { delay_ms: 1_500 },
            TriggerKind::SwarmMention {
                swarm_id: SwarmId::new(),
                mention_tag: "triage".into(),
            },
        ];
        for kind in kinds {
            let trig = TriggerInfo {
                trigger_id: TriggerId::new(),
                agent_id: AgentId::new(),
                name: "trig".into(),
                kind,
                prompt: "check".into(),
                state: TriggerState::Active,
                cooldown_ms: 1_000,
                max_fires: 5,
                fire_count: 0,
                max_steps: 4,
                consecutive_failures: 0,
                last_fired_at_ms: None,
                next_fire_ms: Some(2_000),
                last_seen_seq: 0,
                created_at_ms: 1_000,
                updated_at_ms: 1_000,
            };
            assert_eq!(
                trig,
                serde_json::from_str(&serde_json::to_string(&trig).unwrap()).unwrap()
            );
        }
    }

    #[test]
    fn roundtrip_v4_types_secret_string_redaction_and_legacy_defaults() {
        let secret = SecretString::new("sk_live_supersecret_value");
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(secret.as_str(), "sk_live_supersecret_value");
        assert_eq!(secret.len(), "sk_live_supersecret_value".len());
        assert!(!secret.is_empty());
        let json = serde_json::to_string(&secret).unwrap();
        assert_eq!(json, "\"sk_live_supersecret_value\"");
        let back: SecretString = serde_json::from_str(&json).unwrap();
        assert_eq!(back, secret);
        assert!(SecretString::new("").is_empty());

        assert_eq!(
            serde_json::to_string(&ErrorCode::RateLimited).unwrap(),
            "\"RateLimited\""
        );

        // Legacy v3 CapabilityRecord omitting max_calls_per_minute and Infer.allowed_models.
        let legacy_cap = serde_json::json!({
            "cap_id": CapId::new(),
            "owner_agent_id": AgentId::new(),
            "parent_cap_id": null,
            "scope": { "Infer": { "max_tokens_per_turn": 128 } },
            "expires_at_ms": 1000,
            "revoked": false,
            "created_at_ms": 100,
            "require_approval": false
        });
        let cap: CapabilityRecord = serde_json::from_value(legacy_cap).unwrap();
        assert_eq!(cap.max_calls_per_minute, None);
        assert_eq!(
            cap.scope,
            CapabilityScope::Infer {
                max_tokens_per_turn: 128,
                allowed_models: vec![],
            }
        );

        // Legacy SecretUse omitting scheme_prefix defaults to None.
        let legacy_secret_use = serde_json::json!({
            "SecretUse": {
                "secret_name": "api_tok",
                "allowed_hosts": ["api.example.com"],
                "header_name": "X-API-Key"
            }
        });
        let su: CapabilityScope = serde_json::from_value(legacy_secret_use).unwrap();
        assert_eq!(
            su,
            CapabilityScope::SecretUse {
                secret_name: "api_tok".into(),
                allowed_hosts: vec!["api.example.com".into()],
                header_name: "X-API-Key".into(),
                scheme_prefix: None,
            }
        );

        // Legacy AgentInfo omitting model and effort defaults to None.
        let legacy_agent = serde_json::json!({
            "agent_id": AgentId::new(),
            "name": "ele",
            "role": "Elephant",
            "parent_id": null,
            "state": "Ready",
            "priority": 128,
            "token_budget_total": 100,
            "token_budget_used": 0,
            "max_context_tokens": 1024,
            "current_turn": 0,
            "created_at_ms": 1,
            "updated_at_ms": 1
        });
        let agent: AgentInfo = serde_json::from_value(legacy_agent).unwrap();
        assert_eq!((agent.model, agent.effort), (None, None));

        // Legacy SwarmTaskSpec omitting model and effort defaults to None.
        let legacy_task = serde_json::json!({
            "name": "w1",
            "system_prompt": "sys",
            "prompt": "go",
            "token_budget": 100,
            "max_steps": 4,
            "path_bounds": null,
            "recall_query": null,
            "recall_k": null
        });
        let task: SwarmTaskSpec = serde_json::from_value(legacy_task).unwrap();
        assert_eq!((task.model, task.effort), (None, None));

        // Legacy HealthReport omitting provider_circuits defaults to empty vec.
        let legacy_health = serde_json::json!({
            "healthy": true,
            "version": "3.0.0",
            "uptime_ms": 1,
            "state_db_ok": true,
            "audit_db_ok": true,
            "semfs_db_ok": true,
            "clock_rollback_detected": false,
            "inference_circuit_open": false,
            "sandbox": SandboxCapabilities::default()
        });
        let health: HealthReport = serde_json::from_value(legacy_health).unwrap();
        assert!(health.provider_circuits.is_empty());

        // Legacy AgentPruneResult omitting deleted_swarm_members defaults to 0.
        let legacy_prune = serde_json::json!({
            "dry_run": true,
            "pruned_agents": [AgentId::new()],
            "skipped_agents": [{ "agent_id": AgentId::new(), "reason": "swarm_posts" }],
            "deleted_caps": 1,
            "deleted_pages": 2,
            "deleted_checkpoints": 0,
            "deleted_approvals": 0,
            "deleted_triggers": 0
        });
        let prune: AgentPruneResult = serde_json::from_value(legacy_prune).unwrap();
        assert_eq!(prune.deleted_swarm_members, 0);

        let meta = SecretMetadata {
            name: "api_tok".into(),
            sha256_fingerprint: "deadbeef".into(),
            byte_len: 16,
            created_at_ms: 10,
            updated_at_ms: 20,
        };
        assert_eq!(
            meta,
            serde_json::from_str(&serde_json::to_string(&meta).unwrap()).unwrap()
        );

        // Legacy v5 ProviderProfileInfo omitting v6 fields defaults cleanly.
        let legacy_prof = serde_json::json!({
            "name": "legacy-openai",
            "kind": "openai",
            "default_model": "smart-1",
            "models": ["smart-1"],
            "is_default": true,
            "circuit_open": false,
            "fallback_provider": null,
            "fallback_model": null
        });
        let legacy_prof: ProviderProfileInfo = serde_json::from_value(legacy_prof).unwrap();
        assert!(!legacy_prof.unverified_tool_isolation);
        assert_eq!(legacy_prof.last_error_class, None);
        assert_eq!(legacy_prof.default_effort, None);
        assert!(legacy_prof.efforts.is_empty());

        let prof = ProviderProfileInfo {
            name: "primary".into(),
            kind: "cli".into(),
            default_model: "smart-1".into(),
            models: vec!["smart-1".into()],
            is_default: true,
            circuit_open: false,
            fallback_provider: Some("backup".into()),
            fallback_model: Some("fast-1".into()),
            unverified_tool_isolation: true,
            last_error_class: Some("quota_limited".into()),
            default_effort: Some(Effort::High),
            efforts: vec![Effort::Low, Effort::High],
        };
        assert_eq!(
            prof,
            serde_json::from_str(&serde_json::to_string(&prof).unwrap()).unwrap()
        );

        let ph = ProviderHealth {
            name: "primary".into(),
            kind: "openai".into(),
            circuit_open: true,
        };
        assert_eq!(
            ph,
            serde_json::from_str(&serde_json::to_string(&ph).unwrap()).unwrap()
        );
    }

    #[test]
    fn effort_has_one_name_everywhere() {
        let names = ["none", "minimal", "low", "medium", "high", "xhigh", "max"];
        assert_eq!(Effort::ALL.map(Effort::as_str), names);
        for effort in Effort::ALL {
            let name = effort.as_str();
            assert_eq!(serde_json::to_value(effort).unwrap(), name);
            assert_eq!(
                serde_json::from_value::<Effort>(name.into()).unwrap(),
                effort
            );
            assert_eq!(name.parse(), Ok(effort));
            assert_eq!(format!("{effort:>8}"), format!("{name:>8}"));
        }
        for unknown in ["", "off", "High", "ultra", "high "] {
            assert!(unknown.parse::<Effort>().is_err(), "{unknown}");
            assert!(serde_json::from_value::<Effort>(unknown.into()).is_err());
        }
        let err = "ultra".parse::<Effort>().unwrap_err();
        assert!(err.contains("'ultra'") && err.contains("xhigh"), "{err}");
    }
}
