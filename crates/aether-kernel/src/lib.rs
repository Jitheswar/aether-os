#![forbid(unsafe_code)]

pub mod cap;
pub mod infer;
pub mod ipc;
pub mod sched;
pub mod secret;
pub mod swarm;
pub mod trigger;
pub mod vcm;

use aether_proto::{
    AgentId, AgentInfo, AgentRole, AgentState, ApprovalId, CapId, CapabilityRecord,
    CapabilityScope, CheckpointId, Effort, ErrorCode, KernelEvent, MessageRole, PageId, SwarmId,
    SwarmInfo, SwarmMemberInfo, SwarmPostView, TriggerId, VcmInspectInfo, VcmPageInfo,
};
use cap::{
    attenuate_goldfish_readonly, is_goldfish_allowed_scope, rate_limit_is_subset, scope_dir_paths,
    scope_is_subset, scope_matches_path_bounds, scope_writable_dirs, tightest_rate_limit,
    validate_abs_path, validate_model_name, validate_rate_limit, validate_scope_structure,
    validate_ttl_secs, CapabilityTable, ResolvedSecretUse, ResolvedToolCap, DEFAULT_TTL_SECS,
};
use infer::{InferenceMessage, ModelChoice};
use ipc::KernelEventBus;
use sched::{is_quiescent, Scheduler};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use swarm::SwarmManager;
use thiserror::Error;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use vcm::{
    CheckpointSnapshot, ContextSwapStore, ForkSnapshot, HistoryPageOptions,
    PreparedCompactionCommit, PreparedCompactionPrefix, PreparedVcmAppend, VcmManager, VcmPage,
    DEFAULT_CHARS_PER_TOKEN_MILLI,
};

#[derive(Debug, Error)]
pub enum KernelError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("system prompt too large: {tokens} tokens exceeds limit {limit}")]
    SystemPromptTooLarge { tokens: u32, limit: u32 },
    #[error("page too large: {tokens} tokens exceeds available {available}")]
    PageTooLarge { tokens: u32, available: u32 },
    #[error("agent not found: {0}")]
    AgentNotFound(AgentId),
    #[error("capability not found: {0}")]
    CapNotFound(CapId),
    #[error("page not found: {0}")]
    PageNotFound(PageId),
    #[error("capability denied: {0}")]
    CapabilityDenied(String),
    #[error("capability expired: {0}")]
    CapabilityExpired(CapId),
    #[error("capability revoked: {0}")]
    CapabilityRevoked(CapId),
    #[error("attenuation violation: {0}")]
    AttenuationViolation(String),
    #[error("sandbox denied: {0}")]
    SandboxDenied(String),
    #[error("token budget preempted: needed {needed}, remaining {remaining}")]
    BudgetPreempted { needed: u64, remaining: u64 },
    #[error("agent {agent_id} not ready (state: {state:?})")]
    AgentNotReady {
        agent_id: AgentId,
        state: AgentState,
    },
    #[error("invalid state transition from {from:?} to {to:?}")]
    InvalidTransition { from: AgentState, to: AgentState },
    #[error("max agents limit reached ({0})")]
    MaxAgentsReached(usize),
    #[error("inference failed: {0}")]
    InferenceFailed(String),
    #[error("cassette miss for hash {hash}")]
    CassetteMiss { hash: String },
    #[error("storage error: {0}")]
    Storage(String),
    #[error("swarm not found: {0}")]
    SwarmNotFound(SwarmId),
    #[error("swarm closed: {0}")]
    SwarmClosed(SwarmId),
    #[error("max active swarms limit reached ({0})")]
    MaxSwarmsReached(usize),
    #[error("swarm {swarm_id} reached max_members={max_members}")]
    MaxSwarmMembersReached { swarm_id: SwarmId, max_members: u32 },
    #[error("swarm {swarm_id} reached max_posts={max_posts}")]
    MaxSwarmPostsReached { swarm_id: SwarmId, max_posts: u32 },
    #[error("checkpoint not found: {0}")]
    CheckpointNotFound(CheckpointId),
    #[error("max checkpoints per agent limit reached ({0})")]
    MaxCheckpointsReached(usize),
    #[error("approval not found: {0}")]
    ApprovalNotFound(ApprovalId),
    #[error("max pending approvals limit reached ({0})")]
    MaxPendingApprovalsReached(usize),
    #[error("trigger not found: {0}")]
    TriggerNotFound(TriggerId),
    #[error("max triggers limit reached ({0})")]
    MaxTriggersReached(usize),
    #[error("secret not found: {0}")]
    SecretNotFound(String),
    #[error("max secrets limit reached ({0})")]
    MaxSecretsReached(usize),
    #[error("rate limit exceeded for capability {cap_id} ({limit} calls per {window_ms}ms)")]
    RateLimited {
        cap_id: CapId,
        limit: u32,
        window_ms: i64,
    },
    #[error("inference unavailable: {0}")]
    InferenceUnavailable(String),
}

impl KernelError {
    /// Maps a `KernelError` to its protocol `ErrorCode` per the Error Mapping Table.
    pub fn to_error_code(&self) -> ErrorCode {
        match self {
            KernelError::InvalidInput(_)
            | KernelError::SystemPromptTooLarge { .. }
            | KernelError::PageTooLarge { .. }
            | KernelError::SwarmClosed(_)
            | KernelError::MaxSwarmsReached(_)
            | KernelError::MaxSwarmMembersReached { .. }
            | KernelError::MaxSwarmPostsReached { .. }
            | KernelError::MaxCheckpointsReached(_)
            | KernelError::MaxPendingApprovalsReached(_)
            | KernelError::MaxTriggersReached(_)
            | KernelError::MaxSecretsReached(_) => ErrorCode::InvalidRequest,
            KernelError::AgentNotFound(_)
            | KernelError::CapNotFound(_)
            | KernelError::PageNotFound(_)
            | KernelError::SwarmNotFound(_)
            | KernelError::CheckpointNotFound(_)
            | KernelError::ApprovalNotFound(_)
            | KernelError::TriggerNotFound(_)
            | KernelError::SecretNotFound(_) => ErrorCode::NotFound,
            KernelError::CapabilityDenied(_) | KernelError::CapabilityExpired(_) => {
                ErrorCode::CapabilityDenied
            }
            KernelError::CapabilityRevoked(_) => ErrorCode::CapabilityRevoked,
            KernelError::AttenuationViolation(_) => ErrorCode::AttenuationViolation,
            KernelError::SandboxDenied(_) => ErrorCode::SandboxDenied,
            KernelError::BudgetPreempted { .. } => ErrorCode::BudgetPreempted,
            KernelError::AgentNotReady { .. }
            | KernelError::InvalidTransition { .. }
            | KernelError::MaxAgentsReached(_) => ErrorCode::AgentNotReady,
            KernelError::RateLimited { .. } => ErrorCode::RateLimited,
            KernelError::InferenceFailed(_)
            | KernelError::InferenceUnavailable(_)
            | KernelError::CassetteMiss { .. }
            | KernelError::Storage(_) => ErrorCode::Internal,
        }
    }
}

/// Input parameters for `Kernel::spawn_agent` and `Kernel::prepare_spawn_agent`.
#[derive(Debug, Clone)]
pub struct SpawnAgentParams {
    pub name: String,
    pub role: AgentRole,
    pub parent_id: Option<AgentId>,
    pub system_prompt: String,
    pub token_budget: u64,
    pub max_context_tokens: u32,
    pub priority: u8,
    pub initial_scopes: Vec<CapabilityScope>,
    pub approval_scopes: Vec<CapabilityScope>,
    pub path_bounds: Option<Vec<PathBuf>>,
    pub ttl_secs: Option<u64>,
    pub require_approval: bool,
    pub model: Option<String>,
    pub effort: Option<Effort>,
    pub max_calls_per_minute: Option<u32>,
}

/// Validated spawn bundle ready for write-ahead persistence before `commit_spawn_agent`.
#[derive(Debug, Clone)]
pub struct PreparedSpawn {
    pub agent: AgentInfo,
    pub capabilities: Vec<CapabilityRecord>,
    pub zone0_page: VcmPage,
    pub updated_parent: Option<AgentInfo>,
}

/// Result of `Kernel::kill_agent`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KillAgentResult {
    pub terminated_agents: Vec<AgentId>,
    pub revoked_caps: Vec<CapId>,
    pub parent_refunds: Vec<(AgentId, u64)>,
}

/// The directories that neither a capability nor a syscall may reach.
#[derive(Clone, Default)]
pub struct ProtectedPaths {
    /// The daemon's own: its state directory and its socket.
    daemon: Vec<PathBuf>,
    /// The login directories of the CLI profiles, which hold the credentials of the user's
    /// subscriptions.
    login_dirs: Vec<PathBuf>,
}

impl ProtectedPaths {
    pub fn new(daemon: Vec<PathBuf>, login_dirs: Vec<PathBuf>) -> Self {
        Self { daemon, login_dirs }
    }

    /// Rejects any path that equals, descends from, or is an ancestor of a protected path.
    pub fn check(&self, path: &Path) -> Result<(), KernelError> {
        validate_abs_path(path, "path")?;
        let overlaps = |dir: &PathBuf| path.starts_with(dir) || dir.starts_with(path);
        // Without the directory's path, because this can end up in a model's prompt.
        if self.login_dirs.iter().any(overlaps) {
            return Err(KernelError::SandboxDenied(format!(
                "path {} overlaps the login directory of a CLI profile",
                path.display()
            )));
        }
        for prot in &self.daemon {
            if overlaps(prot) {
                return Err(KernelError::SandboxDenied(format!(
                    "path {} overlaps protected daemon path {}",
                    path.display(),
                    prot.display()
                )));
            }
        }
        Ok(())
    }
}

/// Cohesive kernel state facade wrapping capabilities, VCM, scheduler, event bus,
/// and protected-path denylist. Contains no internal locks; `aetherd` guards it with
/// a single short-lived `Arc<std::sync::Mutex<Kernel>>`.
pub struct Kernel {
    cap: CapabilityTable,
    vcm: VcmManager,
    sched: Scheduler,
    ipc: KernelEventBus,
    swarm: SwarmManager,
    protected_paths: ProtectedPaths,
    write_protected: Vec<PathBuf>,
}

impl Kernel {
    pub fn new(protected_paths: Vec<PathBuf>) -> Self {
        Self {
            cap: CapabilityTable::new(),
            vcm: VcmManager::new(),
            sched: Scheduler::new(),
            ipc: KernelEventBus::default(),
            swarm: SwarmManager::new(),
            protected_paths: ProtectedPaths::new(protected_paths, Vec::new()),
            write_protected: Vec::new(),
        }
    }

    pub fn protected_paths(&self) -> &ProtectedPaths {
        &self.protected_paths
    }

    /// Puts the login directories of the CLI profiles out of reach of every capability.
    pub fn protect_login_dirs(&mut self, login_dirs: Vec<PathBuf>) {
        self.protected_paths.login_dirs = login_dirs;
    }

    /// Keeps agents from replacing `files`: the daemon's config file and the programs that it runs
    /// outside their sandbox. They may read them.
    pub fn write_protect(&mut self, files: Vec<PathBuf>) {
        self.write_protected = files;
    }

    /// See [`ProtectedPaths::check`].
    pub fn validate_protected_path(&self, path: &Path) -> Result<(), KernelError> {
        self.protected_paths.check(path)
    }

    /// Validates structural invariants and protected-path denylist for a capability scope.
    pub fn validate_scope(&self, scope: &CapabilityScope) -> Result<(), KernelError> {
        validate_scope_structure(scope)?;
        self.validate_scope_paths(scope)
    }

    /// Checks the paths of a scope against the protected ones. Every use of a capability does so
    /// again, because it can be older than the CLI profile whose login directory or program it
    /// covers.
    fn validate_scope_paths(&self, scope: &CapabilityScope) -> Result<(), KernelError> {
        for path in scope_dir_paths(scope) {
            self.validate_protected_path(path)?;
        }
        if let CapabilityScope::Exec { allowed_bins, .. } = scope {
            for bin in allowed_bins {
                self.validate_protected_path(bin)?;
            }
        }
        for dir in scope_writable_dirs(scope) {
            if self.write_protected.iter().any(|f| f.starts_with(dir)) {
                return Err(KernelError::SandboxDenied(format!(
                    "path {} must not be writable: it contains the daemon's config file or a \
                     program that the daemon runs",
                    dir.display()
                )));
            }
        }
        Ok(())
    }

    /// Validates a spawn request and computes all records to persist without mutating `Kernel`.
    pub fn prepare_spawn_agent(
        &self,
        params: SpawnAgentParams,
        now_ms: i64,
    ) -> Result<PreparedSpawn, KernelError> {
        if params.name.trim().is_empty() {
            return Err(KernelError::InvalidInput(
                "agent name cannot be empty".to_string(),
            ));
        }
        let ttl_secs = validate_ttl_secs(params.ttl_secs.unwrap_or(DEFAULT_TTL_SECS))?;
        let ttl_ms = (ttl_secs as i64).saturating_mul(1000);
        if let Some(m) = params.model.as_deref() {
            validate_model_name(m)?;
        }
        validate_rate_limit(params.max_calls_per_minute)?;

        for scope in &params.initial_scopes {
            self.validate_scope(scope)?;
        }
        for scope in &params.approval_scopes {
            self.validate_scope(scope)?;
        }
        if let Some(bounds) = &params.path_bounds {
            for b in bounds {
                self.validate_protected_path(b)?;
            }
        }

        let updated_parent = self.sched.check_spawn_eligibility(
            params.role,
            params.parent_id,
            params.token_budget,
        )?;

        let agent_id = AgentId::new();
        let zone0_page = VcmManager::prepare_zone0(
            agent_id,
            params.system_prompt,
            params.max_context_tokens,
            now_ms,
        )?;

        let capabilities = match (params.role, params.parent_id) {
            (AgentRole::Elephant, None) => {
                let expires_at_ms = now_ms.saturating_add(ttl_ms);
                params
                    .initial_scopes
                    .into_iter()
                    .map(|scope| (scope, params.require_approval))
                    .chain(
                        params
                            .approval_scopes
                            .into_iter()
                            .map(|scope| (scope, true)),
                    )
                    .map(|(scope, require_approval)| CapabilityRecord {
                        cap_id: CapId::new(),
                        owner_agent_id: agent_id,
                        parent_cap_id: None,
                        scope,
                        expires_at_ms,
                        revoked: false,
                        created_at_ms: now_ms,
                        require_approval,
                        max_calls_per_minute: params.max_calls_per_minute,
                    })
                    .collect()
            }
            (AgentRole::Elephant, Some(pid)) => {
                let parent_active = self.cap.active_for_agent(pid, now_ms);
                let ttl_deadline = now_ms.saturating_add(ttl_ms);
                let mut derived =
                    Vec::with_capacity(params.initial_scopes.len() + params.approval_scopes.len());
                for (scope, force_approval) in params
                    .initial_scopes
                    .into_iter()
                    .map(|scope| (scope, params.require_approval))
                    .chain(
                        params
                            .approval_scopes
                            .into_iter()
                            .map(|scope| (scope, true)),
                    )
                {
                    let covering: Vec<&&CapabilityRecord> = parent_active
                        .iter()
                        .filter(|pc| scope_is_subset(&scope, &pc.scope))
                        .collect();
                    if covering.is_empty() {
                        return Err(KernelError::AttenuationViolation(
                            "child Elephant scope is not a subset of any active parent capability"
                                .to_string(),
                        ));
                    }
                    let any_gated = covering.iter().any(|pc| pc.require_approval);
                    let parent_tightest = covering.iter().fold(None, |acc, pc| {
                        tightest_rate_limit(acc, pc.max_calls_per_minute)
                    });
                    let eff_rpm = match params.max_calls_per_minute {
                        None => parent_tightest,
                        Some(c) => {
                            if !rate_limit_is_subset(Some(c), parent_tightest) {
                                return Err(KernelError::AttenuationViolation(
                                    "requested max_calls_per_minute exceeds covering parent capability limit"
                                        .to_string(),
                                ));
                            }
                            Some(c)
                        }
                    };
                    let parent_cap = covering
                        .iter()
                        .find(|pc| pc.require_approval)
                        .copied()
                        .unwrap_or(covering[0]);
                    derived.push(CapabilityRecord {
                        cap_id: CapId::new(),
                        owner_agent_id: agent_id,
                        parent_cap_id: Some(parent_cap.cap_id),
                        scope,
                        expires_at_ms: parent_cap.expires_at_ms.min(ttl_deadline),
                        revoked: false,
                        created_at_ms: now_ms,
                        require_approval: force_approval || any_gated,
                        max_calls_per_minute: eff_rpm,
                    });
                }
                derived
            }
            (AgentRole::Goldfish, None) => {
                return Err(KernelError::InvalidInput(
                    "Goldfish agent must specify parent_id".to_string(),
                ));
            }
            (AgentRole::Goldfish, Some(pid)) => {
                if params.initial_scopes.is_empty() && params.approval_scopes.is_empty() {
                    let parent_caps = self.cap.list_for_agent(pid);
                    let mut derived = Vec::new();
                    for d in attenuate_goldfish_readonly(
                        &parent_caps,
                        params.path_bounds.as_deref(),
                        ttl_ms,
                        now_ms,
                    ) {
                        let eff_rpm = match params.max_calls_per_minute {
                            None => d.max_calls_per_minute,
                            Some(c) => {
                                if !rate_limit_is_subset(Some(c), d.max_calls_per_minute) {
                                    return Err(KernelError::AttenuationViolation(
                                        "requested max_calls_per_minute exceeds derived parent capability limit"
                                            .to_string(),
                                    ));
                                }
                                Some(c)
                            }
                        };
                        derived.push(CapabilityRecord {
                            cap_id: CapId::new(),
                            owner_agent_id: agent_id,
                            parent_cap_id: Some(d.parent_cap_id),
                            scope: d.scope,
                            expires_at_ms: d.expires_at_ms,
                            revoked: false,
                            created_at_ms: now_ms,
                            require_approval: params.require_approval || d.require_approval,
                            max_calls_per_minute: eff_rpm,
                        });
                    }
                    derived
                } else {
                    let parent_active = self.cap.active_for_agent(pid, now_ms);
                    let ttl_deadline = now_ms.saturating_add(ttl_ms);
                    let mut derived = Vec::with_capacity(
                        params.initial_scopes.len() + params.approval_scopes.len(),
                    );
                    for (scope, force_approval) in params
                        .initial_scopes
                        .into_iter()
                        .map(|scope| (scope, params.require_approval))
                        .chain(
                            params
                                .approval_scopes
                                .into_iter()
                                .map(|scope| (scope, true)),
                        )
                    {
                        if !is_goldfish_allowed_scope(&scope) {
                            return Err(KernelError::AttenuationViolation(
                                "Goldfish agents may only hold FsRead, SemFsQuery, Infer, read-only Net, or BoardAccess capabilities"
                                    .to_string(),
                            ));
                        }
                        if let Some(bounds) = &params.path_bounds {
                            if !scope_matches_path_bounds(&scope, bounds) {
                                return Err(KernelError::AttenuationViolation(
                                    "requested Goldfish scope falls outside path_bounds"
                                        .to_string(),
                                ));
                            }
                        }
                        let covering: Vec<&&CapabilityRecord> = parent_active
                            .iter()
                            .filter(|pc| scope_is_subset(&scope, &pc.scope))
                            .collect();
                        if covering.is_empty() {
                            return Err(KernelError::AttenuationViolation(
                                "requested Goldfish scope is not a subset of any active parent capability"
                                    .to_string(),
                            ));
                        }
                        let any_gated = covering.iter().any(|pc| pc.require_approval);
                        let parent_tightest = covering.iter().fold(None, |acc, pc| {
                            tightest_rate_limit(acc, pc.max_calls_per_minute)
                        });
                        let eff_rpm = match params.max_calls_per_minute {
                            None => parent_tightest,
                            Some(c) => {
                                if !rate_limit_is_subset(Some(c), parent_tightest) {
                                    return Err(KernelError::AttenuationViolation(
                                        "requested max_calls_per_minute exceeds covering parent capability limit"
                                            .to_string(),
                                    ));
                                }
                                Some(c)
                            }
                        };
                        let parent_cap = covering
                            .iter()
                            .find(|pc| pc.require_approval)
                            .copied()
                            .unwrap_or(covering[0]);
                        derived.push(CapabilityRecord {
                            cap_id: CapId::new(),
                            owner_agent_id: agent_id,
                            parent_cap_id: Some(parent_cap.cap_id),
                            scope,
                            expires_at_ms: parent_cap.expires_at_ms.min(ttl_deadline),
                            revoked: false,
                            created_at_ms: now_ms,
                            require_approval: force_approval || any_gated,
                            max_calls_per_minute: eff_rpm,
                        });
                    }
                    derived
                }
            }
        };

        let agent = AgentInfo {
            agent_id,
            name: params.name,
            role: params.role,
            parent_id: params.parent_id,
            state: AgentState::Ready,
            priority: params.priority,
            token_budget_total: params.token_budget,
            token_budget_used: 0,
            max_context_tokens: params.max_context_tokens,
            current_turn: 0,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            model: params.model,
            effort: params.effort,
        };

        Ok(PreparedSpawn {
            agent,
            capabilities,
            zone0_page,
            updated_parent,
        })
    }

    /// Commits a previously prepared spawn bundle to in-memory kernel state and emits `AgentSpawned`.
    pub fn commit_spawn_agent(&mut self, prepared: PreparedSpawn, now_ms: i64) {
        let parent_budget = prepared
            .updated_parent
            .as_ref()
            .map(|p| p.token_budget_total);
        let max_ctx = prepared.agent.max_context_tokens;
        let aid = prepared.agent.agent_id;
        let role = prepared.agent.role;
        let name = prepared.agent.name.clone();
        let cap_root = self.sched.insert_agent(prepared.agent, parent_budget);
        self.vcm.register_agent(max_ctx, prepared.zone0_page);
        for cap in prepared.capabilities {
            self.cap.insert(cap, &cap_root);
        }
        self.ipc.publish(
            "AgentSpawned",
            Some(aid),
            serde_json::json!({ "name": name, "role": role }),
            now_ms,
        );
    }

    /// Convenience validate-and-commit spawn method.
    pub fn spawn_agent(
        &mut self,
        params: SpawnAgentParams,
        now_ms: i64,
    ) -> Result<(AgentInfo, Vec<CapabilityRecord>), KernelError> {
        let prepared = self.prepare_spawn_agent(params, now_ms)?;
        let agent = prepared.agent.clone();
        let caps = prepared.capabilities.clone();
        self.commit_spawn_agent(prepared, now_ms);
        Ok((agent, caps))
    }

    /// Validates a direct capability grant without mutating `Kernel`.
    pub fn prepare_grant_cap(
        &self,
        agent_id: AgentId,
        scope: CapabilityScope,
        ttl_secs: u64,
        require_approval: bool,
        max_calls_per_minute: Option<u32>,
        now_ms: i64,
    ) -> Result<CapabilityRecord, KernelError> {
        let agent = self
            .sched
            .get(agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?;
        if matches!(agent.state, AgentState::Terminated | AgentState::Preempted) {
            return Err(KernelError::AgentNotReady {
                agent_id,
                state: agent.state,
            });
        }
        let ttl_secs = validate_ttl_secs(ttl_secs)?;
        validate_rate_limit(max_calls_per_minute)?;
        self.validate_scope(&scope)?;
        if agent.role == AgentRole::Goldfish && !is_goldfish_allowed_scope(&scope) {
            return Err(KernelError::AttenuationViolation(
                "Goldfish agents may only hold FsRead, SemFsQuery, Infer, read-only Net, or BoardAccess capabilities"
                    .to_string(),
            ));
        }
        Ok(CapabilityRecord {
            cap_id: CapId::new(),
            owner_agent_id: agent_id,
            parent_cap_id: None,
            scope,
            expires_at_ms: now_ms.saturating_add((ttl_secs as i64).saturating_mul(1000)),
            revoked: false,
            created_at_ms: now_ms,
            require_approval,
            max_calls_per_minute,
        })
    }

    /// Validates capability attenuation from an active parent capability without mutating `Kernel`.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_attenuate_cap(
        &self,
        parent_cap_id: CapId,
        target_agent_id: AgentId,
        scope: CapabilityScope,
        ttl_secs: u64,
        require_approval: bool,
        max_calls_per_minute: Option<u32>,
        now_ms: i64,
    ) -> Result<CapabilityRecord, KernelError> {
        let target = self
            .sched
            .get(target_agent_id)
            .ok_or(KernelError::AgentNotFound(target_agent_id))?;
        if matches!(target.state, AgentState::Terminated | AgentState::Preempted) {
            return Err(KernelError::AgentNotReady {
                agent_id: target_agent_id,
                state: target.state,
            });
        }
        let parent = self.cap.get_active(parent_cap_id, now_ms)?;
        let ttl_secs = validate_ttl_secs(ttl_secs)?;
        validate_rate_limit(max_calls_per_minute)?;
        self.validate_scope(&scope)?;
        if target.role == AgentRole::Goldfish && !is_goldfish_allowed_scope(&scope) {
            return Err(KernelError::AttenuationViolation(
                "Goldfish agents may only hold FsRead, SemFsQuery, Infer, read-only Net, or BoardAccess capabilities"
                    .to_string(),
            ));
        }
        if !scope_is_subset(&scope, &parent.scope) {
            return Err(KernelError::AttenuationViolation(
                "attenuated scope is not a subset of parent capability scope".to_string(),
            ));
        }
        if parent.require_approval && !require_approval {
            return Err(KernelError::AttenuationViolation(
                "cannot strip require_approval when attenuating a gated parent capability"
                    .to_string(),
            ));
        }
        if !rate_limit_is_subset(max_calls_per_minute, parent.max_calls_per_minute) {
            return Err(KernelError::AttenuationViolation(
                "cannot weaken max_calls_per_minute when attenuating a rate-limited parent capability"
                    .to_string(),
            ));
        }
        let ttl_deadline = now_ms.saturating_add((ttl_secs as i64).saturating_mul(1000));
        Ok(CapabilityRecord {
            cap_id: CapId::new(),
            owner_agent_id: target_agent_id,
            parent_cap_id: Some(parent_cap_id),
            scope,
            expires_at_ms: parent.expires_at_ms.min(ttl_deadline),
            revoked: false,
            created_at_ms: now_ms,
            require_approval,
            max_calls_per_minute,
        })
    }

    /// Commits a prepared capability record and emits `CapGranted` or `CapAttenuated`.
    pub fn commit_cap(&mut self, record: CapabilityRecord, now_ms: i64) -> Result<(), KernelError> {
        let owner_token = self
            .sched
            .cap_root_token(record.owner_agent_id)
            .ok_or(KernelError::AgentNotFound(record.owner_agent_id))?;
        let kind = if record.parent_cap_id.is_some() {
            "CapAttenuated"
        } else {
            "CapGranted"
        };
        let aid = record.owner_agent_id;
        let cid = record.cap_id;
        self.cap.insert(record, &owner_token);
        self.ipc.publish(
            kind,
            Some(aid),
            serde_json::json!({ "cap_id": cid }),
            now_ms,
        );
        Ok(())
    }

    pub fn grant_cap(
        &mut self,
        agent_id: AgentId,
        scope: CapabilityScope,
        ttl_secs: u64,
        require_approval: bool,
        max_calls_per_minute: Option<u32>,
        now_ms: i64,
    ) -> Result<CapabilityRecord, KernelError> {
        let record = self.prepare_grant_cap(
            agent_id,
            scope,
            ttl_secs,
            require_approval,
            max_calls_per_minute,
            now_ms,
        )?;
        self.commit_cap(record.clone(), now_ms)?;
        Ok(record)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn attenuate_cap(
        &mut self,
        parent_cap_id: CapId,
        target_agent_id: AgentId,
        scope: CapabilityScope,
        ttl_secs: u64,
        require_approval: bool,
        max_calls_per_minute: Option<u32>,
        now_ms: i64,
    ) -> Result<CapabilityRecord, KernelError> {
        let record = self.prepare_attenuate_cap(
            parent_cap_id,
            target_agent_id,
            scope,
            ttl_secs,
            require_approval,
            max_calls_per_minute,
            now_ms,
        )?;
        self.commit_cap(record.clone(), now_ms)?;
        Ok(record)
    }

    pub fn revoke_cap(&mut self, cap_id: CapId, now_ms: i64) -> Result<Vec<CapId>, KernelError> {
        let owner = self.cap.get(cap_id).map(|c| c.owner_agent_id);
        let revoked = self.cap.revoke_cascade(cap_id)?;
        if !revoked.is_empty() {
            tracing::debug!(cap_id = %cap_id, revoked_count = revoked.len(), "capability cascade revoked");
            self.ipc.publish(
                "CapRevoked",
                owner,
                serde_json::json!({ "cap_id": cap_id, "revoked_count": revoked.len() }),
                now_ms,
            );
        }
        Ok(revoked)
    }

    /// Verifies that `cap_id` is active and owned by `agent_id`, returning its record and token.
    pub fn verify_agent_cap(
        &self,
        agent_id: AgentId,
        cap_id: CapId,
        now_ms: i64,
    ) -> Result<(CapabilityRecord, CancellationToken), KernelError> {
        if self.sched.get(agent_id).is_none() {
            return Err(KernelError::AgentNotFound(agent_id));
        }
        let record = self.cap.get_active(cap_id, now_ms)?;
        if record.owner_agent_id != agent_id {
            return Err(KernelError::CapabilityDenied(format!(
                "capability {cap_id} is not owned by agent {agent_id}"
            )));
        }
        self.validate_scope_paths(&record.scope)?;
        let token = self
            .cap
            .token_for(cap_id)
            .ok_or(KernelError::CapNotFound(cap_id))?;
        Ok((record.clone(), token))
    }

    pub fn resolve_tool_cap(
        &self,
        agent_id: AgentId,
        tool_name: &str,
        args: &serde_json::Value,
        now_ms: i64,
    ) -> Result<(CapabilityRecord, CancellationToken), KernelError> {
        if self.sched.get(agent_id).is_none() {
            return Err(KernelError::AgentNotFound(agent_id));
        }
        let cap_id = self
            .cap
            .resolve_tool_cap(agent_id, tool_name, args, now_ms)?;
        let record = self.cap.get_active(cap_id, now_ms)?.clone();
        self.validate_scope_paths(&record.scope)?;
        let token = self
            .cap
            .token_for(cap_id)
            .ok_or(KernelError::CapNotFound(cap_id))?;
        Ok((record, token))
    }

    pub fn resolve_tool_cap_with_approval(
        &self,
        agent_id: AgentId,
        tool_name: &str,
        args: &serde_json::Value,
        now_ms: i64,
    ) -> Result<(ResolvedToolCap, CapabilityRecord, Vec<CancellationToken>), KernelError> {
        if self.sched.get(agent_id).is_none() {
            return Err(KernelError::AgentNotFound(agent_id));
        }
        let resolved = self
            .cap
            .resolve_tool_cap_with_approval(agent_id, tool_name, args, now_ms)?;
        let record = self.cap.get_active(resolved.cap_id, now_ms)?.clone();
        self.validate_scope_paths(&record.scope)?;
        let mut tokens = Vec::with_capacity(resolved.watched_cap_ids.len());
        for &cid in &resolved.watched_cap_ids {
            let tok = self
                .cap
                .token_for(cid)
                .ok_or(KernelError::CapNotFound(cid))?;
            tokens.push(tok);
        }
        Ok((resolved, record, tokens))
    }

    pub fn resolve_infer_cap_with_approval(
        &self,
        agent_id: AgentId,
        now_ms: i64,
    ) -> Result<(ResolvedToolCap, CapabilityRecord, Vec<CancellationToken>), KernelError> {
        if self.sched.get(agent_id).is_none() {
            return Err(KernelError::AgentNotFound(agent_id));
        }
        let resolved = self.cap.resolve_infer_cap_with_approval(agent_id, now_ms)?;
        let record = self.cap.get_active(resolved.cap_id, now_ms)?.clone();
        let mut tokens = Vec::with_capacity(resolved.watched_cap_ids.len());
        for &cid in &resolved.watched_cap_ids {
            let tok = self
                .cap
                .token_for(cid)
                .ok_or(KernelError::CapNotFound(cid))?;
            tokens.push(tok);
        }
        Ok((resolved, record, tokens))
    }

    pub fn resolve_infer_cap_for_model(
        &self,
        agent_id: AgentId,
        requested_model: &str,
        now_ms: i64,
    ) -> Result<(ResolvedToolCap, CapabilityRecord, Vec<CancellationToken>), KernelError> {
        if self.sched.get(agent_id).is_none() {
            return Err(KernelError::AgentNotFound(agent_id));
        }
        let resolved = self
            .cap
            .resolve_infer_cap_for_model(agent_id, requested_model, now_ms)?;
        let record = self.cap.get_active(resolved.cap_id, now_ms)?.clone();
        let mut tokens = Vec::with_capacity(resolved.watched_cap_ids.len());
        for &cid in &resolved.watched_cap_ids {
            let tok = self
                .cap
                .token_for(cid)
                .ok_or(KernelError::CapNotFound(cid))?;
            tokens.push(tok);
        }
        Ok((resolved, record, tokens))
    }

    pub fn resolve_secret_use_caps(
        &self,
        agent_id: AgentId,
        secret_name: &str,
        host: &str,
        now_ms: i64,
    ) -> Result<(ResolvedSecretUse, Vec<CancellationToken>), KernelError> {
        if self.sched.get(agent_id).is_none() {
            return Err(KernelError::AgentNotFound(agent_id));
        }
        self.cap
            .resolve_secret_use_caps(agent_id, secret_name, host, now_ms)
    }

    pub fn check_and_record_rate_limits(
        &mut self,
        cap_ids: &[CapId],
        now_ms: i64,
    ) -> Result<(), KernelError> {
        self.cap.check_and_record_rate_limits(cap_ids, now_ms)
    }

    pub fn start_turn(
        &mut self,
        agent_id: AgentId,
        now_ms: i64,
    ) -> Result<(CancellationToken, u64), KernelError> {
        self.sched.start_turn(agent_id, now_ms)
    }

    pub fn current_turn_gen(&self, agent_id: AgentId) -> Option<u64> {
        self.sched.current_turn_gen(agent_id)
    }

    pub fn set_current_turn(&mut self, agent_id: AgentId, turn: u64, now_ms: i64) {
        self.sched.set_current_turn(agent_id, turn, now_ms);
        self.vcm.set_current_turn(agent_id, turn);
    }

    pub fn verify_tool_groups_complete(&self, agent_id: AgentId) -> Result<(), KernelError> {
        self.vcm.verify_tool_groups_complete(agent_id)
    }

    pub fn missing_tool_call_ids_for_open_group(
        &self,
        agent_id: AgentId,
    ) -> Result<Option<(Uuid, Vec<String>)>, KernelError> {
        self.vcm.missing_tool_call_ids_for_open_group(agent_id)
    }

    pub fn snapshot_checkpoint_data(
        &self,
        agent_id: AgentId,
    ) -> Result<CheckpointSnapshot, KernelError> {
        self.vcm.snapshot_checkpoint_data(agent_id)
    }

    pub fn apply_rewind_pages(
        &mut self,
        agent_id: AgentId,
        current_turn: u64,
        chars_per_token_milli: u32,
        pages: Vec<VcmPage>,
        now_ms: i64,
    ) -> Result<(), KernelError> {
        self.vcm
            .apply_rewind_pages(agent_id, current_turn, chars_per_token_milli, pages)?;
        self.sched.set_current_turn(agent_id, current_turn, now_ms);
        Ok(())
    }

    pub fn restore_agent_pages(
        &mut self,
        agent_id: AgentId,
        max_context_tokens: u32,
        current_turn: u64,
        chars_per_token_milli: u32,
        pages: Vec<VcmPage>,
    ) {
        self.vcm.restore_agent_pages(
            agent_id,
            max_context_tokens,
            current_turn,
            chars_per_token_milli,
            pages,
        );
    }

    pub fn snapshot_fork_pages(
        &self,
        agent_id: AgentId,
        cutoff_seq: Option<u64>,
    ) -> Result<ForkSnapshot, KernelError> {
        self.vcm.snapshot_fork_pages(agent_id, cutoff_seq)
    }

    pub fn prepare_compaction_prefix(
        &self,
        agent_id: AgentId,
        preserve_recent_pages: usize,
    ) -> Result<Option<PreparedCompactionPrefix>, KernelError> {
        self.vcm
            .prepare_compaction_prefix(agent_id, preserve_recent_pages)
    }

    pub fn prepare_commit_compaction(
        &self,
        agent_id: AgentId,
        prefix: &PreparedCompactionPrefix,
        summary_content: String,
        now_ms: i64,
    ) -> Result<PreparedCompactionCommit, KernelError> {
        self.vcm
            .prepare_commit_compaction(agent_id, prefix, summary_content, now_ms)
    }

    pub fn commit_compaction(
        &mut self,
        prepared: PreparedCompactionCommit,
    ) -> Result<(), KernelError> {
        self.vcm.commit_compaction(prepared)
    }

    pub fn pause_agent(
        &mut self,
        agent_id: AgentId,
        now_ms: i64,
    ) -> Result<AgentInfo, KernelError> {
        let info = self.sched.pause(agent_id, now_ms)?;
        self.ipc
            .publish("AgentPaused", Some(agent_id), serde_json::json!({}), now_ms);
        Ok(info)
    }

    pub fn resume_agent(
        &mut self,
        agent_id: AgentId,
        now_ms: i64,
    ) -> Result<AgentInfo, KernelError> {
        let info = self.sched.resume(agent_id, now_ms)?;
        self.ipc.publish(
            "AgentResumed",
            Some(agent_id),
            serde_json::json!({}),
            now_ms,
        );
        Ok(info)
    }

    /// Terminates `agent_id` and descendants, revokes all their capabilities (cascading),
    /// refunds unused escrowed budget to surviving parents, and emits `AgentKilled`.
    pub fn kill_agent(
        &mut self,
        agent_id: AgentId,
        now_ms: i64,
    ) -> Result<KillAgentResult, KernelError> {
        let cascade = self.sched.kill_cascade(agent_id, now_ms)?;
        let revoked_caps = self.cap.revoke_all_for_agents(&cascade.terminated_agents);
        self.swarm
            .remove_agents_from_all_swarms(&cascade.terminated_agents, now_ms);
        if !cascade.terminated_agents.is_empty() {
            tracing::debug!(
                agent_id = %agent_id,
                terminated = cascade.terminated_agents.len(),
                revoked_caps = revoked_caps.len(),
                "agent subtree killed"
            );
            self.ipc.publish(
                "AgentKilled",
                Some(agent_id),
                serde_json::json!({
                    "terminated_count": cascade.terminated_agents.len(),
                    "revoked_caps_count": revoked_caps.len(),
                }),
                now_ms,
            );
        }
        Ok(KillAgentResult {
            terminated_agents: cascade.terminated_agents,
            revoked_caps,
            parent_refunds: cascade.parent_refunds,
        })
    }

    pub fn transition_agent(
        &mut self,
        agent_id: AgentId,
        to: AgentState,
        now_ms: i64,
    ) -> Result<AgentInfo, KernelError> {
        self.sched.transition(agent_id, to, now_ms)
    }

    pub fn charge_tokens(
        &mut self,
        agent_id: AgentId,
        tokens: u64,
        now_ms: i64,
    ) -> Result<u64, KernelError> {
        self.sched.charge_tokens(agent_id, tokens, now_ms)
    }

    pub fn mark_preempted(
        &mut self,
        agent_id: AgentId,
        now_ms: i64,
    ) -> Result<AgentInfo, KernelError> {
        let info = self.sched.mark_preempted(agent_id, now_ms)?;
        self.ipc.publish(
            "BudgetPreempted",
            Some(agent_id),
            serde_json::json!({ "used": info.token_budget_used, "total": info.token_budget_total }),
            now_ms,
        );
        Ok(info)
    }

    /// Checks a request to change the model or effort of an agent, and returns what the agent will
    /// have then.
    pub fn prepare_set_model(
        &self,
        agent_id: AgentId,
        asked: ModelChoice,
    ) -> Result<ModelChoice, KernelError> {
        if asked == ModelChoice::default() {
            return Err(KernelError::InvalidInput(
                "neither a model nor an effort was given".to_string(),
            ));
        }
        asked.validate()?;
        let agent = self
            .get_agent(agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?;
        if !is_quiescent(agent.state) {
            return Err(KernelError::AgentNotReady {
                agent_id,
                state: agent.state,
            });
        }
        Ok(asked.or(ModelChoice::of_agent(&agent)))
    }

    /// Commits what `prepare_set_model` returned. The agent uses it from its next turn on.
    pub fn commit_set_model(
        &mut self,
        agent_id: AgentId,
        choice: ModelChoice,
        now_ms: i64,
    ) -> Result<AgentInfo, KernelError> {
        let info = self.sched.set_model(agent_id, choice, now_ms)?;
        self.ipc.publish(
            "AgentModelSet",
            Some(agent_id),
            serde_json::json!({ "model": info.model, "effort": info.effort }),
            now_ms,
        );
        Ok(info)
    }

    pub fn top_up_budget(
        &mut self,
        agent_id: AgentId,
        add_tokens: u64,
        resume_if_preempted: bool,
        now_ms: i64,
    ) -> Result<(AgentInfo, bool), KernelError> {
        let (info, resumed) =
            self.sched
                .top_up_budget(agent_id, add_tokens, resume_if_preempted, now_ms)?;
        self.ipc.publish(
            "AgentBudgetToppedUp",
            Some(agent_id),
            serde_json::json!({
                "added_tokens": add_tokens,
                "new_total": info.token_budget_total,
                "resumed": resumed,
            }),
            now_ms,
        );
        Ok((info, resumed))
    }

    /// Removes pruned `Terminated` agents from all in-memory kernel subsystems and emits `AgentsPruned`.
    pub fn prune_agents(&mut self, agent_ids: &[AgentId], now_ms: i64) {
        if agent_ids.is_empty() {
            return;
        }
        let pruned_count = self.sched.remove_terminated_agents(agent_ids);
        let removed_caps = self.cap.remove_caps_for_agents(agent_ids);
        let removed_vcm = self.vcm.remove_agents(agent_ids);
        let removed_swarm_members = self.swarm.prune_agents(agent_ids);
        if pruned_count > 0 {
            self.ipc.publish(
                "AgentsPruned",
                None,
                serde_json::json!({
                    "pruned_count": pruned_count,
                    "removed_caps": removed_caps,
                    "removed_vcm": removed_vcm,
                    "removed_swarm_members": removed_swarm_members,
                }),
                now_ms,
            );
        }
    }

    pub fn increment_turn(&mut self, agent_id: AgentId, now_ms: i64) -> Result<u64, KernelError> {
        let turn = self.vcm.increment_turn(agent_id)?;
        self.sched.set_current_turn(agent_id, turn, now_ms);
        Ok(turn)
    }

    pub fn agent_turn_token(&self, agent_id: AgentId) -> Option<CancellationToken> {
        self.sched.turn_token(agent_id)
    }

    pub fn agent_cap_token(&self, agent_id: AgentId) -> Option<CancellationToken> {
        self.sched.cap_root_token(agent_id)
    }

    pub fn list_agents(&self) -> Vec<AgentInfo> {
        self.sched.list()
    }

    pub fn get_agent(&self, agent_id: AgentId) -> Option<AgentInfo> {
        self.sched.get(agent_id).cloned()
    }

    pub fn active_children_count(&self, parent_id: AgentId) -> u32 {
        self.sched.active_children_count(parent_id)
    }

    pub fn list_caps(&self, agent_id: Option<AgentId>) -> Vec<CapabilityRecord> {
        match agent_id {
            Some(aid) => self.cap.list_for_agent(aid),
            None => self.cap.list_all(),
        }
    }

    pub fn active_caps_for_agent(&self, agent_id: AgentId, now_ms: i64) -> Vec<CapabilityRecord> {
        self.cap
            .active_for_agent(agent_id, now_ms)
            .into_iter()
            .cloned()
            .collect()
    }

    pub fn inspect_agent(
        &self,
        agent_id: AgentId,
    ) -> Result<(AgentInfo, Vec<CapabilityRecord>, VcmInspectInfo), KernelError> {
        let agent = self
            .sched
            .get(agent_id)
            .cloned()
            .ok_or(KernelError::AgentNotFound(agent_id))?;
        let caps = self.cap.list_for_agent(agent_id);
        let vcm = self.vcm.inspect(agent_id)?;
        Ok((agent, caps, vcm))
    }

    pub fn inspect_vcm(&self, agent_id: AgentId) -> Result<VcmInspectInfo, KernelError> {
        self.vcm.inspect(agent_id)
    }

    pub fn prepare_append_history(
        &self,
        agent_id: AgentId,
        role: MessageRole,
        content: String,
        opts: HistoryPageOptions,
        now_ms: i64,
    ) -> Result<PreparedVcmAppend, KernelError> {
        self.vcm
            .prepare_append_history(agent_id, role, content, opts, now_ms)
    }

    pub fn commit_append_history(
        &mut self,
        prepared: PreparedVcmAppend,
    ) -> Result<(), KernelError> {
        self.vcm.commit_append_history(prepared)
    }

    pub fn record_token_calibration(
        &mut self,
        agent_id: AgentId,
        prompt_chars: usize,
        actual_prompt_tokens: u32,
    ) -> Result<u32, KernelError> {
        self.vcm
            .record_token_calibration(agent_id, prompt_chars, actual_prompt_tokens)
    }

    pub fn estimate_agent_message_tokens(
        &self,
        agent_id: AgentId,
        messages: &[InferenceMessage],
    ) -> Result<u32, KernelError> {
        self.vcm.estimate_agent_message_tokens(agent_id, messages)
    }

    pub fn append_history(
        &mut self,
        agent_id: AgentId,
        role: MessageRole,
        content: String,
        opts: HistoryPageOptions,
        now_ms: i64,
    ) -> Result<(VcmPage, Vec<VcmPage>), KernelError> {
        self.vcm
            .append_history(agent_id, role, content, opts, now_ms)
    }

    pub fn push_ephemeral(
        &mut self,
        agent_id: AgentId,
        content: String,
        priority: u8,
        now_ms: i64,
    ) -> Result<VcmPage, KernelError> {
        self.vcm.push_ephemeral(agent_id, content, priority, now_ms)
    }

    pub fn clear_ephemeral(&mut self, agent_id: AgentId) {
        self.vcm.clear_ephemeral(agent_id);
    }

    pub fn assemble_messages(
        &self,
        agent_id: AgentId,
    ) -> Result<Vec<InferenceMessage>, KernelError> {
        self.vcm.assemble_messages(agent_id)
    }

    pub fn fault_in_page(
        &mut self,
        agent_id: AgentId,
        page_id: PageId,
        swap: &dyn ContextSwapStore,
        now_ms: i64,
    ) -> Result<VcmPageInfo, KernelError> {
        if self.sched.get(agent_id).is_none() {
            return Err(KernelError::AgentNotFound(agent_id));
        }
        let info = self.vcm.fault_in(agent_id, page_id, swap, now_ms)?;
        self.ipc.publish(
            "VcmFaultedIn",
            Some(agent_id),
            serde_json::json!({ "source_page_id": page_id, "zone2_page_id": info.page_id }),
            now_ms,
        );
        Ok(info)
    }

    pub fn insert_faulted_copy(
        &mut self,
        agent_id: AgentId,
        source_page_id: PageId,
        content: String,
        now_ms: i64,
    ) -> Result<(VcmPageInfo, u64), KernelError> {
        if self.sched.get(agent_id).is_none() {
            return Err(KernelError::AgentNotFound(agent_id));
        }
        let (info, turn) =
            self.vcm
                .insert_faulted_copy(agent_id, source_page_id, content, now_ms)?;
        self.ipc.publish(
            "VcmFaultedIn",
            Some(agent_id),
            serde_json::json!({ "source_page_id": source_page_id, "zone2_page_id": info.page_id }),
            now_ms,
        );
        Ok((info, turn))
    }

    pub fn events_after(&self, after_seq: u64, limit: usize) -> (Vec<KernelEvent>, Option<u64>) {
        self.ipc.events_after(after_seq, limit)
    }

    pub fn event_notify(&self) -> Arc<Notify> {
        self.ipc.notify_handle()
    }

    pub fn record_event(
        &mut self,
        kind: impl Into<String>,
        agent_id: Option<AgentId>,
        detail: serde_json::Value,
        now_ms: i64,
    ) -> KernelEvent {
        self.ipc.publish(kind, agent_id, detail, now_ms)
    }

    // ---- Swarm Board Facade ----

    pub fn active_swarm_count(&self) -> usize {
        self.swarm.active_swarm_count()
    }

    pub fn get_swarm(&self, swarm_id: SwarmId) -> Option<&SwarmInfo> {
        self.swarm.get(swarm_id)
    }

    pub fn list_active_swarms(&self) -> Vec<SwarmInfo> {
        self.swarm.list_active()
    }

    pub fn swarm_members(&self, swarm_id: SwarmId) -> Vec<SwarmMemberInfo> {
        self.swarm.members_of(swarm_id)
    }

    pub fn is_active_swarm_member(&self, swarm_id: SwarmId, agent_id: AgentId) -> bool {
        self.swarm.is_active_member(swarm_id, agent_id)
    }

    pub fn swarm_notify(&self, swarm_id: SwarmId) -> Option<Arc<Notify>> {
        self.swarm.notify_handle(swarm_id)
    }

    pub fn prepare_swarm_create(
        &self,
        name: &str,
        coordinator_id: AgentId,
        max_members: Option<u32>,
        max_posts: Option<u32>,
        ttl_secs: u64,
        now_ms: i64,
    ) -> Result<(SwarmInfo, SwarmMemberInfo, CapabilityRecord), KernelError> {
        let coord = self
            .sched
            .get(coordinator_id)
            .ok_or(KernelError::AgentNotFound(coordinator_id))?;
        if matches!(coord.state, AgentState::Terminated | AgentState::Preempted) {
            return Err(KernelError::AgentNotReady {
                agent_id: coordinator_id,
                state: coord.state,
            });
        }
        if coord.role != AgentRole::Elephant {
            return Err(KernelError::AttenuationViolation(
                "only Elephant agents may create swarms".to_string(),
            ));
        }
        let ttl_secs = validate_ttl_secs(ttl_secs)?;
        let (info, member) =
            self.swarm
                .prepare_create(name, coordinator_id, max_members, max_posts, now_ms)?;
        let coord_cap = CapabilityRecord {
            cap_id: CapId::new(),
            owner_agent_id: coordinator_id,
            parent_cap_id: None,
            scope: CapabilityScope::BoardAccess {
                swarm_id: info.swarm_id,
                can_read: true,
                can_post: true,
            },
            expires_at_ms: now_ms.saturating_add((ttl_secs as i64).saturating_mul(1000)),
            revoked: false,
            created_at_ms: now_ms,
            require_approval: false,
            max_calls_per_minute: None,
        };
        Ok((info, member, coord_cap))
    }

    pub fn commit_swarm_create(
        &mut self,
        info: SwarmInfo,
        coordinator_member: SwarmMemberInfo,
        coordinator_cap: CapabilityRecord,
        now_ms: i64,
    ) {
        let sid = info.swarm_id;
        let cid = info.coordinator_id;
        let name = info.name.clone();
        self.swarm.commit_create(info, coordinator_member);
        if let Some(root_tok) = self.sched.cap_root_token(cid) {
            self.cap.insert(coordinator_cap, &root_tok);
        }
        self.ipc.publish(
            "SwarmCreated",
            Some(cid),
            serde_json::json!({ "swarm_id": sid, "name": name }),
            now_ms,
        );
    }

    pub fn prepare_swarm_join(
        &self,
        swarm_id: SwarmId,
        agent_id: AgentId,
        role_label: Option<&str>,
        now_ms: i64,
    ) -> Result<SwarmMemberInfo, KernelError> {
        let agent = self
            .sched
            .get(agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?;
        if matches!(agent.state, AgentState::Terminated | AgentState::Preempted) {
            return Err(KernelError::AgentNotReady {
                agent_id,
                state: agent.state,
            });
        }
        self.swarm
            .prepare_join(swarm_id, agent_id, role_label, now_ms)
    }

    pub fn commit_swarm_join(&mut self, member: SwarmMemberInfo, now_ms: i64) -> Option<SwarmInfo> {
        let sid = member.swarm_id;
        let aid = member.agent_id;
        let updated = self.swarm.commit_join(member, now_ms);
        self.ipc.publish(
            "SwarmJoined",
            Some(aid),
            serde_json::json!({ "swarm_id": sid }),
            now_ms,
        );
        updated
    }

    pub fn commit_swarm_leave(
        &mut self,
        swarm_id: SwarmId,
        agent_id: AgentId,
        now_ms: i64,
    ) -> Option<SwarmInfo> {
        let was_active = self.swarm.is_active_member(swarm_id, agent_id);
        let updated = self.swarm.commit_leave(swarm_id, agent_id, now_ms);
        if was_active {
            self.ipc.publish(
                "SwarmLeft",
                Some(agent_id),
                serde_json::json!({ "swarm_id": swarm_id }),
                now_ms,
            );
        }
        updated
    }

    pub fn prepare_swarm_post(
        &self,
        swarm_id: SwarmId,
        agent_id: AgentId,
        body: &str,
        explicit_mentions: Option<&[String]>,
        now_ms: i64,
    ) -> Result<SwarmPostView, KernelError> {
        self.swarm
            .prepare_post(swarm_id, agent_id, body, explicit_mentions, now_ms)
    }

    pub fn commit_swarm_post(&mut self, post: &SwarmPostView, now_ms: i64) {
        self.swarm.commit_post(post.swarm_id, post.seq, now_ms);
        self.ipc.publish(
            "SwarmPosted",
            Some(post.agent_id),
            serde_json::json!({ "swarm_id": post.swarm_id, "seq": post.seq }),
            now_ms,
        );
    }

    pub fn commit_swarm_close(&mut self, swarm_id: SwarmId, now_ms: i64) -> Option<SwarmInfo> {
        let closed = self.swarm.commit_close(swarm_id, now_ms);
        if closed.is_some() {
            self.ipc.publish(
                "SwarmClosed",
                None,
                serde_json::json!({ "swarm_id": swarm_id }),
                now_ms,
            );
        }
        closed
    }

    pub fn restore_swarms(&mut self, swarms: Vec<(SwarmInfo, Vec<SwarmMemberInfo>)>) {
        self.swarm.restore_active(swarms);
    }

    /// Restores full in-memory kernel state from persisted `state.db` rows on daemon boot.
    pub fn restore_state(
        &mut self,
        agents: Vec<AgentInfo>,
        caps: Vec<CapabilityRecord>,
        mut pages_by_agent: HashMap<AgentId, Vec<VcmPage>>,
        agent_calibrations: &HashMap<AgentId, u32>,
    ) {
        for agent in agents {
            let aid = agent.agent_id;
            let max_ctx = agent.max_context_tokens;
            let current_turn = agent.current_turn;
            let chars_per_token_milli = agent_calibrations
                .get(&aid)
                .copied()
                .unwrap_or(DEFAULT_CHARS_PER_TOKEN_MILLI);
            self.sched.restore_agent(agent);
            let pages = pages_by_agent.remove(&aid).unwrap_or_default();
            self.vcm
                .restore_agent_pages(aid, max_ctx, current_turn, chars_per_token_milli, pages);
        }
        for cap in caps {
            let owner_token = self
                .sched
                .cap_root_token(cap.owner_agent_id)
                .unwrap_or_else(|| {
                    let t = CancellationToken::new();
                    t.cancel();
                    t
                });
            self.cap.insert(cap, &owner_token);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_proto::VcmZone;

    fn mk_spawn(
        name: &str,
        role: AgentRole,
        parent_id: Option<AgentId>,
        budget: u64,
        scopes: Vec<CapabilityScope>,
        path_bounds: Option<Vec<PathBuf>>,
    ) -> SpawnAgentParams {
        SpawnAgentParams {
            name: name.into(),
            role,
            parent_id,
            system_prompt: "system".into(),
            token_budget: budget,
            max_context_tokens: 1024,
            priority: 100,
            initial_scopes: scopes,
            approval_scopes: vec![],
            path_bounds,
            ttl_secs: Some(3600),
            require_approval: false,
            model: None,
            effort: None,
            max_calls_per_minute: None,
        }
    }

    #[test]
    fn set_model_changes_an_idle_agent() {
        let mut kernel = Kernel::new(vec![]);
        let choice = |model: Option<&str>, effort| ModelChoice {
            model: model.map(String::from),
            effort,
        };
        let params = SpawnAgentParams {
            model: Some("smart-1".into()),
            effort: Some(Effort::High),
            ..mk_spawn("ele", AgentRole::Elephant, None, 100, vec![], None)
        };
        let (ele, _) = kernel.spawn_agent(params, 1).unwrap();
        let id = ele.agent_id;
        let mut set = |asked: ModelChoice| {
            let new = kernel.prepare_set_model(id, asked)?;
            kernel.commit_set_model(id, new, 2)
        };

        let low = set(choice(None, Some(Effort::Low))).unwrap();
        assert_eq!(
            ModelChoice::of_agent(&low),
            choice(Some("smart-1"), Some(Effort::Low))
        );
        let fast = set(choice(Some("fast-1"), None)).unwrap();
        assert_eq!(ModelChoice::of_agent(&fast), choice(Some("fast-1"), None));
        for wrong in [choice(None, None), choice(Some("-m"), None)] {
            assert!(matches!(set(wrong), Err(KernelError::InvalidInput(_))));
        }
        let unknown = AgentId::new();
        let asked = choice(Some("smart-1"), None);
        assert!(matches!(
            kernel.prepare_set_model(unknown, asked.clone()),
            Err(KernelError::AgentNotFound(_))
        ));

        // What an agent runs on doesn't change during a turn.
        kernel.start_turn(id, 3).unwrap();
        assert!(matches!(
            kernel.prepare_set_model(id, asked.clone()),
            Err(KernelError::AgentNotReady { .. })
        ));
        kernel.mark_preempted(id, 4).unwrap();
        assert!(kernel.prepare_set_model(id, asked.clone()).is_ok());
        kernel.kill_agent(id, 5).unwrap();
        assert!(matches!(
            kernel.prepare_set_model(id, asked),
            Err(KernelError::AgentNotReady { .. })
        ));

        let (events, _) = kernel.events_after(0, 50);
        let set: Vec<_> = events
            .iter()
            .filter(|e| e.kind == "AgentModelSet")
            .collect();
        assert_eq!(set.len(), 2);
        assert_eq!(
            set[0].detail,
            serde_json::json!({ "model": "smart-1", "effort": "low" })
        );
    }

    #[test]
    fn protected_path_overlap_denylist() {
        let kernel = Kernel::new(vec![
            PathBuf::from("/var/lib/aetherd"),
            PathBuf::from("/run/aether/aetherd.sock"),
        ]);

        // Equal
        assert!(matches!(
            kernel.validate_protected_path(Path::new("/var/lib/aetherd")),
            Err(KernelError::SandboxDenied(_))
        ));
        // Descendant
        assert!(matches!(
            kernel.validate_protected_path(Path::new("/var/lib/aetherd/state.db")),
            Err(KernelError::SandboxDenied(_))
        ));
        // Ancestor
        assert!(matches!(
            kernel.validate_protected_path(Path::new("/var/lib")),
            Err(KernelError::SandboxDenied(_))
        ));
        // Sibling prefix collision should NOT be denied
        assert!(kernel
            .validate_protected_path(Path::new("/var/lib/aetherd2"))
            .is_ok());
        // Normal workspace ok
        assert!(kernel.validate_protected_path(Path::new("/tmp/ws")).is_ok());
    }

    #[test]
    fn capabilities_cannot_reach_a_login_directory() {
        let mut kernel = Kernel::new(vec![PathBuf::from("/var/lib/aetherd")]);
        let now = 1_000;
        let read = |root: &str| CapabilityScope::FsRead { root: root.into() };
        let mut spawn = |root: &str| {
            let scopes = vec![read(root)];
            let params = mk_spawn("a", AgentRole::Elephant, None, 500, scopes, None);
            let (agent, caps) = kernel.spawn_agent(params, now).unwrap();
            (agent.agent_id, caps[0].cap_id)
        };
        // All were granted before the profile was added.
        let around = spawn("/home/u");
        let inside = spawn("/home/u/.logins/claude/sub");
        let beside = spawn("/home/u/.logins/claude-notes");
        kernel.protect_login_dirs(vec!["/home/u/.logins/claude".into()]);

        let args = serde_json::json!({ "rel_path": "x" });
        for (agent, cap) in [around, inside] {
            for result in [
                kernel.verify_agent_cap(agent, cap, now).map(|_| ()),
                kernel
                    .resolve_tool_cap(agent, "fs_read", &args, now)
                    .map(|_| ()),
                kernel
                    .resolve_tool_cap_with_approval(agent, "fs_read", &args, now)
                    .map(|_| ()),
            ] {
                assert!(
                    matches!(result, Err(KernelError::SandboxDenied(_))),
                    "{result:?}"
                );
            }
        }
        let (agent, cap) = beside;
        kernel.verify_agent_cap(agent, cap, now).unwrap();
        kernel
            .resolve_tool_cap_with_approval(agent, "fs_read", &args, now)
            .unwrap();

        let exec = CapabilityScope::Exec {
            allowed_bins: vec!["/usr/bin/python3".into()],
            workdir: "/srv/ws".into(),
            ro_binds: vec!["/home/u/.logins".into()],
            rw_binds: vec!["/srv/ws".into()],
        };
        for scope in [read("/home"), read("/home/u/.logins/claude"), exec] {
            assert!(matches!(
                kernel.validate_scope(&scope),
                Err(KernelError::SandboxDenied(_))
            ));
        }
    }

    #[test]
    fn capabilities_cannot_replace_a_write_protected_file() {
        let mut kernel = Kernel::new(vec![PathBuf::from("/var/lib/aetherd")]);
        let now = 1_000;
        let write = |root: &str| CapabilityScope::FsWrite { root: root.into() };
        let exec = |ro: &str, rw: &str| CapabilityScope::Exec {
            allowed_bins: vec!["/usr/bin/python3".into()],
            workdir: "/srv/ws".into(),
            ro_binds: vec![ro.into()],
            rw_binds: vec![rw.into()],
        };
        // Granted before the file was protected.
        let scopes = vec![write("/home/u/bin"), exec("/srv/ws", "/home/u/bin")];
        let params = mk_spawn("a", AgentRole::Elephant, None, 500, scopes, None);
        let (agent, caps) = kernel.spawn_agent(params, now).unwrap();
        kernel.write_protect(vec!["/home/u/bin/claude".into()]);

        for cap in &caps {
            let used = kernel.verify_agent_cap(agent.agent_id, cap.cap_id, now);
            assert!(
                matches!(used, Err(KernelError::SandboxDenied(_))),
                "{used:?}"
            );
        }
        let args = serde_json::json!({ "rel_path": "claude" });
        let used = kernel.resolve_tool_cap_with_approval(agent.agent_id, "fs_write", &args, now);
        assert!(
            matches!(used, Err(KernelError::SandboxDenied(_))),
            "{used:?}"
        );

        for scope in [write("/home"), exec("/srv/ws", "/home/u")] {
            assert!(matches!(
                kernel.validate_scope(&scope),
                Err(KernelError::SandboxDenied(_))
            ));
        }
        for scope in [
            CapabilityScope::FsRead {
                root: "/home/u/bin".into(),
            },
            exec("/home/u/bin", "/srv/ws"),
            write("/home/u/bin2"),
            write("/home/u/bin/plugins"),
        ] {
            kernel.validate_scope(&scope).unwrap();
        }
    }

    #[test]
    fn exec_allowed_bin_inside_rw_binds_rejected() {
        let kernel = Kernel::new(vec![PathBuf::from("/tmp/state")]);
        let scope = CapabilityScope::Exec {
            allowed_bins: vec![PathBuf::from("/tmp/ws/bin/tool")],
            workdir: PathBuf::from("/tmp/ws"),
            ro_binds: vec![],
            rw_binds: vec![PathBuf::from("/tmp/ws")],
        };
        assert!(matches!(
            kernel.validate_scope(&scope),
            Err(KernelError::SandboxDenied(_))
        ));
    }

    #[test]
    fn full_elephant_goldfish_spawn_matrix() {
        let mut kernel = Kernel::new(vec![PathBuf::from("/tmp/state")]);
        let now = 1_000;

        // Goldfish without parent rejected
        assert!(matches!(
            kernel.spawn_agent(
                mk_spawn("orphan", AgentRole::Goldfish, None, 10, vec![], None),
                now
            ),
            Err(KernelError::InvalidInput(_))
        ));

        // Elephant root gets all valid scopes
        let (ele, ele_caps) = kernel
            .spawn_agent(
                mk_spawn(
                    "ele",
                    AgentRole::Elephant,
                    None,
                    500,
                    vec![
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
                            allowed_models: vec![],
                        },
                    ],
                    None,
                ),
                now,
            )
            .unwrap();
        assert_eq!(ele_caps.len(), 5);

        // Give Elephant history before spawning Goldfish
        kernel
            .append_history(
                ele.agent_id,
                MessageRole::User,
                "secret elephant memory".into(),
                HistoryPageOptions::default(),
                now + 1,
            )
            .unwrap();

        // Goldfish with empty initial_scopes inherits attenuated read-only caps & empty Zone 1
        let (gf1, gf1_caps) = kernel
            .spawn_agent(
                mk_spawn(
                    "gf1",
                    AgentRole::Goldfish,
                    Some(ele.agent_id),
                    100,
                    vec![],
                    Some(vec![PathBuf::from("/tmp/ws/public")]),
                ),
                now + 2,
            )
            .unwrap();
        assert_eq!(gf1_caps.len(), 3); // FsRead, SemFsQuery, Infer
        assert!(gf1_caps.iter().all(|c| is_goldfish_allowed_scope(&c.scope)));
        assert_eq!(
            kernel.get_agent(ele.agent_id).unwrap().token_budget_total,
            400
        );
        let gf1_vcm = kernel.inspect_vcm(gf1.agent_id).unwrap();
        assert_eq!(
            gf1_vcm
                .resident_pages
                .iter()
                .filter(|p| p.zone == VcmZone::AppendOnlyHistory)
                .count(),
            0
        );

        // Goldfish with non-empty FsWrite rejected
        assert!(matches!(
            kernel.spawn_agent(
                mk_spawn(
                    "gf_bad",
                    AgentRole::Goldfish,
                    Some(ele.agent_id),
                    10,
                    vec![CapabilityScope::FsWrite {
                        root: PathBuf::from("/tmp/ws"),
                    }],
                    None,
                ),
                now + 3,
            ),
            Err(KernelError::AttenuationViolation(_))
        ));

        // Goldfish parent cannot spawn Elephant child (no escalation)
        assert!(matches!(
            kernel.spawn_agent(
                mk_spawn(
                    "esc",
                    AgentRole::Elephant,
                    Some(gf1.agent_id),
                    10,
                    vec![],
                    None,
                ),
                now + 4,
            ),
            Err(KernelError::AttenuationViolation(_))
        ));

        // Post-spawn CapGrant of FsWrite to Goldfish rejected
        assert!(matches!(
            kernel.grant_cap(
                gf1.agent_id,
                CapabilityScope::FsWrite {
                    root: PathBuf::from("/tmp/ws"),
                },
                60,
                false,
                None,
                now + 5
            ),
            Err(KernelError::AttenuationViolation(_))
        ));

        // Cross-agent replay of parent's FsWrite CapId denied
        let ele_write_id = ele_caps
            .iter()
            .find(|c| matches!(c.scope, CapabilityScope::FsWrite { .. }))
            .unwrap()
            .cap_id;
        assert!(matches!(
            kernel.verify_agent_cap(gf1.agent_id, ele_write_id, now + 5),
            Err(KernelError::CapabilityDenied(_))
        ));

        // Elephant child with valid subset succeeds; wider scope fails
        let (ele_child, _) = kernel
            .spawn_agent(
                mk_spawn(
                    "ele_child",
                    AgentRole::Elephant,
                    Some(ele.agent_id),
                    50,
                    vec![CapabilityScope::FsRead {
                        root: PathBuf::from("/tmp/ws/sub"),
                    }],
                    None,
                ),
                now + 6,
            )
            .unwrap();
        assert_eq!(ele_child.role, AgentRole::Elephant);
        assert!(matches!(
            kernel.spawn_agent(
                mk_spawn(
                    "ele_wide",
                    AgentRole::Elephant,
                    Some(ele.agent_id),
                    10,
                    vec![CapabilityScope::FsRead {
                        root: PathBuf::from("/tmp/other"),
                    }],
                    None,
                ),
                now + 7,
            ),
            Err(KernelError::AttenuationViolation(_))
        ));

        // Revoking Elephant's FsRead cascades to Goldfish's derived FsRead
        let ele_read_id = ele_caps
            .iter()
            .find(|c| matches!(c.scope, CapabilityScope::FsRead { .. }))
            .unwrap()
            .cap_id;
        let gf1_read_id = gf1_caps
            .iter()
            .find(|c| matches!(c.scope, CapabilityScope::FsRead { .. }))
            .unwrap()
            .cap_id;
        let revoked = kernel.revoke_cap(ele_read_id, now + 8).unwrap();
        assert!(revoked.contains(&gf1_read_id));
        assert!(matches!(
            kernel.verify_agent_cap(gf1.agent_id, gf1_read_id, now + 9),
            Err(KernelError::CapabilityRevoked(_))
        ));
    }

    #[test]
    fn attenuate_from_expired_or_revoked_parent_rejected() {
        let mut kernel = Kernel::new(vec![]);
        let (ele, caps) = kernel
            .spawn_agent(
                mk_spawn(
                    "ele",
                    AgentRole::Elephant,
                    None,
                    100,
                    vec![CapabilityScope::FsRead {
                        root: PathBuf::from("/tmp/ws"),
                    }],
                    None,
                ),
                1_000,
            )
            .unwrap();
        let parent_cap = caps[0].cap_id;

        // Expired parent (ttl_secs=3600 -> expires at 3_601_000)
        assert!(matches!(
            kernel.attenuate_cap(
                parent_cap,
                ele.agent_id,
                CapabilityScope::FsRead {
                    root: PathBuf::from("/tmp/ws/a"),
                },
                60,
                false,
                None,
                3_601_000
            ),
            Err(KernelError::CapabilityExpired(_))
        ));

        // Revoked parent
        kernel.revoke_cap(parent_cap, 1_001).unwrap();
        assert!(matches!(
            kernel.attenuate_cap(
                parent_cap,
                ele.agent_id,
                CapabilityScope::FsRead {
                    root: PathBuf::from("/tmp/ws/a"),
                },
                60,
                false,
                None,
                1_002
            ),
            Err(KernelError::CapabilityRevoked(_))
        ));
    }

    #[test]
    fn require_approval_attenuation_monotonicity_and_spawn_or_inheritance() {
        let mut kernel = Kernel::new(vec![PathBuf::from("/tmp/state")]);
        let now = 1_000;
        let mut spawn = mk_spawn(
            "ele",
            AgentRole::Elephant,
            None,
            500,
            vec![CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/ws"),
            }],
            None,
        );
        spawn.require_approval = true;
        let (ele, ele_caps) = kernel.spawn_agent(spawn, now).unwrap();
        assert!(ele_caps[0].require_approval);
        let parent_cap = ele_caps[0].cap_id;

        // Dropping require_approval on CapAttenuate fails closed with AttenuationViolation.
        assert!(matches!(
            kernel.attenuate_cap(
                parent_cap,
                ele.agent_id,
                CapabilityScope::FsRead {
                    root: PathBuf::from("/tmp/ws/sub"),
                },
                60,
                false,
                None,
                now + 1
            ),
            Err(KernelError::AttenuationViolation(_))
        ));

        // Preserving require_approval = true succeeds.
        let att_ok = kernel
            .attenuate_cap(
                parent_cap,
                ele.agent_id,
                CapabilityScope::FsRead {
                    root: PathBuf::from("/tmp/ws/sub"),
                },
                60,
                true,
                None,
                now + 2,
            )
            .unwrap();
        assert!(att_ok.require_approval);

        // Add an ungated narrower parent cap on /tmp/ws/sub.
        let ungated = kernel
            .grant_cap(
                ele.agent_id,
                CapabilityScope::FsRead {
                    root: PathBuf::from("/tmp/ws/sub"),
                },
                60,
                false,
                None,
                now + 3,
            )
            .unwrap();
        assert!(!ungated.require_approval);

        // Spawn child with explicit scope covered by BOTH gated parent and ungated parent:
        // must OR-inherit require_approval = true and attach gated parent_cap_id.
        let (_child, child_caps) = kernel
            .spawn_agent(
                mk_spawn(
                    "gf",
                    AgentRole::Goldfish,
                    Some(ele.agent_id),
                    50,
                    vec![CapabilityScope::FsRead {
                        root: PathBuf::from("/tmp/ws/sub"),
                    }],
                    None,
                ),
                now + 4,
            )
            .unwrap();
        assert!(child_caps[0].require_approval);
        assert_eq!(child_caps[0].parent_cap_id, Some(parent_cap));

        // Error codes for new v3 KernelError variants.
        assert_eq!(
            KernelError::CheckpointNotFound(CheckpointId::new()).to_error_code(),
            ErrorCode::NotFound
        );
        assert_eq!(
            KernelError::MaxCheckpointsReached(32).to_error_code(),
            ErrorCode::InvalidRequest
        );
        assert_eq!(
            KernelError::ApprovalNotFound(ApprovalId::new()).to_error_code(),
            ErrorCode::NotFound
        );
        assert_eq!(
            KernelError::MaxPendingApprovalsReached(64).to_error_code(),
            ErrorCode::InvalidRequest
        );
        assert_eq!(
            KernelError::TriggerNotFound(TriggerId::new()).to_error_code(),
            ErrorCode::NotFound
        );
        assert_eq!(
            KernelError::MaxTriggersReached(64).to_error_code(),
            ErrorCode::InvalidRequest
        );
    }

    #[test]
    fn restore_state_wires_persisted_calibration() {
        let mut kernel = Kernel::new(vec![]);
        let aid = AgentId::new();
        let agent = AgentInfo {
            agent_id: aid,
            name: "restored".into(),
            role: AgentRole::Elephant,
            parent_id: None,
            state: AgentState::Ready,
            priority: 128,
            token_budget_total: 1000,
            token_budget_used: 0,
            max_context_tokens: 1024,
            current_turn: 3,
            created_at_ms: 1,
            updated_at_ms: 1,
            model: None,
            effort: None,
        };
        let z0 = VcmManager::prepare_zone0(aid, "sys".into(), 1024, 1).unwrap();
        let mut pages = HashMap::new();
        pages.insert(aid, vec![z0]);
        let mut calibrations = HashMap::new();
        calibrations.insert(aid, 3200u32);

        kernel.restore_state(vec![agent], vec![], pages, &calibrations);
        assert_eq!(kernel.inspect_vcm(aid).unwrap().chars_per_token_milli, 3200);
        assert_eq!(kernel.current_turn_gen(aid), Some(0));
    }

    #[test]
    fn prepare_attenuate_cap_rejects_preempted_target() {
        let mut kernel = Kernel::new(vec![]);
        let now = 1_000;
        let (ele, ele_caps) = kernel
            .spawn_agent(
                mk_spawn(
                    "ele",
                    AgentRole::Elephant,
                    None,
                    100,
                    vec![CapabilityScope::FsRead {
                        root: PathBuf::from("/tmp/ws"),
                    }],
                    None,
                ),
                now,
            )
            .unwrap();
        let (target, _) = kernel
            .spawn_agent(
                mk_spawn("target", AgentRole::Elephant, None, 100, vec![], None),
                now + 1,
            )
            .unwrap();
        kernel.start_turn(target.agent_id, now + 2).unwrap();
        kernel.mark_preempted(target.agent_id, now + 3).unwrap();

        assert!(matches!(
            kernel.prepare_attenuate_cap(
                ele_caps[0].cap_id,
                target.agent_id,
                CapabilityScope::FsRead {
                    root: PathBuf::from("/tmp/ws/sub"),
                },
                60,
                false,
                None,
                now + 4
            ),
            Err(KernelError::AgentNotReady {
                state: AgentState::Preempted,
                ..
            })
        ));
        // Sanity check ele still has its cap.
        assert_eq!(kernel.list_caps(Some(ele.agent_id)).len(), 1);
    }

    #[test]
    fn v4_kernel_error_codes_secret_use_rate_limits_topup_and_prune() {
        assert_eq!(
            KernelError::SecretNotFound("s".into()).to_error_code(),
            ErrorCode::NotFound
        );
        assert_eq!(
            KernelError::MaxSecretsReached(64).to_error_code(),
            ErrorCode::InvalidRequest
        );
        assert_eq!(
            KernelError::RateLimited {
                cap_id: CapId::new(),
                limit: 2,
                window_ms: 60_000,
            }
            .to_error_code(),
            ErrorCode::RateLimited
        );
        assert_eq!(
            KernelError::InferenceUnavailable("down".into()).to_error_code(),
            ErrorCode::Internal
        );

        let mut kernel = Kernel::new(vec![PathBuf::from("/tmp/state")]);
        let now = 1_000;
        let mut spawn = mk_spawn(
            "root",
            AgentRole::Elephant,
            None,
            100,
            vec![
                CapabilityScope::FsRead {
                    root: PathBuf::from("/tmp/ws"),
                },
                CapabilityScope::Infer {
                    max_tokens_per_turn: 256,
                    allowed_models: vec!["fast-1".into()],
                },
                CapabilityScope::SecretUse {
                    secret_name: "api_tok".into(),
                    allowed_hosts: vec!["127.0.0.1".into()],
                    header_name: "Authorization".into(),
                    scheme_prefix: Some("Bearer".into()),
                },
            ],
            None,
        );
        spawn.model = Some("fast-1".into());
        spawn.max_calls_per_minute = Some(2);
        let (ele, ele_caps) = kernel.spawn_agent(spawn, now).unwrap();
        assert_eq!(ele.model.as_deref(), Some("fast-1"));
        assert!(ele_caps.iter().all(|c| c.max_calls_per_minute == Some(2)));

        let fs_cap = ele_caps
            .iter()
            .find(|c| matches!(c.scope, CapabilityScope::FsRead { .. }))
            .unwrap();
        // Weakening max_calls_per_minute fails closed.
        assert!(matches!(
            kernel.attenuate_cap(
                fs_cap.cap_id,
                ele.agent_id,
                CapabilityScope::FsRead {
                    root: PathBuf::from("/tmp/ws/sub"),
                },
                60,
                false,
                None,
                now + 1
            ),
            Err(KernelError::AttenuationViolation(_))
        ));
        assert!(matches!(
            kernel.attenuate_cap(
                fs_cap.cap_id,
                ele.agent_id,
                CapabilityScope::FsRead {
                    root: PathBuf::from("/tmp/ws/sub"),
                },
                60,
                false,
                Some(5),
                now + 1
            ),
            Err(KernelError::AttenuationViolation(_))
        ));

        // Child Goldfish requesting wider rpm fails closed; None inherits parent rpm (2) and strips SecretUse.
        let mut gf_bad = mk_spawn(
            "gf-bad",
            AgentRole::Goldfish,
            Some(ele.agent_id),
            10,
            vec![],
            None,
        );
        gf_bad.max_calls_per_minute = Some(5);
        assert!(matches!(
            kernel.spawn_agent(gf_bad, now + 2),
            Err(KernelError::AttenuationViolation(_))
        ));

        let (gf, gf_caps) = kernel
            .spawn_agent(
                mk_spawn(
                    "gf",
                    AgentRole::Goldfish,
                    Some(ele.agent_id),
                    10,
                    vec![],
                    None,
                ),
                now + 3,
            )
            .unwrap();
        assert!(gf_caps.iter().all(|c| c.max_calls_per_minute == Some(2)));
        assert!(gf_caps
            .iter()
            .all(|c| !matches!(c.scope, CapabilityScope::SecretUse { .. })));

        // Top-up revival emits AgentBudgetToppedUp.
        kernel.start_turn(ele.agent_id, now + 4).unwrap();
        kernel.mark_preempted(ele.agent_id, now + 5).unwrap();
        let (topped, resumed) = kernel
            .top_up_budget(ele.agent_id, 200, true, now + 6)
            .unwrap();
        assert!(resumed);
        assert_eq!(topped.state, AgentState::Ready);
        let (evs, _) = kernel.events_after(0, 50);
        assert!(evs.iter().any(|e| e.kind == "AgentBudgetToppedUp"));

        // Swarm join + kill + prune cleans all RAM subsystems including SwarmManager.
        let (sw, cm, ccap) = kernel
            .prepare_swarm_create("s", ele.agent_id, None, None, 600, now + 7)
            .unwrap();
        let sid = sw.swarm_id;
        kernel.commit_swarm_create(sw, cm, ccap, now + 7);
        let gm = kernel
            .prepare_swarm_join(sid, gf.agent_id, Some("worker"), now + 8)
            .unwrap();
        kernel.commit_swarm_join(gm, now + 8);
        kernel.kill_agent(gf.agent_id, now + 9).unwrap();
        kernel.prune_agents(&[gf.agent_id], now + 10);
        assert!(kernel.get_agent(gf.agent_id).is_none());
        assert!(kernel.list_caps(Some(gf.agent_id)).is_empty());
        assert!(kernel.inspect_vcm(gf.agent_id).is_err());
        assert!(kernel
            .swarm_members(sid)
            .iter()
            .all(|m| m.agent_id != gf.agent_id));
        let (evs2, _) = kernel.events_after(0, 50);
        assert!(evs2.iter().any(|e| e.kind == "AgentsPruned"));
    }

    #[test]
    fn spawn_approval_scopes_atomic_and_goldfish_enforced() {
        let mut kernel = Kernel::new(vec![PathBuf::from("/tmp/protected")]);
        kernel.write_protect(vec![PathBuf::from("/tmp/cfg/config.json")]);
        let now = 1_000;

        // Mixed initial_scopes (false) and approval_scopes (true) on root Elephant.
        let mut params = mk_spawn(
            "coder",
            AgentRole::Elephant,
            None,
            10_000,
            vec![CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/ws"),
            }],
            None,
        );
        params.approval_scopes = vec![CapabilityScope::FsWrite {
            root: PathBuf::from("/tmp/ws"),
        }];
        let (parent, caps) = kernel.spawn_agent(params, now).unwrap();
        assert_eq!(caps.len(), 2);
        let read_cap = caps
            .iter()
            .find(|c| matches!(c.scope, CapabilityScope::FsRead { .. }))
            .unwrap();
        let write_cap = caps
            .iter()
            .find(|c| matches!(c.scope, CapabilityScope::FsWrite { .. }))
            .unwrap();
        assert!(!read_cap.require_approval);
        assert!(write_cap.require_approval);

        // Atomic rejection when an approval_scopes entry hits write_protect.
        let mut bad_cfg = mk_spawn(
            "bad-cfg",
            AgentRole::Elephant,
            None,
            1_000,
            vec![CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/cfg"),
            }],
            None,
        );
        bad_cfg.approval_scopes = vec![CapabilityScope::FsWrite {
            root: PathBuf::from("/tmp/cfg"),
        }];
        assert!(matches!(
            kernel.spawn_agent(bad_cfg, now),
            Err(KernelError::SandboxDenied(_))
        ));
        assert_eq!(kernel.list_agents().len(), 1);

        // Atomic rejection when an approval_scopes entry hits protected_paths.
        let mut bad_prot = mk_spawn("bad-prot", AgentRole::Elephant, None, 1_000, vec![], None);
        bad_prot.approval_scopes = vec![CapabilityScope::FsRead {
            root: PathBuf::from("/tmp/protected"),
        }];
        assert!(matches!(
            kernel.spawn_agent(bad_prot, now),
            Err(KernelError::SandboxDenied(_))
        ));
        assert_eq!(kernel.list_agents().len(), 1);

        // Child Elephant inherits attenuation and forces require_approval=true on approval_scopes.
        let mut child_ele = mk_spawn(
            "child-ele",
            AgentRole::Elephant,
            Some(parent.agent_id),
            1_000,
            vec![],
            None,
        );
        child_ele.approval_scopes = vec![CapabilityScope::FsRead {
            root: PathBuf::from("/tmp/ws/sub"),
        }];
        let (_, child_caps) = kernel.spawn_agent(child_ele, now).unwrap();
        assert_eq!(child_caps.len(), 1);
        assert!(child_caps[0].require_approval);

        // Goldfish rejects FsWrite in approval_scopes.
        let mut bad_gf = mk_spawn(
            "bad-gf",
            AgentRole::Goldfish,
            Some(parent.agent_id),
            500,
            vec![],
            Some(vec![PathBuf::from("/tmp/ws")]),
        );
        bad_gf.approval_scopes = vec![CapabilityScope::FsWrite {
            root: PathBuf::from("/tmp/ws"),
        }];
        assert!(matches!(
            kernel.spawn_agent(bad_gf, now),
            Err(KernelError::AttenuationViolation(_))
        ));

        // Goldfish allows read-only approval_scopes within path_bounds and sets require_approval=true.
        let mut ok_gf = mk_spawn(
            "ok-gf",
            AgentRole::Goldfish,
            Some(parent.agent_id),
            500,
            vec![],
            Some(vec![PathBuf::from("/tmp/ws")]),
        );
        ok_gf.approval_scopes = vec![CapabilityScope::FsRead {
            root: PathBuf::from("/tmp/ws"),
        }];
        let (_, gf_caps) = kernel.spawn_agent(ok_gf, now).unwrap();
        assert_eq!(gf_caps.len(), 1);
        assert!(gf_caps[0].require_approval);
    }
}
