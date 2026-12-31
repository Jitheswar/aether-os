use crate::infer::{InferenceMessage, ToolCallRequest};
use crate::KernelError;
use aether_proto::{AgentId, MessageRole, PageId, VcmInspectInfo, VcmPageInfo, VcmZone};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use uuid::Uuid;

pub const PRIORITY_PINNED_SYSTEM: u8 = 255;
pub const PRIORITY_USER: u8 = 100;
pub const PRIORITY_ASSISTANT: u8 = 100;
pub const PRIORITY_FAULTED_IN: u8 = 90;
pub const PRIORITY_TOOL: u8 = 80;
pub const PRIORITY_SEMFS_RECALL: u8 = 50;

pub const DEFAULT_CHARS_PER_TOKEN_MILLI: u32 = 4000;
pub const MIN_CHARS_PER_TOKEN_MILLI: u32 = 1000;
pub const MAX_CHARS_PER_TOKEN_MILLI: u32 = 8000;
pub const MIN_CALIBRATION_PROMPT_CHARS: usize = 200;

pub const DEFAULT_COMPACT_PRESERVE_PAGES: usize = 4;
pub const MIN_COMPACT_SOURCE_PAGES: usize = 2;
pub const MIN_COMPACT_SUMMARY_TOKENS: u32 = 16;

const TRUNCATE_SUFFIX: &str = "\n... [truncated]";
const PREVIEW_CHARS: usize = 120;

/// Token estimator using an agent's chars-per-token ratio scaled by 1000.
pub fn estimate_tokens_with_milli(text: &str, chars_per_token_milli: u32) -> u32 {
    let chars = text.chars().count() as u64;
    if chars == 0 {
        return 0;
    }
    let milli =
        chars_per_token_milli.clamp(MIN_CHARS_PER_TOKEN_MILLI, MAX_CHARS_PER_TOKEN_MILLI) as u64;
    chars.saturating_mul(1000).div_ceil(milli) as u32
}

/// Deterministic offline token estimator: `ceil(chars / 4)`.
pub fn estimate_tokens(text: &str) -> u32 {
    estimate_tokens_with_milli(text, DEFAULT_CHARS_PER_TOKEN_MILLI)
}

/// Estimates token count for a page including any serialized assistant `tool_calls`.
pub fn estimate_page_tokens_with_milli(
    content: &str,
    tool_calls: Option<&[ToolCallRequest]>,
    chars_per_token_milli: u32,
) -> u32 {
    let mut total = estimate_tokens_with_milli(content, chars_per_token_milli);
    if let Some(calls) = tool_calls {
        if !calls.is_empty() {
            if let Ok(json) = serde_json::to_string(calls) {
                total =
                    total.saturating_add(estimate_tokens_with_milli(&json, chars_per_token_milli));
            }
        }
    }
    total
}

/// Estimates token count for a page using the default `4.0` chars/token ratio.
pub fn estimate_page_tokens(content: &str, tool_calls: Option<&[ToolCallRequest]>) -> u32 {
    estimate_page_tokens_with_milli(content, tool_calls, DEFAULT_CHARS_PER_TOKEN_MILLI)
}

/// Effective context budget after reserving 12% safety headroom.
pub fn effective_limit(max_context_tokens: u32) -> u32 {
    ((max_context_tokens as u64) * 88 / 100) as u32
}

/// Default priority assigned to a VCM page by message role.
pub fn default_priority_for_role(role: MessageRole) -> u8 {
    match role {
        MessageRole::System => PRIORITY_USER,
        MessageRole::User => PRIORITY_USER,
        MessageRole::Assistant => PRIORITY_ASSISTANT,
        MessageRole::Tool => PRIORITY_TOOL,
    }
}

/// Deterministically truncates text at a char boundary so it stays within `max_tokens`
/// under `chars_per_token_milli` (appending `"\n... [truncated]"` when truncated).
pub fn truncate_to_tokens_with_milli(
    text: &str,
    max_tokens: u32,
    chars_per_token_milli: u32,
) -> String {
    if estimate_tokens_with_milli(text, chars_per_token_milli) <= max_tokens {
        return text.to_string();
    }
    let milli =
        chars_per_token_milli.clamp(MIN_CHARS_PER_TOKEN_MILLI, MAX_CHARS_PER_TOKEN_MILLI) as u64;
    let max_chars = ((max_tokens as u64).saturating_mul(milli) / 1000) as usize;
    let suffix_chars = TRUNCATE_SUFFIX.chars().count();
    if max_chars <= suffix_chars {
        return TRUNCATE_SUFFIX.chars().take(max_chars).collect();
    }
    let keep = max_chars - suffix_chars;
    let mut out: String = text.chars().take(keep).collect();
    out.push_str(TRUNCATE_SUFFIX);
    out
}

/// Deterministically truncates text at a char boundary using the default `4.0` chars/token ratio.
pub fn truncate_to_tokens(text: &str, max_tokens: u32) -> String {
    truncate_to_tokens_with_milli(text, max_tokens, DEFAULT_CHARS_PER_TOKEN_MILLI)
}

/// A single Virtual Context Memory page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VcmPage {
    pub page_id: PageId,
    pub agent_id: AgentId,
    pub zone: VcmZone,
    pub seq: u64,
    pub role: MessageRole,
    pub content: String,
    pub tool_calls: Option<Vec<ToolCallRequest>>,
    pub tool_call_id: Option<String>,
    pub tool_group_id: Option<Uuid>,
    pub token_count: u32,
    pub priority: u8,
    pub last_accessed_turn: u64,
    pub evicted: bool,
    pub created_at_ms: i64,
    #[serde(default)]
    pub summary_covers_until_seq: Option<u64>,
}

impl VcmPage {
    /// Uniform Zone 1 ordering key ensuring compacted summaries remain at their covered
    /// chronological position even across repeated compactions.
    pub fn order_key(&self) -> (u64, u64) {
        (self.summary_covers_until_seq.unwrap_or(self.seq), self.seq)
    }

    pub fn to_info(&self) -> VcmPageInfo {
        let content_preview: String = self.content.chars().take(PREVIEW_CHARS).collect();
        VcmPageInfo {
            page_id: self.page_id,
            zone: self.zone,
            seq: self.seq,
            role: self.role,
            token_count: self.token_count,
            priority: self.priority,
            last_accessed_turn: self.last_accessed_turn,
            evicted: self.evicted,
            content_preview,
            summary_covers_until_seq: self.summary_covers_until_seq,
        }
    }

    pub fn to_inference_message(&self) -> InferenceMessage {
        InferenceMessage {
            role: self.role,
            content: self.content.clone(),
            tool_calls: self.tool_calls.clone(),
            tool_call_id: self.tool_call_id.clone(),
        }
    }
}

/// Persistence backend for Zone 0 (`PinnedSystem`) and Zone 1 (`AppendOnlyHistory`) pages.
pub trait ContextSwapStore: Send + Sync {
    fn save_page(&self, page: &VcmPage) -> Result<(), KernelError>;
    fn mark_evicted(&self, page_id: PageId) -> Result<(), KernelError>;
    fn touch_evicted(&self, page_id: PageId, turn: u64) -> Result<(), KernelError>;
    fn load_evicted_page(
        &self,
        agent_id: AgentId,
        page_id: PageId,
    ) -> Result<Option<VcmPage>, KernelError>;
    fn update_agent_turn(
        &self,
        agent_id: AgentId,
        current_turn: u64,
        now_ms: i64,
    ) -> Result<(), KernelError>;
}

/// Pure in-memory `ContextSwapStore` for offline unit tests.
#[derive(Default)]
pub struct InMemorySwapStore {
    pages: Mutex<HashMap<PageId, VcmPage>>,
    turns: Mutex<HashMap<AgentId, (u64, i64)>>,
}

impl InMemorySwapStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn contains_page(&self, page_id: PageId) -> bool {
        self.pages
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&page_id)
    }

    pub fn page_count(&self) -> usize {
        self.pages.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn get_page(&self, page_id: PageId) -> Option<VcmPage> {
        self.pages
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&page_id)
            .cloned()
    }

    pub fn agent_turn(&self, agent_id: AgentId) -> Option<(u64, i64)> {
        self.turns
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&agent_id)
            .copied()
    }
}

impl ContextSwapStore for InMemorySwapStore {
    fn save_page(&self, page: &VcmPage) -> Result<(), KernelError> {
        if page.zone == VcmZone::EphemeralRecall {
            return Err(KernelError::InvalidInput(
                "Zone 2 EphemeralRecall pages must never be persisted".to_string(),
            ));
        }
        self.pages
            .lock()
            .map_err(|_| KernelError::Storage("in-memory swap store poisoned".to_string()))?
            .insert(page.page_id, page.clone());
        Ok(())
    }

    fn mark_evicted(&self, page_id: PageId) -> Result<(), KernelError> {
        let mut pages = self
            .pages
            .lock()
            .map_err(|_| KernelError::Storage("in-memory swap store poisoned".to_string()))?;
        let page = pages
            .get_mut(&page_id)
            .ok_or(KernelError::PageNotFound(page_id))?;
        page.evicted = true;
        Ok(())
    }

    fn touch_evicted(&self, page_id: PageId, turn: u64) -> Result<(), KernelError> {
        let mut pages = self
            .pages
            .lock()
            .map_err(|_| KernelError::Storage("in-memory swap store poisoned".to_string()))?;
        let page = pages
            .get_mut(&page_id)
            .ok_or(KernelError::PageNotFound(page_id))?;
        page.last_accessed_turn = turn;
        Ok(())
    }

    fn load_evicted_page(
        &self,
        agent_id: AgentId,
        page_id: PageId,
    ) -> Result<Option<VcmPage>, KernelError> {
        let pages = self
            .pages
            .lock()
            .map_err(|_| KernelError::Storage("in-memory swap store poisoned".to_string()))?;
        Ok(pages
            .get(&page_id)
            .filter(|p| p.agent_id == agent_id && p.evicted)
            .cloned())
    }

    fn update_agent_turn(
        &self,
        agent_id: AgentId,
        current_turn: u64,
        now_ms: i64,
    ) -> Result<(), KernelError> {
        self.turns
            .lock()
            .map_err(|_| KernelError::Storage("in-memory swap store poisoned".to_string()))?
            .insert(agent_id, (current_turn, now_ms));
        Ok(())
    }
}

/// Optional fields when appending a history page to Zone 1.
#[derive(Debug, Clone, Default)]
pub struct HistoryPageOptions {
    pub tool_calls: Option<Vec<ToolCallRequest>>,
    pub tool_call_id: Option<String>,
    pub tool_group_id: Option<Uuid>,
    pub priority: Option<u8>,
}

/// Prepared two-phase VCM append (N8) computed on a cloned `AgentVcm` so DB persistence
/// can fail without mutating in-memory Zone 1 state.
#[derive(Debug, Clone)]
pub struct PreparedVcmAppend {
    pub agent_id: AgentId,
    pub expected_next_seq: u64,
    updated_vcm: AgentVcm,
    pub page: VcmPage,
    pub evicted: Vec<VcmPage>,
}

/// Snapshot metadata for creating an `agent_checkpoints` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointSnapshot {
    pub cutoff_seq: u64,
    pub current_turn: u64,
    pub chars_per_token_milli: u32,
    pub resident_page_ids: Vec<PageId>,
}

/// Snapshot of in-memory pages and metadata for forking an agent.
#[derive(Debug, Clone)]
pub struct ForkSnapshot {
    pub max_context_tokens: u32,
    pub current_turn: u64,
    pub chars_per_token_milli: u32,
    pub cutoff_seq: u64,
    pub zone0: VcmPage,
    pub resident_zone1: Vec<VcmPage>,
    pub evicted_page_ids: Vec<PageId>,
}

/// Selected oldest contiguous resident Zone 1 prefix eligible for compaction.
#[derive(Debug, Clone)]
pub struct PreparedCompactionPrefix {
    pub source_pages: Vec<VcmPage>,
    pub first_source_seq: u64,
    pub last_source_seq: u64,
    pub source_tokens: u32,
    pub chars_per_token_milli: u32,
    pub expected_next_seq: u64,
}

/// Prepared two-phase VCM compaction commit ready for persist-before-commit.
#[derive(Debug, Clone)]
pub struct PreparedCompactionCommit {
    pub agent_id: AgentId,
    pub expected_next_seq: u64,
    pub evicted_pages: Vec<VcmPage>,
    pub summary_page: VcmPage,
    pub source_tokens: u32,
    pub summary_tokens: u32,
    updated_vcm: AgentVcm,
}

#[derive(Debug, Clone)]
struct AgentVcm {
    max_context_tokens: u32,
    effective_limit: u32,
    current_turn: u64,
    next_seq: u64,
    next_zone2_seq: u64,
    chars_per_token_milli: u32,
    zone0: Option<VcmPage>,
    zone1: Vec<VcmPage>,
    zone2: Vec<VcmPage>,
    evicted: Vec<VcmPageInfo>,
}

impl AgentVcm {
    fn zone0_tokens(&self) -> u32 {
        self.zone0.as_ref().map(|p| p.token_count).unwrap_or(0)
    }

    fn zone1_tokens(&self) -> u32 {
        self.zone1
            .iter()
            .fold(0u32, |acc, p| acc.saturating_add(p.token_count))
    }

    fn zone2_tokens(&self) -> u32 {
        self.zone2
            .iter()
            .fold(0u32, |acc, p| acc.saturating_add(p.token_count))
    }

    fn evict_lowest_zone1_group(&mut self, protected_group: Option<Uuid>) -> Vec<VcmPage> {
        let Some(victim_idx) = self
            .zone1
            .iter()
            .enumerate()
            .filter(|(_, p)| protected_group.is_none() || p.tool_group_id != protected_group)
            .min_by_key(|(_, p)| (p.priority, p.order_key()))
            .map(|(idx, _)| idx)
        else {
            return Vec::new();
        };

        let target_group = self.zone1[victim_idx].tool_group_id;
        let evicted_pages: Vec<VcmPage> = if let Some(gid) = target_group {
            let mut keep = Vec::with_capacity(self.zone1.len());
            let mut evict = Vec::new();
            for page in self.zone1.drain(..) {
                if page.tool_group_id == Some(gid) {
                    evict.push(page);
                } else {
                    keep.push(page);
                }
            }
            self.zone1 = keep;
            evict
        } else {
            vec![self.zone1.remove(victim_idx)]
        };

        let mut out = Vec::with_capacity(evicted_pages.len());
        for mut page in evicted_pages {
            page.evicted = true;
            self.evicted.push(page.to_info());
            out.push(page);
        }
        out
    }

    fn make_room_in_zone2(&mut self, needed: u32) -> Result<(), KernelError> {
        let avail = self
            .effective_limit
            .saturating_sub(self.zone0_tokens().saturating_add(self.zone1_tokens()));
        if needed > avail {
            return Err(KernelError::PageTooLarge {
                tokens: needed,
                available: avail,
            });
        }
        while self.zone2_tokens().saturating_add(needed) > avail {
            if let Some(victim_idx) = self
                .zone2
                .iter()
                .enumerate()
                .min_by_key(|(_, p)| (p.priority, p.seq))
                .map(|(idx, _)| idx)
            {
                self.zone2.remove(victim_idx);
            } else {
                break;
            }
        }
        Ok(())
    }
}

/// Manages 3-zone KV-cache-friendly Virtual Context Memory for all agents.
#[derive(Default)]
pub struct VcmManager {
    agents: HashMap<AgentId, AgentVcm>,
}

impl VcmManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Validates and builds the initial Zone 0 (`PinnedSystem`) page without mutating state.
    pub fn prepare_zone0(
        agent_id: AgentId,
        system_prompt: String,
        max_context_tokens: u32,
        now_ms: i64,
    ) -> Result<VcmPage, KernelError> {
        if max_context_tokens == 0 {
            return Err(KernelError::InvalidInput(
                "max_context_tokens must be greater than 0".to_string(),
            ));
        }
        let eff = effective_limit(max_context_tokens);
        let token_count = estimate_tokens(&system_prompt);
        if token_count > eff {
            return Err(KernelError::SystemPromptTooLarge {
                tokens: token_count,
                limit: eff,
            });
        }
        Ok(VcmPage {
            page_id: PageId::new(),
            agent_id,
            zone: VcmZone::PinnedSystem,
            seq: 0,
            role: MessageRole::System,
            content: system_prompt,
            tool_calls: None,
            tool_call_id: None,
            tool_group_id: None,
            token_count,
            priority: PRIORITY_PINNED_SYSTEM,
            last_accessed_turn: 0,
            evicted: false,
            created_at_ms: now_ms,
            summary_covers_until_seq: None,
        })
    }

    /// Registers a freshly spawned agent with its Zone 0 page and strictly empty Zone 1/2.
    pub fn register_agent(&mut self, max_context_tokens: u32, zone0: VcmPage) {
        let agent_id = zone0.agent_id;
        let eff = effective_limit(max_context_tokens);
        self.agents.insert(
            agent_id,
            AgentVcm {
                max_context_tokens,
                effective_limit: eff,
                current_turn: 0,
                next_seq: 1,
                next_zone2_seq: 1,
                chars_per_token_milli: DEFAULT_CHARS_PER_TOKEN_MILLI,
                zone0: Some(zone0),
                zone1: Vec::new(),
                zone2: Vec::new(),
                evicted: Vec::new(),
            },
        );
    }

    /// Two-phase Zone 1 append (N8): clones that agent's `AgentVcm`, runs eviction/append on
    /// the clone, and returns `PreparedVcmAppend` without mutating `VcmManager`.
    pub fn prepare_append_history(
        &self,
        agent_id: AgentId,
        role: MessageRole,
        mut content: String,
        opts: HistoryPageOptions,
        now_ms: i64,
    ) -> Result<PreparedVcmAppend, KernelError> {
        let mut state = self
            .agents
            .get(&agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?
            .clone();
        let expected_next_seq = state.next_seq;
        let milli = state.chars_per_token_milli;

        let z0_tokens = state.zone0_tokens();
        let avail_for_zone1 = state.effective_limit.saturating_sub(z0_tokens);

        if role == MessageRole::Tool {
            let max_tool_tokens = avail_for_zone1 / 2;
            content = truncate_to_tokens_with_milli(&content, max_tool_tokens, milli);
        }

        let token_count =
            estimate_page_tokens_with_milli(&content, opts.tool_calls.as_deref(), milli);
        let protected_tokens: u32 = match opts.tool_group_id {
            Some(gid) => state
                .zone1
                .iter()
                .filter(|p| p.tool_group_id == Some(gid))
                .fold(0u32, |acc, p| acc.saturating_add(p.token_count)),
            None => 0,
        };
        let max_avail_for_page = avail_for_zone1.saturating_sub(protected_tokens);
        if token_count > max_avail_for_page {
            return Err(KernelError::PageTooLarge {
                tokens: token_count,
                available: max_avail_for_page,
            });
        }

        let mut evicted = Vec::new();
        while z0_tokens
            .saturating_add(state.zone1_tokens())
            .saturating_add(token_count)
            > state.effective_limit
        {
            let batch = state.evict_lowest_zone1_group(opts.tool_group_id);
            if batch.is_empty() {
                break;
            }
            evicted.extend(batch);
        }

        let page = VcmPage {
            page_id: PageId::new(),
            agent_id,
            zone: VcmZone::AppendOnlyHistory,
            seq: state.next_seq,
            role,
            content,
            tool_calls: opts.tool_calls,
            tool_call_id: opts.tool_call_id,
            tool_group_id: opts.tool_group_id,
            token_count,
            priority: opts
                .priority
                .unwrap_or_else(|| default_priority_for_role(role)),
            last_accessed_turn: state.current_turn,
            evicted: false,
            created_at_ms: now_ms,
            summary_covers_until_seq: None,
        };
        state.next_seq = state.next_seq.saturating_add(1);
        state.zone1.push(page.clone());
        state.zone1.sort_by_key(VcmPage::order_key);

        Ok(PreparedVcmAppend {
            agent_id,
            expected_next_seq,
            updated_vcm: state,
            page,
            evicted,
        })
    }

    /// Commits a previously prepared append after verifying `expected_next_seq` still matches.
    pub fn commit_append_history(
        &mut self,
        prepared: PreparedVcmAppend,
    ) -> Result<(), KernelError> {
        let state = self
            .agents
            .get_mut(&prepared.agent_id)
            .ok_or(KernelError::AgentNotFound(prepared.agent_id))?;
        if state.next_seq != prepared.expected_next_seq {
            return Err(KernelError::InvalidInput(format!(
                "VCM sequence conflict for agent {}: expected {}, found {}",
                prepared.agent_id, prepared.expected_next_seq, state.next_seq
            )));
        }
        *state = prepared.updated_vcm;
        Ok(())
    }

    /// Appends a page to Zone 1 (`AppendOnlyHistory`), evicting lowest `(priority, seq)`
    /// pages (and entire tool groups atomically) if Zone 0 + Zone 1 would exceed `effective_limit`.
    /// Returns `(appended_page, newly_evicted_pages)`.
    pub fn append_history(
        &mut self,
        agent_id: AgentId,
        role: MessageRole,
        content: String,
        opts: HistoryPageOptions,
        now_ms: i64,
    ) -> Result<(VcmPage, Vec<VcmPage>), KernelError> {
        let prepared = self.prepare_append_history(agent_id, role, content, opts, now_ms)?;
        let page = prepared.page.clone();
        let evicted = prepared.evicted.clone();
        self.commit_append_history(prepared)?;
        Ok((page, evicted))
    }

    /// Convenience helper appending to Zone 1 and immediately persisting changes to `swap`
    /// before committing in-memory state (N8).
    pub fn append_history_with_store(
        &mut self,
        agent_id: AgentId,
        role: MessageRole,
        content: String,
        opts: HistoryPageOptions,
        swap: &dyn ContextSwapStore,
        now_ms: i64,
    ) -> Result<(VcmPage, Vec<VcmPage>), KernelError> {
        let prepared = self.prepare_append_history(agent_id, role, content, opts, now_ms)?;
        for ev in &prepared.evicted {
            swap.mark_evicted(ev.page_id)?;
        }
        swap.save_page(&prepared.page)?;
        let page = prepared.page.clone();
        let evicted = prepared.evicted.clone();
        self.commit_append_history(prepared)?;
        Ok((page, evicted))
    }

    /// Pushes an in-memory-only page into Zone 2 (`EphemeralRecall`), always with `role = System`.
    pub fn push_ephemeral(
        &mut self,
        agent_id: AgentId,
        content: String,
        priority: u8,
        now_ms: i64,
    ) -> Result<VcmPage, KernelError> {
        let state = self
            .agents
            .get_mut(&agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?;

        let token_count = estimate_tokens_with_milli(&content, state.chars_per_token_milli);
        state.make_room_in_zone2(token_count)?;

        let page = VcmPage {
            page_id: PageId::new(),
            agent_id,
            zone: VcmZone::EphemeralRecall,
            seq: state.next_zone2_seq,
            role: MessageRole::System,
            content,
            tool_calls: None,
            tool_call_id: None,
            tool_group_id: None,
            token_count,
            priority,
            last_accessed_turn: state.current_turn,
            evicted: false,
            created_at_ms: now_ms,
            summary_covers_until_seq: None,
        };
        state.next_zone2_seq = state.next_zone2_seq.saturating_add(1);
        state.zone2.push(page.clone());
        Ok(page)
    }

    /// Faults an evicted Zone 1 page into Zone 2 as a fresh in-memory `PageId` copy,
    /// leaving the evicted Zone 1 row in `swap` untouched.
    pub fn fault_in(
        &mut self,
        agent_id: AgentId,
        page_id: PageId,
        swap: &dyn ContextSwapStore,
        now_ms: i64,
    ) -> Result<VcmPageInfo, KernelError> {
        let evicted = swap
            .load_evicted_page(agent_id, page_id)?
            .ok_or(KernelError::PageNotFound(page_id))?;

        let (current_turn, token_count, content) = {
            let state = self
                .agents
                .get_mut(&agent_id)
                .ok_or(KernelError::AgentNotFound(agent_id))?;
            let token_count =
                estimate_tokens_with_milli(&evicted.content, state.chars_per_token_milli);
            state.make_room_in_zone2(token_count)?;
            (state.current_turn, token_count, evicted.content)
        };

        swap.touch_evicted(page_id, current_turn)?;

        let state = self
            .agents
            .get_mut(&agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?;
        if let Some(info) = state.evicted.iter_mut().find(|p| p.page_id == page_id) {
            info.last_accessed_turn = current_turn;
        }

        let copy = VcmPage {
            page_id: PageId::new(),
            agent_id,
            zone: VcmZone::EphemeralRecall,
            seq: state.next_zone2_seq,
            role: MessageRole::System,
            content,
            tool_calls: None,
            tool_call_id: None,
            tool_group_id: None,
            token_count,
            priority: PRIORITY_FAULTED_IN,
            last_accessed_turn: current_turn,
            evicted: false,
            created_at_ms: now_ms,
            summary_covers_until_seq: None,
        };
        state.next_zone2_seq = state.next_zone2_seq.saturating_add(1);
        let info = copy.to_info();
        state.zone2.push(copy);
        Ok(info)
    }

    /// Inserts an already-loaded evicted page copy into Zone 2 (used by `aetherd` when
    /// running `swap.load_evicted_page` on a blocking thread outside the `Kernel` mutex).
    pub fn insert_faulted_copy(
        &mut self,
        agent_id: AgentId,
        source_evicted_page_id: PageId,
        content: String,
        now_ms: i64,
    ) -> Result<(VcmPageInfo, u64), KernelError> {
        let state = self
            .agents
            .get_mut(&agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?;
        let token_count = estimate_tokens_with_milli(&content, state.chars_per_token_milli);
        state.make_room_in_zone2(token_count)?;

        let turn = state.current_turn;
        if let Some(info) = state
            .evicted
            .iter_mut()
            .find(|p| p.page_id == source_evicted_page_id)
        {
            info.last_accessed_turn = turn;
        }

        let copy = VcmPage {
            page_id: PageId::new(),
            agent_id,
            zone: VcmZone::EphemeralRecall,
            seq: state.next_zone2_seq,
            role: MessageRole::System,
            content,
            tool_calls: None,
            tool_call_id: None,
            tool_group_id: None,
            token_count,
            priority: PRIORITY_FAULTED_IN,
            last_accessed_turn: turn,
            evicted: false,
            created_at_ms: now_ms,
            summary_covers_until_seq: None,
        };
        state.next_zone2_seq = state.next_zone2_seq.saturating_add(1);
        let info = copy.to_info();
        state.zone2.push(copy);
        Ok((info, turn))
    }

    pub fn clear_ephemeral(&mut self, agent_id: AgentId) {
        if let Some(state) = self.agents.get_mut(&agent_id) {
            state.zone2.clear();
            state.next_zone2_seq = 1;
        }
    }

    pub fn remove_agents(&mut self, agent_ids: &[AgentId]) -> usize {
        let mut removed = 0usize;
        for aid in agent_ids {
            if self.agents.remove(aid).is_some() {
                removed += 1;
            }
        }
        removed
    }

    pub fn set_current_turn(&mut self, agent_id: AgentId, turn: u64) {
        if let Some(state) = self.agents.get_mut(&agent_id) {
            state.current_turn = turn;
        }
    }

    pub fn increment_turn(&mut self, agent_id: AgentId) -> Result<u64, KernelError> {
        let state = self
            .agents
            .get_mut(&agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?;
        state.current_turn = state.current_turn.saturating_add(1);
        Ok(state.current_turn)
    }

    /// Assembles messages in exact KV-cache-friendly order: `[Zone 0 | Zone 1 | Zone 2]`.
    pub fn assemble_messages(
        &self,
        agent_id: AgentId,
    ) -> Result<Vec<InferenceMessage>, KernelError> {
        let state = self
            .agents
            .get(&agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?;
        let mut msgs = Vec::with_capacity(
            usize::from(state.zone0.is_some()) + state.zone1.len() + state.zone2.len(),
        );
        if let Some(z0) = &state.zone0 {
            if !z0.content.is_empty() {
                msgs.push(z0.to_inference_message());
            }
        }
        let mut zone1_refs: Vec<&VcmPage> = state.zone1.iter().collect();
        zone1_refs.sort_by_key(|p| p.order_key());
        for p in zone1_refs {
            msgs.push(p.to_inference_message());
        }
        for p in &state.zone2 {
            msgs.push(p.to_inference_message());
        }
        Ok(msgs)
    }

    /// Restores persisted Zone 0 and Zone 1 pages on daemon restart.
    /// Zone 2 always starts empty, `zone1` is sorted by `order_key()`, and `next_seq`
    /// resumes strictly at `max(seq) + 1`.
    pub fn restore_agent_pages(
        &mut self,
        agent_id: AgentId,
        max_context_tokens: u32,
        current_turn: u64,
        chars_per_token_milli: u32,
        pages: Vec<VcmPage>,
    ) {
        let mut zone0: Option<VcmPage> = None;
        let mut zone1: Vec<VcmPage> = Vec::new();
        let mut evicted: Vec<((u64, u64), VcmPageInfo)> = Vec::new();
        let mut max_seq: u64 = 0;
        let mut seen_ids = HashSet::new();

        for page in pages {
            if !seen_ids.insert(page.page_id) {
                continue;
            }
            match page.zone {
                VcmZone::PinnedSystem => {
                    zone0 = Some(page);
                }
                VcmZone::AppendOnlyHistory => {
                    if page.seq > max_seq {
                        max_seq = page.seq;
                    }
                    if page.evicted {
                        evicted.push((page.order_key(), page.to_info()));
                    } else {
                        zone1.push(page);
                    }
                }
                VcmZone::EphemeralRecall => {
                    // Zone 2 is strictly in-memory and never restored.
                }
            }
        }

        zone1.sort_by_key(VcmPage::order_key);
        evicted.sort_by_key(|(key, _)| *key);

        let clamped_milli =
            chars_per_token_milli.clamp(MIN_CHARS_PER_TOKEN_MILLI, MAX_CHARS_PER_TOKEN_MILLI);

        self.agents.insert(
            agent_id,
            AgentVcm {
                max_context_tokens,
                effective_limit: effective_limit(max_context_tokens),
                current_turn,
                next_seq: max_seq.saturating_add(1).max(1),
                next_zone2_seq: 1,
                chars_per_token_milli: clamped_milli,
                zone0,
                zone1,
                zone2: Vec::new(),
                evicted: evicted.into_iter().map(|(_, info)| info).collect(),
            },
        );
    }

    /// Validates that every resident `Assistant` page with non-empty `tool_calls`
    /// has matching `Tool` replies for all `call_id`s within the same `tool_group_id`.
    pub fn verify_tool_groups_complete(&self, agent_id: AgentId) -> Result<(), KernelError> {
        let state = self
            .agents
            .get(&agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?;
        let mut replied: HashSet<(Uuid, &str)> = HashSet::new();
        for p in &state.zone1 {
            if p.role == MessageRole::Tool {
                if let (Some(gid), Some(cid)) = (p.tool_group_id, p.tool_call_id.as_deref()) {
                    replied.insert((gid, cid));
                }
            }
        }
        for p in &state.zone1 {
            if p.role == MessageRole::Assistant {
                if let Some(calls) = &p.tool_calls {
                    if !calls.is_empty() {
                        let gid = p.tool_group_id.ok_or_else(|| {
                            KernelError::InvalidInput(format!(
                                "incomplete tool group on seq {}: missing tool_group_id",
                                p.seq
                            ))
                        })?;
                        for call in calls {
                            if !replied.contains(&(gid, call.call_id.as_str())) {
                                return Err(KernelError::InvalidInput(format!(
                                    "incomplete tool group {gid}: missing Tool reply for call_id '{}'",
                                    call.call_id
                                )));
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// If resident Zone 1 ends with an unclosed `Assistant(tool_calls)` group, returns
    /// `Some((tool_group_id, missing_call_ids))` so `PauseAgent` can close it atomically
    /// with synthetic cancelled `Tool` replies.
    pub fn missing_tool_call_ids_for_open_group(
        &self,
        agent_id: AgentId,
    ) -> Result<Option<(Uuid, Vec<String>)>, KernelError> {
        let state = self
            .agents
            .get(&agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?;
        let mut ordered: Vec<&VcmPage> = state.zone1.iter().collect();
        ordered.sort_by_key(|p| p.order_key());
        let Some(last_asst) = ordered.iter().rev().find(|p| {
            p.role == MessageRole::Assistant
                && p.tool_calls.as_ref().is_some_and(|calls| !calls.is_empty())
        }) else {
            return Ok(None);
        };
        let Some(gid) = last_asst.tool_group_id else {
            return Ok(None);
        };
        let replied: HashSet<&str> = ordered
            .iter()
            .filter(|p| p.role == MessageRole::Tool && p.tool_group_id == Some(gid))
            .filter_map(|p| p.tool_call_id.as_deref())
            .collect();
        let missing: Vec<String> = last_asst
            .tool_calls
            .as_ref()
            .into_iter()
            .flatten()
            .filter(|tc| !replied.contains(tc.call_id.as_str()))
            .map(|tc| tc.call_id.clone())
            .collect();
        if missing.is_empty() {
            Ok(None)
        } else {
            Ok(Some((gid, missing)))
        }
    }

    /// Captures checkpoint metadata from the current resident Zone 1 state.
    pub fn snapshot_checkpoint_data(
        &self,
        agent_id: AgentId,
    ) -> Result<CheckpointSnapshot, KernelError> {
        let state = self
            .agents
            .get(&agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?;
        let mut ordered: Vec<&VcmPage> = state.zone1.iter().collect();
        ordered.sort_by_key(|p| p.order_key());
        Ok(CheckpointSnapshot {
            cutoff_seq: state.next_seq.saturating_sub(1),
            current_turn: state.current_turn,
            chars_per_token_milli: state.chars_per_token_milli,
            resident_page_ids: ordered.into_iter().map(|p| p.page_id).collect(),
        })
    }

    /// Rehydrates an agent's VCM state after a persisted rewind transaction (clears Zone 2,
    /// resets `next_seq = max_seq + 1`, restores `current_turn` and `chars_per_token_milli`).
    pub fn apply_rewind_pages(
        &mut self,
        agent_id: AgentId,
        current_turn: u64,
        chars_per_token_milli: u32,
        pages: Vec<VcmPage>,
    ) -> Result<(), KernelError> {
        let max_context_tokens = self
            .agents
            .get(&agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?
            .max_context_tokens;
        self.restore_agent_pages(
            agent_id,
            max_context_tokens,
            current_turn,
            chars_per_token_milli,
            pages,
        );
        Ok(())
    }

    /// Captures resident Zone 0 and Zone 1 pages up to `cutoff_seq` (defaults to current tip)
    /// for creating an independent fork.
    pub fn snapshot_fork_pages(
        &self,
        agent_id: AgentId,
        cutoff_seq: Option<u64>,
    ) -> Result<ForkSnapshot, KernelError> {
        let state = self
            .agents
            .get(&agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?;
        let zone0 = state
            .zone0
            .clone()
            .ok_or_else(|| KernelError::InvalidInput(format!("agent {agent_id} missing Zone 0")))?;
        let cutoff = cutoff_seq.unwrap_or_else(|| state.next_seq.saturating_sub(1));
        let mut resident_zone1: Vec<VcmPage> = state
            .zone1
            .iter()
            .filter(|p| p.seq <= cutoff)
            .cloned()
            .collect();
        resident_zone1.sort_by_key(VcmPage::order_key);
        let evicted_page_ids = state
            .evicted
            .iter()
            .filter(|p| p.seq <= cutoff)
            .map(|p| p.page_id)
            .collect();
        Ok(ForkSnapshot {
            max_context_tokens: state.max_context_tokens,
            current_turn: state.current_turn,
            chars_per_token_milli: state.chars_per_token_milli,
            cutoff_seq: cutoff,
            zone0,
            resident_zone1,
            evicted_page_ids,
        })
    }

    /// Selects the maximal oldest contiguous resident Zone 1 prefix leaving at least
    /// `preserve_recent_pages` resident without splitting any `tool_group_id`.
    /// Returns `Ok(None)` if fewer than `MIN_COMPACT_SOURCE_PAGES` pages qualify.
    pub fn prepare_compaction_prefix(
        &self,
        agent_id: AgentId,
        preserve_recent_pages: usize,
    ) -> Result<Option<PreparedCompactionPrefix>, KernelError> {
        let state = self
            .agents
            .get(&agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?;
        let mut ordered: Vec<&VcmPage> = state.zone1.iter().collect();
        ordered.sort_by_key(|p| p.order_key());
        if ordered.len() <= preserve_recent_pages {
            return Ok(None);
        }
        let mut candidate_end = ordered.len() - preserve_recent_pages;
        // Walk backward so no tool_group_id crosses the prefix/suffix cut boundary.
        while candidate_end > 0 {
            let suffix_groups: HashSet<Uuid> = ordered[candidate_end..]
                .iter()
                .filter_map(|p| p.tool_group_id)
                .collect();
            if let Some(split_pos) = ordered[..candidate_end]
                .iter()
                .position(|p| p.tool_group_id.is_some_and(|g| suffix_groups.contains(&g)))
            {
                candidate_end = split_pos;
            } else {
                break;
            }
        }
        if candidate_end < MIN_COMPACT_SOURCE_PAGES {
            return Ok(None);
        }
        let source_pages: Vec<VcmPage> =
            ordered[..candidate_end].iter().copied().cloned().collect();
        let first_source_seq = source_pages
            .iter()
            .map(|p| p.order_key().0)
            .min()
            .unwrap_or(0);
        let last_source_seq = source_pages
            .iter()
            .map(|p| p.order_key().0)
            .max()
            .unwrap_or(0);
        let source_tokens = source_pages
            .iter()
            .fold(0u32, |acc, p| acc.saturating_add(p.token_count));
        Ok(Some(PreparedCompactionPrefix {
            source_pages,
            first_source_seq,
            last_source_seq,
            source_tokens,
            chars_per_token_milli: state.chars_per_token_milli,
            expected_next_seq: state.next_seq,
        }))
    }

    /// Prepares a two-phase compaction commit: evicts `prefix.source_pages`, appends a
    /// summary page with `summary_covers_until_seq = Some(prefix.last_source_seq)`, enforces
    /// strict token shrinkage (`summary_tokens < source_tokens`), and sorts `zone1` by
    /// `order_key()`.
    pub fn prepare_commit_compaction(
        &self,
        agent_id: AgentId,
        prefix: &PreparedCompactionPrefix,
        summary_content: String,
        now_ms: i64,
    ) -> Result<PreparedCompactionCommit, KernelError> {
        let mut state = self
            .agents
            .get(&agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?
            .clone();
        if state.next_seq != prefix.expected_next_seq {
            return Err(KernelError::InvalidInput(format!(
                "VCM compaction sequence conflict for agent {agent_id}: expected {}, found {}",
                prefix.expected_next_seq, state.next_seq
            )));
        }
        let summary_tokens =
            estimate_tokens_with_milli(&summary_content, state.chars_per_token_milli);
        if summary_tokens >= prefix.source_tokens {
            return Err(KernelError::InvalidInput(format!(
                "compaction summary ({summary_tokens} tokens) did not shrink source ({} tokens)",
                prefix.source_tokens
            )));
        }

        let source_ids: HashSet<PageId> = prefix.source_pages.iter().map(|p| p.page_id).collect();
        let mut keep = Vec::with_capacity(state.zone1.len());
        let mut evicted_pages = Vec::with_capacity(source_ids.len());
        for mut page in state.zone1.drain(..) {
            if source_ids.contains(&page.page_id) {
                page.evicted = true;
                state.evicted.push(page.to_info());
                evicted_pages.push(page);
            } else {
                keep.push(page);
            }
        }
        if evicted_pages.len() != source_ids.len() {
            return Err(KernelError::InvalidInput(
                "VCM compaction source pages changed concurrently".to_string(),
            ));
        }
        state.zone1 = keep;
        state
            .evicted
            .sort_by_key(|info| (info.summary_covers_until_seq.unwrap_or(info.seq), info.seq));

        let summary_page = VcmPage {
            page_id: PageId::new(),
            agent_id,
            zone: VcmZone::AppendOnlyHistory,
            seq: state.next_seq,
            role: MessageRole::User,
            content: summary_content,
            tool_calls: None,
            tool_call_id: None,
            tool_group_id: None,
            token_count: summary_tokens,
            priority: PRIORITY_USER,
            last_accessed_turn: state.current_turn,
            evicted: false,
            created_at_ms: now_ms,
            summary_covers_until_seq: Some(prefix.last_source_seq),
        };
        state.next_seq = state.next_seq.saturating_add(1);
        state.zone1.push(summary_page.clone());
        state.zone1.sort_by_key(VcmPage::order_key);

        Ok(PreparedCompactionCommit {
            agent_id,
            expected_next_seq: prefix.expected_next_seq,
            evicted_pages,
            summary_page,
            source_tokens: prefix.source_tokens,
            summary_tokens,
            updated_vcm: state,
        })
    }

    /// Commits a previously prepared compaction after verifying `expected_next_seq` still matches.
    pub fn commit_compaction(
        &mut self,
        prepared: PreparedCompactionCommit,
    ) -> Result<(), KernelError> {
        let state = self
            .agents
            .get_mut(&prepared.agent_id)
            .ok_or(KernelError::AgentNotFound(prepared.agent_id))?;
        if state.next_seq != prepared.expected_next_seq {
            return Err(KernelError::InvalidInput(format!(
                "VCM compaction sequence conflict for agent {}: expected {}, found {}",
                prepared.agent_id, prepared.expected_next_seq, state.next_seq
            )));
        }
        *state = prepared.updated_vcm;
        Ok(())
    }

    /// Updates an agent's in-memory `chars_per_token_milli` EMA (alpha = 0.25) from live
    /// provider usage. No-op when `prompt_chars < 200` or `actual_prompt_tokens == 0`.
    pub fn record_token_calibration(
        &mut self,
        agent_id: AgentId,
        prompt_chars: usize,
        actual_prompt_tokens: u32,
    ) -> Result<u32, KernelError> {
        let state = self
            .agents
            .get_mut(&agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?;
        if prompt_chars < MIN_CALIBRATION_PROMPT_CHARS || actual_prompt_tokens == 0 {
            return Ok(state.chars_per_token_milli);
        }
        let observed = ((prompt_chars as u64).saturating_mul(1000) / (actual_prompt_tokens as u64))
            .clamp(
                MIN_CHARS_PER_TOKEN_MILLI as u64,
                MAX_CHARS_PER_TOKEN_MILLI as u64,
            ) as u32;
        let old = state.chars_per_token_milli;
        let updated = ((old as u64 * 3 + observed as u64) / 4).clamp(
            MIN_CHARS_PER_TOKEN_MILLI as u64,
            MAX_CHARS_PER_TOKEN_MILLI as u64,
        ) as u32;
        state.chars_per_token_milli = updated;
        Ok(updated)
    }

    /// Estimates token count for `messages` using the agent's calibrated `chars_per_token_milli`.
    pub fn estimate_agent_message_tokens(
        &self,
        agent_id: AgentId,
        messages: &[InferenceMessage],
    ) -> Result<u32, KernelError> {
        let state = self
            .agents
            .get(&agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?;
        let milli = state.chars_per_token_milli;
        Ok(messages.iter().fold(0u32, |acc, m| {
            acc.saturating_add(estimate_page_tokens_with_milli(
                &m.content,
                m.tool_calls.as_deref(),
                milli,
            ))
        }))
    }

    pub fn inspect(&self, agent_id: AgentId) -> Result<VcmInspectInfo, KernelError> {
        let state = self
            .agents
            .get(&agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?;
        let mut resident_pages = Vec::with_capacity(
            usize::from(state.zone0.is_some()) + state.zone1.len() + state.zone2.len(),
        );
        if let Some(z0) = &state.zone0 {
            resident_pages.push(z0.to_info());
        }
        let mut zone1_refs: Vec<&VcmPage> = state.zone1.iter().collect();
        zone1_refs.sort_by_key(|p| p.order_key());
        resident_pages.extend(zone1_refs.into_iter().map(VcmPage::to_info));
        resident_pages.extend(state.zone2.iter().map(VcmPage::to_info));

        Ok(VcmInspectInfo {
            agent_id,
            max_context_tokens: state.max_context_tokens,
            effective_limit: state.effective_limit,
            current_turn: state.current_turn,
            zone0_tokens: state.zone0_tokens(),
            zone1_tokens: state.zone1_tokens(),
            zone2_tokens: state.zone2_tokens(),
            evicted_count: state.evicted.len() as u64,
            chars_per_token_milli: state.chars_per_token_milli,
            resident_pages,
            evicted_pages: state.evicted.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn init(vcm: &mut VcmManager, sys: &str, max_ctx: u32) -> AgentId {
        let aid = AgentId::new();
        let z0 = VcmManager::prepare_zone0(aid, sys.to_string(), max_ctx, 100).unwrap();
        vcm.register_agent(max_ctx, z0);
        aid
    }

    #[test]
    fn token_estimator_and_headroom() {
        assert_eq!(estimate_tokens(""), 0);
        assert_eq!(estimate_tokens("a"), 1);
        assert_eq!(estimate_tokens("abcd"), 1);
        assert_eq!(estimate_tokens("abcde"), 2);
        assert_eq!(effective_limit(256), 225);
        assert_eq!(effective_limit(100), 88);
    }

    #[test]
    fn system_prompt_too_large_rejected() {
        let aid = AgentId::new();
        let big = "x".repeat(400); // 100 tokens > effective_limit(100) = 88
        assert!(matches!(
            VcmManager::prepare_zone0(aid, big, 100, 0),
            Err(KernelError::SystemPromptTooLarge { .. })
        ));
    }

    #[test]
    fn zone0_never_evicted_and_atomic_tool_group_eviction() {
        let mut vcm = VcmManager::new();
        let swap = InMemorySwapStore::new();
        // max_ctx = 100 -> effective_limit = 88. Zone 0 = 8 tokens -> 80 left for Zone 1.
        let aid = init(&mut vcm, &"s".repeat(32), 100);
        swap.save_page(vcm.agents.get(&aid).unwrap().zone0.as_ref().unwrap())
            .unwrap();

        let gid = Uuid::new_v4();
        // Assistant tool call (low priority 50, ~20 tokens) + tool result (priority 80, ~20 tokens)
        let tc = vec![ToolCallRequest {
            call_id: "c1".into(),
            name: "fs_read".into(),
            arguments: serde_json::json!({"rel_path": "a.txt"}),
        }];
        let (p_asst, ev) = vcm
            .append_history_with_store(
                aid,
                MessageRole::Assistant,
                "calling tool".into(),
                HistoryPageOptions {
                    tool_calls: Some(tc),
                    tool_group_id: Some(gid),
                    priority: Some(50),
                    ..Default::default()
                },
                &swap,
                1,
            )
            .unwrap();
        assert!(ev.is_empty());

        let (p_tool, ev) = vcm
            .append_history_with_store(
                aid,
                MessageRole::Tool,
                "r".repeat(60), // 15 tokens
                HistoryPageOptions {
                    tool_call_id: Some("c1".into()),
                    tool_group_id: Some(gid),
                    priority: Some(80),
                    ..Default::default()
                },
                &swap,
                2,
            )
            .unwrap();
        assert!(ev.is_empty());

        // Add large user message (50 tokens) -> exceeds 80 available, must evict entire tool group atomically!
        let (_p_user, evicted) = vcm
            .append_history_with_store(
                aid,
                MessageRole::User,
                "u".repeat(200), // 50 tokens
                HistoryPageOptions::default(),
                &swap,
                3,
            )
            .unwrap();

        let evicted_ids: HashSet<PageId> = evicted.iter().map(|p| p.page_id).collect();
        assert!(evicted_ids.contains(&p_asst.page_id));
        assert!(evicted_ids.contains(&p_tool.page_id));

        // Zone 0 intact
        let info = vcm.inspect(aid).unwrap();
        assert_eq!(info.zone0_tokens, 8);
        assert_eq!(info.evicted_count, 2);
        assert_eq!(
            info.resident_pages
                .iter()
                .filter(|p| p.zone == VcmZone::PinnedSystem)
                .count(),
            1
        );
        // No orphaned tool messages remain in Zone 1
        let msgs = vcm.assemble_messages(aid).unwrap();
        assert!(!msgs.iter().any(|m| m.role == MessageRole::Tool));
    }

    #[test]
    fn fault_in_mints_fresh_zone2_page_without_persisting() {
        let mut vcm = VcmManager::new();
        let swap = InMemorySwapStore::new();
        let aid = init(&mut vcm, "sys", 100); // eff = 88, z0 = 1, avail = 87
        let (p1, _) = vcm
            .append_history_with_store(
                aid,
                MessageRole::User,
                "a".repeat(200), // 50 tokens
                HistoryPageOptions::default(),
                &swap,
                1,
            )
            .unwrap();
        let (_p2, ev) = vcm
            .append_history_with_store(
                aid,
                MessageRole::User,
                "b".repeat(160), // 40 tokens -> evicts p1
                HistoryPageOptions::default(),
                &swap,
                2,
            )
            .unwrap();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].page_id, p1.page_id);

        // Free space: eff=88, z0=1, z1=40 -> 47 left. Wait, p1 is 50 tokens -> PageTooLarge!
        assert!(matches!(
            vcm.fault_in(aid, p1.page_id, &swap, 3),
            Err(KernelError::PageTooLarge { .. })
        ));

        let mut vcm4 = VcmManager::new();
        let swap4 = InMemorySwapStore::new();
        let aid4 = init(&mut vcm4, "sys", 100); // eff = 88, z0 = 1, avail = 87
        let (f1, _) = vcm4
            .append_history_with_store(
                aid4,
                MessageRole::User,
                "1".repeat(80), // 20 tokens
                HistoryPageOptions {
                    priority: Some(10),
                    ..Default::default()
                },
                &swap4,
                1,
            )
            .unwrap();
        let (f2, _) = vcm4
            .append_history_with_store(
                aid4,
                MessageRole::User,
                "2".repeat(160), // 40 tokens
                HistoryPageOptions {
                    priority: Some(15),
                    ..Default::default()
                },
                &swap4,
                2,
            )
            .unwrap();
        // Adding 50 tokens needs eviction of f1 (20) AND f2 (40), leaving z1 = 50 -> z2 avail = 37 >= f1(20)
        let (_f3, ev4) = vcm4
            .append_history_with_store(
                aid4,
                MessageRole::User,
                "3".repeat(200), // 50 tokens
                HistoryPageOptions::default(),
                &swap4,
                3,
            )
            .unwrap();
        assert_eq!(ev4.len(), 2);
        assert!(ev4.iter().any(|p| p.page_id == f1.page_id));
        assert!(ev4.iter().any(|p| p.page_id == f2.page_id));

        vcm4.set_current_turn(aid4, 7);
        let before_count = swap4.page_count();
        let faulted = vcm4.fault_in(aid4, f1.page_id, &swap4, 4).unwrap();
        assert_ne!(faulted.page_id, f1.page_id);
        assert_eq!(faulted.zone, VcmZone::EphemeralRecall);
        assert_eq!(faulted.role, MessageRole::System);
        assert_eq!(swap4.page_count(), before_count);
        assert!(!swap4.contains_page(faulted.page_id));
        let orig = swap4.get_page(f1.page_id).unwrap();
        assert!(orig.evicted);
        assert_eq!(orig.last_accessed_turn, 7);

        let msgs = vcm4.assemble_messages(aid4).unwrap();
        assert_eq!(msgs.len(), 3); // z0 + f3 + faulted f1
        assert_eq!(msgs[2].role, MessageRole::System);

        vcm4.clear_ephemeral(aid4);
        assert_eq!(vcm4.inspect(aid4).unwrap().zone2_tokens, 0);
    }

    #[test]
    fn page_too_large_guard_does_not_mutate_zone1() {
        let mut vcm = VcmManager::new();
        let aid = init(&mut vcm, "sys", 100); // eff = 88, z0 = 1, avail = 87
        vcm.append_history(
            aid,
            MessageRole::User,
            "hello".into(),
            HistoryPageOptions::default(),
            1,
        )
        .unwrap();

        let err = vcm.append_history(
            aid,
            MessageRole::User,
            "x".repeat(400), // 100 tokens > 87
            HistoryPageOptions::default(),
            2,
        );
        assert!(matches!(err, Err(KernelError::PageTooLarge { .. })));
        assert_eq!(vcm.assemble_messages(aid).unwrap().len(), 2);
    }

    #[test]
    fn tool_result_truncated_to_half_headroom() {
        let mut vcm = VcmManager::new();
        let aid = init(&mut vcm, "sys", 100); // eff = 88, z0 = 1, avail = 87, max_tool = 43 tokens
        let (page, _) = vcm
            .append_history(
                aid,
                MessageRole::Tool,
                "t".repeat(1000),
                HistoryPageOptions {
                    tool_call_id: Some("call-1".into()),
                    ..Default::default()
                },
                1,
            )
            .unwrap();
        assert!(page.token_count <= 43);
        assert!(page.content.ends_with(TRUNCATE_SUFFIX));
    }

    #[test]
    fn restore_preserves_order_and_next_seq() {
        let mut vcm = VcmManager::new();
        let aid = AgentId::new();
        let z0 = VcmManager::prepare_zone0(aid, "sys".into(), 256, 1).unwrap();
        let p1 = VcmPage {
            page_id: PageId::new(),
            agent_id: aid,
            zone: VcmZone::AppendOnlyHistory,
            seq: 1,
            role: MessageRole::User,
            content: "first".into(),
            tool_calls: None,
            tool_call_id: None,
            tool_group_id: None,
            token_count: 2,
            priority: 100,
            last_accessed_turn: 0,
            evicted: true,
            created_at_ms: 2,
            summary_covers_until_seq: None,
        };
        let p5 = VcmPage {
            page_id: PageId::new(),
            agent_id: aid,
            zone: VcmZone::AppendOnlyHistory,
            seq: 5,
            role: MessageRole::Assistant,
            content: "fifth".into(),
            tool_calls: None,
            tool_call_id: None,
            tool_group_id: None,
            token_count: 2,
            priority: 100,
            last_accessed_turn: 1,
            evicted: false,
            created_at_ms: 3,
            summary_covers_until_seq: None,
        };
        let z2 = VcmPage {
            page_id: PageId::new(),
            agent_id: aid,
            zone: VcmZone::EphemeralRecall,
            seq: 99,
            role: MessageRole::System,
            content: "ephemeral".into(),
            tool_calls: None,
            tool_call_id: None,
            tool_group_id: None,
            token_count: 3,
            priority: 50,
            last_accessed_turn: 1,
            evicted: false,
            created_at_ms: 4,
            summary_covers_until_seq: None,
        };

        vcm.restore_agent_pages(aid, 256, 4, 3200, vec![p5, z2, p1, z0]);
        let info = vcm.inspect(aid).unwrap();
        assert_eq!(info.zone2_tokens, 0);
        assert_eq!(info.evicted_count, 1);
        assert_eq!(info.current_turn, 4);
        assert_eq!(info.chars_per_token_milli, 3200);

        let (p_next, _) = vcm
            .append_history(
                aid,
                MessageRole::User,
                "next".into(),
                HistoryPageOptions::default(),
                5,
            )
            .unwrap();
        assert_eq!(p_next.seq, 6);
    }

    #[test]
    fn active_tool_group_never_self_evicted_and_returns_page_too_large_if_full() {
        let mut vcm = VcmManager::new();
        // max_ctx = 100 -> eff = 88, z0 = 8 tokens ("s"*32) -> avail_for_zone1 = 80.
        let aid = init(&mut vcm, &"s".repeat(32), 100);

        // Older evictable user message (30 tokens, priority 100).
        let (old_user, _) = vcm
            .append_history(
                aid,
                MessageRole::User,
                "u".repeat(120),
                HistoryPageOptions::default(),
                1,
            )
            .unwrap();

        // Active tool group G: Assistant (priority 100, ~25 tokens) + Tool1 (priority 80, 20 tokens).
        let gid = Uuid::new_v4();
        let tc = vec![
            ToolCallRequest {
                call_id: "c1".into(),
                name: "fs_read".into(),
                arguments: serde_json::json!({"rel_path": "a.txt"}),
            },
            ToolCallRequest {
                call_id: "c2".into(),
                name: "fs_read".into(),
                arguments: serde_json::json!({"rel_path": "b.txt"}),
            },
        ];
        let (p_asst, ev) = vcm
            .append_history(
                aid,
                MessageRole::Assistant,
                "calling two tools".into(),
                HistoryPageOptions {
                    tool_calls: Some(tc),
                    tool_group_id: Some(gid),
                    priority: Some(100),
                    ..Default::default()
                },
                2,
            )
            .unwrap();
        // old_user may still be resident or evicted depending on exact size.
        let _ = (old_user, ev);

        let (p_tool1, _) = vcm
            .append_history(
                aid,
                MessageRole::Tool,
                "1".repeat(80), // 20 tokens, priority 80 (lower than user=100!)
                HistoryPageOptions {
                    tool_call_id: Some("c1".into()),
                    tool_group_id: Some(gid),
                    priority: Some(80),
                    ..Default::default()
                },
                3,
            )
            .unwrap();

        // Appending Tool2 (same active group G, 20 tokens) must NEVER evict Assistant(G) or Tool1(G),
        // even though Tool1(G) has lower priority (80) than old_user (100)!
        let (p_tool2, ev2) = vcm
            .append_history(
                aid,
                MessageRole::Tool,
                "2".repeat(80), // 20 tokens
                HistoryPageOptions {
                    tool_call_id: Some("c2".into()),
                    tool_group_id: Some(gid),
                    priority: Some(80),
                    ..Default::default()
                },
                4,
            )
            .unwrap();
        assert!(
            ev2.iter().all(|p| p.tool_group_id != Some(gid)),
            "active tool group must never be self-evicted"
        );
        let resident_ids: HashSet<PageId> = vcm
            .inspect(aid)
            .unwrap()
            .resident_pages
            .iter()
            .map(|p| p.page_id)
            .collect();
        assert!(resident_ids.contains(&p_asst.page_id));
        assert!(resident_ids.contains(&p_tool1.page_id));
        assert!(resident_ids.contains(&p_tool2.page_id));

        // Now active group G occupies nearly all of Zone 1; appending Tool3 (35 tokens) in G
        // cannot fit without evicting G itself -> must fail with PageTooLarge and leave G intact!
        let err = vcm.append_history(
            aid,
            MessageRole::Tool,
            "3".repeat(140), // 35 tokens
            HistoryPageOptions {
                tool_call_id: Some("c3".into()),
                tool_group_id: Some(gid),
                priority: Some(80),
                ..Default::default()
            },
            5,
        );
        assert!(matches!(err, Err(KernelError::PageTooLarge { .. })));
        let resident_after: HashSet<PageId> = vcm
            .inspect(aid)
            .unwrap()
            .resident_pages
            .iter()
            .map(|p| p.page_id)
            .collect();
        assert!(resident_after.contains(&p_asst.page_id));
        assert!(resident_after.contains(&p_tool1.page_id));
        assert!(resident_after.contains(&p_tool2.page_id));
    }

    #[test]
    fn n8_prepare_commit_rollback_and_sequence_conflict() {
        let mut vcm = VcmManager::new();
        let aid = init(&mut vcm, "sys", 100);
        let prepared = vcm
            .prepare_append_history(
                aid,
                MessageRole::User,
                "u".repeat(200),
                HistoryPageOptions::default(),
                1,
            )
            .unwrap();
        // Uncommitted prepare leaves Zone 1 untouched.
        assert_eq!(vcm.inspect(aid).unwrap().zone1_tokens, 0);

        // Dropping prepared simulates DB failure rollback.
        drop(prepared);
        assert_eq!(vcm.inspect(aid).unwrap().zone1_tokens, 0);

        // Stale prepared append after a concurrent commit fails cleanly.
        let stale = vcm
            .prepare_append_history(
                aid,
                MessageRole::User,
                "stale".into(),
                HistoryPageOptions::default(),
                2,
            )
            .unwrap();
        vcm.append_history(
            aid,
            MessageRole::User,
            "committed".into(),
            HistoryPageOptions::default(),
            3,
        )
        .unwrap();
        assert!(matches!(
            vcm.commit_append_history(stale),
            Err(KernelError::InvalidInput(_))
        ));
    }

    #[test]
    fn in_memory_token_calibration_ema_and_clamps() {
        let mut vcm = VcmManager::new();
        let aid = init(&mut vcm, "sys", 256);
        assert_eq!(vcm.inspect(aid).unwrap().chars_per_token_milli, 4000);

        // Ignored when prompt_chars < 200 or actual_prompt_tokens == 0
        assert_eq!(vcm.record_token_calibration(aid, 100, 50).unwrap(), 4000);
        assert_eq!(vcm.record_token_calibration(aid, 400, 0).unwrap(), 4000);

        // Observed 2000 chars/tok (400 chars / 200 tokens): EMA = (4000*3 + 2000)/4 = 3500
        assert_eq!(vcm.record_token_calibration(aid, 400, 200).unwrap(), 3500);
        assert_eq!(vcm.inspect(aid).unwrap().chars_per_token_milli, 3500);

        // Clamp upper bound at 8000, lower bound at 1000 (floor-division EMA approaches bounds asymptotically).
        for _ in 0..20 {
            let v = vcm.record_token_calibration(aid, 10_000, 10).unwrap();
            assert!((1000..=8000).contains(&v));
        }
        assert!(vcm.inspect(aid).unwrap().chars_per_token_milli >= 7980);
        for _ in 0..40 {
            let v = vcm.record_token_calibration(aid, 200, 10_000).unwrap();
            assert!((1000..=8000).contains(&v));
        }
        assert_eq!(vcm.inspect(aid).unwrap().chars_per_token_milli, 1000);

        let msgs = vec![InferenceMessage {
            role: MessageRole::User,
            content: "a".repeat(10),
            tool_calls: None,
            tool_call_id: None,
        }];
        assert_eq!(vcm.estimate_agent_message_tokens(aid, &msgs).unwrap(), 10);
        assert_eq!(
            truncate_to_tokens_with_milli(&"a".repeat(100), 20, 2000)
                .chars()
                .count(),
            40
        );
    }

    #[test]
    fn double_compaction_preserves_order_key_chronology() {
        let mut vcm = VcmManager::new();
        let aid = init(&mut vcm, "sys", 4096);
        for i in 1..=14 {
            vcm.append_history(
                aid,
                MessageRole::User,
                format!("msg-{i:02}-{}", "x".repeat(80)),
                HistoryPageOptions::default(),
                i as i64,
            )
            .unwrap();
        }

        // First compaction: fold seq 1..=4 (preserving 10 recent) -> S1(seq=15, covers=4).
        let p1 = vcm.prepare_compaction_prefix(aid, 10).unwrap().unwrap();
        assert_eq!(p1.source_pages.len(), 4);
        assert_eq!(p1.first_source_seq, 1);
        assert_eq!(p1.last_source_seq, 4);
        let c1 = vcm
            .prepare_commit_compaction(aid, &p1, "S1".into(), 100)
            .unwrap();
        assert_eq!(c1.summary_page.seq, 15);
        assert_eq!(c1.summary_page.summary_covers_until_seq, Some(4));
        assert_eq!(c1.summary_page.order_key(), (4, 15));
        vcm.commit_compaction(c1).unwrap();

        // Second compaction: fold [S1, 5, 6] (preserving 8 recent) -> S2(seq=16, covers=6).
        let p2 = vcm.prepare_compaction_prefix(aid, 8).unwrap().unwrap();
        assert_eq!(p2.source_pages.len(), 3);
        assert_eq!(p2.first_source_seq, 4);
        assert_eq!(p2.last_source_seq, 6);
        assert_eq!(p2.source_pages[0].seq, 15);
        assert_eq!(p2.source_pages[1].seq, 5);
        assert_eq!(p2.source_pages[2].seq, 6);
        let c2 = vcm
            .prepare_commit_compaction(aid, &p2, "S2".into(), 101)
            .unwrap();
        assert_eq!(c2.summary_page.seq, 16);
        assert_eq!(c2.summary_page.summary_covers_until_seq, Some(6));
        assert_eq!(c2.summary_page.order_key(), (6, 16));
        vcm.commit_compaction(c2).unwrap();

        // Verify resident Zone 1 order: [S2(6,16), 7, 8, 9, 10, 11, 12, 13, 14].
        let info = vcm.inspect(aid).unwrap();
        let z1_seqs: Vec<u64> = info
            .resident_pages
            .iter()
            .filter(|p| p.zone == VcmZone::AppendOnlyHistory)
            .map(|p| p.seq)
            .collect();
        assert_eq!(z1_seqs, vec![16, 7, 8, 9, 10, 11, 12, 13, 14]);
        let msgs = vcm.assemble_messages(aid).unwrap();
        assert_eq!(msgs[1].content, "S2");
        assert!(msgs[2].content.starts_with("msg-07-"));

        // Non-shrinking summary must be rejected.
        let p3 = vcm.prepare_compaction_prefix(aid, 4).unwrap().unwrap();
        let too_big = "y".repeat(p3.source_tokens as usize * 8);
        assert!(matches!(
            vcm.prepare_commit_compaction(aid, &p3, too_big, 102),
            Err(KernelError::InvalidInput(_))
        ));
    }

    #[test]
    fn compaction_never_splits_tool_group_and_open_group_helpers() {
        let mut vcm = VcmManager::new();
        let aid = init(&mut vcm, "sys", 4096);
        vcm.append_history(
            aid,
            MessageRole::User,
            "u1".into(),
            HistoryPageOptions::default(),
            1,
        )
        .unwrap();
        let gid = Uuid::new_v4();
        vcm.append_history(
            aid,
            MessageRole::Assistant,
            "calling".into(),
            HistoryPageOptions {
                tool_calls: Some(vec![
                    ToolCallRequest {
                        call_id: "c1".into(),
                        name: "fs_read".into(),
                        arguments: serde_json::json!({}),
                    },
                    ToolCallRequest {
                        call_id: "c2".into(),
                        name: "fs_read".into(),
                        arguments: serde_json::json!({}),
                    },
                ]),
                tool_group_id: Some(gid),
                ..Default::default()
            },
            2,
        )
        .unwrap();

        // Missing both c1 and c2 -> incomplete & reported by open-group helper.
        assert!(vcm.verify_tool_groups_complete(aid).is_err());
        assert_eq!(
            vcm.missing_tool_call_ids_for_open_group(aid).unwrap(),
            Some((gid, vec!["c1".into(), "c2".into()]))
        );

        // Close c1 only.
        vcm.append_history(
            aid,
            MessageRole::Tool,
            "r1".into(),
            HistoryPageOptions {
                tool_call_id: Some("c1".into()),
                tool_group_id: Some(gid),
                ..Default::default()
            },
            3,
        )
        .unwrap();
        assert!(vcm.verify_tool_groups_complete(aid).is_err());
        assert_eq!(
            vcm.missing_tool_call_ids_for_open_group(aid).unwrap(),
            Some((gid, vec!["c2".into()]))
        );

        // Close c2 -> complete.
        vcm.append_history(
            aid,
            MessageRole::Tool,
            "r2".into(),
            HistoryPageOptions {
                tool_call_id: Some("c2".into()),
                tool_group_id: Some(gid),
                ..Default::default()
            },
            4,
        )
        .unwrap();
        assert!(vcm.verify_tool_groups_complete(aid).is_ok());
        assert_eq!(vcm.missing_tool_call_ids_for_open_group(aid).unwrap(), None);

        // Total pages = 4: [u1, asst(gid), t1(gid), t2(gid)].
        // Preserving 1 recent page would cut inside `gid`, so walking back leaves only [u1]
        // (1 < MIN_COMPACT_SOURCE_PAGES = 2) -> Ok(None).
        assert!(vcm.prepare_compaction_prefix(aid, 1).unwrap().is_none());

        // Checkpoint + rewind clears Zone 2 and restores calibration & next_seq.
        let cp = vcm.snapshot_checkpoint_data(aid).unwrap();
        assert_eq!(cp.cutoff_seq, 4);
        assert_eq!(cp.resident_page_ids.len(), 4);
        vcm.push_ephemeral(aid, "ephemeral recall".into(), 50, 5)
            .unwrap();
        assert!(vcm.inspect(aid).unwrap().zone2_tokens > 0);
        let fork = vcm.snapshot_fork_pages(aid, Some(cp.cutoff_seq)).unwrap();
        assert_eq!(fork.resident_zone1.len(), 4);
        vcm.apply_rewind_pages(aid, 0, 3100, fork.resident_zone1)
            .unwrap();
        assert_eq!(vcm.inspect(aid).unwrap().zone2_tokens, 0);
        assert_eq!(vcm.inspect(aid).unwrap().chars_per_token_milli, 3100);
    }
}
