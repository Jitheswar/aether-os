use crate::infer::ModelChoice;
use crate::KernelError;
use aether_proto::{AgentId, AgentInfo, AgentRole, AgentState};
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::oneshot;
use tokio_util::sync::CancellationToken;

pub const MAX_AGENTS: usize = 128;
pub const MAX_DELEGATION_DEPTH: usize = 4;
pub const DEFAULT_TURN_PRIORITY: u8 = 128;
pub const AGING_THRESHOLD: u64 = 4;
pub const MAX_TURN_WAITERS: usize = 128;

/// Exact 7-state transition validator from the AetherOS specification.
pub fn is_legal_transition(from: AgentState, to: AgentState) -> bool {
    matches!(
        (from, to),
        (
            AgentState::Ready,
            AgentState::Inferring | AgentState::Paused | AgentState::Terminated
        ) | (
            AgentState::Inferring,
            AgentState::WaitingTool
                | AgentState::Ready
                | AgentState::Preempted
                | AgentState::Paused
                | AgentState::Interrupted
                | AgentState::Terminated
        ) | (
            AgentState::WaitingTool,
            AgentState::Inferring
                | AgentState::Ready
                | AgentState::Paused
                | AgentState::Interrupted
                | AgentState::Terminated
        ) | (
            AgentState::Paused,
            AgentState::Ready | AgentState::Terminated
        ) | (AgentState::Preempted, AgentState::Terminated)
            | (
                AgentState::Interrupted,
                AgentState::Ready | AgentState::Terminated
            )
    )
}

/// Whether no turn is running that could still change the agent.
pub fn is_quiescent(state: AgentState) -> bool {
    matches!(
        state,
        AgentState::Ready | AgentState::Paused | AgentState::Interrupted | AgentState::Preempted
    )
}

struct Waiter {
    seq: u64,
    base_priority: u8,
    skipped: u64,
    granted: Arc<AtomicBool>,
    tx: oneshot::Sender<Result<(), KernelError>>,
}

struct TurnGateState {
    in_flight: usize,
    max_concurrent: usize,
    closed: bool,
    next_seq: u64,
    waiters: Vec<Waiter>,
}

fn lock_turn_gate(inner: &Mutex<TurnGateState>) -> std::sync::MutexGuard<'_, TurnGateState> {
    inner.lock().unwrap_or_else(|e| e.into_inner())
}

fn release_locked(state: &mut TurnGateState) {
    loop {
        if state.waiters.is_empty() {
            state.in_flight = state.in_flight.saturating_sub(1);
            return;
        }
        let best_idx = state
            .waiters
            .iter()
            .enumerate()
            .max_by_key(|(_, w)| {
                let promoted = w.skipped >= AGING_THRESHOLD;
                let prio = if promoted { u8::MAX } else { w.base_priority };
                (promoted, prio, Reverse(w.seq))
            })
            .map(|(i, _)| i)
            .unwrap();
        let waiter = state.waiters.remove(best_idx);
        waiter.granted.store(true, Ordering::Release);
        if waiter.tx.send(Ok(())).is_ok() {
            for w in &mut state.waiters {
                if w.seq < waiter.seq {
                    w.skipped = w.skipped.saturating_add(1);
                }
            }
            return;
        }
        // Waiter receiver was already dropped before send; skip without incrementing `skipped`.
        waiter.granted.store(false, Ordering::Release);
    }
}

/// RAII permit returned by [`TurnGate::acquire_with_priority`].
pub struct TurnPermit {
    inner: Arc<Mutex<TurnGateState>>,
}

impl Drop for TurnPermit {
    fn drop(&mut self) {
        let mut state = lock_turn_gate(&self.inner);
        release_locked(&mut state);
    }
}

struct WaiterGuard {
    inner: Arc<Mutex<TurnGateState>>,
    seq: u64,
    granted: Arc<AtomicBool>,
    disarmed: bool,
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        let mut state = lock_turn_gate(&self.inner);
        if let Some(pos) = state.waiters.iter().position(|w| w.seq == self.seq) {
            state.waiters.remove(pos);
            return;
        }
        // Not in queue: if `granted` is true, it was dispatched right before this future dropped.
        if self.granted.load(Ordering::Acquire) {
            release_locked(&mut state);
        }
    }
}

/// Cancel-safe, priority-weighted, starvation-free concurrency gate bounding simultaneous `Ask` turns.
#[derive(Clone)]
pub struct TurnGate {
    inner: Arc<Mutex<TurnGateState>>,
}

impl TurnGate {
    pub fn new(max_concurrent_turns: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(TurnGateState {
                in_flight: 0,
                max_concurrent: max_concurrent_turns.max(1),
                closed: false,
                next_seq: 1,
                waiters: Vec::new(),
            })),
        }
    }

    pub fn queue_depth(&self) -> usize {
        lock_turn_gate(&self.inner).waiters.len()
    }

    pub fn close(&self) {
        let mut state = lock_turn_gate(&self.inner);
        state.closed = true;
        for waiter in state.waiters.drain(..) {
            waiter.granted.store(false, Ordering::Release);
            let _ = waiter.tx.send(Err(KernelError::InvalidInput(
                "turn gate closed".to_string(),
            )));
        }
    }

    pub async fn acquire(&self) -> Result<TurnPermit, KernelError> {
        self.acquire_with_priority(DEFAULT_TURN_PRIORITY).await
    }

    pub async fn acquire_with_priority(&self, priority: u8) -> Result<TurnPermit, KernelError> {
        let (rx, mut guard) = {
            let mut state = lock_turn_gate(&self.inner);
            if state.closed {
                return Err(KernelError::InvalidInput("turn gate closed".to_string()));
            }
            if state.in_flight < state.max_concurrent && state.waiters.is_empty() {
                state.in_flight += 1;
                return Ok(TurnPermit {
                    inner: self.inner.clone(),
                });
            }
            if state.waiters.len() >= MAX_TURN_WAITERS {
                return Err(KernelError::InvalidInput(
                    "turn gate waiter queue full".to_string(),
                ));
            }
            let seq = state.next_seq;
            state.next_seq = state.next_seq.saturating_add(1);
            let granted = Arc::new(AtomicBool::new(false));
            let (tx, rx) = oneshot::channel();
            state.waiters.push(Waiter {
                seq,
                base_priority: priority,
                skipped: 0,
                granted: granted.clone(),
                tx,
            });
            (
                rx,
                WaiterGuard {
                    inner: self.inner.clone(),
                    seq,
                    granted,
                    disarmed: false,
                },
            )
        };

        match rx.await {
            Ok(Ok(())) => {
                guard.disarmed = true;
                Ok(TurnPermit {
                    inner: self.inner.clone(),
                })
            }
            Ok(Err(e)) => Err(e),
            Err(_) => Err(KernelError::InvalidInput("turn gate closed".to_string())),
        }
    }
}

struct AgentEntry {
    info: AgentInfo,
    /// Root token for capability derivation; cancelled permanently on kill.
    cap_root_token: CancellationToken,
    /// Token for cooperative cancellation of the active turn; cancelled on pause/kill and refreshed on resume.
    turn_token: CancellationToken,
}

/// Result of cascading termination across an agent subtree.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KillCascadeResult {
    pub terminated_agents: Vec<AgentId>,
    pub parent_refunds: Vec<(AgentId, u64)>,
}

/// Cooperative agent scheduler managing lifecycle transitions, hierarchy, cancellation, and budget escrow.
#[derive(Default)]
pub struct Scheduler {
    agents: HashMap<AgentId, AgentEntry>,
    children: HashMap<AgentId, Vec<AgentId>>,
    turn_gens: HashMap<AgentId, u64>,
}

impl Scheduler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active_agent_count(&self) -> usize {
        self.agents
            .values()
            .filter(|e| e.info.state != AgentState::Terminated)
            .count()
    }

    pub fn active_children_count(&self, parent_id: AgentId) -> u32 {
        self.children
            .get(&parent_id)
            .map(|kids| {
                kids.iter()
                    .filter(|kid_id| {
                        self.agents
                            .get(kid_id)
                            .is_some_and(|e| e.info.state != AgentState::Terminated)
                    })
                    .count() as u32
            })
            .unwrap_or(0)
    }

    pub fn get(&self, agent_id: AgentId) -> Option<&AgentInfo> {
        self.agents.get(&agent_id).map(|e| &e.info)
    }

    pub fn cap_root_token(&self, agent_id: AgentId) -> Option<CancellationToken> {
        self.agents.get(&agent_id).map(|e| e.cap_root_token.clone())
    }

    pub fn turn_token(&self, agent_id: AgentId) -> Option<CancellationToken> {
        self.agents.get(&agent_id).map(|e| e.turn_token.clone())
    }

    pub fn list(&self) -> Vec<AgentInfo> {
        let mut out: Vec<AgentInfo> = self.agents.values().map(|e| e.info.clone()).collect();
        out.sort_by_key(|a| (a.created_at_ms, a.agent_id));
        out
    }

    /// Computes delegation depth (`0` for root agents) with cycle detection.
    pub fn delegation_depth(&self, agent_id: AgentId) -> Result<usize, KernelError> {
        let mut depth = 0usize;
        let mut cur = agent_id;
        let mut visited = HashSet::new();
        visited.insert(cur);
        while let Some(pid) = self.agents.get(&cur).and_then(|e| e.info.parent_id) {
            if !visited.insert(pid) {
                return Err(KernelError::AttenuationViolation(format!(
                    "delegation cycle detected involving agent {pid}"
                )));
            }
            depth += 1;
            cur = pid;
        }
        Ok(depth)
    }

    /// Validates that a new agent can be registered (including `MAX_AGENTS`, delegation depth, and parent budget escrow).
    pub fn check_spawn_eligibility(
        &self,
        role: AgentRole,
        parent_id: Option<AgentId>,
        token_budget: u64,
    ) -> Result<Option<AgentInfo>, KernelError> {
        if self.active_agent_count() >= MAX_AGENTS {
            return Err(KernelError::MaxAgentsReached(MAX_AGENTS));
        }

        let Some(pid) = parent_id else {
            if role == AgentRole::Goldfish {
                return Err(KernelError::InvalidInput(
                    "Goldfish agent must specify parent_id".to_string(),
                ));
            }
            return Ok(None);
        };

        let parent = self
            .agents
            .get(&pid)
            .map(|e| &e.info)
            .ok_or(KernelError::AgentNotFound(pid))?;
        if matches!(parent.state, AgentState::Terminated | AgentState::Preempted) {
            return Err(KernelError::AgentNotReady {
                agent_id: pid,
                state: parent.state,
            });
        }
        if role == AgentRole::Elephant && parent.role == AgentRole::Goldfish {
            return Err(KernelError::AttenuationViolation(
                "Goldfish parent cannot spawn an Elephant child".to_string(),
            ));
        }
        let parent_depth = self.delegation_depth(pid)?;
        if parent_depth >= MAX_DELEGATION_DEPTH {
            return Err(KernelError::AttenuationViolation(format!(
                "delegation depth {parent_depth} reached MAX_DELEGATION_DEPTH={MAX_DELEGATION_DEPTH}"
            )));
        }
        let remaining = parent
            .token_budget_total
            .saturating_sub(parent.token_budget_used);
        if token_budget > remaining {
            return Err(KernelError::BudgetPreempted {
                needed: token_budget,
                remaining,
            });
        }
        let mut updated_parent = parent.clone();
        updated_parent.token_budget_total = updated_parent
            .token_budget_total
            .saturating_sub(token_budget);
        Ok(Some(updated_parent))
    }

    /// Inserts a newly spawned agent (escrowing `info.token_budget_total` from its parent if any).
    pub fn insert_agent(
        &mut self,
        info: AgentInfo,
        updated_parent_budget_total: Option<u64>,
    ) -> CancellationToken {
        if let (Some(pid), Some(new_total)) = (info.parent_id, updated_parent_budget_total) {
            if let Some(parent) = self.agents.get_mut(&pid) {
                parent.info.token_budget_total = new_total;
                parent.info.updated_at_ms = info.updated_at_ms;
            }
        }
        if let Some(pid) = info.parent_id {
            let list = self.children.entry(pid).or_default();
            if !list.contains(&info.agent_id) {
                list.push(info.agent_id);
            }
        }
        let cap_root_token = CancellationToken::new();
        let turn_token = cap_root_token.child_token();
        let aid = info.agent_id;
        self.turn_gens.insert(aid, 0);
        self.agents.insert(
            aid,
            AgentEntry {
                info,
                cap_root_token: cap_root_token.clone(),
                turn_token,
            },
        );
        cap_root_token
    }

    /// Restores a persisted agent row on daemon startup without applying escrow math.
    pub fn restore_agent(&mut self, info: AgentInfo) -> CancellationToken {
        if let Some(pid) = info.parent_id {
            let list = self.children.entry(pid).or_default();
            if !list.contains(&info.agent_id) {
                list.push(info.agent_id);
            }
        }
        let cap_root_token = CancellationToken::new();
        let turn_token = cap_root_token.child_token();
        if info.state == AgentState::Terminated {
            cap_root_token.cancel();
        }
        let aid = info.agent_id;
        self.turn_gens.insert(aid, 0);
        self.agents.insert(
            aid,
            AgentEntry {
                info,
                cap_root_token: cap_root_token.clone(),
                turn_token,
            },
        );
        cap_root_token
    }

    /// Transitions an agent from `Ready` to `Inferring`, increments its monotonic
    /// `turn_gen`, and returns `(turn_token, turn_gen)`.
    pub fn start_turn(
        &mut self,
        agent_id: AgentId,
        now_ms: i64,
    ) -> Result<(CancellationToken, u64), KernelError> {
        let entry = self
            .agents
            .get_mut(&agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?;
        let from = entry.info.state;
        if from != AgentState::Ready {
            return Err(KernelError::InvalidTransition {
                from,
                to: AgentState::Inferring,
            });
        }
        entry.info.state = AgentState::Inferring;
        entry.info.updated_at_ms = now_ms;
        let gen = self.turn_gens.entry(agent_id).or_insert(0);
        *gen = gen.saturating_add(1);
        let turn_gen = *gen;
        let token = entry.turn_token.clone();
        Ok((token, turn_gen))
    }

    /// Returns the agent's current monotonic `turn_gen` (`None` if agent does not exist).
    pub fn current_turn_gen(&self, agent_id: AgentId) -> Option<u64> {
        self.agents
            .contains_key(&agent_id)
            .then(|| self.turn_gens.get(&agent_id).copied().unwrap_or(0))
    }

    /// Validates and executes a legal state transition.
    pub fn transition(
        &mut self,
        agent_id: AgentId,
        to: AgentState,
        now_ms: i64,
    ) -> Result<AgentInfo, KernelError> {
        let entry = self
            .agents
            .get_mut(&agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?;
        let from = entry.info.state;
        if !is_legal_transition(from, to) {
            return Err(KernelError::InvalidTransition { from, to });
        }
        entry.info.state = to;
        entry.info.updated_at_ms = now_ms;
        match to {
            AgentState::Paused | AgentState::Interrupted => {
                entry.turn_token.cancel();
            }
            AgentState::Ready if matches!(from, AgentState::Paused | AgentState::Interrupted) => {
                entry.turn_token = entry.cap_root_token.child_token();
            }
            AgentState::Terminated => {
                entry.cap_root_token.cancel();
            }
            _ => {}
        }
        Ok(entry.info.clone())
    }

    pub fn pause(&mut self, agent_id: AgentId, now_ms: i64) -> Result<AgentInfo, KernelError> {
        self.transition(agent_id, AgentState::Paused, now_ms)
    }

    pub fn resume(&mut self, agent_id: AgentId, now_ms: i64) -> Result<AgentInfo, KernelError> {
        self.transition(agent_id, AgentState::Ready, now_ms)
    }

    /// Charges tokens against an agent's budget and returns remaining tokens.
    pub fn charge_tokens(
        &mut self,
        agent_id: AgentId,
        tokens: u64,
        now_ms: i64,
    ) -> Result<u64, KernelError> {
        let entry = self
            .agents
            .get_mut(&agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?;
        entry.info.token_budget_used = entry
            .info
            .token_budget_used
            .saturating_add(tokens)
            .min(entry.info.token_budget_total);
        entry.info.updated_at_ms = now_ms;
        Ok(entry
            .info
            .token_budget_total
            .saturating_sub(entry.info.token_budget_used))
    }

    /// Marks an agent `Preempted`, saturating `token_budget_used = token_budget_total`.
    pub fn mark_preempted(
        &mut self,
        agent_id: AgentId,
        now_ms: i64,
    ) -> Result<AgentInfo, KernelError> {
        let entry = self
            .agents
            .get_mut(&agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?;
        let from = entry.info.state;
        if !is_legal_transition(from, AgentState::Preempted) {
            return Err(KernelError::InvalidTransition {
                from,
                to: AgentState::Preempted,
            });
        }
        entry.info.state = AgentState::Preempted;
        entry.info.token_budget_used = entry.info.token_budget_total;
        entry.info.updated_at_ms = now_ms;
        entry.turn_token.cancel();
        Ok(entry.info.clone())
    }

    pub fn set_current_turn(&mut self, agent_id: AgentId, turn: u64, now_ms: i64) {
        if let Some(entry) = self.agents.get_mut(&agent_id) {
            entry.info.current_turn = turn;
            entry.info.updated_at_ms = now_ms;
        }
    }

    pub(crate) fn set_model(
        &mut self,
        agent_id: AgentId,
        choice: ModelChoice,
        now_ms: i64,
    ) -> Result<AgentInfo, KernelError> {
        let entry = self
            .agents
            .get_mut(&agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?;
        entry.info.model = choice.model;
        entry.info.effort = choice.effort;
        entry.info.updated_at_ms = now_ms;
        Ok(entry.info.clone())
    }

    /// Monotonically increases `token_budget_total` for a quiescent root `Elephant`,
    /// optionally reviving `Preempted -> Ready` with a refreshed `turn_token`.
    pub fn top_up_budget(
        &mut self,
        agent_id: AgentId,
        add_tokens: u64,
        resume_if_preempted: bool,
        now_ms: i64,
    ) -> Result<(AgentInfo, bool), KernelError> {
        if add_tokens == 0 {
            return Err(KernelError::InvalidInput(
                "add_tokens must be greater than 0".to_string(),
            ));
        }
        let entry = self
            .agents
            .get_mut(&agent_id)
            .ok_or(KernelError::AgentNotFound(agent_id))?;
        if entry.info.role != AgentRole::Elephant || entry.info.parent_id.is_some() {
            return Err(KernelError::InvalidInput(
                "AgentTopUpBudget is allowed only on root Elephant agents".to_string(),
            ));
        }
        if !is_quiescent(entry.info.state) {
            return Err(KernelError::AgentNotReady {
                agent_id,
                state: entry.info.state,
            });
        }
        let new_total = entry
            .info
            .token_budget_total
            .checked_add(add_tokens)
            .ok_or_else(|| KernelError::InvalidInput("token_budget_total overflow".to_string()))?;
        i64::try_from(new_total).map_err(|_| {
            KernelError::InvalidInput("token_budget_total exceeds signed 64-bit limit".to_string())
        })?;
        let resumed = resume_if_preempted && entry.info.state == AgentState::Preempted;
        entry.info.token_budget_total = new_total;
        entry.info.updated_at_ms = now_ms;
        if resumed {
            entry.info.state = AgentState::Ready;
            entry.turn_token = entry.cap_root_token.child_token();
        }
        Ok((entry.info.clone(), resumed))
    }

    /// Removes `Terminated` agents from `agents`, `turn_gens`, `children` keys,
    /// and surviving parents' `children` vectors.
    pub fn remove_terminated_agents(&mut self, agent_ids: &[AgentId]) -> usize {
        if agent_ids.is_empty() {
            return 0;
        }
        let removed: HashSet<AgentId> = agent_ids
            .iter()
            .copied()
            .filter(|id| {
                self.agents
                    .get(id)
                    .is_some_and(|e| e.info.state == AgentState::Terminated)
            })
            .collect();
        if removed.is_empty() {
            return 0;
        }
        for &id in &removed {
            self.agents.remove(&id);
            self.turn_gens.remove(&id);
            self.children.remove(&id);
        }
        self.children.retain(|_, kids| {
            kids.retain(|k| !removed.contains(k));
            !kids.is_empty()
        });
        removed.len()
    }

    /// Recursively terminates `agent_id` and all living descendants, cancelling tokens
    /// and refunding unused escrowed budget to any surviving parent outside the killed subtree.
    pub fn kill_cascade(
        &mut self,
        agent_id: AgentId,
        now_ms: i64,
    ) -> Result<KillCascadeResult, KernelError> {
        if !self.agents.contains_key(&agent_id) {
            return Err(KernelError::AgentNotFound(agent_id));
        }

        if self.agents[&agent_id].info.state == AgentState::Terminated {
            return Ok(KillCascadeResult::default());
        }

        // BFS to collect the entire subtree.
        let mut queue = VecDeque::new();
        let mut subtree = Vec::new();
        let mut visited = HashSet::new();
        queue.push_back(agent_id);
        visited.insert(agent_id);

        while let Some(cur) = queue.pop_front() {
            subtree.push(cur);
            if let Some(kids) = self.children.get(&cur) {
                for &kid in kids {
                    if visited.insert(kid) {
                        queue.push_back(kid);
                    }
                }
            }
        }

        // Refund unused escrowed budgets from killed agents to surviving parents outside the subtree.
        let mut refunds: Vec<(AgentId, u64)> = Vec::new();
        let mut terminated = Vec::new();
        for id in subtree {
            let Some(entry) = self.agents.get_mut(&id) else {
                continue;
            };
            if entry.info.state == AgentState::Terminated {
                continue;
            }
            let unused = entry
                .info
                .token_budget_total
                .saturating_sub(entry.info.token_budget_used);
            let parent_id = entry.info.parent_id;
            entry.info.state = AgentState::Terminated;
            entry.info.token_budget_total = entry.info.token_budget_used;
            entry.info.updated_at_ms = now_ms;
            entry.cap_root_token.cancel();
            entry.turn_token.cancel();
            terminated.push(id);

            if unused > 0 {
                // N4: Walk upward through parent_id chain to refund unused tokens to the nearest
                // surviving ancestor outside the killed subtree (skipping Terminated/Preempted).
                let mut cursor = parent_id;
                let mut seen_ancestors = HashSet::new();
                while let Some(pid) = cursor {
                    if !seen_ancestors.insert(pid) {
                        break;
                    }
                    let (next_parent, eligible) = match self.agents.get(&pid) {
                        Some(anc) => {
                            let ok = !visited.contains(&pid)
                                && !matches!(
                                    anc.info.state,
                                    AgentState::Terminated | AgentState::Preempted
                                );
                            (anc.info.parent_id, ok)
                        }
                        None => (None, false),
                    };
                    if eligible {
                        if let Some(ancestor) = self.agents.get_mut(&pid) {
                            ancestor.info.token_budget_total =
                                ancestor.info.token_budget_total.saturating_add(unused);
                            ancestor.info.updated_at_ms = now_ms;
                            if let Some((_, total)) =
                                refunds.iter_mut().find(|(rid, _)| *rid == pid)
                            {
                                *total = total.saturating_add(unused);
                            } else {
                                refunds.push((pid, unused));
                            }
                        }
                        break;
                    }
                    cursor = next_parent;
                }
            }
        }

        Ok(KillCascadeResult {
            terminated_agents: terminated,
            parent_refunds: refunds,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_agent(role: AgentRole, parent_id: Option<AgentId>, budget: u64) -> AgentInfo {
        AgentInfo {
            agent_id: AgentId::new(),
            name: "a".into(),
            role,
            parent_id,
            state: AgentState::Ready,
            priority: 100,
            token_budget_total: budget,
            token_budget_used: 0,
            max_context_tokens: 1024,
            current_turn: 0,
            created_at_ms: 0,
            updated_at_ms: 0,
            model: None,
            effort: None,
        }
    }

    #[test]
    fn legal_and_illegal_7_state_transitions() {
        use AgentState::*;
        assert!(is_legal_transition(Ready, Inferring));
        assert!(is_legal_transition(Ready, Paused));
        assert!(is_legal_transition(Ready, Terminated));
        assert!(!is_legal_transition(Ready, WaitingTool));
        assert!(!is_legal_transition(Ready, Preempted));

        assert!(is_legal_transition(Inferring, WaitingTool));
        assert!(is_legal_transition(Inferring, Ready));
        assert!(is_legal_transition(Inferring, Preempted));
        assert!(is_legal_transition(Inferring, Paused));
        assert!(is_legal_transition(Inferring, Interrupted));
        assert!(is_legal_transition(Inferring, Terminated));

        assert!(is_legal_transition(WaitingTool, Inferring));
        assert!(is_legal_transition(WaitingTool, Ready));
        assert!(is_legal_transition(WaitingTool, Paused));
        assert!(is_legal_transition(WaitingTool, Interrupted));
        assert!(is_legal_transition(WaitingTool, Terminated));
        assert!(!is_legal_transition(WaitingTool, Preempted));

        assert!(is_legal_transition(Paused, Ready));
        assert!(is_legal_transition(Paused, Terminated));
        assert!(!is_legal_transition(Paused, Inferring));

        assert!(is_legal_transition(Preempted, Terminated));
        assert!(!is_legal_transition(Preempted, Ready));

        assert!(is_legal_transition(Interrupted, Ready));
        assert!(is_legal_transition(Interrupted, Terminated));
        assert!(!is_legal_transition(Interrupted, Inferring));

        for next in [
            Ready,
            Inferring,
            WaitingTool,
            Paused,
            Preempted,
            Interrupted,
            Terminated,
        ] {
            assert!(!is_legal_transition(Terminated, next));
        }
    }

    #[test]
    fn escrow_refund_and_cascading_kill() {
        let mut sched = Scheduler::new();
        let ele = mk_agent(AgentRole::Elephant, None, 200);
        let ele_id = ele.agent_id;
        sched.insert_agent(ele, None);

        let up = sched
            .check_spawn_eligibility(AgentRole::Goldfish, Some(ele_id), 80)
            .unwrap()
            .unwrap();
        let gf = mk_agent(AgentRole::Goldfish, Some(ele_id), 80);
        let gf_id = gf.agent_id;
        let gf_tok = sched.insert_agent(gf, Some(up.token_budget_total));

        assert_eq!(sched.get(ele_id).unwrap().token_budget_total, 120);

        // Grandchild escrows 30 from Goldfish
        let up_gf = sched
            .check_spawn_eligibility(AgentRole::Goldfish, Some(gf_id), 30)
            .unwrap()
            .unwrap();
        let gc = mk_agent(AgentRole::Goldfish, Some(gf_id), 30);
        let gc_id = gc.agent_id;
        let gc_tok = sched.insert_agent(gc, Some(up_gf.token_budget_total));

        // Charge 10 to Goldfish
        sched.charge_tokens(gf_id, 10, 5).unwrap();
        // gf now has total=50, used=10 (unused=40); gc has total=30, used=0 (unused=30)

        // Over-budget child spawn fails
        assert!(matches!(
            sched.check_spawn_eligibility(AgentRole::Goldfish, Some(ele_id), 121),
            Err(KernelError::BudgetPreempted { .. })
        ));

        // Kill gf cascades to gc; N4 walks surviving ancestors so both gf (40) and gc (30)
        // refund to the surviving Elephant (70 total -> 190).
        let kill = sched.kill_cascade(gf_id, 10).unwrap();
        assert_eq!(kill.terminated_agents.len(), 2);
        assert!(kill.terminated_agents.contains(&gf_id));
        assert!(kill.terminated_agents.contains(&gc_id));
        assert!(gf_tok.is_cancelled());
        assert!(gc_tok.is_cancelled());
        assert_eq!(kill.parent_refunds, vec![(ele_id, 70)]);
        assert_eq!(sched.get(ele_id).unwrap().token_budget_total, 190);
        assert_eq!(sched.active_children_count(ele_id), 0);

        // Idempotent kill on already terminated agent
        let kill2 = sched.kill_cascade(gf_id, 11).unwrap();
        assert!(kill2.terminated_agents.is_empty());
        assert!(kill2.parent_refunds.is_empty());
    }

    #[test]
    fn pause_and_resume_refresh_turn_token_without_killing_cap_token() {
        let mut sched = Scheduler::new();
        let ele = mk_agent(AgentRole::Elephant, None, 100);
        let aid = ele.agent_id;
        let cap_root = sched.insert_agent(ele, None);
        let cap_tok = cap_root.child_token();

        let turn1 = sched.turn_token(aid).unwrap();
        sched.pause(aid, 1).unwrap();
        assert!(turn1.is_cancelled());
        assert!(!cap_root.is_cancelled());
        assert!(!cap_tok.is_cancelled());

        sched.resume(aid, 2).unwrap();
        let turn2 = sched.turn_token(aid).unwrap();
        assert!(!turn2.is_cancelled());
    }

    #[test]
    fn max_agents_enforced() {
        let mut sched = Scheduler::new();
        for _ in 0..MAX_AGENTS {
            let a = mk_agent(AgentRole::Elephant, None, 10);
            sched.insert_agent(a, None);
        }
        assert!(matches!(
            sched.check_spawn_eligibility(AgentRole::Elephant, None, 10),
            Err(KernelError::MaxAgentsReached(MAX_AGENTS))
        ));
    }

    #[tokio::test]
    async fn turn_gate_fifo_admission() {
        let gate = TurnGate::new(1);
        let p0 = gate.acquire().await.unwrap();

        let order = Arc::new(std::sync::Mutex::new(Vec::new()));
        let g1 = gate.clone();
        let o1 = order.clone();
        let h1 = tokio::spawn(async move {
            let _p = g1.acquire().await.unwrap();
            o1.lock().unwrap().push(1);
        });
        tokio::task::yield_now().await;

        let g2 = gate.clone();
        let o2 = order.clone();
        let h2 = tokio::spawn(async move {
            let _p = g2.acquire().await.unwrap();
            o2.lock().unwrap().push(2);
        });
        tokio::task::yield_now().await;

        drop(p0);
        h1.await.unwrap();
        h2.await.unwrap();

        assert_eq!(*order.lock().unwrap(), vec![1, 2]);
    }

    #[tokio::test]
    async fn turn_gate_priority_aging_and_cancel_safety() {
        let gate = TurnGate::new(1);
        let p0 = gate.acquire_with_priority(255).await.unwrap();

        let order = Arc::new(std::sync::Mutex::new(Vec::new()));

        // Low-priority waiter arrives first and stays queued.
        let gl = gate.clone();
        let ol = order.clone();
        let h_low = tokio::spawn(async move {
            let _p = gl.acquire_with_priority(10).await.unwrap();
            ol.lock().unwrap().push("low");
        });
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;

        // Dropped waiter leaves zero ghost entries and leaks zero permits.
        {
            let fut = gate.acquire_with_priority(150);
            let _ = tokio::time::timeout(std::time::Duration::from_millis(5), fut).await;
        }
        assert_eq!(gate.queue_depth(), 1);

        // Five high-priority arrivals: first 4 beat low, 5th loses to low's starvation promotion.
        let mut highs = Vec::new();
        for _ in 0..5 {
            let gh = gate.clone();
            let oh = order.clone();
            highs.push(tokio::spawn(async move {
                let _p = gh.acquire_with_priority(200).await.unwrap();
                oh.lock().unwrap().push("high");
            }));
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;

        drop(p0);
        h_low.await.unwrap();
        for h in highs {
            h.await.unwrap();
        }
        let seq = order.lock().unwrap().clone();
        assert_eq!(seq.len(), 6);
        assert_eq!(seq[0..4], ["high", "high", "high", "high"]);
        assert_eq!(seq[4], "low");
        assert_eq!(seq[5], "high");
        assert_eq!(gate.queue_depth(), 0);
    }

    #[test]
    fn delegation_depth_cap_enforced() {
        let mut sched = Scheduler::new();
        let mut parent_id = None;
        for depth in 0..=MAX_DELEGATION_DEPTH {
            let res = sched.check_spawn_eligibility(AgentRole::Elephant, parent_id, 10);
            assert!(res.is_ok(), "depth {depth} should be allowed");
            let updated_parent = res.unwrap().map(|p| p.token_budget_total);
            let agent = mk_agent(AgentRole::Elephant, parent_id, 100);
            let aid = agent.agent_id;
            sched.insert_agent(agent, updated_parent);
            assert_eq!(sched.delegation_depth(aid).unwrap(), depth);
            parent_id = Some(aid);
        }
        assert!(matches!(
            sched.check_spawn_eligibility(AgentRole::Elephant, parent_id, 10),
            Err(KernelError::AttenuationViolation(_))
        ));
    }

    #[test]
    fn turn_gen_increments_on_start_turn_and_invalidates_stale_turns() {
        let mut sched = Scheduler::new();
        let unknown = AgentId::new();
        assert_eq!(sched.current_turn_gen(unknown), None);

        let ele = mk_agent(AgentRole::Elephant, None, 100);
        let aid = ele.agent_id;
        sched.insert_agent(ele, None);
        assert_eq!(sched.current_turn_gen(aid), Some(0));

        let (tok1, gen1) = sched.start_turn(aid, 1).unwrap();
        assert_eq!(gen1, 1);
        assert_eq!(sched.current_turn_gen(aid), Some(1));
        assert_eq!(sched.get(aid).unwrap().state, AgentState::Inferring);

        // Cannot start another turn while already Inferring.
        assert!(matches!(
            sched.start_turn(aid, 2),
            Err(KernelError::InvalidTransition {
                from: AgentState::Inferring,
                to: AgentState::Inferring
            })
        ));

        // Pause -> Resume -> Turn 2 produces a fresh token and strictly higher turn_gen.
        sched.pause(aid, 3).unwrap();
        assert!(tok1.is_cancelled());
        sched.resume(aid, 4).unwrap();
        let (tok2, gen2) = sched.start_turn(aid, 5).unwrap();
        assert_eq!(gen2, 2);
        assert_ne!(gen1, gen2);
        assert!(!tok2.is_cancelled());
        assert_eq!(sched.current_turn_gen(aid), Some(2));

        // set_current_turn updates current_turn without resetting turn_gen.
        sched.set_current_turn(aid, 9, 6);
        assert_eq!(sched.get(aid).unwrap().current_turn, 9);
        assert_eq!(sched.current_turn_gen(aid), Some(2));
    }

    #[test]
    fn top_up_budget_and_remove_terminated_agents() {
        let mut sched = Scheduler::new();
        let ele = mk_agent(AgentRole::Elephant, None, 20);
        let eid = ele.agent_id;
        sched.insert_agent(ele, None);
        let child = mk_agent(AgentRole::Goldfish, Some(eid), 5);
        let cid = child.agent_id;
        sched.insert_agent(child, Some(15));

        // Zero tokens rejected.
        assert!(matches!(
            sched.top_up_budget(eid, 0, true, 1),
            Err(KernelError::InvalidInput(_))
        ));
        // Child/Goldfish rejected.
        assert!(matches!(
            sched.top_up_budget(cid, 50, false, 1),
            Err(KernelError::InvalidInput(_))
        ));
        // Overflow past i64::MAX rejected.
        assert!(matches!(
            sched.top_up_budget(eid, i64::MAX as u64, false, 1),
            Err(KernelError::InvalidInput(_))
        ));

        // Inferring rejected with AgentNotReady.
        sched.start_turn(eid, 2).unwrap();
        assert!(matches!(
            sched.top_up_budget(eid, 50, true, 3),
            Err(KernelError::AgentNotReady {
                state: AgentState::Inferring,
                ..
            })
        ));

        // Preempted can be topped up and optionally revived with fresh turn_token.
        let old_tok = sched.turn_token(eid).unwrap();
        sched.mark_preempted(eid, 4).unwrap();
        assert!(old_tok.is_cancelled());
        let (info, resumed) = sched.top_up_budget(eid, 500, true, 5).unwrap();
        assert!(resumed);
        assert_eq!(info.state, AgentState::Ready);
        assert_eq!(info.token_budget_total, 515);
        assert!(!sched.turn_token(eid).unwrap().is_cancelled());

        // Preempted -> Ready via ResumeAgent remains illegal.
        assert!(!is_legal_transition(
            AgentState::Preempted,
            AgentState::Ready
        ));

        // Kill child and prune it; parent's children map entry is cleaned up.
        sched.kill_cascade(cid, 6).unwrap();
        assert_eq!(sched.remove_terminated_agents(&[cid, eid]), 1);
        assert!(sched.get(cid).is_none());
        assert!(!sched.turn_gens.contains_key(&cid));
        assert!(!sched.children.contains_key(&eid));
        assert!(sched.get(eid).is_some());
    }
}
