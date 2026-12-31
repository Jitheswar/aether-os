use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use aether_kernel::infer::ToolCallRequest;
use aether_kernel::vcm::{ContextSwapStore, VcmPage};
use aether_kernel::{KernelError, KillAgentResult, PreparedSpawn};
use aether_proto::{
    AgentId, AgentInfo, AgentRole, AgentState, CapId, CapabilityRecord, CapabilityScope,
    MessageRole, PageId, SwarmId, SwarmInfo, SwarmMemberInfo, SwarmPostView, SwarmState, VcmZone,
};
use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;

use crate::migrations::{
    check_existing_user_version_ro, migrate_state_db, verify_quick_check, STATE_SCHEMA_VERSION,
};
use crate::{enforce_sqlite_sidecar_0600, open_sqlite_0600};

fn role_to_str(role: AgentRole) -> &'static str {
    match role {
        AgentRole::Elephant => "Elephant",
        AgentRole::Goldfish => "Goldfish",
    }
}

fn str_to_role(s: &str) -> Result<AgentRole, KernelError> {
    match s {
        "Elephant" => Ok(AgentRole::Elephant),
        "Goldfish" => Ok(AgentRole::Goldfish),
        other => Err(KernelError::Storage(format!("invalid agent role: {other}"))),
    }
}

fn state_to_str(state: AgentState) -> &'static str {
    match state {
        AgentState::Ready => "Ready",
        AgentState::Inferring => "Inferring",
        AgentState::WaitingTool => "WaitingTool",
        AgentState::Paused => "Paused",
        AgentState::Preempted => "Preempted",
        AgentState::Interrupted => "Interrupted",
        AgentState::Terminated => "Terminated",
    }
}

fn str_to_state(s: &str) -> Result<AgentState, KernelError> {
    match s {
        "Ready" => Ok(AgentState::Ready),
        "Inferring" => Ok(AgentState::Inferring),
        "WaitingTool" => Ok(AgentState::WaitingTool),
        "Paused" => Ok(AgentState::Paused),
        "Preempted" => Ok(AgentState::Preempted),
        "Interrupted" => Ok(AgentState::Interrupted),
        "Terminated" => Ok(AgentState::Terminated),
        other => Err(KernelError::Storage(format!(
            "invalid agent state: {other}"
        ))),
    }
}

fn zone_to_str(zone: VcmZone) -> Result<&'static str, KernelError> {
    match zone {
        VcmZone::PinnedSystem => Ok("PinnedSystem"),
        VcmZone::AppendOnlyHistory => Ok("AppendOnlyHistory"),
        VcmZone::EphemeralRecall => Err(KernelError::InvalidInput(
            "Zone 2 EphemeralRecall pages must never be persisted".to_string(),
        )),
    }
}

fn str_to_zone(s: &str) -> Result<VcmZone, KernelError> {
    match s {
        "PinnedSystem" => Ok(VcmZone::PinnedSystem),
        "AppendOnlyHistory" => Ok(VcmZone::AppendOnlyHistory),
        other => Err(KernelError::Storage(format!("invalid vcm zone: {other}"))),
    }
}

fn msg_role_to_str(role: MessageRole) -> &'static str {
    match role {
        MessageRole::System => "System",
        MessageRole::User => "User",
        MessageRole::Assistant => "Assistant",
        MessageRole::Tool => "Tool",
    }
}

fn str_to_msg_role(s: &str) -> Result<MessageRole, KernelError> {
    match s {
        "System" => Ok(MessageRole::System),
        "User" => Ok(MessageRole::User),
        "Assistant" => Ok(MessageRole::Assistant),
        "Tool" => Ok(MessageRole::Tool),
        other => Err(KernelError::Storage(format!(
            "invalid message role: {other}"
        ))),
    }
}

fn parse_uuid(s: &str, label: &str) -> Result<Uuid, KernelError> {
    Uuid::parse_str(s).map_err(|e| KernelError::Storage(format!("invalid {label} uuid '{s}': {e}")))
}

fn db_err(e: rusqlite::Error) -> KernelError {
    KernelError::Storage(format!("state.db error: {e}"))
}

fn insert_agent_row(conn: &Connection, agent: &AgentInfo) -> Result<(), KernelError> {
    conn.execute(
        "INSERT OR REPLACE INTO agents (
            agent_id, name, role, parent_id, state, priority,
            token_budget_total, token_budget_used, max_context_tokens,
            current_turn, created_at_ms, updated_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            agent.agent_id.to_string(),
            agent.name,
            role_to_str(agent.role),
            agent.parent_id.map(|id| id.to_string()),
            state_to_str(agent.state),
            agent.priority,
            agent.token_budget_total as i64,
            agent.token_budget_used as i64,
            agent.max_context_tokens,
            agent.current_turn as i64,
            agent.created_at_ms,
            agent.updated_at_ms,
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

fn insert_cap_row(conn: &Connection, cap: &CapabilityRecord) -> Result<(), KernelError> {
    let scope_json = serde_json::to_string(&cap.scope)
        .map_err(|e| KernelError::Storage(format!("serialize capability scope: {e}")))?;
    conn.execute(
        "INSERT OR REPLACE INTO capabilities (
            cap_id, owner_agent_id, parent_cap_id, scope_json,
            expires_at_ms, revoked, created_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            cap.cap_id.to_string(),
            cap.owner_agent_id.to_string(),
            cap.parent_cap_id.map(|id| id.to_string()),
            scope_json,
            cap.expires_at_ms,
            i32::from(cap.revoked),
            cap.created_at_ms,
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

fn insert_page_row(conn: &Connection, page: &VcmPage) -> Result<(), KernelError> {
    let zone = zone_to_str(page.zone)?;
    let tool_calls_json = match &page.tool_calls {
        Some(calls) => Some(
            serde_json::to_string(calls)
                .map_err(|e| KernelError::Storage(format!("serialize tool_calls: {e}")))?,
        ),
        None => None,
    };
    conn.execute(
        "INSERT OR REPLACE INTO vcm_pages (
            page_id, agent_id, zone, seq, role, content,
            tool_calls_json, tool_call_id, tool_group_id,
            token_count, priority, last_accessed_turn, evicted, created_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            page.page_id.to_string(),
            page.agent_id.to_string(),
            zone,
            page.seq as i64,
            msg_role_to_str(page.role),
            page.content,
            tool_calls_json,
            page.tool_call_id,
            page.tool_group_id.map(|id| id.to_string()),
            page.token_count,
            page.priority,
            page.last_accessed_turn as i64,
            i32::from(page.evicted),
            page.created_at_ms,
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

fn row_to_page(row: &rusqlite::Row<'_>) -> Result<VcmPage, KernelError> {
    let page_id_s: String = row.get(0).map_err(db_err)?;
    let agent_id_s: String = row.get(1).map_err(db_err)?;
    let zone_s: String = row.get(2).map_err(db_err)?;
    let seq: i64 = row.get(3).map_err(db_err)?;
    let role_s: String = row.get(4).map_err(db_err)?;
    let content: String = row.get(5).map_err(db_err)?;
    let tool_calls_json: Option<String> = row.get(6).map_err(db_err)?;
    let tool_call_id: Option<String> = row.get(7).map_err(db_err)?;
    let tool_group_id_s: Option<String> = row.get(8).map_err(db_err)?;
    let token_count: u32 = row.get(9).map_err(db_err)?;
    let priority: u8 = row.get(10).map_err(db_err)?;
    let last_accessed_turn: i64 = row.get(11).map_err(db_err)?;
    let evicted_i: i32 = row.get(12).map_err(db_err)?;
    let created_at_ms: i64 = row.get(13).map_err(db_err)?;

    let tool_calls: Option<Vec<ToolCallRequest>> = match tool_calls_json {
        Some(json) => Some(
            serde_json::from_str(&json)
                .map_err(|e| KernelError::Storage(format!("parse tool_calls_json: {e}")))?,
        ),
        None => None,
    };
    let tool_group_id = match tool_group_id_s {
        Some(s) => Some(parse_uuid(&s, "tool_group_id")?),
        None => None,
    };

    Ok(VcmPage {
        page_id: PageId(parse_uuid(&page_id_s, "page_id")?),
        agent_id: AgentId(parse_uuid(&agent_id_s, "agent_id")?),
        zone: str_to_zone(&zone_s)?,
        seq: seq.max(0) as u64,
        role: str_to_msg_role(&role_s)?,
        content,
        tool_calls,
        tool_call_id,
        tool_group_id,
        token_count,
        priority,
        last_accessed_turn: last_accessed_turn.max(0) as u64,
        evicted: evicted_i != 0,
        created_at_ms,
    })
}

/// Durable SQLite WAL store (`synchronous = FULL`) for agents, capabilities, and Zone 0/1 VCM pages.
#[derive(Clone)]
pub struct StateStore {
    conn: Arc<Mutex<Connection>>,
    db_path: PathBuf,
}

impl StateStore {
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self, KernelError> {
        let db_path = db_path.as_ref().to_path_buf();
        check_existing_user_version_ro(&db_path, "state.db", STATE_SCHEMA_VERSION)
            .map_err(|e| KernelError::Storage(e.to_string()))?;
        let conn = open_sqlite_0600(&db_path).map_err(db_err)?;
        conn.execute_batch("PRAGMA synchronous = FULL;")
            .map_err(db_err)?;
        verify_quick_check(&conn, "state.db").map_err(|e| KernelError::Storage(e.to_string()))?;
        migrate_state_db(&conn).map_err(|e| KernelError::Storage(e.to_string()))?;
        enforce_sqlite_sidecar_0600(&db_path);
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            db_path,
        })
    }

    /// Reads the persisted monotonic clock watermark from `daemon_meta`, failing closed
    /// if the stored value is corrupt (non-integer or negative).
    pub fn load_last_seen_ms(&self) -> Result<Option<i64>, KernelError> {
        let conn = self.lock_conn()?;
        let val: Option<String> = conn
            .query_row(
                "SELECT value FROM daemon_meta WHERE key = 'last_seen_ms'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_err)?;
        match val {
            None => Ok(None),
            Some(s) => {
                let parsed = s.trim().parse::<i64>().map_err(|e| {
                    KernelError::Storage(format!("corrupt daemon_meta.last_seen_ms '{s}': {e}"))
                })?;
                if parsed < 0 {
                    return Err(KernelError::Storage(format!(
                        "negative daemon_meta.last_seen_ms '{s}'"
                    )));
                }
                Ok(Some(parsed))
            }
        }
    }

    /// Advances `daemon_meta['last_seen_ms']` monotonically.
    pub fn save_last_seen_ms(&self, now_ms: i64) -> Result<(), KernelError> {
        let conn = self.lock_conn()?;
        Self::upsert_last_seen_ms(&conn, now_ms)?;
        enforce_sqlite_sidecar_0600(&self.db_path);
        Ok(())
    }

    fn upsert_last_seen_ms(conn: &Connection, ts_ms: i64) -> Result<(), KernelError> {
        conn.execute(
            "INSERT INTO daemon_meta (key, value) VALUES ('last_seen_ms', ?1)
             ON CONFLICT(key) DO UPDATE SET value = CASE
                 WHEN CAST(excluded.value AS INTEGER) > CAST(value AS INTEGER)
                 THEN excluded.value
                 ELSE value
             END",
            params![ts_ms.to_string()],
        )
        .map_err(db_err)?;
        Ok(())
    }

    pub fn health_check(&self) -> bool {
        let Ok(conn) = self.conn.lock() else {
            return false;
        };
        conn.query_row("SELECT 1", [], |r| r.get::<_, i64>(0))
            .map(|v| v == 1)
            .unwrap_or(false)
    }

    /// Creates a consistent standalone snapshot via parameterized `VACUUM INTO ?1`.
    pub fn backup_to(&self, dest: &Path) -> Result<(), KernelError> {
        let dest_str = dest
            .to_str()
            .ok_or_else(|| KernelError::InvalidInput("backup path is not valid UTF-8".into()))?;
        let conn = self.lock_conn()?;
        conn.execute("VACUUM INTO ?1", params![dest_str])
            .map_err(db_err)?;
        Ok(())
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, KernelError> {
        self.conn
            .lock()
            .map_err(|_| KernelError::Storage("state.db mutex poisoned".to_string()))
    }

    fn with_tx<T, F>(&self, now_ms: i64, f: F) -> Result<T, KernelError>
    where
        F: FnOnce(&Connection) -> Result<T, KernelError>,
    {
        let conn = self.lock_conn()?;
        conn.execute_batch("BEGIN IMMEDIATE").map_err(db_err)?;
        let res = f(&conn).and_then(|val| {
            Self::upsert_last_seen_ms(&conn, now_ms)?;
            Ok(val)
        });
        match res {
            Ok(val) => {
                conn.execute_batch("COMMIT").map_err(db_err)?;
                enforce_sqlite_sidecar_0600(&self.db_path);
                Ok(val)
            }
            Err(err) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(err)
            }
        }
    }

    /// Startup crash recovery: transitions any agent left in `Inferring` or `WaitingTool`
    /// to `Interrupted` in a single transaction and returns the reconciled `AgentId`s.
    pub fn reconcile_on_startup(&self, now_ms: i64) -> Result<Vec<AgentId>, KernelError> {
        self.with_tx(now_ms, |conn| {
            let mut stmt = conn
                .prepare("SELECT agent_id FROM agents WHERE state IN ('Inferring', 'WaitingTool')")
                .map_err(db_err)?;
            let ids_raw: Vec<String> = stmt
                .query_map([], |row| row.get(0))
                .map_err(db_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(db_err)?;
            drop(stmt);

            let mut reconciled = Vec::with_capacity(ids_raw.len());
            for s in ids_raw {
                reconciled.push(AgentId(parse_uuid(&s, "agent_id")?));
            }
            if !reconciled.is_empty() {
                conn.execute(
                    "UPDATE agents SET state = 'Interrupted', updated_at_ms = ?1
                     WHERE state IN ('Inferring', 'WaitingTool')",
                    params![now_ms],
                )
                .map_err(db_err)?;
            }
            Ok(reconciled)
        })
    }

    /// Atomically persists a validated spawn bundle (optional parent escrow update,
    /// new agent row, Zone 0 page, initial capabilities, and optional swarm membership).
    pub fn persist_spawn_with_swarm_join(
        &self,
        prepared: &PreparedSpawn,
        swarm_member: Option<&SwarmMemberInfo>,
    ) -> Result<(), KernelError> {
        let now_ms = prepared.agent.updated_at_ms;
        self.with_tx(now_ms, |conn| {
            if let Some(parent) = &prepared.updated_parent {
                conn.execute(
                    "UPDATE agents SET token_budget_total = ?1, updated_at_ms = ?2 WHERE agent_id = ?3",
                    params![
                        parent.token_budget_total as i64,
                        now_ms,
                        parent.agent_id.to_string(),
                    ],
                )
                .map_err(db_err)?;
            }
            insert_agent_row(conn, &prepared.agent)?;
            insert_page_row(conn, &prepared.zone0_page)?;
            for cap in &prepared.capabilities {
                insert_cap_row(conn, cap)?;
            }
            if let Some(member) = swarm_member {
                conn.execute(
                    "INSERT INTO swarm_members (swarm_id, agent_id, role_label, active, joined_at_ms)
                     VALUES (?1, ?2, ?3, 1, ?4)
                     ON CONFLICT(swarm_id, agent_id) DO UPDATE SET
                        active = 1,
                        role_label = excluded.role_label,
                        joined_at_ms = excluded.joined_at_ms",
                    params![
                        member.swarm_id.to_string(),
                        member.agent_id.to_string(),
                        member.role_label,
                        member.joined_at_ms,
                    ],
                )
                .map_err(db_err)?;
                conn.execute(
                    "UPDATE swarms SET updated_at_ms = ?1 WHERE swarm_id = ?2",
                    params![now_ms, member.swarm_id.to_string()],
                )
                .map_err(db_err)?;
            }
            Ok(())
        })
    }

    pub fn persist_spawn(&self, prepared: &PreparedSpawn) -> Result<(), KernelError> {
        self.persist_spawn_with_swarm_join(prepared, None)
    }

    pub fn save_agent(&self, agent: &AgentInfo) -> Result<(), KernelError> {
        self.with_tx(agent.updated_at_ms, |conn| insert_agent_row(conn, agent))
    }

    pub fn update_agent_state(
        &self,
        agent_id: AgentId,
        state: AgentState,
        now_ms: i64,
    ) -> Result<(), KernelError> {
        self.with_tx(now_ms, |conn| {
            // Never allow detached TurnGuard/lifecycle writes to resurrect Terminated/Preempted agents.
            conn.execute(
                "UPDATE agents SET state = ?1, updated_at_ms = ?2
                 WHERE agent_id = ?3 AND state NOT IN ('Terminated', 'Preempted')",
                params![state_to_str(state), now_ms, agent_id.to_string()],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    pub fn update_agent_budget_and_state(
        &self,
        agent_id: AgentId,
        budget_used: u64,
        state: AgentState,
        now_ms: i64,
    ) -> Result<(), KernelError> {
        self.with_tx(now_ms, |conn| {
            conn.execute(
                "UPDATE agents SET token_budget_used = ?1, state = ?2, updated_at_ms = ?3
                 WHERE agent_id = ?4 AND state NOT IN ('Terminated', 'Preempted')",
                params![
                    budget_used as i64,
                    state_to_str(state),
                    now_ms,
                    agent_id.to_string()
                ],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    pub fn update_agent_turn_budget_and_state(
        &self,
        agent_id: AgentId,
        budget_used: u64,
        current_turn: u64,
        state: AgentState,
        now_ms: i64,
    ) -> Result<(), KernelError> {
        self.with_tx(now_ms, |conn| {
            conn.execute(
                "UPDATE agents SET token_budget_used = ?1, current_turn = ?2, state = ?3, updated_at_ms = ?4 WHERE agent_id = ?5",
                params![
                    budget_used as i64,
                    current_turn as i64,
                    state_to_str(state),
                    now_ms,
                    agent_id.to_string()
                ],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    pub fn save_cap(&self, cap: &CapabilityRecord, now_ms: i64) -> Result<(), KernelError> {
        self.with_tx(now_ms, |conn| insert_cap_row(conn, cap))
    }

    pub fn mark_caps_revoked(&self, cap_ids: &[CapId], now_ms: i64) -> Result<(), KernelError> {
        if cap_ids.is_empty() {
            return Ok(());
        }
        self.with_tx(now_ms, |conn| {
            let mut stmt = conn
                .prepare("UPDATE capabilities SET revoked = 1 WHERE cap_id = ?1")
                .map_err(db_err)?;
            for cid in cap_ids {
                stmt.execute(params![cid.to_string()]).map_err(db_err)?;
            }
            Ok(())
        })
    }

    /// Atomically persists a cascading kill (terminated agents, parent refunds, revoked caps).
    pub fn persist_kill_cascade(
        &self,
        kill: &KillAgentResult,
        now_ms: i64,
    ) -> Result<(), KernelError> {
        self.with_tx(now_ms, |conn| {
            for aid in &kill.terminated_agents {
                conn.execute(
                    "UPDATE agents
                     SET state = 'Terminated', token_budget_total = token_budget_used, updated_at_ms = ?1
                     WHERE agent_id = ?2",
                    params![now_ms, aid.to_string()],
                )
                .map_err(db_err)?;
            }
            for &(pid, refund) in &kill.parent_refunds {
                conn.execute(
                    "UPDATE agents
                     SET token_budget_total = token_budget_total + ?1, updated_at_ms = ?2
                     WHERE agent_id = ?3",
                    params![refund as i64, now_ms, pid.to_string()],
                )
                .map_err(db_err)?;
            }
            for cid in &kill.revoked_caps {
                conn.execute(
                    "UPDATE capabilities SET revoked = 1 WHERE cap_id = ?1",
                    params![cid.to_string()],
                )
                .map_err(db_err)?;
            }
            for aid in &kill.terminated_agents {
                conn.execute(
                    "UPDATE swarm_members SET active = 0 WHERE agent_id = ?1 AND active = 1",
                    params![aid.to_string()],
                )
                .map_err(db_err)?;
            }
            Ok(())
        })
    }

    /// Atomically marks evicted pages and inserts a newly appended Zone 1 page.
    pub fn persist_history_append(
        &self,
        appended: &VcmPage,
        evicted: &[VcmPage],
    ) -> Result<(), KernelError> {
        self.with_tx(appended.created_at_ms, |conn| {
            for ev in evicted {
                conn.execute(
                    "UPDATE vcm_pages SET evicted = 1 WHERE page_id = ?1",
                    params![ev.page_id.to_string()],
                )
                .map_err(db_err)?;
            }
            insert_page_row(conn, appended)?;
            Ok(())
        })
    }

    /// Loads all persisted agents, capabilities, and Zone 0/1 VCM pages for kernel restoration.
    #[allow(clippy::type_complexity)]
    pub fn load_all(
        &self,
    ) -> Result<
        (
            Vec<AgentInfo>,
            Vec<CapabilityRecord>,
            HashMap<AgentId, Vec<VcmPage>>,
        ),
        KernelError,
    > {
        let conn = self.lock_conn()?;
        conn.execute_batch("BEGIN DEFERRED").map_err(db_err)?;
        let res = (|| {
            let mut agents = Vec::new();
            let mut stmt = conn
                .prepare(
                    "SELECT agent_id, name, role, parent_id, state, priority,
                            token_budget_total, token_budget_used, max_context_tokens,
                            current_turn, created_at_ms, updated_at_ms
                     FROM agents
                     ORDER BY created_at_ms ASC, agent_id ASC",
                )
                .map_err(db_err)?;
            let mut rows = stmt.query([]).map_err(db_err)?;
            while let Some(row) = rows.next().map_err(db_err)? {
                let aid_s: String = row.get(0).map_err(db_err)?;
                let name: String = row.get(1).map_err(db_err)?;
                let role_s: String = row.get(2).map_err(db_err)?;
                let parent_s: Option<String> = row.get(3).map_err(db_err)?;
                let state_s: String = row.get(4).map_err(db_err)?;
                let priority: u8 = row.get(5).map_err(db_err)?;
                let budget_total: i64 = row.get(6).map_err(db_err)?;
                let budget_used: i64 = row.get(7).map_err(db_err)?;
                let max_ctx: u32 = row.get(8).map_err(db_err)?;
                let current_turn: i64 = row.get(9).map_err(db_err)?;
                let created_at_ms: i64 = row.get(10).map_err(db_err)?;
                let updated_at_ms: i64 = row.get(11).map_err(db_err)?;

                agents.push(AgentInfo {
                    agent_id: AgentId(parse_uuid(&aid_s, "agent_id")?),
                    name,
                    role: str_to_role(&role_s)?,
                    parent_id: match parent_s {
                        Some(s) => Some(AgentId(parse_uuid(&s, "parent_id")?)),
                        None => None,
                    },
                    state: str_to_state(&state_s)?,
                    priority,
                    token_budget_total: budget_total.max(0) as u64,
                    token_budget_used: budget_used.max(0) as u64,
                    max_context_tokens: max_ctx,
                    current_turn: current_turn.max(0) as u64,
                    created_at_ms,
                    updated_at_ms,
                });
            }
            drop(rows);
            drop(stmt);

            let mut caps = Vec::new();
            let mut stmt = conn
                .prepare(
                    "SELECT cap_id, owner_agent_id, parent_cap_id, scope_json,
                            expires_at_ms, revoked, created_at_ms
                     FROM capabilities
                     ORDER BY created_at_ms ASC, cap_id ASC",
                )
                .map_err(db_err)?;
            let mut rows = stmt.query([]).map_err(db_err)?;
            while let Some(row) = rows.next().map_err(db_err)? {
                let cid_s: String = row.get(0).map_err(db_err)?;
                let owner_s: String = row.get(1).map_err(db_err)?;
                let parent_s: Option<String> = row.get(2).map_err(db_err)?;
                let scope_json: String = row.get(3).map_err(db_err)?;
                let expires_at_ms: i64 = row.get(4).map_err(db_err)?;
                let revoked_i: i32 = row.get(5).map_err(db_err)?;
                let created_at_ms: i64 = row.get(6).map_err(db_err)?;
                let scope: CapabilityScope = serde_json::from_str(&scope_json)
                    .map_err(|e| KernelError::Storage(format!("parse scope_json: {e}")))?;

                caps.push(CapabilityRecord {
                    cap_id: CapId(parse_uuid(&cid_s, "cap_id")?),
                    owner_agent_id: AgentId(parse_uuid(&owner_s, "owner_agent_id")?),
                    parent_cap_id: match parent_s {
                        Some(s) => Some(CapId(parse_uuid(&s, "parent_cap_id")?)),
                        None => None,
                    },
                    scope,
                    expires_at_ms,
                    revoked: revoked_i != 0,
                    created_at_ms,
                });
            }
            drop(rows);
            drop(stmt);

            let mut pages_by_agent: HashMap<AgentId, Vec<VcmPage>> = HashMap::new();
            let mut stmt = conn
                .prepare(
                    "SELECT page_id, agent_id, zone, seq, role, content,
                            tool_calls_json, tool_call_id, tool_group_id,
                            token_count, priority, last_accessed_turn, evicted, created_at_ms
                     FROM vcm_pages
                     ORDER BY agent_id ASC, zone ASC, seq ASC",
                )
                .map_err(db_err)?;
            let mut rows = stmt.query([]).map_err(db_err)?;
            while let Some(row) = rows.next().map_err(db_err)? {
                let page = row_to_page(row)?;
                pages_by_agent.entry(page.agent_id).or_default().push(page);
            }

            Ok((agents, caps, pages_by_agent))
        })();
        let _ = conn.execute_batch("COMMIT");
        res
    }

    // ---- Swarm Board Persistence & Queries ----

    pub fn persist_swarm_create_with_cap(
        &self,
        swarm: &SwarmInfo,
        member: &SwarmMemberInfo,
        coord_cap: &CapabilityRecord,
        now_ms: i64,
    ) -> Result<(), KernelError> {
        let scope_json = serde_json::to_string(&coord_cap.scope)
            .map_err(|e| KernelError::Storage(format!("serialize BoardAccess cap: {e}")))?;
        self.with_tx(now_ms, |conn| {
            conn.execute(
                "INSERT INTO swarms (
                    swarm_id, name, coordinator_id, state, max_members, max_posts,
                    post_count, created_at_ms, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    swarm.swarm_id.to_string(),
                    swarm.name,
                    swarm.coordinator_id.to_string(),
                    swarm_state_to_str(swarm.state),
                    swarm.max_members as i64,
                    swarm.max_posts as i64,
                    swarm.post_count as i64,
                    swarm.created_at_ms,
                    swarm.updated_at_ms,
                ],
            )
            .map_err(db_err)?;
            conn.execute(
                "INSERT INTO swarm_members (swarm_id, agent_id, role_label, active, joined_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    member.swarm_id.to_string(),
                    member.agent_id.to_string(),
                    member.role_label,
                    if member.active { 1i64 } else { 0i64 },
                    member.joined_at_ms,
                ],
            )
            .map_err(db_err)?;
            conn.execute(
                "INSERT INTO capabilities (
                    cap_id, owner_agent_id, parent_cap_id, scope_json,
                    expires_at_ms, revoked, created_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    coord_cap.cap_id.to_string(),
                    coord_cap.owner_agent_id.to_string(),
                    coord_cap.parent_cap_id.map(|id| id.to_string()),
                    scope_json,
                    coord_cap.expires_at_ms,
                    if coord_cap.revoked { 1i64 } else { 0i64 },
                    coord_cap.created_at_ms,
                ],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    pub fn persist_swarm_join(
        &self,
        member: &SwarmMemberInfo,
        now_ms: i64,
    ) -> Result<(), KernelError> {
        self.with_tx(now_ms, |conn| {
            conn.execute(
                "INSERT INTO swarm_members (swarm_id, agent_id, role_label, active, joined_at_ms)
                 VALUES (?1, ?2, ?3, 1, ?4)
                 ON CONFLICT(swarm_id, agent_id) DO UPDATE SET
                    active = 1,
                    role_label = excluded.role_label,
                    joined_at_ms = excluded.joined_at_ms",
                params![
                    member.swarm_id.to_string(),
                    member.agent_id.to_string(),
                    member.role_label,
                    member.joined_at_ms,
                ],
            )
            .map_err(db_err)?;
            conn.execute(
                "UPDATE swarms SET updated_at_ms = ?1 WHERE swarm_id = ?2",
                params![now_ms, member.swarm_id.to_string()],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    pub fn persist_swarm_leave(
        &self,
        swarm_id: SwarmId,
        agent_id: AgentId,
        now_ms: i64,
    ) -> Result<(), KernelError> {
        self.with_tx(now_ms, |conn| {
            conn.execute(
                "UPDATE swarm_members SET active = 0 WHERE swarm_id = ?1 AND agent_id = ?2",
                params![swarm_id.to_string(), agent_id.to_string()],
            )
            .map_err(db_err)?;
            conn.execute(
                "UPDATE swarms SET updated_at_ms = ?1 WHERE swarm_id = ?2",
                params![now_ms, swarm_id.to_string()],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    pub fn persist_swarm_post(&self, post: &SwarmPostView, now_ms: i64) -> Result<(), KernelError> {
        let mentions_json = serde_json::to_string(&post.mentions)
            .map_err(|e| KernelError::Storage(format!("serialize mentions: {e}")))?;
        self.with_tx(now_ms, |conn| {
            conn.execute(
                "INSERT INTO swarm_posts (swarm_id, seq, agent_id, body, mentions_json, created_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    post.swarm_id.to_string(),
                    post.seq as i64,
                    post.agent_id.to_string(),
                    post.body,
                    mentions_json,
                    post.created_at_ms,
                ],
            )
            .map_err(db_err)?;
            conn.execute(
                "UPDATE swarms SET post_count = ?1, updated_at_ms = ?2 WHERE swarm_id = ?3",
                params![post.seq as i64, now_ms, post.swarm_id.to_string()],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    pub fn persist_swarm_close(&self, swarm_id: SwarmId, now_ms: i64) -> Result<(), KernelError> {
        self.with_tx(now_ms, |conn| {
            conn.execute(
                "UPDATE swarms SET state = 'Closed', updated_at_ms = ?1 WHERE swarm_id = ?2",
                params![now_ms, swarm_id.to_string()],
            )
            .map_err(db_err)?;
            Ok(())
        })
    }

    pub fn load_active_swarms(
        &self,
    ) -> Result<Vec<(SwarmInfo, Vec<SwarmMemberInfo>)>, KernelError> {
        self.load_swarms_inner(true)
    }

    pub fn load_all_swarms(&self) -> Result<Vec<SwarmInfo>, KernelError> {
        let rows = self.load_swarms_inner(false)?;
        Ok(rows.into_iter().map(|(info, _)| info).collect())
    }

    pub fn load_swarm_by_id(
        &self,
        swarm_id: SwarmId,
    ) -> Result<Option<(SwarmInfo, Vec<SwarmMemberInfo>)>, KernelError> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT swarm_id, name, coordinator_id, state, max_members, max_posts,
                        post_count, created_at_ms, updated_at_ms
                 FROM swarms WHERE swarm_id = ?1",
                params![swarm_id.to_string()],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, i64>(8)?,
                    ))
                },
            )
            .optional()
            .map_err(db_err)?;
        let Some((sid_s, name, cid_s, st_s, mm, mp, pc, created, updated)) = row else {
            return Ok(None);
        };
        let sid = SwarmId(parse_uuid(&sid_s, "swarm_id")?);
        let members = load_swarm_members_on_conn(&conn, sid)?;
        let active_count = members.iter().filter(|m| m.active).count() as u32;
        Ok(Some((
            SwarmInfo {
                swarm_id: sid,
                name,
                coordinator_id: AgentId(parse_uuid(&cid_s, "coordinator_id")?),
                state: str_to_swarm_state(&st_s)?,
                max_members: mm.max(0) as u32,
                max_posts: mp.max(0) as u32,
                post_count: pc.max(0) as u64,
                member_count: active_count,
                created_at_ms: created,
                updated_at_ms: updated,
            },
            members,
        )))
    }

    pub fn load_swarm_posts(
        &self,
        swarm_id: SwarmId,
        after_seq: u64,
        limit: usize,
    ) -> Result<Vec<SwarmPostView>, KernelError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT seq, swarm_id, agent_id, body, mentions_json, created_at_ms
                 FROM swarm_posts
                 WHERE swarm_id = ?1 AND seq > ?2
                 ORDER BY seq ASC
                 LIMIT ?3",
            )
            .map_err(db_err)?;
        let mut rows = stmt
            .query(params![
                swarm_id.to_string(),
                after_seq as i64,
                limit as i64
            ])
            .map_err(db_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(db_err)? {
            out.push(row_to_swarm_post(row)?);
        }
        Ok(out)
    }

    pub fn load_recent_swarm_posts(
        &self,
        swarm_id: SwarmId,
        limit: usize,
    ) -> Result<Vec<SwarmPostView>, KernelError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT seq, swarm_id, agent_id, body, mentions_json, created_at_ms
                 FROM (
                     SELECT seq, swarm_id, agent_id, body, mentions_json, created_at_ms
                     FROM swarm_posts
                     WHERE swarm_id = ?1
                     ORDER BY seq DESC
                     LIMIT ?2
                 )
                 ORDER BY seq ASC",
            )
            .map_err(db_err)?;
        let mut rows = stmt
            .query(params![swarm_id.to_string(), limit as i64])
            .map_err(db_err)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next().map_err(db_err)? {
            out.push(row_to_swarm_post(row)?);
        }
        Ok(out)
    }

    fn load_swarms_inner(
        &self,
        active_only: bool,
    ) -> Result<Vec<(SwarmInfo, Vec<SwarmMemberInfo>)>, KernelError> {
        let conn = self.lock_conn()?;
        let sql = if active_only {
            "SELECT swarm_id, name, coordinator_id, state, max_members, max_posts,
                    post_count, created_at_ms, updated_at_ms
             FROM swarms WHERE state = 'Active'
             ORDER BY created_at_ms ASC, swarm_id ASC"
        } else {
            "SELECT swarm_id, name, coordinator_id, state, max_members, max_posts,
                    post_count, created_at_ms, updated_at_ms
             FROM swarms
             ORDER BY created_at_ms ASC, swarm_id ASC"
        };
        let mut stmt = conn.prepare(sql).map_err(db_err)?;
        let raw_rows: Vec<_> = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, i64>(8)?,
                ))
            })
            .map_err(db_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db_err)?;
        drop(stmt);

        let mut out = Vec::with_capacity(raw_rows.len());
        for (sid_s, name, cid_s, st_s, mm, mp, pc, created, updated) in raw_rows {
            let sid = SwarmId(parse_uuid(&sid_s, "swarm_id")?);
            let members = load_swarm_members_on_conn(&conn, sid)?;
            let active_count = members.iter().filter(|m| m.active).count() as u32;
            out.push((
                SwarmInfo {
                    swarm_id: sid,
                    name,
                    coordinator_id: AgentId(parse_uuid(&cid_s, "coordinator_id")?),
                    state: str_to_swarm_state(&st_s)?,
                    max_members: mm.max(0) as u32,
                    max_posts: mp.max(0) as u32,
                    post_count: pc.max(0) as u64,
                    member_count: active_count,
                    created_at_ms: created,
                    updated_at_ms: updated,
                },
                members,
            ));
        }
        Ok(out)
    }
}

fn swarm_state_to_str(state: SwarmState) -> &'static str {
    match state {
        SwarmState::Active => "Active",
        SwarmState::Closed => "Closed",
    }
}

fn str_to_swarm_state(s: &str) -> Result<SwarmState, KernelError> {
    match s {
        "Active" => Ok(SwarmState::Active),
        "Closed" => Ok(SwarmState::Closed),
        other => Err(KernelError::Storage(format!(
            "invalid swarm state: {other}"
        ))),
    }
}

fn load_swarm_members_on_conn(
    conn: &Connection,
    swarm_id: SwarmId,
) -> Result<Vec<SwarmMemberInfo>, KernelError> {
    let mut stmt = conn
        .prepare(
            "SELECT swarm_id, agent_id, role_label, active, joined_at_ms
             FROM swarm_members
             WHERE swarm_id = ?1
             ORDER BY joined_at_ms ASC, agent_id ASC",
        )
        .map_err(db_err)?;
    let raw: Vec<_> = stmt
        .query_map(params![swarm_id.to_string()], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })
        .map_err(db_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(db_err)?;
    let mut out = Vec::with_capacity(raw.len());
    for (sid_s, aid_s, role_label, active_i, joined_at_ms) in raw {
        out.push(SwarmMemberInfo {
            swarm_id: SwarmId(parse_uuid(&sid_s, "swarm_id")?),
            agent_id: AgentId(parse_uuid(&aid_s, "agent_id")?),
            role_label,
            active: active_i != 0,
            joined_at_ms,
        });
    }
    Ok(out)
}

fn row_to_swarm_post(row: &rusqlite::Row<'_>) -> Result<SwarmPostView, KernelError> {
    let seq: i64 = row.get(0).map_err(db_err)?;
    let sid_s: String = row.get(1).map_err(db_err)?;
    let aid_s: String = row.get(2).map_err(db_err)?;
    let body: String = row.get(3).map_err(db_err)?;
    let mentions_json: String = row.get(4).map_err(db_err)?;
    let created_at_ms: i64 = row.get(5).map_err(db_err)?;
    let mentions: Vec<String> = serde_json::from_str(&mentions_json)
        .map_err(|e| KernelError::Storage(format!("invalid mentions_json: {e}")))?;
    Ok(SwarmPostView {
        seq: seq.max(0) as u64,
        swarm_id: SwarmId(parse_uuid(&sid_s, "swarm_id")?),
        agent_id: AgentId(parse_uuid(&aid_s, "agent_id")?),
        body,
        mentions,
        created_at_ms,
    })
}

impl ContextSwapStore for StateStore {
    fn save_page(&self, page: &VcmPage) -> Result<(), KernelError> {
        let conn = self.lock_conn()?;
        insert_page_row(&conn, page)?;
        enforce_sqlite_sidecar_0600(&self.db_path);
        Ok(())
    }

    fn mark_evicted(&self, page_id: PageId) -> Result<(), KernelError> {
        let conn = self.lock_conn()?;
        let changed = conn
            .execute(
                "UPDATE vcm_pages SET evicted = 1 WHERE page_id = ?1",
                params![page_id.to_string()],
            )
            .map_err(db_err)?;
        if changed == 0 {
            return Err(KernelError::PageNotFound(page_id));
        }
        Ok(())
    }

    fn touch_evicted(&self, page_id: PageId, turn: u64) -> Result<(), KernelError> {
        let conn = self.lock_conn()?;
        let changed = conn
            .execute(
                "UPDATE vcm_pages SET last_accessed_turn = ?1 WHERE page_id = ?2",
                params![turn as i64, page_id.to_string()],
            )
            .map_err(db_err)?;
        if changed == 0 {
            return Err(KernelError::PageNotFound(page_id));
        }
        Ok(())
    }

    fn load_evicted_page(
        &self,
        agent_id: AgentId,
        page_id: PageId,
    ) -> Result<Option<VcmPage>, KernelError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT page_id, agent_id, zone, seq, role, content,
                        tool_calls_json, tool_call_id, tool_group_id,
                        token_count, priority, last_accessed_turn, evicted, created_at_ms
                 FROM vcm_pages
                 WHERE page_id = ?1 AND agent_id = ?2 AND evicted = 1",
            )
            .map_err(db_err)?;
        stmt.query_row(params![page_id.to_string(), agent_id.to_string()], |row| {
            Ok(row_to_page(row))
        })
        .optional()
        .map_err(db_err)?
        .transpose()
    }

    fn update_agent_turn(
        &self,
        agent_id: AgentId,
        current_turn: u64,
        now_ms: i64,
    ) -> Result<(), KernelError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE agents SET current_turn = ?1, updated_at_ms = ?2 WHERE agent_id = ?3",
            params![current_turn as i64, now_ms, agent_id.to_string()],
        )
        .map_err(db_err)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_kernel::{Kernel, SpawnAgentParams};
    use tempfile::TempDir;

    #[test]
    fn spawn_roundtrip_and_zone2_rejected() {
        let dir = TempDir::new().unwrap();
        let store = StateStore::open(dir.path().join("state.db")).unwrap();

        let kernel = Kernel::new(vec![]);
        let prepared = kernel
            .prepare_spawn_agent(
                SpawnAgentParams {
                    name: "ele".into(),
                    role: AgentRole::Elephant,
                    parent_id: None,
                    system_prompt: "pinned".into(),
                    token_budget: 500,
                    max_context_tokens: 1024,
                    priority: 100,
                    initial_scopes: vec![CapabilityScope::Infer {
                        max_tokens_per_turn: 256,
                    }],
                    path_bounds: None,
                    ttl_secs: Some(3600),
                },
                1000,
            )
            .unwrap();
        let aid = prepared.agent.agent_id;
        store.persist_spawn(&prepared).unwrap();

        // Append Zone 1 page with tool_calls & tool_group_id
        let gid = Uuid::new_v4();
        let p = VcmPage {
            page_id: PageId::new(),
            agent_id: aid,
            zone: VcmZone::AppendOnlyHistory,
            seq: 1,
            role: MessageRole::Assistant,
            content: String::new(),
            tool_calls: Some(vec![ToolCallRequest {
                call_id: "c1".into(),
                name: "fs_read".into(),
                arguments: serde_json::json!({"rel_path": "a.txt"}),
            }]),
            tool_call_id: None,
            tool_group_id: Some(gid),
            token_count: 10,
            priority: 100,
            last_accessed_turn: 1,
            evicted: false,
            created_at_ms: 1001,
        };
        store.save_page(&p).unwrap();

        // Zone 2 must never be persisted.
        let z2 = VcmPage {
            page_id: PageId::new(),
            zone: VcmZone::EphemeralRecall,
            ..p.clone()
        };
        assert!(matches!(
            store.save_page(&z2),
            Err(KernelError::InvalidInput(_))
        ));

        // Load evicted only matches evicted=1 and correct owner.
        assert!(store.load_evicted_page(aid, p.page_id).unwrap().is_none());
        store.mark_evicted(p.page_id).unwrap();
        assert!(store
            .load_evicted_page(AgentId::new(), p.page_id)
            .unwrap()
            .is_none());
        store.touch_evicted(p.page_id, 7).unwrap();
        let loaded = store.load_evicted_page(aid, p.page_id).unwrap().unwrap();
        assert_eq!(loaded.last_accessed_turn, 7);
        assert_eq!(loaded.tool_group_id, Some(gid));
        assert_eq!(loaded.tool_calls.unwrap()[0].call_id, "c1");

        let (agents, caps, pages) = store.load_all().unwrap();
        assert_eq!(agents.len(), 1);
        assert_eq!(caps.len(), 1);
        assert_eq!(pages[&aid].len(), 2);
    }

    #[test]
    fn reconcile_on_startup_recovers_only_active_states() {
        let dir = TempDir::new().unwrap();
        let store = StateStore::open(dir.path().join("state.db")).unwrap();

        let mk = |name: &str, state: AgentState| AgentInfo {
            agent_id: AgentId::new(),
            name: name.into(),
            role: AgentRole::Elephant,
            parent_id: None,
            state,
            priority: 100,
            token_budget_total: 100,
            token_budget_used: 0,
            max_context_tokens: 1024,
            current_turn: 0,
            created_at_ms: 1,
            updated_at_ms: 1,
        };

        let a_ready = mk("ready", AgentState::Ready);
        let a_inf = mk("inf", AgentState::Inferring);
        let a_wait = mk("wait", AgentState::WaitingTool);
        let a_pause = mk("pause", AgentState::Paused);
        let a_term = mk("term", AgentState::Terminated);
        for a in [&a_ready, &a_inf, &a_wait, &a_pause, &a_term] {
            store.save_agent(a).unwrap();
        }

        let reconciled = store.reconcile_on_startup(9999).unwrap();
        assert_eq!(reconciled.len(), 2);
        assert!(reconciled.contains(&a_inf.agent_id));
        assert!(reconciled.contains(&a_wait.agent_id));

        let (agents, _, _) = store.load_all().unwrap();
        let by_id: HashMap<AgentId, AgentInfo> =
            agents.into_iter().map(|a| (a.agent_id, a)).collect();
        assert_eq!(by_id[&a_ready.agent_id].state, AgentState::Ready);
        assert_eq!(by_id[&a_inf.agent_id].state, AgentState::Interrupted);
        assert_eq!(by_id[&a_inf.agent_id].updated_at_ms, 9999);
        assert_eq!(by_id[&a_wait.agent_id].state, AgentState::Interrupted);
        assert_eq!(by_id[&a_pause.agent_id].state, AgentState::Paused);
        assert_eq!(by_id[&a_term.agent_id].state, AgentState::Terminated);
    }

    #[test]
    fn check_constraints_reject_invalid_values() {
        let dir = TempDir::new().unwrap();
        let store = StateStore::open(dir.path().join("state.db")).unwrap();
        let conn = store.lock_conn().unwrap();
        let res = conn.execute(
            "INSERT INTO agents (agent_id, name, role, state, priority, token_budget_total, token_budget_used, max_context_tokens, current_turn, created_at_ms, updated_at_ms)
             VALUES ('x', 'bad', 'InvalidRole', 'Ready', 1, 10, 0, 10, 0, 0, 0)",
            [],
        );
        assert!(res.is_err());
    }

    #[test]
    fn last_seen_ms_advances_monotonically_inside_write_txs() {
        let dir = TempDir::new().unwrap();
        let store = StateStore::open(dir.path().join("state.db")).unwrap();

        let kernel = Kernel::new(vec![]);
        let prepared = kernel
            .prepare_spawn_agent(
                SpawnAgentParams {
                    name: "clock-ele".into(),
                    role: AgentRole::Elephant,
                    parent_id: None,
                    system_prompt: "sys".into(),
                    token_budget: 500,
                    max_context_tokens: 1024,
                    priority: 100,
                    initial_scopes: vec![],
                    path_bounds: None,
                    ttl_secs: Some(3600),
                },
                1000,
            )
            .unwrap();
        let aid = prepared.agent.agent_id;
        store.persist_spawn(&prepared).unwrap();
        assert_eq!(store.load_last_seen_ms().unwrap(), Some(1000));

        // CapGrant advances last_seen_ms monotonically.
        let cap = CapabilityRecord {
            cap_id: CapId::new(),
            owner_agent_id: aid,
            parent_cap_id: None,
            scope: CapabilityScope::Infer {
                max_tokens_per_turn: 64,
            },
            expires_at_ms: 99_999,
            revoked: false,
            created_at_ms: 2500,
        };
        store.save_cap(&cap, 2500).unwrap();
        assert_eq!(store.load_last_seen_ms().unwrap(), Some(2500));

        // Older timestamp must never move last_seen_ms backwards.
        let older_cap = CapabilityRecord {
            cap_id: CapId::new(),
            created_at_ms: 1500,
            ..cap.clone()
        };
        store.save_cap(&older_cap, 1500).unwrap();
        assert_eq!(store.load_last_seen_ms().unwrap(), Some(2500));

        // VCM history append advances last_seen_ms.
        let p = VcmPage {
            page_id: PageId::new(),
            agent_id: aid,
            zone: VcmZone::AppendOnlyHistory,
            seq: 1,
            role: MessageRole::User,
            content: "hello".into(),
            tool_calls: None,
            tool_call_id: None,
            tool_group_id: None,
            token_count: 2,
            priority: 100,
            last_accessed_turn: 1,
            evicted: false,
            created_at_ms: 3000,
        };
        store.persist_history_append(&p, &[]).unwrap();
        assert_eq!(store.load_last_seen_ms().unwrap(), Some(3000));

        // CapRevoke advances last_seen_ms.
        store.mark_caps_revoked(&[cap.cap_id], 4200).unwrap();
        assert_eq!(store.load_last_seen_ms().unwrap(), Some(4200));

        // Agent state update advances last_seen_ms.
        store
            .update_agent_state(aid, AgentState::Paused, 5000)
            .unwrap();
        assert_eq!(store.load_last_seen_ms().unwrap(), Some(5000));
    }

    #[test]
    fn terminal_state_guard_prevents_resurrection() {
        let dir = TempDir::new().unwrap();
        let store = StateStore::open(dir.path().join("state.db")).unwrap();
        let kernel = Kernel::new(vec![]);
        let prepared = kernel
            .prepare_spawn_agent(
                SpawnAgentParams {
                    name: "ephemeral".into(),
                    role: AgentRole::Elephant,
                    parent_id: None,
                    system_prompt: "sys".into(),
                    token_budget: 500,
                    max_context_tokens: 1024,
                    priority: 100,
                    initial_scopes: vec![],
                    path_bounds: None,
                    ttl_secs: Some(3600),
                },
                1000,
            )
            .unwrap();
        let aid = prepared.agent.agent_id;
        store.persist_spawn(&prepared).unwrap();
        store
            .update_agent_state(aid, AgentState::Terminated, 1001)
            .unwrap();
        store
            .update_agent_state(aid, AgentState::Ready, 1002)
            .unwrap();
        store
            .update_agent_budget_and_state(aid, 50, AgentState::Ready, 1003)
            .unwrap();
        let (agents, _, _) = store.load_all().unwrap();
        let a = agents.iter().find(|a| a.agent_id == aid).unwrap();
        assert_eq!(a.state, AgentState::Terminated);
        assert_eq!(a.token_budget_used, 0);
    }
}
