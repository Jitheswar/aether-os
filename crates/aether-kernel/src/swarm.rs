use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use aether_proto::{AgentId, SwarmId, SwarmInfo, SwarmMemberInfo, SwarmPostView, SwarmState};
use tokio::sync::Notify;

use crate::KernelError;

pub const MAX_SWARMS: usize = 64;
pub const DEFAULT_MAX_SWARM_MEMBERS: u32 = 16;
pub const MAX_SWARM_MEMBERS: u32 = 32;
pub const DEFAULT_MAX_SWARM_POSTS: u32 = 1000;
pub const MAX_SWARM_POSTS: u32 = 10_000;
pub const MAX_SWARM_POST_BYTES: usize = 16_384;
pub const MAX_SWARM_NAME_LEN: usize = 128;
pub const MAX_SWARM_ROLE_LABEL_LEN: usize = 64;
pub const DEFAULT_SWARM_READ_LIMIT: usize = 50;
pub const MAX_SWARM_READ_LIMIT: usize = 200;
pub const DEFAULT_RECENT_POSTS: usize = 20;
pub const MAX_SWARM_MENTIONS: usize = 32;
pub const MAX_SWARM_MENTION_LEN: usize = 64;

/// Metadata-only entry for an active swarm. Post bodies live exclusively in `state.db`
/// (`swarm_posts` indexed by `(swarm_id, seq)`) to bound daemon memory.
struct SwarmEntry {
    info: SwarmInfo,
    members: HashMap<AgentId, SwarmMemberInfo>,
    notify: Arc<Notify>,
}

/// Passive bounded `@mention` extraction: matches `@<token>` where `<token>` is
/// `[A-Za-z0-9_-]{1,64}` and is not immediately preceded by `[A-Za-z0-9]` (skips emails).
/// Merges with optional caller-supplied mentions, preserving first-seen order and capping
/// at `MAX_SWARM_MENTIONS`.
pub fn merge_and_extract_mentions(
    body: &str,
    explicit: Option<&[String]>,
) -> Result<Vec<String>, KernelError> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    if let Some(items) = explicit {
        for raw in items {
            let token = raw.trim().trim_start_matches('@');
            if token.is_empty() || token.len() > MAX_SWARM_MENTION_LEN {
                return Err(KernelError::InvalidInput(format!(
                    "mention must be 1..={MAX_SWARM_MENTION_LEN} bytes"
                )));
            }
            if !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Err(KernelError::InvalidInput(format!(
                    "mention contains invalid characters: '{token}'"
                )));
            }
            if seen.insert(token.to_string()) && out.len() < MAX_SWARM_MENTIONS {
                out.push(token.to_string());
            }
        }
    }

    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() && out.len() < MAX_SWARM_MENTIONS {
        if bytes[i] == b'@' {
            let prev_alnum = i > 0 && bytes[i - 1].is_ascii_alphanumeric();
            if !prev_alnum {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || bytes[end] == b'_'
                        || bytes[end] == b'-')
                {
                    end += 1;
                }
                let len = end - start;
                if (1..=MAX_SWARM_MENTION_LEN).contains(&len) {
                    let token = &body[start..end];
                    if seen.insert(token.to_string()) {
                        out.push(token.to_string());
                    }
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }

    Ok(out)
}

/// Validates swarm name, member cap, and post cap for `SwarmCreate`.
pub fn validate_swarm_create_params(
    name: &str,
    max_members: Option<u32>,
    max_posts: Option<u32>,
) -> Result<(String, u32, u32), KernelError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_SWARM_NAME_LEN {
        return Err(KernelError::InvalidInput(format!(
            "swarm name must be 1..={MAX_SWARM_NAME_LEN} bytes"
        )));
    }
    let members = max_members.unwrap_or(DEFAULT_MAX_SWARM_MEMBERS);
    if members == 0 || members > MAX_SWARM_MEMBERS {
        return Err(KernelError::InvalidInput(format!(
            "max_members must be within 1..={MAX_SWARM_MEMBERS}, got {members}"
        )));
    }
    let posts = max_posts.unwrap_or(DEFAULT_MAX_SWARM_POSTS);
    if posts == 0 || posts > MAX_SWARM_POSTS {
        return Err(KernelError::InvalidInput(format!(
            "max_posts must be within 1..={MAX_SWARM_POSTS}, got {posts}"
        )));
    }
    Ok((trimmed.to_string(), members, posts))
}

/// Validates a swarm member role label.
pub fn validate_role_label(label: Option<&str>, default: &str) -> Result<String, KernelError> {
    let val = label.unwrap_or(default).trim();
    if val.is_empty() || val.len() > MAX_SWARM_ROLE_LABEL_LEN {
        return Err(KernelError::InvalidInput(format!(
            "role_label must be 1..={MAX_SWARM_ROLE_LABEL_LEN} bytes"
        )));
    }
    Ok(val.to_string())
}

/// Metadata-only in-memory swarm registry with per-swarm `Arc<Notify>` handles.
#[derive(Default)]
pub struct SwarmManager {
    active: HashMap<SwarmId, SwarmEntry>,
}

impl SwarmManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn active_swarm_count(&self) -> usize {
        self.active.len()
    }

    pub fn get(&self, swarm_id: SwarmId) -> Option<&SwarmInfo> {
        self.active.get(&swarm_id).map(|e| &e.info)
    }

    pub fn list_active(&self) -> Vec<SwarmInfo> {
        let mut out: Vec<SwarmInfo> = self.active.values().map(|e| e.info.clone()).collect();
        out.sort_by_key(|s| (s.created_at_ms, s.swarm_id));
        out
    }

    pub fn members_of(&self, swarm_id: SwarmId) -> Vec<SwarmMemberInfo> {
        let Some(entry) = self.active.get(&swarm_id) else {
            return Vec::new();
        };
        let mut out: Vec<SwarmMemberInfo> = entry.members.values().cloned().collect();
        out.sort_by_key(|m| (m.joined_at_ms, m.agent_id));
        out
    }

    pub fn is_active_member(&self, swarm_id: SwarmId, agent_id: AgentId) -> bool {
        self.active
            .get(&swarm_id)
            .and_then(|e| e.members.get(&agent_id))
            .is_some_and(|m| m.active)
    }

    pub fn notify_handle(&self, swarm_id: SwarmId) -> Option<Arc<Notify>> {
        self.active.get(&swarm_id).map(|e| e.notify.clone())
    }

    /// Validates creation of a new active swarm without mutating state.
    pub fn prepare_create(
        &self,
        name: &str,
        coordinator_id: AgentId,
        max_members: Option<u32>,
        max_posts: Option<u32>,
        now_ms: i64,
    ) -> Result<(SwarmInfo, SwarmMemberInfo), KernelError> {
        if self.active.len() >= MAX_SWARMS {
            return Err(KernelError::MaxSwarmsReached(MAX_SWARMS));
        }
        let (clean_name, mm, mp) = validate_swarm_create_params(name, max_members, max_posts)?;
        let swarm_id = SwarmId::new();
        let info = SwarmInfo {
            swarm_id,
            name: clean_name,
            coordinator_id,
            state: SwarmState::Active,
            max_members: mm,
            max_posts: mp,
            post_count: 0,
            member_count: 1,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
        };
        let member = SwarmMemberInfo {
            swarm_id,
            agent_id: coordinator_id,
            role_label: "coordinator".to_string(),
            active: true,
            joined_at_ms: now_ms,
        };
        Ok((info, member))
    }

    pub fn commit_create(&mut self, info: SwarmInfo, coordinator_member: SwarmMemberInfo) {
        let sid = info.swarm_id;
        let mut members = HashMap::new();
        members.insert(coordinator_member.agent_id, coordinator_member);
        self.active.insert(
            sid,
            SwarmEntry {
                info,
                members,
                notify: Arc::new(Notify::new()),
            },
        );
    }

    /// Validates joining (or rejoining/updating role_label of) a member on an active swarm.
    pub fn prepare_join(
        &self,
        swarm_id: SwarmId,
        agent_id: AgentId,
        role_label: Option<&str>,
        now_ms: i64,
    ) -> Result<SwarmMemberInfo, KernelError> {
        let entry = self
            .active
            .get(&swarm_id)
            .ok_or(KernelError::SwarmNotFound(swarm_id))?;
        if entry.info.state != SwarmState::Active {
            return Err(KernelError::SwarmClosed(swarm_id));
        }
        let label = validate_role_label(role_label, "member")?;
        let already_active = entry.members.get(&agent_id).is_some_and(|m| m.active);
        if !already_active && entry.info.member_count >= entry.info.max_members {
            return Err(KernelError::MaxSwarmMembersReached {
                swarm_id,
                max_members: entry.info.max_members,
            });
        }
        Ok(SwarmMemberInfo {
            swarm_id,
            agent_id,
            role_label: label,
            active: true,
            joined_at_ms: now_ms,
        })
    }

    pub fn commit_join(&mut self, member: SwarmMemberInfo, now_ms: i64) -> Option<SwarmInfo> {
        let entry = self.active.get_mut(&member.swarm_id)?;
        entry.members.insert(member.agent_id, member);
        entry.info.member_count = entry.members.values().filter(|m| m.active).count() as u32;
        entry.info.updated_at_ms = now_ms;
        Some(entry.info.clone())
    }

    pub fn commit_leave(
        &mut self,
        swarm_id: SwarmId,
        agent_id: AgentId,
        now_ms: i64,
    ) -> Option<SwarmInfo> {
        let entry = self.active.get_mut(&swarm_id)?;
        if let Some(m) = entry.members.get_mut(&agent_id) {
            m.active = false;
        }
        entry.info.member_count = entry.members.values().filter(|m| m.active).count() as u32;
        entry.info.updated_at_ms = now_ms;
        Some(entry.info.clone())
    }

    /// Validates a new post and allocates its planned `SwarmPostView` (`seq = post_count + 1`).
    pub fn prepare_post(
        &self,
        swarm_id: SwarmId,
        agent_id: AgentId,
        body: &str,
        explicit_mentions: Option<&[String]>,
        now_ms: i64,
    ) -> Result<SwarmPostView, KernelError> {
        let entry = self
            .active
            .get(&swarm_id)
            .ok_or(KernelError::SwarmNotFound(swarm_id))?;
        if entry.info.state != SwarmState::Active {
            return Err(KernelError::SwarmClosed(swarm_id));
        }
        if !entry.members.get(&agent_id).is_some_and(|m| m.active) {
            return Err(KernelError::CapabilityDenied(format!(
                "agent {agent_id} is not an active member of swarm {swarm_id}"
            )));
        }
        if body.is_empty() || body.len() > MAX_SWARM_POST_BYTES {
            return Err(KernelError::InvalidInput(format!(
                "swarm post body must be 1..={MAX_SWARM_POST_BYTES} bytes"
            )));
        }
        if entry.info.post_count >= u64::from(entry.info.max_posts) {
            return Err(KernelError::MaxSwarmPostsReached {
                swarm_id,
                max_posts: entry.info.max_posts,
            });
        }
        let mentions = merge_and_extract_mentions(body, explicit_mentions)?;
        let seq = entry.info.post_count.saturating_add(1);
        Ok(SwarmPostView {
            seq,
            swarm_id,
            agent_id,
            body: body.to_string(),
            mentions,
            created_at_ms: now_ms,
        })
    }

    /// Commits a persisted post sequence counter and wakes all waiting `SwarmRead` callers.
    pub fn commit_post(&mut self, swarm_id: SwarmId, seq: u64, now_ms: i64) {
        if let Some(entry) = self.active.get_mut(&swarm_id) {
            if seq > entry.info.post_count {
                entry.info.post_count = seq;
            }
            entry.info.updated_at_ms = now_ms;
            entry.notify.notify_waiters();
        }
    }

    /// Closes an active swarm in memory, wakes all waiting readers, and removes it from
    /// the active registry (historical data remains queryable in `state.db`).
    pub fn commit_close(&mut self, swarm_id: SwarmId, now_ms: i64) -> Option<SwarmInfo> {
        let mut entry = self.active.remove(&swarm_id)?;
        entry.info.state = SwarmState::Closed;
        entry.info.updated_at_ms = now_ms;
        entry.notify.notify_waiters();
        Some(entry.info)
    }

    /// Marks terminated agents inactive across all active swarms.
    pub fn remove_agents_from_all_swarms(&mut self, agent_ids: &[AgentId], now_ms: i64) {
        if agent_ids.is_empty() {
            return;
        }
        for entry in self.active.values_mut() {
            let mut changed = false;
            for aid in agent_ids {
                if let Some(m) = entry.members.get_mut(aid) {
                    if m.active {
                        m.active = false;
                        changed = true;
                    }
                }
            }
            if changed {
                entry.info.member_count =
                    entry.members.values().filter(|m| m.active).count() as u32;
                entry.info.updated_at_ms = now_ms;
            }
        }
    }

    /// Removes pruned agent records from every active swarm and recomputes `member_count`.
    pub fn prune_agents(&mut self, agent_ids: &[AgentId]) -> usize {
        if agent_ids.is_empty() {
            return 0;
        }
        let prune_set: HashSet<AgentId> = agent_ids.iter().copied().collect();
        let mut removed = 0usize;
        for entry in self.active.values_mut() {
            let before = entry.members.len();
            entry.members.retain(|aid, _| !prune_set.contains(aid));
            let delta = before - entry.members.len();
            if delta > 0 {
                removed += delta;
                entry.info.member_count =
                    entry.members.values().filter(|m| m.active).count() as u32;
            }
        }
        removed
    }

    /// Restores active swarms and their member records on daemon boot.
    pub fn restore_active(&mut self, swarms: Vec<(SwarmInfo, Vec<SwarmMemberInfo>)>) {
        self.active.clear();
        for (mut info, member_list) in swarms {
            if info.state != SwarmState::Active {
                continue;
            }
            let sid = info.swarm_id;
            let mut members = HashMap::new();
            for m in member_list {
                members.insert(m.agent_id, m);
            }
            info.member_count = members.values().filter(|m| m.active).count() as u32;
            self.active.insert(
                sid,
                SwarmEntry {
                    info,
                    members,
                    notify: Arc::new(Notify::new()),
                },
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mention_extraction_skips_emails_and_deduplicates() {
        let m = merge_and_extract_mentions(
            "Ping @alice and @bob-1, not user@example.com, repeat @alice and @charlie_2!",
            Some(&["@delta".into(), "alice".into()]),
        )
        .unwrap();
        assert_eq!(m, vec!["delta", "alice", "bob-1", "charlie_2"]);
    }

    #[test]
    fn swarm_lifecycle_bounds_and_notify() {
        let mut mgr = SwarmManager::new();
        let coord = AgentId::new();
        let worker = AgentId::new();
        let (info, cm) = mgr
            .prepare_create("test", coord, Some(2), Some(1), 100)
            .unwrap();
        let sid = info.swarm_id;
        mgr.commit_create(info, cm);
        assert_eq!(mgr.active_swarm_count(), 1);

        let wm = mgr.prepare_join(sid, worker, Some("worker"), 101).unwrap();
        mgr.commit_join(wm, 101);
        assert!(mgr.prepare_join(sid, AgentId::new(), None, 102).is_err());

        let post = mgr
            .prepare_post(sid, worker, "hi @coord", None, 103)
            .unwrap();
        assert_eq!(post.seq, 1);
        mgr.commit_post(sid, post.seq, 103);
        assert!(mgr
            .prepare_post(sid, worker, "overflow", None, 104)
            .is_err());

        mgr.remove_agents_from_all_swarms(&[worker], 105);
        assert!(!mgr.is_active_member(sid, worker));

        assert_eq!(mgr.prune_agents(&[worker]), 1);
        assert!(mgr.members_of(sid).iter().all(|m| m.agent_id != worker));
        assert_eq!(mgr.get(sid).unwrap().member_count, 1);

        let closed = mgr.commit_close(sid, 106).unwrap();
        assert_eq!(closed.state, SwarmState::Closed);
        assert_eq!(mgr.active_swarm_count(), 0);
    }
}
