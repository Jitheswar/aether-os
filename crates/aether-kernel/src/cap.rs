use crate::KernelError;
use aether_proto::{AgentId, CapId, CapabilityRecord, CapabilityScope};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Component, Path, PathBuf};
use tokio_util::sync::CancellationToken;

pub const DEFAULT_TTL_SECS: u64 = 3600;
pub const MAX_TTL_SECS: u64 = 2_592_000;

/// A candidate capability derived from an active parent capability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedCapability {
    pub parent_cap_id: CapId,
    pub scope: CapabilityScope,
    pub expires_at_ms: i64,
}

/// Goldfish agents may only hold read-only inspection and inference capabilities.
pub fn is_goldfish_allowed_scope(scope: &CapabilityScope) -> bool {
    matches!(
        scope,
        CapabilityScope::FsRead { .. }
            | CapabilityScope::SemFsQuery { .. }
            | CapabilityScope::Infer { .. }
    )
}

/// Validates capability TTL seconds against `1..=MAX_TTL_SECS`.
pub fn validate_ttl_secs(ttl_secs: u64) -> Result<u64, KernelError> {
    if ttl_secs == 0 || ttl_secs > MAX_TTL_SECS {
        return Err(KernelError::InvalidInput(format!(
            "ttl_secs must be within 1..={MAX_TTL_SECS}, got {ttl_secs}"
        )));
    }
    Ok(ttl_secs)
}

/// Validates that a path is absolute, contains no `..` traversal components, and has no NUL bytes.
pub fn validate_abs_path(path: &Path, label: &str) -> Result<(), KernelError> {
    if path.as_os_str().is_empty() {
        return Err(KernelError::InvalidInput(format!(
            "{label} cannot be empty"
        )));
    }
    if path.to_string_lossy().contains('\0') {
        return Err(KernelError::InvalidInput(format!(
            "{label} contains NUL byte"
        )));
    }
    if !path.is_absolute() {
        return Err(KernelError::InvalidInput(format!(
            "{label} must be an absolute path: {}",
            path.display()
        )));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(KernelError::InvalidInput(format!(
                "{label} must not contain '..': {}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Returns all directory paths carried by a `CapabilityScope` for protected-path checking.
pub fn scope_dir_paths(scope: &CapabilityScope) -> Vec<&Path> {
    match scope {
        CapabilityScope::FsRead { root } | CapabilityScope::FsWrite { root } => {
            vec![root.as_path()]
        }
        CapabilityScope::Exec {
            workdir,
            ro_binds,
            rw_binds,
            ..
        } => {
            let mut paths = Vec::with_capacity(1 + ro_binds.len() + rw_binds.len());
            paths.push(workdir.as_path());
            paths.extend(ro_binds.iter().map(PathBuf::as_path));
            paths.extend(rw_binds.iter().map(PathBuf::as_path));
            paths
        }
        CapabilityScope::SemFsQuery { path_prefix } => vec![path_prefix.as_path()],
        CapabilityScope::Infer { .. } => vec![],
    }
}

/// Validates structural invariants of a `CapabilityScope` (no filesystem I/O).
pub fn validate_scope_structure(scope: &CapabilityScope) -> Result<(), KernelError> {
    match scope {
        CapabilityScope::FsRead { root } => validate_abs_path(root, "FsRead.root"),
        CapabilityScope::FsWrite { root } => validate_abs_path(root, "FsWrite.root"),
        CapabilityScope::SemFsQuery { path_prefix } => {
            validate_abs_path(path_prefix, "SemFsQuery.path_prefix")
        }
        CapabilityScope::Infer {
            max_tokens_per_turn,
        } => {
            if *max_tokens_per_turn == 0 {
                return Err(KernelError::InvalidInput(
                    "Infer.max_tokens_per_turn must be greater than 0".to_string(),
                ));
            }
            Ok(())
        }
        CapabilityScope::Exec {
            allowed_bins,
            workdir,
            ro_binds,
            rw_binds,
        } => {
            validate_abs_path(workdir, "Exec.workdir")?;
            for r in ro_binds {
                validate_abs_path(r, "Exec.ro_binds")?;
            }
            for w in rw_binds {
                validate_abs_path(w, "Exec.rw_binds")?;
            }
            for bin in allowed_bins {
                validate_abs_path(bin, "Exec.allowed_bins")?;
                if rw_binds.iter().any(|rw| bin.starts_with(rw)) {
                    return Err(KernelError::SandboxDenied(format!(
                        "Exec allowed_bin {} must not reside inside rw_binds",
                        bin.display()
                    )));
                }
            }
            if !ro_binds
                .iter()
                .chain(rw_binds.iter())
                .any(|b| workdir.starts_with(b))
            {
                return Err(KernelError::InvalidInput(format!(
                    "Exec.workdir {} must start with at least one path in ro_binds or rw_binds",
                    workdir.display()
                )));
            }
            Ok(())
        }
    }
}

/// Checks monotonic capability attenuation (`child ⊆ parent`) using component-boundary `Path::starts_with`.
pub fn scope_is_subset(child: &CapabilityScope, parent: &CapabilityScope) -> bool {
    match (child, parent) {
        (CapabilityScope::FsRead { root: c }, CapabilityScope::FsRead { root: p }) => {
            c.starts_with(p)
        }
        (CapabilityScope::FsWrite { root: c }, CapabilityScope::FsWrite { root: p }) => {
            c.starts_with(p)
        }
        (
            CapabilityScope::Exec {
                allowed_bins: cb,
                workdir: cw,
                ro_binds: cro,
                rw_binds: crw,
            },
            CapabilityScope::Exec {
                allowed_bins: pb,
                workdir: pw,
                ro_binds: pro,
                rw_binds: prw,
            },
        ) => {
            cb.iter().all(|b| pb.contains(b))
                && cw.starts_with(pw)
                && cro
                    .iter()
                    .all(|r| pro.iter().chain(prw.iter()).any(|p| r.starts_with(p)))
                && crw.iter().all(|w| prw.iter().any(|p| w.starts_with(p)))
        }
        (
            CapabilityScope::SemFsQuery { path_prefix: c },
            CapabilityScope::SemFsQuery { path_prefix: p },
        ) => c.starts_with(p),
        (
            CapabilityScope::Infer {
                max_tokens_per_turn: c,
            },
            CapabilityScope::Infer {
                max_tokens_per_turn: p,
            },
        ) => c <= p,
        _ => false,
    }
}

/// Returns true if a scope satisfies optional `path_bounds` (path scopes must start with at least one bound).
pub fn scope_matches_path_bounds(scope: &CapabilityScope, path_bounds: &[PathBuf]) -> bool {
    match scope {
        CapabilityScope::FsRead { root } | CapabilityScope::FsWrite { root } => {
            path_bounds.iter().any(|b| root.starts_with(b))
        }
        CapabilityScope::SemFsQuery { path_prefix } => {
            path_bounds.iter().any(|b| path_prefix.starts_with(b))
        }
        CapabilityScope::Exec {
            workdir,
            ro_binds,
            rw_binds,
            ..
        } => {
            path_bounds.iter().any(|b| workdir.starts_with(b))
                && ro_binds
                    .iter()
                    .all(|p| path_bounds.iter().any(|b| p.starts_with(b)))
                && rw_binds
                    .iter()
                    .all(|p| path_bounds.iter().any(|b| p.starts_with(b)))
        }
        CapabilityScope::Infer { .. } => true,
    }
}

/// Derives read-only Goldfish capabilities from a parent's capability set.
///
/// Strips `FsWrite`/`Exec`, skips revoked or expired caps, intersects path scopes
/// with `path_bounds` when provided, clamps expiration to `now_ms + ttl_ms`, and
/// deduplicates identical scopes (retaining the latest expiration within bounds).
pub fn attenuate_goldfish_readonly(
    parent_caps: &[CapabilityRecord],
    path_bounds: Option<&[PathBuf]>,
    ttl_ms: i64,
    now_ms: i64,
) -> Vec<DerivedCapability> {
    let mut ordered: Vec<&CapabilityRecord> = parent_caps
        .iter()
        .filter(|cap| !cap.revoked && now_ms < cap.expires_at_ms)
        .filter(|cap| is_goldfish_allowed_scope(&cap.scope))
        .collect();
    ordered.sort_by_key(|cap| (cap.created_at_ms, cap.cap_id));

    let ttl_deadline = now_ms.saturating_add(ttl_ms);
    let mut out: Vec<DerivedCapability> = Vec::new();

    let mut push_dedup = |parent_cap_id: CapId, scope: CapabilityScope, expires_at_ms: i64| {
        if expires_at_ms <= now_ms {
            return;
        }
        if let Some(existing) = out.iter_mut().find(|d| d.scope == scope) {
            if expires_at_ms > existing.expires_at_ms {
                existing.parent_cap_id = parent_cap_id;
                existing.expires_at_ms = expires_at_ms;
            }
        } else {
            out.push(DerivedCapability {
                parent_cap_id,
                scope,
                expires_at_ms,
            });
        }
    };

    for cap in ordered {
        let expires_at_ms = cap.expires_at_ms.min(ttl_deadline);
        match (&cap.scope, path_bounds) {
            (CapabilityScope::FsRead { root }, Some(bounds)) => {
                for bound in bounds {
                    if let Some(narrowed) = intersect_paths(root, bound) {
                        push_dedup(
                            cap.cap_id,
                            CapabilityScope::FsRead { root: narrowed },
                            expires_at_ms,
                        );
                    }
                }
            }
            (CapabilityScope::SemFsQuery { path_prefix }, Some(bounds)) => {
                for bound in bounds {
                    if let Some(narrowed) = intersect_paths(path_prefix, bound) {
                        push_dedup(
                            cap.cap_id,
                            CapabilityScope::SemFsQuery {
                                path_prefix: narrowed,
                            },
                            expires_at_ms,
                        );
                    }
                }
            }
            _ => push_dedup(cap.cap_id, cap.scope.clone(), expires_at_ms),
        }
    }

    out
}

fn intersect_paths(a: &Path, b: &Path) -> Option<PathBuf> {
    if b.starts_with(a) {
        Some(b.to_path_buf())
    } else if a.starts_with(b) {
        Some(a.to_path_buf())
    } else {
        None
    }
}

/// Kernel capability table tracking ownership, attenuation lineage, and per-`CapId` cancellation tokens.
#[derive(Default)]
pub struct CapabilityTable {
    caps: HashMap<CapId, CapabilityRecord>,
    children: HashMap<CapId, Vec<CapId>>,
    tokens: HashMap<CapId, CancellationToken>,
}

impl CapabilityTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a capability and creates its child `CancellationToken` derived from `owner_token`.
    pub fn insert(
        &mut self,
        record: CapabilityRecord,
        owner_token: &CancellationToken,
    ) -> CancellationToken {
        let cap_id = record.cap_id;
        let token = owner_token.child_token();
        if record.revoked {
            token.cancel();
        }
        if let Some(parent_id) = record.parent_cap_id {
            let list = self.children.entry(parent_id).or_default();
            if !list.contains(&cap_id) {
                list.push(cap_id);
            }
        }
        self.tokens.insert(cap_id, token.clone());
        self.caps.insert(cap_id, record);
        token
    }

    pub fn get(&self, cap_id: CapId) -> Option<&CapabilityRecord> {
        self.caps.get(&cap_id)
    }

    /// Returns the capability only if it exists, is not revoked, and has not expired.
    pub fn get_active(&self, cap_id: CapId, now_ms: i64) -> Result<&CapabilityRecord, KernelError> {
        let record = self
            .caps
            .get(&cap_id)
            .ok_or(KernelError::CapNotFound(cap_id))?;
        if record.revoked {
            return Err(KernelError::CapabilityRevoked(cap_id));
        }
        if now_ms >= record.expires_at_ms {
            return Err(KernelError::CapabilityExpired(cap_id));
        }
        Ok(record)
    }

    pub fn token_for(&self, cap_id: CapId) -> Option<CancellationToken> {
        self.tokens.get(&cap_id).cloned()
    }

    pub fn list_all(&self) -> Vec<CapabilityRecord> {
        let mut records: Vec<CapabilityRecord> = self.caps.values().cloned().collect();
        records.sort_by_key(|r| (r.created_at_ms, r.cap_id));
        records
    }

    pub fn list_for_agent(&self, agent_id: AgentId) -> Vec<CapabilityRecord> {
        let mut records: Vec<CapabilityRecord> = self
            .caps
            .values()
            .filter(|r| r.owner_agent_id == agent_id)
            .cloned()
            .collect();
        records.sort_by_key(|r| (r.created_at_ms, r.cap_id));
        records
    }

    pub fn active_for_agent(&self, agent_id: AgentId, now_ms: i64) -> Vec<&CapabilityRecord> {
        let mut records: Vec<&CapabilityRecord> = self
            .caps
            .values()
            .filter(|r| r.owner_agent_id == agent_id && !r.revoked && now_ms < r.expires_at_ms)
            .collect();
        records.sort_by_key(|r| (r.created_at_ms, r.cap_id));
        records
    }

    /// BFS parent->child cascading revocation. Marks all reachable caps revoked and cancels their tokens.
    /// Returns the IDs that transitioned from unrevoked to revoked.
    pub fn revoke_cascade(&mut self, root_cap_id: CapId) -> Result<Vec<CapId>, KernelError> {
        if !self.caps.contains_key(&root_cap_id) {
            return Err(KernelError::CapNotFound(root_cap_id));
        }

        let mut queue = VecDeque::new();
        let mut visited = HashSet::new();
        let mut newly_revoked = Vec::new();

        queue.push_back(root_cap_id);
        visited.insert(root_cap_id);

        while let Some(current_id) = queue.pop_front() {
            if let Some(record) = self.caps.get_mut(&current_id) {
                if !record.revoked {
                    record.revoked = true;
                    newly_revoked.push(current_id);
                }
            }
            if let Some(token) = self.tokens.get(&current_id) {
                token.cancel();
            }
            if let Some(children) = self.children.get(&current_id) {
                for &child_id in children {
                    if visited.insert(child_id) {
                        queue.push_back(child_id);
                    }
                }
            }
        }

        Ok(newly_revoked)
    }

    /// Revokes all capabilities owned by any of the specified agents, cascading to descendants.
    pub fn revoke_all_for_agents(&mut self, agent_ids: &[AgentId]) -> Vec<CapId> {
        let owner_set: HashSet<AgentId> = agent_ids.iter().copied().collect();
        let seeds: Vec<CapId> = self
            .caps
            .values()
            .filter(|c| owner_set.contains(&c.owner_agent_id))
            .map(|c| c.cap_id)
            .collect();

        let mut seen = HashSet::new();
        let mut revoked = Vec::new();
        for seed in seeds {
            if let Ok(ids) = self.revoke_cascade(seed) {
                for id in ids {
                    if seen.insert(id) {
                        revoked.push(id);
                    }
                }
            }
        }
        revoked
    }

    /// Deterministically resolves an LLM tool invocation to an authorizing active `CapId`
    /// held by `agent_id` without exposing raw capability handles to prompts.
    pub fn resolve_tool_cap(
        &self,
        agent_id: AgentId,
        tool_name: &str,
        args: &serde_json::Value,
        now_ms: i64,
    ) -> Result<CapId, KernelError> {
        let active = self.active_for_agent(agent_id, now_ms);
        match tool_name {
            "fs_read" | "fs_write" => {
                let is_read = tool_name == "fs_read";
                let matching: Vec<(CapId, &Path)> = active
                    .iter()
                    .filter_map(|cap| match (&cap.scope, is_read) {
                        (CapabilityScope::FsRead { root }, true) => {
                            Some((cap.cap_id, root.as_path()))
                        }
                        (CapabilityScope::FsWrite { root }, false) => {
                            Some((cap.cap_id, root.as_path()))
                        }
                        _ => None,
                    })
                    .collect();

                if matching.is_empty() {
                    return Err(KernelError::CapabilityDenied(format!(
                        "agent {agent_id} holds no active {tool_name} capability"
                    )));
                }

                if let Some(root_str) = args.get("root").and_then(|v| v.as_str()) {
                    let target = Path::new(root_str);
                    if !target.is_absolute()
                        || target
                            .components()
                            .any(|c| matches!(c, Component::ParentDir))
                    {
                        return Err(KernelError::CapabilityDenied(format!(
                            "invalid {tool_name} root argument: {root_str}"
                        )));
                    }
                    return matching
                        .into_iter()
                        .filter(|(_, cap_root)| target.starts_with(cap_root))
                        .max_by_key(|(_, cap_root)| cap_root.components().count())
                        .map(|(id, _)| id)
                        .ok_or_else(|| {
                            KernelError::CapabilityDenied(format!(
                                "no active {tool_name} capability covers root {root_str}"
                            ))
                        });
                }

                if let Some(rel) = args.get("rel_path").and_then(|v| v.as_str()) {
                    let p = Path::new(rel);
                    if p.is_absolute() {
                        return matching
                            .into_iter()
                            .filter(|(_, cap_root)| p.starts_with(cap_root))
                            .max_by_key(|(_, cap_root)| cap_root.components().count())
                            .map(|(id, _)| id)
                            .ok_or_else(|| {
                                KernelError::CapabilityDenied(format!(
                                    "no active {tool_name} capability covers path {rel}"
                                ))
                            });
                    }
                }

                if matching.len() == 1 {
                    Ok(matching[0].0)
                } else {
                    Err(KernelError::CapabilityDenied(format!(
                        "ambiguous {tool_name} target: agent holds multiple active capabilities; specify 'root'"
                    )))
                }
            }
            "exec" => {
                let bin_str = args.get("bin").and_then(|v| v.as_str()).ok_or_else(|| {
                    KernelError::CapabilityDenied("exec tool call missing 'bin' string".to_string())
                })?;
                let bin_path = Path::new(bin_str);
                let workdir_arg = args.get("workdir").and_then(|v| v.as_str()).map(Path::new);

                active
                    .iter()
                    .find_map(|cap| match &cap.scope {
                        CapabilityScope::Exec {
                            allowed_bins,
                            workdir,
                            ..
                        } => {
                            let bin_ok = allowed_bins.iter().any(|b| b.as_path() == bin_path);
                            let wd_ok = workdir_arg.is_none_or(|w| w.starts_with(workdir));
                            if bin_ok && wd_ok {
                                Some(cap.cap_id)
                            } else {
                                None
                            }
                        }
                        _ => None,
                    })
                    .ok_or_else(|| {
                        KernelError::CapabilityDenied(format!(
                            "no active Exec capability allows bin '{bin_str}'"
                        ))
                    })
            }
            "semfs_query" => {
                let has_fs_read = active
                    .iter()
                    .any(|cap| matches!(cap.scope, CapabilityScope::FsRead { .. }));
                if !has_fs_read {
                    return Err(KernelError::CapabilityDenied(format!(
                        "agent {agent_id} requires an active FsRead capability for semfs_query"
                    )));
                }
                active
                    .iter()
                    .find_map(|cap| match cap.scope {
                        CapabilityScope::SemFsQuery { .. } => Some(cap.cap_id),
                        _ => None,
                    })
                    .ok_or_else(|| {
                        KernelError::CapabilityDenied(format!(
                            "agent {agent_id} holds no active SemFsQuery capability"
                        ))
                    })
            }
            _ => Err(KernelError::CapabilityDenied(format!(
                "unknown tool '{tool_name}'"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_cap(
        owner: AgentId,
        parent: Option<CapId>,
        scope: CapabilityScope,
        expires_at_ms: i64,
        created_at_ms: i64,
    ) -> CapabilityRecord {
        CapabilityRecord {
            cap_id: CapId::new(),
            owner_agent_id: owner,
            parent_cap_id: parent,
            scope,
            expires_at_ms,
            revoked: false,
            created_at_ms,
        }
    }

    #[test]
    fn subset_attenuation_component_boundary() {
        let p = CapabilityScope::FsRead {
            root: PathBuf::from("/tmp/a"),
        };
        assert!(scope_is_subset(
            &CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/a")
            },
            &p
        ));
        assert!(scope_is_subset(
            &CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/a/sub")
            },
            &p
        ));
        assert!(!scope_is_subset(
            &CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/ab")
            },
            &p
        ));
        assert!(!scope_is_subset(
            &CapabilityScope::FsWrite {
                root: PathBuf::from("/tmp/a")
            },
            &p
        ));

        let exec_p = CapabilityScope::Exec {
            allowed_bins: vec![PathBuf::from("/usr/bin/cat"), PathBuf::from("/usr/bin/ls")],
            workdir: PathBuf::from("/tmp/ws"),
            ro_binds: vec![PathBuf::from("/tmp/ws/ro")],
            rw_binds: vec![PathBuf::from("/tmp/ws/rw")],
        };
        let exec_c_ok = CapabilityScope::Exec {
            allowed_bins: vec![PathBuf::from("/usr/bin/cat")],
            workdir: PathBuf::from("/tmp/ws/sub"),
            ro_binds: vec![PathBuf::from("/tmp/ws/rw/sub")],
            rw_binds: vec![PathBuf::from("/tmp/ws/rw/sub")],
        };
        assert!(scope_is_subset(&exec_c_ok, &exec_p));

        let exec_c_bad_rw = CapabilityScope::Exec {
            allowed_bins: vec![PathBuf::from("/usr/bin/cat")],
            workdir: PathBuf::from("/tmp/ws"),
            ro_binds: vec![PathBuf::from("/tmp/ws/ro")],
            rw_binds: vec![PathBuf::from("/tmp/ws/ro")],
        };
        assert!(!scope_is_subset(&exec_c_bad_rw, &exec_p));

        assert!(scope_is_subset(
            &CapabilityScope::Infer {
                max_tokens_per_turn: 256
            },
            &CapabilityScope::Infer {
                max_tokens_per_turn: 512
            }
        ));
        assert!(!scope_is_subset(
            &CapabilityScope::Infer {
                max_tokens_per_turn: 600
            },
            &CapabilityScope::Infer {
                max_tokens_per_turn: 512
            }
        ));
    }

    #[test]
    fn goldfish_readonly_attenuation_strips_and_bounds() {
        let ele = AgentId::new();
        let now = 1_000;
        let active_read = mk_cap(
            ele,
            None,
            CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/ws"),
            },
            10_000,
            100,
        );
        let expired_read = mk_cap(
            ele,
            None,
            CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/other"),
            },
            500,
            101,
        );
        let mut revoked_semfs = mk_cap(
            ele,
            None,
            CapabilityScope::SemFsQuery {
                path_prefix: PathBuf::from("/tmp/ws"),
            },
            10_000,
            102,
        );
        revoked_semfs.revoked = true;
        let write = mk_cap(
            ele,
            None,
            CapabilityScope::FsWrite {
                root: PathBuf::from("/tmp/ws"),
            },
            10_000,
            103,
        );
        let exec = mk_cap(
            ele,
            None,
            CapabilityScope::Exec {
                allowed_bins: vec![PathBuf::from("/usr/bin/cat")],
                workdir: PathBuf::from("/tmp/ws"),
                ro_binds: vec![PathBuf::from("/tmp/ws")],
                rw_binds: vec![],
            },
            10_000,
            104,
        );
        let infer = mk_cap(
            ele,
            None,
            CapabilityScope::Infer {
                max_tokens_per_turn: 512,
            },
            8_000,
            105,
        );

        let caps = vec![active_read, expired_read, revoked_semfs, write, exec, infer];
        let bounds = vec![PathBuf::from("/tmp/ws/public")];
        let derived = attenuate_goldfish_readonly(&caps, Some(&bounds), 20_000, now);

        assert_eq!(derived.len(), 2);
        assert_eq!(
            derived[0].scope,
            CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/ws/public")
            }
        );
        assert_eq!(derived[0].expires_at_ms, 10_000);
        assert_eq!(
            derived[1].scope,
            CapabilityScope::Infer {
                max_tokens_per_turn: 512
            }
        );
        assert_eq!(derived[1].expires_at_ms, 8_000);
    }

    #[test]
    fn ttl_bounds_enforced() {
        assert!(validate_ttl_secs(0).is_err());
        assert!(validate_ttl_secs(1).is_ok());
        assert!(validate_ttl_secs(MAX_TTL_SECS).is_ok());
        assert!(validate_ttl_secs(MAX_TTL_SECS + 1).is_err());
    }

    #[test]
    fn cascading_revocation_cancels_child_tokens() {
        let mut table = CapabilityTable::new();
        let ele = AgentId::new();
        let gf = AgentId::new();
        let grand = AgentId::new();
        let ele_tok = CancellationToken::new();
        let gf_tok = CancellationToken::new();
        let grand_tok = CancellationToken::new();

        let root = mk_cap(
            ele,
            None,
            CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/ws"),
            },
            10_000,
            1,
        );
        let child = mk_cap(
            gf,
            Some(root.cap_id),
            CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/ws/sub"),
            },
            9_000,
            2,
        );
        let grandchild = mk_cap(
            grand,
            Some(child.cap_id),
            CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/ws/sub/deep"),
            },
            8_000,
            3,
        );

        let root_tok = table.insert(root.clone(), &ele_tok);
        let child_tok = table.insert(child.clone(), &gf_tok);
        let grand_tok_cap = table.insert(grandchild.clone(), &grand_tok);

        let revoked = table.revoke_cascade(root.cap_id).unwrap();
        assert_eq!(revoked.len(), 3);
        assert!(revoked.contains(&root.cap_id));
        assert!(revoked.contains(&child.cap_id));
        assert!(revoked.contains(&grandchild.cap_id));

        assert!(root_tok.is_cancelled());
        assert!(child_tok.is_cancelled());
        assert!(grand_tok_cap.is_cancelled());
        assert!(!ele_tok.is_cancelled());
        assert!(matches!(
            table.get_active(child.cap_id, 100),
            Err(KernelError::CapabilityRevoked(_))
        ));
    }

    #[test]
    fn resolve_tool_cap_rules() {
        let mut table = CapabilityTable::new();
        let agent = AgentId::new();
        let tok = CancellationToken::new();
        let now = 1_000;

        let r1 = mk_cap(
            agent,
            None,
            CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/ws"),
            },
            5_000,
            1,
        );
        let r2 = mk_cap(
            agent,
            None,
            CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/ws/sub"),
            },
            5_000,
            2,
        );
        let exec = mk_cap(
            agent,
            None,
            CapabilityScope::Exec {
                allowed_bins: vec![PathBuf::from("/usr/bin/cat")],
                workdir: PathBuf::from("/tmp/ws"),
                ro_binds: vec![PathBuf::from("/tmp/ws")],
                rw_binds: vec![],
            },
            5_000,
            3,
        );
        let semfs = mk_cap(
            agent,
            None,
            CapabilityScope::SemFsQuery {
                path_prefix: PathBuf::from("/tmp/ws"),
            },
            5_000,
            4,
        );

        table.insert(r1.clone(), &tok);
        table.insert(r2.clone(), &tok);
        table.insert(exec.clone(), &tok);
        table.insert(semfs.clone(), &tok);

        // Longest root match when root is provided
        let resolved = table
            .resolve_tool_cap(
                agent,
                "fs_read",
                &serde_json::json!({"root": "/tmp/ws/sub/deep", "rel_path": "a.txt"}),
                now,
            )
            .unwrap();
        assert_eq!(resolved, r2.cap_id);

        // Ambiguous when multiple caps exist and root omitted with relative path
        assert!(table
            .resolve_tool_cap(
                agent,
                "fs_read",
                &serde_json::json!({"rel_path": "a.txt"}),
                now,
            )
            .is_err());

        // Exec matches allowed_bin
        assert_eq!(
            table
                .resolve_tool_cap(
                    agent,
                    "exec",
                    &serde_json::json!({"bin": "/usr/bin/cat"}),
                    now
                )
                .unwrap(),
            exec.cap_id
        );
        assert!(table
            .resolve_tool_cap(
                agent,
                "exec",
                &serde_json::json!({"bin": "/usr/bin/rm"}),
                now
            )
            .is_err());

        // SemFsQuery succeeds when paired with active FsRead
        assert_eq!(
            table
                .resolve_tool_cap(
                    agent,
                    "semfs_query",
                    &serde_json::json!({"query": "x"}),
                    now
                )
                .unwrap(),
            semfs.cap_id
        );

        // Revoking FsRead blocks SemFsQuery
        table.revoke_cascade(r1.cap_id).unwrap();
        table.revoke_cascade(r2.cap_id).unwrap();
        assert!(table
            .resolve_tool_cap(
                agent,
                "semfs_query",
                &serde_json::json!({"query": "x"}),
                now
            )
            .is_err());
    }
}
