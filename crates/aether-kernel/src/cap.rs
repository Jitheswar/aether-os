use crate::secret::{
    validate_secret_header_name, validate_secret_name, validate_secret_scheme_prefix,
};
use crate::KernelError;
use aether_proto::{AgentId, CapId, CapabilityRecord, CapabilityScope};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Component, Path, PathBuf};
use tokio_util::sync::CancellationToken;

pub const DEFAULT_TTL_SECS: u64 = 3600;
pub const MAX_TTL_SECS: u64 = 2_592_000;
pub const MAX_ALLOWED_MODELS: usize = 32;
pub const MAX_MODEL_NAME_LEN: usize = 128;
pub const RATE_LIMIT_WINDOW_MS: i64 = 60_000;
pub const MAX_CALLS_PER_MINUTE: u32 = 10_000;

/// Validates an inference model identifier: `1..=128` ASCII bytes matching `[A-Za-z0-9._:/-]`. The
/// first one can't be `-`, because a vendor CLI gets the name as an argument.
pub fn validate_model_name(model: &str) -> Result<(), KernelError> {
    if model.is_empty() || model.len() > MAX_MODEL_NAME_LEN {
        return Err(KernelError::InvalidInput(format!(
            "model name must be 1..={MAX_MODEL_NAME_LEN} bytes"
        )));
    }
    if model.starts_with('-') {
        return Err(KernelError::InvalidInput(format!(
            "model name must not start with '-': '{model}'"
        )));
    }
    if !model.bytes().all(|b| {
        b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b':' || b == b'/' || b == b'-'
    }) {
        return Err(KernelError::InvalidInput(format!(
            "model name contains invalid characters: '{model}'"
        )));
    }
    Ok(())
}

/// Validates an optional per-capability rate limit (`None` = unbounded, `Some(1..=10_000)`).
pub fn validate_rate_limit(rpm: Option<u32>) -> Result<(), KernelError> {
    if let Some(n) = rpm {
        if n == 0 || n > MAX_CALLS_PER_MINUTE {
            return Err(KernelError::InvalidInput(format!(
                "max_calls_per_minute must be within 1..={MAX_CALLS_PER_MINUTE}, got {n}"
            )));
        }
    }
    Ok(())
}

/// Returns the tighter of two rate limits, treating `None` as unbounded (`+∞`).
pub fn tightest_rate_limit(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

/// Returns true iff `child` is at least as restrictive as `parent` (`None` = unbounded).
pub fn rate_limit_is_subset(child: Option<u32>, parent: Option<u32>) -> bool {
    match (child, parent) {
        (_, None) => true,
        (Some(c), Some(p)) => c <= p,
        (None, Some(_)) => false,
    }
}

/// A candidate capability derived from an active parent capability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedCapability {
    pub parent_cap_id: CapId,
    pub scope: CapabilityScope,
    pub expires_at_ms: i64,
    pub require_approval: bool,
    pub max_calls_per_minute: Option<u32>,
}

/// Resolution result for a tool or `Infer` capability check including fail-closed
/// OR-aggregated `require_approval` and every participating `CapId` to watch for revocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedToolCap {
    pub cap_id: CapId,
    pub watched_cap_ids: Vec<CapId>,
    pub require_approval: bool,
}

/// Resolution result for active `SecretUse` capabilities covering a `(secret_name, host)` pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSecretUse {
    pub cap_ids: Vec<CapId>,
    pub header_name: String,
    pub scheme_prefix: Option<String>,
    pub require_approval: bool,
}

/// Goldfish agents may only hold read-only inspection, non-mutating network GET/HEAD,
/// BoardAccess, and inference capabilities.
pub fn is_goldfish_allowed_scope(scope: &CapabilityScope) -> bool {
    match scope {
        CapabilityScope::FsRead { .. }
        | CapabilityScope::SemFsQuery { .. }
        | CapabilityScope::Infer { .. }
        | CapabilityScope::BoardAccess { .. } => true,
        CapabilityScope::Net {
            allowed_methods, ..
        } => allowed_methods.iter().all(|m| !m.is_mutating()),
        CapabilityScope::FsWrite { .. }
        | CapabilityScope::Exec { .. }
        | CapabilityScope::SemFsWrite { .. }
        | CapabilityScope::Delegate { .. }
        | CapabilityScope::SecretUse { .. } => false,
    }
}

pub const MAX_NET_RESPONSE_BYTES: usize = 524_288;
pub const MAX_DELEGATE_CHILDREN: u32 = 32;

/// Validates a host entry for `CapabilityScope::Net`.
/// Accepts only canonical `IpAddr` strings or strict RFC 1123 ASCII hostnames
/// (no wildcards, trailing dots, brackets, or non-canonical numeric/octal/hex IPv4 aliases).
pub fn validate_net_host(host: &str) -> Result<(), KernelError> {
    if host.is_empty() {
        return Err(KernelError::InvalidInput(
            "Net.allowed_hosts entry cannot be empty".to_string(),
        ));
    }
    if host.len() > 253 {
        return Err(KernelError::InvalidInput(format!(
            "Net.allowed_hosts entry exceeds 253 characters: {host}"
        )));
    }
    if host.contains('*') || host.contains('[') || host.contains(']') || host.contains('/') {
        return Err(KernelError::InvalidInput(format!(
            "Net.allowed_hosts entry contains forbidden character: {host}"
        )));
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if host != ip.to_string() {
            return Err(KernelError::InvalidInput(format!(
                "Net.allowed_hosts IP address must be in canonical form ({ip}): {host}"
            )));
        }
        return Ok(());
    }
    if host.contains(':') {
        return Err(KernelError::InvalidInput(format!(
            "Net.allowed_hosts entry is not a valid IPv6 address or hostname: {host}"
        )));
    }
    if host.starts_with('.') || host.ends_with('.') {
        return Err(KernelError::InvalidInput(format!(
            "Net.allowed_hosts hostname must not have leading or trailing dot: {host}"
        )));
    }

    let labels: Vec<&str> = host.split('.').collect();
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(KernelError::InvalidInput(format!(
                "Net.allowed_hosts hostname has invalid label length: {host}"
            )));
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return Err(KernelError::InvalidInput(format!(
                "Net.allowed_hosts hostname label must start and end with ASCII alphanumeric: {host}"
            )));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(KernelError::InvalidInput(format!(
                "Net.allowed_hosts hostname contains non-RFC-1123 character: {host}"
            )));
        }
    }

    // Reject non-canonical decimal, octal, hex, or shorthand IPv4 aliases (e.g. 2130706433, 0177.0.0.1, 0x7f000001, 127.1).
    let last = labels[labels.len() - 1];
    let last_is_numeric = last.bytes().all(|b| b.is_ascii_digit());
    let last_is_hex = (last.starts_with("0x") || last.starts_with("0X"))
        && last.len() > 2
        && last.as_bytes()[2..].iter().all(|b| b.is_ascii_hexdigit());
    if last_is_numeric || last_is_hex {
        return Err(KernelError::InvalidInput(format!(
            "Net.allowed_hosts rejects non-canonical numeric/octal/hex IPv4 alias: {host}"
        )));
    }
    Ok(())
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
        CapabilityScope::SemFsWrite { root } => vec![root.as_path()],
        CapabilityScope::Infer { .. }
        | CapabilityScope::Net { .. }
        | CapabilityScope::Delegate { .. }
        | CapabilityScope::BoardAccess { .. }
        | CapabilityScope::SecretUse { .. } => vec![],
    }
}

/// Returns the directories in which a `CapabilityScope` allows changing files.
pub fn scope_writable_dirs(scope: &CapabilityScope) -> &[PathBuf] {
    match scope {
        CapabilityScope::FsWrite { root } => std::slice::from_ref(root),
        CapabilityScope::Exec { rw_binds, .. } => rw_binds,
        CapabilityScope::FsRead { .. }
        | CapabilityScope::SemFsQuery { .. }
        | CapabilityScope::SemFsWrite { .. }
        | CapabilityScope::Infer { .. }
        | CapabilityScope::Net { .. }
        | CapabilityScope::Delegate { .. }
        | CapabilityScope::BoardAccess { .. }
        | CapabilityScope::SecretUse { .. } => &[],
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
        CapabilityScope::SemFsWrite { root } => validate_abs_path(root, "SemFsWrite.root"),
        CapabilityScope::Net {
            allowed_hosts,
            allowed_ports,
            max_response_bytes,
            allowed_methods,
            ..
        } => {
            if allowed_hosts.is_empty() {
                return Err(KernelError::InvalidInput(
                    "Net.allowed_hosts must not be empty".to_string(),
                ));
            }
            for host in allowed_hosts {
                validate_net_host(host)?;
            }
            if allowed_ports.is_empty() {
                return Err(KernelError::InvalidInput(
                    "Net.allowed_ports must not be empty".to_string(),
                ));
            }
            for port in allowed_ports {
                if *port == 0 {
                    return Err(KernelError::InvalidInput(
                        "Net.allowed_ports entries must be greater than 0".to_string(),
                    ));
                }
            }
            if allowed_methods.is_empty() {
                return Err(KernelError::InvalidInput(
                    "Net.allowed_methods must not be empty".to_string(),
                ));
            }
            if *max_response_bytes == 0 || *max_response_bytes > MAX_NET_RESPONSE_BYTES {
                return Err(KernelError::InvalidInput(format!(
                    "Net.max_response_bytes must be within 1..={MAX_NET_RESPONSE_BYTES}, got {max_response_bytes}"
                )));
            }
            Ok(())
        }
        CapabilityScope::Delegate {
            max_children,
            max_child_budget,
            allow_roles,
        } => {
            if *max_children == 0 || *max_children > MAX_DELEGATE_CHILDREN {
                return Err(KernelError::InvalidInput(format!(
                    "Delegate.max_children must be within 1..={MAX_DELEGATE_CHILDREN}, got {max_children}"
                )));
            }
            if *max_child_budget == 0 {
                return Err(KernelError::InvalidInput(
                    "Delegate.max_child_budget must be greater than 0".to_string(),
                ));
            }
            if allow_roles.is_empty() {
                return Err(KernelError::InvalidInput(
                    "Delegate.allow_roles must not be empty".to_string(),
                ));
            }
            Ok(())
        }
        CapabilityScope::BoardAccess {
            can_read, can_post, ..
        } => {
            if !*can_read && !*can_post {
                return Err(KernelError::InvalidInput(
                    "BoardAccess must grant at least one of can_read or can_post".to_string(),
                ));
            }
            Ok(())
        }
        CapabilityScope::Infer {
            max_tokens_per_turn,
            allowed_models,
        } => {
            if *max_tokens_per_turn == 0 {
                return Err(KernelError::InvalidInput(
                    "Infer.max_tokens_per_turn must be greater than 0".to_string(),
                ));
            }
            if allowed_models.len() > MAX_ALLOWED_MODELS {
                return Err(KernelError::InvalidInput(format!(
                    "Infer.allowed_models must have at most {MAX_ALLOWED_MODELS} entries, got {}",
                    allowed_models.len()
                )));
            }
            for model in allowed_models {
                validate_model_name(model)?;
            }
            Ok(())
        }
        CapabilityScope::SecretUse {
            secret_name,
            allowed_hosts,
            header_name,
            scheme_prefix,
        } => {
            validate_secret_name(secret_name)?;
            if allowed_hosts.is_empty() {
                return Err(KernelError::InvalidInput(
                    "SecretUse.allowed_hosts must not be empty".to_string(),
                ));
            }
            for host in allowed_hosts {
                validate_net_host(host)?;
            }
            validate_secret_header_name(header_name)?;
            if let Some(prefix) = scheme_prefix {
                validate_secret_scheme_prefix(prefix)?;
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
        (CapabilityScope::SemFsWrite { root: c }, CapabilityScope::SemFsWrite { root: p }) => {
            c.starts_with(p)
        }
        (
            CapabilityScope::Net {
                allowed_hosts: ch,
                allowed_ports: cp,
                allow_http: chttp,
                max_response_bytes: cmax,
                allowed_methods: cm,
            },
            CapabilityScope::Net {
                allowed_hosts: ph,
                allowed_ports: pp,
                allow_http: phttp,
                max_response_bytes: pmax,
                allowed_methods: pm,
            },
        ) => {
            ch.iter()
                .all(|h| ph.iter().any(|p| h.eq_ignore_ascii_case(p)))
                && cp.iter().all(|port| pp.contains(port))
                && (!*chttp || *phttp)
                && cmax <= pmax
                && cm.iter().all(|m| pm.contains(m))
        }
        (
            CapabilityScope::BoardAccess {
                swarm_id: cs,
                can_read: cr,
                can_post: cp,
            },
            CapabilityScope::BoardAccess {
                swarm_id: ps,
                can_read: pr,
                can_post: pp,
            },
        ) => cs == ps && (!*cr || *pr) && (!*cp || *pp),
        (
            CapabilityScope::Delegate {
                max_children: cc,
                max_child_budget: cb,
                allow_roles: cr,
            },
            CapabilityScope::Delegate {
                max_children: pc,
                max_child_budget: pb,
                allow_roles: pr,
            },
        ) => cc <= pc && cb <= pb && cr.iter().all(|r| pr.contains(r)),
        (
            CapabilityScope::Infer {
                max_tokens_per_turn: c,
                allowed_models: cm,
            },
            CapabilityScope::Infer {
                max_tokens_per_turn: p,
                allowed_models: pm,
            },
        ) => c <= p && (pm.is_empty() || (!cm.is_empty() && cm.iter().all(|m| pm.contains(m)))),
        (
            CapabilityScope::SecretUse {
                secret_name: c_name,
                allowed_hosts: c_hosts,
                header_name: c_hdr,
                scheme_prefix: c_scheme,
            },
            CapabilityScope::SecretUse {
                secret_name: p_name,
                allowed_hosts: p_hosts,
                header_name: p_hdr,
                scheme_prefix: p_scheme,
            },
        ) => {
            c_name == p_name
                && c_hdr.eq_ignore_ascii_case(p_hdr)
                && c_scheme == p_scheme
                && c_hosts
                    .iter()
                    .all(|h| p_hosts.iter().any(|p| h.eq_ignore_ascii_case(p)))
        }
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
        CapabilityScope::SemFsWrite { root } => path_bounds.iter().any(|b| root.starts_with(b)),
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
        CapabilityScope::Infer { .. }
        | CapabilityScope::Net { .. }
        | CapabilityScope::Delegate { .. }
        | CapabilityScope::BoardAccess { .. }
        | CapabilityScope::SecretUse { .. } => true,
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

    let mut push_dedup = |parent_cap_id: CapId,
                          scope: CapabilityScope,
                          expires_at_ms: i64,
                          require_approval: bool,
                          max_calls_per_minute: Option<u32>| {
        if expires_at_ms <= now_ms {
            return;
        }
        if let Some(existing) = out.iter_mut().find(|d| d.scope == scope) {
            let prev_req = existing.require_approval;
            let prev_rpm = existing.max_calls_per_minute;
            existing.require_approval |= require_approval;
            existing.max_calls_per_minute =
                tightest_rate_limit(existing.max_calls_per_minute, max_calls_per_minute);
            let tightened_rpm = existing.max_calls_per_minute != prev_rpm;
            if require_approval && !prev_req {
                // Switching lineage to the gated parent: clamp TTL so the derived cap
                // never outlives either the previous expiry or the chosen parent_cap_id.
                existing.parent_cap_id = parent_cap_id;
                existing.expires_at_ms = existing.expires_at_ms.min(expires_at_ms);
            } else if require_approval == prev_req {
                if tightened_rpm {
                    existing.expires_at_ms = existing.expires_at_ms.min(expires_at_ms);
                } else if expires_at_ms > existing.expires_at_ms {
                    existing.parent_cap_id = parent_cap_id;
                    existing.expires_at_ms = expires_at_ms;
                }
            }
        } else {
            out.push(DerivedCapability {
                parent_cap_id,
                scope,
                expires_at_ms,
                require_approval,
                max_calls_per_minute,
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
                            cap.require_approval,
                            cap.max_calls_per_minute,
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
                            cap.require_approval,
                            cap.max_calls_per_minute,
                        );
                    }
                }
            }
            (
                CapabilityScope::Net {
                    allowed_hosts,
                    allowed_ports,
                    allow_http,
                    max_response_bytes,
                    allowed_methods,
                },
                _,
            ) => {
                let ro_methods: Vec<aether_proto::HttpMethod> = allowed_methods
                    .iter()
                    .copied()
                    .filter(|m| !m.is_mutating())
                    .collect();
                if !ro_methods.is_empty() {
                    push_dedup(
                        cap.cap_id,
                        CapabilityScope::Net {
                            allowed_hosts: allowed_hosts.clone(),
                            allowed_ports: allowed_ports.clone(),
                            allow_http: *allow_http,
                            max_response_bytes: *max_response_bytes,
                            allowed_methods: ro_methods,
                        },
                        expires_at_ms,
                        cap.require_approval,
                        cap.max_calls_per_minute,
                    );
                }
            }
            // Do not silently grant BoardAccess to arbitrary Goldfish children;
            // DelegateSwarm attaches attenuated BoardAccess explicitly when swarm_id is specified.
            (CapabilityScope::BoardAccess { .. }, _) => {}
            _ => push_dedup(
                cap.cap_id,
                cap.scope.clone(),
                expires_at_ms,
                cap.require_approval,
                cap.max_calls_per_minute,
            ),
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

/// Kernel capability table tracking ownership, attenuation lineage, per-`CapId` cancellation tokens,
/// and in-memory 60s sliding-window rate limits.
#[derive(Default)]
pub struct CapabilityTable {
    caps: HashMap<CapId, CapabilityRecord>,
    children: HashMap<CapId, Vec<CapId>>,
    tokens: HashMap<CapId, CancellationToken>,
    rate_windows: HashMap<CapId, VecDeque<i64>>,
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
            self.rate_windows.remove(&current_id);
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

    /// Removes all capabilities owned by `agent_ids` from primary and secondary maps,
    /// and strips removed `CapId`s from surviving parents' `children` vectors.
    pub fn remove_caps_for_agents(&mut self, agent_ids: &[AgentId]) -> usize {
        if agent_ids.is_empty() {
            return 0;
        }
        let owner_set: HashSet<AgentId> = agent_ids.iter().copied().collect();
        let removed_caps: HashSet<CapId> = self
            .caps
            .values()
            .filter(|c| owner_set.contains(&c.owner_agent_id))
            .map(|c| c.cap_id)
            .collect();
        if removed_caps.is_empty() {
            return 0;
        }
        for &cid in &removed_caps {
            self.caps.remove(&cid);
            self.tokens.remove(&cid);
            self.rate_windows.remove(&cid);
            self.children.remove(&cid);
        }
        self.children.retain(|_, kids| {
            kids.retain(|k| !removed_caps.contains(k));
            !kids.is_empty()
        });
        removed_caps.len()
    }

    /// Atomically checks and records a single invocation against the 60s sliding-window
    /// rate quota of every rate-limited capability in `cap_ids`.
    pub fn check_and_record_rate_limits(
        &mut self,
        cap_ids: &[CapId],
        now_ms: i64,
    ) -> Result<(), KernelError> {
        let mut deduped = Vec::with_capacity(cap_ids.len());
        let mut seen = HashSet::with_capacity(cap_ids.len());
        for &cid in cap_ids {
            if seen.insert(cid) {
                deduped.push(cid);
            }
        }
        let cutoff = now_ms.saturating_sub(RATE_LIMIT_WINDOW_MS);
        let mut limited = Vec::new();
        for cid in deduped {
            if let Some(limit) = self.caps.get(&cid).and_then(|c| c.max_calls_per_minute) {
                let window = self.rate_windows.entry(cid).or_default();
                window.retain(|&ts| ts > cutoff);
                if window.len() >= limit as usize {
                    return Err(KernelError::RateLimited {
                        cap_id: cid,
                        limit,
                        window_ms: RATE_LIMIT_WINDOW_MS,
                    });
                }
                limited.push(cid);
            }
        }
        for cid in limited {
            self.rate_windows.entry(cid).or_default().push_back(now_ms);
        }
        Ok(())
    }

    /// Resolves all active `SecretUse` capabilities covering `(secret_name, host)`.
    /// Fails closed if none match or if matching caps disagree on `(header_name, scheme_prefix)`.
    pub fn resolve_secret_use_caps(
        &self,
        agent_id: AgentId,
        secret_name: &str,
        host: &str,
        now_ms: i64,
    ) -> Result<(ResolvedSecretUse, Vec<CancellationToken>), KernelError> {
        let matching: Vec<&CapabilityRecord> = self
            .active_for_agent(agent_id, now_ms)
            .into_iter()
            .filter(|cap| match &cap.scope {
                CapabilityScope::SecretUse {
                    secret_name: sn,
                    allowed_hosts,
                    ..
                } => {
                    sn == secret_name && allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(host))
                }
                _ => false,
            })
            .collect();
        if matching.is_empty() {
            return Err(KernelError::CapabilityDenied(format!(
                "no active SecretUse capability allows secret '{secret_name}' for host '{host}'"
            )));
        }

        let (first_hdr, first_scheme) = match &matching[0].scope {
            CapabilityScope::SecretUse {
                header_name,
                scheme_prefix,
                ..
            } => (header_name.clone(), scheme_prefix.clone()),
            _ => unreachable!(),
        };
        let first_hdr_lower = first_hdr.to_ascii_lowercase();
        for cap in &matching[1..] {
            if let CapabilityScope::SecretUse {
                header_name,
                scheme_prefix,
                ..
            } = &cap.scope
            {
                if header_name.to_ascii_lowercase() != first_hdr_lower
                    || scheme_prefix != &first_scheme
                {
                    return Err(KernelError::CapabilityDenied(format!(
                        "conflicting SecretUse capabilities for secret '{secret_name}' on host '{host}'"
                    )));
                }
            }
        }

        let mut cap_ids = Vec::with_capacity(matching.len());
        let mut tokens = Vec::with_capacity(matching.len());
        let mut require_approval = false;
        for cap in matching {
            if !cap_ids.contains(&cap.cap_id) {
                let tok = self
                    .token_for(cap.cap_id)
                    .ok_or(KernelError::CapNotFound(cap.cap_id))?;
                cap_ids.push(cap.cap_id);
                tokens.push(tok);
                require_approval |= cap.require_approval;
            }
        }
        Ok((
            ResolvedSecretUse {
                cap_ids,
                header_name: first_hdr,
                scheme_prefix: first_scheme,
                require_approval,
            },
            tokens,
        ))
    }

    /// Deterministically resolves active `Infer` capabilities permitting `requested_model`.
    pub fn resolve_infer_cap_for_model(
        &self,
        agent_id: AgentId,
        requested_model: &str,
        now_ms: i64,
    ) -> Result<ResolvedToolCap, KernelError> {
        let matching: Vec<&CapabilityRecord> = self
            .active_for_agent(agent_id, now_ms)
            .into_iter()
            .filter(|cap| match &cap.scope {
                CapabilityScope::Infer { allowed_models, .. } => {
                    allowed_models.is_empty() || allowed_models.iter().any(|m| m == requested_model)
                }
                _ => false,
            })
            .collect();
        if matching.is_empty() {
            return Err(KernelError::CapabilityDenied(format!(
                "agent {agent_id} holds no active Infer capability allowing model '{requested_model}'"
            )));
        }
        let require_approval = matching.iter().any(|c| c.require_approval);
        let primary = matching
            .iter()
            .copied()
            .max_by_key(|c| match &c.scope {
                CapabilityScope::Infer {
                    max_tokens_per_turn,
                    ..
                } => (
                    *max_tokens_per_turn,
                    c.require_approval,
                    std::cmp::Reverse(c.cap_id),
                ),
                _ => (0, false, std::cmp::Reverse(c.cap_id)),
            })
            .unwrap();
        let mut watched_cap_ids = Vec::with_capacity(matching.len());
        for cap in matching {
            if !watched_cap_ids.contains(&cap.cap_id) {
                watched_cap_ids.push(cap.cap_id);
            }
        }
        Ok(ResolvedToolCap {
            cap_id: primary.cap_id,
            watched_cap_ids,
            require_approval,
        })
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
        self.resolve_tool_cap_with_approval(agent_id, tool_name, args, now_ms)
            .map(|r| r.cap_id)
    }

    /// Deterministically resolves the active `Infer` capability for an `Ask` turn:
    /// selects the active `Infer` cap with highest `max_tokens_per_turn` (ties broken by
    /// `require_approval = true`, then `cap_id` ascending). `require_approval` is the OR
    /// across all active `Infer` caps and `watched_cap_ids` contains all of them.
    pub fn resolve_infer_cap_with_approval(
        &self,
        agent_id: AgentId,
        now_ms: i64,
    ) -> Result<ResolvedToolCap, KernelError> {
        let matching: Vec<&CapabilityRecord> = self
            .active_for_agent(agent_id, now_ms)
            .into_iter()
            .filter(|cap| matches!(cap.scope, CapabilityScope::Infer { .. }))
            .collect();
        if matching.is_empty() {
            return Err(KernelError::CapabilityDenied(format!(
                "agent {agent_id} holds no active Infer capability"
            )));
        }
        let require_approval = matching.iter().any(|c| c.require_approval);
        let primary = matching
            .iter()
            .copied()
            .max_by_key(|c| match &c.scope {
                CapabilityScope::Infer {
                    max_tokens_per_turn,
                    ..
                } => (
                    *max_tokens_per_turn,
                    c.require_approval,
                    std::cmp::Reverse(c.cap_id),
                ),
                _ => (0, false, std::cmp::Reverse(c.cap_id)),
            })
            .unwrap();
        let mut watched_cap_ids = Vec::with_capacity(matching.len());
        for cap in matching {
            if !watched_cap_ids.contains(&cap.cap_id) {
                watched_cap_ids.push(cap.cap_id);
            }
        }
        Ok(ResolvedToolCap {
            cap_id: primary.cap_id,
            watched_cap_ids,
            require_approval,
        })
    }

    /// Resolves a tool invocation with fail-closed OR-aggregated `require_approval` across
    /// all active matching/dual capabilities and records every participating `CapId` in
    /// `watched_cap_ids` so revoking any of them cancels a pending HITL approval wait.
    pub fn resolve_tool_cap_with_approval(
        &self,
        agent_id: AgentId,
        tool_name: &str,
        args: &serde_json::Value,
        now_ms: i64,
    ) -> Result<ResolvedToolCap, KernelError> {
        let active = self.active_for_agent(agent_id, now_ms);
        let dedup_ids = |caps: &[&CapabilityRecord]| -> Vec<CapId> {
            let mut ids = Vec::with_capacity(caps.len());
            for c in caps {
                if !ids.contains(&c.cap_id) {
                    ids.push(c.cap_id);
                }
            }
            ids
        };

        match tool_name {
            "fs_read" | "fs_write" => {
                let is_read = tool_name == "fs_read";
                let matching: Vec<(&CapabilityRecord, &Path)> = active
                    .iter()
                    .copied()
                    .filter_map(|cap| match (&cap.scope, is_read) {
                        (CapabilityScope::FsRead { root }, true) => Some((cap, root.as_path())),
                        (CapabilityScope::FsWrite { root }, false) => Some((cap, root.as_path())),
                        _ => None,
                    })
                    .collect();

                if matching.is_empty() {
                    return Err(KernelError::CapabilityDenied(format!(
                        "agent {agent_id} holds no active {tool_name} capability"
                    )));
                }

                let resolve_covering =
                    |target: &Path, label: &str| -> Result<ResolvedToolCap, KernelError> {
                        let covering: Vec<(&CapabilityRecord, usize)> = matching
                            .iter()
                            .filter(|(_, cap_root)| target.starts_with(cap_root))
                            .map(|(cap, cap_root)| (*cap, cap_root.components().count()))
                            .collect();
                        if covering.is_empty() {
                            return Err(KernelError::CapabilityDenied(format!(
                                "no active {tool_name} capability covers {label} {}",
                                target.display()
                            )));
                        }
                        let require_approval = covering.iter().any(|(c, _)| c.require_approval);
                        let primary = covering
                            .iter()
                            .max_by_key(|(c, depth)| {
                                (c.require_approval, *depth, std::cmp::Reverse(c.cap_id))
                            })
                            .map(|(c, _)| c.cap_id)
                            .unwrap();
                        let caps_only: Vec<&CapabilityRecord> =
                            covering.into_iter().map(|(c, _)| c).collect();
                        Ok(ResolvedToolCap {
                            cap_id: primary,
                            watched_cap_ids: dedup_ids(&caps_only),
                            require_approval,
                        })
                    };

                let normalize_abs_no_parent = |path: &Path| -> Option<PathBuf> {
                    if !path.is_absolute() || path.to_string_lossy().contains('\0') {
                        return None;
                    }
                    let mut out = PathBuf::new();
                    for comp in path.components() {
                        match comp {
                            Component::ParentDir | Component::Prefix(_) => return None,
                            Component::CurDir => {}
                            Component::RootDir => out.push(comp.as_os_str()),
                            Component::Normal(part) => out.push(part),
                        }
                    }
                    Some(out)
                };

                if let Some(root_str) = args.get("root").and_then(|v| v.as_str()) {
                    let Some(root_norm) = normalize_abs_no_parent(Path::new(root_str)) else {
                        return Err(KernelError::CapabilityDenied(format!(
                            "invalid {tool_name} root argument: {root_str}"
                        )));
                    };
                    if let Some(rel) = args.get("rel_path").and_then(|v| v.as_str()) {
                        if rel.contains('\0') {
                            return Err(KernelError::CapabilityDenied(format!(
                                "invalid {tool_name} rel_path argument: {rel}"
                            )));
                        }
                        let rel_path = Path::new(rel);
                        if rel_path.is_absolute() {
                            let Some(abs_norm) = normalize_abs_no_parent(rel_path) else {
                                return Err(KernelError::CapabilityDenied(format!(
                                    "invalid {tool_name} rel_path argument: {rel}"
                                )));
                            };
                            if !abs_norm.starts_with(&root_norm) {
                                return Err(KernelError::CapabilityDenied(format!(
                                    "{tool_name} rel_path {rel} escapes root {root_str}"
                                )));
                            }
                            return resolve_covering(&abs_norm, "path");
                        }
                        if rel_path
                            .components()
                            .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)))
                        {
                            return Err(KernelError::CapabilityDenied(format!(
                                "invalid {tool_name} rel_path argument: {rel}"
                            )));
                        }
                        let Some(combined) = normalize_abs_no_parent(&root_norm.join(rel_path))
                        else {
                            return Err(KernelError::CapabilityDenied(format!(
                                "invalid {tool_name} target path for root={root_str} rel_path={rel}"
                            )));
                        };
                        return resolve_covering(&combined, "path");
                    }
                    return resolve_covering(&root_norm, "root");
                }

                if let Some(rel) = args.get("rel_path").and_then(|v| v.as_str()) {
                    let p = Path::new(rel);
                    if p.is_absolute() {
                        let Some(abs_norm) = normalize_abs_no_parent(p) else {
                            return Err(KernelError::CapabilityDenied(format!(
                                "invalid {tool_name} rel_path argument: {rel}"
                            )));
                        };
                        return resolve_covering(&abs_norm, "path");
                    }
                }

                if matching.len() == 1 {
                    let cap = matching[0].0;
                    Ok(ResolvedToolCap {
                        cap_id: cap.cap_id,
                        watched_cap_ids: vec![cap.cap_id],
                        require_approval: cap.require_approval,
                    })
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
                let workdir_arg = match args.get("workdir") {
                    Some(serde_json::Value::Null) | None => None,
                    Some(v) => {
                        let w_str = v.as_str().ok_or_else(|| {
                            KernelError::InvalidInput(
                                "exec.workdir must be a string path".to_string(),
                            )
                        })?;
                        let w_path = Path::new(w_str);
                        validate_abs_path(w_path, "exec.workdir")?;
                        Some(w_path)
                    }
                };

                let matching: Vec<&CapabilityRecord> = active
                    .iter()
                    .copied()
                    .filter(|cap| match &cap.scope {
                        CapabilityScope::Exec {
                            allowed_bins,
                            workdir,
                            ..
                        } => {
                            let bin_ok = allowed_bins.iter().any(|b| b.as_path() == bin_path);
                            let wd_ok = workdir_arg.is_none_or(|w| w.starts_with(workdir));
                            bin_ok && wd_ok
                        }
                        _ => false,
                    })
                    .collect();
                if matching.is_empty() {
                    return Err(KernelError::CapabilityDenied(format!(
                        "no active Exec capability allows bin '{bin_str}'"
                    )));
                }
                let require_approval = matching.iter().any(|c| c.require_approval);
                let primary = matching
                    .iter()
                    .find(|c| c.require_approval)
                    .copied()
                    .unwrap_or(matching[0]);
                Ok(ResolvedToolCap {
                    cap_id: primary.cap_id,
                    watched_cap_ids: dedup_ids(&matching),
                    require_approval,
                })
            }
            "http_fetch" => {
                let scheme = args
                    .get("_scheme")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        KernelError::CapabilityDenied(
                            "http_fetch tool call missing pre-normalized '_scheme'".to_string(),
                        )
                    })?;
                if scheme != "http" && scheme != "https" {
                    return Err(KernelError::CapabilityDenied(format!(
                        "http_fetch unsupported scheme '{scheme}'"
                    )));
                }
                let host = args.get("_host").and_then(|v| v.as_str()).ok_or_else(|| {
                    KernelError::CapabilityDenied(
                        "http_fetch tool call missing pre-normalized '_host'".to_string(),
                    )
                })?;
                if host.is_empty() {
                    return Err(KernelError::CapabilityDenied(
                        "http_fetch '_host' cannot be empty".to_string(),
                    ));
                }
                let port = args
                    .get("_port")
                    .and_then(|v| v.as_u64())
                    .and_then(|p| u16::try_from(p).ok())
                    .filter(|p| *p > 0)
                    .ok_or_else(|| {
                        KernelError::CapabilityDenied(
                            "http_fetch tool call missing valid pre-normalized '_port'".to_string(),
                        )
                    })?;

                let method_str = args
                    .get("_method")
                    .and_then(|v| v.as_str())
                    .unwrap_or("GET");
                let method = match method_str.to_ascii_uppercase().as_str() {
                    "GET" => aether_proto::HttpMethod::Get,
                    "HEAD" => aether_proto::HttpMethod::Head,
                    "POST" => aether_proto::HttpMethod::Post,
                    "PUT" => aether_proto::HttpMethod::Put,
                    "PATCH" => aether_proto::HttpMethod::Patch,
                    "DELETE" => aether_proto::HttpMethod::Delete,
                    other => {
                        return Err(KernelError::CapabilityDenied(format!(
                            "http_fetch unsupported method '{other}'"
                        )));
                    }
                };

                let matching: Vec<&CapabilityRecord> = active
                    .iter()
                    .copied()
                    .filter(|cap| match &cap.scope {
                        CapabilityScope::Net {
                            allowed_hosts,
                            allowed_ports,
                            allow_http,
                            allowed_methods,
                            ..
                        } => {
                            let scheme_ok = scheme == "https" || (scheme == "http" && *allow_http);
                            let port_ok = allowed_ports.contains(&port);
                            let host_ok =
                                allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(host));
                            let method_ok = allowed_methods.contains(&method);
                            scheme_ok && port_ok && host_ok && method_ok
                        }
                        _ => false,
                    })
                    .collect();
                if matching.is_empty() {
                    return Err(KernelError::CapabilityDenied(format!(
                        "no active Net capability allows {method_str} {scheme}://{host}:{port}"
                    )));
                }
                let mut require_approval = matching.iter().any(|c| c.require_approval);
                let primary = matching
                    .iter()
                    .find(|c| c.require_approval)
                    .copied()
                    .unwrap_or(matching[0]);
                let mut watched_cap_ids = dedup_ids(&matching);
                if let Some(secret_name) = args.get("_auth_secret").and_then(|v| v.as_str()) {
                    let (secret_res, _) =
                        self.resolve_secret_use_caps(agent_id, secret_name, host, now_ms)?;
                    require_approval |= secret_res.require_approval;
                    for cid in secret_res.cap_ids {
                        if !watched_cap_ids.contains(&cid) {
                            watched_cap_ids.push(cid);
                        }
                    }
                }
                Ok(ResolvedToolCap {
                    cap_id: primary.cap_id,
                    watched_cap_ids,
                    require_approval,
                })
            }
            "semfs_index" => {
                let root_str = args
                    .get("root_path")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        KernelError::CapabilityDenied(
                            "semfs_index tool call missing 'root_path' string".to_string(),
                        )
                    })?;
                let target = Path::new(root_str);
                validate_abs_path(target, "semfs_index.root_path")?;

                let fs_reads: Vec<&CapabilityRecord> = active
                    .iter()
                    .copied()
                    .filter(|cap| match &cap.scope {
                        CapabilityScope::FsRead { root } => target.starts_with(root),
                        _ => false,
                    })
                    .collect();
                if fs_reads.is_empty() {
                    return Err(KernelError::CapabilityDenied(format!(
                        "agent {agent_id} requires an active FsRead capability covering {root_str} for semfs_index"
                    )));
                }
                let semfs_writes: Vec<(&CapabilityRecord, usize)> = active
                    .iter()
                    .copied()
                    .filter_map(|cap| match &cap.scope {
                        CapabilityScope::SemFsWrite { root } if target.starts_with(root) => {
                            Some((cap, root.components().count()))
                        }
                        _ => None,
                    })
                    .collect();
                if semfs_writes.is_empty() {
                    return Err(KernelError::CapabilityDenied(format!(
                        "agent {agent_id} requires an active SemFsWrite capability covering {root_str} for semfs_index"
                    )));
                }
                let require_approval = fs_reads.iter().any(|c| c.require_approval)
                    || semfs_writes.iter().any(|(c, _)| c.require_approval);
                let primary = semfs_writes
                    .iter()
                    .filter(|(c, _)| c.require_approval)
                    .max_by_key(|(c, depth)| (*depth, std::cmp::Reverse(c.cap_id)))
                    .map(|(c, _)| c.cap_id)
                    .or_else(|| {
                        fs_reads
                            .iter()
                            .find(|c| c.require_approval)
                            .map(|c| c.cap_id)
                    })
                    .unwrap_or_else(|| {
                        semfs_writes
                            .iter()
                            .max_by_key(|(c, depth)| (*depth, std::cmp::Reverse(c.cap_id)))
                            .map(|(c, _)| c.cap_id)
                            .unwrap()
                    });
                let mut watched_cap_ids = Vec::with_capacity(semfs_writes.len() + fs_reads.len());
                for (c, _) in &semfs_writes {
                    if !watched_cap_ids.contains(&c.cap_id) {
                        watched_cap_ids.push(c.cap_id);
                    }
                }
                for c in &fs_reads {
                    if !watched_cap_ids.contains(&c.cap_id) {
                        watched_cap_ids.push(c.cap_id);
                    }
                }
                Ok(ResolvedToolCap {
                    cap_id: primary,
                    watched_cap_ids,
                    require_approval,
                })
            }
            "board_post" | "board_read" => {
                let swarm_str = args
                    .get("swarm_id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        KernelError::CapabilityDenied(format!(
                            "{tool_name} tool call missing 'swarm_id' string"
                        ))
                    })?;
                let swarm_uuid = uuid::Uuid::parse_str(swarm_str).map_err(|_| {
                    KernelError::InvalidInput(format!("invalid swarm_id '{swarm_str}'"))
                })?;
                let target_swarm = aether_proto::SwarmId(swarm_uuid);
                let need_post = tool_name == "board_post";
                let need_read = tool_name == "board_read";
                let matching: Vec<&CapabilityRecord> = active
                    .iter()
                    .copied()
                    .filter(|cap| match &cap.scope {
                        CapabilityScope::BoardAccess {
                            swarm_id,
                            can_read,
                            can_post,
                        } => {
                            *swarm_id == target_swarm
                                && (!need_post || *can_post)
                                && (!need_read || *can_read)
                        }
                        _ => false,
                    })
                    .collect();
                if matching.is_empty() {
                    return Err(KernelError::CapabilityDenied(format!(
                        "no active BoardAccess capability allows {tool_name} on swarm {target_swarm}"
                    )));
                }
                let require_approval = matching.iter().any(|c| c.require_approval);
                let primary = matching
                    .iter()
                    .find(|c| c.require_approval)
                    .copied()
                    .unwrap_or(matching[0]);
                Ok(ResolvedToolCap {
                    cap_id: primary.cap_id,
                    watched_cap_ids: dedup_ids(&matching),
                    require_approval,
                })
            }
            "delegate_swarm" => {
                let task_count = args
                    .get("task_count")
                    .and_then(|v| v.as_u64())
                    .filter(|n| (1..=8).contains(n))
                    .ok_or_else(|| {
                        KernelError::InvalidInput("delegate_swarm requires 1..=8 tasks".to_string())
                    })? as u32;
                let max_task_budget = args
                    .get("max_task_budget")
                    .and_then(|v| v.as_u64())
                    .filter(|b| *b >= 1)
                    .ok_or_else(|| {
                        KernelError::InvalidInput(
                            "delegate_swarm requires task token_budget >= 1".to_string(),
                        )
                    })?;
                let matching: Vec<&CapabilityRecord> = active
                    .iter()
                    .copied()
                    .filter(|cap| {
                        matches!(
                            &cap.scope,
                            CapabilityScope::Delegate { allow_roles, .. }
                                if allow_roles.contains(&aether_proto::AgentRole::Goldfish)
                        )
                    })
                    .collect();
                if matching.is_empty() {
                    return Err(KernelError::CapabilityDenied(
                        "no active Delegate capability allows Goldfish".to_string(),
                    ));
                }
                let eligible: Vec<(&CapabilityRecord, u64)> = matching
                    .iter()
                    .copied()
                    .filter_map(|cap| match &cap.scope {
                        CapabilityScope::Delegate {
                            max_children,
                            max_child_budget,
                            ..
                        } if *max_children >= task_count
                            && max_task_budget <= *max_child_budget =>
                        {
                            Some((cap, *max_child_budget))
                        }
                        _ => None,
                    })
                    .collect();
                if eligible.is_empty() {
                    return Err(KernelError::AttenuationViolation(format!(
                        "Delegate capability limits exceeded (task_count={task_count}, max_task_budget={max_task_budget})"
                    )));
                }
                let require_approval = eligible.iter().any(|(c, _)| c.require_approval);
                let primary = eligible
                    .iter()
                    .min_by_key(|(c, max_b)| (!c.require_approval, *max_b, c.cap_id))
                    .map(|(c, _)| c.cap_id)
                    .unwrap();
                let caps_only: Vec<&CapabilityRecord> =
                    eligible.into_iter().map(|(c, _)| c).collect();
                Ok(ResolvedToolCap {
                    cap_id: primary,
                    watched_cap_ids: dedup_ids(&caps_only),
                    require_approval,
                })
            }
            "delegate_goldfish" => {
                let budget = args
                    .get("token_budget")
                    .and_then(|v| v.as_u64())
                    .filter(|b| *b >= 1)
                    .ok_or_else(|| {
                        KernelError::CapabilityDenied(
                            "delegate_goldfish tool call requires 'token_budget' >= 1".to_string(),
                        )
                    })?;
                let matching: Vec<&CapabilityRecord> = active
                    .iter()
                    .copied()
                    .filter(|cap| {
                        matches!(
                            &cap.scope,
                            CapabilityScope::Delegate { allow_roles, .. }
                                if allow_roles.contains(&aether_proto::AgentRole::Goldfish)
                        )
                    })
                    .collect();
                if matching.is_empty() {
                    return Err(KernelError::CapabilityDenied(
                        "no active Delegate capability allows Goldfish".to_string(),
                    ));
                }
                let eligible: Vec<(&CapabilityRecord, u64)> = matching
                    .iter()
                    .copied()
                    .filter_map(|cap| match &cap.scope {
                        CapabilityScope::Delegate {
                            max_child_budget, ..
                        } if budget <= *max_child_budget => Some((cap, *max_child_budget)),
                        _ => None,
                    })
                    .collect();
                if eligible.is_empty() {
                    return Err(KernelError::AttenuationViolation(format!(
                        "token_budget={budget} exceeds active Delegate max_child_budget"
                    )));
                }
                let require_approval = eligible.iter().any(|(c, _)| c.require_approval);
                let primary = eligible
                    .iter()
                    .min_by_key(|(c, max_b)| (!c.require_approval, *max_b, c.cap_id))
                    .map(|(c, _)| c.cap_id)
                    .unwrap();
                let caps_only: Vec<&CapabilityRecord> =
                    eligible.into_iter().map(|(c, _)| c).collect();
                Ok(ResolvedToolCap {
                    cap_id: primary,
                    watched_cap_ids: dedup_ids(&caps_only),
                    require_approval,
                })
            }
            "semfs_query" | "recall_query" => {
                let fs_reads: Vec<&CapabilityRecord> = active
                    .iter()
                    .copied()
                    .filter(|cap| matches!(cap.scope, CapabilityScope::FsRead { .. }))
                    .collect();
                if fs_reads.is_empty() {
                    return Err(KernelError::CapabilityDenied(format!(
                        "agent {agent_id} requires an active FsRead capability for {tool_name}"
                    )));
                }
                let semfs_caps: Vec<&CapabilityRecord> = active
                    .iter()
                    .copied()
                    .filter(|cap| matches!(cap.scope, CapabilityScope::SemFsQuery { .. }))
                    .collect();
                if semfs_caps.is_empty() {
                    return Err(KernelError::CapabilityDenied(format!(
                        "agent {agent_id} holds no active SemFsQuery capability"
                    )));
                }
                let require_approval = fs_reads.iter().any(|c| c.require_approval)
                    || semfs_caps.iter().any(|c| c.require_approval);
                let primary = semfs_caps
                    .iter()
                    .find(|c| c.require_approval)
                    .or_else(|| fs_reads.iter().find(|c| c.require_approval))
                    .copied()
                    .unwrap_or(semfs_caps[0]);
                let mut watched_cap_ids = Vec::with_capacity(semfs_caps.len() + fs_reads.len());
                for c in semfs_caps.into_iter().chain(fs_reads) {
                    if !watched_cap_ids.contains(&c.cap_id) {
                        watched_cap_ids.push(c.cap_id);
                    }
                }
                Ok(ResolvedToolCap {
                    cap_id: primary.cap_id,
                    watched_cap_ids,
                    require_approval,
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
            require_approval: false,
            max_calls_per_minute: None,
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
                max_tokens_per_turn: 256,
                allowed_models: vec![],
            },
            &CapabilityScope::Infer {
                max_tokens_per_turn: 512,
                allowed_models: vec![],
            }
        ));
        assert!(!scope_is_subset(
            &CapabilityScope::Infer {
                max_tokens_per_turn: 600,
                allowed_models: vec![],
            },
            &CapabilityScope::Infer {
                max_tokens_per_turn: 512,
                allowed_models: vec![],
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
                allowed_models: vec![],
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
                max_tokens_per_turn: 512,
                allowed_models: vec![],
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

    #[test]
    fn v1_scopes_validation_subset_and_goldfish_rules() {
        // Host validation
        assert!(validate_net_host("api.example.com").is_ok());
        assert!(validate_net_host("1.1.1.1").is_ok());
        assert!(validate_net_host("2001:db8::1").is_ok());
        assert!(validate_net_host("*.example.com").is_err());
        assert!(validate_net_host("example.com.").is_err());
        assert!(validate_net_host("2130706433").is_err());
        assert!(validate_net_host("0177.0.0.1").is_err());
        assert!(validate_net_host("0x7f000001").is_err());
        assert!(validate_net_host("127.1").is_err());
        assert!(validate_net_host("[::1]").is_err());
        assert!(validate_net_host("2001:0db8::1").is_err());

        let net_parent = CapabilityScope::Net {
            allowed_hosts: vec!["api.example.com".into(), "docs.example.com".into()],
            allowed_ports: vec![80, 443],
            allow_http: true,
            max_response_bytes: 100_000,
            allowed_methods: vec![
                aether_proto::HttpMethod::Get,
                aether_proto::HttpMethod::Head,
            ],
        };
        assert!(validate_scope_structure(&net_parent).is_ok());
        assert!(is_goldfish_allowed_scope(&net_parent));

        let net_mut = CapabilityScope::Net {
            allowed_hosts: vec!["api.example.com".into()],
            allowed_ports: vec![443],
            allow_http: false,
            max_response_bytes: 100_000,
            allowed_methods: vec![
                aether_proto::HttpMethod::Get,
                aether_proto::HttpMethod::Post,
            ],
        };
        assert!(validate_scope_structure(&net_mut).is_ok());
        assert!(!is_goldfish_allowed_scope(&net_mut));

        let net_child_ok = CapabilityScope::Net {
            allowed_hosts: vec!["API.example.com".into()],
            allowed_ports: vec![443],
            allow_http: false,
            max_response_bytes: 65_536,
            allowed_methods: vec![aether_proto::HttpMethod::Get],
        };
        assert!(scope_is_subset(&net_child_ok, &net_parent));
        assert!(!scope_is_subset(&net_parent, &net_child_ok));
        assert!(!scope_is_subset(&net_mut, &net_parent));

        assert!(validate_scope_structure(&CapabilityScope::Net {
            allowed_hosts: vec!["example.com".into()],
            allowed_ports: vec![443],
            allow_http: false,
            max_response_bytes: MAX_NET_RESPONSE_BYTES + 1,
            allowed_methods: vec![aether_proto::HttpMethod::Get],
        })
        .is_err());

        assert!(validate_scope_structure(&CapabilityScope::Net {
            allowed_hosts: vec!["example.com".into()],
            allowed_ports: vec![443],
            allow_http: false,
            max_response_bytes: 1024,
            allowed_methods: vec![],
        })
        .is_err());

        // BoardAccess attenuation & omission during generic Goldfish attenuation
        let sid = aether_proto::SwarmId::new();
        let board_rw = CapabilityScope::BoardAccess {
            swarm_id: sid,
            can_read: true,
            can_post: true,
        };
        let board_ro = CapabilityScope::BoardAccess {
            swarm_id: sid,
            can_read: true,
            can_post: false,
        };
        assert!(validate_scope_structure(&board_rw).is_ok());
        assert!(validate_scope_structure(&CapabilityScope::BoardAccess {
            swarm_id: sid,
            can_read: false,
            can_post: false,
        })
        .is_err());
        assert!(is_goldfish_allowed_scope(&board_rw));
        assert!(scope_is_subset(&board_ro, &board_rw));
        assert!(!scope_is_subset(&board_rw, &board_ro));

        // SemFsWrite is Elephant-only and validates absolute path
        let semfs_w = CapabilityScope::SemFsWrite {
            root: PathBuf::from("/tmp/ws"),
        };
        assert!(validate_scope_structure(&semfs_w).is_ok());
        assert!(!is_goldfish_allowed_scope(&semfs_w));
        assert!(scope_is_subset(
            &CapabilityScope::SemFsWrite {
                root: PathBuf::from("/tmp/ws/sub")
            },
            &semfs_w
        ));
        assert!(!scope_is_subset(
            &CapabilityScope::SemFsWrite {
                root: PathBuf::from("/tmp/ws2")
            },
            &semfs_w
        ));
        assert!(scope_matches_path_bounds(
            &semfs_w,
            &[PathBuf::from("/tmp")]
        ));
        assert!(!scope_matches_path_bounds(
            &semfs_w,
            &[PathBuf::from("/var")]
        ));

        // Delegate is Elephant-only and supports Elephant + Goldfish in v2.0 (max_children <= 32)
        let del_parent = CapabilityScope::Delegate {
            max_children: 3,
            max_child_budget: 200,
            allow_roles: vec![aether_proto::AgentRole::Goldfish],
        };
        assert!(validate_scope_structure(&del_parent).is_ok());
        assert!(!is_goldfish_allowed_scope(&del_parent));
        let del_e2e = CapabilityScope::Delegate {
            max_children: 2,
            max_child_budget: 100,
            allow_roles: vec![
                aether_proto::AgentRole::Elephant,
                aether_proto::AgentRole::Goldfish,
            ],
        };
        assert!(validate_scope_structure(&del_e2e).is_ok());
        assert!(!scope_is_subset(&del_e2e, &del_parent));
        assert!(validate_scope_structure(&CapabilityScope::Delegate {
            max_children: MAX_DELEGATE_CHILDREN + 1,
            max_child_budget: 100,
            allow_roles: vec![aether_proto::AgentRole::Goldfish],
        })
        .is_err());
        assert!(scope_is_subset(
            &CapabilityScope::Delegate {
                max_children: 2,
                max_child_budget: 150,
                allow_roles: vec![aether_proto::AgentRole::Goldfish],
            },
            &del_parent
        ));
        assert!(!scope_is_subset(
            &CapabilityScope::Delegate {
                max_children: 4,
                max_child_budget: 150,
                allow_roles: vec![aether_proto::AgentRole::Goldfish],
            },
            &del_parent
        ));

        // Goldfish readonly attenuation preserves Net caps
        let ele = AgentId::new();
        let net_cap = mk_cap(ele, None, net_parent.clone(), 10_000, 1);
        let net_mut_cap = mk_cap(ele, None, net_mut, 10_000, 4);
        let board_cap = mk_cap(ele, None, board_rw, 10_000, 5);
        let sw_cap = mk_cap(ele, None, semfs_w, 10_000, 2);
        let del_cap = mk_cap(ele, None, del_parent, 10_000, 3);
        let derived = attenuate_goldfish_readonly(
            &[net_cap, net_mut_cap, board_cap, sw_cap, del_cap],
            None,
            5_000,
            1_000,
        );
        assert_eq!(derived.len(), 1);
        assert_eq!(derived[0].scope, net_parent);
        assert_eq!(derived[0].expires_at_ms, 6_000);
    }

    #[test]
    fn resolve_tool_cap_v1_and_n7_workdir() {
        let mut table = CapabilityTable::new();
        let agent = AgentId::new();
        let tok = CancellationToken::new();
        let now = 1_000;

        let exec = mk_cap(
            agent,
            None,
            CapabilityScope::Exec {
                allowed_bins: vec![PathBuf::from("/usr/bin/echo")],
                workdir: PathBuf::from("/tmp/ws"),
                ro_binds: vec![PathBuf::from("/tmp/ws")],
                rw_binds: vec![],
            },
            5_000,
            1,
        );
        let net = mk_cap(
            agent,
            None,
            CapabilityScope::Net {
                allowed_hosts: vec!["api.example.com".into()],
                allowed_ports: vec![443],
                allow_http: false,
                max_response_bytes: 4096,
                allowed_methods: aether_proto::default_net_allowed_methods(),
            },
            5_000,
            2,
        );
        let fs_read = mk_cap(
            agent,
            None,
            CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/ws"),
            },
            5_000,
            3,
        );
        let semfs_write = mk_cap(
            agent,
            None,
            CapabilityScope::SemFsWrite {
                root: PathBuf::from("/tmp/ws/docs"),
            },
            5_000,
            4,
        );
        let delegate = mk_cap(
            agent,
            None,
            CapabilityScope::Delegate {
                max_children: 2,
                max_child_budget: 200,
                allow_roles: vec![aether_proto::AgentRole::Goldfish],
            },
            5_000,
            5,
        );

        for c in [&exec, &net, &fs_read, &semfs_write, &delegate] {
            table.insert(c.clone(), &tok);
        }

        // N7: exec workdir validated with validate_abs_path
        assert!(matches!(
            table.resolve_tool_cap(
                agent,
                "exec",
                &serde_json::json!({"bin": "/usr/bin/echo", "workdir": "/tmp/ws/../etc"}),
                now,
            ),
            Err(KernelError::InvalidInput(_))
        ));
        assert!(matches!(
            table.resolve_tool_cap(
                agent,
                "exec",
                &serde_json::json!({"bin": "/usr/bin/echo", "workdir": "relative/dir"}),
                now,
            ),
            Err(KernelError::InvalidInput(_))
        ));
        assert_eq!(
            table
                .resolve_tool_cap(
                    agent,
                    "exec",
                    &serde_json::json!({"bin": "/usr/bin/echo", "workdir": "/tmp/ws/sub"}),
                    now,
                )
                .unwrap(),
            exec.cap_id
        );

        // http_fetch pre-normalized args
        assert_eq!(
            table
                .resolve_tool_cap(
                    agent,
                    "http_fetch",
                    &serde_json::json!({"_scheme": "https", "_host": "api.example.com", "_port": 443}),
                    now,
                )
                .unwrap(),
            net.cap_id
        );
        assert!(table
            .resolve_tool_cap(
                agent,
                "http_fetch",
                &serde_json::json!({"_scheme": "http", "_host": "api.example.com", "_port": 443}),
                now,
            )
            .is_err());
        assert!(table
            .resolve_tool_cap(
                agent,
                "http_fetch",
                &serde_json::json!({"_scheme": "https", "_host": "evil.com", "_port": 443}),
                now,
            )
            .is_err());

        // semfs_index requires both FsRead and SemFsWrite covering root_path
        assert_eq!(
            table
                .resolve_tool_cap(
                    agent,
                    "semfs_index",
                    &serde_json::json!({"root_path": "/tmp/ws/docs/sub"}),
                    now,
                )
                .unwrap(),
            semfs_write.cap_id
        );
        assert!(table
            .resolve_tool_cap(
                agent,
                "semfs_index",
                &serde_json::json!({"root_path": "/tmp/ws/other"}),
                now,
            )
            .is_err());

        // delegate_goldfish checks token_budget
        assert_eq!(
            table
                .resolve_tool_cap(
                    agent,
                    "delegate_goldfish",
                    &serde_json::json!({"token_budget": 100}),
                    now,
                )
                .unwrap(),
            delegate.cap_id
        );
        assert!(table
            .resolve_tool_cap(
                agent,
                "delegate_goldfish",
                &serde_json::json!({"token_budget": 201}),
                now,
            )
            .is_err());
        assert!(table
            .resolve_tool_cap(
                agent,
                "delegate_goldfish",
                &serde_json::json!({"token_budget": 0}),
                now,
            )
            .is_err());

        // Revoking FsRead blocks semfs_index
        table.revoke_cascade(fs_read.cap_id).unwrap();
        assert!(table
            .resolve_tool_cap(
                agent,
                "semfs_index",
                &serde_json::json!({"root_path": "/tmp/ws/docs"}),
                now,
            )
            .is_err());
    }

    #[test]
    fn require_approval_or_merge_and_dual_cap_resolution() {
        let agent = AgentId::new();
        let now = 1_000;

        // Goldfish readonly attenuation OR-merges require_approval when deduplicating identical scopes.
        let mut ungated_fs = mk_cap(
            agent,
            None,
            CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/ws"),
            },
            10_000,
            1,
        );
        ungated_fs.require_approval = false;
        let mut gated_fs = mk_cap(
            agent,
            None,
            CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/ws"),
            },
            9_000,
            2,
        );
        gated_fs.require_approval = true;
        let derived =
            attenuate_goldfish_readonly(&[ungated_fs, gated_fs.clone()], None, 20_000, now);
        assert_eq!(derived.len(), 1);
        assert!(derived[0].require_approval);
        // Must clamp to min(existing_exp, parent_exp) so child never outlives gated_fs.
        assert_eq!(derived[0].expires_at_ms, 9_000);
        assert_eq!(derived[0].parent_cap_id, gated_fs.cap_id);

        // Dual-cap OR aggregation: gated FsRead + ungated SemFsQuery -> require_approval = true
        // and BOTH cap IDs are watched.
        let mut table = CapabilityTable::new();
        let tok = CancellationToken::new();
        let mut fs_read = mk_cap(
            agent,
            None,
            CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/ws"),
            },
            10_000,
            1,
        );
        fs_read.require_approval = true;
        let semfs_q = mk_cap(
            agent,
            None,
            CapabilityScope::SemFsQuery {
                path_prefix: PathBuf::from("/tmp/ws"),
            },
            10_000,
            2,
        );
        table.insert(fs_read.clone(), &tok);
        table.insert(semfs_q.clone(), &tok);

        let resolved = table
            .resolve_tool_cap_with_approval(
                agent,
                "semfs_query",
                &serde_json::json!({"query": "secret"}),
                now,
            )
            .unwrap();
        assert!(resolved.require_approval);
        assert_eq!(resolved.cap_id, fs_read.cap_id);
        assert!(resolved.watched_cap_ids.contains(&fs_read.cap_id));
        assert!(resolved.watched_cap_ids.contains(&semfs_q.cap_id));

        // Infer deterministic selection: highest max_tokens_per_turn, ties broken by
        // require_approval = true, then cap_id asc; require_approval is OR across all active Infer caps.
        let mut infer_high_ungated = mk_cap(
            agent,
            None,
            CapabilityScope::Infer {
                max_tokens_per_turn: 512,
                allowed_models: vec![],
            },
            10_000,
            3,
        );
        infer_high_ungated.require_approval = false;
        let mut infer_low_gated = mk_cap(
            agent,
            None,
            CapabilityScope::Infer {
                max_tokens_per_turn: 256,
                allowed_models: vec![],
            },
            10_000,
            4,
        );
        infer_low_gated.require_approval = true;
        table.insert(infer_high_ungated.clone(), &tok);
        table.insert(infer_low_gated.clone(), &tok);

        let infer_res = table.resolve_infer_cap_with_approval(agent, now).unwrap();
        assert_eq!(infer_res.cap_id, infer_high_ungated.cap_id);
        assert!(infer_res.require_approval);
        assert!(infer_res
            .watched_cap_ids
            .contains(&infer_high_ungated.cap_id));
        assert!(infer_res.watched_cap_ids.contains(&infer_low_gated.cap_id));

        // Tie-breaker test on equal max_tokens_per_turn.
        let mut t2 = CapabilityTable::new();
        let mut i1 = mk_cap(
            agent,
            None,
            CapabilityScope::Infer {
                max_tokens_per_turn: 256,
                allowed_models: vec![],
            },
            10_000,
            1,
        );
        i1.require_approval = false;
        let mut i2 = mk_cap(
            agent,
            None,
            CapabilityScope::Infer {
                max_tokens_per_turn: 256,
                allowed_models: vec![],
            },
            10_000,
            2,
        );
        i2.require_approval = true;
        t2.insert(i1, &tok);
        t2.insert(i2.clone(), &tok);
        let tie_res = t2.resolve_infer_cap_with_approval(agent, now).unwrap();
        assert_eq!(tie_res.cap_id, i2.cap_id);
        assert!(tie_res.require_approval);
    }

    #[test]
    fn audit_fixes_recall_query_root_rel_join_and_ttl_clamp() {
        let agent = AgentId::new();
        let now = 1_000;
        let tok = CancellationToken::new();
        let mut table = CapabilityTable::new();

        // 1. Multi-cap FsRead: ungated /ws + gated /ws/secret.
        let ws_cap = mk_cap(
            agent,
            None,
            CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/ws"),
            },
            10_000,
            1,
        );
        let mut secret_cap = mk_cap(
            agent,
            None,
            CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/ws/secret"),
            },
            10_000,
            2,
        );
        secret_cap.require_approval = true;
        let semfs_q = mk_cap(
            agent,
            None,
            CapabilityScope::SemFsQuery {
                path_prefix: PathBuf::from("/tmp/ws"),
            },
            10_000,
            3,
        );
        table.insert(ws_cap.clone(), &tok);
        table.insert(secret_cap.clone(), &tok);
        table.insert(semfs_q.clone(), &tok);

        // Passing root="/tmp/ws" + rel_path="secret/key" must NOT bypass secret_cap.
        let combined = table
            .resolve_tool_cap_with_approval(
                agent,
                "fs_read",
                &serde_json::json!({"root": "/tmp/ws", "rel_path": "secret/key"}),
                now,
            )
            .unwrap();
        assert!(combined.require_approval);
        assert_eq!(combined.cap_id, secret_cap.cap_id);
        assert!(combined.watched_cap_ids.contains(&ws_cap.cap_id));
        assert!(combined.watched_cap_ids.contains(&secret_cap.cap_id));

        // Lexical "./secret/key" also hits secret_cap.
        let dotted = table
            .resolve_tool_cap_with_approval(
                agent,
                "fs_read",
                &serde_json::json!({"root": "/tmp/ws", "rel_path": "./secret/key"}),
                now,
            )
            .unwrap();
        assert!(dotted.require_approval);
        assert_eq!(dotted.cap_id, secret_cap.cap_id);

        // Non-secret sibling path stays ungated.
        let public = table
            .resolve_tool_cap_with_approval(
                agent,
                "fs_read",
                &serde_json::json!({"root": "/tmp/ws", "rel_path": "public/readme.md"}),
                now,
            )
            .unwrap();
        assert!(!public.require_approval);
        assert_eq!(public.cap_id, ws_cap.cap_id);

        // Traversal and mismatched absolute rel_path are denied.
        assert!(table
            .resolve_tool_cap_with_approval(
                agent,
                "fs_read",
                &serde_json::json!({"root": "/tmp/ws", "rel_path": "secret/../public/a"}),
                now,
            )
            .is_err());
        assert!(table
            .resolve_tool_cap_with_approval(
                agent,
                "fs_read",
                &serde_json::json!({"root": "/tmp/ws/public", "rel_path": "/tmp/ws/secret/k"}),
                now,
            )
            .is_err());

        // 2. recall_query resolves identically to semfs_query (dual-cap OR aggregation).
        let recall = table
            .resolve_tool_cap_with_approval(
                agent,
                "recall_query",
                &serde_json::json!({"query": "notes"}),
                now,
            )
            .unwrap();
        assert!(recall.require_approval);
        assert_eq!(recall.cap_id, secret_cap.cap_id);
        assert!(recall.watched_cap_ids.contains(&semfs_q.cap_id));
        assert!(recall.watched_cap_ids.contains(&secret_cap.cap_id));

        // 3. attenuate_goldfish_readonly TTL clamp in BOTH orderings (never outlives parent_cap_id).
        let mut short_gated = mk_cap(
            agent,
            None,
            CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/x"),
            },
            5_000,
            10,
        );
        short_gated.require_approval = true;
        let long_ungated = mk_cap(
            agent,
            None,
            CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/x"),
            },
            10_000,
            11,
        );
        let d_gated_first = attenuate_goldfish_readonly(
            &[short_gated.clone(), long_ungated.clone()],
            None,
            20_000,
            now,
        );
        assert_eq!(d_gated_first.len(), 1);
        assert!(d_gated_first[0].require_approval);
        assert_eq!(d_gated_first[0].parent_cap_id, short_gated.cap_id);
        assert_eq!(d_gated_first[0].expires_at_ms, 5_000);

        let d_ungated_first =
            attenuate_goldfish_readonly(&[long_ungated, short_gated.clone()], None, 20_000, now);
        assert_eq!(d_ungated_first.len(), 1);
        assert!(d_ungated_first[0].require_approval);
        assert_eq!(d_ungated_first[0].parent_cap_id, short_gated.cap_id);
        assert_eq!(d_ungated_first[0].expires_at_ms, 5_000);

        // Short ungated followed by long gated: min(5_000, 10_000) = 5_000 <= parent's 10_000.
        let short_ungated = mk_cap(
            agent,
            None,
            CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/y"),
            },
            5_000,
            20,
        );
        let mut long_gated = mk_cap(
            agent,
            None,
            CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/y"),
            },
            10_000,
            21,
        );
        long_gated.require_approval = true;
        let d_short_then_long_gated =
            attenuate_goldfish_readonly(&[short_ungated, long_gated.clone()], None, 20_000, now);
        assert_eq!(d_short_then_long_gated.len(), 1);
        assert!(d_short_then_long_gated[0].require_approval);
        assert_eq!(d_short_then_long_gated[0].parent_cap_id, long_gated.cap_id);
        assert_eq!(d_short_then_long_gated[0].expires_at_ms, 5_000);
    }

    #[test]
    fn secret_use_validation_attenuation_goldfish_ban_and_dual_cap_http() {
        let su_parent = CapabilityScope::SecretUse {
            secret_name: "api_tok".into(),
            allowed_hosts: vec!["api.example.com".into(), "127.0.0.1".into()],
            header_name: "Authorization".into(),
            scheme_prefix: Some("Bearer".into()),
        };
        assert!(validate_scope_structure(&su_parent).is_ok());
        assert!(!is_goldfish_allowed_scope(&su_parent));

        // Invalid secret name / host / header / scheme rejected.
        assert!(validate_scope_structure(&CapabilityScope::SecretUse {
            secret_name: "bad/name".into(),
            allowed_hosts: vec!["api.example.com".into()],
            header_name: "Authorization".into(),
            scheme_prefix: None,
        })
        .is_err());
        assert!(validate_scope_structure(&CapabilityScope::SecretUse {
            secret_name: "api_tok".into(),
            allowed_hosts: vec![],
            header_name: "Authorization".into(),
            scheme_prefix: None,
        })
        .is_err());
        assert!(validate_scope_structure(&CapabilityScope::SecretUse {
            secret_name: "api_tok".into(),
            allowed_hosts: vec!["*.example.com".into()],
            header_name: "Authorization".into(),
            scheme_prefix: None,
        })
        .is_err());
        assert!(validate_scope_structure(&CapabilityScope::SecretUse {
            secret_name: "api_tok".into(),
            allowed_hosts: vec!["api.example.com".into()],
            header_name: "Cookie".into(),
            scheme_prefix: None,
        })
        .is_err());
        assert!(validate_scope_structure(&CapabilityScope::SecretUse {
            secret_name: "api_tok".into(),
            allowed_hosts: vec!["api.example.com".into()],
            header_name: "Authorization".into(),
            scheme_prefix: Some("bad prefix".into()),
        })
        .is_err());

        // Subset attenuation: hosts may narrow (case-insensitive); name/header/scheme immutable.
        let su_narrow = CapabilityScope::SecretUse {
            secret_name: "api_tok".into(),
            allowed_hosts: vec!["API.example.com".into()],
            header_name: "authorization".into(),
            scheme_prefix: Some("Bearer".into()),
        };
        assert!(scope_is_subset(&su_narrow, &su_parent));
        assert!(!scope_is_subset(&su_parent, &su_narrow));
        assert!(!scope_is_subset(
            &CapabilityScope::SecretUse {
                secret_name: "other".into(),
                allowed_hosts: vec!["api.example.com".into()],
                header_name: "Authorization".into(),
                scheme_prefix: Some("Bearer".into()),
            },
            &su_parent
        ));
        assert!(!scope_is_subset(
            &CapabilityScope::SecretUse {
                secret_name: "api_tok".into(),
                allowed_hosts: vec!["api.example.com".into()],
                header_name: "X-API-Key".into(),
                scheme_prefix: Some("Bearer".into()),
            },
            &su_parent
        ));
        assert!(!scope_is_subset(
            &CapabilityScope::SecretUse {
                secret_name: "api_tok".into(),
                allowed_hosts: vec!["api.example.com".into()],
                header_name: "Authorization".into(),
                scheme_prefix: None,
            },
            &su_parent
        ));

        // Goldfish attenuation strips SecretUse.
        let agent = AgentId::new();
        let tok = CancellationToken::new();
        let now = 1_000;
        let su_cap = mk_cap(agent, None, su_parent.clone(), 10_000, 1);
        assert!(
            attenuate_goldfish_readonly(std::slice::from_ref(&su_cap), None, 5_000, now).is_empty()
        );

        // Dual-cap http_fetch pins primary to Net cap, ORs require_approval, watches both caps.
        let mut table = CapabilityTable::new();
        let net_cap = mk_cap(
            agent,
            None,
            CapabilityScope::Net {
                allowed_hosts: vec!["api.example.com".into()],
                allowed_ports: vec![443],
                allow_http: false,
                max_response_bytes: 4096,
                allowed_methods: vec![aether_proto::HttpMethod::Get],
            },
            10_000,
            1,
        );
        let mut gated_su = su_cap.clone();
        gated_su.require_approval = true;
        table.insert(net_cap.clone(), &tok);
        table.insert(gated_su.clone(), &tok);

        let res = table
            .resolve_tool_cap_with_approval(
                agent,
                "http_fetch",
                &serde_json::json!({
                    "_scheme": "https",
                    "_host": "api.example.com",
                    "_port": 443,
                    "_method": "GET",
                    "_auth_secret": "api_tok"
                }),
                now,
            )
            .unwrap();
        assert_eq!(res.cap_id, net_cap.cap_id);
        assert!(res.require_approval);
        assert_eq!(res.watched_cap_ids, vec![net_cap.cap_id, gated_su.cap_id]);

        // Conflicting SecretUse header/scheme fails closed.
        let conflict = mk_cap(
            agent,
            None,
            CapabilityScope::SecretUse {
                secret_name: "api_tok".into(),
                allowed_hosts: vec!["api.example.com".into()],
                header_name: "X-API-Key".into(),
                scheme_prefix: None,
            },
            10_000,
            2,
        );
        table.insert(conflict, &tok);
        assert!(matches!(
            table.resolve_secret_use_caps(agent, "api_tok", "api.example.com", now),
            Err(KernelError::CapabilityDenied(_))
        ));
    }

    #[test]
    fn infer_allowed_models_validation_attenuation_and_resolution() {
        assert!(validate_model_name("gpt-4o:2024/11._v1").is_ok());
        assert!(validate_model_name("").is_err());
        assert!(validate_model_name("-m").is_err());
        assert!(validate_model_name("--output-format").is_err());
        // Local servers often name a model after its path.
        assert!(validate_model_name("/models/llama-3.gguf").is_ok());
        assert!(validate_model_name("bad model").is_err());
        assert!(validate_model_name(&"m".repeat(MAX_MODEL_NAME_LEN + 1)).is_err());

        let too_many: Vec<String> = (0..=MAX_ALLOWED_MODELS).map(|i| format!("m-{i}")).collect();
        assert!(validate_scope_structure(&CapabilityScope::Infer {
            max_tokens_per_turn: 128,
            allowed_models: too_many,
        })
        .is_err());

        let unrestricted = CapabilityScope::Infer {
            max_tokens_per_turn: 512,
            allowed_models: vec![],
        };
        let two = CapabilityScope::Infer {
            max_tokens_per_turn: 256,
            allowed_models: vec!["fast-1".into(), "smart-1".into()],
        };
        let one = CapabilityScope::Infer {
            max_tokens_per_turn: 128,
            allowed_models: vec!["fast-1".into()],
        };
        assert!(scope_is_subset(&two, &unrestricted));
        assert!(scope_is_subset(&one, &two));
        assert!(!scope_is_subset(&unrestricted, &two));
        assert!(!scope_is_subset(&two, &one));

        let agent = AgentId::new();
        let tok = CancellationToken::new();
        let now = 1_000;
        let mut table = CapabilityTable::new();
        let c1 = mk_cap(agent, None, two.clone(), 10_000, 1);
        let mut c2 = mk_cap(agent, None, one.clone(), 10_000, 2);
        c2.require_approval = true;
        table.insert(c1.clone(), &tok);
        table.insert(c2.clone(), &tok);

        // fast-1 matches both c1 (256, ungated) and c2 (128, gated) -> primary c1, OR gated.
        let r_fast = table
            .resolve_infer_cap_for_model(agent, "fast-1", now)
            .unwrap();
        assert_eq!(r_fast.cap_id, c1.cap_id);
        assert!(r_fast.require_approval);
        assert_eq!(r_fast.watched_cap_ids, vec![c1.cap_id, c2.cap_id]);

        // smart-1 matches only c1 (ungated).
        let r_smart = table
            .resolve_infer_cap_for_model(agent, "smart-1", now)
            .unwrap();
        assert_eq!(r_smart.cap_id, c1.cap_id);
        assert!(!r_smart.require_approval);
        assert_eq!(r_smart.watched_cap_ids, vec![c1.cap_id]);

        // Unlisted model fails closed.
        assert!(matches!(
            table.resolve_infer_cap_for_model(agent, "other-1", now),
            Err(KernelError::CapabilityDenied(_))
        ));

        // Goldfish preserves allowed_models verbatim and tightens rpm via tightest_rate_limit.
        let mut c_rpm_none = mk_cap(agent, None, one.clone(), 10_000, 1);
        c_rpm_none.max_calls_per_minute = None;
        let mut c_rpm_two = mk_cap(agent, None, one.clone(), 10_000, 2);
        c_rpm_two.max_calls_per_minute = Some(2);
        let derived = attenuate_goldfish_readonly(&[c_rpm_none, c_rpm_two], None, 5_000, now);
        assert_eq!(derived.len(), 1);
        assert_eq!(derived[0].scope, one);
        assert_eq!(derived[0].max_calls_per_minute, Some(2));
    }

    #[test]
    fn rate_limit_helpers_sliding_window_atomic_and_cleanup() {
        assert!(validate_rate_limit(None).is_ok());
        assert!(validate_rate_limit(Some(1)).is_ok());
        assert!(validate_rate_limit(Some(MAX_CALLS_PER_MINUTE)).is_ok());
        assert!(validate_rate_limit(Some(0)).is_err());
        assert!(validate_rate_limit(Some(MAX_CALLS_PER_MINUTE + 1)).is_err());

        assert_eq!(tightest_rate_limit(None, None), None);
        assert_eq!(tightest_rate_limit(Some(5), None), Some(5));
        assert_eq!(tightest_rate_limit(None, Some(5)), Some(5));
        assert_eq!(tightest_rate_limit(Some(5), Some(2)), Some(2));

        assert!(rate_limit_is_subset(None, None));
        assert!(rate_limit_is_subset(Some(5), None));
        assert!(rate_limit_is_subset(Some(2), Some(5)));
        assert!(!rate_limit_is_subset(Some(6), Some(5)));
        assert!(!rate_limit_is_subset(None, Some(5)));

        let agent = AgentId::new();
        let child_agent = AgentId::new();
        let tok = CancellationToken::new();
        let mut table = CapabilityTable::new();

        let mut c_fast = mk_cap(
            agent,
            None,
            CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/ws"),
            },
            1_000_000,
            1,
        );
        c_fast.max_calls_per_minute = Some(2);
        let mut c_tight = mk_cap(
            agent,
            None,
            CapabilityScope::SemFsQuery {
                path_prefix: PathBuf::from("/tmp/ws"),
            },
            1_000_000,
            2,
        );
        c_tight.max_calls_per_minute = Some(1);
        let child_cap = mk_cap(
            child_agent,
            Some(c_fast.cap_id),
            CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/ws/sub"),
            },
            1_000_000,
            3,
        );

        table.insert(c_fast.clone(), &tok);
        table.insert(c_tight.clone(), &tok);
        table.insert(child_cap.clone(), &tok);

        // Call 1 passes both atomically.
        assert!(table
            .check_and_record_rate_limits(&[c_fast.cap_id, c_tight.cap_id], 1_000)
            .is_ok());
        // Call 2 fails on c_tight; c_fast must NOT have been charged.
        assert!(matches!(
            table.check_and_record_rate_limits(&[c_fast.cap_id, c_tight.cap_id], 2_000),
            Err(KernelError::RateLimited { cap_id, limit: 1, window_ms: RATE_LIMIT_WINDOW_MS })
                if cap_id == c_tight.cap_id
        ));
        assert_eq!(table.rate_windows.get(&c_fast.cap_id).unwrap().len(), 1);
        // c_fast alone still has 1 slot left.
        assert!(table
            .check_and_record_rate_limits(&[c_fast.cap_id], 3_000)
            .is_ok());
        assert!(matches!(
            table.check_and_record_rate_limits(&[c_fast.cap_id], 4_000),
            Err(KernelError::RateLimited { .. })
        ));
        // After 60s window expires from call 1 (t=1_000), call at t=61_000 succeeds.
        assert!(table
            .check_and_record_rate_limits(&[c_fast.cap_id], 61_000)
            .is_ok());

        // revoke_cascade cleans rate_windows.
        table.revoke_cascade(c_tight.cap_id).unwrap();
        assert!(!table.rate_windows.contains_key(&c_tight.cap_id));

        // remove_caps_for_agents cleans surviving parent's children vec.
        assert_eq!(table.remove_caps_for_agents(&[child_agent]), 1);
        assert!(table.get(child_cap.cap_id).is_none());
        assert!(table.token_for(child_cap.cap_id).is_none());
        assert!(!table.children.contains_key(&c_fast.cap_id));
    }
}
