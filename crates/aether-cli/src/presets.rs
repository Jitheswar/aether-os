//! Deterministic client-side capability presets (`chat`, `reader`, `coder`,
//! `researcher`, `reviewer`) expanding into explicit narrow `CapabilityScope` lists,
//! atomic `SpawnAgent.approval_scopes`, and sensible token budgets.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use aether_proto::{
    default_net_allowed_methods, AgentId, AgentRole, CapabilityScope, Effort, ErrorCode,
    HttpMethod, ProtocolError, SyscallRequest,
};
use clap::ValueEnum;

/// Default token budgets per preset category.
pub const DEFAULT_CHAT_BUDGET: u64 = 100_000;
pub const DEFAULT_CODER_BUDGET: u64 = 200_000;
pub const DEFAULT_REVIEWER_BUDGET: u64 = 25_000;
pub const DEFAULT_RESEARCHER_RPM: u32 = 30;
pub const DEFAULT_CHAT_MAX_CONTEXT: u32 = 16_384;
pub const DEFAULT_CODER_MAX_CONTEXT: u32 = 32_768;

/// Conservative non-interpreter utilities allowed by default in the `coder` preset.
/// Shells, interpreters, and build tools require explicit `--exec-bin <PATH>`.
pub const CODER_DEFAULT_BINS: &[&str] = &[
    "/usr/bin/ls",
    "/usr/bin/cat",
    "/usr/bin/head",
    "/usr/bin/tail",
    "/usr/bin/wc",
    "/usr/bin/diff",
    "/usr/bin/grep",
    "/usr/bin/rg",
];

/// Names commonly associated with interpreters/shells that merit a warning on `--exec-bin`.
const INTERPRETER_BASENAMES: &[&str] = &[
    "sh", "bash", "zsh", "dash", "fish", "python", "python3", "perl", "ruby", "node", "deno",
    "bun", "awk", "sed", "env",
];

/// Supported capability presets for `aether agent spawn --preset` and `aether chat --preset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PresetKind {
    Chat,
    Reader,
    Coder,
    Researcher,
    Reviewer,
}

impl PresetKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chat => "chat",
            Self::Reader => "reader",
            Self::Coder => "coder",
            Self::Researcher => "researcher",
            Self::Reviewer => "reviewer",
        }
    }
}

/// Expanded parameters produced by [`expand_preset`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpandedPreset {
    pub role: AgentRole,
    pub token_budget: u64,
    pub max_context_tokens: u32,
    pub initial_scopes: Vec<CapabilityScope>,
    pub approval_scopes: Vec<CapabilityScope>,
    pub path_bounds: Option<Vec<PathBuf>>,
    pub require_approval: bool,
    pub max_calls_per_minute: Option<u32>,
    pub warnings: Vec<String>,
}

/// Input options for [`expand_preset`].
#[derive(Debug, Clone)]
pub struct PresetInput {
    pub preset: PresetKind,
    pub workspace: Option<PathBuf>,
    pub parent_id: Option<AgentId>,
    pub no_approval: bool,
    pub require_approval: bool,
    pub exec_bins: Vec<PathBuf>,
    pub token_budget: Option<u64>,
    pub max_context_tokens: Option<u32>,
    pub max_calls_per_minute: Option<u32>,
    pub extra_scopes: Vec<CapabilityScope>,
    pub extra_path_bounds: Vec<PathBuf>,
}

fn invalid(message: impl Into<String>) -> ProtocolError {
    ProtocolError {
        code: ErrorCode::InvalidRequest,
        message: message.into(),
    }
}

/// Validates and canonicalizes a `--workspace` directory, refusing a symlinked leaf.
pub fn resolve_workspace_dir(ws: &Path) -> Result<PathBuf, ProtocolError> {
    let meta = fs::symlink_metadata(ws)
        .map_err(|e| invalid(format!("cannot inspect --workspace {}: {e}", ws.display())))?;
    if meta.file_type().is_symlink() {
        return Err(invalid(format!(
            "--workspace '{}' must not be a symlink",
            ws.display()
        )));
    }
    if !meta.file_type().is_dir() {
        return Err(invalid(format!(
            "--workspace '{}' is not a directory",
            ws.display()
        )));
    }
    fs::canonicalize(ws).map_err(|e| {
        invalid(format!(
            "failed to canonicalize --workspace {}: {e}",
            ws.display()
        ))
    })
}

/// Probes and canonicalizes executable regular files from `paths`.
fn probe_bins<I, P>(paths: I, strict: bool) -> Result<Vec<PathBuf>, ProtocolError>
where
    I: IntoIterator<Item = P>,
    P: AsRef<Path>,
{
    let mut out = Vec::new();
    for raw in paths {
        let p = raw.as_ref();
        let canon = match fs::canonicalize(p) {
            Ok(c) => c,
            Err(e) if strict => {
                return Err(invalid(format!(
                    "--exec-bin '{}' cannot be resolved: {e}",
                    p.display()
                )));
            }
            Err(_) => continue,
        };
        let meta = match fs::metadata(&canon) {
            Ok(m) => m,
            Err(e) if strict => {
                return Err(invalid(format!(
                    "--exec-bin '{}' cannot be inspected: {e}",
                    p.display()
                )));
            }
            Err(_) => continue,
        };
        if !meta.is_file() || (meta.permissions().mode() & 0o111) == 0 {
            if strict {
                return Err(invalid(format!(
                    "--exec-bin '{}' is not an executable regular file",
                    p.display()
                )));
            }
            continue;
        }
        if !out.contains(&canon) {
            out.push(canon);
        }
    }
    Ok(out)
}

fn is_interpreter_bin(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    INTERPRETER_BASENAMES.iter().any(|b| {
        lower == *b
            || (lower.starts_with(b)
                && lower
                    .as_bytes()
                    .get(b.len())
                    .is_some_and(|c| *c == b'.' || c.is_ascii_digit()))
    })
}

/// Expands a preset into deterministic `SpawnAgent` fields without side effects
/// (other than validating/canonicalizing `--workspace` and `--exec-bin` paths).
pub fn expand_preset(input: PresetInput) -> Result<ExpandedPreset, ProtocolError> {
    if input.no_approval && input.require_approval {
        return Err(invalid(
            "--no-approval and --require-approval cannot be used together",
        ));
    }
    if input.no_approval && input.preset != PresetKind::Coder {
        return Err(invalid("--no-approval is only valid with --preset coder"));
    }
    if !input.exec_bins.is_empty() && input.preset != PresetKind::Coder {
        return Err(invalid("--exec-bin is only valid with --preset coder"));
    }

    let mut warnings = Vec::new();
    match input.preset {
        PresetKind::Chat => {
            let mut initial_scopes = vec![CapabilityScope::Infer {
                max_tokens_per_turn: 4_096,
                allowed_models: vec![],
            }];
            initial_scopes.extend(input.extra_scopes);
            let path_bounds =
                (!input.extra_path_bounds.is_empty()).then_some(input.extra_path_bounds);
            Ok(ExpandedPreset {
                role: AgentRole::Elephant,
                token_budget: input.token_budget.unwrap_or(DEFAULT_CHAT_BUDGET),
                max_context_tokens: input.max_context_tokens.unwrap_or(DEFAULT_CHAT_MAX_CONTEXT),
                initial_scopes,
                approval_scopes: vec![],
                path_bounds,
                require_approval: input.require_approval,
                max_calls_per_minute: input.max_calls_per_minute,
                warnings,
            })
        }
        PresetKind::Reader => {
            let ws = input
                .workspace
                .as_deref()
                .ok_or_else(|| invalid("--preset reader requires --workspace <DIR>"))?;
            let ws_canon = resolve_workspace_dir(ws)?;
            let mut initial_scopes = vec![
                CapabilityScope::Infer {
                    max_tokens_per_turn: 4_096,
                    allowed_models: vec![],
                },
                CapabilityScope::FsRead {
                    root: ws_canon.clone(),
                },
                CapabilityScope::SemFsQuery {
                    path_prefix: ws_canon,
                },
            ];
            initial_scopes.extend(input.extra_scopes);
            let path_bounds =
                (!input.extra_path_bounds.is_empty()).then_some(input.extra_path_bounds);
            Ok(ExpandedPreset {
                role: AgentRole::Elephant,
                token_budget: input.token_budget.unwrap_or(DEFAULT_CHAT_BUDGET),
                max_context_tokens: input.max_context_tokens.unwrap_or(DEFAULT_CHAT_MAX_CONTEXT),
                initial_scopes,
                approval_scopes: vec![],
                path_bounds,
                require_approval: input.require_approval,
                max_calls_per_minute: input.max_calls_per_minute,
                warnings,
            })
        }
        PresetKind::Coder => {
            let ws = input
                .workspace
                .as_deref()
                .ok_or_else(|| invalid("--preset coder requires --workspace <DIR>"))?;
            let ws_canon = resolve_workspace_dir(ws)?;
            let mut allowed_bins = probe_bins(CODER_DEFAULT_BINS, false)?;
            let extra_bins = probe_bins(&input.exec_bins, true)?;
            for b in extra_bins {
                if is_interpreter_bin(&b) {
                    warnings.push(format!(
                        "warning: --exec-bin {} is an interpreter/shell; HITL exec summaries show bin and argc only, not arguments",
                        b.display()
                    ));
                }
                if !allowed_bins.contains(&b) {
                    allowed_bins.push(b);
                }
            }
            if input.no_approval {
                warnings.push(
                    "warning: --no-approval disables HITL approval gates on FsWrite and Exec for this coder agent".to_string(),
                );
            }

            let mut initial_scopes = vec![
                CapabilityScope::Infer {
                    max_tokens_per_turn: 8_192,
                    allowed_models: vec![],
                },
                CapabilityScope::FsRead {
                    root: ws_canon.clone(),
                },
                CapabilityScope::SemFsQuery {
                    path_prefix: ws_canon.clone(),
                },
            ];
            let mut gated_scopes = vec![CapabilityScope::FsWrite {
                root: ws_canon.clone(),
            }];
            if allowed_bins.is_empty() {
                warnings.push(
                    "warning: no default exec binaries found on host; omitting Exec capability (pass --exec-bin <PATH> to add one)".to_string(),
                );
            } else {
                gated_scopes.push(CapabilityScope::Exec {
                    allowed_bins,
                    workdir: ws_canon.clone(),
                    ro_binds: vec![],
                    rw_binds: vec![ws_canon],
                });
            }

            let approval_scopes = if input.no_approval || input.require_approval {
                initial_scopes.extend(gated_scopes);
                vec![]
            } else {
                gated_scopes
            };
            initial_scopes.extend(input.extra_scopes);
            let path_bounds =
                (!input.extra_path_bounds.is_empty()).then_some(input.extra_path_bounds);
            Ok(ExpandedPreset {
                role: AgentRole::Elephant,
                token_budget: input.token_budget.unwrap_or(DEFAULT_CODER_BUDGET),
                max_context_tokens: input
                    .max_context_tokens
                    .unwrap_or(DEFAULT_CODER_MAX_CONTEXT),
                initial_scopes,
                approval_scopes,
                path_bounds,
                require_approval: input.require_approval,
                max_calls_per_minute: input.max_calls_per_minute,
                warnings,
            })
        }
        PresetKind::Researcher => {
            let has_net = input
                .extra_scopes
                .iter()
                .any(|s| matches!(s, CapabilityScope::Net { .. }));
            if !has_net {
                return Err(invalid(
                    "--preset researcher requires at least one --net-host <HOST>",
                ));
            }
            let mut initial_scopes = vec![CapabilityScope::Infer {
                max_tokens_per_turn: 4_096,
                allowed_models: vec![],
            }];
            if let Some(ws) = input.workspace.as_deref() {
                let ws_canon = resolve_workspace_dir(ws)?;
                initial_scopes.push(CapabilityScope::FsRead {
                    root: ws_canon.clone(),
                });
                initial_scopes.push(CapabilityScope::SemFsQuery {
                    path_prefix: ws_canon,
                });
            }
            // Consume Net scopes from extra_scopes once and clamp default GET/HEAD 443 if
            // built from plain --net-host flags (preserve explicit overrides if present).
            for scope in input.extra_scopes {
                match scope {
                    CapabilityScope::Net {
                        allowed_hosts,
                        allowed_ports,
                        allow_http,
                        max_response_bytes,
                        allowed_methods,
                    } => {
                        let methods = if allowed_methods == default_net_allowed_methods() {
                            vec![HttpMethod::Get, HttpMethod::Head]
                        } else {
                            allowed_methods
                        };
                        initial_scopes.push(CapabilityScope::Net {
                            allowed_hosts,
                            allowed_ports,
                            allow_http,
                            max_response_bytes,
                            allowed_methods: methods,
                        });
                    }
                    other => initial_scopes.push(other),
                }
            }
            let path_bounds =
                (!input.extra_path_bounds.is_empty()).then_some(input.extra_path_bounds);
            Ok(ExpandedPreset {
                role: AgentRole::Elephant,
                token_budget: input.token_budget.unwrap_or(DEFAULT_CHAT_BUDGET),
                max_context_tokens: input.max_context_tokens.unwrap_or(DEFAULT_CHAT_MAX_CONTEXT),
                initial_scopes,
                approval_scopes: vec![],
                path_bounds,
                require_approval: input.require_approval,
                max_calls_per_minute: input.max_calls_per_minute.or(Some(DEFAULT_RESEARCHER_RPM)),
                warnings,
            })
        }
        PresetKind::Reviewer => {
            if input.parent_id.is_none() {
                return Err(invalid(
                    "--preset reviewer spawns a read-only Goldfish child and requires --parent <AGENT> (use --preset reader for a standalone Elephant)",
                ));
            }
            let ws = input
                .workspace
                .as_deref()
                .ok_or_else(|| invalid("--preset reviewer requires --workspace <DIR>"))?;
            if !input.extra_scopes.is_empty() {
                return Err(invalid(
                    "--preset reviewer forbids extra capability scope flags",
                ));
            }
            let ws_canon = resolve_workspace_dir(ws)?;
            let mut path_bounds = vec![ws_canon];
            for b in input.extra_path_bounds {
                if !path_bounds.contains(&b) {
                    path_bounds.push(b);
                }
            }
            Ok(ExpandedPreset {
                role: AgentRole::Goldfish,
                token_budget: input.token_budget.unwrap_or(DEFAULT_REVIEWER_BUDGET),
                max_context_tokens: input.max_context_tokens.unwrap_or(DEFAULT_CHAT_MAX_CONTEXT),
                initial_scopes: vec![],
                approval_scopes: vec![],
                path_bounds: Some(path_bounds),
                require_approval: input.require_approval,
                max_calls_per_minute: input.max_calls_per_minute,
                warnings,
            })
        }
    }
}

/// Builds a single atomic `SyscallRequest::SpawnAgent` from an [`ExpandedPreset`].
#[allow(clippy::too_many_arguments)]
pub fn build_preset_spawn_request(
    name: String,
    parent_id: Option<AgentId>,
    system_prompt: String,
    priority: u8,
    ttl_secs: u64,
    model: Option<String>,
    effort: Option<Effort>,
    expanded: ExpandedPreset,
) -> SyscallRequest {
    SyscallRequest::SpawnAgent {
        name,
        role: expanded.role,
        parent_id,
        system_prompt,
        token_budget: expanded.token_budget,
        max_context_tokens: Some(expanded.max_context_tokens),
        priority: Some(priority),
        initial_scopes: expanded.initial_scopes,
        approval_scopes: expanded.approval_scopes,
        path_bounds: expanded.path_bounds,
        ttl_secs: Some(ttl_secs),
        require_approval: expanded.require_approval,
        model,
        effort,
        max_calls_per_minute: expanded.max_calls_per_minute,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    fn base_input(preset: PresetKind, ws: Option<PathBuf>) -> PresetInput {
        PresetInput {
            preset,
            workspace: ws,
            parent_id: None,
            no_approval: false,
            require_approval: false,
            exec_bins: vec![],
            token_budget: None,
            max_context_tokens: None,
            max_calls_per_minute: None,
            extra_scopes: vec![],
            extra_path_bounds: vec![],
        }
    }

    #[test]
    fn expands_all_five_presets_and_enforces_constraints() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let ws_canon = fs::canonicalize(&ws).unwrap();

        // chat
        let chat = expand_preset(base_input(PresetKind::Chat, None)).unwrap();
        assert_eq!(chat.role, AgentRole::Elephant);
        assert_eq!(chat.token_budget, 100_000);
        assert_eq!(chat.max_context_tokens, 16_384);
        assert_eq!(chat.initial_scopes.len(), 1);
        assert!(chat.approval_scopes.is_empty());

        // reader
        assert!(expand_preset(base_input(PresetKind::Reader, None)).is_err());
        let reader = expand_preset(base_input(PresetKind::Reader, Some(ws.clone()))).unwrap();
        assert_eq!(reader.initial_scopes.len(), 3);
        assert!(reader.approval_scopes.is_empty());

        // coder (default approval_scopes)
        let coder = expand_preset(base_input(PresetKind::Coder, Some(ws.clone()))).unwrap();
        assert_eq!(coder.token_budget, 200_000);
        assert_eq!(coder.max_context_tokens, 32_768);
        assert_eq!(coder.initial_scopes.len(), 3);
        assert!(coder
            .approval_scopes
            .iter()
            .any(|s| matches!(s, CapabilityScope::FsWrite { root } if *root == ws_canon)));
        for s in &coder.approval_scopes {
            if let CapabilityScope::Exec { allowed_bins, .. } = s {
                assert!(!allowed_bins.is_empty());
                for b in allowed_bins {
                    let name = b.file_name().unwrap().to_string_lossy();
                    assert_ne!(name, "sh");
                    assert_ne!(name, "bash");
                    assert_ne!(name, "python3");
                }
            }
        }

        // coder --no-approval
        let mut no_app = base_input(PresetKind::Coder, Some(ws.clone()));
        no_app.no_approval = true;
        let coder_na = expand_preset(no_app).unwrap();
        assert!(coder_na.approval_scopes.is_empty());
        assert!(coder_na
            .initial_scopes
            .iter()
            .any(|s| matches!(s, CapabilityScope::FsWrite { .. })));
        assert!(!coder_na.warnings.is_empty());

        // coder --exec-bin interpreter emits warning
        let mut exec_i = base_input(PresetKind::Coder, Some(ws.clone()));
        exec_i.exec_bins.push(PathBuf::from("/usr/bin/python3"));
        let coder_py = expand_preset(exec_i).unwrap();
        assert!(coder_py
            .warnings
            .iter()
            .any(|w| w.contains("interpreter/shell")));

        // researcher requires --net-host
        assert!(expand_preset(base_input(PresetKind::Researcher, None)).is_err());
        let mut res_in = base_input(PresetKind::Researcher, Some(ws.clone()));
        res_in.extra_scopes.push(CapabilityScope::Net {
            allowed_hosts: vec!["api.example.com".into()],
            allowed_ports: vec![443],
            allow_http: false,
            max_response_bytes: 262_144,
            allowed_methods: default_net_allowed_methods(),
        });
        let res = expand_preset(res_in).unwrap();
        assert_eq!(res.max_calls_per_minute, Some(30));
        assert!(res.initial_scopes.iter().any(|s| matches!(
            s,
            CapabilityScope::Net { allowed_methods, .. } if allowed_methods == &vec![HttpMethod::Get, HttpMethod::Head]
        )));

        // reviewer requires --parent and forbids extra scopes
        assert!(expand_preset(base_input(PresetKind::Reviewer, Some(ws.clone()))).is_err());
        let mut rev_in = base_input(PresetKind::Reviewer, Some(ws.clone()));
        rev_in.parent_id = Some(AgentId::new());
        let rev = expand_preset(rev_in.clone()).unwrap();
        assert_eq!(rev.role, AgentRole::Goldfish);
        assert_eq!(rev.path_bounds, Some(vec![ws_canon]));
        rev_in
            .extra_scopes
            .push(CapabilityScope::FsRead { root: ws });
        assert!(expand_preset(rev_in).is_err());

        // symlinked workspace leaf rejected
        let link = tmp.path().join("ws-link");
        symlink(tmp.path().join("ws"), &link).unwrap();
        assert!(expand_preset(base_input(PresetKind::Reader, Some(link))).is_err());
    }
}
