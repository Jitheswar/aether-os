//! Interactive chat and zero-dependency ANSI TUI shell (`aether chat` / `aether shell`).

use std::collections::{BTreeSet, VecDeque};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aether_proto::{
    AgentId, AgentInfo, AgentRole, AgentState, ApprovalDecision, ApprovalId, ApprovalStatus,
    AskOutcome, CapabilityScope, Effort, ErrorCode, HttpMethod, PendingApprovalRecord,
    ProtocolError, ResponsePayload, SyscallRequest,
};
use aether_sandbox::read_single_key_tty;
use clap::Args;
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::mpsc;

use crate::daemon_ctl::{run_daemon_start, DaemonStartOpts};
use crate::format;
use crate::presets::{build_preset_spawn_request, expand_preset, PresetInput, PresetKind};
use crate::resolve::{resolve_agent, resolve_approval, resolve_checkpoint};
use crate::tui::{
    clear_screen, render_approval_card, render_approval_detail, render_event_line, render_header,
    TuiMode,
};
use crate::{send_request, CliError};

const TURN_UNWIND_TIMEOUT_SECS: u64 = 15;
const EVENT_WAIT_MS: u64 = 1_000;

#[derive(Debug, Clone, Args)]
pub struct ChatArgs {
    /// Existing agent name, UUID, or hex prefix to attach to
    pub agent: Option<String>,
    /// Workspace directory (defaults preset to `coder` when set)
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Capability preset when spawning a new agent (`chat`, `reader`, `coder`, `researcher`, `reviewer`)
    #[arg(long, value_enum)]
    pub preset: Option<PresetKind>,
    /// Parent agent (required for `--preset reviewer`)
    #[arg(long)]
    pub parent: Option<String>,
    /// Disable HITL approval gates on `coder` preset `FsWrite` and `Exec`
    #[arg(long)]
    pub no_approval: bool,
    /// Extra allowed binary path for `coder` preset `Exec` (repeatable)
    #[arg(long = "exec-bin")]
    pub exec_bin: Vec<PathBuf>,
    /// Allowed HTTPS host(s) when spawning with `--preset researcher` (repeatable)
    #[arg(long = "net-host")]
    pub net_host: Vec<String>,
    /// Model override for newly spawned agent
    #[arg(long)]
    pub model: Option<String>,
    /// Effort override for newly spawned agent
    #[arg(long)]
    pub effort: Option<Effort>,
    /// Token budget override for newly spawned agent
    #[arg(long)]
    pub token_budget: Option<u64>,
    /// Explicit name for newly spawned agent
    #[arg(long)]
    pub name: Option<String>,
    /// Automatically start `aetherd` if stopped
    #[arg(long)]
    pub auto_start: bool,
    /// Force non-ANSI plain line-buffered mode
    #[arg(long)]
    pub plain: bool,
    /// Optional per-turn max tool steps
    #[arg(long)]
    pub max_steps: Option<u32>,
}

/// Parsed representation of the 19 supported slash commands (plus `/exit` alias).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlashCommand {
    Help,
    Status,
    Caps,
    Model {
        model: String,
        effort: Option<Effort>,
    },
    Effort(Effort),
    Providers,
    TopUp(u64),
    Checkpoint(String),
    Checkpoints,
    Rewind(String),
    Compact,
    Approvals,
    Approve {
        id: Option<String>,
        note: Option<String>,
    },
    Deny {
        id: Option<String>,
        note: Option<String>,
    },
    History,
    Audit(usize),
    Switch(String),
    Clear,
    Quit,
}

/// Parses a line beginning with `/` into a [`SlashCommand`].
pub fn parse_slash_command(line: &str) -> Result<SlashCommand, String> {
    let trimmed = line.trim();
    let rest = trimmed
        .strip_prefix('/')
        .ok_or_else(|| "not a slash command".to_string())?;
    let mut parts = rest.split_whitespace();
    let Some(cmd) = parts.next() else {
        return Err("empty slash command (try /help)".to_string());
    };
    let tail: Vec<&str> = parts.collect();

    match cmd.to_ascii_lowercase().as_str() {
        "help" => Ok(SlashCommand::Help),
        "status" => Ok(SlashCommand::Status),
        "caps" => Ok(SlashCommand::Caps),
        "model" => {
            if tail.is_empty() || tail.len() > 2 {
                return Err("usage: /model <model> [effort]".into());
            }
            let effort = if let Some(raw_e) = tail.get(1) {
                Some(raw_e.parse::<Effort>().map_err(|e| e.to_string())?)
            } else {
                None
            };
            Ok(SlashCommand::Model {
                model: tail[0].to_string(),
                effort,
            })
        }
        "effort" => {
            if tail.len() != 1 {
                return Err("usage: /effort <effort>".into());
            }
            Ok(SlashCommand::Effort(
                tail[0].parse::<Effort>().map_err(|e| e.to_string())?,
            ))
        }
        "providers" => Ok(SlashCommand::Providers),
        "topup" => {
            if tail.len() != 1 {
                return Err("usage: /topup <tokens>".into());
            }
            let n = tail[0]
                .parse::<u64>()
                .map_err(|_| "usage: /topup <positive-integer>".to_string())?;
            Ok(SlashCommand::TopUp(n))
        }
        "checkpoint" => {
            if tail.is_empty() {
                return Err("usage: /checkpoint <label>".into());
            }
            Ok(SlashCommand::Checkpoint(tail.join(" ")))
        }
        "checkpoints" => Ok(SlashCommand::Checkpoints),
        "rewind" => {
            if tail.len() != 1 {
                return Err("usage: /rewind <checkpoint-ref>".into());
            }
            Ok(SlashCommand::Rewind(tail[0].to_string()))
        }
        "compact" => Ok(SlashCommand::Compact),
        "approvals" => Ok(SlashCommand::Approvals),
        "approve" => {
            let id = tail.first().map(|s| (*s).to_string());
            let note = if tail.len() > 1 {
                Some(tail[1..].join(" "))
            } else {
                None
            };
            Ok(SlashCommand::Approve { id, note })
        }
        "deny" => {
            let id = tail.first().map(|s| (*s).to_string());
            let note = if tail.len() > 1 {
                Some(tail[1..].join(" "))
            } else {
                None
            };
            Ok(SlashCommand::Deny { id, note })
        }
        "history" => Ok(SlashCommand::History),
        "audit" => {
            let n = if let Some(raw) = tail.first() {
                raw.parse::<usize>()
                    .map_err(|_| "usage: /audit [limit]".to_string())?
            } else {
                20
            };
            Ok(SlashCommand::Audit(n))
        }
        "switch" => {
            if tail.len() != 1 {
                return Err("usage: /switch <agent>".into());
            }
            Ok(SlashCommand::Switch(tail[0].to_string()))
        }
        "clear" => Ok(SlashCommand::Clear),
        "quit" | "exit" => Ok(SlashCommand::Quit),
        other => Err(format!("unknown slash command '/{other}' (try /help)")),
    }
}

fn help_text() -> &'static str {
    "Slash commands:
  /help                  Show this help
  /status                Inspect active agent, providers, and pending approvals
  /caps                  List active agent capabilities
  /model <m> [e]         Change agent model (and optional effort)
  /effort <e>            Change agent effort level
  /providers             List configured provider profiles and circuits
  /topup <n>             Add tokens to agent budget (revives Preempted -> Ready)
  /checkpoint <label>    Create a named VCM checkpoint
  /checkpoints           List checkpoints for active agent
  /rewind <ref>          Rewind active agent to checkpoint label or UUID/prefix
  /compact               Trigger VCM compaction
  /approvals             List pending approvals for active agent
  /approve [id] [note]   Approve pending request (defaults to sole pending)
  /deny [id] [note]      Deny pending request (defaults to sole pending)
  /history               Inspect resident VCM pages and eviction count
  /audit [n]             Query recent audit entries (default 20)
  /switch <agent>        Switch active agent
  /clear                 Clear screen and redraw header
  /quit (/exit)          Exit chat shell (Ctrl+D also exits; Ctrl+C cancels turn)"
}

/// Loops `SubscribeEvents` advancing past `dropped_before_seq` and `last_seq` until
/// `events.is_empty()` so stale events past the 256-slot ring buffer are never replayed.
async fn snapshot_event_head(socket_path: &Path) -> Result<u64, CliError> {
    let mut after_seq = 0u64;
    loop {
        let resp = send_request(
            socket_path,
            SyscallRequest::SubscribeEvents {
                after_seq,
                limit: Some(256),
                wait_ms: Some(0),
            },
        )
        .await?;
        let ResponsePayload::Events {
            events,
            dropped_before_seq,
        } = resp
        else {
            return Ok(after_seq);
        };
        if let Some(d) = dropped_before_seq {
            after_seq = after_seq.max(d);
        }
        if events.is_empty() {
            return Ok(after_seq);
        }
        if let Some(last) = events.last() {
            after_seq = after_seq.max(last.seq);
        }
    }
}

async fn inspect_agent(socket_path: &Path, agent_id: AgentId) -> Result<AgentInfo, CliError> {
    match send_request(socket_path, SyscallRequest::InspectAgent { agent_id }).await? {
        ResponsePayload::AgentInspected { agent, .. } => Ok(agent),
        _ => Err(CliError::Connect(
            "unexpected response to InspectAgent".into(),
        )),
    }
}

enum StdinSource {
    Plain {
        rx: mpsc::UnboundedReceiver<String>,
        closed: bool,
    },
    Ansi {
        idle_handle: Option<tokio::task::JoinHandle<Option<String>>>,
    },
}

impl StdinSource {
    fn new(mode: TuiMode) -> Self {
        match mode {
            TuiMode::Plain => Self::Plain {
                rx: spawn_stdin_reader(),
                closed: false,
            },
            TuiMode::Ansi => Self::Ansi { idle_handle: None },
        }
    }

    async fn read_idle_line(&mut self) -> Option<String> {
        match self {
            Self::Plain { rx, closed } => {
                if *closed {
                    return None;
                }
                match rx.recv().await {
                    Some(l) => Some(l),
                    None => {
                        *closed = true;
                        None
                    }
                }
            }
            Self::Ansi { idle_handle } => {
                let handle = idle_handle.get_or_insert_with(|| {
                    tokio::task::spawn_blocking(|| {
                        let stdin = io::stdin();
                        let mut reader = io::BufReader::new(stdin.lock());
                        let mut line = String::new();
                        match reader.read_line(&mut line) {
                            Ok(0) | Err(_) => None,
                            Ok(_) => {
                                if line.ends_with('\n') {
                                    line.pop();
                                }
                                if line.ends_with('\r') {
                                    line.pop();
                                }
                                Some(line)
                            }
                        }
                    })
                });
                let res = handle.await.ok().flatten();
                *idle_handle = None;
                res
            }
        }
    }

    fn plain_rx_open(&self) -> bool {
        matches!(self, Self::Plain { closed: false, .. })
    }

    async fn recv_plain_line(&mut self) -> Option<String> {
        match self {
            Self::Plain { rx, closed } => {
                if *closed {
                    return std::future::pending().await;
                }
                match rx.recv().await {
                    Some(l) => Some(l),
                    None => {
                        *closed = true;
                        None
                    }
                }
            }
            Self::Ansi { .. } => std::future::pending().await,
        }
    }
}

fn spawn_stdin_reader() -> mpsc::UnboundedReceiver<String> {
    let (tx, rx) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        let stdin = io::stdin();
        let mut reader = io::BufReader::new(stdin.lock());
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if line.ends_with('\n') {
                        line.pop();
                    }
                    if line.ends_with('\r') {
                        line.pop();
                    }
                    if tx.send(line.clone()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    rx
}

async fn spawn_chat_agent(
    socket_path: &Path,
    preset: PresetKind,
    args: &ChatArgs,
) -> Result<AgentInfo, CliError> {
    let parent_id = match args.parent.as_deref() {
        Some(raw) => Some(resolve_agent(socket_path, raw, true).await?),
        None => None,
    };
    let mut extra_scopes = Vec::new();
    if !args.net_host.is_empty() {
        extra_scopes.push(CapabilityScope::Net {
            allowed_hosts: args.net_host.clone(),
            allowed_ports: vec![443],
            allow_http: false,
            max_response_bytes: 262_144,
            allowed_methods: vec![HttpMethod::Get, HttpMethod::Head],
        });
    }
    let expanded = expand_preset(PresetInput {
        preset,
        workspace: args.workspace.clone(),
        parent_id,
        no_approval: args.no_approval,
        require_approval: false,
        exec_bins: args.exec_bin.clone(),
        token_budget: args.token_budget,
        max_context_tokens: None,
        max_calls_per_minute: None,
        extra_scopes,
        extra_path_bounds: vec![],
    })
    .map_err(CliError::Protocol)?;
    for w in &expanded.warnings {
        eprintln!("{w}");
    }
    let hex4 = &uuid::Uuid::new_v4().simple().to_string()[..4];
    let name = args
        .name
        .clone()
        .unwrap_or_else(|| format!("chat-{}-{hex4}", preset.as_str()));
    let req = build_preset_spawn_request(
        name,
        parent_id,
        String::new(),
        100,
        3600,
        args.model.clone(),
        args.effort,
        expanded,
    );
    match send_request(socket_path, req).await? {
        ResponsePayload::AgentSpawned { agent, .. } => Ok(agent),
        _ => Err(CliError::Connect("unexpected SpawnAgent response".into())),
    }
}

async fn select_initial_agent(
    socket_path: &Path,
    args: &ChatArgs,
    mode: TuiMode,
    stdin: &mut StdinSource,
) -> Result<AgentInfo, CliError> {
    if let Some(ref raw) = args.agent {
        let id = resolve_agent(socket_path, raw, true).await?;
        let info = inspect_agent(socket_path, id).await?;
        if info.state == AgentState::Terminated {
            return Err(CliError::Protocol(ProtocolError {
                code: ErrorCode::AgentNotReady,
                message: format!("agent '{}' is Terminated and cannot be attached", info.name),
            }));
        }
        return Ok(info);
    }

    if args.preset.is_some() || args.workspace.is_some() {
        let preset = args.preset.unwrap_or_else(|| {
            if args.workspace.is_some() {
                PresetKind::Coder
            } else {
                PresetKind::Chat
            }
        });
        return spawn_chat_agent(socket_path, preset, args).await;
    }

    let list_resp = send_request(socket_path, SyscallRequest::ListAgents).await?;
    let active_elephants: Vec<AgentInfo> = match list_resp {
        ResponsePayload::AgentList(list) => list
            .into_iter()
            .filter(|a| a.role == AgentRole::Elephant && a.state != AgentState::Terminated)
            .collect(),
        _ => vec![],
    };

    match active_elephants.as_slice() {
        [] => spawn_chat_agent(socket_path, PresetKind::Chat, args).await,
        [one] => Ok(one.clone()),
        _many if mode == TuiMode::Plain => {
            spawn_chat_agent(socket_path, PresetKind::Chat, args).await
        }
        many => {
            println!("Active Elephant agents:");
            println!("  [0] Spawn new chat agent");
            for (idx, a) in many.iter().enumerate() {
                println!(
                    "  [{}] {} ({}) {:?}",
                    idx + 1,
                    a.name,
                    &a.agent_id.0.to_string()[..8],
                    a.state
                );
            }
            print!("Select agent [0-{}]: ", many.len());
            let _ = io::stdout().flush();
            if let Some(line) = stdin.read_idle_line().await {
                if let Ok(n) = line.trim().parse::<usize>() {
                    if n >= 1 && n <= many.len() {
                        return Ok(many[n - 1].clone());
                    }
                }
            }
            spawn_chat_agent(socket_path, PresetKind::Chat, args).await
        }
    }
}

async fn resolve_approval_for_slash(
    socket_path: &Path,
    agent_id: AgentId,
    raw_id: Option<&str>,
) -> Result<ApprovalId, CliError> {
    if let Some(id_str) = raw_id {
        return resolve_approval(socket_path, id_str, true).await;
    }
    let resp = send_request(
        socket_path,
        SyscallRequest::ApprovalList {
            agent_id: Some(agent_id),
            status: Some(ApprovalStatus::Pending),
        },
    )
    .await?;
    let ResponsePayload::ApprovalList(list) = resp else {
        return Err(CliError::Connect("unexpected ApprovalList response".into()));
    };
    match list.as_slice() {
        [] => Err(CliError::Protocol(ProtocolError {
            code: ErrorCode::NotFound,
            message: "no pending approvals for active agent".into(),
        })),
        [one] => Ok(one.approval_id),
        many => Err(CliError::Protocol(ProtocolError {
            code: ErrorCode::InvalidRequest,
            message: format!(
                "{} pending approvals exist; specify an approval id or prefix",
                many.len()
            ),
        })),
    }
}

async fn execute_slash_command(
    socket_path: &Path,
    cmd: SlashCommand,
    active_agent: &mut AgentInfo,
    after_seq: &mut u64,
    mode: TuiMode,
) -> Result<bool, CliError> {
    match cmd {
        SlashCommand::Help => {
            println!("{}", help_text());
        }
        SlashCommand::Status => {
            *active_agent = inspect_agent(socket_path, active_agent.agent_id).await?;
            println!("{}", render_header(active_agent, mode));
            let providers = send_request(socket_path, SyscallRequest::ProviderList).await?;
            println!("{}", format::format_response(&providers, false));
            let approvals = send_request(
                socket_path,
                SyscallRequest::ApprovalList {
                    agent_id: Some(active_agent.agent_id),
                    status: Some(ApprovalStatus::Pending),
                },
            )
            .await?;
            println!("{}", format::format_response(&approvals, false));
        }
        SlashCommand::Caps => {
            let resp = send_request(
                socket_path,
                SyscallRequest::CapList {
                    agent_id: Some(active_agent.agent_id),
                },
            )
            .await?;
            println!("{}", format::format_response(&resp, false));
        }
        SlashCommand::Model { model, effort } => {
            let resp = send_request(
                socket_path,
                SyscallRequest::AgentSetModel {
                    agent_id: active_agent.agent_id,
                    model: Some(model),
                    effort,
                },
            )
            .await?;
            if let ResponsePayload::AgentUpdated(ref a) = resp {
                *active_agent = a.clone();
            }
            println!("{}", format::format_response(&resp, false));
        }
        SlashCommand::Effort(effort) => {
            let resp = send_request(
                socket_path,
                SyscallRequest::AgentSetModel {
                    agent_id: active_agent.agent_id,
                    model: None,
                    effort: Some(effort),
                },
            )
            .await?;
            if let ResponsePayload::AgentUpdated(ref a) = resp {
                *active_agent = a.clone();
            }
            println!("{}", format::format_response(&resp, false));
        }
        SlashCommand::Providers => {
            let resp = send_request(socket_path, SyscallRequest::ProviderList).await?;
            println!("{}", format::format_response(&resp, false));
        }
        SlashCommand::TopUp(add_tokens) => {
            let resp = send_request(
                socket_path,
                SyscallRequest::AgentTopUpBudget {
                    agent_id: active_agent.agent_id,
                    add_tokens,
                    resume_if_preempted: true,
                },
            )
            .await?;
            if let ResponsePayload::AgentBudgetToppedUp { ref agent, .. } = resp {
                *active_agent = agent.clone();
            }
            println!("{}", format::format_response(&resp, false));
        }
        SlashCommand::Checkpoint(label) => {
            let resp = send_request(
                socket_path,
                SyscallRequest::AgentCheckpoint {
                    agent_id: active_agent.agent_id,
                    label,
                },
            )
            .await?;
            println!("{}", format::format_response(&resp, false));
        }
        SlashCommand::Checkpoints => {
            let resp = send_request(
                socket_path,
                SyscallRequest::AgentCheckpointList {
                    agent_id: active_agent.agent_id,
                },
            )
            .await?;
            println!("{}", format::format_response(&resp, false));
        }
        SlashCommand::Rewind(raw_ref) => {
            let cp_id = resolve_checkpoint(socket_path, active_agent.agent_id, &raw_ref).await?;
            let resp = send_request(
                socket_path,
                SyscallRequest::AgentRewind {
                    agent_id: active_agent.agent_id,
                    checkpoint_id: cp_id,
                },
            )
            .await?;
            if let ResponsePayload::AgentRewound { ref agent, .. } = resp {
                *active_agent = agent.clone();
            }
            println!("{}", format::format_response(&resp, false));
        }
        SlashCommand::Compact => {
            let resp = send_request(
                socket_path,
                SyscallRequest::VcmCompact {
                    agent_id: active_agent.agent_id,
                    preserve_recent_pages: None,
                    max_summary_tokens: None,
                    model: None,
                    effort: None,
                },
            )
            .await?;
            println!("{}", format::format_response(&resp, false));
        }
        SlashCommand::Approvals => {
            let resp = send_request(
                socket_path,
                SyscallRequest::ApprovalList {
                    agent_id: Some(active_agent.agent_id),
                    status: Some(ApprovalStatus::Pending),
                },
            )
            .await?;
            println!("{}", format::format_response(&resp, false));
        }
        SlashCommand::Approve { id, note } => {
            let aid = resolve_approval_for_slash(socket_path, active_agent.agent_id, id.as_deref())
                .await?;
            let resp = send_request(
                socket_path,
                SyscallRequest::ApprovalDecide {
                    approval_id: aid,
                    decision: ApprovalDecision::Approved,
                    note,
                },
            )
            .await?;
            println!("{}", format::format_response(&resp, false));
        }
        SlashCommand::Deny { id, note } => {
            let aid = resolve_approval_for_slash(socket_path, active_agent.agent_id, id.as_deref())
                .await?;
            let resp = send_request(
                socket_path,
                SyscallRequest::ApprovalDecide {
                    approval_id: aid,
                    decision: ApprovalDecision::Denied,
                    note,
                },
            )
            .await?;
            println!("{}", format::format_response(&resp, false));
        }
        SlashCommand::History => {
            let resp = send_request(
                socket_path,
                SyscallRequest::VcmInspect {
                    agent_id: active_agent.agent_id,
                },
            )
            .await?;
            if let ResponsePayload::VcmInspected(info) = resp {
                println!(
                    "VCM history (resident={}, evicted={}):",
                    info.resident_pages.len(),
                    info.evicted_count
                );
                for p in &info.resident_pages {
                    println!(
                        "  seq={} {:?}/{:?} ({} tok): {}",
                        p.seq, p.zone, p.role, p.token_count, p.content_preview
                    );
                }
            }
        }
        SlashCommand::Audit(limit) => {
            let resp = send_request(
                socket_path,
                SyscallRequest::AuditQuery {
                    agent_id: Some(active_agent.agent_id),
                    event_type: None,
                    since_ms: None,
                    until_ms: None,
                    after_seq: None,
                    limit: Some(limit),
                },
            )
            .await?;
            println!("{}", format::format_response(&resp, false));
        }
        SlashCommand::Switch(raw_agent) => {
            let next_id = resolve_agent(socket_path, &raw_agent, true).await?;
            let info = inspect_agent(socket_path, next_id).await?;
            if info.state == AgentState::Terminated {
                return Err(CliError::Protocol(ProtocolError {
                    code: ErrorCode::AgentNotReady,
                    message: format!("agent '{}' is Terminated and cannot be attached", info.name),
                }));
            }
            *active_agent = info;
            *after_seq = snapshot_event_head(socket_path).await?;
            println!("{}", render_header(active_agent, mode));
        }
        SlashCommand::Clear => {
            print!("{}", clear_screen(mode));
            println!("{}", render_header(active_agent, mode));
        }
        SlashCommand::Quit => return Ok(true),
    }
    Ok(false)
}

async fn fetch_pending_approval(
    socket_path: &Path,
    agent_id: AgentId,
    approval_id: ApprovalId,
) -> Option<PendingApprovalRecord> {
    let resp = send_request(
        socket_path,
        SyscallRequest::ApprovalList {
            agent_id: Some(agent_id),
            status: Some(ApprovalStatus::Pending),
        },
    )
    .await
    .ok()?;
    if let ResponsePayload::ApprovalList(list) = resp {
        list.into_iter().find(|a| a.approval_id == approval_id)
    } else {
        None
    }
}

fn spawn_event_poller(
    socket_path: PathBuf,
    mut after_seq: u64,
    tx: mpsc::UnboundedSender<PollerMsg>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let req = SyscallRequest::SubscribeEvents {
                after_seq,
                limit: Some(64),
                wait_ms: Some(EVENT_WAIT_MS),
            };
            match send_request(&socket_path, req).await {
                Ok(ResponsePayload::Events {
                    events,
                    dropped_before_seq,
                }) => {
                    if let Some(d) = dropped_before_seq {
                        if d > after_seq {
                            after_seq = d;
                            if tx.send(PollerMsg::Dropped { before_seq: d }).is_err() {
                                break;
                            }
                        }
                    }
                    for ev in events {
                        after_seq = after_seq.max(ev.seq);
                        if tx.send(PollerMsg::Event(ev)).is_err() {
                            return;
                        }
                    }
                }
                Ok(_) => {}
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
    })
}

enum PollerMsg {
    Event(aether_proto::KernelEvent),
    Dropped { before_seq: u64 },
}

fn print_ask_outcome(res: &Result<ResponsePayload, CliError>) {
    match res {
        Ok(ResponsePayload::AskResult {
            outcome,
            answer,
            steps_taken,
            tokens_used,
            budget_remaining,
        }) => match outcome {
            AskOutcome::Completed | AskOutcome::MaxStepsReached => {
                if let Some(ans) = answer {
                    println!("{ans}");
                }
                if *outcome == AskOutcome::MaxStepsReached {
                    println!("(max steps reached)");
                }
                println!(
                        "  [steps={steps_taken} tokens_used={tokens_used} budget_remaining={budget_remaining}]"
                    );
            }
            AskOutcome::Cancelled => {
                println!("Turn cancelled.");
            }
            AskOutcome::Preempted => {
                println!("Turn preempted (budget exhausted). Use /topup <n> to add tokens.");
            }
        },
        Err(CliError::Protocol(pe)) if pe.code == ErrorCode::AgentNotReady => {
            println!("Turn cancelled.");
        }
        Err(e) => {
            eprintln!("{}", e.format(false));
        }
        Ok(other) => {
            println!("{}", format::format_response(other, false));
        }
    }
}

/// Runs `aether chat` / `aether shell`.
pub async fn run_chat(
    socket_path: &Path,
    cli_socket: Option<PathBuf>,
    cli_state_dir: Option<PathBuf>,
    args: ChatArgs,
) -> Result<u8, CliError> {
    let mode = TuiMode::detect(args.plain);
    let mut stdin = StdinSource::new(mode);

    // Register persistent SIGINT handler once at startup.
    let mut sigint = signal(SignalKind::interrupt())
        .map_err(|e| CliError::Connect(format!("failed to register SIGINT handler: {e}")))?;

    // Check daemon reachability.
    if send_request(socket_path, SyscallRequest::Ping)
        .await
        .is_err()
    {
        let should_start = if args.auto_start {
            true
        } else if mode == TuiMode::Ansi {
            print!("aetherd is not running. Start it now? [Y/n]: ");
            let _ = io::stdout().flush();
            stdin
                .read_idle_line()
                .await
                .is_some_and(|l| l.trim().is_empty() || l.trim().eq_ignore_ascii_case("y"))
        } else {
            false
        };
        if should_start {
            let _ = run_daemon_start(DaemonStartOpts {
                cli_socket,
                cli_state_dir,
                config: None,
                env_file: None,
                no_config: false,
                foreground: false,
                log_file: None,
                timeout_ms: None,
                aetherd_bin: None,
                json: false,
            })
            .await?;
        } else {
            return Err(CliError::Connect(format!(
                "failed to connect to {}",
                socket_path.display()
            )));
        }
    }

    let mut active_agent = select_initial_agent(socket_path, &args, mode, &mut stdin).await?;
    let mut after_seq = snapshot_event_head(socket_path).await?;
    let mut unwind_pending = false;

    println!("{}", render_header(&active_agent, mode));
    println!("Type a prompt, or /help for commands (/quit to exit).");

    loop {
        print!("you> ");
        let _ = io::stdout().flush();

        let line = tokio::select! {
            biased;
            _ = sigint.recv() => {
                println!("\n(Use /quit or Ctrl+D to exit)");
                continue;
            }
            maybe = stdin.read_idle_line() => match maybe {
                Some(l) => l,
                None => return Ok(0),
            },
        };

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('/') {
            match parse_slash_command(trimmed) {
                Ok(cmd) => match execute_slash_command(
                    socket_path,
                    cmd,
                    &mut active_agent,
                    &mut after_seq,
                    mode,
                )
                .await
                {
                    Ok(true) => return Ok(0),
                    Ok(false) => {}
                    Err(e) => eprintln!("{}", e.format(false)),
                },
                Err(msg) => eprintln!("{msg}"),
            }
            continue;
        }

        if unwind_pending {
            let info = inspect_agent(socket_path, active_agent.agent_id).await?;
            active_agent = info.clone();
            if !matches!(info.state, AgentState::Ready | AgentState::Paused) {
                eprintln!(
                    "previous turn is still unwinding (state={:?}); wait and try again",
                    info.state
                );
                continue;
            }
            if info.state == AgentState::Paused {
                let _ = send_request(
                    socket_path,
                    SyscallRequest::ResumeAgent {
                        agent_id: active_agent.agent_id,
                    },
                )
                .await;
            }
            unwind_pending = false;
        }

        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let poller = spawn_event_poller(socket_path.to_path_buf(), after_seq, ev_tx);

        let sock_clone = socket_path.to_path_buf();
        let ask_req = SyscallRequest::Ask {
            agent_id: active_agent.agent_id,
            prompt: trimmed.to_string(),
            max_steps: args.max_steps,
            recall_query: None,
            recall_k: None,
            model: None,
            effort: None,
        };
        let mut ask_handle = tokio::spawn(async move { send_request(&sock_clone, ask_req).await });

        let mut active_approval: Option<PendingApprovalRecord> = None;
        let mut approval_queue: VecDeque<PendingApprovalRecord> = VecDeque::new();
        let mut seen_approvals: BTreeSet<ApprovalId> = BTreeSet::new();
        let mut key_handle: Option<tokio::task::JoinHandle<Option<char>>> = None;
        let approval_cancel = Arc::new(AtomicBool::new(false));
        let mut turn_cancelled = false;

        let ask_result: Option<Result<ResponsePayload, CliError>> = loop {
            let key_pending = key_handle.is_some();
            let plain_approval_listen =
                mode == TuiMode::Plain && active_approval.is_some() && stdin.plain_rx_open();
            tokio::select! {
                biased;
                _ = sigint.recv() => {
                    turn_cancelled = true;
                    break None;
                }
                res = &mut ask_handle => {
                    break Some(res.unwrap_or_else(|e| Err(CliError::Connect(format!("ask task failed: {e}")))));
                }
                key_res = async {
                    if let Some(h) = key_handle.as_mut() {
                        h.await.ok().flatten()
                    } else {
                        std::future::pending().await
                    }
                }, if key_pending => {
                    key_handle = None;
                    if let (Some(ch), Some(ap)) = (key_res, active_approval.clone()) {
                        match ch {
                            'i' => {
                                print!("{}", render_approval_detail(&ap));
                                let _ = io::stdout().flush();
                                if mode == TuiMode::Ansi {
                                    let cancel_clone = Arc::clone(&approval_cancel);
                                    approval_cancel.store(false, Ordering::Release);
                                    key_handle = Some(tokio::task::spawn_blocking(move || {
                                        read_single_key_tty(&['a', 'd', 'i'], &cancel_clone).ok().flatten()
                                    }));
                                }
                            }
                            'a' => {
                                println!("approved");
                                let _ = send_request(socket_path, SyscallRequest::ApprovalDecide {
                                    approval_id: ap.approval_id,
                                    decision: ApprovalDecision::Approved,
                                    note: None,
                                }).await;
                            }
                            'd' => {
                                println!("denied");
                                let _ = send_request(socket_path, SyscallRequest::ApprovalDecide {
                                    approval_id: ap.approval_id,
                                    decision: ApprovalDecision::Denied,
                                    note: None,
                                }).await;
                            }
                            _ => {}
                        }
                    }
                }
                maybe_line = stdin.recv_plain_line(), if plain_approval_listen => {
                    if let (Some(input), Some(ap)) = (maybe_line, active_approval.clone()) {
                        match input.trim().to_ascii_lowercase().as_str() {
                            "i" | "inspect" => {
                                print!("{}", render_approval_detail(&ap));
                                let _ = io::stdout().flush();
                            }
                            "a" | "approve" => {
                                println!("approved");
                                let _ = send_request(socket_path, SyscallRequest::ApprovalDecide {
                                    approval_id: ap.approval_id,
                                    decision: ApprovalDecision::Approved,
                                    note: None,
                                }).await;
                            }
                            "d" | "deny" => {
                                println!("denied");
                                let _ = send_request(socket_path, SyscallRequest::ApprovalDecide {
                                    approval_id: ap.approval_id,
                                    decision: ApprovalDecision::Denied,
                                    note: None,
                                }).await;
                            }
                            _ => {
                                print!("  [a]pprove / [d]eny / [i]nspect > ");
                                let _ = io::stdout().flush();
                            }
                        }
                    }
                }
                maybe_ev = ev_rx.recv() => {
                    let Some(msg) = maybe_ev else {
                        continue;
                    };
                    match msg {
                        PollerMsg::Dropped { before_seq } => {
                            after_seq = after_seq.max(before_seq);
                            if active_approval.is_none() {
                                if let Ok(ResponsePayload::ApprovalList(pending)) = send_request(
                                    socket_path,
                                    SyscallRequest::ApprovalList {
                                        agent_id: Some(active_agent.agent_id),
                                        status: Some(ApprovalStatus::Pending),
                                    },
                                ).await {
                                    if let Some(ap) = pending.into_iter().find(|a| !seen_approvals.contains(&a.approval_id)) {
                                        seen_approvals.insert(ap.approval_id);
                                        print!("{}", render_approval_card(&ap, mode));
                                        let _ = io::stdout().flush();
                                        active_approval = Some(ap);
                                        if mode == TuiMode::Ansi {
                                            let cancel_clone = Arc::clone(&approval_cancel);
                                            approval_cancel.store(false, Ordering::Release);
                                            key_handle = Some(tokio::task::spawn_blocking(move || {
                                                read_single_key_tty(&['a', 'd', 'i'], &cancel_clone).ok().flatten()
                                            }));
                                        }
                                    }
                                }
                            }
                        }
                        PollerMsg::Event(ev) => {
                            after_seq = after_seq.max(ev.seq);
                            if ev.agent_id.is_some() && ev.agent_id != Some(active_agent.agent_id) {
                                continue;
                            }
                            if let Some(line) = render_event_line(&ev, mode) {
                                println!("{line}");
                            } else if ev.kind == "ApprovalRequested" {
                                if let Some(id_str) = ev.detail.get("approval_id").and_then(|v| v.as_str()) {
                                    if let Ok(uuid) = uuid::Uuid::parse_str(id_str) {
                                        let ap_id = ApprovalId(uuid);
                                        if !seen_approvals.contains(&ap_id) {
                                            if let Some(ap) = fetch_pending_approval(socket_path, active_agent.agent_id, ap_id).await {
                                                seen_approvals.insert(ap_id);
                                                if active_approval.is_none() {
                                                    print!("{}", render_approval_card(&ap, mode));
                                                    let _ = io::stdout().flush();
                                                    active_approval = Some(ap);
                                                    if mode == TuiMode::Ansi {
                                                        approval_cancel.store(true, Ordering::Release);
                                                        if let Some(h) = key_handle.take() {
                                                            let _ = h.await;
                                                        }
                                                        let cancel_clone = Arc::clone(&approval_cancel);
                                                        approval_cancel.store(false, Ordering::Release);
                                                        key_handle = Some(tokio::task::spawn_blocking(move || {
                                                            read_single_key_tty(&['a', 'd', 'i'], &cancel_clone).ok().flatten()
                                                        }));
                                                    }
                                                } else {
                                                    approval_queue.push_back(ap);
                                                }
                                            }
                                        }
                                    }
                                }
                            } else if ev.kind == "ApprovalDecided" {
                                if let Some(ref cur) = active_approval {
                                    let ev_id = ev.detail.get("approval_id").and_then(|v| v.as_str());
                                    if ev_id == Some(cur.approval_id.0.to_string().as_str()) {
                                        approval_cancel.store(true, Ordering::Release);
                                        if let Some(h) = key_handle.take() {
                                            let _ = h.await;
                                        }
                                        active_approval = approval_queue.pop_front();
                                        if let Some(ref next_ap) = active_approval {
                                            print!("{}", render_approval_card(next_ap, mode));
                                            let _ = io::stdout().flush();
                                            if mode == TuiMode::Ansi {
                                                let cancel_clone = Arc::clone(&approval_cancel);
                                                approval_cancel.store(false, Ordering::Release);
                                                key_handle = Some(tokio::task::spawn_blocking(move || {
                                                    read_single_key_tty(&['a', 'd', 'i'], &cancel_clone).ok().flatten()
                                                }));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        };

        // Always cancel and reap single-key reader so TermiosGuard restores cooked mode.
        approval_cancel.store(true, Ordering::Release);
        if let Some(h) = key_handle.take() {
            let _ = h.await;
        }

        if turn_cancelled {
            let _ = send_request(
                socket_path,
                SyscallRequest::PauseAgent {
                    agent_id: active_agent.agent_id,
                },
            )
            .await;

            let unwind = tokio::select! {
                biased;
                _ = sigint.recv() => {
                    eprintln!("warning: second Ctrl+C received; exiting chat without resuming agent");
                    poller.abort();
                    return Ok(130);
                }
                res = tokio::time::timeout(Duration::from_secs(TURN_UNWIND_TIMEOUT_SECS), &mut ask_handle) => {
                    Some(res)
                }
            };

            match unwind {
                Some(Ok(Ok(res))) => {
                    print_ask_outcome(&res);
                    if let Ok(info) = inspect_agent(socket_path, active_agent.agent_id).await {
                        if info.state == AgentState::Paused {
                            let _ = send_request(
                                socket_path,
                                SyscallRequest::ResumeAgent {
                                    agent_id: active_agent.agent_id,
                                },
                            )
                            .await;
                        }
                        active_agent = info;
                    }
                }
                Some(Ok(Err(_))) => {
                    println!("Turn cancelled.");
                }
                Some(Err(_)) | None => {
                    unwind_pending = true;
                    eprintln!(
                        "warning: turn did not finish unwinding within {TURN_UNWIND_TIMEOUT_SECS}s; agent not resumed"
                    );
                }
            }
        } else if let Some(res) = ask_result {
            // Drain any already-queued events before shutting down poller.
            tokio::time::sleep(Duration::from_millis(30)).await;
            while let Ok(msg) = ev_rx.try_recv() {
                if let PollerMsg::Event(ev) = msg {
                    after_seq = after_seq.max(ev.seq);
                    if ev.agent_id.is_none() || ev.agent_id == Some(active_agent.agent_id) {
                        if let Some(line) = render_event_line(&ev, mode) {
                            println!("{line}");
                        }
                    }
                }
            }
            print_ask_outcome(&res);
        }

        poller.abort();
        if let Ok(info) = inspect_agent(socket_path, active_agent.agent_id).await {
            active_agent = info;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_19_slash_commands() {
        assert_eq!(parse_slash_command("/help").unwrap(), SlashCommand::Help);
        assert_eq!(
            parse_slash_command("/status").unwrap(),
            SlashCommand::Status
        );
        assert_eq!(parse_slash_command("/caps").unwrap(), SlashCommand::Caps);
        assert_eq!(
            parse_slash_command("/model sonnet high").unwrap(),
            SlashCommand::Model {
                model: "sonnet".into(),
                effort: Some(Effort::High)
            }
        );
        assert_eq!(
            parse_slash_command("/effort low").unwrap(),
            SlashCommand::Effort(Effort::Low)
        );
        assert_eq!(
            parse_slash_command("/providers").unwrap(),
            SlashCommand::Providers
        );
        assert_eq!(
            parse_slash_command("/topup 5000").unwrap(),
            SlashCommand::TopUp(5000)
        );
        assert_eq!(
            parse_slash_command("/checkpoint snap1").unwrap(),
            SlashCommand::Checkpoint("snap1".into())
        );
        assert_eq!(
            parse_slash_command("/checkpoints").unwrap(),
            SlashCommand::Checkpoints
        );
        assert_eq!(
            parse_slash_command("/rewind snap1").unwrap(),
            SlashCommand::Rewind("snap1".into())
        );
        assert_eq!(
            parse_slash_command("/compact").unwrap(),
            SlashCommand::Compact
        );
        assert_eq!(
            parse_slash_command("/approvals").unwrap(),
            SlashCommand::Approvals
        );
        assert_eq!(
            parse_slash_command("/approve").unwrap(),
            SlashCommand::Approve {
                id: None,
                note: None
            }
        );
        assert_eq!(
            parse_slash_command("/deny dead0001 nope").unwrap(),
            SlashCommand::Deny {
                id: Some("dead0001".into()),
                note: Some("nope".into())
            }
        );
        assert_eq!(
            parse_slash_command("/history").unwrap(),
            SlashCommand::History
        );
        assert_eq!(
            parse_slash_command("/audit 5").unwrap(),
            SlashCommand::Audit(5)
        );
        assert_eq!(
            parse_slash_command("/audit").unwrap(),
            SlashCommand::Audit(20)
        );
        assert_eq!(
            parse_slash_command("/switch alpha").unwrap(),
            SlashCommand::Switch("alpha".into())
        );
        assert_eq!(parse_slash_command("/clear").unwrap(), SlashCommand::Clear);
        assert_eq!(parse_slash_command("/quit").unwrap(), SlashCommand::Quit);
        assert_eq!(parse_slash_command("/exit").unwrap(), SlashCommand::Quit);
        assert!(parse_slash_command("/unknown").is_err());
    }

    #[tokio::test]
    async fn stdin_source_avoids_ansi_dual_reader_and_marks_plain_eof_closed() {
        // Ansi mode never allocates a background mpsc stdin reader thread.
        let mut ansi = StdinSource::new(TuiMode::Ansi);
        assert!(!ansi.plain_rx_open());
        if let StdinSource::Ansi { idle_handle } = &ansi {
            assert!(idle_handle.is_none());
        }
        // Dropping an awaited future before completion must keep idle_handle alive for reuse.
        let (tx_ready, rx_ready) = tokio::sync::oneshot::channel::<()>();
        let (tx_done, rx_done) = tokio::sync::oneshot::channel::<()>();
        if let StdinSource::Ansi { idle_handle } = &mut ansi {
            *idle_handle = Some(tokio::task::spawn_blocking(move || {
                let _ = tx_ready.send(());
                let _ = rx_done.blocking_recv();
                Some("reused".to_string())
            }));
        }
        let _ = rx_ready.await;
        {
            let fut = ansi.read_idle_line();
            tokio::pin!(fut);
            let cancelled = tokio::time::timeout(Duration::from_millis(20), &mut fut).await;
            assert!(cancelled.is_err());
        }
        if let StdinSource::Ansi { idle_handle } = &ansi {
            assert!(idle_handle.is_some());
        }
        let _ = tx_done.send(());
        assert_eq!(ansi.read_idle_line().await.as_deref(), Some("reused"));
        if let StdinSource::Ansi { idle_handle } = &ansi {
            assert!(idle_handle.is_none());
        }

        // Plain mode transitions closed=true on EOF so select! stops polling it.
        let (tx, rx) = mpsc::unbounded_channel::<String>();
        drop(tx);
        let mut plain = StdinSource::Plain { rx, closed: false };
        assert!(plain.plain_rx_open());
        assert_eq!(plain.read_idle_line().await, None);
        assert!(!plain.plain_rx_open());
    }
}
