mod format;

use aether_proto::{
    read_frame, write_frame, AgentId, AgentRole, ApprovalDecision, ApprovalId, ApprovalStatus,
    CapId, CapabilityScope, CheckpointId, ErrorCode, HttpMethod, PageId, ProtocolError,
    RequestEnvelope, ResponseEnvelope, ResponsePayload, SwarmId, SwarmTaskSpec, SyscallRequest,
    SyscallResponse, TriggerId, TriggerKind,
};
use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::process::ExitCode;
use tokio::net::UnixStream;
use tokio::signal::unix::{signal, SignalKind};
use uuid::Uuid;

const MAX_SUN_PATH_BYTES: usize = 107;
const DEFAULT_NET_MAX_BYTES: usize = 262_144;
const DEFAULT_FOLLOW_WAIT_MS: u64 = 5_000;

#[derive(Debug, Parser)]
#[command(name = "aether", version, about = "CLI client for AetherOS daemon")]
struct Cli {
    /// Override daemon Unix socket path (env: AETHER_SOCKET)
    #[arg(long, global = true)]
    socket: Option<PathBuf>,

    /// Override AetherOS state directory (env: AETHER_STATE_DIR)
    #[arg(long, global = true)]
    state_dir: Option<PathBuf>,

    /// Output JSON to stdout (and JSON errors to stderr)
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Check daemon health and status
    Ping,
    /// Run host sandbox and optional live daemon diagnostics
    Doctor {
        /// Override bubblewrap binary path for host probe
        #[arg(long, default_value = "/usr/bin/bwrap")]
        bwrap_bin: PathBuf,
        /// Override systemd-run binary path for host probe
        #[arg(long, default_value = "/usr/bin/systemd-run")]
        systemd_run_bin: PathBuf,
    },
    /// Agent lifecycle commands
    Agent {
        #[command(subcommand)]
        command: AgentCommand,
    },
    /// Send a prompt turn to an agent
    Ask {
        agent_id: Uuid,
        prompt: String,
        #[arg(long)]
        max_steps: Option<u32>,
        #[arg(long)]
        recall_query: Option<String>,
        #[arg(long)]
        recall_k: Option<usize>,
    },
    /// Capability management commands
    Cap {
        #[command(subcommand)]
        command: CapCommand,
    },
    /// Confined filesystem syscalls
    Fs {
        #[command(subcommand)]
        command: FsCommand,
    },
    /// Brokered outbound network commands
    Net {
        #[command(subcommand)]
        command: NetCommand,
    },
    /// Cooperative multi-agent Swarm Board commands
    Swarm {
        #[command(subcommand)]
        command: SwarmCommand,
    },
    /// Execute a sandboxed subprocess with a capability
    Exec {
        agent_id: Uuid,
        #[arg(long)]
        cap: Uuid,
        #[arg(long)]
        timeout_ms: Option<u64>,
        #[arg(last = true, required = true)]
        cmd: Vec<String>,
    },
    /// Semantic filesystem commands
    Semfs {
        #[command(subcommand)]
        command: SemfsCommand,
    },
    /// Virtual Context Memory inspection, fault-in, and compaction
    Vcm {
        #[command(subcommand)]
        command: VcmCommand,
    },
    /// Human-in-the-loop capability approval commands
    Approval {
        #[command(subcommand)]
        command: ApprovalCommand,
    },
    /// Autonomous agent trigger commands
    Trigger {
        #[command(subcommand)]
        command: TriggerCommand,
    },
    /// Subscribe/list recent kernel events
    Events {
        #[arg(long, default_value_t = 0)]
        after_seq: u64,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        wait_ms: Option<u64>,
        #[arg(long)]
        follow: bool,
    },
    /// Tamper-evident audit log commands
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Daemon control commands
    Daemon {
        #[command(subcommand)]
        command: DaemonCommand,
    },
}

#[derive(Debug, Subcommand)]
enum AgentCommand {
    Spawn(AgentSpawnArgs),
    List,
    Inspect {
        agent_id: Uuid,
    },
    Pause {
        agent_id: Uuid,
    },
    Resume {
        agent_id: Uuid,
    },
    Kill {
        agent_id: Uuid,
    },
    /// Create a checkpoint of an agent's resident VCM state
    Checkpoint {
        agent_id: Uuid,
        #[arg(long)]
        label: String,
    },
    /// List checkpoints for an agent
    Checkpoints {
        agent_id: Uuid,
    },
    /// Delete a checkpoint for an agent
    CheckpointDelete {
        agent_id: Uuid,
        checkpoint_id: Uuid,
    },
    /// Rewind an agent linearly to a checkpoint
    Rewind {
        agent_id: Uuid,
        checkpoint_id: Uuid,
    },
    /// Fork an independent root Elephant from an agent or checkpoint
    Fork(AgentForkArgs),
    /// Atomically delegate a task to an ephemeral read-only Goldfish child
    Delegate {
        parent_id: Uuid,
        #[arg(long)]
        cap: Option<Uuid>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = "")]
        system_prompt: String,
        #[arg(long, default_value_t = 1024)]
        token_budget: u64,
        #[arg(long)]
        max_steps: Option<u32>,
        #[arg(long = "path-bound")]
        path_bound: Vec<PathBuf>,
        #[arg(long)]
        recall_query: Option<String>,
        #[arg(long)]
        recall_k: Option<usize>,
        #[arg(long)]
        ttl_secs: Option<u64>,
        prompt: String,
    },
    /// Fan out 1..=8 concurrent read-only Goldfish workers
    #[command(group(ArgGroup::new("tasks_input").required(true).multiple(false)))]
    DelegateSwarm {
        #[arg(long)]
        parent: Uuid,
        #[arg(long)]
        swarm: Option<Uuid>,
        #[arg(long)]
        workers_can_read: bool,
        #[arg(long)]
        cap: Option<Uuid>,
        #[arg(long)]
        ttl_secs: Option<u64>,
        #[arg(long, group = "tasks_input")]
        tasks_file: Option<PathBuf>,
        #[arg(long = "task-json", group = "tasks_input")]
        task_json: Vec<String>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum RoleArg {
    Elephant,
    Goldfish,
}

impl From<RoleArg> for AgentRole {
    fn from(value: RoleArg) -> Self {
        match value {
            RoleArg::Elephant => AgentRole::Elephant,
            RoleArg::Goldfish => AgentRole::Goldfish,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum HttpMethodArg {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
}

impl From<HttpMethodArg> for HttpMethod {
    fn from(value: HttpMethodArg) -> Self {
        match value {
            HttpMethodArg::Get => HttpMethod::Get,
            HttpMethodArg::Head => HttpMethod::Head,
            HttpMethodArg::Post => HttpMethod::Post,
            HttpMethodArg::Put => HttpMethod::Put,
            HttpMethodArg::Patch => HttpMethod::Patch,
            HttpMethodArg::Delete => HttpMethod::Delete,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ApprovalStatusArg {
    Pending,
    Approved,
    Denied,
    Expired,
    Cancelled,
}

impl From<ApprovalStatusArg> for ApprovalStatus {
    fn from(value: ApprovalStatusArg) -> Self {
        match value {
            ApprovalStatusArg::Pending => ApprovalStatus::Pending,
            ApprovalStatusArg::Approved => ApprovalStatus::Approved,
            ApprovalStatusArg::Denied => ApprovalStatus::Denied,
            ApprovalStatusArg::Expired => ApprovalStatus::Expired,
            ApprovalStatusArg::Cancelled => ApprovalStatus::Cancelled,
        }
    }
}

#[derive(Debug, Args)]
struct ScopeFlags {
    #[arg(long = "fs-read")]
    fs_read: Vec<PathBuf>,
    #[arg(long = "fs-write")]
    fs_write: Vec<PathBuf>,
    #[arg(long = "semfs-query")]
    semfs_query: Vec<PathBuf>,
    #[arg(long = "semfs-write")]
    semfs_write: Vec<PathBuf>,
    #[arg(long)]
    infer_max_tokens: Option<u32>,
    #[arg(long = "net-host")]
    net_host: Vec<String>,
    #[arg(long = "net-port", requires = "net_host")]
    net_port: Vec<u16>,
    #[arg(long = "net-allow-http", requires = "net_host")]
    net_allow_http: bool,
    #[arg(long = "net-max-bytes", requires = "net_host")]
    net_max_bytes: Option<usize>,
    #[arg(long = "net-methods", requires = "net_host")]
    net_methods: Option<String>,
    #[arg(long = "delegate-max-children", requires = "delegate_max_budget")]
    delegate_max_children: Option<u32>,
    #[arg(long = "delegate-max-budget", requires = "delegate_max_children")]
    delegate_max_budget: Option<u64>,
    #[arg(long = "delegate-roles", requires = "delegate_max_children")]
    delegate_roles: Option<String>,
    #[arg(long = "board")]
    board: Vec<String>,
    #[arg(long = "scope-json")]
    scope_json: Vec<String>,
}

impl ScopeFlags {
    fn into_scopes(self) -> Result<Vec<CapabilityScope>, ProtocolError> {
        let mut scopes = Vec::new();
        for root in self.fs_read {
            scopes.push(CapabilityScope::FsRead { root });
        }
        for root in self.fs_write {
            scopes.push(CapabilityScope::FsWrite { root });
        }
        for path_prefix in self.semfs_query {
            scopes.push(CapabilityScope::SemFsQuery { path_prefix });
        }
        for root in self.semfs_write {
            scopes.push(CapabilityScope::SemFsWrite { root });
        }
        if let Some(max_tokens_per_turn) = self.infer_max_tokens {
            scopes.push(CapabilityScope::Infer {
                max_tokens_per_turn,
            });
        }
        if !self.net_host.is_empty() {
            let methods = parse_net_methods_csv(self.net_methods.as_deref())?;
            scopes.push(build_net_scope(
                self.net_host,
                self.net_port,
                self.net_allow_http,
                self.net_max_bytes,
                methods,
            ));
        }
        if let (Some(max_children), Some(max_child_budget)) =
            (self.delegate_max_children, self.delegate_max_budget)
        {
            let allow_roles = parse_delegate_roles_csv(self.delegate_roles.as_deref())?;
            scopes.push(CapabilityScope::Delegate {
                max_children,
                max_child_budget,
                allow_roles,
            });
        }
        for raw in self.board {
            scopes.push(parse_board_spec(&raw)?);
        }
        for raw in self.scope_json {
            scopes.push(parse_scope_json(&raw)?);
        }
        Ok(scopes)
    }
}

#[derive(Debug, Args)]
struct AgentSpawnArgs {
    #[arg(long)]
    name: String,
    #[arg(long, value_enum)]
    role: RoleArg,
    #[arg(long)]
    parent: Option<Uuid>,
    #[arg(long, default_value = "")]
    system_prompt: String,
    #[arg(long, default_value_t = 4096)]
    token_budget: u64,
    #[arg(long, default_value_t = 8192)]
    max_context: u32,
    #[arg(long, default_value_t = 100)]
    priority: u8,
    #[arg(long, default_value_t = 3600)]
    ttl_secs: u64,
    #[arg(long)]
    require_approval: bool,
    #[command(flatten)]
    scopes: ScopeFlags,
    #[arg(long = "path-bound")]
    path_bound: Vec<PathBuf>,
}

#[derive(Debug, Args)]
struct AgentForkArgs {
    source_agent_id: Uuid,
    #[arg(long)]
    checkpoint: Option<Uuid>,
    #[arg(long)]
    name: String,
    #[arg(long)]
    token_budget: u64,
    #[arg(long)]
    priority: Option<u8>,
    #[arg(long)]
    ttl_secs: Option<u64>,
    #[arg(long)]
    require_approval: bool,
    #[command(flatten)]
    scopes: ScopeFlags,
}

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("scope").required(true).multiple(false)))]
struct SingleScopeArgs {
    #[arg(long, group = "scope")]
    scope_json: Option<String>,
    #[arg(long, group = "scope")]
    fs_read: Option<PathBuf>,
    #[arg(long, group = "scope")]
    fs_write: Option<PathBuf>,
    #[arg(long, group = "scope")]
    semfs_query: Option<PathBuf>,
    #[arg(long, group = "scope")]
    semfs_write: Option<PathBuf>,
    #[arg(long, group = "scope")]
    infer_max_tokens: Option<u32>,
    #[arg(long = "net-host", group = "scope")]
    net_host: Vec<String>,
    #[arg(long = "net-port", requires = "net_host")]
    net_port: Vec<u16>,
    #[arg(long = "net-allow-http", requires = "net_host")]
    net_allow_http: bool,
    #[arg(long = "net-max-bytes", requires = "net_host")]
    net_max_bytes: Option<usize>,
    #[arg(long = "net-methods", requires = "net_host")]
    net_methods: Option<String>,
    #[arg(
        long = "delegate-max-children",
        group = "scope",
        requires = "delegate_max_budget"
    )]
    delegate_max_children: Option<u32>,
    #[arg(long = "delegate-max-budget", requires = "delegate_max_children")]
    delegate_max_budget: Option<u64>,
    #[arg(long = "delegate-roles", requires = "delegate_max_children")]
    delegate_roles: Option<String>,
    #[arg(long = "board", group = "scope")]
    board: Option<String>,
}

fn parse_net_methods_csv(raw: Option<&str>) -> Result<Vec<HttpMethod>, ProtocolError> {
    let Some(s) = raw else {
        return Ok(aether_proto::default_net_allowed_methods());
    };
    let mut out = Vec::new();
    for part in s.split(',') {
        let m = match part.trim().to_ascii_lowercase().as_str() {
            "get" => HttpMethod::Get,
            "head" => HttpMethod::Head,
            "post" => HttpMethod::Post,
            "put" => HttpMethod::Put,
            "patch" => HttpMethod::Patch,
            "delete" => HttpMethod::Delete,
            other => {
                return Err(ProtocolError {
                    code: ErrorCode::InvalidRequest,
                    message: format!("invalid HTTP method '{other}' in --net-methods"),
                });
            }
        };
        if !out.contains(&m) {
            out.push(m);
        }
    }
    if out.is_empty() {
        return Err(ProtocolError {
            code: ErrorCode::InvalidRequest,
            message: "--net-methods must not be empty".to_string(),
        });
    }
    Ok(out)
}

fn parse_delegate_roles_csv(raw: Option<&str>) -> Result<Vec<AgentRole>, ProtocolError> {
    let Some(s) = raw else {
        return Ok(vec![AgentRole::Goldfish]);
    };
    let mut out = Vec::new();
    for part in s.split(',') {
        let r = match part.trim().to_ascii_lowercase().as_str() {
            "goldfish" => AgentRole::Goldfish,
            "elephant" => AgentRole::Elephant,
            other => {
                return Err(ProtocolError {
                    code: ErrorCode::InvalidRequest,
                    message: format!("invalid role '{other}' in --delegate-roles"),
                });
            }
        };
        if !out.contains(&r) {
            out.push(r);
        }
    }
    if out.is_empty() {
        return Err(ProtocolError {
            code: ErrorCode::InvalidRequest,
            message: "--delegate-roles must not be empty".to_string(),
        });
    }
    Ok(out)
}

fn parse_swarm_mention_spec(raw: &str) -> Result<TriggerKind, ProtocolError> {
    let (id_str, tag_str) = raw.split_once(':').ok_or_else(|| ProtocolError {
        code: ErrorCode::InvalidRequest,
        message: format!("invalid --swarm-mention '{raw}': expected SWARM_ID:TAG"),
    })?;
    let uuid = Uuid::parse_str(id_str.trim()).map_err(|e| ProtocolError {
        code: ErrorCode::InvalidRequest,
        message: format!("invalid swarm UUID in --swarm-mention '{raw}': {e}"),
    })?;
    let mention_tag = tag_str.trim();
    if mention_tag.is_empty() {
        return Err(ProtocolError {
            code: ErrorCode::InvalidRequest,
            message: format!("invalid --swarm-mention '{raw}': tag cannot be empty"),
        });
    }
    Ok(TriggerKind::SwarmMention {
        swarm_id: SwarmId(uuid),
        mention_tag: mention_tag.to_string(),
    })
}

fn parse_board_spec(raw: &str) -> Result<CapabilityScope, ProtocolError> {
    let (id_str, mode_str) = match raw.split_once(':') {
        Some((a, b)) => (a, b),
        None => (raw, "rw"),
    };
    let uuid = Uuid::parse_str(id_str.trim()).map_err(|e| ProtocolError {
        code: ErrorCode::InvalidRequest,
        message: format!("invalid swarm UUID in --board '{raw}': {e}"),
    })?;
    let (can_read, can_post) = match mode_str.trim().to_ascii_lowercase().as_str() {
        "r" | "read" => (true, false),
        "w" | "post" | "write" => (false, true),
        "rw" | "wr" | "readwrite" => (true, true),
        other => {
            return Err(ProtocolError {
                code: ErrorCode::InvalidRequest,
                message: format!("invalid --board mode '{other}' (expected r, w, or rw)"),
            });
        }
    };
    Ok(CapabilityScope::BoardAccess {
        swarm_id: SwarmId(uuid),
        can_read,
        can_post,
    })
}

fn build_net_scope(
    allowed_hosts: Vec<String>,
    allowed_ports: Vec<u16>,
    allow_http: bool,
    max_response_bytes: Option<usize>,
    allowed_methods: Vec<HttpMethod>,
) -> CapabilityScope {
    let ports = if allowed_ports.is_empty() {
        if allow_http {
            vec![80, 443]
        } else {
            vec![443]
        }
    } else {
        allowed_ports
    };
    CapabilityScope::Net {
        allowed_hosts,
        allowed_ports: ports,
        allow_http,
        max_response_bytes: max_response_bytes.unwrap_or(DEFAULT_NET_MAX_BYTES),
        allowed_methods,
    }
}

impl SingleScopeArgs {
    fn into_scope(self) -> Result<CapabilityScope, ProtocolError> {
        if let Some(json) = self.scope_json {
            parse_scope_json(&json)
        } else if let Some(root) = self.fs_read {
            Ok(CapabilityScope::FsRead { root })
        } else if let Some(root) = self.fs_write {
            Ok(CapabilityScope::FsWrite { root })
        } else if let Some(path_prefix) = self.semfs_query {
            Ok(CapabilityScope::SemFsQuery { path_prefix })
        } else if let Some(root) = self.semfs_write {
            Ok(CapabilityScope::SemFsWrite { root })
        } else if let Some(max_tokens_per_turn) = self.infer_max_tokens {
            Ok(CapabilityScope::Infer {
                max_tokens_per_turn,
            })
        } else if !self.net_host.is_empty() {
            let methods = parse_net_methods_csv(self.net_methods.as_deref())?;
            Ok(build_net_scope(
                self.net_host,
                self.net_port,
                self.net_allow_http,
                self.net_max_bytes,
                methods,
            ))
        } else if let (Some(max_children), Some(max_child_budget)) =
            (self.delegate_max_children, self.delegate_max_budget)
        {
            let allow_roles = parse_delegate_roles_csv(self.delegate_roles.as_deref())?;
            Ok(CapabilityScope::Delegate {
                max_children,
                max_child_budget,
                allow_roles,
            })
        } else if let Some(board) = self.board {
            parse_board_spec(&board)
        } else {
            Err(ProtocolError {
                code: ErrorCode::InvalidRequest,
                message: "a capability scope flag is required".to_string(),
            })
        }
    }
}

#[derive(Debug, Subcommand)]
enum CapCommand {
    Grant {
        agent_id: Uuid,
        #[command(flatten)]
        scope: SingleScopeArgs,
        #[arg(long)]
        ttl_secs: Option<u64>,
        #[arg(long)]
        require_approval: bool,
    },
    Attenuate {
        parent_cap_id: Uuid,
        #[arg(long)]
        to: Uuid,
        #[command(flatten)]
        scope: SingleScopeArgs,
        #[arg(long)]
        ttl_secs: Option<u64>,
        #[arg(long)]
        require_approval: bool,
    },
    Revoke {
        cap_id: Uuid,
    },
    List {
        #[arg(long)]
        agent: Option<Uuid>,
    },
}

#[derive(Debug, Subcommand)]
enum FsCommand {
    Read {
        agent_id: Uuid,
        #[arg(long)]
        cap: Uuid,
        rel_path: String,
    },
    Write {
        agent_id: Uuid,
        #[arg(long)]
        cap: Uuid,
        rel_path: String,
        #[command(flatten)]
        input: WriteInputArgs,
    },
}

#[derive(Debug, Subcommand)]
enum NetCommand {
    Fetch {
        agent_id: Uuid,
        #[arg(long)]
        cap: Uuid,
        #[arg(long, value_enum, default_value_t = HttpMethodArg::Get)]
        method: HttpMethodArg,
        #[arg(long = "header")]
        headers: Vec<String>,
        #[arg(long)]
        body: Option<String>,
        #[arg(long)]
        timeout_ms: Option<u64>,
        url: String,
    },
}

#[derive(Debug, Subcommand)]
enum SwarmCommand {
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        coordinator: Uuid,
        #[arg(long)]
        max_members: Option<u32>,
        #[arg(long)]
        max_posts: Option<u32>,
        #[arg(long)]
        ttl_secs: Option<u64>,
    },
    Join {
        #[arg(long)]
        swarm: Uuid,
        #[arg(long)]
        agent: Uuid,
        #[arg(long)]
        role_label: Option<String>,
    },
    Leave {
        #[arg(long)]
        swarm: Uuid,
        #[arg(long)]
        agent: Uuid,
    },
    List,
    Inspect {
        swarm_id: Uuid,
    },
    Post {
        #[arg(long)]
        swarm: Uuid,
        #[arg(long)]
        agent: Uuid,
        #[arg(long)]
        body: String,
        #[arg(long)]
        cap: Option<Uuid>,
        #[arg(long = "mention")]
        mentions: Vec<String>,
    },
    Read {
        #[arg(long)]
        swarm: Uuid,
        #[arg(long)]
        agent: Option<Uuid>,
        #[arg(long)]
        cap: Option<Uuid>,
        #[arg(long, default_value_t = 0)]
        after_seq: u64,
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long)]
        wait_ms: Option<u64>,
        #[arg(long)]
        follow: bool,
    },
    Close {
        swarm_id: Uuid,
        #[arg(long)]
        agent: Option<Uuid>,
    },
}

#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
struct WriteInputArgs {
    #[arg(long)]
    content: Option<String>,
    #[arg(long)]
    stdin: bool,
}

#[derive(Debug, Subcommand)]
enum SemfsCommand {
    Index {
        root_path: PathBuf,
    },
    Query {
        agent_id: Uuid,
        query: String,
        #[arg(long, default_value_t = 10)]
        top_k: usize,
    },
}

#[derive(Debug, Subcommand)]
enum VcmCommand {
    Inspect {
        agent_id: Uuid,
    },
    FaultIn {
        agent_id: Uuid,
        page_id: Uuid,
    },
    Compact {
        agent_id: Uuid,
        #[arg(long)]
        preserve_recent: Option<usize>,
        #[arg(long)]
        max_summary_tokens: Option<u32>,
    },
}

#[derive(Debug, Subcommand)]
enum ApprovalCommand {
    List {
        #[arg(long)]
        agent: Option<Uuid>,
        #[arg(long, value_enum)]
        status: Option<ApprovalStatusArg>,
    },
    Approve {
        approval_id: Uuid,
        #[arg(long)]
        note: Option<String>,
    },
    Deny {
        approval_id: Uuid,
        #[arg(long)]
        note: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum TriggerCommand {
    Create(TriggerCreateArgs),
    List {
        #[arg(long)]
        agent: Option<Uuid>,
    },
    Pause {
        trigger_id: Uuid,
    },
    Resume {
        trigger_id: Uuid,
    },
    Delete {
        trigger_id: Uuid,
    },
}

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("trigger_kind").required(true).multiple(false)))]
struct TriggerCreateArgs {
    #[arg(long)]
    agent: Uuid,
    #[arg(long)]
    name: String,
    #[arg(long, group = "trigger_kind")]
    interval_ms: Option<u64>,
    #[arg(long, group = "trigger_kind")]
    one_shot_delay_ms: Option<u64>,
    #[arg(long, group = "trigger_kind")]
    swarm_mention: Option<String>,
    #[arg(long)]
    prompt: String,
    #[arg(long)]
    cooldown_ms: Option<u64>,
    #[arg(long)]
    max_fires: Option<u32>,
    #[arg(long)]
    max_steps: Option<u32>,
}

#[derive(Debug, Subcommand)]
enum AuditCommand {
    Tail {
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    Checkpoint,
    Verify {
        /// Optional out-of-band tip anchor in SEQ:HASH format
        #[arg(long)]
        expected_tip: Option<String>,
    },
    Export {
        #[arg(long)]
        after_seq: Option<i64>,
        #[arg(long)]
        limit: Option<usize>,
    },
}

#[derive(Debug, Subcommand)]
enum DaemonCommand {
    Health,
    Metrics {
        #[arg(long)]
        prometheus: bool,
    },
    Backup {
        target_dir: PathBuf,
    },
    VerifyBackup {
        target_dir: PathBuf,
    },
    Shutdown,
}

#[derive(Debug)]
enum CliError {
    Protocol(ProtocolError),
    Connect(String),
}

impl CliError {
    fn exit_code(&self) -> u8 {
        match self {
            Self::Protocol(err) => error_exit_code(err.code),
            Self::Connect(_) => 4,
        }
    }

    fn format(&self, json: bool) -> String {
        match self {
            Self::Protocol(err) => format::format_error(err, json),
            Self::Connect(msg) => {
                if json {
                    let proto = ProtocolError {
                        code: ErrorCode::Internal,
                        message: msg.clone(),
                    };
                    format::format_error(&proto, true)
                } else {
                    format!("connection error: {msg}")
                }
            }
        }
    }
}

pub fn error_exit_code(code: ErrorCode) -> u8 {
    match code {
        ErrorCode::InvalidRequest
        | ErrorCode::UnsupportedProtocolVersion
        | ErrorCode::NotFound
        | ErrorCode::BudgetPreempted
        | ErrorCode::AgentNotReady
        | ErrorCode::Internal => 1,
        ErrorCode::PermissionDenied
        | ErrorCode::CapabilityDenied
        | ErrorCode::CapabilityRevoked
        | ErrorCode::AttenuationViolation
        | ErrorCode::SandboxDenied
        | ErrorCode::SandboxUnavailable => 3,
    }
}

fn parse_scope_json(raw: &str) -> Result<CapabilityScope, ProtocolError> {
    serde_json::from_str(raw).map_err(|e| ProtocolError {
        code: ErrorCode::InvalidRequest,
        message: format!("invalid --scope-json: {e}"),
    })
}

fn parse_header_arg(raw: &str) -> Result<(String, String), ProtocolError> {
    let (k, v) = raw.split_once(':').ok_or_else(|| ProtocolError {
        code: ErrorCode::InvalidRequest,
        message: format!("invalid --header '{raw}': expected KEY:VALUE"),
    })?;
    let key = k.trim();
    if key.is_empty() {
        return Err(ProtocolError {
            code: ErrorCode::InvalidRequest,
            message: format!("invalid --header '{raw}': header name cannot be empty"),
        });
    }
    Ok((key.to_string(), v.trim().to_string()))
}

fn parse_expected_tip(raw: &str) -> Result<(i64, String), ProtocolError> {
    let (seq_s, hash_s) = raw.split_once(':').ok_or_else(|| ProtocolError {
        code: ErrorCode::InvalidRequest,
        message: format!("invalid --expected-tip '{raw}': expected SEQ:HASH"),
    })?;
    let seq = seq_s.parse::<i64>().map_err(|e| ProtocolError {
        code: ErrorCode::InvalidRequest,
        message: format!("invalid --expected-tip sequence '{seq_s}': {e}"),
    })?;
    let hash = hash_s.trim();
    if hash.is_empty() {
        return Err(ProtocolError {
            code: ErrorCode::InvalidRequest,
            message: format!("invalid --expected-tip '{raw}': hash cannot be empty"),
        });
    }
    Ok((seq, hash.to_string()))
}

fn env_path_non_empty(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn resolve_state_dir_with(
    cli_state_dir: Option<PathBuf>,
    env_state_dir: Option<PathBuf>,
    env_xdg_state_home: Option<PathBuf>,
    env_home: Option<PathBuf>,
) -> Option<PathBuf> {
    if let Some(dir) = cli_state_dir.or(env_state_dir) {
        Some(dir)
    } else if let Some(xdg) = env_xdg_state_home {
        Some(xdg.join("aetheros"))
    } else {
        env_home.map(|home| home.join(".local").join("state").join("aetheros"))
    }
}

fn resolve_socket_path_with(
    cli_socket: Option<PathBuf>,
    cli_state_dir: Option<PathBuf>,
    env_socket: Option<PathBuf>,
    env_state_dir: Option<PathBuf>,
    env_xdg_state_home: Option<PathBuf>,
    env_home: Option<PathBuf>,
) -> Result<PathBuf, CliError> {
    let path = if let Some(s) = cli_socket.or(env_socket) {
        s
    } else if let Some(dir) = cli_state_dir.or(env_state_dir) {
        dir.join("aetherd.sock")
    } else if let Some(xdg) = env_xdg_state_home {
        xdg.join("aetheros").join("aetherd.sock")
    } else if let Some(home) = env_home {
        home.join(".local")
            .join("state")
            .join("aetheros")
            .join("aetherd.sock")
    } else {
        return Err(CliError::Connect(
            "cannot resolve daemon socket path: set --socket, AETHER_SOCKET, --state-dir, AETHER_STATE_DIR, XDG_STATE_HOME, or HOME".to_string(),
        ));
    };

    let len = path.as_os_str().as_bytes().len();
    if len > MAX_SUN_PATH_BYTES {
        return Err(CliError::Connect(format!(
            "socket path exceeds Linux sun_path limit ({len} > {MAX_SUN_PATH_BYTES}): {}",
            path.display()
        )));
    }
    Ok(path)
}

fn resolve_socket_path(cli: &Cli) -> Result<PathBuf, CliError> {
    resolve_socket_path_with(
        cli.socket.clone(),
        cli.state_dir.clone(),
        env_path_non_empty("AETHER_SOCKET"),
        env_path_non_empty("AETHER_STATE_DIR"),
        env_path_non_empty("XDG_STATE_HOME"),
        env_path_non_empty("HOME"),
    )
}

fn build_request(command: Command) -> Result<SyscallRequest, CliError> {
    let req = match command {
        Command::Ping => SyscallRequest::Ping,
        Command::Doctor { .. } => {
            return Err(CliError::Protocol(ProtocolError {
                code: ErrorCode::InvalidRequest,
                message: "doctor is executed locally, not as a single syscall".to_string(),
            }));
        }
        Command::Agent { command } => match command {
            AgentCommand::Spawn(args) => {
                let initial_scopes = args.scopes.into_scopes().map_err(CliError::Protocol)?;
                let path_bounds = if args.path_bound.is_empty() {
                    None
                } else {
                    Some(args.path_bound)
                };
                SyscallRequest::SpawnAgent {
                    name: args.name,
                    role: args.role.into(),
                    parent_id: args.parent.map(AgentId),
                    system_prompt: args.system_prompt,
                    token_budget: args.token_budget,
                    max_context_tokens: Some(args.max_context),
                    priority: Some(args.priority),
                    initial_scopes,
                    path_bounds,
                    ttl_secs: Some(args.ttl_secs),
                    require_approval: args.require_approval,
                }
            }
            AgentCommand::DelegateSwarm {
                parent,
                swarm,
                workers_can_read,
                cap,
                ttl_secs,
                tasks_file,
                task_json,
            } => {
                let mut tasks: Vec<SwarmTaskSpec> = Vec::new();
                if let Some(tf) = tasks_file {
                    let raw = std::fs::read_to_string(&tf).map_err(|e| {
                        CliError::Protocol(ProtocolError {
                            code: ErrorCode::InvalidRequest,
                            message: format!("failed to read tasks file {}: {e}", tf.display()),
                        })
                    })?;
                    let parsed: Vec<SwarmTaskSpec> = serde_json::from_str(&raw).map_err(|e| {
                        CliError::Protocol(ProtocolError {
                            code: ErrorCode::InvalidRequest,
                            message: format!("invalid tasks JSON file: {e}"),
                        })
                    })?;
                    tasks.extend(parsed);
                }
                for raw in task_json {
                    let spec: SwarmTaskSpec = serde_json::from_str(&raw).map_err(|e| {
                        CliError::Protocol(ProtocolError {
                            code: ErrorCode::InvalidRequest,
                            message: format!("invalid --task-json: {e}"),
                        })
                    })?;
                    tasks.push(spec);
                }
                SyscallRequest::DelegateSwarm {
                    parent_agent_id: AgentId(parent),
                    cap_id: cap.map(CapId),
                    swarm_id: swarm.map(SwarmId),
                    workers_can_read,
                    tasks,
                    ttl_secs,
                }
            }
            AgentCommand::List => SyscallRequest::ListAgents,
            AgentCommand::Inspect { agent_id } => SyscallRequest::InspectAgent {
                agent_id: AgentId(agent_id),
            },
            AgentCommand::Pause { agent_id } => SyscallRequest::PauseAgent {
                agent_id: AgentId(agent_id),
            },
            AgentCommand::Resume { agent_id } => SyscallRequest::ResumeAgent {
                agent_id: AgentId(agent_id),
            },
            AgentCommand::Kill { agent_id } => SyscallRequest::KillAgent {
                agent_id: AgentId(agent_id),
            },
            AgentCommand::Checkpoint { agent_id, label } => SyscallRequest::AgentCheckpoint {
                agent_id: AgentId(agent_id),
                label,
            },
            AgentCommand::Checkpoints { agent_id } => SyscallRequest::AgentCheckpointList {
                agent_id: AgentId(agent_id),
            },
            AgentCommand::CheckpointDelete {
                agent_id,
                checkpoint_id,
            } => SyscallRequest::AgentCheckpointDelete {
                agent_id: AgentId(agent_id),
                checkpoint_id: CheckpointId(checkpoint_id),
            },
            AgentCommand::Rewind {
                agent_id,
                checkpoint_id,
            } => SyscallRequest::AgentRewind {
                agent_id: AgentId(agent_id),
                checkpoint_id: CheckpointId(checkpoint_id),
            },
            AgentCommand::Fork(args) => {
                let initial_scopes = args.scopes.into_scopes().map_err(CliError::Protocol)?;
                SyscallRequest::AgentFork {
                    source_agent_id: AgentId(args.source_agent_id),
                    checkpoint_id: args.checkpoint.map(CheckpointId),
                    name: args.name,
                    token_budget: args.token_budget,
                    priority: args.priority,
                    initial_scopes,
                    ttl_secs: args.ttl_secs,
                    require_approval: args.require_approval,
                }
            }
            AgentCommand::Delegate {
                parent_id,
                cap,
                name,
                system_prompt,
                token_budget,
                max_steps,
                path_bound,
                recall_query,
                recall_k,
                ttl_secs,
                prompt,
            } => SyscallRequest::DelegateGoldfish {
                parent_agent_id: AgentId(parent_id),
                cap_id: cap.map(CapId),
                name,
                system_prompt,
                prompt,
                token_budget,
                max_steps,
                path_bounds: if path_bound.is_empty() {
                    None
                } else {
                    Some(path_bound)
                },
                recall_query,
                recall_k,
                ttl_secs,
            },
        },
        Command::Ask {
            agent_id,
            prompt,
            max_steps,
            recall_query,
            recall_k,
        } => SyscallRequest::Ask {
            agent_id: AgentId(agent_id),
            prompt,
            max_steps,
            recall_query,
            recall_k,
        },
        Command::Cap { command } => match command {
            CapCommand::Grant {
                agent_id,
                scope,
                ttl_secs,
                require_approval,
            } => SyscallRequest::CapGrant {
                agent_id: AgentId(agent_id),
                scope: scope.into_scope().map_err(CliError::Protocol)?,
                ttl_secs,
                require_approval,
            },
            CapCommand::Attenuate {
                parent_cap_id,
                to,
                scope,
                ttl_secs,
                require_approval,
            } => SyscallRequest::CapAttenuate {
                parent_cap_id: CapId(parent_cap_id),
                target_agent_id: AgentId(to),
                scope: scope.into_scope().map_err(CliError::Protocol)?,
                ttl_secs,
                require_approval,
            },
            CapCommand::Revoke { cap_id } => SyscallRequest::CapRevoke {
                cap_id: CapId(cap_id),
            },
            CapCommand::List { agent } => SyscallRequest::CapList {
                agent_id: agent.map(AgentId),
            },
        },
        Command::Fs { command } => match command {
            FsCommand::Read {
                agent_id,
                cap,
                rel_path,
            } => SyscallRequest::FsRead {
                agent_id: AgentId(agent_id),
                cap_id: CapId(cap),
                rel_path,
            },
            FsCommand::Write {
                agent_id,
                cap,
                rel_path,
                input,
            } => {
                let content_utf8 = if let Some(content) = input.content {
                    content
                } else {
                    let mut buf = String::new();
                    std::io::stdin().read_to_string(&mut buf).map_err(|e| {
                        CliError::Protocol(ProtocolError {
                            code: ErrorCode::InvalidRequest,
                            message: format!("failed to read UTF-8 content from stdin: {e}"),
                        })
                    })?;
                    buf
                };
                SyscallRequest::FsWrite {
                    agent_id: AgentId(agent_id),
                    cap_id: CapId(cap),
                    rel_path,
                    content_utf8,
                }
            }
        },
        Command::Net { command } => match command {
            NetCommand::Fetch {
                agent_id,
                cap,
                method,
                headers,
                body,
                timeout_ms,
                url,
            } => {
                let parsed_headers = headers
                    .iter()
                    .map(|h| parse_header_arg(h))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(CliError::Protocol)?;
                SyscallRequest::HttpFetch {
                    agent_id: AgentId(agent_id),
                    cap_id: CapId(cap),
                    method: method.into(),
                    url,
                    headers: parsed_headers,
                    body_utf8: body,
                    timeout_ms,
                }
            }
        },
        Command::Swarm { command } => match command {
            SwarmCommand::Create {
                name,
                coordinator,
                max_members,
                max_posts,
                ttl_secs,
            } => SyscallRequest::SwarmCreate {
                name,
                coordinator_id: AgentId(coordinator),
                max_members,
                max_posts,
                ttl_secs,
            },
            SwarmCommand::Join {
                swarm,
                agent,
                role_label,
            } => SyscallRequest::SwarmJoin {
                swarm_id: SwarmId(swarm),
                agent_id: AgentId(agent),
                role_label,
            },
            SwarmCommand::Leave { swarm, agent } => SyscallRequest::SwarmLeave {
                swarm_id: SwarmId(swarm),
                agent_id: AgentId(agent),
            },
            SwarmCommand::List => SyscallRequest::SwarmList,
            SwarmCommand::Inspect { swarm_id } => SyscallRequest::SwarmInspect {
                swarm_id: SwarmId(swarm_id),
            },
            SwarmCommand::Post {
                swarm,
                agent,
                body,
                cap,
                mentions,
            } => SyscallRequest::SwarmPost {
                swarm_id: SwarmId(swarm),
                agent_id: AgentId(agent),
                cap_id: cap.map(CapId),
                body,
                mentions: if mentions.is_empty() {
                    None
                } else {
                    Some(mentions)
                },
            },
            SwarmCommand::Read {
                swarm,
                agent,
                cap,
                after_seq,
                limit,
                wait_ms,
                follow: _,
            } => SyscallRequest::SwarmRead {
                swarm_id: SwarmId(swarm),
                agent_id: agent.map(AgentId),
                cap_id: cap.map(CapId),
                after_seq,
                limit,
                wait_ms,
            },
            SwarmCommand::Close { swarm_id, agent } => SyscallRequest::SwarmClose {
                swarm_id: SwarmId(swarm_id),
                agent_id: agent.map(AgentId),
            },
        },
        Command::Exec {
            agent_id,
            cap,
            timeout_ms,
            cmd,
        } => {
            let mut iter = cmd.into_iter();
            let bin = iter.next().ok_or_else(|| {
                CliError::Protocol(ProtocolError {
                    code: ErrorCode::InvalidRequest,
                    message: "exec requires a binary path after --".to_string(),
                })
            })?;
            let args = iter.collect();
            SyscallRequest::Exec {
                agent_id: AgentId(agent_id),
                cap_id: CapId(cap),
                bin,
                args,
                timeout_ms,
            }
        }
        Command::Semfs { command } => match command {
            SemfsCommand::Index { root_path } => SyscallRequest::SemFsIndex { root_path },
            SemfsCommand::Query {
                agent_id,
                query,
                top_k,
            } => SyscallRequest::SemFsQuery {
                agent_id: AgentId(agent_id),
                query,
                top_k: Some(top_k),
            },
        },
        Command::Vcm { command } => match command {
            VcmCommand::Inspect { agent_id } => SyscallRequest::VcmInspect {
                agent_id: AgentId(agent_id),
            },
            VcmCommand::FaultIn { agent_id, page_id } => SyscallRequest::VcmFaultIn {
                agent_id: AgentId(agent_id),
                page_id: PageId(page_id),
            },
            VcmCommand::Compact {
                agent_id,
                preserve_recent,
                max_summary_tokens,
            } => SyscallRequest::VcmCompact {
                agent_id: AgentId(agent_id),
                preserve_recent_pages: preserve_recent,
                max_summary_tokens,
            },
        },
        Command::Approval { command } => match command {
            ApprovalCommand::List { agent, status } => SyscallRequest::ApprovalList {
                agent_id: agent.map(AgentId),
                status: status.map(Into::into),
            },
            ApprovalCommand::Approve { approval_id, note } => SyscallRequest::ApprovalDecide {
                approval_id: ApprovalId(approval_id),
                decision: ApprovalDecision::Approved,
                note,
            },
            ApprovalCommand::Deny { approval_id, note } => SyscallRequest::ApprovalDecide {
                approval_id: ApprovalId(approval_id),
                decision: ApprovalDecision::Denied,
                note,
            },
        },
        Command::Trigger { command } => match command {
            TriggerCommand::Create(args) => {
                let kind = if let Some(interval_ms) = args.interval_ms {
                    TriggerKind::Interval { interval_ms }
                } else if let Some(delay_ms) = args.one_shot_delay_ms {
                    TriggerKind::OneShot { delay_ms }
                } else if let Some(ref raw) = args.swarm_mention {
                    parse_swarm_mention_spec(raw).map_err(CliError::Protocol)?
                } else {
                    return Err(CliError::Protocol(ProtocolError {
                        code: ErrorCode::InvalidRequest,
                        message: "a trigger kind flag is required".to_string(),
                    }));
                };
                SyscallRequest::TriggerCreate {
                    agent_id: AgentId(args.agent),
                    name: args.name,
                    kind,
                    prompt: args.prompt,
                    cooldown_ms: args.cooldown_ms,
                    max_fires: args.max_fires,
                    max_steps: args.max_steps,
                }
            }
            TriggerCommand::List { agent } => SyscallRequest::TriggerList {
                agent_id: agent.map(AgentId),
            },
            TriggerCommand::Pause { trigger_id } => SyscallRequest::TriggerSetState {
                trigger_id: TriggerId(trigger_id),
                active: false,
            },
            TriggerCommand::Resume { trigger_id } => SyscallRequest::TriggerSetState {
                trigger_id: TriggerId(trigger_id),
                active: true,
            },
            TriggerCommand::Delete { trigger_id } => SyscallRequest::TriggerDelete {
                trigger_id: TriggerId(trigger_id),
            },
        },
        Command::Events {
            after_seq,
            limit,
            wait_ms,
            follow: _,
        } => SyscallRequest::SubscribeEvents {
            after_seq,
            limit: Some(limit),
            wait_ms,
        },
        Command::Audit { command } => match command {
            AuditCommand::Tail { limit } => SyscallRequest::AuditTail { limit: Some(limit) },
            AuditCommand::Checkpoint => SyscallRequest::AuditCheckpoint,
            AuditCommand::Verify { expected_tip } => match expected_tip {
                None => SyscallRequest::AuditVerify,
                Some(raw) => {
                    let (expected_seq, expected_hash) =
                        parse_expected_tip(&raw).map_err(CliError::Protocol)?;
                    SyscallRequest::AuditVerifyTip {
                        expected_seq,
                        expected_hash,
                    }
                }
            },
            AuditCommand::Export { after_seq, limit } => {
                SyscallRequest::AuditExport { after_seq, limit }
            }
        },
        Command::Daemon { command } => match command {
            DaemonCommand::Health => SyscallRequest::DaemonHealth,
            DaemonCommand::Metrics { .. } => SyscallRequest::DaemonMetrics,
            DaemonCommand::Backup { target_dir } => SyscallRequest::DaemonBackup { target_dir },
            DaemonCommand::VerifyBackup { target_dir } => {
                SyscallRequest::DaemonVerifyBackup { target_dir }
            }
            DaemonCommand::Shutdown => SyscallRequest::DaemonShutdown,
        },
    };
    Ok(req)
}

async fn send_request(
    socket_path: &PathBuf,
    syscall: SyscallRequest,
) -> Result<ResponsePayload, CliError> {
    let mut stream = UnixStream::connect(socket_path).await.map_err(|e| {
        CliError::Connect(format!(
            "failed to connect to {}: {e}",
            socket_path.display()
        ))
    })?;
    let req = RequestEnvelope::new(syscall);
    let request_id = req.request_id;
    write_frame(&mut stream, &req)
        .await
        .map_err(|e| CliError::Connect(format!("failed to send request: {e}")))?;

    let resp: ResponseEnvelope = read_frame(&mut stream)
        .await
        .map_err(|e| CliError::Connect(format!("failed to read response: {e}")))?
        .ok_or_else(|| {
            CliError::Connect("daemon closed connection before sending a response".to_string())
        })?;

    if resp.request_id != request_id {
        return Err(CliError::Protocol(ProtocolError {
            code: ErrorCode::Internal,
            message: format!(
                "mismatched response request_id: expected {request_id}, got {}",
                resp.request_id
            ),
        }));
    }

    match resp.result {
        SyscallResponse::Ok(payload) => Ok(payload),
        SyscallResponse::Err(err) => Err(CliError::Protocol(err)),
    }
}

async fn run_doctor(
    cli: &Cli,
    bwrap_bin: PathBuf,
    systemd_run_bin: PathBuf,
) -> Result<u8, CliError> {
    let socket_res = resolve_socket_path(cli);
    let socket_path = match &socket_res {
        Ok(p) => p.clone(),
        Err(_) => cli
            .socket
            .clone()
            .or_else(|| env_path_non_empty("AETHER_SOCKET"))
            .unwrap_or_else(|| PathBuf::from("")),
    };
    let state_dir = resolve_state_dir_with(
        cli.state_dir.clone(),
        env_path_non_empty("AETHER_STATE_DIR"),
        env_path_non_empty("XDG_STATE_HOME"),
        env_path_non_empty("HOME"),
    )
    .or_else(|| socket_path.parent().map(PathBuf::from))
    .unwrap_or_else(|| PathBuf::from(""));

    let probe = tokio::task::spawn_blocking(move || {
        aether_sandbox::probe_sandbox_capabilities(&bwrap_bin, &systemd_run_bin)
    })
    .await
    .map_err(|e| {
        CliError::Protocol(ProtocolError {
            code: ErrorCode::Internal,
            message: format!("sandbox probe task failed: {e}"),
        })
    })?;

    let (daemon_reachable, daemon_healthy, audit_valid) = match socket_res {
        Ok(ref sock) => match send_request(sock, SyscallRequest::DaemonHealth).await {
            Ok(ResponsePayload::Health(h)) => {
                let audit_valid = match send_request(sock, SyscallRequest::AuditVerify).await {
                    Ok(ResponsePayload::AuditVerified(v)) => Some(v.valid),
                    _ => Some(false),
                };
                (true, Some(h.healthy), audit_valid)
            }
            _ => (false, None, None),
        },
        Err(_) => (false, None, None),
    };

    let host_ok = probe.openat2_available && probe.bwrap_available && probe.seccomp_available;
    let daemon_ok =
        !daemon_reachable || (daemon_healthy == Some(true) && audit_valid == Some(true));
    let ok = host_ok && daemon_ok;

    let report = format::DoctorReport {
        openat2_available: probe.openat2_available,
        bwrap_available: probe.bwrap_available,
        bwrap_version: probe.bwrap_version,
        seccomp_available: probe.seccomp_available,
        cgroup_v2_available: probe.cgroup_v2_available,
        socket_path,
        state_dir,
        daemon_reachable,
        daemon_healthy,
        audit_valid,
        ok,
    };
    println!("{}", report.format(cli.json));
    Ok(if ok { 0 } else { 1 })
}

async fn run_events_follow(
    socket_path: &PathBuf,
    mut after_seq: u64,
    limit: usize,
    wait_ms: u64,
    json: bool,
) -> Result<u8, CliError> {
    let mut sigterm = signal(SignalKind::terminate())
        .map_err(|e| CliError::Connect(format!("failed to register SIGTERM handler: {e}")))?;

    loop {
        let req = SyscallRequest::SubscribeEvents {
            after_seq,
            limit: Some(limit),
            wait_ms: Some(wait_ms),
        };
        let payload = tokio::select! {
            _ = tokio::signal::ctrl_c() => return Ok(0),
            _ = sigterm.recv() => return Ok(0),
            res = send_request(socket_path, req) => res?,
        };

        match payload {
            ResponsePayload::Events {
                events,
                dropped_before_seq,
            } => {
                if let Some(dropped) = dropped_before_seq {
                    if !json {
                        eprintln!("warning: events dropped before seq {dropped}");
                    }
                    after_seq = after_seq.max(dropped);
                }
                let mut stdout = std::io::stdout().lock();
                for ev in &events {
                    let line = format::format_event_line(ev, json);
                    let _ = writeln!(stdout, "{line}");
                    after_seq = after_seq.max(ev.seq);
                }
                let _ = stdout.flush();
            }
            other => {
                return Err(CliError::Protocol(ProtocolError {
                    code: ErrorCode::Internal,
                    message: format!("unexpected response to SubscribeEvents: {other:?}"),
                }));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_swarm_follow(
    socket_path: &PathBuf,
    swarm_id: SwarmId,
    agent_id: Option<AgentId>,
    cap_id: Option<CapId>,
    mut after_seq: u64,
    limit: Option<usize>,
    wait_ms: u64,
    json: bool,
) -> Result<u8, CliError> {
    let mut sigterm = signal(SignalKind::terminate())
        .map_err(|e| CliError::Connect(format!("failed to register SIGTERM handler: {e}")))?;
    loop {
        let req = SyscallRequest::SwarmRead {
            swarm_id,
            agent_id,
            cap_id,
            after_seq,
            limit,
            wait_ms: Some(wait_ms),
        };
        let payload = tokio::select! {
            _ = tokio::signal::ctrl_c() => return Ok(0),
            _ = sigterm.recv() => return Ok(0),
            res = send_request(socket_path, req) => res?,
        };
        match payload {
            ResponsePayload::SwarmPosts { posts, closed } => {
                let mut stdout = std::io::stdout().lock();
                for p in &posts {
                    if json {
                        let _ = writeln!(stdout, "{}", serde_json::to_string(p).unwrap());
                    } else if p.mentions.is_empty() {
                        let _ = writeln!(stdout, "{} {} {}", p.seq, p.agent_id, p.body);
                    } else {
                        let _ = writeln!(
                            stdout,
                            "{} {} [{}] {}",
                            p.seq,
                            p.agent_id,
                            p.mentions.join(","),
                            p.body
                        );
                    }
                    after_seq = after_seq.max(p.seq);
                }
                let _ = stdout.flush();
                if closed && posts.is_empty() {
                    return Ok(0);
                }
            }
            other => {
                return Err(CliError::Protocol(ProtocolError {
                    code: ErrorCode::Internal,
                    message: format!("unexpected response to SwarmRead: {other:?}"),
                }));
            }
        }
    }
}

async fn run(cli: Cli) -> Result<u8, CliError> {
    if let Command::Doctor {
        bwrap_bin,
        systemd_run_bin,
    } = &cli.command
    {
        return run_doctor(&cli, bwrap_bin.clone(), systemd_run_bin.clone()).await;
    }

    let socket_path = resolve_socket_path(&cli)?;
    let json = cli.json;

    if let Command::Swarm {
        command:
            SwarmCommand::Read {
                swarm,
                agent,
                cap,
                after_seq,
                limit,
                wait_ms,
                follow: true,
            },
    } = cli.command
    {
        return run_swarm_follow(
            &socket_path,
            SwarmId(swarm),
            agent.map(AgentId),
            cap.map(CapId),
            after_seq,
            limit,
            wait_ms.unwrap_or(DEFAULT_FOLLOW_WAIT_MS),
            json,
        )
        .await;
    }

    if let Command::Events {
        after_seq,
        limit,
        wait_ms,
        follow: true,
    } = cli.command
    {
        return run_events_follow(
            &socket_path,
            after_seq,
            limit,
            wait_ms.unwrap_or(DEFAULT_FOLLOW_WAIT_MS),
            json,
        )
        .await;
    }

    let prometheus = matches!(
        cli.command,
        Command::Daemon {
            command: DaemonCommand::Metrics { prometheus: true }
        }
    );

    let syscall = build_request(cli.command)?;
    let payload = send_request(&socket_path, syscall).await?;

    let exit_code = match &payload {
        ResponsePayload::AuditVerified(res) if !res.valid => 1,
        ResponsePayload::Health(h) if !h.healthy => 1,
        ResponsePayload::BackupVerified(v) if !v.valid => 1,
        _ => 0,
    };

    if prometheus {
        if let ResponsePayload::Metrics(ref m) = payload {
            println!("{}", format::format_metrics_prometheus(m));
            return Ok(exit_code);
        }
    }

    let output = format::format_response(&payload, json);
    if matches!(
        payload,
        ResponsePayload::FsReadResult { .. } | ResponsePayload::AuditExported { .. }
    ) && !json
    {
        print!("{output}");
    } else {
        println!("{output}");
    }

    Ok(exit_code)
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let json = cli.json;
    match run(cli).await {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("{}", err.format(json));
            ExitCode::from(err.exit_code())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::error::ErrorKind;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(args).expect("expected CLI parse to succeed")
    }

    #[test]
    fn exit_code_mapping_is_exact_for_all_error_codes() {
        assert_eq!(error_exit_code(ErrorCode::InvalidRequest), 1);
        assert_eq!(error_exit_code(ErrorCode::UnsupportedProtocolVersion), 1);
        assert_eq!(error_exit_code(ErrorCode::NotFound), 1);
        assert_eq!(error_exit_code(ErrorCode::BudgetPreempted), 1);
        assert_eq!(error_exit_code(ErrorCode::AgentNotReady), 1);
        assert_eq!(error_exit_code(ErrorCode::Internal), 1);

        assert_eq!(error_exit_code(ErrorCode::PermissionDenied), 3);
        assert_eq!(error_exit_code(ErrorCode::CapabilityDenied), 3);
        assert_eq!(error_exit_code(ErrorCode::CapabilityRevoked), 3);
        assert_eq!(error_exit_code(ErrorCode::AttenuationViolation), 3);
        assert_eq!(error_exit_code(ErrorCode::SandboxDenied), 3);
        assert_eq!(error_exit_code(ErrorCode::SandboxUnavailable), 3);

        assert_eq!(CliError::Connect("missing".into()).exit_code(), 4);
    }

    #[test]
    fn socket_path_resolution_precedence_and_limit() {
        let p = resolve_socket_path_with(
            Some(PathBuf::from("/a.sock")),
            Some(PathBuf::from("/dir")),
            Some(PathBuf::from("/env.sock")),
            Some(PathBuf::from("/envdir")),
            Some(PathBuf::from("/xdg")),
            Some(PathBuf::from("/home/u")),
        )
        .unwrap();
        assert_eq!(p, PathBuf::from("/a.sock"));

        let p = resolve_socket_path_with(
            None,
            Some(PathBuf::from("/dir")),
            Some(PathBuf::from("/env.sock")),
            Some(PathBuf::from("/envdir")),
            Some(PathBuf::from("/xdg")),
            Some(PathBuf::from("/home/u")),
        )
        .unwrap();
        assert_eq!(p, PathBuf::from("/env.sock"));

        let p = resolve_socket_path_with(
            None,
            Some(PathBuf::from("/dir")),
            None,
            Some(PathBuf::from("/envdir")),
            Some(PathBuf::from("/xdg")),
            Some(PathBuf::from("/home/u")),
        )
        .unwrap();
        assert_eq!(p, PathBuf::from("/dir/aetherd.sock"));

        let p = resolve_socket_path_with(
            None,
            None,
            None,
            Some(PathBuf::from("/envdir")),
            Some(PathBuf::from("/xdg")),
            Some(PathBuf::from("/home/u")),
        )
        .unwrap();
        assert_eq!(p, PathBuf::from("/envdir/aetherd.sock"));

        let p = resolve_socket_path_with(
            None,
            None,
            None,
            None,
            Some(PathBuf::from("/xdg")),
            Some(PathBuf::from("/home/u")),
        )
        .unwrap();
        assert_eq!(p, PathBuf::from("/xdg/aetheros/aetherd.sock"));

        let p =
            resolve_socket_path_with(None, None, None, None, None, Some(PathBuf::from("/home/u")))
                .unwrap();
        assert_eq!(
            p,
            PathBuf::from("/home/u/.local/state/aetheros/aetherd.sock")
        );

        let too_long = format!("/{}.sock", "a".repeat(110));
        let err =
            resolve_socket_path_with(Some(PathBuf::from(too_long)), None, None, None, None, None)
                .unwrap_err();
        assert_eq!(err.exit_code(), 4);
    }

    #[test]
    fn parses_all_subcommands_and_builds_requests() {
        let aid = Uuid::new_v4();
        let parent = Uuid::new_v4();
        let cid = Uuid::new_v4();
        let pid = Uuid::new_v4();
        let aid_s = aid.to_string();
        let parent_s = parent.to_string();
        let cid_s = cid.to_string();
        let pid_s = pid.to_string();

        // ping with global flags
        let cli = parse(&["aether", "--json", "--socket", "/tmp/a.sock", "ping"]);
        assert!(cli.json);
        assert_eq!(cli.socket, Some(PathBuf::from("/tmp/a.sock")));
        assert_eq!(build_request(cli.command).unwrap(), SyscallRequest::Ping);

        // agent spawn with defaults and convenience flags (including v1.0 scopes)
        let cli = parse(&[
            "aether",
            "agent",
            "spawn",
            "--name",
            "child",
            "--role",
            "goldfish",
            "--parent",
            &parent_s,
            "--fs-read",
            "/tmp/ws",
            "--semfs-query",
            "/tmp/ws",
            "--semfs-write",
            "/tmp/ws/idx",
            "--infer-max-tokens",
            "256",
            "--net-host",
            "api.example.com",
            "--net-host",
            "docs.example.com",
            "--net-port",
            "443",
            "--net-port",
            "8443",
            "--net-allow-http",
            "--net-max-bytes",
            "65536",
            "--delegate-max-children",
            "2",
            "--delegate-max-budget",
            "500",
            "--path-bound",
            "/tmp/ws/sub",
            "--scope-json",
            r#"{"FsRead":{"root":"/tmp/ws/a"}}"#,
        ]);
        match build_request(cli.command).unwrap() {
            SyscallRequest::SpawnAgent {
                name,
                role,
                parent_id,
                system_prompt,
                token_budget,
                max_context_tokens,
                priority,
                initial_scopes,
                path_bounds,
                ttl_secs,
                require_approval,
            } => {
                assert!(!require_approval);
                assert_eq!(name, "child");
                assert_eq!(role, AgentRole::Goldfish);
                assert_eq!(parent_id, Some(AgentId(parent)));
                assert_eq!(system_prompt, "");
                assert_eq!(token_budget, 4096);
                assert_eq!(max_context_tokens, Some(8192));
                assert_eq!(priority, Some(100));
                assert_eq!(ttl_secs, Some(3600));
                assert_eq!(initial_scopes.len(), 7);
                assert!(initial_scopes.contains(&CapabilityScope::SemFsWrite {
                    root: PathBuf::from("/tmp/ws/idx")
                }));
                assert!(initial_scopes.contains(&CapabilityScope::Net {
                    allowed_hosts: vec!["api.example.com".into(), "docs.example.com".into()],
                    allowed_ports: vec![443, 8443],
                    allow_http: true,
                    max_response_bytes: 65536,
                    allowed_methods: aether_proto::default_net_allowed_methods(),
                }));
                assert!(initial_scopes.contains(&CapabilityScope::Delegate {
                    max_children: 2,
                    max_child_budget: 500,
                    allow_roles: vec![AgentRole::Goldfish],
                }));
                assert_eq!(path_bounds, Some(vec![PathBuf::from("/tmp/ws/sub")]));
            }
            other => panic!("unexpected request: {other:?}"),
        }

        // agent list / inspect / pause / resume / kill / delegate
        assert_eq!(
            build_request(parse(&["aether", "agent", "list"]).command).unwrap(),
            SyscallRequest::ListAgents
        );
        assert_eq!(
            build_request(parse(&["aether", "agent", "inspect", &aid_s]).command).unwrap(),
            SyscallRequest::InspectAgent {
                agent_id: AgentId(aid)
            }
        );
        assert_eq!(
            build_request(parse(&["aether", "agent", "pause", &aid_s]).command).unwrap(),
            SyscallRequest::PauseAgent {
                agent_id: AgentId(aid)
            }
        );
        assert_eq!(
            build_request(parse(&["aether", "agent", "resume", &aid_s]).command).unwrap(),
            SyscallRequest::ResumeAgent {
                agent_id: AgentId(aid)
            }
        );
        assert_eq!(
            build_request(parse(&["aether", "agent", "kill", &aid_s]).command).unwrap(),
            SyscallRequest::KillAgent {
                agent_id: AgentId(aid)
            }
        );
        assert_eq!(
            build_request(
                parse(&[
                    "aether",
                    "agent",
                    "delegate",
                    &aid_s,
                    "--cap",
                    &cid_s,
                    "--name",
                    "helper",
                    "--system-prompt",
                    "be concise",
                    "--token-budget",
                    "250",
                    "--max-steps",
                    "4",
                    "--path-bound",
                    "/tmp/ws",
                    "--recall-query",
                    "docs",
                    "--recall-k",
                    "2",
                    "--ttl-secs",
                    "120",
                    "summarize",
                ])
                .command
            )
            .unwrap(),
            SyscallRequest::DelegateGoldfish {
                parent_agent_id: AgentId(aid),
                cap_id: Some(CapId(cid)),
                name: Some("helper".into()),
                system_prompt: "be concise".into(),
                prompt: "summarize".into(),
                token_budget: 250,
                max_steps: Some(4),
                path_bounds: Some(vec![PathBuf::from("/tmp/ws")]),
                recall_query: Some("docs".into()),
                recall_k: Some(2),
                ttl_secs: Some(120),
            }
        );

        // ask
        let cli = parse(&[
            "aether",
            "ask",
            &aid_s,
            "hello world",
            "--max-steps",
            "3",
            "--recall-query",
            "notes",
            "--recall-k",
            "4",
        ]);
        assert_eq!(
            build_request(cli.command).unwrap(),
            SyscallRequest::Ask {
                agent_id: AgentId(aid),
                prompt: "hello world".into(),
                max_steps: Some(3),
                recall_query: Some("notes".into()),
                recall_k: Some(4),
            }
        );

        // cap grant / attenuate / revoke / list (including v1.0 scopes)
        let cli = parse(&[
            "aether",
            "cap",
            "grant",
            &aid_s,
            "--fs-write",
            "/tmp/ws",
            "--ttl-secs",
            "60",
        ]);
        assert_eq!(
            build_request(cli.command).unwrap(),
            SyscallRequest::CapGrant {
                agent_id: AgentId(aid),
                scope: CapabilityScope::FsWrite {
                    root: PathBuf::from("/tmp/ws")
                },
                ttl_secs: Some(60),
                require_approval: false,
            }
        );

        let cli = parse(&[
            "aether",
            "cap",
            "grant",
            &aid_s,
            "--net-host",
            "example.com",
            "--net-port",
            "80",
            "--net-allow-http",
            "--net-max-bytes",
            "4096",
        ]);
        assert_eq!(
            build_request(cli.command).unwrap(),
            SyscallRequest::CapGrant {
                agent_id: AgentId(aid),
                scope: CapabilityScope::Net {
                    allowed_hosts: vec!["example.com".into()],
                    allowed_ports: vec![80],
                    allow_http: true,
                    max_response_bytes: 4096,
                    allowed_methods: aether_proto::default_net_allowed_methods(),
                },
                ttl_secs: None,
                require_approval: false,
            }
        );

        let cli = parse(&[
            "aether",
            "cap",
            "grant",
            &aid_s,
            "--net-host",
            "a.example.com",
            "--net-host",
            "b.example.com",
        ]);
        assert_eq!(
            build_request(cli.command).unwrap(),
            SyscallRequest::CapGrant {
                agent_id: AgentId(aid),
                scope: CapabilityScope::Net {
                    allowed_hosts: vec!["a.example.com".into(), "b.example.com".into()],
                    allowed_ports: vec![443],
                    allow_http: false,
                    max_response_bytes: DEFAULT_NET_MAX_BYTES,
                    allowed_methods: aether_proto::default_net_allowed_methods(),
                },
                ttl_secs: None,
                require_approval: false,
            }
        );

        let cli = parse(&["aether", "cap", "grant", &aid_s, "--semfs-write", "/tmp/ws"]);
        assert_eq!(
            build_request(cli.command).unwrap(),
            SyscallRequest::CapGrant {
                agent_id: AgentId(aid),
                scope: CapabilityScope::SemFsWrite {
                    root: PathBuf::from("/tmp/ws")
                },
                ttl_secs: None,
                require_approval: false,
            }
        );

        let cli = parse(&[
            "aether",
            "cap",
            "grant",
            &aid_s,
            "--delegate-max-children",
            "4",
            "--delegate-max-budget",
            "300",
        ]);
        assert_eq!(
            build_request(cli.command).unwrap(),
            SyscallRequest::CapGrant {
                agent_id: AgentId(aid),
                scope: CapabilityScope::Delegate {
                    max_children: 4,
                    max_child_budget: 300,
                    allow_roles: vec![AgentRole::Goldfish],
                },
                ttl_secs: None,
                require_approval: false,
            }
        );

        let cli = parse(&[
            "aether",
            "cap",
            "attenuate",
            &cid_s,
            "--to",
            &aid_s,
            "--infer-max-tokens",
            "128",
        ]);
        assert_eq!(
            build_request(cli.command).unwrap(),
            SyscallRequest::CapAttenuate {
                parent_cap_id: CapId(cid),
                target_agent_id: AgentId(aid),
                scope: CapabilityScope::Infer {
                    max_tokens_per_turn: 128
                },
                ttl_secs: None,
                require_approval: false,
            }
        );

        assert_eq!(
            build_request(parse(&["aether", "cap", "revoke", &cid_s]).command).unwrap(),
            SyscallRequest::CapRevoke { cap_id: CapId(cid) }
        );
        assert_eq!(
            build_request(parse(&["aether", "cap", "list", "--agent", &aid_s]).command).unwrap(),
            SyscallRequest::CapList {
                agent_id: Some(AgentId(aid))
            }
        );

        // fs read / write
        assert_eq!(
            build_request(
                parse(&["aether", "fs", "read", &aid_s, "--cap", &cid_s, "a.txt"]).command
            )
            .unwrap(),
            SyscallRequest::FsRead {
                agent_id: AgentId(aid),
                cap_id: CapId(cid),
                rel_path: "a.txt".into(),
            }
        );
        assert_eq!(
            build_request(
                parse(&[
                    "aether",
                    "fs",
                    "write",
                    &aid_s,
                    "--cap",
                    &cid_s,
                    "a.txt",
                    "--content",
                    "hi",
                ])
                .command
            )
            .unwrap(),
            SyscallRequest::FsWrite {
                agent_id: AgentId(aid),
                cap_id: CapId(cid),
                rel_path: "a.txt".into(),
                content_utf8: "hi".into(),
            }
        );

        // net fetch
        assert_eq!(
            build_request(
                parse(&[
                    "aether",
                    "net",
                    "fetch",
                    &aid_s,
                    "--cap",
                    &cid_s,
                    "--method",
                    "head",
                    "--header",
                    "Accept: application/json",
                    "--header",
                    "X-Test: a:b",
                    "--timeout-ms",
                    "3000",
                    "https://example.com/data",
                ])
                .command
            )
            .unwrap(),
            SyscallRequest::HttpFetch {
                agent_id: AgentId(aid),
                cap_id: CapId(cid),
                method: HttpMethod::Head,
                url: "https://example.com/data".into(),
                headers: vec![
                    ("Accept".into(), "application/json".into()),
                    ("X-Test".into(), "a:b".into()),
                ],
                body_utf8: None,
                timeout_ms: Some(3000),
            }
        );

        // exec with -- separator and flags after --
        let cli = parse(&[
            "aether",
            "exec",
            &aid_s,
            "--cap",
            &cid_s,
            "--timeout-ms",
            "5000",
            "--",
            "/bin/echo",
            "-n",
            "hi",
        ]);
        assert_eq!(
            build_request(cli.command).unwrap(),
            SyscallRequest::Exec {
                agent_id: AgentId(aid),
                cap_id: CapId(cid),
                bin: "/bin/echo".into(),
                args: vec!["-n".into(), "hi".into()],
                timeout_ms: Some(5000),
            }
        );

        // semfs index / query
        assert_eq!(
            build_request(parse(&["aether", "semfs", "index", "/tmp/ws"]).command).unwrap(),
            SyscallRequest::SemFsIndex {
                root_path: PathBuf::from("/tmp/ws")
            }
        );
        assert_eq!(
            build_request(parse(&["aether", "semfs", "query", &aid_s, "rust"]).command).unwrap(),
            SyscallRequest::SemFsQuery {
                agent_id: AgentId(aid),
                query: "rust".into(),
                top_k: Some(10),
            }
        );

        // vcm inspect / fault-in
        assert_eq!(
            build_request(parse(&["aether", "vcm", "inspect", &aid_s]).command).unwrap(),
            SyscallRequest::VcmInspect {
                agent_id: AgentId(aid)
            }
        );
        assert_eq!(
            build_request(parse(&["aether", "vcm", "fault-in", &aid_s, &pid_s]).command).unwrap(),
            SyscallRequest::VcmFaultIn {
                agent_id: AgentId(aid),
                page_id: PageId(pid),
            }
        );

        // events / audit / daemon
        assert_eq!(
            build_request(parse(&["aether", "events"]).command).unwrap(),
            SyscallRequest::SubscribeEvents {
                after_seq: 0,
                limit: Some(50),
                wait_ms: None,
            }
        );
        assert_eq!(
            build_request(parse(&["aether", "events", "--wait-ms", "1500"]).command).unwrap(),
            SyscallRequest::SubscribeEvents {
                after_seq: 0,
                limit: Some(50),
                wait_ms: Some(1500),
            }
        );
        assert_eq!(
            build_request(parse(&["aether", "audit", "tail"]).command).unwrap(),
            SyscallRequest::AuditTail { limit: Some(50) }
        );
        assert_eq!(
            build_request(parse(&["aether", "audit", "checkpoint"]).command).unwrap(),
            SyscallRequest::AuditCheckpoint
        );
        assert_eq!(
            build_request(parse(&["aether", "audit", "verify"]).command).unwrap(),
            SyscallRequest::AuditVerify
        );
        assert_eq!(
            build_request(
                parse(&["aether", "audit", "verify", "--expected-tip", "9:deadbeef"]).command
            )
            .unwrap(),
            SyscallRequest::AuditVerifyTip {
                expected_seq: 9,
                expected_hash: "deadbeef".into(),
            }
        );
        assert_eq!(
            build_request(
                parse(&[
                    "aether",
                    "audit",
                    "export",
                    "--after-seq",
                    "2",
                    "--limit",
                    "10"
                ])
                .command
            )
            .unwrap(),
            SyscallRequest::AuditExport {
                after_seq: Some(2),
                limit: Some(10),
            }
        );
        assert_eq!(
            build_request(parse(&["aether", "daemon", "health"]).command).unwrap(),
            SyscallRequest::DaemonHealth
        );
        assert_eq!(
            build_request(parse(&["aether", "daemon", "metrics"]).command).unwrap(),
            SyscallRequest::DaemonMetrics
        );
        assert_eq!(
            build_request(parse(&["aether", "daemon", "metrics", "--prometheus"]).command).unwrap(),
            SyscallRequest::DaemonMetrics
        );
        assert_eq!(
            build_request(parse(&["aether", "daemon", "backup", "/tmp/bak"]).command).unwrap(),
            SyscallRequest::DaemonBackup {
                target_dir: PathBuf::from("/tmp/bak")
            }
        );
        assert_eq!(
            build_request(parse(&["aether", "daemon", "shutdown"]).command).unwrap(),
            SyscallRequest::DaemonShutdown
        );

        // doctor parses cleanly with --json
        let doc = parse(&["aether", "doctor", "--json"]);
        assert!(doc.json);
        assert!(matches!(doc.command, Command::Doctor { .. }));
    }

    #[test]
    fn clap_rejects_invalid_usage() {
        let aid = Uuid::new_v4().to_string();

        let err = Cli::try_parse_from(["aether", "cap", "grant", &aid]).unwrap_err();
        assert_eq!(err.exit_code(), 2);
        assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);

        // Modifier without primary scope selector rejected
        let err =
            Cli::try_parse_from(["aether", "cap", "grant", &aid, "--net-port", "443"]).unwrap_err();
        assert_eq!(err.exit_code(), 2);

        // delegate-max-children without delegate-max-budget rejected
        let err = Cli::try_parse_from([
            "aether",
            "cap",
            "grant",
            &aid,
            "--delegate-max-children",
            "2",
        ])
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);

        // delegate-max-budget without delegate-max-children rejected
        let err = Cli::try_parse_from([
            "aether",
            "cap",
            "grant",
            &aid,
            "--delegate-max-budget",
            "100",
        ])
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);

        // Two primary scope selectors rejected
        let err = Cli::try_parse_from([
            "aether",
            "cap",
            "grant",
            &aid,
            "--net-host",
            "example.com",
            "--fs-read",
            "/tmp/ws",
        ])
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);

        let err = Cli::try_parse_from([
            "aether",
            "fs",
            "write",
            &aid,
            "--cap",
            &Uuid::new_v4().to_string(),
            "a.txt",
            "--content",
            "hi",
            "--stdin",
        ])
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);

        // Malformed --header and --expected-tip rejected in build_request
        let bad_hdr = parse(&[
            "aether",
            "net",
            "fetch",
            &aid,
            "--cap",
            &Uuid::new_v4().to_string(),
            "--header",
            "no-colon",
            "https://example.com",
        ]);
        assert_eq!(build_request(bad_hdr.command).unwrap_err().exit_code(), 1);

        let bad_tip = parse(&["aether", "audit", "verify", "--expected-tip", "not-a-tip"]);
        assert_eq!(build_request(bad_tip.command).unwrap_err().exit_code(), 1);

        let bad_mention = parse(&[
            "aether",
            "trigger",
            "create",
            "--agent",
            &aid,
            "--name",
            "t",
            "--swarm-mention",
            "missing-colon",
            "--prompt",
            "hi",
        ]);
        assert_eq!(
            build_request(bad_mention.command).unwrap_err().exit_code(),
            1
        );

        let empty_tag = parse(&[
            "aether",
            "trigger",
            "create",
            "--agent",
            &aid,
            "--name",
            "t",
            "--swarm-mention",
            &format!("{}:  ", Uuid::new_v4()),
            "--prompt",
            "hi",
        ]);
        assert_eq!(build_request(empty_tag.command).unwrap_err().exit_code(), 1);

        // Missing or mutually exclusive trigger kind rejected
        let err = Cli::try_parse_from([
            "aether", "trigger", "create", "--agent", &aid, "--name", "t", "--prompt", "hi",
        ])
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);

        let err = Cli::try_parse_from([
            "aether",
            "trigger",
            "create",
            "--agent",
            &aid,
            "--name",
            "t",
            "--interval-ms",
            "1000",
            "--one-shot-delay-ms",
            "2000",
            "--prompt",
            "hi",
        ])
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }

    #[test]
    fn parses_v3_subcommands_and_require_approval_flags() {
        let aid = Uuid::new_v4();
        let cpid = Uuid::new_v4();
        let cid = Uuid::new_v4();
        let apid = Uuid::new_v4();
        let tid = Uuid::new_v4();
        let sid = Uuid::new_v4();
        let aid_s = aid.to_string();
        let cpid_s = cpid.to_string();
        let cid_s = cid.to_string();
        let apid_s = apid.to_string();
        let tid_s = tid.to_string();
        let sid_s = sid.to_string();

        // --require-approval on spawn / cap grant / cap attenuate
        match build_request(
            parse(&[
                "aether",
                "agent",
                "spawn",
                "--name",
                "gov",
                "--role",
                "elephant",
                "--require-approval",
                "--fs-write",
                "/tmp/ws",
            ])
            .command,
        )
        .unwrap()
        {
            SyscallRequest::SpawnAgent {
                require_approval, ..
            } => assert!(require_approval),
            other => panic!("unexpected request: {other:?}"),
        }

        assert_eq!(
            build_request(
                parse(&[
                    "aether",
                    "cap",
                    "grant",
                    &aid_s,
                    "--fs-write",
                    "/tmp/ws",
                    "--require-approval",
                ])
                .command,
            )
            .unwrap(),
            SyscallRequest::CapGrant {
                agent_id: AgentId(aid),
                scope: CapabilityScope::FsWrite {
                    root: PathBuf::from("/tmp/ws")
                },
                ttl_secs: None,
                require_approval: true,
            }
        );

        assert_eq!(
            build_request(
                parse(&[
                    "aether",
                    "cap",
                    "attenuate",
                    &cid_s,
                    "--to",
                    &aid_s,
                    "--fs-read",
                    "/tmp/ws",
                    "--require-approval",
                ])
                .command,
            )
            .unwrap(),
            SyscallRequest::CapAttenuate {
                parent_cap_id: CapId(cid),
                target_agent_id: AgentId(aid),
                scope: CapabilityScope::FsRead {
                    root: PathBuf::from("/tmp/ws")
                },
                ttl_secs: None,
                require_approval: true,
            }
        );

        // checkpoints / rewind / fork
        assert_eq!(
            build_request(
                parse(&["aether", "agent", "checkpoint", &aid_s, "--label", "cp1"]).command
            )
            .unwrap(),
            SyscallRequest::AgentCheckpoint {
                agent_id: AgentId(aid),
                label: "cp1".into(),
            }
        );
        assert_eq!(
            build_request(parse(&["aether", "agent", "checkpoints", &aid_s]).command).unwrap(),
            SyscallRequest::AgentCheckpointList {
                agent_id: AgentId(aid),
            }
        );
        assert_eq!(
            build_request(
                parse(&["aether", "agent", "checkpoint-delete", &aid_s, &cpid_s]).command
            )
            .unwrap(),
            SyscallRequest::AgentCheckpointDelete {
                agent_id: AgentId(aid),
                checkpoint_id: CheckpointId(cpid),
            }
        );
        assert_eq!(
            build_request(parse(&["aether", "agent", "rewind", &aid_s, &cpid_s]).command).unwrap(),
            SyscallRequest::AgentRewind {
                agent_id: AgentId(aid),
                checkpoint_id: CheckpointId(cpid),
            }
        );
        assert_eq!(
            build_request(
                parse(&[
                    "aether",
                    "agent",
                    "fork",
                    &aid_s,
                    "--checkpoint",
                    &cpid_s,
                    "--name",
                    "fork-b",
                    "--token-budget",
                    "2048",
                    "--priority",
                    "120",
                    "--ttl-secs",
                    "600",
                    "--require-approval",
                    "--infer-max-tokens",
                    "256",
                ])
                .command,
            )
            .unwrap(),
            SyscallRequest::AgentFork {
                source_agent_id: AgentId(aid),
                checkpoint_id: Some(CheckpointId(cpid)),
                name: "fork-b".into(),
                token_budget: 2048,
                priority: Some(120),
                initial_scopes: vec![CapabilityScope::Infer {
                    max_tokens_per_turn: 256
                }],
                ttl_secs: Some(600),
                require_approval: true,
            }
        );

        // vcm compact
        assert_eq!(
            build_request(
                parse(&[
                    "aether",
                    "vcm",
                    "compact",
                    &aid_s,
                    "--preserve-recent",
                    "6",
                    "--max-summary-tokens",
                    "128",
                ])
                .command,
            )
            .unwrap(),
            SyscallRequest::VcmCompact {
                agent_id: AgentId(aid),
                preserve_recent_pages: Some(6),
                max_summary_tokens: Some(128),
            }
        );

        // approval list / approve / deny
        assert_eq!(
            build_request(
                parse(&["aether", "approval", "list", "--agent", &aid_s, "--status", "pending",])
                    .command,
            )
            .unwrap(),
            SyscallRequest::ApprovalList {
                agent_id: Some(AgentId(aid)),
                status: Some(ApprovalStatus::Pending),
            }
        );
        assert_eq!(
            build_request(
                parse(&["aether", "approval", "approve", &apid_s, "--note", "ok"]).command
            )
            .unwrap(),
            SyscallRequest::ApprovalDecide {
                approval_id: ApprovalId(apid),
                decision: ApprovalDecision::Approved,
                note: Some("ok".into()),
            }
        );
        assert_eq!(
            build_request(parse(&["aether", "approval", "deny", &apid_s]).command).unwrap(),
            SyscallRequest::ApprovalDecide {
                approval_id: ApprovalId(apid),
                decision: ApprovalDecision::Denied,
                note: None,
            }
        );

        // trigger create (all 3 kinds) / list / pause / resume / delete
        assert_eq!(
            build_request(
                parse(&[
                    "aether",
                    "trigger",
                    "create",
                    "--agent",
                    &aid_s,
                    "--name",
                    "tick",
                    "--interval-ms",
                    "5000",
                    "--prompt",
                    "check",
                    "--cooldown-ms",
                    "2000",
                    "--max-fires",
                    "10",
                    "--max-steps",
                    "3",
                ])
                .command,
            )
            .unwrap(),
            SyscallRequest::TriggerCreate {
                agent_id: AgentId(aid),
                name: "tick".into(),
                kind: TriggerKind::Interval { interval_ms: 5000 },
                prompt: "check".into(),
                cooldown_ms: Some(2000),
                max_fires: Some(10),
                max_steps: Some(3),
            }
        );
        assert_eq!(
            build_request(
                parse(&[
                    "aether",
                    "trigger",
                    "create",
                    "--agent",
                    &aid_s,
                    "--name",
                    "once",
                    "--one-shot-delay-ms",
                    "1500",
                    "--prompt",
                    "run once",
                ])
                .command,
            )
            .unwrap(),
            SyscallRequest::TriggerCreate {
                agent_id: AgentId(aid),
                name: "once".into(),
                kind: TriggerKind::OneShot { delay_ms: 1500 },
                prompt: "run once".into(),
                cooldown_ms: None,
                max_fires: None,
                max_steps: None,
            }
        );
        assert_eq!(
            build_request(
                parse(&[
                    "aether",
                    "trigger",
                    "create",
                    "--agent",
                    &aid_s,
                    "--name",
                    "triage",
                    "--swarm-mention",
                    &format!("{sid_s}:triage"),
                    "--prompt",
                    "handle",
                ])
                .command,
            )
            .unwrap(),
            SyscallRequest::TriggerCreate {
                agent_id: AgentId(aid),
                name: "triage".into(),
                kind: TriggerKind::SwarmMention {
                    swarm_id: SwarmId(sid),
                    mention_tag: "triage".into(),
                },
                prompt: "handle".into(),
                cooldown_ms: None,
                max_fires: None,
                max_steps: None,
            }
        );
        assert_eq!(
            build_request(parse(&["aether", "trigger", "list", "--agent", &aid_s]).command)
                .unwrap(),
            SyscallRequest::TriggerList {
                agent_id: Some(AgentId(aid)),
            }
        );
        assert_eq!(
            build_request(parse(&["aether", "trigger", "pause", &tid_s]).command).unwrap(),
            SyscallRequest::TriggerSetState {
                trigger_id: TriggerId(tid),
                active: false,
            }
        );
        assert_eq!(
            build_request(parse(&["aether", "trigger", "resume", &tid_s]).command).unwrap(),
            SyscallRequest::TriggerSetState {
                trigger_id: TriggerId(tid),
                active: true,
            }
        );
        assert_eq!(
            build_request(parse(&["aether", "trigger", "delete", &tid_s]).command).unwrap(),
            SyscallRequest::TriggerDelete {
                trigger_id: TriggerId(tid),
            }
        );
    }
}
