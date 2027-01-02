mod chat;
mod config_edit;
mod daemon_ctl;
mod discover;
mod format;
mod init;
mod presets;
mod provider_ctl;
mod resolve;
mod status;
mod tui;

use aether_proto::{
    read_frame, write_frame, AgentId, AgentRole, ApprovalDecision, ApprovalId, ApprovalStatus,
    CapId, CapabilityScope, CheckpointId, Effort, ErrorCode, HttpMethod, PageId, ProtocolError,
    RequestEnvelope, ResponseEnvelope, ResponsePayload, SecretString, SwarmId, SwarmTaskSpec,
    SyscallRequest, SyscallResponse, TriggerId, TriggerKind,
};
use clap::builder::{PossibleValuesParser, TypedValueParser};
use clap::{ArgGroup, Args, Parser, Subcommand, ValueEnum};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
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
    /// Interactive onboarding wizard for config.json and 0600 env setup
    Init(init::InitArgs),
    /// Single-glance dashboard over daemon health, providers, agents, and approvals
    Status,
    /// Interactive chat shell (alias: shell)
    #[command(visible_alias = "shell")]
    Chat(chat::ChatArgs),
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
        agent_id: String,
        prompt: String,
        #[arg(long)]
        max_steps: Option<u32>,
        #[arg(long)]
        recall_query: Option<String>,
        #[arg(long)]
        recall_k: Option<usize>,
        #[command(flatten)]
        choice: ModelArgs,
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
        agent_id: String,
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
    /// Brokered outbound secret management commands
    Secret {
        #[command(subcommand)]
        command: SecretCommand,
    },
    /// Multi-provider inference routing commands
    Provider {
        #[command(subcommand)]
        command: ProviderCommand,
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
        agent_id: String,
    },
    Pause {
        agent_id: String,
    },
    Resume {
        agent_id: String,
    },
    Kill {
        agent_id: String,
    },
    /// Create a checkpoint of an agent's resident VCM state
    Checkpoint {
        agent_id: String,
        #[arg(long)]
        label: String,
    },
    /// List checkpoints for an agent
    Checkpoints {
        agent_id: String,
    },
    /// Delete a checkpoint for an agent
    CheckpointDelete {
        agent_id: String,
        checkpoint_id: String,
    },
    /// Rewind an agent linearly to a checkpoint
    Rewind {
        agent_id: String,
        checkpoint_id: String,
    },
    /// Fork an independent root Elephant from an agent or checkpoint
    Fork(AgentForkArgs),
    /// Change the model or the effort of an agent, from its next turn on
    SetModel {
        agent_id: String,
        #[command(flatten)]
        choice: ModelArgs,
    },
    /// Increase a quiescent root Elephant's token budget (optionally reviving Preempted -> Ready)
    TopUp {
        agent_id: String,
        #[arg(long)]
        add_tokens: u64,
        #[arg(long)]
        resume_if_preempted: bool,
    },
    /// Prune eligible Terminated agents (FK-safe across state.db, semfs.db, and Kernel RAM)
    Prune {
        #[arg(long)]
        older_than_ms: Option<i64>,
        #[arg(long)]
        dry_run: bool,
    },
    /// Atomically delegate a task to an ephemeral read-only Goldfish child
    Delegate {
        parent_id: String,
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
        #[command(flatten)]
        choice: ModelArgs,
        prompt: String,
    },
    /// Fan out 1..=8 concurrent read-only Goldfish workers
    #[command(group(ArgGroup::new("tasks_input").required(true).multiple(false)))]
    DelegateSwarm {
        #[arg(long)]
        parent: String,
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

// The model and effort for an agent or for one request. With a doc comment, `clap` would describe
// commands like `agent spawn` that way.
#[derive(Debug, Args)]
struct ModelArgs {
    /// Model to use. `aether provider list` shows the known ones
    #[arg(long)]
    model: Option<String>,
    /// How much the model thinks before it answers. It belongs to the model that it was chosen for,
    /// so --model without --effort means the default of that model
    #[arg(long, value_parser = effort_parser())]
    effort: Option<Effort>,
}

/// Lets `--help` and the error for a wrong level name all of them.
fn effort_parser() -> impl TypedValueParser<Value = Effort> {
    PossibleValuesParser::new(Effort::ALL.map(Effort::as_str)).try_map(|name| name.parse())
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
    #[arg(long = "infer-model", requires = "infer_max_tokens")]
    infer_model: Vec<String>,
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
    #[arg(long = "secret-name", requires = "secret_host")]
    secret_name: Option<String>,
    #[arg(long = "secret-host", requires = "secret_name")]
    secret_host: Vec<String>,
    #[arg(
        long = "secret-header",
        default_value = "Authorization",
        requires = "secret_name"
    )]
    secret_header: String,
    #[arg(long = "secret-scheme", requires = "secret_name")]
    secret_scheme: Option<String>,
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
                allowed_models: self.infer_model,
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
        if let Some(secret_name) = self.secret_name {
            scopes.push(CapabilityScope::SecretUse {
                secret_name,
                allowed_hosts: self.secret_host,
                header_name: self.secret_header,
                scheme_prefix: self.secret_scheme,
            });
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
    #[arg(long, value_enum, required_unless_present = "preset")]
    role: Option<RoleArg>,
    #[arg(long, value_enum, conflicts_with = "role")]
    preset: Option<presets::PresetKind>,
    #[arg(long)]
    workspace: Option<PathBuf>,
    #[arg(long)]
    no_approval: bool,
    #[arg(long = "exec-bin")]
    exec_bin: Vec<PathBuf>,
    #[arg(long)]
    parent: Option<String>,
    #[arg(long, default_value = "")]
    system_prompt: String,
    #[arg(long)]
    token_budget: Option<u64>,
    #[arg(long)]
    max_context: Option<u32>,
    #[arg(long, default_value_t = 100)]
    priority: u8,
    #[arg(long, default_value_t = 3600)]
    ttl_secs: u64,
    #[arg(long)]
    require_approval: bool,
    #[command(flatten)]
    choice: ModelArgs,
    #[arg(long)]
    max_calls_per_minute: Option<u32>,
    #[command(flatten)]
    scopes: ScopeFlags,
    #[arg(long = "path-bound")]
    path_bound: Vec<PathBuf>,
}

#[derive(Debug, Args)]
struct AgentForkArgs {
    source_agent_id: String,
    #[arg(long)]
    checkpoint: Option<String>,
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
    choice: ModelArgs,
    #[arg(long)]
    max_calls_per_minute: Option<u32>,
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
    #[arg(long = "infer-model", requires = "infer_max_tokens")]
    infer_model: Vec<String>,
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
    #[arg(long = "secret-name", group = "scope", requires = "secret_host")]
    secret_name: Option<String>,
    #[arg(long = "secret-host", requires = "secret_name")]
    secret_host: Vec<String>,
    #[arg(
        long = "secret-header",
        default_value = "Authorization",
        requires = "secret_name"
    )]
    secret_header: String,
    #[arg(long = "secret-scheme", requires = "secret_name")]
    secret_scheme: Option<String>,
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
                allowed_models: self.infer_model,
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
        } else if let Some(secret_name) = self.secret_name {
            Ok(CapabilityScope::SecretUse {
                secret_name,
                allowed_hosts: self.secret_host,
                header_name: self.secret_header,
                scheme_prefix: self.secret_scheme,
            })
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
        agent_id: String,
        #[command(flatten)]
        scope: SingleScopeArgs,
        #[arg(long)]
        ttl_secs: Option<u64>,
        #[arg(long)]
        require_approval: bool,
        #[arg(long)]
        max_calls_per_minute: Option<u32>,
    },
    Attenuate {
        parent_cap_id: Uuid,
        #[arg(long)]
        to: String,
        #[command(flatten)]
        scope: SingleScopeArgs,
        #[arg(long)]
        ttl_secs: Option<u64>,
        #[arg(long)]
        require_approval: bool,
        #[arg(long)]
        max_calls_per_minute: Option<u32>,
    },
    Revoke {
        cap_id: Uuid,
    },
    List {
        #[arg(long)]
        agent: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum FsCommand {
    Read {
        agent_id: String,
        #[arg(long)]
        cap: Uuid,
        rel_path: String,
    },
    Write {
        agent_id: String,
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
        agent_id: String,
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
        #[arg(long)]
        auth_secret: Option<String>,
        url: String,
    },
}

#[derive(Debug, Subcommand)]
enum SwarmCommand {
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        coordinator: String,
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
        agent: String,
        #[arg(long)]
        role_label: Option<String>,
    },
    Leave {
        #[arg(long)]
        swarm: Uuid,
        #[arg(long)]
        agent: String,
    },
    List,
    Inspect {
        swarm_id: Uuid,
    },
    Post {
        #[arg(long)]
        swarm: Uuid,
        #[arg(long)]
        agent: String,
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
        agent: Option<String>,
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
        agent: Option<String>,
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
        agent_id: String,
        query: String,
        #[arg(long, default_value_t = 10)]
        top_k: usize,
    },
}

#[derive(Debug, Subcommand)]
enum VcmCommand {
    Inspect {
        agent_id: String,
    },
    FaultIn {
        agent_id: String,
        page_id: Uuid,
    },
    Compact {
        agent_id: String,
        #[arg(long)]
        preserve_recent: Option<usize>,
        #[arg(long)]
        max_summary_tokens: Option<u32>,
        #[command(flatten)]
        choice: ModelArgs,
    },
}

#[derive(Debug, Subcommand)]
enum ApprovalCommand {
    List {
        #[arg(long)]
        agent: Option<String>,
        #[arg(long, value_enum)]
        status: Option<ApprovalStatusArg>,
    },
    Approve {
        approval_id: String,
        #[arg(long)]
        note: Option<String>,
    },
    Deny {
        approval_id: String,
        #[arg(long)]
        note: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum TriggerCommand {
    Create(TriggerCreateArgs),
    List {
        #[arg(long)]
        agent: Option<String>,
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
    agent: String,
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
    /// Filtered read-only query against audit.db
    Query {
        #[arg(long)]
        agent: Option<String>,
        #[arg(long)]
        event_type: Option<String>,
        #[arg(long)]
        since_ms: Option<i64>,
        #[arg(long)]
        until_ms: Option<i64>,
        #[arg(long)]
        after_seq: Option<i64>,
        #[arg(long)]
        limit: Option<usize>,
    },
}

#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
struct SecretInputArgs {
    /// Read secret value from stdin (strips a single trailing \r\n or \n)
    #[arg(long)]
    stdin: bool,
    /// Read secret value from the named environment variable
    #[arg(long = "value-env")]
    value_env: Option<String>,
}

#[derive(Debug, Subcommand)]
enum SecretCommand {
    /// Store or rotate a write-only brokered secret
    Set {
        name: String,
        #[command(flatten)]
        input: SecretInputArgs,
    },
    /// List stored secret metadata (never returns secret values)
    List,
    /// Delete a stored secret by name
    Delete { name: String },
}

#[derive(Debug, Subcommand)]
enum ProviderCommand {
    /// List configured inference provider profiles and circuit status
    List,
    /// Find installed vendor CLIs and their logins, and suggest a config.json (changes nothing)
    Discover,
    /// Add or update a provider profile in 0600 config.json
    Add {
        name: String,
        #[arg(long)]
        kind: String,
        #[command(flatten)]
        profile: Box<provider_ctl::ProviderProfileArgs>,
        #[arg(long, conflicts_with_all = ["api_key_stdin", "api_key_from_env"])]
        api_key_prompt: bool,
        #[arg(long)]
        fallback_provider: Option<String>,
        #[arg(long)]
        fallback_model: Option<String>,
        #[arg(long)]
        set_default: bool,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        env_file: Option<PathBuf>,
    },
    /// Remove a provider profile from 0600 config.json
    Remove {
        name: String,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        new_default: Option<String>,
    },
    /// Switch default_provider in 0600 config.json
    Default {
        name: String,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Run interactive vendor CLI login inside dedicated 0700 auth_home
    Login {
        name: String,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        no_browser: bool,
    },
    /// Validate provider configuration (zero inference quota unless --live)
    Test {
        name: Option<String>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        env_file: Option<PathBuf>,
        #[arg(long)]
        live: bool,
    },
}

#[derive(Debug, Subcommand)]
enum DaemonCommand {
    /// Start aetherd (detached by default)
    Start {
        #[arg(long, conflicts_with = "no_config")]
        config: Option<PathBuf>,
        #[arg(long, conflicts_with = "no_config")]
        env_file: Option<PathBuf>,
        #[arg(long)]
        no_config: bool,
        #[arg(long)]
        foreground: bool,
        #[arg(long)]
        log_file: Option<PathBuf>,
        #[arg(long)]
        timeout_ms: Option<u64>,
        #[arg(long)]
        aetherd_bin: Option<PathBuf>,
    },
    /// Stop a running aetherd (RPC shutdown first, optional --force pidfd signal)
    Stop {
        #[arg(long)]
        timeout_ms: Option<u64>,
        #[arg(long)]
        force: bool,
    },
    /// Probe local aetherd service status (exit 0 if running+healthy, 1 otherwise)
    Status,
    /// Stop and restart aetherd
    Restart {
        #[arg(long, conflicts_with = "no_config")]
        config: Option<PathBuf>,
        #[arg(long, conflicts_with = "no_config")]
        env_file: Option<PathBuf>,
        #[arg(long)]
        no_config: bool,
        #[arg(long)]
        timeout_ms: Option<u64>,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        aetherd_bin: Option<PathBuf>,
    },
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
            Self::Connect(msg) => format::format_connect_error(msg, json),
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
        | ErrorCode::RateLimited
        | ErrorCode::Internal => 1,
        ErrorCode::PermissionDenied
        | ErrorCode::CapabilityDenied
        | ErrorCode::CapabilityRevoked
        | ErrorCode::AttenuationViolation
        | ErrorCode::SandboxDenied
        | ErrorCode::SandboxUnavailable => 3,
    }
}

fn strip_single_trailing_newline(mut s: String) -> String {
    if s.ends_with("\r\n") {
        s.truncate(s.len() - 2);
    } else if s.ends_with('\n') {
        s.pop();
    }
    s
}

fn read_secret_value(
    input: SecretInputArgs,
    read_stdin: impl FnOnce() -> Result<String, ProtocolError>,
    lookup_env: impl FnOnce(&str) -> Result<String, ProtocolError>,
) -> Result<SecretString, ProtocolError> {
    if let Some(var_name) = input.value_env {
        let val = lookup_env(&var_name)?;
        Ok(SecretString::new(val))
    } else if input.stdin {
        let raw = read_stdin()?;
        Ok(SecretString::new(strip_single_trailing_newline(raw)))
    } else {
        Err(ProtocolError {
            code: ErrorCode::InvalidRequest,
            message: "either --stdin or --value-env is required".to_string(),
        })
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

fn parse_uuid_field(raw: &str, label: &str) -> Result<Uuid, CliError> {
    Uuid::parse_str(raw).map_err(|e| {
        CliError::Protocol(ProtocolError {
            code: ErrorCode::InvalidRequest,
            message: format!("invalid {label} UUID '{raw}': {e}"),
        })
    })
}

async fn resolve_command_targets(
    socket_path: &Path,
    command: &mut Command,
) -> Result<(), CliError> {
    match command {
        Command::Ask { agent_id, .. }
        | Command::Exec { agent_id, .. }
        | Command::Semfs {
            command: SemfsCommand::Query { agent_id, .. },
        }
        | Command::Vcm {
            command:
                VcmCommand::Inspect { agent_id }
                | VcmCommand::FaultIn { agent_id, .. }
                | VcmCommand::Compact { agent_id, .. },
        }
        | Command::Fs {
            command: FsCommand::Read { agent_id, .. } | FsCommand::Write { agent_id, .. },
        }
        | Command::Net {
            command: NetCommand::Fetch { agent_id, .. },
        }
        | Command::Cap {
            command: CapCommand::Grant { agent_id, .. },
        } => {
            resolve::resolve_agent_in_place(socket_path, agent_id, true).await?;
        }
        Command::Cap {
            command: CapCommand::Attenuate { to, .. },
        } => {
            resolve::resolve_agent_in_place(socket_path, to, true).await?;
        }
        Command::Cap {
            command: CapCommand::List { agent },
        }
        | Command::Approval {
            command: ApprovalCommand::List { agent, .. },
        }
        | Command::Trigger {
            command: TriggerCommand::List { agent },
        }
        | Command::Audit {
            command: AuditCommand::Query { agent, .. },
        } => {
            resolve::resolve_opt_agent(socket_path, agent, false).await?;
        }
        Command::Approval {
            command:
                ApprovalCommand::Approve { approval_id, .. } | ApprovalCommand::Deny { approval_id, .. },
        } => {
            let id = resolve::resolve_approval(socket_path, approval_id, true).await?;
            *approval_id = id.0.to_string();
        }
        Command::Trigger {
            command: TriggerCommand::Create(args),
        } => {
            resolve::resolve_agent_in_place(socket_path, &mut args.agent, true).await?;
        }
        Command::Swarm { command } => match command {
            SwarmCommand::Create { coordinator, .. } => {
                resolve::resolve_agent_in_place(socket_path, coordinator, true).await?;
            }
            SwarmCommand::Join { agent, .. }
            | SwarmCommand::Leave { agent, .. }
            | SwarmCommand::Post { agent, .. } => {
                resolve::resolve_agent_in_place(socket_path, agent, true).await?;
            }
            SwarmCommand::Read { agent, .. } | SwarmCommand::Close { agent, .. } => {
                resolve::resolve_opt_agent(socket_path, agent, false).await?;
            }
            SwarmCommand::List | SwarmCommand::Inspect { .. } => {}
        },
        Command::Agent { command } => match command {
            AgentCommand::Spawn(args) => {
                resolve::resolve_opt_agent(socket_path, &mut args.parent, true).await?;
            }
            AgentCommand::Inspect { agent_id } | AgentCommand::Checkpoints { agent_id } => {
                resolve::resolve_agent_in_place(socket_path, agent_id, false).await?;
            }
            AgentCommand::Pause { agent_id }
            | AgentCommand::Resume { agent_id }
            | AgentCommand::Kill { agent_id }
            | AgentCommand::Checkpoint { agent_id, .. }
            | AgentCommand::SetModel { agent_id, .. }
            | AgentCommand::TopUp { agent_id, .. } => {
                resolve::resolve_agent_in_place(socket_path, agent_id, true).await?;
            }
            AgentCommand::CheckpointDelete {
                agent_id,
                checkpoint_id,
            }
            | AgentCommand::Rewind {
                agent_id,
                checkpoint_id,
            } => {
                resolve::resolve_agent_in_place(socket_path, agent_id, true).await?;
                let aid = AgentId(parse_uuid_field(agent_id, "agent")?);
                let cp = resolve::resolve_checkpoint(socket_path, aid, checkpoint_id).await?;
                *checkpoint_id = cp.0.to_string();
            }
            AgentCommand::Fork(args) => {
                resolve::resolve_agent_in_place(socket_path, &mut args.source_agent_id, true)
                    .await?;
                if let Some(ref mut cp_raw) = args.checkpoint {
                    let aid = AgentId(parse_uuid_field(&args.source_agent_id, "source agent")?);
                    let cp = resolve::resolve_checkpoint(socket_path, aid, cp_raw).await?;
                    *cp_raw = cp.0.to_string();
                }
            }
            AgentCommand::Delegate { parent_id, .. } => {
                resolve::resolve_agent_in_place(socket_path, parent_id, true).await?;
            }
            AgentCommand::DelegateSwarm { parent, .. } => {
                resolve::resolve_agent_in_place(socket_path, parent, true).await?;
            }
            AgentCommand::List | AgentCommand::Prune { .. } => {}
        },
        _ => {}
    }
    Ok(())
}

fn build_request(command: Command) -> Result<SyscallRequest, CliError> {
    let req = match command {
        Command::Ping => SyscallRequest::Ping,
        Command::Init(_) | Command::Status | Command::Chat(_) | Command::Doctor { .. } => {
            return Err(CliError::Protocol(ProtocolError {
                code: ErrorCode::InvalidRequest,
                message: "command is executed locally, not as a single syscall".to_string(),
            }));
        }
        Command::Agent { command } => match command {
            AgentCommand::Spawn(args) => {
                let parent_id = args
                    .parent
                    .as_deref()
                    .map(|s| parse_uuid_field(s, "parent").map(AgentId))
                    .transpose()?;
                let extra_scopes = args.scopes.into_scopes().map_err(CliError::Protocol)?;
                if let Some(preset) = args.preset {
                    let expanded = presets::expand_preset(presets::PresetInput {
                        preset,
                        workspace: args.workspace,
                        parent_id,
                        no_approval: args.no_approval,
                        require_approval: args.require_approval,
                        exec_bins: args.exec_bin,
                        token_budget: args.token_budget,
                        max_context_tokens: args.max_context,
                        max_calls_per_minute: args.max_calls_per_minute,
                        extra_scopes,
                        extra_path_bounds: args.path_bound,
                    })
                    .map_err(CliError::Protocol)?;
                    for w in &expanded.warnings {
                        eprintln!("{w}");
                    }
                    presets::build_preset_spawn_request(
                        args.name,
                        parent_id,
                        args.system_prompt,
                        args.priority,
                        args.ttl_secs,
                        args.choice.model,
                        args.choice.effort,
                        expanded,
                    )
                } else {
                    if args.no_approval {
                        return Err(CliError::Protocol(ProtocolError {
                            code: ErrorCode::InvalidRequest,
                            message: "--no-approval is only valid with --preset coder".to_string(),
                        }));
                    }
                    if !args.exec_bin.is_empty() {
                        return Err(CliError::Protocol(ProtocolError {
                            code: ErrorCode::InvalidRequest,
                            message: "--exec-bin is only valid with --preset coder".to_string(),
                        }));
                    }
                    let role = args.role.ok_or_else(|| {
                        CliError::Protocol(ProtocolError {
                            code: ErrorCode::InvalidRequest,
                            message: "--role or --preset is required".to_string(),
                        })
                    })?;
                    let path_bounds = if args.path_bound.is_empty() {
                        None
                    } else {
                        Some(args.path_bound)
                    };
                    SyscallRequest::SpawnAgent {
                        name: args.name,
                        role: role.into(),
                        parent_id,
                        system_prompt: args.system_prompt,
                        token_budget: args.token_budget.unwrap_or(4096),
                        max_context_tokens: Some(args.max_context.unwrap_or(8192)),
                        priority: Some(args.priority),
                        initial_scopes: extra_scopes,
                        approval_scopes: vec![],
                        path_bounds,
                        ttl_secs: Some(args.ttl_secs),
                        require_approval: args.require_approval,
                        model: args.choice.model,
                        effort: args.choice.effort,
                        max_calls_per_minute: args.max_calls_per_minute,
                    }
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
                let parent_uuid = parse_uuid_field(&parent, "parent")?;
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
                    parent_agent_id: AgentId(parent_uuid),
                    cap_id: cap.map(CapId),
                    swarm_id: swarm.map(SwarmId),
                    workers_can_read,
                    tasks,
                    ttl_secs,
                }
            }
            AgentCommand::List => SyscallRequest::ListAgents,
            AgentCommand::Inspect { agent_id } => SyscallRequest::InspectAgent {
                agent_id: AgentId(parse_uuid_field(&agent_id, "agent")?),
            },
            AgentCommand::Pause { agent_id } => SyscallRequest::PauseAgent {
                agent_id: AgentId(parse_uuid_field(&agent_id, "agent")?),
            },
            AgentCommand::Resume { agent_id } => SyscallRequest::ResumeAgent {
                agent_id: AgentId(parse_uuid_field(&agent_id, "agent")?),
            },
            AgentCommand::Kill { agent_id } => SyscallRequest::KillAgent {
                agent_id: AgentId(parse_uuid_field(&agent_id, "agent")?),
            },
            AgentCommand::Checkpoint { agent_id, label } => SyscallRequest::AgentCheckpoint {
                agent_id: AgentId(parse_uuid_field(&agent_id, "agent")?),
                label,
            },
            AgentCommand::Checkpoints { agent_id } => SyscallRequest::AgentCheckpointList {
                agent_id: AgentId(parse_uuid_field(&agent_id, "agent")?),
            },
            AgentCommand::CheckpointDelete {
                agent_id,
                checkpoint_id,
            } => SyscallRequest::AgentCheckpointDelete {
                agent_id: AgentId(parse_uuid_field(&agent_id, "agent")?),
                checkpoint_id: CheckpointId(parse_uuid_field(&checkpoint_id, "checkpoint")?),
            },
            AgentCommand::Rewind {
                agent_id,
                checkpoint_id,
            } => SyscallRequest::AgentRewind {
                agent_id: AgentId(parse_uuid_field(&agent_id, "agent")?),
                checkpoint_id: CheckpointId(parse_uuid_field(&checkpoint_id, "checkpoint")?),
            },
            AgentCommand::Fork(args) => {
                let source_uuid = parse_uuid_field(&args.source_agent_id, "source agent")?;
                let cp_uuid = args
                    .checkpoint
                    .as_deref()
                    .map(|s| parse_uuid_field(s, "checkpoint").map(CheckpointId))
                    .transpose()?;
                let initial_scopes = args.scopes.into_scopes().map_err(CliError::Protocol)?;
                SyscallRequest::AgentFork {
                    source_agent_id: AgentId(source_uuid),
                    checkpoint_id: cp_uuid,
                    name: args.name,
                    token_budget: args.token_budget,
                    priority: args.priority,
                    initial_scopes,
                    ttl_secs: args.ttl_secs,
                    require_approval: args.require_approval,
                    model: args.choice.model,
                    effort: args.choice.effort,
                    max_calls_per_minute: args.max_calls_per_minute,
                }
            }
            AgentCommand::SetModel { agent_id, choice } => SyscallRequest::AgentSetModel {
                agent_id: AgentId(parse_uuid_field(&agent_id, "agent")?),
                model: choice.model,
                effort: choice.effort,
            },
            AgentCommand::TopUp {
                agent_id,
                add_tokens,
                resume_if_preempted,
            } => SyscallRequest::AgentTopUpBudget {
                agent_id: AgentId(parse_uuid_field(&agent_id, "agent")?),
                add_tokens,
                resume_if_preempted,
            },
            AgentCommand::Prune {
                older_than_ms,
                dry_run,
            } => SyscallRequest::AgentPrune {
                older_than_ms,
                dry_run,
            },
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
                choice,
                prompt,
            } => SyscallRequest::DelegateGoldfish {
                parent_agent_id: AgentId(parse_uuid_field(&parent_id, "parent")?),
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
                model: choice.model,
                effort: choice.effort,
            },
        },
        Command::Ask {
            agent_id,
            prompt,
            max_steps,
            recall_query,
            recall_k,
            choice,
        } => SyscallRequest::Ask {
            agent_id: AgentId(parse_uuid_field(&agent_id, "agent")?),
            prompt,
            max_steps,
            recall_query,
            recall_k,
            model: choice.model,
            effort: choice.effort,
        },
        Command::Cap { command } => match command {
            CapCommand::Grant {
                agent_id,
                scope,
                ttl_secs,
                require_approval,
                max_calls_per_minute,
            } => SyscallRequest::CapGrant {
                agent_id: AgentId(parse_uuid_field(&agent_id, "agent")?),
                scope: scope.into_scope().map_err(CliError::Protocol)?,
                ttl_secs,
                require_approval,
                max_calls_per_minute,
            },
            CapCommand::Attenuate {
                parent_cap_id,
                to,
                scope,
                ttl_secs,
                require_approval,
                max_calls_per_minute,
            } => SyscallRequest::CapAttenuate {
                parent_cap_id: CapId(parent_cap_id),
                target_agent_id: AgentId(parse_uuid_field(&to, "target agent")?),
                scope: scope.into_scope().map_err(CliError::Protocol)?,
                ttl_secs,
                require_approval,
                max_calls_per_minute,
            },
            CapCommand::Revoke { cap_id } => SyscallRequest::CapRevoke {
                cap_id: CapId(cap_id),
            },
            CapCommand::List { agent } => SyscallRequest::CapList {
                agent_id: agent
                    .as_deref()
                    .map(|s| parse_uuid_field(s, "agent").map(AgentId))
                    .transpose()?,
            },
        },
        Command::Fs { command } => match command {
            FsCommand::Read {
                agent_id,
                cap,
                rel_path,
            } => SyscallRequest::FsRead {
                agent_id: AgentId(parse_uuid_field(&agent_id, "agent")?),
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
                    agent_id: AgentId(parse_uuid_field(&agent_id, "agent")?),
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
                auth_secret,
                url,
            } => {
                let parsed_headers = headers
                    .iter()
                    .map(|h| parse_header_arg(h))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(CliError::Protocol)?;
                SyscallRequest::HttpFetch {
                    agent_id: AgentId(parse_uuid_field(&agent_id, "agent")?),
                    cap_id: CapId(cap),
                    method: method.into(),
                    url,
                    headers: parsed_headers,
                    body_utf8: body,
                    timeout_ms,
                    auth_secret,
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
                coordinator_id: AgentId(parse_uuid_field(&coordinator, "coordinator")?),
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
                agent_id: AgentId(parse_uuid_field(&agent, "agent")?),
                role_label,
            },
            SwarmCommand::Leave { swarm, agent } => SyscallRequest::SwarmLeave {
                swarm_id: SwarmId(swarm),
                agent_id: AgentId(parse_uuid_field(&agent, "agent")?),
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
                agent_id: AgentId(parse_uuid_field(&agent, "agent")?),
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
                agent_id: agent
                    .as_deref()
                    .map(|s| parse_uuid_field(s, "agent").map(AgentId))
                    .transpose()?,
                cap_id: cap.map(CapId),
                after_seq,
                limit,
                wait_ms,
            },
            SwarmCommand::Close { swarm_id, agent } => SyscallRequest::SwarmClose {
                swarm_id: SwarmId(swarm_id),
                agent_id: agent
                    .as_deref()
                    .map(|s| parse_uuid_field(s, "agent").map(AgentId))
                    .transpose()?,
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
                agent_id: AgentId(parse_uuid_field(&agent_id, "agent")?),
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
                agent_id: AgentId(parse_uuid_field(&agent_id, "agent")?),
                query,
                top_k: Some(top_k),
            },
        },
        Command::Vcm { command } => match command {
            VcmCommand::Inspect { agent_id } => SyscallRequest::VcmInspect {
                agent_id: AgentId(parse_uuid_field(&agent_id, "agent")?),
            },
            VcmCommand::FaultIn { agent_id, page_id } => SyscallRequest::VcmFaultIn {
                agent_id: AgentId(parse_uuid_field(&agent_id, "agent")?),
                page_id: PageId(page_id),
            },
            VcmCommand::Compact {
                agent_id,
                preserve_recent,
                max_summary_tokens,
                choice,
            } => SyscallRequest::VcmCompact {
                agent_id: AgentId(parse_uuid_field(&agent_id, "agent")?),
                preserve_recent_pages: preserve_recent,
                max_summary_tokens,
                model: choice.model,
                effort: choice.effort,
            },
        },
        Command::Approval { command } => match command {
            ApprovalCommand::List { agent, status } => SyscallRequest::ApprovalList {
                agent_id: agent
                    .as_deref()
                    .map(|s| parse_uuid_field(s, "agent").map(AgentId))
                    .transpose()?,
                status: status.map(Into::into),
            },
            ApprovalCommand::Approve { approval_id, note } => SyscallRequest::ApprovalDecide {
                approval_id: ApprovalId(parse_uuid_field(&approval_id, "approval")?),
                decision: ApprovalDecision::Approved,
                note,
            },
            ApprovalCommand::Deny { approval_id, note } => SyscallRequest::ApprovalDecide {
                approval_id: ApprovalId(parse_uuid_field(&approval_id, "approval")?),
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
                    agent_id: AgentId(parse_uuid_field(&args.agent, "agent")?),
                    name: args.name,
                    kind,
                    prompt: args.prompt,
                    cooldown_ms: args.cooldown_ms,
                    max_fires: args.max_fires,
                    max_steps: args.max_steps,
                }
            }
            TriggerCommand::List { agent } => SyscallRequest::TriggerList {
                agent_id: agent
                    .as_deref()
                    .map(|s| parse_uuid_field(s, "agent").map(AgentId))
                    .transpose()?,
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
            AuditCommand::Query {
                agent,
                event_type,
                since_ms,
                until_ms,
                after_seq,
                limit,
            } => SyscallRequest::AuditQuery {
                agent_id: agent
                    .as_deref()
                    .map(|s| parse_uuid_field(s, "agent").map(AgentId))
                    .transpose()?,
                event_type,
                since_ms,
                until_ms,
                after_seq,
                limit,
            },
        },
        Command::Secret { command } => match command {
            SecretCommand::Set { name, input } => {
                let value = read_secret_value(
                    input,
                    || {
                        let mut buf = String::new();
                        std::io::stdin()
                            .read_to_string(&mut buf)
                            .map_err(|_| ProtocolError {
                                code: ErrorCode::InvalidRequest,
                                message: "failed to read UTF-8 secret value from stdin".to_string(),
                            })?;
                        Ok(buf)
                    },
                    |var_name| {
                        std::env::var(var_name).map_err(|_| ProtocolError {
                            code: ErrorCode::InvalidRequest,
                            message: format!(
                                "environment variable '{var_name}' is not set or not valid UTF-8"
                            ),
                        })
                    },
                )
                .map_err(CliError::Protocol)?;
                SyscallRequest::SecretSet { name, value }
            }
            SecretCommand::List => SyscallRequest::SecretList,
            SecretCommand::Delete { name } => SyscallRequest::SecretDelete { name },
        },
        Command::Provider { command } => match command {
            ProviderCommand::List => SyscallRequest::ProviderList,
            _ => {
                return Err(CliError::Protocol(ProtocolError {
                    code: ErrorCode::InvalidRequest,
                    message: "provider subcommand is executed locally, not as a syscall"
                        .to_string(),
                }));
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
            _ => {
                return Err(CliError::Protocol(ProtocolError {
                    code: ErrorCode::InvalidRequest,
                    message: "daemon lifecycle command is executed locally, not as a syscall"
                        .to_string(),
                }));
            }
        },
    };
    Ok(req)
}

async fn send_request(
    socket_path: &Path,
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
    socket_path: &Path,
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
    socket_path: &Path,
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

async fn run(mut cli: Cli) -> Result<u8, CliError> {
    if let Command::Doctor {
        bwrap_bin,
        systemd_run_bin,
    } = &cli.command
    {
        return run_doctor(&cli, bwrap_bin.clone(), systemd_run_bin.clone()).await;
    }

    if let Command::Init(args) = cli.command {
        return init::run_init(args, cli.socket, cli.state_dir, cli.json).await;
    }

    if let Command::Provider { command } = cli.command {
        return match command {
            ProviderCommand::Discover => {
                let report = discover::discover_from_env();
                println!("{}", report.format(cli.json));
                Ok(0)
            }
            ProviderCommand::Add {
                name,
                kind,
                profile,
                api_key_prompt,
                fallback_provider,
                fallback_model,
                set_default,
                config,
                env_file,
            } => provider_ctl::run_provider_add(
                name,
                kind,
                *profile,
                api_key_prompt,
                fallback_provider,
                fallback_model,
                set_default,
                config,
                env_file,
                cli.socket,
                cli.state_dir,
                cli.json,
            ),
            ProviderCommand::Remove {
                name,
                config,
                new_default,
            } => provider_ctl::run_provider_remove(name, new_default, config, cli.json),
            ProviderCommand::Default { name, config } => {
                provider_ctl::run_provider_default(name, config, cli.json)
            }
            ProviderCommand::Login {
                name,
                config,
                no_browser,
            } => provider_ctl::run_provider_login(
                name,
                config,
                no_browser,
                cli.socket,
                cli.state_dir,
            ),
            ProviderCommand::Test {
                name,
                config,
                env_file,
                live,
            } => {
                provider_ctl::run_provider_test(
                    name,
                    config,
                    env_file,
                    live,
                    cli.socket,
                    cli.state_dir,
                    cli.json,
                )
                .await
            }
            ProviderCommand::List => {
                let socket_path = resolve_socket_path_with(
                    cli.socket,
                    cli.state_dir,
                    env_path_non_empty("AETHER_SOCKET"),
                    env_path_non_empty("AETHER_STATE_DIR"),
                    env_path_non_empty("XDG_STATE_HOME"),
                    env_path_non_empty("HOME"),
                )?;
                let payload = send_request(&socket_path, SyscallRequest::ProviderList).await?;
                println!("{}", format::format_response(&payload, cli.json));
                Ok(0)
            }
        };
    }

    if let Command::Daemon { command } = cli.command {
        return match command {
            DaemonCommand::Start {
                config,
                env_file,
                no_config,
                foreground,
                log_file,
                timeout_ms,
                aetherd_bin,
            } => {
                daemon_ctl::run_daemon_start(daemon_ctl::DaemonStartOpts {
                    cli_socket: cli.socket,
                    cli_state_dir: cli.state_dir,
                    config,
                    env_file,
                    no_config,
                    foreground,
                    log_file,
                    timeout_ms,
                    aetherd_bin,
                    json: cli.json,
                })
                .await
            }
            DaemonCommand::Stop { timeout_ms, force } => {
                daemon_ctl::run_daemon_stop(cli.socket, cli.state_dir, timeout_ms, force, cli.json)
                    .await
            }
            DaemonCommand::Status => {
                daemon_ctl::run_daemon_status(cli.socket, cli.state_dir, cli.json).await
            }
            DaemonCommand::Restart {
                config,
                env_file,
                no_config,
                timeout_ms,
                force,
                aetherd_bin,
            } => {
                daemon_ctl::run_daemon_restart(
                    daemon_ctl::DaemonStartOpts {
                        cli_socket: cli.socket,
                        cli_state_dir: cli.state_dir,
                        config,
                        env_file,
                        no_config,
                        foreground: false,
                        log_file: None,
                        timeout_ms,
                        aetherd_bin,
                        json: cli.json,
                    },
                    force,
                )
                .await
            }
            other => {
                let socket_path = resolve_socket_path_with(
                    cli.socket,
                    cli.state_dir,
                    env_path_non_empty("AETHER_SOCKET"),
                    env_path_non_empty("AETHER_STATE_DIR"),
                    env_path_non_empty("XDG_STATE_HOME"),
                    env_path_non_empty("HOME"),
                )?;
                let prometheus = matches!(other, DaemonCommand::Metrics { prometheus: true });
                let syscall = build_request(Command::Daemon { command: other })?;
                let payload = send_request(&socket_path, syscall).await?;
                let exit_code = match &payload {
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
                println!("{}", format::format_response(&payload, cli.json));
                Ok(exit_code)
            }
        };
    }

    let socket_path = resolve_socket_path(&cli)?;
    let json = cli.json;

    if matches!(cli.command, Command::Status) {
        return status::run_status(&socket_path, json).await;
    }

    if let Command::Chat(chat_args) = cli.command {
        let paths = daemon_ctl::effective_daemon_paths(
            cli.socket.clone(),
            cli.state_dir.clone(),
            None,
            false,
        )?;
        return chat::run_chat(&paths.socket_path, cli.socket, cli.state_dir, chat_args).await;
    }

    resolve_command_targets(&socket_path, &mut cli.command).await?;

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
        let agent_id = agent
            .as_deref()
            .map(|s| parse_uuid_field(s, "agent").map(AgentId))
            .transpose()?;
        return run_swarm_follow(
            &socket_path,
            SwarmId(swarm),
            agent_id,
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
        assert_eq!(error_exit_code(ErrorCode::RateLimited), 1);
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
                approval_scopes,
                path_bounds,
                ttl_secs,
                require_approval,
                model,
                effort,
                max_calls_per_minute,
            } => {
                assert!(approval_scopes.is_empty());
                assert!(!require_approval);
                assert_eq!((model, effort), (None, None));
                assert_eq!(max_calls_per_minute, None);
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
                model: None,
                effort: None,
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
                model: None,
                effort: None,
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
                max_calls_per_minute: None,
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
                max_calls_per_minute: None,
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
                max_calls_per_minute: None,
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
                max_calls_per_minute: None,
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
                max_calls_per_minute: None,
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
                    max_tokens_per_turn: 128,
                    allowed_models: vec![],
                },
                ttl_secs: None,
                require_approval: false,
                max_calls_per_minute: None,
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
                auth_secret: None,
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
                max_calls_per_minute: None,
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
                max_calls_per_minute: None,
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
                    max_tokens_per_turn: 256,
                    allowed_models: vec![],
                }],
                ttl_secs: Some(600),
                require_approval: true,
                model: None,
                effort: None,
                max_calls_per_minute: None,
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
                model: None,
                effort: None,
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

    #[test]
    fn strip_single_trailing_newline_and_read_secret_value_zero_echo() {
        assert_eq!(
            strip_single_trailing_newline("  sk_test_12345  \n".into()),
            "  sk_test_12345  "
        );
        assert_eq!(
            strip_single_trailing_newline("  sk_test_12345  \r\n".into()),
            "  sk_test_12345  "
        );
        assert_eq!(
            strip_single_trailing_newline("sk_test_12345\n\n".into()),
            "sk_test_12345\n"
        );
        assert_eq!(
            strip_single_trailing_newline("sk_test_12345".into()),
            "sk_test_12345"
        );

        let sec = read_secret_value(
            SecretInputArgs {
                stdin: true,
                value_env: None,
            },
            || Ok("  super_secret_val  \r\n".into()),
            |_| panic!("should not lookup env"),
        )
        .unwrap();
        assert_eq!(sec.as_str(), "  super_secret_val  ");
        assert_eq!(format!("{sec:?}"), "[REDACTED]");

        let sec_env = read_secret_value(
            SecretInputArgs {
                stdin: false,
                value_env: Some("MY_TOKEN".into()),
            },
            || panic!("should not read stdin"),
            |name| {
                assert_eq!(name, "MY_TOKEN");
                Ok("env_secret_12345\n".into())
            },
        )
        .unwrap();
        // --value-env preserves raw env value verbatim.
        assert_eq!(sec_env.as_str(), "env_secret_12345\n");

        let err = read_secret_value(
            SecretInputArgs {
                stdin: false,
                value_env: Some("MISSING_TOKEN".into()),
            },
            || panic!("should not read stdin"),
            |name| {
                Err(ProtocolError {
                    code: ErrorCode::InvalidRequest,
                    message: format!("environment variable '{name}' is not set or not valid UTF-8"),
                })
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidRequest);
        assert!(err.message.contains("MISSING_TOKEN"));
    }

    #[test]
    fn parses_v4_subcommands_and_flags() {
        let aid = Uuid::new_v4();
        let cid = Uuid::new_v4();
        let aid_s = aid.to_string();
        let cid_s = cid.to_string();

        // secret list / delete / set (parse only)
        assert_eq!(
            build_request(parse(&["aether", "secret", "list"]).command).unwrap(),
            SyscallRequest::SecretList
        );
        assert_eq!(
            build_request(parse(&["aether", "secret", "delete", "api_tok"]).command).unwrap(),
            SyscallRequest::SecretDelete {
                name: "api_tok".into()
            }
        );
        let cli = parse(&["aether", "secret", "set", "api_tok", "--stdin"]);
        assert!(matches!(
            cli.command,
            Command::Secret {
                command: SecretCommand::Set {
                    name,
                    input: SecretInputArgs {
                        stdin: true,
                        value_env: None,
                    }
                }
            } if name == "api_tok"
        ));
        let cli = parse(&[
            "aether",
            "secret",
            "set",
            "api_tok",
            "--value-env",
            "API_TOK",
        ]);
        assert!(matches!(
            cli.command,
            Command::Secret {
                command: SecretCommand::Set {
                    name,
                    input: SecretInputArgs {
                        stdin: false,
                        value_env: Some(v),
                    }
                }
            } if name == "api_tok" && v == "API_TOK"
        ));

        // provider list
        assert_eq!(
            build_request(parse(&["aether", "provider", "list"]).command).unwrap(),
            SyscallRequest::ProviderList
        );

        // agent top-up / prune
        assert_eq!(
            build_request(
                parse(&[
                    "aether",
                    "agent",
                    "top-up",
                    &aid_s,
                    "--add-tokens",
                    "500",
                    "--resume-if-preempted",
                ])
                .command
            )
            .unwrap(),
            SyscallRequest::AgentTopUpBudget {
                agent_id: AgentId(aid),
                add_tokens: 500,
                resume_if_preempted: true,
            }
        );
        assert_eq!(
            build_request(
                parse(&[
                    "aether",
                    "agent",
                    "prune",
                    "--older-than-ms",
                    "60000",
                    "--dry-run",
                ])
                .command
            )
            .unwrap(),
            SyscallRequest::AgentPrune {
                older_than_ms: Some(60000),
                dry_run: true,
            }
        );

        // audit query
        assert_eq!(
            build_request(
                parse(&[
                    "aether",
                    "audit",
                    "query",
                    "--agent",
                    &aid_s,
                    "--event-type",
                    "SecretUsed",
                    "--since-ms",
                    "100",
                    "--until-ms",
                    "200",
                    "--after-seq",
                    "5",
                    "--limit",
                    "25",
                ])
                .command
            )
            .unwrap(),
            SyscallRequest::AuditQuery {
                agent_id: Some(AgentId(aid)),
                event_type: Some("SecretUsed".into()),
                since_ms: Some(100),
                until_ms: Some(200),
                after_seq: Some(5),
                limit: Some(25),
            }
        );

        // --model, --infer-model, --secret-*, --max-calls-per-minute on agent spawn
        match build_request(
            parse(&[
                "aether",
                "agent",
                "spawn",
                "--name",
                "v4-ele",
                "--role",
                "elephant",
                "--model",
                "smart-1",
                "--effort",
                "max",
                "--max-calls-per-minute",
                "30",
                "--infer-max-tokens",
                "512",
                "--infer-model",
                "smart-1",
                "--infer-model",
                "fast-1",
                "--secret-name",
                "api_tok",
                "--secret-host",
                "api.example.com",
                "--secret-host",
                "staging.example.com",
                "--secret-scheme",
                "Bearer",
            ])
            .command,
        )
        .unwrap()
        {
            SyscallRequest::SpawnAgent {
                model,
                effort,
                max_calls_per_minute,
                initial_scopes,
                ..
            } => {
                assert_eq!(model, Some("smart-1".into()));
                assert_eq!(effort, Some(Effort::Max));
                assert_eq!(max_calls_per_minute, Some(30));
                assert!(initial_scopes.contains(&CapabilityScope::Infer {
                    max_tokens_per_turn: 512,
                    allowed_models: vec!["smart-1".into(), "fast-1".into()],
                }));
                assert!(initial_scopes.contains(&CapabilityScope::SecretUse {
                    secret_name: "api_tok".into(),
                    allowed_hosts: vec!["api.example.com".into(), "staging.example.com".into()],
                    header_name: "Authorization".into(),
                    scheme_prefix: Some("Bearer".into()),
                }));
            }
            other => panic!("unexpected request: {other:?}"),
        }

        // cap grant --secret-* with custom header and --max-calls-per-minute
        assert_eq!(
            build_request(
                parse(&[
                    "aether",
                    "cap",
                    "grant",
                    &aid_s,
                    "--secret-name",
                    "api_tok",
                    "--secret-host",
                    "api.example.com",
                    "--secret-header",
                    "X-Api-Key",
                    "--max-calls-per-minute",
                    "10",
                ])
                .command
            )
            .unwrap(),
            SyscallRequest::CapGrant {
                agent_id: AgentId(aid),
                scope: CapabilityScope::SecretUse {
                    secret_name: "api_tok".into(),
                    allowed_hosts: vec!["api.example.com".into()],
                    header_name: "X-Api-Key".into(),
                    scheme_prefix: None,
                },
                ttl_secs: None,
                require_approval: false,
                max_calls_per_minute: Some(10),
            }
        );

        // cap attenuate --infer-model --max-calls-per-minute
        assert_eq!(
            build_request(
                parse(&[
                    "aether",
                    "cap",
                    "attenuate",
                    &cid_s,
                    "--to",
                    &aid_s,
                    "--infer-max-tokens",
                    "128",
                    "--infer-model",
                    "fast-1",
                    "--max-calls-per-minute",
                    "5",
                ])
                .command
            )
            .unwrap(),
            SyscallRequest::CapAttenuate {
                parent_cap_id: CapId(cid),
                target_agent_id: AgentId(aid),
                scope: CapabilityScope::Infer {
                    max_tokens_per_turn: 128,
                    allowed_models: vec!["fast-1".into()],
                },
                ttl_secs: None,
                require_approval: false,
                max_calls_per_minute: Some(5),
            }
        );

        // --model and --effort on ask, vcm compact, agent fork, agent delegate, agent set-model
        assert_eq!(
            build_request(
                parse(&["aether", "ask", &aid_s, "hi", "--model", "fast-1", "--effort", "high",])
                    .command
            )
            .unwrap(),
            SyscallRequest::Ask {
                agent_id: AgentId(aid),
                prompt: "hi".into(),
                max_steps: None,
                recall_query: None,
                recall_k: None,
                model: Some("fast-1".into()),
                effort: Some(Effort::High),
            }
        );
        assert_eq!(
            build_request(parse(&["aether", "vcm", "compact", &aid_s, "--effort", "none"]).command)
                .unwrap(),
            SyscallRequest::VcmCompact {
                agent_id: AgentId(aid),
                preserve_recent_pages: None,
                max_summary_tokens: None,
                model: None,
                effort: Some(Effort::Off),
            }
        );
        assert_eq!(
            build_request(
                parse(&[
                    "aether",
                    "agent",
                    "fork",
                    &aid_s,
                    "--name",
                    "f",
                    "--token-budget",
                    "100",
                    "--model",
                    "fast-1",
                    "--effort",
                    "xhigh",
                    "--max-calls-per-minute",
                    "12",
                ])
                .command
            )
            .unwrap(),
            SyscallRequest::AgentFork {
                source_agent_id: AgentId(aid),
                checkpoint_id: None,
                name: "f".into(),
                token_budget: 100,
                priority: None,
                initial_scopes: vec![],
                ttl_secs: None,
                require_approval: false,
                model: Some("fast-1".into()),
                effort: Some(Effort::Xhigh),
                max_calls_per_minute: Some(12),
            }
        );
        assert_eq!(
            build_request(
                parse(&["aether", "agent", "delegate", &aid_s, "--effort", "minimal", "do it",])
                    .command
            )
            .unwrap(),
            SyscallRequest::DelegateGoldfish {
                parent_agent_id: AgentId(aid),
                cap_id: None,
                name: None,
                system_prompt: String::new(),
                prompt: "do it".into(),
                token_budget: 1024,
                max_steps: None,
                path_bounds: None,
                recall_query: None,
                recall_k: None,
                ttl_secs: None,
                model: None,
                effort: Some(Effort::Minimal),
            }
        );
        assert_eq!(
            build_request(
                parse(&[
                    "aether",
                    "agent",
                    "set-model",
                    &aid_s,
                    "--model",
                    "fast-1",
                    "--effort",
                    "low",
                ])
                .command
            )
            .unwrap(),
            SyscallRequest::AgentSetModel {
                agent_id: AgentId(aid),
                model: Some("fast-1".into()),
                effort: Some(Effort::Low),
            }
        );
        let wrong = Cli::try_parse_from(["aether", "ask", &aid_s, "hi", "--effort", "extreme"]);
        let message = wrong.unwrap_err().to_string();
        for effort in Effort::ALL {
            assert!(message.contains(effort.as_str()), "{message}");
        }

        // --auth-secret on net fetch
        assert_eq!(
            build_request(
                parse(&[
                    "aether",
                    "net",
                    "fetch",
                    &aid_s,
                    "--cap",
                    &cid_s,
                    "--auth-secret",
                    "api_tok",
                    "https://api.example.com/v1",
                ])
                .command
            )
            .unwrap(),
            SyscallRequest::HttpFetch {
                agent_id: AgentId(aid),
                cap_id: CapId(cid),
                method: HttpMethod::Get,
                url: "https://api.example.com/v1".into(),
                headers: vec![],
                body_utf8: None,
                timeout_ms: None,
                auth_secret: Some("api_tok".into()),
            }
        );
    }

    #[test]
    fn clap_rejects_invalid_v4_usage() {
        let aid = Uuid::new_v4().to_string();

        // Missing --stdin / --value-env
        assert_eq!(
            Cli::try_parse_from(["aether", "secret", "set", "tok"])
                .unwrap_err()
                .exit_code(),
            2
        );
        // Mutually exclusive --stdin and --value-env
        assert_eq!(
            Cli::try_parse_from([
                "aether",
                "secret",
                "set",
                "tok",
                "--stdin",
                "--value-env",
                "TOK",
            ])
            .unwrap_err()
            .exit_code(),
            2
        );
        // Raw --value argv flag intentionally absent
        assert_eq!(
            Cli::try_parse_from(["aether", "secret", "set", "tok", "--value", "raw"])
                .unwrap_err()
                .exit_code(),
            2
        );
        // --infer-model requires --infer-max-tokens
        assert_eq!(
            Cli::try_parse_from(["aether", "cap", "grant", &aid, "--infer-model", "fast-1"])
                .unwrap_err()
                .exit_code(),
            2
        );
        // --secret-name requires --secret-host
        assert_eq!(
            Cli::try_parse_from(["aether", "cap", "grant", &aid, "--secret-name", "tok"])
                .unwrap_err()
                .exit_code(),
            2
        );
        // --secret-host / --secret-header / --secret-scheme require --secret-name
        assert_eq!(
            Cli::try_parse_from([
                "aether",
                "cap",
                "grant",
                &aid,
                "--secret-host",
                "api.example.com",
            ])
            .unwrap_err()
            .exit_code(),
            2
        );
        assert_eq!(
            Cli::try_parse_from([
                "aether",
                "agent",
                "spawn",
                "--name",
                "a",
                "--role",
                "elephant",
                "--secret-header",
                "X-Key",
            ])
            .unwrap_err()
            .exit_code(),
            2
        );
        assert_eq!(
            Cli::try_parse_from([
                "aether",
                "agent",
                "spawn",
                "--name",
                "a",
                "--role",
                "elephant",
                "--secret-scheme",
                "Bearer",
            ])
            .unwrap_err()
            .exit_code(),
            2
        );
        // Two scope selectors on cap grant rejected
        assert_eq!(
            Cli::try_parse_from([
                "aether",
                "cap",
                "grant",
                &aid,
                "--secret-name",
                "tok",
                "--secret-host",
                "api.example.com",
                "--fs-read",
                "/tmp/ws",
            ])
            .unwrap_err()
            .exit_code(),
            2
        );
        // agent spawn with no --secret-* still succeeds (default_value does not trigger requires)
        let cli = parse(&[
            "aether", "agent", "spawn", "--name", "plain", "--role", "elephant",
        ]);
        match build_request(cli.command).unwrap() {
            SyscallRequest::SpawnAgent { initial_scopes, .. } => {
                assert!(initial_scopes.is_empty());
            }
            other => panic!("unexpected request: {other:?}"),
        }
    }
}
