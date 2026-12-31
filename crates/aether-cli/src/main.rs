mod format;

use aether_proto::{
    read_frame, write_frame, AgentId, AgentRole, CapId, CapabilityScope, ErrorCode, PageId,
    ProtocolError, RequestEnvelope, ResponseEnvelope, ResponsePayload, SyscallRequest,
    SyscallResponse,
};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::process::ExitCode;
use tokio::net::UnixStream;
use uuid::Uuid;

const MAX_SUN_PATH_BYTES: usize = 107;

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
    /// Virtual Context Memory inspection and fault-in
    Vcm {
        #[command(subcommand)]
        command: VcmCommand,
    },
    /// Subscribe/list recent kernel events
    Events {
        #[arg(long, default_value_t = 0)]
        after_seq: u64,
        #[arg(long, default_value_t = 50)]
        limit: usize,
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
    Inspect { agent_id: Uuid },
    Pause { agent_id: Uuid },
    Resume { agent_id: Uuid },
    Kill { agent_id: Uuid },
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
    #[arg(long = "fs-read")]
    fs_read: Vec<PathBuf>,
    #[arg(long = "fs-write")]
    fs_write: Vec<PathBuf>,
    #[arg(long = "semfs-query")]
    semfs_query: Vec<PathBuf>,
    #[arg(long)]
    infer_max_tokens: Option<u32>,
    #[arg(long = "scope-json")]
    scope_json: Vec<String>,
    #[arg(long = "path-bound")]
    path_bound: Vec<PathBuf>,
}

#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
struct SingleScopeArgs {
    #[arg(long)]
    scope_json: Option<String>,
    #[arg(long)]
    fs_read: Option<PathBuf>,
    #[arg(long)]
    fs_write: Option<PathBuf>,
    #[arg(long)]
    semfs_query: Option<PathBuf>,
    #[arg(long)]
    infer_max_tokens: Option<u32>,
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
        } else if let Some(max_tokens_per_turn) = self.infer_max_tokens {
            Ok(CapabilityScope::Infer {
                max_tokens_per_turn,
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
        agent_id: Uuid,
        #[command(flatten)]
        scope: SingleScopeArgs,
        #[arg(long)]
        ttl_secs: Option<u64>,
    },
    Attenuate {
        parent_cap_id: Uuid,
        #[arg(long)]
        to: Uuid,
        #[command(flatten)]
        scope: SingleScopeArgs,
        #[arg(long)]
        ttl_secs: Option<u64>,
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
    Inspect { agent_id: Uuid },
    FaultIn { agent_id: Uuid, page_id: Uuid },
}

#[derive(Debug, Subcommand)]
enum AuditCommand {
    Tail {
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    Verify,
}

#[derive(Debug, Subcommand)]
enum DaemonCommand {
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

fn env_path_non_empty(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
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
        Command::Agent { command } => match command {
            AgentCommand::Spawn(args) => {
                let mut initial_scopes = Vec::new();
                for root in args.fs_read {
                    initial_scopes.push(CapabilityScope::FsRead { root });
                }
                for root in args.fs_write {
                    initial_scopes.push(CapabilityScope::FsWrite { root });
                }
                for path_prefix in args.semfs_query {
                    initial_scopes.push(CapabilityScope::SemFsQuery { path_prefix });
                }
                if let Some(max_tokens_per_turn) = args.infer_max_tokens {
                    initial_scopes.push(CapabilityScope::Infer {
                        max_tokens_per_turn,
                    });
                }
                for raw in args.scope_json {
                    initial_scopes.push(parse_scope_json(&raw).map_err(CliError::Protocol)?);
                }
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
            } => SyscallRequest::CapGrant {
                agent_id: AgentId(agent_id),
                scope: scope.into_scope().map_err(CliError::Protocol)?,
                ttl_secs,
            },
            CapCommand::Attenuate {
                parent_cap_id,
                to,
                scope,
                ttl_secs,
            } => SyscallRequest::CapAttenuate {
                parent_cap_id: CapId(parent_cap_id),
                target_agent_id: AgentId(to),
                scope: scope.into_scope().map_err(CliError::Protocol)?,
                ttl_secs,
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
        },
        Command::Events { after_seq, limit } => SyscallRequest::SubscribeEvents {
            after_seq,
            limit: Some(limit),
        },
        Command::Audit { command } => match command {
            AuditCommand::Tail { limit } => SyscallRequest::AuditTail { limit: Some(limit) },
            AuditCommand::Verify => SyscallRequest::AuditVerify,
        },
        Command::Daemon { command } => match command {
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
    let request_id = Uuid::new_v4();
    let req = RequestEnvelope {
        request_id,
        syscall,
    };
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

async fn run(cli: Cli) -> Result<u8, CliError> {
    let socket_path = resolve_socket_path(&cli)?;
    let json = cli.json;
    let syscall = build_request(cli.command)?;
    let payload = send_request(&socket_path, syscall).await?;

    let exit_code = match &payload {
        ResponsePayload::AuditVerified(res) if !res.valid => 1,
        _ => 0,
    };

    let output = format::format_response(&payload, json);
    if matches!(payload, ResponsePayload::FsReadResult { .. }) && !json {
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

        // agent spawn with defaults and convenience flags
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
            "--infer-max-tokens",
            "256",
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
            } => {
                assert_eq!(name, "child");
                assert_eq!(role, AgentRole::Goldfish);
                assert_eq!(parent_id, Some(AgentId(parent)));
                assert_eq!(system_prompt, "");
                assert_eq!(token_budget, 4096);
                assert_eq!(max_context_tokens, Some(8192));
                assert_eq!(priority, Some(100));
                assert_eq!(ttl_secs, Some(3600));
                assert_eq!(initial_scopes.len(), 4);
                assert_eq!(path_bounds, Some(vec![PathBuf::from("/tmp/ws/sub")]));
            }
            other => panic!("unexpected request: {other:?}"),
        }

        // agent list / inspect / pause / resume / kill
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

        // cap grant / attenuate / revoke / list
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

        // events / audit / daemon shutdown
        assert_eq!(
            build_request(parse(&["aether", "events"]).command).unwrap(),
            SyscallRequest::SubscribeEvents {
                after_seq: 0,
                limit: Some(50),
            }
        );
        assert_eq!(
            build_request(parse(&["aether", "audit", "tail"]).command).unwrap(),
            SyscallRequest::AuditTail { limit: Some(50) }
        );
        assert_eq!(
            build_request(parse(&["aether", "audit", "verify"]).command).unwrap(),
            SyscallRequest::AuditVerify
        );
        assert_eq!(
            build_request(parse(&["aether", "daemon", "shutdown"]).command).unwrap(),
            SyscallRequest::DaemonShutdown
        );
    }

    #[test]
    fn clap_rejects_invalid_usage() {
        let err = Cli::try_parse_from(["aether", "cap", "grant", &Uuid::new_v4().to_string()])
            .unwrap_err();
        assert_eq!(err.exit_code(), 2);
        assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);

        let err = Cli::try_parse_from([
            "aether",
            "fs",
            "write",
            &Uuid::new_v4().to_string(),
            "--cap",
            &Uuid::new_v4().to_string(),
            "a.txt",
            "--content",
            "hi",
            "--stdin",
        ])
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);
    }
}
