use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::fs;
use std::future::Future;
use std::ops::RangeInclusive;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use aether_kernel::cap::validate_model_name;
use aether_kernel::infer::{
    FinishReason, InferenceMessage, InferenceRequest, InferenceResponse, ToolCallRequest,
};
use aether_kernel::KernelError;
use aether_proto::{Effort, MessageRole};
use aether_sandbox::cli_bwrap::{
    run_cli_sandboxed, validate_cli_executable, BindKind, BindMount, CliSandboxOutput,
    CliSandboxSpec, CLI_SYNTHETIC_HOME, CLI_SYNTHETIC_WORKDIR, DEFAULT_CLI_MAX_OUTPUT_BYTES,
    DEFAULT_CLI_MAX_PIDS, DEFAULT_CLI_MEMORY_MAX_BYTES, DEFAULT_CLI_RLIMIT_FSIZE,
    DEFAULT_CLI_RLIMIT_NOFILE, DEFAULT_CLI_TMPFS_SIZE_BYTES,
};
use aether_sandbox::openat2::{open_regular_file_nofollow, validate_dir_0700_owned, AuthDirLock};
use aether_sandbox::{ResourceLimits, SeccompMode};
use serde_json::{json, Value};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::audit::{AuditEntry, AuditError};
use crate::breaker::{CircuitBreaker, ProbeGuard};
use crate::daemon::{read_clock_ms, DaemonError};
use crate::providers::{InferenceCaller, RoutedError, SandboxRuntime};

/// Default maximum wait for the `auth_home` lock (matches `DEFAULT_CLI_TIMEOUT_MS`).
pub const DEFAULT_CLI_LOCK_TIMEOUT_MS: u64 = 120_000;
/// Default CLI run timeout in milliseconds.
pub const DEFAULT_CLI_TIMEOUT_MS: u64 = 120_000;
/// Maximum allowed CLI run or lock timeout in milliseconds.
pub const MAX_CLI_TIMEOUT_MS: u64 = 600_000;
/// Maximum allowed CLI stdout capture cap in bytes (16 MiB).
pub const MAX_CLI_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
/// Minimum allowed cgroup `MemoryMax` for CLI profiles (256 MiB).
pub const MIN_CLI_MEMORY_MAX_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum allowed cgroup `MemoryMax` for CLI profiles (16 GiB).
pub const MAX_CLI_MEMORY_MAX_BYTES: u64 = 16 * 1024 * 1024 * 1024;
/// Minimum allowed cgroup `TasksMax` for CLI profiles.
pub const MIN_CLI_TASKS_MAX: u32 = 16;
/// Maximum allowed cgroup `TasksMax` for CLI profiles.
pub const MAX_CLI_TASKS_MAX: u32 = 2048;
/// Maximum number of tool calls accepted in a single `aether-cli-v1` response.
pub const MAX_CLI_TOOL_CALLS: usize = 16;
/// Polling interval while another process holds `flock(LOCK_EX)` on `auth_home`.
const AUTH_LOCK_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Default circuit-breaker failure threshold for CLI inference providers.
pub const DEFAULT_CLI_FAILURE_THRESHOLD: u32 = 5;
/// Default circuit-breaker cooldown for CLI inference providers.
pub const DEFAULT_CLI_CIRCUIT_COOLDOWN: Duration = Duration::from_secs(30);

/// Verbatim instruction string embedded in every `aether-cli-v1` stdin request.
pub const CLI_PROTOCOL_INSTRUCTIONS: &str = "You are serving one stateless inference step for AetherOS. Do not invoke any built-in CLI tools, shell commands, web search, or file tools. Read `messages` as the conversation history and `tools` as the available AetherOS tools. Reply strictly matching the required JSON schema. In `tools` mode, emit tool calls inside `tool_calls` with `name` from `tools` and `arguments_json` as a JSON-encoded object string. In `text_only` mode, leave `tool_calls` empty and put your answer in `content`.";

/// Verbatim JSON Schema for `tools` mode (`aether-cli-v1`).
pub const CLI_TOOLS_SCHEMA_JSON: &str = r#"{"type":"object","additionalProperties":false,"required":["content","tool_calls"],"properties":{"content":{"type":["string","null"]},"tool_calls":{"type":"array","items":{"type":"object","additionalProperties":false,"required":["name","arguments_json"],"properties":{"name":{"type":"string"},"arguments_json":{"type":"string"}}}}}}"#;

/// Verbatim JSON Schema for `text_only` mode (`aether-cli-v1`).
pub const CLI_TEXT_ONLY_SCHEMA_JSON: &str = r#"{"type":"object","additionalProperties":false,"required":["content","tool_calls"],"properties":{"content":{"type":"string"},"tool_calls":{"type":"array","maxItems":0,"items":{"type":"object","additionalProperties":false}}}}"#;

/// Supported vendor CLI presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliPreset {
    Claude,
    Codex,
    Agy,
    Custom,
}

impl CliPreset {
    /// Parses a preset string from configuration.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "claude" => Ok(Self::Claude),
            "codex" => Ok(Self::Codex),
            "agy" => Ok(Self::Agy),
            "custom" => Ok(Self::Custom),
            other => Err(format!(
                "unsupported CLI preset '{other}' (expected 'claude', 'codex', 'agy', or 'custom')"
            )),
        }
    }

    /// Lowercase preset identifier used in logs, audits, and configs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Agy => "agy",
            Self::Custom => "custom",
        }
    }

    /// Whether this preset lacks a verified hard zero-tool flag and requires
    /// `allow_unverified_tool_isolation: true`.
    pub fn requires_unverified_isolation(self) -> bool {
        !matches!(self, Self::Claude)
    }
}

/// Validated runtime configuration for a `kind: "cli"` provider profile.
#[derive(Clone)]
pub struct CliProviderConfig {
    pub preset: CliPreset,
    pub binary: PathBuf,
    pub auth_home: Option<PathBuf>,
    pub args: Vec<String>,
    pub allow_unverified_tool_isolation: bool,
    pub timeout_ms: u64,
    pub lock_timeout_ms: u64,
    pub max_output_bytes: usize,
    pub memory_max_bytes: u64,
    pub tasks_max: u32,
}

impl fmt::Debug for CliProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CliProviderConfig")
            .field("preset", &self.preset)
            .field("binary", &self.binary)
            .field("auth_home", &self.auth_home.as_ref().map(|_| "[REDACTED]"))
            .field(
                "args",
                &if self.args.is_empty() {
                    "[]"
                } else {
                    "[REDACTED]"
                },
            )
            .field(
                "allow_unverified_tool_isolation",
                &self.allow_unverified_tool_isolation,
            )
            .field("timeout_ms", &self.timeout_ms)
            .field("lock_timeout_ms", &self.lock_timeout_ms)
            .field("max_output_bytes", &self.max_output_bytes)
            .field("memory_max_bytes", &self.memory_max_bytes)
            .field("tasks_max", &self.tasks_max)
            .finish()
    }
}

impl Default for CliProviderConfig {
    fn default() -> Self {
        Self {
            preset: CliPreset::Claude,
            binary: PathBuf::new(),
            auth_home: None,
            args: Vec::new(),
            allow_unverified_tool_isolation: false,
            timeout_ms: DEFAULT_CLI_TIMEOUT_MS,
            lock_timeout_ms: DEFAULT_CLI_LOCK_TIMEOUT_MS,
            max_output_bytes: DEFAULT_CLI_MAX_OUTPUT_BYTES,
            memory_max_bytes: DEFAULT_CLI_MEMORY_MAX_BYTES,
            tasks_max: DEFAULT_CLI_MAX_PIDS,
        }
    }
}

impl CliProviderConfig {
    /// The levels of effort that the CLI knows. Not every model has all of them, which the CLI or its
    /// vendor deals with. But `claude` ignores a level that it doesn't know at all.
    pub fn efforts(&self) -> &'static [Effort] {
        use Effort::{High, Low, Max, Medium, Off, Xhigh};
        match self.preset {
            CliPreset::Claude => &[Low, Medium, High, Xhigh, Max],
            CliPreset::Codex => &Effort::ALL,
            CliPreset::Agy => &[Off, Low, Medium, High, Xhigh, Max],
            CliPreset::Custom if self.args.iter().any(|arg| arg == "{effort}") => &Effort::ALL,
            CliPreset::Custom => &[],
        }
    }

    /// Checks every rule that needs no filesystem access. Errors read as the end of a sentence
    /// that starts with the profile's name.
    pub fn validate(&self) -> Result<(), String> {
        if !self.binary.is_absolute() {
            return Err("binary must be an absolute path".to_string());
        }
        let preset = self.preset.as_str();
        if self.preset == CliPreset::Custom {
            for arg in &self.args {
                if arg.contains('\0') {
                    return Err("args must not contain NUL bytes".to_string());
                }
                let misplaced = |name| arg.contains(name) && arg != name;
                if arg.contains("{schema_file}") || misplaced("{model}") || misplaced("{effort}") {
                    return Err(
                        "args support only the placeholders '{model}' and '{effort}', each as an \
                         argument of its own"
                            .to_string(),
                    );
                }
            }
        } else {
            if self.auth_home.is_none() {
                return Err(format!("preset '{preset}' requires auth_home"));
            }
            if !self.args.is_empty() {
                return Err(format!("preset '{preset}' forbids custom args"));
            }
        }
        if self.preset.requires_unverified_isolation() && !self.allow_unverified_tool_isolation {
            return Err(format!(
                "preset '{preset}' requires allow_unverified_tool_isolation: true"
            ));
        }
        check_range("timeout_ms", self.timeout_ms, 1..=MAX_CLI_TIMEOUT_MS)?;
        check_range(
            "lock_timeout_ms",
            self.lock_timeout_ms,
            1..=MAX_CLI_TIMEOUT_MS,
        )?;
        check_range(
            "max_output_bytes",
            self.max_output_bytes,
            1..=MAX_CLI_OUTPUT_BYTES,
        )?;
        check_range(
            "memory_max_bytes",
            self.memory_max_bytes,
            MIN_CLI_MEMORY_MAX_BYTES..=MAX_CLI_MEMORY_MAX_BYTES,
        )?;
        check_range(
            "tasks_max",
            self.tasks_max,
            MIN_CLI_TASKS_MAX..=MAX_CLI_TASKS_MAX,
        )
    }
}

fn check_range<T: PartialOrd + fmt::Display>(
    field: &str,
    value: T,
    range: RangeInclusive<T>,
) -> Result<(), String> {
    if range.contains(&value) {
        return Ok(());
    }
    Err(format!(
        "{field} {value} must be in {}..={}",
        range.start(),
        range.end()
    ))
}

/// Fixed safe diagnostic categories for CLI inference failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CliFailureClass {
    SpawnError = 1,
    Timeout = 2,
    QuotaLimited = 3,
    AuthExpired = 4,
    OutputTruncated = 5,
    MalformedOutput = 6,
    NonZeroExit = 7,
    LockTimeout = 8,
    Cancelled = 9,
    ModelRejected = 10,
}

impl CliFailureClass {
    /// Fixed lowercase name exposed in `ProviderProfileInfo.last_error_class` and audits.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SpawnError => "spawn_error",
            Self::Timeout => "timeout",
            Self::QuotaLimited => "quota_limited",
            Self::AuthExpired => "auth_expired",
            Self::OutputTruncated => "output_truncated",
            Self::MalformedOutput => "malformed_output",
            Self::NonZeroExit => "non_zero_exit",
            Self::LockTimeout => "lock_timeout",
            Self::Cancelled => "cancelled",
            Self::ModelRejected => "model_rejected",
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::SpawnError),
            2 => Some(Self::Timeout),
            3 => Some(Self::QuotaLimited),
            4 => Some(Self::AuthExpired),
            5 => Some(Self::OutputTruncated),
            6 => Some(Self::MalformedOutput),
            7 => Some(Self::NonZeroExit),
            8 => Some(Self::LockTimeout),
            9 => Some(Self::Cancelled),
            10 => Some(Self::ModelRejected),
            _ => None,
        }
    }

    /// Whether the vendor may have spent quota on the prompt before the run failed, so that the
    /// agent is charged for it.
    fn spends_prompt(self) -> bool {
        matches!(
            self,
            Self::Timeout | Self::OutputTruncated | Self::MalformedOutput | Self::NonZeroExit
        )
    }

    /// Maps the class to a fixed message, which never contains CLI output. Only the
    /// `InferenceUnavailable` classes may fall back to another profile.
    fn to_kernel_error(self) -> KernelError {
        match self {
            Self::Cancelled => KernelError::InferenceFailed("CLI inference cancelled".into()),
            Self::Timeout => KernelError::InferenceUnavailable("CLI inference timed out".into()),
            Self::SpawnError => KernelError::InferenceFailed("CLI sandbox spawn failed".into()),
            Self::LockTimeout => {
                KernelError::InferenceFailed("CLI auth_home lock timed out".into())
            }
            Self::OutputTruncated => {
                KernelError::InferenceFailed("CLI output exceeded configured limit".into())
            }
            Self::AuthExpired => {
                KernelError::InferenceUnavailable("CLI authentication expired or missing".into())
            }
            Self::QuotaLimited => {
                KernelError::InferenceUnavailable("CLI quota or rate limit reached".into())
            }
            Self::ModelRejected => {
                KernelError::InferenceFailed("CLI refused the model or its effort level".into())
            }
            Self::NonZeroExit => {
                KernelError::InferenceFailed("CLI exited with non-zero status".into())
            }
            Self::MalformedOutput => {
                KernelError::InferenceFailed("CLI returned malformed output envelope".into())
            }
        }
    }
}

/// What the audit log records about one CLI run: sizes and durations, never content.
#[derive(Default)]
struct RunRecord {
    lock_wait_ms: u64,
    duration_ms: u64,
    exit_code: Option<i32>,
    stdin_bytes: usize,
    stdout_bytes: usize,
    stderr_bytes: usize,
}

/// The tasks that run vendor CLIs, and those that save what a turn has cost. Shutdown waits for them,
/// so that every CLI is gone, every `auth_home` is unlocked and every run is audited before the audit
/// log closes.
pub struct ActiveSupervisors {
    /// `None` once shutdown has started to wait. No CLI may start after that.
    tasks: Mutex<Option<JoinSet<()>>>,
}

impl Default for ActiveSupervisors {
    fn default() -> Self {
        Self {
            tasks: Mutex::new(Some(JoinSet::new())),
        }
    }
}

impl ActiveSupervisors {
    fn lock(&self) -> MutexGuard<'_, Option<JoinSet<()>>> {
        self.tasks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        if let Some(tasks) = self.lock().as_mut() {
            while tasks.try_join_next().is_some() {}
            tasks.spawn(task);
        }
    }

    /// Waits for every running task and refuses new ones.
    pub async fn drain(&self) {
        let tasks = self.lock().take();
        if let Some(mut tasks) = tasks {
            while tasks.join_next().await.is_some() {}
        }
    }
}

/// Process-global in-process async mutex table keyed by canonical `auth_home` path. Turns queue
/// on it in order, and only the first one polls the `flock`.
struct AuthLockTable {
    entries: Mutex<HashMap<PathBuf, Arc<tokio::sync::Mutex<()>>>>,
}

impl AuthLockTable {
    fn global() -> &'static Self {
        static TABLE: OnceLock<AuthLockTable> = OnceLock::new();
        TABLE.get_or_init(|| Self {
            entries: Mutex::new(HashMap::new()),
        })
    }

    fn get_or_insert(&self, canon_path: &Path) -> Arc<tokio::sync::Mutex<()>> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(canon_path.to_path_buf())
            .or_default()
            .clone()
    }
}

/// Exclusive use of one `auth_home`. The `flock` comes first so that it is released first: the
/// next turn in the queue then gets it without having to poll.
struct AuthHomeLock {
    _dir: AuthDirLock,
    _in_process: tokio::sync::OwnedMutexGuard<()>,
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// Validates an `auth_home` directory against ownership (`uid == euid`), permissions
/// (`<= 0o700`), symlink refusal (`open_confined_dir`), and daemon/system disjointness.
///
/// Returns `(canonical_path, validated_dir_fd)` suitable for `AuthDirLock::try_lock`.
pub fn validate_auth_home(
    path: &Path,
    state_dir: &Path,
    socket_path: &Path,
    real_home: Option<&Path>,
) -> Result<(PathBuf, OwnedFd), DaemonError> {
    if !path.is_absolute() {
        return Err(DaemonError::InvalidConfig(
            "CLI auth_home must be an absolute path".to_string(),
        ));
    }
    let euid = unsafe { libc::geteuid() };
    let fd = validate_dir_0700_owned(path, euid).map_err(|_| {
        DaemonError::InvalidConfig(
            "CLI auth_home failed ownership, mode (<=0700), or non-symlink validation".to_string(),
        )
    })?;

    let canon = fs::canonicalize(path).map_err(|_| {
        DaemonError::InvalidConfig("CLI auth_home could not be canonicalized".to_string())
    })?;

    // Check overlap with state_dir and socket_path parent.
    let canon_state = fs::canonicalize(state_dir).unwrap_or_else(|_| state_dir.to_path_buf());
    if paths_overlap(&canon, &canon_state) {
        return Err(DaemonError::InvalidConfig(
            "CLI auth_home must not overlap state_dir".to_string(),
        ));
    }
    if let Some(sock_parent) = socket_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let canon_sock_parent =
            fs::canonicalize(sock_parent).unwrap_or_else(|_| sock_parent.to_path_buf());
        if paths_overlap(&canon, &canon_sock_parent) {
            return Err(DaemonError::InvalidConfig(
                "CLI auth_home must not overlap socket directory".to_string(),
            ));
        }
    }

    // Reject exact equality with real $HOME (subdirectories like $HOME/.claude are permitted).
    if let Some(home) = real_home {
        let canon_home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
        if canon == canon_home {
            return Err(DaemonError::InvalidConfig(
                "CLI auth_home must not equal $HOME directly".to_string(),
            ));
        }
    }

    // Reject exact /, /etc, /tmp, /var, /usr and any path inside /etc, /var, or /usr.
    for exact_forbidden in ["/", "/etc", "/tmp", "/var", "/usr"] {
        if canon == Path::new(exact_forbidden) {
            return Err(DaemonError::InvalidConfig(format!(
                "CLI auth_home must not be {exact_forbidden}"
            )));
        }
    }
    for prefix_forbidden in ["/etc", "/var", "/usr"] {
        if canon.starts_with(prefix_forbidden) {
            return Err(DaemonError::InvalidConfig(format!(
                "CLI auth_home must not reside inside {prefix_forbidden}"
            )));
        }
    }

    Ok((canon, fd))
}

fn is_primary_claude_dir(canon_auth: &Path, real_home: Option<&Path>) -> bool {
    if canon_auth.file_name().and_then(|n| n.to_str()) != Some(".claude") {
        return false;
    }
    let Some(home) = real_home else {
        return false;
    };
    let canon_home = fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf());
    canon_auth.parent() == Some(canon_home.as_path())
}

/// Read-only mount of `~/.claude.json`, which Claude Code keeps beside `~/.claude`.
fn primary_claude_json_bind(canon_auth: &Path) -> Option<BindMount> {
    let candidate = canon_auth.parent()?.join(".claude.json");
    match fs::symlink_metadata(&candidate) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => {
            tracing::warn!(
                preset = "claude",
                "skipping sibling .claude.json mount: metadata check failed"
            );
            return None;
        }
    }
    let euid = unsafe { libc::geteuid() };
    let (_fd, st) = match open_regular_file_nofollow(&candidate) {
        Ok(pair) => pair,
        Err(_) => {
            tracing::warn!(
                preset = "claude",
                "skipping sibling .claude.json mount: failed regular non-symlink check"
            );
            return None;
        }
    };
    if st.st_uid != euid || (st.st_mode & 0o077) != 0 {
        tracing::warn!(
            preset = "claude",
            "skipping sibling .claude.json mount: must be owned by euid with mode <= 0600"
        );
        return None;
    }
    Some(BindMount {
        src: candidate,
        dst: PathBuf::from(format!("{CLI_SYNTHETIC_HOME}/.claude.json")),
        writable: false,
        kind: BindKind::File,
    })
}

/// Builds what the CLI reads on stdin: one `aether-cli-v1` request.
///
/// It contains no `@`. A vendor CLI may replace `@path` in its prompt with what is in that file,
/// even with all its tools switched off, and the files it can read include its own login. The
/// prompt is JSON, where an `@` is always part of a string and can be written as an escape.
fn encode_stdin(preset: CliPreset, req: &InferenceRequest) -> Vec<u8> {
    let mode = if req.tools.is_empty() {
        "text_only"
    } else {
        "tools"
    };
    let messages: Vec<Value> = req.messages.iter().map(encode_cli_message).collect();
    let payload = json!({
        "protocol": "aether-cli-v1",
        "instructions": CLI_PROTOCOL_INSTRUCTIONS,
        "mode": mode,
        "max_tokens_hint": req.max_tokens,
        "messages": messages,
        "tools": req.tools,
    })
    .to_string()
    .replace('@', "\\u0040");
    if preset != CliPreset::Agy {
        return payload.into_bytes();
    }
    // `agy` takes a prompt on stdin only as a stream of events, one per line.
    let event = json!({
        "event": "user",
        "message": {
            "role": "user",
            "content": [{ "type": "text", "text": payload }],
        },
    });
    format!("{event}\n").into_bytes()
}

fn encode_cli_message(m: &InferenceMessage) -> Value {
    let role = match m.role {
        MessageRole::System => "system",
        MessageRole::User => "user",
        MessageRole::Assistant => "assistant",
        MessageRole::Tool => "tool",
    };
    let tool_calls = m.tool_calls.as_deref().unwrap_or_default();
    let mut obj = json!({ "role": role, "content": m.content });
    if !tool_calls.is_empty() {
        obj["tool_calls"] = json!(tool_calls);
        if m.content.is_empty() {
            obj["content"] = Value::Null;
        }
    }
    if let Some(id) = &m.tool_call_id {
        obj["tool_call_id"] = json!(id);
    }
    obj
}

/// Lowercase phrases by which the vendor CLIs report a used-up quota or a rate limit.
const QUOTA_MARKERS: &[&str] = &[
    "http 429",
    "status 429",
    "too many requests",
    "rate limit",
    "rate_limit",
    "usage limit",
    "usage_limit",
    "spend limit",
    "spend cap",
    "hit your",
    "reached your",
    "exhausted your",
    "out of usage",
    "out of extra usage",
    "out of credits",
    "credit balance is too low",
    "quota limit",
    "quota exceeded",
    "quota reached",
    "quota exhausted",
    "quota_exhausted",
    "resource_exhausted",
];

/// Lowercase phrases by which the vendor CLIs report a missing or expired login.
const AUTH_MARKERS: &[&str] = &[
    "http 401",
    "status 401",
    "unauthorized",
    "unauthenticated",
    "not logged in",
    "not signed in",
    "not authenticated",
    "run /login",
    "sign in again",
    "authentication required",
    "authentication failed",
    "failed to authenticate",
    "authentication_error",
    "auth expired",
    "token expired",
    "expired or revoked",
    "invalid api key",
    "re-authenticate",
];

/// Lowercase phrases by which the vendor CLIs report a model that the account doesn't have, or a level
/// of effort that the model doesn't have.
const MODEL_MARKERS: &[&str] = &[
    // `claude`
    "issue with the selected model",
    "not support effort level",
    "not support the effort parameter",
    // `codex`
    "model is not supported",
    "does not exist or you do not have access",
    "reasoning.effort",
    // `agy`
    "invalid model selection",
];

/// Classifies a finished run, or returns `None` if the CLI reported no failure.
///
/// Looks for the markers only in stderr and in the vendor's own error fields, never in the
/// model's reply, which could contain any of them.
fn classify_exit_outcome(
    output: &CliSandboxOutput,
    vendor_error: Option<&str>,
) -> Option<CliFailureClass> {
    if output.cancelled {
        return Some(CliFailureClass::Cancelled);
    }
    if output.timed_out {
        return Some(CliFailureClass::Timeout);
    }
    if output.stdout_truncated {
        return Some(CliFailureClass::OutputTruncated);
    }
    let non_zero = output.exit_code != 0 || output.signal.is_some();
    if !non_zero && vendor_error.is_none() {
        return None;
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let reported = format!("{}\n{stderr}", vendor_error.unwrap_or_default()).to_ascii_lowercase();
    let mentions = |markers: &[&str]| markers.iter().any(|m| reported.contains(m));
    Some(if mentions(AUTH_MARKERS) {
        CliFailureClass::AuthExpired
    } else if mentions(QUOTA_MARKERS) {
        CliFailureClass::QuotaLimited
    } else if mentions(MODEL_MARKERS) {
        CliFailureClass::ModelRejected
    } else if non_zero {
        CliFailureClass::NonZeroExit
    } else {
        CliFailureClass::MalformedOutput
    })
}

/// What a vendor CLI printed, taken out of its own output format.
enum VendorReply {
    /// The model's reply, not yet checked against `aether-cli-v1`.
    Envelope {
        envelope: Value,
        prompt_tokens: u32,
        completion_tokens: u32,
    },
    /// The CLI reported a failure in its own error fields.
    Error(String),
    Malformed,
}

impl VendorReply {
    fn from_envelope(
        envelope: Option<Value>,
        (prompt_tokens, completion_tokens): (u32, u32),
    ) -> Self {
        match envelope {
            Some(envelope) => Self::Envelope {
                envelope,
                prompt_tokens,
                completion_tokens,
            },
            None => Self::Malformed,
        }
    }
}

/// Reads the sizes of the prompt and the answer from `usage`. `cached` names the counts of cached
/// prompt tokens that the vendor leaves out of `input_tokens`. A missing count is 0: the token
/// estimate in `compute_step_tokens` covers for it.
fn extract_usage(obj: &Value, cached: &[&str]) -> (u32, u32) {
    let count = |key: &&str| {
        let n = obj["usage"][*key].as_u64().unwrap_or(0);
        u32::try_from(n).unwrap_or(u32::MAX)
    };
    let input = ["input_tokens"].iter().chain(cached).map(count);
    (input.fold(0, u32::saturating_add), count(&"output_tokens"))
}

fn parse_json_object(text: &str) -> Option<Value> {
    serde_json::from_str(text).ok().filter(Value::is_object)
}

/// Parses one JSON object per line. `None` if anything else is in between.
fn parse_json_lines(text: &str) -> Option<Vec<Value>> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(parse_json_object)
        .collect()
}

/// Takes the reply that the CLI checked against the schema. Without one, accepts text that is
/// exactly one JSON object.
fn structured_or_text(structured: &Value, text: &Value) -> Option<Value> {
    match structured {
        Value::Object(_) => Some(structured.clone()),
        Value::Null => parse_json_object(text.as_str()?),
        _ => None,
    }
}

fn join_error_fields(fields: &[&Value]) -> String {
    let texts: Vec<&str> = fields.iter().filter_map(|v| v.as_str()).collect();
    texts.join("\n")
}

fn unwrap_vendor_output(preset: CliPreset, stdout: &[u8]) -> VendorReply {
    let Ok(text) = std::str::from_utf8(stdout) else {
        return VendorReply::Malformed;
    };
    match preset {
        CliPreset::Claude => unwrap_claude(text),
        CliPreset::Codex => unwrap_codex(text),
        CliPreset::Agy => unwrap_agy(text),
        CliPreset::Custom => unwrap_custom(text),
    }
}

/// `claude --output-format json` prints one result object.
fn unwrap_claude(text: &str) -> VendorReply {
    let Some(result) = parse_json_object(text) else {
        return VendorReply::Malformed;
    };
    if result["is_error"] == true {
        // Spelled as in the markers, because the wording of `result` varies.
        let status = json!(format!("status {}", result["api_error_status"]));
        return VendorReply::Error(join_error_fields(&[
            &status,
            &result["result"],
            &result["error"],
            &result["error"]["message"],
            &result["api_error"],
            &result["api_error_type"],
        ]));
    }
    let cached = ["cache_creation_input_tokens", "cache_read_input_tokens"];
    VendorReply::from_envelope(
        structured_or_text(&result["structured_output"], &result["result"]),
        extract_usage(&result, &cached),
    )
}

/// Whether an event of `codex` shows that it used a tool of its own. It is started without any, but
/// a later version can bring new ones. `exec`, which runs a script, counts even if the events show
/// nothing else: not every tool that a script calls has an event of its own.
fn shows_codex_tool(event: &Value) -> bool {
    let only_text = ["agent_message", "reasoning", "todo_list", "error"];
    let item = event["item"]["type"].as_str();
    item.is_some_and(|item| !only_text.contains(&item))
}

/// `codex exec --json` prints one event per line, and the last agent message is the reply.
fn unwrap_codex(text: &str) -> VendorReply {
    let Some(events) = parse_json_lines(text) else {
        return VendorReply::Malformed;
    };
    let mut message = None;
    let mut error = None;
    let mut usage = (0u32, 0u32);
    for event in &events {
        match event["type"].as_str() {
            Some("item.completed") if event["item"]["type"] == "agent_message" => {
                message = event["item"]["text"].as_str();
            }
            Some("turn.completed") => {
                // An `error` event can also announce a retry, which then succeeded.
                error = None;
                // Its `input_tokens` include the cached ones.
                let (input, output) = extract_usage(event, &[]);
                usage = (
                    usage.0.saturating_add(input),
                    usage.1.saturating_add(output),
                );
            }
            Some("error" | "turn.failed") => {
                error = Some(join_error_fields(&[
                    &event["message"],
                    &event["error"]["message"],
                ]));
            }
            _ => {}
        }
    }
    match error {
        Some(error) => VendorReply::Error(error),
        None if events.iter().any(shows_codex_tool) => {
            // Without its name, because nothing that a CLI printed may leave this file.
            tracing::warn!("codex used a tool of its own, so its answer was dropped");
            VendorReply::Malformed
        }
        None => VendorReply::from_envelope(message.and_then(parse_json_object), usage),
    }
}

/// `agy --output-format stream-json` prints one event per line and ends with a `result`.
fn unwrap_agy(text: &str) -> VendorReply {
    let Some(events) = parse_json_lines(text) else {
        return VendorReply::Malformed;
    };
    let Some(last) = events.iter().rfind(|event| event["event"] == "result") else {
        return VendorReply::Malformed;
    };
    let result = &last["result"];
    // It can exit with 0 after a failed turn, so the status decides.
    if result["status"] != "SUCCESS" {
        return VendorReply::Error(join_error_fields(&[&result["error"]]));
    }
    let cached = ["cache_write_tokens", "cache_read_tokens"];
    VendorReply::from_envelope(
        structured_or_text(&result["structured_output"], &result["response"]),
        extract_usage(result, &cached),
    )
}

/// A custom CLI prints the envelope itself, with an optional `usage` object in it.
fn unwrap_custom(text: &str) -> VendorReply {
    let Some(mut envelope) = parse_json_object(text) else {
        return VendorReply::Malformed;
    };
    let usage = extract_usage(&envelope, &[]);
    if let Some(obj) = envelope.as_object_mut() {
        obj.remove("usage");
    }
    VendorReply::from_envelope(Some(envelope), usage)
}

/// Turns a finished run into a response.
fn interpret_output(
    preset: CliPreset,
    output: &CliSandboxOutput,
    req: &InferenceRequest,
) -> Result<InferenceResponse, CliFailureClass> {
    let reply = unwrap_vendor_output(preset, &output.stdout);
    let vendor_error = match &reply {
        VendorReply::Error(text) => Some(text.as_str()),
        _ => None,
    };
    if let Some(class) = classify_exit_outcome(output, vendor_error) {
        return Err(class);
    }
    let VendorReply::Envelope {
        envelope,
        prompt_tokens,
        completion_tokens,
    } = reply
    else {
        return Err(CliFailureClass::MalformedOutput);
    };
    let (content, tool_calls) =
        parse_inner_envelope(&envelope, req).ok_or(CliFailureClass::MalformedOutput)?;
    let finish_reason = if tool_calls.is_empty() {
        FinishReason::Stop
    } else {
        FinishReason::ToolCalls
    };
    Ok(InferenceResponse {
        content,
        tool_calls,
        prompt_tokens,
        completion_tokens,
        finish_reason,
    })
}

/// Checks the model's reply against `aether-cli-v1`. Returns `None` on any deviation.
fn parse_inner_envelope(
    envelope: &Value,
    req: &InferenceRequest,
) -> Option<(Option<String>, Vec<ToolCallRequest>)> {
    let obj = envelope.as_object()?;
    if obj.keys().any(|k| k != "content" && k != "tool_calls") {
        return None;
    }
    let content = match obj.get("content") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return None,
    };
    let raw_calls: &[Value] = match obj.get("tool_calls") {
        Some(Value::Array(calls)) => calls,
        // Custom CLIs may leave it out of a plain answer.
        None if content.is_some() => &[],
        _ => return None,
    };

    if req.tools.is_empty() {
        let answered = content.as_deref().is_some_and(|c| !c.is_empty());
        return (answered && raw_calls.is_empty()).then(|| (content, Vec::new()));
    }
    if raw_calls.len() > MAX_CLI_TOOL_CALLS || (content.is_none() && raw_calls.is_empty()) {
        return None;
    }
    let known_tools: BTreeSet<&str> = req.tools.iter().map(|t| t.name.as_str()).collect();
    let tool_calls = raw_calls
        .iter()
        .map(|call| parse_tool_call(call, &known_tools))
        .collect::<Option<Vec<_>>>()?;
    Some((content, tool_calls))
}

fn parse_tool_call(call: &Value, known_tools: &BTreeSet<&str>) -> Option<ToolCallRequest> {
    let obj = call.as_object()?;
    let allowed_keys = ["name", "arguments_json", "arguments", "call_id", "id"];
    if obj.keys().any(|k| !allowed_keys.contains(&k.as_str())) {
        return None;
    }
    let name = obj.get("name")?.as_str()?;
    if !known_tools.contains(name) {
        return None;
    }
    let arguments = match (obj.get("arguments_json"), obj.get("arguments")) {
        (Some(Value::String(encoded)), None) => parse_json_object(encoded)?,
        (None, Some(args @ Value::Object(_))) => args.clone(),
        _ => return None,
    };
    Some(ToolCallRequest {
        // Never the model's own ID, which could collide with one already in the history.
        call_id: format!("cli_{}", Uuid::new_v4().simple()),
        name: name.to_string(),
        arguments,
    })
}

/// Arguments that make `claude` answer once, with every built-in tool, MCP server, setting
/// source and permission prompt switched off.
const CLAUDE_ARGS: &[&str] = &[
    "-p",
    "--tools",
    "",
    "--strict-mcp-config",
    "--mcp-config",
    r#"{"mcpServers":{}}"#,
    "--setting-sources",
    "",
    "--permission-mode",
    "dontAsk",
    "--permission-prompts",
    "none",
    "--safe-mode",
    "--disable-slash-commands",
    "--no-session-persistence",
    "--output-format",
    "json",
];

/// Arguments that make `codex` answer once, without the user's settings and with its own tools
/// switched off. `codex_models` takes away those that no switch reaches. It doesn't start if it
/// doesn't know one of the switches, but a later version can bring new tools: see
/// `shows_codex_tool`.
const CODEX_ARGS: &[&str] = &[
    "exec",
    "-c",
    "check_for_update_on_startup=false",
    "-c",
    "tools.experimental_request_user_input.enabled=false",
    // Texts about files and tools that the model doesn't have here.
    "-c",
    "skills.include_instructions=false",
    "-c",
    "include_permissions_instructions=false",
    "-c",
    "include_environment_context=false",
    "--ephemeral",
    "--ignore-user-config",
    "--ignore-rules",
    "--skip-git-repo-check",
    "-s",
    "read-only",
    "--web-search",
    "disabled",
    "--no-subagents",
    // They read files, and the login is one.
    "--disable",
    "shell_tool",
    "--disable",
    "view_image",
    // They bring in what the user connected to their ChatGPT account, such as their mail.
    "--disable",
    "apps",
    "--disable",
    "plugins",
    // It lets OpenAI switch on other features.
    "--disable",
    "statsig_gates",
    "--disable",
    "image_generation",
    "--disable",
    "goals",
    "--disable",
    "sleep_tool",
    "--json",
];

/// Arguments that make `agy` answer the events on stdin. Without `-p`, which would take the next
/// argument as the prompt.
const AGY_ARGS: &[&str] = &[
    "--no-server",
    "--disable-slash-commands",
    "--input-format",
    "stream-json",
    "--output-format",
    "stream-json",
];

/// Where `agy` keeps conversations, their attachments and its logs in its login directory. None of
/// its command-line options prevents that, and the next run can be another agent's.
const AGY_CONVERSATION_DIRS: &[&str] = &[
    "antigravity-cli/brain",
    "antigravity-cli/conversations",
    "antigravity-cli/crashes",
    "antigravity-cli/implicit",
    "antigravity-cli/log",
    "antigravity-cli/media_cas",
];

/// Where `codex` finds the schema file inside the sandbox.
const CODEX_SCHEMA_PATH: &str = "/tmp/aether-schema.json";

/// Where `codex` finds its list of models inside the sandbox.
const CODEX_MODELS_PATH: &str = "/tmp/aether-models.json";

/// The list of models for `codex`, which takes the place of its own: only `model`, and no tools
/// for it. In its own list, most models come with a tool that runs scripts, and no switch takes
/// that one away.
fn codex_models(model: &str, effort: Option<Effort>) -> Vec<u8> {
    let entry = json!({
        "slug": model,
        "tool_mode": "direct",
        "shell_type": "disabled",
        "experimental_supported_tools": [],
        "base_instructions": CLI_PROTOCOL_INSTRUCTIONS,
        // Its own list has one for every model. `medium` is among the levels of all of them.
        "default_reasoning_level": effort.unwrap_or(Effort::Medium),
        "default_reasoning_summary": "none",
        // The rest says nothing new, but it refuses a list without it.
        "display_name": model,
        "supported_reasoning_levels": [],
        "support_verbosity": false,
        "supported_in_api": true,
        "visibility": "none",
        "priority": 0,
        "truncation_policy": { "mode": "tokens", "limit": 10_000 },
    });
    json!({ "models": [entry] }).to_string().into_bytes()
}

fn join_args(fixed: &[&str], rest: &[&str]) -> Vec<String> {
    fixed.iter().chain(rest).map(ToString::to_string).collect()
}

/// Everything about one run that depends on the preset.
struct Invocation {
    args: Vec<String>,
    env: Vec<(String, String)>,
    binds: Vec<BindMount>,
    files: Vec<(PathBuf, Vec<u8>)>,
    masked_dirs: Vec<PathBuf>,
}

/// Inference provider that runs an official vendor CLI, and with it the user's subscription,
/// inside `aether_sandbox::cli_bwrap::run_cli_sandboxed`.
pub struct CliInferenceProvider {
    profile_name: String,
    config: CliProviderConfig,
    canonical_auth_home: Option<PathBuf>,
    /// The `claude` preset uses `~/.claude` itself rather than a directory of its own.
    primary_claude_dir: bool,
    binary_basename: String,
    runtime: SandboxRuntime,
    breaker: Arc<CircuitBreaker>,
    last_error_class: AtomicU8,
}

impl CliInferenceProvider {
    /// Checks the configuration, `auth_home` and the binary. `auth_home` and the binary are
    /// checked again before every run.
    pub fn new(
        profile_name: String,
        config: CliProviderConfig,
        runtime: SandboxRuntime,
    ) -> Result<Self, DaemonError> {
        config
            .validate()
            .map_err(|e| DaemonError::InvalidConfig(format!("CLI profile '{profile_name}' {e}")))?;
        let real_home = runtime.real_home.as_deref();
        let canonical_auth_home = match config.auth_home.as_deref() {
            Some(auth_home) => {
                let (canon, _dir) = validate_auth_home(
                    auth_home,
                    &runtime.state_dir,
                    &runtime.socket_path,
                    real_home,
                )?;
                Some(canon)
            }
            None => None,
        };
        validate_cli_executable(&config.binary, std::slice::from_ref(&runtime.state_dir)).map_err(
            |e| {
                DaemonError::InvalidConfig(format!(
                    "CLI profile '{profile_name}' binary validation failed: {e}"
                ))
            },
        )?;

        let primary_claude_dir = config.preset == CliPreset::Claude
            && canonical_auth_home
                .as_deref()
                .is_some_and(|dir| is_primary_claude_dir(dir, real_home));
        if primary_claude_dir {
            tracing::warn!(
                profile = %profile_name,
                "claude profile uses primary ~/.claude; sibling .claude.json will be mounted read-only (use a dedicated CLAUDE_CONFIG_DIR auth_home for writable .claude.json rotation)"
            );
        }
        if config.allow_unverified_tool_isolation {
            tracing::warn!(
                profile = %profile_name,
                preset = config.preset.as_str(),
                "this profile's CLI may use its own built-in tools inside its sandbox, which shares the host's network. It can also change the settings in its auth_home, so don't use that directory with a CLI outside the sandbox. Goldfish agents can't use this profile"
            );
        }
        if runtime.seccomp_mode == SeccompMode::Disabled {
            tracing::warn!(
                profile = %profile_name,
                "seccomp is disabled, so this profile's CLI can connect to abstract Unix sockets on the host, such as X11 or D-Bus"
            );
        }

        let binary_basename = config
            .binary
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();

        Ok(Self {
            profile_name,
            config,
            canonical_auth_home,
            primary_claude_dir,
            binary_basename,
            runtime,
            breaker: Arc::new(CircuitBreaker::with_label(
                DEFAULT_CLI_FAILURE_THRESHOLD,
                DEFAULT_CLI_CIRCUIT_COOLDOWN,
                "CLI",
            )),
            last_error_class: AtomicU8::new(0),
        })
    }

    pub fn name(&self) -> &'static str {
        "cli"
    }

    pub fn canonical_auth_home(&self) -> Option<&Path> {
        self.canonical_auth_home.as_deref()
    }

    pub fn is_circuit_open(&self) -> bool {
        self.breaker.is_open()
    }

    pub fn last_error_class(&self) -> Option<&'static str> {
        CliFailureClass::from_code(self.last_error_class.load(Ordering::Relaxed))
            .map(CliFailureClass::as_str)
    }

    /// Runs the CLI once for one stateless inference step.
    ///
    /// The run has a task of its own. If the caller is dropped, as when its turn is paused or
    /// killed, that stops the CLI, and the task still waits until it is gone, unlocks `auth_home`,
    /// and records the run.
    pub async fn complete(
        self: &Arc<Self>,
        req: InferenceRequest,
        cancel: &CancellationToken,
        caller: InferenceCaller,
    ) -> Result<InferenceResponse, RoutedError> {
        // It becomes an argument, so it must not be able to pass for a flag.
        validate_model_name(&req.model)?;
        let probe = self.breaker.allow_request()?;

        let cancel = cancel.child_token();
        let _cancel_on_drop = cancel.clone().drop_guard();
        let (tx, rx) = oneshot::channel();
        let provider = Arc::clone(self);
        self.runtime.active_supervisors.spawn(async move {
            let result = provider.supervise(&req, cancel, caller, probe).await;
            let _ = tx.send(result);
        });
        // No answer means that the daemon is shutting down or the task panicked.
        rx.await
            .unwrap_or_else(|_| Err(CliFailureClass::SpawnError.to_kernel_error().into()))
    }

    /// Runs the CLI and records the outcome, whether or not the caller is still waiting for it.
    async fn supervise(
        &self,
        req: &InferenceRequest,
        cancel: CancellationToken,
        caller: InferenceCaller,
        probe: Option<ProbeGuard>,
    ) -> Result<InferenceResponse, RoutedError> {
        let mut run = RunRecord::default();
        let result = self
            .run_cli(req, cancel, &mut run)
            .await
            .and_then(|output| interpret_output(self.config.preset, &output, req));
        let failure = result.as_ref().err().copied();
        self.record_outcome(failure, probe);

        let audited = self.audit_run(req, &run, failure, caller).await;
        let (err, prompt_spent) = match (audited, result) {
            (Ok(()), Ok(resp)) => return Ok(resp),
            (Ok(()), Err(class)) => (class.to_kernel_error(), class.spends_prompt()),
            (Err(e), result) => {
                tracing::error!(profile = %self.profile_name, error = %e, "CLI run could not be audited; its answer is withheld");
                (
                    KernelError::InferenceFailed("CLI run could not be audited".into()),
                    result.err().is_none_or(CliFailureClass::spends_prompt),
                )
            }
        };
        Err(RoutedError {
            err,
            failed_cli_runs: u32::from(prompt_spent),
        })
    }

    async fn run_cli(
        &self,
        req: &InferenceRequest,
        cancel: CancellationToken,
        run: &mut RunRecord,
    ) -> Result<CliSandboxOutput, CliFailureClass> {
        let metrics = &self.runtime.metrics;
        // Held until the CLI and everything it started are gone: two CLIs that refresh the same
        // login at the same time can invalidate it.
        let wait_start = Instant::now();
        let lock = self.lock_auth_home(&cancel).await;
        run.lock_wait_ms = elapsed_ms(wait_start);
        metrics
            .cli_auth_lock_wait_ms_total
            .fetch_add(run.lock_wait_ms, Ordering::Relaxed);
        let _lock = lock?;
        if cancel.is_cancelled() {
            return Err(CliFailureClass::Cancelled);
        }

        let spawn_error = |error: &dyn fmt::Display| {
            tracing::warn!(profile = %self.profile_name, %error, "CLI sandbox could not run");
            CliFailureClass::SpawnError
        };
        let invocation = self.invocation(req);
        let stdin = encode_stdin(self.config.preset, req);
        let stdin_bytes = stdin.len();
        let spec = CliSandboxSpec {
            bwrap_bin: self.runtime.bwrap_bin.clone(),
            systemd_run_bin: self.runtime.systemd_run_bin.clone(),
            bin: self.config.binary.clone(),
            args: invocation.args,
            env: invocation.env,
            binds: invocation.binds,
            files: invocation.files,
            tmpfs_dirs: vec![CLI_SYNTHETIC_HOME.into(), CLI_SYNTHETIC_WORKDIR.into()],
            masked_dirs: invocation.masked_dirs,
            workdir: CLI_SYNTHETIC_WORKDIR.into(),
            stdin: Some(stdin),
            timeout: Duration::from_millis(self.config.timeout_ms),
            max_output_bytes: self.config.max_output_bytes,
            rlimit_nofile: DEFAULT_CLI_RLIMIT_NOFILE,
            rlimit_fsize: DEFAULT_CLI_RLIMIT_FSIZE,
            tmpfs_size_bytes: DEFAULT_CLI_TMPFS_SIZE_BYTES,
            seccomp_mode: self.runtime.seccomp_mode,
            cgroup_mode: self.runtime.effective_cgroup_mode,
            resource_limits: ResourceLimits {
                max_pids: self.config.tasks_max,
                memory_max_bytes: self.config.memory_max_bytes,
                cpu_quota_percent: None,
            },
            forbidden_roots: vec![self.runtime.state_dir.clone()],
        };
        let run_start = Instant::now();
        let output = run_cli_sandboxed(&spec, cancel)
            .await
            .map_err(|e| spawn_error(&e))?;

        metrics.cli_spawns_total.fetch_add(1, Ordering::Relaxed);
        run.duration_ms = elapsed_ms(run_start);
        run.exit_code = Some(output.exit_code);
        run.stdin_bytes = stdin_bytes;
        run.stdout_bytes = output.stdout.len();
        run.stderr_bytes = output.stderr.len();
        Ok(output)
    }

    /// Waits for exclusive use of `auth_home`, first against this daemon's own turns and then
    /// against other processes. Returns `None` if the profile has no `auth_home`.
    async fn lock_auth_home(
        &self,
        cancel: &CancellationToken,
    ) -> Result<Option<AuthHomeLock>, CliFailureClass> {
        let Some(auth_home) = &self.canonical_auth_home else {
            return Ok(None);
        };
        let deadline =
            tokio::time::Instant::now() + Duration::from_millis(self.config.lock_timeout_ms);
        let queue = AuthLockTable::global().get_or_insert(auth_home);
        let in_process = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(CliFailureClass::Cancelled),
            _ = tokio::time::sleep_until(deadline) => return Err(CliFailureClass::LockTimeout),
            guard = queue.lock_owned() => guard,
        };
        loop {
            // Checked each time, because its owner or mode may have changed since startup.
            let dir_lock = validate_auth_home(
                auth_home,
                &self.runtime.state_dir,
                &self.runtime.socket_path,
                self.runtime.real_home.as_deref(),
            )
            .map_err(|e| e.to_string())
            .and_then(|(_, dir)| AuthDirLock::try_lock(dir).map_err(|e| e.to_string()))
            .map_err(|error| {
                tracing::warn!(profile = %self.profile_name, %error, "CLI auth_home is not usable");
                CliFailureClass::SpawnError
            })?;
            if let Some(dir_lock) = dir_lock {
                return Ok(Some(AuthHomeLock {
                    _dir: dir_lock,
                    _in_process: in_process,
                }));
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(CliFailureClass::Cancelled),
                _ = tokio::time::sleep_until(deadline) => return Err(CliFailureClass::LockTimeout),
                _ = tokio::time::sleep(AUTH_LOCK_POLL_INTERVAL) => {}
            }
        }
    }

    /// Builds the arguments, environment and mounts for one run.
    fn invocation(&self, req: &InferenceRequest) -> Invocation {
        let model = req.model.as_str();
        let effort = req.effort.map(Effort::as_str);
        let schema = if req.tools.is_empty() {
            CLI_TEXT_ONLY_SCHEMA_JSON
        } else {
            CLI_TOOLS_SCHEMA_JSON
        };
        let login_dir = match self.config.preset {
            CliPreset::Claude if self.primary_claude_dir => ".claude",
            CliPreset::Claude => ".claude-cfg",
            CliPreset::Codex => ".codex",
            CliPreset::Agy => ".gemini",
            CliPreset::Custom => ".auth",
        };
        let login_path = format!("{CLI_SYNTHETIC_HOME}/{login_dir}");
        let mut binds = Vec::new();
        let mut files = Vec::new();
        let mut masked_dirs = Vec::new();
        let mut env: Vec<(&str, &str)> = Vec::new();
        if let Some(auth_home) = &self.canonical_auth_home {
            binds.push(BindMount {
                src: auth_home.clone(),
                dst: PathBuf::from(&login_path),
                writable: true,
                kind: BindKind::Dir,
            });
            match self.config.preset {
                CliPreset::Claude if self.primary_claude_dir => {
                    binds.extend(primary_claude_json_bind(auth_home));
                }
                CliPreset::Claude => env.push(("CLAUDE_CONFIG_DIR", &login_path)),
                CliPreset::Codex => env.push(("CODEX_HOME", &login_path)),
                CliPreset::Agy => {
                    let inside = |dir| Path::new(&login_path).join(dir);
                    masked_dirs.extend(AGY_CONVERSATION_DIRS.iter().map(inside));
                }
                CliPreset::Custom => env.push(("AETHER_CLI_AUTH_HOME", &login_path)),
            }
        }
        let mut args = match self.config.preset {
            CliPreset::Claude => {
                env.push(("DISABLE_UPDATES", "1"));
                env.push(("DISABLE_INSTALLATION_CHECKS", "1"));
                // See `encode_stdin`. This is for a mention it might find in another way.
                env.push(("CLAUDE_CODE_DISABLE_FILE_MENTIONS", "1"));
                // It would otherwise retry for minutes while it holds the lock. Falling back to
                // another profile is the daemon's decision.
                env.push(("CLAUDE_CODE_MAX_RETRIES", "2"));
                join_args(
                    CLAUDE_ARGS,
                    &["--json-schema", schema, &format!("--model={model}")],
                )
            }
            CliPreset::Codex => {
                // Never as files on the host, where an agent could put others in their place.
                files.push((CODEX_SCHEMA_PATH.into(), schema.into()));
                files.push((CODEX_MODELS_PATH.into(), codex_models(model, req.effort)));
                join_args(
                    CODEX_ARGS,
                    &[
                        "-c",
                        &format!("model_catalog_json=\"{CODEX_MODELS_PATH}\""),
                        "--output-schema",
                        CODEX_SCHEMA_PATH,
                        "-m",
                        model,
                        "-",
                    ],
                )
            }
            CliPreset::Agy => join_args(AGY_ARGS, &["--json-schema", schema, "--model", model]),
            CliPreset::Custom => {
                let fill = |arg: &String| match arg.as_str() {
                    "{model}" => model.to_string(),
                    // A profile with this placeholder has a `default_effort`.
                    "{effort}" => effort.unwrap_or_default().to_string(),
                    _ => arg.clone(),
                };
                self.config.args.iter().map(fill).collect()
            }
        };
        if let (CliPreset::Claude | CliPreset::Agy, Some(effort)) = (self.config.preset, effort) {
            args.extend(["--effort", effort].map(String::from));
        }
        Invocation {
            args,
            env: env
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            binds,
            files,
            masked_dirs,
        }
    }

    /// Updates the circuit breaker, the metrics and `last_error_class`.
    fn record_outcome(&self, failure: Option<CliFailureClass>, probe: Option<ProbeGuard>) {
        let Some(class) = failure else {
            match probe {
                Some(probe) => probe.succeed(),
                None => self.breaker.record_success(),
            }
            return;
        };
        self.last_error_class.store(class as u8, Ordering::Relaxed);
        let metrics = &self.runtime.metrics;
        metrics.cli_failures_total.fetch_add(1, Ordering::Relaxed);
        if class == CliFailureClass::OutputTruncated {
            metrics
                .cli_output_truncations_total
                .fetch_add(1, Ordering::Relaxed);
        }
        match (class, probe) {
            // Nobody can use the login until the user logs in again.
            (CliFailureClass::AuthExpired, Some(probe)) => probe.fail_immediately(),
            (CliFailureClass::AuthExpired, None) => self.breaker.trip_immediately(),
            (CliFailureClass::Timeout | CliFailureClass::QuotaLimited, Some(probe)) => probe.fail(),
            (CliFailureClass::Timeout | CliFailureClass::QuotaLimited, None) => {
                self.breaker.record_upstream_failure();
            }
            // The CLI ran and answered, so the vendor is not down.
            (
                CliFailureClass::OutputTruncated
                | CliFailureClass::MalformedOutput
                | CliFailureClass::NonZeroExit
                | CliFailureClass::ModelRejected,
                Some(probe),
            ) => probe.neutral(),
            // Says nothing about the vendor. An unresolved probe opens the breaker again.
            _ => {}
        }
    }

    async fn audit_run(
        &self,
        req: &InferenceRequest,
        run: &RunRecord,
        failure: Option<CliFailureClass>,
        caller: InferenceCaller,
    ) -> Result<(), AuditError> {
        let audit = &self.runtime.audit;
        audit
            .log_critical(AuditEntry {
                timestamp_ms: read_clock_ms(&self.runtime.clock, audit, caller.actor_uid),
                agent_id: Some(caller.agent_id),
                actor_uid: caller.actor_uid,
                event_type: "CliInference".to_string(),
                payload: json!({
                    "profile": self.profile_name,
                    "preset": self.config.preset.as_str(),
                    "binary_basename": self.binary_basename,
                    "model": req.model,
                    "effort": req.effort,
                    "failure_class": failure.map(CliFailureClass::as_str),
                    "exit_code": run.exit_code,
                    "duration_ms": run.duration_ms,
                    "stdin_bytes": run.stdin_bytes,
                    "stdout_bytes": run.stdout_bytes,
                    "stderr_bytes": run.stderr_bytes,
                    "lock_wait_ms": run.lock_wait_ms,
                }),
            })
            .await
            .map(|_| ())
    }
}

fn elapsed_ms(since: Instant) -> u64 {
    since.elapsed().as_millis() as u64
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use aether_kernel::infer::ToolDefinition;
    use aether_proto::AgentId;
    use aether_sandbox::CgroupMode;

    use super::*;
    use crate::audit::AuditActor;
    use crate::daemon::MonotonicClock;
    use crate::metrics::Metrics;

    fn text_req() -> InferenceRequest {
        InferenceRequest {
            model: "some-model".into(),
            effort: None,
            messages: vec![InferenceMessage {
                role: MessageRole::User,
                content: "hello".into(),
                tool_calls: None,
                tool_call_id: None,
            }],
            tools: vec![],
            max_tokens: 128,
            temperature: 0.0,
        }
    }

    fn tools_req() -> InferenceRequest {
        InferenceRequest {
            tools: vec![ToolDefinition {
                name: "fs_read".into(),
                description: "Read a file".into(),
                parameters_schema: json!({ "type": "object" }),
            }],
            ..text_req()
        }
    }

    fn ran(exit_code: i32, stdout: &str, stderr: &str) -> CliSandboxOutput {
        CliSandboxOutput {
            exit_code,
            signal: None,
            stdout: stdout.into(),
            stderr: stderr.into(),
            timed_out: false,
            cancelled: false,
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    fn mkdir_0700(path: &Path) {
        fs::create_dir_all(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn custom_config() -> CliProviderConfig {
        CliProviderConfig {
            preset: CliPreset::Custom,
            binary: "/usr/bin/true".into(),
            allow_unverified_tool_isolation: true,
            ..Default::default()
        }
    }

    #[test]
    fn debug_redacts_auth_home_and_args() {
        let cfg = CliProviderConfig {
            auth_home: Some("/secret/auth/path".into()),
            args: vec!["--token=secret".into()],
            ..custom_config()
        };
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("/secret/auth/path"));
        assert!(!dbg.contains("--token=secret"));
    }

    #[test]
    fn config_rules_per_preset() {
        let claude = || CliProviderConfig {
            preset: CliPreset::Claude,
            binary: "/usr/bin/true".into(),
            auth_home: Some("/home/u/.claude".into()),
            ..Default::default()
        };
        let codex = || CliProviderConfig {
            preset: CliPreset::Codex,
            allow_unverified_tool_isolation: true,
            ..claude()
        };
        for ok in [claude(), codex(), custom_config()] {
            assert_eq!(ok.validate(), Ok(()), "{ok:?}");
        }
        let standalone = CliProviderConfig {
            args: ["--model", "{model}", "--effort", "{effort}"]
                .map(String::from)
                .into(),
            ..custom_config()
        };
        assert_eq!(standalone.validate(), Ok(()));
        assert_eq!(standalone.efforts(), Effort::ALL);
        // Nothing would tell this CLI about a level.
        assert!(custom_config().efforts().is_empty());
        // `claude` would ignore these, and the user would never know.
        for unknown in [Effort::Off, Effort::Minimal] {
            assert!(!claude().efforts().contains(&unknown));
        }

        let with_args = |arg: &str| CliProviderConfig {
            args: vec![arg.into()],
            ..custom_config()
        };
        let rejected = [
            (
                CliProviderConfig {
                    binary: "claude".into(),
                    ..claude()
                },
                "absolute",
            ),
            (
                CliProviderConfig {
                    auth_home: None,
                    ..claude()
                },
                "requires auth_home",
            ),
            (
                CliProviderConfig {
                    args: vec!["--verbose".into()],
                    ..claude()
                },
                "forbids custom args",
            ),
            (
                CliProviderConfig {
                    allow_unverified_tool_isolation: false,
                    ..codex()
                },
                "allow_unverified_tool_isolation",
            ),
            (
                CliProviderConfig {
                    preset: CliPreset::Agy,
                    ..claude()
                },
                "allow_unverified_tool_isolation",
            ),
            (
                CliProviderConfig {
                    allow_unverified_tool_isolation: false,
                    ..custom_config()
                },
                "allow_unverified_tool_isolation",
            ),
            (with_args("--model={model}"), "{model}"),
            (with_args("--effort={effort}"), "{effort}"),
            (with_args("{schema_file}"), "{model}"),
            (with_args("a\0b"), "NUL"),
            (
                CliProviderConfig {
                    timeout_ms: 0,
                    ..claude()
                },
                "timeout_ms 0",
            ),
            (
                CliProviderConfig {
                    lock_timeout_ms: MAX_CLI_TIMEOUT_MS + 1,
                    ..claude()
                },
                "lock_timeout_ms",
            ),
            (
                CliProviderConfig {
                    max_output_bytes: MAX_CLI_OUTPUT_BYTES + 1,
                    ..claude()
                },
                "max_output_bytes",
            ),
            (
                CliProviderConfig {
                    memory_max_bytes: 1,
                    ..claude()
                },
                "memory_max_bytes",
            ),
            (
                CliProviderConfig {
                    tasks_max: 1,
                    ..claude()
                },
                "tasks_max",
            ),
        ];
        for (config, reason) in rejected {
            let err = config.validate().unwrap_err();
            assert!(err.contains(reason), "{reason}: {err}");
        }
    }

    // The next two tests use output captured from claude 2.1.358, codex 0.180.0 and agy 1.6.6,
    // shortened to the fields around the ones that matter.

    #[test]
    fn reads_the_reply_out_of_each_vendors_output() {
        // `claude` and `agy` count the cached part of the prompt separately.
        let claude = r#"{"stop_reason":"tool_use","usage":{"input_tokens":4,"cache_creation_input_tokens":230,"cache_read_input_tokens":1000,"output_tokens":56},"is_error":false,"subtype":"success","api_error_status":null,"result":"{\"content\":\"hi\",\"tool_calls\":[]}","structured_output":{"content":"hi","tool_calls":[]},"type":"result"}"#;
        let codex = r#"{"type":"thread.started","thread_id":"01a2"}
{"type":"item.completed","item":{"id":"item_0","type":"error","message":"Model metadata not found.","severity":"warning"}}
{"type":"turn.started"}
{"type":"error","message":"Reconnecting... 1/5 (unexpected status 401 Unauthorized)"}
{"type":"item.completed","item":{"id":"item_1","type":"agent_message","text":"{\"content\": \"hi\", \"tool_calls\": []}"}}
{"type":"turn.completed","usage":{"input_tokens":1234,"cached_input_tokens":1000,"output_tokens":56}}
"#;
        let agy = r#"{"event":"init","conversation_id":"9e22","init":{"model":"m","tools":["read_file"]}}
{"event":"step_update","step_update":{"step_index":1,"state":"DONE","step_type":"agent_response","usage":{"input_tokens":1,"output_tokens":1}}}
{"event":"result","result":{"status":"SUCCESS","response":"{\"content\":\"hi\",\"tool_calls\":[]}\n","structured_output":{"content":"hi","tool_calls":[]},"usage":{"input_tokens":234,"output_tokens":56,"thinking_tokens":40,"cache_read_tokens":1000,"total_tokens":290}}}
"#;
        let custom =
            r#"{"content":"hi","tool_calls":[],"usage":{"input_tokens":1234,"output_tokens":56}}"#;
        let codex_after = |item: &str| {
            let event = json!({ "type": "item.started", "item": { "id": "item_0", "type": item } });
            format!("{event}\n{codex}")
        };
        let outputs = [
            (CliPreset::Claude, claude.to_string()),
            // Without a checked object, text that is exactly one JSON object will do.
            (
                CliPreset::Claude,
                claude.replace(
                    "\"structured_output\":{\"content\":\"hi\",\"tool_calls\":[]}",
                    "\"structured_output\":null",
                ),
            ),
            (CliPreset::Codex, codex.to_string()),
            (CliPreset::Codex, codex_after("reasoning")),
            (CliPreset::Agy, agy.to_string()),
            (CliPreset::Custom, custom.to_string()),
        ];
        for (preset, stdout) in outputs {
            let resp = interpret_output(preset, &ran(0, &stdout, ""), &tools_req())
                .unwrap_or_else(|class| panic!("{preset:?}: {class:?}"));
            assert_eq!(resp.content.as_deref(), Some("hi"), "{preset:?}");
            assert_eq!(resp.finish_reason, FinishReason::Stop);
            let usage = (resp.prompt_tokens, resp.completion_tokens);
            assert_eq!(usage, (1234, 56), "{preset:?}");
        }

        for (preset, stdout) in [
            (
                CliPreset::Custom,
                "Here you go: {\"content\":\"hi\",\"tool_calls\":[]}",
            ),
            (CliPreset::Custom, ""),
            (
                CliPreset::Claude,
                "{\"is_error\":false,\"result\":\"just prose\"}",
            ),
            (
                CliPreset::Claude,
                "{\"is_error\":false,\"structured_output\":[]}",
            ),
            (CliPreset::Codex, "{\"type\":\"turn.completed\"}"),
            (CliPreset::Codex, "not json"),
            // It used a tool of its own, which no capability covers.
            (CliPreset::Codex, &codex_after("command_execution")),
            (CliPreset::Codex, &codex_after("mcp_tool_call")),
            (CliPreset::Codex, &codex_after("tool_call")),
            (CliPreset::Agy, "{\"event\":\"init\"}"),
            (
                CliPreset::Agy,
                "{\"event\":\"result\",\"result\":{\"status\":\"SUCCESS\",\"response\":\"prose\"}}",
            ),
        ] {
            let res = interpret_output(preset, &ran(0, stdout, ""), &tools_req());
            assert_eq!(res, Err(CliFailureClass::MalformedOutput), "{stdout}");
        }
    }

    #[test]
    fn classifies_what_each_vendor_reports() {
        let claude = |result: &str, api_error: &str, api_error_type: &str| {
            json!({
                "type": "result", "subtype": "success", "is_error": true, "result": result,
                "api_error": api_error, "api_error_type": api_error_type,
            })
            .to_string()
        };
        let codex = |message: &str| {
            format!(
                "{}\n{}\n",
                json!({ "type": "error", "message": message }),
                json!({ "type": "turn.failed", "error": { "message": message } })
            )
        };
        let agy = |error: &str| {
            json!({ "event": "result", "result": { "status": "ERROR", "response": "", "error": error } })
                .to_string()
        };
        use CliFailureClass::*;
        for (preset, exit_code, stdout, class) in [
            (
                CliPreset::Claude,
                1,
                claude("Not logged in · Please run /login", "no_credential", ""),
                AuthExpired,
            ),
            (
                CliPreset::Claude,
                1,
                claude("API Error: 401 x", "", "authentication_error"),
                AuthExpired,
            ),
            (
                CliPreset::Claude,
                1,
                claude(
                    "API Error: Request rejected (429) · x",
                    "",
                    "rate_limit_error",
                ),
                QuotaLimited,
            ),
            (
                CliPreset::Claude,
                1,
                claude(
                    "You've hit your weekly limit · resets Jan 2, 6:03am (UTC)",
                    "usage_limit_reached",
                    "",
                ),
                QuotaLimited,
            ),
            (
                CliPreset::Claude,
                1,
                r#"{"is_error":true,"api_error_status":429,"result":"new wording"}"#.into(),
                QuotaLimited,
            ),
            (
                CliPreset::Claude,
                1,
                r#"{"is_error":true,"api_error_status":401,"result":"new wording"}"#.into(),
                AuthExpired,
            ),
            (
                CliPreset::Claude,
                1,
                claude("API Error: 403 x", "request_forbidden", "permission_error"),
                NonZeroExit,
            ),
            (
                CliPreset::Codex,
                1,
                codex("unexpected status 401 Unauthorized: x, url: y"),
                AuthExpired,
            ),
            (
                CliPreset::Codex,
                1,
                codex("exceeded retry limit, last status: 429 Too Many Requests."),
                QuotaLimited,
            ),
            (
                CliPreset::Codex,
                1,
                codex("You've hit your usage limit."),
                QuotaLimited,
            ),
            // Even if it used a tool of its own before that.
            (
                CliPreset::Codex,
                1,
                format!(
                    "{}\n{}",
                    json!({ "type": "item.started", "item": { "type": "tool_call" } }),
                    codex("You've hit your usage limit.")
                ),
                QuotaLimited,
            ),
            (
                CliPreset::Agy,
                1,
                agy("authentication failed or timed out"),
                AuthExpired,
            ),
            (
                CliPreset::Agy,
                3,
                agy("generating and executing: Error 401, Message: x, Status: UNAUTHENTICATED"),
                AuthExpired,
            ),
            (
                CliPreset::Agy,
                3,
                agy("RESOURCE_EXHAUSTED (code 429): Individual quota reached."),
                QuotaLimited,
            ),
            (
                CliPreset::Agy,
                3,
                agy("You have exhausted your quota on this model."),
                QuotaLimited,
            ),
            (
                CliPreset::Claude,
                1,
                claude(
                    "There's an issue with the selected model (nope-1). It may not exist or you \
                     may not have access to it. Run --model to pick a different model.",
                    "",
                    "not_found_error",
                ),
                ModelRejected,
            ),
            (
                CliPreset::Codex,
                1,
                codex(
                    r#"{"detail":"The 'gpt-6' model is not supported when using Codex with a ChatGPT account."}"#,
                ),
                ModelRejected,
            ),
            (
                CliPreset::Codex,
                1,
                codex(
                    r#"{"error":{"message":"Unsupported value: 'max' is not supported with the 'gpt-5.5' model.","param":"reasoning.effort","code":"unsupported_value"}}"#,
                ),
                ModelRejected,
            ),
            (
                CliPreset::Agy,
                1,
                agy(
                    r#"invalid model selection (--model "gemini-3.8-flash" --effort "max"): gemini-3.8-flash has no "max" effort (available: low, medium, high)"#,
                ),
                ModelRejected,
            ),
            // It can report a failed turn and still exit with 0.
            (CliPreset::Agy, 0, agy("something else"), MalformedOutput),
        ] {
            let res = interpret_output(preset, &ran(exit_code, &stdout, ""), &tools_req());
            assert_eq!(res, Err(class), "{preset:?} {stdout}");
        }
        for (stderr, class) in [
            (
                "Error: Not logged in. Run `codex login` or set CODEX_API_KEY.",
                AuthExpired,
            ),
            (
                "Error: authentication required. Run 'agy login'",
                AuthExpired,
            ),
            (
                "Error: not signed in; run 'agy login' to sign in",
                AuthExpired,
            ),
            ("usage limit exceeded", QuotaLimited),
            ("error auth 401 429 quota", NonZeroExit),
        ] {
            let res = interpret_output(CliPreset::Codex, &ran(1, "", stderr), &tools_req());
            assert_eq!(res, Err(class), "{stderr}");
        }

        // The model may write about errors without causing one.
        let chatty = r#"{"content":"not logged in, status 429, rate limit","tool_calls":[]}"#;
        assert!(interpret_output(CliPreset::Custom, &ran(0, chatty, ""), &tools_req()).is_ok());
        assert_eq!(
            interpret_output(CliPreset::Custom, &ran(1, chatty, ""), &tools_req()),
            Err(NonZeroExit)
        );
    }

    #[test]
    fn classification_precedence() {
        use CliFailureClass::*;
        let mut out = ran(1, "", "not logged in, usage limit");
        out.cancelled = true;
        out.timed_out = true;
        out.stdout_truncated = true;
        assert_eq!(classify_exit_outcome(&out, None), Some(Cancelled));
        out.cancelled = false;
        assert_eq!(classify_exit_outcome(&out, None), Some(Timeout));
        out.timed_out = false;
        assert_eq!(classify_exit_outcome(&out, None), Some(OutputTruncated));
        out.stdout_truncated = false;
        assert_eq!(classify_exit_outcome(&out, None), Some(AuthExpired));
        out.stderr = b"usage limit, invalid model selection".to_vec();
        assert_eq!(classify_exit_outcome(&out, None), Some(QuotaLimited));
        out.stderr = b"invalid model selection".to_vec();
        assert_eq!(classify_exit_outcome(&out, None), Some(ModelRejected));
        out.stderr.clear();
        assert_eq!(classify_exit_outcome(&out, None), Some(NonZeroExit));
        out.exit_code = 0;
        assert_eq!(classify_exit_outcome(&out, None), None);
        out.signal = Some(libc::SIGKILL);
        assert_eq!(classify_exit_outcome(&out, None), Some(NonZeroExit));
    }

    #[test]
    fn checks_the_envelope_strictly() {
        let call = |args: Value| json!({ "content": null, "tool_calls": [args] });
        let read = json!({ "name": "fs_read", "arguments_json": "{\"rel_path\":\"a\"}" });

        let (content, calls) = parse_inner_envelope(&call(read.clone()), &tools_req()).unwrap();
        assert_eq!(content, None);
        assert_eq!(calls[0].name, "fs_read");
        assert_eq!(calls[0].arguments, json!({ "rel_path": "a" }));

        // A custom CLI may pass an object, and its own ID is not used.
        let direct = json!({ "id": "mine", "name": "fs_read", "arguments": { "rel_path": "a" } });
        let (_, calls) = parse_inner_envelope(&call(direct), &tools_req()).unwrap();
        assert_eq!(calls[0].arguments, json!({ "rel_path": "a" }));
        assert!(calls[0].call_id.starts_with("cli_"));

        let many = |n: usize| json!({ "content": null, "tool_calls": vec![read.clone(); n] });
        assert!(parse_inner_envelope(&many(MAX_CLI_TOOL_CALLS), &tools_req()).is_some());
        for bad in [
            json!([]),
            json!({}),
            json!({ "content": "x", "tool_calls": [], "extra": 1 }),
            json!({ "content": "x", "tool_calls": null }),
            json!({ "content": 1, "tool_calls": [] }),
            json!({ "content": null, "tool_calls": [] }),
            json!({ "tool_calls": [] }),
            many(MAX_CLI_TOOL_CALLS + 1),
            call(json!("fs_read")),
            call(json!({ "arguments_json": "{}" })),
            call(json!({ "name": "fs_read" })),
            call(json!({ "name": "exec", "arguments_json": "{}" })),
            call(json!({ "name": "fs_read", "arguments_json": "[1]" })),
            call(json!({ "name": "fs_read", "arguments_json": "{" })),
            call(json!({ "name": "fs_read", "arguments_json": {} })),
            call(json!({ "name": "fs_read", "arguments_json": "{}", "arguments": {} })),
            call(json!({ "name": "fs_read", "arguments_json": "{}", "extra": 1 })),
        ] {
            assert!(parse_inner_envelope(&bad, &tools_req()).is_none(), "{bad}");
        }

        // Without tools, as in VcmCompact, only an answer will do.
        for (envelope, ok) in [
            (json!({ "content": "summary", "tool_calls": [] }), true),
            (json!({ "content": "summary" }), true),
            (json!({ "content": "", "tool_calls": [] }), false),
            (json!({ "content": null, "tool_calls": [] }), false),
            (
                json!({ "content": "summary", "tool_calls": [read.clone()] }),
                false,
            ),
        ] {
            let parsed = parse_inner_envelope(&envelope, &text_req());
            assert_eq!(parsed.is_some(), ok, "{envelope}");
        }
    }

    #[test]
    fn stdin_carries_one_request() {
        let mut req = tools_req();
        req.messages.push(InferenceMessage {
            role: MessageRole::Assistant,
            content: String::new(),
            tool_calls: Some(vec![ToolCallRequest {
                call_id: "c1".into(),
                name: "fs_read".into(),
                arguments: json!({ "rel_path": "a" }),
            }]),
            tool_call_id: None,
        });
        req.messages.push(InferenceMessage {
            role: MessageRole::Tool,
            content: "line 1\nline 2".into(),
            tool_calls: None,
            tool_call_id: Some("c1".into()),
        });
        let plain = encode_stdin(CliPreset::Claude, &req);
        let payload: Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(payload["protocol"], "aether-cli-v1");
        assert_eq!(payload["mode"], "tools");
        assert_eq!(payload["tools"][0]["name"], "fs_read");
        assert_eq!(
            payload["messages"],
            json!([
                { "role": "user", "content": "hello" },
                { "role": "assistant", "content": null, "tool_calls": [
                    { "call_id": "c1", "name": "fs_read", "arguments": { "rel_path": "a" } }
                ] },
                { "role": "tool", "content": "line 1\nline 2", "tool_call_id": "c1" },
            ])
        );

        let agy = String::from_utf8(encode_stdin(CliPreset::Agy, &req)).unwrap();
        assert_eq!(agy.matches('\n').count(), 1);
        let event: Value = serde_json::from_str(&agy).unwrap();
        assert_eq!(event["event"], "user");
        let text = event["message"]["content"][0]["text"].as_str().unwrap();
        assert_eq!(serde_json::from_str::<Value>(text).unwrap(), payload);
        // `agy` also lists its conversations in a file that `AGY_CONVERSATION_DIRS` can't cover,
        // with the first 500 bytes of each prompt. Those must not be the agent's.
        assert!(text.find("\"messages\"").unwrap() > 500);

        let compact: Value =
            serde_json::from_slice(&encode_stdin(CliPreset::Claude, &text_req())).unwrap();
        assert_eq!(compact["mode"], "text_only");
        assert_eq!(compact["tools"], json!([]));
    }

    #[test]
    fn prompts_cannot_mention_files() {
        let text = r"see @/home/aether/.claude-cfg/.credentials.json, \@x and a\\@b";
        let mut req = tools_req();
        req.tools[0].description = text.into();
        req.messages[0].content = text.into();
        req.messages.push(InferenceMessage {
            role: MessageRole::Assistant,
            content: text.into(),
            tool_calls: Some(vec![ToolCallRequest {
                call_id: "@c1".into(),
                name: "fs_read".into(),
                arguments: json!({ "@key": text }),
            }]),
            tool_call_id: None,
        });
        for preset in [
            CliPreset::Claude,
            CliPreset::Codex,
            CliPreset::Agy,
            CliPreset::Custom,
        ] {
            let stdin = String::from_utf8(encode_stdin(preset, &req)).unwrap();
            assert!(!stdin.contains('@'), "{preset:?}");
            let mut payload: Value = serde_json::from_str(&stdin).unwrap();
            if preset == CliPreset::Agy {
                let text = payload["message"]["content"][0]["text"].clone();
                let text = text.as_str().unwrap();
                assert!(!text.contains('@'), "what the CLI takes for the prompt");
                payload = serde_json::from_str(text).unwrap();
            }
            assert_eq!(payload["tools"][0]["description"], text);
            assert_eq!(payload["messages"][0]["content"], text);
            let call = &payload["messages"][1]["tool_calls"][0];
            assert_eq!(call["arguments"]["@key"], text);
        }
    }

    /// A runtime with its state and the user's home directory in `root`.
    async fn runtime_in(root: &Path) -> SandboxRuntime {
        let state_dir = root.join("state");
        let home = root.join("home");
        mkdir_0700(&state_dir);
        mkdir_0700(&home);
        let audit_db = state_dir.join("audit.db");
        let audit = tokio::task::spawn_blocking(move || AuditActor::open(audit_db))
            .await
            .unwrap()
            .unwrap();
        SandboxRuntime {
            socket_path: state_dir.join("aetherd.sock"),
            state_dir,
            real_home: Some(home),
            bwrap_bin: "/usr/bin/bwrap".into(),
            systemd_run_bin: "/usr/bin/systemd-run".into(),
            seccomp_mode: SeccompMode::Required,
            effective_cgroup_mode: CgroupMode::Disabled,
            metrics: Arc::new(Metrics::new()),
            clock: Arc::new(MonotonicClock::new(0, None)),
            audit,
            active_supervisors: Arc::default(),
        }
    }

    #[tokio::test]
    async fn invocation_per_preset() {
        let dir = tempfile::TempDir::new().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let runtime = runtime_in(&root).await;
        let home = root.join("home");
        mkdir_0700(&home.join(".claude"));
        mkdir_0700(&home.join("acct"));
        let claude_json = home.join(".claude.json");
        fs::write(&claude_json, "{}").unwrap();
        fs::set_permissions(&claude_json, fs::Permissions::from_mode(0o600)).unwrap();
        let provider = |preset, auth_home: Option<&str>, args: &[&str]| {
            let config = CliProviderConfig {
                preset,
                auth_home: auth_home.map(|d| home.join(d)),
                args: join_args(args, &[]),
                allow_unverified_tool_isolation: preset != CliPreset::Claude,
                ..custom_config()
            };
            CliInferenceProvider::new("p".into(), config, runtime.clone()).unwrap()
        };
        let invoke = |preset, auth_home, args: &[&str]| {
            provider(preset, auth_home, args).invocation(&text_req())
        };
        let mounts = |inv: &Invocation| -> Vec<(String, bool)> {
            let mount = |b: &BindMount| (b.dst.to_string_lossy().into_owned(), b.writable);
            inv.binds.iter().map(mount).collect()
        };
        let env = |inv: &Invocation, key: &str| {
            let found = inv.env.iter().find(|(k, _)| k == key);
            found.map(|(_, v)| v.clone())
        };

        let claude = invoke(CliPreset::Claude, Some("acct"), &[]);
        assert_eq!(mounts(&claude), [("/home/aether/.claude-cfg".into(), true)]);
        assert_eq!(
            env(&claude, "CLAUDE_CONFIG_DIR").as_deref(),
            Some("/home/aether/.claude-cfg")
        );
        assert_eq!(
            env(&claude, "CLAUDE_CODE_DISABLE_FILE_MENTIONS").as_deref(),
            Some("1")
        );
        assert_eq!(claude.args[..3], ["-p", "--tools", ""]);
        assert_eq!(claude.args.last().unwrap(), "--model=some-model");

        // Claude Code finds `~/.claude` by itself, and keeps one more file beside it.
        let primary = invoke(CliPreset::Claude, Some(".claude"), &[]);
        assert_eq!(
            mounts(&primary),
            [
                ("/home/aether/.claude".into(), true),
                ("/home/aether/.claude.json".into(), false)
            ]
        );
        assert_eq!(env(&primary, "CLAUDE_CONFIG_DIR"), None);

        let codex = invoke(CliPreset::Codex, Some("acct"), &[]);
        assert_eq!(mounts(&codex), [("/home/aether/.codex".into(), true)]);
        assert_eq!(
            env(&codex, "CODEX_HOME").as_deref(),
            Some("/home/aether/.codex")
        );
        assert_eq!(
            codex.args[codex.args.len() - 3..],
            ["-m", "some-model", "-"]
        );
        assert!(codex.args.contains(&CODEX_SCHEMA_PATH.to_string()));
        // Without these, the model gets a shell and the apps of the user's ChatGPT account.
        for feature in ["shell_tool", "apps", "plugins", "statsig_gates"] {
            let is_off = |pair: &[String]| pair == ["--disable", feature];
            assert!(codex.args.windows(2).any(is_off), "{feature}");
        }
        // Any other list of models brings tools that no switch takes away.
        let models_arg = format!("model_catalog_json=\"{CODEX_MODELS_PATH}\"");
        assert!(codex.args.contains(&models_arg));
        let [schema, (models_path, models)] = &codex.files[..] else {
            panic!("{:?}", codex.files);
        };
        assert_eq!(
            *schema,
            (CODEX_SCHEMA_PATH.into(), CLI_TEXT_ONLY_SCHEMA_JSON.into())
        );
        assert_eq!(models_path, Path::new(CODEX_MODELS_PATH));
        let models: Value = serde_json::from_slice(models).unwrap();
        assert_eq!(models["models"].as_array().unwrap().len(), 1);
        let model = &models["models"][0];
        assert_eq!(model["slug"], "some-model");
        assert_eq!(model["tool_mode"], "direct");
        assert_eq!(model["shell_type"], "disabled");
        assert_eq!(model["experimental_supported_tools"], json!([]));
        assert_eq!(model["default_reasoning_level"], "medium");

        let agy = invoke(CliPreset::Agy, Some("acct"), &[]);
        assert_eq!(mounts(&agy), [("/home/aether/.gemini".into(), true)]);
        // It saves every conversation there.
        for dir in ["brain", "conversations"] {
            let dir = Path::new("/home/aether/.gemini/antigravity-cli").join(dir);
            assert!(agy.masked_dirs.contains(&dir));
        }
        // It takes a value, so it would swallow the next argument.
        assert!(!agy.args.contains(&"-p".to_string()));

        let custom = invoke(CliPreset::Custom, None, &["--model", "{model}"]);
        assert_eq!(custom.args, ["--model", "some-model"]);
        assert!(custom.binds.is_empty() && custom.env.is_empty());
        let custom = invoke(CliPreset::Custom, Some("acct"), &[]);
        assert_eq!(mounts(&custom), [("/home/aether/.auth".into(), true)]);
        assert_eq!(
            env(&custom, "AETHER_CLI_AUTH_HOME").as_deref(),
            Some("/home/aether/.auth")
        );

        // A chosen effort reaches every CLI, each in its own way.
        let req = InferenceRequest {
            effort: Some(Effort::High),
            ..text_req()
        };
        for preset in [CliPreset::Claude, CliPreset::Agy] {
            let args = provider(preset, Some("acct"), &[]).invocation(&req).args;
            assert_eq!(args[args.len() - 2..], ["--effort", "high"]);
        }
        let codex = provider(CliPreset::Codex, Some("acct"), &[]).invocation(&req);
        let models: Value = serde_json::from_slice(&codex.files[1].1).unwrap();
        assert_eq!(models["models"][0]["default_reasoning_level"], "high");
        let custom = provider(CliPreset::Custom, None, &["-e", "{effort}"]).invocation(&req);
        assert_eq!(custom.args, ["-e", "high"]);
    }

    /// A turn that is aborted has no chance to cancel its token.
    #[tokio::test]
    async fn dropping_a_request_stops_its_cli() {
        let dir = tempfile::TempDir::new().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        let login = root.join("login");
        mkdir_0700(&login);
        let binary = root.join("cli");
        let script = "#!/bin/sh\n: > \"$AETHER_CLI_AUTH_HOME/started\"\nexec sleep 60\n";
        fs::write(&binary, script).unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
        let config = CliProviderConfig {
            binary,
            auth_home: Some(login.clone()),
            ..custom_config()
        };
        let runtime = runtime_in(&root).await;
        let provider = CliInferenceProvider::new("p".into(), config, runtime.clone()).unwrap();
        let provider = Arc::new(provider);
        let cancel = CancellationToken::new();
        let caller = InferenceCaller {
            agent_id: AgentId::new(),
            actor_uid: 0,
            is_goldfish: false,
        };

        let started = async {
            while !login.join("started").exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            res = provider.complete(text_req(), &cancel, caller) => panic!("{:?}", res.err()),
            () = started => {}
        }
        assert!(!cancel.is_cancelled());
        tokio::time::timeout(Duration::from_secs(30), runtime.active_supervisors.drain())
            .await
            .expect("the CLI has been stopped");
    }

    #[tokio::test]
    async fn no_supervisor_starts_after_the_drain() {
        let supervisors = ActiveSupervisors::default();
        let (tx, rx) = oneshot::channel();
        supervisors.spawn(async move {
            tokio::task::yield_now().await;
            let _ = tx.send(());
        });
        supervisors.drain().await;
        assert_eq!(rx.await, Ok(()), "the drain waits for running tasks");

        let (tx, rx) = oneshot::channel();
        supervisors.spawn(async move {
            let _ = tx.send(());
        });
        assert!(rx.await.is_err(), "a late task is dropped");
    }

    #[test]
    fn auth_home_validation_rejects_overlap_and_insecure_dirs() {
        let dir = tempfile::TempDir::new().unwrap();
        let state_dir = dir.path().join("state");
        let sock = state_dir.join("aetherd.sock");
        let home = dir.path().join("home");
        let claude_dir = home.join(".claude");
        for d in [&state_dir, &home, &claude_dir] {
            mkdir_0700(d);
        }
        let check = |path: &Path| match validate_auth_home(path, &state_dir, &sock, Some(&home)) {
            Ok(_) => "ok".to_string(),
            Err(e) => e.to_string(),
        };
        assert_eq!(check(&claude_dir), "ok");

        let inside_state = state_dir.join("auth");
        mkdir_0700(&inside_state);
        let link = dir.path().join("link_auth");
        std::os::unix::fs::symlink(&claude_dir, &link).unwrap();
        for (path, reason) in [
            (state_dir.as_path(), "overlap state_dir"),
            (&inside_state, "overlap state_dir"),
            (&home, "equal $HOME"),
            (&link, "non-symlink"),
            (Path::new("relative"), "absolute"),
            // Not owned by this user, which is checked before the list of forbidden places.
            (Path::new("/tmp"), "ownership"),
        ] {
            let res = check(path);
            assert!(res.contains(reason), "{}: {res}", path.display());
        }
        fs::set_permissions(&claude_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(check(&claude_dir).contains("mode"));
    }
}
