use std::collections::BTreeMap;
use std::fmt;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::Effort;

/// Maximum accepted size of `config.json` (256 KiB).
pub const MAX_CONFIG_FILE_BYTES: usize = 256 * 1024;
/// Maximum accepted size of a strict `KEY=VALUE` `env` file (64 KiB).
pub const MAX_ENV_FILE_BYTES: usize = 64 * 1024;
/// Maximum number of configured provider profiles in `FileConfig.providers`.
pub const MAX_PROVIDERS: usize = 16;
/// Maximum byte length of a provider profile name.
pub const MAX_PROVIDER_NAME_LEN: usize = 64;
/// Maximum byte length of a model identifier.
pub const MAX_MODEL_NAME_LEN: usize = 128;

/// Default CLI run timeout in milliseconds.
pub const DEFAULT_CLI_TIMEOUT_MS: u64 = 120_000;
/// Default maximum wait for the `auth_home` lock in milliseconds.
pub const DEFAULT_CLI_LOCK_TIMEOUT_MS: u64 = 120_000;
/// Maximum allowed CLI run or lock timeout in milliseconds.
pub const MAX_CLI_TIMEOUT_MS: u64 = 600_000;
/// Default CLI stdout capture cap in bytes (1 MiB).
pub const DEFAULT_CLI_MAX_OUTPUT_BYTES: usize = 1_048_576;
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

/// Exact banned env-file keys (in addition to `LD_*` and `XDG_*` prefixes).
const DENIED_ENV_KEYS: &[&str] = &[
    "PATH",
    "IFS",
    "ENV",
    "BASH_ENV",
    "SHELL",
    "HOME",
    "USER",
    "AETHER_CONFIG",
    "AETHER_STATE_DIR",
    "AETHER_SOCKET",
    "AETHER_AUDIT_HMAC_KEY",
    "AETHER_ENV_FILE",
];

/// System roots forbidden from overlapping any CLI profile `auth_home`.
const SYSTEM_ROOTS: &[&str] = &[
    "/etc", "/var", "/usr", "/bin", "/lib", "/lib64", "/proc", "/sys", "/dev",
];

/// Logging output format for `aetherd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Pretty,
    Json,
}

impl LogFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pretty => "pretty",
            Self::Json => "json",
        }
    }
}

impl std::str::FromStr for LogFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pretty" => Ok(Self::Pretty),
            "json" => Ok(Self::Json),
            other => Err(format!(
                "invalid log format '{other}' (expected 'pretty' or 'json')"
            )),
        }
    }
}

/// Optional sandbox cgroup resource limits in `FileConfig`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimitsFile {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_pids: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_max_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_quota_percent: Option<u32>,
}

/// Supported vendor CLI presets for `kind: "cli"` provider profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CliPreset {
    Claude,
    Codex,
    Agy,
    Custom,
}

impl CliPreset {
    /// Parses a preset string from configuration or CLI arguments.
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

    /// The levels of effort that this preset recognizes. For `Custom`, pass `args` so
    /// `{effort}` placeholder presence can be checked.
    pub fn efforts(self, args: &[String]) -> &'static [Effort] {
        use Effort::{High, Low, Max, Medium, Off, Xhigh};
        match self {
            Self::Claude => &[Low, Medium, High, Xhigh, Max],
            Self::Codex => &Effort::ALL,
            Self::Agy => &[Off, Low, Medium, High, Xhigh, Max],
            Self::Custom if args.iter().any(|arg| arg == "{effort}") => &Effort::ALL,
            Self::Custom => &[],
        }
    }
}

impl std::fmt::Display for CliPreset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for CliPreset {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Configuration for a subscription-backed `kind: "cli"` provider profile.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CliProfileConfig {
    pub preset: String, // "claude" | "codex" | "agy" | "custom"
    pub binary: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_home: Option<PathBuf>, // required for claude|codex|agy
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>, // allowed for custom only
    /// Must be `true` for `codex`, `agy` and `custom`. Only `codex` has that as its default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_unverified_tool_isolation: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lock_timeout_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_output_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_max_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tasks_max: Option<u32>,
}

impl fmt::Debug for CliProfileConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CliProfileConfig")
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

/// One named provider profile inside `FileConfig.providers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderProfileConfig {
    pub kind: String, // "deterministic" | "openai" | "cassette" | "cli"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    pub default_model: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_effort: Option<Effort>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub model_aliases: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cassette_dir: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cassette_mode: Option<String>, // "record" | "replay"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cli: Option<CliProfileConfig>,
}

/// JSON configuration file shared by `aetherd` and `aether-cli`.
/// Intentionally omits `llm_api_key` and `allow_loopback_net_for_tests`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket_path: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cassette_dir: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cassette_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_concurrent_turns: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bwrap_bin: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub systemd_run_bin: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seccomp_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource_limits: Option<ResourceLimitsFile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_hmac_key_path: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_format: Option<LogFormat>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub llm_base_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub llm_model: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub llm_effort: Option<Effort>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub providers: Option<BTreeMap<String, ProviderProfileConfig>>,
}

/// Validates an environment variable name referenced by `api_key_env` against
/// `[A-Z_][A-Z0-9_]{0,63}`.
pub fn validate_api_key_env_name(name: &str) -> Result<(), String> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(format!(
            "api_key_env '{name}' must be 1..=64 bytes matching [A-Z_][A-Z0-9_]{{0,63}}"
        ));
    }
    let first_ok = bytes[0].is_ascii_uppercase() || bytes[0] == b'_';
    let rest_ok = bytes[1..]
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_');
    if !first_ok || !rest_ok {
        return Err(format!(
            "api_key_env '{name}' must match [A-Z_][A-Z0-9_]{{0,63}}"
        ));
    }
    Ok(())
}

/// Validates a provider profile name against `[A-Za-z0-9._-]{1,64}`.
pub fn validate_provider_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > MAX_PROVIDER_NAME_LEN {
        return Err(format!(
            "provider name must be 1..={MAX_PROVIDER_NAME_LEN} bytes, got {}",
            name.len()
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "provider name '{name}' contains invalid characters (allowed: [A-Za-z0-9._-])"
        ));
    }
    Ok(())
}

/// Validates an inference model identifier: `1..=128` ASCII bytes matching
/// `[A-Za-z0-9._:/-]`, not starting with `-`.
pub fn validate_model_name(model: &str) -> Result<(), String> {
    if model.is_empty() || model.len() > MAX_MODEL_NAME_LEN {
        return Err(format!("model name must be 1..={MAX_MODEL_NAME_LEN} bytes"));
    }
    if model.starts_with('-') {
        return Err(format!("model name must not start with '-': '{model}'"));
    }
    if !model
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
    {
        return Err(format!("model name contains invalid characters: '{model}'"));
    }
    Ok(())
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

fn has_bad_path_component(p: &Path) -> bool {
    p.as_os_str().is_empty()
        || !p.is_absolute()
        || p.components().any(|c| matches!(c, Component::ParentDir))
        || p.to_str().is_some_and(|s| s.contains('\0'))
}

/// Validates a CLI profile `auth_home` path with exact-path bans (`/`, `$HOME`, `/tmp`)
/// separated from prefix-overlap bans (`state_dir`, `config_dir`, `env_path`, system roots,
/// and other profiles' `auth_home` paths).
pub fn validate_auth_home_paths(
    auth_home: &Path,
    state_dir: &Path,
    config_dir: &Path,
    env_path: &Path,
    real_home: Option<&Path>,
    other_auth_homes: &[PathBuf],
) -> Result<(), String> {
    if has_bad_path_component(auth_home) {
        return Err(
            "auth_home must be an absolute path without '..' or NUL components".to_string(),
        );
    }
    if auth_home == Path::new("/") {
        return Err("auth_home must not be '/'".to_string());
    }
    if auth_home == Path::new("/tmp") {
        return Err("auth_home must not be '/tmp'".to_string());
    }
    if let Some(home) = real_home {
        if !home.as_os_str().is_empty() && auth_home == home {
            return Err("auth_home must not be $HOME".to_string());
        }
    }
    if paths_overlap(auth_home, state_dir) {
        return Err("auth_home must not overlap state_dir".to_string());
    }
    if paths_overlap(auth_home, config_dir) {
        return Err("auth_home must not overlap config directory".to_string());
    }
    if paths_overlap(auth_home, env_path) {
        return Err("auth_home must not overlap env file path".to_string());
    }
    for root in SYSTEM_ROOTS {
        if paths_overlap(auth_home, Path::new(root)) {
            return Err(format!(
                "auth_home must not overlap system directory '{root}'"
            ));
        }
    }
    for other in other_auth_homes {
        if !other.as_os_str().is_empty() && paths_overlap(auth_home, other) {
            return Err("auth_home must not overlap another profile's auth_home".to_string());
        }
    }
    Ok(())
}

fn check_range<T: PartialOrd + fmt::Display>(
    field: &str,
    value: T,
    min: T,
    max: T,
) -> Result<(), String> {
    if value >= min && value <= max {
        Ok(())
    } else {
        Err(format!("{field} {value} must be in {min}..={max}"))
    }
}

fn validate_cli_profile_config(
    profile_name: &str,
    raw: &CliProfileConfig,
) -> Result<(CliPreset, &'static [Effort]), String> {
    let preset =
        CliPreset::parse(&raw.preset).map_err(|e| format!("cli provider '{profile_name}': {e}"))?;
    if !raw.binary.is_absolute() {
        return Err(format!(
            "cli provider '{profile_name}' binary must be an absolute path"
        ));
    }
    let preset_str = preset.as_str();
    if preset == CliPreset::Custom {
        for arg in &raw.args {
            if arg.contains('\0') {
                return Err(format!(
                    "cli provider '{profile_name}' args must not contain NUL bytes"
                ));
            }
            let misplaced = |name| arg.contains(name) && arg != name;
            if arg.contains("{schema_file}") || misplaced("{model}") || misplaced("{effort}") {
                return Err(format!(
                    "cli provider '{profile_name}' args support only the placeholders '{{model}}' \
                     and '{{effort}}', each as an argument of its own"
                ));
            }
        }
    } else {
        if raw.auth_home.is_none() {
            return Err(format!(
                "cli provider '{profile_name}' preset '{preset_str}' requires auth_home"
            ));
        }
        if !raw.args.is_empty() {
            return Err(format!(
                "cli provider '{profile_name}' preset '{preset_str}' forbids custom args"
            ));
        }
    }

    if preset == CliPreset::Claude && raw.allow_unverified_tool_isolation == Some(true) {
        return Err(format!(
            "cli provider '{profile_name}' preset 'claude' forbids allow_unverified_tool_isolation: true"
        ));
    }
    let eff_unverified = raw
        .allow_unverified_tool_isolation
        .unwrap_or(preset == CliPreset::Codex);
    if preset.requires_unverified_isolation() && !eff_unverified {
        return Err(format!(
            "cli provider '{profile_name}' preset '{preset_str}' requires allow_unverified_tool_isolation: true"
        ));
    }

    if let Some(v) = raw.timeout_ms {
        check_range("timeout_ms", v, 1, MAX_CLI_TIMEOUT_MS)
            .map_err(|e| format!("cli provider '{profile_name}' {e}"))?;
    }
    if let Some(v) = raw.lock_timeout_ms {
        check_range("lock_timeout_ms", v, 1, MAX_CLI_TIMEOUT_MS)
            .map_err(|e| format!("cli provider '{profile_name}' {e}"))?;
    }
    if let Some(v) = raw.max_output_bytes {
        check_range("max_output_bytes", v, 1, MAX_CLI_OUTPUT_BYTES)
            .map_err(|e| format!("cli provider '{profile_name}' {e}"))?;
    }
    if let Some(v) = raw.memory_max_bytes {
        check_range(
            "memory_max_bytes",
            v,
            MIN_CLI_MEMORY_MAX_BYTES,
            MAX_CLI_MEMORY_MAX_BYTES,
        )
        .map_err(|e| format!("cli provider '{profile_name}' {e}"))?;
    }
    if let Some(v) = raw.tasks_max {
        check_range("tasks_max", v, MIN_CLI_TASKS_MAX, MAX_CLI_TASKS_MAX)
            .map_err(|e| format!("cli provider '{profile_name}' {e}"))?;
    }
    Ok((preset, preset.efforts(&raw.args)))
}

fn claim_model(
    profile_name: &str,
    model: &str,
    model_to_profile: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    if let Some(existing) = model_to_profile.get(model) {
        if existing != profile_name {
            return Err(format!(
                "model '{model}' is claimed by both provider '{existing}' and '{profile_name}'"
            ));
        }
    } else {
        model_to_profile.insert(model.to_string(), profile_name.to_string());
    }
    Ok(())
}

fn join_efforts(efforts: &[Effort]) -> String {
    let names: Vec<&str> = efforts.iter().map(|e| e.as_str()).collect();
    names.join(", ")
}

/// Validates all structural rules of a [`FileConfig`] without touching the filesystem
/// or looking up environment variables. Shared identically by `aetherd` and `aether-cli`.
pub fn validate_file_config_structure(cfg: &FileConfig) -> Result<(), String> {
    if let Some(model) = cfg.llm_model.as_deref() {
        validate_model_name(model)?;
    }
    let Some(raw_profiles) = cfg.providers.as_ref().filter(|m| !m.is_empty()) else {
        if let Some(d) = cfg
            .default_provider
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            return Err(format!(
                "default_provider '{d}' does not match any configured profile"
            ));
        }
        return Ok(());
    };

    if raw_profiles.len() > MAX_PROVIDERS {
        return Err(format!(
            "provider registry supports at most {MAX_PROVIDERS} profiles, got {}",
            raw_profiles.len()
        ));
    }

    let default_provider = match cfg.default_provider.as_deref() {
        Some(d) if !d.trim().is_empty() => d.to_string(),
        _ if raw_profiles.len() == 1 => raw_profiles.keys().next().unwrap().clone(),
        _ => {
            return Err(
                "default_provider is required when 2 or more providers are configured".to_string(),
            );
        }
    };

    let mut model_to_profile: BTreeMap<String, String> = BTreeMap::new();
    for (name, p) in raw_profiles {
        validate_provider_name(name)?;
        validate_model_name(&p.default_model).map_err(|e| {
            format!(
                "provider '{name}' has invalid default_model '{}': {e}",
                p.default_model
            )
        })?;
        claim_model(name, &p.default_model, &mut model_to_profile)?;
        for m in &p.models {
            validate_model_name(m)
                .map_err(|e| format!("provider '{name}' has invalid model '{m}': {e}"))?;
            claim_model(name, m, &mut model_to_profile)?;
        }
        for (alias, target) in &p.model_aliases {
            validate_model_name(alias).map_err(|e| {
                format!("provider '{name}' has invalid model_aliases key '{alias}': {e}")
            })?;
            validate_model_name(target).map_err(|e| {
                format!(
                    "provider '{name}' has invalid model_aliases target '{target}' for '{alias}': {e}"
                )
            })?;
            claim_model(name, alias, &mut model_to_profile)?;
        }

        let kind = p.kind.trim().to_ascii_lowercase();
        let (efforts, custom_with_effort) = match kind.as_str() {
            "deterministic" => {
                if p.base_url.is_some()
                    || p.api_key_env.is_some()
                    || p.cassette_dir.is_some()
                    || p.cassette_mode.is_some()
                    || p.cli.is_some()
                {
                    return Err(format!(
                        "deterministic provider '{name}' forbids base_url, api_key_env, cassette_dir, cassette_mode, and cli"
                    ));
                }
                (&Effort::ALL[..], false)
            }
            "openai" => {
                if p.cassette_dir.is_some() || p.cassette_mode.is_some() || p.cli.is_some() {
                    return Err(format!(
                        "openai provider '{name}' forbids cassette_dir, cassette_mode, and cli"
                    ));
                }
                if p.base_url.as_deref().is_none_or(|s| s.trim().is_empty()) {
                    return Err(format!(
                        "openai provider '{name}' requires non-empty base_url"
                    ));
                }
                if let Some(var) = p.api_key_env.as_deref() {
                    validate_api_key_env_name(var)?;
                }
                (&Effort::ALL[..], false)
            }
            "cassette" => {
                if p.cli.is_some() {
                    return Err(format!(
                        "cassette provider '{name}' forbids cli wrapping in v5.0"
                    ));
                }
                if let Some(mode) = p.cassette_mode.as_deref() {
                    match mode.trim().to_ascii_lowercase().as_str() {
                        "record" | "replay" => {}
                        other => {
                            return Err(format!(
                                "provider '{name}' has invalid cassette_mode '{other}' (expected 'record' or 'replay')"
                            ));
                        }
                    }
                }
                match p.base_url.as_deref() {
                    Some(raw_url) => {
                        if raw_url.trim().is_empty() {
                            return Err(format!(
                                "cassette provider '{name}' base_url cannot be empty"
                            ));
                        }
                        if let Some(var) = p.api_key_env.as_deref() {
                            validate_api_key_env_name(var)?;
                        }
                    }
                    None => {
                        if p.api_key_env.is_some() {
                            return Err(format!(
                                "cassette provider '{name}' forbids api_key_env when base_url is unset"
                            ));
                        }
                    }
                }
                (&Effort::ALL[..], false)
            }
            "cli" => {
                if p.base_url.is_some()
                    || p.api_key_env.is_some()
                    || p.cassette_dir.is_some()
                    || p.cassette_mode.is_some()
                {
                    return Err(format!(
                        "cli provider '{name}' forbids base_url, api_key_env, cassette_dir, and cassette_mode"
                    ));
                }
                let cli_cfg = p
                    .cli
                    .as_ref()
                    .ok_or_else(|| format!("cli provider '{name}' requires 'cli' config object"))?;
                let (preset, efforts) = validate_cli_profile_config(name, cli_cfg)?;
                (efforts, preset == CliPreset::Custom && !efforts.is_empty())
            }
            other => {
                return Err(format!(
                    "provider '{name}' has unsupported kind '{other}' (expected 'deterministic', 'openai', 'cassette', or 'cli')"
                ));
            }
        };

        match p.default_effort {
            Some(effort) if !efforts.contains(&effort) => {
                return Err(format!(
                    "provider '{name}' can't have default_effort '{effort}' (it knows: {})",
                    join_efforts(efforts)
                ));
            }
            None if custom_with_effort => {
                return Err(format!(
                    "cli provider '{name}' needs a default_effort to put in place of '{{effort}}'"
                ));
            }
            _ => {}
        }
    }

    if !raw_profiles.contains_key(&default_provider) {
        return Err(format!(
            "default_provider '{default_provider}' does not match any configured profile"
        ));
    }

    for (name, p) in raw_profiles {
        if let Some(fb_model) = &p.fallback_model {
            let Some(fb_name) = &p.fallback_provider else {
                return Err(format!(
                    "provider '{name}' sets fallback_model '{fb_model}' without fallback_provider"
                ));
            };
            validate_model_name(fb_model).map_err(|e| {
                format!("provider '{name}' has invalid fallback_model '{fb_model}': {e}")
            })?;
            if let Some(owner) = model_to_profile.get(fb_model) {
                if owner != fb_name {
                    return Err(format!(
                        "provider '{name}' fallback_model '{fb_model}' is claimed by '{owner}', not fallback_provider '{fb_name}'"
                    ));
                }
            }
        }
        if let Some(fb_name) = &p.fallback_provider {
            if fb_name == name {
                return Err(format!(
                    "provider '{name}' cannot configure itself as fallback_provider"
                ));
            }
            if !raw_profiles.contains_key(fb_name) {
                return Err(format!(
                    "provider '{name}' fallback_provider '{fb_name}' does not exist"
                ));
            }
        }
    }

    Ok(())
}

/// Checks whether an environment variable key is forbidden in an AetherOS `env` file.
pub fn is_denied_env_key(key: &str) -> bool {
    key.starts_with("LD_") || key.starts_with("XDG_") || DENIED_ENV_KEYS.contains(&key)
}

/// Strictly parses a `KEY=VALUE` `env` file without shell evaluation or `$` expansion.
///
/// - Ignores blank lines and `#` comment lines.
/// - Splits each entry on the first `=`.
/// - Validates each key with [`validate_api_key_env_name`] and rejects dangerous
///   loader/shell/daemon-control keys (`LD_*`, `XDG_*`, `PATH`, `IFS`, `ENV`,
///   `BASH_ENV`, `SHELL`, `HOME`, `USER`, `AETHER_CONFIG`, `AETHER_STATE_DIR`,
///   `AETHER_SOCKET`, `AETHER_AUDIT_HMAC_KEY`, `AETHER_ENV_FILE`).
/// - Strips a single matching outer `'...'` or `"..."` pair without escaping or expansion.
/// - Rejects NUL, CR, or LF inside values and rejects unmatched quotes.
pub fn parse_env_file(contents: &str) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for (idx, raw_line) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((raw_key, raw_val)) = raw_line.split_once('=') else {
            return Err(format!("env file line {line_no}: expected KEY=VALUE"));
        };
        let key = raw_key.trim();
        validate_api_key_env_name(key).map_err(|e| format!("env file line {line_no}: {e}"))?;
        if is_denied_env_key(key) {
            return Err(format!(
                "env file line {line_no}: key '{key}' is forbidden in env files"
            ));
        }
        let val = if let Some(first) = raw_val.as_bytes().first().copied() {
            if first == b'\'' || first == b'"' {
                let q = first as char;
                if raw_val.len() < 2 || raw_val.as_bytes().last().copied() != Some(first) {
                    return Err(format!(
                        "env file line {line_no}: unmatched quote {q} in value for '{key}'"
                    ));
                }
                &raw_val[1..raw_val.len() - 1]
            } else {
                raw_val
            }
        } else {
            raw_val
        };
        if val.contains('\0') || val.contains('\r') || val.contains('\n') {
            return Err(format!(
                "env file line {line_no}: value for '{key}' contains forbidden control character"
            ));
        }
        map.insert(key.to_string(), val.to_string());
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_preset_parse_and_efforts() {
        assert_eq!(CliPreset::parse("Claude").unwrap(), CliPreset::Claude);
        assert_eq!(CliPreset::parse("codex").unwrap(), CliPreset::Codex);
        assert_eq!(CliPreset::parse("AGY").unwrap(), CliPreset::Agy);
        assert_eq!(CliPreset::parse("custom").unwrap(), CliPreset::Custom);
        assert!(CliPreset::parse("grok").is_err());

        assert!(!CliPreset::Claude.requires_unverified_isolation());
        assert!(CliPreset::Codex.requires_unverified_isolation());
        assert!(CliPreset::Agy.requires_unverified_isolation());
        assert!(CliPreset::Custom.requires_unverified_isolation());

        assert!(!CliPreset::Claude.efforts(&[]).contains(&Effort::Off));
        assert!(!CliPreset::Claude.efforts(&[]).contains(&Effort::Minimal));
        assert!(CliPreset::Claude.efforts(&[]).contains(&Effort::High));
        assert_eq!(CliPreset::Codex.efforts(&[]), &Effort::ALL);
        assert!(CliPreset::Agy.efforts(&[]).contains(&Effort::Off));
        assert!(!CliPreset::Agy.efforts(&[]).contains(&Effort::Minimal));
        assert!(CliPreset::Custom.efforts(&[]).is_empty());
        assert_eq!(
            CliPreset::Custom.efforts(&["--effort".into(), "{effort}".into()]),
            &Effort::ALL
        );
    }

    #[test]
    fn validate_names_and_cli_debug_redaction() {
        for ok in ["A", "_", "OPENAI_API_KEY", "_KEY_1"] {
            assert!(validate_api_key_env_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "1KEY", "lower", "BAD-KEY", &"A".repeat(65)] {
            assert!(validate_api_key_env_name(bad).is_err(), "{bad}");
        }
        for ok in ["a", "my-prof.1_2"] {
            assert!(validate_provider_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "bad/name", "bad space", &"x".repeat(65)] {
            assert!(validate_provider_name(bad).is_err(), "{bad}");
        }
        for ok in ["gpt-4o-mini", "anthropic/claude-sonnet-4", "m:v1_2.3"] {
            assert!(validate_model_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "-dash", "bad space", &"m".repeat(129)] {
            assert!(validate_model_name(bad).is_err(), "{bad}");
        }

        let cli = CliProfileConfig {
            preset: "claude".into(),
            binary: PathBuf::from("/usr/bin/claude"),
            auth_home: Some(PathBuf::from("/home/u/.claude-work")),
            args: vec!["--secret-flag".into()],
            allow_unverified_tool_isolation: None,
            timeout_ms: None,
            lock_timeout_ms: None,
            max_output_bytes: None,
            memory_max_bytes: None,
            tasks_max: None,
        };
        let dbg = format!("{cli:?}");
        assert!(!dbg.contains(".claude-work"), "{dbg}");
        assert!(!dbg.contains("--secret-flag"), "{dbg}");
        assert!(dbg.contains("[REDACTED]"), "{dbg}");
    }

    #[test]
    fn validate_auth_home_exact_and_prefix_bans() {
        let state = Path::new("/home/u/.local/state/aetheros");
        let cfg_dir = Path::new("/home/u/.config/aetheros");
        let env_file = Path::new("/home/u/.config/aetheros/env");
        let home = Path::new("/home/u");
        let other = vec![PathBuf::from("/home/u/.local/share/aetheros/logins/p1")];

        // Valid dedicated subdir.
        assert!(validate_auth_home_paths(
            Path::new("/home/u/.local/share/aetheros/logins/p2"),
            state,
            cfg_dir,
            env_file,
            Some(home),
            &other,
        )
        .is_ok());

        // Valid subdir under /tmp (exact /tmp banned, subdir allowed).
        assert!(validate_auth_home_paths(
            Path::new("/tmp/aether-test-login-1"),
            state,
            cfg_dir,
            env_file,
            Some(home),
            &other,
        )
        .is_ok());

        // Exact-path bans.
        for bad in ["/", "/tmp", "/home/u"] {
            assert!(
                validate_auth_home_paths(
                    Path::new(bad),
                    state,
                    cfg_dir,
                    env_file,
                    Some(home),
                    &other,
                )
                .is_err(),
                "expected exact ban for {bad}"
            );
        }

        // Prefix-overlap bans and relative/parent-dir paths.
        for bad in [
            "relative/path",
            "/home/u/a/../b",
            "/home/u/.local/state/aetheros",
            "/home/u/.local/state/aetheros/sub",
            "/home/u/.local/state",
            "/home/u/.config/aetheros",
            "/home/u/.config/aetheros/env",
            "/home/u/.config/aetheros/env/sub",
            "/home/u/.local/share/aetheros/logins/p1",
            "/home/u/.local/share/aetheros/logins/p1/sub",
            "/home/u/.local/share/aetheros/logins",
            "/etc/aether",
            "/var/lib/aether",
            "/usr/local/aether",
            "/bin/aether",
            "/lib/aether",
            "/lib64/aether",
            "/proc/1",
            "/sys/fs",
            "/dev/shm",
        ] {
            assert!(
                validate_auth_home_paths(
                    Path::new(bad),
                    state,
                    cfg_dir,
                    env_file,
                    Some(home),
                    &other,
                )
                .is_err(),
                "expected overlap/path rejection for {bad}"
            );
        }
    }

    #[test]
    fn validate_file_config_structure_rules() {
        // Empty config is valid (single-provider Auto mode).
        assert!(validate_file_config_structure(&FileConfig::default()).is_ok());

        // default_provider without providers is rejected.
        let orphan_default = FileConfig {
            default_provider: Some("ghost".into()),
            ..FileConfig::default()
        };
        assert!(validate_file_config_structure(&orphan_default).is_err());

        // Claude forbids allow_unverified_tool_isolation: true.
        let claude_unv: FileConfig = serde_json::from_str(
            r#"{
                "providers": {
                    "c": {
                        "kind": "cli",
                        "default_model": "sonnet",
                        "cli": {
                            "preset": "claude",
                            "binary": "/usr/bin/claude",
                            "auth_home": "/home/u/logins/c",
                            "allow_unverified_tool_isolation": true
                        }
                    }
                }
            }"#,
        )
        .unwrap();
        assert!(validate_file_config_structure(&claude_unv).is_err());

        // Claude rejects minimal effort.
        let claude_min: FileConfig = serde_json::from_str(
            r#"{
                "providers": {
                    "c": {
                        "kind": "cli",
                        "default_model": "sonnet",
                        "default_effort": "minimal",
                        "cli": {
                            "preset": "claude",
                            "binary": "/usr/bin/claude",
                            "auth_home": "/home/u/logins/c"
                        }
                    }
                }
            }"#,
        )
        .unwrap();
        assert!(validate_file_config_structure(&claude_min).is_err());

        // Agy requires explicit true.
        let agy_missing: FileConfig = serde_json::from_str(
            r#"{
                "providers": {
                    "a": {
                        "kind": "cli",
                        "default_model": "agy-1",
                        "cli": {
                            "preset": "agy",
                            "binary": "/usr/bin/agy",
                            "auth_home": "/home/u/logins/a/.gemini"
                        }
                    }
                }
            }"#,
        )
        .unwrap();
        assert!(validate_file_config_structure(&agy_missing).is_err());

        // Custom with {effort} requires default_effort; without {effort} forbids default_effort.
        let custom_needs_effort: FileConfig = serde_json::from_str(
            r#"{
                "providers": {
                    "u": {
                        "kind": "cli",
                        "default_model": "m1",
                        "cli": {
                            "preset": "custom",
                            "binary": "/usr/bin/mycli",
                            "args": ["--effort", "{effort}"],
                            "allow_unverified_tool_isolation": true
                        }
                    }
                }
            }"#,
        )
        .unwrap();
        assert!(validate_file_config_structure(&custom_needs_effort).is_err());

        // Model uniqueness across profiles.
        let dup_model: FileConfig = serde_json::from_str(
            r#"{
                "default_provider": "a",
                "providers": {
                    "a": { "kind": "deterministic", "default_model": "shared" },
                    "b": { "kind": "deterministic", "default_model": "shared" }
                }
            }"#,
        )
        .unwrap();
        assert!(validate_file_config_structure(&dup_model).is_err());

        // Fallback validation: self, missing, model without provider, wrong owner.
        for bad in [
            r#"{"default_provider":"a","providers":{"a":{"kind":"deterministic","default_model":"m1","fallback_provider":"a"}}}"#,
            r#"{"default_provider":"a","providers":{"a":{"kind":"deterministic","default_model":"m1","fallback_provider":"missing"}}}"#,
            r#"{"default_provider":"a","providers":{"a":{"kind":"deterministic","default_model":"m1","fallback_model":"m2"}}}"#,
            r#"{"default_provider":"a","providers":{"a":{"kind":"deterministic","default_model":"m1","fallback_provider":"b","fallback_model":"m3"},"b":{"kind":"deterministic","default_model":"m2"},"c":{"kind":"deterministic","default_model":"m3"}}}"#,
        ] {
            let cfg: FileConfig = serde_json::from_str(bad).unwrap();
            assert!(
                validate_file_config_structure(&cfg).is_err(),
                "expected error for {bad}"
            );
        }

        // > 16 providers rejected.
        let mut many = BTreeMap::new();
        for i in 0..=MAX_PROVIDERS {
            many.insert(
                format!("p{i}"),
                ProviderProfileConfig {
                    kind: "deterministic".into(),
                    base_url: None,
                    api_key_env: None,
                    default_model: format!("m{i}"),
                    default_effort: None,
                    models: vec![],
                    model_aliases: BTreeMap::new(),
                    cassette_dir: None,
                    cassette_mode: None,
                    fallback_provider: None,
                    fallback_model: None,
                    cli: None,
                },
            );
        }
        let over = FileConfig {
            default_provider: Some("p0".into()),
            providers: Some(many),
            ..FileConfig::default()
        };
        assert!(validate_file_config_structure(&over).is_err());
    }

    #[test]
    fn parse_env_file_strict_and_denylist() {
        let parsed = parse_env_file(
            "# comment\n\nOPENAI_API_KEY=sk-test=123\nQUOTED='val $NO_EXPAND'\nDQUOTED=\"hello world\"\nEMPTY=\n",
        )
        .unwrap();
        assert_eq!(parsed["OPENAI_API_KEY"], "sk-test=123");
        assert_eq!(parsed["QUOTED"], "val $NO_EXPAND");
        assert_eq!(parsed["DQUOTED"], "hello world");
        assert_eq!(parsed["EMPTY"], "");

        for bad_key in [
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "PATH",
            "IFS",
            "ENV",
            "BASH_ENV",
            "SHELL",
            "HOME",
            "USER",
            "AETHER_CONFIG",
            "AETHER_STATE_DIR",
            "AETHER_SOCKET",
            "AETHER_AUDIT_HMAC_KEY",
            "AETHER_ENV_FILE",
        ] {
            let text = format!("{bad_key}=evil\n");
            assert!(
                parse_env_file(&text).is_err(),
                "expected denylist rejection for {bad_key}"
            );
        }

        for bad_line in [
            "NO_EQUALS",
            "lower=val",
            "KEY='unterminated",
            "KEY=\"mismatch'",
            "KEY=has\0nul",
        ] {
            assert!(
                parse_env_file(bad_line).is_err(),
                "expected rejection for {bad_line:?}"
            );
        }
    }
}
