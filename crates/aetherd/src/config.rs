use std::collections::BTreeMap;
use std::ffi::CString;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use aether_kernel::infer::CassetteMode;
use aether_proto::Effort;
use serde::Deserialize;
use tracing::{Event, Subscriber};
use tracing_subscriber::fmt::format::{FormatEvent, FormatFields, Writer};
use tracing_subscriber::fmt::FmtContext;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Pretty,
    Json,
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

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimitsFile {
    pub max_pids: Option<u32>,
    pub memory_max_bytes: Option<u64>,
    pub cpu_quota_percent: Option<u32>,
}

/// One named provider profile inside `FileConfig.providers` (AetherOS v5.0).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderProfileConfig {
    pub kind: String, // "deterministic" | "openai" | "cassette" | "cli"
    pub base_url: Option<String>,
    pub api_key_env: Option<String>,
    pub default_model: String,
    pub default_effort: Option<Effort>,
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default)]
    pub model_aliases: BTreeMap<String, String>,
    pub cassette_dir: Option<PathBuf>,
    pub cassette_mode: Option<String>, // "record" | "replay"
    pub fallback_provider: Option<String>,
    pub fallback_model: Option<String>,
    pub cli: Option<CliProfileConfig>,
}

/// Configuration for a subscription-backed `kind: "cli"` provider profile.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CliProfileConfig {
    pub preset: String, // "claude" | "codex" | "agy" | "custom"
    pub binary: PathBuf,
    pub auth_home: Option<PathBuf>, // required for claude|codex|agy
    #[serde(default)]
    pub args: Vec<String>, // allowed for custom only
    /// Must be `true` for `codex`, `agy` and `custom`. Only `codex` has that as its default.
    pub allow_unverified_tool_isolation: Option<bool>,
    pub timeout_ms: Option<u64>,
    pub lock_timeout_ms: Option<u64>,
    pub max_output_bytes: Option<usize>,
    pub memory_max_bytes: Option<u64>,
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

/// JSON configuration file loaded via `--config` / `AETHER_CONFIG`.
/// Intentionally omits `llm_api_key` and `allow_loopback_net_for_tests`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub state_dir: Option<PathBuf>,
    pub socket_path: Option<PathBuf>,
    pub provider: Option<String>,
    pub cassette_dir: Option<PathBuf>,
    pub cassette_mode: Option<String>,
    pub max_concurrent_turns: Option<usize>,
    pub bwrap_bin: Option<PathBuf>,
    pub systemd_run_bin: Option<PathBuf>,
    pub seccomp_mode: Option<String>,
    pub cgroup_mode: Option<String>,
    pub resource_limits: Option<ResourceLimitsFile>,
    pub audit_hmac_key_path: Option<PathBuf>,
    pub log_format: Option<LogFormat>,
    pub llm_base_url: Option<String>,
    pub llm_model: Option<String>,
    pub llm_effort: Option<Effort>,
    pub default_provider: Option<String>,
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

fn resolve_api_key_env<F>(
    profile_name: &str,
    api_key_env: Option<&str>,
    env_lookup: &F,
) -> Result<Option<String>, String>
where
    F: Fn(&str) -> Option<String>,
{
    let Some(var_name) = api_key_env else {
        return Ok(None);
    };
    validate_api_key_env_name(var_name)?;
    match env_lookup(var_name) {
        Some(val) if !val.trim().is_empty() => Ok(Some(val)),
        _ => Err(format!(
            "provider '{profile_name}' api_key_env '{var_name}' is unset or empty"
        )),
    }
}

fn parse_cassette_mode_str(profile_name: &str, raw: Option<&str>) -> Result<CassetteMode, String> {
    match raw {
        None => Ok(CassetteMode::Replay),
        Some(s) => match s.trim().to_ascii_lowercase().as_str() {
            "record" => Ok(CassetteMode::Record),
            "replay" => Ok(CassetteMode::Replay),
            other => Err(format!(
                "provider '{profile_name}' has invalid cassette_mode '{other}' (expected 'record' or 'replay')"
            )),
        },
    }
}

/// Converts a multi-provider [`FileConfig`] into a [`crate::ProviderRegistryConfig`].
///
/// Validates per-kind field rules, `default_provider` presence (required when `len >= 2`,
/// defaulting to the sole key when `len == 1`), and fail-closed `api_key_env` resolution.
pub fn file_config_to_registry_config<F>(
    file_cfg: &FileConfig,
    state_dir: &Path,
    env_lookup: F,
) -> Result<crate::ProviderRegistryConfig, String>
where
    F: Fn(&str) -> Option<String>,
{
    let raw_profiles = file_cfg
        .providers
        .as_ref()
        .filter(|m| !m.is_empty())
        .ok_or_else(|| "file config has no providers configured".to_string())?;

    let default_provider = match file_cfg.default_provider.as_deref() {
        Some(d) if !d.trim().is_empty() => d.to_string(),
        _ if raw_profiles.len() == 1 => raw_profiles.keys().next().unwrap().clone(),
        _ => {
            return Err(
                "default_provider is required when 2 or more providers are configured".to_string(),
            );
        }
    };

    let mut profiles = BTreeMap::new();
    for (name, p) in raw_profiles {
        crate::providers::validate_provider_name(name).map_err(|e| e.to_string())?;
        let kind = p.kind.trim().to_ascii_lowercase();
        let provider = match kind.as_str() {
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
                crate::ProviderConfig::Deterministic
            }
            "openai" => {
                if p.cassette_dir.is_some() || p.cassette_mode.is_some() || p.cli.is_some() {
                    return Err(format!(
                        "openai provider '{name}' forbids cassette_dir, cassette_mode, and cli"
                    ));
                }
                let base_url = p
                    .base_url
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| format!("openai provider '{name}' requires non-empty base_url"))?
                    .to_string();
                let api_key = resolve_api_key_env(name, p.api_key_env.as_deref(), &env_lookup)?;
                crate::ProviderConfig::OpenAi {
                    base_url,
                    api_key,
                    model: p.default_model.clone(),
                }
            }
            "cassette" => {
                if p.cli.is_some() {
                    return Err(format!(
                        "cassette provider '{name}' forbids cli wrapping in v5.0"
                    ));
                }
                let dir = p
                    .cassette_dir
                    .clone()
                    .unwrap_or_else(|| state_dir.join("cassettes"));
                let mode = parse_cassette_mode_str(name, p.cassette_mode.as_deref())?;
                let inner = match p.base_url.as_deref() {
                    Some(raw_url) => {
                        if raw_url.trim().is_empty() {
                            return Err(format!(
                                "cassette provider '{name}' base_url cannot be empty"
                            ));
                        }
                        let api_key =
                            resolve_api_key_env(name, p.api_key_env.as_deref(), &env_lookup)?;
                        crate::ProviderConfig::OpenAi {
                            base_url: raw_url.to_string(),
                            api_key,
                            model: p.default_model.clone(),
                        }
                    }
                    None => {
                        if p.api_key_env.is_some() {
                            return Err(format!(
                                "cassette provider '{name}' forbids api_key_env when base_url is unset"
                            ));
                        }
                        crate::ProviderConfig::Deterministic
                    }
                };
                crate::ProviderConfig::Cassette {
                    dir,
                    mode,
                    inner: Box::new(inner),
                }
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
                crate::ProviderConfig::Cli(cli_provider_config(name, cli_cfg)?)
            }
            other => {
                return Err(format!(
                    "provider '{name}' has unsupported kind '{other}' (expected 'deterministic', 'openai', 'cassette', or 'cli')"
                ));
            }
        };

        profiles.insert(
            name.clone(),
            crate::ProviderProfileSpec {
                provider,
                default_model: p.default_model.clone(),
                default_effort: p.default_effort,
                models: p.models.clone(),
                model_aliases: p.model_aliases.clone(),
                fallback_provider: p.fallback_provider.clone(),
                fallback_model: p.fallback_model.clone(),
                resilience: None,
            },
        );
    }

    Ok(crate::ProviderRegistryConfig {
        default_provider,
        profiles,
    })
}

fn cli_provider_config(
    profile_name: &str,
    raw: &CliProfileConfig,
) -> Result<crate::CliProviderConfig, String> {
    let preset = crate::CliPreset::parse(&raw.preset)
        .map_err(|e| format!("cli provider '{profile_name}': {e}"))?;
    let defaults = crate::CliProviderConfig::default();
    let config = crate::CliProviderConfig {
        preset,
        binary: raw.binary.clone(),
        auth_home: raw.auth_home.clone(),
        args: raw.args.clone(),
        // `codex` is started without tools, and its answer is dropped if it used one anyway.
        // Nothing like that protects `agy` and `custom`, so there the user decides.
        allow_unverified_tool_isolation: raw
            .allow_unverified_tool_isolation
            .unwrap_or(preset == crate::CliPreset::Codex),
        timeout_ms: raw.timeout_ms.unwrap_or(defaults.timeout_ms),
        lock_timeout_ms: raw.lock_timeout_ms.unwrap_or(defaults.lock_timeout_ms),
        max_output_bytes: raw.max_output_bytes.unwrap_or(defaults.max_output_bytes),
        memory_max_bytes: raw.memory_max_bytes.unwrap_or(defaults.memory_max_bytes),
        tasks_max: raw.tasks_max.unwrap_or(defaults.tasks_max),
    };
    config
        .validate()
        .map_err(|e| format!("cli provider '{profile_name}' {e}"))?;
    Ok(config)
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("invalid config path: {0}")]
    InvalidPath(String),
    #[error("config file security check failed: {0}")]
    Security(String),
    #[error("config file I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("config file JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

pub const MAX_CONFIG_FILE_BYTES: usize = 256 * 1024;

/// Opens a regular secret/config file with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`,
/// unconditionally verifies via `fstat` that it is a regular file owned by `euid`
/// with exact mode `0o600` (even when running as root), and reads up to `max_bytes`.
pub fn read_private_file_0600(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, ConfigError> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| ConfigError::InvalidPath(format!("{label} path contains NUL byte")))?;

    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(ConfigError::Security(format!(
                "{label} {} must not be a symlink",
                path.display()
            )));
        }
        return Err(ConfigError::Io(err));
    }

    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let file = File::from(owned);
    let meta = file.metadata()?;

    if !meta.is_file() {
        return Err(ConfigError::Security(format!(
            "{label} {} must be a regular file",
            path.display()
        )));
    }
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        return Err(ConfigError::Security(format!(
            "{label} {} must be owned by uid {euid} (found {})",
            path.display(),
            meta.uid()
        )));
    }
    let mode = meta.mode() & 0o777;
    if mode != 0o600 {
        return Err(ConfigError::Security(format!(
            "{label} {} must have exact mode 0o600 (found 0o{mode:o})",
            path.display()
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(ConfigError::Security(format!(
            "{label} {} exceeds max size {max_bytes} bytes",
            path.display()
        )));
    }

    let mut buf = Vec::with_capacity(meta.len().min(max_bytes as u64) as usize);
    file.take((max_bytes as u64) + 1).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(ConfigError::Security(format!(
            "{label} {} exceeds max size {max_bytes} bytes",
            path.display()
        )));
    }
    Ok(buf)
}

/// Loads and validates a `0o600` JSON config file (`#[serde(deny_unknown_fields)]`).
pub fn load_config_file(path: &Path) -> Result<FileConfig, ConfigError> {
    let bytes = read_private_file_0600(path, MAX_CONFIG_FILE_BYTES, "config file")?;
    let cfg: FileConfig = serde_json::from_slice(&bytes)?;
    Ok(cfg)
}

struct JsonFieldVisitor {
    fields: serde_json::Map<String, serde_json::Value>,
}

impl JsonFieldVisitor {
    fn new() -> Self {
        Self {
            fields: serde_json::Map::new(),
        }
    }
}

impl tracing::field::Visit for JsonFieldVisitor {
    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        self.fields
            .insert(field.name().to_string(), serde_json::Value::from(value));
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.fields
            .insert(field.name().to_string(), serde_json::Value::from(value));
    }

    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.fields
            .insert(field.name().to_string(), serde_json::Value::from(value));
    }

    fn record_f64(&mut self, field: &tracing::field::Field, value: f64) {
        let v = serde_json::Number::from_f64(value)
            .map(serde_json::Value::Number)
            .unwrap_or(serde_json::Value::Null);
        self.fields.insert(field.name().to_string(), v);
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.fields
            .insert(field.name().to_string(), serde_json::Value::from(value));
    }

    fn record_error(
        &mut self,
        field: &tracing::field::Field,
        value: &(dyn std::error::Error + 'static),
    ) {
        self.fields.insert(
            field.name().to_string(),
            serde_json::Value::from(value.to_string()),
        );
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
        self.fields.insert(
            field.name().to_string(),
            serde_json::Value::from(format!("{value:?}")),
        );
    }
}

/// Zero-dependency single-line JSON formatter implementing `FormatEvent`.
pub struct JsonLogFormatter;

impl JsonLogFormatter {
    pub fn format_record(
        timestamp_ms: i64,
        level: &str,
        target: &str,
        fields: serde_json::Map<String, serde_json::Value>,
    ) -> String {
        let mut obj = serde_json::Map::new();
        obj.insert("ts_ms".to_string(), serde_json::Value::from(timestamp_ms));
        obj.insert("level".to_string(), serde_json::Value::from(level));
        obj.insert("target".to_string(), serde_json::Value::from(target));
        obj.insert("fields".to_string(), serde_json::Value::Object(fields));
        serde_json::to_string(&serde_json::Value::Object(obj)).unwrap_or_else(|_| {
            r#"{"level":"ERROR","target":"aetherd","fields":{"message":"json_format_failed"}}"#
                .to_string()
        })
    }
}

impl<S, N> FormatEvent<S, N> for JsonLogFormatter
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let mut visitor = JsonFieldVisitor::new();
        event.record(&mut visitor);
        let meta = event.metadata();
        let line = Self::format_record(
            crate::now_ms(),
            meta.level().as_str(),
            meta.target(),
            visitor.fields,
        );
        writeln!(writer, "{line}")
    }
}

/// Initializes the global `tracing_subscriber` with either pretty or single-line JSON output.
pub fn init_logging(format: LogFormat) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    match format {
        LogFormat::Pretty => {
            let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
        }
        LogFormat::Json => {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .event_format(JsonLogFormatter)
                .try_init();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use tempfile::TempDir;

    #[test]
    fn rejects_0644_symlink_unknown_fields_and_forbidden_keys() {
        let dir = TempDir::new().unwrap();
        let p = dir.path().join("cfg.json");
        std::fs::write(&p, r#"{"max_concurrent_turns": 2}"#).unwrap();

        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = load_config_file(&p).expect_err("0o644 must be rejected");
        assert!(matches!(err, ConfigError::Security(_)));

        let link = dir.path().join("link.json");
        symlink(&p, &link).unwrap();
        let err = load_config_file(&link).expect_err("symlink must be rejected");
        assert!(matches!(err, ConfigError::Security(_)));

        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        let cfg = load_config_file(&p).unwrap();
        assert_eq!(cfg.max_concurrent_turns, Some(2));

        // Unknown / forbidden fields rejected.
        for bad in [
            r#"{"llm_api_key": "secret"}"#,
            r#"{"allow_loopback_net_for_tests": true}"#,
            r#"{"unknown_key": 1}"#,
        ] {
            std::fs::write(&p, bad).unwrap();
            assert!(load_config_file(&p).is_err(), "expected error for {bad}");
        }
    }

    #[test]
    fn json_log_formatter_emits_valid_single_line_json() {
        let mut fields = serde_json::Map::new();
        fields.insert("message".into(), serde_json::Value::from("daemon started"));
        fields.insert("pid".into(), serde_json::Value::from(42));
        let line = JsonLogFormatter::format_record(12345, "INFO", "aetherd", fields);
        assert!(!line.contains('\n'));
        let val: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(val["level"], "INFO");
        assert_eq!(val["target"], "aetherd");
        assert_eq!(val["ts_ms"], 12345);
        assert_eq!(val["fields"]["message"], "daemon started");
        assert_eq!(val["fields"]["pid"], 42);
    }

    #[test]
    fn provider_registry_mapping_validates_kinds_defaults_and_api_key_env() {
        let state_dir = Path::new("/tmp/aether-state");

        // Single profile defaults default_provider to sole key.
        let one: FileConfig = serde_json::from_str(
            r#"{
                "providers": {
                    "only": { "kind": "deterministic", "default_model": "d1" }
                }
            }"#,
        )
        .unwrap();
        let reg = file_config_to_registry_config(&one, state_dir, |_| None).unwrap();
        assert_eq!(reg.default_provider, "only");
        assert_eq!(reg.profiles.len(), 1);

        // Two profiles without default_provider rejected.
        let two_no_default: FileConfig = serde_json::from_str(
            r#"{
                "providers": {
                    "a": { "kind": "deterministic", "default_model": "m1" },
                    "b": { "kind": "deterministic", "default_model": "m2" }
                }
            }"#,
        )
        .unwrap();
        assert!(file_config_to_registry_config(&two_no_default, state_dir, |_| None).is_err());

        // Cassette defaults dir=<state_dir>/cassettes, mode=replay, inner=Deterministic when no base_url.
        let cas: FileConfig = serde_json::from_str(
            r#"{
                "providers": {
                    "cas": { "kind": "cassette", "default_model": "c1" }
                }
            }"#,
        )
        .unwrap();
        let reg = file_config_to_registry_config(&cas, state_dir, |_| None).unwrap();
        match &reg.profiles["cas"].provider {
            crate::ProviderConfig::Cassette { dir, mode, inner } => {
                assert_eq!(dir, &state_dir.join("cassettes"));
                assert_eq!(*mode, CassetteMode::Replay);
                assert!(matches!(**inner, crate::ProviderConfig::Deterministic));
            }
            other => panic!("expected Cassette, got {other:?}"),
        }

        // OpenAI with valid api_key_env fails closed when unset/empty, succeeds when set.
        let oa: FileConfig = serde_json::from_str(
            r#"{
                "providers": {
                    "oa": {
                        "kind": "openai",
                        "base_url": "https://api.example.com/v1",
                        "api_key_env": "MY_API_KEY_1",
                        "default_model": "gpt-4o-mini"
                    }
                }
            }"#,
        )
        .unwrap();
        assert!(file_config_to_registry_config(&oa, state_dir, |_| None).is_err());
        assert!(file_config_to_registry_config(&oa, state_dir, |_| Some("   ".into())).is_err());
        let ok_reg =
            file_config_to_registry_config(&oa, state_dir, |_| Some("secret-123".into())).unwrap();
        let dbg = format!("{:?}", ok_reg.profiles["oa"].provider);
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("secret-123"));

        // A CLI profile: omitted limits get their defaults, and the login path is not printed.
        let cli: FileConfig = serde_json::from_str(
            r#"{
                "providers": {
                    "sub": {
                        "kind": "cli",
                        "default_model": "main",
                        "model_aliases": { "main": "sonnet" },
                        "cli": {
                            "preset": "Claude",
                            "binary": "/usr/bin/claude",
                            "auth_home": "/home/u/.claude-work",
                            "timeout_ms": 5000
                        }
                    }
                }
            }"#,
        )
        .unwrap();
        let reg = file_config_to_registry_config(&cli, state_dir, |_| None).unwrap();
        let profile = &reg.profiles["sub"];
        assert_eq!(profile.model_aliases["main"], "sonnet");
        let crate::ProviderConfig::Cli(cfg) = &profile.provider else {
            panic!("expected Cli, got {:?}", profile.provider);
        };
        assert_eq!(cfg.preset, crate::CliPreset::Claude);
        assert_eq!(cfg.timeout_ms, 5000);
        assert_eq!(cfg.tasks_max, crate::CliProviderConfig::default().tasks_max);
        for dbg in [format!("{cli:?}"), format!("{reg:?}")] {
            assert!(!dbg.contains(".claude-work"), "{dbg}");
        }

        // What a profile gets for the isolation setting, or `None` if it is refused.
        let isolation = |preset: &str, setting: Option<bool>| {
            let mut cli =
                serde_json::json!({ "preset": preset, "binary": "/b", "auth_home": "/a" });
            if let Some(setting) = setting {
                cli["allow_unverified_tool_isolation"] = setting.into();
            }
            let profile = serde_json::json!({ "kind": "cli", "default_model": "m", "cli": cli });
            let config = serde_json::json!({ "providers": { "a": profile } });
            let config: FileConfig = serde_json::from_value(config).unwrap();
            let reg = file_config_to_registry_config(&config, state_dir, |_| None).ok()?;
            match &reg.profiles["a"].provider {
                crate::ProviderConfig::Cli(cfg) => Some(cfg.allow_unverified_tool_isolation),
                other => panic!("expected Cli, got {other:?}"),
            }
        };
        for (preset, setting, expected) in [
            ("claude", None, Some(false)),
            ("codex", None, Some(true)),
            ("codex", Some(false), None),
            ("agy", None, None),
            ("agy", Some(true), Some(true)),
            ("custom", None, None),
            ("custom", Some(true), Some(true)),
        ] {
            assert_eq!(isolation(preset, setting), expected, "{preset} {setting:?}");
        }

        // Kind field rules.
        for bad_json in [
            r#"{"providers":{"a":{"kind":"deterministic","base_url":"http://127.0.0.1","default_model":"m"}}}"#,
            r#"{"providers":{"a":{"kind":"deterministic","api_key_env":"FOO","default_model":"m"}}}"#,
            r#"{"providers":{"a":{"kind":"deterministic","cassette_dir":"/tmp/c","default_model":"m"}}}"#,
            r#"{"providers":{"a":{"kind":"deterministic","cassette_mode":"replay","default_model":"m"}}}"#,
            r#"{"providers":{"a":{"kind":"openai","default_model":"m"}}}"#,
            r#"{"providers":{"a":{"kind":"openai","base_url":"http://127.0.0.1","cassette_dir":"/tmp/c","default_model":"m"}}}"#,
            r#"{"providers":{"a":{"kind":"openai","base_url":"http://127.0.0.1","cassette_mode":"record","default_model":"m"}}}"#,
            r#"{"providers":{"a":{"kind":"cassette","api_key_env":"FOO","default_model":"m"}}}"#,
            r#"{"providers":{"a":{"kind":"cassette","cassette_mode":"invalid","default_model":"m"}}}"#,
            r#"{"providers":{"a":{"kind":"unknown","default_model":"m"}}}"#,
            r#"{"providers":{"a":{"kind":"openai","base_url":"http://127.0.0.1","resilience":{},"default_model":"m"}}}"#,
            r#"{"providers":{"a":{"kind":"cli","default_model":"m"}}}"#,
            r#"{"providers":{"a":{"kind":"cli","base_url":"http://127.0.0.1","default_model":"m","cli":{"preset":"claude","binary":"/b","auth_home":"/a"}}}}"#,
            r#"{"providers":{"a":{"kind":"cli","default_model":"m","cli":{"preset":"grok","binary":"/b","auth_home":"/a"}}}}"#,
            r#"{"providers":{"a":{"kind":"cli","default_model":"m","cli":{"preset":"claude","binary":"/b","auth_home":"/a","shell":true}}}}"#,
            r#"{"providers":{"a":{"kind":"cassette","default_model":"m","cli":{"preset":"claude","binary":"/b","auth_home":"/a"}}}}"#,
            r#"{"providers":{"a":{"kind":"deterministic","default_model":"m","cli":{"preset":"claude","binary":"/b","auth_home":"/a"}}}}"#,
        ] {
            let parsed: Result<FileConfig, _> = serde_json::from_str(bad_json);
            let rejected = match parsed {
                Err(_) => true,
                Ok(cfg) => {
                    file_config_to_registry_config(&cfg, state_dir, |_| Some("k".into())).is_err()
                }
            };
            assert!(rejected, "expected rejection for {bad_json}");
        }

        // api_key_env charset validation.
        for valid in ["A", "_", "OPENAI_API_KEY", "_KEY_1"] {
            assert!(
                validate_api_key_env_name(valid).is_ok(),
                "expected valid: {valid}"
            );
        }
        let too_long = "A".repeat(65);
        for invalid in [
            "",
            "1KEY",
            "lower_key",
            "BAD-KEY",
            "BAD.KEY",
            too_long.as_str(),
        ] {
            assert!(
                validate_api_key_env_name(invalid).is_err(),
                "expected invalid: {invalid}"
            );
        }
    }
}
