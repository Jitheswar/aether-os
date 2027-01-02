//! Guided provider setup and verification (`aether provider add|remove|default|login|test`).

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use aether_proto::config::{
    validate_api_key_env_name, validate_file_config_structure, validate_provider_name, CliPreset,
    CliProfileConfig, FileConfig, ProviderProfileConfig,
};
use aether_proto::{
    AgentId, AgentRole, CapabilityScope, Effort, ErrorCode, ProtocolError, ResponsePayload,
    SyscallRequest,
};
use aether_sandbox::{
    is_tty_stdin, read_secret_line_tty, validate_cli_executable, validate_dir_0700_owned,
    AuthDirLock,
};
use clap::Args;
use serde_json::json;

use crate::config_edit::{
    default_auth_home, default_config_path, default_env_path, ensure_auth_home_0700,
    load_config_file, load_config_file_or_default, load_env_file_if_exists, lookup_cloud_vendor,
    other_auth_homes, save_config_file_atomic, upsert_env_file_entry, validate_profile_auth_home,
};
use crate::daemon_ctl::effective_daemon_paths;
use crate::discover::{self, is_omarchy_shim_dir, login_file_exists, probe_candidate_binary};
use crate::{send_request, CliError};

/// Shared provider profile flags flattened into both `aether init` and `aether provider add`.
#[derive(Debug, Clone, Args, Default)]
pub struct ProviderProfileArgs {
    /// CLI preset when configuring a `cli` provider (`claude`, `codex`, `agy`, `custom`)
    #[arg(long)]
    pub preset: Option<String>,
    /// Override discovered CLI binary path
    #[arg(long)]
    pub binary: Option<PathBuf>,
    /// Override dedicated `0700` `auth_home` path
    #[arg(long)]
    pub auth_home: Option<PathBuf>,
    /// Repeatable static argv entries (valid only with `--preset custom`)
    #[arg(long = "args")]
    pub args: Vec<String>,
    /// Explicit opt-in required for `agy` and `custom` (rejected on `claude`/non-CLI)
    #[arg(long)]
    pub allow_unverified_tool_isolation: bool,
    /// Cloud vendor catalog entry (`openai`, `openrouter`, `gemini`, `groq`, `together`, `custom`)
    #[arg(long)]
    pub vendor: Option<String>,
    /// Override vendor `base_url` (required for `--vendor custom`)
    #[arg(long)]
    pub base_url: Option<String>,
    /// Override default model
    #[arg(long)]
    pub model: Option<String>,
    /// Comma-separated extra model names
    #[arg(long)]
    pub models: Option<String>,
    /// Optional default thinking effort level
    #[arg(long)]
    pub effort: Option<Effort>,
    /// Env var name holding the API key (never a raw key)
    #[arg(long)]
    pub api_key_env: Option<String>,
    /// Read API key from stdin (written to `0600` `env` file)
    #[arg(long, conflicts_with = "api_key_from_env")]
    pub api_key_stdin: bool,
    /// Read API key from the env var named by `--api-key-env` (or vendor default)
    #[arg(long, conflicts_with = "api_key_stdin")]
    pub api_key_from_env: bool,
}

fn current_euid() -> Result<u32, String> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|e| format!("failed to read /proc/self/status: {e}"))?;
    let line = status
        .lines()
        .find(|l| l.starts_with("Uid:"))
        .ok_or_else(|| "Uid line missing in /proc/self/status".to_string())?;
    let eff = line
        .split_whitespace()
        .nth(2)
        .ok_or_else(|| "effective uid missing in /proc/self/status".to_string())?;
    eff.parse::<u32>()
        .map_err(|e| format!("invalid effective uid '{eff}': {e}"))
}

fn invalid(msg: impl Into<String>) -> CliError {
    CliError::Protocol(ProtocolError {
        code: ErrorCode::InvalidRequest,
        message: msg.into(),
    })
}

pub(crate) fn parse_models_csv(raw: Option<&str>) -> Vec<String> {
    raw.map(|s| {
        s.split(',')
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .map(String::from)
            .collect()
    })
    .unwrap_or_default()
}

pub(crate) fn read_stdin_secret() -> Result<String, String> {
    let mut buf = String::new();
    std::io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| format!("failed to read API key from stdin: {e}"))?;
    if buf.ends_with("\r\n") {
        buf.truncate(buf.len() - 2);
    } else if buf.ends_with('\n') {
        buf.pop();
    }
    if buf.trim().is_empty() {
        return Err("API key read from stdin was empty".to_string());
    }
    Ok(buf)
}

/// Captures an API key from `--api-key-stdin`, `--api-key-from-env`, or interactive prompt.
pub(crate) fn capture_api_key(
    api_key_env: &str,
    from_stdin: bool,
    from_env: bool,
    prompt_tty: bool,
) -> Result<Option<String>, String> {
    if from_stdin {
        Ok(Some(read_stdin_secret()?))
    } else if from_env {
        let val = std::env::var(api_key_env).map_err(|_| {
            format!("--api-key-from-env: environment variable '{api_key_env}' is not set")
        })?;
        if val.trim().is_empty() {
            return Err(format!(
                "--api-key-from-env: environment variable '{api_key_env}' is empty"
            ));
        }
        Ok(Some(val))
    } else if prompt_tty {
        let val = read_secret_line_tty(&format!("Enter API key for {api_key_env}: "))
            .map_err(|e| e.to_string())?;
        if val.trim().is_empty() {
            return Ok(None);
        }
        Ok(Some(val))
    } else {
        Ok(None)
    }
}

/// Builds a validated `ProviderProfileConfig` and optional `(env_key, secret_value)` tuple.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_provider_profile(
    name: &str,
    kind: &str,
    args: &ProviderProfileArgs,
    state_dir: &Path,
    config_path: &Path,
    env_path: &Path,
    other_homes: &[PathBuf],
    prompt_key_tty: bool,
    allow_unverified_confirmed: bool,
) -> Result<(ProviderProfileConfig, Option<(String, String)>), String> {
    validate_provider_name(name)?;
    let kind_norm = kind.trim().to_ascii_lowercase();
    let models = parse_models_csv(args.models.as_deref());

    match kind_norm.as_str() {
        "deterministic" => {
            if args.allow_unverified_tool_isolation {
                return Err(
                    "--allow-unverified-tool-isolation is forbidden on non-CLI providers".into(),
                );
            }
            let model = args
                .model
                .clone()
                .unwrap_or_else(|| "deterministic".to_string());
            Ok((
                ProviderProfileConfig {
                    kind: "deterministic".into(),
                    base_url: None,
                    api_key_env: None,
                    default_model: model,
                    default_effort: args.effort,
                    models,
                    model_aliases: BTreeMap::new(),
                    cassette_dir: None,
                    cassette_mode: None,
                    fallback_provider: None,
                    fallback_model: None,
                    cli: None,
                },
                None,
            ))
        }
        "openai" | "cassette" => {
            if args.allow_unverified_tool_isolation {
                return Err(
                    "--allow-unverified-tool-isolation is forbidden on non-CLI providers".into(),
                );
            }
            let vendor = args
                .vendor
                .as_deref()
                .map(lookup_cloud_vendor)
                .transpose()?;
            let base_url = args
                .base_url
                .clone()
                .or_else(|| vendor.and_then(|v| v.default_base_url.map(String::from)));
            if kind_norm == "openai" && base_url.as_deref().is_none_or(|s| s.trim().is_empty()) {
                return Err(
                    "openai provider requires --base-url or a built-in --vendor".to_string(),
                );
            }
            let default_model = args
                .model
                .clone()
                .or_else(|| vendor.and_then(|v| v.default_model.map(String::from)))
                .ok_or_else(|| "cloud provider requires --model or a built-in --vendor".to_string())?;
            let api_key_env = args
                .api_key_env
                .clone()
                .or_else(|| vendor.map(|v| v.default_api_key_env.to_string()));
            let mut env_entry = None;
            if let Some(ref var_name) = api_key_env {
                validate_api_key_env_name(var_name)?;
                if let Some(secret) = capture_api_key(
                    var_name,
                    args.api_key_stdin,
                    args.api_key_from_env,
                    prompt_key_tty,
                )? {
                    env_entry = Some((var_name.clone(), secret));
                }
            } else if args.api_key_stdin || args.api_key_from_env {
                return Err(
                    "--api-key-stdin/--api-key-from-env requires --api-key-env or a built-in --vendor"
                        .to_string(),
                );
            }
            Ok((
                ProviderProfileConfig {
                    kind: kind_norm,
                    base_url,
                    api_key_env,
                    default_model,
                    default_effort: args.effort,
                    models,
                    model_aliases: BTreeMap::new(),
                    cassette_dir: None,
                    cassette_mode: None,
                    fallback_provider: None,
                    fallback_model: None,
                    cli: None,
                },
                env_entry,
            ))
        }
        "cli" => {
            let preset_raw = args
                .preset
                .as_deref()
                .ok_or_else(|| "cli provider requires --preset <claude|codex|agy|custom>".to_string())?;
            let preset = CliPreset::parse(preset_raw)?;
            let preset_str = preset.as_str();

            if preset == CliPreset::Claude && args.allow_unverified_tool_isolation {
                return Err(
                    "preset 'claude' forbids --allow-unverified-tool-isolation".to_string(),
                );
            }
            if matches!(preset, CliPreset::Agy | CliPreset::Custom)
                && !(args.allow_unverified_tool_isolation || allow_unverified_confirmed)
            {
                return Err(format!(
                    "preset '{preset_str}' lacks a verified zero-tool flag and requires explicit --allow-unverified-tool-isolation (Goldfish agents cannot use it)"
                ));
            }
            if preset == CliPreset::Codex {
                eprintln!(
                    "note: codex lacks a single hard zero-tool flag; Goldfish agents cannot use this profile"
                );
            }
            if matches!(preset, CliPreset::Agy | CliPreset::Custom) {
                eprintln!(
                    "warning: preset '{preset_str}' uses allow_unverified_tool_isolation=true; Goldfish agents cannot use this profile"
                );
            }

            let binary = match args.binary.clone() {
                Some(b) => b,
                None => {
                    let report = discover::discover_from_env();
                    report
                        .binaries
                        .into_iter()
                        .find(|b| b.provider.eq_ignore_ascii_case(preset_str))
                        .map(|b| b.path)
                        .ok_or_else(|| {
                            format!(
                                "could not auto-discover '{preset_str}' binary; pass --binary <ABS_PATH>"
                            )
                        })?
                }
            };
            if is_omarchy_shim_dir(&binary) || probe_candidate_binary(&binary).is_none() {
                return Err(format!(
                    "refusing invalid executable or Omarchy shim path '{}'; pass the real vendor binary",
                    binary.display()
                ));
            }
            if !binary.is_absolute() {
                return Err(format!(
                    "CLI binary '{}' must be an absolute path",
                    binary.display()
                ));
            }

            let auth_home = if preset == CliPreset::Custom && args.auth_home.is_none() {
                None
            } else {
                let ah = match args.auth_home.clone() {
                    Some(p) => p,
                    None => default_auth_home(name, preset_str)?,
                };
                validate_profile_auth_home(
                    &ah,
                    preset_str,
                    state_dir,
                    config_path,
                    env_path,
                    other_homes,
                )?;
                let protected = vec![state_dir.to_path_buf(), ah.clone()];
                validate_cli_executable(&binary, &protected)
                    .map_err(|e| format!("invalid CLI binary '{}': {e}", binary.display()))?;
                Some(ah)
            };

            if auth_home.is_none() {
                validate_cli_executable(&binary, &[state_dir.to_path_buf()])
                    .map_err(|e| format!("invalid CLI binary '{}': {e}", binary.display()))?;
            }

            let default_model = match args.model.clone() {
                Some(m) => m,
                None if preset == CliPreset::Claude => "sonnet".to_string(),
                None => {
                    return Err(format!(
                        "preset '{preset_str}' requires --model <MODEL>"
                    ));
                }
            };

            let allow_unverified = match preset {
                CliPreset::Claude => None,
                CliPreset::Codex => Some(true),
                CliPreset::Agy | CliPreset::Custom => Some(true),
            };

            Ok((
                ProviderProfileConfig {
                    kind: "cli".into(),
                    base_url: None,
                    api_key_env: None,
                    default_model,
                    default_effort: args.effort,
                    models,
                    model_aliases: BTreeMap::new(),
                    cassette_dir: None,
                    cassette_mode: None,
                    fallback_provider: None,
                    fallback_model: None,
                    cli: Some(CliProfileConfig {
                        preset: preset_str.into(),
                        binary,
                        auth_home,
                        args: args.args.clone(),
                        allow_unverified_tool_isolation: allow_unverified,
                        timeout_ms: None,
                        lock_timeout_ms: None,
                        max_output_bytes: None,
                        memory_max_bytes: None,
                        tasks_max: None,
                    }),
                },
                None,
            ))
        }
        other => Err(format!(
            "unsupported provider kind '{other}' (expected 'cli', 'openai', 'cassette', or 'deterministic')"
        )),
    }
}

pub type LoginCommandSpec = (Vec<(String, String)>, Vec<String>);

/// Builds the OS command specification for `aether provider login <NAME>`.
pub fn build_login_command(
    preset: &str,
    binary: &Path,
    auth_home: &Path,
    no_browser: bool,
) -> Result<LoginCommandSpec, String> {
    match preset.to_ascii_lowercase().as_str() {
        "claude" => Ok((
            vec![("CLAUDE_CONFIG_DIR".into(), auth_home.display().to_string())],
            vec!["auth".into(), "login".into()],
        )),
        "codex" => Ok((
            vec![("CODEX_HOME".into(), auth_home.display().to_string())],
            vec!["login".into()],
        )),
        "agy" => {
            if auth_home.file_name().and_then(|n| n.to_str()) != Some(".gemini") {
                return Err(format!(
                    "agy auth_home '{}' must end in '.gemini'",
                    auth_home.display()
                ));
            }
            let parent = auth_home
                .parent()
                .ok_or_else(|| "agy auth_home must have a parent directory".to_string())?;
            let mut argv = vec!["login".to_string()];
            if no_browser {
                argv.push("--no-browser".to_string());
            }
            Ok((
                vec![
                    ("DBUS_SESSION_BUS_ADDRESS".into(), "disabled:".into()),
                    ("HOME".into(), parent.display().to_string()),
                ],
                argv,
            ))
        }
        other => Err(format!(
            "provider login is unsupported for preset '{other}' (binary: {})",
            binary.display()
        )),
    }
}

/// Runs `aether provider add`.
#[allow(clippy::too_many_arguments)]
pub fn run_provider_add(
    name: String,
    kind: String,
    profile_args: ProviderProfileArgs,
    api_key_prompt: bool,
    fallback_provider: Option<String>,
    fallback_model: Option<String>,
    set_default: bool,
    config_opt: Option<PathBuf>,
    env_file_opt: Option<PathBuf>,
    cli_socket: Option<PathBuf>,
    cli_state_dir: Option<PathBuf>,
    json: bool,
) -> Result<u8, CliError> {
    let config_path = config_opt
        .map(Ok)
        .unwrap_or_else(default_config_path)
        .map_err(invalid)?;
    let env_path = default_env_path(&config_path, env_file_opt.as_deref());
    let paths = effective_daemon_paths(cli_socket, cli_state_dir, Some(&config_path), false)?;
    let mut cfg = load_config_file_or_default(&config_path).map_err(invalid)?;

    let others = other_auth_homes(&cfg, &name);
    let (mut profile, env_entry) = build_provider_profile(
        &name,
        &kind,
        &profile_args,
        &paths.state_dir,
        &config_path,
        &env_path,
        &others,
        api_key_prompt,
        false,
    )
    .map_err(invalid)?;
    profile.fallback_provider = fallback_provider;
    profile.fallback_model = fallback_model;

    let auth_home_to_create = profile.cli.as_ref().and_then(|c| {
        c.auth_home
            .as_ref()
            .map(|ah| (ah.clone(), c.preset.clone()))
    });
    let providers = cfg.providers.get_or_insert_with(BTreeMap::new);
    providers.insert(name.clone(), profile);
    if set_default || cfg.default_provider.is_none() {
        cfg.default_provider = Some(name.clone());
    }
    validate_file_config_structure(&cfg).map_err(invalid)?;

    if let Some((ah, preset)) = auth_home_to_create {
        ensure_auth_home_0700(&ah, &preset).map_err(invalid)?;
    }
    if let Some((k, v)) = env_entry {
        upsert_env_file_entry(&env_path, &k, &v).map_err(invalid)?;
    }
    save_config_file_atomic(&config_path, &cfg).map_err(invalid)?;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "provider": name,
                "default_provider": cfg.default_provider,
                "config_path": config_path,
                "env_path": env_path,
            }))
            .unwrap()
        );
    } else {
        println!(
            "added provider '{name}' to {} (restart aetherd to load)",
            config_path.display()
        );
    }
    Ok(0)
}

/// Validates and removes a provider profile from a `FileConfig`.
pub fn remove_provider_from_config(
    cfg: &mut FileConfig,
    name: &str,
    new_default: Option<&str>,
) -> Result<(), String> {
    let Some(providers) = cfg.providers.as_mut() else {
        return Err(format!(
            "provider '{name}' not found (no providers configured)"
        ));
    };
    if !providers.contains_key(name) {
        return Err(format!("provider '{name}' not found"));
    }
    for (other_name, other_prof) in providers.iter() {
        if other_name != name && other_prof.fallback_provider.as_deref() == Some(name) {
            return Err(format!(
                "cannot remove provider '{name}': referenced as fallback_provider by '{other_name}'"
            ));
        }
    }
    providers.remove(name);

    if providers.is_empty() {
        cfg.providers = None;
        cfg.default_provider = None;
    } else if cfg.default_provider.as_deref() == Some(name) {
        if let Some(nd) = new_default {
            if !providers.contains_key(nd) {
                return Err(format!(
                    "--new-default '{nd}' does not exist in remaining providers"
                ));
            }
            cfg.default_provider = Some(nd.to_string());
        } else if providers.len() == 1 {
            let sole = providers.keys().next().unwrap().clone();
            cfg.default_provider = Some(sole);
        } else {
            let names: Vec<&str> = providers.keys().map(String::as_str).collect();
            return Err(format!(
                "cannot remove default provider '{name}' without --new-default (remaining: {})",
                names.join(", ")
            ));
        }
    }
    validate_file_config_structure(cfg)
}

/// Runs `aether provider remove`.
pub fn run_provider_remove(
    name: String,
    new_default: Option<String>,
    config_opt: Option<PathBuf>,
    json: bool,
) -> Result<u8, CliError> {
    let config_path = config_opt
        .map(Ok)
        .unwrap_or_else(default_config_path)
        .map_err(invalid)?;
    let mut cfg = load_config_file(&config_path).map_err(invalid)?;
    remove_provider_from_config(&mut cfg, &name, new_default.as_deref()).map_err(invalid)?;
    save_config_file_atomic(&config_path, &cfg).map_err(invalid)?;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "removed": name,
                "default_provider": cfg.default_provider,
                "config_path": config_path,
            }))
            .unwrap()
        );
    } else {
        println!("removed provider '{name}' from {}", config_path.display());
    }
    Ok(0)
}

/// Runs `aether provider default`.
pub fn run_provider_default(
    name: String,
    config_opt: Option<PathBuf>,
    json: bool,
) -> Result<u8, CliError> {
    let config_path = config_opt
        .map(Ok)
        .unwrap_or_else(default_config_path)
        .map_err(invalid)?;
    let mut cfg = load_config_file(&config_path).map_err(invalid)?;
    let has = cfg
        .providers
        .as_ref()
        .is_some_and(|m| m.contains_key(&name));
    if !has {
        return Err(invalid(format!("provider '{name}' does not exist")));
    }
    cfg.default_provider = Some(name.clone());
    validate_file_config_structure(&cfg).map_err(invalid)?;
    save_config_file_atomic(&config_path, &cfg).map_err(invalid)?;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "default_provider": name,
                "config_path": config_path,
            }))
            .unwrap()
        );
    } else {
        println!(
            "default provider set to '{name}' in {}",
            config_path.display()
        );
    }
    Ok(0)
}

/// Runs `aether provider login`.
pub fn run_provider_login(
    name: String,
    config_opt: Option<PathBuf>,
    no_browser: bool,
    cli_socket: Option<PathBuf>,
    cli_state_dir: Option<PathBuf>,
) -> Result<u8, CliError> {
    if !is_tty_stdin() {
        return Err(invalid(
            "aether provider login requires an interactive foreground TTY",
        ));
    }
    let config_path = config_opt
        .map(Ok)
        .unwrap_or_else(default_config_path)
        .map_err(invalid)?;
    let env_path = default_env_path(&config_path, None);
    let paths = effective_daemon_paths(cli_socket, cli_state_dir, Some(&config_path), false)?;
    let cfg = load_config_file(&config_path).map_err(invalid)?;
    let profile = cfg
        .providers
        .as_ref()
        .and_then(|m| m.get(&name))
        .ok_or_else(|| invalid(format!("provider '{name}' not found")))?;
    if !profile.kind.eq_ignore_ascii_case("cli") {
        return Err(invalid(format!(
            "provider '{name}' has kind '{}' (login is only for 'cli' profiles)",
            profile.kind
        )));
    }
    let cli_cfg = profile
        .cli
        .as_ref()
        .ok_or_else(|| invalid(format!("cli provider '{name}' missing 'cli' config")))?;
    let auth_home = cli_cfg
        .auth_home
        .as_deref()
        .ok_or_else(|| invalid(format!("cli provider '{name}' has no auth_home configured")))?;
    let others = other_auth_homes(&cfg, &name);
    validate_profile_auth_home(
        auth_home,
        &cli_cfg.preset,
        &paths.state_dir,
        &config_path,
        &env_path,
        &others,
    )
    .map_err(invalid)?;

    if is_omarchy_shim_dir(&cli_cfg.binary) || probe_candidate_binary(&cli_cfg.binary).is_none() {
        return Err(invalid(format!(
            "refusing invalid executable or Omarchy shim binary '{}'",
            cli_cfg.binary.display()
        )));
    }
    validate_cli_executable(
        &cli_cfg.binary,
        &[auth_home.to_path_buf(), paths.state_dir.clone()],
    )
    .map_err(|e| invalid(format!("CLI binary validation failed: {e}")))?;

    ensure_auth_home_0700(auth_home, &cli_cfg.preset).map_err(invalid)?;
    let euid = current_euid().map_err(invalid)?;
    let _lock = match AuthDirLock::try_lock_path_0700(auth_home, euid) {
        Ok(Some(lock)) => lock,
        Ok(None) => {
            return Err(invalid(format!(
                "auth_home {} is locked by another process (is aetherd currently running a turn on it?)",
                auth_home.display()
            )));
        }
        Err(e) => {
            return Err(invalid(format!(
                "cannot lock auth_home {}: {e}",
                auth_home.display()
            )));
        }
    };

    let (envs, argv) = build_login_command(&cli_cfg.preset, &cli_cfg.binary, auth_home, no_browser)
        .map_err(invalid)?;
    let mut cmd = Command::new(&cli_cfg.binary);
    cmd.args(&argv)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let status = cmd.status().map_err(|e| {
        invalid(format!(
            "failed to launch login command {}: {e}",
            cli_cfg.binary.display()
        ))
    })?;
    if !status.success() {
        return Ok(status.code().unwrap_or(1) as u8);
    }

    if login_file_exists(auth_home, &cli_cfg.preset) == Some(false) {
        eprintln!(
            "warning: login exited 0, but no expected credential file was found under {} (check keyring settings)",
            auth_home.display()
        );
    } else {
        println!(
            "login complete for provider '{name}' ({})",
            auth_home.display()
        );
    }
    Ok(0)
}

/// Runs `aether provider test [NAME] [--live]`.
pub async fn run_provider_test(
    name_filter: Option<String>,
    config_opt: Option<PathBuf>,
    env_file_opt: Option<PathBuf>,
    live: bool,
    cli_socket: Option<PathBuf>,
    cli_state_dir: Option<PathBuf>,
    json: bool,
) -> Result<u8, CliError> {
    let config_path = config_opt
        .map(Ok)
        .unwrap_or_else(default_config_path)
        .map_err(invalid)?;
    let env_path = default_env_path(&config_path, env_file_opt.as_deref());
    let paths = effective_daemon_paths(cli_socket, cli_state_dir, Some(&config_path), false)?;
    let cfg = load_config_file(&config_path).map_err(invalid)?;
    let env_map = load_env_file_if_exists(&env_path).map_err(invalid)?;

    let live_profiles = match send_request(&paths.socket_path, SyscallRequest::ProviderList).await {
        Ok(ResponsePayload::ProviderList(list)) => Some(list),
        _ => None,
    };

    let Some(raw_profiles) = cfg.providers.as_ref().filter(|m| !m.is_empty()) else {
        if json {
            let doc = json!({
                "ok": true,
                "config_path": config_path,
                "live": live,
                "mode": "auto_empty",
                "profiles": [],
            });
            println!("{}", serde_json::to_string_pretty(&doc).unwrap());
        } else {
            println!(
                "config {}: empty providers map (single-provider Auto mode)",
                config_path.display()
            );
        }
        return Ok(0);
    };

    let mut all_ok = true;
    let mut results = Vec::new();
    for (pname, prof) in raw_profiles {
        if let Some(ref only) = name_filter {
            if pname != only {
                continue;
            }
        }
        let mut issues = Vec::new();
        let kind = prof.kind.to_ascii_lowercase();
        if kind == "openai" || kind == "cassette" {
            if let Some(var) = prof.api_key_env.as_deref() {
                let present = std::env::var(var).is_ok_and(|v| !v.trim().is_empty())
                    || env_map.get(var).is_some_and(|v| !v.trim().is_empty());
                if !present {
                    issues.push(format!("api_key_env '{var}' is unset or empty"));
                }
            }
        } else if kind == "cli" {
            if let Some(cli_cfg) = &prof.cli {
                let mut protected = vec![paths.state_dir.clone()];
                if let Some(ah) = cli_cfg.auth_home.as_deref() {
                    let others = other_auth_homes(&cfg, pname);
                    if let Err(e) = validate_profile_auth_home(
                        ah,
                        &cli_cfg.preset,
                        &paths.state_dir,
                        &config_path,
                        &env_path,
                        &others,
                    ) {
                        issues.push(e);
                    }
                    protected.push(ah.to_path_buf());
                    match current_euid() {
                        Ok(euid) => {
                            if cli_cfg.preset.eq_ignore_ascii_case("agy") {
                                if let Some(parent) = ah.parent() {
                                    if let Err(e) = validate_dir_0700_owned(parent, euid) {
                                        issues.push(format!(
                                            "agy auth_home parent {} invalid: {e}",
                                            parent.display()
                                        ));
                                    }
                                }
                            }
                            if let Err(e) = validate_dir_0700_owned(ah, euid) {
                                issues.push(format!("auth_home {} invalid: {e}", ah.display()));
                            }
                        }
                        Err(e) => issues.push(format!("cannot determine euid: {e}")),
                    }
                    if login_file_exists(ah, &cli_cfg.preset) == Some(false) {
                        issues.push(format!("no expected login file found in {}", ah.display()));
                    }
                }
                if let Err(e) = validate_cli_executable(&cli_cfg.binary, &protected) {
                    issues.push(format!("binary invalid: {e}"));
                }
            } else {
                issues.push("missing 'cli' configuration".into());
            }
        }

        let live_info = live_profiles
            .as_ref()
            .and_then(|list| list.iter().find(|p| p.name == *pname));
        let loaded = live_info
            .map(|_| true)
            .or(live_profiles.as_ref().map(|_| false));
        let circuit_open = live_info.map(|p| p.circuit_open);
        let last_error_class = live_info.and_then(|p| p.last_error_class.clone());

        let mut fallback_triggered = None;
        if live {
            if live_profiles.is_none() {
                issues.push("daemon is unreachable for --live test".into());
            } else {
                match run_live_probe(&paths.socket_path, pname, &prof.default_model, &kind).await {
                    Ok(fb) => {
                        fallback_triggered = Some(fb);
                        if fb {
                            issues.push("live probe triggered ProviderFallback".into());
                        }
                    }
                    Err(e) => {
                        issues.push(format!("live probe failed: {e}"));
                    }
                }
            }
        }

        let prof_ok = issues.is_empty();
        if !prof_ok {
            all_ok = false;
        }
        results.push(json!({
            "name": pname,
            "kind": prof.kind,
            "ok": prof_ok,
            "loaded": loaded,
            "circuit_open": circuit_open,
            "last_error_class": last_error_class,
            "fallback_triggered": fallback_triggered,
            "issues": issues,
        }));
    }

    if let Some(ref only) = name_filter {
        if results.is_empty() {
            return Err(invalid(format!("provider '{only}' not found in config")));
        }
    }

    if json {
        let doc = json!({
            "ok": all_ok,
            "config_path": config_path,
            "live": live,
            "mode": "profiles",
            "profiles": results,
        });
        println!("{}", serde_json::to_string_pretty(&doc).unwrap());
    } else {
        for r in &results {
            let status = if r["ok"].as_bool() == Some(true) {
                "OK"
            } else {
                "FAIL"
            };
            println!(
                "[{status}] {} ({}) loaded={:?} circuit_open={:?} last_error={:?}",
                r["name"].as_str().unwrap_or(""),
                r["kind"].as_str().unwrap_or(""),
                r["loaded"],
                r["circuit_open"],
                r["last_error_class"],
            );
            if let Some(issues) = r["issues"].as_array() {
                for i in issues {
                    println!("  - {}", i.as_str().unwrap_or(""));
                }
            }
        }
    }
    Ok(if all_ok { 0 } else { 1 })
}

async fn run_live_probe(
    socket_path: &Path,
    profile_name: &str,
    model: &str,
    kind: &str,
) -> Result<bool, String> {
    // Snapshot event head before probing.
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
        .await
        .map_err(|e| format!("{e:?}"))?;
        let ResponsePayload::Events {
            events,
            dropped_before_seq,
        } = resp
        else {
            break;
        };
        if let Some(d) = dropped_before_seq {
            after_seq = after_seq.max(d);
        }
        if events.is_empty() {
            break;
        }
        if let Some(last) = events.last() {
            after_seq = after_seq.max(last.seq);
        }
    }

    let budget = if kind == "cli" { 16_000 } else { 1_024 };
    let spawned = send_request(
        socket_path,
        SyscallRequest::SpawnAgent {
            name: format!("probe-{profile_name}"),
            role: AgentRole::Elephant,
            parent_id: None,
            system_prompt: String::new(),
            token_budget: budget,
            max_context_tokens: Some(4_096),
            priority: Some(100),
            initial_scopes: vec![CapabilityScope::Infer {
                max_tokens_per_turn: 32,
                allowed_models: vec![model.to_string()],
            }],
            approval_scopes: vec![],
            path_bounds: None,
            ttl_secs: Some(60),
            require_approval: false,
            model: Some(model.to_string()),
            effort: None,
            max_calls_per_minute: None,
        },
    )
    .await
    .map_err(|e| format!("{e:?}"))?;
    let ResponsePayload::AgentSpawned { agent, .. } = spawned else {
        return Err("unexpected SpawnAgent response".into());
    };
    let aid: AgentId = agent.agent_id;

    let ask_res = send_request(
        socket_path,
        SyscallRequest::Ask {
            agent_id: aid,
            prompt: "Reply with OK.".to_string(),
            max_steps: Some(1),
            recall_query: None,
            recall_k: None,
            model: Some(model.to_string()),
            effort: None,
        },
    )
    .await;

    // Unconditionally kill probe agent before inspecting results.
    let _ = send_request(socket_path, SyscallRequest::KillAgent { agent_id: aid }).await;

    ask_res.map_err(|e| format!("{e:?}"))?;

    let ev_resp = send_request(
        socket_path,
        SyscallRequest::SubscribeEvents {
            after_seq,
            limit: Some(256),
            wait_ms: Some(0),
        },
    )
    .await
    .map_err(|e| format!("{e:?}"))?;
    let mut fallback_seen = false;
    if let ResponsePayload::Events { events, .. } = ev_resp {
        for ev in events {
            if ev.kind == "ProviderFallback" && ev.agent_id == Some(aid) {
                fallback_seen = true;
            }
        }
    }
    Ok(fallback_seen)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn det_profile() -> ProviderProfileConfig {
        ProviderProfileConfig {
            kind: "deterministic".into(),
            base_url: None,
            api_key_env: None,
            default_model: "deterministic".into(),
            default_effort: None,
            models: vec![],
            model_aliases: BTreeMap::new(),
            cassette_dir: None,
            cassette_mode: None,
            fallback_provider: None,
            fallback_model: None,
            cli: None,
        }
    }

    #[test]
    fn remove_provider_enforces_fallback_and_default_integrity() {
        let mut providers = BTreeMap::new();
        let mut fast = det_profile();
        fast.default_model = "fast-m".into();
        fast.fallback_provider = Some("offline".into());
        providers.insert("offline".into(), det_profile());
        providers.insert("fast".into(), fast);
        let mut cfg = FileConfig {
            default_provider: Some("fast".into()),
            providers: Some(providers),
            ..FileConfig::default()
        };

        // Cannot remove offline while fast references it as fallback.
        assert!(remove_provider_from_config(&mut cfg, "offline", None).is_err());

        // Removing default when 1 remains auto-promotes offline.
        remove_provider_from_config(&mut cfg, "fast", None).unwrap();
        assert_eq!(cfg.default_provider.as_deref(), Some("offline"));

        // Removing last yields empty Auto config.
        remove_provider_from_config(&mut cfg, "offline", None).unwrap();
        assert!(cfg.providers.is_none());
        assert!(cfg.default_provider.is_none());
    }

    #[test]
    fn login_command_enforces_agy_gemini_and_dbus_disabled() {
        let (envs, argv) = build_login_command(
            "claude",
            Path::new("/usr/bin/claude"),
            Path::new("/x/c"),
            false,
        )
        .unwrap();
        assert_eq!(envs, vec![("CLAUDE_CONFIG_DIR".into(), "/x/c".into())]);
        assert_eq!(argv, vec!["auth", "login"]);

        let (envs, argv) = build_login_command(
            "codex",
            Path::new("/usr/bin/codex"),
            Path::new("/x/cx"),
            false,
        )
        .unwrap();
        assert_eq!(envs, vec![("CODEX_HOME".into(), "/x/cx".into())]);
        assert_eq!(argv, vec!["login"]);

        assert!(
            build_login_command("agy", Path::new("/usr/bin/agy"), Path::new("/x/bad"), false)
                .is_err()
        );
        let (envs, argv) = build_login_command(
            "agy",
            Path::new("/usr/bin/agy"),
            Path::new("/x/agy/.gemini"),
            true,
        )
        .unwrap();
        assert!(envs.contains(&("DBUS_SESSION_BUS_ADDRESS".into(), "disabled:".into())));
        assert!(envs.contains(&("HOME".into(), "/x/agy".into())));
        assert_eq!(argv, vec!["login", "--no-browser"]);
    }
}
