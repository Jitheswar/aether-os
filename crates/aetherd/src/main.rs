use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use aether_kernel::infer::CassetteMode;
use aether_proto::config::{parse_env_file, MAX_ENV_FILE_BYTES};
use aether_proto::Effort;
use aether_sandbox::{read_owned_private_file, CgroupMode, ResourceLimits, SeccompMode};
use aetherd::backup::{restore_backup_dir, verify_backup_dir};
use aetherd::config::{
    file_config_to_registry_config, init_logging, load_config_file, read_private_file_0600,
    FileConfig, LogFormat,
};
use aetherd::{start_daemon, DaemonConfig, ProviderConfig, ProviderRegistryConfig};
use clap::{Parser, ValueEnum};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProviderArg {
    Auto,
    Deterministic,
    Openai,
    Cassette,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CassetteModeArg {
    Record,
    Replay,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum LogFormatArg {
    Pretty,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum SeccompModeArg {
    Required,
    Disabled,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CgroupModeArg {
    Required,
    Auto,
    Disabled,
}

#[derive(Debug, Parser)]
#[command(name = "aetherd", version, about = "AetherOS v6.0 kernel daemon")]
struct Cli {
    #[arg(long, conflicts_with = "no_config")]
    config: Option<PathBuf>,

    /// Disable default config.json and sibling env auto-discovery.
    #[arg(long, conflicts_with_all = ["config", "env_file"])]
    no_config: bool,

    /// Path to a strict 0600 KEY=VALUE env file loaded only into provider env_lookup.
    #[arg(long, conflicts_with = "no_config")]
    env_file: Option<PathBuf>,

    #[arg(long)]
    state_dir: Option<PathBuf>,

    #[arg(long)]
    socket: Option<PathBuf>,

    #[arg(long, value_enum)]
    provider: Option<ProviderArg>,

    #[arg(long)]
    cassette_dir: Option<PathBuf>,

    #[arg(long, value_enum)]
    cassette_mode: Option<CassetteModeArg>,

    #[arg(long)]
    max_concurrent_turns: Option<usize>,

    #[arg(long)]
    bwrap_bin: Option<PathBuf>,

    #[arg(long)]
    systemd_run_bin: Option<PathBuf>,

    #[arg(long, value_enum)]
    seccomp_mode: Option<SeccompModeArg>,

    #[arg(long, value_enum)]
    cgroup_mode: Option<CgroupModeArg>,

    #[arg(long)]
    max_pids: Option<u32>,

    #[arg(long)]
    memory_max_bytes: Option<u64>,

    #[arg(long)]
    cpu_quota_percent: Option<u32>,

    #[arg(long)]
    audit_hmac_key: Option<PathBuf>,

    #[arg(long, value_enum)]
    log_format: Option<LogFormatArg>,

    /// Offline backup verification mode (exits without starting daemon).
    #[arg(long, conflicts_with = "restore_from")]
    verify_backup: Option<PathBuf>,

    /// Offline atomic backup restore mode (exits without starting daemon).
    #[arg(long, conflicts_with = "verify_backup")]
    restore_from: Option<PathBuf>,

    /// Allow --restore-from to overwrite existing databases in --state-dir.
    #[arg(long)]
    force: bool,
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.trim().is_empty())
}

fn default_state_dir() -> PathBuf {
    if let Some(xdg) = env_nonempty("XDG_STATE_HOME") {
        return PathBuf::from(xdg).join("aetheros");
    }
    if let Some(home) = env_nonempty("HOME") {
        return PathBuf::from(home).join(".local/state/aetheros");
    }
    PathBuf::from("/tmp/aetheros")
}

fn default_config_path(xdg_config_home: Option<&str>, home: Option<&str>) -> Option<PathBuf> {
    if let Some(xdg) = xdg_config_home.filter(|s| !s.trim().is_empty()) {
        let p = Path::new(xdg);
        if p.is_absolute() {
            return Some(p.join("aetheros/config.json"));
        }
    }
    home.filter(|s| !s.trim().is_empty())
        .map(|h| PathBuf::from(h).join(".config/aetheros/config.json"))
}

#[derive(Debug, Clone, Default)]
struct ConfigResolutionInputs<'a> {
    cli_config: Option<PathBuf>,
    env_config: Option<PathBuf>,
    cli_env_file: Option<PathBuf>,
    env_env_file: Option<PathBuf>,
    no_config: bool,
    has_state_dir_override: bool,
    has_socket_override: bool,
    has_provider_override: bool,
    has_llm_url_override: bool,
    is_offline_backup_mode: bool,
    xdg_config_home: Option<&'a str>,
    home: Option<&'a str>,
}

fn absolutize_path(path: PathBuf) -> PathBuf {
    if path.is_absolute() {
        path
    } else {
        std::path::absolute(&path).unwrap_or(path)
    }
}

fn env_path_sibling(cfg_path: &Path) -> Option<PathBuf> {
    let parent = cfg_path.parent()?;
    if parent.as_os_str().is_empty() {
        Some(PathBuf::from("env"))
    } else {
        Some(parent.join("env"))
    }
}

/// Pure resolver implementing isolated default `config.json` + sibling `env` auto-discovery.
/// Suppresses default discovery whenever any of the 10 overrides is active.
fn resolve_config_and_env_paths_with<F>(
    inp: ConfigResolutionInputs<'_>,
    path_exists: F,
) -> (Option<PathBuf>, Option<(PathBuf, bool)>)
where
    F: Fn(&Path) -> bool,
{
    let config_path = if let Some(p) = inp.cli_config {
        Some(absolutize_path(p))
    } else if let Some(p) = inp.env_config {
        Some(absolutize_path(p))
    } else if inp.no_config
        || inp.has_state_dir_override
        || inp.has_socket_override
        || inp.has_provider_override
        || inp.has_llm_url_override
        || inp.is_offline_backup_mode
    {
        None
    } else {
        default_config_path(inp.xdg_config_home, inp.home).filter(|p| path_exists(p))
    };

    let env_file_path = if let Some(p) = inp.cli_env_file {
        Some((absolutize_path(p), true))
    } else if let Some(p) = inp.env_env_file {
        Some((absolutize_path(p), true))
    } else if let Some(ref cfg_p) = config_path {
        env_path_sibling(cfg_p)
            .filter(|p| path_exists(p))
            .map(|p| (p, false))
    } else {
        None
    };

    (config_path, env_file_path)
}

fn load_env_file_map(path: &Path) -> Result<BTreeMap<String, String>, String> {
    let bytes = read_owned_private_file(path, MAX_ENV_FILE_BYTES, false).map_err(|e| {
        format!(
            "env file security check failed for {}: {e} (fix: chmod 600 {} or pass --no-config)",
            path.display(),
            path.display()
        )
    })?;
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("env file {} must be valid UTF-8", path.display()))?;
    parse_env_file(&text).map_err(|e| format!("invalid env file {}: {e}", path.display()))
}

fn parse_provider(s: &str) -> Result<ProviderArg, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(ProviderArg::Auto),
        "deterministic" => Ok(ProviderArg::Deterministic),
        "openai" => Ok(ProviderArg::Openai),
        "cassette" => Ok(ProviderArg::Cassette),
        other => Err(format!("invalid provider '{other}'")),
    }
}

fn parse_cassette_mode(s: &str) -> Result<CassetteModeArg, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "record" => Ok(CassetteModeArg::Record),
        "replay" => Ok(CassetteModeArg::Replay),
        other => Err(format!("invalid cassette_mode '{other}'")),
    }
}

fn parse_seccomp_mode(s: &str) -> Result<SeccompMode, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "required" => Ok(SeccompMode::Required),
        "disabled" => Ok(SeccompMode::Disabled),
        other => Err(format!("invalid seccomp_mode '{other}'")),
    }
}

fn parse_cgroup_mode(s: &str) -> Result<CgroupMode, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "required" => Ok(CgroupMode::Required),
        "auto" => Ok(CgroupMode::Auto),
        "disabled" => Ok(CgroupMode::Disabled),
        other => Err(format!("invalid cgroup_mode '{other}'")),
    }
}

fn openai_config(file_cfg: &FileConfig) -> Result<ProviderConfig, String> {
    let base_url = env_nonempty("AETHER_LLM_BASE_URL")
        .or_else(|| file_cfg.llm_base_url.clone())
        .unwrap_or_default();
    if base_url.trim().is_empty() {
        return Err(
            "AETHER_LLM_BASE_URL (or config llm_base_url) must be set for openai provider"
                .to_string(),
        );
    }
    let api_key = env_nonempty("AETHER_LLM_API_KEY");
    let model = env_nonempty("AETHER_LLM_MODEL")
        .or_else(|| file_cfg.llm_model.clone())
        .unwrap_or_else(|| "gpt-4o-mini".to_string());
    Ok(ProviderConfig::OpenAi {
        base_url,
        api_key,
        model,
    })
}

/// The default effort for the provider of `openai_config`. Profiles in the config file have theirs.
fn llm_effort(file_cfg: &FileConfig) -> Result<Option<Effort>, String> {
    match env_nonempty("AETHER_LLM_EFFORT") {
        Some(s) => s.trim().parse().map(Some),
        None => Ok(file_cfg.llm_effort),
    }
}

fn resolve_provider(
    cli: &Cli,
    file_cfg: &FileConfig,
    state_dir: &std::path::Path,
) -> Result<ProviderConfig, String> {
    let provider_arg = match cli.provider {
        Some(p) => p,
        None => match file_cfg.provider.as_deref() {
            Some(s) => parse_provider(s)?,
            None => ProviderArg::Auto,
        },
    };
    let cassette_mode = match cli.cassette_mode {
        Some(m) => m,
        None => match file_cfg.cassette_mode.as_deref() {
            Some(s) => parse_cassette_mode(s)?,
            None => CassetteModeArg::Replay,
        },
    };
    let has_base_url = env_nonempty("AETHER_LLM_BASE_URL")
        .or_else(|| file_cfg.llm_base_url.clone())
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);

    match provider_arg {
        ProviderArg::Deterministic => Ok(ProviderConfig::Deterministic),
        ProviderArg::Openai => openai_config(file_cfg),
        ProviderArg::Auto => {
            if has_base_url {
                openai_config(file_cfg)
            } else {
                Ok(ProviderConfig::Deterministic)
            }
        }
        ProviderArg::Cassette => {
            let dir = cli
                .cassette_dir
                .clone()
                .or_else(|| file_cfg.cassette_dir.clone())
                .unwrap_or_else(|| state_dir.join("cassettes"));
            let mode = match cassette_mode {
                CassetteModeArg::Record => CassetteMode::Record,
                CassetteModeArg::Replay => CassetteMode::Replay,
            };
            let inner = if has_base_url {
                openai_config(file_cfg)?
            } else {
                ProviderConfig::Deterministic
            };
            Ok(ProviderConfig::Cassette {
                dir,
                mode,
                inner: Box::new(inner),
            })
        }
    }
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    let terminate = async {
        if let Some(s) = sigterm.as_mut() {
            s.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

#[tokio::main]
async fn main() {
    // Restrict newly created files/dirs immediately before any I/O.
    unsafe {
        libc::umask(0o077);
    }

    let cli = Cli::parse();

    let xdg_config_home = env_nonempty("XDG_CONFIG_HOME");
    let home_dir = env_nonempty("HOME");
    let (config_path, env_file_path) = resolve_config_and_env_paths_with(
        ConfigResolutionInputs {
            cli_config: cli.config.clone(),
            env_config: env_nonempty("AETHER_CONFIG").map(PathBuf::from),
            cli_env_file: cli.env_file.clone(),
            env_env_file: env_nonempty("AETHER_ENV_FILE").map(PathBuf::from),
            no_config: cli.no_config,
            has_state_dir_override: cli.state_dir.is_some()
                || env_nonempty("AETHER_STATE_DIR").is_some(),
            has_socket_override: cli.socket.is_some() || env_nonempty("AETHER_SOCKET").is_some(),
            has_provider_override: cli.provider.is_some(),
            has_llm_url_override: env_nonempty("AETHER_LLM_BASE_URL").is_some(),
            is_offline_backup_mode: cli.verify_backup.is_some() || cli.restore_from.is_some(),
            xdg_config_home: xdg_config_home.as_deref(),
            home: home_dir.as_deref(),
        },
        |p| std::fs::symlink_metadata(p).is_ok(),
    );
    let file_cfg = match config_path {
        Some(ref path) => match load_config_file(path) {
            Ok(c) => c,
            Err(err) => {
                eprintln!(
                    "failed to load config {}: {err} (fix: chmod 600 {} or pass --no-config)",
                    path.display(),
                    path.display()
                );
                std::process::exit(1);
            }
        },
        None => FileConfig::default(),
    };
    let env_map = match env_file_path {
        Some((ref path, _explicit)) => match load_env_file_map(path) {
            Ok(m) => m,
            Err(msg) => {
                eprintln!("{msg}");
                std::process::exit(1);
            }
        },
        None => BTreeMap::new(),
    };
    let mut protected_env_paths = Vec::new();
    if let Some((ref path, _)) = env_file_path {
        protected_env_paths.push(path.clone());
    }
    if let Some(ref cfg_path) = config_path {
        if let Some(sibling) = env_path_sibling(cfg_path) {
            if !protected_env_paths.contains(&sibling) {
                protected_env_paths.push(sibling);
            }
        }
    }

    // Strict precedence: CLI > env > config > builtin default.
    let log_format = match cli.log_format {
        Some(LogFormatArg::Pretty) => LogFormat::Pretty,
        Some(LogFormatArg::Json) => LogFormat::Json,
        None => match env_nonempty("AETHER_LOG_FORMAT") {
            Some(s) => match s.parse::<LogFormat>() {
                Ok(f) => f,
                Err(msg) => {
                    eprintln!("{msg}");
                    std::process::exit(1);
                }
            },
            None => file_cfg.log_format.unwrap_or(LogFormat::Pretty),
        },
    };
    init_logging(log_format);

    let state_dir = cli
        .state_dir
        .clone()
        .or_else(|| env_nonempty("AETHER_STATE_DIR").map(PathBuf::from))
        .or_else(|| file_cfg.state_dir.clone())
        .unwrap_or_else(default_state_dir);

    if cli.force && cli.restore_from.is_none() {
        eprintln!("--force requires --restore-from");
        std::process::exit(2);
    }

    // Handle offline backup verify / restore modes BEFORE provider/socket initialization.
    if cli.verify_backup.is_some() || cli.restore_from.is_some() {
        let key_path = cli
            .audit_hmac_key
            .clone()
            .or_else(|| env_nonempty("AETHER_AUDIT_HMAC_KEY").map(PathBuf::from))
            .or_else(|| file_cfg.audit_hmac_key_path.clone());
        let hmac_key = match key_path {
            Some(ref p) => {
                match read_private_file_0600(
                    p,
                    aetherd::audit::MAX_HMAC_KEY_BYTES,
                    "audit HMAC key",
                ) {
                    Ok(b) if b.is_empty() => {
                        eprintln!("audit HMAC key {} must not be empty", p.display());
                        std::process::exit(1);
                    }
                    Ok(b) => Some(b),
                    Err(err) => {
                        eprintln!("failed to read audit HMAC key {}: {err}", p.display());
                        std::process::exit(1);
                    }
                }
            }
            None => None,
        };
        let res = if let Some(ref bdir) = cli.verify_backup {
            verify_backup_dir(bdir, hmac_key.as_deref())
        } else {
            let bdir = cli.restore_from.as_ref().unwrap();
            restore_backup_dir(bdir, &state_dir, hmac_key.as_deref(), cli.force)
        };
        match res {
            Ok(report) => {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
                std::process::exit(0);
            }
            Err(pe) => {
                eprintln!("{:?}: {}", pe.code, pe.message);
                std::process::exit(1);
            }
        }
    }
    let socket_path = cli
        .socket
        .clone()
        .or_else(|| env_nonempty("AETHER_SOCKET").map(PathBuf::from))
        .or_else(|| file_cfg.socket_path.clone())
        .unwrap_or_else(|| state_dir.join("aetherd.sock"));

    let (provider, provider_registry): (ProviderConfig, Option<ProviderRegistryConfig>) =
        if cli.provider.is_some() {
            match resolve_provider(&cli, &file_cfg, &state_dir) {
                Ok(p) => (p, None),
                Err(msg) => {
                    tracing::error!(error = %msg, "invalid provider configuration");
                    std::process::exit(1);
                }
            }
        } else if file_cfg.providers.as_ref().is_some_and(|m| !m.is_empty()) {
            match file_config_to_registry_config(&file_cfg, &state_dir, |k| {
                std::env::var(k).ok().or_else(|| env_map.get(k).cloned())
            }) {
                Ok(reg) => (ProviderConfig::Deterministic, Some(reg)),
                Err(msg) => {
                    tracing::error!(error = %msg, "invalid multi-provider configuration");
                    std::process::exit(1);
                }
            }
        } else {
            match resolve_provider(&cli, &file_cfg, &state_dir) {
                Ok(p) => (p, None),
                Err(msg) => {
                    tracing::error!(error = %msg, "invalid provider configuration");
                    std::process::exit(1);
                }
            }
        };

    let default_effort = match llm_effort(&file_cfg) {
        Ok(effort) => effort,
        Err(msg) => {
            tracing::error!(error = %msg, "invalid AETHER_LLM_EFFORT");
            std::process::exit(1);
        }
    };

    let seccomp_mode = match cli.seccomp_mode {
        Some(SeccompModeArg::Required) => SeccompMode::Required,
        Some(SeccompModeArg::Disabled) => SeccompMode::Disabled,
        None => match file_cfg.seccomp_mode.as_deref() {
            Some(s) => match parse_seccomp_mode(s) {
                Ok(m) => m,
                Err(msg) => {
                    tracing::error!(error = %msg, "invalid seccomp_mode");
                    std::process::exit(1);
                }
            },
            None => SeccompMode::Required,
        },
    };

    let cgroup_mode = match cli.cgroup_mode {
        Some(CgroupModeArg::Required) => CgroupMode::Required,
        Some(CgroupModeArg::Auto) => CgroupMode::Auto,
        Some(CgroupModeArg::Disabled) => CgroupMode::Disabled,
        None => match file_cfg.cgroup_mode.as_deref() {
            Some(s) => match parse_cgroup_mode(s) {
                Ok(m) => m,
                Err(msg) => {
                    tracing::error!(error = %msg, "invalid cgroup_mode");
                    std::process::exit(1);
                }
            },
            None => CgroupMode::Auto,
        },
    };

    let defaults = ResourceLimits::default();
    let rl_file = file_cfg.resource_limits.as_ref();
    let resource_limits = ResourceLimits {
        max_pids: cli
            .max_pids
            .or_else(|| rl_file.and_then(|r| r.max_pids))
            .unwrap_or(defaults.max_pids),
        memory_max_bytes: cli
            .memory_max_bytes
            .or_else(|| rl_file.and_then(|r| r.memory_max_bytes))
            .unwrap_or(defaults.memory_max_bytes),
        cpu_quota_percent: cli
            .cpu_quota_percent
            .or_else(|| rl_file.and_then(|r| r.cpu_quota_percent))
            .or(defaults.cpu_quota_percent),
    };

    let file_cli_profiles = file_cfg
        .providers
        .iter()
        .flatten()
        .filter_map(|(name, profile)| Some((name.clone(), profile.cli.clone()?)))
        .collect();

    let config = DaemonConfig {
        state_dir,
        socket_path,
        provider,
        default_effort,
        provider_registry,
        max_concurrent_turns: cli
            .max_concurrent_turns
            .or(file_cfg.max_concurrent_turns)
            .unwrap_or(4),
        bwrap_bin: cli
            .bwrap_bin
            .or(file_cfg.bwrap_bin)
            .unwrap_or_else(|| PathBuf::from("/usr/bin/bwrap")),
        systemd_run_bin: cli
            .systemd_run_bin
            .or(file_cfg.systemd_run_bin)
            .unwrap_or_else(|| PathBuf::from("/usr/bin/systemd-run")),
        seccomp_mode,
        cgroup_mode,
        resource_limits,
        audit_hmac_key_path: cli.audit_hmac_key.or(file_cfg.audit_hmac_key_path),
        config_path,
        file_cli_profiles,
        protected_env_paths,
        approval_timeout_ms: 60_000,
        min_trigger_interval_ms: aether_kernel::trigger::DEFAULT_MIN_TRIGGER_INTERVAL_MS,
        min_trigger_cooldown_ms: aether_kernel::trigger::DEFAULT_MIN_TRIGGER_COOLDOWN_MS,
        allow_loopback_net_for_tests: false,
    };

    let handle = match start_daemon(config).await {
        Ok(h) => h,
        Err(err) => {
            tracing::error!(error = %err, "failed to start aetherd");
            std::process::exit(1);
        }
    };

    tracing::info!(
        socket = %handle.socket_path().display(),
        state_dir = %handle.state_dir().display(),
        "aetherd listening"
    );

    let shutdown_tok = handle.shutdown_token();
    let wait_fut = handle.wait();
    tokio::pin!(wait_fut);

    let result = tokio::select! {
        res = &mut wait_fut => res,
        _ = wait_for_shutdown_signal() => {
            shutdown_tok.cancel();
            wait_fut.await
        }
    };

    if let Err(err) = result {
        tracing::error!(error = %err, "aetherd exited with error");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_discovery_respects_all_ten_suppression_overrides() {
        let def_cfg = PathBuf::from("/xdg/aetheros/config.json");
        let def_env = PathBuf::from("/xdg/aetheros/env");
        let exists = |p: &Path| p == def_cfg || p == def_env;

        // Baseline: all overrides unset -> auto-discovers config.json and sibling env.
        let (cfg, env) = resolve_config_and_env_paths_with(
            ConfigResolutionInputs {
                xdg_config_home: Some("/xdg"),
                home: Some("/home/u"),
                ..Default::default()
            },
            exists,
        );
        assert_eq!(cfg, Some(def_cfg.clone()));
        assert_eq!(env, Some((def_env.clone(), false)));

        // Relative XDG_CONFIG_HOME falls back to $HOME/.config/aetheros/config.json.
        let home_cfg = PathBuf::from("/home/u/.config/aetheros/config.json");
        let (cfg, env) = resolve_config_and_env_paths_with(
            ConfigResolutionInputs {
                xdg_config_home: Some("relative/xdg"),
                home: Some("/home/u"),
                ..Default::default()
            },
            |p| p == home_cfg,
        );
        assert_eq!(cfg, Some(home_cfg));
        assert_eq!(env, None);

        // Explicit --config and AETHER_CONFIG take precedence (and discover sibling env).
        let custom_cfg = PathBuf::from("/custom/c.json");
        let custom_env = PathBuf::from("/custom/env");
        let (cfg, env) = resolve_config_and_env_paths_with(
            ConfigResolutionInputs {
                cli_config: Some(custom_cfg.clone()),
                xdg_config_home: Some("/xdg"),
                ..Default::default()
            },
            |p| p == custom_env || p == def_cfg,
        );
        assert_eq!(cfg, Some(custom_cfg.clone()));
        assert_eq!(env, Some((custom_env.clone(), false)));

        let (cfg, env) = resolve_config_and_env_paths_with(
            ConfigResolutionInputs {
                env_config: Some(custom_cfg.clone()),
                cli_env_file: Some(PathBuf::from("/explicit/env")),
                xdg_config_home: Some("/xdg"),
                ..Default::default()
            },
            exists,
        );
        assert_eq!(cfg, Some(custom_cfg));
        assert_eq!(env, Some((PathBuf::from("/explicit/env"), true)));

        // Each of the 8 suppression flags/envs disables default auto-discovery.
        let suppressors: Vec<ConfigResolutionInputs<'_>> = vec![
            ConfigResolutionInputs {
                no_config: true,
                xdg_config_home: Some("/xdg"),
                ..Default::default()
            },
            ConfigResolutionInputs {
                has_state_dir_override: true,
                xdg_config_home: Some("/xdg"),
                ..Default::default()
            },
            ConfigResolutionInputs {
                has_socket_override: true,
                xdg_config_home: Some("/xdg"),
                ..Default::default()
            },
            ConfigResolutionInputs {
                has_provider_override: true,
                xdg_config_home: Some("/xdg"),
                ..Default::default()
            },
            ConfigResolutionInputs {
                has_llm_url_override: true,
                xdg_config_home: Some("/xdg"),
                ..Default::default()
            },
            ConfigResolutionInputs {
                is_offline_backup_mode: true,
                xdg_config_home: Some("/xdg"),
                ..Default::default()
            },
        ];
        for (i, inp) in suppressors.into_iter().enumerate() {
            let (cfg, env) = resolve_config_and_env_paths_with(inp, exists);
            assert_eq!(
                (cfg, env),
                (None, None),
                "suppressor #{i} must disable auto-discovery"
            );
        }

        // Bare relative --config config.json resolves against cwd and discovers sibling ./env.
        let cwd = std::env::current_dir().unwrap();
        let rel_cfg = cwd.join("config.json");
        let rel_env = cwd.join("env");
        let (cfg, env) = resolve_config_and_env_paths_with(
            ConfigResolutionInputs {
                cli_config: Some(PathBuf::from("config.json")),
                ..Default::default()
            },
            |p| p == rel_env,
        );
        assert_eq!(cfg, Some(rel_cfg));
        assert_eq!(env, Some((rel_env, false)));
    }
}
