//! Onboarding wizard (`aether init`) supporting both interactive TTY setup
//! and `--non-interactive` scriptable configuration.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use aether_proto::config::{validate_file_config_structure, FileConfig};
use aether_proto::{ErrorCode, ProtocolError};
use aether_sandbox::is_tty_stdin;
use clap::Args;
use serde_json::json;

use crate::config_edit::{
    default_config_path, default_env_path, ensure_auth_home_0700, save_config_file_atomic,
    upsert_env_file_entry,
};
use crate::daemon_ctl::{effective_daemon_paths, run_daemon_start_inner, DaemonStartOpts};
use crate::discover;
use crate::provider_ctl::{build_provider_profile, run_provider_login, ProviderProfileArgs};
use crate::CliError;

#[derive(Debug, Clone, Args)]
pub struct InitArgs {
    /// Skip interactive prompts; require `--mode` and validate all inputs up front
    #[arg(long)]
    pub non_interactive: bool,
    /// Onboarding track: `cli`, `cloud`, or `offline`
    #[arg(long)]
    pub mode: Option<String>,
    /// Profile name inside `config.json`
    #[arg(long)]
    pub provider_name: Option<String>,
    #[command(flatten)]
    pub profile: ProviderProfileArgs,
    /// Target `config.json` path (default `$XDG_CONFIG_HOME/aetheros/config.json`)
    #[arg(long)]
    pub config: Option<PathBuf>,
    /// Target `env` file path (default sibling `env` next to `config.json`)
    #[arg(long)]
    pub env_file: Option<PathBuf>,
    /// Allow overwriting an existing `config.json`
    #[arg(long)]
    pub force: bool,
    /// Start `aetherd` after writing configuration
    #[arg(long, conflicts_with = "no_start")]
    pub start: bool,
    /// Do not prompt to start `aetherd`
    #[arg(long, conflicts_with = "start")]
    pub no_start: bool,
    /// Override bubblewrap binary path for host probe
    #[arg(long, default_value = "/usr/bin/bwrap")]
    pub bwrap_bin: PathBuf,
    /// Override systemd-run binary path for host probe
    #[arg(long, default_value = "/usr/bin/systemd-run")]
    pub systemd_run_bin: PathBuf,
}

fn invalid(msg: impl Into<String>) -> CliError {
    CliError::Protocol(ProtocolError {
        code: ErrorCode::InvalidRequest,
        message: msg.into(),
    })
}

fn prompt_line(prompt: &str) -> Result<String, String> {
    eprint!("{prompt}");
    let _ = io::stderr().flush();
    let mut line = String::new();
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("failed to read input: {e}"))?;
    Ok(line.trim().to_string())
}

fn prompt_yes_no(prompt: &str, default_yes: bool) -> Result<bool, String> {
    let ans = prompt_line(prompt)?;
    if ans.is_empty() {
        return Ok(default_yes);
    }
    Ok(matches!(
        ans.to_ascii_lowercase().as_str(),
        "y" | "yes" | "true" | "1"
    ))
}

/// Runs `aether init`.
pub async fn run_init(
    mut args: InitArgs,
    cli_socket: Option<PathBuf>,
    cli_state_dir: Option<PathBuf>,
    json: bool,
) -> Result<u8, CliError> {
    if !args.non_interactive && !is_tty_stdin() {
        return Err(invalid(
            "stdin is not a terminal; re-run with --non-interactive --mode <cli|cloud|offline>",
        ));
    }

    // 1. Host sandbox probe.
    let probe = aether_sandbox::probe_sandbox_capabilities(&args.bwrap_bin, &args.systemd_run_bin);
    let doctor_ok = probe.openat2_available && probe.bwrap_available && probe.seccomp_available;
    if !doctor_ok {
        return Err(invalid(format!(
            "host sandbox probe failed (openat2={}, bwrap={}, seccomp={}); run 'aether doctor' for remediation",
            probe.openat2_available, probe.bwrap_available, probe.seccomp_available
        )));
    }
    if !probe.cgroup_v2_available && !json {
        eprintln!(
            "warning: cgroup v2 is unavailable; sandboxes will run without cgroup resource caps"
        );
    }

    // 2. Discover local CLIs (read-only, skips Omarchy shims).
    let discovery = discover::discover_from_env();

    // 3. Determine target config and env paths.
    let config_path = args
        .config
        .clone()
        .map(Ok)
        .unwrap_or_else(default_config_path)
        .map_err(invalid)?;
    let env_path = default_env_path(&config_path, args.env_file.as_deref());
    if std::fs::symlink_metadata(&config_path).is_ok() && !args.force {
        return Err(invalid(format!(
            "config file {} already exists; pass --force to overwrite",
            config_path.display()
        )));
    }

    let paths = effective_daemon_paths(
        cli_socket.clone(),
        cli_state_dir.clone(),
        Some(&config_path),
        true,
    )?;

    // 4. Resolve onboarding mode.
    let mode = match args.mode.clone() {
        Some(m) => m.trim().to_ascii_lowercase(),
        None => {
            eprintln!("AetherOS v6.0 Setup — choose inference mode:");
            eprintln!("  1) cli     (subscription CLI: claude, codex, agy, custom)");
            eprintln!("  2) cloud   (OpenAI-compatible API key stored in 0600 env file)");
            eprintln!("  3) offline (deterministic local provider for testing)");
            let choice = prompt_line("Mode [1-3, default 3]: ").map_err(invalid)?;
            match choice.as_str() {
                "1" | "cli" => "cli".into(),
                "2" | "cloud" => "cloud".into(),
                "" | "3" | "offline" => "offline".into(),
                other => return Err(invalid(format!("invalid mode '{other}'"))),
            }
        }
    };

    let (kind, default_name) = match mode.as_str() {
        "cli" => {
            if args.profile.preset.is_none() && !args.non_interactive {
                let first = discovery
                    .binaries
                    .first()
                    .map(|b| b.provider.as_str())
                    .unwrap_or("claude");
                let p = prompt_line(&format!(
                    "CLI preset [claude/codex/agy/custom, default {first}]: "
                ))
                .map_err(invalid)?;
                args.profile.preset = Some(if p.is_empty() { first.into() } else { p });
            }
            let preset_name =
                args.profile.preset.as_deref().ok_or_else(|| {
                    invalid("--mode cli requires --preset <claude|codex|agy|custom>")
                })?;
            ("cli", format!("{preset_name}-sub"))
        }
        "cloud" => {
            if args.profile.vendor.is_none() && !args.non_interactive {
                let v = prompt_line(
                    "Cloud vendor [openai/openrouter/gemini/groq/together/custom, default openai]: ",
                )
                .map_err(invalid)?;
                args.profile.vendor = Some(if v.is_empty() { "openai".into() } else { v });
            }
            let vendor_name = args
                .profile
                .vendor
                .as_deref()
                .ok_or_else(|| invalid("--mode cloud requires --vendor <NAME>"))?;
            ("openai", vendor_name.to_ascii_lowercase())
        }
        "offline" => ("deterministic", "offline".to_string()),
        other => {
            return Err(invalid(format!(
                "invalid --mode '{other}' (expected 'cli', 'cloud', or 'offline')"
            )));
        }
    };

    let profile_name = args.provider_name.clone().unwrap_or(default_name);

    let mut allow_unverified_confirmed = false;
    if !args.non_interactive
        && mode == "cli"
        && args
            .profile
            .preset
            .as_deref()
            .is_some_and(|p| p.eq_ignore_ascii_case("agy") || p.eq_ignore_ascii_case("custom"))
        && !args.profile.allow_unverified_tool_isolation
    {
        allow_unverified_confirmed = prompt_yes_no(
            "Warning: this preset lacks verified zero-tool isolation (Goldfish disallowed). Enable allow_unverified_tool_isolation? [y/N]: ",
            false,
        )
        .map_err(invalid)?;
    }

    let prompt_key_tty = !args.non_interactive
        && mode == "cloud"
        && !args.profile.api_key_stdin
        && !args.profile.api_key_from_env;

    let (profile, env_entry) = build_provider_profile(
        &profile_name,
        kind,
        &args.profile,
        &paths.state_dir,
        &config_path,
        &env_path,
        &[],
        prompt_key_tty,
        allow_unverified_confirmed,
    )
    .map_err(invalid)?;

    let auth_home_to_create = profile.cli.as_ref().and_then(|c| {
        c.auth_home
            .as_ref()
            .map(|ah| (ah.clone(), c.preset.clone()))
    });
    let mut providers = BTreeMap::new();
    providers.insert(profile_name.clone(), profile);
    let cfg = FileConfig {
        default_provider: Some(profile_name.clone()),
        providers: Some(providers),
        ..FileConfig::default()
    };
    validate_file_config_structure(&cfg).map_err(invalid)?;

    // 5. Atomic 0700/0600 writes (only after full config validation succeeds).
    if let Some((ah, preset)) = auth_home_to_create {
        ensure_auth_home_0700(&ah, &preset).map_err(invalid)?;
    }
    let wrote_env = if let Some((k, v)) = env_entry {
        upsert_env_file_entry(&env_path, &k, &v).map_err(invalid)?;
        Some(env_path.clone())
    } else {
        None
    };
    save_config_file_atomic(&config_path, &cfg).map_err(invalid)?;

    // 6. Optional interactive login for CLI mode.
    if !args.non_interactive
        && mode == "cli"
        && args.profile.preset.as_deref() != Some("custom")
        && prompt_yes_no(
            "Run interactive login for this CLI profile now? [y/N]: ",
            false,
        )
        .map_err(invalid)?
    {
        let _ = run_provider_login(
            profile_name.clone(),
            Some(config_path.clone()),
            false,
            cli_socket.clone(),
            cli_state_dir.clone(),
        )?;
    }

    // 7. Optional daemon start.
    let should_start = if args.start {
        true
    } else if args.no_start || args.non_interactive {
        false
    } else {
        prompt_yes_no("Start aetherd now? [Y/n]: ", true).map_err(invalid)?
    };
    let mut started = false;
    if should_start {
        let code = run_daemon_start_inner(
            DaemonStartOpts {
                cli_socket,
                cli_state_dir,
                config: Some(config_path.clone()),
                env_file: wrote_env.clone(),
                no_config: false,
                foreground: false,
                log_file: None,
                timeout_ms: None,
                aetherd_bin: None,
                json: false,
            },
            json,
        )
        .await?;
        started = code == 0;
    }

    if json {
        let doc = json!({
            "config_path": config_path,
            "env_path": wrote_env,
            "provider": profile_name,
            "mode": mode,
            "started": started,
            "doctor_ok": doctor_ok,
        });
        println!("{}", serde_json::to_string_pretty(&doc).unwrap());
    } else {
        println!(
            "initialized AetherOS config at {} (provider '{profile_name}', mode={mode}, started={started})",
            config_path.display()
        );
        if let Some(ep) = wrote_env {
            println!("stored API key in {} (mode 0600)", ep.display());
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[test]
    fn non_interactive_offline_and_cloud_exclude_secrets_from_config() {
        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("cfg/aetheros/config.json");
        let env_path = tmp.path().join("cfg/aetheros/env");
        let state = tmp.path().join("state");

        // Offline profile builds cleanly and validates.
        let (offline_prof, env_entry) = build_provider_profile(
            "offline",
            "deterministic",
            &ProviderProfileArgs::default(),
            &state,
            &cfg_path,
            &env_path,
            &[],
            false,
            false,
        )
        .unwrap();
        assert!(env_entry.is_none());
        let mut providers = BTreeMap::new();
        providers.insert("offline".into(), offline_prof);
        let cfg = FileConfig {
            default_provider: Some("offline".into()),
            providers: Some(providers),
            ..FileConfig::default()
        };
        save_config_file_atomic(&cfg_path, &cfg).unwrap();
        assert_eq!(
            std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Cloud profile puts env var name only in config.json.
        let cloud_args = ProviderProfileArgs {
            vendor: Some("openai".into()),
            ..Default::default()
        };
        let (cloud_prof, _) = build_provider_profile(
            "openai",
            "openai",
            &cloud_args,
            &state,
            &cfg_path,
            &env_path,
            &[],
            false,
            false,
        )
        .unwrap();
        assert_eq!(cloud_prof.api_key_env.as_deref(), Some("OPENAI_API_KEY"));
        let serialized = serde_json::to_string(&cloud_prof).unwrap();
        assert!(!serialized.contains("sk-"));
    }
}
