use std::path::PathBuf;

use aether_kernel::infer::CassetteMode;
use aetherd::{start_daemon, DaemonConfig, ProviderConfig};
use clap::{Parser, ValueEnum};
use tracing_subscriber::EnvFilter;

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

#[derive(Debug, Parser)]
#[command(name = "aetherd", version, about = "AetherOS v0.1 kernel daemon")]
struct Cli {
    #[arg(long)]
    state_dir: Option<PathBuf>,

    #[arg(long)]
    socket: Option<PathBuf>,

    #[arg(long, value_enum, default_value_t = ProviderArg::Auto)]
    provider: ProviderArg,

    #[arg(long)]
    cassette_dir: Option<PathBuf>,

    #[arg(long, value_enum, default_value_t = CassetteModeArg::Replay)]
    cassette_mode: CassetteModeArg,

    #[arg(long, default_value_t = 4)]
    max_concurrent_turns: usize,

    #[arg(long, default_value = "/usr/bin/bwrap")]
    bwrap_bin: PathBuf,
}

fn default_state_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_STATE_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("aetheros");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(".local/state/aetheros");
        }
    }
    PathBuf::from("/tmp/aetheros")
}

fn openai_config_from_env() -> Result<ProviderConfig, String> {
    let base_url = std::env::var("AETHER_LLM_BASE_URL").unwrap_or_default();
    if base_url.trim().is_empty() {
        return Err("AETHER_LLM_BASE_URL must be set for openai provider".to_string());
    }
    let api_key = std::env::var("AETHER_LLM_API_KEY")
        .ok()
        .filter(|k| !k.trim().is_empty());
    let model = std::env::var("AETHER_LLM_MODEL")
        .ok()
        .filter(|m| !m.trim().is_empty())
        .unwrap_or_else(|| "gpt-4o-mini".to_string());
    Ok(ProviderConfig::OpenAi {
        base_url,
        api_key,
        model,
    })
}

fn resolve_provider(cli: &Cli, state_dir: &std::path::Path) -> Result<ProviderConfig, String> {
    match cli.provider {
        ProviderArg::Deterministic => Ok(ProviderConfig::Deterministic),
        ProviderArg::Openai => openai_config_from_env(),
        ProviderArg::Auto => {
            if std::env::var("AETHER_LLM_BASE_URL")
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false)
            {
                openai_config_from_env()
            } else {
                Ok(ProviderConfig::Deterministic)
            }
        }
        ProviderArg::Cassette => {
            let dir = cli
                .cassette_dir
                .clone()
                .unwrap_or_else(|| state_dir.join("cassettes"));
            let mode = match cli.cassette_mode {
                CassetteModeArg::Record => CassetteMode::Record,
                CassetteModeArg::Replay => CassetteMode::Replay,
            };
            let inner = if std::env::var("AETHER_LLM_BASE_URL")
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false)
            {
                openai_config_from_env()?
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

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let state_dir = cli
        .state_dir
        .clone()
        .or_else(|| {
            std::env::var("AETHER_STATE_DIR")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(default_state_dir);
    let socket_path = cli
        .socket
        .clone()
        .or_else(|| {
            std::env::var("AETHER_SOCKET")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| state_dir.join("aetherd.sock"));

    let provider = match resolve_provider(&cli, &state_dir) {
        Ok(p) => p,
        Err(msg) => {
            tracing::error!(error = %msg, "invalid provider configuration");
            std::process::exit(1);
        }
    };

    let config = DaemonConfig {
        state_dir,
        socket_path,
        provider,
        max_concurrent_turns: cli.max_concurrent_turns,
        bwrap_bin: cli.bwrap_bin,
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
