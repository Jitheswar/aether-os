pub mod audit;
pub mod backup;
pub mod breaker;
pub mod cli_provider;
pub mod config;
pub mod daemon;
pub mod lock;
pub mod metrics;
pub mod migrations;
pub mod net;
pub mod openai;
pub mod providers;
pub mod semfs;
pub mod state;

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aether_kernel::infer::{CassetteMode, CassetteStore, InferenceResponse};
use aether_kernel::KernelError;
use aether_proto::Effort;
use aether_sandbox::{CgroupMode, ResourceLimits, SeccompMode};
use rusqlite::Connection;
use uuid::Uuid;

pub use cli_provider::{CliFailureClass, CliPreset, CliProviderConfig};
pub use daemon::{start_daemon, DaemonError, DaemonHandle};

/// Configuration selecting the inference provider implementation used by `aetherd`.
#[derive(Clone)]
pub enum ProviderConfig {
    Deterministic,
    Cassette {
        dir: PathBuf,
        mode: CassetteMode,
        inner: Box<ProviderConfig>,
    },
    OpenAi {
        base_url: String,
        api_key: Option<String>,
        model: String,
    },
    Cli(CliProviderConfig),
}

impl fmt::Debug for ProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProviderConfig::Deterministic => write!(f, "Deterministic"),
            ProviderConfig::Cassette { dir, mode, inner } => f
                .debug_struct("Cassette")
                .field("dir", dir)
                .field("mode", mode)
                .field("inner", inner)
                .finish(),
            ProviderConfig::OpenAi {
                base_url,
                api_key,
                model,
            } => f
                .debug_struct("OpenAi")
                .field("base_url", base_url)
                .field("api_key", &api_key.as_ref().map(|_| "[REDACTED]"))
                .field("model", model)
                .finish(),
            ProviderConfig::Cli(cfg) => f.debug_tuple("Cli").field(cfg).finish(),
        }
    }
}

/// Optional per-profile `OpenAiCompatProvider` resilience overrides (fast offline circuit-breaker
/// testing). `None` on a profile keeps the production defaults.
#[derive(Debug, Clone)]
pub struct ProviderResilienceConfig {
    pub max_retries: u32,
    pub base_backoff_ms: u64,
    pub failure_threshold: u32,
    pub circuit_cooldown_ms: u64,
}

/// One named provider profile inside a [`ProviderRegistryConfig`].
#[derive(Debug, Clone)]
pub struct ProviderProfileSpec {
    pub provider: ProviderConfig,
    pub default_model: String,
    /// For questions and agents that choose no effort. It counts for all models of the profile.
    pub default_effort: Option<Effort>,
    pub models: Vec<String>,
    pub model_aliases: BTreeMap<String, String>,
    pub fallback_provider: Option<String>,
    pub fallback_model: Option<String>,
    pub resilience: Option<ProviderResilienceConfig>,
}

/// Multi-provider routing configuration (AetherOS v5.0 `ProviderRegistry`).
#[derive(Debug, Clone)]
pub struct ProviderRegistryConfig {
    pub default_provider: String,
    pub profiles: BTreeMap<String, ProviderProfileSpec>,
}

/// Runtime configuration passed to [`start_daemon`].
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub state_dir: PathBuf,
    pub socket_path: PathBuf,
    pub provider: ProviderConfig,
    /// The `default_effort` of `provider`. Profiles in `provider_registry` have their own.
    pub default_effort: Option<Effort>,
    /// Multi-provider routing. When `None`, `start_daemon` wraps `provider` into a single
    /// `"default"` profile.
    pub provider_registry: Option<ProviderRegistryConfig>,
    pub max_concurrent_turns: usize,
    pub bwrap_bin: PathBuf,
    pub systemd_run_bin: PathBuf,
    pub seccomp_mode: SeccompMode,
    pub cgroup_mode: CgroupMode,
    pub resource_limits: ResourceLimits,
    pub audit_hmac_key_path: Option<PathBuf>,
    /// The config file that the rest comes from, if there is one. No agent gets write access to it.
    pub config_path: Option<PathBuf>,
    /// The CLI profiles in that file. Agents are kept away from their login directories and
    /// programs even when `--provider` overrides the profiles.
    pub file_cli_profiles: BTreeMap<String, config::CliProfileConfig>,
    /// Active `--env-file` and sibling `env` paths protected from all agent access.
    pub protected_env_paths: Vec<PathBuf>,
    pub approval_timeout_ms: u64,
    pub min_trigger_interval_ms: u64,
    pub min_trigger_cooldown_ms: u64,
    /// Test-only escape hatch enabling loopback targets in `HttpFetch`.
    /// Must remain `false` in production and is never exposed via CLI/env/config files.
    pub allow_loopback_net_for_tests: bool,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        let state_dir = PathBuf::from("/tmp/aetheros");
        let socket_path = state_dir.join("aetherd.sock");
        Self {
            state_dir,
            socket_path,
            provider: ProviderConfig::Deterministic,
            default_effort: None,
            provider_registry: None,
            max_concurrent_turns: 4,
            bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
            systemd_run_bin: PathBuf::from("/usr/bin/systemd-run"),
            seccomp_mode: SeccompMode::Required,
            cgroup_mode: CgroupMode::Auto,
            resource_limits: ResourceLimits::default(),
            audit_hmac_key_path: None,
            config_path: None,
            file_cli_profiles: BTreeMap::new(),
            protected_env_paths: Vec::new(),
            approval_timeout_ms: 60_000,
            min_trigger_interval_ms: aether_kernel::trigger::DEFAULT_MIN_TRIGGER_INTERVAL_MS,
            min_trigger_cooldown_ms: aether_kernel::trigger::DEFAULT_MIN_TRIGGER_COOLDOWN_MS,
            allow_loopback_net_for_tests: false,
        }
    }
}

/// Filesystem-backed `CassetteStore` writing `<dir>/<hash>.<uuid>.tmp` (mode `0o600`)
/// and atomically renaming to `<dir>/<hash>.json`.
pub struct FileCassetteStore {
    dir: PathBuf,
}

impl FileCassetteStore {
    pub fn new(dir: PathBuf) -> Result<Self, std::io::Error> {
        fs::create_dir_all(&dir)?;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn validate_hash(hash: &str) -> Result<(), KernelError> {
        if hash.is_empty()
            || !hash
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(KernelError::InvalidInput(format!(
                "invalid cassette hash key: '{hash}'"
            )));
        }
        Ok(())
    }
}

impl CassetteStore for FileCassetteStore {
    fn load(&self, hash: &str) -> Result<Option<InferenceResponse>, KernelError> {
        Self::validate_hash(hash)?;
        let path = self.dir.join(format!("{hash}.json"));
        match fs::read(&path) {
            Ok(bytes) => {
                let resp = serde_json::from_slice(&bytes).map_err(|e| {
                    KernelError::Storage(format!("corrupt cassette {}: {e}", path.display()))
                })?;
                Ok(Some(resp))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(KernelError::Storage(format!(
                "read cassette {}: {e}",
                path.display()
            ))),
        }
    }

    fn save(&self, hash: &str, resp: &InferenceResponse) -> Result<(), KernelError> {
        Self::validate_hash(hash)?;
        let final_path = self.dir.join(format!("{hash}.json"));
        let tmp_path = self.dir.join(format!("{hash}.{}.tmp", Uuid::new_v4()));
        let bytes = serde_json::to_vec_pretty(resp)
            .map_err(|e| KernelError::Storage(format!("serialize cassette response: {e}")))?;

        let write_res = (|| -> Result<(), std::io::Error> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?;
            file.write_all(&bytes)?;
            file.sync_data()?;
            drop(file);
            fs::rename(&tmp_path, &final_path)?;
            Ok(())
        })();

        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(KernelError::Storage(format!(
                "write cassette {}: {err}",
                final_path.display()
            )));
        }

        if let Ok(dir_file) = fs::File::open(&self.dir) {
            let _ = dir_file.sync_all();
        }
        Ok(())
    }
}

fn ensure_regular_file_0600(path: &Path, create: bool) -> Result<(), std::io::Error> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(create)
        .create(create)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("sqlite path is not a regular file: {}", path.display()),
        ));
    }
    // Uses fchmod on the opened fd rather than path-based chmod.
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// Pre-creates `path` with mode `0o600` (without following symlinks), enforces `0o600` via
/// `fchmod`, opens a SQLite connection, and applies shared WAL pragmas (`journal_mode = WAL`,
/// `busy_timeout = 5000`, `foreign_keys = ON`, `wal_autocheckpoint = 1000`).
///
/// The caller is responsible for setting `PRAGMA synchronous = FULL` or `NORMAL`.
pub fn open_sqlite_0600(path: &Path) -> Result<Connection, rusqlite::Error> {
    if let Err(err) = ensure_regular_file_0600(path, true) {
        return Err(rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Null,
            Box::new(err),
        ));
    }

    let conn = Connection::open(path)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA busy_timeout = 5000;
         PRAGMA foreign_keys = ON;
         PRAGMA wal_autocheckpoint = 1000;",
    )?;
    enforce_sqlite_sidecar_0600(path);
    Ok(conn)
}

/// Best-effort enforcement of mode `0o600` on `<db>`, `<db>-wal`, and `<db>-shm`
/// using `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, regular-file check, and `fchmod`.
pub fn enforce_sqlite_sidecar_0600(path: &Path) {
    let _ = ensure_regular_file_0600(path, false);
    let base = path.as_os_str().to_string_lossy();
    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{base}{suffix}"));
        let _ = ensure_regular_file_0600(&sidecar, false);
    }
}

/// Returns current Unix epoch time in milliseconds.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
