pub mod audit;
pub mod daemon;
pub mod lock;
pub mod openai;
pub mod semfs;
pub mod state;

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aether_kernel::infer::{CassetteMode, CassetteStore, InferenceResponse};
use aether_kernel::KernelError;
use rusqlite::Connection;
use uuid::Uuid;

pub use daemon::{start_daemon, DaemonError, DaemonHandle};

/// Configuration selecting the `InferenceProvider` implementation used by `aetherd`.
#[derive(Debug, Clone)]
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
}

/// Runtime configuration passed to [`start_daemon`].
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub state_dir: PathBuf,
    pub socket_path: PathBuf,
    pub provider: ProviderConfig,
    pub max_concurrent_turns: usize,
    pub bwrap_bin: PathBuf,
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

/// Pre-creates `path` with mode `0o600`, enforces `0o600`, opens a SQLite connection,
/// and applies shared WAL pragmas (`journal_mode = WAL`, `busy_timeout = 5000`,
/// `foreign_keys = ON`, `wal_autocheckpoint = 1000`).
///
/// The caller is responsible for setting `PRAGMA synchronous = FULL` or `NORMAL`.
pub fn open_sqlite_0600(path: &Path) -> Result<Connection, rusqlite::Error> {
    if let Ok(file) = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
    {
        drop(file);
    }
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));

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

/// Best-effort enforcement of mode `0o600` on `<db>`, `<db>-wal`, and `<db>-shm`.
pub fn enforce_sqlite_sidecar_0600(path: &Path) {
    let perms = fs::Permissions::from_mode(0o600);
    let _ = fs::set_permissions(path, perms.clone());
    let base = path.as_os_str().to_string_lossy();
    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{base}{suffix}"));
        if sidecar.exists() {
            let _ = fs::set_permissions(&sidecar, perms.clone());
        }
    }
}

/// Returns current Unix epoch time in milliseconds.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
