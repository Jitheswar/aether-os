//! Atomic `0600` `config.json` and `env` file helpers shared by `init`, `provider`,
//! and `daemon` subcommands.
//!
//! All schema validation and `env` parsing delegate to `aether_proto::config`, and
//! all private file/directory operations delegate to `aether_sandbox`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use aether_proto::config::{
    is_denied_env_key, parse_env_file, validate_api_key_env_name, validate_auth_home_paths,
    validate_file_config_structure, FileConfig, MAX_CONFIG_FILE_BYTES, MAX_ENV_FILE_BYTES,
};
use aether_sandbox::{
    ensure_private_dir_0700, read_owned_private_file, write_private_file_0600_atomic,
};

/// Built-in cloud OpenAI-compatible vendor catalog entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CloudVendor {
    pub id: &'static str,
    pub default_base_url: Option<&'static str>,
    pub default_api_key_env: &'static str,
    pub default_model: Option<&'static str>,
}

/// Built-in cloud OpenAI-compatible vendors (single overridable default model each).
pub const CLOUD_VENDORS: &[CloudVendor] = &[
    CloudVendor {
        id: "openai",
        default_base_url: Some("https://api.openai.com/v1"),
        default_api_key_env: "OPENAI_API_KEY",
        default_model: Some("gpt-4o-mini"),
    },
    CloudVendor {
        id: "openrouter",
        default_base_url: Some("https://openrouter.ai/api/v1"),
        default_api_key_env: "OPENROUTER_API_KEY",
        default_model: Some("anthropic/claude-sonnet-4"),
    },
    CloudVendor {
        id: "gemini",
        default_base_url: Some("https://generativelanguage.googleapis.com/v1beta/openai"),
        default_api_key_env: "GEMINI_API_KEY",
        default_model: Some("gemini-2.5-flash"),
    },
    CloudVendor {
        id: "groq",
        default_base_url: Some("https://api.groq.com/openai/v1"),
        default_api_key_env: "GROQ_API_KEY",
        default_model: Some("llama-3.3-70b-versatile"),
    },
    CloudVendor {
        id: "together",
        default_base_url: Some("https://api.together.xyz/v1"),
        default_api_key_env: "TOGETHER_API_KEY",
        default_model: Some("meta-llama/Llama-3.3-70B-Instruct-Turbo"),
    },
    CloudVendor {
        id: "custom",
        default_base_url: None,
        default_api_key_env: "AETHER_CUSTOM_API_KEY",
        default_model: None,
    },
];

/// Looks up a built-in cloud vendor by case-insensitive ID.
pub fn lookup_cloud_vendor(raw: &str) -> Result<&'static CloudVendor, String> {
    let key = raw.trim().to_ascii_lowercase();
    CLOUD_VENDORS.iter().find(|v| v.id == key).ok_or_else(|| {
        let names: Vec<&str> = CLOUD_VENDORS.iter().map(|v| v.id).collect();
        format!(
            "unsupported vendor '{raw}' (expected one of: {})",
            names.join(", ")
        )
    })
}

fn env_abs_path(name: &str) -> Option<PathBuf> {
    let val = std::env::var_os(name)?;
    if val.is_empty() {
        return None;
    }
    let p = PathBuf::from(val);
    p.is_absolute().then_some(p)
}

/// Resolves the default `config.json` path from explicit env values.
pub fn default_config_path_with(
    xdg_config_home: Option<PathBuf>,
    home: Option<PathBuf>,
) -> Option<PathBuf> {
    if let Some(xdg) = xdg_config_home {
        Some(xdg.join("aetheros").join("config.json"))
    } else {
        home.map(|h| h.join(".config").join("aetheros").join("config.json"))
    }
}

/// Resolves the default `config.json` path using the current process environment.
pub fn default_config_path() -> Result<PathBuf, String> {
    default_config_path_with(env_abs_path("XDG_CONFIG_HOME"), env_abs_path("HOME")).ok_or_else(
        || {
            "cannot resolve default config path: set XDG_CONFIG_HOME, HOME, or pass --config"
                .to_string()
        },
    )
}

/// Returns the sibling `env` file path for a given `config.json` path.
pub fn sibling_env_path(config_path: &Path) -> PathBuf {
    match config_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join("env"),
        _ => PathBuf::from("env"),
    }
}

/// Resolves the default `env` file path from the current process environment.
pub fn default_env_path(config_path: &Path, explicit_env_file: Option<&Path>) -> PathBuf {
    explicit_env_file
        .map(PathBuf::from)
        .unwrap_or_else(|| sibling_env_path(config_path))
}

/// Resolves the default dedicated `0700` login directory for a CLI profile.
/// For `agy`, appends `.gemini` so `HOME=<parent>` isolates credentials cleanly.
pub fn default_auth_home_with(
    profile_name: &str,
    preset: &str,
    xdg_data_home: Option<PathBuf>,
    home: Option<PathBuf>,
) -> Option<PathBuf> {
    let root = if let Some(xdg) = xdg_data_home {
        xdg.join("aetheros").join("logins")
    } else {
        home?
            .join(".local")
            .join("share")
            .join("aetheros")
            .join("logins")
    };
    let dir = root.join(profile_name);
    if preset.eq_ignore_ascii_case("agy") {
        Some(dir.join(".gemini"))
    } else {
        Some(dir)
    }
}

/// Resolves the default dedicated `0700` login directory from process env.
pub fn default_auth_home(profile_name: &str, preset: &str) -> Result<PathBuf, String> {
    default_auth_home_with(
        profile_name,
        preset,
        env_abs_path("XDG_DATA_HOME"),
        env_abs_path("HOME"),
    )
    .ok_or_else(|| {
        "cannot resolve default auth_home: set XDG_DATA_HOME, HOME, or pass --auth-home".to_string()
    })
}

/// Loads and validates a `0600` `config.json` file.
pub fn load_config_file(path: &Path) -> Result<FileConfig, String> {
    let bytes = read_owned_private_file(path, MAX_CONFIG_FILE_BYTES, true).map_err(|e| {
        format!(
            "failed to read config {}: {e} (ensure mode is 0600 and file is owned by you)",
            path.display()
        )
    })?;
    let cfg: FileConfig = serde_json::from_slice(&bytes)
        .map_err(|e| format!("failed to parse config JSON {}: {e}", path.display()))?;
    validate_file_config_structure(&cfg)?;
    Ok(cfg)
}

/// Loads a `0600` `config.json` file if it exists, or returns `FileConfig::default()`.
pub fn load_config_file_or_default(path: &Path) -> Result<FileConfig, String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => load_config_file(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(FileConfig::default()),
        Err(e) => Err(format!("failed to stat config {}: {e}", path.display())),
    }
}

/// Validates and atomically writes a `0600` `config.json` inside a `0700` parent directory.
pub fn save_config_file_atomic(path: &Path, cfg: &FileConfig) -> Result<(), String> {
    validate_file_config_structure(cfg)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            format!(
                "config path '{}' must have a parent directory",
                path.display()
            )
        })?;
    ensure_private_dir_0700(parent)
        .map_err(|e| format!("failed to ensure 0700 config dir {}: {e}", parent.display()))?;
    let mut bytes = serde_json::to_vec_pretty(cfg)
        .map_err(|e| format!("failed to serialize config JSON: {e}"))?;
    bytes.push(b'\n');
    write_private_file_0600_atomic(path, &bytes, MAX_CONFIG_FILE_BYTES)
        .map_err(|e| format!("failed to write config {}: {e}", path.display()))
}

/// Loads and strictly parses a private (`<= 0o600`) `env` file.
pub fn load_env_file(path: &Path) -> Result<BTreeMap<String, String>, String> {
    let bytes = read_owned_private_file(path, MAX_ENV_FILE_BYTES, false).map_err(|e| {
        format!(
            "failed to read env file {}: {e} (ensure mode is 0600 or 0400, regular file, owned by you)",
            path.display()
        )
    })?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| format!("env file {} is not valid UTF-8", path.display()))?;
    parse_env_file(text).map_err(|e| format!("{}: {e}", path.display()))
}

/// Loads an `env` file if present, returning an empty map if it does not exist.
pub fn load_env_file_if_exists(path: &Path) -> Result<BTreeMap<String, String>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => load_env_file(path),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(format!("failed to stat env file {}: {e}", path.display())),
    }
}

/// Validates and atomically upserts `key=value` into a `0600` `env` file, preserving
/// unrelated valid entries. Rejects dangerous keys and control characters.
pub fn upsert_env_file_entry(path: &Path, key: &str, value: &str) -> Result<(), String> {
    validate_api_key_env_name(key)?;
    if is_denied_env_key(key) {
        return Err(format!(
            "env key '{key}' is forbidden in AetherOS env files"
        ));
    }
    if value.contains('\0') || value.contains('\r') || value.contains('\n') {
        return Err(format!(
            "value for env key '{key}' must not contain NUL, CR, or LF"
        ));
    }
    if value.trim().is_empty() {
        return Err(format!("value for env key '{key}' must not be empty"));
    }
    let mut entries = load_env_file_if_exists(path)?;
    entries.insert(key.to_string(), value.to_string());
    let mut rendered = String::from("# AetherOS provider credentials (mode 0600)\n");
    for (k, v) in &entries {
        rendered.push_str(k);
        rendered.push('=');
        rendered.push_str(v);
        rendered.push('\n');
    }
    // Re-validate the exact serialized output before touching disk.
    let reparsed = parse_env_file(&rendered)?;
    if reparsed.get(key).map(String::as_str) != Some(value) {
        return Err(format!(
            "value for env key '{key}' does not round-trip safely through strict env parser"
        ));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("env path '{}' must have a parent directory", path.display()))?;
    ensure_private_dir_0700(parent)
        .map_err(|e| format!("failed to ensure 0700 env dir {}: {e}", parent.display()))?;
    write_private_file_0600_atomic(path, rendered.as_bytes(), MAX_ENV_FILE_BYTES)
        .map_err(|e| format!("failed to write env file {}: {e}", path.display()))
}

/// Validates a candidate `auth_home` against `state_dir`, `config_dir`, `env_path`,
/// `$HOME`, system roots, and other profiles' `auth_home` paths.
pub fn validate_profile_auth_home(
    auth_home: &Path,
    preset: &str,
    state_dir: &Path,
    config_path: &Path,
    env_path: &Path,
    other_auth_homes: &[PathBuf],
) -> Result<(), String> {
    let config_dir = config_path.parent().unwrap_or_else(|| Path::new("/"));
    let real_home = env_abs_path("HOME");
    validate_auth_home_paths(
        auth_home,
        state_dir,
        config_dir,
        env_path,
        real_home.as_deref(),
        other_auth_homes,
    )?;
    if preset.eq_ignore_ascii_case("agy") {
        if auth_home.file_name().and_then(|n| n.to_str()) != Some(".gemini") {
            return Err(format!(
                "agy auth_home '{}' must end in '.gemini' (e.g. .../logins/<name>/.gemini)",
                auth_home.display()
            ));
        }
        if let Some(parent) = auth_home.parent() {
            validate_auth_home_paths(
                parent,
                state_dir,
                config_dir,
                env_path,
                real_home.as_deref(),
                other_auth_homes,
            )
            .map_err(|e| format!("agy auth_home parent '{}': {e}", parent.display()))?;
        }
    }
    Ok(())
}

/// Ensures `auth_home` (and parent for `agy`) exist as owned `0700` directories.
pub fn ensure_auth_home_0700(auth_home: &Path, preset: &str) -> Result<(), String> {
    if preset.eq_ignore_ascii_case("agy") {
        if let Some(parent) = auth_home.parent() {
            ensure_private_dir_0700(parent).map_err(|e| {
                format!(
                    "failed to ensure 0700 agy parent dir {}: {e}",
                    parent.display()
                )
            })?;
        }
    }
    ensure_private_dir_0700(auth_home).map_err(|e| {
        format!(
            "failed to ensure 0700 auth_home {}: {e}",
            auth_home.display()
        )
    })
}

/// Collects all other profiles' `auth_home` paths from a `FileConfig`.
pub fn other_auth_homes(cfg: &FileConfig, exclude_profile: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(providers) = &cfg.providers {
        for (name, prof) in providers {
            if name == exclude_profile {
                continue;
            }
            if let Some(cli) = &prof.cli {
                if let Some(ah) = &cli.auth_home {
                    out.push(ah.clone());
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_proto::config::ProviderProfileConfig;
    use std::os::unix::fs::PermissionsExt;
    use tempfile::TempDir;

    #[test]
    fn vendor_catalog_lookup_works() {
        let openai = lookup_cloud_vendor("openai").unwrap();
        assert_eq!(openai.default_api_key_env, "OPENAI_API_KEY");
        assert_eq!(openai.default_base_url, Some("https://api.openai.com/v1"));
        assert!(lookup_cloud_vendor("unknown-vendor").is_err());
        let custom = lookup_cloud_vendor("CUSTOM").unwrap();
        assert!(custom.default_base_url.is_none());
        assert!(custom.default_model.is_none());
    }

    #[test]
    fn config_and_env_atomic_0600_roundtrip_and_denylist() {
        let tmp = TempDir::new().unwrap();
        let cfg_dir = tmp.path().join("cfg/aetheros");
        let cfg_path = cfg_dir.join("config.json");
        let env_path = cfg_dir.join("env");

        let mut providers = BTreeMap::new();
        providers.insert(
            "offline".to_string(),
            ProviderProfileConfig {
                kind: "deterministic".to_string(),
                base_url: None,
                api_key_env: None,
                default_model: "deterministic".to_string(),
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
        let cfg = FileConfig {
            default_provider: Some("offline".to_string()),
            providers: Some(providers),
            ..FileConfig::default()
        };

        save_config_file_atomic(&cfg_path, &cfg).unwrap();
        assert_eq!(
            std::fs::metadata(&cfg_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let loaded = load_config_file(&cfg_path).unwrap();
        assert_eq!(loaded, cfg);

        upsert_env_file_entry(&env_path, "OPENAI_API_KEY", "sk-first").unwrap();
        upsert_env_file_entry(&env_path, "GROQ_API_KEY", "gsk-second").unwrap();
        assert_eq!(
            std::fs::metadata(&env_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let env_map = load_env_file(&env_path).unwrap();
        assert_eq!(
            env_map.get("OPENAI_API_KEY").map(String::as_str),
            Some("sk-first")
        );
        assert_eq!(
            env_map.get("GROQ_API_KEY").map(String::as_str),
            Some("gsk-second")
        );

        assert!(upsert_env_file_entry(&env_path, "LD_PRELOAD", "/tmp/evil.so").is_err());
        assert!(upsert_env_file_entry(&env_path, "PATH", "/tmp").is_err());
        assert!(upsert_env_file_entry(&env_path, "AETHER_SOCKET", "/tmp/x").is_err());
        assert!(upsert_env_file_entry(&env_path, "OPENAI_API_KEY", "a\nb").is_err());
        assert!(upsert_env_file_entry(&env_path, "OPENAI_API_KEY", "  ").is_err());
    }

    #[test]
    fn agy_auth_home_requires_gemini_suffix() {
        let tmp = TempDir::new().unwrap();
        let state = tmp.path().join("state");
        let cfg = tmp.path().join("cfg/config.json");
        let env = tmp.path().join("cfg/env");
        let bad = tmp.path().join("logins/my-agy");
        let good = tmp.path().join("logins/my-agy/.gemini");
        assert!(validate_profile_auth_home(&bad, "agy", &state, &cfg, &env, &[]).is_err());
        assert!(validate_profile_auth_home(&good, "agy", &state, &cfg, &env, &[]).is_ok());
    }
}
