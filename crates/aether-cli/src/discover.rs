//! Strictly client-side, read-only discovery for subscription-backed CLI
//! inference providers (`aether provider discover [--json]`).
//!
//! Never contacts `aetherd`, never modifies the filesystem, and never opens
//! vendor credential/token files. Binary detection is primary; optional
//! Omarchy metadata JSON files are read via `aether_sandbox::read_regular_file_nofollow`
//! (no symlink following, non-blocking FIFO refusal, 256 KiB cap).

use aether_sandbox::{open_confined_dir, open_regular_file_nofollow, read_regular_file_nofollow};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

/// Hard size limit for Omarchy account registry JSON files (256 KiB).
pub const MAX_REGISTRY_JSON_BYTES: usize = 256 * 1024;

/// Maximum header bytes inspected to classify an executable binary vs shim.
const BINARY_PROBE_BYTES: usize = 512;

/// Fixed vendor installation paths probed before `PATH`.
const STANDARD_BINARIES: &[(&str, &str)] = &[
    ("claude", "/usr/lib/claude-code/claude"),
    ("codex", "/usr/lib/openai-codex/bin/codex"),
    ("agy", "/usr/bin/agy"),
];

/// Providers searched on `PATH`.
const PATH_PROVIDERS: &[&str] = &["claude", "codex", "agy"];

/// Optional Omarchy account metadata registries inspected (read-only).
const OMARCHY_REGISTRIES: &[&str] = &["claude", "codex"];

/// The vendors, with the default login directory of each and the login file in it.
const LOGIN_FILES: &[(&str, &str, &str)] = &[
    ("claude", ".claude", ".credentials.json"),
    ("codex", ".codex", "auth.json"),
    ("agy", ".gemini", "antigravity-cli/antigravity-oauth-token"),
];

/// Stands in the snippet for a value only the user knows. `aetherd` refuses to start with it.
const AUTH_HOME_PLACEHOLDER: &str = "<SET_0700_AUTH_HOME>";
const MODEL_PLACEHOLDER: &str = "<SET_MODEL>";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredBinary {
    pub provider: String,
    pub path: PathBuf,
    /// `"elf"` or `"launcher"`.
    pub kind: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredAccount {
    pub provider: String,
    pub id: String,
    pub label: Option<String>,
    pub primary: bool,
    pub seated: bool,
    pub active: bool,
    pub auth_home: Option<PathBuf>,
    pub auth_home_valid: bool,
    pub auth_home_issue: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DiscoveryReport {
    pub binaries: Vec<DiscoveredBinary>,
    pub accounts: Vec<DiscoveredAccount>,
    pub config_snippet: Value,
    pub warnings: Vec<String>,
}

/// Environment snapshot passed to [`discover_with`] so unit tests stay isolated.
#[derive(Debug, Clone)]
pub struct DiscoverEnv {
    pub home: Option<PathBuf>,
    pub xdg_state_home: Option<PathBuf>,
    pub path_dirs: Vec<PathBuf>,
    /// Fixed candidate binary paths `(provider, path)` checked before `PATH`.
    pub standard_binaries: Vec<(String, PathBuf)>,
}

impl DiscoverEnv {
    pub fn from_process() -> Self {
        let home = env_abs_path("HOME");
        let xdg_state_home = env_abs_path("XDG_STATE_HOME");
        let path_dirs = std::env::var_os("PATH")
            .map(|p| {
                std::env::split_paths(&p)
                    .filter(|d| !d.as_os_str().is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let standard_binaries = STANDARD_BINARIES
            .iter()
            .map(|(prov, p)| ((*prov).to_string(), PathBuf::from(p)))
            .collect();
        Self {
            home,
            xdg_state_home,
            path_dirs,
            standard_binaries,
        }
    }

    fn state_home(&self) -> Option<PathBuf> {
        self.xdg_state_home
            .clone()
            .or_else(|| self.home.as_ref().map(|h| h.join(".local/state")))
    }
}

fn env_abs_path(key: &str) -> Option<PathBuf> {
    let val = std::env::var_os(key)?;
    if val.is_empty() {
        return None;
    }
    let p = PathBuf::from(val);
    p.is_absolute().then_some(p)
}

/// Runs read-only discovery using the current process environment.
pub fn discover_from_env() -> DiscoveryReport {
    discover_with(&DiscoverEnv::from_process())
}

/// Runs read-only discovery using an explicit [`DiscoverEnv`].
pub fn discover_with(env: &DiscoverEnv) -> DiscoveryReport {
    let mut warnings = Vec::new();
    let binaries = discover_binaries(env);
    let accounts = discover_omarchy_accounts(env, &mut warnings);
    let config_snippet = build_config_snippet(&binaries, &accounts, env, &mut warnings);

    warnings.extend(
        [
            "Run `chmod 600 <config.json>` and `chmod 700 <auth_home>` before you start aetherd, which refuses looser modes.",
            "CLI providers share the host's network (bwrap --share-net). A vendor CLI can reach services on localhost, your LAN and cloud metadata addresses, and the daemon's HttpFetch rules do not apply to it.",
            "Give aetherd a login of its own, as README.md describes. Two programs that refresh the same login can sign each other out. A CLI can also change the settings in its login directory, and your own CLI would use them outside the sandbox.",
            "codex and agy have no option that switches off all of their own tools, so Goldfish agents cannot use them. aetherd takes away those of codex one by one, but none of agy. That is why a profile for agy needs `allow_unverified_tool_isolation: true`, which is left for you to set.",
        ]
        .map(String::from),
    );

    DiscoveryReport {
        binaries,
        accounts,
        config_snippet,
        warnings,
    }
}

pub(crate) fn is_omarchy_shim_dir(path: &Path) -> bool {
    let comps: Vec<&str> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    comps
        .windows(3)
        .any(|w| w[0] == "omarchy" && w[1] == "agent-accounts" && w[2] == "bin")
}

fn has_pending_component(path: &Path) -> bool {
    path.components().any(|c| match c {
        Component::Normal(s) => s == ".pending",
        _ => false,
    })
}

fn has_parent_dir_component(path: &Path) -> bool {
    path.components().any(|c| matches!(c, Component::ParentDir))
}

/// Classifies a candidate binary after following symlinks to a real regular file.
/// Returns `None` for non-executables, missing files, Omarchy shims, or non-regular files.
pub(crate) fn probe_candidate_binary(candidate: &Path) -> Option<(PathBuf, &'static str)> {
    if is_omarchy_shim_dir(candidate) {
        return None;
    }
    let canonical = fs::canonicalize(candidate).ok()?;
    if is_omarchy_shim_dir(&canonical) {
        return None;
    }
    let meta = fs::metadata(&canonical).ok()?;
    if !meta.is_file() || (meta.permissions().mode() & 0o111) == 0 {
        return None;
    }

    // Read only a small prefix via O_NOFOLLOW | O_NONBLOCK + S_ISREG so we never
    // block on FIFOs or slurp 350 MB ELF binaries into memory.
    let (fd, _st) = open_regular_file_nofollow(&canonical).ok()?;
    let mut prefix = Vec::new();
    let _ = File::from(fd)
        .take(BINARY_PROBE_BYTES as u64)
        .read_to_end(&mut prefix);

    if prefix.starts_with(b"\x7fELF") {
        return Some((canonical, "elf"));
    }
    if prefix.starts_with(b"#!") {
        let lower = String::from_utf8_lossy(&prefix).to_ascii_lowercase();
        let is_shell_shebang = lower.starts_with("#!/bin/sh")
            || lower.starts_with("#!/usr/bin/sh")
            || lower.starts_with("#!/bin/bash")
            || lower.starts_with("#!/usr/bin/bash")
            || lower.starts_with("#!/usr/bin/env sh")
            || lower.starts_with("#!/usr/bin/env bash");
        if is_shell_shebang && lower.contains("omarchy-agent-account") {
            return None;
        }
        return Some((canonical, "launcher"));
    }
    // Non-ELF, non-shebang executable file (skip unknown wrappers safely).
    None
}

fn discover_binaries(env: &DiscoverEnv) -> Vec<DiscoveredBinary> {
    let mut found = Vec::new();
    let mut seen: BTreeSet<(String, PathBuf)> = BTreeSet::new();

    for (provider, path) in &env.standard_binaries {
        if let Some((canon, kind)) = probe_candidate_binary(path) {
            if seen.insert((provider.clone(), canon.clone())) {
                found.push(DiscoveredBinary {
                    provider: provider.clone(),
                    path: canon,
                    kind,
                });
            }
        }
    }

    for dir in &env.path_dirs {
        if !dir.is_absolute() || is_omarchy_shim_dir(dir) {
            continue;
        }
        for provider in PATH_PROVIDERS {
            let candidate = dir.join(provider);
            if let Some((canon, kind)) = probe_candidate_binary(&candidate) {
                if seen.insert(((*provider).to_string(), canon.clone())) {
                    found.push(DiscoveredBinary {
                        provider: (*provider).to_string(),
                        path: canon,
                        kind,
                    });
                }
            }
        }
    }

    found
}

/// Validates a candidate `auth_home` directory strictly read-only without `libc`:
/// must be absolute, no `..` or `.pending`, not `/` or exact `$HOME`, symlink-free
/// along all path components (`open_confined_dir`), a real directory, and mode `<= 0o700`.
pub(crate) fn validate_candidate_auth_home(path: &Path, home: Option<&Path>) -> Result<(), String> {
    if !path.is_absolute() {
        return Err("path is not absolute".to_string());
    }
    if has_parent_dir_component(path) {
        return Err("path must not contain '..' components".to_string());
    }
    if has_pending_component(path) {
        return Err("path points inside '.pending/'".to_string());
    }
    if path == Path::new("/") {
        return Err("path must not be '/'".to_string());
    }
    if let Some(h) = home {
        if path == h {
            return Err("path must not equal $HOME itself".to_string());
        }
    }
    let meta = fs::symlink_metadata(path).map_err(|e| format!("cannot inspect directory: {e}"))?;
    if meta.file_type().is_symlink() {
        return Err("symlinked auth_home refused".to_string());
    }
    if !meta.file_type().is_dir() {
        return Err("auth_home is not a directory".to_string());
    }
    open_confined_dir(path).map_err(|_| {
        "auth_home path contains a symlink or magiclink or cannot be opened".to_string()
    })?;
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(format!(
            "insecure mode {mode:04o}; run `chmod 700 {}`",
            path.display()
        ));
    }
    Ok(())
}

fn non_empty_str(val: Option<&Value>) -> Option<&str> {
    val.and_then(Value::as_str).filter(|s| !s.is_empty())
}

fn is_safe_account_id(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && id != ".pending"
        && !id.contains('/')
        && !id.chars().any(char::is_control)
}

fn discover_omarchy_accounts(
    env: &DiscoverEnv,
    warnings: &mut Vec<String>,
) -> Vec<DiscoveredAccount> {
    let Some(state_home) = env.state_home() else {
        return Vec::new();
    };
    let accounts_root = state_home.join("omarchy/agents/accounts");
    let mut out = Vec::new();
    let mut saw_claude = false;

    for provider in OMARCHY_REGISTRIES {
        let reg_path = accounts_root.join(format!("{provider}.json"));
        let bytes = match read_regular_file_nofollow(&reg_path, MAX_REGISTRY_JSON_BYTES) {
            Ok(b) => b,
            Err(aether_sandbox::SandboxError::NotFound(_)) => continue,
            Err(err) => {
                warnings.push(format!(
                    "skipped Omarchy registry {} ({err})",
                    reg_path.display()
                ));
                continue;
            }
        };

        let doc: Value = match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(_) => {
                warnings.push(format!(
                    "skipped malformed Omarchy registry JSON {}",
                    reg_path.display()
                ));
                continue;
            }
        };

        let active_id = non_empty_str(doc.get("active"));
        let seated_id = non_empty_str(doc.get("seated"));
        let Some(entries) = doc.get("accounts").and_then(Value::as_array) else {
            continue;
        };

        for entry in entries {
            let Some(obj) = entry.as_object() else {
                continue;
            };
            let Some(id) = non_empty_str(obj.get("id")) else {
                continue;
            };
            if !is_safe_account_id(id) {
                continue;
            }
            let label = non_empty_str(obj.get("label")).map(str::to_string);
            let primary = obj.get("primary").and_then(Value::as_bool).unwrap_or(false);
            let seated = seated_id == Some(id);
            let active = active_id == Some(id);
            let login = non_empty_str(obj.get("login")).map(PathBuf::from);
            let home_field = non_empty_str(obj.get("home")).map(PathBuf::from);

            let candidate_auth_home = match *provider {
                "claude" => {
                    saw_claude = true;
                    if let Some(p) = login {
                        Some(p)
                    } else if seated {
                        env.home.as_ref().map(|h| h.join(".claude"))
                    } else if primary {
                        Some(accounts_root.join("claude/.primary"))
                    } else {
                        home_field
                    }
                }
                _ => home_field.or_else(|| {
                    if seated || primary {
                        env.home.as_ref().map(|h| h.join(".codex"))
                    } else {
                        None
                    }
                }),
            };

            let (auth_home_valid, auth_home_issue) = match candidate_auth_home.as_deref() {
                Some(p) => match validate_candidate_auth_home(p, env.home.as_deref()) {
                    Ok(()) => (true, None),
                    Err(reason) => {
                        warnings.push(format!(
                            "account {provider}/{id} auth_home {} rejected: {reason}",
                            p.display()
                        ));
                        (false, Some(reason))
                    }
                },
                None => (false, Some("no auth_home path recorded".to_string())),
            };

            out.push(DiscoveredAccount {
                provider: (*provider).to_string(),
                id: id.to_string(),
                label,
                primary,
                seated,
                active,
                auth_home: candidate_auth_home,
                auth_home_valid,
                auth_home_issue,
            });
        }
    }

    if saw_claude {
        warnings.push(
            "Omarchy's seat() moves Claude's login files when you switch accounts. Don't switch to or from an account that aetherd uses while it runs."
                .to_string(),
        );
    }

    out
}

/// The upstream models that a suggested profile offers, its default one first. `claude` has names for
/// its latest models; the others only know names that go out of date.
fn suggested_models(preset: &str) -> &'static [&'static str] {
    match preset {
        "claude" => &["sonnet", "opus", "fable", "haiku"],
        _ => &[MODEL_PLACEHOLDER],
    }
}

fn sanitize_profile_suffix(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect()
}

/// Returns the relative login token file inside `auth_home` for a vendor CLI preset.
pub(crate) fn login_file_for_preset(preset: &str) -> Option<&'static str> {
    LOGIN_FILES
        .iter()
        .find(|(p, _, _)| p.eq_ignore_ascii_case(preset))
        .map(|(_, _, file)| *file)
}

/// Checks whether a login file exists using `symlink_metadata` (never opening credentials).
pub(crate) fn login_file_exists(auth_home: &Path, preset: &str) -> Option<bool> {
    let rel = login_file_for_preset(preset)?;
    Some(fs::symlink_metadata(auth_home.join(rel)).is_ok())
}

/// Warns if there is no login file. Only looks whether it exists.
fn check_login_file(preset: &str, login_file: &Path, warnings: &mut Vec<String>) {
    if fs::symlink_metadata(login_file).is_err() {
        warnings.push(format!(
            "no login file {}: {preset} is not logged in, or keeps its login in the system keyring, which its sandbox cannot reach. README.md shows how to log in to a file.",
            login_file.display()
        ));
    }
}

fn build_config_snippet(
    binaries: &[DiscoveredBinary],
    accounts: &[DiscoveredAccount],
    env: &DiscoverEnv,
    warnings: &mut Vec<String>,
) -> Value {
    let mut providers = Map::new();
    let mut default_provider = None;

    for &(preset, default_dir, login_file) in LOGIN_FILES {
        let Some(bin) = binaries.iter().find(|b| b.provider == preset) else {
            continue;
        };
        let mut logins: Vec<(String, PathBuf)> = Vec::new();
        let usable = accounts.iter().filter(|a| a.auth_home_valid);
        for account in usable.filter(|a| a.provider == preset) {
            let Some(auth_home) = &account.auth_home else {
                continue;
            };
            check_login_file(preset, &auth_home.join(login_file), warnings);
            // IDs that differ only in characters a profile name can't have get a number.
            let base = format!("{preset}-{}", sanitize_profile_suffix(&account.id));
            let mut name = base.clone();
            for n in 2.. {
                if logins.iter().all(|(taken, _)| *taken != name) {
                    break;
                }
                name = format!("{base}-{n}");
            }
            logins.push((name, auth_home.clone()));
        }

        // Without a usable Omarchy account, suggest the CLI's default login directory.
        if logins.is_empty() {
            let candidate = env.home.as_ref().map(|h| h.join(default_dir));
            if let Some(dir) = candidate.as_ref().filter(|dir| dir.is_dir()) {
                check_login_file(preset, &dir.join(login_file), warnings);
            }
            let usable = candidate.filter(|p| {
                let checked = validate_candidate_auth_home(p, env.home.as_deref());
                if let Err(reason) = &checked {
                    warnings.push(format!(
                        "default auth_home candidate {} for {preset} not pre-filled: {reason}",
                        p.display()
                    ));
                }
                checked.is_ok()
            });
            let auth_home = usable.unwrap_or_else(|| AUTH_HOME_PLACEHOLDER.into());
            logins.push((format!("{preset}-cli"), auth_home));
        }

        let (model, others) = suggested_models(preset)
            .split_first()
            .expect("every preset has a default model");
        if *model == MODEL_PLACEHOLDER {
            warnings.push(format!(
                "Replace {MODEL_PLACEHOLDER} with a model that {preset} offers you (see `/model` in {preset}). List others that you want to choose from in \"models\"."
            ));
        }
        // Only one profile can claim a model name, so accounts of one vendor each get their own.
        let needs_alias = logins.len() > 1;
        for (name, auth_home) in logins {
            default_provider.get_or_insert_with(|| name.clone());
            let mut profile = json!({
                "kind": "cli",
                "default_model": model,
                "cli": {
                    "preset": preset,
                    "binary": bin.path,
                    "auth_home": auth_home,
                    // As aetherd's own defaults. It refuses a profile for agy until the user opts in.
                    "allow_unverified_tool_isolation": preset == "codex"
                }
            });
            if needs_alias {
                let alias = |other: &&str| (format!("{name}/{other}"), json!(other));
                let mut aliases: Map<String, Value> = others.iter().map(alias).collect();
                aliases.insert(name.clone(), json!(model));
                profile["default_model"] = json!(name);
                profile["model_aliases"] = Value::Object(aliases);
            } else if !others.is_empty() {
                profile["models"] = json!(others);
            }
            providers.insert(name, profile);
        }
    }

    match default_provider {
        Some(name) => json!({ "default_provider": name, "providers": providers }),
        None => json!({ "providers": providers }),
    }
}

impl DiscoveryReport {
    pub fn to_json_value(&self) -> Value {
        let binaries: Vec<Value> = self
            .binaries
            .iter()
            .map(|b| {
                json!({
                    "provider": b.provider,
                    "path": b.path,
                    "kind": b.kind,
                })
            })
            .collect();
        let accounts: Vec<Value> = self
            .accounts
            .iter()
            .map(|a| {
                json!({
                    "provider": a.provider,
                    "id": a.id,
                    "label": a.label,
                    "primary": a.primary,
                    "seated": a.seated,
                    "active": a.active,
                    "auth_home": a.auth_home,
                    "auth_home_valid": a.auth_home_valid,
                    "auth_home_issue": a.auth_home_issue,
                })
            })
            .collect();
        json!({
            "binaries": binaries,
            "accounts": accounts,
            "config_snippet": self.config_snippet,
            "warnings": self.warnings,
        })
    }

    pub fn format(&self, json_mode: bool) -> String {
        if json_mode {
            return serde_json::to_string_pretty(&self.to_json_value())
                .expect("discovery JSON serialization cannot fail");
        }

        let mut out = String::new();
        out.push_str("Detected CLI binaries (symlinks resolved, Omarchy shims skipped):\n");
        if self.binaries.is_empty() {
            out.push_str("  (none found)\n");
        } else {
            for b in &self.binaries {
                out.push_str(&format!(
                    "  - {:<6} {} ({})\n",
                    b.provider,
                    b.path.display(),
                    b.kind
                ));
            }
        }

        out.push_str("\nOmarchy account metadata (credentials never opened):\n");
        if self.accounts.is_empty() {
            out.push_str("  (none found)\n");
        } else {
            for a in &self.accounts {
                let mut flags = Vec::new();
                if a.primary {
                    flags.push("primary");
                }
                if a.seated {
                    flags.push("seated");
                }
                if a.active {
                    flags.push("active");
                }
                let flag_str = if flags.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", flags.join(","))
                };
                let auth_str = match (&a.auth_home, a.auth_home_valid, &a.auth_home_issue) {
                    (Some(p), true, _) => format!("{} (valid 0700)", p.display()),
                    (Some(p), false, Some(issue)) => format!("{} (INVALID: {issue})", p.display()),
                    (Some(p), false, None) => format!("{} (INVALID)", p.display()),
                    (None, _, Some(issue)) => format!("- ({issue})"),
                    (None, _, None) => "-".to_string(),
                };
                out.push_str(&format!(
                    "  - {}/{}{}: {}\n",
                    a.provider, a.id, flag_str, auth_str
                ));
            }
        }

        out.push_str("\nSuggested config.json snippet:\n");
        let pretty = serde_json::to_string_pretty(&self.config_snippet)
            .expect("snippet JSON serialization cannot fail");
        out.push_str(&pretty);
        out.push('\n');

        if !self.warnings.is_empty() {
            out.push_str("\nWarnings:\n");
            for w in &self.warnings {
                out.push_str(&format!("  * {w}\n"));
            }
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::process::Command;
    use tempfile::tempdir;

    fn write_exec(path: &Path, content: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).unwrap();
    }

    fn mkdir_0700(path: &Path) {
        fs::create_dir_all(path).unwrap();
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o700);
        fs::set_permissions(path, perms).unwrap();
    }

    fn mkfifo(path: &Path) {
        let status = Command::new("mkfifo").arg(path).status().unwrap();
        assert!(status.success(), "mkfifo failed for {}", path.display());
    }

    #[test]
    fn skips_omarchy_shims_and_resolves_symlinks() {
        let tmp = tempdir().unwrap();
        let shim_dir = tmp.path().join("omarchy/agent-accounts/bin");
        let real_dir = tmp.path().join("real-bin");
        let link_dir = tmp.path().join("link-bin");
        fs::create_dir_all(&link_dir).unwrap();

        // Real mock ELF-like binary (> 512 bytes to ensure prefix probing does not reject large ELFs).
        let mut elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        elf.resize(1024, 0u8);
        let real_claude = real_dir.join("claude-real");
        write_exec(&real_claude, &elf);
        let linked_claude = link_dir.join("claude");
        symlink(&real_claude, &linked_claude).unwrap();

        // Shim binary inside omarchy/agent-accounts/bin must be skipped.
        write_exec(
            &shim_dir.join("claude"),
            b"#!/bin/sh\nexec /usr/lib/claude-code/claude \"$@\"\n",
        );
        // Shell wrapper outside shim dir that invokes omarchy-agent-account must be skipped.
        write_exec(
            &real_dir.join("codex"),
            b"#!/bin/sh\nexec omarchy-agent-account codex \"$@\"\n",
        );
        // Non-shim launcher script for agy is allowed.
        write_exec(&real_dir.join("agy"), b"#!/usr/bin/python3\nprint('ok')\n");

        let env = DiscoverEnv {
            home: Some(tmp.path().join("home")),
            xdg_state_home: Some(tmp.path().join("state")),
            path_dirs: vec![shim_dir, link_dir, real_dir],
            standard_binaries: vec![],
        };
        let report = discover_with(&env);
        assert_eq!(report.binaries.len(), 2);
        let claude = report
            .binaries
            .iter()
            .find(|b| b.provider == "claude")
            .unwrap();
        assert_eq!(claude.path, fs::canonicalize(&real_claude).unwrap());
        assert_eq!(claude.kind, "elf");
        let agy = report
            .binaries
            .iter()
            .find(|b| b.provider == "agy")
            .unwrap();
        assert_eq!(agy.kind, "launcher");
        assert!(!report.binaries.iter().any(|b| b.provider == "codex"));
    }

    #[test]
    fn omarchy_metadata_resolves_claude_login_codex_home_skips_pending_and_symlinks() {
        let tmp = tempdir().unwrap();
        let home = tmp.path().join("home");
        let state = tmp.path().join("state");
        let accounts_root = state.join("omarchy/agents/accounts");
        mkdir_0700(&home);

        // Valid Claude login dir + .primary dir + .pending dir.
        let claude_login = tmp.path().join("claude-login-a");
        mkdir_0700(&claude_login);
        let claude_primary = accounts_root.join("claude/.primary");
        mkdir_0700(&claude_primary);
        let pending_dir = accounts_root.join("claude/.pending");
        mkdir_0700(&pending_dir);

        // Valid Codex home dir.
        let codex_home = tmp.path().join("codex-acct-b");
        mkdir_0700(&codex_home);

        // Insecure (0755) Claude login dir to prove warning + snippet exclusion.
        let loose_dir = tmp.path().join("claude-loose");
        fs::create_dir_all(&loose_dir).unwrap();
        let mut p = fs::metadata(&loose_dir).unwrap().permissions();
        p.set_mode(0o755);
        fs::set_permissions(&loose_dir, p).unwrap();

        // Plant FIFOs at credential filenames — if discover ever opened them, this test would hang.
        mkfifo(&claude_login.join(".credentials.json"));
        mkfifo(&claude_primary.join(".credentials.json"));
        mkfifo(&codex_home.join("auth.json"));
        mkfifo(&home.join(".claude.json"));

        let claude_json = json!({
            "active": "work",
            "seated": "other",
            "accounts": [
                {
                    "id": "work",
                    "label": "Work",
                    "home": "",
                    "primary": false,
                    "login": claude_login,
                },
                {
                    "id": "main",
                    "label": "Main",
                    "home": "",
                    "primary": true,
                },
                {
                    "id": ".pending",
                    "label": "Ignored",
                    "login": pending_dir,
                },
                {
                    "id": "loose",
                    "label": "Loose",
                    "login": loose_dir,
                }
            ]
        });
        fs::write(
            accounts_root.join("claude.json"),
            serde_json::to_vec_pretty(&claude_json).unwrap(),
        )
        .unwrap();

        // Symlinked codex.json must be refused.
        let real_codex_reg = tmp.path().join("real-codex.json");
        let codex_json = json!({
            "active": "b",
            "accounts": [{ "id": "b", "home": codex_home }]
        });
        fs::write(&real_codex_reg, serde_json::to_vec(&codex_json).unwrap()).unwrap();
        symlink(&real_codex_reg, accounts_root.join("codex.json")).unwrap();

        // Mock binaries.
        let mut elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        elf.resize(128, 0u8);
        let claude_bin = tmp.path().join("bin/claude");
        let codex_bin = tmp.path().join("bin/codex");
        let agy_bin = tmp.path().join("bin/agy");
        for bin in [&claude_bin, &codex_bin, &agy_bin] {
            write_exec(bin, &elf);
        }

        let env = DiscoverEnv {
            home: Some(home),
            xdg_state_home: Some(state),
            path_dirs: vec![],
            standard_binaries: vec![
                ("claude".to_string(), claude_bin),
                ("codex".to_string(), codex_bin),
                ("agy".to_string(), agy_bin),
            ],
        };
        let report = discover_with(&env);

        // .pending skipped; symlinked codex.json refused; loose flagged invalid.
        assert!(!report.accounts.iter().any(|a| a.id == ".pending"));
        assert!(!report.accounts.iter().any(|a| a.provider == "codex"));

        let work = report.accounts.iter().find(|a| a.id == "work").unwrap();
        assert_eq!(work.auth_home.as_deref(), Some(claude_login.as_path()));
        assert!(work.auth_home_valid);
        assert!(work.active);

        let main = report.accounts.iter().find(|a| a.id == "main").unwrap();
        assert_eq!(main.auth_home.as_deref(), Some(claude_primary.as_path()));
        assert!(main.auth_home_valid);
        assert!(main.primary);

        let loose = report.accounts.iter().find(|a| a.id == "loose").unwrap();
        assert!(!loose.auth_home_valid);
        assert!(loose
            .auth_home_issue
            .as_deref()
            .unwrap()
            .contains("chmod 700"));

        // Warnings include symlink refusal, seat() caveat, chmod 600, and --share-net.
        let joined = report.warnings.join("\n");
        assert!(joined.contains("codex.json"), "warnings: {joined}");
        assert!(joined.contains("seat()"), "warnings: {joined}");
        assert!(joined.contains("chmod 600"), "warnings: {joined}");
        assert!(joined.contains("--share-net"), "warnings: {joined}");

        // Config snippet includes valid accounts only.
        let providers = report.config_snippet["providers"].as_object().unwrap();
        assert!(providers.contains_key("claude-work"));
        assert!(providers.contains_key("claude-main"));
        assert!(!providers.contains_key("claude-loose"));
        assert_eq!(report.config_snippet["default_provider"], "claude-work");
        // Two accounts can't both claim "sonnet".
        assert_eq!(providers["claude-work"]["default_model"], "claude-work");
        assert_eq!(
            providers["claude-main"]["model_aliases"],
            json!({
                "claude-main": "sonnet",
                "claude-main/opus": "opus",
                "claude-main/fable": "fable",
                "claude-main/haiku": "haiku",
            })
        );
        assert_eq!(providers["codex-cli"]["default_model"], "<SET_MODEL>");
        // `aetherd` refuses the profile for `agy` until the user accepts its tools.
        for (name, isolation) in [
            ("claude-work", false),
            ("codex-cli", true),
            ("agy-cli", false),
        ] {
            let cli = &providers[name]["cli"];
            assert_eq!(cli["allow_unverified_tool_isolation"], isolation, "{name}");
        }

        // Replacing codex.json with a real file verifies Codex account.home resolution.
        fs::remove_file(accounts_root.join("codex.json")).unwrap();
        fs::write(
            accounts_root.join("codex.json"),
            serde_json::to_vec(&codex_json).unwrap(),
        )
        .unwrap();
        let report2 = discover_with(&env);
        let codex_b = report2
            .accounts
            .iter()
            .find(|a| a.provider == "codex" && a.id == "b")
            .unwrap();
        assert_eq!(codex_b.auth_home.as_deref(), Some(codex_home.as_path()));
        assert!(codex_b.auth_home_valid);
        assert_eq!(
            report2.config_snippet["providers"]["codex-b"]["cli"]["auth_home"],
            json!(codex_home)
        );
    }

    #[test]
    fn suggests_a_profile_for_every_account() {
        let tmp = tempdir().unwrap();
        let accounts_root = tmp.path().join("state/omarchy/agents/accounts");
        fs::create_dir_all(&accounts_root).unwrap();
        // Profile names allow fewer characters than account IDs.
        let ids = ["me@work.com", "me-work.com", "Me@work.com", "me-work-com-2"];
        let accounts = ids.map(|id| {
            let login = tmp.path().join(id);
            mkdir_0700(&login);
            json!({ "id": id, "login": login })
        });
        let registry = json!({ "accounts": accounts }).to_string();
        fs::write(accounts_root.join("claude.json"), registry).unwrap();
        let claude = tmp.path().join("claude");
        write_exec(&claude, b"\x7fELF");

        let report = discover_with(&DiscoverEnv {
            home: None,
            xdg_state_home: Some(tmp.path().join("state")),
            path_dirs: vec![],
            standard_binaries: vec![("claude".to_string(), claude)],
        });
        let providers = report.config_snippet["providers"].as_object().unwrap();
        for (name, id) in [
            ("claude-me-work-com", "me@work.com"),
            ("claude-me-work-com-2", "me-work.com"),
            ("claude-me-work-com-3", "Me@work.com"),
            ("claude-me-work-com-2-2", "me-work-com-2"),
        ] {
            let profile = &providers[name];
            assert_eq!(profile["cli"]["auth_home"], json!(tmp.path().join(id)));
            assert_eq!(profile["model_aliases"][name], "sonnet");
        }
        assert_eq!(providers.len(), ids.len());
    }

    #[test]
    fn warns_when_a_login_is_not_in_a_file() {
        let tmp = tempdir().unwrap();
        let home = tmp.path().join("home");
        let token = home.join(".gemini/antigravity-cli/antigravity-oauth-token");
        mkdir_0700(&home);
        mkdir_0700(&home.join(".gemini"));
        mkdir_0700(token.parent().unwrap());
        let agy = tmp.path().join("agy");
        write_exec(&agy, b"\x7fELF");
        let env = DiscoverEnv {
            home: Some(home.clone()),
            xdg_state_home: None,
            path_dirs: vec![],
            standard_binaries: vec![("agy".to_string(), agy)],
        };

        let warnings = discover_with(&env).warnings.join("\n");
        assert!(warnings.contains("no login file"), "{warnings}");
        assert!(warnings.contains("keyring"), "{warnings}");

        // A FIFO, which would block anything that opens it.
        mkfifo(&token);
        let report = discover_with(&env);
        let warnings = report.warnings.join("\n");
        assert!(!warnings.contains("no login file"), "{warnings}");
        assert_eq!(
            report.config_snippet["providers"]["agy-cli"]["cli"]["auth_home"],
            json!(home.join(".gemini"))
        );
    }

    #[test]
    fn missing_omarchy_dir_falls_back_to_binary_only() {
        let tmp = tempdir().unwrap();
        let mut elf = b"\x7fELF\x02\x01\x01\x00".to_vec();
        elf.resize(128, 0u8);
        let claude_bin = tmp.path().join("bin/claude");
        write_exec(&claude_bin, &elf);

        let env = DiscoverEnv {
            home: Some(tmp.path().join("nonexistent-home")),
            xdg_state_home: Some(tmp.path().join("nonexistent-state")),
            path_dirs: vec![],
            standard_binaries: vec![("claude".to_string(), claude_bin)],
        };
        let report = discover_with(&env);
        assert_eq!(report.binaries.len(), 1);
        assert!(report.accounts.is_empty());
        assert_eq!(report.config_snippet["default_provider"], "claude-cli");
        let profile = &report.config_snippet["providers"]["claude-cli"];
        assert_eq!(profile["default_model"], "sonnet");
        assert_eq!(profile["models"], json!(["opus", "fable", "haiku"]));
        assert_eq!(profile["model_aliases"], Value::Null);
        assert_eq!(profile["cli"]["auth_home"], AUTH_HOME_PLACEHOLDER);
        assert!(report.format(false).contains("chmod 600"));
        let parsed: Value = serde_json::from_str(&report.format(true)).unwrap();
        assert_eq!(parsed["binaries"].as_array().unwrap().len(), 1);
    }
}
