use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use uuid::Uuid;

use crate::bwrap::is_executable_file;
use crate::SandboxError;

pub const DEFAULT_MAX_PIDS: u32 = 64;
pub const MIN_MAX_PIDS: u32 = 4;
pub const DEFAULT_MEMORY_MAX_BYTES: u64 = 268_435_456; // 256 MiB
pub const MIN_MEMORY_MAX_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB
pub const DEFAULT_CPU_QUOTA_PERCENT: Option<u32> = Some(100);
pub(crate) const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Controls per-sandbox cgroup v2 resource limiting via `systemd-run --user --scope`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CgroupMode {
    Required,
    #[default]
    Auto,
    Disabled,
}

/// Per-sandbox cgroup v2 resource quotas passed to `systemd-run --user --scope`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceLimits {
    pub max_pids: u32,
    pub memory_max_bytes: u64,
    pub cpu_quota_percent: Option<u32>,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_pids: DEFAULT_MAX_PIDS,
            memory_max_bytes: DEFAULT_MEMORY_MAX_BYTES,
            cpu_quota_percent: DEFAULT_CPU_QUOTA_PERCENT,
        }
    }
}

impl ResourceLimits {
    /// Validates resource limit minimums before spawning a scope.
    pub fn validate(&self) -> Result<(), SandboxError> {
        if self.max_pids < MIN_MAX_PIDS {
            return Err(SandboxError::Io(format!(
                "invalid resource_limits.max_pids={} (must be >= {MIN_MAX_PIDS})",
                self.max_pids
            )));
        }
        if self.memory_max_bytes < MIN_MEMORY_MAX_BYTES {
            return Err(SandboxError::Io(format!(
                "invalid resource_limits.memory_max_bytes={} (must be >= {MIN_MEMORY_MAX_BYTES})",
                self.memory_max_bytes
            )));
        }
        if let Some(pct) = self.cpu_quota_percent {
            if pct < 1 {
                return Err(SandboxError::Io(
                    "invalid resource_limits.cpu_quota_percent=0 (must be >= 1)".to_string(),
                ));
            }
        }
        Ok(())
    }
}

/// Generates a unique transient unit name for a sandbox scope.
pub fn new_scope_unit_name() -> String {
    format!("aether-sbx-{}", Uuid::new_v4().simple())
}

/// Builds the `systemd-run --user --scope` argument list wrapping `bwrap`.
///
/// Note: `LimitNOFILE` and `LimitFSIZE` are service-only properties rejected by
/// `systemd-run --scope`; those rlimits are applied in `pre_exec` instead.
pub fn build_systemd_scope_args(
    unit_name: &str,
    limits: &ResourceLimits,
    bwrap_bin: &Path,
    bwrap_args: &[OsString],
) -> Vec<OsString> {
    let mut args = Vec::with_capacity(bwrap_args.len() + 18);
    for tok in [
        "--user",
        "--scope",
        "--quiet",
        "--collect",
        "--unit",
        unit_name,
        "-p",
    ] {
        args.push(OsString::from(tok));
    }
    args.push(OsString::from(format!("TasksMax={}", limits.max_pids)));
    args.push(OsString::from("-p"));
    args.push(OsString::from(format!(
        "MemoryMax={}",
        limits.memory_max_bytes
    )));
    args.push(OsString::from("-p"));
    args.push(OsString::from("MemorySwapMax=0"));
    if let Some(pct) = limits.cpu_quota_percent {
        args.push(OsString::from("-p"));
        args.push(OsString::from(format!("CPUQuota={pct}%")));
    }
    args.push(OsString::from("--"));
    args.push(bwrap_bin.as_os_str().to_os_string());
    args.extend(bwrap_args.iter().cloned());
    args
}

/// Runs a probe command synchronously with a strict wait timeout, killing and
/// reaping the child if it exceeds `timeout`.
pub(crate) fn run_probe_command_sync(cmd: &mut Command, timeout: Duration) -> Option<ExitStatus> {
    let mut child = cmd.spawn().ok()?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

/// Fast, spawn-free check for whether `systemd-run --user --scope` is plausible
/// in the current environment.
pub(crate) fn cgroup_env_plausible(systemd_run_bin: &Path) -> bool {
    is_executable_file(systemd_run_bin)
        && Path::new("/sys/fs/cgroup/cgroup.controllers").exists()
        && (std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some()
            || std::env::var_os("XDG_RUNTIME_DIR").is_some())
}

/// Probes whether transient unprivileged cgroup v2 scopes work via `systemd-run`.
///
/// This function is synchronous (bounded by a 5s wait timeout) and should be
/// invoked inside `tokio::task::spawn_blocking` from async contexts.
pub fn probe_cgroup_v2(systemd_run_bin: &Path) -> bool {
    if !is_executable_file(systemd_run_bin)
        || !Path::new("/sys/fs/cgroup/cgroup.controllers").exists()
    {
        return false;
    }
    let unit = format!("aether-probe-{}", Uuid::new_v4().simple());
    let mut cmd = Command::new(systemd_run_bin);
    cmd.args([
        "--user",
        "--scope",
        "--quiet",
        "--collect",
        "--unit",
        &unit,
        "-p",
        "TasksMax=8",
        "-p",
        "MemoryMax=16777216",
        "-p",
        "MemorySwapMax=0",
        "--",
        "/usr/bin/true",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());

    run_probe_command_sync(&mut cmd, PROBE_TIMEOUT).is_some_and(|s| s.success())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_limits_validation() {
        assert!(ResourceLimits::default().validate().is_ok());

        let low_pids = ResourceLimits {
            max_pids: 3,
            ..ResourceLimits::default()
        };
        assert!(low_pids.validate().is_err());

        let low_mem = ResourceLimits {
            memory_max_bytes: MIN_MEMORY_MAX_BYTES - 1,
            ..ResourceLimits::default()
        };
        assert!(low_mem.validate().is_err());

        let zero_cpu = ResourceLimits {
            cpu_quota_percent: Some(0),
            ..ResourceLimits::default()
        };
        assert!(zero_cpu.validate().is_err());

        let no_cpu = ResourceLimits {
            cpu_quota_percent: None,
            ..ResourceLimits::default()
        };
        assert!(no_cpu.validate().is_ok());
    }

    #[test]
    fn build_systemd_scope_args_emits_expected_properties() {
        let limits = ResourceLimits {
            max_pids: 32,
            memory_max_bytes: 67_108_864,
            cpu_quota_percent: Some(50),
        };
        let bwrap_args = vec![OsString::from("--ro-bind"), OsString::from("/usr")];
        let args = build_systemd_scope_args(
            "aether-sbx-test",
            &limits,
            Path::new("/usr/bin/bwrap"),
            &bwrap_args,
        );
        let strs: Vec<String> = args
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            strs,
            vec![
                "--user",
                "--scope",
                "--quiet",
                "--collect",
                "--unit",
                "aether-sbx-test",
                "-p",
                "TasksMax=32",
                "-p",
                "MemoryMax=67108864",
                "-p",
                "MemorySwapMax=0",
                "-p",
                "CPUQuota=50%",
                "--",
                "/usr/bin/bwrap",
                "--ro-bind",
                "/usr",
            ]
        );
    }

    #[test]
    fn build_systemd_scope_args_omits_cpu_quota_when_none() {
        let limits = ResourceLimits {
            cpu_quota_percent: None,
            ..ResourceLimits::default()
        };
        let args = build_systemd_scope_args(
            "aether-sbx-nocpu",
            &limits,
            Path::new("/usr/bin/bwrap"),
            &[],
        );
        assert!(!args
            .iter()
            .any(|a| a.to_string_lossy().contains("CPUQuota")));
        assert!(args.iter().any(|a| a == "MemorySwapMax=0"));
    }
}
