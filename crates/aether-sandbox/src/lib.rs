pub mod bwrap;
pub mod cgroup;
pub mod cli_bwrap;
pub mod openat2;
mod process;
pub mod seccomp;

pub use bwrap::{probe_sandbox_capabilities, SandboxProbe};
pub use cgroup::{probe_cgroup_v2, CgroupMode, ResourceLimits};
pub use cli_bwrap::{
    default_cli_resource_limits, run_cli_sandboxed, validate_cli_executable, BindKind, BindMount,
    CliSandboxOutput, CliSandboxSpec,
};
pub use openat2::{
    open_confined_dir, open_regular_file_nofollow, read_regular_file_nofollow,
    validate_dir_0700_owned, AuthDirLock,
};
pub use process::resolve_systemctl_bin;
pub use seccomp::{build_cli_seccomp_bpf, create_cli_seccomp_pipe, SeccompMode};

#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    #[error("path escape detected: {0}")]
    PathEscape(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("size limit exceeded (limit {limit} bytes)")]
    SizeLimitExceeded { limit: usize },
    #[error("non-regular file: {0}")]
    NonRegularFile(String),
    #[error("kernel does not support required sandbox feature: {0}")]
    KernelUnsupported(String),
    #[error("sandbox runtime unavailable: {0}")]
    Unavailable(String),
    #[error("binary not allowed: {0}")]
    BinNotAllowed(String),
    #[error("sandbox execution cancelled")]
    Cancelled,
    #[error("sandbox I/O error: {0}")]
    Io(String),
}
