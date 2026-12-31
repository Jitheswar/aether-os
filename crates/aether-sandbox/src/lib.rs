pub mod bwrap;
pub mod cgroup;
pub mod openat2;
pub mod seccomp;

pub use bwrap::{probe_sandbox_capabilities, SandboxProbe};
pub use cgroup::{probe_cgroup_v2, CgroupMode, ResourceLimits};
pub use seccomp::SeccompMode;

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
