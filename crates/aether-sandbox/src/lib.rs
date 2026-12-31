pub mod bwrap;
pub mod openat2;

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
    #[error("kernel does not support openat2: {0}")]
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
