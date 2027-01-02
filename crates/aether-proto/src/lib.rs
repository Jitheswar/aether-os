#![forbid(unsafe_code)]

pub mod codec;
pub mod config;
pub mod syscall;
pub mod types;

pub use codec::{decode_frame, encode_frame, read_frame, write_frame, CodecError, MAX_FRAME_BYTES};
pub use config::{
    is_denied_env_key, parse_env_file, validate_api_key_env_name, validate_auth_home_paths,
    validate_file_config_structure, validate_model_name, validate_provider_name, CliPreset,
    CliProfileConfig, FileConfig, LogFormat, ProviderProfileConfig, ResourceLimitsFile,
    DEFAULT_CLI_LOCK_TIMEOUT_MS, DEFAULT_CLI_MAX_OUTPUT_BYTES, DEFAULT_CLI_TIMEOUT_MS,
    MAX_CLI_MEMORY_MAX_BYTES, MAX_CLI_OUTPUT_BYTES, MAX_CLI_TASKS_MAX, MAX_CLI_TIMEOUT_MS,
    MAX_CONFIG_FILE_BYTES, MAX_ENV_FILE_BYTES, MAX_MODEL_NAME_LEN, MAX_PROVIDERS,
    MAX_PROVIDER_NAME_LEN, MIN_CLI_MEMORY_MAX_BYTES, MIN_CLI_TASKS_MAX,
};
pub use syscall::{
    ProtocolError, RawRequestHeader, RequestEnvelope, ResponseEnvelope, ResponsePayload,
    SyscallRequest, SyscallResponse,
};
pub use types::*;
