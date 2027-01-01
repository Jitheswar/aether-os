#![forbid(unsafe_code)]

pub mod codec;
pub mod syscall;
pub mod types;

pub use codec::{decode_frame, encode_frame, read_frame, write_frame, CodecError, MAX_FRAME_BYTES};
pub use syscall::{
    ProtocolError, RawRequestHeader, RequestEnvelope, ResponseEnvelope, ResponsePayload,
    SyscallRequest, SyscallResponse,
};
pub use types::*;
