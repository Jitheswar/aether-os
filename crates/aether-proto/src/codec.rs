use serde::de::DeserializeOwned;
use serde::Serialize;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_FRAME_BYTES: usize = 1_048_576;

#[derive(Debug, Error)]
pub enum CodecError {
    #[error("empty frame")]
    EmptyFrame,
    #[error("frame length {len} exceeds maximum {max}")]
    FrameTooLarge { len: usize, max: usize },
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("unexpected EOF while reading frame")]
    UnexpectedEof,
}

pub fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, CodecError> {
    let payload = serde_json::to_vec(value)?;
    if payload.is_empty() {
        return Err(CodecError::EmptyFrame);
    }
    if payload.len() > MAX_FRAME_BYTES {
        return Err(CodecError::FrameTooLarge {
            len: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    Ok(frame)
}

pub fn decode_frame<T: DeserializeOwned>(payload: &[u8]) -> Result<T, CodecError> {
    if payload.is_empty() {
        return Err(CodecError::EmptyFrame);
    }
    if payload.len() > MAX_FRAME_BYTES {
        return Err(CodecError::FrameTooLarge {
            len: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    Ok(serde_json::from_slice(payload)?)
}

pub async fn write_frame<W, T>(writer: &mut W, value: &T) -> Result<(), CodecError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let frame = encode_frame(value)?;
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

/// Returns `Ok(None)` on clean EOF at a frame boundary.
/// Returns `Err(CodecError::UnexpectedEof)` on truncated header or payload.
pub async fn read_frame<R, T>(reader: &mut R) -> Result<Option<T>, CodecError>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf[..1]).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(CodecError::Io(e)),
    }
    match reader.read_exact(&mut len_buf[1..]).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(CodecError::UnexpectedEof);
        }
        Err(e) => return Err(CodecError::Io(e)),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err(CodecError::EmptyFrame);
    }
    if len > MAX_FRAME_BYTES {
        return Err(CodecError::FrameTooLarge {
            len,
            max: MAX_FRAME_BYTES,
        });
    }
    let mut payload = vec![0u8; len];
    match reader.read_exact(&mut payload).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(CodecError::UnexpectedEof);
        }
        Err(e) => return Err(CodecError::Io(e)),
    }
    decode_frame(&payload).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::{RawRequestHeader, RequestEnvelope, SyscallRequest};
    use crate::types::ErrorCode;
    use std::io::Cursor;
    use uuid::Uuid;

    #[tokio::test]
    async fn frame_roundtrip_and_clean_eof() {
        let req = RequestEnvelope::new(SyscallRequest::Ping);
        let mut buf = Vec::new();
        write_frame(&mut buf, &req).await.unwrap();

        let mut cursor = Cursor::new(buf);
        let decoded: Option<RequestEnvelope> = read_frame(&mut cursor).await.unwrap();
        assert_eq!(decoded, Some(req));

        let eof: Option<RequestEnvelope> = read_frame(&mut cursor).await.unwrap();
        assert_eq!(eof, None);
    }

    #[tokio::test]
    async fn two_phase_header_frame_rejects_future_version_cleanly() {
        let payload = serde_json::json!({
            "protocol_version": 99,
            "request_id": Uuid::new_v4(),
            "syscall": { "UnknownFutureSyscall": { "x": 1 } }
        });
        let mut buf = Vec::new();
        write_frame(&mut buf, &payload).await.unwrap();

        let mut cursor = Cursor::new(buf);
        let header: RawRequestHeader = read_frame(&mut cursor).await.unwrap().unwrap();
        let err = header.into_request_envelope().unwrap_err();
        assert_eq!(err.code, ErrorCode::UnsupportedProtocolVersion);
    }

    #[tokio::test]
    async fn rejects_empty_frame() {
        let mut cursor = Cursor::new(0u32.to_be_bytes().to_vec());
        let err = read_frame::<_, RequestEnvelope>(&mut cursor)
            .await
            .unwrap_err();
        assert!(matches!(err, CodecError::EmptyFrame));
    }

    #[tokio::test]
    async fn rejects_oversized_frame_before_allocation() {
        let mut cursor = Cursor::new(((MAX_FRAME_BYTES as u32) + 1).to_be_bytes().to_vec());
        let err = read_frame::<_, RequestEnvelope>(&mut cursor)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            CodecError::FrameTooLarge { len, max } if len == MAX_FRAME_BYTES + 1 && max == MAX_FRAME_BYTES
        ));
    }

    #[tokio::test]
    async fn rejects_truncated_header_and_payload() {
        let mut header_cut = Cursor::new(vec![0u8, 1u8]);
        assert!(matches!(
            read_frame::<_, RequestEnvelope>(&mut header_cut)
                .await
                .unwrap_err(),
            CodecError::UnexpectedEof
        ));

        let mut payload_cut = Vec::new();
        payload_cut.extend_from_slice(&10u32.to_be_bytes());
        payload_cut.extend_from_slice(b"abc");
        let mut cursor = Cursor::new(payload_cut);
        assert!(matches!(
            read_frame::<_, RequestEnvelope>(&mut cursor)
                .await
                .unwrap_err(),
            CodecError::UnexpectedEof
        ));
    }

    #[test]
    fn encode_rejects_oversized_payload() {
        let big = "a".repeat(MAX_FRAME_BYTES + 1);
        let err = encode_frame(&big).unwrap_err();
        assert!(matches!(err, CodecError::FrameTooLarge { .. }));
    }
}
