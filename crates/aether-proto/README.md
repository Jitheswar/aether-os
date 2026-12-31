# aether-proto

## Overview

`aether-proto` is the leaf wire-protocol crate shared by `aether-kernel`, `aetherd`, and `aether-cli`. It has no workspace dependencies and defines all identifier types, capability scopes, syscall request/response envelopes, error codes, and the length-prefixed JSON framing codec used over the Unix Domain Socket (UDS).

## File Map

| File | Responsibility |
| :--- | :--- |
| `src/lib.rs` | Re-exports `codec`, `syscall`, and `types` items at the crate root. |
| `src/types.rs` | Core newtypes (`AgentId`, `CapId`, `PageId`), lifecycle/role/zone enums, `CapabilityScope`, `ErrorCode`, and response structs (`AgentInfo`, `CapabilityRecord`, `VcmPageInfo`, `VcmInspectInfo`, `SemFsHit`, `KernelEvent`, `AuditEntryView`, `AuditVerifyResult`, `DaemonStatus`). |
| `src/syscall.rs` | RPC envelopes (`RequestEnvelope`, `ResponseEnvelope`, `ProtocolError`, `SyscallResponse`) and the 23-variant `SyscallRequest` / 21-variant `ResponsePayload` enums. |
| `src/codec.rs` | Sync encode/decode and async Tokio `read_frame` / `write_frame` implementation enforcing `MAX_FRAME_BYTES`. |

## Wire Framing

Frames use a 4-byte big-endian `u32` payload length prefix followed by UTF-8 JSON bytes:

- Constant: `MAX_FRAME_BYTES: usize = 1_048_576` (1 MiB).
- `encode_frame` and `decode_frame` reject empty payloads (`CodecError::EmptyFrame`) and payloads larger than `MAX_FRAME_BYTES` (`CodecError::FrameTooLarge`).
- `read_frame` returns `Ok(None)` only on clean EOF at a frame boundary; truncated headers or payloads return `Err(CodecError::UnexpectedEof)`.
- Length `0` and lengths exceeding `MAX_FRAME_BYTES` are rejected before allocating the payload buffer.

## Interface

- **IDs (`src/types.rs`)**: `AgentId(Uuid)`, `CapId(Uuid)`, `PageId(Uuid)` (with `new()`, `Default`, `Display`).
- **Enums (`src/types.rs`)**: `AgentRole` (`Elephant`, `Goldfish`), `AgentState` (`Ready`, `Inferring`, `WaitingTool`, `Paused`, `Preempted`, `Interrupted`, `Terminated`), `VcmZone` (`PinnedSystem`, `AppendOnlyHistory`, `EphemeralRecall`), `MessageRole` (`System`, `User`, `Assistant`, `Tool`), `AskOutcome` (`Completed`, `Preempted`, `Cancelled`, `MaxStepsReached`), `ErrorCode` (11 variants).
- **Capabilities (`src/types.rs`)**: `CapabilityScope` (`FsRead`, `FsWrite`, `Exec`, `SemFsQuery`, `Infer`).
- **RPC (`src/syscall.rs`)**: `RequestEnvelope`, `ResponseEnvelope`, `ProtocolError`, `SyscallRequest`, `SyscallResponse`, `ResponsePayload`.
- **Codec (`src/codec.rs`)**: `MAX_FRAME_BYTES`, `CodecError`, `encode_frame`, `decode_frame`, `write_frame`, `read_frame`.

## Invariants

- All enums serialize using Serde's default externally-tagged PascalCase representation, matching SQLite `CHECK` constraints in `aetherd`.
- `SemFsHit`, `KernelEvent`, and `AuditEntryView` derive `PartialEq` (not `Eq`) because they contain `f64` or `serde_json::Value`.
- `read_frame` checks the length header against `1..=MAX_FRAME_BYTES` before calling `vec![0u8; len]`.
- `aether-proto` never depends on another workspace crate.

## Side Effects

- `read_frame` and `write_frame` perform async I/O on caller-supplied `AsyncRead` / `AsyncWrite` streams (`write_frame` calls `flush()`).
- No filesystem, network, or process state is accessed.

## Verification

- Run: `cargo test -p aether-proto`
