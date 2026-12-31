# aether-proto

## Overview

`aether-proto` is the leaf wire-protocol crate shared by `aether-kernel`, `aetherd`, and `aether-cli`. It has no workspace dependencies and defines all identifier types, capability scopes, protocol v2 RPC envelopes, syscall request/response enums, error codes, and the length-prefixed JSON framing codec used over the Unix Domain Socket (UDS).

## File Map

| File | Responsibility |
| :--- | :--- |
| `src/lib.rs` | Re-exports `codec`, `syscall`, and `types` items at the crate root. |
| `src/types.rs` | Protocol version constants, core newtypes (`AgentId`, `CapId`, `PageId`), lifecycle/role/zone/HTTP enums, `CapabilityScope`, `ErrorCode`, and response structs (including `SandboxCapabilities`, `BackupFileEntry`, `BackupManifest`, `AuditCheckpointRecord`, `HealthReport`, `LatencyStats`, `MetricsSnapshot`, `AgentInfo`, `CapabilityRecord`, `VcmPageInfo`, `VcmInspectInfo`, `SemFsHit`, `KernelEvent`, `AuditEntryView`, `AuditVerifyResult`, `DaemonStatus`). |
| `src/syscall.rs` | RPC envelopes (`RequestEnvelope`, `ResponseEnvelope`, `RawRequestHeader`, `ProtocolError`, `SyscallResponse`) and the 31-variant `SyscallRequest` / 28-variant `ResponsePayload` enums. |
| `src/codec.rs` | Sync `encode_frame` / `decode_frame` and async Tokio `read_frame` / `write_frame` enforcing `MAX_FRAME_BYTES`. |

## Wire Framing & Protocol v2 Compatibility

Frames use a 4-byte big-endian `u32` payload length prefix followed by UTF-8 JSON bytes:

- `MAX_FRAME_BYTES: usize = 1_048_576` (1 MiB).
- `encode_frame` and `decode_frame` reject empty payloads (`CodecError::EmptyFrame`) and payloads larger than `MAX_FRAME_BYTES` (`CodecError::FrameTooLarge`).
- `read_frame` returns `Ok(None)` only on clean EOF at a frame boundary; truncated headers or payloads return `Err(CodecError::UnexpectedEof)`.
- Length `0` and lengths exceeding `MAX_FRAME_BYTES` are rejected before allocating the payload buffer.
- `PROTOCOL_VERSION: u16 = 2`. `RequestEnvelope` and `ResponseEnvelope` default missing `protocol_version` to `1` (`default_legacy_protocol_version()`) for v0.1 wire compatibility.
- `RawRequestHeader` performs two-phase decoding on the server: `check_version()` validates `1..=PROTOCOL_VERSION` (`is_supported_protocol_version`) before deserializing `syscall: serde_json::Value` into `SyscallRequest`, so unknown future syscalls return `ErrorCode::UnsupportedProtocolVersion` instead of a deserialization error.
- `SyscallRequest::AuditVerify` remains a unit variant for v0.1 compatibility; out-of-band tip checks use `SyscallRequest::AuditVerifyTip { expected_seq, expected_hash }`.
- Additive fields default safely when reading v0.1 payloads: `DaemonStatus.sandbox` defaults to `SandboxCapabilities::default()`, `VcmInspectInfo.chars_per_token_milli` defaults to `4000` (`default_chars_per_token_milli()`), `SubscribeEvents.wait_ms` defaults to `None`, and `HttpFetch.headers` defaults to empty.

## Interface

- **Constants & helpers (`src/types.rs`)**: `PROTOCOL_VERSION`, `default_legacy_protocol_version`, `default_chars_per_token_milli`, `is_supported_protocol_version`.
- **IDs (`src/types.rs`)**: `AgentId(Uuid)`, `CapId(Uuid)`, `PageId(Uuid)` (with `new()`, `Default`, `Display`).
- **Enums (`src/types.rs`)**: `AgentRole` (`Elephant`, `Goldfish`), `AgentState` (`Ready`, `Inferring`, `WaitingTool`, `Paused`, `Preempted`, `Interrupted`, `Terminated`), `VcmZone` (`PinnedSystem`, `AppendOnlyHistory`, `EphemeralRecall`), `MessageRole` (`System`, `User`, `Assistant`, `Tool`), `AskOutcome` (`Completed`, `Preempted`, `Cancelled`, `MaxStepsReached`), `HttpMethod` (`Get`, `Head`), `ErrorCode` (12 variants, adding `UnsupportedProtocolVersion`).
- **Capabilities (`src/types.rs`)**: `CapabilityScope` (`FsRead`, `FsWrite`, `Exec`, `SemFsQuery`, `Infer`, `Net`, `SemFsWrite`, `Delegate`).
- **Types (`src/types.rs`)**: `SandboxCapabilities`, `BackupFileEntry`, `BackupManifest`, `AuditCheckpointRecord`, `HealthReport`, `LatencyStats`, `MetricsSnapshot`, `AgentInfo`, `CapabilityRecord`, `VcmPageInfo`, `VcmInspectInfo`, `SemFsHit`, `KernelEvent`, `AuditEntryView`, `AuditVerifyResult`, `DaemonStatus`.
- **RPC (`src/syscall.rs`)**: `RequestEnvelope::new`, `ResponseEnvelope::{new, ok, err}`, `RawRequestHeader::{check_version, into_request_envelope}`, `ProtocolError`, `SyscallResponse`, `SyscallRequest` (31 variants, adding `AuditVerifyTip`, `HttpFetch`, `DelegateGoldfish`, `DaemonHealth`, `DaemonMetrics`, `DaemonBackup`, `AuditCheckpoint`, `AuditExport` and `SubscribeEvents.wait_ms`), `ResponsePayload` (28 variants, adding `HttpFetchResult`, `DelegatedGoldfishResult`, `Health`, `Metrics`, `BackupCompleted`, `AuditCheckpointed`, `AuditExported`).
- **Codec (`src/codec.rs`)**: `MAX_FRAME_BYTES`, `CodecError`, `encode_frame`, `decode_frame`, `write_frame`, `read_frame`.

## Dependencies

- Workspace: *(none)*
- External: `serde`, `serde_json`, `thiserror`, `uuid`, `tokio` (`io-util`).

## Invariants

- All enums serialize using Serde's default externally-tagged PascalCase representation, matching SQLite `CHECK` constraints in `aetherd`.
- `SemFsHit`, `KernelEvent`, and `AuditEntryView` derive `PartialEq` (not `Eq`) because they contain `f64` or `serde_json::Value`.
- `read_frame` validates the length header against `1..=MAX_FRAME_BYTES` before allocating payload memory.
- `RawRequestHeader::check_version` rejects `0` and any version `> PROTOCOL_VERSION` before attempting to deserialize `SyscallRequest`.
- `aether-proto` never depends on another workspace crate.

## Side Effects

- `read_frame` and `write_frame` perform async I/O on caller-supplied `AsyncRead` / `AsyncWrite` streams (`write_frame` calls `flush()`).
- No filesystem, network, or process state is accessed.

## Verification

- Run: `cargo test -p aether-proto`
