# aether-proto

## Overview

`aether-proto` is the leaf wire-protocol crate shared by `aether-kernel`, `aetherd`, and `aether-cli`. It has no workspace dependencies and defines all identifier types, capability scopes, protocol v3 RPC envelopes, syscall request/response enums, error codes, and the length-prefixed JSON framing codec used over the Unix Domain Socket (UDS).

## File Map

| File | Responsibility |
| :--- | :--- |
| `src/lib.rs` | Re-exports `codec`, `syscall`, and `types` items at the crate root. |
| `src/types.rs` | Protocol version constants, core newtypes (`AgentId`, `CapId`, `PageId`, `SwarmId`), lifecycle/role/zone/HTTP/swarm enums, `CapabilityScope`, `ErrorCode`, and response structs (including `SwarmInfo`, `SwarmMemberInfo`, `SwarmPostView`, `SwarmTaskSpec`, `SwarmWorkerResult`, `BackupVerifyResult`, `MetricsSnapshot`, `HealthReport`, `SandboxCapabilities`, `BackupManifest`, `AuditCheckpointRecord`, `AgentInfo`, `CapabilityRecord`, `VcmInspectInfo`, `SemFsHit`, `KernelEvent`, `AuditEntryView`, `AuditVerifyResult`, `DaemonStatus`). |
| `src/syscall.rs` | RPC envelopes (`RequestEnvelope`, `ResponseEnvelope`, `RawRequestHeader`, `ProtocolError`, `SyscallResponse`) and the `SyscallRequest` / `ResponsePayload` enums (including Swarm IPC, `DelegateSwarm`, and `DaemonVerifyBackup`). |
| `src/codec.rs` | Sync `encode_frame` / `decode_frame` and async Tokio `read_frame` / `write_frame` enforcing `MAX_FRAME_BYTES`. |

## Wire Framing & Protocol v3 Compatibility

Frames use a 4-byte big-endian `u32` payload length prefix followed by UTF-8 JSON bytes:

- `MAX_FRAME_BYTES: usize = 1_048_576` (1 MiB).
- `PROTOCOL_VERSION: u16 = 3` (`v0.1 = 1`, `v1.0 = 2`, `v2.0 = 3`). `RequestEnvelope` and `ResponseEnvelope` default missing `protocol_version` to `1` (`default_legacy_protocol_version()`).
- `RawRequestHeader` performs two-phase decoding: `check_version()` validates `1..=PROTOCOL_VERSION` before deserializing `syscall: serde_json::Value`, returning `ErrorCode::UnsupportedProtocolVersion` on `0` or `>= 4`.
- Backward-compatible defaults:
  - `CapabilityScope::Net.allowed_methods` defaults to `[HttpMethod::Get, HttpMethod::Head]` (`default_net_allowed_methods()`).
  - `MetricsSnapshot` v2.0 fields (`swarms_active`, `swarm_posts_total`, `parallel_delegations_total`, `turn_queue_depth`) default to `0`.
  - `HttpFetch.body_utf8` defaults to `None`; `DelegateSwarm.workers_can_read` defaults to `false`; `SwarmRead.wait_ms` defaults to `None`.
  - `DaemonStatus.sandbox` defaults to `SandboxCapabilities::default()`; `VcmInspectInfo.chars_per_token_milli` defaults to `4000`.

## Key v2.0 Additions

- **Swarm & Delegation DTOs**: `SwarmId(Uuid)`, `SwarmState` (`Active`, `Closed`), `SwarmInfo`, `SwarmMemberInfo`, `SwarmPostView`, `SwarmTaskSpec`, `SwarmWorkerResult`, `BackupVerifyResult`.
- **Capabilities**: `CapabilityScope::BoardAccess { swarm_id, can_read, can_post }`; `CapabilityScope::Net.allowed_methods: Vec<HttpMethod>`.
- **HTTP Methods**: `HttpMethod` (`Get`, `Head`, `Post`, `Put`, `Patch`, `Delete`) with `is_mutating(self)` and `as_str(self)`.
- **Syscalls**: `SwarmCreate`, `SwarmJoin`, `SwarmLeave`, `SwarmPost`, `SwarmRead`, `SwarmList`, `SwarmInspect`, `SwarmClose`, `DelegateSwarm`, `DaemonVerifyBackup`.
- **Responses**: `SwarmCreated`, `SwarmJoined`, `SwarmUpdated`, `SwarmPosted`, `SwarmPosts`, `SwarmList`, `SwarmInspected`, `DelegatedSwarmResult`, `BackupVerified`.

## Dependencies

- Workspace: *(none)*
- External: `serde`, `serde_json`, `thiserror`, `uuid`, `tokio` (`io-util`).

## Verification

- Run: `cargo test -p aether-proto`
