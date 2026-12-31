# aether-proto

## Overview

`aether-proto` (v3.0.0) is the leaf wire-protocol crate shared by `aether-kernel`, `aetherd`, and `aether-cli`. It has no workspace dependencies and defines all identifier types, capability scopes, protocol v4 RPC envelopes, syscall request/response enums (53 requests / 49 responses), 12 error codes, telemetry DTOs, and the length-prefixed JSON framing codec used over the Unix Domain Socket (UDS).

## File Map

| File | Responsibility |
| :--- | :--- |
| `src/lib.rs` | Re-exports `codec`, `syscall`, and `types` items at the crate root. |
| `src/types.rs` | Protocol version constants (`PROTOCOL_VERSION = 4`), core newtypes (`AgentId`, `CapId`, `PageId`, `SwarmId`, `CheckpointId`, `ApprovalId`, `TriggerId`), lifecycle/role/zone/HTTP/swarm/approval/trigger enums, 9 `CapabilityScope` variants, 12 `ErrorCode`s, and DTO structs (including `CheckpointInfo`, `VcmCompactResult`, `PendingApprovalRecord`, `TriggerInfo`, `SwarmInfo`, `SwarmMemberInfo`, `SwarmPostView`, `SwarmTaskSpec`, `SwarmWorkerResult`, `BackupVerifyResult`, `MetricsSnapshot`, `HealthReport`, `SandboxCapabilities`, `BackupManifest`, `AuditCheckpointRecord`, `AgentInfo`, `CapabilityRecord`, `VcmPageInfo`, `VcmInspectInfo`, `SemFsHit`, `KernelEvent`, `AuditEntryView`, `AuditVerifyResult`, `DaemonStatus`). |
| `src/syscall.rs` | RPC envelopes (`RequestEnvelope`, `ResponseEnvelope`, `RawRequestHeader`, `ProtocolError`, `SyscallResponse`) and the `SyscallRequest` (53 variants) / `ResponsePayload` (49 variants) enums. |
| `src/codec.rs` | Sync `encode_frame` / `decode_frame` and async Tokio `read_frame` / `write_frame` enforcing `MAX_FRAME_BYTES`. |

## Wire Framing & Protocol v4 Compatibility

Frames use a 4-byte big-endian `u32` payload length prefix followed by UTF-8 JSON bytes:

- `MAX_FRAME_BYTES: usize = 1_048_576` (1 MiB).
- `PROTOCOL_VERSION: u16 = 4` (`v0.1 = 1`, `v1.0 = 2`, `v2.0 = 3`, `v3.0 = 4`). `RequestEnvelope` and `ResponseEnvelope` default missing `protocol_version` to `1` (`default_legacy_protocol_version()`).
- `RawRequestHeader` performs two-phase decoding: `is_supported_protocol_version` / `check_version()` validates `1..=PROTOCOL_VERSION` (`1..=4`) before deserializing `syscall: serde_json::Value`, returning `ErrorCode::UnsupportedProtocolVersion` on `0` or `>= 5`. Server responses carry `protocol_version = 4`.
- Backward-compatible `#[serde(default)]` fields:
  - `CapabilityRecord.require_approval: bool` defaults to `false`.
  - `SyscallRequest::{SpawnAgent, CapGrant, CapAttenuate, AgentFork}.require_approval: bool` defaults to `false`.
  - `VcmPageInfo.summary_covers_until_seq: Option<u64>` defaults to `None`.
  - `MetricsSnapshot` v3.0 fields (`checkpoints_total`, `vcm_compactions_total`, `approvals_pending`, `approvals_approved_total`, `approvals_denied_total`, `approvals_expired_total`, `triggers_active`, `trigger_fires_total`, `trigger_skips_total`, `trigger_auto_pauses_total`) and v2.0 fields (`swarms_active`, `swarm_posts_total`, `parallel_delegations_total`, `turn_queue_depth`) all default to `0`.
  - `CapabilityScope::Net.allowed_methods` defaults to `[HttpMethod::Get, HttpMethod::Head]` (`default_net_allowed_methods()`).
  - `HttpFetch.body_utf8` defaults to `None`; `DelegateSwarm.workers_can_read` defaults to `false`; `SwarmRead.wait_ms` defaults to `None`.
  - `DaemonStatus.sandbox` defaults to `SandboxCapabilities::default()`; `VcmInspectInfo.chars_per_token_milli` defaults to `4000` (`default_chars_per_token_milli()`).

## Key v3.0 Additions

- **New IDs**: `CheckpointId(pub Uuid)`, `ApprovalId(pub Uuid)`, `TriggerId(pub Uuid)`.
- **New DTOs & Enums**:
  - `CheckpointInfo`, `VcmCompactResult` (includes `summary_covers_until_seq: Option<u64>`).
  - `ApprovalStatus` (`Pending`, `Approved`, `Denied`, `Expired`, `Cancelled`), `ApprovalDecision` (`Approved`, `Denied`), `PendingApprovalRecord`.
  - `TriggerKind` (`Interval { interval_ms }`, `OneShot { delay_ms }`, `SwarmMention { swarm_id, mention_tag }`), `TriggerState` (`Active`, `Paused`, `Disabled`), `TriggerInfo`.
- **Approval & Compaction Fields**: `#[serde(default)] require_approval: bool` on `CapabilityRecord` and `SyscallRequest::{SpawnAgent, CapGrant, CapAttenuate, AgentFork}`; `#[serde(default)] summary_covers_until_seq: Option<u64>` on `VcmPageInfo`.
- **MetricsSnapshot (35 fields -> 39 Prometheus series)**: 33 scalar `u64` fields + 2 `LatencyStats` structs (`inference_latency`, `exec_latency`, each expanding to `_count`, `_sum_ms`, `_max_ms`). v3.0 adds 10 `#[serde(default)]` scalar fields (8 counters + 2 gauges: `approvals_pending`, `triggers_active`).
- **12 New Syscalls (`SyscallRequest`)**: `AgentCheckpoint`, `AgentCheckpointList`, `AgentCheckpointDelete`, `AgentRewind`, `AgentFork`, `VcmCompact`, `ApprovalList`, `ApprovalDecide`, `TriggerCreate`, `TriggerList`, `TriggerSetState`, `TriggerDelete`.
- **12 New Responses (`ResponsePayload`)**: `CheckpointCreated`, `CheckpointList`, `CheckpointDeleted`, `AgentRewound`, `AgentForked`, `VcmCompacted`, `ApprovalList`, `ApprovalDecided`, `TriggerCreated`, `TriggerList`, `TriggerUpdated`, `TriggerDeleted`.

## Invariants

- Strictly leaf crate with zero workspace dependencies and zero I/O beyond Tokio `io-util` framing.
- `is_supported_protocol_version` accepts `1..=4` and rejects `0` and `>= 5`.
- Frames exceeding `MAX_FRAME_BYTES` (`1_048_576`) are rejected before JSON decoding.
- All v2.0/v3.0 additive fields carry `#[serde(default)]` so v1–v3 clients remain wire-compatible.

## Side Effects

- None (pure data types, serde serialization, and byte-slice/async stream framing).

## Dependencies

- Workspace: *(none)*
- External: `serde`, `serde_json`, `thiserror`, `uuid`, `tokio` (`io-util`).

## Verification

- Run: `cargo test -p aether-proto` (15 passed)
