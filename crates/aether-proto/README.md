# aether-proto

## Overview

`aether-proto` (v6.0.0) is the leaf wire-protocol crate shared by `aether-kernel`, `aetherd`, and `aether-cli`. It has no workspace dependencies, contains zero `unsafe` blocks, and defines all identifier types, safe-Rust `SecretString`, 10 `CapabilityScope` variants, protocol v7 RPC envelopes, syscall request/response enums (61 requests / 56 responses), 13 error codes, telemetry DTOs, shared zero-I/O `FileConfig` schema and strict `env` parser (`src/config.rs`), and the length-prefixed JSON framing codec used over the Unix Domain Socket (UDS).

## File Map

| File | Responsibility |
| :--- | :--- |
| `src/lib.rs` | Re-exports `codec`, `config`, `syscall`, and `types` items at the crate root. |
| `src/config.rs` | Pure zero-I/O `FileConfig`, `ProviderProfileConfig`, `CliProfileConfig` (redacted `Debug`), `CliPreset`, `ResourceLimitsFile`, `LogFormat`, `validate_api_key_env_name`, `validate_provider_name`, `validate_model_name`, `validate_auth_home_paths`, `validate_file_config_structure`, `is_denied_env_key`, and strict `parse_env_file` (shared by `aetherd` and `aether-cli`). |
| `src/types.rs` | Protocol version constants (`PROTOCOL_VERSION = 7`), core newtypes (`AgentId`, `CapId`, `PageId`, `SwarmId`, `CheckpointId`, `ApprovalId`, `TriggerId`), safe-Rust `SecretString`, lifecycle/role/zone/HTTP/swarm/approval/trigger enums, the `Effort` levels, 10 `CapabilityScope` variants (incl. `SecretUse`, `Infer.allowed_models`), 13 `ErrorCode`s (incl. `RateLimited`), and DTO structs (incl. `SecretMetadata`, `ProviderProfileInfo`, `ProviderHealth`, `PruneSkippedAgent`, `AgentPruneResult`, `CheckpointInfo`, `VcmCompactResult`, `PendingApprovalRecord`, `TriggerInfo`, `SwarmInfo`, `SwarmMemberInfo`, `SwarmPostView`, `SwarmTaskSpec`, `SwarmWorkerResult`, `BackupVerifyResult`, `MetricsSnapshot`, `HealthReport`, `SandboxCapabilities`, `BackupManifest`, `AuditCheckpointRecord`, `AgentInfo`, `CapabilityRecord`, `VcmPageInfo`, `VcmInspectInfo`, `SemFsHit`, `KernelEvent`, `AuditEntryView`, `AuditVerifyResult`, `DaemonStatus`). |
| `src/syscall.rs` | RPC envelopes (`RequestEnvelope`, `ResponseEnvelope`, `RawRequestHeader`, `ProtocolError`, `SyscallResponse`) and the `SyscallRequest` (61 variants) / `ResponsePayload` (56 variants) enums. |
| `src/codec.rs` | Sync `encode_frame` / `decode_frame` and async Tokio `read_frame` / `write_frame` enforcing `MAX_FRAME_BYTES`. |

## Wire Framing & Protocol v7 Compatibility

Frames use a 4-byte big-endian `u32` payload length prefix followed by UTF-8 JSON bytes:

- `MAX_FRAME_BYTES: usize = 1_048_576` (1 MiB).
- `PROTOCOL_VERSION: u16 = 7` (`v0.1 = 1`, `v1.0 = 2`, `v2.0 = 3`, `v3.0 = 4`, `v4.0 = 5`, `v5.0 = 6`, `v6.0 = 7`). `RequestEnvelope` and `ResponseEnvelope` default missing `protocol_version` to `1` (`default_legacy_protocol_version()`).
- `RawRequestHeader` performs two-phase decoding: `is_supported_protocol_version` / `check_version()` validates `1..=PROTOCOL_VERSION` (`1..=7`) before deserializing `syscall: serde_json::Value`, returning `ErrorCode::UnsupportedProtocolVersion` on `0` or `>= 8`. Server responses carry `protocol_version = 7`.
- Backward-compatible `#[serde(default)]` v6.0 addition: `SyscallRequest::SpawnAgent.approval_scopes: Vec<CapabilityScope>` (defaults to empty for v1–v6 callers).
- Backward-compatible `#[serde(default)]` v5.0 additions:
  - `ProviderProfileInfo.unverified_tool_isolation: bool` defaults to `false`, `last_error_class: Option<String>` and `default_effort: Option<Effort>` to `None`, and `efforts: Vec<Effort>` to empty.
  - `AgentInfo.effort` and `SwarmTaskSpec.effort` (`Option<Effort>`) default to `None`, as does `effort` on `SpawnAgent`/`AgentFork`/`Ask`/`VcmCompact`/`DelegateGoldfish`.
  - `MetricsSnapshot` v5.0 fields (`cli_spawns_total`, `cli_failures_total`, `cli_output_truncations_total`, `cli_auth_lock_wait_ms_total`) default to `0`.
- Backward-compatible `#[serde(default)]` v4.0 additions:
  - `CapabilityScope::Infer.allowed_models: Vec<String>` defaults to empty (unrestricted).
  - `AgentInfo.model: Option<String>` and `SwarmTaskSpec.model: Option<String>` default to `None`.
  - `CapabilityRecord.max_calls_per_minute: Option<u32>` defaults to `None`.
  - `HealthReport.provider_circuits: Vec<ProviderHealth>` defaults to empty.
  - `AgentPruneResult.deleted_swarm_members: usize` defaults to `0`.
  - `SyscallRequest`: `model` on `SpawnAgent`/`AgentFork`/`Ask`/`VcmCompact`/`DelegateGoldfish`, `max_calls_per_minute` on `SpawnAgent`/`AgentFork`/`CapGrant`/`CapAttenuate`, `auth_secret` on `HttpFetch`, `resume_if_preempted` on `AgentTopUpBudget`, `dry_run` on `AgentPrune`.
  - `MetricsSnapshot` v4.0 fields (`secrets_stored`, `secret_injections_total`, `secret_denials_total`, `rate_limit_denials_total`, `provider_fallbacks_total`, `budget_topups_total`, `agents_pruned_total`) plus all v2.0/v3.0 counter/gauge fields default to `0`.
- Inherited v2.0/v3.0 defaults remain intact (`require_approval = false`, `summary_covers_until_seq = None`, `Net.allowed_methods = [Get, Head]`, `chars_per_token_milli = 4000`).

## Key v5.0 Additions

- **`Effort`**: how much a model thinks before it answers. `Off` (`"none"`), `Minimal`, `Low`, `Medium`, `High`, `Xhigh` and `Max` in `Effort::ALL`, with the same names in JSON, `Display` and `FromStr`.
- **1 New Syscall (`SyscallRequest`, 60 -> 61)**: `AgentSetModel` changes the model and the effort of an agent, and answers with `AgentUpdated`.
- **`ProviderProfileInfo`**: `default_effort` is the level for whoever chooses none, and `efforts` lists the levels that can be chosen. `unverified_tool_isolation` marks a vendor CLI profile without a guarantee that the CLI has no tools of its own, and `last_error_class` names the last way its CLI failed. Paths of the binary and the login directory are never part of it.
- **MetricsSnapshot (46 fields -> 50 Prometheus series)**: 44 scalar `u64` fields + 2 `LatencyStats` structs (`inference_latency`, `exec_latency`, each expanding to `_count`, `_sum_ms`, `_max_ms`). v5.0 adds 4 counters.
- No new response, scope or error code.

## Key v4.0 Additions

- **`SecretString`**: `#[serde(transparent)]` wrapper around `String` exposing `new`, `as_str`, `len`, `is_empty`; manual `Debug` formats `"[REDACTED]"`; `Display` intentionally unimplemented; `Drop` calls `self.0.clear()`. Used only in `SyscallRequest::SecretSet.value` and daemon-internal secret loading.
- **`ErrorCode::RateLimited`** (13 total `ErrorCode` variants).
- **`CapabilityScope::SecretUse { secret_name, allowed_hosts, header_name, scheme_prefix }`** (10 total `CapabilityScope` variants) and **`Infer.allowed_models`**.
- **5 New DTOs**: `SecretMetadata`, `ProviderProfileInfo`, `ProviderHealth`, `PruneSkippedAgent`, `AgentPruneResult`.
- **MetricsSnapshot**: 7 `#[serde(default)]` scalar fields (6 counters + 1 gauge: `secrets_stored`).
- **7 New Syscalls (`SyscallRequest`, 53 -> 60)**: `SecretSet`, `SecretList`, `SecretDelete`, `ProviderList`, `AgentTopUpBudget`, `AuditQuery`, `AgentPrune`.
- **7 New Responses (`ResponsePayload`, 49 -> 56)**: `SecretStored`, `SecretList`, `SecretDeleted`, `ProviderList`, `AgentBudgetToppedUp`, `AuditQueryResult`, `AgentsPruned`.

## Invariants

- Strictly leaf crate with zero workspace dependencies, zero `unsafe` blocks, and zero I/O beyond Tokio `io-util` framing.
- `is_supported_protocol_version` accepts `1..=7` and rejects `0` and `>= 8`.
- `SecretString` never appears in response, `KernelEvent`, or `AuditEntry` DTOs.
- Frames exceeding `MAX_FRAME_BYTES` (`1_048_576`) are rejected before JSON decoding.
- All v2.0–v6.0 additive fields carry `#[serde(default)]` so v1–v7 clients remain wire-compatible.

## Side Effects

- None (pure data types, serde serialization, buffer clearing on `SecretString::drop`, and byte-slice/async stream framing).

## Dependencies

- Workspace: *(none)*
- External: `serde`, `serde_json`, `thiserror`, `uuid`, `tokio` (`io-util`).

## Verification

- Run: `cargo test -p aether-proto` (22 passed)
