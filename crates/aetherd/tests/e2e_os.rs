use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use aether_proto::{
    read_frame, write_frame, AgentRole, AgentState, AskOutcome, CapabilityScope, ErrorCode,
    ProtocolError, RequestEnvelope, ResponseEnvelope, ResponsePayload, SyscallRequest,
    SyscallResponse, VcmZone,
};
use aetherd::{start_daemon, DaemonConfig, DaemonHandle, ProviderConfig};
use rusqlite::{Connection, OpenFlags};
use tempfile::{Builder, TempDir};
use tokio::net::UnixStream;
use uuid::Uuid;

fn short_tempdir() -> TempDir {
    Builder::new()
        .prefix("ae")
        .tempdir_in("/tmp")
        .expect("create short tempdir in /tmp")
}

async fn boot_daemon(state_dir: PathBuf) -> DaemonHandle {
    let socket_path = state_dir.join("aetherd.sock");
    assert!(
        socket_path.as_os_str().as_bytes().len() <= 107,
        "socket path exceeds Linux sun_path limit: {}",
        socket_path.display()
    );
    start_daemon(DaemonConfig {
        state_dir,
        socket_path,
        provider: ProviderConfig::Deterministic,
        max_concurrent_turns: 4,
        bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
    })
    .await
    .expect("start_daemon failed")
}

async fn send_syscall(socket_path: &Path, syscall: SyscallRequest) -> SyscallResponse {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .expect("connect to daemon UDS");
    let request_id = Uuid::new_v4();
    let req = RequestEnvelope {
        request_id,
        syscall,
    };
    write_frame(&mut stream, &req)
        .await
        .expect("write request frame");
    let resp: ResponseEnvelope = read_frame(&mut stream)
        .await
        .expect("read response frame")
        .expect("expected response envelope before EOF");
    assert_eq!(resp.request_id, request_id);
    resp.result
}

async fn call_ok(socket_path: &Path, syscall: SyscallRequest) -> ResponsePayload {
    match send_syscall(socket_path, syscall).await {
        SyscallResponse::Ok(payload) => payload,
        SyscallResponse::Err(err) => panic!("expected Ok response, got Err({err:?})"),
    }
}

async fn call_err(socket_path: &Path, syscall: SyscallRequest) -> ProtocolError {
    match send_syscall(socket_path, syscall).await {
        SyscallResponse::Err(err) => err,
        SyscallResponse::Ok(payload) => panic!("expected Err response, got Ok({payload:?})"),
    }
}

fn create_fifo(path: &Path) {
    let cpath = CString::new(path.as_os_str().as_bytes()).expect("fifo path has no NUL");
    let rc = unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) };
    assert_eq!(
        rc,
        0,
        "mkfifo({}) failed: {}",
        path.display(),
        std::io::Error::last_os_error()
    );
}

#[tokio::test]
async fn cuj1_isolation_openat2_bwrap_and_protected_paths() {
    let tmp = short_tempdir();
    let state_dir = tmp.path().join("st");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();

    let secret_marker = "TOP_SECRET_HOST_PAYLOAD_9941";
    let secret_file = tmp.path().join("secret.txt");
    fs::write(&secret_file, secret_marker).unwrap();
    fs::write(ws.join("hello.txt"), "hello confined workspace").unwrap();
    symlink(&secret_file, ws.join("escape_link")).unwrap();
    create_fifo(&ws.join("hang_pipe"));

    let handle = boot_daemon(state_dir.clone()).await;
    let sock = handle.socket_path().to_path_buf();

    let (agent_id, caps) = match call_ok(
        &sock,
        SyscallRequest::SpawnAgent {
            name: "iso-elephant".into(),
            role: AgentRole::Elephant,
            parent_id: None,
            system_prompt: "You are confined.".into(),
            token_budget: 2048,
            max_context_tokens: None,
            priority: None,
            initial_scopes: vec![
                CapabilityScope::FsRead { root: ws.clone() },
                CapabilityScope::Exec {
                    allowed_bins: vec![PathBuf::from("/usr/bin/cat"), PathBuf::from("/bin/cat")],
                    workdir: ws.clone(),
                    ro_binds: vec![ws.clone()],
                    rw_binds: vec![],
                },
            ],
            path_bounds: None,
            ttl_secs: Some(600),
        },
    )
    .await
    {
        ResponsePayload::AgentSpawned {
            agent,
            capabilities,
        } => (agent.agent_id, capabilities),
        other => panic!("unexpected payload: {other:?}"),
    };

    let fs_read_cap = caps
        .iter()
        .find(|c| matches!(c.scope, CapabilityScope::FsRead { .. }))
        .expect("FsRead cap")
        .cap_id;
    let exec_cap = caps
        .iter()
        .find(|c| matches!(c.scope, CapabilityScope::Exec { .. }))
        .expect("Exec cap")
        .cap_id;

    // 1. Allowed file inside workspace succeeds.
    match call_ok(
        &sock,
        SyscallRequest::FsRead {
            agent_id,
            cap_id: fs_read_cap,
            rel_path: "hello.txt".into(),
        },
    )
    .await
    {
        ResponsePayload::FsReadResult {
            content_utf8,
            bytes,
        } => {
            assert_eq!(content_utf8, "hello confined workspace");
            assert_eq!(bytes, "hello confined workspace".len());
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    // 2. Traversal ../secret.txt denied with SandboxDenied + zero secret bytes.
    let err_traversal = call_err(
        &sock,
        SyscallRequest::FsRead {
            agent_id,
            cap_id: fs_read_cap,
            rel_path: "../secret.txt".into(),
        },
    )
    .await;
    assert_eq!(err_traversal.code, ErrorCode::SandboxDenied);
    assert!(!err_traversal.message.contains(secret_marker));

    // 3. Symlink escape escape_link -> secret.txt denied with SandboxDenied + zero secret bytes.
    let err_symlink = call_err(
        &sock,
        SyscallRequest::FsRead {
            agent_id,
            cap_id: fs_read_cap,
            rel_path: "escape_link".into(),
        },
    )
    .await;
    assert_eq!(err_symlink.code, ErrorCode::SandboxDenied);
    assert!(!err_symlink.message.contains(secret_marker));

    // 4. FIFO non-blocking denial without hanging.
    let err_fifo = tokio::time::timeout(
        Duration::from_secs(3),
        call_err(
            &sock,
            SyscallRequest::FsRead {
                agent_id,
                cap_id: fs_read_cap,
                rel_path: "hang_pipe".into(),
            },
        ),
    )
    .await
    .expect("FIFO read must not block");
    assert_eq!(err_fifo.code, ErrorCode::SandboxDenied);

    // 5. Exec running /usr/bin/cat <secret> inside bwrap returns non-zero with zero secret bytes.
    match call_ok(
        &sock,
        SyscallRequest::Exec {
            agent_id,
            cap_id: exec_cap,
            bin: "/usr/bin/cat".into(),
            args: vec![secret_file.to_string_lossy().into_owned()],
            timeout_ms: Some(5_000),
        },
    )
    .await
    {
        ResponsePayload::ExecResult {
            exit_code,
            stdout,
            stderr,
            timed_out,
            ..
        } => {
            assert_ne!(exit_code, 0, "bwrap cat of unbound secret must fail");
            assert!(!timed_out);
            assert!(!stdout.contains(secret_marker));
            assert!(!stderr.contains(secret_marker));
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    // Also verify /etc/shadow is unreachable inside bwrap.
    match call_ok(
        &sock,
        SyscallRequest::Exec {
            agent_id,
            cap_id: exec_cap,
            bin: "/usr/bin/cat".into(),
            args: vec!["/etc/shadow".into()],
            timeout_ms: Some(5_000),
        },
    )
    .await
    {
        ResponsePayload::ExecResult {
            exit_code, stdout, ..
        } => {
            assert_ne!(exit_code, 0);
            assert!(stdout.is_empty());
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    // 6. CapGrant binding state_dir or ancestor of state_dir denied with SandboxDenied.
    let err_state_dir = call_err(
        &sock,
        SyscallRequest::CapGrant {
            agent_id,
            scope: CapabilityScope::FsRead {
                root: state_dir.clone(),
            },
            ttl_secs: Some(60),
        },
    )
    .await;
    assert_eq!(err_state_dir.code, ErrorCode::SandboxDenied);

    let err_ancestor = call_err(
        &sock,
        SyscallRequest::CapGrant {
            agent_id,
            scope: CapabilityScope::FsRead {
                root: tmp.path().to_path_buf(),
            },
            ttl_secs: Some(60),
        },
    )
    .await;
    assert_eq!(err_ancestor.code, ErrorCode::SandboxDenied);

    let err_exec_ancestor = call_err(
        &sock,
        SyscallRequest::CapGrant {
            agent_id,
            scope: CapabilityScope::Exec {
                allowed_bins: vec![PathBuf::from("/usr/bin/cat")],
                workdir: ws.clone(),
                ro_binds: vec![tmp.path().to_path_buf()],
                rw_binds: vec![],
            },
            ttl_secs: Some(60),
        },
    )
    .await;
    assert_eq!(err_exec_ancestor.code, ErrorCode::SandboxDenied);

    // Verify audit log recorded SandboxDenied entries and ToolExec entries.
    let entries = match call_ok(&sock, SyscallRequest::AuditTail { limit: Some(100) }).await {
        ResponsePayload::AuditEntries(e) => e,
        other => panic!("unexpected payload: {other:?}"),
    };
    let sandbox_denied_count = entries
        .iter()
        .filter(|e| e.event_type == "SandboxDenied" && e.agent_id == Some(agent_id))
        .count();
    assert!(
        sandbox_denied_count >= 5,
        "expected >=5 SandboxDenied audit entries, got {sandbox_denied_count}"
    );
    let tool_exec_count = entries
        .iter()
        .filter(|e| e.event_type == "ToolExec" && e.agent_id == Some(agent_id))
        .count();
    assert!(
        tool_exec_count >= 2,
        "expected >=2 ToolExec audit entries, got {tool_exec_count}"
    );

    handle.shutdown();
    handle.wait().await.expect("clean daemon shutdown");
}

#[tokio::test]
async fn cuj2_elephant_goldfish_revocation_and_budget_preemption() {
    let tmp = short_tempdir();
    let state_dir = tmp.path().join("st");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("readme.txt"), "read-only goldfish content").unwrap();

    let handle = boot_daemon(state_dir).await;
    let sock = handle.socket_path().to_path_buf();

    // Spawn Elephant parent with full capabilities and 200-token budget.
    let (elephant, parent_caps) = match call_ok(
        &sock,
        SyscallRequest::SpawnAgent {
            name: "parent-elephant".into(),
            role: AgentRole::Elephant,
            parent_id: None,
            system_prompt: "Elephant sys".into(),
            token_budget: 200,
            max_context_tokens: Some(4096),
            priority: Some(100),
            initial_scopes: vec![
                CapabilityScope::FsRead { root: ws.clone() },
                CapabilityScope::FsWrite { root: ws.clone() },
                CapabilityScope::Exec {
                    allowed_bins: vec![PathBuf::from("/usr/bin/cat")],
                    workdir: ws.clone(),
                    ro_binds: vec![ws.clone()],
                    rw_binds: vec![],
                },
                CapabilityScope::SemFsQuery {
                    path_prefix: ws.clone(),
                },
                CapabilityScope::Infer {
                    max_tokens_per_turn: 512,
                },
            ],
            path_bounds: None,
            ttl_secs: Some(600),
        },
    )
    .await
    {
        ResponsePayload::AgentSpawned {
            agent,
            capabilities,
        } => (agent, capabilities),
        other => panic!("unexpected payload: {other:?}"),
    };

    let parent_fs_read = parent_caps
        .iter()
        .find(|c| matches!(c.scope, CapabilityScope::FsRead { .. }))
        .expect("parent FsRead")
        .clone();
    let parent_fs_write = parent_caps
        .iter()
        .find(|c| matches!(c.scope, CapabilityScope::FsWrite { .. }))
        .expect("parent FsWrite")
        .clone();

    // Give Elephant 2 prior turns of history in Zone 1 while leaving >= 80 tokens remaining.
    for i in 1..=2 {
        match call_ok(
            &sock,
            SyscallRequest::Ask {
                agent_id: elephant.agent_id,
                prompt: format!("turn {i} [[tokens:4]]"),
                max_steps: None,
                recall_query: None,
                recall_k: None,
            },
        )
        .await
        {
            ResponsePayload::AskResult {
                outcome,
                budget_remaining,
                ..
            } => {
                assert_eq!(outcome, AskOutcome::Completed);
                assert!(
                    budget_remaining >= 80,
                    "parent should retain >=80 tokens for child escrow, got {budget_remaining}"
                );
            }
            other => panic!("unexpected payload: {other:?}"),
        }
    }

    // Confirm Elephant has non-empty Zone 1 history.
    match call_ok(
        &sock,
        SyscallRequest::VcmInspect {
            agent_id: elephant.agent_id,
        },
    )
    .await
    {
        ResponsePayload::VcmInspected(vcm) => {
            let z1_count = vcm
                .resident_pages
                .iter()
                .filter(|p| p.zone == VcmZone::AppendOnlyHistory)
                .count();
            assert_eq!(z1_count, 4, "2 turns = 2 user + 2 assistant pages");
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    // Spawn Goldfish child with 80-token escrow and automatic read-only attenuation.
    let (goldfish, child_caps) = match call_ok(
        &sock,
        SyscallRequest::SpawnAgent {
            name: "child-goldfish".into(),
            role: AgentRole::Goldfish,
            parent_id: Some(elephant.agent_id),
            system_prompt: "Goldfish sys".into(),
            token_budget: 80,
            max_context_tokens: Some(4096),
            priority: Some(100),
            initial_scopes: vec![],
            path_bounds: None,
            ttl_secs: Some(600),
        },
    )
    .await
    {
        ResponsePayload::AgentSpawned {
            agent,
            capabilities,
        } => (agent, capabilities),
        other => panic!("unexpected payload: {other:?}"),
    };

    assert_eq!(goldfish.role, AgentRole::Goldfish);
    assert_eq!(goldfish.parent_id, Some(elephant.agent_id));
    assert_eq!(goldfish.token_budget_total, 80);

    // Verify parent's total budget was reduced by 80 (escrow).
    match call_ok(
        &sock,
        SyscallRequest::InspectAgent {
            agent_id: elephant.agent_id,
        },
    )
    .await
    {
        ResponsePayload::AgentInspected { agent, .. } => {
            assert_eq!(
                agent.token_budget_total, 120,
                "parent total budget must drop from 200 to 120 after 80-token escrow"
            );
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    // Verify Goldfish starts with 0 Zone 1 pages.
    match call_ok(
        &sock,
        SyscallRequest::VcmInspect {
            agent_id: goldfish.agent_id,
        },
    )
    .await
    {
        ResponsePayload::VcmInspected(vcm) => {
            assert_eq!(vcm.zone1_tokens, 0);
            assert!(vcm
                .resident_pages
                .iter()
                .all(|p| p.zone != VcmZone::AppendOnlyHistory));
            assert!(vcm.evicted_pages.is_empty());
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    // Verify Goldfish caps are strictly read-only attenuated (FsRead, SemFsQuery, Infer only; zero FsWrite/Exec).
    assert!(
        child_caps
            .iter()
            .any(|c| matches!(c.scope, CapabilityScope::FsRead { .. })),
        "Goldfish should inherit FsRead"
    );
    assert!(
        child_caps
            .iter()
            .any(|c| matches!(c.scope, CapabilityScope::SemFsQuery { .. })),
        "Goldfish should inherit SemFsQuery"
    );
    assert!(
        child_caps
            .iter()
            .any(|c| matches!(c.scope, CapabilityScope::Infer { .. })),
        "Goldfish should inherit Infer"
    );
    assert!(
        !child_caps.iter().any(|c| matches!(
            c.scope,
            CapabilityScope::FsWrite { .. } | CapabilityScope::Exec { .. }
        )),
        "Goldfish must receive zero FsWrite or Exec capabilities"
    );
    for child_cap in &child_caps {
        let p_id = child_cap
            .parent_cap_id
            .expect("derived Goldfish cap must link to parent_cap_id");
        let parent_cap = parent_caps
            .iter()
            .find(|p| p.cap_id == p_id)
            .expect("parent cap exists");
        assert!(
            child_cap.expires_at_ms <= parent_cap.expires_at_ms,
            "temporal monotonicity violated"
        );
    }

    let child_fs_read = child_caps
        .iter()
        .find(|c| matches!(c.scope, CapabilityScope::FsRead { .. }))
        .unwrap()
        .cap_id;

    // Goldfish can use its own FsRead before revocation.
    match call_ok(
        &sock,
        SyscallRequest::FsRead {
            agent_id: goldfish.agent_id,
            cap_id: child_fs_read,
            rel_path: "readme.txt".into(),
        },
    )
    .await
    {
        ResponsePayload::FsReadResult { content_utf8, .. } => {
            assert_eq!(content_utf8, "read-only goldfish content");
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    // Cross-agent replay of parent's FsWrite CapId fails with CapabilityDenied.
    let err_replay = call_err(
        &sock,
        SyscallRequest::FsWrite {
            agent_id: goldfish.agent_id,
            cap_id: parent_fs_write.cap_id,
            rel_path: "pwned.txt".into(),
            content_utf8: "evil".into(),
        },
    )
    .await;
    assert_eq!(err_replay.code, ErrorCode::CapabilityDenied);
    assert!(!ws.join("pwned.txt").exists());

    // Post-spawn CapGrant of FsWrite (and Exec) to Goldfish fails with AttenuationViolation.
    let err_grant_write = call_err(
        &sock,
        SyscallRequest::CapGrant {
            agent_id: goldfish.agent_id,
            scope: CapabilityScope::FsWrite { root: ws.clone() },
            ttl_secs: Some(60),
        },
    )
    .await;
    assert_eq!(err_grant_write.code, ErrorCode::AttenuationViolation);

    let err_grant_exec = call_err(
        &sock,
        SyscallRequest::CapGrant {
            agent_id: goldfish.agent_id,
            scope: CapabilityScope::Exec {
                allowed_bins: vec![PathBuf::from("/usr/bin/cat")],
                workdir: ws.clone(),
                ro_binds: vec![ws.clone()],
                rw_binds: vec![],
            },
            ttl_secs: Some(60),
        },
    )
    .await;
    assert_eq!(err_grant_exec.code, ErrorCode::AttenuationViolation);

    // Revoking parent FsRead cascades immediately to Goldfish.
    match call_ok(
        &sock,
        SyscallRequest::CapRevoke {
            cap_id: parent_fs_read.cap_id,
        },
    )
    .await
    {
        ResponsePayload::CapRevoked { revoked_ids } => {
            assert!(revoked_ids.contains(&parent_fs_read.cap_id));
            assert!(revoked_ids.contains(&child_fs_read));
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    let err_revoked = call_err(
        &sock,
        SyscallRequest::FsRead {
            agent_id: goldfish.agent_id,
            cap_id: child_fs_read,
            rel_path: "readme.txt".into(),
        },
    )
    .await;
    assert_eq!(err_revoked.code, ErrorCode::CapabilityRevoked);

    // Budget preemption: agent with budget 50 runs Ask with [[tokens:60]].
    let preempt_agent_id = match call_ok(
        &sock,
        SyscallRequest::SpawnAgent {
            name: "budget-limited".into(),
            role: AgentRole::Elephant,
            parent_id: None,
            system_prompt: "sys".into(),
            token_budget: 50,
            max_context_tokens: Some(4096),
            priority: None,
            initial_scopes: vec![CapabilityScope::Infer {
                max_tokens_per_turn: 512,
            }],
            path_bounds: None,
            ttl_secs: Some(600),
        },
    )
    .await
    {
        ResponsePayload::AgentSpawned { agent, .. } => agent.agent_id,
        other => panic!("unexpected payload: {other:?}"),
    };

    match call_ok(
        &sock,
        SyscallRequest::Ask {
            agent_id: preempt_agent_id,
            prompt: "please exceed [[tokens:60]]".into(),
            max_steps: None,
            recall_query: None,
            recall_k: None,
        },
    )
    .await
    {
        ResponsePayload::AskResult {
            outcome,
            answer,
            budget_remaining,
            ..
        } => {
            assert_eq!(outcome, AskOutcome::Preempted);
            assert!(answer.is_none());
            assert_eq!(budget_remaining, 0);
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    // Assert Preempted state and untouched Zone 1.
    match call_ok(
        &sock,
        SyscallRequest::InspectAgent {
            agent_id: preempt_agent_id,
        },
    )
    .await
    {
        ResponsePayload::AgentInspected { agent, vcm, .. } => {
            assert_eq!(agent.state, AgentState::Preempted);
            assert_eq!(vcm.zone1_tokens, 0);
            assert!(vcm
                .resident_pages
                .iter()
                .all(|p| p.zone != VcmZone::AppendOnlyHistory));
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    // Assert BudgetPreempted audit entry exists for preempt_agent_id.
    let audit_entries = match call_ok(&sock, SyscallRequest::AuditTail { limit: Some(100) }).await {
        ResponsePayload::AuditEntries(e) => e,
        other => panic!("unexpected payload: {other:?}"),
    };
    assert!(
        audit_entries
            .iter()
            .any(|e| e.event_type == "BudgetPreempted" && e.agent_id == Some(preempt_agent_id)),
        "expected BudgetPreempted audit entry"
    );

    handle.shutdown();
    handle.wait().await.expect("clean daemon shutdown");
}

#[tokio::test]
async fn cuj3_vcm_paging_fault_in_and_crash_recovery_restart() {
    let tmp = short_tempdir();
    let state_dir = tmp.path().join("st");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();

    // Boot daemon #1.
    let handle1 = boot_daemon(state_dir.clone()).await;
    let sock1 = handle1.socket_path().to_path_buf();

    let pager_id = match call_ok(
        &sock1,
        SyscallRequest::SpawnAgent {
            name: "vcm-pager".into(),
            role: AgentRole::Elephant,
            parent_id: None,
            system_prompt: "Pinned system prompt for KV-cache stability.".into(),
            token_budget: 100_000,
            max_context_tokens: Some(256),
            priority: None,
            initial_scopes: vec![
                CapabilityScope::Infer {
                    max_tokens_per_turn: 512,
                },
                CapabilityScope::SemFsQuery {
                    path_prefix: ws.clone(),
                },
            ],
            path_bounds: None,
            ttl_secs: Some(600),
        },
    )
    .await
    {
        ResponsePayload::AgentSpawned { agent, .. } => agent.agent_id,
        other => panic!("unexpected payload: {other:?}"),
    };

    let victim_id = match call_ok(
        &sock1,
        SyscallRequest::SpawnAgent {
            name: "crash-victim".into(),
            role: AgentRole::Elephant,
            parent_id: None,
            system_prompt: "Victim agent.".into(),
            token_budget: 1000,
            max_context_tokens: Some(1024),
            priority: None,
            initial_scopes: vec![CapabilityScope::Infer {
                max_tokens_per_turn: 128,
            }],
            path_bounds: None,
            ttl_secs: Some(600),
        },
    )
    .await
    {
        ResponsePayload::AgentSpawned { agent, .. } => agent.agent_id,
        other => panic!("unexpected payload: {other:?}"),
    };

    // Confirm effective_limit == 225 (88% of 256).
    let initial_vcm = match call_ok(&sock1, SyscallRequest::VcmInspect { agent_id: pager_id }).await
    {
        ResponsePayload::VcmInspected(vcm) => vcm,
        other => panic!("unexpected payload: {other:?}"),
    };
    assert_eq!(initial_vcm.max_context_tokens, 256);
    assert_eq!(initial_vcm.effective_limit, 225);
    assert_eq!(initial_vcm.resident_pages.len(), 1);
    let zone0_page_id = initial_vcm.resident_pages[0].page_id;
    assert_eq!(initial_vcm.resident_pages[0].zone, VcmZone::PinnedSystem);

    // Append turns until Zone 1 evicts cold pages (> 225 tokens total), keeping
    // the earliest evicted page small enough to fault back into Zone 2 headroom.
    let prompts = [
        "cold_turn_1_fact".to_string(),
        format!("turn_2 {}", "a".repeat(133)),
        format!("turn_3 {}", "b".repeat(133)),
        format!("turn_4 {}", "c".repeat(133)),
    ];
    for prompt in prompts {
        match call_ok(
            &sock1,
            SyscallRequest::Ask {
                agent_id: pager_id,
                prompt,
                max_steps: None,
                recall_query: None,
                recall_k: None,
            },
        )
        .await
        {
            ResponsePayload::AskResult { outcome, .. } => {
                assert_eq!(outcome, AskOutcome::Completed);
            }
            other => panic!("unexpected payload: {other:?}"),
        }
    }

    let vcm_after_eviction =
        match call_ok(&sock1, SyscallRequest::VcmInspect { agent_id: pager_id }).await {
            ResponsePayload::VcmInspected(vcm) => vcm,
            other => panic!("unexpected payload: {other:?}"),
        };

    // Zone 0 must be preserved and never evicted.
    assert!(
        vcm_after_eviction
            .resident_pages
            .iter()
            .any(|p| p.page_id == zone0_page_id && p.zone == VcmZone::PinnedSystem && !p.evicted),
        "Zone 0 page must never be evicted"
    );
    assert!(
        vcm_after_eviction.evicted_count > 0 && !vcm_after_eviction.evicted_pages.is_empty(),
        "expected cold Zone 1 pages to be evicted"
    );
    assert!(
        vcm_after_eviction.zone0_tokens + vcm_after_eviction.zone1_tokens <= 225,
        "resident Zone 0 + Zone 1 tokens must stay within effective_limit 225"
    );

    let evicted_page = vcm_after_eviction.evicted_pages[0].clone();
    assert_eq!(evicted_page.zone, VcmZone::AppendOnlyHistory);
    assert!(evicted_page.evicted);

    // Verify evicted page was indexed in semfs.db under vcm:<agent_id>/<page_id>.
    let expected_vcm_path = format!("vcm:{}/{}", pager_id, evicted_page.page_id);
    {
        let semfs_conn = Connection::open_with_flags(
            state_dir.join("semfs.db"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .expect("open semfs.db read-only");
        let count: i64 = semfs_conn
            .query_row(
                "SELECT COUNT(*) FROM semfs_docs WHERE namespace = 'vcm' AND path = ?1",
                [&expected_vcm_path],
                |row| row.get(0),
            )
            .expect("query semfs_docs");
        assert_eq!(
            count, 1,
            "evicted VCM page must be indexed at {expected_vcm_path}"
        );
    }

    // VcmFaultIn creates a fresh Zone 2 copy without overwriting the evicted Zone 1 row.
    let faulted = match call_ok(
        &sock1,
        SyscallRequest::VcmFaultIn {
            agent_id: pager_id,
            page_id: evicted_page.page_id,
        },
    )
    .await
    {
        ResponsePayload::VcmFaultedIn { page } => page,
        other => panic!("unexpected payload: {other:?}"),
    };
    assert_eq!(faulted.zone, VcmZone::EphemeralRecall);
    assert_ne!(
        faulted.page_id, evicted_page.page_id,
        "VcmFaultIn must mint a fresh PageId for Zone 2"
    );
    assert!(!faulted.evicted);

    let vcm_after_fault =
        match call_ok(&sock1, SyscallRequest::VcmInspect { agent_id: pager_id }).await {
            ResponsePayload::VcmInspected(vcm) => vcm,
            other => panic!("unexpected payload: {other:?}"),
        };
    assert!(vcm_after_fault.zone2_tokens > 0);
    assert!(vcm_after_fault
        .resident_pages
        .iter()
        .any(|p| p.page_id == faulted.page_id && p.zone == VcmZone::EphemeralRecall));
    assert!(
        vcm_after_fault
            .evicted_pages
            .iter()
            .any(|p| p.page_id == evicted_page.page_id && p.evicted),
        "evicted Zone 1 page must remain intact after VcmFaultIn"
    );

    // Snapshot exact Zone 0 + resident Zone 1 order before restart.
    let expected_persisted_prefix: Vec<_> = vcm_after_fault
        .resident_pages
        .iter()
        .filter(|p| p.zone != VcmZone::EphemeralRecall)
        .map(|p| (p.page_id, p.zone, p.seq, p.role, p.content_preview.clone()))
        .collect();
    assert!(expected_persisted_prefix.len() >= 2);

    // Shut down daemon #1 cleanly.
    handle1.shutdown();
    handle1.wait().await.expect("daemon #1 shutdown");

    // Directly mutate state.db: set victim's state = 'Inferring' to simulate an unclean crash,
    // and verify the evicted Zone 1 row is untouched and Zone 2 is never persisted.
    {
        let state_conn = Connection::open(state_dir.join("state.db")).expect("open state.db");
        let evicted_flag: i64 = state_conn
            .query_row(
                "SELECT evicted FROM vcm_pages WHERE page_id = ?1 AND agent_id = ?2",
                [evicted_page.page_id.to_string(), pager_id.to_string()],
                |row| row.get(0),
            )
            .expect("evicted row in state.db");
        assert_eq!(evicted_flag, 1);

        let updated = state_conn
            .execute(
                "UPDATE agents SET state = 'Inferring' WHERE agent_id = ?1",
                [victim_id.to_string()],
            )
            .expect("set victim Inferring");
        assert_eq!(updated, 1);
    }

    // Restart daemon #2 against the same state_dir.
    let handle2 = boot_daemon(state_dir).await;
    let sock2 = handle2.socket_path().to_path_buf();

    // Verify pager's Zone 0 + resident Zone 1 reloaded in exact (zone, seq) order and Zone 2 is empty.
    let vcm_restarted =
        match call_ok(&sock2, SyscallRequest::VcmInspect { agent_id: pager_id }).await {
            ResponsePayload::VcmInspected(vcm) => vcm,
            other => panic!("unexpected payload: {other:?}"),
        };
    assert_eq!(vcm_restarted.zone2_tokens, 0);
    assert!(vcm_restarted
        .resident_pages
        .iter()
        .all(|p| p.zone != VcmZone::EphemeralRecall));
    let reloaded_prefix: Vec<_> = vcm_restarted
        .resident_pages
        .iter()
        .map(|p| (p.page_id, p.zone, p.seq, p.role, p.content_preview.clone()))
        .collect();
    assert_eq!(
        reloaded_prefix, expected_persisted_prefix,
        "Zone 0 + resident Zone 1 must reload in exact (zone, seq) order"
    );
    assert!(vcm_restarted
        .evicted_pages
        .iter()
        .any(|p| p.page_id == evicted_page.page_id));

    // Verify crashed victim was reconciled to Interrupted with a CrashRecovered audit entry.
    match call_ok(
        &sock2,
        SyscallRequest::InspectAgent {
            agent_id: victim_id,
        },
    )
    .await
    {
        ResponsePayload::AgentInspected { agent, .. } => {
            assert_eq!(agent.state, AgentState::Interrupted);
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    let audit_entries = match call_ok(&sock2, SyscallRequest::AuditTail { limit: Some(100) }).await
    {
        ResponsePayload::AuditEntries(e) => e,
        other => panic!("unexpected payload: {other:?}"),
    };
    assert!(
        audit_entries
            .iter()
            .any(|e| e.event_type == "CrashRecovered" && e.agent_id == Some(victim_id)),
        "expected CrashRecovered audit entry for reconciled agent"
    );

    handle2.shutdown();
    handle2.wait().await.expect("daemon #2 shutdown");
}

#[tokio::test]
async fn cuj4_semfs_ask_loop_and_audit_tamper_detection() {
    let tmp = short_tempdir();
    let state_dir = tmp.path().join("st");
    let ws = tmp.path().join("ws");
    let public_dir = ws.join("public");
    let private_dir = ws.join("private");
    let git_dir = ws.join(".git");
    let target_dir = ws.join("target");
    fs::create_dir_all(&public_dir).unwrap();
    fs::create_dir_all(&private_dir).unwrap();
    fs::create_dir_all(&git_dir).unwrap();
    fs::create_dir_all(&target_dir).unwrap();

    fs::write(
        public_dir.join("doc.txt"),
        "quantum resonance lattice architecture specification",
    )
    .unwrap();

    // Create >50 chunks in private/secret.txt (step = 896 chars => 60 * 950 chars > 55 chunks)
    // matching the exact query terms to verify pre-ranking filtering avoids top-50 starvation.
    let mut big_private = String::new();
    for i in 0..60 {
        big_private.push_str(&format!(
            "section_{i:03} quantum resonance lattice PRIVATE_SECRET_TOKEN_XYZ {}\n",
            "quantum resonance lattice ".repeat(35)
        ));
    }
    fs::write(private_dir.join("secret.txt"), &big_private).unwrap();
    fs::write(
        git_dir.join("config"),
        "[core]\nquantum resonance lattice git_ignored_secret\n",
    )
    .unwrap();
    fs::write(
        target_dir.join("build.log"),
        "quantum resonance lattice target_ignored_artifact\n",
    )
    .unwrap();

    let handle = boot_daemon(state_dir.clone()).await;
    let sock = handle.socket_path().to_path_buf();

    // Index #1: skips .git and target, indexes public/doc.txt and private/secret.txt.
    match call_ok(
        &sock,
        SyscallRequest::SemFsIndex {
            root_path: ws.clone(),
        },
    )
    .await
    {
        ResponsePayload::SemFsIndexed {
            files_scanned,
            files_updated,
            files_skipped,
            files_removed,
        } => {
            assert_eq!(files_scanned, 2);
            assert_eq!(files_updated, 2);
            assert_eq!(files_skipped, 0);
            assert_eq!(files_removed, 0);
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    // Confirm private/secret.txt genuinely produced > 50 chunks in semfs.db.
    {
        let semfs_conn = Connection::open_with_flags(
            state_dir.join("semfs.db"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .expect("open semfs.db");
        let priv_chunks: i64 = semfs_conn
            .query_row(
                "SELECT COUNT(*) FROM semfs_chunks c JOIN semfs_docs d ON c.doc_id = d.doc_id WHERE d.path LIKE '%private/secret.txt'",
                [],
                |row| row.get(0),
            )
            .expect("count private chunks");
        assert!(
            priv_chunks > 50,
            "expected >50 chunks in private/secret.txt to test top-50 starvation, got {priv_chunks}"
        );
    }

    // Modify ONLY public/doc.txt and re-index: private/secret.txt must be delta-skipped.
    fs::write(
        public_dir.join("doc.txt"),
        "quantum resonance lattice architecture specification\npublic_telemetry_beacon_42",
    )
    .unwrap();

    match call_ok(
        &sock,
        SyscallRequest::SemFsIndex {
            root_path: ws.clone(),
        },
    )
    .await
    {
        ResponsePayload::SemFsIndexed {
            files_scanned,
            files_updated,
            files_skipped,
            files_removed,
        } => {
            assert_eq!(files_scanned, 2);
            assert_eq!(files_updated, 1);
            assert_eq!(files_skipped, 1);
            assert_eq!(files_removed, 0);
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    // Spawn agent with FsRead(public) + SemFsQuery(ws) + Infer.
    let agent_id = match call_ok(
        &sock,
        SyscallRequest::SpawnAgent {
            name: "semfs-agent".into(),
            role: AgentRole::Elephant,
            parent_id: None,
            system_prompt: "Research assistant.".into(),
            token_budget: 10_000,
            max_context_tokens: Some(4096),
            priority: None,
            initial_scopes: vec![
                CapabilityScope::FsRead {
                    root: public_dir.clone(),
                },
                CapabilityScope::SemFsQuery {
                    path_prefix: ws.clone(),
                },
                CapabilityScope::Infer {
                    max_tokens_per_turn: 512,
                },
            ],
            path_bounds: None,
            ttl_secs: Some(600),
        },
    )
    .await
    {
        ResponsePayload::AgentSpawned { agent, .. } => agent.agent_id,
        other => panic!("unexpected payload: {other:?}"),
    };

    // SemFsQuery returns ONLY public/doc.txt hits (zero private leakage, zero top-50 starvation).
    let canonical_public = fs::canonicalize(&public_dir).unwrap();
    match call_ok(
        &sock,
        SyscallRequest::SemFsQuery {
            agent_id,
            query: "quantum resonance lattice".into(),
            top_k: Some(10),
        },
    )
    .await
    {
        ResponsePayload::SemFsQueryResult { hits } => {
            assert!(
                !hits.is_empty(),
                "public/doc.txt must not be starved by >50 private chunks"
            );
            for hit in &hits {
                assert!(
                    Path::new(&hit.path).starts_with(&canonical_public),
                    "unauthorized hit leaked: {}",
                    hit.path
                );
                assert!(hit.path.ends_with("public/doc.txt"));
                assert!(!hit.text.contains("PRIVATE_SECRET_TOKEN_XYZ"));
                assert!(!hit.path.contains(".git"));
                assert!(!hit.path.contains("target"));
            }
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    // End-to-end Ask loop executing [[tool:fs_read:{"rel_path":"doc.txt"}]].
    match call_ok(
        &sock,
        SyscallRequest::Ask {
            agent_id,
            prompt: r#"Read the spec [[tool:fs_read:{"rel_path":"doc.txt"}]]"#.into(),
            max_steps: Some(4),
            recall_query: None,
            recall_k: None,
        },
    )
    .await
    {
        ResponsePayload::AskResult {
            outcome,
            answer,
            steps_taken,
            ..
        } => {
            assert_eq!(outcome, AskOutcome::Completed);
            assert_eq!(steps_taken, 2);
            let ans = answer.expect("final answer");
            assert!(
                ans.contains("public_telemetry_beacon_42"),
                "final answer should reflect fs_read result, got: {ans}"
            );
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    // Verify Zone 1 contains Assistant tool_call + Tool result with matching tool_call_id & tool_group_id.
    {
        let state_conn = Connection::open_with_flags(
            state_dir.join("state.db"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .expect("open state.db");
        let mut stmt = state_conn
            .prepare(
                "SELECT role, content, tool_calls_json, tool_call_id, tool_group_id
                 FROM vcm_pages
                 WHERE agent_id = ?1 AND zone = 'AppendOnlyHistory'
                 ORDER BY seq ASC",
            )
            .unwrap();
        struct VcmRow {
            role: String,
            content: String,
            tool_calls_json: Option<String>,
            tool_call_id: Option<String>,
            tool_group_id: Option<String>,
        }
        let rows: Vec<VcmRow> = stmt
            .query_map([agent_id.to_string()], |row| {
                Ok(VcmRow {
                    role: row.get(0)?,
                    content: row.get(1)?,
                    tool_calls_json: row.get(2)?,
                    tool_call_id: row.get(3)?,
                    tool_group_id: row.get(4)?,
                })
            })
            .unwrap()
            .map(|r| r.unwrap())
            .collect();

        assert_eq!(rows.len(), 4, "User + Assistant(tool) + Tool + Assistant");
        assert_eq!(rows[0].role, "User");
        assert_eq!(rows[1].role, "Assistant");
        assert_eq!(rows[2].role, "Tool");
        assert_eq!(rows[3].role, "Assistant");

        let tc_json = rows[1]
            .tool_calls_json
            .as_deref()
            .expect("assistant page must store tool_calls_json");
        let tc_val: serde_json::Value = serde_json::from_str(tc_json).unwrap();
        let assistant_call_id = tc_val[0]["call_id"].as_str().expect("call_id").to_string();
        assert_eq!(tc_val[0]["name"].as_str(), Some("fs_read"));
        assert_eq!(
            rows[2].tool_call_id.as_deref(),
            Some(assistant_call_id.as_str()),
            "Tool page tool_call_id must match Assistant tool_calls[].call_id"
        );
        assert!(rows[1].tool_group_id.is_some());
        assert_eq!(
            rows[1].tool_group_id, rows[2].tool_group_id,
            "tool_group_id must match"
        );
        assert!(rows[2].content.contains("public_telemetry_beacon_42"));
    }

    // AuditVerify returns valid = true before tampering.
    match call_ok(&sock, SyscallRequest::AuditVerify).await {
        ResponsePayload::AuditVerified(res) => {
            assert!(res.valid, "audit chain should be valid: {res:?}");
            assert!(res.checked_entries >= 4);
            assert_eq!(res.first_corrupt_seq, None);
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    // Mutate one payload_json cell directly in audit.db and verify exact first_corrupt_seq.
    let target_seq: i64 = 2;
    {
        let audit_conn = Connection::open(state_dir.join("audit.db")).expect("open audit.db");
        let changed = audit_conn
            .execute(
                "UPDATE audit_events SET payload_json = '{\"tampered\":true}' WHERE seq = ?1",
                [target_seq],
            )
            .expect("tamper audit_events");
        assert_eq!(changed, 1);
    }

    match call_ok(&sock, SyscallRequest::AuditVerify).await {
        ResponsePayload::AuditVerified(res) => {
            assert!(!res.valid, "tampered audit chain must fail verification");
            assert_eq!(res.first_corrupt_seq, Some(target_seq));
            assert!(res.reason.is_some());
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    handle.shutdown();
    handle.wait().await.expect("clean daemon shutdown");
}

#[tokio::test]
async fn cuj5_binary_flock_and_sigterm_shutdown() {
    let tmp = short_tempdir();
    let state_dir = tmp.path().join("st");
    let socket_path = state_dir.join("aetherd.sock");
    let lock_path = state_dir.join("aetherd.lock");
    assert!(
        socket_path.as_os_str().as_bytes().len() <= 107,
        "socket path exceeds Linux sun_path limit"
    );

    let bin = env!("CARGO_BIN_EXE_aetherd");
    let mut daemon1 = Command::new(bin)
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("--provider")
        .arg("deterministic")
        .env_remove("AETHER_LLM_BASE_URL")
        .env_remove("AETHER_SOCKET")
        .env_remove("AETHER_STATE_DIR")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn aetherd #1");

    // Wait for daemon #1 to bind and answer Ping.
    let deadline = Instant::now() + Duration::from_secs(5);
    let first_pid = loop {
        if let Some(status) = daemon1.try_wait().expect("try_wait daemon1") {
            let out = daemon1.wait_with_output().unwrap();
            panic!(
                "aetherd #1 exited prematurely ({status}): {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        if socket_path.exists() {
            if let Ok(mut stream) = UnixStream::connect(&socket_path).await {
                let req = RequestEnvelope {
                    request_id: Uuid::new_v4(),
                    syscall: SyscallRequest::Ping,
                };
                if write_frame(&mut stream, &req).await.is_ok() {
                    if let Ok(Some(resp)) = read_frame::<_, ResponseEnvelope>(&mut stream).await {
                        if let SyscallResponse::Ok(ResponsePayload::Pong(st)) = resp.result {
                            break st.pid;
                        }
                    }
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for aetherd #1 to listen on {}",
            socket_path.display()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };

    assert_eq!(first_pid, daemon1.id());
    assert!(lock_path.exists(), "aetherd.lock must exist");
    let sock_mode = fs::metadata(&socket_path).unwrap().mode() & 0o777;
    assert_eq!(sock_mode, 0o600, "socket must have 0600 permissions");

    // Attempt to boot a second aetherd on the same state_dir -> must fail on flock without touching socket.
    let second = Command::new(bin)
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("--provider")
        .arg("deterministic")
        .env_remove("AETHER_LLM_BASE_URL")
        .env_remove("AETHER_SOCKET")
        .env_remove("AETHER_STATE_DIR")
        .output()
        .expect("run aetherd #2");
    assert!(
        !second.status.success(),
        "second aetherd must fail on flock"
    );

    // Confirm active socket is untouched and daemon #1 still answers Ping with the same PID.
    match call_ok(&socket_path, SyscallRequest::Ping).await {
        ResponsePayload::Pong(st) => assert_eq!(st.pid, first_pid),
        other => panic!("unexpected payload: {other:?}"),
    }

    // Send SIGTERM to daemon #1 and verify exit 0, socket removed, lock file still exists.
    let rc = unsafe { libc::kill(first_pid as i32, libc::SIGTERM) };
    assert_eq!(rc, 0, "failed to send SIGTERM to aetherd #1");

    let exit_deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = daemon1.try_wait().expect("try_wait after SIGTERM") {
            break status;
        }
        assert!(
            Instant::now() < exit_deadline,
            "timed out waiting for aetherd #1 to exit after SIGTERM"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };

    assert_eq!(
        status.code(),
        Some(0),
        "aetherd must exit 0 on SIGTERM, got {status:?}"
    );
    assert!(
        !socket_path.exists(),
        "aetherd.sock must be removed on clean SIGTERM shutdown"
    );
    assert!(
        lock_path.exists(),
        "aetherd.lock must NOT be unlinked on shutdown"
    );
}

#[tokio::test]
async fn regression_b1_cancel_does_not_resurrect_paused_or_killed_agent() {
    let tmp = short_tempdir();
    let state_dir = tmp.path().join("st");

    let handle1 = boot_daemon(state_dir.clone()).await;
    let sock1 = handle1.socket_path().to_path_buf();

    let spawn_infer = |name: &str| SyscallRequest::SpawnAgent {
        name: name.into(),
        role: AgentRole::Elephant,
        parent_id: None,
        system_prompt: "sys".into(),
        token_budget: 2048,
        max_context_tokens: Some(2048),
        priority: None,
        initial_scopes: vec![CapabilityScope::Infer {
            max_tokens_per_turn: 256,
        }],
        path_bounds: None,
        ttl_secs: Some(600),
    };

    let paused_id = match call_ok(&sock1, spawn_infer("pause-target")).await {
        ResponsePayload::AgentSpawned { agent, .. } => agent.agent_id,
        other => panic!("unexpected payload: {other:?}"),
    };
    let killed_id = match call_ok(&sock1, spawn_infer("kill-target")).await {
        ResponsePayload::AgentSpawned { agent, .. } => agent.agent_id,
        other => panic!("unexpected payload: {other:?}"),
    };

    // 1. PauseAgent during in-flight Ask must keep agent Paused in Kernel and state.db.
    let sock_p = sock1.clone();
    let ask_pause = tokio::spawn(async move {
        call_ok(
            &sock_p,
            SyscallRequest::Ask {
                agent_id: paused_id,
                prompt: "slow turn [[sleep_ms:2000]]".into(),
                max_steps: None,
                recall_query: None,
                recall_k: None,
            },
        )
        .await
    });

    // Wait until paused_id transitions to Inferring.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match call_ok(
            &sock1,
            SyscallRequest::InspectAgent {
                agent_id: paused_id,
            },
        )
        .await
        {
            ResponsePayload::AgentInspected { agent, .. }
                if agent.state == AgentState::Inferring =>
            {
                break;
            }
            _ => {}
        }
        assert!(Instant::now() < deadline, "timed out waiting for Inferring");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    match call_ok(
        &sock1,
        SyscallRequest::PauseAgent {
            agent_id: paused_id,
        },
    )
    .await
    {
        ResponsePayload::AgentUpdated(info) => assert_eq!(info.state, AgentState::Paused),
        other => panic!("unexpected payload: {other:?}"),
    }

    match ask_pause.await.unwrap() {
        ResponsePayload::AskResult { outcome, .. } => assert_eq!(outcome, AskOutcome::Cancelled),
        other => panic!("unexpected payload: {other:?}"),
    }

    match call_ok(
        &sock1,
        SyscallRequest::InspectAgent {
            agent_id: paused_id,
        },
    )
    .await
    {
        ResponsePayload::AgentInspected { agent, .. } => {
            assert_eq!(agent.state, AgentState::Paused);
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    // 2. KillAgent during in-flight Ask must keep agent Terminated in Kernel AND across restart.
    let sock_k = sock1.clone();
    let ask_kill = tokio::spawn(async move {
        call_ok(
            &sock_k,
            SyscallRequest::Ask {
                agent_id: killed_id,
                prompt: "slow turn [[sleep_ms:2000]]".into(),
                max_steps: None,
                recall_query: None,
                recall_k: None,
            },
        )
        .await
    });

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match call_ok(
            &sock1,
            SyscallRequest::InspectAgent {
                agent_id: killed_id,
            },
        )
        .await
        {
            ResponsePayload::AgentInspected { agent, .. }
                if agent.state == AgentState::Inferring =>
            {
                break;
            }
            _ => {}
        }
        assert!(Instant::now() < deadline, "timed out waiting for Inferring");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    match call_ok(
        &sock1,
        SyscallRequest::KillAgent {
            agent_id: killed_id,
        },
    )
    .await
    {
        ResponsePayload::AgentsKilled {
            terminated_agents, ..
        } => assert!(terminated_agents.contains(&killed_id)),
        other => panic!("unexpected payload: {other:?}"),
    }

    match ask_kill.await.unwrap() {
        ResponsePayload::AskResult { outcome, .. } => assert_eq!(outcome, AskOutcome::Cancelled),
        other => panic!("unexpected payload: {other:?}"),
    }

    handle1.shutdown();
    handle1.wait().await.expect("daemon #1 shutdown");

    // Restart daemon #2 and verify neither Paused nor Terminated was overwritten to Ready in state.db.
    let handle2 = boot_daemon(state_dir).await;
    let sock2 = handle2.socket_path().to_path_buf();

    match call_ok(
        &sock2,
        SyscallRequest::InspectAgent {
            agent_id: paused_id,
        },
    )
    .await
    {
        ResponsePayload::AgentInspected { agent, .. } => {
            assert_eq!(agent.state, AgentState::Paused);
        }
        other => panic!("unexpected payload: {other:?}"),
    }
    match call_ok(
        &sock2,
        SyscallRequest::InspectAgent {
            agent_id: killed_id,
        },
    )
    .await
    {
        ResponsePayload::AgentInspected { agent, .. } => {
            assert_eq!(agent.state, AgentState::Terminated);
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    handle2.shutdown();
    handle2.wait().await.expect("daemon #2 shutdown");
}

#[tokio::test]
async fn regression_b3_daemon_shutdown_syscall_exits_binary_cleanly() {
    let tmp = short_tempdir();
    let state_dir = tmp.path().join("st");
    let socket_path = state_dir.join("aetherd.sock");
    let lock_path = state_dir.join("aetherd.lock");

    let mut daemon = Command::new(env!("CARGO_BIN_EXE_aetherd"))
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("--provider")
        .arg("deterministic")
        .env_remove("AETHER_LLM_BASE_URL")
        .env_remove("AETHER_SOCKET")
        .env_remove("AETHER_STATE_DIR")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn aetherd");

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = daemon.try_wait().unwrap() {
            panic!("aetherd exited early: {status}");
        }
        if socket_path.exists() {
            if let Ok(mut stream) = UnixStream::connect(&socket_path).await {
                let req = RequestEnvelope {
                    request_id: Uuid::new_v4(),
                    syscall: SyscallRequest::Ping,
                };
                if write_frame(&mut stream, &req).await.is_ok()
                    && matches!(
                        read_frame::<_, ResponseEnvelope>(&mut stream).await,
                        Ok(Some(ResponseEnvelope {
                            result: SyscallResponse::Ok(ResponsePayload::Pong(_)),
                            ..
                        }))
                    )
                {
                    break;
                }
            }
        }
        assert!(Instant::now() < deadline, "timed out waiting for aetherd");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    match call_ok(&socket_path, SyscallRequest::DaemonShutdown).await {
        ResponsePayload::Ack => {}
        other => panic!("expected Ack, got {other:?}"),
    }

    let exit_deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = daemon.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < exit_deadline,
            "aetherd hung after DaemonShutdown syscall"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };

    assert_eq!(status.code(), Some(0));
    assert!(!socket_path.exists());
    assert!(lock_path.exists());
}

#[tokio::test]
async fn regression_m2_m3_m4_m5_recall_fs_paths_and_symlinked_exec_bin() {
    let tmp = short_tempdir();
    let state_dir = tmp.path().join("st");
    let ws = tmp.path().join("ws");
    let ro_dir = ws.join("ro");
    let rw_dir = ws.join("rw");
    let sub_dir = ws.join("sub");
    fs::create_dir_all(&ro_dir).unwrap();
    fs::create_dir_all(&rw_dir).unwrap();
    fs::create_dir_all(&sub_dir).unwrap();

    fs::write(sub_dir.join("deep.txt"), "deep_nested_payload_ok").unwrap();
    let writable_bin = rw_dir.join("evil_tool");
    fs::write(&writable_bin, "#!/bin/sh\necho pwned\n").unwrap();
    let sneaky_link = ro_dir.join("sneaky_bin");
    symlink(&writable_bin, &sneaky_link).unwrap();

    let handle = boot_daemon(state_dir).await;
    let sock = handle.socket_path().to_path_buf();

    // M3: Agent with SemFsQuery + Infer but NO FsRead must fail closed on Ask recall_query.
    let no_fs_agent = match call_ok(
        &sock,
        SyscallRequest::SpawnAgent {
            name: "no-fs-recall".into(),
            role: AgentRole::Elephant,
            parent_id: None,
            system_prompt: "sys".into(),
            token_budget: 2048,
            max_context_tokens: Some(2048),
            priority: None,
            initial_scopes: vec![
                CapabilityScope::SemFsQuery {
                    path_prefix: ws.clone(),
                },
                CapabilityScope::Infer {
                    max_tokens_per_turn: 256,
                },
            ],
            path_bounds: None,
            ttl_secs: Some(600),
        },
    )
    .await
    {
        ResponsePayload::AgentSpawned { agent, .. } => agent.agent_id,
        other => panic!("unexpected payload: {other:?}"),
    };

    let err_recall = call_err(
        &sock,
        SyscallRequest::Ask {
            agent_id: no_fs_agent,
            prompt: "hello".into(),
            max_steps: None,
            recall_query: Some("deep".into()),
            recall_k: Some(3),
        },
    )
    .await;
    assert_eq!(err_recall.code, ErrorCode::CapabilityDenied);

    // M5 + M4: Symlinked allowed_bin pointing into rw_binds must be rejected with SandboxDenied + audited.
    let err_symlink_bin = call_err(
        &sock,
        SyscallRequest::CapGrant {
            agent_id: no_fs_agent,
            scope: CapabilityScope::Exec {
                allowed_bins: vec![sneaky_link],
                workdir: ro_dir.clone(),
                ro_binds: vec![ro_dir.clone()],
                rw_binds: vec![rw_dir.clone()],
            },
            ttl_secs: Some(60),
        },
    )
    .await;
    assert_eq!(err_symlink_bin.code, ErrorCode::SandboxDenied);

    // Missing allowed_bin must also be rejected with SandboxDenied.
    let err_missing_bin = call_err(
        &sock,
        SyscallRequest::CapGrant {
            agent_id: no_fs_agent,
            scope: CapabilityScope::Exec {
                allowed_bins: vec![PathBuf::from("/tmp/definitely_missing_aether_bin_xyz")],
                workdir: ro_dir.clone(),
                ro_binds: vec![ro_dir.clone()],
                rw_binds: vec![],
            },
            ttl_secs: Some(60),
        },
    )
    .await;
    assert_eq!(err_missing_bin.code, ErrorCode::SandboxDenied);

    // Verify M4 critical SandboxDenied audit entries exist for no_fs_agent (>= 3 denials above).
    let audit = match call_ok(&sock, SyscallRequest::AuditTail { limit: Some(100) }).await {
        ResponsePayload::AuditEntries(e) => e,
        other => panic!("unexpected payload: {other:?}"),
    };
    let denied_cnt = audit
        .iter()
        .filter(|e| e.event_type == "SandboxDenied" && e.agent_id == Some(no_fs_agent))
        .count();
    assert!(
        denied_cnt >= 3,
        "expected >=3 SandboxDenied audit entries, got {denied_cnt}"
    );

    // M2: Ask fs_read honors args.root AND absolute rel_path beneath capability root.
    let fs_agent = match call_ok(
        &sock,
        SyscallRequest::SpawnAgent {
            name: "fs-path-agent".into(),
            role: AgentRole::Elephant,
            parent_id: None,
            system_prompt: "sys".into(),
            token_budget: 4096,
            max_context_tokens: Some(4096),
            priority: None,
            initial_scopes: vec![
                CapabilityScope::FsRead { root: ws.clone() },
                CapabilityScope::Infer {
                    max_tokens_per_turn: 256,
                },
            ],
            path_bounds: None,
            ttl_secs: Some(600),
        },
    )
    .await
    {
        ResponsePayload::AgentSpawned { agent, .. } => agent.agent_id,
        other => panic!("unexpected payload: {other:?}"),
    };

    let canon_sub = fs::canonicalize(&sub_dir).unwrap();
    let canon_deep = canon_sub.join("deep.txt");

    // Case A: args.root = <ws>/sub, rel_path = "deep.txt"
    let prompt_root = format!(
        r#"read with root [[tool:fs_read:{{"root":"{}","rel_path":"deep.txt"}}]]"#,
        canon_sub.display()
    );
    match call_ok(
        &sock,
        SyscallRequest::Ask {
            agent_id: fs_agent,
            prompt: prompt_root,
            max_steps: Some(4),
            recall_query: None,
            recall_k: None,
        },
    )
    .await
    {
        ResponsePayload::AskResult {
            outcome, answer, ..
        } => {
            assert_eq!(outcome, AskOutcome::Completed);
            assert!(answer
                .unwrap_or_default()
                .contains("deep_nested_payload_ok"));
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    // Case B: absolute rel_path = <ws>/sub/deep.txt
    let prompt_abs = format!(
        r#"read with abs [[tool:fs_read:{{"rel_path":"{}"}}]]"#,
        canon_deep.display()
    );
    match call_ok(
        &sock,
        SyscallRequest::Ask {
            agent_id: fs_agent,
            prompt: prompt_abs,
            max_steps: Some(4),
            recall_query: None,
            recall_k: None,
        },
    )
    .await
    {
        ResponsePayload::AskResult {
            outcome, answer, ..
        } => {
            assert_eq!(outcome, AskOutcome::Completed);
            assert!(answer
                .unwrap_or_default()
                .contains("deep_nested_payload_ok"));
        }
        other => panic!("unexpected payload: {other:?}"),
    }

    handle.shutdown();
    handle.wait().await.expect("clean daemon shutdown");
}
