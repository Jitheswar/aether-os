use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use aether_proto::{AgentRole, AgentState, ErrorCode, ProtocolError, ResponsePayload};
use aetherd::{start_daemon, DaemonConfig, ProviderConfig};
use tempfile::Builder;

async fn run_aether(socket_path: &Path, args: &[&str]) -> Output {
    let socket = socket_path.to_path_buf();
    let owned_args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_aether"))
            .arg("--socket")
            .arg(&socket)
            .args(&owned_args)
            .env_remove("AETHER_SOCKET")
            .env_remove("AETHER_STATE_DIR")
            .output()
            .expect("execute aether binary")
    })
    .await
    .expect("spawn_blocking aether")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cuj5_cli_end_to_end_tables_json_and_exit_codes() {
    let tmp = Builder::new()
        .prefix("ae")
        .tempdir_in("/tmp")
        .expect("create short tempdir in /tmp");
    let state_dir = tmp.path().join("st");
    let socket_path = state_dir.join("aetherd.sock");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    fs::write(
        ws.join("notes.txt"),
        "aetheros semantic memory verification document",
    )
    .unwrap();

    assert!(
        socket_path.as_os_str().as_bytes().len() <= 107,
        "socket path exceeds Linux sun_path limit: {}",
        socket_path.display()
    );

    let handle = start_daemon(DaemonConfig {
        state_dir,
        socket_path: socket_path.clone(),
        provider: ProviderConfig::Deterministic,
        max_concurrent_turns: 4,
        bwrap_bin: PathBuf::from("/usr/bin/bwrap"),
    })
    .await
    .expect("start_daemon failed");

    // 1. `ping` (human table / key-value) and `ping --json`.
    let out = run_aether(&socket_path, &["ping"]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("VERSION:"));
    assert!(stdout.contains("PID:"));
    assert!(stdout.contains("PROVIDER: deterministic"));
    assert!(stdout.contains("AGENTS: 0"));

    let out = run_aether(&socket_path, &["--json", "ping"]).await;
    assert_eq!(out.status.code(), Some(0));
    let pong: ResponsePayload = serde_json::from_slice(&out.stdout).expect("valid Pong JSON");
    match pong {
        ResponsePayload::Pong(st) => {
            assert_eq!(st.provider, "deterministic");
            assert_eq!(st.agent_count, 0);
        }
        other => panic!("unexpected Pong JSON: {other:?}"),
    }

    // 2. `agent spawn` (with --json to capture agent_id cleanly) + a second spawn in human format.
    let ws_str = ws.to_str().unwrap();
    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "agent",
            "spawn",
            "--name",
            "cli-alpha",
            "--role",
            "elephant",
            "--token-budget",
            "2048",
            "--fs-read",
            ws_str,
            "--semfs-query",
            ws_str,
            "--infer-max-tokens",
            "512",
        ],
    )
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let spawned: ResponsePayload =
        serde_json::from_slice(&out.stdout).expect("valid AgentSpawned JSON");
    let (alpha_id, alpha_caps) = match spawned {
        ResponsePayload::AgentSpawned {
            agent,
            capabilities,
        } => {
            assert_eq!(agent.name, "cli-alpha");
            assert_eq!(agent.role, AgentRole::Elephant);
            assert_eq!(agent.state, AgentState::Ready);
            (agent.agent_id, capabilities)
        }
        other => panic!("unexpected AgentSpawned JSON: {other:?}"),
    };
    assert_eq!(alpha_caps.len(), 3);
    let alpha_id_str = alpha_id.to_string();

    // Spawn a Goldfish child in human mode to verify human output and later test exit code 3.
    let out = run_aether(
        &socket_path,
        &[
            "agent",
            "spawn",
            "--name",
            "cli-goldfish",
            "--role",
            "goldfish",
            "--parent",
            &alpha_id_str,
            "--token-budget",
            "256",
        ],
    )
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let gf_stdout = String::from_utf8(out.stdout).unwrap();
    assert!(gf_stdout.contains("NAME: cli-goldfish"));
    assert!(gf_stdout.contains("ROLE: Goldfish"));

    // 3. `agent list` (aligned human table) and `agent list --json`.
    let out = run_aether(&socket_path, &["agent", "list"]).await;
    assert_eq!(out.status.code(), Some(0));
    let list_table = String::from_utf8(out.stdout).unwrap();
    let header = list_table.lines().next().unwrap_or("");
    for col in [
        "ID", "NAME", "ROLE", "PARENT", "STATE", "BUDGET", "PRIORITY",
    ] {
        assert!(
            header.contains(col),
            "missing header column {col} in: {header}"
        );
    }
    assert!(list_table.contains("cli-alpha"));
    assert!(list_table.contains("cli-goldfish"));
    assert!(list_table.contains("Elephant"));
    assert!(list_table.contains("Goldfish"));

    let out = run_aether(&socket_path, &["agent", "list", "--json"]).await;
    assert_eq!(out.status.code(), Some(0));
    let list_json: ResponsePayload =
        serde_json::from_slice(&out.stdout).expect("valid AgentList JSON");
    let goldfish_id = match list_json {
        ResponsePayload::AgentList(agents) => {
            assert_eq!(agents.len(), 2);
            assert!(agents.iter().any(|a| a.agent_id == alpha_id));
            agents
                .iter()
                .find(|a| a.name == "cli-goldfish")
                .expect("goldfish in list")
                .agent_id
        }
        other => panic!("unexpected AgentList JSON: {other:?}"),
    };

    // 4. `cap list` (human table & --json).
    let out = run_aether(&socket_path, &["cap", "list", "--agent", &alpha_id_str]).await;
    assert_eq!(out.status.code(), Some(0));
    let cap_table = String::from_utf8(out.stdout).unwrap();
    let cap_header = cap_table.lines().next().unwrap_or("");
    for col in [
        "CAP_ID",
        "OWNER",
        "PARENT",
        "SCOPE",
        "REVOKED",
        "EXPIRES_AT_MS",
    ] {
        assert!(cap_header.contains(col), "missing header column {col}");
    }
    assert!(cap_table.contains("FsRead("));
    assert!(cap_table.contains("SemFsQuery("));
    assert!(cap_table.contains("Infer(max=512)"));

    let out = run_aether(&socket_path, &["cap", "list", "--json"]).await;
    assert_eq!(out.status.code(), Some(0));
    match serde_json::from_slice::<ResponsePayload>(&out.stdout).expect("valid CapList JSON") {
        ResponsePayload::CapList(caps) => assert!(caps.len() >= 6),
        other => panic!("unexpected CapList JSON: {other:?}"),
    }

    // 5. `semfs index` and `semfs query` (human table & --json).
    let out = run_aether(&socket_path, &["semfs", "index", ws_str]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let idx_stdout = String::from_utf8(out.stdout).unwrap();
    assert!(idx_stdout.contains("SCANNED: 1"));
    assert!(idx_stdout.contains("UPDATED: 1"));

    let out = run_aether(
        &socket_path,
        &["semfs", "query", &alpha_id_str, "semantic memory"],
    )
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let query_table = String::from_utf8(out.stdout).unwrap();
    let q_header = query_table.lines().next().unwrap_or("");
    for col in ["SCORE", "NS", "PATH", "CHUNK", "SNIPPET"] {
        assert!(q_header.contains(col), "missing header column {col}");
    }
    assert!(query_table.contains("notes.txt"));

    let out = run_aether(
        &socket_path,
        &["--json", "semfs", "query", &alpha_id_str, "semantic memory"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0));
    match serde_json::from_slice::<ResponsePayload>(&out.stdout).expect("valid SemFsQuery JSON") {
        ResponsePayload::SemFsQueryResult { hits } => {
            assert_eq!(hits.len(), 1);
            assert!(hits[0].path.ends_with("notes.txt"));
        }
        other => panic!("unexpected SemFsQuery JSON: {other:?}"),
    }

    // 6. `audit verify --json`.
    let out = run_aether(&socket_path, &["audit", "verify", "--json"]).await;
    assert_eq!(out.status.code(), Some(0));
    match serde_json::from_slice::<ResponsePayload>(&out.stdout).expect("valid AuditVerify JSON") {
        ResponsePayload::AuditVerified(res) => {
            assert!(res.valid);
            assert!(res.checked_entries > 0);
            assert_eq!(res.first_corrupt_seq, None);
        }
        other => panic!("unexpected AuditVerify JSON: {other:?}"),
    }

    // 7. Error exit codes:
    // - Exit code 3: AttenuationViolation granting FsWrite to Goldfish (with --json on stderr).
    let gf_id_str = goldfish_id.to_string();
    let out = run_aether(
        &socket_path,
        &["--json", "cap", "grant", &gf_id_str, "--fs-write", ws_str],
    )
    .await;
    assert_eq!(out.status.code(), Some(3));
    assert!(out.stdout.is_empty(), "errors must not print to stdout");
    let proto_err: ProtocolError =
        serde_json::from_slice(&out.stderr).expect("ProtocolError JSON on stderr");
    assert_eq!(proto_err.code, ErrorCode::AttenuationViolation);

    // - Exit code 2: invalid CLI arguments.
    let out = run_aether(&socket_path, &["--definitely-invalid-flag"]).await;
    assert_eq!(out.status.code(), Some(2));

    // - Exit code 4: connection failure to non-existent socket.
    let missing_sock = tmp.path().join("missing.sock");
    let out = run_aether(&missing_sock, &["ping"]).await;
    assert_eq!(out.status.code(), Some(4));

    // 8. `agent kill` cascades and terminates both parent and child.
    let out = run_aether(&socket_path, &["agent", "kill", &alpha_id_str]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let kill_stdout = String::from_utf8(out.stdout).unwrap();
    assert!(kill_stdout.contains("TERMINATED_COUNT: 2"));

    let out = run_aether(&socket_path, &["agent", "list", "--json"]).await;
    assert_eq!(out.status.code(), Some(0));
    match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::AgentList(agents) => {
            assert!(agents.iter().all(|a| a.state == AgentState::Terminated));
        }
        other => panic!("unexpected AgentList JSON: {other:?}"),
    }

    handle.shutdown();
    handle.wait().await.expect("clean daemon shutdown");
}
