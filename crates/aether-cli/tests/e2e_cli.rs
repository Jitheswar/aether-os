use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use aether_proto::{
    AgentRole, AgentState, AskOutcome, CapabilityScope, Effort, ErrorCode, KernelEvent,
    ProtocolError, ResponsePayload,
};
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
        ..DaemonConfig::default()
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v1_cli_ops_doctor_metrics_backup_audit_events_net_and_delegate() {
    let tmp = Builder::new()
        .prefix("av1")
        .tempdir_in("/tmp")
        .expect("create short tempdir in /tmp");
    let state_dir = tmp.path().join("st");
    let socket_path = state_dir.join("aetherd.sock");
    let ws = tmp.path().join("ws");
    let backup_dir = tmp.path().join("bak");
    fs::create_dir_all(&ws).unwrap();

    let handle = start_daemon(DaemonConfig {
        state_dir: state_dir.clone(),
        socket_path: socket_path.clone(),
        provider: ProviderConfig::Deterministic,
        ..DaemonConfig::default()
    })
    .await
    .expect("start_daemon failed");

    let ws_str = ws.to_str().unwrap();
    let backup_str = backup_dir.to_str().unwrap();

    // 1. `doctor --json`
    let out = run_aether(&socket_path, &["doctor", "--json"]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid doctor JSON");
    assert_eq!(doc["daemon_reachable"], serde_json::json!(true));
    assert_eq!(doc["daemon_healthy"], serde_json::json!(true));
    assert_eq!(doc["audit_valid"], serde_json::json!(true));
    assert_eq!(doc["ok"], serde_json::json!(true));

    // 2. `daemon health` and `daemon metrics --prometheus`
    let out = run_aether(&socket_path, &["daemon", "health", "--json"]).await;
    assert_eq!(out.status.code(), Some(0));
    match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::Health(h) => {
            assert!(h.healthy);
            assert!(h.state_db_ok);
            assert!(h.audit_db_ok);
            assert!(h.semfs_db_ok);
        }
        other => panic!("unexpected Health JSON: {other:?}"),
    }

    let out = run_aether(&socket_path, &["daemon", "metrics", "--prometheus"]).await;
    assert_eq!(out.status.code(), Some(0));
    let prom = String::from_utf8(out.stdout).unwrap();
    assert!(prom.contains("# TYPE aether_uptime_ms gauge"));
    assert!(prom.contains("# TYPE aether_syscalls_total counter"));
    assert!(prom.contains("# TYPE aether_inference_latency_count counter"));
    assert!(prom.contains("# TYPE aether_inference_latency_max_ms gauge"));

    // 3. `agent spawn` with v1.0 capability flags (`--semfs-write`, `--net-host`, `--delegate-*`)
    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "agent",
            "spawn",
            "--name",
            "v1-ele",
            "--role",
            "elephant",
            "--token-budget",
            "2000",
            "--fs-read",
            ws_str,
            "--semfs-write",
            ws_str,
            "--infer-max-tokens",
            "512",
            "--net-host",
            "127.0.0.1",
            "--net-port",
            "9",
            "--net-allow-http",
            "--delegate-max-children",
            "2",
            "--delegate-max-budget",
            "300",
        ],
    )
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (ele_id, net_cap_id) = match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap()
    {
        ResponsePayload::AgentSpawned {
            agent,
            capabilities,
        } => {
            let net_cap = capabilities
                .iter()
                .find(|c| matches!(c.scope, CapabilityScope::Net { .. }))
                .expect("Net cap granted")
                .cap_id;
            (agent.agent_id, net_cap)
        }
        other => panic!("unexpected AgentSpawned JSON: {other:?}"),
    };
    let ele_id_s = ele_id.to_string();
    let net_cap_s = net_cap_id.to_string();

    // 4. `net fetch` to loopback fails closed with SandboxDenied (exit code 3) by default.
    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "net",
            "fetch",
            &ele_id_s,
            "--cap",
            &net_cap_s,
            "--method",
            "get",
            "http://127.0.0.1:9/",
        ],
    )
    .await;
    assert_eq!(
        out.status.code(),
        Some(3),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let net_err: ProtocolError = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(net_err.code, ErrorCode::SandboxDenied);

    // 5. `agent delegate` runs an ephemeral Goldfish child and returns refunded budget.
    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "agent",
            "delegate",
            &ele_id_s,
            "--name",
            "cli-sub-gf",
            "--token-budget",
            "200",
            "hello [[tokens:20]]",
        ],
    )
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::DelegatedGoldfishResult {
            outcome,
            tokens_used,
            budget_refunded,
            ..
        } => {
            assert_eq!(outcome, AskOutcome::Completed);
            assert!(tokens_used > 0);
            assert!(budget_refunded > 0);
        }
        other => panic!("unexpected DelegatedGoldfishResult JSON: {other:?}"),
    }

    // 6. `audit checkpoint`, `audit verify --expected-tip`, and `audit export` (raw JSONL).
    let out = run_aether(&socket_path, &["--json", "audit", "checkpoint"]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (tip_seq, tip_hash) = match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap()
    {
        ResponsePayload::AuditCheckpointed(cp) => (cp.last_seq, cp.tip_hash),
        other => panic!("unexpected AuditCheckpointed JSON: {other:?}"),
    };
    let good_tip = format!("{tip_seq}:{tip_hash}");
    let out = run_aether(
        &socket_path,
        &["--json", "audit", "verify", "--expected-tip", &good_tip],
    )
    .await;
    assert_eq!(out.status.code(), Some(0));

    let bad_tip = format!("{tip_seq}:{}", "0".repeat(64));
    let out = run_aether(
        &socket_path,
        &["--json", "audit", "verify", "--expected-tip", &bad_tip],
    )
    .await;
    assert_eq!(out.status.code(), Some(1));

    let out = run_aether(&socket_path, &["audit", "export", "--limit", "5"]).await;
    assert_eq!(out.status.code(), Some(0));
    let jsonl = String::from_utf8(out.stdout).unwrap();
    assert!(!jsonl.is_empty());
    assert!(!jsonl.ends_with("\n\n"), "must not emit extra blank line");
    for line in jsonl.lines() {
        let _: serde_json::Value = serde_json::from_str(line).expect("valid JSONL line");
    }

    // 7. `daemon backup <DIR>`
    let out = run_aether(&socket_path, &["--json", "daemon", "backup", backup_str]).await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::BackupCompleted(m) => {
            assert_eq!(m.files.len(), 3);
            assert!(backup_dir.join("manifest.json").exists());
        }
        other => panic!("unexpected BackupCompleted JSON: {other:?}"),
    }

    // 8. `events --follow --json` streams an event line cleanly.
    let mut child = Command::new(env!("CARGO_BIN_EXE_aether"))
        .arg("--socket")
        .arg(&socket_path)
        .args(["--json", "events", "--follow", "--after-seq", "0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn aether events --follow");

    let stdout_pipe = child.stdout.take().expect("piped stdout");
    let first_line = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::task::spawn_blocking(move || {
            let mut reader = BufReader::new(stdout_pipe);
            let mut line = String::new();
            reader.read_line(&mut line).expect("read event line");
            line
        }),
    )
    .await
    .expect("timed out waiting for event line")
    .expect("join reader");
    let _ = child.kill();
    let _ = child.wait();
    let ev: KernelEvent = serde_json::from_str(first_line.trim()).expect("valid KernelEvent JSON");
    assert!(ev.seq >= 1);

    handle.shutdown();
    handle.wait().await.expect("clean daemon shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v2_cli_swarm_delegate_backup_verify_and_prometheus() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Builder::new().prefix("ae2").tempdir().unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let socket_path = state_dir.join("aetherd.sock");

    let handle = start_daemon(DaemonConfig {
        state_dir: state_dir.clone(),
        socket_path: socket_path.clone(),
        provider: ProviderConfig::Deterministic,
        max_concurrent_turns: 1,
        seccomp_mode: aether_sandbox::SeccompMode::Disabled,
        cgroup_mode: aether_sandbox::CgroupMode::Disabled,
        ..DaemonConfig::default()
    })
    .await
    .unwrap();

    let spawn_out = run_aether(
        &socket_path,
        &[
            "--json",
            "agent",
            "spawn",
            "--name",
            "coord",
            "--role",
            "elephant",
            "--token-budget",
            "2000",
            "--infer-max-tokens",
            "256",
            "--delegate-max-children",
            "3",
            "--delegate-max-budget",
            "200",
            "--delegate-roles",
            "goldfish,elephant",
        ],
    )
    .await;
    assert!(spawn_out.status.success(), "{:?}", spawn_out);
    let spawn_json: serde_json::Value = serde_json::from_slice(&spawn_out.stdout).unwrap();
    let coord_id = spawn_json["AgentSpawned"]["agent"]["agent_id"]
        .as_str()
        .unwrap()
        .to_string();

    let create_out = run_aether(
        &socket_path,
        &[
            "--json",
            "swarm",
            "create",
            "--name",
            "ops",
            "--coordinator",
            &coord_id,
        ],
    )
    .await;
    assert!(create_out.status.success(), "{:?}", create_out);
    let create_json: serde_json::Value = serde_json::from_slice(&create_out.stdout).unwrap();
    let swarm_id = create_json["SwarmCreated"]["swarm"]["swarm_id"]
        .as_str()
        .unwrap()
        .to_string();

    let post_out = run_aether(
        &socket_path,
        &[
            "--json",
            "swarm",
            "post",
            "--swarm",
            &swarm_id,
            "--agent",
            &coord_id,
            "--body",
            "kickoff @all",
        ],
    )
    .await;
    assert!(post_out.status.success(), "{:?}", post_out);

    let task0 = serde_json::json!({
        "name": "w0",
        "system_prompt": "worker",
        "prompt": "[[tokens:5]] ok0",
        "token_budget": 100
    })
    .to_string();
    let task1 = serde_json::json!({
        "name": "w1",
        "system_prompt": "worker",
        "prompt": "[[tokens:5]] ok1",
        "token_budget": 100
    })
    .to_string();
    let del_out = run_aether(
        &socket_path,
        &[
            "--json",
            "agent",
            "delegate-swarm",
            "--parent",
            &coord_id,
            "--swarm",
            &swarm_id,
            "--task-json",
            &task0,
            "--task-json",
            &task1,
        ],
    )
    .await;
    assert!(del_out.status.success(), "{:?}", del_out);
    let del_json: serde_json::Value = serde_json::from_slice(&del_out.stdout).unwrap();
    assert_eq!(
        del_json["DelegatedSwarmResult"]["results"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let bdir = dir.path().join("bk");
    let bk_out = run_aether(&socket_path, &["daemon", "backup", bdir.to_str().unwrap()]).await;
    assert!(bk_out.status.success(), "{:?}", bk_out);
    let vb_out = run_aether(
        &socket_path,
        &["--json", "daemon", "verify-backup", bdir.to_str().unwrap()],
    )
    .await;
    assert!(vb_out.status.success(), "{:?}", vb_out);
    let vb_json: serde_json::Value = serde_json::from_slice(&vb_out.stdout).unwrap();
    assert_eq!(vb_json["BackupVerified"]["valid"], true);

    let met_out = run_aether(&socket_path, &["daemon", "metrics", "--prometheus"]).await;
    assert!(met_out.status.success(), "{:?}", met_out);
    let prom = String::from_utf8_lossy(&met_out.stdout);
    for metric in [
        "aether_swarms_active 1",
        "aether_swarm_posts_total 1",
        "aether_parallel_delegations_total 1",
        "aether_turn_queue_depth 0",
    ] {
        assert!(prom.contains(metric), "missing '{metric}' in:\n{prom}");
    }

    handle.shutdown();
    handle.wait().await.expect("clean daemon shutdown");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v3_cli_checkpoint_compact_rewind_fork_hitl_triggers_and_metrics() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = Builder::new()
        .prefix("ae3")
        .tempdir_in("/tmp")
        .expect("create short tempdir in /tmp");
    let state_dir = tmp.path().join("st");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&state_dir).unwrap();
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir_all(&ws).unwrap();
    let socket_path = state_dir.join("aetherd.sock");
    let ws_str = ws.to_str().unwrap();

    let handle = start_daemon(DaemonConfig {
        state_dir,
        socket_path: socket_path.clone(),
        provider: ProviderConfig::Deterministic,
        max_concurrent_turns: 1,
        approval_timeout_ms: 15_000,
        min_trigger_interval_ms: 1_000,
        min_trigger_cooldown_ms: 1_000,
        seccomp_mode: aether_sandbox::SeccompMode::Disabled,
        cgroup_mode: aether_sandbox::CgroupMode::Disabled,
        ..DaemonConfig::default()
    })
    .await
    .expect("start_daemon failed");

    // 1. Spawn Elephant with Infer + FsRead (un-gated).
    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "agent",
            "spawn",
            "--name",
            "v3-ele",
            "--role",
            "elephant",
            "--token-budget",
            "4000",
            "--infer-max-tokens",
            "256",
            "--fs-read",
            ws_str,
        ],
    )
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ele_id = match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::AgentSpawned { agent, .. } => agent.agent_id,
        other => panic!("unexpected AgentSpawned: {other:?}"),
    };
    let ele_s = ele_id.to_string();

    // 2. Grant FsWrite with --require-approval and verify [approval] tag in CapGranted & CapList.
    let out = run_aether(
        &socket_path,
        &[
            "cap",
            "grant",
            &ele_s,
            "--fs-write",
            ws_str,
            "--require-approval",
        ],
    )
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let grant_out = String::from_utf8(out.stdout).unwrap();
    assert!(
        grant_out.contains("[approval]"),
        "expected [approval] in CapGranted:\n{grant_out}"
    );

    let out = run_aether(&socket_path, &["--json", "cap", "list", "--agent", &ele_s]).await;
    assert!(out.status.success());
    let fs_write_cap_id = match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::CapList(caps) => {
            caps.into_iter()
                .find(|c| matches!(c.scope, CapabilityScope::FsWrite { .. }))
                .expect("FsWrite cap")
                .cap_id
        }
        other => panic!("unexpected CapList: {other:?}"),
    };
    let fs_write_cap_s = fs_write_cap_id.to_string();

    let out = run_aether(&socket_path, &["cap", "list", "--agent", &ele_s]).await;
    assert!(out.status.success());
    let cap_list_out = String::from_utf8(out.stdout).unwrap();
    assert_eq!(cap_list_out.matches("[approval]").count(), 1);

    // Dropping --require-approval during attenuate must fail closed with AttenuationViolation (exit 3).
    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "cap",
            "attenuate",
            &fs_write_cap_s,
            "--to",
            &ele_s,
            "--fs-write",
            ws_str,
        ],
    )
    .await;
    assert_eq!(
        out.status.code(),
        Some(3),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let att_err: ProtocolError = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(att_err.code, ErrorCode::AttenuationViolation);

    // Attenuating while keeping --require-approval succeeds and keeps require_approval=true.
    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "cap",
            "attenuate",
            &fs_write_cap_s,
            "--to",
            &ele_s,
            "--fs-write",
            ws_str,
            "--require-approval",
        ],
    )
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let att_cap_id = match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::CapGranted(cap) => {
            assert!(cap.require_approval);
            cap.cap_id
        }
        other => panic!("unexpected CapGranted: {other:?}"),
    };
    let out = run_aether(&socket_path, &["cap", "revoke", &att_cap_id.to_string()]).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 3. Build history across turns, checkpoint, compact (+ vcm inspect COVERS column), fork, rewind, delete.
    for i in 0..4 {
        let prompt = format!("turn {i} {} [[tokens:10]]", "history-payload-".repeat(10));
        let out = run_aether(&socket_path, &["--json", "ask", &ele_s, &prompt]).await;
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let out = run_aether(
        &socket_path,
        &["--json", "agent", "checkpoint", &ele_s, "--label", "cp-cli"],
    )
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cp_id = match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::CheckpointCreated(cp) => {
            assert_eq!(cp.label, "cp-cli");
            cp.checkpoint_id
        }
        other => panic!("unexpected CheckpointCreated: {other:?}"),
    };
    let cp_s = cp_id.to_string();

    let out = run_aether(&socket_path, &["agent", "checkpoints", &ele_s]).await;
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout).unwrap().contains("cp-cli"));

    let out = run_aether(&socket_path, &["daemon", "metrics", "--prometheus"]).await;
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .contains("# TYPE aether_checkpoints_total counter\naether_checkpoints_total 1"));

    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "vcm",
            "compact",
            &ele_s,
            "--preserve-recent",
            "2",
            "--max-summary-tokens",
            "64",
        ],
    )
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let covers_seq = match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::VcmCompacted(r) => {
            assert!(r.compacted, "expected compaction: {r:?}");
            assert!(r.summary_page_id.is_some());
            r.summary_covers_until_seq
                .expect("summary_covers_until_seq")
        }
        other => panic!("unexpected VcmCompacted: {other:?}"),
    };

    let out = run_aether(&socket_path, &["vcm", "inspect", &ele_s]).await;
    assert!(out.status.success());
    let vcm_out = String::from_utf8(out.stdout).unwrap();
    assert!(
        vcm_out.contains("COVERS"),
        "missing COVERS column:\n{vcm_out}"
    );
    assert!(
        vcm_out.contains(&covers_seq.to_string()),
        "missing covers seq {covers_seq}:\n{vcm_out}"
    );

    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "agent",
            "fork",
            &ele_s,
            "--checkpoint",
            &cp_s,
            "--name",
            "v3-fork",
            "--token-budget",
            "1000",
            "--infer-max-tokens",
            "128",
        ],
    )
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::AgentForked {
            agent,
            checkpoint_id,
            ..
        } => {
            assert_eq!(agent.parent_id, None);
            assert_eq!(checkpoint_id, Some(cp_id));
        }
        other => panic!("unexpected AgentForked: {other:?}"),
    }

    let out = run_aether(&socket_path, &["--json", "agent", "rewind", &ele_s, &cp_s]).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::AgentRewound { checkpoint_id, .. } => {
            assert_eq!(checkpoint_id, cp_id);
        }
        other => panic!("unexpected AgentRewound: {other:?}"),
    }

    let out = run_aether(&socket_path, &["agent", "checkpoint-delete", &ele_s, &cp_s]).await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .contains("DELETED_CHECKPOINT:"));

    // 4. HITL approval flows via CLI: approve writes file, deny blocks write.
    let wait_pending =
        |agent_s: String, sock: PathBuf, ask_task: tokio::task::JoinHandle<Output>| async move {
            for _ in 0..50 {
                let out = run_aether(
                    &sock,
                    &[
                        "--json", "approval", "list", "--agent", &agent_s, "--status", "pending",
                    ],
                )
                .await;
                assert!(out.status.success());
                if let ResponsePayload::ApprovalList(list) =
                    serde_json::from_slice(&out.stdout).unwrap()
                {
                    if let Some(a) = list.first() {
                        return (a.clone(), ask_task);
                    }
                }
                if ask_task.is_finished() {
                    let res = ask_task.await.unwrap();
                    panic!(
                        "ask_task exited early ({:?}): stdout={} stderr={}",
                        res.status,
                        String::from_utf8_lossy(&res.stdout),
                        String::from_utf8_lossy(&res.stderr)
                    );
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            panic!("timed out waiting for pending approval");
        };

    // 4a. Approve
    let ask_sock = socket_path.clone();
    let ask_agent = ele_s.clone();
    let ask_task = tokio::spawn(async move {
        let prompt = r#"[[tool:fs_write:{"rel_path":"hitl.txt","content_utf8":"approved-secret"}]] [[tokens:5]] done"#;
        run_aether(&ask_sock, &["--json", "ask", &ask_agent, prompt]).await
    });
    let (pending, ask_task) = wait_pending(ele_s.clone(), socket_path.clone(), ask_task).await;
    assert!(
        !pending.action_summary.contains("approved-secret"),
        "secret leaked in action_summary: {}",
        pending.action_summary
    );
    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "approval",
            "approve",
            &pending.approval_id.to_string(),
            "--note",
            "lgtm",
        ],
    )
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ask_out = ask_task.await.expect("join ask_task");
    assert!(
        ask_out.status.success(),
        "ask failed: {}",
        String::from_utf8_lossy(&ask_out.stderr)
    );
    assert_eq!(
        fs::read_to_string(ws.join("hitl.txt")).unwrap(),
        "approved-secret"
    );

    // 4b. Deny
    let ask_sock = socket_path.clone();
    let ask_agent = ele_s.clone();
    let ask_task = tokio::spawn(async move {
        let prompt = r#"[[tool:fs_write:{"rel_path":"denied.txt","content_utf8":"nope"}]] [[tokens:5]] done"#;
        run_aether(&ask_sock, &["--json", "ask", &ask_agent, prompt]).await
    });
    let (pending, ask_task) = wait_pending(ele_s.clone(), socket_path.clone(), ask_task).await;
    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "approval",
            "deny",
            &pending.approval_id.to_string(),
            "--note",
            "blocked",
        ],
    )
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ask_out = ask_task.await.expect("join deny ask_task");
    assert!(
        ask_out.status.success(),
        "deny ask failed: {}",
        String::from_utf8_lossy(&ask_out.stderr)
    );
    assert!(!ws.join("denied.txt").exists());

    // 5. Trigger CLI lifecycle across all 3 trigger kinds: interval, one-shot, swarm-mention.
    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "swarm",
            "create",
            "--name",
            "trig-swarm",
            "--coordinator",
            &ele_s,
        ],
    )
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let swarm_id = match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::SwarmCreated { swarm, .. } => swarm.swarm_id,
        other => panic!("unexpected SwarmCreated: {other:?}"),
    };

    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "trigger",
            "create",
            "--agent",
            &ele_s,
            "--name",
            "cli-tick",
            "--interval-ms",
            "60000",
            "--prompt",
            "ping [[tokens:5]]",
        ],
    )
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let interval_id = match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::TriggerCreated(t) => t.trigger_id,
        other => panic!("unexpected TriggerCreated: {other:?}"),
    };

    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "trigger",
            "create",
            "--agent",
            &ele_s,
            "--name",
            "cli-once",
            "--one-shot-delay-ms",
            "60000",
            "--prompt",
            "once [[tokens:5]]",
        ],
    )
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let oneshot_id = match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::TriggerCreated(t) => t.trigger_id,
        other => panic!("unexpected TriggerCreated: {other:?}"),
    };

    let mention_spec = format!("{swarm_id}:triage");
    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "trigger",
            "create",
            "--agent",
            &ele_s,
            "--name",
            "cli-mention",
            "--swarm-mention",
            &mention_spec,
            "--prompt",
            "handle [[tokens:5]]",
        ],
    )
    .await;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mention_id = match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::TriggerCreated(t) => t.trigger_id,
        other => panic!("unexpected TriggerCreated: {other:?}"),
    };

    let out = run_aether(&socket_path, &["trigger", "list", "--agent", &ele_s]).await;
    assert!(out.status.success());
    let trig_list = String::from_utf8(out.stdout).unwrap();
    for name in ["cli-tick", "cli-once", "cli-mention"] {
        assert!(trig_list.contains(name), "missing {name}:\n{trig_list}");
    }

    let interval_s = interval_id.to_string();
    let out = run_aether(&socket_path, &["trigger", "pause", &interval_s]).await;
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .contains("STATE: Paused"));

    let out = run_aether(&socket_path, &["trigger", "resume", &interval_s]).await;
    assert!(out.status.success());
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .contains("STATE: Active"));

    for id in [interval_id, oneshot_id, mention_id] {
        let out = run_aether(&socket_path, &["trigger", "delete", &id.to_string()]).await;
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8(out.stdout)
            .unwrap()
            .contains("DELETED_TRIGGER:"));
    }

    // 6. Prometheus metrics expose all 50 series including v3.0, v4.0, and v5.0 series.
    let out = run_aether(&socket_path, &["daemon", "metrics", "--prometheus"]).await;
    assert!(out.status.success());
    let prom = String::from_utf8(out.stdout).unwrap();
    let series_count = prom
        .lines()
        .filter(|l| l.starts_with("# TYPE aether_"))
        .count();
    assert_eq!(series_count, 50, "expected 50 prometheus series:\n{prom}");
    for expected in [
        "aether_checkpoints_total 1",
        "aether_vcm_compactions_total 1",
        "aether_approvals_pending 0",
        "aether_approvals_approved_total 1",
        "aether_approvals_denied_total 1",
        "aether_approvals_expired_total 0",
        "aether_triggers_active 0",
        "aether_trigger_fires_total",
        "aether_trigger_skips_total",
        "aether_trigger_auto_pauses_total",
        "aether_secrets_stored 0",
        "aether_secret_injections_total 0",
        "aether_secret_denials_total 0",
        "aether_rate_limit_denials_total 0",
        "aether_provider_fallbacks_total 0",
        "aether_budget_topups_total 0",
        "aether_agents_pruned_total 0",
        "aether_cli_spawns_total 0",
        "aether_cli_failures_total 0",
        "aether_cli_output_truncations_total 0",
        "aether_cli_auth_lock_wait_ms_total 0",
    ] {
        assert!(prom.contains(expected), "missing '{expected}' in:\n{prom}");
    }

    handle.shutdown();
    handle.wait().await.expect("clean daemon shutdown");
}

async fn run_aether_with_stdin_env(
    socket_path: &Path,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
    envs: &[(&str, &str)],
) -> Output {
    let socket = socket_path.to_path_buf();
    let owned_args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let owned_stdin = stdin_bytes.map(|b| b.to_vec());
    let owned_envs: Vec<(String, String)> = envs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_aether"));
        cmd.arg("--socket")
            .arg(&socket)
            .args(&owned_args)
            .env_remove("AETHER_SOCKET")
            .env_remove("AETHER_STATE_DIR")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if owned_stdin.is_some() {
            cmd.stdin(Stdio::piped());
        }
        for (k, v) in &owned_envs {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn aether binary");
        if let Some(bytes) = owned_stdin {
            let mut pipe = child.stdin.take().expect("stdin pipe");
            pipe.write_all(&bytes).expect("write stdin");
        }
        child.wait_with_output().expect("wait aether binary")
    })
    .await
    .expect("spawn_blocking aether")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v4_cli_secrets_providers_topup_prune_audit_query_rate_limits_and_metrics() {
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let tmp = Builder::new()
        .prefix("ae4")
        .tempdir_in("/tmp")
        .expect("create short tempdir in /tmp");
    let state_dir = tmp.path().join("st");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&state_dir).unwrap();
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("hello.txt"), "rate-limit-ok").unwrap();
    let socket_path = state_dir.join("aetherd.sock");
    let ws_str = ws.to_str().unwrap();

    // Start local loopback echo HTTP server for secret injection + scrubbing check.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let auth_line = req
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                .map(|l| l.split_once(':').map(|(_, v)| v.trim()).unwrap_or(""))
                .unwrap_or("");
            let body = format!("{{\"echo\":\"{auth_line}\"}}");
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Echo: {auth_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let mut profiles = BTreeMap::new();
    profiles.insert(
        "fast".to_string(),
        aetherd::ProviderProfileSpec {
            provider: ProviderConfig::Deterministic,
            default_model: "fast-1".to_string(),
            default_effort: None,
            models: vec!["fast-1".to_string()],
            model_aliases: Default::default(),
            fallback_provider: Some("backup".to_string()),
            fallback_model: Some("backup-1".to_string()),
            resilience: None,
        },
    );
    profiles.insert(
        "backup".to_string(),
        aetherd::ProviderProfileSpec {
            provider: ProviderConfig::Deterministic,
            default_model: "backup-1".to_string(),
            default_effort: None,
            models: vec!["backup-1".to_string()],
            model_aliases: Default::default(),
            fallback_provider: None,
            fallback_model: None,
            resilience: None,
        },
    );

    let handle = start_daemon(DaemonConfig {
        state_dir,
        socket_path: socket_path.clone(),
        provider: ProviderConfig::Deterministic,
        provider_registry: Some(aetherd::ProviderRegistryConfig {
            default_provider: "fast".to_string(),
            profiles,
        }),
        max_concurrent_turns: 2,
        seccomp_mode: aether_sandbox::SeccompMode::Disabled,
        cgroup_mode: aether_sandbox::CgroupMode::Disabled,
        allow_loopback_net_for_tests: true,
        ..DaemonConfig::default()
    })
    .await
    .expect("start_daemon failed");

    // 1. Secret CRUD via --stdin (newline strip + zero-echo) and --value-env.
    let raw_secret = "  sk_cli_live_987654321  ";
    let stdin_payload = format!("{raw_secret}\n");
    let out = run_aether_with_stdin_env(
        &socket_path,
        &["--json", "secret", "set", "api_tok", "--stdin"],
        Some(stdin_payload.as_bytes()),
        &[],
    )
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out_s = String::from_utf8_lossy(&out.stdout);
    let err_s = String::from_utf8_lossy(&out.stderr);
    assert!(!out_s.contains("sk_cli_live_987654321"), "secret echoed!");
    assert!(!err_s.contains("sk_cli_live_987654321"), "secret echoed!");
    match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::SecretStored(meta) => {
            assert_eq!(meta.name, "api_tok");
            assert_eq!(meta.byte_len, raw_secret.len());
        }
        other => panic!("unexpected SecretStored: {other:?}"),
    }

    let env_secret = "sk_cli_env_0123456789";
    let out = run_aether_with_stdin_env(
        &socket_path,
        &["secret", "set", "env_tok", "--value-env", "AE_TEST_SECRET"],
        None,
        &[("AE_TEST_SECRET", env_secret)],
    )
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&out.stdout).contains(env_secret));
    assert!(!String::from_utf8_lossy(&out.stderr).contains(env_secret));

    // Unset --value-env fails locally with exit code 1.
    let out = run_aether(
        &socket_path,
        &[
            "secret",
            "set",
            "bad_tok",
            "--value-env",
            "AE_DEFINITELY_UNSET_VAR_42",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(1));

    // secret list (human table & --json) never exposes secret values.
    let out = run_aether(&socket_path, &["secret", "list"]).await;
    assert_eq!(out.status.code(), Some(0));
    let sl = String::from_utf8(out.stdout).unwrap();
    assert!(sl.contains("NAME"));
    assert!(sl.contains("FINGERPRINT"));
    assert!(sl.contains("api_tok"));
    assert!(sl.contains("env_tok"));
    assert!(!sl.contains("sk_cli_live_987654321"));
    assert!(!sl.contains(env_secret));

    let out = run_aether(&socket_path, &["secret", "delete", "env_tok"]).await;
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8(out.stdout)
        .unwrap()
        .contains("DELETED_SECRET: env_tok"));

    // 2. provider list and daemon health provider circuits.
    let out = run_aether(&socket_path, &["provider", "list"]).await;
    assert_eq!(out.status.code(), Some(0));
    let pl = String::from_utf8(out.stdout).unwrap();
    for col in [
        "NAME",
        "KIND",
        "DEFAULT_MODEL",
        "MODELS",
        "DEFAULT",
        "CIRCUIT_OPEN",
        "FALLBACK",
    ] {
        assert!(pl.contains(col), "missing {col}:\n{pl}");
    }
    assert!(pl.contains("backup:backup-1"));

    let out = run_aether(&socket_path, &["daemon", "health"]).await;
    assert_eq!(out.status.code(), Some(0));
    let hl = String::from_utf8(out.stdout).unwrap();
    assert!(
        hl.contains("PROVIDER_CIRCUITS: backup(deterministic)=ok, fast(deterministic)=ok"),
        "unexpected health output:\n{hl}"
    );

    // 3. agent spawn with --model, --infer-model, --secret-*, --max-calls-per-minute.
    let port_s = port.to_string();
    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "agent",
            "spawn",
            "--name",
            "v4-ele",
            "--role",
            "elephant",
            "--token-budget",
            "15",
            "--model",
            "fast-1",
            "--infer-max-tokens",
            "256",
            "--infer-model",
            "fast-1",
            "--net-host",
            "127.0.0.1",
            "--net-port",
            &port_s,
            "--net-allow-http",
            "--secret-name",
            "api_tok",
            "--secret-host",
            "127.0.0.1",
            "--secret-header",
            "Authorization",
            "--secret-scheme",
            "Bearer",
        ],
    )
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let (ele_id, net_cap_id) = match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap()
    {
        ResponsePayload::AgentSpawned {
            agent,
            capabilities,
        } => {
            assert_eq!(agent.model.as_deref(), Some("fast-1"));
            let net_cap = capabilities
                .iter()
                .find(|c| matches!(c.scope, CapabilityScope::Net { .. }))
                .expect("Net cap")
                .cap_id;
            (agent.agent_id, net_cap)
        }
        other => panic!("unexpected AgentSpawned: {other:?}"),
    };
    let ele_s = ele_id.to_string();
    let net_cap_s = net_cap_id.to_string();

    // agent list shows MODEL column and cap list shows Infer(models=...) and SecretUse(...).
    let out = run_aether(&socket_path, &["agent", "list"]).await;
    assert_eq!(out.status.code(), Some(0));
    let alist = String::from_utf8(out.stdout).unwrap();
    assert!(alist.lines().next().unwrap().contains("MODEL"));
    assert!(alist.contains("fast-1"));

    let out = run_aether(&socket_path, &["cap", "list", "--agent", &ele_s]).await;
    assert_eq!(out.status.code(), Some(0));
    let clist = String::from_utf8(out.stdout).unwrap();
    assert!(clist.contains("Infer(max=256, models=[fast-1])"));
    assert!(clist.contains(
        "SecretUse(secret=api_tok, hosts=[127.0.0.1], header=Authorization, scheme=Bearer)"
    ));

    // 4. net fetch --auth-secret injects raw secret and scrubs echoed body & headers.
    let url = format!("http://127.0.0.1:{port}/echo");
    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "net",
            "fetch",
            &ele_s,
            "--cap",
            &net_cap_s,
            "--auth-secret",
            "api_tok",
            &url,
        ],
    )
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let fetch_stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        !fetch_stdout.contains("sk_cli_live_987654321"),
        "secret leaked in fetch result: {fetch_stdout}"
    );
    assert!(fetch_stdout.contains("[REDACTED_SECRET]"));
    server_task.await.unwrap();

    // 5. Rate quota enforcement via cap grant --max-calls-per-minute 1 -> exit code 1 RateLimited.
    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "cap",
            "grant",
            &ele_s,
            "--fs-read",
            ws_str,
            "--max-calls-per-minute",
            "1",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0));
    let fs_cap_id = match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::CapGranted(c) => {
            assert_eq!(c.max_calls_per_minute, Some(1));
            c.cap_id
        }
        other => panic!("unexpected CapGranted: {other:?}"),
    };
    let fs_cap_s = fs_cap_id.to_string();

    let out = run_aether(&socket_path, &["cap", "list", "--agent", &ele_s]).await;
    assert!(String::from_utf8(out.stdout).unwrap().contains("[rpm=1]"));

    let out = run_aether(
        &socket_path,
        &["fs", "read", &ele_s, "--cap", &fs_cap_s, "hello.txt"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "rate-limit-ok");

    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "fs",
            "read",
            &ele_s,
            "--cap",
            &fs_cap_s,
            "hello.txt",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(1));
    let rl_err: ProtocolError = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(rl_err.code, ErrorCode::RateLimited);

    // 6. Budget preemption -> agent top-up --resume-if-preempted -> ask --model succeeds.
    let out = run_aether(
        &socket_path,
        &["--json", "ask", &ele_s, "hello [[tokens:50]]"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0));
    match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::AskResult { outcome, .. } => assert_eq!(outcome, AskOutcome::Preempted),
        other => panic!("unexpected AskResult: {other:?}"),
    }

    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "agent",
            "top-up",
            &ele_s,
            "--add-tokens",
            "500",
            "--resume-if-preempted",
        ],
    )
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::AgentBudgetToppedUp {
            agent,
            added_tokens,
            resumed,
        } => {
            assert_eq!(added_tokens, 500);
            assert!(resumed);
            assert_eq!(agent.state, AgentState::Ready);
            assert_eq!(agent.token_budget_total, 515);
        }
        other => panic!("unexpected AgentBudgetToppedUp: {other:?}"),
    }

    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "ask",
            &ele_s,
            "--model",
            "fast-1",
            "hi [[tokens:5]]",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0));
    match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::AskResult { outcome, .. } => assert_eq!(outcome, AskOutcome::Completed),
        other => panic!("unexpected AskResult: {other:?}"),
    }

    // 7. audit query filtered by agent and event_type.
    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "audit",
            "query",
            "--agent",
            &ele_s,
            "--event-type",
            "SecretUsed",
            "--limit",
            "10",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0));
    match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::AuditQueryResult {
            entries, truncated, ..
        } => {
            assert!(!truncated);
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].event_type, "SecretUsed");
        }
        other => panic!("unexpected AuditQueryResult: {other:?}"),
    }

    // 8. agent kill -> agent prune --dry-run -> agent prune commit.
    let out = run_aether(&socket_path, &["agent", "kill", &ele_s]).await;
    assert_eq!(out.status.code(), Some(0));

    let out = run_aether(&socket_path, &["--json", "agent", "prune", "--dry-run"]).await;
    assert_eq!(out.status.code(), Some(0));
    match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::AgentsPruned(r) => {
            assert!(r.dry_run);
            assert_eq!(r.pruned_agents, vec![ele_id]);
        }
        other => panic!("unexpected AgentsPruned dry-run: {other:?}"),
    }
    let out = run_aether(&socket_path, &["--json", "agent", "list"]).await;
    match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::AgentList(list) => assert_eq!(list.len(), 1),
        other => panic!("unexpected AgentList: {other:?}"),
    }

    let out = run_aether(&socket_path, &["--json", "agent", "prune"]).await;
    assert_eq!(out.status.code(), Some(0));
    match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::AgentsPruned(r) => {
            assert!(!r.dry_run);
            assert_eq!(r.pruned_agents, vec![ele_id]);
        }
        other => panic!("unexpected AgentsPruned commit: {other:?}"),
    }
    let out = run_aether(&socket_path, &["--json", "agent", "list"]).await;
    match serde_json::from_slice::<ResponsePayload>(&out.stdout).unwrap() {
        ResponsePayload::AgentList(list) => assert!(list.is_empty()),
        other => panic!("unexpected AgentList: {other:?}"),
    }

    // 9. Verify all 50 Prometheus series reflect v4.0 and v5.0 counters.
    let out = run_aether(&socket_path, &["daemon", "metrics", "--prometheus"]).await;
    assert_eq!(out.status.code(), Some(0));
    let prom = String::from_utf8(out.stdout).unwrap();
    let series_count = prom
        .lines()
        .filter(|l| l.starts_with("# TYPE aether_"))
        .count();
    assert_eq!(series_count, 50, "expected 50 prometheus series:\n{prom}");
    for expected in [
        "aether_secrets_stored 1",
        "aether_secret_injections_total 1",
        "aether_secret_denials_total 0",
        "aether_rate_limit_denials_total 1",
        "aether_provider_fallbacks_total 0",
        "aether_budget_topups_total 1",
        "aether_agents_pruned_total 1",
        "aether_cli_spawns_total 0",
        "aether_cli_failures_total 0",
        "aether_cli_output_truncations_total 0",
        "aether_cli_auth_lock_wait_ms_total 0",
    ] {
        assert!(prom.contains(expected), "missing '{expected}' in:\n{prom}");
    }

    handle.shutdown();
    handle.wait().await.expect("clean daemon shutdown");
}

#[tokio::test]
async fn v5_cuj33_provider_discover_offline_fifo_and_symlink_safety() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let tmp = Builder::new().prefix("ae").tempdir_in("/tmp").unwrap();
    let root = tmp.path();
    let mkdir = |name: &str| {
        let path = root.join(name);
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    };
    let program = |dir: &Path, content: &[u8]| {
        let path = dir.join("claude");
        fs::write(&path, content).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    };
    let (home, bin_dir) = (mkdir("home"), mkdir("bin"));
    let shim_dir = mkdir("omarchy/agent-accounts/bin");
    let accounts_dir = mkdir("state/omarchy/agents/accounts");
    program(&bin_dir, &[b"\x7fELF".as_slice(), &[0; 128]].concat());
    program(&shim_dir, b"#!/bin/sh\necho shim\n");

    // Opening one of these credential files would block the command for good.
    let (main, work) = (mkdir("login-main"), mkdir("login-work"));
    for login in [
        &main,
        &work,
        &mkdir("state/omarchy/agents/accounts/.pending"),
    ] {
        let fifo = login.join(".credentials.json");
        let status = Command::new("mkfifo").arg(&fifo).status().unwrap();
        assert!(status.success(), "mkfifo failed");
    }
    let claude_accounts = serde_json::json!({
        "active": "main",
        "seated": "main",
        "accounts": [
            { "id": "main", "label": "Main", "home": "", "primary": true, "login": main },
            { "id": "work", "label": "Work", "home": "", "login": work },
            { "id": ".pending", "login": accounts_dir.join(".pending") }
        ]
    });
    let claude_json = accounts_dir.join("claude.json");
    fs::write(claude_json, claude_accounts.to_string()).unwrap();
    // This one is refused, because it is a symlink.
    let codex_json = root.join("codex.json");
    let codex_account = serde_json::json!({ "accounts": [{ "id": "x", "home": work }] });
    fs::write(&codex_json, codex_account.to_string()).unwrap();
    symlink(&codex_json, accounts_dir.join("codex.json")).unwrap();

    let discover = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_aether"))
            .args(["provider", "discover"])
            .args(args)
            .env("HOME", &home)
            .env("XDG_STATE_HOME", root.join("state"))
            .env("PATH", std::env::join_paths([&shim_dir, &bin_dir]).unwrap())
            // No daemon listens here.
            .env("AETHER_SOCKET", root.join("none.sock"))
            .env_remove("AETHER_STATE_DIR")
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(0), "stderr: {stderr}");
        String::from_utf8(out.stdout).unwrap()
    };
    let doc: serde_json::Value = serde_json::from_str(&discover(&["--json"])).unwrap();
    let paths: Vec<_> = doc["binaries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|b| b["provider"] == "claude")
        .map(|b| b["path"].as_str().unwrap())
        .collect();
    assert!(paths.contains(&bin_dir.join("claude").to_str().unwrap()));
    assert!(!paths.iter().any(|p| p.contains("agent-accounts")));
    let accounts: Vec<_> = doc["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| serde_json::json!([a["provider"], a["id"], a["auth_home"], a["auth_home_valid"]]))
        .collect();
    assert_eq!(
        accounts,
        [
            serde_json::json!(["claude", "main", main, true]),
            serde_json::json!(["claude", "work", work, true]),
        ]
    );
    let warnings = doc["warnings"].to_string();
    let human = discover(&[]);
    for expected in [
        "codex.json",
        "chmod 600",
        "chmod 700",
        "seat()",
        "--share-net",
    ] {
        assert!(warnings.contains(expected), "{expected}: {warnings}");
        assert!(human.contains(expected), "{expected}: {human}");
    }

    // A daemon starts with what it suggests. Any codex and agy on this host are left out, since
    // their profiles wait for the user to choose a model.
    let mut snippet = doc["config_snippet"].clone();
    let providers = snippet["providers"].as_object_mut().unwrap();
    providers.retain(|_, profile| profile["cli"]["preset"] == "claude");
    let config = serde_json::from_value(snippet).unwrap();
    let state_dir = mkdir("st");
    let registry =
        aetherd::config::file_config_to_registry_config(&config, &state_dir, |_| None).unwrap();
    let handle = start_daemon(DaemonConfig {
        socket_path: state_dir.join("aetherd.sock"),
        state_dir,
        provider_registry: Some(registry),
        ..DaemonConfig::default()
    })
    .await
    .unwrap();
    let out = run_aether(handle.socket_path(), &["provider", "list"]).await;
    let list = String::from_utf8(out.stdout).unwrap();
    for expected in ["UNVERIFIED", "LAST_ERR", "claude-main", "claude-work"] {
        assert!(list.contains(expected), "{expected}: {list}");
    }
    handle.shutdown();
    handle.wait().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v5_cuj34_cli_chooses_model_and_effort() {
    let tmp = Builder::new()
        .prefix("ae5")
        .tempdir_in("/tmp")
        .expect("create short tempdir in /tmp");
    let state_dir = tmp.path().join("st");
    let socket_path = state_dir.join("aetherd.sock");
    let profile = |model: &str, default_effort| aetherd::ProviderProfileSpec {
        provider: ProviderConfig::Deterministic,
        default_model: model.to_string(),
        default_effort,
        models: vec![],
        model_aliases: Default::default(),
        fallback_provider: None,
        fallback_model: None,
        resilience: None,
    };
    let profiles = [
        ("plain".to_string(), profile("m", None)),
        ("eager".to_string(), profile("h", Some(Effort::High))),
    ];
    let handle = start_daemon(DaemonConfig {
        state_dir,
        socket_path: socket_path.clone(),
        provider_registry: Some(aetherd::ProviderRegistryConfig {
            default_provider: "plain".to_string(),
            profiles: profiles.into(),
        }),
        ..DaemonConfig::default()
    })
    .await
    .expect("start_daemon failed");
    // Returns the exit code, and what was printed to stdout and stderr.
    let run = |args: Vec<String>| {
        let socket_path = socket_path.clone();
        async move {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let out = run_aether(&socket_path, &args).await;
            let printed = [out.stdout, out.stderr].concat();
            (out.status.code(), String::from_utf8(printed).unwrap())
        }
    };
    let words = |line: &str| -> Vec<String> { line.split(' ').map(String::from).collect() };

    let spawn = "--json agent spawn --name a --role elephant --infer-max-tokens 64 \
                 --model m --effort low";
    let (code, printed) = run(words(spawn)).await;
    assert_eq!(code, Some(0), "{printed}");
    let agent_id = match serde_json::from_str(&printed).unwrap() {
        ResponsePayload::AgentSpawned { agent, .. } => {
            assert_eq!(agent.effort, Some(Effort::Low));
            agent.agent_id
        }
        other => panic!("unexpected AgentSpawned: {other:?}"),
    };

    for (args, shown) in [
        ("--effort max", "MODEL: m\nEFFORT: max"),
        ("--model h", "MODEL: h\nEFFORT: -"),
        ("--model m --effort none", "MODEL: m\nEFFORT: none"),
    ] {
        let set = format!("agent set-model {agent_id} {args}");
        for command in [set, format!("agent inspect {agent_id}")] {
            let (code, printed) = run(words(&command)).await;
            assert_eq!(code, Some(0), "{command}: {printed}");
            assert!(printed.contains(shown), "{command}: {printed}");
        }
    }
    let (_, agents) = run(words("agent list")).await;
    assert!(agents.lines().any(|l| l.contains("none")), "{agents}");
    let (_, providers) = run(words("provider list")).await;
    let eager = providers.lines().find(|l| l.starts_with("eager")).unwrap();
    let levels = "none,minimal,low,medium,high,xhigh,max";
    assert!(eager.contains("high") && eager.contains(levels), "{eager}");

    // For one question only.
    let (code, printed) = run(words(&format!("ask {agent_id} hi --model h"))).await;
    assert_eq!(code, Some(0), "{printed}");
    let (code, printed) = run(words("events --limit 500")).await;
    assert_eq!(code, Some(0), "{printed}");
    let turn = printed.lines().find(|l| l.contains("TurnStarted")).unwrap();
    assert!(turn.contains(r#""effort":"high""#), "{turn}");

    // The daemon refuses a change without a choice, and the CLI a level that doesn't exist.
    let (code, printed) = run(words(&format!("agent set-model {agent_id}"))).await;
    assert_eq!(code, Some(1), "{printed}");
    assert!(
        printed.contains("model") && printed.contains("effort"),
        "{printed}"
    );
    let (code, printed) = run(words(&format!("ask {agent_id} hi --effort extreme"))).await;
    assert_eq!(code, Some(2), "{printed}");
    assert!(
        printed.contains("minimal, low, medium, high, xhigh, max"),
        "{printed}"
    );

    handle.shutdown();
    handle.wait().await.unwrap();
}

// ============================================================================
// AetherOS v6.0 Black-Box CLI E2E Tests (CUJ 35 .. CUJ 42)
// ============================================================================

fn write_exec_script(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, body).unwrap();
    let mut perms = fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).unwrap();
}

#[test]
fn v6_cuj35_init_onboarding_modes_permissions_and_daemon_parity() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let tmp = Builder::new().prefix("ae35").tempdir_in("/tmp").unwrap();
    let home = tmp.path().join("home");
    let xdg_cfg = tmp.path().join("cfg");
    let xdg_data = tmp.path().join("data");
    let xdg_state = tmp.path().join("state");
    fs::create_dir_all(&home).unwrap();
    let cfg_path = xdg_cfg.join("aetheros/config.json");
    let env_path = xdg_cfg.join("aetheros/env");
    let mock_agy = tmp.path().join("bin/agy");
    write_exec_script(&mock_agy, "#!/bin/sh\nexit 0\n");

    let run_init = |extra: &[&str], stdin_data: Option<&str>| -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_aether"));
        cmd.args(["--json", "init", "--non-interactive", "--no-start"])
            .args(extra)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &xdg_cfg)
            .env("XDG_DATA_HOME", &xdg_data)
            .env("XDG_STATE_HOME", &xdg_state)
            .env_remove("AETHER_SOCKET")
            .env_remove("AETHER_STATE_DIR")
            .env_remove("AETHER_CONFIG")
            .env_remove("AETHER_ENV_FILE")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if stdin_data.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        let mut child = cmd.spawn().unwrap();
        if let Some(data) = stdin_data {
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(data.as_bytes())
                .unwrap();
        }
        child.wait_with_output().unwrap()
    };

    // (a) Offline mode creates 0700 dir and 0600 config.json.
    let out = run_init(&["--mode", "offline"], None);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::metadata(cfg_path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["mode"], "offline");
    assert_eq!(doc["started"], false);
    assert_eq!(doc["doctor_ok"], true);
    let file_cfg = aetherd::config::load_config_file(&cfg_path).unwrap();
    aetherd::config::file_config_to_registry_config(&file_cfg, &xdg_state, |_| None).unwrap();

    // Overwrite without --force must fail.
    let out = run_init(&["--mode", "offline"], None);
    assert_ne!(out.status.code(), Some(0));

    // (b) Cloud mode writes secret only to 0600 env, never config.json or --json stdout.
    let secret = "sk-test-secret-value-cuj35";
    let out = run_init(
        &[
            "--mode",
            "cloud",
            "--vendor",
            "openai",
            "--api-key-stdin",
            "--force",
        ],
        Some(&format!("{secret}\n")),
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout_s = String::from_utf8_lossy(&out.stdout);
    let cfg_s = fs::read_to_string(&cfg_path).unwrap();
    let env_s = fs::read_to_string(&env_path).unwrap();
    assert!(!stdout_s.contains(secret));
    assert!(!cfg_s.contains(secret));
    assert!(cfg_s.contains("\"api_key_env\": \"OPENAI_API_KEY\""));
    assert!(env_s.contains(&format!("OPENAI_API_KEY={secret}")));
    assert_eq!(
        fs::metadata(&env_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let file_cfg = aetherd::config::load_config_file(&cfg_path).unwrap();
    aetherd::config::file_config_to_registry_config(&file_cfg, &xdg_state, |k| {
        (k == "OPENAI_API_KEY").then(|| secret.to_string())
    })
    .unwrap();

    // (c) agy without --allow-unverified-tool-isolation fails closed.
    let out = run_init(
        &[
            "--mode",
            "cli",
            "--preset",
            "agy",
            "--binary",
            mock_agy.to_str().unwrap(),
            "--model",
            "agy-pro",
            "--force",
        ],
        None,
    );
    assert_ne!(out.status.code(), Some(0));

    // (d) agy with --allow-unverified-tool-isolation succeeds and creates 0700 .../.gemini.
    let out = run_init(
        &[
            "--mode",
            "cli",
            "--preset",
            "agy",
            "--binary",
            mock_agy.to_str().unwrap(),
            "--model",
            "agy-pro",
            "--allow-unverified-tool-isolation",
            "--force",
        ],
        None,
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let agy_home = xdg_data.join("aetheros/logins/agy-sub/.gemini");
    assert_eq!(
        fs::metadata(&agy_home).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(agy_home.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let file_cfg = aetherd::config::load_config_file(&cfg_path).unwrap();
    aetherd::config::file_config_to_registry_config(&file_cfg, &xdg_state, |_| None).unwrap();
}

#[test]
fn v6_cuj36_daemon_lifecycle_mock_aetherd_and_bad_env_refusal() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let tmp = Builder::new().prefix("ae36").tempdir_in("/tmp").unwrap();
    let state_dir = tmp.path().join("st");
    let sock_path = state_dir.join("aetherd.sock");
    let cfg_path = tmp.path().join("config.json");
    let bad_env = tmp.path().join("bad.env");
    let good_env = tmp.path().join("good.env");
    let link_env = tmp.path().join("link.env");
    let mock_bin = tmp.path().join("mock_aetherd.py");

    fs::write(&cfg_path, "{}\n").unwrap();
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&good_env, "OPENAI_API_KEY=sk-good\n").unwrap();
    fs::set_permissions(&good_env, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&bad_env, "OPENAI_API_KEY=sk-bad\n").unwrap();
    fs::set_permissions(&bad_env, fs::Permissions::from_mode(0o644)).unwrap();
    symlink(&good_env, &link_env).unwrap();

    // Self-contained Python mock speaking 4-byte LE JSON protocol v7, holding flock,
    // and setting PR_SET_NAME="aetherd" so signal_verified_daemon verifies it.
    let mock_py = r#"#!/usr/bin/env python3
import ctypes, fcntl, json, os, signal, socket, struct, sys, time

state_dir = None
sock_path = None
i = 1
while i < len(sys.argv):
    a = sys.argv[i]
    if a == "--state-dir":
        state_dir = sys.argv[i + 1]; i += 2
    elif a == "--socket":
        sock_path = sys.argv[i + 1]; i += 2
    elif a in ("--config", "--env-file"):
        i += 2
    else:
        i += 1
if sock_path is None:
    sock_path = os.path.join(state_dir, "aetherd.sock")
os.makedirs(state_dir, exist_ok=True)
lock_path = os.path.join(state_dir, "aetherd.lock")
lock_f = open(lock_path, "a+")
fcntl.flock(lock_f, fcntl.LOCK_EX | fcntl.LOCK_NB)
lock_f.seek(0); lock_f.truncate(); lock_f.write(f"{os.getpid()}\n"); lock_f.flush()

libc = ctypes.CDLL("libc.so.6")
libc.prctl(15, b"aetherd\0", 0, 0, 0)

hang = os.environ.get("MOCK_HANG") == "1"
if os.path.exists(sock_path):
    os.unlink(sock_path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
os.chmod(sock_path, 0o600)
srv.listen(16)
srv.settimeout(0.2)

stop = False
def on_term(_s, _f):
    global stop
    if not hang:
        stop = True
signal.signal(signal.SIGTERM, on_term)

start_ms = int(time.time() * 1000)

def send_frame(conn, obj):
    b = json.dumps(obj).encode()
    conn.sendall(struct.pack(">I", len(b)) + b)

def recv_frame(conn):
    hdr = b""
    while len(hdr) < 4:
        chunk = conn.recv(4 - len(hdr))
        if not chunk:
            return None
        hdr += chunk
    n = struct.unpack(">I", hdr)[0]
    data = b""
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            return None
        data += chunk
    return json.loads(data)

while not stop:
    try:
        conn, _ = srv.accept()
    except socket.timeout:
        continue
    except OSError:
        break
    with conn:
        req = recv_frame(conn)
        if not req:
            continue
        rid = req["request_id"]
        sc = req["syscall"]
        up = int(time.time() * 1000) - start_ms
        if sc == "Ping":
            payload = {"Pong": {"version": "6.0.0", "pid": os.getpid(), "provider": "deterministic", "uptime_ms": up, "agent_count": 0, "sandbox": {"openat2_available": True, "bwrap_available": True, "bwrap_version": None, "seccomp_available": True, "seccomp_enforced": True, "cgroup_v2_available": False, "cgroup_v2_enforced": False}}}
        elif sc == "DaemonHealth":
            payload = {"Health": {"healthy": True, "version": "6.0.0", "uptime_ms": up, "state_db_ok": True, "audit_db_ok": True, "semfs_db_ok": True, "clock_rollback_detected": False, "inference_circuit_open": False, "sandbox": {"openat2_available": True, "bwrap_available": True, "bwrap_version": None, "seccomp_available": True, "seccomp_enforced": True, "cgroup_v2_available": False, "cgroup_v2_enforced": False}, "provider_circuits": []}}
        elif sc == "DaemonShutdown":
            payload = "Ack"
            if not hang:
                stop = True
        else:
            payload = "Ack"
        send_frame(conn, {"protocol_version": 7, "request_id": rid, "result": {"Ok": payload}})

srv.close()
if os.path.exists(sock_path):
    os.unlink(sock_path)
"#;
    write_exec_script(&mock_bin, mock_py);

    let run_cli = |args: &[&str], hang: bool| -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_aether"));
        cmd.arg("--state-dir")
            .arg(&state_dir)
            .args(args)
            .env_remove("AETHER_SOCKET")
            .env_remove("AETHER_STATE_DIR")
            .env_remove("AETHER_CONFIG")
            .env_remove("AETHER_ENV_FILE");
        if hang {
            cmd.env("MOCK_HANG", "1");
        } else {
            cmd.env_remove("MOCK_HANG");
        }
        cmd.output().unwrap()
    };

    // (a) Bad 0644 and symlink env files must fail closed before spawning.
    let out = run_cli(
        &[
            "daemon",
            "start",
            "--aetherd-bin",
            mock_bin.to_str().unwrap(),
            "--config",
            cfg_path.to_str().unwrap(),
            "--env-file",
            bad_env.to_str().unwrap(),
        ],
        false,
    );
    assert_ne!(out.status.code(), Some(0));
    let out = run_cli(
        &[
            "daemon",
            "start",
            "--aetherd-bin",
            mock_bin.to_str().unwrap(),
            "--config",
            cfg_path.to_str().unwrap(),
            "--env-file",
            link_env.to_str().unwrap(),
        ],
        false,
    );
    assert_ne!(out.status.code(), Some(0));

    // (b) Good 0600 start, status, restart, stop.
    let out = run_cli(
        &[
            "daemon",
            "start",
            "--aetherd-bin",
            mock_bin.to_str().unwrap(),
            "--config",
            cfg_path.to_str().unwrap(),
            "--env-file",
            good_env.to_str().unwrap(),
        ],
        false,
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let log_path = state_dir.join("aetherd.log");
    assert_eq!(
        fs::metadata(&log_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let st_out = run_cli(&["--json", "daemon", "status"], false);
    assert_eq!(st_out.status.code(), Some(0));
    let st: serde_json::Value = serde_json::from_slice(&st_out.stdout).unwrap();
    assert_eq!(st["state"], "running");
    assert_eq!(st["healthy"], true);
    let pid1 = st["pid"].as_u64().unwrap();

    // Verify `daemon restart --json` emits strictly valid JSON (no human prose prefix).
    let rs_out = run_cli(
        &[
            "--json",
            "daemon",
            "restart",
            "--aetherd-bin",
            mock_bin.to_str().unwrap(),
            "--config",
            cfg_path.to_str().unwrap(),
            "--env-file",
            good_env.to_str().unwrap(),
        ],
        false,
    );
    assert_eq!(
        rs_out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&rs_out.stdout),
        String::from_utf8_lossy(&rs_out.stderr)
    );
    let rs_doc: serde_json::Value =
        serde_json::from_slice(&rs_out.stdout).expect("daemon restart --json must be valid JSON");
    assert_eq!(rs_doc["state"], "running");
    let st2: serde_json::Value =
        serde_json::from_slice(&run_cli(&["--json", "daemon", "status"], false).stdout).unwrap();
    let pid2 = st2["pid"].as_u64().unwrap();
    assert_ne!(pid1, pid2);

    let stop_out = run_cli(&["daemon", "stop"], false);
    assert_eq!(stop_out.status.code(), Some(0));
    // Lock file must NEVER be unlinked.
    assert!(state_dir.join("aetherd.lock").exists());

    let after_stop = run_cli(&["--json", "daemon", "status"], false);
    assert_eq!(after_stop.status.code(), Some(1));
    let st3: serde_json::Value = serde_json::from_slice(&after_stop.stdout).unwrap();
    assert_eq!(st3["state"], "stopped");
    assert!(!sock_path.exists());

    // Hung mock daemon stopped via --force (pidfd SIGKILL).
    let hang_start = run_cli(
        &[
            "daemon",
            "start",
            "--aetherd-bin",
            mock_bin.to_str().unwrap(),
            "--config",
            cfg_path.to_str().unwrap(),
        ],
        true,
    );
    assert_eq!(hang_start.status.code(), Some(0));
    let force_stop = run_cli(&["daemon", "stop", "--timeout-ms", "400", "--force"], true);
    assert_eq!(
        force_stop.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&force_stop.stderr)
    );
    assert!(state_dir.join("aetherd.lock").exists());
    let final_st = run_cli(&["--json", "daemon", "status"], false);
    assert_eq!(final_st.status.code(), Some(1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v6_cuj37_provider_add_remove_default_login_refusals_and_test() {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let tmp = Builder::new().prefix("ae37").tempdir_in("/tmp").unwrap();
    let state_dir = tmp.path().join("st");
    let socket_path = state_dir.join("aetherd.sock");
    let cfg_path = tmp.path().join("cfg/config.json");
    let env_path = tmp.path().join("cfg/env");
    fs::create_dir_all(cfg_path.parent().unwrap()).unwrap();
    fs::set_permissions(
        cfg_path.parent().unwrap(),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();

    // Seed offline profile.
    let out = Command::new(env!("CARGO_BIN_EXE_aether"))
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "provider",
            "add",
            "offline",
            "--kind",
            "deterministic",
            "--config",
            cfg_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // (a) Add cloud provider with fallback to offline and secret via stdin.
    let mut child = Command::new(env!("CARGO_BIN_EXE_aether"))
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "provider",
            "add",
            "fast",
            "--kind",
            "openai",
            "--vendor",
            "openrouter",
            "--api-key-stdin",
            "--fallback-provider",
            "offline",
            "--config",
            cfg_path.to_str().unwrap(),
            "--env-file",
            env_path.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"sk-or-test\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(&env_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // (b) Removing offline fails because fast references it as fallback_provider.
    let out = Command::new(env!("CARGO_BIN_EXE_aether"))
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "provider",
            "remove",
            "offline",
            "--config",
            cfg_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_ne!(out.status.code(), Some(0));

    // (c) Set default to fast.
    let out = Command::new(env!("CARGO_BIN_EXE_aether"))
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "provider",
            "default",
            "fast",
            "--config",
            cfg_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));

    // (d) Quota-free `provider test --json` against live deterministic daemon.
    let handle = start_daemon(DaemonConfig {
        state_dir: state_dir.clone(),
        socket_path: socket_path.clone(),
        provider: ProviderConfig::Deterministic,
        ..DaemonConfig::default()
    })
    .await
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_aether"))
        .args([
            "--json",
            "--socket",
            socket_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "provider",
            "test",
            "--config",
            cfg_path.to_str().unwrap(),
            "--env-file",
            env_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["live"], false);

    // Zero inference calls spent.
    let metrics_out = run_aether(&socket_path, &["--json", "daemon", "metrics"]).await;
    let ResponsePayload::Metrics(m) = serde_json::from_slice(&metrics_out.stdout).unwrap() else {
        panic!("expected Metrics");
    };
    assert_eq!(m.cli_spawns_total, 0);
    assert_eq!(m.turns_completed, 0);

    // (e) `provider login` fails closed on non-TTY stdin.
    let out = Command::new(env!("CARGO_BIN_EXE_aether"))
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "provider",
            "login",
            "offline",
            "--config",
            cfg_path.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_ne!(out.status.code(), Some(0));

    // (f) Content-based Omarchy shim outside shim dir is rejected by `provider add`,
    // and `provider test` fails on insecure 0755 auth_home.
    let shim_bin = tmp.path().join("bin/claude-shim");
    write_exec_script(
        &shim_bin,
        "#!/bin/sh\nexec omarchy-agent-account claude \"$@\"\n",
    );
    let bad_home = tmp.path().join("logins/loose-claude");
    fs::create_dir_all(&bad_home).unwrap();
    fs::set_permissions(&bad_home, fs::Permissions::from_mode(0o755)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_aether"))
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "provider",
            "add",
            "shim-sub",
            "--kind",
            "cli",
            "--preset",
            "claude",
            "--binary",
            shim_bin.to_str().unwrap(),
            "--auth-home",
            bad_home.to_str().unwrap(),
            "--config",
            cfg_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_ne!(out.status.code(), Some(0));

    let real_bin = tmp.path().join("bin/claude-real");
    write_exec_script(&real_bin, "#!/bin/sh\nexit 0\n");
    let good_home = tmp.path().join("logins/good-claude");
    let out = Command::new(env!("CARGO_BIN_EXE_aether"))
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "provider",
            "add",
            "real-sub",
            "--kind",
            "cli",
            "--preset",
            "claude",
            "--binary",
            real_bin.to_str().unwrap(),
            "--auth-home",
            good_home.to_str().unwrap(),
            "--config",
            cfg_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Loosen auth_home to 0755 -> `provider test` MUST fail closed.
    fs::set_permissions(&good_home, fs::Permissions::from_mode(0o755)).unwrap();
    let test_loose = Command::new(env!("CARGO_BIN_EXE_aether"))
        .args([
            "--json",
            "--socket",
            socket_path.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "provider",
            "test",
            "real-sub",
            "--config",
            cfg_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(test_loose.status.code(), Some(1));
    let tdoc: serde_json::Value = serde_json::from_slice(&test_loose.stdout).unwrap();
    assert_eq!(tdoc["ok"], false);

    // Non-.gemini agy auth_home rejected by `provider add`.
    let out = Command::new(env!("CARGO_BIN_EXE_aether"))
        .args([
            "--state-dir",
            state_dir.to_str().unwrap(),
            "provider",
            "add",
            "bad-agy",
            "--kind",
            "cli",
            "--preset",
            "agy",
            "--binary",
            real_bin.to_str().unwrap(),
            "--auth-home",
            tmp.path().join("logins/not-gemini").to_str().unwrap(),
            "--model",
            "agy-pro",
            "--allow-unverified-tool-isolation",
            "--config",
            cfg_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_ne!(out.status.code(), Some(0));

    handle.shutdown();
    handle.wait().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v6_cuj38_presets_atomic_approval_scopes_and_reviewer_goldfish() {
    let tmp = Builder::new().prefix("ae38").tempdir_in("/tmp").unwrap();
    let state_dir = tmp.path().join("st");
    let socket_path = state_dir.join("aetherd.sock");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let ws_s = ws.to_str().unwrap();

    let handle = start_daemon(DaemonConfig {
        state_dir: state_dir.clone(),
        socket_path: socket_path.clone(),
        provider: ProviderConfig::Deterministic,
        ..DaemonConfig::default()
    })
    .await
    .unwrap();

    // (a) chat preset
    let out = run_aether(
        &socket_path,
        &[
            "--json", "agent", "spawn", "--name", "c", "--preset", "chat",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0));
    let ResponsePayload::AgentSpawned { agent, .. } = serde_json::from_slice(&out.stdout).unwrap()
    else {
        panic!("expected AgentSpawned");
    };
    assert_eq!(agent.token_budget_total, 100_000);

    // (b) reader preset
    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "agent",
            "spawn",
            "--name",
            "r",
            "--preset",
            "reader",
            "--workspace",
            ws_s,
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0));
    let ResponsePayload::AgentSpawned {
        agent: reader,
        capabilities,
    } = serde_json::from_slice(&out.stdout).unwrap()
    else {
        panic!("expected AgentSpawned");
    };
    assert_eq!(capabilities.len(), 3);

    // (c) coder preset sets require_approval=true atomically on FsWrite/Exec.
    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "agent",
            "spawn",
            "--name",
            "cd",
            "--preset",
            "coder",
            "--workspace",
            ws_s,
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0));
    let ResponsePayload::AgentSpawned {
        agent: coder,
        capabilities: coder_caps,
    } = serde_json::from_slice(&out.stdout).unwrap()
    else {
        panic!("expected AgentSpawned");
    };
    assert_eq!(coder.token_budget_total, 200_000);
    assert!(coder_caps
        .iter()
        .any(|c| matches!(c.scope, CapabilityScope::FsWrite { .. }) && c.require_approval));
    assert!(coder_caps
        .iter()
        .any(|c| matches!(c.scope, CapabilityScope::Exec { .. }) && c.require_approval));

    // (d) coder --no-approval clears approval gates.
    let out = run_aether(
        &socket_path,
        &[
            "--json",
            "agent",
            "spawn",
            "--name",
            "cd-na",
            "--preset",
            "coder",
            "--workspace",
            ws_s,
            "--no-approval",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0));
    let ResponsePayload::AgentSpawned {
        capabilities: na_caps,
        ..
    } = serde_json::from_slice(&out.stdout).unwrap()
    else {
        panic!("expected AgentSpawned");
    };
    assert!(na_caps.iter().all(|c| !c.require_approval));

    // (e) coder targeting state_dir fails atomically leaving ZERO new rows in ListAgents.
    let before = run_aether(&socket_path, &["--json", "agent", "list"]).await;
    let ResponsePayload::AgentList(before_list) = serde_json::from_slice(&before.stdout).unwrap()
    else {
        panic!("expected AgentList");
    };
    let bad = run_aether(
        &socket_path,
        &[
            "agent",
            "spawn",
            "--name",
            "ghost-check",
            "--preset",
            "coder",
            "--workspace",
            state_dir.to_str().unwrap(),
        ],
    )
    .await;
    assert_eq!(bad.status.code(), Some(3));
    let after = run_aether(&socket_path, &["--json", "agent", "list"]).await;
    let ResponsePayload::AgentList(after_list) = serde_json::from_slice(&after.stdout).unwrap()
    else {
        panic!("expected AgentList");
    };
    assert_eq!(before_list.len(), after_list.len());

    // Also verify coder targeting a write-protected config dir fails atomically with 0 ghost rows.
    {
        use std::os::unix::fs::PermissionsExt;
        let cfg_dir = tmp.path().join("cfgdir");
        fs::create_dir_all(&cfg_dir).unwrap();
        let cfg_file = cfg_dir.join("config.json");
        fs::write(&cfg_file, "{}\n").unwrap();
        fs::set_permissions(&cfg_file, fs::Permissions::from_mode(0o600)).unwrap();
        let st2 = tmp.path().join("st2");
        let sock2 = st2.join("aetherd.sock");
        let h2 = start_daemon(DaemonConfig {
            state_dir: st2,
            socket_path: sock2.clone(),
            provider: ProviderConfig::Deterministic,
            config_path: Some(cfg_file),
            ..DaemonConfig::default()
        })
        .await
        .unwrap();
        let bad_cfg = run_aether(
            &sock2,
            &[
                "agent",
                "spawn",
                "--name",
                "ghost-cfg",
                "--preset",
                "coder",
                "--workspace",
                cfg_dir.to_str().unwrap(),
            ],
        )
        .await;
        assert_eq!(bad_cfg.status.code(), Some(3));
        let list2 = run_aether(&sock2, &["--json", "agent", "list"]).await;
        let ResponsePayload::AgentList(l2) = serde_json::from_slice(&list2.stdout).unwrap() else {
            panic!("expected AgentList");
        };
        assert!(l2.is_empty());
        h2.shutdown();
        h2.wait().await.unwrap();
    }

    // (f) researcher requires --net-host, defaults 30 rpm.
    let miss_net = run_aether(
        &socket_path,
        &["agent", "spawn", "--name", "res0", "--preset", "researcher"],
    )
    .await;
    assert_ne!(miss_net.status.code(), Some(0));
    let ok_net = run_aether(
        &socket_path,
        &[
            "--json",
            "agent",
            "spawn",
            "--name",
            "res1",
            "--preset",
            "researcher",
            "--net-host",
            "api.example.com",
        ],
    )
    .await;
    assert_eq!(ok_net.status.code(), Some(0));
    let ResponsePayload::AgentSpawned {
        capabilities: res_caps,
        ..
    } = serde_json::from_slice(&ok_net.stdout).unwrap()
    else {
        panic!("expected AgentSpawned");
    };
    assert!(res_caps.iter().all(|c| c.max_calls_per_minute == Some(30)));

    // (g) reviewer without --parent fails; (h) with --parent <reader> spawns Goldfish.
    let miss_parent = run_aether(
        &socket_path,
        &[
            "agent",
            "spawn",
            "--name",
            "rev0",
            "--preset",
            "reviewer",
            "--workspace",
            ws_s,
        ],
    )
    .await;
    assert_ne!(miss_parent.status.code(), Some(0));
    let ok_rev = run_aether(
        &socket_path,
        &[
            "--json",
            "agent",
            "spawn",
            "--name",
            "rev1",
            "--preset",
            "reviewer",
            "--parent",
            &reader.agent_id.0.to_string(),
            "--workspace",
            ws_s,
        ],
    )
    .await;
    assert_eq!(
        ok_rev.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&ok_rev.stderr)
    );
    let ResponsePayload::AgentSpawned { agent: rev, .. } =
        serde_json::from_slice(&ok_rev.stdout).unwrap()
    else {
        panic!("expected AgentSpawned");
    };
    assert_eq!(rev.role, AgentRole::Goldfish);

    handle.shutdown();
    handle.wait().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v6_cuj39_friendly_resolution_and_status_dashboard() {
    let tmp = Builder::new().prefix("ae39").tempdir_in("/tmp").unwrap();
    let state_dir = tmp.path().join("st");
    let socket_path = state_dir.join("aetherd.sock");
    let missing_sock = tmp.path().join("nope.sock");

    let handle = start_daemon(DaemonConfig {
        state_dir,
        socket_path: socket_path.clone(),
        provider: ProviderConfig::Deterministic,
        ..DaemonConfig::default()
    })
    .await
    .unwrap();

    let spawn = |name: &'static str| {
        let sock = socket_path.clone();
        async move {
            let out = run_aether(
                &sock,
                &[
                    "--json",
                    "agent",
                    "spawn",
                    "--name",
                    name,
                    "--role",
                    "elephant",
                    "--infer-max-tokens",
                    "64",
                ],
            )
            .await;
            let ResponsePayload::AgentSpawned { agent, .. } =
                serde_json::from_slice(&out.stdout).unwrap()
            else {
                panic!("expected AgentSpawned");
            };
            agent.agent_id.0.to_string()
        }
    };

    let alpha_id = spawn("alpha").await;
    let _dup1 = spawn("dup").await;
    let _dup2 = spawn("dup").await;
    let reused_old = spawn("reused").await;
    let _ = run_aether(&socket_path, &["agent", "kill", &reused_old]).await;
    let _reused_new = spawn("reused").await;

    // Exact name and unique >=4-char hex prefix succeed.
    assert_eq!(
        run_aether(&socket_path, &["agent", "inspect", "alpha"])
            .await
            .status
            .code(),
        Some(0)
    );
    let prefix = &alpha_id[..4];
    assert_eq!(
        run_aether(&socket_path, &["agent", "inspect", prefix])
            .await
            .status
            .code(),
        Some(0)
    );
    // Ambiguous dup fails closed.
    assert_eq!(
        run_aether(&socket_path, &["agent", "inspect", "dup"])
            .await
            .status
            .code(),
        Some(1)
    );
    // active_preferred resolves reused -> live; read-only inspect fails closed with prune hint.
    assert_eq!(
        run_aether(&socket_path, &["ask", "reused", "hi"])
            .await
            .status
            .code(),
        Some(0)
    );
    let inspect_reused = run_aether(&socket_path, &["agent", "inspect", "reused"]).await;
    assert_eq!(inspect_reused.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&inspect_reused.stderr).contains("agent prune"));

    // Checkpoint label rewind.
    assert_eq!(
        run_aether(
            &socket_path,
            &["agent", "checkpoint", "alpha", "--label", "before-edit"]
        )
        .await
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_aether(&socket_path, &["agent", "rewind", "alpha", "before-edit"])
            .await
            .status
            .code(),
        Some(0)
    );

    // 4-char approval prefix resolution (CUJ 39f).
    let ws39 = tmp.path().join("ws39");
    fs::create_dir_all(&ws39).unwrap();
    let app_spawn = run_aether(
        &socket_path,
        &[
            "--json",
            "agent",
            "spawn",
            "--name",
            "ap-holder",
            "--role",
            "elephant",
            "--infer-max-tokens",
            "64",
        ],
    )
    .await;
    let ResponsePayload::AgentSpawned {
        agent: ap_agent, ..
    } = serde_json::from_slice(&app_spawn.stdout).unwrap()
    else {
        panic!("expected AgentSpawned");
    };
    let _ = run_aether(
        &socket_path,
        &[
            "cap",
            "grant",
            "ap-holder",
            "--fs-write",
            ws39.to_str().unwrap(),
            "--require-approval",
        ],
    )
    .await;
    let ask_sock = socket_path.clone();
    let ask_task = tokio::spawn(async move {
        run_aether(
            &ask_sock,
            &[
                "ask",
                "ap-holder",
                r#"[[tool:fs_write:{"rel_path":"ok.txt","content_utf8":"hi"}]]"#,
            ],
        )
        .await
    });
    let mut ap_prefix = None;
    for _ in 0..40 {
        let list_out = run_aether(
            &socket_path,
            &[
                "--json",
                "approval",
                "list",
                "--agent",
                &ap_agent.agent_id.0.to_string(),
                "--status",
                "pending",
            ],
        )
        .await;
        if let Ok(ResponsePayload::ApprovalList(list)) = serde_json::from_slice(&list_out.stdout) {
            if let Some(first) = list.first() {
                ap_prefix = Some(first.approval_id.0.to_string()[..4].to_string());
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let ap_prefix = ap_prefix.expect("pending approval should appear");
    let appr_out = run_aether(&socket_path, &["approval", "approve", &ap_prefix]).await;
    assert_eq!(
        appr_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&appr_out.stderr)
    );
    let _ = ask_task.await.unwrap();
    assert!(ws39.join("ok.txt").exists());

    // `aether status` human and --json.
    let st_h = run_aether(&socket_path, &["status"]).await;
    assert_eq!(st_h.status.code(), Some(0));
    let hs = String::from_utf8_lossy(&st_h.stdout);
    assert!(hs.contains("DAEMON") && hs.contains("PROVIDERS") && hs.contains("AGENTS"));

    let st_j = run_aether(&socket_path, &["--json", "status"]).await;
    assert_eq!(st_j.status.code(), Some(0));
    let doc: serde_json::Value = serde_json::from_slice(&st_j.stdout).unwrap();
    assert_eq!(doc["daemon_running"], true);
    assert!(doc["agents"].is_array());

    // Stopped socket exits 4 with start hint.
    let stopped_h = run_aether(&missing_sock, &["status"]).await;
    assert_eq!(stopped_h.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&stopped_h.stdout).contains("aether daemon start"));
    let stopped_j = run_aether(&missing_sock, &["--json", "status"]).await;
    assert_eq!(stopped_j.status.code(), Some(4));
    let sdoc: serde_json::Value = serde_json::from_slice(&stopped_j.stdout).unwrap();
    assert_eq!(sdoc["daemon_running"], false);

    handle.shutdown();
    handle.wait().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v6_cuj40_human_error_hints_and_json_exit_code_preservation() {
    let tmp = Builder::new().prefix("ae40").tempdir_in("/tmp").unwrap();
    let state_dir = tmp.path().join("st");
    let socket_path = state_dir.join("aetherd.sock");
    let missing_sock = tmp.path().join("missing.sock");

    // Connect error (exit 4)
    let c_h = run_aether(&missing_sock, &["ping"]).await;
    assert_eq!(c_h.status.code(), Some(4));
    assert!(String::from_utf8_lossy(&c_h.stderr).contains("Hint:"));
    let c_j = run_aether(&missing_sock, &["--json", "ping"]).await;
    assert_eq!(c_j.status.code(), Some(4));
    let obj: serde_json::Value = serde_json::from_slice(&c_j.stderr).unwrap();
    assert_eq!(obj.as_object().unwrap().len(), 2);

    let handle = start_daemon(DaemonConfig {
        state_dir: state_dir.clone(),
        socket_path: socket_path.clone(),
        provider: ProviderConfig::Deterministic,
        ..DaemonConfig::default()
    })
    .await
    .unwrap();

    // NotFound (exit 1)
    let nf_h = run_aether(&socket_path, &["agent", "inspect", "does-not-exist"]).await;
    assert_eq!(nf_h.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&nf_h.stderr).contains("Hint:"));
    let nf_j = run_aether(
        &socket_path,
        &["--json", "agent", "inspect", "does-not-exist"],
    )
    .await;
    assert_eq!(nf_j.status.code(), Some(1));
    let obj: serde_json::Value = serde_json::from_slice(&nf_j.stderr).unwrap();
    assert_eq!(obj.as_object().unwrap().len(), 2);
    assert_eq!(obj["code"], "NotFound");

    // SandboxDenied (exit 3)
    let sd_h = run_aether(
        &socket_path,
        &[
            "agent",
            "spawn",
            "--name",
            "sden",
            "--role",
            "elephant",
            "--fs-write",
            state_dir.to_str().unwrap(),
        ],
    )
    .await;
    assert_eq!(sd_h.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&sd_h.stderr).contains("Hint:"));

    // CapabilityDenied (exit 3)
    let ws40 = tmp.path().join("ws40");
    fs::create_dir_all(&ws40).unwrap();
    let sp40 = run_aether(
        &socket_path,
        &[
            "--json",
            "agent",
            "spawn",
            "--name",
            "cap40",
            "--role",
            "elephant",
            "--token-budget",
            "20",
            "--infer-max-tokens",
            "64",
        ],
    )
    .await;
    assert_eq!(sp40.status.code(), Some(0));
    let ResponsePayload::AgentSpawned {
        capabilities: caps40,
        ..
    } = serde_json::from_slice(&sp40.stdout).unwrap()
    else {
        panic!("expected AgentSpawned");
    };
    let cap_id40 = caps40[0].cap_id.0.to_string();
    let cd_h = run_aether(
        &socket_path,
        &["fs", "read", "cap40", "--cap", &cap_id40, "a.txt"],
    )
    .await;
    assert_eq!(cd_h.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&cd_h.stderr).contains("Hint:"));

    // RateLimited (exit 1)
    let rpm_cap = run_aether(
        &socket_path,
        &[
            "--json",
            "cap",
            "grant",
            "cap40",
            "--fs-read",
            ws40.to_str().unwrap(),
            "--max-calls-per-minute",
            "1",
        ],
    )
    .await;
    let ResponsePayload::CapGranted(rc) = serde_json::from_slice(&rpm_cap.stdout).unwrap() else {
        panic!("expected CapGranted");
    };
    fs::write(ws40.join("r.txt"), "ok").unwrap();
    assert_eq!(
        run_aether(
            &socket_path,
            &[
                "fs",
                "read",
                "cap40",
                "--cap",
                &rc.cap_id.0.to_string(),
                "r.txt"
            ]
        )
        .await
        .status
        .code(),
        Some(0)
    );
    let rl_h = run_aether(
        &socket_path,
        &[
            "fs",
            "read",
            "cap40",
            "--cap",
            &rc.cap_id.0.to_string(),
            "r.txt",
        ],
    )
    .await;
    assert_eq!(rl_h.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&rl_h.stderr).contains("Hint:"));

    // CapabilityRevoked (exit 3)
    assert_eq!(
        run_aether(&socket_path, &["cap", "revoke", &rc.cap_id.0.to_string()])
            .await
            .status
            .code(),
        Some(0)
    );
    let cr_h = run_aether(
        &socket_path,
        &[
            "fs",
            "read",
            "cap40",
            "--cap",
            &rc.cap_id.0.to_string(),
            "r.txt",
        ],
    )
    .await;
    assert_eq!(cr_h.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&cr_h.stderr).contains("Hint:"));

    // BudgetPreempted (exit 1)
    let _ = run_aether(&socket_path, &["ask", "cap40", "[[tokens:100]]"]).await;
    let bp_h = run_aether(&socket_path, &["ask", "cap40", "more"]).await;
    assert_eq!(bp_h.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bp_h.stderr).contains("Hint:"));

    handle.shutdown();
    handle.wait().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v6_cuj41_plain_eof_during_approval_does_not_spin() {
    use std::io::Write;

    let tmp = Builder::new().prefix("ae41eof").tempdir_in("/tmp").unwrap();
    let state_dir = tmp.path().join("st");
    let socket_path = state_dir.join("aetherd.sock");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();

    let handle = start_daemon(DaemonConfig {
        state_dir,
        socket_path: socket_path.clone(),
        provider: ProviderConfig::Deterministic,
        approval_timeout_ms: 400,
        ..DaemonConfig::default()
    })
    .await
    .unwrap();

    let sock_clone = socket_path.clone();
    let ws_clone = ws.clone();
    let out = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(env!("CARGO_BIN_EXE_aether"))
            .args([
                "--socket",
                sock_clone.to_str().unwrap(),
                "chat",
                "--plain",
                "--preset",
                "coder",
                "--workspace",
                ws_clone.to_str().unwrap(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Close stdin immediately after submitting a prompt requiring HITL approval.
        let mut stdin = child.stdin.take().unwrap();
        writeln!(
            stdin,
            r#"[[tool:fs_write:{{"rel_path":"eof.txt","content_utf8":"no"}}]]"#
        )
        .unwrap();
        stdin.flush().unwrap();
        drop(stdin);
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();

    let stdout_s = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "stdout:\n{stdout_s}");
    assert!(stdout_s.contains("[APPROVAL REQUIRED]"), "{stdout_s}");
    assert!(!ws.join("eof.txt").exists());

    handle.shutdown();
    handle.wait().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v6_cuj41_chat_plain_scrubbed_tool_events_hitl_and_slash_commands() {
    use std::io::Write;

    let tmp = Builder::new().prefix("ae41").tempdir_in("/tmp").unwrap();
    let state_dir = tmp.path().join("st");
    let socket_path = state_dir.join("aetherd.sock");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();

    let handle = start_daemon(DaemonConfig {
        state_dir,
        socket_path: socket_path.clone(),
        provider: ProviderConfig::Deterministic,
        ..DaemonConfig::default()
    })
    .await
    .unwrap();

    // Register secret value that must never appear in chat/event output.
    let secret = "tok_secret_value_12345678";
    let mut sc = Command::new(env!("CARGO_BIN_EXE_aether"))
        .args([
            "--socket",
            socket_path.to_str().unwrap(),
            "secret",
            "set",
            "tok",
            "--stdin",
        ])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    sc.stdin
        .as_mut()
        .unwrap()
        .write_all(secret.as_bytes())
        .unwrap();
    assert!(sc.wait().unwrap().success());

    let script = format!(
        "write first [[tool:fs_write:{{\"rel_path\":\"{secret}.txt\",\"content_utf8\":\"body {secret}\"}}]]\n\
         i\n\
         a\n\
         write second [[tool:fs_write:{{\"rel_path\":\"blocked.txt\",\"content_utf8\":\"no\"}}]]\n\
         d\n\
         /status\n\
         /caps\n\
         /checkpoint snap1\n\
         /checkpoints\n\
         /rewind snap1\n\
         /topup 5000\n\
         /history\n\
         /audit 5\n\
         /approvals\n\
         /providers\n\
         /quit\n"
    );

    let sock_clone = socket_path.clone();
    let ws_clone = ws.clone();
    let out = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(env!("CARGO_BIN_EXE_aether"))
            .args([
                "--socket",
                sock_clone.to_str().unwrap(),
                "chat",
                "--plain",
                "--preset",
                "coder",
                "--workspace",
                ws_clone.to_str().unwrap(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(script.as_bytes())
            .unwrap();
        drop(child.stdin.take());
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();

    let stdout_s = String::from_utf8_lossy(&out.stdout);
    let stderr_s = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout:\n{stdout_s}\nstderr:\n{stderr_s}"
    );
    assert!(stdout_s.contains("-> tool fs_write:"), "{stdout_s}");
    assert!(stdout_s.contains("[APPROVAL REQUIRED]"), "{stdout_s}");
    assert!(stdout_s.contains("args_sha256:"), "{stdout_s}");
    assert!(stdout_s.contains("<- tool fs_write: ok"), "{stdout_s}");
    assert!(stdout_s.contains("[REDACTED_SECRET]"), "{stdout_s}");
    assert!(
        !stdout_s.contains(secret),
        "secret leaked in stdout:\n{stdout_s}"
    );
    assert!(
        !stderr_s.contains(secret),
        "secret leaked in stderr:\n{stderr_s}"
    );
    // First file written (approved), second NOT written (denied).
    assert!(ws.join(format!("{secret}.txt")).exists());
    assert!(!ws.join("blocked.txt").exists());

    handle.shutdown();
    handle.wait().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn v6_cuj42_chat_sigint_turn_only_cancellation_and_protocol_v7() {
    use std::io::Write;
    use tokio::io::AsyncWriteExt;

    let tmp = Builder::new().prefix("ae42").tempdir_in("/tmp").unwrap();
    let state_dir = tmp.path().join("st");
    let socket_path = state_dir.join("aetherd.sock");

    let handle = start_daemon(DaemonConfig {
        state_dir,
        socket_path: socket_path.clone(),
        provider: ProviderConfig::Deterministic,
        ..DaemonConfig::default()
    })
    .await
    .unwrap();

    // (a) Ctrl+C cancels only the in-flight turn; chat stays alive for second prompt.
    let mut child = Command::new(env!("CARGO_BIN_EXE_aether"))
        .args(["--socket", socket_path.to_str().unwrap(), "chat", "--plain"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let child_pid = child.id();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin, "slow [[sleep_ms:5000]]").unwrap();
    stdin.flush().unwrap();

    // Wait briefly until daemon enters inferring state, then send SIGINT.
    tokio::time::sleep(Duration::from_millis(350)).await;
    let kill_st = Command::new("/usr/bin/kill")
        .args(["-INT", &child_pid.to_string()])
        .status()
        .unwrap();
    assert!(kill_st.success());

    tokio::time::sleep(Duration::from_millis(400)).await;
    writeln!(stdin, "second prompt").unwrap();
    writeln!(stdin, "/quit").unwrap();
    stdin.flush().unwrap();
    drop(stdin);

    let out = tokio::task::spawn_blocking(move || child.wait_with_output().unwrap())
        .await
        .unwrap();
    let stdout_s = String::from_utf8_lossy(&out.stdout);
    let stderr_s = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout:\n{stdout_s}\nstderr:\n{stderr_s}"
    );
    assert!(stdout_s.contains("Turn cancelled."), "{stdout_s}");
    assert!(stdout_s.contains("second prompt"), "{stdout_s}");

    // (b) Raw framed protocol version checks: 0 and 8 fail; 1..=7 succeed with v7 response.
    for ver in [0u16, 1, 6, 7, 8] {
        let mut stream = tokio::net::UnixStream::connect(&socket_path).await.unwrap();
        let req = serde_json::json!({
            "protocol_version": ver,
            "request_id": uuid::Uuid::new_v4(),
            "syscall": "Ping",
        });
        let bytes = serde_json::to_vec(&req).unwrap();
        stream
            .write_all(&(bytes.len() as u32).to_be_bytes())
            .await
            .unwrap();
        stream.write_all(&bytes).await.unwrap();
        let resp: aether_proto::ResponseEnvelope = aether_proto::read_frame(&mut stream)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp.protocol_version, 7);
        if matches!(ver, 0 | 8) {
            assert!(matches!(
                resp.result,
                aether_proto::SyscallResponse::Err(ProtocolError {
                    code: ErrorCode::UnsupportedProtocolVersion,
                    ..
                })
            ));
        } else {
            assert!(matches!(resp.result, aether_proto::SyscallResponse::Ok(_)));
        }
    }

    // Legacy v6 SpawnAgent JSON omitting approval_scopes succeeds.
    let mut stream = tokio::net::UnixStream::connect(&socket_path).await.unwrap();
    let req = serde_json::json!({
        "protocol_version": 6,
        "request_id": uuid::Uuid::new_v4(),
        "syscall": {
            "SpawnAgent": {
                "name": "legacy-v6-e2e",
                "role": "Elephant",
                "parent_id": null,
                "system_prompt": "",
                "token_budget": 1024,
                "max_context_tokens": null,
                "priority": null,
                "initial_scopes": [],
                "path_bounds": null,
                "ttl_secs": null
            }
        }
    });
    let bytes = serde_json::to_vec(&req).unwrap();
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&bytes).await.unwrap();
    let resp: aether_proto::ResponseEnvelope = aether_proto::read_frame(&mut stream)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp.protocol_version, 7);
    assert!(matches!(resp.result, aether_proto::SyscallResponse::Ok(_)));

    handle.shutdown();
    handle.wait().await.unwrap();
}
