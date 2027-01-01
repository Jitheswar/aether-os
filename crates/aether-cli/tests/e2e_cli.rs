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
