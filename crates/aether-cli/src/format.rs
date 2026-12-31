use aether_proto::{
    AgentInfo, CapabilityRecord, CapabilityScope, KernelEvent, MetricsSnapshot, ProtocolError,
    ResponsePayload, VcmInspectInfo, VcmPageInfo,
};
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorReport {
    pub openat2_available: bool,
    pub bwrap_available: bool,
    pub bwrap_version: Option<String>,
    pub seccomp_available: bool,
    pub cgroup_v2_available: bool,
    pub socket_path: PathBuf,
    pub state_dir: PathBuf,
    pub daemon_reachable: bool,
    pub daemon_healthy: Option<bool>,
    pub audit_valid: Option<bool>,
    pub ok: bool,
}

impl DoctorReport {
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::json!({
            "openat2_available": self.openat2_available,
            "bwrap_available": self.bwrap_available,
            "bwrap_version": self.bwrap_version,
            "seccomp_available": self.seccomp_available,
            "cgroup_v2_available": self.cgroup_v2_available,
            "socket_path": self.socket_path,
            "state_dir": self.state_dir,
            "daemon_reachable": self.daemon_reachable,
            "daemon_healthy": self.daemon_healthy,
            "audit_valid": self.audit_valid,
            "ok": self.ok,
        })
    }

    pub fn format(&self, json: bool) -> String {
        if json {
            return serde_json::to_string(&self.to_json_value())
                .expect("DoctorReport JSON serialization cannot fail");
        }
        format!(
            "OK: {}\nOPENAT2: {}\nBWRAP: {} (version: {})\nSECCOMP: {}\nCGROUP_V2: {}\nSTATE_DIR: {}\nSOCKET_PATH: {}\nDAEMON_REACHABLE: {}\nDAEMON_HEALTHY: {}\nAUDIT_VALID: {}",
            self.ok,
            self.openat2_available,
            self.bwrap_available,
            self.bwrap_version.as_deref().unwrap_or("-"),
            self.seccomp_available,
            self.cgroup_v2_available,
            self.state_dir.display(),
            self.socket_path.display(),
            self.daemon_reachable,
            opt_display(&self.daemon_healthy),
            opt_display(&self.audit_valid)
        )
    }
}

pub fn format_metrics_prometheus(m: &MetricsSnapshot) -> String {
    let entries: &[(&str, &str, u64)] = &[
        ("uptime_ms", "gauge", m.uptime_ms),
        ("agent_count", "gauge", m.agent_count),
        ("active_agent_count", "gauge", m.active_agent_count),
        ("syscalls_total", "counter", m.syscalls_total),
        ("syscall_errors_total", "counter", m.syscall_errors_total),
        ("active_connections", "gauge", m.active_connections),
        ("active_turns", "gauge", m.active_turns),
        ("turns_completed", "counter", m.turns_completed),
        ("turns_preempted", "counter", m.turns_preempted),
        ("turns_cancelled", "counter", m.turns_cancelled),
        ("tools_executed", "counter", m.tools_executed),
        ("sandbox_denials", "counter", m.sandbox_denials),
        ("net_requests_total", "counter", m.net_requests_total),
        ("net_denials_total", "counter", m.net_denials_total),
        ("delegations_total", "counter", m.delegations_total),
        (
            "inference_retries_total",
            "counter",
            m.inference_retries_total,
        ),
        (
            "inference_latency_count",
            "counter",
            m.inference_latency.count,
        ),
        (
            "inference_latency_sum_ms",
            "counter",
            m.inference_latency.sum_ms,
        ),
        (
            "inference_latency_max_ms",
            "gauge",
            m.inference_latency.max_ms,
        ),
        ("exec_latency_count", "counter", m.exec_latency.count),
        ("exec_latency_sum_ms", "counter", m.exec_latency.sum_ms),
        ("exec_latency_max_ms", "gauge", m.exec_latency.max_ms),
        ("state_db_bytes", "gauge", m.state_db_bytes),
        ("audit_db_bytes", "gauge", m.audit_db_bytes),
        ("semfs_db_bytes", "gauge", m.semfs_db_bytes),
        ("swarms_active", "gauge", m.swarms_active),
        ("swarm_posts_total", "counter", m.swarm_posts_total),
        (
            "parallel_delegations_total",
            "counter",
            m.parallel_delegations_total,
        ),
        ("turn_queue_depth", "gauge", m.turn_queue_depth),
    ];

    let mut lines = Vec::with_capacity(entries.len() * 2);
    for (name, kind, value) in entries {
        lines.push(format!("# TYPE aether_{name} {kind}"));
        lines.push(format!("aether_{name} {value}"));
    }
    lines.join("\n")
}

pub fn format_event_line(ev: &KernelEvent, json: bool) -> String {
    if json {
        return serde_json::to_string(ev).expect("KernelEvent serialization cannot fail");
    }
    let detail = serde_json::to_string(&ev.detail).unwrap_or_default();
    format!(
        "{} {} {} {} {}",
        ev.seq,
        ev.timestamp_ms,
        ev.kind,
        opt_display(&ev.agent_id),
        single_line_truncate(&detail, 240)
    )
}

pub fn format_response(payload: &ResponsePayload, json: bool) -> String {
    if json {
        return serde_json::to_string(payload).expect("ResponsePayload serialization cannot fail");
    }

    match payload {
        ResponsePayload::Pong(status) => format!(
            "VERSION: {}\nPID: {}\nPROVIDER: {}\nUPTIME_MS: {}\nAGENTS: {}\nSANDBOX: openat2={} bwrap={} seccomp={}(enforced={}) cgroup_v2={}(enforced={})",
            status.version,
            status.pid,
            status.provider,
            status.uptime_ms,
            status.agent_count,
            status.sandbox.openat2_available,
            status.sandbox.bwrap_available,
            status.sandbox.seccomp_available,
            status.sandbox.seccomp_enforced,
            status.sandbox.cgroup_v2_available,
            status.sandbox.cgroup_v2_enforced,
        ),
        ResponsePayload::Ack => "Daemon shutdown acknowledged".to_string(),
        ResponsePayload::AgentSpawned {
            agent,
            capabilities,
        } => {
            let mut out = format!(
                "AGENT_ID: {}\nNAME: {}\nROLE: {:?}\nSTATE: {:?}\nCAPS: {}",
                agent.agent_id,
                agent.name,
                agent.role,
                agent.state,
                capabilities.len()
            );
            if !capabilities.is_empty() {
                out.push('\n');
                out.push_str(&format_cap_table(capabilities));
            }
            out
        }
        ResponsePayload::AgentList(agents) => format_agent_table(agents),
        ResponsePayload::AgentInspected {
            agent,
            capabilities,
            vcm,
        } => {
            let mut out = format!(
                "AGENT_ID: {}\nNAME: {}\nROLE: {:?}\nPARENT: {}\nSTATE: {:?}\nPRIORITY: {}\nBUDGET: {}/{}\nTURN: {}",
                agent.agent_id,
                agent.name,
                agent.role,
                opt_display(&agent.parent_id),
                agent.state,
                agent.priority,
                agent.token_budget_used,
                agent.token_budget_total,
                agent.current_turn
            );
            out.push_str("\n\nCAPABILITIES:\n");
            out.push_str(&format_cap_table(capabilities));
            out.push_str("\n\nVCM:\n");
            out.push_str(&format_vcm(vcm));
            out
        }
        ResponsePayload::AgentUpdated(agent) => format!(
            "AGENT_ID: {}\nNAME: {}\nROLE: {:?}\nSTATE: {:?}\nBUDGET: {}/{}\nTURN: {}",
            agent.agent_id,
            agent.name,
            agent.role,
            agent.state,
            agent.token_budget_used,
            agent.token_budget_total,
            agent.current_turn
        ),
        ResponsePayload::AgentsKilled {
            terminated_agents,
            revoked_caps,
        } => {
            let agents_str = if terminated_agents.is_empty() {
                "-".to_string()
            } else {
                terminated_agents
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let caps_str = if revoked_caps.is_empty() {
                "-".to_string()
            } else {
                revoked_caps
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            format!(
                "TERMINATED_COUNT: {}\nTERMINATED_AGENTS: {}\nREVOKED_CAPS_COUNT: {}\nREVOKED_CAPS: {}",
                terminated_agents.len(),
                agents_str,
                revoked_caps.len(),
                caps_str
            )
        }
        ResponsePayload::AskResult {
            outcome,
            answer,
            steps_taken,
            tokens_used,
            budget_remaining,
        } => {
            let mut out = format!("OUTCOME: {outcome:?} (steps: {steps_taken})");
            if let Some(text) = answer {
                out.push('\n');
                out.push_str(text);
            }
            out.push_str(&format!(
                "\nTOKENS_USED: {tokens_used} | BUDGET_REMAINING: {budget_remaining}"
            ));
            out
        }
        ResponsePayload::CapGranted(cap) => {
            let mut out = format!("CAP_ID: {}\nOWNER: {}", cap.cap_id, cap.owner_agent_id);
            if let Some(parent) = cap.parent_cap_id {
                out.push_str(&format!("\nPARENT: {parent}"));
            }
            out.push_str(&format!(
                "\nSCOPE: {}\nREVOKED: {}\nEXPIRES_AT_MS: {}",
                format_scope_short(&cap.scope),
                cap.revoked,
                cap.expires_at_ms
            ));
            out
        }
        ResponsePayload::CapRevoked { revoked_ids } => {
            let ids = if revoked_ids.is_empty() {
                "-".to_string()
            } else {
                revoked_ids
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            format!("REVOKED_COUNT: {}\n{ids}", revoked_ids.len())
        }
        ResponsePayload::CapList(caps) => format_cap_table(caps),
        ResponsePayload::FsReadResult { content_utf8, .. } => content_utf8.clone(),
        ResponsePayload::FsWriteResult { bytes } => format!("WROTE {bytes} bytes"),
        ResponsePayload::ExecResult {
            exit_code,
            stdout,
            stderr,
            timed_out,
            stdout_truncated,
            stderr_truncated,
        } => {
            let mut header = format!("EXIT_CODE: {exit_code}");
            if *timed_out {
                header.push_str(" (TIMED_OUT)");
            }
            if *stdout_truncated {
                header.push_str(" [stdout truncated]");
            }
            if *stderr_truncated {
                header.push_str(" [stderr truncated]");
            }
            let mut out = header;
            if !stdout.is_empty() {
                out.push_str("\n--- stdout ---\n");
                out.push_str(stdout.trim_end_matches('\n'));
            }
            if !stderr.is_empty() {
                out.push_str("\n--- stderr ---\n");
                out.push_str(stderr.trim_end_matches('\n'));
            }
            out
        }
        ResponsePayload::SemFsIndexed {
            files_scanned,
            files_updated,
            files_skipped,
            files_removed,
        } => format!(
            "SCANNED: {files_scanned}\nUPDATED: {files_updated}\nSKIPPED: {files_skipped}\nREMOVED: {files_removed}"
        ),
        ResponsePayload::SemFsQueryResult { hits } => {
            let rows = hits
                .iter()
                .map(|h| {
                    vec![
                        format!("{:.4}", h.rrf_score),
                        h.namespace.clone(),
                        h.path.clone(),
                        h.chunk_index.to_string(),
                        single_line_truncate(&h.text, 80),
                    ]
                })
                .collect::<Vec<_>>();
            render_table(&["SCORE", "NS", "PATH", "CHUNK", "SNIPPET"], &rows)
        }
        ResponsePayload::VcmInspected(vcm) => format_vcm(vcm),
        ResponsePayload::VcmFaultedIn { page } => format!(
            "PAGE_ID: {}\nZONE: {:?}\nSEQ: {}\nROLE: {:?}\nTOKENS: {}\nLAST_ACCESSED_TURN: {}\nPREVIEW: {}",
            page.page_id,
            page.zone,
            page.seq,
            page.role,
            page.token_count,
            page.last_accessed_turn,
            single_line_truncate(&page.content_preview, 120)
        ),
        ResponsePayload::Events {
            events,
            dropped_before_seq,
        } => {
            let rows = events
                .iter()
                .map(|ev| {
                    let detail = serde_json::to_string(&ev.detail).unwrap_or_default();
                    vec![
                        ev.seq.to_string(),
                        ev.timestamp_ms.to_string(),
                        ev.kind.clone(),
                        opt_display(&ev.agent_id),
                        single_line_truncate(&detail, 80),
                    ]
                })
                .collect::<Vec<_>>();
            let mut out = String::new();
            if let Some(dropped) = dropped_before_seq {
                out.push_str(&format!("DROPPED_BEFORE_SEQ: {dropped}\n"));
            }
            out.push_str(&render_table(
                &["SEQ", "TIMESTAMP_MS", "KIND", "AGENT_ID", "DETAIL"],
                &rows,
            ));
            out
        }
        ResponsePayload::AuditEntries(entries) => {
            let rows = entries
                .iter()
                .map(|e| {
                    let prefix = truncate_chars(&e.entry_hash, 12);
                    vec![
                        e.seq.to_string(),
                        e.timestamp_ms.to_string(),
                        e.event_type.clone(),
                        opt_display(&e.agent_id),
                        e.actor_uid.to_string(),
                        prefix,
                    ]
                })
                .collect::<Vec<_>>();
            render_table(
                &[
                    "SEQ",
                    "TIMESTAMP_MS",
                    "TYPE",
                    "AGENT_ID",
                    "UID",
                    "HASH_PREFIX",
                ],
                &rows,
            )
        }
        ResponsePayload::AuditVerified(res) => format!(
            "VALID: {}\nCHECKED: {}\nFIRST_CORRUPT_SEQ: {}\nREASON: {}",
            res.valid,
            res.checked_entries,
            opt_display(&res.first_corrupt_seq),
            res.reason.as_deref().unwrap_or("-")
        ),
        ResponsePayload::HttpFetchResult {
            status,
            final_url,
            headers,
            body_utf8,
            bytes,
            truncated,
        } => {
            let mut out = format!("STATUS: {status}\nFINAL_URL: {final_url}\nBYTES: {bytes}");
            if *truncated {
                out.push_str(" [truncated]");
            }
            if !headers.is_empty() {
                out.push_str("\n--- headers ---");
                for (k, v) in headers {
                    out.push_str(&format!("\n{k}: {v}"));
                }
            }
            if !body_utf8.is_empty() {
                out.push_str("\n--- body ---\n");
                out.push_str(body_utf8.trim_end_matches('\n'));
            }
            out
        }
        ResponsePayload::DelegatedGoldfishResult {
            child_agent_id,
            outcome,
            answer,
            steps_taken,
            tokens_used,
            budget_refunded,
        } => {
            let mut out = format!(
                "CHILD_AGENT_ID: {child_agent_id}\nOUTCOME: {outcome:?} (steps: {steps_taken})"
            );
            if let Some(text) = answer {
                out.push('\n');
                out.push_str(text);
            }
            out.push_str(&format!(
                "\nTOKENS_USED: {tokens_used} | BUDGET_REFUNDED: {budget_refunded}"
            ));
            out
        }
        ResponsePayload::Health(h) => format!(
            "HEALTHY: {}\nVERSION: {}\nUPTIME_MS: {}\nSTATE_DB_OK: {}\nAUDIT_DB_OK: {}\nSEMFS_DB_OK: {}\nCLOCK_ROLLBACK_DETECTED: {}\nINFERENCE_CIRCUIT_OPEN: {}\nOPENAT2: {}\nBWRAP: {} (version: {})\nSECCOMP: {} (enforced: {})\nCGROUP_V2: {} (enforced: {})",
            h.healthy,
            h.version,
            h.uptime_ms,
            h.state_db_ok,
            h.audit_db_ok,
            h.semfs_db_ok,
            h.clock_rollback_detected,
            h.inference_circuit_open,
            h.sandbox.openat2_available,
            h.sandbox.bwrap_available,
            h.sandbox.bwrap_version.as_deref().unwrap_or("-"),
            h.sandbox.seccomp_available,
            h.sandbox.seccomp_enforced,
            h.sandbox.cgroup_v2_available,
            h.sandbox.cgroup_v2_enforced,
        ),
        ResponsePayload::Metrics(m) => format!(
            "UPTIME_MS: {}\nAGENTS: {} (active: {})\nSYSCALLS_TOTAL: {} (errors: {})\nACTIVE_CONNECTIONS: {}\nACTIVE_TURNS: {}\nTURNS_COMPLETED: {} | PREEMPTED: {} | CANCELLED: {}\nTOOLS_EXECUTED: {}\nSANDBOX_DENIALS: {}\nNET_REQUESTS_TOTAL: {} (denials: {})\nDELEGATIONS_TOTAL: {}\nSWARMS_ACTIVE: {}\nSWARM_POSTS_TOTAL: {}\nPARALLEL_DELEGATIONS_TOTAL: {}\nTURN_QUEUE_DEPTH: {}\nINFERENCE_RETRIES_TOTAL: {}\nINFERENCE_LATENCY: count={} sum_ms={} max_ms={}\nEXEC_LATENCY: count={} sum_ms={} max_ms={}\nSTATE_DB_BYTES: {}\nAUDIT_DB_BYTES: {}\nSEMFS_DB_BYTES: {}",
            m.uptime_ms,
            m.agent_count,
            m.active_agent_count,
            m.syscalls_total,
            m.syscall_errors_total,
            m.active_connections,
            m.active_turns,
            m.turns_completed,
            m.turns_preempted,
            m.turns_cancelled,
            m.tools_executed,
            m.sandbox_denials,
            m.net_requests_total,
            m.net_denials_total,
            m.delegations_total,
            m.swarms_active,
            m.swarm_posts_total,
            m.parallel_delegations_total,
            m.turn_queue_depth,
            m.inference_retries_total,
            m.inference_latency.count,
            m.inference_latency.sum_ms,
            m.inference_latency.max_ms,
            m.exec_latency.count,
            m.exec_latency.sum_ms,
            m.exec_latency.max_ms,
            m.state_db_bytes,
            m.audit_db_bytes,
            m.semfs_db_bytes,
        ),
        ResponsePayload::BackupCompleted(manifest) => {
            let rows = manifest
                .files
                .iter()
                .map(|f| vec![f.name.clone(), f.bytes.to_string(), f.sha256.clone()])
                .collect::<Vec<_>>();
            format!(
                "AETHER_VERSION: {}\nSCHEMA_VERSION: {}\nCREATED_AT_MS: {}\nTARGET_DIR: {}\n{}",
                manifest.aether_version,
                manifest.schema_version,
                manifest.created_at_ms,
                manifest.target_dir.display(),
                render_table(&["NAME", "BYTES", "SHA256"], &rows)
            )
        }
        ResponsePayload::AuditCheckpointed(cp) => format!(
            "CHECKPOINT_ID: {}\nCREATED_AT_MS: {}\nLAST_SEQ: {}\nTIP_HASH: {}\nANCHOR_ALG: {}\nANCHOR_HEX: {}",
            cp.checkpoint_id,
            cp.created_at_ms,
            cp.last_seq,
            cp.tip_hash,
            cp.anchor_alg,
            cp.anchor_hex,
        ),
        ResponsePayload::AuditExported { jsonl, .. } => jsonl.clone(),
        ResponsePayload::SwarmCreated {
            swarm,
            coordinator_cap,
        } => format!(
            "SWARM_ID: {}\nNAME: {}\nCOORDINATOR: {}\nSTATE: {:?}\nMAX_MEMBERS: {} | MAX_POSTS: {}\nCOORDINATOR_CAP: {}",
            swarm.swarm_id,
            swarm.name,
            swarm.coordinator_id,
            swarm.state,
            swarm.max_members,
            swarm.max_posts,
            coordinator_cap.cap_id
        ),
        ResponsePayload::SwarmJoined(m) => format!(
            "SWARM_ID: {}\nAGENT_ID: {}\nROLE_LABEL: {}\nACTIVE: {}",
            m.swarm_id, m.agent_id, m.role_label, m.active
        ),
        ResponsePayload::SwarmUpdated(s) => format!(
            "SWARM_ID: {}\nNAME: {}\nSTATE: {:?}\nMEMBERS: {}/{}\nPOSTS: {}/{}",
            s.swarm_id,
            s.name,
            s.state,
            s.member_count,
            s.max_members,
            s.post_count,
            s.max_posts
        ),
        ResponsePayload::SwarmPosted(p) => format!(
            "SWARM_ID: {}\nSEQ: {}\nAGENT_ID: {}\nMENTIONS: [{}]\nBODY: {}",
            p.swarm_id,
            p.seq,
            p.agent_id,
            p.mentions.join(","),
            single_line_truncate(&p.body, 200)
        ),
        ResponsePayload::SwarmPosts { posts, closed } => {
            let rows = posts
                .iter()
                .map(|p| {
                    vec![
                        p.seq.to_string(),
                        p.agent_id.to_string(),
                        p.mentions.join(","),
                        single_line_truncate(&p.body, 120),
                    ]
                })
                .collect::<Vec<_>>();
            let mut out = render_table(&["SEQ", "AGENT_ID", "MENTIONS", "BODY"], &rows);
            if *closed {
                out.push_str("\nSTATE: Closed");
            }
            out
        }
        ResponsePayload::SwarmList(list) => {
            let rows = list
                .iter()
                .map(|s| {
                    vec![
                        s.swarm_id.to_string(),
                        s.name.clone(),
                        format!("{:?}", s.state),
                        format!("{}/{}", s.member_count, s.max_members),
                        format!("{}/{}", s.post_count, s.max_posts),
                    ]
                })
                .collect::<Vec<_>>();
            render_table(&["SWARM_ID", "NAME", "STATE", "MEMBERS", "POSTS"], &rows)
        }
        ResponsePayload::SwarmInspected {
            swarm,
            members,
            recent_posts,
        } => {
            let mrows = members
                .iter()
                .map(|m| {
                    vec![
                        m.agent_id.to_string(),
                        m.role_label.clone(),
                        m.active.to_string(),
                    ]
                })
                .collect::<Vec<_>>();
            let prows = recent_posts
                .iter()
                .map(|p| {
                    vec![
                        p.seq.to_string(),
                        p.agent_id.to_string(),
                        single_line_truncate(&p.body, 100),
                    ]
                })
                .collect::<Vec<_>>();
            format!(
                "SWARM_ID: {}\nNAME: {}\nCOORDINATOR: {}\nSTATE: {:?}\nMEMBERS: {}/{}\nPOSTS: {}/{}\n\n{}\n\n{}",
                swarm.swarm_id,
                swarm.name,
                swarm.coordinator_id,
                swarm.state,
                swarm.member_count,
                swarm.max_members,
                swarm.post_count,
                swarm.max_posts,
                render_table(&["AGENT_ID", "ROLE_LABEL", "ACTIVE"], &mrows),
                render_table(&["SEQ", "AGENT_ID", "BODY"], &prows),
            )
        }
        ResponsePayload::DelegatedSwarmResult { results } => {
            let rows = results
                .iter()
                .map(|r| {
                    let status = match (&r.outcome, &r.error) {
                        (_, Some(e)) => format!("ERR: {}", single_line_truncate(e, 40)),
                        (Some(o), None) => format!("{o:?}"),
                        (None, None) => "-".to_string(),
                    };
                    vec![
                        r.task_index.to_string(),
                        r.name.clone(),
                        opt_display(&r.child_agent_id),
                        status,
                        r.tokens_used.to_string(),
                        r.budget_refunded.to_string(),
                    ]
                })
                .collect::<Vec<_>>();
            render_table(
                &["IDX", "NAME", "CHILD_ID", "STATUS", "USED", "REFUNDED"],
                &rows,
            )
        }
        ResponsePayload::BackupVerified(v) => format!(
            "VALID: {}\nAETHER_VERSION: {}\nSCHEMA_VERSION: {}\nFILES_VERIFIED: {}\nAUDIT_EVENTS: {}\nAUDIT_CHECKPOINTS: {}\nDETAIL: {}",
            v.valid,
            v.aether_version,
            v.schema_version,
            v.files_verified,
            v.audit_events_verified,
            v.audit_checkpoints_verified,
            v.detail,
        ),
    }
}

pub fn format_error(err: &ProtocolError, json: bool) -> String {
    if json {
        serde_json::to_string(err).expect("ProtocolError serialization cannot fail")
    } else {
        format!("error ({:?}): {}", err.code, err.message)
    }
}

fn format_agent_table(agents: &[AgentInfo]) -> String {
    let rows = agents
        .iter()
        .map(|a| {
            vec![
                a.agent_id.to_string(),
                a.name.clone(),
                format!("{:?}", a.role),
                opt_display(&a.parent_id),
                format!("{:?}", a.state),
                format!("{}/{}", a.token_budget_used, a.token_budget_total),
                a.priority.to_string(),
            ]
        })
        .collect::<Vec<_>>();
    render_table(
        &[
            "ID", "NAME", "ROLE", "PARENT", "STATE", "BUDGET", "PRIORITY",
        ],
        &rows,
    )
}

fn format_cap_table(caps: &[CapabilityRecord]) -> String {
    let rows = caps
        .iter()
        .map(|c| {
            vec![
                c.cap_id.to_string(),
                c.owner_agent_id.to_string(),
                opt_display(&c.parent_cap_id),
                format_scope_short(&c.scope),
                c.revoked.to_string(),
                c.expires_at_ms.to_string(),
            ]
        })
        .collect::<Vec<_>>();
    render_table(
        &[
            "CAP_ID",
            "OWNER",
            "PARENT",
            "SCOPE",
            "REVOKED",
            "EXPIRES_AT_MS",
        ],
        &rows,
    )
}

fn format_vcm(vcm: &VcmInspectInfo) -> String {
    let header = format!(
        "MAX_CONTEXT: {}\nEFFECTIVE_LIMIT: {}\nTURN: {}\nZONE0_TOKENS: {}\nZONE1_TOKENS: {}\nZONE2_TOKENS: {}\nEVICTED_COUNT: {}\nCHARS_PER_TOKEN_MILLI: {}",
        vcm.max_context_tokens,
        vcm.effective_limit,
        vcm.current_turn,
        vcm.zone0_tokens,
        vcm.zone1_tokens,
        vcm.zone2_tokens,
        vcm.evicted_count,
        vcm.chars_per_token_milli
    );
    let mut all_pages: Vec<&VcmPageInfo> =
        Vec::with_capacity(vcm.resident_pages.len() + vcm.evicted_pages.len());
    all_pages.extend(&vcm.resident_pages);
    all_pages.extend(&vcm.evicted_pages);
    let rows = all_pages
        .iter()
        .map(|p| {
            vec![
                p.page_id.to_string(),
                format!("{:?}", p.zone),
                p.seq.to_string(),
                format!("{:?}", p.role),
                p.token_count.to_string(),
                p.evicted.to_string(),
                single_line_truncate(&p.content_preview, 60),
            ]
        })
        .collect::<Vec<_>>();
    format!(
        "{header}\n{}",
        render_table(
            &["PAGE_ID", "ZONE", "SEQ", "ROLE", "TOKENS", "EVICTED", "PREVIEW"],
            &rows
        )
    )
}

fn format_scope_short(scope: &CapabilityScope) -> String {
    match scope {
        CapabilityScope::FsRead { root } => format!("FsRead({})", root.display()),
        CapabilityScope::FsWrite { root } => format!("FsWrite({})", root.display()),
        CapabilityScope::Exec {
            allowed_bins,
            workdir,
            ..
        } => {
            let bins = allowed_bins
                .iter()
                .map(|b| b.display().to_string())
                .collect::<Vec<_>>()
                .join(",");
            format!("Exec(bins=[{bins}], wd={})", workdir.display())
        }
        CapabilityScope::SemFsQuery { path_prefix } => {
            format!("SemFsQuery({})", path_prefix.display())
        }
        CapabilityScope::Infer {
            max_tokens_per_turn,
        } => format!("Infer(max={max_tokens_per_turn})"),
        CapabilityScope::Net {
            allowed_hosts,
            allowed_ports,
            allow_http,
            max_response_bytes,
            allowed_methods,
        } => {
            let hosts = allowed_hosts.join(",");
            let ports = allowed_ports
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let methods = allowed_methods
                .iter()
                .map(|m| m.as_str())
                .collect::<Vec<_>>()
                .join(",");
            format!(
                "Net(hosts=[{hosts}], ports=[{ports}], methods=[{methods}], http={allow_http}, max={max_response_bytes})"
            )
        }
        CapabilityScope::SemFsWrite { root } => format!("SemFsWrite({})", root.display()),
        CapabilityScope::Delegate {
            max_children,
            max_child_budget,
            allow_roles,
        } => {
            let roles = allow_roles
                .iter()
                .map(|r| format!("{r:?}"))
                .collect::<Vec<_>>()
                .join(",");
            format!(
                "Delegate(max_children={max_children}, max_budget={max_child_budget}, roles=[{roles}])"
            )
        }
        CapabilityScope::BoardAccess {
            swarm_id,
            can_read,
            can_post,
        } => format!("BoardAccess(swarm={swarm_id}, read={can_read}, post={can_post})"),
    }
}

fn opt_display<T: ToString>(value: &Option<T>) -> String {
    value
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_else(|| "-".to_string())
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    collected
}

fn single_line_truncate(s: &str, max_chars: usize) -> String {
    let normalized: String = s
        .chars()
        .map(|c| match c {
            '\n' | '\r' | '\t' => ' ',
            other => other,
        })
        .collect();
    let count = normalized.chars().count();
    if count <= max_chars {
        normalized
    } else if max_chars <= 3 {
        truncate_chars(&normalized, max_chars)
    } else {
        let mut out = truncate_chars(&normalized, max_chars - 3);
        out.push_str("...");
        out
    }
}

fn render_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if let Some(w) = widths.get_mut(i) {
                *w = (*w).max(cell.chars().count());
            }
        }
    }

    let mut lines = Vec::with_capacity(rows.len() + 1);
    lines.push(format_row(
        &headers.iter().map(|s| (*s).to_string()).collect::<Vec<_>>(),
        &widths,
    ));
    for row in rows {
        lines.push(format_row(row, &widths));
    }
    lines.join("\n")
}

fn format_row(cells: &[String], widths: &[usize]) -> String {
    let last = cells.len().saturating_sub(1);
    cells
        .iter()
        .enumerate()
        .map(|(i, cell)| {
            if i == last {
                cell.clone()
            } else {
                let w = widths.get(i).copied().unwrap_or(0);
                let pad = w.saturating_sub(cell.chars().count());
                format!("{cell}{}", " ".repeat(pad))
            }
        })
        .collect::<Vec<_>>()
        .join(" | ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_proto::{
        AgentId, AgentRole, AgentState, AskOutcome, AuditCheckpointRecord, AuditEntryView,
        AuditVerifyResult, BackupFileEntry, BackupManifest, CapId, DaemonStatus, ErrorCode,
        HealthReport, LatencyStats, MessageRole, PageId, SandboxCapabilities, SemFsHit, VcmZone,
    };
    use uuid::Uuid;

    fn sample_agent() -> AgentInfo {
        AgentInfo {
            agent_id: AgentId(Uuid::nil()),
            name: "alpha".into(),
            role: AgentRole::Elephant,
            parent_id: None,
            state: AgentState::Ready,
            priority: 100,
            token_budget_total: 4096,
            token_budget_used: 120,
            max_context_tokens: 8192,
            current_turn: 2,
            created_at_ms: 1000,
            updated_at_ms: 2000,
        }
    }

    fn sample_cap() -> CapabilityRecord {
        CapabilityRecord {
            cap_id: CapId(Uuid::nil()),
            owner_agent_id: AgentId(Uuid::nil()),
            parent_cap_id: None,
            scope: CapabilityScope::FsRead {
                root: PathBuf::from("/tmp/ws"),
            },
            expires_at_ms: 99999,
            revoked: false,
            created_at_ms: 1000,
        }
    }

    fn sample_vcm() -> VcmInspectInfo {
        VcmInspectInfo {
            agent_id: AgentId(Uuid::nil()),
            max_context_tokens: 256,
            effective_limit: 225,
            current_turn: 3,
            zone0_tokens: 10,
            zone1_tokens: 40,
            zone2_tokens: 0,
            evicted_count: 1,
            chars_per_token_milli: 4000,
            resident_pages: vec![VcmPageInfo {
                page_id: PageId(Uuid::nil()),
                zone: VcmZone::PinnedSystem,
                seq: 0,
                role: MessageRole::System,
                token_count: 10,
                priority: 255,
                last_accessed_turn: 0,
                evicted: false,
                content_preview: "system\nprompt".into(),
            }],
            evicted_pages: vec![VcmPageInfo {
                page_id: PageId(Uuid::from_u128(1)),
                zone: VcmZone::AppendOnlyHistory,
                seq: 1,
                role: MessageRole::User,
                token_count: 20,
                priority: 100,
                last_accessed_turn: 1,
                evicted: true,
                content_preview: "old message".into(),
            }],
        }
    }

    fn sample_metrics() -> MetricsSnapshot {
        MetricsSnapshot {
            uptime_ms: 5000,
            agent_count: 4,
            active_agent_count: 2,
            syscalls_total: 100,
            syscall_errors_total: 3,
            active_connections: 1,
            active_turns: 1,
            turns_completed: 20,
            turns_preempted: 2,
            turns_cancelled: 1,
            tools_executed: 15,
            sandbox_denials: 4,
            net_requests_total: 7,
            net_denials_total: 2,
            delegations_total: 5,
            inference_retries_total: 3,
            inference_latency: LatencyStats {
                count: 20,
                sum_ms: 4000,
                max_ms: 600,
            },
            exec_latency: LatencyStats {
                count: 8,
                sum_ms: 1200,
                max_ms: 350,
            },
            state_db_bytes: 16384,
            audit_db_bytes: 32768,
            semfs_db_bytes: 65536,
            swarms_active: 1,
            swarm_posts_total: 4,
            parallel_delegations_total: 2,
            turn_queue_depth: 0,
        }
    }

    #[test]
    fn formats_pong_and_ack() {
        let pong = ResponsePayload::Pong(DaemonStatus {
            version: "1.0.0".into(),
            pid: 42,
            provider: "deterministic".into(),
            uptime_ms: 1234,
            agent_count: 3,
            sandbox: SandboxCapabilities {
                openat2_available: true,
                bwrap_available: true,
                bwrap_version: Some("0.13.1".into()),
                seccomp_available: true,
                seccomp_enforced: true,
                cgroup_v2_available: true,
                cgroup_v2_enforced: true,
            },
        });
        let text = format_response(&pong, false);
        assert!(text.contains("VERSION: 1.0.0"));
        assert!(text.contains("PID: 42"));
        assert!(text.contains("PROVIDER: deterministic"));
        assert!(text.contains("UPTIME_MS: 1234"));
        assert!(text.contains("AGENTS: 3"));
        assert!(text.contains("seccomp=true(enforced=true)"));

        let json = format_response(&pong, true);
        let parsed: ResponsePayload = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, pong);

        assert_eq!(
            format_response(&ResponsePayload::Ack, false),
            "Daemon shutdown acknowledged"
        );
    }

    #[test]
    fn formats_agent_list_and_cap_list_tables() {
        let agents = ResponsePayload::AgentList(vec![sample_agent()]);
        let out = format_response(&agents, false);
        let header = out.lines().next().unwrap();
        assert!(header.contains("ID"));
        assert!(header.contains("NAME"));
        assert!(header.contains("ROLE"));
        assert!(header.contains("PARENT"));
        assert!(header.contains("STATE"));
        assert!(header.contains("BUDGET"));
        assert!(header.contains("PRIORITY"));
        assert!(out.contains("120/4096"));
        assert!(out.contains("Elephant"));

        let net_cap = CapabilityRecord {
            cap_id: CapId(Uuid::from_u128(2)),
            scope: CapabilityScope::Net {
                allowed_hosts: vec!["example.com".into()],
                allowed_ports: vec![443],
                allow_http: false,
                max_response_bytes: 65536,
                allowed_methods: aether_proto::default_net_allowed_methods(),
            },
            ..sample_cap()
        };
        let semfs_write_cap = CapabilityRecord {
            cap_id: CapId(Uuid::from_u128(3)),
            scope: CapabilityScope::SemFsWrite {
                root: PathBuf::from("/tmp/ws/idx"),
            },
            ..sample_cap()
        };
        let delegate_cap = CapabilityRecord {
            cap_id: CapId(Uuid::from_u128(4)),
            scope: CapabilityScope::Delegate {
                max_children: 3,
                max_child_budget: 500,
                allow_roles: vec![AgentRole::Goldfish],
            },
            ..sample_cap()
        };

        let caps =
            ResponsePayload::CapList(vec![sample_cap(), net_cap, semfs_write_cap, delegate_cap]);
        let cap_out = format_response(&caps, false);
        let cap_header = cap_out.lines().next().unwrap();
        for col in [
            "CAP_ID",
            "OWNER",
            "PARENT",
            "SCOPE",
            "REVOKED",
            "EXPIRES_AT_MS",
        ] {
            assert!(cap_header.contains(col));
        }
        assert!(cap_out.contains("FsRead(/tmp/ws)"));
        assert!(cap_out.contains(
            "Net(hosts=[example.com], ports=[443], methods=[GET,HEAD], http=false, max=65536)"
        ));
        assert!(cap_out.contains("SemFsWrite(/tmp/ws/idx)"));
        assert!(cap_out.contains("Delegate(max_children=3, max_budget=500, roles=[Goldfish])"));
    }

    #[test]
    fn formats_agent_inspect_and_lifecycle() {
        let inspect = ResponsePayload::AgentInspected {
            agent: sample_agent(),
            capabilities: vec![sample_cap()],
            vcm: sample_vcm(),
        };
        let out = format_response(&inspect, false);
        assert!(out.contains("AGENT_ID:"));
        assert!(out.contains("CAPABILITIES:"));
        assert!(out.contains("VCM:"));
        assert!(out.contains("CHARS_PER_TOKEN_MILLI: 4000"));
        assert!(out.contains("PAGE_ID"));
        assert!(out.contains("system prompt"));

        let spawned = ResponsePayload::AgentSpawned {
            agent: sample_agent(),
            capabilities: vec![sample_cap()],
        };
        assert!(format_response(&spawned, false).contains("CAPS: 1"));

        let killed = ResponsePayload::AgentsKilled {
            terminated_agents: vec![AgentId(Uuid::nil())],
            revoked_caps: vec![CapId(Uuid::nil())],
        };
        let k_out = format_response(&killed, false);
        assert!(k_out.contains("TERMINATED_COUNT: 1"));
        assert!(k_out.contains("REVOKED_CAPS_COUNT: 1"));
    }

    #[test]
    fn formats_fs_read_raw_and_exec_and_ask() {
        let raw = ResponsePayload::FsReadResult {
            content_utf8: "line1\nline2".into(),
            bytes: 11,
        };
        assert_eq!(format_response(&raw, false), "line1\nline2");

        let json_raw = format_response(&raw, true);
        let back: ResponsePayload = serde_json::from_str(&json_raw).unwrap();
        assert_eq!(back, raw);

        let write = ResponsePayload::FsWriteResult { bytes: 7 };
        assert_eq!(format_response(&write, false), "WROTE 7 bytes");

        let exec = ResponsePayload::ExecResult {
            exit_code: 2,
            stdout: "out\n".into(),
            stderr: "err\n".into(),
            timed_out: true,
            stdout_truncated: true,
            stderr_truncated: false,
        };
        let exec_out = format_response(&exec, false);
        assert!(exec_out.contains("EXIT_CODE: 2"));
        assert!(exec_out.contains("TIMED_OUT"));
        assert!(exec_out.contains("stdout truncated"));
        assert!(exec_out.contains("out"));
        assert!(exec_out.contains("err"));

        let ask = ResponsePayload::AskResult {
            outcome: AskOutcome::Completed,
            answer: Some("42".into()),
            steps_taken: 1,
            tokens_used: 55,
            budget_remaining: 45,
        };
        let ask_out = format_response(&ask, false);
        assert!(ask_out.contains("OUTCOME: Completed"));
        assert!(ask_out.contains("42"));
        assert!(ask_out.contains("TOKENS_USED: 55"));
    }

    #[test]
    fn formats_semfs_vcm_events_and_audit() {
        let semfs_idx = ResponsePayload::SemFsIndexed {
            files_scanned: 10,
            files_updated: 3,
            files_skipped: 6,
            files_removed: 1,
        };
        assert!(format_response(&semfs_idx, false).contains("SCANNED: 10"));

        let semfs_q = ResponsePayload::SemFsQueryResult {
            hits: vec![SemFsHit {
                path: "/tmp/ws/a.txt".into(),
                namespace: "fs".into(),
                chunk_index: 0,
                text: "hello\nworld".into(),
                rrf_score: 0.0328,
                fts_rank: Some(1),
                vec_rank: Some(1),
            }],
        };
        let sq = format_response(&semfs_q, false);
        for col in ["SCORE", "NS", "PATH", "CHUNK", "SNIPPET"] {
            assert!(sq.lines().next().unwrap().contains(col));
        }
        assert!(sq.contains("hello world"));

        let vcm = ResponsePayload::VcmInspected(sample_vcm());
        let vo = format_response(&vcm, false);
        for col in [
            "PAGE_ID", "ZONE", "SEQ", "ROLE", "TOKENS", "EVICTED", "PREVIEW",
        ] {
            assert!(vo.contains(col));
        }

        let faulted = ResponsePayload::VcmFaultedIn {
            page: sample_vcm().evicted_pages.remove(0),
        };
        assert!(format_response(&faulted, false).contains("LAST_ACCESSED_TURN: 1"));

        let ev = KernelEvent {
            seq: 5,
            timestamp_ms: 100,
            kind: "AgentSpawned".into(),
            agent_id: Some(AgentId(Uuid::nil())),
            detail: serde_json::json!({"name": "alpha\nbeta"}),
        };
        let events = ResponsePayload::Events {
            events: vec![ev.clone()],
            dropped_before_seq: Some(2),
        };
        let eo = format_response(&events, false);
        assert!(eo.contains("DROPPED_BEFORE_SEQ: 2"));
        for col in ["SEQ", "TIMESTAMP_MS", "KIND", "AGENT_ID", "DETAIL"] {
            assert!(eo.contains(col));
        }

        let ev_line = format_event_line(&ev, false);
        assert!(!ev_line.contains('\n'));
        assert!(ev_line.starts_with("5 100 AgentSpawned "));
        let ev_json = format_event_line(&ev, true);
        assert!(!ev_json.contains('\n'));
        assert_eq!(serde_json::from_str::<KernelEvent>(&ev_json).unwrap(), ev);

        let audit = ResponsePayload::AuditEntries(vec![AuditEntryView {
            seq: 1,
            timestamp_ms: 99,
            agent_id: None,
            actor_uid: 1000,
            event_type: "DaemonStarted".into(),
            payload: serde_json::json!({}),
            prev_hash: "0".repeat(64),
            entry_hash: "abcdef0123456789".repeat(4),
        }]);
        let ao = format_response(&audit, false);
        for col in [
            "SEQ",
            "TIMESTAMP_MS",
            "TYPE",
            "AGENT_ID",
            "UID",
            "HASH_PREFIX",
        ] {
            assert!(ao.lines().next().unwrap().contains(col));
        }
        assert!(ao.contains("abcdef012345"));

        let verify = ResponsePayload::AuditVerified(AuditVerifyResult {
            valid: false,
            checked_entries: 4,
            first_corrupt_seq: Some(3),
            reason: Some("hash mismatch".into()),
        });
        let ver_out = format_response(&verify, false);
        assert!(ver_out.contains("VALID: false"));
        assert!(ver_out.contains("FIRST_CORRUPT_SEQ: 3"));
        assert!(ver_out.contains("hash mismatch"));
    }

    #[test]
    fn formats_v1_payloads_and_prometheus() {
        let fetch = ResponsePayload::HttpFetchResult {
            status: 200,
            final_url: "https://example.com/ok".into(),
            headers: vec![("content-type".into(), "text/plain".into())],
            body_utf8: "hello\n".into(),
            bytes: 6,
            truncated: true,
        };
        let fo = format_response(&fetch, false);
        assert!(fo.contains("STATUS: 200"));
        assert!(fo.contains("FINAL_URL: https://example.com/ok"));
        assert!(fo.contains("[truncated]"));
        assert!(fo.contains("content-type: text/plain"));
        assert!(fo.contains("hello"));
        assert_eq!(
            serde_json::from_str::<ResponsePayload>(&format_response(&fetch, true)).unwrap(),
            fetch
        );

        let delegated = ResponsePayload::DelegatedGoldfishResult {
            child_agent_id: AgentId(Uuid::nil()),
            outcome: AskOutcome::Completed,
            answer: Some("summary".into()),
            steps_taken: 2,
            tokens_used: 35,
            budget_refunded: 65,
        };
        let d_out = format_response(&delegated, false);
        assert!(d_out.contains("CHILD_AGENT_ID:"));
        assert!(d_out.contains("summary"));
        assert!(d_out.contains("BUDGET_REFUNDED: 65"));
        assert_eq!(
            serde_json::from_str::<ResponsePayload>(&format_response(&delegated, true)).unwrap(),
            delegated
        );

        let health = ResponsePayload::Health(HealthReport {
            healthy: true,
            version: "1.0.0".into(),
            uptime_ms: 99,
            state_db_ok: true,
            audit_db_ok: true,
            semfs_db_ok: true,
            clock_rollback_detected: false,
            inference_circuit_open: false,
            sandbox: SandboxCapabilities {
                openat2_available: true,
                bwrap_available: true,
                bwrap_version: Some("0.13.1".into()),
                seccomp_available: true,
                seccomp_enforced: true,
                cgroup_v2_available: true,
                cgroup_v2_enforced: true,
            },
        });
        let h_out = format_response(&health, false);
        assert!(h_out.contains("HEALTHY: true"));
        assert!(h_out.contains("BWRAP: true (version: 0.13.1)"));
        assert!(h_out.contains("SECCOMP: true (enforced: true)"));
        assert!(h_out.contains("CGROUP_V2: true (enforced: true)"));
        assert_eq!(
            serde_json::from_str::<ResponsePayload>(&format_response(&health, true)).unwrap(),
            health
        );

        let m = sample_metrics();
        let metrics = ResponsePayload::Metrics(m.clone());
        let m_out = format_response(&metrics, false);
        assert!(m_out.contains("SYSCALLS_TOTAL: 100 (errors: 3)"));
        assert!(m_out.contains("INFERENCE_LATENCY: count=20 sum_ms=4000 max_ms=600"));
        assert!(m_out.contains("EXEC_LATENCY: count=8 sum_ms=1200 max_ms=350"));
        assert_eq!(
            serde_json::from_str::<ResponsePayload>(&format_response(&metrics, true)).unwrap(),
            metrics
        );

        let prom = format_metrics_prometheus(&m);
        for (name, kind, val) in [
            ("uptime_ms", "gauge", 5000),
            ("agent_count", "gauge", 4),
            ("active_agent_count", "gauge", 2),
            ("syscalls_total", "counter", 100),
            ("syscall_errors_total", "counter", 3),
            ("active_connections", "gauge", 1),
            ("active_turns", "gauge", 1),
            ("turns_completed", "counter", 20),
            ("turns_preempted", "counter", 2),
            ("turns_cancelled", "counter", 1),
            ("tools_executed", "counter", 15),
            ("sandbox_denials", "counter", 4),
            ("net_requests_total", "counter", 7),
            ("net_denials_total", "counter", 2),
            ("delegations_total", "counter", 5),
            ("inference_retries_total", "counter", 3),
            ("inference_latency_count", "counter", 20),
            ("inference_latency_sum_ms", "counter", 4000),
            ("inference_latency_max_ms", "gauge", 600),
            ("exec_latency_count", "counter", 8),
            ("exec_latency_sum_ms", "counter", 1200),
            ("exec_latency_max_ms", "gauge", 350),
            ("state_db_bytes", "gauge", 16384),
            ("audit_db_bytes", "gauge", 32768),
            ("semfs_db_bytes", "gauge", 65536),
        ] {
            let expected = format!("# TYPE aether_{name} {kind}\naether_{name} {val}");
            assert!(
                prom.contains(&expected),
                "missing prometheus line: {expected}"
            );
        }

        let backup = ResponsePayload::BackupCompleted(BackupManifest {
            aether_version: "1.0.0".into(),
            schema_version: 1,
            created_at_ms: 123,
            target_dir: PathBuf::from("/tmp/bak"),
            files: vec![BackupFileEntry {
                name: "state.db".into(),
                bytes: 4096,
                sha256: "deadbeef".into(),
            }],
        });
        let b_out = format_response(&backup, false);
        assert!(b_out.contains("TARGET_DIR: /tmp/bak"));
        assert!(b_out.contains("state.db"));
        assert!(b_out.contains("deadbeef"));

        let cp = ResponsePayload::AuditCheckpointed(AuditCheckpointRecord {
            checkpoint_id: 7,
            created_at_ms: 456,
            last_seq: 12,
            tip_hash: "abc".into(),
            anchor_alg: "hmac-sha256".into(),
            anchor_hex: "def".into(),
        });
        let c_out = format_response(&cp, false);
        assert!(c_out.contains("CHECKPOINT_ID: 7"));
        assert!(c_out.contains("ANCHOR_ALG: hmac-sha256"));

        let exported = ResponsePayload::AuditExported {
            jsonl: "{\"seq\":1}\n{\"seq\":2}\n".into(),
            count: 2,
            last_seq: Some(2),
            truncated: false,
        };
        assert_eq!(
            format_response(&exported, false),
            "{\"seq\":1}\n{\"seq\":2}\n"
        );
        assert_eq!(
            serde_json::from_str::<ResponsePayload>(&format_response(&exported, true)).unwrap(),
            exported
        );
    }

    #[test]
    fn formats_doctor_report_and_error_types() {
        let report = DoctorReport {
            openat2_available: true,
            bwrap_available: true,
            bwrap_version: Some("0.13.1".into()),
            seccomp_available: true,
            cgroup_v2_available: false,
            socket_path: PathBuf::from("/tmp/a.sock"),
            state_dir: PathBuf::from("/tmp/st"),
            daemon_reachable: true,
            daemon_healthy: Some(true),
            audit_valid: Some(true),
            ok: true,
        };
        let human = report.format(false);
        assert!(human.contains("OK: true"));
        assert!(human.contains("BWRAP: true (version: 0.13.1)"));
        assert!(human.contains("DAEMON_HEALTHY: true"));
        assert!(human.contains("AUDIT_VALID: true"));

        let val: serde_json::Value = serde_json::from_str(&report.format(true)).unwrap();
        let obj = val.as_object().unwrap();
        for key in [
            "openat2_available",
            "bwrap_available",
            "bwrap_version",
            "seccomp_available",
            "cgroup_v2_available",
            "socket_path",
            "state_dir",
            "daemon_reachable",
            "daemon_healthy",
            "audit_valid",
            "ok",
        ] {
            assert!(obj.contains_key(key), "missing key {key}");
        }
        assert_eq!(obj.len(), 11);

        let err = ProtocolError {
            code: ErrorCode::CapabilityRevoked,
            message: "revoked by parent".into(),
        };
        assert_eq!(
            format_error(&err, false),
            "error (CapabilityRevoked): revoked by parent"
        );
        let json = format_error(&err, true);
        let back: ProtocolError = serde_json::from_str(&json).unwrap();
        assert_eq!(back, err);

        let ver_err = ProtocolError {
            code: ErrorCode::UnsupportedProtocolVersion,
            message: "unsupported protocol version 99".into(),
        };
        assert_eq!(
            format_error(&ver_err, false),
            "error (UnsupportedProtocolVersion): unsupported protocol version 99"
        );
    }
}
