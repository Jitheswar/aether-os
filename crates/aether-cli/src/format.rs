use aether_proto::{
    AgentInfo, CapabilityRecord, CapabilityScope, CheckpointInfo, ErrorCode, KernelEvent,
    MetricsSnapshot, PendingApprovalRecord, ProtocolError, ResponsePayload, TriggerInfo,
    TriggerKind, VcmInspectInfo, VcmPageInfo,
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
        ("checkpoints_total", "counter", m.checkpoints_total),
        ("vcm_compactions_total", "counter", m.vcm_compactions_total),
        ("approvals_pending", "gauge", m.approvals_pending),
        (
            "approvals_approved_total",
            "counter",
            m.approvals_approved_total,
        ),
        (
            "approvals_denied_total",
            "counter",
            m.approvals_denied_total,
        ),
        (
            "approvals_expired_total",
            "counter",
            m.approvals_expired_total,
        ),
        ("triggers_active", "gauge", m.triggers_active),
        ("trigger_fires_total", "counter", m.trigger_fires_total),
        ("trigger_skips_total", "counter", m.trigger_skips_total),
        (
            "trigger_auto_pauses_total",
            "counter",
            m.trigger_auto_pauses_total,
        ),
        ("secrets_stored", "gauge", m.secrets_stored),
        (
            "secret_injections_total",
            "counter",
            m.secret_injections_total,
        ),
        ("secret_denials_total", "counter", m.secret_denials_total),
        (
            "rate_limit_denials_total",
            "counter",
            m.rate_limit_denials_total,
        ),
        (
            "provider_fallbacks_total",
            "counter",
            m.provider_fallbacks_total,
        ),
        ("budget_topups_total", "counter", m.budget_topups_total),
        ("agents_pruned_total", "counter", m.agents_pruned_total),
        ("cli_spawns_total", "counter", m.cli_spawns_total),
        ("cli_failures_total", "counter", m.cli_failures_total),
        (
            "cli_output_truncations_total",
            "counter",
            m.cli_output_truncations_total,
        ),
        (
            "cli_auth_lock_wait_ms_total",
            "counter",
            m.cli_auth_lock_wait_ms_total,
        ),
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
                "AGENT_ID: {}\nNAME: {}\nROLE: {:?}\nPARENT: {}\nSTATE: {:?}\nPRIORITY: {}\nBUDGET: {}/{}\nTURN: {}\nMODEL: {}\nEFFORT: {}",
                agent.agent_id,
                agent.name,
                agent.role,
                opt_display(&agent.parent_id),
                agent.state,
                agent.priority,
                agent.token_budget_used,
                agent.token_budget_total,
                agent.current_turn,
                opt_display(&agent.model),
                opt_display(&agent.effort)
            );
            out.push_str("\n\nCAPABILITIES:\n");
            out.push_str(&format_cap_table(capabilities));
            out.push_str("\n\nVCM:\n");
            out.push_str(&format_vcm(vcm));
            out
        }
        ResponsePayload::AgentUpdated(agent) => format!(
            "AGENT_ID: {}\nNAME: {}\nROLE: {:?}\nSTATE: {:?}\nBUDGET: {}/{}\nTURN: {}\nMODEL: {}\nEFFORT: {}",
            agent.agent_id,
            agent.name,
            agent.role,
            agent.state,
            agent.token_budget_used,
            agent.token_budget_total,
            agent.current_turn,
            opt_display(&agent.model),
            opt_display(&agent.effort)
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
                format_cap_scope(cap),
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
        ResponsePayload::AuditEntries(entries) => format_audit_entries_table(entries),
        ResponsePayload::AuditQueryResult {
            entries,
            truncated,
            last_seq,
        } => {
            let mut out = format_audit_entries_table(entries);
            if *truncated {
                out.push_str(&format!(
                    "\nTRUNCATED: true\nLAST_SEQ: {}",
                    opt_display(last_seq)
                ));
            }
            out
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
        ResponsePayload::Health(h) => {
            let mut out = format!(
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
            );
            if !h.provider_circuits.is_empty() {
                let circuits = h
                    .provider_circuits
                    .iter()
                    .map(|c| {
                        format!(
                            "{}({})={}",
                            c.name,
                            c.kind,
                            if c.circuit_open { "open" } else { "ok" }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                out.push_str(&format!("\nPROVIDER_CIRCUITS: {circuits}"));
            }
            out
        }
        ResponsePayload::Metrics(m) => format!(
            "UPTIME_MS: {}\nAGENTS: {} (active: {})\nSYSCALLS_TOTAL: {} (errors: {})\nACTIVE_CONNECTIONS: {}\nACTIVE_TURNS: {}\nTURNS_COMPLETED: {} | PREEMPTED: {} | CANCELLED: {}\nTOOLS_EXECUTED: {}\nSANDBOX_DENIALS: {}\nNET_REQUESTS_TOTAL: {} (denials: {})\nDELEGATIONS_TOTAL: {}\nSWARMS_ACTIVE: {}\nSWARM_POSTS_TOTAL: {}\nPARALLEL_DELEGATIONS_TOTAL: {}\nTURN_QUEUE_DEPTH: {}\nCHECKPOINTS_TOTAL: {}\nVCM_COMPACTIONS_TOTAL: {}\nAPPROVALS_PENDING: {} | APPROVED: {} | DENIED: {} | EXPIRED: {}\nTRIGGERS_ACTIVE: {} | FIRES: {} | SKIPS: {} | AUTO_PAUSES: {}\nSECRETS_STORED: {} | INJECTIONS: {} | DENIALS: {}\nRATE_LIMIT_DENIALS_TOTAL: {}\nPROVIDER_FALLBACKS_TOTAL: {}\nBUDGET_TOPUPS_TOTAL: {}\nAGENTS_PRUNED_TOTAL: {}\nCLI_SPAWNS_TOTAL: {} | FAILURES: {} | OUTPUT_TRUNCATIONS: {} | AUTH_LOCK_WAIT_MS: {}\nINFERENCE_RETRIES_TOTAL: {}\nINFERENCE_LATENCY: count={} sum_ms={} max_ms={}\nEXEC_LATENCY: count={} sum_ms={} max_ms={}\nSTATE_DB_BYTES: {}\nAUDIT_DB_BYTES: {}\nSEMFS_DB_BYTES: {}",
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
            m.checkpoints_total,
            m.vcm_compactions_total,
            m.approvals_pending,
            m.approvals_approved_total,
            m.approvals_denied_total,
            m.approvals_expired_total,
            m.triggers_active,
            m.trigger_fires_total,
            m.trigger_skips_total,
            m.trigger_auto_pauses_total,
            m.secrets_stored,
            m.secret_injections_total,
            m.secret_denials_total,
            m.rate_limit_denials_total,
            m.provider_fallbacks_total,
            m.budget_topups_total,
            m.agents_pruned_total,
            m.cli_spawns_total,
            m.cli_failures_total,
            m.cli_output_truncations_total,
            m.cli_auth_lock_wait_ms_total,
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
        ResponsePayload::CheckpointCreated(cp) => format_checkpoint(cp),
        ResponsePayload::CheckpointList(list) => {
            let rows = list
                .iter()
                .map(|cp| {
                    vec![
                        cp.checkpoint_id.to_string(),
                        cp.label.clone(),
                        cp.cutoff_seq.to_string(),
                        cp.current_turn.to_string(),
                        cp.token_budget_used_at_cp.to_string(),
                        cp.chars_per_token_milli.to_string(),
                        cp.resident_page_count.to_string(),
                        cp.created_at_ms.to_string(),
                    ]
                })
                .collect::<Vec<_>>();
            render_table(
                &[
                    "CHECKPOINT_ID",
                    "LABEL",
                    "CUTOFF_SEQ",
                    "TURN",
                    "BUDGET_USED",
                    "CHARS_PER_TOK",
                    "PAGES",
                    "CREATED_AT_MS",
                ],
                &rows,
            )
        }
        ResponsePayload::CheckpointDeleted { checkpoint_id } => {
            format!("DELETED_CHECKPOINT: {checkpoint_id}")
        }
        ResponsePayload::AgentRewound {
            agent,
            checkpoint_id,
            deleted_pages,
            unevicted_pages,
            deleted_checkpoints,
        } => format!(
            "AGENT_ID: {}\nCHECKPOINT_ID: {}\nSTATE: {:?}\nTURN: {}\nBUDGET: {}/{}\nDELETED_PAGES: {}\nUNEVICTED_PAGES: {}\nDELETED_CHECKPOINTS: {}",
            agent.agent_id,
            checkpoint_id,
            agent.state,
            agent.current_turn,
            agent.token_budget_used,
            agent.token_budget_total,
            deleted_pages,
            unevicted_pages,
            deleted_checkpoints,
        ),
        ResponsePayload::AgentForked {
            agent,
            capabilities,
            copied_pages,
            source_agent_id,
            checkpoint_id,
        } => {
            let mut out = format!(
                "AGENT_ID: {}\nNAME: {}\nROLE: {:?}\nSTATE: {:?}\nSOURCE_AGENT_ID: {}\nCHECKPOINT_ID: {}\nCOPIED_PAGES: {}\nCAPS: {}",
                agent.agent_id,
                agent.name,
                agent.role,
                agent.state,
                source_agent_id,
                opt_display(checkpoint_id),
                copied_pages,
                capabilities.len()
            );
            if !capabilities.is_empty() {
                out.push('\n');
                out.push_str(&format_cap_table(capabilities));
            }
            out
        }
        ResponsePayload::VcmCompacted(r) => format!(
            "AGENT_ID: {}\nCOMPACTED: {}\nSUMMARY_PAGE_ID: {}\nCOVERS_UNTIL_SEQ: {}\nSOURCE_PAGES_EVICTED: {}\nSOURCE_TOKENS: {}\nSUMMARY_TOKENS: {}\nTOKENS_CHARGED: {}\nBUDGET_REMAINING: {}\nREASON: {}",
            r.agent_id,
            r.compacted,
            opt_display(&r.summary_page_id),
            opt_display(&r.summary_covers_until_seq),
            r.source_pages_evicted,
            r.source_tokens,
            r.summary_tokens,
            r.tokens_charged,
            r.budget_remaining,
            r.reason.as_deref().unwrap_or("-"),
        ),
        ResponsePayload::ApprovalList(approvals) => {
            let rows = approvals
                .iter()
                .map(|a| {
                    vec![
                        a.approval_id.to_string(),
                        a.agent_id.to_string(),
                        a.tool_name.clone(),
                        format!("{:?}", a.status),
                        truncate_chars(&a.args_sha256, 12),
                        a.expires_at_ms.to_string(),
                        single_line_truncate(&a.action_summary, 80),
                    ]
                })
                .collect::<Vec<_>>();
            render_table(
                &[
                    "APPROVAL_ID",
                    "AGENT_ID",
                    "TOOL",
                    "STATUS",
                    "ARGS_SHA",
                    "EXPIRES_AT_MS",
                    "SUMMARY",
                ],
                &rows,
            )
        }
        ResponsePayload::ApprovalDecided(a) => format_approval(a),
        ResponsePayload::TriggerCreated(t) | ResponsePayload::TriggerUpdated(t) => {
            format_trigger(t)
        }
        ResponsePayload::TriggerList(list) => {
            let rows = list
                .iter()
                .map(|t| {
                    vec![
                        t.trigger_id.to_string(),
                        t.agent_id.to_string(),
                        t.name.clone(),
                        format_trigger_kind_short(&t.kind),
                        format!("{:?}", t.state),
                        format!("{}/{}", t.fire_count, t.max_fires),
                        t.consecutive_failures.to_string(),
                        opt_display(&t.next_fire_ms),
                    ]
                })
                .collect::<Vec<_>>();
            render_table(
                &[
                    "TRIGGER_ID",
                    "AGENT_ID",
                    "NAME",
                    "KIND",
                    "STATE",
                    "FIRES",
                    "FAILURES",
                    "NEXT_FIRE_MS",
                ],
                &rows,
            )
        }
        ResponsePayload::TriggerDeleted { trigger_id } => {
            format!("DELETED_TRIGGER: {trigger_id}")
        }
        ResponsePayload::SecretStored(s) => format!(
            "NAME: {}\nSHA256_FINGERPRINT: {}\nBYTE_LEN: {}\nCREATED_AT_MS: {}\nUPDATED_AT_MS: {}",
            s.name, s.sha256_fingerprint, s.byte_len, s.created_at_ms, s.updated_at_ms
        ),
        ResponsePayload::SecretList(secrets) => {
            let rows = secrets
                .iter()
                .map(|s| {
                    vec![
                        s.name.clone(),
                        s.sha256_fingerprint.clone(),
                        s.byte_len.to_string(),
                        s.updated_at_ms.to_string(),
                    ]
                })
                .collect::<Vec<_>>();
            render_table(&["NAME", "FINGERPRINT", "BYTES", "UPDATED_AT_MS"], &rows)
        }
        ResponsePayload::SecretDeleted { name } => format!("DELETED_SECRET: {name}"),
        ResponsePayload::ProviderList(providers) => {
            let rows = providers
                .iter()
                .map(|p| {
                    let fallback = match (&p.fallback_provider, &p.fallback_model) {
                        (Some(fp), Some(fm)) => format!("{fp}:{fm}"),
                        (Some(fp), None) => fp.clone(),
                        _ => "-".to_string(),
                    };
                    let efforts: Vec<&str> = p.efforts.iter().map(|e| e.as_str()).collect();
                    vec![
                        p.name.clone(),
                        p.kind.clone(),
                        p.default_model.clone(),
                        p.models.join(","),
                        opt_display(&p.default_effort),
                        match efforts[..] {
                            [] => "-".to_string(),
                            _ => efforts.join(","),
                        },
                        p.is_default.to_string(),
                        p.circuit_open.to_string(),
                        fallback,
                        p.unverified_tool_isolation.to_string(),
                        p.last_error_class.as_deref().unwrap_or("-").to_string(),
                    ]
                })
                .collect::<Vec<_>>();
            render_table(
                &[
                    "NAME",
                    "KIND",
                    "DEFAULT_MODEL",
                    "MODELS",
                    "DEFAULT_EFFORT",
                    "EFFORTS",
                    "DEFAULT",
                    "CIRCUIT_OPEN",
                    "FALLBACK",
                    "UNVERIFIED",
                    "LAST_ERR",
                ],
                &rows,
            )
        }
        ResponsePayload::AgentBudgetToppedUp {
            agent,
            added_tokens,
            resumed,
        } => format!(
            "AGENT_ID: {}\nNAME: {}\nSTATE: {:?}\nADDED_TOKENS: {}\nBUDGET: {}/{}\nRESUMED: {}",
            agent.agent_id,
            agent.name,
            agent.state,
            added_tokens,
            agent.token_budget_used,
            agent.token_budget_total,
            resumed
        ),
        ResponsePayload::AgentsPruned(r) => {
            let mut out = format!(
                "DRY_RUN: {}\nPRUNED_COUNT: {}\nSKIPPED_COUNT: {}\nDELETED_CAPS: {}\nDELETED_PAGES: {}\nDELETED_CHECKPOINTS: {}\nDELETED_APPROVALS: {}\nDELETED_TRIGGERS: {}\nDELETED_SWARM_MEMBERS: {}",
                r.dry_run,
                r.pruned_agents.len(),
                r.skipped_agents.len(),
                r.deleted_caps,
                r.deleted_pages,
                r.deleted_checkpoints,
                r.deleted_approvals,
                r.deleted_triggers,
                r.deleted_swarm_members
            );
            if !r.skipped_agents.is_empty() {
                let rows = r
                    .skipped_agents
                    .iter()
                    .map(|s| vec![s.agent_id.to_string(), s.reason.clone()])
                    .collect::<Vec<_>>();
                out.push_str("\n\n");
                out.push_str(&render_table(&["AGENT_ID", "REASON"], &rows));
            }
            out
        }
    }
}

fn format_audit_entries_table(entries: &[aether_proto::AuditEntryView]) -> String {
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

/// Returns an actionable operator remediation hint for human-mode errors.
pub fn format_error_hint(err: &ProtocolError) -> Option<&'static str> {
    match err.code {
        ErrorCode::BudgetPreempted => {
            Some("run 'aether agent top-up <agent> --add-tokens <N> --resume-if-preempted'")
        }
        ErrorCode::CapabilityDenied
            if err
                .message
                .to_ascii_lowercase()
                .contains("unverified tool isolation") =>
        {
            Some("Goldfish agents cannot use CLI profiles with allow_unverified_tool_isolation=true; pick a verified profile")
        }
        ErrorCode::CapabilityDenied => {
            Some("grant the required capability via 'aether cap grant' or respawn with an appropriate --preset")
        }
        ErrorCode::CapabilityRevoked => {
            Some("grant a new capability via 'aether cap grant' (revoked capabilities cannot be restored)")
        }
        ErrorCode::SandboxDenied => {
            Some("verify the path does not overlap state_dir, auth_home, env files, or write-protected config paths")
        }
        ErrorCode::SandboxUnavailable => {
            Some("run 'aether doctor' to inspect host openat2, bwrap, seccomp, and cgroup v2 support")
        }
        ErrorCode::AgentNotReady => {
            Some("inspect agent state with 'aether agent inspect <agent>' (use 'agent resume' if Paused)")
        }
        ErrorCode::RateLimited => {
            Some("wait for the rate-limit window to reset or adjust --max-calls-per-minute on the capability")
        }
        ErrorCode::NotFound => {
            Some("check available IDs and names with 'aether status' or 'aether agent list'")
        }
        ErrorCode::UnsupportedProtocolVersion
        | ErrorCode::InvalidRequest
        | ErrorCode::PermissionDenied
        | ErrorCode::AttenuationViolation
        | ErrorCode::Internal => None,
    }
}

pub fn format_error(err: &ProtocolError, json: bool) -> String {
    if json {
        serde_json::to_string(err).expect("ProtocolError serialization cannot fail")
    } else if let Some(hint) = format_error_hint(err) {
        format!("error ({:?}): {}\nHint: {hint}", err.code, err.message)
    } else {
        format!("error ({:?}): {}", err.code, err.message)
    }
}

/// Formats a socket connection failure with a human-mode remediation hint while
/// keeping `--json` strictly `{"code":"Internal","message":"..."}`.
pub fn format_connect_error(msg: &str, json: bool) -> String {
    if json {
        let proto = ProtocolError {
            code: ErrorCode::Internal,
            message: msg.to_string(),
        };
        format_error(&proto, true)
    } else {
        format!(
            "connection error: {msg}\nHint: daemon is not running or socket path differs. Run 'aether daemon start' or check 'aether daemon status'."
        )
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
                opt_display(&a.model),
                opt_display(&a.effort),
            ]
        })
        .collect::<Vec<_>>();
    render_table(
        &[
            "ID", "NAME", "ROLE", "PARENT", "STATE", "BUDGET", "PRIORITY", "MODEL", "EFFORT",
        ],
        &rows,
    )
}

fn format_cap_scope(c: &CapabilityRecord) -> String {
    let mut s = format_scope_short(&c.scope);
    if c.require_approval {
        s.push_str(" [approval]");
    }
    if let Some(rpm) = c.max_calls_per_minute {
        s.push_str(&format!(" [rpm={rpm}]"));
    }
    s
}

fn format_cap_table(caps: &[CapabilityRecord]) -> String {
    let rows = caps
        .iter()
        .map(|c| {
            vec![
                c.cap_id.to_string(),
                c.owner_agent_id.to_string(),
                opt_display(&c.parent_cap_id),
                format_cap_scope(c),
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

fn format_checkpoint(cp: &CheckpointInfo) -> String {
    format!(
        "CHECKPOINT_ID: {}\nAGENT_ID: {}\nLABEL: {}\nCUTOFF_SEQ: {}\nTURN: {}\nBUDGET_USED_AT_CP: {}\nCHARS_PER_TOKEN_MILLI: {}\nRESIDENT_PAGES: {}\nCREATED_AT_MS: {}",
        cp.checkpoint_id,
        cp.agent_id,
        cp.label,
        cp.cutoff_seq,
        cp.current_turn,
        cp.token_budget_used_at_cp,
        cp.chars_per_token_milli,
        cp.resident_page_count,
        cp.created_at_ms,
    )
}

fn format_approval(a: &PendingApprovalRecord) -> String {
    format!(
        "APPROVAL_ID: {}\nAGENT_ID: {}\nCAP_ID: {}\nTOOL: {}\nSTATUS: {:?}\nTURN_GEN: {}\nARGS_SHA256: {}\nSUMMARY: {}\nNOTE: {}\nCREATED_AT_MS: {}\nEXPIRES_AT_MS: {}\nDECIDED_AT_MS: {}",
        a.approval_id,
        a.agent_id,
        a.cap_id,
        a.tool_name,
        a.status,
        a.turn_gen,
        a.args_sha256,
        single_line_truncate(&a.action_summary, 240),
        a.decision_note.as_deref().unwrap_or("-"),
        a.created_at_ms,
        a.expires_at_ms,
        opt_display(&a.decided_at_ms),
    )
}

fn format_trigger_kind_short(kind: &TriggerKind) -> String {
    match kind {
        TriggerKind::Interval { interval_ms } => format!("Interval({interval_ms}ms)"),
        TriggerKind::OneShot { delay_ms } => format!("OneShot({delay_ms}ms)"),
        TriggerKind::SwarmMention {
            swarm_id,
            mention_tag,
        } => format!("SwarmMention({swarm_id}:@{mention_tag})"),
    }
}

fn format_trigger(t: &TriggerInfo) -> String {
    format!(
        "TRIGGER_ID: {}\nAGENT_ID: {}\nNAME: {}\nKIND: {}\nSTATE: {:?}\nCOOLDOWN_MS: {}\nFIRES: {}/{}\nMAX_STEPS: {}\nCONSECUTIVE_FAILURES: {}\nLAST_FIRED_AT_MS: {}\nNEXT_FIRE_MS: {}\nLAST_SEEN_SEQ: {}\nPROMPT: {}",
        t.trigger_id,
        t.agent_id,
        t.name,
        format_trigger_kind_short(&t.kind),
        t.state,
        t.cooldown_ms,
        t.fire_count,
        t.max_fires,
        t.max_steps,
        t.consecutive_failures,
        opt_display(&t.last_fired_at_ms),
        opt_display(&t.next_fire_ms),
        t.last_seen_seq,
        single_line_truncate(&t.prompt, 200),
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
                opt_display(&p.summary_covers_until_seq),
                single_line_truncate(&p.content_preview, 60),
            ]
        })
        .collect::<Vec<_>>();
    format!(
        "{header}\n{}",
        render_table(
            &["PAGE_ID", "ZONE", "SEQ", "ROLE", "TOKENS", "EVICTED", "COVERS", "PREVIEW",],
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
            allowed_models,
        } => {
            if allowed_models.is_empty() {
                format!("Infer(max={max_tokens_per_turn})")
            } else {
                format!(
                    "Infer(max={max_tokens_per_turn}, models=[{}])",
                    allowed_models.join(",")
                )
            }
        }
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
        CapabilityScope::SecretUse {
            secret_name,
            allowed_hosts,
            header_name,
            scheme_prefix,
        } => {
            let hosts = allowed_hosts.join(",");
            let scheme = scheme_prefix.as_deref().unwrap_or("-");
            format!(
                "SecretUse(secret={secret_name}, hosts=[{hosts}], header={header_name}, scheme={scheme})"
            )
        }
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
        AgentId, AgentPruneResult, AgentRole, AgentState, ApprovalId, ApprovalStatus, AskOutcome,
        AuditCheckpointRecord, AuditEntryView, AuditVerifyResult, BackupFileEntry, BackupManifest,
        CapId, CheckpointId, DaemonStatus, Effort, ErrorCode, HealthReport, LatencyStats,
        MessageRole, PageId, ProviderHealth, ProviderProfileInfo, PruneSkippedAgent,
        SandboxCapabilities, SecretMetadata, SemFsHit, SwarmId, TriggerId, TriggerState,
        VcmCompactResult, VcmZone,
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
            model: None,
            effort: None,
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
            require_approval: false,
            max_calls_per_minute: None,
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
                summary_covers_until_seq: None,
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
                summary_covers_until_seq: None,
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
            checkpoints_total: 6,
            vcm_compactions_total: 2,
            approvals_pending: 1,
            approvals_approved_total: 9,
            approvals_denied_total: 3,
            approvals_expired_total: 1,
            triggers_active: 4,
            trigger_fires_total: 11,
            trigger_skips_total: 2,
            trigger_auto_pauses_total: 1,
            secrets_stored: 3,
            secret_injections_total: 8,
            secret_denials_total: 2,
            rate_limit_denials_total: 5,
            provider_fallbacks_total: 4,
            budget_topups_total: 6,
            agents_pruned_total: 7,
            cli_spawns_total: 12,
            cli_failures_total: 2,
            cli_output_truncations_total: 1,
            cli_auth_lock_wait_ms_total: 350,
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
            provider_circuits: vec![],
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
            ("swarms_active", "gauge", 1),
            ("swarm_posts_total", "counter", 4),
            ("parallel_delegations_total", "counter", 2),
            ("turn_queue_depth", "gauge", 0),
            ("checkpoints_total", "counter", 6),
            ("vcm_compactions_total", "counter", 2),
            ("approvals_pending", "gauge", 1),
            ("approvals_approved_total", "counter", 9),
            ("approvals_denied_total", "counter", 3),
            ("approvals_expired_total", "counter", 1),
            ("triggers_active", "gauge", 4),
            ("trigger_fires_total", "counter", 11),
            ("trigger_skips_total", "counter", 2),
            ("trigger_auto_pauses_total", "counter", 1),
            ("secrets_stored", "gauge", 3),
            ("secret_injections_total", "counter", 8),
            ("secret_denials_total", "counter", 2),
            ("rate_limit_denials_total", "counter", 5),
            ("provider_fallbacks_total", "counter", 4),
            ("budget_topups_total", "counter", 6),
            ("agents_pruned_total", "counter", 7),
            ("cli_spawns_total", "counter", 12),
            ("cli_failures_total", "counter", 2),
            ("cli_output_truncations_total", "counter", 1),
            ("cli_auth_lock_wait_ms_total", "counter", 350),
        ] {
            let expected = format!("# TYPE aether_{name} {kind}\naether_{name} {val}");
            assert!(
                prom.contains(&expected),
                "missing prometheus line: {expected}"
            );
        }
        assert_eq!(prom.lines().count(), 50 * 2);
        assert!(m_out.contains("CHECKPOINTS_TOTAL: 6"));
        assert!(m_out.contains("VCM_COMPACTIONS_TOTAL: 2"));
        assert!(m_out.contains("APPROVALS_PENDING: 1 | APPROVED: 9 | DENIED: 3 | EXPIRED: 1"));
        assert!(m_out.contains("TRIGGERS_ACTIVE: 4 | FIRES: 11 | SKIPS: 2 | AUTO_PAUSES: 1"));
        assert!(m_out.contains("SECRETS_STORED: 3 | INJECTIONS: 8 | DENIALS: 2"));
        assert!(m_out.contains("RATE_LIMIT_DENIALS_TOTAL: 5"));
        assert!(m_out.contains("PROVIDER_FALLBACKS_TOTAL: 4"));
        assert!(m_out.contains("BUDGET_TOPUPS_TOTAL: 6"));
        assert!(m_out.contains("AGENTS_PRUNED_TOTAL: 7"));
        assert!(m_out.contains(
            "CLI_SPAWNS_TOTAL: 12 | FAILURES: 2 | OUTPUT_TRUNCATIONS: 1 | AUTH_LOCK_WAIT_MS: 350"
        ));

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
            "error (CapabilityRevoked): revoked by parent\nHint: grant a new capability via 'aether cap grant' (revoked capabilities cannot be restored)"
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

        let gf_err = ProtocolError {
            code: ErrorCode::CapabilityDenied,
            message: "Goldfish agents cannot use CLI profiles with unverified tool isolation"
                .into(),
        };
        assert!(format_error(&gf_err, false).contains("Goldfish agents cannot use CLI profiles"));
    }

    #[test]
    fn formats_v3_payloads_and_approval_tag() {
        let gated_cap = CapabilityRecord {
            cap_id: CapId(Uuid::from_u128(9)),
            require_approval: true,
            ..sample_cap()
        };
        let granted = ResponsePayload::CapGranted(gated_cap.clone());
        assert!(format_response(&granted, false).contains("FsRead(/tmp/ws) [approval]"));
        let cap_list = ResponsePayload::CapList(vec![sample_cap(), gated_cap.clone()]);
        let list_out = format_response(&cap_list, false);
        assert!(list_out.contains("FsRead(/tmp/ws) [approval]"));
        assert_eq!(list_out.matches("[approval]").count(), 1);

        let cp = CheckpointInfo {
            checkpoint_id: CheckpointId(Uuid::from_u128(10)),
            agent_id: AgentId(Uuid::nil()),
            label: "before-compact".into(),
            cutoff_seq: 10,
            current_turn: 3,
            token_budget_used_at_cp: 200,
            chars_per_token_milli: 3200,
            resident_page_count: 11,
            created_at_ms: 5000,
        };
        assert!(
            format_response(&ResponsePayload::CheckpointCreated(cp.clone()), false)
                .contains("LABEL: before-compact")
        );
        let cp_list = format_response(&ResponsePayload::CheckpointList(vec![cp.clone()]), false);
        assert!(cp_list.contains("CHECKPOINT_ID"));
        assert!(cp_list.contains("before-compact"));
        assert!(format_response(
            &ResponsePayload::CheckpointDeleted {
                checkpoint_id: cp.checkpoint_id
            },
            false
        )
        .contains("DELETED_CHECKPOINT:"));

        let rewound = format_response(
            &ResponsePayload::AgentRewound {
                agent: sample_agent(),
                checkpoint_id: cp.checkpoint_id,
                deleted_pages: 4,
                unevicted_pages: 2,
                deleted_checkpoints: 1,
            },
            false,
        );
        assert!(rewound.contains("DELETED_PAGES: 4"));
        assert!(rewound.contains("UNEVICTED_PAGES: 2"));

        let forked = format_response(
            &ResponsePayload::AgentForked {
                agent: sample_agent(),
                capabilities: vec![gated_cap],
                copied_pages: 11,
                source_agent_id: AgentId(Uuid::from_u128(1)),
                checkpoint_id: Some(cp.checkpoint_id),
            },
            false,
        );
        assert!(forked.contains("COPIED_PAGES: 11"));
        assert!(forked.contains("[approval]"));

        let compacted = format_response(
            &ResponsePayload::VcmCompacted(VcmCompactResult {
                agent_id: AgentId(Uuid::nil()),
                compacted: true,
                summary_page_id: Some(PageId(Uuid::from_u128(20))),
                summary_covers_until_seq: Some(6),
                source_pages_evicted: 3,
                source_tokens: 180,
                summary_tokens: 45,
                tokens_charged: 90,
                budget_remaining: 500,
                reason: None,
            }),
            false,
        );
        assert!(compacted.contains("COMPACTED: true"));
        assert!(compacted.contains("COVERS_UNTIL_SEQ: 6"));

        let approval = PendingApprovalRecord {
            approval_id: ApprovalId(Uuid::from_u128(30)),
            agent_id: AgentId(Uuid::nil()),
            cap_id: CapId(Uuid::nil()),
            tool_name: "fs_write".into(),
            action_summary: "fs_write path=out.txt bytes=10".into(),
            args_sha256: "abcdef0123456789".repeat(4),
            turn_gen: 2,
            status: ApprovalStatus::Approved,
            decision_note: Some("ok".into()),
            created_at_ms: 1000,
            expires_at_ms: 61000,
            decided_at_ms: Some(2000),
        };
        assert!(format_response(
            &ResponsePayload::ApprovalList(vec![approval.clone()]),
            false
        )
        .contains("fs_write path=out.txt bytes=10"));
        assert!(
            format_response(&ResponsePayload::ApprovalDecided(approval), false)
                .contains("STATUS: Approved")
        );

        let trigger = TriggerInfo {
            trigger_id: TriggerId(Uuid::from_u128(40)),
            agent_id: AgentId(Uuid::nil()),
            name: "triage".into(),
            kind: TriggerKind::SwarmMention {
                swarm_id: SwarmId(Uuid::from_u128(41)),
                mention_tag: "triage".into(),
            },
            prompt: "handle mentions".into(),
            state: TriggerState::Active,
            cooldown_ms: 1000,
            max_fires: 5,
            fire_count: 1,
            max_steps: 4,
            consecutive_failures: 0,
            last_fired_at_ms: Some(1000),
            next_fire_ms: None,
            last_seen_seq: 3,
            created_at_ms: 500,
            updated_at_ms: 1000,
        };
        assert!(
            format_response(&ResponsePayload::TriggerCreated(trigger.clone()), false)
                .contains("SwarmMention(")
        );
        assert!(
            format_response(&ResponsePayload::TriggerUpdated(trigger.clone()), false)
                .contains("STATE: Active")
        );
        assert!(
            format_response(&ResponsePayload::TriggerList(vec![trigger.clone()]), false)
                .contains("TRIGGER_ID")
        );
        assert!(format_response(
            &ResponsePayload::TriggerDeleted {
                trigger_id: trigger.trigger_id
            },
            false
        )
        .contains("DELETED_TRIGGER:"));
    }

    #[test]
    fn formats_v4_payloads_circuits_models_and_rpm() {
        let secret_meta = SecretMetadata {
            name: "api_tok".into(),
            sha256_fingerprint: "deadbeef".repeat(8),
            byte_len: 20,
            created_at_ms: 1000,
            updated_at_ms: 2000,
        };
        let stored = ResponsePayload::SecretStored(secret_meta.clone());
        let s_out = format_response(&stored, false);
        assert!(s_out.contains("NAME: api_tok"));
        assert!(s_out.contains("SHA256_FINGERPRINT:"));
        assert!(s_out.contains("BYTE_LEN: 20"));
        assert_eq!(
            serde_json::from_str::<ResponsePayload>(&format_response(&stored, true)).unwrap(),
            stored
        );

        let slist = ResponsePayload::SecretList(vec![secret_meta]);
        let sl_out = format_response(&slist, false);
        for col in ["NAME", "FINGERPRINT", "BYTES", "UPDATED_AT_MS"] {
            assert!(sl_out.lines().next().unwrap().contains(col));
        }
        assert!(sl_out.contains("api_tok"));

        let sdel = ResponsePayload::SecretDeleted {
            name: "api_tok".into(),
        };
        assert_eq!(format_response(&sdel, false), "DELETED_SECRET: api_tok");

        let providers = ResponsePayload::ProviderList(vec![
            ProviderProfileInfo {
                name: "fast".into(),
                kind: "deterministic".into(),
                default_model: "fast-1".into(),
                models: vec!["fast-1".into()],
                is_default: true,
                circuit_open: false,
                fallback_provider: None,
                fallback_model: None,
                unverified_tool_isolation: false,
                last_error_class: None,
                default_effort: None,
                efforts: vec![],
            },
            ProviderProfileInfo {
                name: "primary".into(),
                kind: "openai".into(),
                default_model: "smart-1".into(),
                models: vec!["smart-1".into(), "smart-2".into()],
                is_default: false,
                circuit_open: true,
                fallback_provider: Some("fast".into()),
                fallback_model: Some("fast-1".into()),
                unverified_tool_isolation: true,
                last_error_class: Some("quota_limited".into()),
                default_effort: Some(Effort::High),
                efforts: vec![Effort::Low, Effort::High],
            },
        ]);
        let p_out = format_response(&providers, false);
        for col in [
            "NAME",
            "KIND",
            "DEFAULT_MODEL",
            "MODELS",
            "DEFAULT_EFFORT",
            "EFFORTS",
            "DEFAULT",
            "CIRCUIT_OPEN",
            "FALLBACK",
            "UNVERIFIED",
            "LAST_ERR",
        ] {
            assert!(p_out.lines().next().unwrap().contains(col));
        }
        assert!(p_out.contains("fast:fast-1"));
        assert!(p_out.contains("smart-1,smart-2"));
        assert!(p_out.contains("low,high"));
        assert!(p_out.contains("quota_limited"));
        assert!(p_out.contains("true"));
        assert_eq!(
            serde_json::from_str::<ResponsePayload>(&format_response(&providers, true)).unwrap(),
            providers
        );

        let mut agent = sample_agent();
        agent.model = Some("smart-1".into());
        agent.effort = Some(Effort::Xhigh);
        let agents_out = format_response(&ResponsePayload::AgentList(vec![agent.clone()]), false);
        assert!(agents_out.lines().next().unwrap().contains("MODEL"));
        assert!(agents_out.contains("smart-1"));
        assert!(agents_out.lines().next().unwrap().contains("EFFORT"));
        assert!(agents_out.contains("xhigh"));

        let inspect_out = format_response(
            &ResponsePayload::AgentInspected {
                agent: agent.clone(),
                capabilities: vec![],
                vcm: sample_vcm(),
            },
            false,
        );
        assert!(inspect_out.contains("MODEL: smart-1\nEFFORT: xhigh"));

        let updated_out = format_response(&ResponsePayload::AgentUpdated(agent.clone()), false);
        assert!(updated_out.contains("MODEL: smart-1\nEFFORT: xhigh"));

        let topup = ResponsePayload::AgentBudgetToppedUp {
            agent,
            added_tokens: 500,
            resumed: true,
        };
        let t_out = format_response(&topup, false);
        assert!(t_out.contains("ADDED_TOKENS: 500"));
        assert!(t_out.contains("RESUMED: true"));
        assert_eq!(
            serde_json::from_str::<ResponsePayload>(&format_response(&topup, true)).unwrap(),
            topup
        );

        let aq = ResponsePayload::AuditQueryResult {
            entries: vec![AuditEntryView {
                seq: 3,
                timestamp_ms: 123,
                agent_id: None,
                actor_uid: 1000,
                event_type: "SecretUsed".into(),
                payload: serde_json::json!({}),
                prev_hash: "0".repeat(64),
                entry_hash: "abcdef0123456789".repeat(4),
            }],
            truncated: true,
            last_seq: Some(3),
        };
        let aq_out = format_response(&aq, false);
        assert!(aq_out.contains("SecretUsed"));
        assert!(aq_out.contains("TRUNCATED: true"));
        assert!(aq_out.contains("LAST_SEQ: 3"));
        assert_eq!(
            serde_json::from_str::<ResponsePayload>(&format_response(&aq, true)).unwrap(),
            aq
        );

        let aq_full = ResponsePayload::AuditQueryResult {
            entries: vec![],
            truncated: false,
            last_seq: None,
        };
        assert!(!format_response(&aq_full, false).contains("TRUNCATED:"));

        let pruned = ResponsePayload::AgentsPruned(AgentPruneResult {
            dry_run: true,
            pruned_agents: vec![AgentId(Uuid::nil())],
            skipped_agents: vec![PruneSkippedAgent {
                agent_id: AgentId(Uuid::from_u128(2)),
                reason: "referenced by swarm_posts.agent_id".into(),
            }],
            deleted_caps: 3,
            deleted_pages: 4,
            deleted_checkpoints: 1,
            deleted_approvals: 2,
            deleted_triggers: 1,
            deleted_swarm_members: 1,
        });
        let pr_out = format_response(&pruned, false);
        assert!(pr_out.contains("DRY_RUN: true"));
        assert!(pr_out.contains("PRUNED_COUNT: 1"));
        assert!(pr_out.contains("SKIPPED_COUNT: 1"));
        assert!(pr_out.contains("DELETED_SWARM_MEMBERS: 1"));
        assert!(pr_out.contains("referenced by swarm_posts.agent_id"));
        assert_eq!(
            serde_json::from_str::<ResponsePayload>(&format_response(&pruned, true)).unwrap(),
            pruned
        );

        let health = ResponsePayload::Health(HealthReport {
            healthy: true,
            version: "6.0.0".into(),
            uptime_ms: 99,
            state_db_ok: true,
            audit_db_ok: true,
            semfs_db_ok: true,
            clock_rollback_detected: false,
            inference_circuit_open: false,
            sandbox: SandboxCapabilities::default(),
            provider_circuits: vec![
                ProviderHealth {
                    name: "fast".into(),
                    kind: "deterministic".into(),
                    circuit_open: false,
                },
                ProviderHealth {
                    name: "primary".into(),
                    kind: "openai".into(),
                    circuit_open: true,
                },
            ],
        });
        let h_out = format_response(&health, false);
        assert!(h_out.contains("PROVIDER_CIRCUITS: fast(deterministic)=ok, primary(openai)=open"));

        let infer_cap = CapabilityRecord {
            cap_id: CapId(Uuid::from_u128(10)),
            scope: CapabilityScope::Infer {
                max_tokens_per_turn: 256,
                allowed_models: vec!["smart-1".into(), "fast-1".into()],
            },
            max_calls_per_minute: Some(15),
            ..sample_cap()
        };
        let secret_cap = CapabilityRecord {
            cap_id: CapId(Uuid::from_u128(11)),
            scope: CapabilityScope::SecretUse {
                secret_name: "api_tok".into(),
                allowed_hosts: vec!["api.example.com".into()],
                header_name: "Authorization".into(),
                scheme_prefix: Some("Bearer".into()),
            },
            require_approval: true,
            max_calls_per_minute: Some(5),
            ..sample_cap()
        };
        let cg = format_response(&ResponsePayload::CapGranted(infer_cap.clone()), false);
        assert!(cg.contains("Infer(max=256, models=[smart-1,fast-1]) [rpm=15]"));
        let cl = format_response(
            &ResponsePayload::CapList(vec![infer_cap, secret_cap]),
            false,
        );
        assert!(cl.contains(
            "SecretUse(secret=api_tok, hosts=[api.example.com], header=Authorization, scheme=Bearer) [approval] [rpm=5]"
        ));
    }
}
