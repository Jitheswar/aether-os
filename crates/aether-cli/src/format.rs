use aether_proto::{
    AgentInfo, CapabilityRecord, CapabilityScope, ProtocolError, ResponsePayload, VcmInspectInfo,
    VcmPageInfo,
};

pub fn format_response(payload: &ResponsePayload, json: bool) -> String {
    if json {
        return serde_json::to_string(payload).expect("ResponsePayload serialization cannot fail");
    }

    match payload {
        ResponsePayload::Pong(status) => format!(
            "VERSION: {}\nPID: {}\nPROVIDER: {}\nUPTIME_MS: {}\nAGENTS: {}",
            status.version, status.pid, status.provider, status.uptime_ms, status.agent_count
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
            let mut out = format!(
                "CAP_ID: {}\nOWNER: {}",
                cap.cap_id, cap.owner_agent_id
            );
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
        "MAX_CONTEXT: {}\nEFFECTIVE_LIMIT: {}\nTURN: {}\nZONE0_TOKENS: {}\nZONE1_TOKENS: {}\nZONE2_TOKENS: {}\nEVICTED_COUNT: {}",
        vcm.max_context_tokens,
        vcm.effective_limit,
        vcm.current_turn,
        vcm.zone0_tokens,
        vcm.zone1_tokens,
        vcm.zone2_tokens,
        vcm.evicted_count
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
        AgentId, AgentRole, AgentState, AskOutcome, AuditEntryView, AuditVerifyResult, CapId,
        DaemonStatus, ErrorCode, KernelEvent, MessageRole, PageId, SemFsHit, VcmZone,
    };
    use std::path::PathBuf;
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

    #[test]
    fn formats_pong_and_ack() {
        let pong = ResponsePayload::Pong(DaemonStatus {
            version: "0.1.0".into(),
            pid: 42,
            provider: "deterministic".into(),
            uptime_ms: 1234,
            agent_count: 3,
        });
        let text = format_response(&pong, false);
        assert!(text.contains("VERSION: 0.1.0"));
        assert!(text.contains("PID: 42"));
        assert!(text.contains("PROVIDER: deterministic"));
        assert!(text.contains("UPTIME_MS: 1234"));
        assert!(text.contains("AGENTS: 3"));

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

        let caps = ResponsePayload::CapList(vec![sample_cap()]);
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

        let events = ResponsePayload::Events {
            events: vec![KernelEvent {
                seq: 5,
                timestamp_ms: 100,
                kind: "AgentSpawned".into(),
                agent_id: Some(AgentId(Uuid::nil())),
                detail: serde_json::json!({"name": "alpha"}),
            }],
            dropped_before_seq: Some(2),
        };
        let eo = format_response(&events, false);
        assert!(eo.contains("DROPPED_BEFORE_SEQ: 2"));
        for col in ["SEQ", "TIMESTAMP_MS", "KIND", "AGENT_ID", "DETAIL"] {
            assert!(eo.contains(col));
        }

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
    fn formats_error_human_and_json() {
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
    }
}
