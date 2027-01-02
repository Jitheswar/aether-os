//! Single-glance operator status dashboard (`aether status [--json]`).

use std::path::Path;

use aether_proto::{
    AgentInfo, AgentState, ApprovalStatus, DaemonStatus, HealthReport, PendingApprovalRecord,
    ProviderProfileInfo, ResponsePayload, SwarmInfo, SyscallRequest, TriggerInfo,
};
use serde_json::json;

use crate::{send_request, CliError};

/// Renders a 12-character ASCII token-budget progress bar: `[#####-------] 42% 42k/100k`.
pub fn format_budget_bar(used: u64, total: u64) -> String {
    let pct = used
        .saturating_mul(100)
        .checked_div(total)
        .unwrap_or(0)
        .min(100);
    let filled = ((pct as usize) * 12 + 50) / 100;
    let filled = filled.min(12);
    let mut bar = String::with_capacity(14);
    bar.push('[');
    for i in 0..12 {
        bar.push(if i < filled { '#' } else { '-' });
    }
    bar.push(']');
    format!(
        "{bar} {pct:>3}% {}/{}",
        compact_tokens(used),
        compact_tokens(total)
    )
}

fn compact_tokens(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{}M", n / 1_000_000)
    } else if n >= 1_000 {
        format!("{}k", n / 1_000)
    } else {
        n.to_string()
    }
}

fn short_id(id: impl std::fmt::Display) -> String {
    let s = id.to_string();
    s.chars().take(8).collect()
}

/// Formats the human-mode 5-section dashboard.
#[allow(clippy::too_many_arguments)]
pub fn format_status_human(
    status: &DaemonStatus,
    health: &HealthReport,
    providers: &[ProviderProfileInfo],
    agents: &[AgentInfo],
    approvals: &[PendingApprovalRecord],
    swarms: &[SwarmInfo],
    triggers: &[TriggerInfo],
    use_ansi: bool,
) -> String {
    let heading = |title: &str| {
        if use_ansi {
            format!("\x1b[1;36m{title}\x1b[0m\n")
        } else {
            format!("{title}\n")
        }
    };

    let mut out = String::new();
    out.push_str(&heading("DAEMON"));
    out.push_str(&format!(
        "  state=running healthy={} version={} pid={} uptime_ms={} provider={}\n\n",
        health.healthy, status.version, status.pid, status.uptime_ms, status.provider
    ));

    out.push_str(&heading("PROVIDERS"));
    if providers.is_empty() {
        out.push_str("  (none reported)\n");
    } else {
        for p in providers {
            let def = if p.is_default { "*" } else { " " };
            let circuit = if p.circuit_open { "open" } else { "ok" };
            let err = p
                .last_error_class
                .as_deref()
                .map(|c| format!(" last_error={c}"))
                .unwrap_or_default();
            out.push_str(&format!(
                " {def} {:<16} kind={:<13} model={} circuit={}{err}\n",
                p.name, p.kind, p.default_model, circuit
            ));
        }
    }
    out.push('\n');

    out.push_str(&heading("AGENTS"));
    let active: Vec<&AgentInfo> = agents
        .iter()
        .filter(|a| a.state != AgentState::Terminated)
        .collect();
    let terminated_count = agents.len().saturating_sub(active.len());
    if active.is_empty() {
        out.push_str("  (no active agents)\n");
    } else {
        for a in &active {
            let model = a.model.as_deref().unwrap_or("-");
            let effort = a.effort.map(|e| format!("/{e}")).unwrap_or_default();
            out.push_str(&format!(
                "  {}  {:<14} {:<8} {:<11} {}{:<6}  {}\n",
                short_id(a.agent_id),
                a.name,
                format!("{:?}", a.role),
                format!("{:?}", a.state),
                model,
                effort,
                format_budget_bar(a.token_budget_used, a.token_budget_total),
            ));
        }
    }
    if terminated_count > 0 {
        out.push_str(&format!(
            "  ({terminated_count} terminated agent(s) hidden; run 'aether agent prune' to clean up)\n"
        ));
    }
    out.push('\n');

    out.push_str(&heading("PENDING APPROVALS"));
    if approvals.is_empty() {
        out.push_str("  (none)\n");
    } else {
        for ap in approvals {
            out.push_str(&format!(
                "  {}  agent={} tool={} {}\n",
                short_id(ap.approval_id),
                short_id(ap.agent_id),
                ap.tool_name,
                ap.action_summary
            ));
        }
    }
    out.push('\n');

    out.push_str(&heading("SWARMS & TRIGGERS"));
    out.push_str(&format!(
        "  swarms={}  triggers={}\n",
        swarms.len(),
        triggers.len()
    ));
    out
}

/// Runs `aether status [--json]`. Returns exit code `4` when daemon is stopped.
pub async fn run_status(socket_path: &Path, json: bool) -> Result<u8, CliError> {
    let ping = match send_request(socket_path, SyscallRequest::Ping).await {
        Ok(ResponsePayload::Pong(s)) => s,
        Ok(_) => {
            return Err(CliError::Connect("unexpected response to Ping".to_string()));
        }
        Err(CliError::Connect(_)) => {
            if json {
                let doc = json!({
                    "daemon_running": false,
                    "socket_path": socket_path,
                });
                println!("{}", serde_json::to_string_pretty(&doc).unwrap());
            } else {
                println!("DAEMON: stopped (socket: {})", socket_path.display());
                println!("Hint: run 'aether daemon start' to start it.");
            }
            return Ok(4);
        }
        Err(e) => return Err(e),
    };

    let health = match send_request(socket_path, SyscallRequest::DaemonHealth).await? {
        ResponsePayload::Health(h) => h,
        _ => {
            return Err(CliError::Connect(
                "unexpected response to DaemonHealth".into(),
            ))
        }
    };
    let providers = match send_request(socket_path, SyscallRequest::ProviderList).await? {
        ResponsePayload::ProviderList(p) => p,
        _ => {
            return Err(CliError::Connect(
                "unexpected response to ProviderList".into(),
            ))
        }
    };
    let agents = match send_request(socket_path, SyscallRequest::ListAgents).await? {
        ResponsePayload::AgentList(a) => a,
        _ => {
            return Err(CliError::Connect(
                "unexpected response to ListAgents".into(),
            ))
        }
    };
    let approvals = match send_request(
        socket_path,
        SyscallRequest::ApprovalList {
            agent_id: None,
            status: Some(ApprovalStatus::Pending),
        },
    )
    .await?
    {
        ResponsePayload::ApprovalList(a) => a,
        _ => {
            return Err(CliError::Connect(
                "unexpected response to ApprovalList".into(),
            ))
        }
    };
    let swarms = match send_request(socket_path, SyscallRequest::SwarmList).await? {
        ResponsePayload::SwarmList(s) => s,
        _ => return Err(CliError::Connect("unexpected response to SwarmList".into())),
    };
    let triggers =
        match send_request(socket_path, SyscallRequest::TriggerList { agent_id: None }).await? {
            ResponsePayload::TriggerList(t) => t,
            _ => {
                return Err(CliError::Connect(
                    "unexpected response to TriggerList".into(),
                ))
            }
        };

    if json {
        let doc = json!({
            "daemon_running": true,
            "status": ping,
            "health": health,
            "providers": providers,
            "agents": agents,
            "pending_approvals": approvals,
            "swarms": swarms,
            "triggers": triggers,
        });
        println!("{}", serde_json::to_string_pretty(&doc).unwrap());
    } else {
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        let term_dumb = std::env::var("TERM").is_ok_and(|t| t == "dumb");
        let use_ansi = aether_sandbox::is_tty_stdout() && !no_color && !term_dumb;
        print!(
            "{}",
            format_status_human(
                &ping, &health, &providers, &agents, &approvals, &swarms, &triggers, use_ansi
            )
        );
    }

    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_proto::{AgentId, AgentRole, SandboxCapabilities};
    use uuid::Uuid;

    #[test]
    fn budget_bar_and_human_output_format() {
        assert_eq!(
            format_budget_bar(42_000, 100_000),
            "[#####-------]  42% 42k/100k"
        );
        assert_eq!(format_budget_bar(0, 0), "[------------]   0% 0/0");
        assert_eq!(
            format_budget_bar(200_000, 100_000),
            "[############] 100% 200k/100k"
        );

        let status = DaemonStatus {
            version: "6.0.0".into(),
            pid: 1234,
            provider: "offline".into(),
            uptime_ms: 500,
            agent_count: 1,
            sandbox: SandboxCapabilities::default(),
        };
        let health = HealthReport {
            healthy: true,
            version: "6.0.0".into(),
            uptime_ms: 500,
            state_db_ok: true,
            audit_db_ok: true,
            semfs_db_ok: true,
            clock_rollback_detected: false,
            inference_circuit_open: false,
            sandbox: SandboxCapabilities::default(),
            provider_circuits: vec![],
        };
        let agent = AgentInfo {
            agent_id: AgentId(Uuid::from_u128(0x1111_2222)),
            name: "alpha".into(),
            role: AgentRole::Elephant,
            parent_id: None,
            state: AgentState::Ready,
            priority: 100,
            token_budget_total: 100_000,
            token_budget_used: 42_000,
            max_context_tokens: 16_384,
            current_turn: 2,
            created_at_ms: 0,
            updated_at_ms: 0,
            model: Some("sonnet".into()),
            effort: None,
        };
        let out = format_status_human(&status, &health, &[], &[agent], &[], &[], &[], false);
        assert!(out.contains("DAEMON"));
        assert!(out.contains("PROVIDERS"));
        assert!(out.contains("AGENTS"));
        assert!(out.contains("PENDING APPROVALS"));
        assert!(out.contains("SWARMS & TRIGGERS"));
        assert!(out.contains("[#####-------]  42% 42k/100k"));
    }
}
