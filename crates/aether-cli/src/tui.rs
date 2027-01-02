//! Zero-dependency ANSI / plain terminal rendering helpers for `aether chat`.

use aether_proto::{AgentInfo, KernelEvent, PendingApprovalRecord};
use aether_sandbox::{is_tty_stdin, is_tty_stdout, terminal_size};

use crate::status::format_budget_bar;

/// Rendering mode for interactive chat output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TuiMode {
    Ansi,
    Plain,
}

impl TuiMode {
    /// Detects rendering mode from flags, TTY state, `NO_COLOR`, and `TERM`.
    pub fn detect(force_plain: bool) -> Self {
        let no_color = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        let term_dumb = std::env::var("TERM").is_ok_and(|t| t == "dumb");
        Self::detect_with(
            force_plain,
            is_tty_stdin(),
            is_tty_stdout(),
            no_color,
            term_dumb,
        )
    }

    pub fn detect_with(
        force_plain: bool,
        stdin_tty: bool,
        stdout_tty: bool,
        no_color: bool,
        term_dumb: bool,
    ) -> Self {
        if force_plain || !stdin_tty || !stdout_tty || no_color || term_dumb {
            Self::Plain
        } else {
            Self::Ansi
        }
    }
}

fn short_id(id: impl std::fmt::Display) -> String {
    id.to_string().chars().take(8).collect()
}

fn divider(mode: TuiMode, ch: char) -> String {
    let width = match mode {
        TuiMode::Ansi => terminal_size()
            .map(|(c, _)| c as usize)
            .unwrap_or(72)
            .clamp(24, 120),
        TuiMode::Plain => 60,
    };
    std::iter::repeat_n(ch, width).collect()
}

/// Formats the chat session header bar showing active agent, role, model, and budget.
pub fn render_header(agent: &AgentInfo, mode: TuiMode) -> String {
    let model = agent.model.as_deref().unwrap_or("default");
    let effort = agent.effort.map(|e| format!("/{e}")).unwrap_or_default();
    let bar = format_budget_bar(agent.token_budget_used, agent.token_budget_total);
    let line = format!(
        "agent: {} ({}) [{:?}/{:?}] model={}{} {}",
        agent.name,
        short_id(agent.agent_id),
        agent.role,
        agent.state,
        model,
        effort,
        bar
    );
    match mode {
        TuiMode::Ansi => format!(
            "\x1b[1;36m{}\x1b[0m\n\x1b[1m{line}\x1b[0m\n\x1b[2m{}\x1b[0m",
            divider(mode, '-'),
            divider(mode, '-')
        ),
        TuiMode::Plain => format!("{}\n{line}\n{}", divider(mode, '-'), divider(mode, '-')),
    }
}

/// Formats a tool progress line from a `KernelEvent` if it is a supported event kind.
pub fn render_event_line(ev: &KernelEvent, mode: TuiMode) -> Option<String> {
    match ev.kind.as_str() {
        "ToolStarted" => {
            let tool = ev
                .detail
                .get("tool")
                .and_then(|v| v.as_str())
                .unwrap_or("?");
            let summary = ev
                .detail
                .get("summary")
                .and_then(|v| v.as_str())
                .unwrap_or(tool);
            let text = format!("  -> tool {tool}: {summary}");
            Some(match mode {
                TuiMode::Ansi => format!("\x1b[33m{text}\x1b[0m"),
                TuiMode::Plain => text,
            })
        }
        "ToolCompleted" => {
            let tool = ev
                .detail
                .get("tool")
                .and_then(|v| v.as_str())
                .unwrap_or("?");
            let ok = ev
                .detail
                .get("ok")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let bytes = ev.detail.get("bytes").and_then(|v| v.as_u64()).unwrap_or(0);
            let duration_ms = ev
                .detail
                .get("duration_ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let status = if ok {
                "ok".to_string()
            } else {
                let code = ev
                    .detail
                    .get("error_code")
                    .and_then(|v| v.as_str())
                    .unwrap_or("ERR");
                format!("err({code})")
            };
            let text = format!("  <- tool {tool}: {status} ({bytes} B, {duration_ms} ms)");
            Some(match mode {
                TuiMode::Ansi if ok => format!("\x1b[32m{text}\x1b[0m"),
                TuiMode::Ansi => format!("\x1b[31m{text}\x1b[0m"),
                TuiMode::Plain => text,
            })
        }
        "StepCompleted" => {
            let step = ev.detail.get("step").and_then(|v| v.as_u64());
            let text = match step {
                Some(s) => format!("  .. step {s} complete"),
                None => "  .. step complete".to_string(),
            };
            Some(match mode {
                TuiMode::Ansi => format!("\x1b[2m{text}\x1b[0m"),
                TuiMode::Plain => text,
            })
        }
        _ => None,
    }
}

/// Formats an inline HITL approval card.
pub fn render_approval_card(ap: &PendingApprovalRecord, mode: TuiMode) -> String {
    let title = format!(
        "[APPROVAL REQUIRED] id={} tool={}",
        short_id(ap.approval_id),
        ap.tool_name
    );
    let summary = format!("  summary: {}", ap.action_summary);
    let prompt = "  [a]pprove / [d]eny / [i]nspect > ";
    match mode {
        TuiMode::Ansi => format!("\x1b[1;33m{title}\x1b[0m\n{summary}\n\x1b[1m{prompt}\x1b[0m"),
        TuiMode::Plain => format!("{title}\n{summary}\n{prompt}"),
    }
}

/// Formats full approval metadata shown when the operator presses `[i]nspect`.
pub fn render_approval_detail(ap: &PendingApprovalRecord) -> String {
    format!(
        "  approval_id:   {}\n  agent_id:      {}\n  cap_id:        {}\n  tool_name:     {}\n  args_sha256:   {}\n  turn_gen:      {}\n  expires_at_ms: {}\n  status:        {:?}\n  summary:       {}\n  [a]pprove / [d]eny / [i]nspect > ",
        ap.approval_id,
        ap.agent_id,
        ap.cap_id,
        ap.tool_name,
        ap.args_sha256,
        ap.turn_gen,
        ap.expires_at_ms,
        ap.status,
        ap.action_summary
    )
}

/// Clears screen in ANSI mode or prints a separator in plain mode.
pub fn clear_screen(mode: TuiMode) -> String {
    match mode {
        TuiMode::Ansi => "\x1b[2J\x1b[H".to_string(),
        TuiMode::Plain => format!("{}\n", divider(mode, '=')),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aether_proto::{AgentId, AgentRole, AgentState, ApprovalId, ApprovalStatus, CapId};
    use serde_json::json;
    use uuid::Uuid;

    #[test]
    fn tui_mode_detection_falls_back_to_plain() {
        assert_eq!(
            TuiMode::detect_with(false, true, true, false, false),
            TuiMode::Ansi
        );
        assert_eq!(
            TuiMode::detect_with(true, true, true, false, false),
            TuiMode::Plain
        );
        assert_eq!(
            TuiMode::detect_with(false, false, true, false, false),
            TuiMode::Plain
        );
        assert_eq!(
            TuiMode::detect_with(false, true, false, false, false),
            TuiMode::Plain
        );
        assert_eq!(
            TuiMode::detect_with(false, true, true, true, false),
            TuiMode::Plain
        );
        assert_eq!(
            TuiMode::detect_with(false, true, true, false, true),
            TuiMode::Plain
        );
    }

    #[test]
    fn renders_header_events_and_approval_card() {
        let agent = AgentInfo {
            agent_id: AgentId(Uuid::from_u128(0x1111_2222)),
            name: "coder".into(),
            role: AgentRole::Elephant,
            parent_id: None,
            state: AgentState::Ready,
            priority: 100,
            token_budget_total: 200_000,
            token_budget_used: 50_000,
            max_context_tokens: 32_768,
            current_turn: 1,
            created_at_ms: 0,
            updated_at_ms: 0,
            model: Some("sonnet".into()),
            effort: None,
        };
        let hdr = render_header(&agent, TuiMode::Plain);
        assert!(hdr.contains("agent: coder"));
        assert!(hdr.contains("50k/200k"));

        let ev_start = KernelEvent {
            seq: 1,
            timestamp_ms: 0,
            kind: "ToolStarted".into(),
            agent_id: Some(agent.agent_id),
            detail: json!({"tool": "fs_write", "call_id": "c1", "summary": "fs_write a.txt (5 B)"}),
        };
        assert_eq!(
            render_event_line(&ev_start, TuiMode::Plain).as_deref(),
            Some("  -> tool fs_write: fs_write a.txt (5 B)")
        );

        let ev_done = KernelEvent {
            seq: 2,
            timestamp_ms: 1,
            kind: "ToolCompleted".into(),
            agent_id: Some(agent.agent_id),
            detail: json!({"tool": "fs_write", "call_id": "c1", "ok": true, "bytes": 5, "duration_ms": 12}),
        };
        assert_eq!(
            render_event_line(&ev_done, TuiMode::Plain).as_deref(),
            Some("  <- tool fs_write: ok (5 B, 12 ms)")
        );

        let ap = PendingApprovalRecord {
            approval_id: ApprovalId(Uuid::from_u128(0xdead_beef)),
            agent_id: agent.agent_id,
            cap_id: CapId(Uuid::from_u128(0xcafe_babe)),
            tool_name: "fs_write".into(),
            action_summary: "fs_write a.txt (5 B)".into(),
            args_sha256: "abc123".into(),
            turn_gen: 2,
            status: ApprovalStatus::Pending,
            decision_note: None,
            created_at_ms: 0,
            expires_at_ms: 9999,
            decided_at_ms: None,
        };
        let card = render_approval_card(&ap, TuiMode::Plain);
        assert!(card.contains("[APPROVAL REQUIRED]"));
        assert!(card.contains("[a]pprove / [d]eny / [i]nspect"));
        let detail = render_approval_detail(&ap);
        assert!(detail.contains("args_sha256:   abc123"));
        assert!(detail.contains("turn_gen:      2"));
    }
}
