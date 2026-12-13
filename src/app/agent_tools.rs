//! AI-native workflow helpers: agent pane detection, Send-to-Agent routing with Secret Shield,
//! quick config snippets, and the in-memory Agent Activity Audit Log.

use std::time::{SystemTime, UNIX_EPOCH};

use gpui::Context;

use crate::i18n::Language;
use crate::llm::format_for_llm;
use crate::pane::PaneId;
use crate::pty::PtySession;

use super::EddaApp;

const MAX_AUDIT_ENTRIES: usize = 50;

const KNOWN_AGENTS: &[&str] = &[
    "claude",
    "codex",
    "opencode",
    "aider",
    "goose",
    "gemini",
    "copilot",
    "cursor-agent",
    "antigravity",
    "agy",
    "hermes",
    "amp",
];

/// Unambiguous TUI banner/footer signatures for agents running inside SSH, Docker, or WSL
/// where the local OS process tree only sees `ssh` / `docker` / `wsl.exe`.
const SCREEN_AGENT_SIGNATURES: &[(&str, &str)] = &[
    ("antigravity cli", "antigravity"),
    ("claude code", "claude"),
    ("openai codex", "codex"),
    ("gemini cli", "gemini"),
    ("opencode", "opencode"),
    ("aider v", "aider"),
    ("cursor agent", "cursor-agent"),
    ("github copilot cli", "copilot"),
    ("goose session", "goose"),
];

fn detect_agent_from_text(plain: &str) -> Option<&'static str> {
    if plain.trim().is_empty() {
        return None;
    }
    let lower = plain.to_ascii_lowercase();
    SCREEN_AGENT_SIGNATURES
        .iter()
        .find(|(sig, _)| lower.contains(sig))
        .map(|&(_, agent)| agent)
}

fn detect_agent_from_lines(lines: &[crate::pty::TermLine]) -> Option<&'static str> {
    lines.iter().find_map(|line| detect_agent_from_text(&line.plain_text()))
}

#[derive(Debug, Clone)]
pub struct AgentAuditEntry {
    pub time: String,
    pub actor: String,
    pub op: &'static str,
    pub detail: String,
}

fn format_utc_hms() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        % 86_400;
    let h = secs / 3_600;
    let m = (secs % 3_600) / 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

fn contains_word(haystack: &str, needle: &str) -> bool {
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(needle) {
        let idx = start + rel;
        let end = idx + needle.len();
        let left_ok = haystack[..idx].chars().next_back().is_none_or(|c| !c.is_alphanumeric());
        let right_ok = haystack[end..].chars().next().is_none_or(|c| !c.is_alphanumeric());
        if left_ok && right_ok {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn looks_like_agent_label(raw: &str) -> Option<&'static str> {
    let lower = raw.to_ascii_lowercase();
    KNOWN_AGENTS
        .iter()
        .copied()
        .find(|&agent| contains_word(&lower, agent))
}

impl EddaApp {
    /// Records an agent IPC / MCP action in the bounded in-memory audit log (newest first).
    pub(super) fn record_agent_audit(
        &mut self,
        peer_pid: Option<u32>,
        op: &'static str,
        detail: String,
    ) {
        let actor = peer_pid
            .and_then(crate::control::resolve_peer_name)
            .or_else(|| peer_pid.map(|p| format!("pid:{p}")))
            .unwrap_or_else(|| "agent".to_owned());
        self.agent_audit_log.push_front(AgentAuditEntry {
            time: format_utc_hms(),
            actor,
            op,
            detail,
        });
        while self.agent_audit_log.len() > MAX_AUDIT_ENTRIES {
            self.agent_audit_log.pop_back();
        }
    }

    /// Detects open panes (excluding `exclude`) running an AI coding agent using a 4-layer
    /// architecture: (1) native `tieline` ownership, (2) full OS descendant process tree via
    /// `sysinfo` (depth 6, Linux/macOS/Windows), (3) visible screen TUI fingerprinting (works
    /// over SSH/Docker/WSL), and (4) custom tab / OSC terminal title fallback.
    pub fn detect_agent_panes(&self, exclude: PaneId) -> Vec<(PaneId, String)> {
        let tree = crate::platform::ProcessTreeSnapshot::capture();
        let mut out = Vec::new();
        for tab in &self.tabs {
            let mut leaves = Vec::new();
            tab.root.for_each_leaf(&mut |id| leaves.push(id));
            for pid in leaves {
                if pid == exclude {
                    continue;
                }
                let Some(session) = self.panes.get(&pid) else {
                    continue;
                };
                // Layer 1: native tieline / MCP owner
                if let Some((_, owner)) = self.pane_owners.get(&pid) {
                    out.push((pid, format!("{owner} (#{})", pid.0)));
                    continue;
                }
                // Layer 2: full descendant process tree (name + cmdline via sysinfo)
                if let Some(shell_pid) = session.shell_pid()
                    && let Some(agent) = tree
                        .descendant_commands(shell_pid)
                        .into_iter()
                        .find_map(looks_like_agent_label)
                {
                    out.push((pid, format!("{agent} (#{})", pid.0)));
                    continue;
                }
                // Layer 3: visible screen TUI signature (SSH / Docker / WSL)
                if let Some(snap) = self.snapshots.get(&pid)
                    && let Some(agent) = detect_agent_from_lines(&snap.lines)
                {
                    out.push((pid, format!("{agent} (#{})", pid.0)));
                    continue;
                }
                // Layer 4: custom tab title or OSC window title fallback
                if let Some(title) = tab.custom_title.as_deref()
                    && let Some(agent) = looks_like_agent_label(title)
                {
                    out.push((pid, format!("{agent} (#{})", pid.0)));
                    continue;
                }
                if let Some(snap) = self.snapshots.get(&pid)
                    && let Some(agent) = looks_like_agent_label(&snap.title)
                {
                    out.push((pid, format!("{agent} (#{})", pid.0)));
                }
            }
        }
        out
    }

    /// Sends the active selection (or last command + output block) of `source_pane` formatted as
    /// Markdown with Secret Shield redaction straight into `target_pane`.
    pub fn send_context_to_agent_pane(
        &mut self,
        source_pane: PaneId,
        target_pane: PaneId,
        target_label: &str,
        cx: &mut Context<Self>,
    ) {
        let raw = if let Some(sel) = self.selected_text()
            && self.selection.is_some_and(|s| s.pane_id == source_pane)
        {
            self.selection = None;
            sel
        } else if let Some(session) = self.panes.get(&source_pane) {
            session.capture_last_command_block()
        } else {
            return;
        };

        if raw.trim().is_empty() {
            let msg = match self.language {
                Language::En => "Nothing to send to agent",
                Language::Es => "Nada que enviar al agente",
            };
            self.show_toast(msg.to_owned(), cx);
            return;
        }

        let cwd = self.panes.get(&source_pane).and_then(PtySession::current_cwd);
        let line_count = raw.lines().count();
        let (md, redacted) = format_for_llm(cwd.as_deref(), &raw);

        if let Some(target_session) = self.panes.get(&target_pane) {
            target_session.write_paste(&md);
            self.record_agent_audit(
                None,
                "route",
                format!("#{} → {target_label} ({line_count}L)", source_pane.0),
            );
            let msg = match self.language {
                Language::En if redacted > 0 => {
                    format!("Sent to {target_label} · {line_count} lines · {redacted} secrets redacted")
                }
                Language::En => format!("Sent to {target_label} · {line_count} lines"),
                Language::Es if redacted > 0 => {
                    format!("Enviado a {target_label} · {line_count} líneas · {redacted} secretos redactados")
                }
                Language::Es => format!("Enviado a {target_label} · {line_count} líneas"),
            };
            self.show_toast(msg, cx);
        }
    }

    /// Sends active pane context to the first detected AI agent pane (for Command Palette).
    pub fn send_active_to_first_agent(&mut self, cx: &mut Context<Self>) {
        let Some(src) = self.active_pane_id() else {
            return;
        };
        let agents = self.detect_agent_panes(src);
        if let Some((target_id, label)) = agents.first() {
            self.send_context_to_agent_pane(src, *target_id, label, cx);
        } else {
            let msg = match self.language {
                Language::En => "No AI agent pane detected",
                Language::Es => "No se detectó ningún panel con agente IA",
            };
            self.show_toast(msg.to_owned(), cx);
        }
    }

    /// Pastes (and optionally executes) a configured `[[snippets]]` entry in the active pane
    /// (respecting Broadcast mode).
    pub fn run_snippet(&mut self, idx: usize, cx: &mut Context<Self>) {
        let Some(snippet) = self.config.snippets.get(idx).cloned() else {
            return;
        };
        if snippet.text.is_empty() {
            return;
        }
        self.write_paste_to_active_targets(&snippet.text);
        if snippet.run {
            self.write_to_active_targets(b"\r");
        }
        cx.notify();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_known_agent_names_case_insensitively() {
        assert_eq!(looks_like_agent_label("Claude Code"), Some("claude"));
        assert_eq!(looks_like_agent_label("opencode · edda"), Some("opencode"));
        assert_eq!(looks_like_agent_label("aider --model sonnet"), Some("aider"));
        assert_eq!(looks_like_agent_label("/usr/local/bin/agy"), Some("agy"));
        assert_eq!(looks_like_agent_label("Antigravity CLI 1.5"), Some("antigravity"));
        assert_eq!(looks_like_agent_label("node /usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"), Some("claude"));
        assert_eq!(looks_like_agent_label("strategy"), None);
        assert_eq!(looks_like_agent_label("example"), None);
        assert_eq!(looks_like_agent_label("zsh"), None);
    }

    #[test]
    fn detects_agent_from_screen_tui_banner() {
        assert_eq!(detect_agent_from_text("  Antigravity CLI 1.5.30  "), Some("antigravity"));
        assert_eq!(detect_agent_from_text("Claude Code v1.0"), Some("claude"));
        assert_eq!(detect_agent_from_text("ls -la /tmp"), None);
    }
}
