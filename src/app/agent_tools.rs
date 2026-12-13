//! AI-native workflow helpers: agent pane detection, Send-to-Agent routing with Secret Shield,
//! quick config snippets, and the in-memory Agent Activity Audit Log.

use std::time::{SystemTime, UNIX_EPOCH};

use gpui::{Context, Window};

use crate::i18n::Language;
use crate::llm::format_for_llm;
use crate::pane::{PaneId, PaneNode, SplitAxis};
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
pub struct SendTarget {
    pub pane_id: PaneId,
    pub tab_idx: usize,
    pub agent_name: Option<String>,
    /// Primary label (agent name if detected, otherwise tab/split name).
    pub title: String,
    /// Human-readable location (e.g. `"Este tab · split der."` or `"Tab 2 · edda"`).
    pub location: String,
}

impl SendTarget {
    pub fn display_label(&self) -> String {
        if self.agent_name.is_some() {
            format!("{} · {}", self.title, self.location)
        } else {
            self.title.clone()
        }
    }
}

fn split_position_hint(node: &PaneNode, target: PaneId, lang: Language) -> Option<&'static str> {
    let PaneNode::Split { axis, first, second, .. } = node else {
        return None;
    };
    let in_first = first.contains(target);
    let in_second = second.contains(target);
    if !in_first && !in_second {
        return None;
    }
    let child = if in_first { first } else { second };
    if let Some(deeper) = split_position_hint(child, target, lang) {
        return Some(deeper);
    }
    Some(match (axis, in_first, lang) {
        (SplitAxis::Horizontal, true, Language::En) => "left split",
        (SplitAxis::Horizontal, false, Language::En) => "right split",
        (SplitAxis::Vertical, true, Language::En) => "top split",
        (SplitAxis::Vertical, false, Language::En) => "bottom split",
        (SplitAxis::Horizontal, true, Language::Es) => "split izq.",
        (SplitAxis::Horizontal, false, Language::Es) => "split der.",
        (SplitAxis::Vertical, true, Language::Es) => "split arriba",
        (SplitAxis::Vertical, false, Language::Es) => "split abajo",
    })
}

fn short_cwd_name(cwd: Option<&std::path::Path>) -> Option<String> {
    cwd?.file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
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

pub(super) fn looks_like_agent_label(raw: &str) -> Option<&'static str> {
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

    /// Lists all open target panes (excluding `exclude`) with human-readable tab/split/folder
    /// context and 4-layer AI agent detection: (1) native `tieline` ownership, (2) full OS
    /// descendant process tree via `sysinfo` (Linux/macOS/Windows), (3) visible screen TUI
    /// fingerprinting (SSH/Docker/WSL), and (4) tab/OSC title fallback.
    /// Detected agents come first (same tab first), followed by other open panes.
    pub fn list_send_targets(&self, exclude: PaneId) -> Vec<SendTarget> {
        let tree = crate::platform::ProcessTreeSnapshot::capture();
        let lang = self.language;
        let mut out = Vec::new();
        for (tab_idx, tab) in self.tabs.iter().enumerate() {
            let mut leaves = Vec::new();
            tab.root.for_each_leaf(&mut |id| leaves.push(id));
            let is_active_tab = tab_idx == self.active_tab;
            for pid in leaves {
                if pid == exclude {
                    continue;
                }
                let Some(session) = self.panes.get(&pid) else {
                    continue;
                };
                let agent_name = self
                    .pane_owners
                    .get(&pid)
                    .map(|(_, owner)| owner.clone())
                    .or_else(|| {
                        session.shell_pid().and_then(|spid| {
                            tree.descendant_commands(spid)
                                .into_iter()
                                .find_map(looks_like_agent_label)
                                .map(str::to_owned)
                        })
                    })
                    .or_else(|| {
                        self.snapshots
                            .get(&pid)
                            .and_then(|s| detect_agent_from_lines(&s.lines))
                            .map(str::to_owned)
                    })
                    .or_else(|| {
                        tab.custom_title
                            .as_deref()
                            .and_then(looks_like_agent_label)
                            .map(str::to_owned)
                    })
                    .or_else(|| {
                        self.snapshots
                            .get(&pid)
                            .and_then(|s| looks_like_agent_label(&s.title))
                            .map(str::to_owned)
                    });

                let split_hint = split_position_hint(&tab.root, pid, lang);
                let cwd = session.current_cwd();
                let folder = short_cwd_name(cwd.as_deref());
                let tab_name = tab
                    .custom_title
                    .clone()
                    .or_else(|| folder.clone())
                    .unwrap_or_else(|| format!("Tab {}", tab_idx + 1));

                let location = if is_active_tab {
                    match (split_hint, lang) {
                        (Some(pos), Language::En) => format!("This tab · {pos}"),
                        (Some(pos), Language::Es) => format!("Este tab · {pos}"),
                        (None, Language::En) => "This tab".to_owned(),
                        (None, Language::Es) => "Este tab".to_owned(),
                    }
                } else {
                    match split_hint {
                        Some(pos) => format!("Tab {} · {tab_name} ({pos})", tab_idx + 1),
                        None => format!("Tab {} · {tab_name}", tab_idx + 1),
                    }
                };

                let title = if let Some(ref ag) = agent_name {
                    ag.clone()
                } else if is_active_tab {
                    match (split_hint, folder) {
                        (Some(pos), Some(dir)) => format!("{pos} · {dir}"),
                        (Some(pos), None) => pos.to_owned(),
                        (None, Some(dir)) => dir,
                        (None, None) => tab_name,
                    }
                } else {
                    location.clone()
                };

                out.push(SendTarget {
                    pane_id: pid,
                    tab_idx,
                    agent_name,
                    title,
                    location,
                });
            }
        }
        let active = self.active_tab;
        out.sort_by_key(|t| (t.agent_name.is_none(), t.tab_idx != active, t.tab_idx));
        out
    }

    /// Sends the active selection (or last command + output block) of `source_pane` formatted as
    /// Markdown with Secret Shield redaction straight into `target_pane`, and focuses the target.
    pub fn send_context_to_pane(
        &mut self,
        source_pane: PaneId,
        target_pane: PaneId,
        target_label: &str,
        window: &mut Window,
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
                Language::En => "Nothing to send",
                Language::Es => "Nada que enviar",
            };
            self.show_toast(msg.to_owned(), cx);
            return;
        }

        let cwd = self.panes.get(&source_pane).and_then(PtySession::current_cwd);
        let line_count = raw.lines().count();
        let (md, redacted) = format_for_llm(cwd.as_deref(), &raw);

        if let Some(target_session) = self.panes.get(&target_pane) {
            target_session.write_paste(&md);
            if let Some(tab_idx) = self.tabs.iter().position(|tb| tb.root.contains(target_pane)) {
                self.active_tab = tab_idx;
                if let Some(tb) = self.tabs.get_mut(tab_idx) {
                    tb.focused_pane = target_pane;
                    tb.zoomed = false;
                }
            }
            window.focus(&self.focus, cx);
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

    /// Sends active pane context to the first detected AI agent pane (used by Command Palette).
    pub fn send_active_to_first_agent(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(src) = self.active_pane_id() else {
            return;
        };
        if let Some(tgt) = self.list_send_targets(src).into_iter().find(|t| t.agent_name.is_some()) {
            let label = tgt.display_label();
            self.send_context_to_pane(src, tgt.pane_id, &label, window, cx);
        } else {
            let msg = match self.language {
                Language::En => "No AI agent pane detected",
                Language::Es => "No se detectó ningún panel con agente IA",
            };
            self.show_toast(msg.to_owned(), cx);
        }
    }

    /// Captures per-pane `(Option<(process_or_agent_label, is_agent)>, subtree_memory_bytes)`
    /// in a single OS process-tree pass (used when opening Mission Control).
    pub fn capture_pane_telemetry(
        &self,
    ) -> std::collections::HashMap<PaneId, (Option<(String, bool)>, u64)> {
        let tree = crate::platform::ProcessTreeSnapshot::capture();
        let mut map = std::collections::HashMap::with_capacity(self.panes.len());
        for (&pid, session) in &self.panes {
            let spid = session.shell_pid();
            let mem = spid.map_or(0, |p| tree.subtree_memory_bytes(p));
            let badge = self
                .pane_owners
                .get(&pid)
                .map(|(_, owner)| (owner.clone(), true))
                .or_else(|| {
                    spid.and_then(|p| {
                        tree.descendant_commands(p)
                            .into_iter()
                            .find_map(looks_like_agent_label)
                            .map(|a| (a.to_owned(), true))
                    })
                })
                .or_else(|| {
                    self.snapshots
                        .get(&pid)
                        .and_then(|s| detect_agent_from_lines(&s.lines))
                        .map(|a| (a.to_owned(), true))
                })
                .or_else(|| {
                    spid.and_then(|p| {
                        tree.direct_child_names(p)
                            .into_iter()
                            .next()
                            .map(|n| (n.to_owned(), false))
                    })
                });
            map.insert(pid, (badge, mem));
        }
        map
    }

    /// Returns deduplicated human-readable names of active processes (preferring detected AI
    /// agent names like `agy`/`claude` over generic runtimes like `node`) for a pending close.
    pub fn active_process_names_for_pending(&self, pending: super::PendingClose) -> Vec<String> {
        let mut pane_ids = Vec::new();
        match pending {
            super::PendingClose::Pane(id) => pane_ids.push(id),
            super::PendingClose::Tab(idx) => {
                if let Some(tab) = self.tabs.get(idx) {
                    tab.root.for_each_leaf(&mut |id| pane_ids.push(id));
                }
            }
            super::PendingClose::Group(gid) => {
                for tab in self.tabs.iter().filter(|tb| tb.group_id == Some(gid)) {
                    tab.root.for_each_leaf(&mut |id| pane_ids.push(id));
                }
            }
        }
        let tree = crate::platform::ProcessTreeSnapshot::capture();
        let mut out = Vec::new();
        for pid in pane_ids {
            let Some(spid) = self.panes.get(&pid).and_then(PtySession::shell_pid) else {
                continue;
            };
            if let Some(agent) = tree
                .descendant_commands(spid)
                .into_iter()
                .find_map(looks_like_agent_label)
            {
                let s = agent.to_owned();
                if !out.contains(&s) {
                    out.push(s);
                }
                continue;
            }
            for name in tree.direct_child_names(spid) {
                let s = name.to_owned();
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        }
        out
    }

    /// Pastes (and optionally executes) a configured snippet in the active pane
    /// (respecting Broadcast mode).
    pub fn run_snippet(&mut self, snippet: &crate::config::SnippetConfig, cx: &mut Context<Self>) {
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
