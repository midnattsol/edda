//! AI-native workflow helpers: agent pane detection, Send-to-Agent routing with Secret Shield,
//! and the in-memory Agent Activity Audit Log.

use std::time::{SystemTime, UNIX_EPOCH};

use gpui::{Context, Window};

use crate::i18n::Language;
use crate::llm::format_for_llm;
use crate::pane::{PaneId, PaneNode, SplitAxis};
use crate::pty::PtySession;

use super::EddaApp;

const MAX_AUDIT_ENTRIES: usize = 50;

use edda_agents::{detect_agent_from_text, looks_like_agent_label};

pub(super) fn detect_agent_from_lines(lines: &[crate::pty::TermLine]) -> Option<&'static str> {
    lines
        .iter()
        .find_map(|line| detect_agent_from_text(&line.plain_text()))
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
    let PaneNode::Split {
        axis,
        first,
        second,
        ..
    } = node
    else {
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

pub(crate) fn resolve_caller_pane_in_tree(
    peer_pid: u32,
    tree: &crate::platform::ProcessTreeSnapshot,
    shell_pids: impl IntoIterator<Item = (PaneId, u32)>,
) -> Option<PaneId> {
    if peer_pid == 0 {
        return None;
    }
    let by_shell: std::collections::HashMap<u32, PaneId> = shell_pids
        .into_iter()
        .filter(|&(_, spid)| spid > 0)
        .map(|(pane_id, spid)| (spid, pane_id))
        .collect();
    if by_shell.is_empty() {
        return None;
    }
    tree.ancestor_pids(peer_pid, 64)
        .into_iter()
        .find_map(|pid| by_shell.get(&pid).copied())
}

impl EddaApp {
    /// Resolves which live Edda pane owns `peer_pid` by walking its parent process chain until
    /// matching an active `PtySession::shell_pid`.
    pub(crate) fn resolve_caller_pane(
        &self,
        peer_pid: Option<u32>,
        tree: &crate::platform::ProcessTreeSnapshot,
    ) -> Option<PaneId> {
        let pid = peer_pid.filter(|&p| p > 0)?;
        resolve_caller_pane_in_tree(
            pid,
            tree,
            self.panes
                .iter()
                .filter_map(|(&id, sess)| sess.shell_pid().map(|spid| (id, spid))),
        )
    }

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

    pub(crate) fn is_agent_pane(&self, id: PaneId) -> bool {
        self.tabs
            .iter()
            .find(|t| t.focused_pane == id)
            .and_then(|t| t.active_process.as_deref())
            .and_then(looks_like_agent_label)
            .is_some()
            || self
                .panes
                .get(&id)
                .and_then(|p| looks_like_agent_label(p.launch_title()))
                .is_some()
            || self.snapshots.get(&id).is_some_and(|snap| {
                looks_like_agent_label(&snap.title).is_some()
                    || detect_agent_from_lines(&snap.lines).is_some()
            })
    }

    pub(crate) fn prefer_pane_menu(&self, id: PaneId) -> bool {
        use crate::config::RightClick;
        match self.config.terminal.right_click {
            RightClick::Menu => true,
            RightClick::Application => false,
            RightClick::Auto => self.has_selection(id) || self.is_agent_pane(id),
        }
    }

    /// Single source of truth for detecting what is running in `pid`: returns
    /// `Some((label, is_agent))` using 4-layer agent detection (`tieline` owner -> `sysinfo`
    /// descendant tree -> visible screen TUI signature -> custom/OSC title) or falls back to
    /// the direct foreground child process name (`is_agent = false`).
    pub(super) fn detect_pane_process(
        &self,
        pid: PaneId,
        tab_custom_title: Option<&str>,
        tree: &crate::platform::ProcessTreeSnapshot,
    ) -> Option<(String, bool)> {
        let spid = self.panes.get(&pid).and_then(PtySession::shell_pid);
        self.pane_owners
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
                tab_custom_title
                    .and_then(looks_like_agent_label)
                    .map(|a| (a.to_owned(), true))
            })
            .or_else(|| {
                self.snapshots
                    .get(&pid)
                    .and_then(|s| looks_like_agent_label(&s.title))
                    .map(|a| (a.to_owned(), true))
            })
            .or_else(|| {
                spid.and_then(|p| {
                    tree.direct_child_names(p)
                        .into_iter()
                        .next()
                        .map(|n| (n.to_owned(), false))
                })
            })
    }

    /// Lists all open target panes (excluding `exclude`) with human-readable tab/split/folder
    /// context and 4-layer AI agent detection. Detected agents come first (same tab first).
    pub(super) fn list_send_targets(
        &self,
        exclude: PaneId,
        tree: &crate::platform::ProcessTreeSnapshot,
    ) -> Vec<SendTarget> {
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
                    .detect_pane_process(pid, tab.custom_title.as_deref(), tree)
                    .and_then(|(name, is_agent)| is_agent.then_some(name));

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
        let raw = if let Some(sel) = self.selected_text(source_pane) {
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

        let cwd = self
            .panes
            .get(&source_pane)
            .and_then(PtySession::current_cwd);
        let line_count = raw.lines().count();
        let (md, redacted) = format_for_llm(cwd.as_deref(), &raw);

        if self.panes.contains_key(&target_pane) {
            let tab_idx_opt = self
                .tabs
                .iter()
                .position(|tb| tb.root.contains(target_pane));
            let audit_detail = format!("#{} → {target_label} ({line_count}L)", source_pane.0);
            let msg = match self.language {
                Language::En if redacted > 0 => {
                    format!(
                        "Sent to {target_label} · {line_count} lines · {redacted} secrets redacted"
                    )
                }
                Language::En => format!("Sent to {target_label} · {line_count} lines"),
                Language::Es if redacted > 0 => {
                    format!(
                        "Enviado a {target_label} · {line_count} líneas · {redacted} secretos redactados"
                    )
                }
                Language::Es => format!("Enviado a {target_label} · {line_count} líneas"),
            };
            let _ = window;
            let _ = self.gate_write_operation_with_followup(
                vec![target_pane],
                md,
                super::WriteGateOptions {
                    send_cr: false,
                    as_paste: true,
                    source: edda::policy::WriteSource::Paste,
                    is_broadcast: false,
                },
                super::WriteFollowUp {
                    toast: Some(msg),
                    audit: Some(("route", audit_detail)),
                    focus_tab_pane: tab_idx_opt.map(|idx| (idx, target_pane)),
                },
                cx,
            );
        }
    }

    /// Sends active pane context to the first detected AI agent pane (used by Command Palette).
    pub fn send_active_to_first_agent(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(src) = self.active_pane_id() else {
            return;
        };
        cx.spawn_in(window, async move |this, cx| {
            let tree = cx
                .background_executor()
                .spawn(async move { crate::platform::ProcessTreeSnapshot::capture() })
                .await;
            let _ = this.update_in(cx, |app, window, cx| {
                if !app.panes.contains_key(&src) || app.active_pane_id() != Some(src) {
                    return;
                }
                if let Some(tgt) = app
                    .list_send_targets(src, &tree)
                    .into_iter()
                    .find(|t| t.agent_name.is_some())
                {
                    let label = tgt.display_label();
                    app.send_context_to_pane(src, tgt.pane_id, &label, window, cx);
                } else {
                    let msg = match app.language {
                        Language::En => "No AI agent pane detected",
                        Language::Es => "No se detectó ningún panel con agente IA",
                    };
                    app.show_toast(msg.to_owned(), cx);
                }
            });
        })
        .detach();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_caller_pane_in_tree_walks_ancestors_and_rejects_foreign_pids() {
        let tree = crate::platform::ProcessTreeSnapshot::from_parent_edges(&[
            (400, Some(300)), // edda mcp -> claude
            (300, Some(200)), // claude -> zsh (pane 7)
            (200, Some(100)), // zsh -> edda
            (600, Some(500)), // nested subshell -> zsh (pane 9)
            (500, Some(200)), // nested subshell -> outer zsh (pane 7)
            (900, Some(100)), // external process -> edda (not inside any pane)
        ]);

        let panes = [(PaneId(7), 200), (PaneId(9), 500)];

        assert_eq!(
            resolve_caller_pane_in_tree(400, &tree, panes),
            Some(PaneId(7))
        );
        assert_eq!(
            resolve_caller_pane_in_tree(200, &tree, panes),
            Some(PaneId(7))
        );
        // Closest matching ancestor wins when nested panes/shells exist.
        assert_eq!(
            resolve_caller_pane_in_tree(600, &tree, panes),
            Some(PaneId(9))
        );
        // Foreign / non-pane process returns None.
        assert_eq!(resolve_caller_pane_in_tree(900, &tree, panes), None);
        assert_eq!(resolve_caller_pane_in_tree(0, &tree, panes), None);
    }
}
