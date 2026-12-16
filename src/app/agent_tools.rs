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

fn contains_word(haystack: &str, needle: &str) -> bool {
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(needle) {
        let idx = start + rel;
        let end = idx + needle.len();
        let left_ok = haystack[..idx]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric());
        let right_ok = haystack[end..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_alphanumeric());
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

        let cwd = self
            .panes
            .get(&source_pane)
            .and_then(PtySession::current_cwd);
        let line_count = raw.lines().count();
        let (md, redacted) = format_for_llm(cwd.as_deref(), &raw);

        if let Some(target_session) = self.panes.get(&target_pane) {
            target_session.write_paste(&md);
            if let Some(tab_idx) = self
                .tabs
                .iter()
                .position(|tb| tb.root.contains(target_pane))
            {
                if let Some(tb) = self.tabs.get_mut(tab_idx) {
                    tb.zoomed = false;
                }
                self.focus_tab_and_pane(tab_idx, target_pane, window, cx);
            } else {
                window.focus(&self.focus, cx);
            }
            self.record_agent_audit(
                None,
                "route",
                format!("#{} → {target_label} ({line_count}L)", source_pane.0),
            );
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
            self.show_toast(msg, cx);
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

    pub(super) fn set_pending_close(
        &mut self,
        target: super::PendingClose,
        cx: &mut Context<Self>,
    ) {
        // Deferred popovers paint above ordinary overlays, including this dialog.
        self.context_menu = None;
        if let Some(settings) = &mut self.settings_overlay {
            settings.open_dropdown = None;
        }
        if let Some(mc) = &mut self.mission_control {
            mc.more_open = false;
            mc.card_menu = None;
        }
        let procs = self.cached_process_names_for_pending(&target);
        let is_detached = matches!(target, super::PendingClose::Detached(_));
        self.pending_close = Some((target, procs));
        self.pending_close_gen = self.pending_close_gen.wrapping_add(1);
        if is_detached {
            return;
        }
        let req_gen = self.pending_close_gen;
        cx.spawn(async move |this, cx| {
            let tree = cx
                .background_executor()
                .spawn(async move { crate::platform::ProcessTreeSnapshot::capture() })
                .await;
            let _ = this.update(cx, |app, cx| {
                if app.pending_close_gen != req_gen {
                    return;
                }
                let Some((pending, _)) = app.pending_close.as_ref() else {
                    return;
                };
                let resolved = app.resolve_pending_process_names(pending, &tree);
                if let Some((_, procs)) = app.pending_close.as_mut()
                    && *procs != resolved
                {
                    *procs = resolved;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn pending_close_pane_ids(&self, pending: &super::PendingClose) -> Vec<PaneId> {
        let mut pane_ids = Vec::new();
        match pending {
            super::PendingClose::Window(jobs) => pane_ids.extend_from_slice(jobs),
            super::PendingClose::Detached(_) => {}
            super::PendingClose::Pane(id) => pane_ids.push(*id),
            super::PendingClose::Tab(id) => {
                if let Some(tab) = self.tabs.iter().find(|tab| tab.id == *id) {
                    tab.root.for_each_leaf(&mut |id| pane_ids.push(id));
                }
            }
            super::PendingClose::Group(gid) => {
                for tab in self.tabs.iter().filter(|tb| tb.group_id == Some(*gid)) {
                    tab.root.for_each_leaf(&mut |id| pane_ids.push(id));
                }
            }
        }
        pane_ids
    }

    /// Synchronously collects cached process/agent names for a pending close without scanning
    /// the OS process tree on the UI thread.
    pub fn cached_process_names_for_pending(&self, pending: &super::PendingClose) -> Vec<String> {
        let pane_ids = self.pending_close_pane_ids(pending);
        if pane_ids.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for pid in pane_ids {
            let tab = self.tabs.iter().find(|t| t.root.contains(pid));
            let active_proc = tab
                .filter(|t| t.focused_pane == pid)
                .and_then(|t| t.active_process.as_deref());
            let name = self
                .pane_owners
                .get(&pid)
                .map(|(_, owner)| owner.clone())
                .or_else(|| {
                    active_proc
                        .and_then(looks_like_agent_label)
                        .map(str::to_owned)
                })
                .or_else(|| {
                    self.snapshots
                        .get(&pid)
                        .and_then(|s| detect_agent_from_lines(&s.lines))
                        .map(str::to_owned)
                })
                .or_else(|| {
                    tab.and_then(|t| t.custom_title.as_deref())
                        .and_then(looks_like_agent_label)
                        .map(str::to_owned)
                })
                .or_else(|| {
                    self.snapshots
                        .get(&pid)
                        .and_then(|s| looks_like_agent_label(&s.title))
                        .map(str::to_owned)
                })
                .or_else(|| active_proc.map(str::to_owned));
            if let Some(name) = name
                && !out.contains(&name)
            {
                out.push(name);
            }
        }
        out
    }

    /// Resolves deduplicated human-readable names of active processes (preferring detected AI
    /// agent names like `agy`/`claude` over generic runtimes like `node`) for a pending close.
    pub fn resolve_pending_process_names(
        &self,
        pending: &super::PendingClose,
        tree: &crate::platform::ProcessTreeSnapshot,
    ) -> Vec<String> {
        let pane_ids = self.pending_close_pane_ids(pending);
        if pane_ids.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for pid in pane_ids {
            if let Some((name, _)) = self.detect_pane_process(pid, None, tree)
                && !out.contains(&name)
            {
                out.push(name);
            }
        }
        out
    }

    /// Launches an external plugin executable from `~/.config/edda/plugins/` in a dedicated
    /// ephemeral local tab (never persisted in `edda daemon` so high-FPS TUI/graphics plugins
    /// like `edda-arcade` cannot keep streaming into background replay buffers after window close).
    pub fn launch_plugin(
        &mut self,
        name: String,
        path: &std::path::Path,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let cwd = self.active_cwd();
        let pane_id = PaneId(self.alloc_id());
        let cell_w_f = self.cell_width_px();
        let cell_h_f = self.line_height_px();
        let vp = window.viewport_size();
        let border = if window.is_maximized() { 0.0 } else { 1.0 };
        let avail_w = (f32::from(vp.width) - border * 2.0).max(200.0);
        let avail_h = (f32::from(vp.height) - super::TITLEBAR_HEIGHT - border * 2.0).max(100.0);
        let (cols, rows) = super::session_io::estimate_cols_rows(
            avail_w,
            avail_h,
            self.config.window.padding_x,
            self.config.window.padding_y,
            cell_w_f,
            cell_h_f,
        );
        let mut extra_env_owned: Vec<(String, String)> = Vec::new();
        if let Some(server) = &self.control_server {
            extra_env_owned.push((
                "EDDA_SOCKET".to_owned(),
                server.socket_path().to_string_lossy().into_owned(),
            ));
            extra_env_owned.push(("EDDA_PANE_ID".to_owned(), pane_id.0.to_string()));
        }
        let extra_env: Vec<(&str, &str)> = extra_env_owned
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let prog = path.to_string_lossy();
        match PtySession::spawn_with_shell_integration(
            &cwd,
            crate::pty::TerminalSize {
                cols,
                rows,
                cell_w: cell_w_f.round() as u16,
                cell_h: cell_h_f.round() as u16,
            },
            self.config.terminal.effective_scrollback_lines(),
            crate::pty::ShellOptions {
                shell_override: self.config.terminal.shell.as_deref(),
                command: Some((prog.as_ref(), &[])),
                extra_env: &extra_env,
                shell_integration: self.config.terminal.shell_integration,
                wsl_cwd: None,
            },
            self.wake_tx.clone(),
        ) {
            Ok(session) => {
                let snap = session.snapshot();
                self.panes.insert(pane_id, session);
                self.snapshots.insert(pane_id, std::sync::Arc::new(snap));
                self.push_pane_tab(pane_id);
                if let Some(tab) = self.tabs.last_mut() {
                    tab.custom_title = Some(name);
                }
            }
            Err(err) => {
                eprintln!("edda: plugin launch failed: {err}");
                self.show_toast(
                    crate::i18n::strings(self.language())
                        .pty_spawn_failed
                        .to_owned(),
                    cx,
                );
            }
        }
        self.commit_layout_change(window, cx);
        window.focus(&self.focus, cx);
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

    /// Handles external file/folder drops: if the active pane is an SSH session (via Edda SSH or a
    /// manual `ssh` child process), uploads via `scp` (automatically `-r` when any dropped item is
    /// a directory) into the remote OSC 7 CWD (or `~`); otherwise pastes shell-escaped local paths.
    pub fn handle_external_drop(&mut self, paths: &[std::path::PathBuf], cx: &mut Context<Self>) {
        if paths.is_empty() {
            return;
        }
        let active_id = self.active_pane_id();
        let ssh_target = active_id.and_then(|id| {
            self.pane_ssh
                .get(&id)
                .and_then(|info| crate::ssh_transfer::parse_ssh_target(&info.target))
                .or_else(|| {
                    self.panes
                        .get(&id)
                        .and_then(PtySession::shell_pid)
                        .and_then(crate::ssh_transfer::detect_active_ssh_target)
                })
        });

        let Some(target) = ssh_target else {
            let escaped: Vec<String> = paths
                .iter()
                .map(|p| super::render::shell_escape_path(&p.to_string_lossy()))
                .collect();
            self.write_paste_to_active_targets(&format!("{} ", escaped.join(" ")));
            return;
        };

        let osc7_remote = active_id
            .and_then(|id| self.panes.get(&id))
            .and_then(PtySession::osc7_location)
            .filter(|loc| loc.is_remote && loc.path.starts_with('/'))
            .map(|loc| loc.path);
        let (snap_title, visible_lines) = if osc7_remote.is_none()
            && let Some(s) = active_id.and_then(|id| self.snapshots.get(&id))
        {
            let mut tail: Vec<String> = s
                .lines
                .iter()
                .rev()
                .map(|l| l.plain_text())
                .filter(|l| !l.trim().is_empty())
                .take(4)
                .collect();
            tail.reverse();
            (s.title.clone(), tail)
        } else {
            (String::new(), Vec::new())
        };
        let remote_dir = crate::ssh_transfer::resolve_remote_cwd(
            osc7_remote.as_deref(),
            &snap_title,
            &visible_lines,
        );
        let label = crate::ssh_transfer::summarize_drop_label(paths);
        let dest_display = format!("{}:{remote_dir}", target.destination);
        let uploading_msg = if self.language() == Language::En {
            format!("↑ Uploading {label} → {dest_display}…")
        } else {
            format!("↑ Subiendo {label} → {dest_display}…")
        };
        self.show_toast(uploading_msg, cx);

        let local_paths = paths.to_vec();
        let bg = cx.background_executor().clone();
        cx.spawn(async move |this, cx| {
            let res = bg
                .spawn(async move {
                    crate::ssh_transfer::run_scp_upload(&target, &local_paths, &remote_dir)
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                let en = app.language() == Language::En;
                let msg = match res {
                    Ok(()) if en => format!("✓ Uploaded {label} → {dest_display}"),
                    Ok(()) => format!("✓ Subido {label} → {dest_display}"),
                    Err(err) if en => format!("✗ SCP failed: {err}"),
                    Err(err) => format!("✗ Error SCP: {err}"),
                };
                app.show_toast(msg, cx);
            });
        })
        .detach();
    }

    /// Reconnects an exited SSH pane in place, preserving its tab, split position, and title.
    pub fn reconnect_ssh_pane(
        &mut self,
        pane_id: PaneId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(info) = self.pane_ssh.get(&pane_id).cloned() else {
            return;
        };
        let (prog, args) = crate::ui::ssh::build_ssh_command(&info.target, info.auto_tmux);
        let cwd = crate::platform::home_dir().unwrap_or_else(|| std::path::PathBuf::from("/"));
        let cell_w = self.cell_width_px().round() as u16;
        let cell_h = self.line_height_px().round() as u16;
        #[cfg(unix)]
        let use_daemon = self.config.window.persist_sessions.uses_daemon();
        #[cfg(not(unix))]
        let use_daemon = false;
        let session_res = if use_daemon {
            #[cfg(unix)]
            {
                PtySession::spawn_persistent(
                    &cwd,
                    crate::pty::TerminalSize {
                        cols: 100,
                        rows: 30,
                        cell_w,
                        cell_h,
                    },
                    self.config.terminal.effective_scrollback_lines(),
                    crate::pty::ShellOptions {
                        shell_override: self.config.terminal.shell.as_deref(),
                        command: Some((&prog, &args)),
                        extra_env: &[],
                        shell_integration: false,
                        wsl_cwd: None,
                    },
                    self.wake_tx.clone(),
                    self.config.window.daemon_detached_ttl_days,
                )
            }
            #[cfg(not(unix))]
            {
                unreachable!()
            }
        } else {
            PtySession::spawn_with_shell_integration(
                &cwd,
                crate::pty::TerminalSize {
                    cols: 100,
                    rows: 30,
                    cell_w,
                    cell_h,
                },
                self.config.terminal.effective_scrollback_lines(),
                crate::pty::ShellOptions {
                    shell_override: self.config.terminal.shell.as_deref(),
                    command: Some((&prog, &args)),
                    extra_env: &[],
                    shell_integration: false,
                    wsl_cwd: None,
                },
                self.wake_tx.clone(),
            )
        };
        match session_res {
            Ok(session) => {
                self.teardown_tmux_gateway(pane_id, None, cx);
                let snap = session.snapshot();
                if let Some(old) = self.panes.insert(pane_id, session) {
                    self.pending_dropped_images.extend(old.drain_all_textures());
                }
                self.snapshots.insert(pane_id, std::sync::Arc::new(snap));
                self.commit_layout_change(window, cx);
                let msg = if self.language() == Language::En {
                    format!("Reconnecting SSH: {}", info.target)
                } else {
                    format!("Reconectando SSH: {}", info.target)
                };
                self.show_toast(msg, cx);
            }
            Err(err) => {
                let msg = if self.language() == Language::En {
                    format!("SSH reconnect failed: {err}")
                } else {
                    format!("Error al reconectar SSH: {err}")
                };
                self.show_toast(msg, cx);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_known_agent_names_case_insensitively() {
        assert_eq!(looks_like_agent_label("Claude Code"), Some("claude"));
        assert_eq!(looks_like_agent_label("opencode · edda"), Some("opencode"));
        assert_eq!(
            looks_like_agent_label("aider --model sonnet"),
            Some("aider")
        );
        assert_eq!(looks_like_agent_label("/usr/local/bin/agy"), Some("agy"));
        assert_eq!(
            looks_like_agent_label("Antigravity CLI 1.5"),
            Some("antigravity")
        );
        assert_eq!(
            looks_like_agent_label("node /usr/lib/node_modules/@anthropic-ai/claude-code/cli.js"),
            Some("claude")
        );
        assert_eq!(looks_like_agent_label("strategy"), None);
        assert_eq!(looks_like_agent_label("example"), None);
        assert_eq!(looks_like_agent_label("zsh"), None);
    }

    #[test]
    fn detects_agent_from_screen_tui_banner() {
        assert_eq!(
            detect_agent_from_text("  Antigravity CLI 1.5.30  "),
            Some("antigravity")
        );
        assert_eq!(detect_agent_from_text("Claude Code v1.0"), Some("claude"));
        assert_eq!(detect_agent_from_text("ls -la /tmp"), None);
    }
}
