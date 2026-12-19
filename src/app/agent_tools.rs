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

    pub(crate) fn prefer_pane_menu(&self, id: PaneId) -> bool {
        use crate::config::RightClick;
        match self.config.terminal.right_click {
            RightClick::Menu => true,
            RightClick::Application => false,
            RightClick::Auto => {
                self.tabs
                    .iter()
                    .find(|t| t.focused_pane == id)
                    .and_then(|t| t.active_process.as_deref())
                    .and_then(looks_like_agent_label)
                    .is_some()
                    || self.snapshots.get(&id).is_some_and(|snap| {
                        looks_like_agent_label(&snap.title).is_some()
                            || detect_agent_from_lines(&snap.lines).is_some()
                    })
            }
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
        if self.pending_close_revalidation.is_none() {
            let pane_ids = self.pending_close_pane_ids(&target);
            match self.build_host_confirm_eval(
                (
                    edda::execution::ExecutionHookKind::BeforeClose,
                    edda::execution::ExecutionAction::CloseSession,
                ),
                &pane_ids,
                b"",
                Some("PendingClose"),
                "host:close_confirm",
                "Close confirmation required",
            ) {
                Ok((req, verdict)) => {
                    let reval = edda::execution::ConfirmationRevalidationSnapshot::from_request(
                        &req,
                        std::time::Instant::now()
                            + super::state::PendingProtectionConfirm::default_ttl(),
                    );
                    self.pending_close_revalidation = Some((req, verdict, reval));
                }
                Err(err) => {
                    self.show_toast(err, cx);
                    return;
                }
            }
        }
        self.pending_close_opened_at = Some(std::time::Instant::now());
        self.pending_close_protection =
            Some(self.compute_pending_close_protection(&target, !procs.is_empty()));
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

    fn compute_pending_close_protection(
        &self,
        pending: &super::PendingClose,
        has_running_processes: bool,
    ) -> super::PendingCloseProtectionInfo {
        let mut protected_tabs = std::collections::HashSet::new();
        let mut primary_origin = edda::protection::ProtectionOrigin::None;
        for pid in self.pending_close_pane_ids(pending) {
            if let Some((idx, tab)) = self
                .tabs
                .iter()
                .enumerate()
                .find(|(_, t)| t.root.contains(pid))
            {
                let eff = self.tab_protection(idx);
                if eff.protected {
                    protected_tabs.insert(tab.id);
                    if primary_origin == edda::protection::ProtectionOrigin::None {
                        primary_origin = eff.origin;
                    }
                }
            }
        }
        super::PendingCloseProtectionInfo {
            any_protected: !protected_tabs.is_empty(),
            protected_tab_count: protected_tabs.len(),
            primary_origin,
            has_running_processes,
        }
    }

    pub(super) fn pending_close_pane_ids(&self, pending: &super::PendingClose) -> Vec<PaneId> {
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
        let prog = path.to_string_lossy().into_owned();
        let target = edda::sandbox::LaunchTarget::PluginCommand {
            plugin_id: name.clone(),
        };
        let sync_done = std::rc::Rc::new(std::cell::Cell::new(false));
        let sync_done_cb = std::rc::Rc::clone(&sync_done);
        self.launch_supervised_pty_interactive(
            super::panes::LaunchPtyRequest {
                pane_id: None,
                cwd: cwd.clone(),
                wsl_cwd: None,
                shell_override: self.config.terminal.shell.clone(),
                command: Some((prog.clone(), Vec::new())),
                extra_env: Vec::new(),
                size: crate::pty::TerminalSize {
                    cols,
                    rows,
                    cell_w: cell_w_f.round() as u16,
                    cell_h: cell_h_f.round() as u16,
                },
                shell_integration: self.config.terminal.shell_integration,
                allow_daemon: false,
                profile: None,
                group_name: None,
                target: target.clone(),
                skip_process_spawn_hook: false,
                actor_identity: edda::identity::ExecutionIdentity::human_user(),
                origin: edda::execution::ExecutionOrigin::InteractiveUi,
            },
            cx,
            move |app, res, cx| match res {
                Ok(pane_id) => {
                    sync_done_cb.set(true);
                    app.push_pane_tab(pane_id);
                    if let Some(tab) = app.tabs.last_mut() {
                        tab.custom_title = Some(name);
                    }
                    app.bump_layout_version();
                    app.ensure_cursor_blink_task(cx);
                    app.sync_titlebar(cx);
                    cx.notify();
                }
                Err(super::panes::LaunchPtyError::NeedsConfirmation {
                    request,
                    verdict,
                    program,
                }) => {
                    app.enqueue_spawn_confirmation(
                        *request,
                        *verdict,
                        program,
                        edda::security_runtime::PendingSpawnRequest {
                            cwd,
                            wsl_cwd: None,
                            command: Some((prog, Vec::new())),
                            profile: None,
                            group_id: None,
                            use_profile_dir: false,
                            target,
                            title: Some(name),
                        },
                        super::SpawnPlacement::Plugin { pane_id: None },
                        cx,
                    );
                }
                Err(super::panes::LaunchPtyError::Failed(err)) => {
                    eprintln!("edda: plugin launch failed: {err}");
                    app.show_toast(
                        crate::i18n::strings(app.language())
                            .pty_spawn_failed
                            .to_owned(),
                        cx,
                    );
                }
            },
        );
        if sync_done.get() {
            self.commit_layout_change(window, cx);
            window.focus(&self.focus, cx);
        }
    }

    /// Pastes (and optionally executes) a configured snippet in the active pane
    /// (respecting Broadcast mode and Protected Mode confirmation gates).
    pub fn run_snippet(&mut self, snippet: &crate::config::SnippetConfig, cx: &mut Context<Self>) {
        if snippet.text.is_empty() {
            return;
        }
        self.write_paste_or_execute_to_active_targets(
            &snippet.text,
            snippet.run,
            edda::policy::WriteSource::Snippet,
            cx,
        );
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
            self.write_paste_or_execute_to_active_targets(
                &format!("{} ", escaped.join(" ")),
                false,
                edda::policy::WriteSource::Drop,
                cx,
            );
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
        let actor = (
            edda::identity::ExecutionIdentity::human_user(),
            edda::execution::ExecutionOrigin::InteractiveUi,
        );
        if self
            .execution_coordinator
            .is_hook_interested(edda::execution::ExecutionHookKind::BeforeNetworkRequest)
        {
            let target_str = info.target.clone();
            let auto_tmux = info.auto_tmux;
            self.evaluate_execution_hook_async(
                (
                    edda::execution::ExecutionHookKind::BeforeNetworkRequest,
                    edda::execution::ExecutionAction::NetworkRequest,
                    Some(pane_id),
                    actor,
                ),
                (target_str.as_bytes().to_vec(), Some(target_str.clone())),
                cx,
                move |app, req, verdict, cx| match verdict.decision {
                    edda::execution::ExecutionDecision::Allow => {
                        if app.launch_ssh_reconnect_pane(pane_id, &target_str, auto_tmux, cx) {
                            app.bump_layout_version();
                            app.ensure_cursor_blink_task(cx);
                            app.sync_titlebar(cx);
                            cx.notify();
                        }
                    }
                    edda::execution::ExecutionDecision::Confirm => {
                        app.enqueue_pending_operation(
                            req,
                            verdict,
                            (
                                format!("Confirm SSH reconnect ({target_str})"),
                                "SSH reconnect requires confirmation by policy".to_owned(),
                                target_str.clone(),
                                vec![pane_id],
                            ),
                            super::PendingOperationKind::NetworkConnect {
                                target: super::NetworkConfirmTarget::SshReconnect {
                                    pane_id,
                                    target: target_str,
                                    auto_tmux,
                                },
                            },
                            cx,
                        );
                    }
                    edda::execution::ExecutionDecision::Deny => {
                        app.show_toast("SSH reconnect blocked by policy".to_owned(), cx);
                    }
                },
            );
            return;
        }
        let (req, verdict) = self.evaluate_execution_hook_full(
            edda::execution::ExecutionHookKind::BeforeNetworkRequest,
            edda::execution::ExecutionAction::NetworkRequest,
            Some(pane_id),
            actor,
            info.target.as_bytes(),
            Some(&info.target),
        );
        match verdict.decision {
            edda::execution::ExecutionDecision::Allow => {}
            edda::execution::ExecutionDecision::Confirm => {
                self.enqueue_pending_operation(
                    req,
                    verdict,
                    (
                        format!("Confirm SSH reconnect ({})", info.target),
                        "SSH reconnect requires confirmation by policy".to_owned(),
                        info.target.clone(),
                        vec![pane_id],
                    ),
                    super::PendingOperationKind::NetworkConnect {
                        target: super::NetworkConfirmTarget::SshReconnect {
                            pane_id,
                            target: info.target,
                            auto_tmux: info.auto_tmux,
                        },
                    },
                    cx,
                );
                return;
            }
            edda::execution::ExecutionDecision::Deny => {
                self.show_toast("SSH reconnect blocked by policy".to_owned(), cx);
                return;
            }
        }
        if self.launch_ssh_reconnect_pane(pane_id, &info.target, info.auto_tmux, cx) {
            self.commit_layout_change(window, cx);
        }
    }

    pub(crate) fn launch_ssh_reconnect_pane(
        &mut self,
        pane_id: PaneId,
        target: &str,
        auto_tmux: bool,
        cx: &mut Context<Self>,
    ) -> bool {
        let (prog, args) = crate::ui::ssh::build_ssh_command(target, auto_tmux);
        let cwd = crate::platform::home_dir().unwrap_or_else(|| std::path::PathBuf::from("/"));
        let cell_w = self.cell_width_px().round() as u16;
        let cell_h = self.line_height_px().round() as u16;
        let sb_target = edda::sandbox::LaunchTarget::SshSession {
            destination: target.to_owned(),
        };
        let target_owned = target.to_owned();
        let sync_ok = std::rc::Rc::new(std::cell::Cell::new(false));
        let sync_ok_cb = std::rc::Rc::clone(&sync_ok);
        self.launch_supervised_pty_interactive(
            super::panes::LaunchPtyRequest {
                pane_id: Some(pane_id),
                cwd: cwd.clone(),
                wsl_cwd: None,
                shell_override: self.config.terminal.shell.clone(),
                command: Some((prog.clone(), args.clone())),
                extra_env: Vec::new(),
                size: crate::pty::TerminalSize {
                    cols: 100,
                    rows: 30,
                    cell_w,
                    cell_h,
                },
                shell_integration: false,
                allow_daemon: true,
                profile: None,
                group_name: None,
                target: sb_target.clone(),
                skip_process_spawn_hook: false,
                actor_identity: edda::identity::ExecutionIdentity::human_user(),
                origin: edda::execution::ExecutionOrigin::InteractiveUi,
            },
            cx,
            move |app, res, cx| match res {
                Ok(_) => {
                    sync_ok_cb.set(true);
                    app.teardown_tmux_gateway(pane_id, None, cx);
                    let msg = if app.language() == Language::En {
                        format!("Reconnecting SSH: {target_owned}")
                    } else {
                        format!("Reconectando SSH: {target_owned}")
                    };
                    app.show_toast(msg, cx);
                    app.bump_layout_version();
                    app.ensure_cursor_blink_task(cx);
                    app.sync_titlebar(cx);
                    cx.notify();
                }
                Err(super::panes::LaunchPtyError::NeedsConfirmation {
                    request,
                    verdict,
                    program,
                }) => {
                    app.enqueue_spawn_confirmation(
                        *request,
                        *verdict,
                        program,
                        edda::security_runtime::PendingSpawnRequest {
                            cwd,
                            wsl_cwd: None,
                            command: Some((prog, args)),
                            profile: None,
                            group_id: None,
                            use_profile_dir: false,
                            target: sb_target,
                            title: None,
                        },
                        super::SpawnPlacement::SshReconnect { pane_id },
                        cx,
                    );
                }
                Err(super::panes::LaunchPtyError::Failed(err)) => {
                    let msg = if app.language() == Language::En {
                        format!("SSH reconnect failed: {err}")
                    } else {
                        format!("Error al reconectar SSH: {err}")
                    };
                    app.show_toast(msg, cx);
                }
            },
        );
        sync_ok.get()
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
            detect_agent_from_text(">_ OpenAI Codex (v0.179.0)"),
            Some("codex")
        );
        assert_eq!(
            detect_agent_from_text("  Antigravity CLI 1.5.30  "),
            Some("antigravity")
        );
        assert_eq!(detect_agent_from_text("Claude Code v1.0"), Some("claude"));
        assert_eq!(detect_agent_from_text("ls -la /tmp"), None);
    }
}
