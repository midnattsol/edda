//! Pane and tab lifecycle: spawning, focusing, splitting, zooming, and closing.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use gpui::{Context, Window};

use crate::pane::{PaneId, PaneNode, SplitAxis, SplitId};
use crate::profiles::Profile;
use crate::pty::PtySession;

use super::{ClosedTabRecord, EddaApp, PendingClose, Tab, TmuxPendingCmd, next_tab_index};

pub(super) fn build_wsl_hook_args() -> Vec<String> {
    vec![
        "--exec".into(),
        "bash".into(),
        "-c".into(),
        r#"exec bash --rcfile <(printf '%s\n' '[ ! -r /etc/bash.bashrc ] || . /etc/bash.bashrc' '[ ! -r ~/.bashrc ] || . ~/.bashrc' '__edda_init=$EDDA_PROFILE_INIT; unset EDDA_PROFILE_INIT; eval "$__edda_init"; unset __edda_init') -i"#.into(),
    ]
}

pub(super) fn configure_wsl_profile_args(
    program: &str,
    args: &mut Vec<String>,
    profile_cwd: Option<&str>,
    host_cwd: &Path,
    wsl_cwd: Option<&str>,
    use_profile_dir: bool,
    has_hook: bool,
) {
    let unc_linux = host_cwd
        .to_str()
        .and_then(|s| crate::wsl::windows_unc_to_wsl_linux(s).map(|(_, p)| p));
    let host_linux = host_cwd
        .to_str()
        .filter(|s| s.starts_with('/') || *s == "~" || s.starts_with("~/"));
    let cd_target = if use_profile_dir {
        Some(profile_cwd.filter(|s| !s.is_empty()).unwrap_or("~"))
    } else {
        wsl_cwd.or(unc_linux.as_deref()).or(host_linux)
    };
    crate::wsl::append_wsl_cd_arg(program, args, cd_target);
    if has_hook {
        args.extend(build_wsl_hook_args());
    }
}

pub(super) fn pop_reopenable_tab(
    closed_tabs: &mut Vec<ClosedTabRecord>,
    profiles: &BTreeMap<String, Profile>,
) -> (Option<ClosedTabRecord>, Option<String>) {
    let mut skipped_profile: Option<String> = None;
    while let Some(rec) = closed_tabs.pop() {
        if let Some(id) = rec.profile.as_deref()
            && !profiles.contains_key(id)
        {
            skipped_profile.get_or_insert_with(|| id.to_owned());
            continue;
        }
        return (Some(rec), skipped_profile);
    }
    (None, skipped_profile)
}

pub(super) fn resolve_split_profile(
    pane_profile: Option<&str>,
    has_command: bool,
    profiles: &BTreeMap<String, Profile>,
) -> (Option<String>, Option<String>) {
    if has_command {
        return (None, None);
    }
    let Some(id) = pane_profile else {
        return (None, None);
    };
    if profiles.contains_key(id) {
        (Some(id.to_owned()), None)
    } else {
        (None, Some(id.to_owned()))
    }
}

pub(super) fn context_menu_target_exists(
    target: crate::ui::context_menu::ContextMenuTarget,
    tabs: &[Tab],
    tab_groups: &[super::TabGroup],
    panes: &HashMap<PaneId, PtySession>,
) -> bool {
    match target {
        crate::ui::context_menu::ContextMenuTarget::Tab(id) => Tab::index_by_id(tabs, id).is_some(),
        crate::ui::context_menu::ContextMenuTarget::TabGroup(gid) => {
            tab_groups.iter().any(|g| g.id == gid)
        }
        crate::ui::context_menu::ContextMenuTarget::Pane(pid) => panes.contains_key(&pid),
    }
}

impl EddaApp {
    pub(super) fn prune_stale_context_menu(&mut self) {
        if let Some(target) = self.context_menu.as_ref().map(|m| m.target)
            && !context_menu_target_exists(target, &self.tabs, &self.tab_groups, &self.panes)
        {
            self.context_menu = None;
        }
    }
    pub(super) fn cleanup_pane(&mut self, pane_id: PaneId) {
        if self.selection.is_some_and(|s| s.pane_id == pane_id) {
            self.selection = None;
        }
        if self.tui_mouse_down.is_some_and(|(id, _)| id == pane_id) {
            self.tui_mouse_down = None;
        }
        if self.last_tui_drag.is_some_and(|(id, ..)| id == pane_id) {
            self.last_tui_drag = None;
        }
        self.pane_scroll_accum.remove(&pane_id);
        if self
            .hovered_link
            .as_ref()
            .is_some_and(|h| h.pane_id == pane_id)
        {
            self.hovered_link = None;
        }
        if let Some((gw_id, tmux_pid)) = self.tmux_pane_map.remove(&pane_id)
            && let Some(gw) = self.tmux_gateways.get_mut(&gw_id)
        {
            gw.tmux_pane_to_edda.remove(&tmux_pid);
        }
        if self.tmux_gateways.contains_key(&pane_id) {
            self.teardown_tmux_gateway_silent(pane_id);
        }
        self.pane_groups.remove(&pane_id);
        if self.can_read_pane(pane_id)
            && let Some(srv) = &self.control_server
        {
            srv.publish_event("pane.closed", serde_json::json!({ "pane_id": pane_id.0 }));
        }
        self.last_published_status.remove(&pane_id);
        self.pane_owners.remove(&pane_id);
        self.pending_proposals.remove(&pane_id);
        self.pane_grants.revoke(&pane_id.0.to_string());
        self.pane_diff_baselines.remove(&pane_id);
        self.pane_ssh.remove(&pane_id);
        if let Some(session) = self.panes.remove(&pane_id) {
            self.pending_dropped_images
                .extend(session.drain_all_textures());
        }
        self.snapshots.remove(&pane_id);
        self.pane_rects.remove(&pane_id);
        if self.scrollbar_drag.is_some_and(|sb| sb.pane_id == pane_id) {
            self.scrollbar_drag = None;
        }
        if let Some(mc) = self.mission_control.as_mut() {
            mc.remove_pane(pane_id);
        }
        self.painted_layouts.borrow_mut().remove(&pane_id);
        self.render_caches.borrow_mut().remove(&pane_id);
    }

    pub(super) fn cleanup_tab_panes(&mut self, tab: &Tab) {
        tab.root.for_each_leaf(&mut |pane_id| {
            self.cleanup_pane(pane_id);
        });
    }

    pub(super) fn finalize_after_tab_removal(
        &mut self,
        removed_active: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.finalize_after_tab_removal_core(removed_active, Some(window), cx);
    }

    pub(super) fn finalize_after_tab_removal_core(
        &mut self,
        removed_active: bool,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        if self.tabs.is_empty() {
            if self.config.window.restore_session
                && let Some(restored) = self.restored_session.take()
            {
                crate::session::clear_restored_session(&restored);
            }
            self.flush_pending_config_save();

            // The empty Mission Control view is the window body until a new
            // tab opens. Drop live input, filters and menus for the old panes.
            self.active_tab = 0;
            self.broadcast = super::BroadcastMode::Off;
            self.renaming = None;
            self.ime_marked_text = None;
            self.prune_empty_tab_groups();
            self.close_overlays(cx);
            self.refresh_detached_sessions(cx);
            if let Some(win) = window {
                win.focus(&self.focus, cx);
                self.commit_layout_change(win, cx);
            } else {
                self.needs_focus_on_render = true;
                self.bump_layout_version();
                self.ensure_cursor_blink_task(cx);
                self.sync_titlebar(cx);
                cx.notify();
            }
            return;
        }
        if self.active_tab >= self.tabs.len() {
            self.active_tab = self.tabs.len() - 1;
        }
        self.prune_empty_tab_groups();
        self.prune_stale_context_menu();

        if removed_active {
            // A shell may exit while the user is typing in another view.
            // Close stale context menus, but keep the current input owner.
            self.context_menu = None;
            self.ime_marked_text = None;
            if self.is_tab_collapsed(self.active_tab) {
                if let Some(vis) = (0..self.tabs.len()).find(|&i| !self.is_tab_collapsed(i)) {
                    self.active_tab = vis;
                } else if let Some(gid) = self.tabs[self.active_tab].group_id
                    && let Some(g) = self.tab_groups.iter_mut().find(|g| g.id == gid)
                {
                    g.collapsed = false;
                }
            }
            if let Some(tab) = self.tabs.get_mut(self.active_tab) {
                tab.needs_attention = false;
                if tab.title_activity != crate::pty::TitleActivity::Working {
                    tab.title_activity = Default::default();
                }
                let panes = &self.panes;
                tab.root.for_each_leaf(&mut |id| {
                    if let Some(session) = panes.get(&id) {
                        session.acknowledge_attention();
                    }
                });
            }
            self.refresh_visible_snapshots();
            if self.search.is_some() {
                self.refresh_search(cx);
            }
        }
        if let Some(win) = window {
            self.commit_layout_change(win, cx);
        } else {
            self.needs_focus_on_render |= removed_active;
            self.bump_layout_version();
            self.ensure_cursor_blink_task(cx);
            self.sync_titlebar(cx);
            cx.notify();
        }
    }

    pub(super) fn active_cwd(&self) -> PathBuf {
        self.active_pane_id()
            .and_then(|id| self.panes.get(&id))
            .and_then(PtySession::current_cwd)
            .filter(|p| p.is_dir())
            .or_else(crate::platform::home_dir)
            .unwrap_or_else(|| PathBuf::from("/"))
    }

    pub(super) fn active_wsl_cwd(&self) -> Option<String> {
        self.active_pane_id()
            .and_then(|id| self.panes.get(&id))
            .and_then(PtySession::wsl_linux_cwd)
    }

    pub(super) fn spawn_pane(
        &mut self,
        cwd: &Path,
        command: Option<(&str, &[String])>,
    ) -> Option<PaneId> {
        self.spawn_configured(cwd, command, None, false)
            .map_err(|e| eprintln!("edda: {e}"))
            .ok()
    }

    pub(super) fn spawn_configured(
        &mut self,
        cwd: &Path,
        command: Option<(&str, &[String])>,
        profile: Option<(&str, &super::profiles::Prepared)>,
        use_profile_dir: bool,
    ) -> Result<PaneId, String> {
        let wsl_cwd = self.active_wsl_cwd();
        self.spawn_configured_with_wsl_cwd(cwd, wsl_cwd, command, profile, use_profile_dir)
    }

    pub(super) fn spawn_configured_with_wsl_cwd(
        &mut self,
        cwd: &Path,
        mut wsl_cwd: Option<String>,
        command: Option<(&str, &[String])>,
        profile: Option<(&str, &super::profiles::Prepared)>,
        use_profile_dir: bool,
    ) -> Result<PaneId, String> {
        let pane_id = PaneId(self.alloc_id());
        let cell_w = self.cell_width_px().round() as u16;
        let cell_h = self.line_height_px().round() as u16;
        let mut shell = self.config.terminal.shell.clone();
        let mut dir = cwd.to_owned();
        let mut env = std::collections::BTreeMap::new();
        let mut startup = None;
        let profile = if let Some((id, prepared)) = profile {
            let p = self
                .config
                .profiles
                .get(id)
                .ok_or_else(|| format!("Unknown profile: {id}"))?;
            let default = shell.clone().unwrap_or_else(crate::platform::default_shell);
            let resolved = if p.secrets.is_empty() {
                p.launch(id, &default)?
            } else {
                prepared
                    .get(id)
                    .ok_or_else(|| format!("Profile {id} was not prepared"))?
                    .clone()?
            };
            shell = resolved.shell;
            env = resolved.env;
            let (program, mut args) =
                crate::wsl::parse_shell_spec(shell.as_deref().unwrap_or(&default));
            let wsl = crate::wsl::is_wsl_executable(&program);
            let hook = resolved
                .startup
                .filter(|v| !v.trim().is_empty() && command.is_none());
            if let Some(code) = &hook {
                env.insert("EDDA_PROFILE_INIT".into(), code.clone());
            }
            if wsl {
                let mut keys = env.keys().cloned().collect::<Vec<_>>();
                if let Ok(inherited) = std::env::var("WSLENV") {
                    keys.push(inherited)
                }
                env.insert("WSLENV".into(), keys.join(":"));
                configure_wsl_profile_args(
                    &program,
                    &mut args,
                    resolved.cwd.as_deref(),
                    &dir,
                    wsl_cwd.as_deref(),
                    use_profile_dir,
                    hook.is_some(),
                );
                startup = Some((program, args));
            } else {
                if use_profile_dir && let Some(path) = resolved.cwd {
                    dir = crate::workspaces::expand_workspace_path(&path, cwd);
                    if !dir.is_dir() {
                        return Err(format!("Invalid profile directory: {}", dir.display()));
                    }
                }
                if let Some(hook_code) = hook.as_deref() {
                    if !args.is_empty() {
                        return Err("Use a shell without arguments for startup hooks".into());
                    }
                    let orig_zdotdir = env.get("ZDOTDIR").map(String::as_str);
                    let plan = crate::pty::profile_shell_with(
                        &program,
                        self.config.terminal.shell_integration,
                        orig_zdotdir,
                        Some(hook_code),
                    )?;
                    env.extend(plan.extra_env);
                    startup = Some((plan.program, plan.args));
                }
            }
            wsl_cwd = None;
            Some(id)
        } else {
            None
        };
        let command = command.or_else(|| {
            startup
                .as_ref()
                .map(|(prog, args)| (prog.as_str(), args.as_slice()))
        });
        let cwd = dir.as_path();
        if let Some(server) = &self.control_server {
            env.insert(
                "EDDA_SOCKET".into(),
                server.socket_path().to_string_lossy().into_owned(),
            );
            env.insert("EDDA_PANE_ID".into(), pane_id.0.to_string());
        }
        let extra_env: Vec<(&str, &str)> =
            env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        #[cfg(unix)]
        let use_daemon = self.config.window.persist_sessions.uses_daemon();
        #[cfg(not(unix))]
        let use_daemon = false;
        let session_res = if use_daemon {
            #[cfg(unix)]
            {
                PtySession::spawn_persistent(
                    cwd,
                    crate::pty::TerminalSize {
                        cols: 100,
                        rows: 30,
                        cell_w,
                        cell_h,
                    },
                    self.config.terminal.effective_scrollback_lines(),
                    crate::pty::ShellOptions {
                        shell_override: shell.as_deref(),
                        command,
                        extra_env: &extra_env,
                        shell_integration: self.config.terminal.shell_integration,
                        wsl_cwd: wsl_cwd.as_deref(),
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
                cwd,
                crate::pty::TerminalSize {
                    cols: 100,
                    rows: 30,
                    cell_w,
                    cell_h,
                },
                self.config.terminal.effective_scrollback_lines(),
                crate::pty::ShellOptions {
                    shell_override: shell.as_deref(),
                    command,
                    extra_env: &extra_env,
                    shell_integration: self.config.terminal.shell_integration,
                    wsl_cwd: wsl_cwd.as_deref(),
                },
                self.wake_tx.clone(),
            )
        };
        let mut session = session_res?;
        session.profile = profile.map(str::to_owned);
        let snap = session.snapshot();
        self.panes.insert(pane_id, session);
        self.snapshots.insert(pane_id, std::sync::Arc::new(snap));
        Ok(pane_id)
    }

    pub(super) fn spawn_tab_with_command(
        &mut self,
        cwd: &Path,
        command: Option<(&str, &[String])>,
        cx: &mut Context<Self>,
    ) -> Option<&mut Tab> {
        let Some(pane_id) = self.spawn_pane(cwd, command) else {
            self.show_toast(
                crate::i18n::strings(self.language())
                    .pty_spawn_failed
                    .to_owned(),
                cx,
            );
            return None;
        };
        self.push_pane_tab(pane_id);
        self.tabs.last_mut()
    }

    pub(super) fn push_pane_tab(&mut self, pane_id: PaneId) {
        let tab_id = self.alloc_id();
        self.tabs.push(Tab {
            keep_alive: false,
            id: tab_id,
            root: PaneNode::Leaf(pane_id),
            focused_pane: pane_id,
            zoomed: false,
            is_working: false,
            title_activity: Default::default(),
            needs_attention: false,
            progress: None,
            custom_title: None,
            active_process: None,
            group_id: None,
        });
        self.active_tab = self.tabs.len() - 1;
    }

    pub fn new_tab(&mut self, window: &Window, cx: &mut Context<Self>) {
        if let Some(active_id) = self.active_pane_id()
            && let Some(&(gw_id, _)) = self.tmux_pane_map.get(&active_id)
        {
            self.send_tmux_cmd(gw_id, "new-window\n", TmuxPendingCmd::Ignore);
            return;
        }
        let cwd = self.active_cwd();
        self.spawn_tab_with_command(&cwd, None, cx);
        self.commit_layout_change(window, cx);
    }

    pub fn open_wsl_tab(&mut self, distro: &str, window: &Window, cx: &mut Context<Self>) {
        let cwd = self.active_cwd();
        let args = vec!["-d".to_owned(), distro.to_owned()];
        self.spawn_tab_with_command(&cwd, Some(("wsl.exe", &args)), cx);
        self.commit_layout_change(window, cx);
    }

    pub fn split_wsl(
        &mut self,
        distro: &str,
        axis: SplitAxis,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        let cwd = self.active_cwd();
        let args = vec!["-d".to_owned(), distro.to_owned()];
        self.split_active_with_command(
            axis,
            &cwd,
            Some(("wsl.exe", &args)),
            &Default::default(),
            window,
            cx,
        );
    }

    pub fn focus_tab_and_pane(
        &mut self,
        tab_idx: usize,
        pane_id: PaneId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(tab) = self.tabs.get_mut(tab_idx)
            && tab.root.contains(pane_id)
        {
            tab.focused_pane = pane_id;
        }
        self.select_tab(tab_idx, window, cx);
        cx.notify();
    }

    pub fn select_tab_relative(
        &mut self,
        delta: isize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(target) = next_tab_index(&self.tabs, &self.tab_groups, self.active_tab, delta) {
            self.select_tab(target, window, cx);
        }
    }

    pub fn select_tab(&mut self, idx: usize, window: &mut Window, cx: &mut Context<Self>) {
        if idx < self.tabs.len() {
            self.active_tab = idx;
            if let Some(tab) = self.tabs.get_mut(idx) {
                tab.needs_attention = false;
                if tab.title_activity != crate::pty::TitleActivity::Working {
                    tab.title_activity = Default::default();
                }
                let gid = tab.group_id;
                tab.root.for_each_leaf(&mut |id| {
                    if let Some(session) = self.panes.get(&id) {
                        session.acknowledge_attention();
                    }
                });
                if let Some(gid) = gid
                    && let Some(g) = self.tab_groups.iter_mut().find(|g| g.id == gid)
                {
                    g.collapsed = false;
                }
            }
            self.selection = None;
            self.ime_marked_text = None;
            self.close_overlays(cx);
            self.commit_rename(cx);
            self.refresh_visible_snapshots();
            window.focus(&self.focus, cx);
            self.commit_layout_change(window, cx);
        }
    }

    /// Jumps to the next background tab that needs attention (Agent Radar).
    pub fn jump_to_next_attention(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let len = self.tabs.len();
        if len < 2 {
            return;
        }
        for step in 1..len {
            let idx = (self.active_tab + step) % len;
            if self.tabs[idx].needs_attention {
                self.select_tab(idx, window, cx);
                return;
            }
        }
    }

    pub fn focus_pane(&mut self, pane_id: PaneId, window: &mut Window, cx: &mut Context<Self>) {
        self.commit_rename(cx);
        let changed = self.active_pane_id() != Some(pane_id);
        if self
            .live_filter
            .as_ref()
            .is_some_and(|f| f.pane_id != pane_id)
        {
            self.clear_live_filter();
        }
        if let Some(tab) = self.tabs.get_mut(self.active_tab) {
            tab.focused_pane = pane_id;
        }
        if changed {
            self.ime_marked_text = None;
            if self.search.is_some() {
                self.refresh_search(cx);
            }
            self.reset_cursor_blink(cx);
            self.sync_titlebar(cx);
        }
        window.focus(&self.focus, cx);
    }

    /// Single centralized commit point for all layout mutations (`new_tab`, `select_tab`,
    /// `split_active`, `close_pane`, `close_tab`, `toggle_zoom`, `reload_config`, `set_font_size`).
    /// Resizes PTYs immediately (`SIGWINCH`); if any PTY resized, defers the repaint to the
    /// centralized `publish_ready_snapshots()` loop so the new layout and the shell's redrawn
    /// prompt land in the exact same frame with zero blink.
    pub fn commit_layout_change(&mut self, window: &Window, cx: &mut Context<Self>) {
        self.bump_layout_version();
        self.ensure_cursor_blink_task(cx);
        self.sync_titlebar(cx);
        if !self.sync_pane_sizes(window) {
            cx.notify();
        }
    }

    pub fn split_active(&mut self, axis: SplitAxis, window: &Window, cx: &mut Context<Self>) {
        let Some(target) = self.active_pane_id() else {
            return;
        };
        if let Some(&(gw_id, tmux_pane_id)) = self.tmux_pane_map.get(&target) {
            let flag = match axis {
                SplitAxis::Horizontal => "-h",
                SplitAxis::Vertical => "-v",
            };
            self.send_tmux_cmd(
                gw_id,
                &format!("split-window {flag} -t %{tmux_pane_id}\n"),
                TmuxPendingCmd::Ignore,
            );
            return;
        }
        let cwd = self.active_cwd();
        let profile = self.profile_of(target).map(str::to_owned);
        self.prepare_profiles(profile, window, cx, move |app, window, cx, prepared| {
            if app.active_pane_id() == Some(target) {
                app.split_active_with_command(axis, &cwd, None, prepared, window, cx);
            }
        });
    }

    pub(crate) fn split_active_with_command(
        &mut self,
        axis: SplitAxis,
        cwd: &Path,
        command: Option<(&str, &[String])>,
        prepared: &super::profiles::Prepared,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        let Some(target) = self.active_pane_id() else {
            return;
        };
        let split_id = SplitId(self.alloc_id());
        let (profile, missing_profile) = resolve_split_profile(
            self.profile_of(target),
            command.is_some(),
            &self.config.profiles,
        );
        let new_pane = match self.spawn_configured(
            cwd,
            command,
            profile.as_deref().map(|id| (id, prepared)),
            false,
        ) {
            Ok(id) => id,
            Err(error) => {
                self.show_toast(error, cx);
                return;
            }
        };
        if let Some(tab) = self.tabs.get_mut(self.active_tab)
            && tab.root.split(target, axis, split_id, new_pane)
        {
            tab.focused_pane = new_pane;
            tab.zoomed = false;
        }
        if let Some(missing) = missing_profile {
            let msg = match self.language() {
                crate::i18n::Language::En => {
                    format!("Profile '{missing}' was removed; split opened with default shell.")
                }
                crate::i18n::Language::Es => {
                    format!(
                        "El perfil '{missing}' fue eliminado; el panel se abrió con la shell por defecto."
                    )
                }
            };
            self.show_toast(msg, cx);
        }
        self.reset_cursor_blink(cx);
        self.commit_layout_change(window, cx);
    }

    pub fn toggle_zoom(&mut self, window: &Window, cx: &mut Context<Self>) {
        if let Some(tab) = self.tabs.get_mut(self.active_tab) {
            if matches!(tab.root, PaneNode::Split { .. }) {
                tab.zoomed = !tab.zoomed;
            } else {
                tab.zoomed = false;
            }
            if tab.zoomed
                && self
                    .live_filter
                    .as_ref()
                    .is_some_and(|f| f.pane_id != tab.focused_pane)
            {
                self.clear_live_filter();
            }
        }
        self.commit_layout_change(window, cx);
    }

    pub(super) fn has_exited_panes_to_prune(&self) -> bool {
        self.config.window.close_on_exit
            && self.pending_close.is_none()
            && self
                .panes
                .values()
                .any(|s| !s.is_virtual() && s.is_exited())
    }

    pub(super) fn prune_exited_panes(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.config.window.close_on_exit || self.pending_close.is_some() {
            return;
        }
        let exited: Vec<PaneId> = self
            .panes
            .iter()
            .filter(|(_, s)| !s.is_virtual() && s.is_exited())
            .map(|(&id, _)| id)
            .collect();
        for pane_id in exited {
            if self.panes.contains_key(&pane_id) {
                self.force_close_pane_core(pane_id, Some(window), cx);
            }
        }
    }

    pub(super) fn prune_exited_panes_headless(&mut self, cx: &mut Context<Self>) -> bool {
        if !self.config.window.close_on_exit || self.pending_close.is_some() {
            return false;
        }
        let exited: Vec<PaneId> = self
            .panes
            .iter()
            .filter(|(_, s)| !s.is_virtual() && s.is_exited())
            .map(|(&id, _)| id)
            .collect();
        let mut pruned = false;
        for pane_id in exited {
            if self.panes.contains_key(&pane_id) {
                self.force_close_pane_core(pane_id, None, cx);
                pruned = true;
            }
        }
        pruned
    }

    pub fn close_pane(&mut self, pane_id: PaneId, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(&(gw_id, tmux_pane_id)) = self.tmux_pane_map.get(&pane_id) {
            self.send_tmux_cmd(
                gw_id,
                &format!("kill-pane -t %{tmux_pane_id}\n"),
                TmuxPendingCmd::Ignore,
            );
            return;
        }
        if self.config.window.confirm_close_running
            && self
                .panes
                .get(&pane_id)
                .is_some_and(|s| s.has_running_job_with(crate::platform::close_child_check()))
        {
            self.set_pending_close(PendingClose::Pane(pane_id), cx);
            cx.notify();
            return;
        }
        self.force_close_pane(pane_id, window, cx);
    }

    fn record_closed_tab(
        &mut self,
        pane_id: PaneId,
        custom_title: Option<String>,
        group_id: Option<super::TabGroupId>,
    ) {
        let Some(session) = self.panes.get(&pane_id) else {
            return;
        };
        if session.is_virtual() {
            return;
        }
        let cwd = session
            .current_cwd()
            .filter(|p| p.is_dir())
            .or_else(crate::platform::home_dir)
            .unwrap_or_else(|| PathBuf::from("/"));
        let wsl_cwd = session.wsl_linux_cwd();
        self.closed_tabs.push(ClosedTabRecord {
            group_id,
            cwd,
            wsl_cwd,
            custom_title,
            profile: session.profile.clone(),
        });
        if self.closed_tabs.len() > 16 {
            self.closed_tabs.remove(0);
        }
    }

    /// Reopens the most recently closed tab in its previous working directory (`Ctrl+Shift+U`).
    pub fn reopen_closed_tab(&mut self, window: &Window, cx: &mut Context<Self>) {
        let (rec_opt, skipped) = pop_reopenable_tab(&mut self.closed_tabs, &self.config.profiles);
        let Some(rec) = rec_opt else {
            if let Some(id) = skipped {
                self.show_toast(format!("Unknown profile: {id}"), cx);
            }
            return;
        };
        self.prepare_profiles(
            rec.profile.clone(),
            window,
            cx,
            move |app, window, cx, prepared| {
                let dir = if rec.cwd.is_dir() {
                    rec.cwd.clone()
                } else {
                    app.active_cwd()
                };
                let pane = match app.spawn_configured_with_wsl_cwd(
                    &dir,
                    rec.wsl_cwd.clone(),
                    None,
                    rec.profile.as_deref().map(|id| (id, prepared)),
                    false,
                ) {
                    Ok(id) => id,
                    Err(error) => {
                        app.closed_tabs.push(rec);
                        app.show_toast(error, cx);
                        return;
                    }
                };
                app.push_pane_tab(pane);
                app.tabs[app.active_tab].custom_title = rec.custom_title;
                if let Some(group) = rec
                    .group_id
                    .filter(|id| app.tab_group(*id).is_some())
                    .or_else(|| rec.profile.as_deref().and_then(|id| app.profile_group(id)))
                {
                    app.assign_tab_to_group(app.active_tab, Some(group), cx);
                }
                app.commit_layout_change(window, cx);
            },
        );
    }

    /// Detaches a split pane into its own standalone tab right after the current tab.
    pub fn detach_pane_to_tab(&mut self, pane_id: PaneId, window: &Window, cx: &mut Context<Self>) {
        if !can_detach_pane_to_tab(&self.tmux_pane_map, pane_id) {
            return;
        }
        let Some(tab_idx) = self.tabs.iter().position(|t| t.root.contains(pane_id)) else {
            return;
        };
        if self.tabs[tab_idx].root.leaf_count() <= 1 {
            return;
        }
        let old_tab = self.tabs.remove(tab_idx);
        let Some(new_root) = old_tab.root.remove(pane_id) else {
            return;
        };
        let next_focus = if old_tab.focused_pane == pane_id {
            new_root.first_leaf()
        } else {
            old_tab.focused_pane
        };
        let has_splits = matches!(new_root, PaneNode::Split { .. });
        self.tabs.insert(
            tab_idx,
            Tab {
                keep_alive: old_tab.keep_alive,
                id: old_tab.id,
                root: new_root,
                focused_pane: next_focus,
                zoomed: old_tab.zoomed && has_splits,
                is_working: old_tab.is_working,
                title_activity: old_tab.title_activity,
                needs_attention: old_tab.needs_attention,
                progress: old_tab.progress,
                custom_title: old_tab.custom_title,
                active_process: None,
                group_id: old_tab.group_id,
            },
        );
        let new_tab_id = self.alloc_id();
        let insert_at = (tab_idx + 1).min(self.tabs.len());
        self.tabs.insert(
            insert_at,
            Tab {
                keep_alive: old_tab.keep_alive,
                id: new_tab_id,
                root: PaneNode::Leaf(pane_id),
                focused_pane: pane_id,
                zoomed: false,
                is_working: false,
                title_activity: Default::default(),
                needs_attention: false,
                progress: None,
                custom_title: None,
                active_process: None,
                group_id: old_tab.group_id,
            },
        );
        self.active_tab = insert_at;
        self.refresh_visible_snapshots();
        self.commit_layout_change(window, cx);
    }

    pub(super) fn force_close_pane(
        &mut self,
        pane_id: PaneId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.force_close_pane_core(pane_id, Some(window), cx);
    }

    pub(super) fn force_close_pane_core(
        &mut self,
        pane_id: PaneId,
        mut window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        if self.tmux_gateways.contains_key(&pane_id) {
            self.send_tmux_cmd(pane_id, "detach-client\n", TmuxPendingCmd::Ignore);
            self.teardown_tmux_gateway(pane_id, None, cx);
        }
        if let Some(tab) = self.tabs.iter().find(|t| t.root.contains(pane_id))
            && tab.root.leaf_count() == 1
        {
            let title = tab.custom_title.clone();
            self.record_closed_tab(pane_id, title, tab.group_id);
        }
        self.cleanup_pane(pane_id);

        let Some(outcome) = detach_pane_from_tabs(
            pane_id,
            &mut self.tabs,
            &mut self.active_tab,
            &mut self.tmux_gateways,
        ) else {
            return;
        };
        match outcome {
            PaneCloseOutcome::SplitUpdated {
                tab_idx,
                focused_changed,
            } => {
                self.prune_stale_context_menu();
                if self
                    .live_filter
                    .as_ref()
                    .is_some_and(|f| !self.panes.contains_key(&f.pane_id))
                {
                    self.retarget_live_filter(cx);
                }
                if focused_changed && tab_idx == self.active_tab && self.search.is_some() {
                    self.refresh_search(cx);
                }
                if let Some(win) = window.as_deref_mut() {
                    self.commit_layout_change(win, cx);
                } else {
                    self.needs_focus_on_render |= focused_changed && tab_idx == self.active_tab;
                    self.bump_layout_version();
                    self.ensure_cursor_blink_task(cx);
                    self.sync_titlebar(cx);
                    cx.notify();
                }
            }
            PaneCloseOutcome::TabRemoved { removed_active } => {
                self.finalize_after_tab_removal_core(removed_active, window, cx);
                if self
                    .live_filter
                    .as_ref()
                    .is_some_and(|f| !self.panes.contains_key(&f.pane_id))
                {
                    self.retarget_live_filter(cx);
                }
            }
        }
    }

    pub fn close_tab(&mut self, tab_idx: usize, window: &mut Window, cx: &mut Context<Self>) {
        if tab_idx >= self.tabs.len() {
            return;
        }
        if self.config.window.confirm_close_running {
            let mut check = crate::platform::close_child_check();
            let mut has_active = false;
            self.tabs[tab_idx].root.for_each_leaf(&mut |id| {
                if !has_active
                    && self
                        .panes
                        .get(&id)
                        .is_some_and(|s| s.has_running_job_with(&mut check))
                {
                    has_active = true;
                }
            });
            if has_active {
                self.set_pending_close(PendingClose::Tab(self.tabs[tab_idx].id), cx);
                cx.notify();
                return;
            }
        }
        self.force_close_tab(tab_idx, window, cx);
    }

    pub(super) fn force_close_tab(
        &mut self,
        tab_idx: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if tab_idx >= self.tabs.len() {
            return;
        }
        let focused_pid = self.tabs[tab_idx].focused_pane;
        let title = self.tabs[tab_idx].custom_title.clone();
        self.record_closed_tab(focused_pid, title, self.tabs[tab_idx].group_id);
        let Some((removed, active_id, removed_active)) =
            remove_tab_for_close(&mut self.tabs, &mut self.active_tab, tab_idx)
        else {
            return;
        };
        let mut gw_panes = Vec::new();
        removed.root.for_each_leaf(&mut |id| {
            if self.tmux_gateways.contains_key(&id) {
                gw_panes.push(id);
            }
        });
        for gw_id in gw_panes {
            if self.panes.get(&gw_id).is_some_and(|s| !s.is_exited()) {
                self.send_tmux_cmd(gw_id, "detach-client\n", TmuxPendingCmd::Ignore);
            }
        }
        for gw in self.tmux_gateways.values_mut() {
            gw.window_to_tab_id.retain(|_, &mut tid| tid != removed.id);
        }
        self.cleanup_tab_panes(&removed);
        let removed_active = reconcile_active_tab_after_close(
            &self.tabs,
            &mut self.active_tab,
            active_id,
            removed_active,
        );
        self.finalize_after_tab_removal(removed_active, window, cx);
    }

    fn jobs_ending_on_close(&self) -> Vec<PaneId> {
        let mut check = crate::platform::close_child_check();
        let mut jobs = Vec::new();
        for tab in &self.tabs {
            let keep = self.config.window.persist_sessions.keeps(tab.keep_alive);
            tab.root.for_each_leaf(&mut |id| {
                if let Some(session) = self.panes.get(&id)
                    && !(keep && session.daemon_pane_id().is_some())
                    && session.has_running_job_with(&mut check)
                {
                    jobs.push(id);
                }
            });
        }
        jobs
    }

    /// Both the native close request and the custom titlebar use this gate.
    pub(crate) fn prepare_window_close(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.pending_close.is_some() {
            return false;
        }
        if self.config.window.confirm_close_running
            && let jobs = self.jobs_ending_on_close()
            && !jobs.is_empty()
        {
            window.focus(&self.focus, cx);
            self.set_pending_close(PendingClose::Window(jobs), cx);
            cx.notify();
            return false;
        }
        self.save_before_close(window);
        true
    }

    fn save_before_close(&self, window: &Window) {
        // The viewport can cover the entire monitor. Persist the floating size instead.
        let bounds = window.window_bounds();
        if !matches!(bounds, gpui::WindowBounds::Windowed(_)) || !window.is_maximized() {
            let size = bounds.get_bounds().size;
            crate::config::EddaConfig::save_window_size(size.width.into(), size.height.into());
        }
        self.save_workspace_session();
    }

    pub(crate) fn confirm_pending_close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((pending, _)) = self.pending_close.take() else {
            return;
        };
        match pending {
            PendingClose::Window(_) => {
                self.save_before_close(window);
                window.remove_window();
            }
            PendingClose::Detached(targets) => self.terminate_detached(targets, cx),
            PendingClose::Pane(id) => self.force_close_pane(id, window, cx),
            PendingClose::Tab(id) => {
                if let Some(idx) = Tab::index_by_id(&self.tabs, id) {
                    self.force_close_tab(idx, window, cx);
                }
            }
            PendingClose::Group(gid) => self.force_close_tab_group(gid, window, cx),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PaneCloseOutcome {
    SplitUpdated {
        tab_idx: usize,
        focused_changed: bool,
    },
    TabRemoved {
        removed_active: bool,
    },
}

pub(super) fn detach_pane_from_tabs(
    pane_id: PaneId,
    tabs: &mut Vec<Tab>,
    active_tab: &mut usize,
    tmux_gateways: &mut HashMap<PaneId, super::TmuxGatewayState>,
) -> Option<PaneCloseOutcome> {
    let tab_idx = tabs.iter().position(|t| t.root.contains(pane_id))?;
    let old_tab = tabs.remove(tab_idx);
    if let Some(new_root) = old_tab.root.remove(pane_id) {
        let focused_changed = old_tab.focused_pane == pane_id;
        let next_focus = if focused_changed {
            new_root.first_leaf()
        } else {
            old_tab.focused_pane
        };
        let has_splits = matches!(new_root, PaneNode::Split { .. });
        tabs.insert(
            tab_idx,
            Tab {
                keep_alive: old_tab.keep_alive,
                id: old_tab.id,
                root: new_root,
                focused_pane: next_focus,
                zoomed: old_tab.zoomed && has_splits,
                is_working: old_tab.is_working,
                title_activity: old_tab.title_activity,
                needs_attention: old_tab.needs_attention,
                progress: old_tab.progress,
                custom_title: old_tab.custom_title,
                active_process: None,
                group_id: old_tab.group_id,
            },
        );
        Some(PaneCloseOutcome::SplitUpdated {
            tab_idx,
            focused_changed,
        })
    } else {
        for gw in tmux_gateways.values_mut() {
            gw.window_to_tab_id.retain(|_, &mut tid| tid != old_tab.id);
        }
        let removed_active = tab_idx == *active_tab;
        if tab_idx < *active_tab {
            *active_tab -= 1;
        }
        Some(PaneCloseOutcome::TabRemoved { removed_active })
    }
}

pub(super) fn can_detach_pane_to_tab(
    tmux_pane_map: &HashMap<PaneId, (PaneId, u64)>,
    pane_id: PaneId,
) -> bool {
    !tmux_pane_map.contains_key(&pane_id)
}

pub(super) fn remove_tab_for_close(
    tabs: &mut Vec<Tab>,
    active_tab: &mut usize,
    tab_idx: usize,
) -> Option<(Tab, Option<u64>, bool)> {
    if tab_idx >= tabs.len() {
        return None;
    }
    let active_id = tabs.get(*active_tab).map(|t| t.id);
    let removed_active = tab_idx == *active_tab;
    let removed = tabs.remove(tab_idx);
    if tab_idx < *active_tab {
        *active_tab -= 1;
    } else if *active_tab >= tabs.len() {
        *active_tab = tabs.len().saturating_sub(1);
    }
    Some((removed, active_id, removed_active))
}

pub(super) fn reconcile_active_tab_after_close(
    tabs: &[Tab],
    active_tab: &mut usize,
    active_id: Option<u64>,
    removed_active: bool,
) -> bool {
    let still_removed =
        removed_active || active_id.is_some_and(|aid| Tab::index_by_id(tabs, aid).is_none());
    if let Some(aid) = active_id
        && let Some(pos) = Tab::index_by_id(tabs, aid)
    {
        *active_tab = pos;
    } else if *active_tab >= tabs.len() {
        *active_tab = tabs.len().saturating_sub(1);
    }
    still_removed
}
