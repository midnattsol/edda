//! Overlay openers and keyboard handlers (search, live filter, palette, history, SSH, rename).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gpui::{Context, KeyDownEvent, Pixels, Point, Window};

use crate::config::matches_shortcut;
use crate::ui::context_menu::{ContextMenuState, ContextMenuTarget};
use crate::ui::history::HistoryOverlayState;
use crate::ui::mission_control::MissionControlState;
use crate::ui::palette::{PaletteState, execute_action};
use crate::ui::search_bar::{LiveFilterState, SearchState};
use crate::ui::ssh::{SshOverlayState, build_ssh_command};
use crate::ui::text_input::TextInputOutcome;

use super::{AuditHistoryOverlayState, EddaApp, LIVE_FILTER_MAX_LINES};

impl EddaApp {
    pub(crate) fn clear_live_filter(&mut self) {
        self.live_filter = None;
        self.live_filter_request = None;
        self.live_filter_pending = false;
        self.live_filter_trailing_task = None;
    }

    pub fn close_overlays(&mut self, cx: &mut Context<Self>) {
        self.context_menu = None;
        self.search = None;
        self.clear_live_filter();
        self.history = None;
        self.audit_history = None;
        self.palette = None;
        self.diff_modal = None;
        self.mission_control = None;
        self.settings_overlay = None;
        self.ssh_overlay = None;
        self.pending_close = None;
        self.pending_close_protection = None;
        self.pending_close_opened_at = None;
        self.pending_close_revalidation = None;
        self.dismiss_pending_protection(cx);
        self.hovered_link = None;
        self.last_hover_cell = None;
        self.ime_marked_text = None;
        self.ssh_load_gen = self.ssh_load_gen.wrapping_add(1);
        self.palette_load_gen = self.palette_load_gen.wrapping_add(1);
        self.history_load_gen = self.history_load_gen.wrapping_add(1);
        self.audit_history_load_gen = self.audit_history_load_gen.wrapping_add(1);
        self.mc_telemetry_gen = self.mc_telemetry_gen.wrapping_add(1);
        self.search_request = None;
        self.ensure_cursor_blink_task(cx);
        self.sync_titlebar(cx);
    }

    pub fn open_ssh_overlay(&mut self, cx: &mut Context<Self>) {
        self.commit_rename(cx);
        if self.ssh_overlay.is_some() {
            self.ssh_overlay = None;
            self.ssh_load_gen = self.ssh_load_gen.wrapping_add(1);
            cx.notify();
            return;
        }
        self.close_overlays(cx);
        let req_gen = self.ssh_load_gen;
        let recent = self.recent_ssh_hosts.clone();
        let lang = self.language();
        cx.spawn(async move |this, cx| {
            let state = cx
                .background_executor()
                .spawn(async move { SshOverlayState::load(&recent, lang) })
                .await;
            let _ = this.update(cx, |app, cx| {
                if app.ssh_load_gen != req_gen {
                    return;
                }
                app.ssh_overlay = Some(state);
                cx.notify();
            });
        })
        .detach();
    }

    pub fn connect_ssh_target(
        &mut self,
        target: &str,
        auto_tmux: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let target = target.trim();
        if target.is_empty() {
            return;
        }
        let active_pane = self.active_pane_id();
        let actor = (
            edda::identity::ExecutionIdentity::human_user(),
            edda::execution::ExecutionOrigin::InteractiveUi,
        );
        if self
            .execution_coordinator
            .is_hook_interested(edda::execution::ExecutionHookKind::BeforeNetworkRequest)
        {
            let target_owned = target.to_owned();
            self.evaluate_execution_hook_async(
                (
                    edda::execution::ExecutionHookKind::BeforeNetworkRequest,
                    edda::execution::ExecutionAction::NetworkRequest,
                    active_pane,
                    actor,
                ),
                (target_owned.as_bytes().to_vec(), Some(target_owned.clone())),
                cx,
                move |app, exec_req, verdict, cx| match verdict.decision {
                    edda::execution::ExecutionDecision::Allow => {
                        if app.launch_ssh_host_tab(&target_owned, auto_tmux, cx) {
                            app.bump_layout_version();
                            app.ensure_cursor_blink_task(cx);
                            app.sync_titlebar(cx);
                            cx.notify();
                        }
                    }
                    edda::execution::ExecutionDecision::Confirm => {
                        app.close_overlays(cx);
                        app.enqueue_pending_operation(
                            exec_req,
                            verdict,
                            (
                                format!("Confirm SSH connection ({target_owned})"),
                                "SSH network connection requires confirmation by policy".to_owned(),
                                target_owned.clone(),
                                active_pane.into_iter().collect(),
                            ),
                            super::PendingOperationKind::NetworkConnect {
                                target: super::NetworkConfirmTarget::SshHost {
                                    target: target_owned,
                                    auto_tmux,
                                },
                            },
                            cx,
                        );
                    }
                    edda::execution::ExecutionDecision::Deny => {
                        app.show_toast("SSH network connection blocked by policy".to_owned(), cx);
                    }
                },
            );
            return;
        }
        let (exec_req, verdict) = self.evaluate_execution_hook_full(
            edda::execution::ExecutionHookKind::BeforeNetworkRequest,
            edda::execution::ExecutionAction::NetworkRequest,
            active_pane,
            actor,
            target.as_bytes(),
            Some(target),
        );
        match verdict.decision {
            edda::execution::ExecutionDecision::Allow => {}
            edda::execution::ExecutionDecision::Confirm => {
                self.close_overlays(cx);
                self.enqueue_pending_operation(
                    exec_req,
                    verdict,
                    (
                        format!("Confirm SSH connection ({target})"),
                        "SSH network connection requires confirmation by policy".to_owned(),
                        target.to_owned(),
                        active_pane.into_iter().collect(),
                    ),
                    super::PendingOperationKind::NetworkConnect {
                        target: super::NetworkConfirmTarget::SshHost {
                            target: target.to_owned(),
                            auto_tmux,
                        },
                    },
                    cx,
                );
                return;
            }
            edda::execution::ExecutionDecision::Deny => {
                self.show_toast("SSH network connection blocked by policy".to_owned(), cx);
                return;
            }
        }
        if self.launch_ssh_host_tab(target, auto_tmux, cx) {
            self.commit_layout_change(window, cx);
            window.focus(&self.focus, cx);
        }
    }

    pub(crate) fn launch_ssh_host_tab(
        &mut self,
        target: &str,
        auto_tmux: bool,
        cx: &mut Context<Self>,
    ) -> bool {
        self.recent_ssh_hosts
            .retain(|h| !h.eq_ignore_ascii_case(target));
        self.recent_ssh_hosts.push(target.to_owned());
        if self.recent_ssh_hosts.len() > 16 {
            self.recent_ssh_hosts.remove(0);
        }

        let (prog, args) = build_ssh_command(target, auto_tmux);
        let cwd = self.active_cwd();
        let cell_w = self.cell_width_px().round() as u16;
        let cell_h = self.line_height_px().round() as u16;
        let sb_target = edda::sandbox::LaunchTarget::SshSession {
            destination: target.to_owned(),
        };
        let short = target
            .split_whitespace()
            .next()
            .unwrap_or(target)
            .to_owned();
        let target_owned = target.to_owned();
        self.close_overlays(cx);
        let sync_ok = std::rc::Rc::new(std::cell::Cell::new(false));
        let sync_ok_cb = std::rc::Rc::clone(&sync_ok);
        self.launch_supervised_pty_interactive(
            super::panes::LaunchPtyRequest {
                pane_id: None,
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
                Ok(pane_id) => {
                    sync_ok_cb.set(true);
                    app.push_pane_tab(pane_id);
                    if let Some(tab) = app.tabs.last_mut() {
                        tab.custom_title = Some(format!("ssh:{short}"));
                    }
                    app.pane_ssh.insert(
                        pane_id,
                        crate::ssh_transfer::SshPaneInfo {
                            target: target_owned,
                            auto_tmux,
                        },
                    );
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
                            title: Some(format!("ssh:{short}")),
                        },
                        super::SpawnPlacement::NewTab,
                        cx,
                    );
                }
                Err(super::panes::LaunchPtyError::Failed(err)) => {
                    app.show_toast(err, cx);
                }
            },
        );
        sync_ok.get()
    }

    pub(crate) fn execute_confirmed_network_connect(
        &mut self,
        target: super::NetworkConfirmTarget,
        cx: &mut Context<Self>,
    ) {
        match target {
            super::NetworkConfirmTarget::SshHost { target, auto_tmux } => {
                let _ = self.launch_ssh_host_tab(&target, auto_tmux, cx);
            }
            super::NetworkConfirmTarget::SshReconnect {
                pane_id,
                target,
                auto_tmux,
            } => {
                if self.launch_ssh_reconnect_pane(pane_id, &target, auto_tmux, cx) {
                    self.sync_titlebar(cx);
                    cx.notify();
                }
            }
            super::NetworkConfirmTarget::UpdateCheck => {
                self.spawn_update_check(cx);
            }
        }
    }

    // A hidden pane can already be dirty when it scrolls into view. Its reader
    // will not send another wake until we consume that first snapshot.
    pub(crate) fn refresh_mission_previews(&mut self) {
        let Some(mc) = &self.mission_control else {
            return;
        };
        for &id in &mc.preview_panes {
            let Some(session) = self.panes.get(&id) else {
                continue;
            };
            if let Some(snap) = session.take_ready_snapshot() {
                self.snapshots.insert(id, Arc::new(snap));
            } else if session.is_dirty() {
                let _ = self.wake_tx.try_send(());
            }
        }
    }

    pub fn toggle_mission_control(&mut self, cx: &mut Context<Self>) {
        self.commit_rename(cx);
        if self.mission_control.is_some() {
            self.mission_control = None;
            self.sync_titlebar(cx);
        } else {
            self.close_overlays(cx);
            // Open Mission Control immediately and capture OS process telemetry asynchronously
            // so `sysinfo` never stalls the GPUI main thread.
            let mut mc = MissionControlState::default();
            if let Some(tab) = self.tabs.get(self.active_tab) {
                let mut index = self.tabs[..self.active_tab]
                    .iter()
                    .map(|t| t.root.leaf_count())
                    .sum::<usize>();
                tab.root.for_each_leaf(&mut |id| {
                    if id == tab.focused_pane {
                        mc.selected = index;
                    }
                    index += 1;
                });
            }
            self.mission_control = Some(mc);
            self.mc_telemetry_gen = self.mc_telemetry_gen.wrapping_add(1);
            let telemetry_gen = self.mc_telemetry_gen;
            self.refresh_detached_sessions(cx);
            if self.panes.is_empty() {
                cx.notify();
                return;
            }
            cx.spawn(async move |this, cx| {
                let tree = cx
                    .background_executor()
                    .spawn(async move { crate::platform::ProcessTreeSnapshot::capture() })
                    .await;
                let _ = this.update(cx, |app, cx| {
                    if app.mission_control.is_none() || app.mc_telemetry_gen != telemetry_gen {
                        return;
                    }
                    let mut telemetry = std::collections::HashMap::with_capacity(app.panes.len());
                    for (&pid, session) in &app.panes {
                        let mem = session
                            .shell_pid()
                            .map_or(0, |p| tree.subtree_memory_bytes(p));
                        let badge = app.detect_pane_process(pid, None, &tree);
                        telemetry.insert(pid, (badge, mem));
                    }
                    if let Some(mc) = app.mission_control.as_mut() {
                        mc.pane_telemetry = telemetry;
                        cx.notify();
                    }
                });
            })
            .detach();
        }
        cx.notify();
    }

    pub fn open_context_menu(
        &mut self,
        target: ContextMenuTarget,
        position: Point<Pixels>,
        cx: &mut Context<Self>,
    ) {
        self.commit_rename(cx);
        self.palette = None;
        self.history = None;
        self.hovered_link = None;
        self.last_hover_cell = None;
        self.palette_load_gen = self.palette_load_gen.wrapping_add(1);
        self.history_load_gen = self.history_load_gen.wrapping_add(1);
        let mut menu =
            ContextMenuState::new(target, position).with_submenu_focus(cx.focus_handle());
        // Keep the original target even if the TUI scrolls while the menu is open.
        if let ContextMenuTarget::Pane(pid) = target
            && !self
                .live_filter
                .as_ref()
                .is_some_and(|f| f.pane_id == pid && !f.input.text.trim().is_empty())
            && let Some((row, col)) = self.point_to_cell_click(pid, position)
        {
            menu.link = self.panes.get(&pid).and_then(|p| p.link_at(row, col));
        }
        self.context_menu = Some(menu);
        cx.notify();
    }

    pub(crate) fn load_send_targets(&mut self, cx: &mut Context<Self>) {
        let Some(menu) = self.context_menu.as_mut() else {
            return;
        };
        let ContextMenuTarget::Pane(source) = menu.target else {
            return;
        };
        if !menu.send_targets.is_empty() || menu.send_request.is_some() {
            return;
        }

        // Only inspect processes on demand. Dropping this menu invalidates its request.
        let token = Arc::downgrade(menu.send_request.insert(Arc::new(())));
        cx.spawn(async move |this, cx| {
            let tree = cx
                .background_executor()
                .spawn(async { crate::platform::ProcessTreeSnapshot::capture() })
                .await;
            let _ = this.update(cx, |app, cx| {
                if token.strong_count() == 0 {
                    return;
                }
                let targets = app.list_send_targets(source, &tree);
                if let Some(menu) = app.context_menu.as_mut() {
                    menu.send_request = None;
                    menu.send_targets = targets;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(super) fn retarget_live_filter(&mut self, cx: &mut Context<Self>) {
        let old = self.live_filter.take();
        self.clear_live_filter();
        if let (Some(old), Some(id)) = (old, self.active_pane_id()) {
            let mut next = LiveFilterState::new(id);
            next.input = old.input;
            next.use_regex = old.use_regex;
            self.live_filter = Some(next);
            self.refresh_live_filter(cx);
        }
    }

    pub fn open_live_filter(&mut self, cx: &mut Context<Self>) {
        let Some(pane_id) = self.active_pane_id() else {
            return;
        };
        self.commit_rename(cx);
        if self
            .live_filter
            .as_ref()
            .is_some_and(|f| f.pane_id == pane_id)
        {
            self.clear_live_filter();
        } else {
            self.close_overlays(cx);
            self.live_filter = Some(LiveFilterState::new(pane_id));
        }
        cx.notify();
    }

    pub fn toggle_live_filter_regex(&mut self, cx: &mut Context<Self>) {
        if let Some(state) = self.live_filter.as_mut() {
            state.use_regex = !state.use_regex;
        }
        self.refresh_live_filter(cx);
    }

    pub fn refresh_live_filter(&mut self, cx: &mut Context<Self>) {
        self.live_filter_trailing_task = None;
        self.run_live_filter_async(true, cx);
    }

    pub(super) fn run_live_filter_async(&mut self, reset_scroll: bool, cx: &mut Context<Self>) {
        // A busy terminal can publish faster than one scan. Finish that scan
        // and schedule one refresh, while new queries supersede it immediately.
        if !reset_scroll && self.live_filter_request.is_some() {
            self.live_filter_pending = true;
            return;
        }
        self.live_filter_request = None;
        self.live_filter_pending = false;
        let Some(state) = self.live_filter.as_mut() else {
            return;
        };
        if reset_scroll {
            state.scroll_offset = 0;
            state.recompile_regex();
        }
        let q = state.input.text.trim().to_owned();
        if q.is_empty() || state.regex_error {
            state.matched_lines = Default::default();
            state.total_lines = 0;
            cx.notify();
            return;
        }
        let pane_id = state.pane_id;
        let compiled_re = state.compiled_regex.clone();
        let mut cache = std::mem::take(&mut state.cache);
        if reset_scroll {
            cache = Default::default();
        }
        let Some(session) = self.panes.get(&pane_id) else {
            cx.notify();
            return;
        };
        let request = self.live_filter_request.insert(Arc::new(()));
        let handle = session.term_handle(request);
        let token = Arc::downgrade(request);
        self.last_live_filter_at = Some(std::time::Instant::now());
        if reset_scroll {
            cx.notify();
        }
        cx.spawn(async move |this, cx| {
            let (cache, lines, total) = cx
                .background_executor()
                .spawn(async move {
                    let (lines, total) = handle.update_filter(
                        &mut cache,
                        &q,
                        compiled_re.as_ref(),
                        LIVE_FILTER_MAX_LINES,
                    );
                    (cache, lines, total)
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                if token.strong_count() == 0 {
                    return;
                }
                app.live_filter_request = None;
                if let Some(st) = app.live_filter.as_mut()
                    && st.pane_id == pane_id
                {
                    let changed =
                        reset_scroll || st.total_lines != total || *st.matched_lines != lines;
                    st.cache = cache;
                    if changed {
                        st.matched_lines = lines.into();
                    }
                    st.total_lines = total;
                    if !reset_scroll {
                        let viewport_rows = app
                            .snapshots
                            .get(&pane_id)
                            .map_or(40, |s| s.lines.len().max(1));
                        let max_offset = st.matched_lines.len().saturating_sub(viewport_rows);
                        st.scroll_offset = st.scroll_offset.min(max_offset);
                    }
                    if changed {
                        cx.notify();
                    }
                }
                if app.live_filter_pending {
                    app.run_live_filter_async(false, cx);
                }
            });
        })
        .detach();
    }

    pub(super) fn handle_live_filter_key(
        &mut self,
        event: &KeyDownEvent,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.live_filter.is_none() {
            return false;
        }
        let ks = &event.keystroke;
        if matches_shortcut(event, "alt+r") {
            self.toggle_live_filter_regex(cx);
            return true;
        }
        match ks.key.as_str() {
            "escape" => {
                self.clear_live_filter();
                cx.notify();
                return true;
            }
            "pageup" | "pagedown" => {
                let delta: isize = if event.keystroke.key == "pageup" {
                    10
                } else {
                    -10
                };
                let pane_id = self.live_filter.as_ref().map(|f| f.pane_id);
                let viewport_rows = pane_id
                    .and_then(|id| self.snapshots.get(&id))
                    .map_or(40, |s| s.lines.len().max(1));
                if let Some(state) = self.live_filter.as_mut()
                    && state.scroll(delta, viewport_rows)
                {
                    cx.notify();
                }
                return true;
            }
            _ => {}
        }
        if let Some(state) = self.live_filter.as_mut() {
            match state.input.handle_key(event, cx) {
                TextInputOutcome::TextChanged => {
                    self.refresh_live_filter(cx);
                    return true;
                }
                TextInputOutcome::Updated => {
                    cx.notify();
                    return true;
                }
                TextInputOutcome::Ignored => {}
            }
        }
        true
    }

    pub fn open_search(&mut self, cx: &mut Context<Self>) {
        self.commit_rename(cx);
        if self.search.is_some() {
            self.search = None;
            self.search_request = None;
        } else {
            self.close_overlays(cx);
            self.search = Some(SearchState::default());
        }
        cx.notify();
    }

    pub fn toggle_palette(&mut self, snippets_only: bool, cx: &mut Context<Self>) {
        self.commit_rename(cx);
        if self
            .palette
            .as_ref()
            .is_some_and(|p| p.snippets_only == snippets_only)
        {
            self.palette = None;
            self.palette_load_gen = self.palette_load_gen.wrapping_add(1);
            cx.notify();
            return;
        }
        self.close_overlays(cx);
        let req_gen = self.palette_load_gen;
        let cfg = self.config.clone();
        let lang = self.language();
        cx.spawn(async move |this, cx| {
            let state = cx
                .background_executor()
                .spawn(async move {
                    let snippets = cfg.load_all_snippets();
                    if snippets_only {
                        PaletteState::new_snippets_only(&snippets, lang)
                    } else {
                        let mut state =
                            PaletteState::new_with_snippets(&cfg.keybindings, lang, &snippets);
                        state.add_profiles(&cfg, lang);
                        state
                    }
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                if app.palette_load_gen != req_gen {
                    return;
                }
                app.palette = Some(state);
                cx.notify();
            });
        })
        .detach();
    }

    pub fn refresh_search(&mut self, cx: &mut Context<Self>) {
        let Some(pane_id) = self.active_pane_id() else {
            return;
        };
        self.search_request = None;
        let Some(state) = self.search.as_mut() else {
            return;
        };
        let re = state.begin_search();
        if state.regex_error || state.input.text.trim().is_empty() {
            cx.notify();
            return;
        }
        let query = state.input.text.clone();
        let case_sensitive = state.case_sensitive;
        let Some(session) = self.panes.get(&pane_id) else {
            cx.notify();
            return;
        };
        let request = self.search_request.insert(Arc::new(()));
        let handle = session.term_handle(request);
        let token = Arc::downgrade(request);
        cx.notify();
        cx.spawn(async move |this, cx| {
            let matches = cx
                .background_executor()
                .spawn(async move { handle.search_all(&query, case_sensitive, re.as_ref()) })
                .await;
            let _ = this.update(cx, |app, cx| {
                if token.strong_count() == 0 || app.active_pane_id() != Some(pane_id) {
                    return;
                }
                app.search_request = None;
                let mut new_snap = None;
                if let Some(st) = app.search.as_mut() {
                    st.matches = matches;
                    st.current = st.matches.len().saturating_sub(1);
                    if let Some(m) = st.matches.get(st.current).copied()
                        && let Some(session) = app.panes.get(&pane_id)
                    {
                        new_snap = session.scroll_to_abs_row(m.abs_row);
                    }
                }
                if let Some(snap) = new_snap {
                    app.snapshots.insert(pane_id, std::sync::Arc::new(snap));
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn search_step(&mut self, forward: bool, cx: &mut Context<Self>) {
        let Some(pane_id) = self.active_pane_id() else {
            return;
        };
        let mut new_snap = None;
        if let Some(session) = self.panes.get(&pane_id)
            && let Some(state) = self.search.as_mut()
            && !state.matches.is_empty()
        {
            let len = state.matches.len();
            state.current = if forward {
                (state.current + 1) % len
            } else {
                (state.current + len - 1) % len
            };
            if let Some(m) = state.matches.get(state.current).copied() {
                new_snap = session.scroll_to_abs_row(m.abs_row);
            }
        }
        if let Some(snap) = new_snap {
            self.snapshots.insert(pane_id, std::sync::Arc::new(snap));
        }
        cx.notify();
    }

    pub(super) fn handle_tab_rename_key(
        &mut self,
        event: &KeyDownEvent,
        cx: &mut Context<Self>,
    ) -> bool {
        let Some((target, mut input)) = self.renaming.take() else {
            return false;
        };
        match event.keystroke.key.as_str() {
            "escape" => {
                self.sync_titlebar(cx);
                cx.notify();
                true
            }
            "enter" => {
                self.renaming = Some((target, input));
                self.commit_rename(cx);
                true
            }
            _ => {
                let outcome = input.handle_key(event, cx);
                self.renaming = Some((target, input));
                if outcome.is_handled() {
                    self.sync_titlebar(cx);
                    cx.notify();
                }
                true
            }
        }
    }

    pub(super) fn handle_search_key(
        &mut self,
        event: &KeyDownEvent,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.search.is_none() {
            return false;
        }
        let ks = &event.keystroke;
        if matches_shortcut(event, "alt+r") {
            if let Some(st) = self.search.as_mut() {
                st.use_regex = !st.use_regex;
            }
            self.refresh_search(cx);
            return true;
        } else if matches_shortcut(event, "alt+c") {
            if let Some(st) = self.search.as_mut() {
                st.case_sensitive = !st.case_sensitive;
            }
            self.refresh_search(cx);
            return true;
        }
        match ks.key.as_str() {
            "escape" => {
                self.search = None;
                self.search_request = None;
                cx.notify();
                return true;
            }
            "enter" => {
                self.search_step(!ks.modifiers.shift, cx);
                return true;
            }
            _ => {}
        }
        let outcome = self
            .search
            .as_mut()
            .map_or(TextInputOutcome::Ignored, |st| {
                st.input.handle_key(event, cx)
            });
        match outcome {
            TextInputOutcome::TextChanged => {
                self.refresh_search(cx);
                true
            }
            TextInputOutcome::Updated => {
                cx.notify();
                true
            }
            TextInputOutcome::Ignored => true,
        }
    }

    pub(super) fn handle_palette_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.palette.is_none() {
            return false;
        }
        let ks = &event.keystroke;
        match ks.key.as_str() {
            "escape" => {
                self.palette = None;
                cx.notify();
                return true;
            }
            "up" => {
                if let Some(st) = self.palette.as_mut()
                    && st.move_selection(-1, true)
                {
                    cx.notify();
                }
                return true;
            }
            "down" => {
                if let Some(st) = self.palette.as_mut()
                    && st.move_selection(1, true)
                {
                    cx.notify();
                }
                return true;
            }
            "enter" => {
                if let Some(st) = self.palette.take() {
                    if let Some(action) = st.selected_action() {
                        execute_action(self, action, window, cx);
                    } else {
                        cx.notify();
                    }
                }
                return true;
            }
            _ => {}
        }
        if let Some(st) = self.palette.as_mut() {
            match st.input.handle_key(event, cx) {
                TextInputOutcome::TextChanged => {
                    st.refilter();
                    cx.notify();
                }
                TextInputOutcome::Updated => {
                    cx.notify();
                }
                TextInputOutcome::Ignored => {}
            }
        }
        true
    }

    pub fn open_history(&mut self, cx: &mut Context<Self>) {
        self.commit_rename(cx);
        self.close_overlays(cx);
        self.history_load_gen = self.history_load_gen.wrapping_add(1);
        let req_gen = self.history_load_gen;
        self.history = Some(HistoryOverlayState::loading());
        cx.notify();
        cx.spawn(async move |this, cx| {
            let entries = cx
                .background_executor()
                .spawn(async move { crate::history::load_shell_history() })
                .await;
            let _ = this.update(cx, |app, cx| {
                if app.history_load_gen != req_gen {
                    return;
                }
                if let Some(h) = app.history.as_mut() {
                    h.set_entries(entries);
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub fn apply_history_command(
        &mut self,
        cmd: &str,
        execute: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.history = None;
        self.write_paste_or_execute_to_active_targets(
            cmd,
            execute,
            edda::policy::WriteSource::History,
            cx,
        );
        window.focus(&self.focus, cx);
        cx.notify();
    }

    pub(super) fn handle_history_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.history.is_none() {
            return false;
        }
        let ks = &event.keystroke;
        if ks.modifiers.control && !ks.modifiers.alt && !ks.modifiers.platform {
            match ks.key.as_str() {
                "p" | "k" => {
                    if let Some(st) = self.history.as_mut()
                        && st.move_selection(-1, true)
                    {
                        cx.notify();
                    }
                    return true;
                }
                "n" | "j" | "r" => {
                    if let Some(st) = self.history.as_mut()
                        && st.move_selection(1, true)
                    {
                        cx.notify();
                    }
                    return true;
                }
                "g" => {
                    self.history = None;
                    cx.notify();
                    return true;
                }
                "c" if self
                    .history
                    .as_ref()
                    .is_none_or(|st| st.input.selection_chars().is_none()) =>
                {
                    self.history = None;
                    cx.notify();
                    return true;
                }
                _ => {}
            }
        }

        match ks.key.as_str() {
            "escape" => {
                self.history = None;
                cx.notify();
                return true;
            }
            "up" => {
                if let Some(st) = self.history.as_mut()
                    && st.move_selection(-1, true)
                {
                    cx.notify();
                }
                return true;
            }
            "down" => {
                if let Some(st) = self.history.as_mut()
                    && st.move_selection(1, true)
                {
                    cx.notify();
                }
                return true;
            }
            "pageup" => {
                if let Some(st) = self.history.as_mut()
                    && st.move_selection(-8, false)
                {
                    cx.notify();
                }
                return true;
            }
            "pagedown" => {
                if let Some(st) = self.history.as_mut()
                    && st.move_selection(8, false)
                {
                    cx.notify();
                }
                return true;
            }
            "enter" | "tab" => {
                let execute = ks.key == "enter" && ks.modifiers.control;
                let cmd = self
                    .history
                    .as_ref()
                    .and_then(|st| st.selected_command().map(str::to_owned));
                if let Some(cmd) = cmd {
                    self.apply_history_command(&cmd, execute, window, cx);
                } else {
                    self.history = None;
                    cx.notify();
                }
                return true;
            }
            _ => {}
        }

        if let Some(st) = self.history.as_mut() {
            match st.input.handle_key(event, cx) {
                TextInputOutcome::TextChanged => {
                    st.refilter();
                    cx.notify();
                }
                TextInputOutcome::Updated => {
                    cx.notify();
                }
                TextInputOutcome::Ignored => {}
            }
        }
        true
    }

    pub(super) fn handle_ssh_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.ssh_overlay.is_none() {
            return false;
        }
        let key = event.keystroke.key.as_str();
        if key == "escape" || matches_shortcut(event, &self.config.keybindings.ssh_connect) {
            self.ssh_overlay = None;
            window.focus(&self.focus, cx);
            cx.notify();
            return true;
        }
        if matches_shortcut(event, "alt+t") {
            if let Some(ssh) = self.ssh_overlay.as_mut() {
                ssh.auto_tmux = !ssh.auto_tmux;
                cx.notify();
            }
            return true;
        }
        match key {
            "up" => {
                if let Some(ssh) = self.ssh_overlay.as_mut()
                    && ssh.move_selection(-1)
                {
                    cx.notify();
                }
                return true;
            }
            "down" => {
                if let Some(ssh) = self.ssh_overlay.as_mut()
                    && ssh.move_selection(1)
                {
                    cx.notify();
                }
                return true;
            }
            "enter" => {
                let resolved = self
                    .ssh_overlay
                    .as_ref()
                    .and_then(|s| s.resolved_target().map(|t| (t, s.auto_tmux)));
                if let Some((target, auto_tmux)) = resolved {
                    self.connect_ssh_target(&target, auto_tmux, window, cx);
                }
                return true;
            }
            _ => {}
        }
        if let Some(ssh) = self.ssh_overlay.as_mut() {
            match ssh.input.handle_key(event, cx) {
                TextInputOutcome::TextChanged => {
                    ssh.refilter();
                    cx.notify();
                }
                TextInputOutcome::Updated => {
                    cx.notify();
                }
                TextInputOutcome::Ignored => {}
            }
        }
        true
    }

    pub fn open_audit_history(&mut self, cx: &mut Context<Self>) {
        self.commit_rename(cx);
        self.close_overlays(cx);
        self.audit_history = Some(AuditHistoryOverlayState::loading());
        self.refresh_audit_history(cx);
    }

    pub fn close_audit_history(&mut self, cx: &mut Context<Self>) {
        if self.audit_history.take().is_some() {
            self.audit_history_load_gen = self.audit_history_load_gen.wrapping_add(1);
            cx.notify();
        }
    }

    pub fn refresh_audit_history(&mut self, cx: &mut Context<Self>) {
        let Some(state) = self.audit_history.as_mut() else {
            return;
        };
        state.loading = true;
        let query_text = state.query.text.trim().to_owned();
        let mut filter = state.filter.clone();
        filter.text_query = (!query_text.is_empty()).then_some(query_text);
        self.audit_history_load_gen = self.audit_history_load_gen.wrapping_add(1);
        let req_gen = self.audit_history_load_gen;
        let audit_log = self.audit_log.clone();
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    if let Some(log) = audit_log {
                        log.query(&filter).ok()
                    } else {
                        let cfg = edda::audit::AuditConfig::new(
                            edda::plugin_host::HostAppConfig::edda_default().audit_dir(),
                            edda::execution::HostApplicationId::new("edda"),
                        );
                        edda::audit::AuditLog::open(cfg)
                            .ok()
                            .and_then(|l| l.query(&filter).ok())
                    }
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                if app.audit_history_load_gen != req_gen {
                    return;
                }
                if let Some(st) = app.audit_history.as_mut() {
                    if let Some(res) = result {
                        st.set_result(res);
                    } else {
                        st.loading = false;
                    }
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub fn export_audit_history_redacted(
        &mut self,
        cx: &mut Context<Self>,
    ) -> Result<PathBuf, String> {
        let log = self
            .audit_log
            .as_ref()
            .ok_or_else(|| "audit log is not available".to_owned())?;
        let mut filter = self
            .audit_history
            .as_ref()
            .map(|s| s.filter.clone())
            .unwrap_or_else(|| edda::audit::AuditFilter {
                newest_first: true,
                ..Default::default()
            });
        if let Some(st) = &self.audit_history {
            let q = st.query.text.trim();
            if !q.is_empty() {
                filter.text_query = Some(q.to_owned());
            }
        }
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let export_dir = crate::platform::home_dir()
            .map(|h| {
                let downloads = h.join("Downloads");
                if downloads.is_dir() {
                    downloads
                } else {
                    let docs = h.join("Documents");
                    if docs.is_dir() { docs } else { h }
                }
            })
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| std::env::temp_dir()));
        let export_path = export_dir.join(format!("edda-audit-export-{ts}.ndjson"));
        let path_str = export_path.to_string_lossy().into_owned();
        let actor = (
            edda::identity::ExecutionIdentity::human_user(),
            edda::execution::ExecutionOrigin::InteractiveUi,
        );
        if self
            .execution_coordinator
            .is_hook_interested(edda::execution::ExecutionHookKind::BeforeFileWrite)
        {
            let _ = log;
            let export_path_cb = export_path.clone();
            let path_str_cb = path_str.clone();
            self.evaluate_execution_hook_async(
                (
                    edda::execution::ExecutionHookKind::BeforeFileWrite,
                    edda::execution::ExecutionAction::FileWrite,
                    None,
                    actor,
                ),
                (path_str.as_bytes().to_vec(), Some(path_str)),
                cx,
                move |app, exec_req, verdict, cx| match verdict.decision {
                    edda::execution::ExecutionDecision::Allow => {
                        if let Err(err) =
                            app.execute_confirmed_audit_export_inner(&filter, &export_path_cb, cx)
                        {
                            app.show_toast(err, cx);
                        }
                    }
                    edda::execution::ExecutionDecision::Confirm => {
                        app.enqueue_pending_operation(
                            exec_req,
                            verdict,
                            (
                                "Confirm audit log export".to_owned(),
                                "Audit export requires confirmation by policy".to_owned(),
                                path_str_cb,
                                Vec::new(),
                            ),
                            super::PendingOperationKind::AuditExport {
                                export_path: export_path_cb,
                                filter: Box::new(filter),
                            },
                            cx,
                        );
                    }
                    edda::execution::ExecutionDecision::Deny => {
                        app.show_toast("Audit export blocked by policy".to_owned(), cx);
                    }
                },
            );
            return Ok(export_path);
        }
        let (exec_req, verdict) = self.evaluate_execution_hook_full(
            edda::execution::ExecutionHookKind::BeforeFileWrite,
            edda::execution::ExecutionAction::FileWrite,
            None,
            actor,
            path_str.as_bytes(),
            Some(path_str.as_str()),
        );
        match verdict.decision {
            edda::execution::ExecutionDecision::Allow => {}
            edda::execution::ExecutionDecision::Confirm => {
                let _ = log;
                self.enqueue_pending_operation(
                    exec_req,
                    verdict,
                    (
                        "Confirm audit log export".to_owned(),
                        "Audit export requires confirmation by policy".to_owned(),
                        path_str,
                        Vec::new(),
                    ),
                    super::PendingOperationKind::AuditExport {
                        export_path: export_path.clone(),
                        filter: Box::new(filter),
                    },
                    cx,
                );
                return Ok(export_path);
            }
            edda::execution::ExecutionDecision::Deny => {
                return Err("Audit export blocked by policy".to_owned());
            }
        }
        let _ = log;
        self.execute_confirmed_audit_export_inner(&filter, &export_path, cx)?;
        Ok(export_path)
    }

    pub(crate) fn execute_confirmed_audit_export(
        &mut self,
        export_path: PathBuf,
        filter: edda::audit::AuditFilter,
        cx: &mut Context<Self>,
    ) {
        if let Err(err) = self.execute_confirmed_audit_export_inner(&filter, &export_path, cx) {
            self.show_toast(err, cx);
        }
    }

    fn execute_confirmed_audit_export_inner(
        &mut self,
        filter: &edda::audit::AuditFilter,
        export_path: &std::path::Path,
        cx: &mut Context<Self>,
    ) -> Result<(), String> {
        let log = self
            .audit_log
            .as_ref()
            .ok_or_else(|| "audit log is not available".to_owned())?;
        // Export to user-accessible folder outside `host_data_dir` while enforcing HostMandatory
        // protections (.ssh/.aws/host_config_dir/host_data_dir/symlinks) through `FsMediator`.
        let mut export_fs_cfg = self.fs_mediator.config().clone();
        if let Some(parent) = export_path.parent()
            && !export_fs_cfg.allowed_roots.iter().any(|r| r == parent)
        {
            export_fs_cfg.allowed_roots.push(parent.to_path_buf());
        }
        let export_mediator = edda::fs_mediation::FsMediator::new(export_fs_cfg);
        match export_mediator.check_access(export_path, edda::fs_mediation::FsAccessKind::Write) {
            Ok(edda::fs_mediation::FsMediationDecision::Allowed { .. }) => {}
            Ok(edda::fs_mediation::FsMediationDecision::Denied { reason, .. })
            | Ok(edda::fs_mediation::FsMediationDecision::RequiresConfirmation {
                reason, ..
            }) => {
                return Err(format!("Audit export path rejected: {reason}"));
            }
            Err(err) => {
                return Err(format!("Audit export path rejected: {err}"));
            }
        }
        let count = log
            .export_redacted_to_path(filter, export_path)
            .map_err(|e| e.to_string())?;
        self.emit_after_action(
            edda::execution::ExecutionAction::FileWrite,
            None,
            &format!("exported {count} audit records"),
        );
        self.show_toast(
            format!(
                "Exported {count} redacted audit record(s) to {}",
                export_path.display()
            ),
            cx,
        );
        Ok(())
    }

    pub fn clear_audit_history(&mut self, cx: &mut Context<Self>) -> Result<(), String> {
        let log = self
            .audit_log
            .as_ref()
            .ok_or_else(|| "audit log is not available".to_owned())?;
        let actor = (
            edda::identity::ExecutionIdentity::human_user(),
            edda::execution::ExecutionOrigin::InteractiveUi,
        );
        if self
            .execution_coordinator
            .is_hook_interested(edda::execution::ExecutionHookKind::BeforeFileDelete)
        {
            let _ = log;
            self.evaluate_execution_hook_async(
                (
                    edda::execution::ExecutionHookKind::BeforeFileDelete,
                    edda::execution::ExecutionAction::FileDelete,
                    None,
                    actor,
                ),
                (
                    b"audit-log-clear".to_vec(),
                    Some("clear audit history".to_owned()),
                ),
                cx,
                |app, exec_req, verdict, cx| match verdict.decision {
                    edda::execution::ExecutionDecision::Allow => {
                        if let Err(err) = app.execute_confirmed_audit_clear_inner(cx) {
                            app.show_toast(err, cx);
                        }
                    }
                    edda::execution::ExecutionDecision::Confirm => {
                        app.enqueue_pending_operation(
                            exec_req,
                            verdict,
                            (
                                "Confirm clearing audit history".to_owned(),
                                "Clearing audit history requires confirmation by policy".to_owned(),
                                "audit-log-clear".to_owned(),
                                Vec::new(),
                            ),
                            super::PendingOperationKind::AuditClear,
                            cx,
                        );
                    }
                    edda::execution::ExecutionDecision::Deny => {
                        app.show_toast("Clearing audit history blocked by policy".to_owned(), cx);
                    }
                },
            );
            return Ok(());
        }
        let (exec_req, verdict) = self.evaluate_execution_hook_full(
            edda::execution::ExecutionHookKind::BeforeFileDelete,
            edda::execution::ExecutionAction::FileDelete,
            None,
            actor,
            b"audit-log-clear",
            Some("clear audit history"),
        );
        match verdict.decision {
            edda::execution::ExecutionDecision::Allow => {}
            edda::execution::ExecutionDecision::Confirm => {
                let _ = log;
                self.enqueue_pending_operation(
                    exec_req,
                    verdict,
                    (
                        "Confirm clearing audit history".to_owned(),
                        "Clearing audit history requires confirmation by policy".to_owned(),
                        "audit-log-clear".to_owned(),
                        Vec::new(),
                    ),
                    super::PendingOperationKind::AuditClear,
                    cx,
                );
                return Ok(());
            }
            edda::execution::ExecutionDecision::Deny => {
                return Err("Clearing audit history blocked by policy".to_owned());
            }
        }
        let _ = log;
        self.execute_confirmed_audit_clear_inner(cx)
    }

    pub(crate) fn execute_confirmed_audit_clear(&mut self, cx: &mut Context<Self>) {
        if let Err(err) = self.execute_confirmed_audit_clear_inner(cx) {
            self.show_toast(err, cx);
        }
    }

    fn execute_confirmed_audit_clear_inner(
        &mut self,
        cx: &mut Context<Self>,
    ) -> Result<(), String> {
        let log = self
            .audit_log
            .as_ref()
            .ok_or_else(|| "audit log is not available".to_owned())?;
        let removed = log.clear().map_err(|e| e.to_string())?;
        if let Some(st) = self.audit_history.as_mut() {
            st.records.clear();
            st.selected = 0;
            st.dropped_count = 0;
            st.loading = false;
        }
        self.emit_after_action(
            edda::execution::ExecutionAction::FileDelete,
            None,
            &format!("cleared {removed} audit segments"),
        );
        self.show_toast(format!("Cleared {removed} audit segment(s)"), cx);
        cx.notify();
        Ok(())
    }

    pub(super) fn handle_audit_history_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.audit_history.is_none() {
            return false;
        }
        let ks = &event.keystroke;
        if ks.modifiers.control && !ks.modifiers.alt && !ks.modifiers.platform {
            match ks.key.as_str() {
                "p" | "k" => {
                    if let Some(st) = self.audit_history.as_mut()
                        && st.move_selection(-1, true)
                    {
                        cx.notify();
                    }
                    return true;
                }
                "n" | "j" => {
                    if let Some(st) = self.audit_history.as_mut()
                        && st.move_selection(1, true)
                    {
                        cx.notify();
                    }
                    return true;
                }
                "e" => {
                    if let Err(err) = self.export_audit_history_redacted(cx) {
                        self.show_toast(err, cx);
                    }
                    return true;
                }
                "g" => {
                    self.close_audit_history(cx);
                    window.focus(&self.focus, cx);
                    return true;
                }
                _ => {}
            }
        }
        match ks.key.as_str() {
            "escape" => {
                self.close_audit_history(cx);
                window.focus(&self.focus, cx);
                return true;
            }
            "delete" => {
                if let Err(err) = self.clear_audit_history(cx) {
                    self.show_toast(err, cx);
                }
                return true;
            }
            "enter" => {
                if let Some(rec) = self
                    .audit_history
                    .as_ref()
                    .and_then(|st| st.selected_record())
                {
                    let summary = format!(
                        "{:?} {:?} ({})",
                        rec.event_kind,
                        rec.decision,
                        rec.reason
                            .as_deref()
                            .or(rec.target_summary.as_deref())
                            .unwrap_or("audit")
                    );
                    self.show_toast(summary, cx);
                }
                return true;
            }
            "up" => {
                if let Some(st) = self.audit_history.as_mut()
                    && st.move_selection(-1, true)
                {
                    cx.notify();
                }
                return true;
            }
            "down" => {
                if let Some(st) = self.audit_history.as_mut()
                    && st.move_selection(1, true)
                {
                    cx.notify();
                }
                return true;
            }
            "pageup" => {
                if let Some(st) = self.audit_history.as_mut()
                    && st.move_selection(-8, false)
                {
                    cx.notify();
                }
                return true;
            }
            "pagedown" => {
                if let Some(st) = self.audit_history.as_mut()
                    && st.move_selection(8, false)
                {
                    cx.notify();
                }
                return true;
            }
            _ => {}
        }
        if let Some(st) = self.audit_history.as_mut() {
            match st.query.handle_key(event, cx) {
                TextInputOutcome::TextChanged => {
                    self.refresh_audit_history(cx);
                }
                TextInputOutcome::Updated => {
                    cx.notify();
                }
                TextInputOutcome::Ignored => {}
            }
        }
        true
    }
}
