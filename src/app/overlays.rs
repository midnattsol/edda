//! Overlay openers and keyboard handlers (search, live filter, palette, history, SSH, rename).

use std::sync::Arc;

use gpui::{Context, KeyDownEvent, Pixels, Point, Window};

use crate::config::matches_shortcut;
use crate::ui::context_menu::{ContextMenuState, ContextMenuTarget};
use crate::ui::history::HistoryOverlayState;
use crate::ui::mission_control::MissionControlState;
use crate::ui::palette::{PaletteState, execute_action};
use crate::ui::search_bar::{LiveFilterState, SearchState};
use crate::ui::ssh::{SshOverlayState, build_ssh_command};
use crate::ui::text_input::TextInputOutcome;

use super::{EddaApp, LIVE_FILTER_MAX_LINES};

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
        self.palette = None;
        self.diff_modal = None;
        self.mission_control = None;
        self.settings_overlay = None;
        self.ssh_overlay = None;
        self.hovered_link = None;
        self.last_hover_cell = None;
        self.ssh_load_gen = self.ssh_load_gen.wrapping_add(1);
        self.palette_load_gen = self.palette_load_gen.wrapping_add(1);
        self.history_load_gen = self.history_load_gen.wrapping_add(1);
        self.mc_telemetry_gen = self.mc_telemetry_gen.wrapping_add(1);
        self.search_request = None;
        self.ensure_cursor_blink_task(cx);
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
        self.recent_ssh_hosts
            .retain(|h| !h.eq_ignore_ascii_case(target));
        self.recent_ssh_hosts.push(target.to_owned());
        if self.recent_ssh_hosts.len() > 16 {
            self.recent_ssh_hosts.remove(0);
        }

        let (prog, args) = build_ssh_command(target, auto_tmux);
        let cwd = self.active_cwd();
        self.close_overlays(cx);
        if let Some(tab) = self.spawn_tab_with_command(&cwd, Some((&prog, &args)), cx) {
            let short = target.split_whitespace().next().unwrap_or(target);
            tab.custom_title = Some(format!("ssh:{short}"));
            let pane_id = tab.focused_pane;
            self.pane_ssh.insert(
                pane_id,
                crate::ssh_transfer::SshPaneInfo {
                    target: target.to_owned(),
                    auto_tmux,
                },
            );
        }
        self.commit_layout_change(window, cx);
        window.focus(&self.focus, cx);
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
        } else {
            self.close_overlays(cx);
            // Open Mission Control immediately and capture OS process telemetry asynchronously
            // so `sysinfo` never stalls the GPUI main thread.
            let mut mc = MissionControlState::new(self.mission_windows);
            // Match the initial gallery's tab / split order and route input to that same pane.
            if mc.gallery
                && let Some(tab) = self.tabs.get(self.active_tab)
            {
                let mut index = self.tabs[..self.active_tab]
                    .iter()
                    .map(|t| t.root.leaf_count())
                    .sum::<usize>();
                tab.root.for_each_leaf(&mut |id| {
                    if id == tab.focused_pane {
                        mc.select_gallery(index, Some(id));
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
        let mut menu = ContextMenuState::new(target, position);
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
        if ks.modifiers.alt
            && !ks.modifiers.control
            && !ks.modifiers.platform
            && ks.key.eq_ignore_ascii_case("r")
        {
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
                        PaletteState::new_with_snippets(&cfg.keybindings, lang, &snippets)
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
        if ks.modifiers.alt && !ks.modifiers.control && !ks.modifiers.platform {
            if ks.key.eq_ignore_ascii_case("r") {
                if let Some(st) = self.search.as_mut() {
                    st.use_regex = !st.use_regex;
                }
                self.refresh_search(cx);
                return true;
            } else if ks.key.eq_ignore_ascii_case("c") {
                if let Some(st) = self.search.as_mut() {
                    st.case_sensitive = !st.case_sensitive;
                }
                self.refresh_search(cx);
                return true;
            }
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
        self.write_paste_to_active_targets(cmd);
        if execute {
            self.write_to_active_targets(b"\r");
        }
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
        if event.keystroke.modifiers.alt && key == "t" {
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
}
