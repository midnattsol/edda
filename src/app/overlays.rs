//! Overlay openers and keyboard handlers (search, live filter, palette, history, SSH, rename).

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
    pub fn close_overlays(&mut self, cx: &mut Context<Self>) {
        self.context_menu = None;
        self.search = None;
        self.live_filter = None;
        self.history = None;
        self.palette = None;
        self.diff_modal = None;
        self.mission_control = None;
        self.settings_overlay = None;
        self.ssh_overlay = None;
        self.hovered_link = None;
        self.ensure_cursor_blink_task(cx);
    }

    pub fn open_ssh_overlay(&mut self, cx: &mut Context<Self>) {
        self.commit_rename(cx);
        if self.ssh_overlay.is_some() {
            self.ssh_overlay = None;
        } else {
            self.close_overlays(cx);
            self.ssh_overlay = Some(SshOverlayState::load(&self.recent_ssh_hosts, self.language()));
        }
        cx.notify();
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
        self.spawn_tab_with_command(&cwd, Some((&prog, &args)));
        if let Some(tab) = self.tabs.get_mut(self.active_tab) {
            let short = target.split_whitespace().next().unwrap_or(target);
            tab.custom_title = Some(format!("ssh:{short}"));
            self.pane_ssh.insert(tab.focused_pane, crate::ssh_transfer::SshPaneInfo { target: target.to_owned(), auto_tmux });
        }
        self.commit_layout_change(window, cx);
        window.focus(&self.focus, cx);
    }

    pub fn toggle_mission_control(&mut self, cx: &mut Context<Self>) {
        self.commit_rename(cx);
        if self.mission_control.is_some() {
            self.mission_control = None;
        } else {
            self.close_overlays(cx);
            // Refresh snapshots for all panes immediately so every card starts up to date.
            for (&pane_id, session) in &self.panes {
                if let Some(snap) = session.take_ready_snapshot() {
                    self.snapshots.insert(pane_id, std::sync::Arc::new(snap));
                } else {
                    self.snapshots
                        .entry(pane_id)
                        .or_insert_with(|| std::sync::Arc::new(session.snapshot()));
                }
            }
            self.mission_control = Some(MissionControlState::with_telemetry(self));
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
        let send_targets = match target {
            ContextMenuTarget::Pane(pid) => self.list_send_targets(pid),
            _ => Vec::new(),
        };
        self.context_menu = Some(ContextMenuState::new(target, position, send_targets));
        cx.notify();
    }

    pub fn open_live_filter(&mut self, cx: &mut Context<Self>) {
        let Some(pane_id) = self.active_pane_id() else { return; };
        self.commit_rename(cx);
        if self.live_filter.as_ref().is_some_and(|f| f.pane_id == pane_id) {
            self.live_filter = None;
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
        if let Some(state) = self.live_filter.as_mut() {
            state.scroll_offset = 0;
            state.recompile_regex();
            let q = state.input.text.trim();
            if q.is_empty() || state.regex_error {
                state.matched_lines.clear();
                state.total_lines = 0;
            } else if let Some(session) = self.panes.get(&state.pane_id) {
                let (lines, total) =
                    session.filter_lines(q, state.compiled_regex.as_ref(), LIVE_FILTER_MAX_LINES);
                state.matched_lines = lines;
                state.total_lines = total;
            }
        }
        cx.notify();
    }

    pub(super) fn handle_live_filter_key(&mut self, event: &KeyDownEvent, cx: &mut Context<Self>) -> bool {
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
                self.live_filter = None;
                cx.notify();
                return true;
            }
            "pageup" | "pagedown" => {
                let delta: isize = if event.keystroke.key == "pageup" { 10 } else { -10 };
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
        false
    }

    pub fn open_search(&mut self, cx: &mut Context<Self>) {
        self.commit_rename(cx);
        if self.search.is_some() { self.search = None; } else {
            self.close_overlays(cx);
            self.search = Some(SearchState::default());
        }
        cx.notify();
    }

    pub fn toggle_palette(&mut self, snippets_only: bool, cx: &mut Context<Self>) {
        self.commit_rename(cx);
        if self.palette.as_ref().is_some_and(|p| p.snippets_only == snippets_only) {
            self.palette = None;
        } else {
            self.close_overlays(cx);
            let snippets = self.config.load_all_snippets();
            let lang = self.language();
            self.palette = Some(if snippets_only { PaletteState::new_snippets_only(&snippets, lang) } else { PaletteState::new_with_snippets(&self.config.keybindings, lang, &snippets) });
        }
        cx.notify();
    }

    pub fn refresh_search(&mut self, cx: &mut Context<Self>) {
        let Some(pane_id) = self.active_pane_id() else {
            return;
        };
        let mut new_snap = None;
        if let Some(session) = self.panes.get(&pane_id)
            && let Some(state) = self.search.as_mut()
        {
            let re = state.compile_regex();
            state.matches = if state.regex_error {
                Vec::new()
            } else {
                session.search_all_with_options(&state.input.text, state.case_sensitive, re.as_ref())
            };
            state.current = state.matches.len().saturating_sub(1);
            if let Some(m) = state.matches.get(state.current).copied() {
                new_snap = session.scroll_to_abs_row(m.abs_row);
            }
        }
        if let Some(snap) = new_snap {
            self.snapshots.insert(pane_id, std::sync::Arc::new(snap));
        }
        cx.notify();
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

    pub(super) fn handle_tab_rename_key(&mut self, event: &KeyDownEvent, cx: &mut Context<Self>) -> bool {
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

    pub(super) fn handle_search_key(&mut self, event: &KeyDownEvent, cx: &mut Context<Self>) -> bool {
        if self.search.is_none() {
            return false;
        }
        let ks = &event.keystroke;
        if ks.modifiers.alt && !ks.modifiers.control && !ks.modifiers.platform {
            if ks.key.eq_ignore_ascii_case("r") {
                if let Some(st) = self.search.as_mut() { st.use_regex = !st.use_regex; }
                self.refresh_search(cx);
                return true;
            } else if ks.key.eq_ignore_ascii_case("c") {
                if let Some(st) = self.search.as_mut() { st.case_sensitive = !st.case_sensitive; }
                self.refresh_search(cx);
                return true;
            }
        }
        match ks.key.as_str() {
            "escape" => { self.search = None; cx.notify(); return true; }
            "enter" => { self.search_step(!ks.modifiers.shift, cx); return true; }
            _ => {}
        }
        let outcome = self
            .search
            .as_mut()
            .map_or(TextInputOutcome::Ignored, |st| st.input.handle_key(event, cx));
        match outcome {
            TextInputOutcome::TextChanged => {
                self.refresh_search(cx);
                true
            }
            TextInputOutcome::Updated => {
                cx.notify();
                true
            }
            TextInputOutcome::Ignored => false,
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
        self.history = Some(HistoryOverlayState::open());
        cx.notify();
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
