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

mod audit;
mod history;
mod search;
mod ssh;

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
            let mut state = cx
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
                if !snippets_only {
                    state.add_panes(app, cx);
                }
                app.palette = Some(state);
                cx.notify();
            });
        })
        .detach();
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
}
