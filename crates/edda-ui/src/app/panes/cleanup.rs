use super::*;

impl EddaApp {
    pub(in crate::app) fn prune_stale_context_menu(&mut self) {
        if let Some(target) = self.context_menu.as_ref().map(|m| m.target)
            && !context_menu_target_exists(target, &self.tabs, &self.tab_groups, &self.panes)
        {
            self.context_menu = None;
        }
    }

    pub(in crate::app) fn cleanup_pane(&mut self, pane_id: PaneId) {
        if self
            .selection
            .as_ref()
            .is_some_and(|s| s.pane_id() == pane_id)
        {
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
        self.pane_owners.remove(&pane_id);
        self.pane_policies.remove(&pane_id);
        self.access_revisions.remove(&pane_id);
        self.pending_proposals.remove(&pane_id);
        self.pane_grants.revoke(&pane_id.0.to_string());
        self.sync_event_access(Some(pane_id));
        self.protected_write_grants.remove(&pane_id);
        self.pane_diff_baselines.remove(&pane_id);
        self.pane_ssh.remove(&pane_id);
        self.pending_adapters.remove(&pane_id);
        if let Some(session) = self.panes.remove(&pane_id) {
            let is_local = session.daemon_pane_id().is_none();
            self.pending_dropped_images
                .extend(session.drain_all_textures());
            let session_id = self.pane_execution_session_id(Some(pane_id));
            self.execution_coordinator
                .coverage_registry()
                .remove_session(&session_id);
            if let Some(sup) = &self.process_supervisor {
                if is_local {
                    let _ = sup.terminate_tree(&session_id, std::time::Duration::from_millis(150));
                }
                let _ = sup.unregister_session(&session_id);
            }
            if let Some(rt) = &self.security_runtime {
                let _ = edda::plugin_host::revoke_adapter_session_tokens(rt, &session_id);
            }
        } else {
            let session_id = self.pane_execution_session_id(Some(pane_id));
            self.execution_coordinator
                .coverage_registry()
                .remove_session(&session_id);
            if let Some(sup) = &self.process_supervisor {
                let _ = sup.unregister_session(&session_id);
            }
            if let Some(rt) = &self.security_runtime {
                let _ = edda::plugin_host::revoke_adapter_session_tokens(rt, &session_id);
            }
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

    pub(in crate::app) fn cleanup_tab_panes(&mut self, tab: &Tab) {
        tab.root.for_each_leaf(&mut |pane_id| {
            self.cleanup_pane(pane_id);
        });
    }

    pub(in crate::app) fn finalize_after_tab_removal(
        &mut self,
        removed_active: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.finalize_after_tab_removal_core(removed_active, Some(window), cx);
    }

    pub(in crate::app) fn finalize_after_tab_removal_core(
        &mut self,
        removed_active: bool,
        window: Option<&mut Window>,
        cx: &mut Context<Self>,
    ) {
        // A window containing only tmux gateway tabs has no restorable layout.
        if self.config.window.restore_session
            && (self.tabs.is_empty() || self.panes.values().all(PtySession::is_virtual))
        {
            self.clear_workspace_checkpoint();
        }
        if self.tabs.is_empty() {
            self.flush_pending_config_save();

            // The empty Mission Control view is the window body until a new
            // tab opens. Drop live input, filters and menus for the old panes.
            self.active_tab = 0;
            self.broadcast = crate::app::BroadcastMode::Off;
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
}
