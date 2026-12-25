use super::*;

impl EddaApp {
    pub(in crate::app) fn has_exited_panes_to_prune(&self) -> bool {
        self.config.window.close_on_exit
            && self.pending_close.is_none()
            && self
                .panes
                .values()
                .any(|s| !s.is_virtual() && s.is_exited())
    }

    pub(in crate::app) fn prune_exited_panes(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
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

    pub(in crate::app) fn prune_exited_panes_headless(&mut self, cx: &mut Context<Self>) -> bool {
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
        let pane_protected = self.pane_protection(pane_id).protected;
        let has_running = self
            .panes
            .get(&pane_id)
            .is_some_and(|s| s.has_running_job_with(crate::platform::close_child_check()));
        let host_confirm = has_running
            && (self.config.window.confirm_close_running
                || (self.config.security.confirm_close_protected_running && pane_protected));
        if self.has_consented_policy_plugin(edda::policy::PolicyHookKind::BeforeClose)
            || self
                .execution_coordinator
                .is_hook_interested(edda::execution::ExecutionHookKind::BeforeClose)
            || !self
                .collect_scoped_policy_rules(
                    edda::execution::ExecutionHookKind::BeforeClose,
                    &[pane_id],
                )
                .is_empty()
        {
            self.gate_close_with_policy(
                PendingClose::Pane(pane_id),
                vec![pane_id],
                has_running,
                host_confirm,
                window,
                cx,
            );
            return;
        }
        if host_confirm {
            self.set_pending_close(PendingClose::Pane(pane_id), cx);
            cx.notify();
            return;
        }
        self.force_close_pane(pane_id, window, cx);
    }

    pub(super) fn record_closed_tab(
        &mut self,
        pane_id: PaneId,
        custom_title: Option<String>,
        group_id: Option<crate::app::TabGroupId>,
    ) {
        let Some(session) = self.panes.get(&pane_id) else {
            return;
        };
        if session.is_virtual() {
            return;
        }
        let (protection_override, protection_origin_hint, was_effectively_protected) = self
            .tabs
            .iter()
            .enumerate()
            .find(|(_, t)| t.root.contains(pane_id))
            .map(|(idx, t)| {
                (
                    t.protection_override,
                    t.protection_origin_hint,
                    self.tab_protection(idx).protected,
                )
            })
            .unwrap_or((
                edda::protection::ProtectionOverride::Inherit,
                edda::protection::ProtectionOrigin::None,
                false,
            ));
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
            protection_override,
            protection_origin_hint,
            was_effectively_protected,
        });
        if self.closed_tabs.len() > 16 {
            self.closed_tabs.remove(0);
        }
    }

    /// Reopens the most recently closed tab in its previous working directory (`Ctrl+Shift+U`).
    pub fn reopen_closed_tab(&mut self, window: &Window, cx: &mut Context<Self>) {
        if self.settings_overlay.is_some() {
            return;
        }
        let (rec_opt, skipped) = pop_reopenable_tab(&mut self.closed_tabs, &self.config.profiles);
        let Some(rec) = rec_opt else {
            if let Some(id) = skipped {
                self.show_toast(format!("{} · {id}", self.ui_strings().profile_unknown), cx);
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
                let mut req = match app.build_configured_launch_request(
                    &dir,
                    rec.wsl_cwd.clone(),
                    None,
                    rec.profile.as_deref().map(|id| (id, prepared)),
                    false,
                ) {
                    Ok(r) => r,
                    Err(err) => {
                        app.closed_tabs.push(rec);
                        app.show_toast(err.into_message(), cx);
                        return;
                    }
                };
                let target = req.target.clone();
                req.group_name = rec
                    .group_id
                    .and_then(|id| app.tab_group(id))
                    .map(|g| g.name.clone());
                let sync_done = std::rc::Rc::new(std::cell::Cell::new(false));
                let sync_done_cb = std::rc::Rc::clone(&sync_done);
                app.launch_supervised_pty_interactive(req, cx, move |app, res, cx| match res {
                    Ok(pane) => {
                        sync_done_cb.set(true);
                        app.push_pane_tab(pane);
                        let mut tab_idx = app.active_tab;
                        app.tabs[tab_idx].custom_title = rec.custom_title;
                        let dest_group = rec
                            .group_id
                            .filter(|id| app.tab_group(*id).is_some())
                            .or_else(|| {
                                rec.profile.as_deref().and_then(|id| app.profile_group(id))
                            });
                        if let Some(group) = dest_group {
                            app.assign_tab_to_group(tab_idx, Some(group), cx);
                            tab_idx = app.active_tab;
                        }
                        let dest_group_default = dest_group
                            .and_then(|gid| app.tab_group(gid))
                            .is_some_and(|g| g.default_protected);
                        let (ov, hint) = edda::protection::reopen_protection_for_destination(
                            rec.protection_override,
                            rec.protection_origin_hint,
                            rec.was_effectively_protected,
                            dest_group_default,
                        );
                        let old_eff = app.tab_protection(tab_idx);
                        if let Some(tab) = app.tabs.get_mut(tab_idx) {
                            tab.protection_override = ov;
                            tab.protection_origin_hint = hint;
                        }
                        let new_eff = app.tab_protection(tab_idx);
                        if new_eff != old_eff {
                            app.emit_tab_protection_changed(tab_idx, old_eff, new_eff);
                        }
                        app.sync_tab_panes_daemon_protection(tab_idx);
                        app.on_protection_topology_changed(cx);
                        app.bump_layout_version();
                        app.ensure_cursor_blink_task(cx);
                        app.sync_titlebar(cx);
                        cx.notify();
                    }
                    Err(LaunchPtyError::NeedsConfirmation {
                        request,
                        verdict,
                        program,
                    }) => {
                        app.enqueue_spawn_confirmation(
                            *request,
                            *verdict,
                            program,
                            edda::security_runtime::PendingSpawnRequest {
                                cwd: dir,
                                wsl_cwd: rec.wsl_cwd,
                                command: None,
                                profile: rec.profile,
                                group_id: rec.group_id,
                                use_profile_dir: false,
                                target,
                                title: rec.custom_title,
                            },
                            SpawnPlacement::NewTab,
                            cx,
                        );
                    }
                    Err(LaunchPtyError::Failed(error)) => {
                        app.closed_tabs.push(rec);
                        app.show_toast(error, cx);
                    }
                });
                if sync_done.get() {
                    app.commit_layout_change(window, cx);
                }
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
        let old_group_default = old_tab
            .group_id
            .and_then(|gid| self.tab_group(gid))
            .is_some_and(|g| g.default_protected);
        let source_effective = edda::protection::resolve_protection(
            old_tab.protection_override,
            old_tab.protection_origin_hint,
            old_group_default,
        );
        let (det_ov, det_hint) = edda::protection::detach_protection_for_destination(
            source_effective,
            old_group_default,
        );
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
                protection_override: old_tab.protection_override,
                protection_origin_hint: old_tab.protection_origin_hint,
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
                protection_override: det_ov,
                protection_origin_hint: det_hint,
            },
        );
        self.active_tab = insert_at;
        self.sync_tab_panes_daemon_protection(insert_at);
        self.bump_protection_epoch();
        self.refresh_visible_snapshots();
        self.commit_layout_change(window, cx);
    }
}
