use super::*;

impl EddaApp {
    pub fn move_active_tab(&mut self, delta: isize, cx: &mut Context<Self>) {
        if move_tab_with_groups(&mut self.tabs, &mut self.active_tab, delta) {
            self.renaming = None;
            self.sync_bridge_snapshot();
            self.sync_titlebar(cx);
            cx.notify();
        }
    }

    pub fn drop_tab(&mut self, from: usize, target: TabDrop, cx: &mut Context<Self>) {
        let moved_id = self.tabs.get(from).map(|t| t.id);
        let old_eff = self.tab_protection(from);
        if reposition_tab_with_groups(
            &mut self.tabs,
            &self.tab_groups,
            &mut self.active_tab,
            from,
            target,
        ) {
            self.renaming = None;
            self.prune_empty_tab_groups();
            if let Some(new_idx) = moved_id.and_then(|id| Tab::index_by_id(&self.tabs, id)) {
                let new_eff = self.tab_protection(new_idx);
                if new_eff != old_eff {
                    self.emit_tab_protection_changed(new_idx, old_eff, new_eff);
                }
                self.sync_tab_panes_daemon_protection(new_idx);
            }
            self.on_protection_topology_changed(cx);
        }
    }

    pub fn tab_group(&self, id: TabGroupId) -> Option<&TabGroup> {
        self.tab_groups.iter().find(|g| g.id == id)
    }

    pub fn is_tab_collapsed(&self, idx: usize) -> bool {
        self.tabs
            .get(idx)
            .and_then(|tab| tab.group_id)
            .and_then(|gid| self.tab_group(gid))
            .is_some_and(|g| g.collapsed)
    }

    pub fn create_tab_group_for_tab(
        &mut self,
        tab_idx: usize,
        start_rename: bool,
        cx: &mut Context<Self>,
    ) {
        if tab_idx >= self.tabs.len() {
            return;
        }
        let id = self.alloc_id();
        let color_idx = (self.tab_groups.len() as u8) % TAB_GROUP_COLOR_COUNT;
        self.tab_groups.push(TabGroup {
            profile: None,
            id,
            name: String::new(),
            color_idx,
            collapsed: false,
            default_protected: false,
        });
        self.assign_tab_to_group(tab_idx, Some(id), cx);
        if start_rename {
            self.renaming = Some((RenameTarget::Group(id), TextInput::new("", false)));
            self.sync_titlebar(cx);
            cx.notify();
        }
    }

    pub fn assign_tab_to_group(
        &mut self,
        tab_idx: usize,
        group_id: Option<TabGroupId>,
        cx: &mut Context<Self>,
    ) {
        if tab_idx >= self.tabs.len() {
            return;
        }
        let active_id = self.tabs.get(self.active_tab).map(|t| t.id);
        let old_group = self.tabs[tab_idx].group_id;
        if old_group == group_id {
            return;
        }
        let old_eff = self.tab_protection(tab_idx);
        let old_group_default = old_group
            .and_then(|gid| self.tab_group(gid))
            .is_some_and(|g| g.default_protected);
        let new_group_default = group_id
            .and_then(|gid| self.tab_group(gid))
            .is_some_and(|g| g.default_protected);
        let (mat_override, mat_hint) = edda::protection::materialize_protection_before_group_leave(
            self.tabs[tab_idx].protection_override,
            self.tabs[tab_idx].protection_origin_hint,
            old_group_default,
        );
        let (final_override, final_hint) = if group_id.is_some() {
            edda::protection::normalize_protection_on_group_enter(
                mat_override,
                mat_hint,
                new_group_default,
            )
        } else {
            (mat_override, mat_hint)
        };
        let moved_tab_id = self.tabs[tab_idx].id;
        self.tabs[tab_idx].protection_override = final_override;
        self.tabs[tab_idx].protection_origin_hint = final_hint;
        self.tabs[tab_idx].group_id = group_id;

        if let Some(gid) = group_id {
            if let Some(g) = self.tab_groups.iter_mut().find(|g| g.id == gid) {
                g.collapsed = false;
            }
            // Move tab next to the last existing member of `gid` (if any other exists).
            let tab = self.tabs.remove(tab_idx);
            let insert_at = self
                .tabs
                .iter()
                .rposition(|t| t.group_id == Some(gid))
                .map_or(tab_idx.min(self.tabs.len()), |last| last + 1);
            self.tabs.insert(insert_at, tab);
        } else if let Some(prev_gid) = old_group {
            // Move ungrouped tab right after its former group so the group stays contiguous.
            let tab = self.tabs.remove(tab_idx);
            let insert_at = self
                .tabs
                .iter()
                .rposition(|t| t.group_id == Some(prev_gid))
                .map_or(tab_idx.min(self.tabs.len()), |last| last + 1);
            self.tabs.insert(insert_at, tab);
        }

        if let Some(aid) = active_id
            && let Some(pos) = self.tabs.iter().position(|t| t.id == aid)
        {
            self.active_tab = pos;
        }
        self.renaming = None;
        self.prune_empty_tab_groups();
        if let Some(new_idx) = Tab::index_by_id(&self.tabs, moved_tab_id) {
            let new_eff = self.tab_protection(new_idx);
            if new_eff != old_eff {
                self.emit_tab_protection_changed(new_idx, old_eff, new_eff);
            }
            self.sync_tab_panes_daemon_protection(new_idx);
        }
        self.bump_protection_epoch();
        self.sync_titlebar(cx);
        cx.notify();
    }

    /// Cycles a tab through existing tab groups (`None` -> group 1 -> ... -> `None`).
    pub fn cycle_tab_group(&mut self, tab_idx: usize, cx: &mut Context<Self>) {
        if tab_idx >= self.tabs.len() || self.tab_groups.is_empty() {
            return;
        }
        let current = self.tabs[tab_idx].group_id;
        let next = match current {
            None => self.tab_groups.first().map(|g| g.id),
            Some(gid) => {
                let pos = self.tab_groups.iter().position(|g| g.id == gid);
                pos.and_then(|i| self.tab_groups.get(i + 1).map(|g| g.id))
            }
        };
        self.assign_tab_to_group(tab_idx, next, cx);
    }

    pub fn toggle_tab_group_collapsed(
        &mut self,
        group_id: TabGroupId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(group) = self.tab_groups.iter_mut().find(|g| g.id == group_id) else {
            return;
        };
        group.collapsed = !group.collapsed;
        let now_collapsed = group.collapsed;

        // If we just collapsed the group containing the active tab, switch to a visible tab if one exists.
        if now_collapsed
            && self
                .tabs
                .get(self.active_tab)
                .is_some_and(|t| t.group_id == Some(group_id))
            && let Some(visible_idx) = (0..self.tabs.len()).find(|&i| !self.is_tab_collapsed(i))
        {
            self.select_tab(visible_idx, window, cx);
            return;
        }
        self.sync_titlebar(cx);
        cx.notify();
    }

    pub fn set_tab_group_color(
        &mut self,
        group_id: TabGroupId,
        color_idx: u8,
        cx: &mut Context<Self>,
    ) {
        if let Some(g) = self.tab_groups.iter_mut().find(|g| g.id == group_id) {
            g.color_idx = color_idx % TAB_GROUP_COLOR_COUNT;
            self.sync_titlebar(cx);
            cx.notify();
        }
    }

    pub fn start_group_rename(&mut self, group_id: TabGroupId, cx: &mut Context<Self>) {
        if let Some(g) = self.tab_group(group_id) {
            self.renaming = Some((
                RenameTarget::Group(group_id),
                TextInput::new(g.name.clone(), true),
            ));
            self.sync_titlebar(cx);
            cx.notify();
        }
    }

    pub fn new_tab_in_group(
        &mut self,
        group_id: TabGroupId,
        window: &Window,
        cx: &mut Context<Self>,
    ) {
        if self.settings_overlay.is_some() {
            return;
        }
        let cwd = self.active_cwd();
        if let Some(id) = self.tab_group(group_id).and_then(|g| g.profile.clone()) {
            if self.config.profiles.contains_key(&id) {
                self.prepare_profiles(
                    Some(id.clone()),
                    window,
                    cx,
                    move |app, window, cx, prepared| {
                        if app.tab_group(group_id).and_then(|g| g.profile.as_ref()) == Some(&id)
                            && app.spawn_profile_tab(prepared, &id, &cwd, Some(group_id), cx)
                        {
                            app.commit_layout_change(window, cx);
                        }
                    },
                );
                return;
            }
            if let Some(g) = self.tab_groups.iter_mut().find(|g| g.id == group_id) {
                if g.color_idx == crate::app::profiles::CUSTOM_PROFILE_COLOR_IDX {
                    g.color_idx = 0;
                }
                g.profile = None;
            }
        }
        let wsl_cwd = self.active_wsl_cwd();
        let group_name = self.tab_group(group_id).map(|g| g.name.clone());
        let cell_w = self.cell_width_px().round() as u16;
        let cell_h = self.line_height_px().round() as u16;
        let sync_done = std::rc::Rc::new(std::cell::Cell::new(false));
        let sync_done_cb = std::rc::Rc::clone(&sync_done);
        self.launch_supervised_pty_interactive(
            crate::app::panes::LaunchPtyRequest {
                pane_id: None,
                cwd: cwd.clone(),
                wsl_cwd: wsl_cwd.clone(),
                shell_override: self.config.terminal.shell.clone(),
                command: None,
                extra_env: Vec::new(),
                size: crate::pty::TerminalSize {
                    cols: 100,
                    rows: 30,
                    cell_w,
                    cell_h,
                },
                shell_integration: self.config.terminal.shell_integration,
                allow_daemon: true,
                profile: None,
                group_name,
                target: edda::sandbox::LaunchTarget::UserShell,
                skip_process_spawn_hook: false,
                actor_identity: edda::identity::ExecutionIdentity::human_user(),
                origin: edda::execution::ExecutionOrigin::InteractiveUi,
            },
            cx,
            move |app, res, cx| match res {
                Ok(pane_id) => {
                    sync_done_cb.set(true);
                    if let Some(g) = app.tab_groups.iter_mut().find(|g| g.id == group_id) {
                        g.collapsed = false;
                    }
                    let tab_id = app.alloc_id();
                    let insert_at = app
                        .tabs
                        .iter()
                        .rposition(|t| t.group_id == Some(group_id))
                        .map_or(app.tabs.len(), |last| last + 1);
                    app.tabs.insert(
                        insert_at,
                        Tab {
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
                            group_id: Some(group_id),
                            protection_override: edda::protection::ProtectionOverride::Inherit,
                            protection_origin_hint: edda::protection::ProtectionOrigin::None,
                        },
                    );
                    app.active_tab = insert_at;
                    app.sync_tab_panes_daemon_protection(insert_at);
                    app.bump_protection_epoch();
                    app.bump_layout_version();
                    app.ensure_cursor_blink_task(cx);
                    app.sync_titlebar(cx);
                    cx.notify();
                }
                Err(crate::app::panes::LaunchPtyError::NeedsConfirmation {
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
                            wsl_cwd,
                            command: None,
                            profile: None,
                            group_id: Some(group_id),
                            use_profile_dir: false,
                            target: edda::sandbox::LaunchTarget::UserShell,
                            title: None,
                        },
                        crate::app::SpawnPlacement::TabInGroup(group_id),
                        cx,
                    );
                }
                Err(crate::app::panes::LaunchPtyError::Failed(err)) => {
                    app.show_toast(err, cx);
                }
            },
        );
        if sync_done.get() {
            self.commit_layout_change(window, cx);
        }
    }
}
