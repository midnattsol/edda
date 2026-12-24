use super::*;

impl EddaApp {
    pub(in crate::app) fn spawn_tab_with_command(
        &mut self,
        cwd: &Path,
        command: Option<(&str, &[String])>,
        cx: &mut Context<Self>,
    ) -> Option<&mut Tab> {
        let wsl_cwd = self.active_wsl_cwd();
        let req = match self.build_configured_launch_request(
            cwd,
            wsl_cwd.clone(),
            command,
            None,
            false,
        ) {
            Ok(r) => r,
            Err(err) => {
                let msg = err.into_message();
                eprintln!("edda: {msg}");
                self.show_toast(
                    crate::i18n::strings(self.language())
                        .pty_spawn_failed
                        .to_owned(),
                    cx,
                );
                return None;
            }
        };
        let target = req.target.clone();
        let cwd_buf = cwd.to_path_buf();
        let cmd_owned = command.map(|(p, a)| (p.to_owned(), a.to_vec()));
        let spawned_sync = std::rc::Rc::new(std::cell::Cell::new(false));
        let spawned_sync_cb = std::rc::Rc::clone(&spawned_sync);
        self.launch_supervised_pty_interactive(req, cx, move |app, res, cx| match res {
            Ok(pane_id) => {
                app.push_pane_tab(pane_id);
                spawned_sync_cb.set(true);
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
                        cwd: cwd_buf,
                        wsl_cwd,
                        command: cmd_owned,
                        profile: None,
                        group_id: None,
                        use_profile_dir: false,
                        target,
                        title: None,
                    },
                    SpawnPlacement::NewTab,
                    cx,
                );
            }
            Err(LaunchPtyError::Failed(err)) => {
                eprintln!("edda: {err}");
                app.show_toast(
                    crate::i18n::strings(app.language())
                        .pty_spawn_failed
                        .to_owned(),
                    cx,
                );
            }
        });
        if spawned_sync.get() {
            self.tabs.last_mut()
        } else {
            None
        }
    }

    pub(in crate::app) fn push_pane_tab(&mut self, pane_id: PaneId) {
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
            protection_override: edda::protection::ProtectionOverride::Inherit,
            protection_origin_hint: edda::protection::ProtectionOrigin::None,
        });
        self.active_tab = self.tabs.len() - 1;
        self.bump_protection_epoch();
    }

    pub fn new_tab(&mut self, window: &Window, cx: &mut Context<Self>) {
        if self.settings_overlay.is_some() {
            return;
        }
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
        if self.settings_overlay.is_some() {
            return;
        }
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
            self.notify_tab_focused_plugin_event();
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
            self.sync_bridge_snapshot();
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
}
