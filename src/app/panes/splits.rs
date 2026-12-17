use super::*;

impl EddaApp {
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
        prepared: &crate::app::profiles::Prepared,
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
        let wsl_cwd = self.active_wsl_cwd();
        let mut req = match self.build_configured_launch_request(
            cwd,
            wsl_cwd.clone(),
            command,
            profile.as_deref().map(|id| (id, prepared)),
            false,
        ) {
            Ok(r) => r,
            Err(err) => {
                self.show_toast(err.into_message(), cx);
                return;
            }
        };
        let spawn_target = req.target.clone();
        let cwd_buf = cwd.to_path_buf();
        let cmd_owned = command.map(|(p, a)| (p.to_owned(), a.to_vec()));
        let active_tab = self.active_tab;
        let group_id = self.tabs.get(active_tab).and_then(|t| t.group_id);
        req.group_name = group_id
            .and_then(|id| self.tab_group(id))
            .map(|g| g.name.clone());
        let sync_done = std::rc::Rc::new(std::cell::Cell::new(false));
        let sync_done_cb = std::rc::Rc::clone(&sync_done);
        let missing_for_cb = missing_profile.clone();
        self.launch_supervised_pty_interactive(req, cx, move |app, res, cx| match res {
            Ok(new_pane) => {
                sync_done_cb.set(true);
                let tab_idx = app
                    .tabs
                    .iter()
                    .position(|t| t.root.contains(target))
                    .unwrap_or(app.active_tab);
                if let Some(tab) = app.tabs.get_mut(tab_idx)
                    && tab.root.split(target, axis, split_id, new_pane)
                {
                    tab.focused_pane = new_pane;
                    tab.zoomed = false;
                }
                app.sync_tab_panes_daemon_protection(tab_idx);
                app.bump_protection_epoch();
                if let Some(missing) = missing_for_cb {
                    let msg = match app.language() {
                        crate::i18n::Language::En => {
                            format!("Profile '{missing}' was removed; split opened with default shell.")
                        }
                        crate::i18n::Language::Es => {
                            format!(
                                "El perfil '{missing}' fue eliminado; el panel se abrió con la shell por defecto."
                            )
                        }
                    };
                    app.show_toast(msg, cx);
                }
                app.reset_cursor_blink(cx);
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
                        profile,
                        group_id,
                        use_profile_dir: false,
                        target: spawn_target,
                        title: None,
                    },
                    SpawnPlacement::Split {
                        target_pane: target,
                        axis,
                    },
                    cx,
                );
            }
            Err(LaunchPtyError::Failed(error)) => {
                app.show_toast(error, cx);
            }
        });
        if sync_done.get() {
            self.commit_layout_change(window, cx);
        }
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
}
