use super::*;

impl EddaApp {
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
                            crate::app::PendingOperationKind::NetworkConnect {
                                target: crate::app::NetworkConfirmTarget::SshHost {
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
                    crate::app::PendingOperationKind::NetworkConnect {
                        target: crate::app::NetworkConfirmTarget::SshHost {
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
            crate::app::panes::LaunchPtyRequest {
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
                            wsl_cwd: None,
                            command: Some((prog, args)),
                            profile: None,
                            group_id: None,
                            use_profile_dir: false,
                            target: sb_target,
                            title: Some(format!("ssh:{short}")),
                        },
                        crate::app::SpawnPlacement::NewTab,
                        cx,
                    );
                }
                Err(crate::app::panes::LaunchPtyError::Failed(err)) => {
                    app.show_toast(err, cx);
                }
            },
        );
        sync_ok.get()
    }

    pub(crate) fn execute_confirmed_network_connect(
        &mut self,
        target: crate::app::NetworkConfirmTarget,
        cx: &mut Context<Self>,
    ) {
        match target {
            crate::app::NetworkConfirmTarget::SshHost { target, auto_tmux } => {
                let _ = self.launch_ssh_host_tab(&target, auto_tmux, cx);
            }
            crate::app::NetworkConfirmTarget::SshReconnect {
                pane_id,
                target,
                auto_tmux,
            } => {
                if self.launch_ssh_reconnect_pane(pane_id, &target, auto_tmux, cx) {
                    self.sync_titlebar(cx);
                    cx.notify();
                }
            }
            crate::app::NetworkConfirmTarget::UpdateCheck => {
                self.spawn_update_check(cx);
            }
        }
    }

    pub(in crate::app) fn handle_ssh_key(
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
}
