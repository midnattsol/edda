use super::EddaApp;
use crate::i18n::Language;
use crate::pane::PaneId;
use crate::pty::PtySession;
use gpui::{Context, Window};

impl EddaApp {
    /// Launches an external plugin executable from `~/.config/edda/plugins/` in a dedicated
    /// ephemeral local tab (never persisted in `edda daemon` so high-FPS TUI/graphics plugins
    /// like `edda-arcade` cannot keep streaming into background replay buffers after window close).
    pub fn launch_plugin(
        &mut self,
        name: String,
        path: &std::path::Path,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let cwd = self.active_cwd();
        let cell_w_f = self.cell_width_px();
        let cell_h_f = self.line_height_px();
        let vp = window.viewport_size();
        let border = if window.is_maximized() { 0.0 } else { 1.0 };
        let avail_w = (f32::from(vp.width) - border * 2.0).max(200.0);
        let avail_h = (f32::from(vp.height) - super::TITLEBAR_HEIGHT - border * 2.0).max(100.0);
        let (cols, rows) = super::session_io::estimate_cols_rows(
            avail_w,
            avail_h,
            self.config.window.padding_x,
            self.config.window.padding_y,
            cell_w_f,
            cell_h_f,
        );
        let prog = path.to_string_lossy().into_owned();
        let target = edda::sandbox::LaunchTarget::PluginCommand {
            plugin_id: name.clone(),
        };
        let sync_done = std::rc::Rc::new(std::cell::Cell::new(false));
        let sync_done_cb = std::rc::Rc::clone(&sync_done);
        self.launch_supervised_pty_interactive(
            super::panes::LaunchPtyRequest {
                pane_id: None,
                cwd: cwd.clone(),
                wsl_cwd: None,
                shell_override: self.config.terminal.shell.clone(),
                command: Some((prog.clone(), Vec::new())),
                extra_env: Vec::new(),
                size: crate::pty::TerminalSize {
                    cols,
                    rows,
                    cell_w: cell_w_f.round() as u16,
                    cell_h: cell_h_f.round() as u16,
                },
                shell_integration: self.config.terminal.shell_integration,
                allow_daemon: false,
                profile: None,
                group_name: None,
                target: target.clone(),
                skip_process_spawn_hook: false,
                actor_identity: edda::identity::ExecutionIdentity::human_user(),
                origin: edda::execution::ExecutionOrigin::InteractiveUi,
            },
            cx,
            move |app, res, cx| match res {
                Ok(pane_id) => {
                    sync_done_cb.set(true);
                    app.push_pane_tab(pane_id);
                    if let Some(tab) = app.tabs.last_mut() {
                        tab.custom_title = Some(name);
                    }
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
                            command: Some((prog, Vec::new())),
                            profile: None,
                            group_id: None,
                            use_profile_dir: false,
                            target,
                            title: Some(name),
                        },
                        super::SpawnPlacement::Plugin { pane_id: None },
                        cx,
                    );
                }
                Err(super::panes::LaunchPtyError::Failed(err)) => {
                    eprintln!("edda: plugin launch failed: {err}");
                    app.show_toast(
                        crate::i18n::strings(app.language())
                            .pty_spawn_failed
                            .to_owned(),
                        cx,
                    );
                }
            },
        );
        if sync_done.get() {
            self.commit_layout_change(window, cx);
            window.focus(&self.focus, cx);
        }
    }

    /// Pastes (and optionally executes) a configured snippet in the active pane
    /// (respecting Broadcast mode and Protected Mode confirmation gates).
    pub fn run_snippet(&mut self, snippet: &crate::config::SnippetConfig, cx: &mut Context<Self>) {
        if snippet.text.is_empty() {
            return;
        }
        self.write_paste_or_execute_to_active_targets(
            &snippet.text,
            snippet.run,
            edda::policy::WriteSource::Snippet,
            cx,
        );
        cx.notify();
    }

    /// Handles external file/folder drops: if the active pane is an SSH session (via Edda SSH or a
    /// manual `ssh` child process), uploads via `scp` (automatically `-r` when any dropped item is
    /// a directory) into the remote OSC 7 CWD (or `~`); otherwise pastes shell-escaped local paths.
    pub fn handle_external_drop(&mut self, paths: &[std::path::PathBuf], cx: &mut Context<Self>) {
        if paths.is_empty() {
            return;
        }
        let active_id = self.active_pane_id();
        let ssh_target = active_id.and_then(|id| {
            self.pane_ssh
                .get(&id)
                .and_then(|info| crate::ssh_transfer::parse_ssh_target(&info.target))
                .or_else(|| {
                    self.panes
                        .get(&id)
                        .and_then(PtySession::shell_pid)
                        .and_then(crate::ssh_transfer::detect_active_ssh_target)
                })
        });

        let Some(target) = ssh_target else {
            let escaped: Vec<String> = paths
                .iter()
                .map(|p| super::render::shell_escape_path(&p.to_string_lossy()))
                .collect();
            self.write_paste_or_execute_to_active_targets(
                &format!("{} ", escaped.join(" ")),
                false,
                edda::policy::WriteSource::Drop,
                cx,
            );
            return;
        };

        let osc7_remote = active_id
            .and_then(|id| self.panes.get(&id))
            .and_then(PtySession::osc7_location)
            .filter(|loc| loc.is_remote && loc.path.starts_with('/'))
            .map(|loc| loc.path);
        let (snap_title, visible_lines) = if osc7_remote.is_none()
            && let Some(s) = active_id.and_then(|id| self.snapshots.get(&id))
        {
            let mut tail: Vec<String> = s
                .lines
                .iter()
                .rev()
                .map(|l| l.plain_text())
                .filter(|l| !l.trim().is_empty())
                .take(4)
                .collect();
            tail.reverse();
            (s.title.clone(), tail)
        } else {
            (String::new(), Vec::new())
        };
        let remote_dir = crate::ssh_transfer::resolve_remote_cwd(
            osc7_remote.as_deref(),
            &snap_title,
            &visible_lines,
        );
        let label = crate::ssh_transfer::summarize_drop_label(paths);
        let dest_display = format!("{}:{remote_dir}", target.destination);
        let uploading_msg = if self.language() == Language::En {
            format!("↑ Uploading {label} → {dest_display}…")
        } else {
            format!("↑ Subiendo {label} → {dest_display}…")
        };
        self.show_toast(uploading_msg, cx);

        let local_paths = paths.to_vec();
        let bg = cx.background_executor().clone();
        cx.spawn(async move |this, cx| {
            let res = bg
                .spawn(async move {
                    crate::ssh_transfer::run_scp_upload(&target, &local_paths, &remote_dir)
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                let en = app.language() == Language::En;
                let msg = match res {
                    Ok(()) if en => format!("✓ Uploaded {label} → {dest_display}"),
                    Ok(()) => format!("✓ Subido {label} → {dest_display}"),
                    Err(err) if en => format!("✗ SCP failed: {err}"),
                    Err(err) => format!("✗ Error SCP: {err}"),
                };
                app.show_toast(msg, cx);
            });
        })
        .detach();
    }

    /// Reconnects an exited SSH pane in place, preserving its tab, split position, and title.
    pub fn reconnect_ssh_pane(
        &mut self,
        pane_id: PaneId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(info) = self.pane_ssh.get(&pane_id).cloned() else {
            return;
        };
        let actor = (
            edda::identity::ExecutionIdentity::human_user(),
            edda::execution::ExecutionOrigin::InteractiveUi,
        );
        if self
            .execution_coordinator
            .is_hook_interested(edda::execution::ExecutionHookKind::BeforeNetworkRequest)
        {
            let target_str = info.target.clone();
            let auto_tmux = info.auto_tmux;
            self.evaluate_execution_hook_async(
                (
                    edda::execution::ExecutionHookKind::BeforeNetworkRequest,
                    edda::execution::ExecutionAction::NetworkRequest,
                    Some(pane_id),
                    actor,
                ),
                (target_str.as_bytes().to_vec(), Some(target_str.clone())),
                cx,
                move |app, req, verdict, cx| match verdict.decision {
                    edda::execution::ExecutionDecision::Allow => {
                        if app.launch_ssh_reconnect_pane(pane_id, &target_str, auto_tmux, cx) {
                            app.bump_layout_version();
                            app.ensure_cursor_blink_task(cx);
                            app.sync_titlebar(cx);
                            cx.notify();
                        }
                    }
                    edda::execution::ExecutionDecision::Confirm => {
                        app.enqueue_pending_operation(
                            req,
                            verdict,
                            (
                                format!("{} ({target_str})", app.ui_strings().ssh_retry_confirm),
                                app.ui_strings().ssh_retry_reason.to_owned(),
                                target_str.clone(),
                                vec![pane_id],
                            ),
                            super::PendingOperationKind::NetworkConnect {
                                target: super::NetworkConfirmTarget::SshReconnect {
                                    pane_id,
                                    target: target_str,
                                    auto_tmux,
                                },
                            },
                            cx,
                        );
                    }
                    edda::execution::ExecutionDecision::Deny => {
                        app.show_toast(app.ui_strings().ssh_retry_denied.to_owned(), cx);
                    }
                },
            );
            return;
        }
        let (req, verdict) = self.evaluate_execution_hook_full(
            edda::execution::ExecutionHookKind::BeforeNetworkRequest,
            edda::execution::ExecutionAction::NetworkRequest,
            Some(pane_id),
            actor,
            info.target.as_bytes(),
            Some(&info.target),
        );
        match verdict.decision {
            edda::execution::ExecutionDecision::Allow => {}
            edda::execution::ExecutionDecision::Confirm => {
                self.enqueue_pending_operation(
                    req,
                    verdict,
                    (
                        format!("{} ({})", self.ui_strings().ssh_retry_confirm, info.target),
                        self.ui_strings().ssh_retry_reason.to_owned(),
                        info.target.clone(),
                        vec![pane_id],
                    ),
                    super::PendingOperationKind::NetworkConnect {
                        target: super::NetworkConfirmTarget::SshReconnect {
                            pane_id,
                            target: info.target,
                            auto_tmux: info.auto_tmux,
                        },
                    },
                    cx,
                );
                return;
            }
            edda::execution::ExecutionDecision::Deny => {
                self.show_toast(self.ui_strings().ssh_retry_denied.to_owned(), cx);
                return;
            }
        }
        if self.launch_ssh_reconnect_pane(pane_id, &info.target, info.auto_tmux, cx) {
            self.commit_layout_change(window, cx);
        }
    }

    pub(crate) fn launch_ssh_reconnect_pane(
        &mut self,
        pane_id: PaneId,
        target: &str,
        auto_tmux: bool,
        cx: &mut Context<Self>,
    ) -> bool {
        let (prog, args) = crate::ui::ssh::build_ssh_command(target, auto_tmux);
        let cwd = crate::platform::home_dir().unwrap_or_else(|| std::path::PathBuf::from("/"));
        let cell_w = self.cell_width_px().round() as u16;
        let cell_h = self.line_height_px().round() as u16;
        let sb_target = edda::sandbox::LaunchTarget::SshSession {
            destination: target.to_owned(),
        };
        let target_owned = target.to_owned();
        let sync_ok = std::rc::Rc::new(std::cell::Cell::new(false));
        let sync_ok_cb = std::rc::Rc::clone(&sync_ok);
        self.launch_supervised_pty_interactive(
            super::panes::LaunchPtyRequest {
                pane_id: Some(pane_id),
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
                Ok(_) => {
                    sync_ok_cb.set(true);
                    app.teardown_tmux_gateway(pane_id, None, cx);
                    let msg = if app.language() == Language::En {
                        format!("Reconnecting SSH: {target_owned}")
                    } else {
                        format!("Reconectando SSH: {target_owned}")
                    };
                    app.show_toast(msg, cx);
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
                            title: None,
                        },
                        super::SpawnPlacement::SshReconnect { pane_id },
                        cx,
                    );
                }
                Err(super::panes::LaunchPtyError::Failed(err)) => {
                    let msg = if app.language() == Language::En {
                        format!("SSH reconnect failed: {err}")
                    } else {
                        format!("Error al reconectar SSH: {err}")
                    };
                    app.show_toast(msg, cx);
                }
            },
        );
        sync_ok.get()
    }
}
