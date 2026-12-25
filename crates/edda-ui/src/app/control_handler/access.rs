use super::*;
use crate::app::pane_access::ReadAccess;

impl EddaApp {
    pub(crate) fn sync_event_access(&self, changed: Option<PaneId>) {
        if let Some(server) = &self.control_server {
            server.sync_restricted_access(
                self.config.control.allow_read,
                &self.pane_grants,
                changed.map(|id| id.0),
                self.pane_policies
                    .iter()
                    .map(|(id, p)| (id.0, (p.access.read != ReadAccess::None, p.access.agent)))
                    .collect(),
            );
        }
    }

    pub(in crate::app) fn start_control_server(&mut self, cx: &mut Context<Self>) {
        if self.control_server.is_some() {
            return;
        }
        let (ctrl_tx, ctrl_rx) = async_channel::bounded::<PendingControlRequest>(32);
        match ControlServer::start_for_window(ctrl_tx, self.window_id) {
            Ok(server) => {
                self.control_server = Some(server);
                self.sync_event_access(None);
                cx.spawn(async move |this, cx| {
                    while let Ok(pending) = ctrl_rx.recv().await {
                        let fallback_reply = pending.reply.clone();
                        if this
                            .update(cx, |app, cx| {
                                app.dispatch_control_request(pending, cx);
                            })
                            .is_err()
                        {
                            let _ = fallback_reply.send(ControlResponse::err("edda window closed"));
                        }
                    }
                })
                .detach();
            }
            Err(err) => eprintln!("edda: control server disabled: {err}"),
        }
    }

    pub(in crate::app) fn can_read_pane(&self, pane_id: PaneId) -> bool {
        if self
            .pane_policies
            .get(&pane_id)
            .is_some_and(|p| p.access.read == ReadAccess::None)
        {
            return false;
        }
        match self.config.control.allow_read {
            ControlScope::None => false,
            ControlScope::Shared => self.pane_grant_scope(pane_id).allows_read(),
            ControlScope::All => {
                !self.pane_policies.contains_key(&pane_id)
                    || self.pane_grant_scope(pane_id).allows_read()
            }
        }
    }

    pub(in crate::app) fn can_read_pane_for(&self, pane_id: PaneId, peer_pid: Option<u32>) -> bool {
        let policy = self.pane_policies.get(&pane_id);
        if policy.is_some_and(|p| p.access.read == ReadAccess::None || !p.access.matches(peer_pid))
        {
            return false;
        }
        match self.config.control.allow_read {
            ControlScope::None => false,
            ControlScope::All if policy.is_none() => true,
            ControlScope::Shared | ControlScope::All => self
                .pane_grants
                .scope_for_full(
                    &pane_id.0.to_string(),
                    tieline::unix_now_secs(),
                    None,
                    peer_pid,
                )
                .allows_read(),
        }
    }

    pub(in crate::app) fn can_send_pane_for(&self, pane_id: PaneId, peer_pid: Option<u32>) -> bool {
        let policy = self.pane_policies.get(&pane_id);
        if policy.is_some_and(|p| !p.access.matches(peer_pid)) {
            return false;
        }
        match self.config.control.allow_send {
            ControlScope::None => false,
            ControlScope::All if policy.is_none() => true,
            ControlScope::Shared | ControlScope::All => self
                .pane_grants
                .scope_for_full(
                    &pane_id.0.to_string(),
                    tieline::unix_now_secs(),
                    None,
                    peer_pid,
                )
                .allows_write(),
        }
    }

    /// Wave 2 M5 call-in boundary: builds the confirmation response for `ControlRequest`s.
    ///
    /// Preserves `ControlErrorCode::RequiresConfirmation` (`[requires_confirmation]` -> `Denied`)
    /// for backwards compatibility while optionally carrying a `pending_id` when deferred UI
    /// confirmation (`PendingOperation::ControlOperation`) is registered.
    pub(in crate::app) fn control_requires_confirmation_response(
        &self,
        reason: impl Into<String>,
        pending_id: Option<&str>,
    ) -> ControlResponse {
        match pending_id {
            Some(pid) if !pid.trim().is_empty() => {
                ControlResponse::requires_confirmation_with_pending(reason, pid)
            }
            _ => ControlResponse::requires_confirmation(reason),
        }
    }

    /// Wave 2 M5 call-in boundary: spawns a PTY for `SpawnTab`/`SpawnSplit` passing `command`
    /// directly into the unified `launch_supervised_pty` funnel (never `spawn_pane(..., None)` + post-spawn `write_input`).
    pub(in crate::app) fn spawn_control_pty_target(
        &mut self,
        dir: &Path,
        command: Option<(&str, &[String])>,
        group_name: Option<&str>,
        identity: &edda::identity::ExecutionIdentity,
        origin: edda::execution::ExecutionOrigin,
        meta: &ControlMetaContext,
    ) -> Result<PaneId, ControlResponse> {
        let cell_w = self.cell_width_px().round() as u16;
        let cell_h = self.line_height_px().round() as u16;
        let wsl_cwd = self.active_wsl_cwd();
        let target = if command.is_none() {
            // `cmd: None` shell launches are always UserShell, even if caller sent adapter metadata.
            edda::sandbox::LaunchTarget::UserShell
        } else if let Some(canonical_id) = meta
            .adapter_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .map(crate::plugins::canonical_adapter_id)
            .filter(|id| {
                id.starts_with("com.edda.adapter.")
                    && crate::plugins::is_adapter_consented(&self.config, id)
            })
        {
            edda::sandbox::LaunchTarget::AgentAdapter {
                adapter_id: canonical_id.to_owned(),
            }
        } else {
            self.resolve_launch_target_for(meta.target_profile.as_deref(), command.map(|(p, _)| p))
        };
        self.launch_supervised_pty(crate::app::panes::LaunchPtyRequest {
            pane_id: None,
            cwd: dir.to_path_buf(),
            wsl_cwd,
            shell_override: self.config.terminal.shell.clone(),
            command: command.map(|(p, a)| (p.to_owned(), a.to_vec())),
            extra_env: Vec::new(),
            size: crate::pty::TerminalSize {
                cols: 100,
                rows: 30,
                cell_w,
                cell_h,
            },
            shell_integration: self.config.terminal.shell_integration,
            allow_daemon: true,
            profile: meta.target_profile.clone(),
            group_name: group_name.map(str::to_owned),
            target,
            skip_process_spawn_hook: true,
            actor_identity: identity.clone(),
            origin,
        })
        .map_err(|err| match err {
            crate::app::panes::LaunchPtyError::NeedsConfirmation { program, .. } => self
                .control_requires_confirmation_response(
                    format!("Process spawn '{program}' requires confirmation by policy"),
                    None,
                ),
            crate::app::panes::LaunchPtyError::Failed(msg) => {
                let lower = msg.to_ascii_lowercase();
                if lower.contains("requires confirmation") {
                    self.control_requires_confirmation_response(msg, None)
                } else if lower.contains("blocked by policy") || lower.contains("sandbox refused") {
                    ControlResponse::protected_denied(msg)
                } else {
                    ControlResponse::err(msg)
                }
            }
        })
    }

    pub(super) fn resolve_control_command(
        &self,
        cmd: Option<&str>,
    ) -> Option<(String, Vec<String>)> {
        let trimmed = cmd.map(str::trim).filter(|s| !s.is_empty())?;
        let shell = self
            .config
            .terminal
            .shell
            .as_deref()
            .map(str::to_owned)
            .unwrap_or_else(crate::platform::default_shell);
        Some(crate::workspaces::workspace_command_args(&shell, trimmed))
    }
}
