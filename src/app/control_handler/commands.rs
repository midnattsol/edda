use super::*;

impl EddaApp {
    pub(in crate::app) fn handle_control_request(
        &mut self,
        req: ControlRequest,
        exec_ctx: &ControlExecCtx<'_>,
        cx: &mut Context<Self>,
    ) -> ControlResponse {
        use serde_json::json;
        let peer_pid = exec_ctx.peer_pid;
        let meta = exec_ctx.meta;
        let targets = exec_ctx.targets;

        match req {
            ControlRequest::Describe => {
                let ws = self.active_cwd().to_string_lossy().into_owned();
                let manifest = crate::control::edda_manifest(Some(ws));
                let protected_tabs = (0..self.tabs.len())
                    .filter(|&i| self.tab_protection(i).protected)
                    .count();
                ControlResponse::ok(json!({
                    "manifest": manifest,
                    "compact": manifest.to_compact_text(),
                    "any_protected": protected_tabs > 0,
                    "protected_tabs": protected_tabs,
                }))
            }
            ControlRequest::List => {
                let mut accessible = Vec::new();
                let mut private_count = 0usize;
                for (tab_idx, tab) in self.tabs.iter().enumerate() {
                    let group_name = tab
                        .group_id
                        .and_then(|gid| self.tab_group(gid))
                        .map(|g| g.name.clone());
                    let mut pane_ids = Vec::new();
                    tab.root.for_each_leaf(&mut |id| pane_ids.push(id));
                    for pane_id in pane_ids {
                        if !self.can_read_pane_for(pane_id, peer_pid)
                            && !self.can_send_pane_for(pane_id, peer_pid)
                        {
                            private_count += 1;
                            continue;
                        }
                        let title = self
                            .snapshots
                            .get(&pane_id)
                            .map(|s| s.title.clone())
                            .unwrap_or_default();
                        let cwd = self
                            .panes
                            .get(&pane_id)
                            .and_then(PtySession::current_cwd)
                            .map(|p| p.to_string_lossy().into_owned());
                        let activity =
                            self.panes
                                .get(&pane_id)
                                .map_or("idle", |s| match s.activity_state() {
                                    PaneActivity::Idle => "idle",
                                    PaneActivity::Working => "working",
                                    PaneActivity::NeedsAttention => "needs_attention",
                                });
                        let eff = self.tab_protection(tab_idx);
                        accessible.push(json!({
                            "pane_id": pane_id.0,
                            "tab_index": tab_idx,
                            "active": tab_idx == self.active_tab && tab.focused_pane == pane_id,
                            "title": title,
                            "cwd": cwd,
                            "group": group_name,
                            "shared": self.pane_grant_scope(pane_id) != tieline::CapabilityScope::None,
                            "scope": self.pane_grant_scope(pane_id),
                            "allow_protected": self.pane_allows_protected_write(pane_id),
                            "protected": eff.protected,
                            "protection_origin": eff.origin,
                            "activity": activity,
                        }));
                    }
                }
                ControlResponse::ok(json!({
                    "panes": accessible,
                    "private_panes": private_count,
                }))
            }
            ControlRequest::Read {
                pane_id,
                lines,
                redact,
                cursor,
                max_bytes,
            } => {
                let Some(target) = pane_id
                    .map(PaneId)
                    .or_else(|| targets.panes.first().copied())
                else {
                    return ControlResponse::err("no active pane");
                };
                let Some(session) = self.panes.get(&target) else {
                    return ControlResponse::err(format!("pane {} not found", target.0));
                };
                if let Err(resp) = check_pane_ownership_then_access(
                    true,
                    self.can_read_pane_for(target, peer_pid),
                    target.0,
                    || {
                        let hint = crate::i18n::strings(self.language()).ctl_mcp_disabled_hint;
                        format!("pane {} is private ({hint})", target.0)
                    },
                ) {
                    return resp;
                }
                let (raw, base_cursor) = session.recent_text_with_cursor(lines);
                let raw_lines: Vec<String> = raw.lines().map(str::to_owned).collect();
                let delta = tieline::slice_delta_lines(
                    &raw_lines,
                    base_cursor,
                    cursor,
                    max_bytes.unwrap_or(0),
                );
                let (text, redacted_count) = if redact {
                    redact_secrets(&delta.text)
                } else {
                    (delta.text, 0)
                };
                let eff = self.pane_protection(target);
                self.record_agent_audit(peer_pid, "read", format!("pane #{} ({lines}L)", target.0));
                ControlResponse::ok(json!({
                    "pane_id": target.0,
                    "text": text,
                    "cursor": delta.next_cursor,
                    "truncated": delta.truncated,
                    "redacted_secrets": redacted_count,
                    "protected": eff.protected,
                    "protection_origin": eff.origin,
                }))
            }
            ControlRequest::Status { pane_id } => {
                let Some(target) = pane_id
                    .map(PaneId)
                    .or_else(|| targets.panes.first().copied())
                else {
                    return ControlResponse::err("no active pane");
                };
                let Some(session) = self.panes.get(&target) else {
                    return ControlResponse::err(format!("pane {} not found", target.0));
                };
                if let Err(resp) = check_pane_ownership_then_access(
                    true,
                    self.can_read_pane_for(target, peer_pid),
                    target.0,
                    || format!("pane {} is private", target.0),
                ) {
                    return resp;
                }
                let snap = self.snapshots.get(&target).map(|s| s.as_ref());
                let live = session.live_status(snap, false);
                let status_str = match live {
                    crate::pty::PaneLiveStatus::Working { .. } => "working",
                    crate::pty::PaneLiveStatus::NeedsInput { .. } => "needs_input",
                    crate::pty::PaneLiveStatus::Failed { .. } => "failed",
                    crate::pty::PaneLiveStatus::Done => "done",
                    crate::pty::PaneLiveStatus::Idle => "idle",
                };
                let eff = self.pane_protection(target);
                let shell_cap = self.shell_capability_for_pane(target);
                let (tail, _) = redact_secrets(&session.recent_plain_text(12));
                let fidelity = shell_cap.map(|c| match c.osc133_preexec {
                    crate::pty::TelemetryFidelity::Exact => "exact",
                    crate::pty::TelemetryFidelity::Partial => "partial",
                    crate::pty::TelemetryFidelity::None => "none",
                });
                let transport = shell_cap.map(|c| match c.transport {
                    crate::pty::ShellTransport::Zsh => "zsh",
                    crate::pty::ShellTransport::Bash => "bash",
                    crate::pty::ShellTransport::Fish => "fish",
                    crate::pty::ShellTransport::Pwsh => "pwsh",
                    crate::pty::ShellTransport::Cmd => "cmd",
                    crate::pty::ShellTransport::Ssh => "ssh",
                    crate::pty::ShellTransport::Wsl => "wsl",
                    crate::pty::ShellTransport::Tmux => "tmux",
                    crate::pty::ShellTransport::Unknown => "unknown",
                });
                ControlResponse::ok(json!({
                    "pane_id": target.0,
                    "status": status_str,
                    "tail": tail,
                    "protected": eff.protected,
                    "protection_origin": eff.origin,
                    "shell_transport": transport,
                    "telemetry_fidelity": fidelity,
                    "can_prevent_command_exec": shell_cap.is_some_and(|c| c.can_prevent_command_exec),
                }))
            }
            ControlRequest::Wait { .. } => {
                ControlResponse::err("wait is handled on the control worker")
            }
            ControlRequest::Send { pane_id, text } => {
                let target = PaneId(pane_id);
                if let Err(resp) = check_pane_ownership_then_access(
                    self.panes.contains_key(&target),
                    self.can_send_pane_for(target, peer_pid),
                    target.0,
                    || {
                        let hint = crate::i18n::strings(self.language()).ctl_mcp_disabled_hint;
                        format!("pane {} is private ({hint})", target.0)
                    },
                ) {
                    return resp;
                }
                self.finish_control_send(target, &text, peer_pid)
            }
            ControlRequest::ProposeSend {
                pane_id,
                text,
                reason,
            } => {
                let target = PaneId(pane_id);
                if let Err(resp) = check_pane_ownership_then_access(
                    self.panes.contains_key(&target),
                    self.can_read_pane_for(target, peer_pid)
                        || self.can_send_pane_for(target, peer_pid),
                    target.0,
                    || {
                        format!(
                            "pane {} is private (share pane as ReadOnly or ReadWrite to propose commands)",
                            target.0
                        )
                    },
                ) {
                    return resp;
                }
                self.finish_control_propose_send(target, text, reason, peer_pid, cx)
            }
            ControlRequest::SpawnTab {
                group,
                color,
                cwd,
                cmd,
                share,
            } => {
                if !self.config.control.allow_spawn {
                    return ControlResponse::err("spawning tabs is disabled in [control]");
                }
                let group_name = group
                    .as_deref()
                    .map(|name| name.trim().to_owned())
                    .filter(|name| !name.is_empty());
                let dir = cwd
                    .map(PathBuf::from)
                    .filter(|p| p.is_dir())
                    .unwrap_or_else(|| self.active_cwd());
                let command = self.resolve_control_command(cmd.as_deref());
                self.finish_control_spawn_tab(
                    ControlSpawnPlan {
                        dir,
                        command,
                        group_name,
                        color,
                        share,
                        peer_pid,
                        identity: exec_ctx.identity.clone(),
                        origin: exec_ctx.origin,
                        meta: meta.clone(),
                    },
                    cx,
                )
            }
            ControlRequest::SpawnSplit {
                axis,
                pane_id,
                cwd,
                cmd,
                share,
            } => {
                if !self.config.control.allow_spawn {
                    return ControlResponse::err("spawning splits is disabled in [control]");
                }
                let target = pane_id
                    .map(PaneId)
                    .or_else(|| targets.panes.first().copied());
                let Some(target) = target else {
                    return ControlResponse::err("no active pane to split");
                };
                if !self.tabs.iter().any(|t| t.root.contains(target)) {
                    return ControlResponse::err(format!("pane {} not found", target.0));
                }
                self.finish_control_spawn_split(
                    ControlSpawnSplitArgs {
                        axis,
                        pane_id: Some(target.0),
                        cwd,
                        cmd,
                        share,
                        peer_pid,
                        identity: exec_ctx.identity.clone(),
                        origin: exec_ctx.origin,
                        meta: meta.clone(),
                    },
                    cx,
                )
            }
            ControlRequest::Notify { pane_id, message } => {
                let notify_panes: Vec<PaneId> = if let Some(pid) = pane_id {
                    vec![PaneId(pid)]
                } else {
                    targets.panes.clone()
                };
                for pid in notify_panes {
                    if let Some((idx, tab)) = self
                        .tabs
                        .iter_mut()
                        .enumerate()
                        .find(|(_, t)| t.root.contains(pid))
                        && idx != self.active_tab
                    {
                        tab.needs_attention = true;
                        self.sync_titlebar(cx);
                    }
                }
                self.show_toast(message, cx);
                ControlResponse::ok(json!({ "notified": true }))
            }
        }
    }
}
