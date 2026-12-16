//! Local `tieline/1` IPC server lifecycle and `handle_control_request` dispatch.

use std::path::PathBuf;

use gpui::Context;

use crate::config::ControlScope;
use crate::control::{ControlRequest, ControlResponse, ControlServer, PendingControlRequest};
use crate::llm::redact_secrets;
use crate::pane::{PaneId, PaneNode, SplitAxis, SplitId};
use crate::pty::{PaneActivity, PtySession};
use crate::theme::TAB_GROUP_COLOR_COUNT;

use super::{EddaApp, PaneProposal, Tab, TabGroup};

fn redact_proposal_payload(text: &str, reason: Option<&str>) -> (String, Option<String>) {
    let (redacted_text, _) = redact_secrets(text);
    let redacted_reason = reason.map(|r| redact_secrets(r).0);
    (redacted_text, redacted_reason)
}

fn check_pane_ownership_then_access(
    pane_exists: bool,
    access_allowed: bool,
    pane_id: u64,
    private_msg: impl FnOnce() -> String,
) -> Result<(), ControlResponse> {
    if !pane_exists {
        return Err(ControlResponse::err(format!("pane {pane_id} not found")));
    }
    if !access_allowed {
        return Err(ControlResponse::err(private_msg()));
    }
    Ok(())
}

impl EddaApp {
    pub(super) fn start_control_server(&mut self, cx: &mut Context<Self>) {
        if self.control_server.is_some() {
            return;
        }
        let (ctrl_tx, ctrl_rx) = async_channel::bounded::<PendingControlRequest>(32);
        match ControlServer::start(ctrl_tx) {
            Ok(server) => {
                self.control_server = Some(server);
                cx.spawn(async move |this, cx| {
                    while let Ok(pending) = ctrl_rx.recv().await {
                        let resp = this
                            .update(cx, |app, cx| {
                                app.handle_control_request(pending.request, pending.peer_pid, cx)
                            })
                            .unwrap_or_else(|_| ControlResponse::err("edda window closed"));
                        let _ = pending.reply.send(resp);
                    }
                })
                .detach();
            }
            Err(err) => eprintln!("edda: control server disabled: {err}"),
        }
    }

    pub(super) fn can_read_pane(&self, pane_id: PaneId) -> bool {
        match self.config.control.allow_read {
            ControlScope::None => false,
            ControlScope::Shared => self.pane_grant_scope(pane_id).allows_read(),
            ControlScope::All => true,
        }
    }

    pub(super) fn can_read_pane_for(&self, pane_id: PaneId, peer_pid: Option<u32>) -> bool {
        match self.config.control.allow_read {
            ControlScope::None => false,
            ControlScope::Shared => self
                .pane_grants
                .scope_for_full(
                    &pane_id.0.to_string(),
                    tieline::unix_now_secs(),
                    None,
                    peer_pid,
                )
                .allows_read(),
            ControlScope::All => true,
        }
    }

    pub(super) fn can_send_pane_for(&self, pane_id: PaneId, peer_pid: Option<u32>) -> bool {
        match self.config.control.allow_send {
            ControlScope::None => false,
            ControlScope::Shared => self
                .pane_grants
                .scope_for_full(
                    &pane_id.0.to_string(),
                    tieline::unix_now_secs(),
                    None,
                    peer_pid,
                )
                .allows_write(),
            ControlScope::All => true,
        }
    }

    pub(super) fn handle_control_request(
        &mut self,
        req: ControlRequest,
        peer_pid: Option<u32>,
        cx: &mut Context<Self>,
    ) -> ControlResponse {
        use serde_json::json;

        match req {
            ControlRequest::Describe => {
                let ws = self.active_cwd().to_string_lossy().into_owned();
                let manifest = crate::control::edda_manifest(Some(ws));
                ControlResponse::ok(json!({
                    "manifest": manifest,
                    "compact": manifest.to_compact_text(),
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
                        accessible.push(json!({
                            "pane_id": pane_id.0,
                            "tab_index": tab_idx,
                            "active": tab_idx == self.active_tab && tab.focused_pane == pane_id,
                            "title": title,
                            "cwd": cwd,
                            "group": group_name,
                            "shared": self.pane_grant_scope(pane_id) != tieline::CapabilityScope::None,
                            "scope": self.pane_grant_scope(pane_id),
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
                let Some(target) = pane_id.map(PaneId).or_else(|| self.active_pane_id()) else {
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
                self.record_agent_audit(peer_pid, "read", format!("pane #{} ({lines}L)", target.0));
                ControlResponse::ok(json!({
                    "pane_id": target.0,
                    "text": text,
                    "cursor": delta.next_cursor,
                    "truncated": delta.truncated,
                    "redacted_secrets": redacted_count,
                }))
            }
            ControlRequest::Status { pane_id } => {
                let Some(target) = pane_id.map(PaneId).or_else(|| self.active_pane_id()) else {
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
                let (tail, _) = redact_secrets(&session.recent_plain_text(12));
                ControlResponse::ok(json!({
                    "pane_id": target.0,
                    "status": status_str,
                    "tail": tail,
                }))
            }
            ControlRequest::Wait { .. } => {
                ControlResponse::err("wait is handled on the control worker")
            }
            ControlRequest::Send { pane_id, text } => {
                let target = PaneId(pane_id);
                let Some(session) = self.panes.get(&target) else {
                    return ControlResponse::err(format!("pane {} not found", target.0));
                };
                if let Err(resp) = check_pane_ownership_then_access(
                    true,
                    self.can_send_pane_for(target, peer_pid),
                    target.0,
                    || {
                        let hint = crate::i18n::strings(self.language()).ctl_mcp_disabled_hint;
                        format!("pane {} is private ({hint})", target.0)
                    },
                ) {
                    return resp;
                }
                if let Err(error) = session.try_write_input(text.as_bytes()) {
                    return ControlResponse::err(format!("pane {}: {error}", target.0));
                }
                self.record_agent_audit(
                    peer_pid,
                    "send",
                    format!("pane #{} ({}B)", target.0, text.len()),
                );
                ControlResponse::ok(json!({ "pane_id": target.0, "bytes": text.len() }))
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
                let agent_name = peer_pid.and_then(crate::control::resolve_peer_name);
                let (redacted_text, redacted_reason) =
                    redact_proposal_payload(&text, reason.as_deref());
                let preview = redacted_text.trim().to_owned();
                self.pending_proposals.insert(
                    target,
                    PaneProposal {
                        text,
                        reason,
                        agent_name: agent_name.clone(),
                    },
                );
                if let Some((tab_idx, tab)) = self
                    .tabs
                    .iter_mut()
                    .enumerate()
                    .find(|(_, t)| t.root.contains(target))
                    && tab_idx != self.active_tab
                {
                    tab.needs_attention = true;
                }
                if let Some(srv) = &self.control_server {
                    srv.publish_event(
                        "pane.proposal",
                        json!({
                            "pane_id": target.0,
                            "text": redacted_text,
                            "reason": redacted_reason,
                            "agent": agent_name,
                        }),
                    );
                }
                let s = crate::i18n::strings(self.language());
                let who = agent_name.as_deref().unwrap_or(s.agent_fallback);
                let audit_detail = match redacted_reason.as_deref() {
                    Some(r) if !r.trim().is_empty() => {
                        format!("pane #{}: {preview} ({})", target.0, r.trim())
                    }
                    _ => format!("pane #{}: {preview}", target.0),
                };
                self.record_agent_audit(peer_pid, "propose", audit_detail);
                self.show_toast(format!("⚡ {} ({who}): {preview}", s.proposal_prefix), cx);
                ControlResponse::ok(json!({
                    "pane_id": target.0,
                    "proposed": true,
                    "pending_approval": true,
                }))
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
                let dir = cwd
                    .map(PathBuf::from)
                    .filter(|p| p.is_dir())
                    .unwrap_or_else(|| self.active_cwd());
                let Some(pane_id) = self.spawn_pane(&dir, None) else {
                    return ControlResponse::err("failed to spawn PTY");
                };
                if share {
                    let mut grant = tieline::Grant::permanent(tieline::CapabilityScope::ReadWrite);
                    if let Some(pid) = peer_pid {
                        grant = grant.with_pid(pid);
                        let name = crate::control::resolve_peer_name(pid)
                            .unwrap_or_else(|| format!("pid:{pid}"));
                        self.pane_owners.insert(pane_id, (pid, name));
                    }
                    self.pane_grants.set(pane_id.0.to_string(), grant);
                    self.has_pane_grants = true;
                }
                let group = group
                    .map(|name| name.trim().to_owned())
                    .filter(|name| !name.is_empty());
                let group_id = group.map(|name| {
                    if let Some(existing) = self.tab_groups.iter().find(|g| g.name == name) {
                        existing.id
                    } else {
                        let gid = self.alloc_id();
                        let color_idx = color
                            .unwrap_or((self.tab_groups.len() as u8) % TAB_GROUP_COLOR_COUNT)
                            % TAB_GROUP_COLOR_COUNT;
                        self.tab_groups.push(TabGroup {
                            profile: None,
                            id: gid,
                            name,
                            color_idx,
                            collapsed: false,
                        });
                        gid
                    }
                });
                if let Some(gid) = group_id
                    && let Some(g) = self.tab_groups.iter_mut().find(|g| g.id == gid)
                {
                    g.collapsed = false;
                }
                let tab_id = self.alloc_id();
                let insert_at = group_id
                    .and_then(|gid| self.tabs.iter().rposition(|t| t.group_id == Some(gid)))
                    .map_or(self.tabs.len(), |last| last + 1);
                self.tabs.insert(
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
                        group_id,
                    },
                );
                // An agent opening a terminal must not redirect the user's typing.
                if self.tabs.len() > 1 && insert_at <= self.active_tab {
                    self.active_tab += 1;
                }
                if let Some(cmd_str) = cmd
                    && !cmd_str.trim().is_empty()
                    && let Some(session) = self.panes.get(&pane_id)
                {
                    let mut line = cmd_str;
                    if !line.ends_with('\n') && !line.ends_with('\r') {
                        line.push('\r');
                    }
                    session.write_input(line.as_bytes());
                }
                self.record_agent_audit(
                    peer_pid,
                    "spawn_tab",
                    format!("pane #{} (tab {})", pane_id.0, insert_at + 1),
                );
                self.bump_layout_version();
                self.sync_titlebar(cx);
                cx.notify();
                ControlResponse::ok(json!({
                    "pane_id": pane_id.0,
                    "tab_index": insert_at,
                    "shared": share,
                }))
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
                let split_axis = match axis.as_str() {
                    "down" | "vertical" => SplitAxis::Vertical,
                    _ => SplitAxis::Horizontal,
                };
                let Some(target) = pane_id.map(PaneId).or_else(|| self.active_pane_id()) else {
                    return ControlResponse::err("no active pane to split");
                };
                let Some(tab_idx) = self.tabs.iter().position(|t| t.root.contains(target)) else {
                    return ControlResponse::err(format!("pane {} not found", target.0));
                };
                let dir = cwd
                    .map(PathBuf::from)
                    .filter(|p| p.is_dir())
                    .or_else(|| self.panes.get(&target).and_then(PtySession::current_cwd))
                    .unwrap_or_else(|| self.active_cwd());
                let split_id = SplitId(self.alloc_id());
                let Some(new_pane) = self.spawn_pane(&dir, None) else {
                    return ControlResponse::err("failed to spawn PTY");
                };
                if share {
                    let mut grant = tieline::Grant::permanent(tieline::CapabilityScope::ReadWrite);
                    if let Some(pid) = peer_pid {
                        grant = grant.with_pid(pid);
                        let name = crate::control::resolve_peer_name(pid)
                            .unwrap_or_else(|| format!("pid:{pid}"));
                        self.pane_owners.insert(new_pane, (pid, name));
                    }
                    self.pane_grants.set(new_pane.0.to_string(), grant);
                    self.has_pane_grants = true;
                }
                let split_ok = self.tabs.get_mut(tab_idx).is_some_and(|tab| {
                    if tab.root.split(target, split_axis, split_id, new_pane) {
                        tab.zoomed = false;
                        true
                    } else {
                        false
                    }
                });
                if !split_ok {
                    self.cleanup_pane(new_pane);
                    return ControlResponse::err(format!("failed to split pane {}", target.0));
                }
                if let Some(cmd_str) = cmd
                    && !cmd_str.trim().is_empty()
                    && let Some(session) = self.panes.get(&new_pane)
                {
                    let mut line = cmd_str;
                    if !line.ends_with('\n') && !line.ends_with('\r') {
                        line.push('\r');
                    }
                    session.write_input(line.as_bytes());
                }
                self.record_agent_audit(
                    peer_pid,
                    "spawn_split",
                    format!("pane #{} ← #{}", new_pane.0, target.0),
                );
                self.bump_layout_version();
                self.sync_titlebar(cx);
                cx.notify();
                ControlResponse::ok(json!({
                    "pane_id": new_pane.0,
                    "tab_index": tab_idx,
                    "shared": share,
                }))
            }
            ControlRequest::Notify { pane_id, message } => {
                if let Some(pid) = pane_id.map(PaneId)
                    && let Some((idx, tab)) = self
                        .tabs
                        .iter_mut()
                        .enumerate()
                        .find(|(_, t)| t.root.contains(pid))
                    && idx != self.active_tab
                {
                    tab.needs_attention = true;
                    self.sync_titlebar(cx);
                }
                self.show_toast(message, cx);
                ControlResponse::ok(json!({ "notified": true }))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{check_pane_ownership_then_access, redact_proposal_payload};
    use crate::control::ControlResponse;

    #[test]
    fn propose_send_redacts_secrets_from_text_and_reason() {
        let (text, reason) = redact_proposal_payload(
            "export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            Some("Using SECRET_KEY=supersecretvalue123"),
        );
        assert!(!text.contains("wJalrXUtnFEMI"));
        assert!(text.contains("AWS_SECRET_ACCESS_KEY=[REDACTED]"));
        let reason = reason.unwrap();
        assert!(!reason.contains("supersecretvalue123"));
        assert!(reason.contains("SECRET_KEY=[REDACTED]"));
    }

    #[test]
    fn foreign_pane_returns_not_found_before_private_check() {
        // Window 1 does not own pane 2 -> must report `not found`, never `is private`,
        // even when ControlScope::Shared denies access to ungranted pane 2.
        let err =
            check_pane_ownership_then_access(false, false, 2, || "pane 2 is private".to_owned())
                .unwrap_err();
        assert!(matches!(
            err,
            ControlResponse::Error { ref error, .. } if error == "pane 2 not found"
        ));

        // Owned ungranted pane 1 still reports `is private`.
        let err =
            check_pane_ownership_then_access(true, false, 1, || "pane 1 is private".to_owned())
                .unwrap_err();
        assert!(matches!(
            err,
            ControlResponse::Error { ref error, .. } if error == "pane 1 is private"
        ));

        // Owned granted pane 2 passes.
        assert!(
            check_pane_ownership_then_access(true, true, 2, || "pane 2 is private".to_owned())
                .is_ok()
        );
    }
}
