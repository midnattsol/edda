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
        let wants = |field: &str| {
            meta.fields
                .as_ref()
                .is_none_or(|fields| fields.iter().any(|f| f == field))
        };

        match req {
            ControlRequest::Describe => {
                let ws = self.active_cwd().to_string_lossy().into_owned();
                let manifest = match &self.control_server {
                    Some(server) => server.manifest(Some(ws)),
                    None => crate::control::edda_manifest(Some(ws)),
                };
                let protected_tabs = (0..self.tabs.len())
                    .filter(|&i| self.tab_protection(i).protected)
                    .count();
                let instance_pid = std::process::id();
                let socket_path = self
                    .control_socket_path()
                    .map(|p| p.to_string_lossy().into_owned());
                ControlResponse::ok(json!({
                    "manifest": manifest,
                    "compact": manifest.to_compact_text(),
                    "any_protected": protected_tabs > 0,
                    "protected_tabs": protected_tabs,
                    "instance_pid": instance_pid,
                    "socket_path": socket_path,
                    "service_id": crate::control::service_id(instance_pid),
                    "window_id": self.window_id,
                }))
            }
            ControlRequest::Whoami => ControlResponse::err("whoami is handled asynchronously"),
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
                        let readable = self.can_read_pane_for(pane_id, peer_pid);
                        if !readable && !self.can_send_pane_for(pane_id, peer_pid) {
                            private_count += 1;
                            continue;
                        }
                        let title = (readable && wants("title")).then(|| {
                            self.snapshots
                                .get(&pane_id)
                                .map(|s| s.title.clone())
                                .unwrap_or_default()
                        });
                        let cwd = (readable && wants("cwd")).then(|| {
                            self.panes
                                .get(&pane_id)
                                .and_then(PtySession::current_cwd)
                                .map(|p| p.to_string_lossy().into_owned())
                        });
                        let snap = self.snapshots.get(&pane_id).map(|s| s.as_ref());
                        let observation =
                            (["status", "agent_state", "turn_id"].into_iter().any(wants)
                                && readable)
                                .then(|| {
                                    self.panes
                                        .get(&pane_id)
                                        .map_or(("idle", None, 0), |s| s.control_status(snap))
                                });
                        let activity =
                            self.panes
                                .get(&pane_id)
                                .map_or("idle", |s| match s.activity_state() {
                                    PaneActivity::Idle => "idle",
                                    PaneActivity::Working => "working",
                                    PaneActivity::NeedsAttention => "needs_attention",
                                });
                        let eff = self.tab_protection(tab_idx);
                        // Keep the Tieline scope for existing clients. A write grant
                        // can be narrower than ReadWrite (even input without reads).
                        let access = self.pane_policies.get(&pane_id).map(|p| {
                            use crate::app::pane_access::{InputAccess, ReadAccess};
                            let send = self.can_send_pane_for(pane_id, peer_pid);
                            json!({
                                "read": if readable {p.access.read} else {ReadAccess::None},
                                "input": if send {p.access.input} else {InputAccess::None},
                                "split": send && p.access.split && self.config.control.allow_spawn,
                                "confirm": p.access.confirm,
                                "expires_at_unix": p.expires
                            })
                        });
                        accessible.push(json!({
                            "pane_id": pane_id.0,
                            "window_id": self.window_id,
                            "service_id": crate::control::service_id(std::process::id()),
                            "tab_index": tab_idx,
                            "active": tab_idx == self.active_tab && tab.focused_pane == pane_id,
                            "title": title,
                            "cwd": cwd,
                            "group": group_name,
                            "shared": self.pane_grant_scope(pane_id) != tieline::CapabilityScope::None,
                            "scope": self.pane_grant_scope(pane_id),
                            "access": access,
                            "allow_protected": self.pane_allows_protected_write(pane_id),
                            "protected": eff.protected,
                            "protection_origin": eff.origin,
                            "activity": activity,
                            "status": observation.map(|o| o.0),
                            "agent_state": observation.and_then(|o| o.1),
                            "turn_id": observation.map(|o| o.2),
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
                forward,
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
                let (raw, base_cursor) =
                    if self.pane_policies.get(&target).is_some_and(|p| {
                        p.access.read != crate::app::pane_access::ReadAccess::History
                    }) {
                        session.screen_text_with_cursor(lines)
                    } else {
                        session.recent_text_with_cursor(lines)
                    };
                if forward {
                    let (text, count) = if redact {
                        redact_secrets(&raw)
                    } else {
                        (raw, 0)
                    };
                    let page =
                        match forward_page(&text, base_cursor, cursor, max_bytes.unwrap_or(0)) {
                            Ok(page) => page,
                            Err(err) => {
                                return ControlResponse::err_with_code(
                                    crate::control::ControlErrorCode::InvalidRequest,
                                    err,
                                );
                            }
                        };
                    let eff = self.pane_protection(target);
                    self.record_agent_audit(
                        peer_pid,
                        "read",
                        format!("pane #{} ({lines}L forward)", target.0),
                    );
                    return ControlResponse::ok(json!({
                        "pane_id": target.0, "direction": "forward", "text": page.data,
                        "cursor": page.next_cursor, "truncated": page.truncated, "gap": page.gap,
                        "redacted_secrets": count, "protected": eff.protected, "protection_origin": eff.origin,
                    }));
                }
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
                let (status_str, agent_state, turn_id) = session.control_status(snap);
                if meta.fields.as_deref().is_some_and(state_fields_only) {
                    return ControlResponse::ok(
                        json!({"pane_id":target.0,"status":status_str,"agent_state":agent_state,"turn_id":turn_id}),
                    );
                }
                let eff = self.pane_protection(target);
                let shell_cap = self.shell_capability_for_pane(target);
                let tail = wants("tail").then(|| {
                    redact_secrets(&if self.pane_policies.get(&target).is_some_and(|p| {
                        p.access.read != crate::app::pane_access::ReadAccess::History
                    }) {
                        session.screen_text_with_cursor(12).0
                    } else {
                        session.recent_plain_text(12)
                    })
                    .0
                });
                let fidelity = shell_cap.map(|c| fidelity_label(c.osc133_preexec));
                let transport = shell_cap.map(|c| transport_label(c.transport));
                ControlResponse::ok(json!({
                    "pane_id": target.0,
                    "status": status_str,
                    "agent_state": agent_state,
                    "turn_id": turn_id,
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

    pub(super) fn build_whoami_response(
        &self,
        peer_pid: Option<u32>,
        tree: &crate::platform::ProcessTreeSnapshot,
    ) -> ControlResponse {
        let caller_pane = self.resolve_caller_pane(peer_pid, tree);
        ControlResponse::ok(build_whoami_payload(
            std::process::id(),
            self.control_socket_path(),
            self.window_id,
            peer_pid,
            caller_pane,
        ))
    }
}

pub(super) fn build_whoami_payload(
    instance_pid: u32,
    socket_path: Option<&Path>,
    window_id: u64,
    peer_pid: Option<u32>,
    caller_pane: Option<PaneId>,
) -> serde_json::Value {
    serde_json::json!({
        "instance_pid": instance_pid,
        "socket_path": socket_path.map(|p| p.to_string_lossy().into_owned()),
        "service_id": crate::control::service_id(instance_pid),
        "window_id": window_id,
        "caller_pane_id": caller_pane.map(|p| p.0),
        "peer_pid": peer_pid,
        "resolved_via": if caller_pane.is_some() { "process_tree" } else { "none" },
    })
}

// A PTY is a sliding, editable grid, not an append-only byte stream.
// Anchor byte offsets to the absolute first row and validate the consumed
// prefix before continuing. On a rewrite/eviction restart with an explicit gap.
fn forward_page(
    text: &str,
    base: u64,
    cursor: Option<u64>,
    budget: usize,
) -> Result<tieline::ForwardPage<&str>, &'static str> {
    use std::hash::{Hash, Hasher};
    // Keep opaque cursors exactly representable by JSON/JavaScript clients.
    const OFFSET_BITS: u32 = 24;
    const LIMIT: usize = 1 << OFFSET_BITS;
    if text.len() >= LIMIT {
        return Err("forward window too large, reduce lines");
    }
    let checkpoint = |prefix: &str| {
        let mut hash = std::collections::hash_map::DefaultHasher::new();
        (base, prefix).hash(&mut hash);
        ((hash.finish() >> (64 - (53 - OFFSET_BITS))) << OFFSET_BITS) | prefix.len() as u64
    };
    let cursor = cursor.unwrap_or_default();
    let offset = cursor as usize % LIMIT;
    let gap = cursor != 0
        && text
            .get(..offset)
            .is_none_or(|prefix| checkpoint(prefix) != cursor);
    let start = if gap { 0 } else { offset };
    // JSON escaping can expand each byte to six bytes. Leave room for metadata.
    let cap = (crate::control::MAX_REQUEST_BYTES - 1024) / 6;
    let budget = if budget == 0 { cap } else { budget.min(cap) };
    let mut page = tieline::slice_delta_forward(text, 0, Some(start as u64), budget)?;
    page.next_cursor = checkpoint(&text[..page.next_cursor as usize]);
    page.gap = gap;
    Ok(page)
}

#[test]
fn forward_pages_round_trip_utf8_and_detect_grid_changes() {
    let text = "αβ\n🦀 end\n";
    let mut cursor = None;
    let mut joined = String::new();
    loop {
        let page = forward_page(text, 88, cursor, 4).unwrap();
        assert!(!page.gap);
        assert!(page.data.len() <= 4);
        joined.push_str(page.data);
        cursor = Some(page.next_cursor);
        if !page.truncated {
            break;
        }
    }
    assert_eq!(joined, text);
    assert_eq!(
        forward_page(&format!("{text}next"), 88, cursor, 0)
            .unwrap()
            .data,
        "next"
    );
    assert!(forward_page("changed", 88, cursor, 4).unwrap().gap);
    assert!(forward_page(text, 89, cursor, 4).unwrap().gap);
    assert!(forward_page(text, 88, None, 1).is_err());
}

fn state_fields_only(fields: &[String]) -> bool {
    fields
        .iter()
        .all(|f| matches!(f.as_str(), "status" | "pane_id" | "agent_state" | "turn_id"))
}

fn fidelity_label(value: crate::pty::TelemetryFidelity) -> &'static str {
    use crate::pty::TelemetryFidelity::*;
    match value {
        Exact => "exact",
        Partial => "partial",
        None => "none",
    }
}
fn transport_label(value: crate::pty::ShellTransport) -> &'static str {
    use crate::pty::ShellTransport::*;
    match value {
        Zsh => "zsh",
        Bash => "bash",
        Fish => "fish",
        Pwsh => "pwsh",
        Cmd => "cmd",
        Ssh => "ssh",
        Wsl => "wsl",
        Tmux => "tmux",
        Unknown => "unknown",
    }
}
