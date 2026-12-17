use std::collections::VecDeque;

use edda_plugin_sdk::{
    ContextPaneSnapshotV1, ContextSnapshotV1, ContextTabSnapshotV1, DispatchedEvent,
    GroupProtectionSummary, InitializeParams, InitializeResult, NotificationLevel, PluginClient,
    PluginContext, PluginEventPayload, PluginHandler, ProtectionOrigin, ProtectionOverride,
    RPC_PROTOCOL_VERSION, RpcErrorObject, ShellTelemetryCapability,
};

const MAX_TELEMETRY_HISTORY: usize = 64;

struct InspectorPlugin {
    recent_events: VecDeque<serde_json::Value>,
}

impl InspectorPlugin {
    fn new() -> Self {
        Self {
            recent_events: VecDeque::with_capacity(MAX_TELEMETRY_HISTORY),
        }
    }

    fn push_telemetry(&mut self, entry: serde_json::Value) {
        if self.recent_events.len() >= MAX_TELEMETRY_HISTORY {
            self.recent_events.pop_front();
        }
        self.recent_events.push_back(entry);
    }
}

fn origin_name(origin: ProtectionOrigin) -> &'static str {
    match origin {
        ProtectionOrigin::None => "none",
        ProtectionOrigin::TabOverride => "tab_override",
        ProtectionOrigin::GroupDefault => "group_default",
        ProtectionOrigin::WorkspaceRule => "workspace_rule",
        ProtectionOrigin::MigratedProfile => "migrated_profile",
    }
}

fn override_name(mode: ProtectionOverride) -> &'static str {
    match mode {
        ProtectionOverride::Inherit => "inherit",
        ProtectionOverride::Protected => "protected",
        ProtectionOverride::Unprotected => "unprotected",
    }
}

fn shell_cap_name(cap: ShellTelemetryCapability) -> &'static str {
    match cap {
        ShellTelemetryCapability::None => "none",
        ShellTelemetryCapability::OpaqueRemote => "opaque_remote",
        ShellTelemetryCapability::GatewayMultiplexed => "gateway_multiplexed",
        ShellTelemetryCapability::TelemetryLimited => "telemetry_limited",
        ShellTelemetryCapability::ObserveCommand => "observe_command",
        ShellTelemetryCapability::TelemetryAndHook => "telemetry_and_hook",
    }
}

fn find_active_tab_and_pane(
    snap: &ContextSnapshotV1,
) -> Option<(&ContextTabSnapshotV1, Option<&ContextPaneSnapshotV1>)> {
    let target_tab_id = snap.active_tab_id.as_deref();
    let target_pane_id = snap.active_pane_id.as_deref();
    for win in &snap.windows {
        for tab in &win.tabs {
            let tab_match = target_tab_id
                .map(|id| id == tab.external_id)
                .unwrap_or(tab.is_active);
            if tab_match {
                let pane = tab.panes.iter().find(|p| {
                    target_pane_id
                        .map(|pid| pid == p.external_id)
                        .unwrap_or(p.is_active)
                });
                return Some((tab, pane));
            }
        }
    }
    None
}

fn group_summary_json(summary: GroupProtectionSummary) -> serde_json::Value {
    match summary {
        GroupProtectionSummary::None => serde_json::json!({ "kind": "none" }),
        GroupProtectionSummary::Partial {
            protected_tabs,
            total_tabs,
        } => serde_json::json!({
            "kind": "partial",
            "protected_tabs": protected_tabs,
            "total_tabs": total_tabs,
        }),
        GroupProtectionSummary::Full { total_tabs } => serde_json::json!({
            "kind": "full",
            "total_tabs": total_tabs,
        }),
    }
}

impl PluginHandler for InspectorPlugin {
    fn on_initialize(
        &mut self,
        ctx: &PluginContext,
        params: &InitializeParams,
    ) -> Result<InitializeResult, RpcErrorObject> {
        ctx.log_diag(&format!(
            "[protected-context-inspector] initialized plugin_id={} caps={:?}",
            params.plugin_id, params.granted_capabilities
        ));
        Ok(InitializeResult {
            protocol_version: Some(RPC_PROTOCOL_VERSION.to_owned()),
            name: Some("Protected Context Inspector".to_owned()),
            version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            capabilities: params.granted_capabilities.clone(),
            policies: Vec::new(),
        })
    }

    fn on_command(
        &mut self,
        ctx: &PluginContext,
        command_id: &str,
        _args: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        let spanish = ctx.is_spanish();
        match command_id {
            "inspect_active" => {
                let snap = ctx
                    .get_snapshot()
                    .map_err(|e| RpcErrorObject::internal(e.to_string()))?;
                let Some((tab, pane)) = find_active_tab_and_pane(&snap) else {
                    let msg = if spanish {
                        "No hay pestaña activa en el snapshot actual."
                    } else {
                        "No active tab found in current snapshot."
                    };
                    if ctx.has_capability("ui.notify") {
                        let _ =
                            ctx.notify(NotificationLevel::Info, "Protected Context Inspector", msg);
                    }
                    return Ok(serde_json::json!({
                        "active": false,
                        "protection_epoch": snap.protection_epoch,
                        "message": msg,
                    }));
                };

                let shell_cap = pane
                    .map(|p| shell_cap_name(p.shell_capability))
                    .unwrap_or("none");
                let has_running = pane.is_some_and(|p| p.has_running_process);
                let is_remote = pane.is_some_and(|p| p.is_remote);
                let cwd = pane.and_then(|p| p.cwd.clone());

                let body = if spanish {
                    format!(
                        "Pestaña '{}' | protegida={} | origen={} | override={} | shell_cap={} | proceso_activo={}",
                        tab.title,
                        tab.protection.protected,
                        origin_name(tab.protection.origin),
                        override_name(tab.protection.override_mode),
                        shell_cap,
                        has_running
                    )
                } else {
                    format!(
                        "Tab '{}' | protected={} | origin={} | override={} | shell_cap={} | running_process={}",
                        tab.title,
                        tab.protection.protected,
                        origin_name(tab.protection.origin),
                        override_name(tab.protection.override_mode),
                        shell_cap,
                        has_running
                    )
                };
                if ctx.has_capability("ui.notify") {
                    let level = if tab.protection.protected {
                        NotificationLevel::Warn
                    } else {
                        NotificationLevel::Info
                    };
                    let _ = ctx.notify(level, "Protected Context Inspector", &body);
                }

                Ok(serde_json::json!({
                    "active": true,
                    "protection_epoch": snap.protection_epoch,
                    "tab_id": tab.external_id,
                    "title": tab.title,
                    "group_id": tab.group_id,
                    "protected": tab.protection.protected,
                    "origin": origin_name(tab.protection.origin),
                    "override_mode": override_name(tab.protection.override_mode),
                    "pane_id": pane.map(|p| p.external_id.as_str()),
                    "cwd": cwd,
                    "is_remote": is_remote,
                    "shell_capability": shell_cap,
                    "has_running_process": has_running,
                }))
            }
            "inspect_protected_tabs" => {
                let snap = ctx
                    .get_snapshot()
                    .map_err(|e| RpcErrorObject::internal(e.to_string()))?;
                let include_unprotected = ctx.setting_bool("include_unprotected", false);
                let mut total_tabs = 0usize;
                let mut protected_tabs = 0usize;
                let mut entries = Vec::new();
                let mut groups = Vec::new();

                for win in &snap.windows {
                    for grp in &win.groups {
                        groups.push(serde_json::json!({
                            "group_id": grp.external_id,
                            "name": grp.name,
                            "default_protected": grp.default_protected,
                            "summary": group_summary_json(grp.protection_summary),
                        }));
                    }
                    for tab in &win.tabs {
                        total_tabs += 1;
                        if tab.protection.protected {
                            protected_tabs += 1;
                        }
                        if tab.protection.protected || include_unprotected {
                            entries.push(serde_json::json!({
                                "window_id": win.external_id,
                                "tab_id": tab.external_id,
                                "title": tab.title,
                                "group_id": tab.group_id,
                                "protected": tab.protection.protected,
                                "origin": origin_name(tab.protection.origin),
                                "override_mode": override_name(tab.protection.override_mode),
                                "pane_count": tab.panes.len(),
                            }));
                        }
                    }
                }

                let msg = if spanish {
                    format!(
                        "Auditoría: {protected_tabs}/{total_tabs} pestañas protegidas (época {})",
                        snap.protection_epoch
                    )
                } else {
                    format!(
                        "Audit: {protected_tabs}/{total_tabs} tabs protected (epoch {})",
                        snap.protection_epoch
                    )
                };
                if ctx.has_capability("ui.notify") {
                    let _ =
                        ctx.notify(NotificationLevel::Info, "Protected Context Inspector", &msg);
                }

                Ok(serde_json::json!({
                    "protection_epoch": snap.protection_epoch,
                    "total_tabs": total_tabs,
                    "protected_tabs": protected_tabs,
                    "tabs": entries,
                    "groups": groups,
                }))
            }
            "read_redacted_tail" => {
                if !ctx.has_capability("terminal.read_buffer") {
                    return Err(RpcErrorObject::new(
                        edda_plugin_sdk::ERR_CAPABILITY_DENIED,
                        "terminal.read_buffer capability not granted",
                    ));
                }
                let snap = ctx
                    .get_snapshot()
                    .map_err(|e| RpcErrorObject::internal(e.to_string()))?;
                let Some(pane_id) = snap.active_pane_id else {
                    return Err(RpcErrorObject::invalid_params(
                        "no active pane available to inspect",
                    ));
                };
                let max_lines = ctx.setting_i64("max_buffer_lines", 80).clamp(1, 500) as usize;
                let buf = ctx
                    .read_terminal_buffer(&pane_id, Some(max_lines))
                    .map_err(|e| RpcErrorObject::internal(e.to_string()))?;

                let line_count = buf.text.lines().count();
                let preview: String = buf
                    .text
                    .lines()
                    .rev()
                    .take(5)
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .join("\n");

                let msg = if spanish {
                    format!(
                        "Panel {}: {} líneas leídas ({} secretos redactados por Secret Shield)",
                        buf.pane_id, line_count, buf.redaction_count
                    )
                } else {
                    format!(
                        "Pane {}: {} lines read ({} secrets redacted by Secret Shield)",
                        buf.pane_id, line_count, buf.redaction_count
                    )
                };
                if ctx.has_capability("ui.notify") {
                    let _ = ctx.notify(NotificationLevel::Info, "Secret Shield Tail", &msg);
                }

                Ok(serde_json::json!({
                    "pane_id": buf.pane_id,
                    "lines_read": line_count,
                    "redaction_count": buf.redaction_count,
                    "tail_preview": preview,
                }))
            }
            "recent_telemetry" => Ok(serde_json::json!({
                "count": self.recent_events.len(),
                "events": self.recent_events.iter().cloned().collect::<Vec<_>>(),
            })),
            other => Err(RpcErrorObject::method_not_found(other)),
        }
    }

    fn on_event(&mut self, _ctx: &PluginContext, event: &DispatchedEvent) {
        let summary = match &event.payload {
            PluginEventPayload::TabFocused {
                window_id,
                tab_id,
                effective_protection,
                ..
            } => serde_json::json!({
                "seq": event.seq,
                "topic": event.topic.as_topic(),
                "window_id": window_id,
                "tab_id": tab_id,
                "protected": effective_protection.protected,
            }),
            PluginEventPayload::TabProtectionChanged {
                tab_id,
                old,
                new,
                origin,
                ..
            } => serde_json::json!({
                "seq": event.seq,
                "topic": event.topic.as_topic(),
                "tab_id": tab_id,
                "old_protected": old.protected,
                "new_protected": new.protected,
                "origin": origin_name(*origin),
            }),
            PluginEventPayload::GroupProtectionChanged {
                group_id,
                default_protected,
                summary,
                ..
            } => serde_json::json!({
                "seq": event.seq,
                "topic": event.topic.as_topic(),
                "group_id": group_id,
                "default_protected": default_protected,
                "summary": group_summary_json(*summary),
            }),
            PluginEventPayload::TerminalCwdChanged {
                pane_id,
                cwd,
                is_remote,
                ..
            } => serde_json::json!({
                "seq": event.seq,
                "topic": event.topic.as_topic(),
                "pane_id": pane_id,
                "cwd": cwd,
                "is_remote": is_remote,
            }),
            PluginEventPayload::TerminalCommandLifecycle {
                pane_id,
                phase,
                shell_kind,
                exit_code,
                ..
            } => serde_json::json!({
                "seq": event.seq,
                "topic": event.topic.as_topic(),
                "pane_id": pane_id,
                "phase": phase,
                "shell_kind": shell_kind,
                "exit_code": exit_code,
            }),
            PluginEventPayload::TabClosed {
                tab_id,
                was_protected,
                ..
            } => serde_json::json!({
                "seq": event.seq,
                "topic": event.topic.as_topic(),
                "tab_id": tab_id,
                "was_protected": was_protected,
            }),
            PluginEventPayload::WindowClosed { window_id, .. } => serde_json::json!({
                "seq": event.seq,
                "topic": event.topic.as_topic(),
                "window_id": window_id,
            }),
            _ => serde_json::json!({"seq": event.seq, "topic":event.topic.as_topic()}),
        };
        self.push_telemetry(summary);
    }

    fn on_shutdown(&mut self, ctx: &PluginContext) {
        ctx.log_diag("[protected-context-inspector] shutting down cleanly");
    }
}

fn main() {
    let mut plugin = InspectorPlugin::new();
    if let Err(err) = PluginClient::run_stdio(&mut plugin) {
        eprintln!("[protected-context-inspector] fatal RPC error: {err}");
        std::process::exit(1);
    }
}
