use edda_plugin_sdk::{
    ContextSnapshotV1, DispatchedEvent, InitializeParams, InitializeResult, NotificationLevel,
    PluginClient, PluginContext, PluginEventPayload, PluginHandler, ProtectionOrigin,
    RPC_PROTOCOL_VERSION, RpcErrorObject,
};

struct HelloEddaPlugin {
    events_seen: u64,
}

impl HelloEddaPlugin {
    fn new() -> Self {
        Self { events_seen: 0 }
    }
}

fn format_origin(origin: ProtectionOrigin, spanish: bool) -> &'static str {
    match (origin, spanish) {
        (ProtectionOrigin::None, false) => "none",
        (ProtectionOrigin::None, true) => "ninguno",
        (ProtectionOrigin::TabOverride, false) => "tab",
        (ProtectionOrigin::TabOverride, true) => "pestaña",
        (ProtectionOrigin::GroupDefault, false) => "group default",
        (ProtectionOrigin::GroupDefault, true) => "valor predeterminado de grupo",
        (ProtectionOrigin::WorkspaceRule, false) => "workspace rule",
        (ProtectionOrigin::WorkspaceRule, true) => "regla de workspace",
        (ProtectionOrigin::MigratedProfile, false) => "migrated profile",
        (ProtectionOrigin::MigratedProfile, true) => "perfil migrado",
    }
}

fn summarize_active_tab(snap: &ContextSnapshotV1, spanish: bool) -> (String, bool, String) {
    let active_tab_id = snap.active_tab_id.as_deref();
    for win in &snap.windows {
        for tab in &win.tabs {
            let is_match = active_tab_id
                .map(|id| id == tab.external_id)
                .unwrap_or(tab.is_active);
            if is_match {
                let origin = format_origin(tab.protection.origin, spanish);
                let summary = if spanish {
                    if tab.protection.protected {
                        format!(
                            "Pestaña '{}' ({}) — Modo protegido activo ({origin})",
                            tab.title, tab.external_id
                        )
                    } else {
                        format!(
                            "Pestaña '{}' ({}) — Sin protección",
                            tab.title, tab.external_id
                        )
                    }
                } else if tab.protection.protected {
                    format!(
                        "Tab '{}' ({}) — Protected mode active ({origin})",
                        tab.title, tab.external_id
                    )
                } else {
                    format!("Tab '{}' ({}) — Unprotected", tab.title, tab.external_id)
                };
                return (summary, tab.protection.protected, tab.external_id.clone());
            }
        }
    }

    let fallback = if spanish {
        format!(
            "Sin pestaña activa (ventanas: {}, época: {})",
            snap.windows.len(),
            snap.protection_epoch
        )
    } else {
        format!(
            "No active tab (windows: {}, epoch: {})",
            snap.windows.len(),
            snap.protection_epoch
        )
    };
    (fallback, false, String::new())
}

impl PluginHandler for HelloEddaPlugin {
    fn on_initialize(
        &mut self,
        ctx: &PluginContext,
        params: &InitializeParams,
    ) -> Result<InitializeResult, RpcErrorObject> {
        ctx.log_diag(&format!(
            "[hello-edda] initialized plugin_id={} locale={}",
            params.plugin_id, params.locale
        ));
        Ok(InitializeResult {
            protocol_version: Some(RPC_PROTOCOL_VERSION.to_owned()),
            name: Some(env!("CARGO_PKG_NAME").to_owned()),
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
        if command_id != "greet" {
            return Err(RpcErrorObject::method_not_found(command_id));
        }
        let snap = ctx
            .get_snapshot()
            .map_err(|e| RpcErrorObject::internal(format!("context.get_snapshot failed: {e}")))?;
        let spanish = ctx.is_spanish();
        let (summary, protected, tab_id) = summarize_active_tab(&snap, spanish);

        let title = if spanish {
            "Hola desde Edda"
        } else {
            "Hello Edda"
        };
        if ctx.has_capability("ui.notify") {
            let _ = ctx.notify(NotificationLevel::Info, title, &summary);
        }

        Ok(serde_json::json!({
            "summary": summary,
            "active_tab_id": tab_id,
            "protected": protected,
            "protection_epoch": snap.protection_epoch,
            "events_seen": self.events_seen,
        }))
    }

    fn on_event(&mut self, ctx: &PluginContext, event: &DispatchedEvent) {
        self.events_seen = self.events_seen.saturating_add(1);
        if let PluginEventPayload::TabProtectionChanged {
            tab_id,
            new,
            origin,
            ..
        } = &event.payload
        {
            if !ctx.setting_bool("notify_on_protection_change", true)
                || !ctx.has_capability("ui.notify")
            {
                return;
            }
            let spanish = ctx.is_spanish();
            let title = if spanish {
                "Cambio de protección"
            } else {
                "Protection changed"
            };
            let body = if spanish {
                let state = if new.protected {
                    "protegida"
                } else {
                    "desprotegida"
                };
                format!(
                    "Pestaña {tab_id} ahora {state} ({})",
                    format_origin(*origin, true)
                )
            } else {
                let state = if new.protected {
                    "protected"
                } else {
                    "unprotected"
                };
                format!(
                    "Tab {tab_id} is now {state} ({})",
                    format_origin(*origin, false)
                )
            };
            let _ = ctx.notify(NotificationLevel::Info, title, &body);
        }
    }

    fn on_shutdown(&mut self, ctx: &PluginContext) {
        ctx.log_diag("[hello-edda] shutting down cleanly");
    }
}

fn main() {
    let mut plugin = HelloEddaPlugin::new();
    if let Err(err) = PluginClient::run_stdio(&mut plugin) {
        eprintln!("[hello-edda] fatal RPC error: {err}");
        std::process::exit(1);
    }
}
